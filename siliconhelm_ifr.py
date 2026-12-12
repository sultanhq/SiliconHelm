# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only IFR text catalogue. Locations are snapshot coordinates, not EFI IDs."""
import re
from collections import defaultdict
from pathlib import Path
import siliconhelm

QUESTION = re.compile(r'^\s*OpCode: (OneOf|Numeric|CheckBox) - Q:\s*(.*?)\s* - Help:\s*(.*)$')
FORMSET = re.compile(r'^\s*OpCode: FormSet - (.*?) - GUID ([\w-]+) - ClassGUID (.*)$')
RANGE = re.compile(r'min_value: (-?\d+), max_value: (-?\d+), step: (-?\d+)')

def normal(s):
    return ' '.join(s.split()).casefold()

def read_snapshot(path):
    p=Path(path)
    if not p.is_file() or p.stat().st_size>32*1024*1024:
        raise siliconhelm.SiliconHelmError('Snapshot must be a regular file up to 32 MiB')
    return p.read_text(encoding='utf-8-sig')

def parse_forms(raw):
    result=[]; package=''; formset=''; guid=''; form=0; subtitle=''; current=None; indent=0; option=None; help_cont=False
    for line_no,line in enumerate(raw.splitlines(),1):
        s=line.strip(); depth=len(line)-len(line.lstrip())
        if s.startswith('Packagelist '):
            package=s.split('OpCode:',1)[0].removeprefix('Packagelist ').strip(); current=None; formset=''; guid=''; form=0; subtitle=''; continue
        m=FORMSET.match(line)
        if m:
            formset,guid,_=m.groups(); form=0; subtitle=''; current=None; continue
        if s=='OpCode: Form':
            form+=1; subtitle=''; current=None; continue
        if s.startswith('OpCode: Subtitle - S:'):
            subtitle=s.partition('S:')[2].strip(); current=None; continue
        m=QUESTION.match(line)
        if m:
            kind,name,help_text=m.groups(); indent=depth; option=None; help_cont=True
            if kind=='CheckBox':
                name=name.removeprefix('- ').strip(); help_text=help_text.removeprefix('- ').strip()
            current={'line':line_no,'package':package,'formset':formset,'guid':guid,'form':form,'subtitle':subtitle,'kind':kind,'name':name,'help':help_text,'raw_answer':None,'range':None,'options':[]}
            result.append(current); continue
        if current is None: continue
        if s.startswith('-Range'):
            m=RANGE.search(s)
            if m: current['range']=dict(zip(('min','max','step'),map(int,m.groups())))
            help_cont=False
        elif s.startswith('-Answer:'):
            current['raw_answer']=s.partition(':')[2].strip(); help_cont=False
        elif s.startswith('OpCode: OneOfOption - S:') and depth>indent:
            option={'label':s.partition('S:')[2].strip(),'raw':None}; current['options'].append(option); help_cont=False
        elif s.startswith('-Value:') and option is not None:
            option['raw']=s.partition(':')[2].strip()
        elif s.startswith('OpCode:'):
            help_cont=False
            if depth<=indent: current=None
        elif help_cont and s:
            current['help']+='\n'+s
    if not result: raise siliconhelm.SiliconHelmError('No recognised IFR questions in text export')
    return result

def annotate(rows, forms):
    """Never assign write identities. Match label/help only; report all candidates."""
    index=defaultdict(list); names=defaultdict(list)
    for f in forms:
        names[normal(f['name'])].append(f)
        index[normal(f['name']),normal(f['help'])].append(f)
    for row in rows:
        q=row['question']; key=normal(q['name']); exact=index[key,normal(q.get('help',''))]
        row['form_matches']=exact or names[key]
        row['match_quality']='label + help' if exact else ('label only' if names[key] else 'unmatched')
        opts={normal(o) for o in q['options'] if o.strip()}
        row['option_candidates']=[f for f in row['form_matches'] if opts and opts <= {normal(o['label']) for o in f['options']}]
        # This is only a display hint, never a write identity.
    return rows

def detail(f):
    lines=[f"Form set: {f['formset']} / form #{f['form']}",f"Form set GUID: {f['guid']}",f"Source line: {f['line']} (snapshot only)",f"Subtitle: {f['subtitle'] or '(none)'}",f"Type: {f['kind']}",f"Raw stored answer: {f['raw_answer']}",f"Numeric range: {f['range']}",'Firmware help:',f['help'],'','IFR options (may be hidden or inapplicable):']
    if 'native_candidate' in f:
        n=f['native_candidate']; lines.extend(['',f"Native header candidate ({f.get('native_match','sequence only')}, NOT a write identity):",f"Form ID {n['form_id']} | Question ID {n['question_id']} | Store ID {n['varstore_id']}",f"VarStoreInfo raw: {n['varstore_info_raw']} | flags {n['flags']} | binary offset {n['binary_offset']}",f"Store: {n['store']}",f"Conditional scopes: {n['conditional_scopes']}",f"Condition assessment: {n.get('visibility','unknown')} (candidate only)",f"Condition results: {n.get('conditions',[])}",''])
    elif 'native_match' in f:
        lines.extend(['',f"Native metadata: {f['native_match']}"])
    lines.extend(f"{o['label']} = {o['raw']}" for o in f['options'])
    return lines
