# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only evidence from LinuxBoot's extended Question JSON.

Contract: linuxboot/uefisettings revision 2c8449282bc07207b507a07b946e9746243fa103,
thrift/uefisettings_backend.thrift (Question), src/main.rs (IncludeArgs).
No inferred write permissions. Separate backend reads are not atomic.
"""
from collections import Counter, defaultdict
import re
import uuid

INCLUDE = 'grayed-out,suppressed,disabled'
BLOCKED = {'suppressed', 'grayed-out', 'disabled', 'read-only'}


def identity(q):
    ident=q.get('question_id')
    if type(ident) is not int or not 1 <= ident <= 65535:
        return None
    try:
        return (str(uuid.UUID(q.get('form_set_guid'))).upper(), ident)
    except (ValueError, TypeError, AttributeError):
        return None


def native_identity(q):
    return identity({'form_set_guid':q.get('guid'),'question_id':q.get('question_id')})


def key_counts(rows):
    return Counter(identity(r['question']) for r in rows)


def answer_parts(row):
    """Presentation only: keep the original answer for all evidence checks."""
    answer=row['question']['answer']
    if not row.get('extended_backend'):
        return answer,''
    pattern=r' <(?:selectable|grayed-out|suppressed|disabled)(?: or (?:selectable|grayed-out|suppressed|disabled))*(?:: |>)'
    for match in re.finditer(pattern,answer):
        suffix=answer[match.start()+1:]
        depth=0
        for i,char in enumerate(suffix):
            if char=='<': depth+=1
            elif char=='>': depth-=1
            if depth==0: break
        if depth==0 and i==len(suffix)-1:
            return answer[:match.start()],suffix
    return answer,''


def reported_state(q):
    """Recognize documented terminal annotations; uncertainty never becomes selectable."""
    answer=q['answer'].strip()
    if not answer or answer.casefold().startswith(('unknown','unavailable')):
        return 'unknown'
    match=re.search(r' <(suppressed|grayed-out|disabled)>$',answer)
    if match:
        return match[1]
    if '<' in answer or '>' in answer:
        return 'unknown'
    flags=q.get('flags',[])
    if not isinstance(flags,list) or any(not isinstance(f,str) for f in flags):
        return 'unknown'
    if 'READ_ONLY' in flags:
        return 'read-only'
    if 'CALLBACK' in flags:
        return 'unknown'
    return 'selectable candidate'


def annotate(rows, filtered, records, enhanced=False):
    """Correlate both list modes by unique GUID/QID and exact name/help/answer.

    Inclusive options are never substituted for filtered options. Ambiguous
    IDs, changes between reads, legacy exports and offline data stay unknown.
    """
    raw_counts=key_counts(rows)
    default_counts=key_counts(filtered)
    defaults={identity(r['question']):r['question'] for r in filtered}
    native=defaultdict(list)
    for r in records:
        native[native_identity(r)].append(r)
    for row in rows:
        row['evidence_state']='unknown'
        row['evidence_reason']='extended backend unavailable' if not enhanced else 'missing or ambiguous question identity'
        row['extended_backend']=enhanced
        row.pop('filtered_options',None)
        row.pop('inspection_options',None)
        row.pop('direct_native',None)
        q=row['question']
        key=identity(q)
        if key is None or raw_counts[key]!=1:
            continue
        if enhanced and len(native[key])==1 and native[key][0].get('identity_unique') is True:
            row['direct_native']={**native[key][0],'write_allowed':False}
        if not enhanced:
            continue
        state=reported_state(q)
        flags=q.get('flags', [])
        if state in BLOCKED:
            # A conflicting or duplicate default observation invalidates the
            # state assessment. Suppression is not inferred from absence.
            if default_counts[key]==0 or (default_counts[key]==1 and
                all(q.get(k)==defaults[key].get(k) for k in ('name','help','answer','flags'))):
                row['evidence_state']=state
                row['evidence_reason']='firmware reports '+state
            else:
                row['evidence_reason']='conflicting restricted observations'
            continue
        if default_counts[key]!=1:
            row['evidence_reason']='missing or ambiguous normal-mode observation'
            continue
        other=defaults[key]
        if any(q.get(k)!=other.get(k) for k in ('name','help','answer','flags')):
            row['evidence_reason']='normal and inclusive observations disagree'
            continue
        opts=other['options']
        if len(set(opts))!=len(opts) or any('<' in o or '>' in o for o in opts):
            row['evidence_reason']='ambiguous or annotated normal-mode options'
            continue
        if not set(opts)<=set(q['options']):
            row['evidence_reason']='normal-mode options absent from inclusive observation'
            continue
        row['inspection_options']=list(opts)
        if not isinstance(flags,list) or any(not isinstance(f,str) for f in flags):
            row['evidence_reason']='invalid firmware flags'
        elif 'CALLBACK' in flags:
            row['evidence_reason']='firmware callback unresolved'
        else:
            row['evidence_reason']='stored answer or applicability unresolved'
        if state=='selectable candidate' and reported_state(other)==state:
            row['evidence_state']=state
            row['filtered_options']=list(opts)
            row['evidence_reason']='normal and inclusive observations agree'
    return rows


def numeric_bounds(row):
    # Only a unique native ID match, plain unsigned decimal numeric opcode,
    # and backend-reported selectable candidate. Never trust a text-line match.
    n=row.get('direct_native',{})
    if row.get('evidence_state')!='selectable candidate' or n.get('kind')!='Numeric':
        return None
    bounds=n.get('numeric_bounds')
    if not isinstance(bounds,dict):
        return None
    lo,hi,step=(bounds.get(k) for k in ('min','max','step'))
    if any(type(x) is not int for x in (lo,hi,step)) or not 0<=lo<=hi or step<0:
        return None
    current=row['question']['answer']
    if not re.fullmatch(r'[0-9]{1,20}',current):
        return None
    value=int(current)
    if not lo<=value<=hi or (step and (value-lo)%step):
        return None
    return bounds


def validate_number(row, wanted):
    bounds=numeric_bounds(row)
    if bounds is None or not isinstance(wanted,str) or not re.fullmatch(r'[0-9]{1,20}',wanted):
        raise ValueError('Numeric preview requires a supported unsigned range and decimal value')
    value=int(wanted)
    lo,hi,step=(bounds[k] for k in ('min','max','step'))
    if not lo<=value<=hi or (step and (value-lo)%step):
        raise ValueError('Value outside firmware range or step')
    if value==int(row['question']['answer']):
        raise ValueError('Value unchanged')
    return str(value)
