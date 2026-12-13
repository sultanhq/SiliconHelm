# SPDX-License-Identifier: GPL-3.0-or-later
"""Curses interface and optional native AMI export adapter for SiliconHelm."""
import argparse
import curses
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
import unicodedata
import siliconhelm
import siliconhelm_ifr as ifr
import siliconhelm_monitor as monitor
import siliconhelm_firmware as firmware
import threading
import queue
import siliconhelm_controls as controls
import siliconhelm_native as native
import siliconhelm_settings as settings
import siliconhelm_evidence as evidence
import siliconhelm_config as config
import textwrap


def ami_export(binary):
    """Explicitly requested vendor export. No import, driver install or bypass."""
    if os.geteuid() != 0:
        raise siliconhelm.SiliconHelmError('AMI export requires root')
    p = Path(binary).resolve(strict=True)
    # Require an administrator-installed executable, not a mutable download.
    for node in (p, *p.parents):
        s = node.stat()
        if s.st_uid != 0 or s.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise siliconhelm.SiliconHelmError('AMI executable and parent directories must be root-owned and not group/world writable')
    if not p.is_file() or not os.access(p, os.X_OK):
        raise siliconhelm.SiliconHelmError('AMI executable is not executable')
    with tempfile.TemporaryDirectory(prefix='siliconhelm-ami-') as temp:
        output = Path(temp) / 'settings.txt'
        siliconhelm.checked(str(p), '/o', '/s', str(output), timeout=120)
        if not output.is_file() or output.is_symlink() or output.stat().st_size > 16*1024*1024:
            raise siliconhelm.SiliconHelmError('No valid bounded AMI export produced')
        raw = output.read_bytes()
        if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
            result = raw.decode('utf-16')
        else:
            result = raw.decode('utf-8-sig', errors='replace')
        if not parse_ami(result):
            raise siliconhelm.SiliconHelmError('Export has no recognised setup questions; backend not validated')
        return result


def parse_ami(raw):
    """Keep exact question blocks, including duplicates; only recognise clear enum options."""
    starts = list(re.finditer(r'(?im)^[ \t]*Setup Question[ \t]*=[ \t]*([^\r\n]+)', raw))
    result = []
    for i, m in enumerate(starts):
        block = raw[m.start():starts[i+1].start() if i+1<len(starts) else len(raw)]
        options = []
        in_options = False
        for line in block.splitlines():
            if re.match(r'^\s*Options\s*=', line, re.I):
                line = line.split('=', 1)[1]
                in_options = True
            elif in_options and not re.match(r'^\s*\*?\s*\[', line):
                in_options = False
            if in_options:
                option = re.match(r'^\s*(\*)?\s*\[([0-9a-fA-F]+)\]\s*([^/\r\n]+)', line)
                if option:
                    options.append({'code':option[2], 'label':option[3].strip(), 'selected':bool(option[1])})
        chosen = [o['label'] for o in options if o['selected']]
        result.append({'name':m[1].strip(), 'current':chosen[0] if len(chosen)==1 else 'See raw details', 'options':options, 'raw':block})
    return result



def parse_hii(raw):
    """Preserve every exported question; row numbers are display IDs, never write IDs."""
    try: data = json.loads(raw)
    except ValueError as exc: raise siliconhelm.SiliconHelmError('HII backend returned invalid JSON') from exc
    if isinstance(data, dict): data = data.get('questions')
    if not isinstance(data, list) or not data:
        raise siliconhelm.SiliconHelmError('HII export contains no recognised question list')
    rows = []
    for i, item in enumerate(data, 1):
        if not isinstance(item, dict) or not isinstance(item.get('name'), str) or not isinstance(item.get('answer'), str) or not isinstance(item.get('options'), list) or not all(isinstance(x,str) for x in item['options']):
            raise siliconhelm.SiliconHelmError(f'Unexpected HII question format at row {i}; no partial results displayed')
        rows.append({'row':i, 'question':item})
    from collections import Counter
    counts=Counter(x['question']['name'].strip().casefold() for x in rows)
    for row in rows: row['duplicates']=counts[row['question']['name'].strip().casefold()]
    return rows


def hii_questions():
    """Read through the administrator-installed backend, never invoke set."""
    if os.geteuid()!=0: raise siliconhelm.SiliconHelmError('Run sudo siliconhelm for live HII discovery')
    path=Path('/usr/local/bin/uefisettings')
    try: p=path.resolve(strict=True)
    except OSError as exc: raise siliconhelm.SiliconHelmError('Install uefisettings in /usr/local/bin first') from exc
    for node in (p,*p.parents):
        st=node.stat()
        if st.st_uid!=0 or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH):
            raise siliconhelm.SiliconHelmError('Untrusted HII backend path')
    if not p.is_file() or not os.access(p,os.X_OK): raise siliconhelm.SiliconHelmError('HII backend is not executable')
    return parse_hii(siliconhelm.checked(str(p),'hii','list-questions','--json',timeout=120))


def hii_category(row, category):
    if category=='All': return True
    n=row['question']['name'].strip().casefold()
    if category=='Memory': return bool(re.search(r'\b(dram|memory|xmp|dimm|tcl|trcd|trp|tras|trfc|gear)\b',n))
    if category=='Fans': return bool(re.search(r'\bfan\d*\b',n)) and not n.startswith('uidb')
    if category=='CPU / power': return bool(re.search(r'\b(cpu|turbo|c-state|power limit|pl[1234]|tdp|speedstep|speed shift)\b',n)) and not any(x in n for x in ('wifi','sar','peg','slot','fan'))
    if category=='Boot': return bool(re.search(r'\b(boot|uefi|csm|pxe)\b',n))
    if category=='Storage': return bool(re.search(r'\b(sata|nvme|raid|ahci|storage)\b',n))
    return False


def cpu_governor(policy, wanted, expected):
    """One kernel policy, runtime only. No raw MSR, voltage or firmware writes."""
    if not re.fullmatch(r'policy\d+', policy):
        raise siliconhelm.SiliconHelmError('Invalid policy')
    p = siliconhelm.SYS/'devices/system/cpu/cpufreq'/policy
    allowed = (siliconhelm.read(p/'scaling_available_governors') or '').split()
    current = siliconhelm.read(p/'scaling_governor')
    if os.geteuid()!=0 or not current or current != expected or wanted not in allowed:
        raise siliconhelm.SiliconHelmError('Root, advertised governor and unchanged current value required')
    if wanted != current:
        (p/'scaling_governor').write_text(wanted+'\n')
    observed = siliconhelm.read(p/'scaling_governor')
    if observed != wanted:
        raise siliconhelm.SiliconHelmError('Governor readback mismatch; inspect before retry')
    return observed


def clean(value):
    return ''.join(c if not unicodedata.category(c).startswith('C') else '?' for c in str(value))


def json_lines(obj):
    return json.dumps(obj,indent=2,ensure_ascii=True).splitlines()


def gib(value):
    return 'unavailable' if value is None else f'{value/2**30:.1f} GiB'


class UI:
    tabs = ('Overview','Memory','CPU / power','Sensors','BIOS','AMI setup','Backends','Settings','IFR forms')
    def __init__(self, screen, ami=None, questions_file=None, forms_file=None, hiidb=None, access_level=None):
        self.access_level=access_level
        self.s=screen; self.hiidb=hiidb; self.native_status="Not loaded"; self.ami=ami; self.questions_file=questions_file; self.forms_file=forms_file; self.offline=bool(questions_file or forms_file or hiidb); self.tab=0; self.index=0; self.offset=0
        self.query=''; self.notice=''; self.rows=[]; self.cached={}; self.last=0
        self.sample=None; self.cpu=None; self.hii_group='All'
        self.settings_group=None; self.settings_raw=False; self.settings_catalogue={}
        self.settings_advanced=False; self.hardware={}
        self.monitor=monitor.Monitor(); self.jobs=queue.Queue(); self.loading=False; self.raw_questions=None; self.raw_forms=None; self.proposals={}; self.firmware_status='Not loaded'; self.board=siliconhelm.identity()
        self.colors={}
        if curses.has_colors():
            curses.start_color(); curses.use_default_colors()
            for i,c in enumerate((curses.COLOR_CYAN,curses.COLOR_RED,curses.COLOR_GREEN),1):
                curses.init_pair(i,c,-1)
            self.colors={'heading':curses.color_pair(1)|curses.A_BOLD,'error':curses.color_pair(2),'ok':curses.color_pair(3)}
        try: curses.curs_set(0)
        except curses.error: pass
        self.s.keypad(True); self.s.timeout(250)

    def attr(self,k): return self.colors.get(k,curses.A_BOLD if k=='heading' else 0)
    def put(self,y,x,text,attr=0):
        h,w=self.s.getmaxyx()
        if 0<=y<h and 0<=x<w-1:
            try: self.s.addnstr(y,x,clean(text),w-x-1,attr)
            except curses.error: pass

    def message(self,text):
        self.notice=str(text); self.draw(); self.s.refresh()

    def load(self):
        t=self.tab
        try:
            if t==1: self.cached[t]=siliconhelm.memory()
            elif t==4: self.cached[t]=siliconhelm.fw_settings()
            elif t==6: self.cached[t]=siliconhelm.probe()
            elif t in (7,8):
                self.start_firmware()
        except (siliconhelm.SiliconHelmError,OSError,ValueError) as exc:
            self.cached[t]={'error':str(exc)}

    def start_firmware(self):
        if self.loading: return
        self.loading=True; self.firmware_status='Loading read-only HII catalogue...'
        def worker():
            try:
                filtered=None; hardware={}; records=[]
                if self.offline:
                    q=ifr.read_snapshot(self.questions_file) if self.questions_file else None
                    f=ifr.read_snapshot(self.forms_file) if self.forms_file else None
                    warning=None
                else:
                    q,f,warning,filtered=firmware.collect_enhanced(self.access_level)
                    try: dimms=siliconhelm.parse_dimms(siliconhelm.checked('dmidecode','-t','memory'))
                    except (siliconhelm.SiliconHelmError,OSError): dimms=[]
                    hardware=settings.hardware_context(self.board,siliconhelm.read(siliconhelm.PROC/'cpuinfo'),dimms)
                rows=parse_hii(q) if q is not None else []
                forms=[]
                if f is not None:
                    try: forms=ifr.parse_forms(f)
                    except (siliconhelm.SiliconHelmError,ValueError) as exc:
                        warning=(warning or '')+' | IFR text parsing unavailable: '+str(exc)
                native_status='Native metadata unavailable'
                try:
                    if self.hiidb: records=native.read_file(self.hiidb)
                    elif not self.offline:
                        with tempfile.TemporaryDirectory(prefix='siliconhelm-hii-') as tmp:
                            target=Path(tmp)/'hiidb.bin'
                            siliconhelm.checked(str(firmware.trusted_backend()),'hii','extract-db',str(target),timeout=120)
                            records=native.read_file(target)
                    else: records=[]
                    if records:
                        matched=native.attach_candidates(forms,records)
                        native_status=f'{len(records)} native headers; {matched} metadata candidates (unverified)'
                except (siliconhelm.SiliconHelmError,OSError,ValueError) as exc: native_status='Native metadata: '+str(exc)
                if rows and forms: ifr.annotate(rows,forms)
                selected=[]
                if filtered is not None:
                    try: selected=parse_hii(filtered)
                    except siliconhelm.SiliconHelmError: warning=(warning or '')+' | Filtered response invalid'
                evidence.annotate(rows,selected,records,enhanced=filtered is not None and not self.offline)
                self.jobs.put((q,f,rows,forms,warning,native_status,hardware))
            except Exception as exc: self.jobs.put(exc)
        threading.Thread(target=worker,daemon=True).start()

    def poll_firmware(self):
        try: item=self.jobs.get_nowait()
        except queue.Empty: return
        self.loading=False
        if isinstance(item,Exception):
            self.firmware_status=f'Load failed: {item}'
            self.cached[7]=self.cached[8]={'error':str(item)}
            self.raw_questions=self.raw_forms=None; self.settings_catalogue={}; self.hardware={}; self.proposals.clear(); return
        q,f,rows,forms,warning,self.native_status,self.hardware=item
        self.raw_questions=q; self.raw_forms=f; self.cached[7]=rows; self.cached[8]=forms
        self.settings_catalogue=settings.visible_catalogue(rows,self.settings_advanced,self.hardware)
        self.proposals.clear()
        self.firmware_status=f'{len(rows)} questions / {len(forms)} IFR records'+(' | '+warning if warning else '')

    def sample_cpu(self):
        self.monitor.sample(); self.cpu=self.monitor.cpu.get('cpu')

    def dashboard(self,add):
        m=self.monitor
        cpu=m.cpu.get('cpu') or {}; busy=cpu.get('busy_percent')
        pct=lambda v: 'Unavailable' if v is None else f'{v:.1f}%'
        bar=lambda v: '' if v is None else '['+'█'*int(v/5)+'░'*(20-int(v/5))+'] '
        add('CPU utilisation',bar(busy)+pct(busy)); add('CPU history (60 samples)',monitor.unicode_spark(m.history['cpu'], max(8,self.s.getmaxyx()[1]-42)))
        add('RAM utilisation',bar(m.ram_percent)+pct(m.ram_percent)); add('RAM history (60 samples)',monitor.unicode_spark(m.history['ram'], max(8,self.s.getmaxyx()[1]-42)))
        add('RAM available / total',gib(m.mem.get('MemAvailable'))+' / '+gib(m.mem.get('MemTotal')))
        if m.mem.get('SwapTotal') is not None and m.mem.get('SwapFree') is not None: add('Swap used',gib(m.mem['SwapTotal']-m.mem['SwapFree']))
        add('I/O wait',pct(cpu.get('iowait_percent')))
        add('CPU package temperature',next((f'{d["value"]:.1f} C' for d in m.sensor_rows if d['unit']=='C' and 'Package id' in d['label']),'Unavailable'))
        add('CPU package power',', '.join(f'{k}: {v:.1f} W' for k,v in m.power.items() if v is not None) or 'Unavailable / collecting')
        for kind,v in m.psi.items(): add(kind.upper()+' pressure (10/60/300s)',' / '.join(pct(x) for x in v) if v else 'Unavailable')
        for k in sorted((k for k in m.cpu if k!='cpu'),key=lambda k:int(k[3:])):
            v=(m.cpu[k] or {}).get('busy_percent'); add(k,bar(v)+pct(v)+' | '+monitor.cpu_frequency(m.policies,int(k[3:])))
        add('Motherboard',self.board.get('board_name') or 'Unavailable'); add('BIOS',self.board.get('bios_version') or 'Unavailable')
        add('Firmware catalogue',self.firmware_status); add('Native metadata',self.native_status)

    def build_rows(self):
        t=self.tab; rows=[]
        def add(label,value='',data=None): rows.append((str(label),str(value),data))
        if t==0:
            self.dashboard(add)
        elif t==1:
            obj=self.cached.get(t,{})
            if 'error' in obj: add('Unavailable',obj['error'])
            for d in obj.get('dimms',[]):
                add(d.get('Locator','DIMM'),f'{d.get("Size","?")} | {d.get("Configured Memory Speed","?")}',d)
                for k in ('Manufacturer','Part Number','Rank','Configured Voltage'): add('  '+k,d.get(k,'Unknown'))
            for d in obj.get('spd',[]):
                add(d.get('Module Manufacturer','SPD'),d.get('Maximum module speed','?'),d)
                for k in ('DRAM Manufacturer','Part Number','AA-RCD-RP-RAS (cycles)','Module Nominal Voltage'): add('  '+k,d.get(k,'Unknown'))
            for warning in obj.get('warnings',[]): add('Warning',warning)
            add('JEDEC != XMP','Configured speed comes from DMI. No RAM writes.')
        elif t==2:
            for p in self.monitor.policies:
                add(p['policy'],f'{p.get("scaling_governor") or "?"} | {monitor.frequency(p.get("scaling_cur_freq"))}',p)
            for k,v in self.monitor.packages.items():
                watts=self.monitor.power.get(k)
                add(k+' power',f'{watts:.2f} W' if watts is not None else 'Unavailable / collecting')
                for n,lim in v['limits'].items(): add(n+' limit',f'{lim["watts"]} W / {lim["seconds"]} s')
            if not rows: add('Unavailable','No kernel CPU frequency policies')
            add('Enter','Change selected policy governor (runtime only)')
        elif t==3:
            from collections import Counter
            labels=Counter((d['chip'],d['label']) for d in self.monitor.sensor_rows)
            for d in self.monitor.sensor_rows:
                k=f'{d["chip"]} / {d["label"]}'; value=f'{d["value"]:.2f} {d["unit"]}'
                if labels[d['chip'],d['label']]>1:
                    k=f'[{d["hwmon"]}/{d["channel"]}] {k}'
                stats=self.monitor.temp_stats.get(d['sensor_id']) if d['unit']=='C' else None
                if stats:
                    lo,hi,mean,n=stats; value+=f' | min {lo:.1f} / max {hi:.1f} / avg {mean:.1f}'
                add(k,value,d)
            if not rows: add('Unavailable','No hwmon sensors exposed')
            for d in controls.sensor_inventory():
                add('Driver: '+d['chip'],f'{d["driver"]} | fans {d["fans"]} | volts {d["voltages"]} | PWM {d["pwm_controls"]}',d)
            add('Fan curves','f: inspect and edit BIOS snapshot previews only')
        elif t==4:
            obj=self.cached.get(t,[])
            if isinstance(obj,dict): add('fwupd unavailable',obj.get('error','Unknown')); add('Next step','Inspect AMI setup or Backends')
            else:
                for d in obj: add(d.get('Name') or d.get('BiosSettingId') or 'Unnamed',d.get('BiosSettingCurrentValue','Unknown'),d)
            add('Enter','Inspect / edit advertised writable enumerations only')
        elif t==5:
            add('Native AMI backend',self.ami or 'Not configured; start with --ami-bin PATH')
            add('E: explicit export','Requires vendor-compatible binary and physical recovery; no import')
            for d in self.cached.get(t,[]): add(d['name'],d['current'],d)
            add('Enter','Inspect question and preview proposed value (no firmware write)')
        elif t==8:
            obj=self.cached.get(t,[])
            if isinstance(obj,dict): add('IFR unavailable',obj.get('error','Unknown'))
            else:
                for f in obj:
                    add(f'#{f["line"]} {f["name"] or "(unnamed)"}',f'{f["formset"]} / form {f["form"]} | {f["raw_answer"]}' + (f' | QID {f["native_candidate"]["question_id"]}?' if 'native_candidate' in f else ''),f)
        elif t==7:
            obj=self.cached.get(t,[])
            if isinstance(obj,dict): add('UEFI unavailable',obj.get('error','Unknown'))
            elif not self.settings_raw:
                if self.settings_group is None:
                    for group, items in self.settings_catalogue.items():
                        if items: add(group, f'{len(items)} settings >', {'settings_group':group})
                else:
                    add('< Back to categories','Enter / Esc',{'settings_back':True})
                    for item in self.settings_catalogue.get(self.settings_group,[]):
                        add(item['label'],settings.stored_value(item),{'settings_item':item})
                if not rows: add('No curated settings',self.firmware_status+' | a: raw catalogue')
            else:
                for row in obj:
                    if not hii_category(row,self.hii_group): continue
                    q=row['question']; name=q['name'].strip() or '(unnamed)'
                    add(f'#{row["row"]} {name}', q['answer'] + (f'  [{row["duplicates"]} same name]' if row['duplicates']>1 else ''),row)
            if not rows: add('No questions',self.firmware_status+' | r to retry')
        else:
            for k,v in self.cached.get(t,{}).items(): add(k,json.dumps(v,ensure_ascii=True),v)
            add('H: HII read','Optional ACPI-only backend; no raw-memory fallback')
        def searchable(r):
            data=r[2] if isinstance(r[2],dict) else {}
            item=data.get('settings_item',{})
            variants=item.get('variants',[]) or ([data] if 'question' in data else [])
            return ' '.join([r[0],r[1]]+[str(v['question'].get('help','')) for v in variants]).casefold()
        self.rows=[r for r in rows if not self.query or self.query.casefold() in searchable(r)]
        self.index=max(0,min(self.index,len(self.rows)-1))

    def draw(self):
        self.s.erase(); h,w=self.s.getmaxyx()
        if h<12 or w<55:
            self.put(0,0,'SiliconHelm: resize to at least 55x12. q quits.'); self.s.refresh(); return
        self.put(0,1,f'SILICONHELM {siliconhelm.VERSION} | {os.uname().nodename} | Pending: {len(self.proposals)} | '+('administrator' if os.geteuid()==0 else 'read-only user'),self.attr('heading'))
        x=1
        for i,name in enumerate(self.tabs):
            title=f'{i+1}:{name} ' if w>=115 else f'{i+1}:{name.split()[0][:3]} '
            if x+len(title)>w-1: break
            self.put(2,x,title,curses.A_REVERSE|curses.A_BOLD if i==self.tab else curses.A_DIM); x+=len(title)+1
        self.put(3,1,f'{self.tabs[self.tab]}   |   filter: {self.query or "all"}'+(f' | {self.hii_group if self.settings_raw else self.settings_group or "Categories"} | PREVIEW ONLY' if self.tab==7 else '')+(' | SNAPSHOT' if self.offline else '')+(' | SIMULATED '+self.access_level.upper() if self.access_level else ''),self.attr('heading'))
        self.put(4,1,'-'*(w-2)); height=h-8
        if self.tab==7 and not self.settings_raw:
            self.draw_settings(h,w); self.s.refresh(); return
        if self.index<self.offset:self.offset=self.index
        if self.index>=self.offset+height:self.offset=self.index-height+1
        col=min(36,max(18,w//3))
        for i,(name,value,_) in enumerate(self.rows[self.offset:self.offset+height],self.offset):
            attr=curses.A_REVERSE if i==self.index else 0
            self.put(5+i-self.offset,1,name[:col-1].ljust(col),attr)
            self.put(5+i-self.offset,1+col,value,attr or (self.attr('ok') if 'history' in name or name.startswith('cpu') or name=='CPU utilisation' else 0))
        self.put(h-3,1,self.notice or (self.firmware_status if self.tab in (7,8) else 'Live monitoring | R reset history'),self.attr('heading'))
        self.put(h-2,1,'Enter open | Esc back | a raw/simple | p preview | v review | x clear | / filter | r refresh' if self.tab==7 else '1-9 tabs | / search | p preview | v review | x clear | f fans | b save | r refresh | q quit')
        self.s.refresh()

    def draw_settings(self,h,w):
        """Responsive columns; contextual panel only when there is room."""
        panel=w>=110
        right=w-37 if panel else w-1
        height=max(1,h-9)
        self.offset=max(0,min(self.offset,self.index))
        if self.index>=self.offset+height:self.offset=self.index-height+1
        name_width=min(40,max(20,(right-2)//2))
        value_width=max(8,right-name_width-16)
        self.put(5,1,'Setting',self.attr('heading'))
        self.put(5,1+name_width,'Stored / pending'[:value_width-1],self.attr('heading'))
        if right-name_width-value_width>=12:
            self.put(5,1+name_width+value_width,'Status',self.attr('heading'))
        for i,(name,value,data) in enumerate(self.rows[self.offset:self.offset+height],self.offset):
            item=data.get('settings_item') if isinstance(data,dict) else None
            pending=settings.pending_value(item,self.proposals) if item else ''
            status=settings.status(item) if item else ''
            if pending:value+=' > '+pending
            attr=curses.A_REVERSE if i==self.index else 0
            y=6+i-self.offset
            self.put(y,1,name[:name_width-1].ljust(name_width),attr)
            self.put(y,1+name_width,value[:value_width-1].ljust(value_width),attr)
            self.put(y,1+name_width+value_width,status[:max(0,right-name_width-value_width-2)],attr)
        if panel and self.rows:
            x=right+1
            for y in range(5,h-3):self.put(y,right,'|',curses.A_DIM)
            self.put(5,x,'CONTEXT / HELP',self.attr('heading'))
            name,value,data=self.rows[self.index]
            item=data.get('settings_item') if isinstance(data,dict) else None
            lines=[name,'']
            if item:
                lines+=['Stored: '+value,'Effective: '+settings.effective(name,self.hardware,{} if self.offline else self.monitor.packages)]
                pending=settings.pending_value(item,self.proposals)
                if pending:lines+=['Pending: '+pending]
                note=settings.hardware_note(name,self.hardware)
                if note:lines+=[note]
                preferred=settings.preferred_variant(item)
                variants=item['variants']
                lines+=['','Applicability: '+settings.status(item) if settings.status(item) else 'Applicability unverified']
                if preferred is not None:
                    _,annotation=evidence.answer_parts(preferred)
                    flags=preferred['question'].get('flags') or []
                    if 'CALLBACK' in flags:lines+=['Callback-dependent; inspect only.']
                    if 'RESET_REQUIRED' in flags:lines+=['Firmware marks reset required.']
                    if annotation:lines+=['Condition: '+annotation]
                    if 'inspection_options' in preferred:lines+=[f"{len(preferred['inspection_options'])} filtered options (inspect with i)"]
                    lines+=['',str(preferred['question'].get('help',''))]
                else:
                    lines+=['Multiple firmware variants; choose explicitly.']
                if item.get('hidden_count'):lines+=[f"{item['hidden_count']} suppressed variants omitted"]
            else:lines+=['Enter opens category or returns to the group list.']
            wrapped=[part for line in lines for part in (textwrap.wrap(clean(line),max(1,w-x-1)) or [''])]
            for y,line in enumerate(wrapped[:max(0,h-9)],6):self.put(y,x,line)
        self.put(h-3,1,self.notice or self.firmware_status,self.attr('heading'))
        self.put(h-2,1,'Enter select | i inspect | Esc back | a raw | u advanced | v review | x clear | r refresh')
        self.put(h-1,1,'PREVIEW ONLY | firmware applicability is not write authorization | q quit',self.attr('heading'))

    def prompt(self,label):
        h,w=self.s.getmaxyx(); self.s.timeout(-1)
        try:
            self.s.move(h-1,0); self.s.clrtoeol(); self.put(h-1,1,label)
            x=min(len(label)+2,w-3)
            try: curses.curs_set(1)
            except curses.error: pass
            curses.echo(); self.s.refresh()
            return self.s.getstr(h-1,x,max(1,w-x-2)).decode('utf-8',errors='replace').strip()
        finally:
            curses.noecho(); self.s.timeout(250)
            try: curses.curs_set(0)
            except curses.error: pass

    def detail(self,title,lines):
        self.s.timeout(-1); offset=0
        try:
            while True:
                self.s.erase(); h,w=self.s.getmaxyx(); self.put(0,1,title,self.attr('heading'))
                import textwrap
                wrapped=[p for line in lines for p in (textwrap.wrap(clean(line),max(1,w-3),replace_whitespace=False) or [''])]
                offset=max(0,min(offset,max(0,len(wrapped)-max(1,h-3))))
                for i,line in enumerate(wrapped[offset:offset+max(1,h-3)],1): self.put(i,1,line)
                self.put(h-1,1,'Up/Down | PgUp/PgDn | Esc/Enter/q back'); self.s.refresh(); k=self.s.getch()
                if k in (27,10,13,ord('q')):break
                if k==curses.KEY_DOWN:offset+=1
                if k==curses.KEY_UP:offset-=1
                if k==curses.KEY_NPAGE:offset+=max(1,h-3)
                if k==curses.KEY_PPAGE:offset-=max(1,h-3)
        finally: self.s.timeout(250)

    def choose(self,title,options,current=None,subtitle=''):
        if not options:return None
        idx=options.index(current) if current in options else 0; offset=0
        self.s.timeout(-1)
        try:
            while True:
                self.s.erase(); h,w=self.s.getmaxyx(); size=max(1,h-5)
                offset=max(0,min(offset,idx)); offset=max(offset,idx-size+1)
                self.put(0,1,title,self.attr('heading')); self.put(1,1,subtitle)
                for j,option in enumerate(options[offset:offset+size],offset):
                    label=f'{j+1:>3}. {option}'+(' [stored]' if option==current else '')
                    self.put(3+j-offset,1,label,curses.A_REVERSE if j==idx else 0)
                self.put(h-1,1,'Up/Down | PgUp/PgDn | Enter select | Esc/q cancel'); self.s.refresh(); k=self.s.getch()
                if k in (27,ord('q')):return None
                if k in (10,13,curses.KEY_ENTER):return options[idx]
                if k==curses.KEY_UP:idx=max(0,idx-1)
                if k==curses.KEY_DOWN:idx=min(len(options)-1,idx+1)
                if k==curses.KEY_NPAGE:idx=min(len(options)-1,idx+size)
                if k==curses.KEY_PPAGE:idx=max(0,idx-size)
                if k==curses.KEY_HOME:idx=0
                if k==curses.KEY_END:idx=len(options)-1
        finally:self.s.timeout(250)

    def review(self):
        self.s.timeout(-1); offset=0
        try:
            while True:
                self.s.erase(); h,w=self.s.getmaxyx(); size=max(1,h-5)
                self.put(0,1,f'PENDING PREVIEWS ({len(self.proposals)}) - cannot apply',self.attr('heading'))
                lines=[]
                for p in self.proposals.values():
                    lines.extend([p['name'],f'  Stored: {p["stored"]}',f'  Proposed: {p["proposed"]}', '  Applicability unverified; no write', ''])
                if not lines:lines=['No pending changes.']
                offset=max(0,min(offset,max(0,len(lines)-size)))
                for i,line in enumerate(lines[offset:offset+size],2):self.put(i,1,line)
                self.put(h-1,1,'x discard all | arrows scroll | Esc/Enter/q back');self.s.refresh();k=self.s.getch()
                if k in (27,10,13,curses.KEY_ENTER,ord('q')):return
                if k==ord('x'):
                    self.proposals.clear();self.notice='Proposals cleared';offset=0
                if k==curses.KEY_DOWN:offset+=1
                if k==curses.KEY_UP:offset-=1
        finally:self.s.timeout(250)

    def fan_preview(self):
        if getattr(self,'access_level',None): raise siliconhelm.SiliconHelmError('Access simulation is inspection only')
        if self.loading or not self.raw_questions:raise siliconhelm.SiliconHelmError('Load firmware questions first')
        rows=self.cached.get(7,[])
        curves=controls.curves(rows if isinstance(rows,list) else [])
        if not curves:raise siliconhelm.SiliconHelmError('No unambiguous four-point firmware curves found')
        fan=self.choose('FAN CURVES - stored firmware, not live RPM',list(curves),subtitle='Hidden/unconnected headers may appear; preview only')
        if fan is None:return
        original=curves[fan]; points=list(original)
        while True:
            options=[f'{i+1}: {t} C | '+('█'*round(d/5)).ljust(20,'░')+f' {d}%' for i,(t,d) in enumerate(points)]+['Stage preview']
            choice=self.choose(f'{fan} curve - PREVIEW ONLY',options,subtitle='Stored points; does not control hardware')
            if choice is None:return
            if choice==options[-1]:
                self.proposals['fan:'+fan]=controls.curve_preview(fan,original,points,firmware.fingerprint(self.raw_questions)); self.notice='Fan curve preview staged';return
            i=options.index(choice); t=self.choose('Temperature (C)',[str(x) for x in range(0,101)],str(points[i][0]));
            if t is None:continue
            d=self.choose('Duty (%)',[str(x) for x in range(0,101)],str(points[i][1]));
            if d is not None:points[i]=(int(t),int(d))

    def settings_action(self, data, preview=False, inspect=False):
        if not isinstance(data,dict): return
        if 'settings_group' in data:
            self.settings_group=data['settings_group']; self.index=self.offset=0; self.query=''; return
        if 'settings_back' in data:
            self.settings_group=None; self.index=self.offset=0; self.query=''; return
        item=data.get('settings_item')
        if item is None: return
        variants=item['variants']
        row=settings.preferred_variant(item)
        if row is None:
            labels=[settings.variant_label(r)+' | '+r.get('evidence_state','unknown') for r in variants]
            selected=self.choose('Choose catalogue variant (identity unverified)',labels,subtitle='Only uniquely supported candidates are preferred automatically')
            if selected is None:return
            row=variants[labels.index(selected)]
        q=row['question']
        flags=q.get('flags',[])
        inspect_only=(getattr(self,'access_level',None) is not None or
                      row.get('evidence_state') in evidence.BLOCKED or
                      not isinstance(flags,list) or 'CALLBACK' in flags or 'READ_ONLY' in flags or
                      (row.get('extended_backend') and 'filtered_options' not in row))
        if inspect or not preview or inspect_only:
            n=row.get('direct_native',{})
            opts=row.get('inspection_options',row.get('filtered_options',q['options']))
            heading='Options (filtered backend observation; not write authorization):' if 'inspection_options' in row or 'filtered_options' in row else 'Options (unfiltered catalogue):'
            stored,annotation=evidence.answer_parts(row)
            filtered='inspection_options' in row or 'filtered_options' in row
            count=f'{len(opts)} filtered options / {len(q["options"])} catalogue options' if filtered else f'{len(opts)} catalogue options'
            level=getattr(self,'access_level',None)
            provenance=['SIMULATION: assumed '+level+' access; inspection only'] if level else []
            diagnostics=['','Condition: '+annotation] if annotation else []
            assessment=config.classify(row,simulated=bool(level),offline=getattr(self,'offline',True))
            self.detail(item['label'],provenance+[f'#{row["row"]} {q["name"].strip()}', 'Stored: '+stored, 'Options: '+count,str(q.get('help','')),
                'Configuration path: '+assessment['classification'],
                'Configuration blocker: '+assessment['reason'],
                'Backend state: '+row.get('evidence_state','unknown'),
                'Native identity: '+str((n.get('guid'),n.get('question_id'))) if n else 'Native identity unverified',
                'Effective: '+settings.effective(item['label'],getattr(self,'hardware',{}),{} if getattr(self,'offline',True) else self.monitor.packages),
                'Flags: '+', '.join(str(flag) for flag in flags) if isinstance(flags,list) else 'Flags: unknown',
                *diagnostics,'',heading,*opts,'',
                'Inspection only; no change can be staged.' if inspect_only else 'All firmware proposals are preview-only.'])
            return
        self.preview_question(row)

    def preview_question(self,d):
        if getattr(self,'access_level',None): raise siliconhelm.SiliconHelmError('Access simulation is inspection only')
        if self.loading: raise siliconhelm.SiliconHelmError('Wait for read-only refresh to finish')
        if not isinstance(d,dict) or 'question' not in d: raise siliconhelm.SiliconHelmError('Select a firmware question')
        q=d['question']
        if d.get('evidence_state') in evidence.BLOCKED:
            raise siliconhelm.SiliconHelmError('Backend reports this setting as '+d['evidence_state'])
        flags=q.get('flags',[])
        if not isinstance(flags,list) or any(not isinstance(flag,str) for flag in flags):
            raise siliconhelm.SiliconHelmError('Unrecognised firmware flags; inspect only')
        if 'CALLBACK' in flags or 'READ_ONLY' in flags:
            raise siliconhelm.SiliconHelmError('Firmware callback or read-only question; inspect only')
        bounds=evidence.numeric_bounds(d)
        if bounds is not None:
            self.detail('NUMERIC PREVIEW ONLY - '+q['name'],['Stored: '+q['answer'],f"Range {bounds['min']}..{bounds['max']} / step {bounds['step']}",'Enter a decimal value; blank cancels.'])
            wanted=self.prompt('Proposed value: ')
            if wanted and wanted!=q['answer']:
                plan=firmware.numeric_proposal(d,wanted,firmware.fingerprint(self.raw_questions))
                self.proposals[d['row']]=plan; self.notice='Numeric proposal staged; no firmware write'
            return
        opts=d.get('filtered_options',q['options'])
        if d.get('extended_backend') and 'filtered_options' not in d:
            raise siliconhelm.SiliconHelmError('No corroborated filtered options; inspect this variant instead')
        if len(opts)<2 or len(set(opts))!=len(opts): raise siliconhelm.SiliconHelmError('No unambiguous alternative enum option; press i for details')
        label=next((name for group in settings.GROUPS.values() for name,pattern in group if re.fullmatch(pattern,' '.join(q['name'].split()).casefold())),q['name'])
        labels=[f'{i+1}: '+o+(' | '+settings.option_note(label,o,self.hardware) if settings.option_note(label,o,self.hardware) else '') for i,o in enumerate(opts)]
        current=labels[opts.index(q['answer'])] if q['answer'] in opts else None
        choice=self.choose('PREVIEW ONLY - '+q['name'],labels,current,'Stored: '+q['answer']+' | applicability unverified')
        if choice is not None:
            wanted=opts[labels.index(choice)]
            if wanted!=q['answer']:
                plan=firmware.proposal(d,wanted,firmware.fingerprint(self.raw_questions))
                self.proposals[d['row']]=plan; self.notice='Proposal staged in memory; no firmware write'

    def enter(self):
        if not self.rows:return
        title,value,d=self.rows[self.index]
        if self.tab==7 and not self.settings_raw:
            self.settings_action(d,preview=True); return
        if (self.offline or getattr(self,'access_level',None)) and self.tab in (2,4,5):
            self.detail(title,['Snapshot or access simulation: controls disabled',value]); return
        if self.tab==2 and isinstance(d,dict) and 'policy' in d:
            allowed=(d.get('scaling_available_governors') or '').split(); current=d.get('scaling_governor')
            if not allowed or not current:raise siliconhelm.SiliconHelmError('Governor interface unavailable')
            self.detail(title,[f'Current: {current}','Choose a governor:']+[f'{i+1}. {v}' for i,v in enumerate(allowed)])
            choice=self.prompt('Option number: ')
            if not choice.isdigit() or not 1<=int(choice)<=len(allowed):return
            wanted=allowed[int(choice)-1]
            if self.prompt(f'{current} -> {wanted}. Type APPLY: ')!='APPLY':return
            self.notice='Governor: '+cpu_governor(d['policy'],wanted,current)
        elif self.tab==4 and isinstance(d,dict):
            self.detail(title,json_lines(d)); allowed=d.get('BiosSettingPossibleValues')
            if d.get('BiosSettingReadOnly') not in (False,'false') or not isinstance(allowed,list) or not all(isinstance(x,str) for x in allowed):return
            self.detail('Choose firmware value',[f'{i+1}. {v}' for i,v in enumerate(allowed)])
            choice=self.prompt('Option number: ')
            if not choice.isdigit() or not 1<=int(choice)<=len(allowed):return
            name=d.get('BiosSettingId') or d.get('Name'); wanted=allowed[int(choice)-1]
            plan=siliconhelm.select_setting(siliconhelm.fw_settings(),name,wanted)
            self.detail('PREVIEW - no change yet',json_lines(plan)+['Firmware changes can prevent boot.','Only proceed with physical or tested out-of-band recovery.'])
            if self.prompt('Type RECOVERY if available: ')!='RECOVERY':return
            if self.prompt('Type APPLY to write: ')!='APPLY':return
            result=siliconhelm.bios_change(argparse.Namespace(name=name,value=wanted,apply=True,expect=plan['current'],recovery_access=True))
            self.detail('Firmware result',json_lines(result)); self.load()
        elif self.tab==5 and isinstance(d,dict):
            self.detail(title,d['raw'].splitlines())
            opts=d['options']; selected=[o for o in opts if o['selected']]
            if len(selected)!=1 or len({o['code'] for o in opts})!=len(opts) or len(opts)<2:return
            self.detail('AMI proposal only - firmware is not writable here',[f'{i+1}. {o["label"]} [{o["code"]}]'+(' (current)' if o['selected'] else '') for i,o in enumerate(opts)])
            choice=self.prompt('Preview option number (blank cancels): ')
            if not choice.isdigit() or not 1<=int(choice)<=len(opts):return
            wanted=opts[int(choice)-1]
            self.detail('AMI change proposal - NOT applied',[f'Question: {title}',f'Current: {selected[0]["label"]} [{selected[0]["code"]}]',f'Proposed: {wanted["label"]} [{wanted["code"]}]','No import script generated; board and vendor write path must be validated first.'])
        elif self.tab==7 and isinstance(d,dict) and 'question' in d:
            q=d['question']
            lines=[f'Stored answer: {q["answer"]}',f'Same-name questions: {d["duplicates"]}', 'Options (not proof of applicability):',*q['options'], '', 'Firmware help:',str(q.get('help','')), '', 'Read only. Row number is not a firmware identifier.']
            matches=d.get('form_matches',[])
            if 'form_matches' in d:
                lines.extend(['',f'IFR candidates: {len(matches)} ({d["match_quality"]}); not verified identities'])
                lines.append(f'Option-subset candidates: {len(d.get("option_candidates",[]))} (heuristic only)')
                for f in matches: lines.extend(['',*ifr.detail(f)])
            self.detail(title,lines)
        elif self.tab==8 and isinstance(d,dict) and 'line' in d:
            self.detail(title,ifr.detail(d))
        else:self.detail(title,json_lines(d) if d is not None else [value])

    def loop(self):
        self.sample_cpu()
        self.start_firmware()
        while True:
            try:
                if time.monotonic()-self.last>=1:
                    self.sample_cpu();self.last=time.monotonic()
                self.poll_firmware(); self.build_rows();self.draw(); k=self.s.getch()
                if k==27 and self.tab==7 and not self.settings_raw and self.settings_group is not None:
                    self.settings_group=None; self.index=self.offset=0; self.query=''; continue
                if k in (ord('q'),27):return
                if k in (curses.KEY_LEFT,curses.KEY_RIGHT) or ord('1')<=k<=ord('9'):
                    self.tab=((self.tab+(1 if k==curses.KEY_RIGHT else -1))%len(self.tabs) if k in (curses.KEY_LEFT,curses.KEY_RIGHT) else k-ord('1'))
                    self.index=self.offset=0; self.query=''; self.notice=''
                    if self.tab not in self.cached:
                        if self.tab in (7,8):
                            if not self.loading: self.start_firmware()
                        else: self.message('Reading backend...'); self.load(); self.notice=''
                elif k==ord('a') and self.tab==7:
                    self.settings_raw=not self.settings_raw; self.index=self.offset=0; self.query=''
                elif k==ord('u') and self.tab==7 and not self.settings_raw:
                    self.settings_advanced=not self.settings_advanced
                    obj=self.cached.get(7,[])
                    self.settings_catalogue=settings.visible_catalogue(obj if isinstance(obj,list) else [],self.settings_advanced,self.hardware)
                    self.index=self.offset=0; self.notice='Advanced settings' if self.settings_advanced else 'Simplified settings'
                elif k==ord('i') and self.tab==7 and not self.settings_raw:
                    self.settings_action(self.rows[self.index][2] if self.rows else None,inspect=True)
                elif k==ord('c') and self.tab==7 and self.settings_raw:
                    groups=('All','Memory','CPU / power','Fans','Boot','Storage'); self.hii_group=groups[(groups.index(self.hii_group)+1)%len(groups)]; self.index=self.offset=0
                elif k==curses.KEY_UP:self.index-=1
                elif k==curses.KEY_DOWN:self.index+=1
                elif k==curses.KEY_NPAGE:self.index+=max(1,self.s.getmaxyx()[0]-8)
                elif k==curses.KEY_PPAGE:self.index-=max(1,self.s.getmaxyx()[0]-8)
                elif k==ord('/'):self.query=self.prompt('Filter: ');self.index=self.offset=0
                elif k==ord('r'):
                    if self.tab in (7,8): self.start_firmware(); self.notice='Firmware refresh requested; pending previews cleared on completion'
                    else: self.message('Refreshing...');self.load();self.notice='Refreshed'
                elif k==ord('R'): self.monitor.reset(); self.notice='History and temperature peaks reset'
                elif k==ord('p') and self.tab==7:
                    d=self.rows[self.index][2] if self.rows else None
                    if self.settings_raw:self.preview_question(d)
                    else:self.settings_action(d,preview=True)
                elif k==ord('v'):
                    self.review()
                elif k==ord('x'): self.proposals.clear(); self.notice='Proposals cleared'
                elif k==ord('f') and self.tab in (3,7):self.fan_preview()
                elif k==ord('b') and self.tab in (7,8):
                    if self.access_level: raise siliconhelm.SiliconHelmError('Simulation catalogue export disabled; use explicit diagnostic command')
                    if self.loading or not self.raw_questions: raise siliconhelm.SiliconHelmError('No completed question snapshot to save')
                    if os.geteuid()!=0: raise siliconhelm.SiliconHelmError('Private system snapshot export requires root')
                    if self.prompt('Save private catalogue, not restorable backup? Type SAVE: ')=='SAVE':
                        dest=firmware.save_bundle(self.raw_questions,self.raw_forms,list(self.proposals.values())); self.notice='Saved '+str(dest)

                elif k in (10,13,curses.KEY_ENTER):self.enter()
                elif k in (ord('e'),ord('E')) and self.tab==5:
                    if self.offline or self.access_level: raise siliconhelm.SiliconHelmError('AMI execution disabled in snapshot or simulation mode')
                    if not self.ami:raise siliconhelm.SiliconHelmError('Start with --ami-bin /trusted/path/SCELNX_64')
                    self.detail('AMI vendor export',['This executes proprietary firmware code as root.','Only proceed with a trusted compatible binary and local recovery.','No import, hidden-option flags, or driver installation.'])
                    if self.prompt('Type EXPORT to continue: ')=='EXPORT':
                        self.message('Executing vendor export (up to 120 seconds)...');self.cached[5]=parse_ami(ami_export(self.ami));self.notice=f'{len(self.cached[5])} questions exported; not proof of write support'
                elif k in (ord('h'),ord('H')) and self.tab==6:
                    if self.offline: raise siliconhelm.SiliconHelmError('Live HII disabled in snapshot mode')
                    self.message('Reading ACPI HII...');self.detail('ACPI HII',siliconhelm.hii_read().splitlines())
            except (siliconhelm.SiliconHelmError,OSError,ValueError,UnicodeError) as exc:self.notice=str(exc)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--ami-bin',help='Explicit path to trusted administrator-installed native AMI executable');p.add_argument('--version',action='version',version=siliconhelm.VERSION)
    p.add_argument('--questions',help='Offline question JSON snapshot (controls disabled)'); p.add_argument('--forms',help='Saved IFR text export (controls disabled)')
    p.add_argument('--hiidb',help='Offline binary HII snapshot for native metadata'); p.add_argument('--simulate-access-level',choices=('administrator','user'),help='Read-only AMI visibility simulation; no authentication or preview staging'); a=p.parse_args(argv)
    if a.simulate_access_level and (a.questions or a.forms or a.hiidb or a.ami_bin): p.error('Access simulation requires live HII discovery without AMI export or offline inputs')
    try:curses.wrapper(lambda s:UI(s,a.ami_bin,a.questions,a.forms,a.hiidb,a.simulate_access_level).loop())
    except KeyboardInterrupt:return 130
    except curses.error as exc:print(f'SiliconHelm: {exc}. Run in an interactive terminal (ssh -t).');return 1
    return 0

if __name__=='__main__':raise SystemExit(main())
