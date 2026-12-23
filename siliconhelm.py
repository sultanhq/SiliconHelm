#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""SiliconHelm CLI: independent Linux motherboard inspection and guarded firmware control."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

VERSION = '0.4.26'
SYS = Path('/sys')
PROC = Path('/proc')

class SiliconHelmError(Exception):
    pass

def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None

def run(*args, timeout=45):
    binary = shutil.which(args[0])
    if not binary:
        raise SiliconHelmError(f'{args[0]} is not installed')
    try:
        return subprocess.run([binary, *args[1:]], text=True, capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=timeout, env={**os.environ, 'LC_ALL':'C'})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SiliconHelmError(str(exc)) from exc

def checked(*args, timeout=45):
    result = run(*args, timeout=timeout)
    if result.returncode:
        raise SiliconHelmError((result.stderr or result.stdout).strip() or f'{args[0]} exited {result.returncode}')
    return result.stdout

def identity():
    base = SYS/'class/dmi/id'
    return {key: read(base/key) for key in ('board_vendor','board_name','board_version','bios_vendor','bios_version','bios_date')}

def meminfo():
    data = {}
    for line in (read(PROC/'meminfo') or '').splitlines():
        match = re.fullmatch(r'(\w+):\s+(\d+) kB', line)
        if match: data[match[1]] = int(match[2]) * 1024
    return {k: data.get(k) for k in ('MemTotal','MemAvailable','SwapTotal','SwapFree')}

def cpu_ticks():
    fields = (read(PROC/'stat') or '').splitlines()
    if not fields or not fields[0].startswith('cpu '):
        raise SiliconHelmError('CPU counters unavailable')
    values = list(map(int, fields[0].split()[1:9]))
    if len(values) != 8: raise SiliconHelmError('Incomplete CPU counters')
    return sum(values), values[3]+values[4], values[4]

def cpu_usage(a,b):
    total = b[0]-a[0]
    idle = b[1]-a[1]
    wait = b[2]-a[2]
    if total <= 0 or not 0 <= wait <= idle <= total: return None
    return {'busy_percent':round(100*(total-idle)/total,2),'iowait_percent':round(100*wait/total,2)}

def sensors():
    result = []
    for hw in sorted((SYS/'class/hwmon').glob('hwmon*')):
        chip = read(hw/'name') or hw.name
        for path in sorted(hw.glob('*_input')):
            m = re.fullmatch(r'(temp|fan|in|power)(\d+)_input',path.name)
            if not m: continue
            raw = read(path)
            if raw is None: continue
            try: value = int(raw)
            except ValueError: continue
            kind = m[1]
            divisor,unit = {'temp':(1000,'C'),'fan':(1,'RPM'),'in':(1000,'V'),'power':(1000000,'W')}[kind]
            # Labels are descriptive, not unique. Resolve the sysfs channel to
            # distinguish devices even when their chip and label are identical.
            try: sensor_id=str(path.resolve())
            except (OSError, RuntimeError): continue
            result.append({'chip':chip,'label':read(hw/f'{kind}{m[2]}_label') or f'{kind}{m[2]}','value':value/divisor,'unit':unit,'sensor_id':sensor_id,'hwmon':hw.name,'channel':f'{kind}{m[2]}'})
    return result

def policy_cpus(path):
    # Linux exposes whitespace-separated logical CPU IDs, not a policy ID
    # per CPU. related_cpus also includes offline members.
    for name in ('related_cpus','affected_cpus'):
        raw=read(path/name)
        if raw and re.fullmatch(r'[0-9]+(?:\s+[0-9]+)*',raw):
            return sorted(set(map(int,raw.split())))
    return []


def policies():
    return [{'policy':p.name,'cpus':policy_cpus(p), **{k:read(p/k) for k in ('scaling_driver','scaling_governor','scaling_available_governors','scaling_cur_freq','scaling_min_freq','scaling_max_freq')}} for p in sorted((SYS/'devices/system/cpu/cpufreq').glob('policy*'))]

def status(interval):
    a=cpu_ticks(); time.sleep(interval); b=cpu_ticks()
    model = next((s.split(':',1)[1].strip() for s in (read(PROC/'cpuinfo') or '').splitlines() if s.startswith('model name') and ':' in s),None)
    return {'board':identity(),'cpu_model':model,'logical_cpus':os.cpu_count(),'cpu':cpu_usage(a,b),'memory_bytes':meminfo(),'pressure':{k:read(PROC/'pressure'/k) for k in ('cpu','memory','io')},'sensors':sensors(),'cpu_policies':policies()}

def parse_dimms(text, *, include_incomplete=False, include_serial=False):
    result=[]; record=None
    fields={'Size','Locator','Type','Speed','Configured Memory Speed','Manufacturer','Part Number','Rank','Configured Voltage'}
    if include_serial: fields.add('Serial Number')
    for line in text.splitlines():
        if line.strip() == 'Memory Device':
            if record: result.append(record)
            record={}
        elif line.startswith('Handle '):
            if record: result.append(record)
            record=None
        elif record is not None and ':' in line:
            key,value=line.strip().split(':',1)
            if key in fields: record[key]=value.strip()
    if record: result.append(record)
    return [d for d in result if d.get('Size') != 'No Module Installed' and (include_incomplete or d.get('Size'))]

def parse_spd(text):
    fields=('Maximum module speed','Size','Ranks','Module Nominal Voltage','Module Manufacturer','DRAM Manufacturer','Part Number','AA-RCD-RP-RAS (cycles)')
    result=[]; item=None
    for line in text.splitlines():
        if line.startswith('Decoding EEPROM:'):
            item={'eeprom':line.split(':',1)[1].strip()}; result.append(item)
        elif item is not None:
            for field in fields:
                if line.startswith(field+' '): item[field]=line[len(field):].strip(); break
    return result

def memory():
    result={'memory_bytes':meminfo(),'dimms':[],'spd':[],'warnings':[]}
    for key,command,parser in [('dimms',('dmidecode','-t','memory'),parse_dimms),('spd',('decode-dimms',),parse_spd)]:
        try:
            result[key]=parser(checked(*command))
            if not result[key]: result['warnings'].append(f'{key}: no decoded modules; check permissions and ee1004 availability')
        except SiliconHelmError as exc: result['warnings'].append(f'{key}: {exc}')
    result['note']='SPD maximum is the standard JEDEC speed, not necessarily XMP. DMI speed is firmware-reported. No timing or voltage changes made.'
    return result

def fw_settings():
    raw=checked('fwupdmgr','get-bios-setting','--json')
    try: settings=json.loads(raw)['BiosSettings']
    except (ValueError,KeyError,TypeError) as exc: raise SiliconHelmError('Unexpected fwupd BIOS settings response') from exc
    if not isinstance(settings,list) or not settings or any(not isinstance(x,dict) for x in settings):
        raise SiliconHelmError('No valid BIOS settings exposed by fwupd')
    return settings

def probe():
    efi=SYS/'firmware/efi'; acpi=SYS/'firmware/acpi/tables'; vars=efi/'efivars'
    tables=[name for name in ('QHII','HIID') if (acpi/name).is_file()]
    try: names=sorted(p.name for p in vars.iterdir() if re.match(r'^(HiiDB|Setup|SaSetup|CpuSetup|PchSetup|MeSetup|AMITSESetup)-',p.name,re.I))
    except OSError: names=[]
    result={'board':identity(),'uefi_boot':efi.is_dir(),'firmware_attributes':(SYS/'class/firmware-attributes').is_dir(),'hii_acpi_tables':tables,'candidate_efi_variable_names':names,'tools':{k:shutil.which(k) is not None for k in ('fwupdmgr','dmidecode','decode-dimms','uefisettings')},'fwupd_settings_count':None}
    try: result['fwupd_settings_count']=len(fw_settings())
    except SiliconHelmError as exc: result['fwupd_error']=str(exc)
    result['note']='Variable names alone do not prove the settings can be decoded or written. No raw EFI contents read.'
    return result

def select_setting(settings,name,value):
    matches=[s for s in settings if name in (s.get('Name'),s.get('BiosSettingId'))]
    if len(matches)!=1: raise SiliconHelmError('Setting must identify exactly one firmware attribute')
    s=matches[0]; current=s.get('BiosSettingCurrentValue'); allowed=s.get('BiosSettingPossibleValues')
    if s.get('BiosSettingReadOnly') not in (False,'false'): raise SiliconHelmError('Setting is read-only or writability is unknown')
    if not isinstance(allowed,list) or not all(isinstance(x,str) for x in allowed) or value not in allowed: raise SiliconHelmError('Only explicitly advertised enumeration values are supported')
    ident=s.get('BiosSettingId') or s.get('Name')
    if not isinstance(ident,str) or not ident or ident.startswith('-') or value.startswith('-') or not isinstance(current,str): raise SiliconHelmError('Invalid or incomplete attribute metadata')
    return {'setting':ident,'current':current,'requested':value,'allowed':allowed}

def bios_change(args):
    plan=select_setting(fw_settings(),args.name,args.value)
    if args.apply is False: return {'mode':'preview',**plan,'board':identity(),'note':'No changes made'}
    if not args.recovery_access or args.expect is None: raise SiliconHelmError('Apply requires --recovery-access and --expect CURRENT_VALUE')
    if os.geteuid()!=0: raise SiliconHelmError('Apply must run as root')
    if plan['current']!=args.expect: raise SiliconHelmError('Current value differs from --expect; refresh the plan')
    if plan['current']==plan['requested']: return {'mode':'no change',**plan}
    result=run('fwupdmgr','set-bios-setting',plan['setting'],plan['requested'],'--no-reboot-check')
    if result.returncode not in (0,2): raise SiliconHelmError('Firmware change failed or is uncertain; re-read settings before retry: '+(result.stderr or result.stdout).strip())
    try: observed=select_setting(fw_settings(),plan['setting'],plan['requested'])['current']
    except SiliconHelmError as exc: return {'mode':'unverified',**plan,'error':str(exc),'note':'Do not retry blindly; no reboot initiated'}
    return {'mode':'readback matches' if observed==plan['requested'] else 'unverified',**plan,'observed':observed,'note':'A firmware reboot may still be required; no reboot initiated'}

def hii_read():
    if not any((SYS/'firmware/acpi/tables'/n).is_file() for n in ('QHII','HIID')):
        raise SiliconHelmError('No ACPI HII table exposed. Not falling back to /dev/mem or raw firmware access.')
    # Force ACPI-only source; unsupported versions fail rather than use a fallback.
    return checked('uefisettings','hii','list-questions','--hii-source','acpi',timeout=90)

def show(data):
    print(json.dumps(data,indent=2,ensure_ascii=False))

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version',action='version',version=VERSION)
    subs=parser.add_subparsers(dest='command',required=True)
    p=subs.add_parser('status',help='CPU, RAM, pressure and sensors'); p.add_argument('--interval',type=float,default=1)
    p=subs.add_parser('watch',help='Live JSON monitoring (no writes)'); p.add_argument('--interval',type=float,default=2)
    subs.add_parser('memory',help='Read DMI and SPD memory configuration')
    b=subs.add_parser('bios',help='Firmware discovery and guarded controls').add_subparsers(dest='action',required=True)
    a=b.add_parser('assess',help='Read-only configuration assessment; no apply capability'); a.add_argument('--name',help='Case-insensitive name substring');
    a=b.add_parser('preflight',help='Read-only assessment of one proposed value; cannot apply')
    a.add_argument('--form-set-guid',required=True); a.add_argument('--question-id',required=True,type=int)
    a.add_argument('--expect',required=True); a.add_argument('--value',required=True)
    a=b.add_parser('runtime',help='Read-only Linux runtime capability and optional filtered HII evidence'); a.add_argument('--name',help='Case-insensitive setting name substring; invokes trusted HII read backend')
    a=b.add_parser('snapshot',help='Private semantic snapshots and read-only drift').add_subparsers(dest='snapshot_action',required=True)
    p=a.add_parser('coverage', help='Explain read-only discovery coverage without saving a snapshot'); p.add_argument('--name',required=True,action='append',help='Setting name substring; repeat for scope')
    p=a.add_parser('hidden', help='Inspect hidden settings and symbolic dependencies without changing baselines'); p.add_argument('--name',required=True,action='append',help='Setting name substring; repeat for scope'); p.add_argument('--values',action='store_true',help='Repeat discovery and show corroborated backend-reported values (private output)')
    p=a.add_parser('dependencies', help='Inspect scoped questions and their dependency evidence'); p.add_argument('--name',required=True,action='append'); p.add_argument('--values',action='store_true',help='Repeat discovery and evaluate supported expressions using corroborated reports'); p.add_argument('--simulate-access-level',choices=('administrator','user'),help='Explicitly hypothetical backend visibility; never firmware authentication')
    p=a.add_parser('access-paths', help='Investigate scoped Linux EFI storage routes and access dependencies')
    p.add_argument('--name',required=True,action='append')
    p=a.add_parser('fields', help='Read-only scoped EFI field corroboration with vendor-layout hypotheses')
    p.add_argument('--name',required=True,action='append')
    p.add_argument('--compare-administrator',action='store_true',help='Compare a hypothetical administrator backend reference, not authentication')
    p=a.add_parser('write-readiness', help='Read-only provider capabilities and ordinary trial candidates')
    p.add_argument('--name',action='append',help='Name substring; defaults to logo and NumLock')
    p=a.add_parser('write-preview', help='Preview one ordinary external trial; no record or write')
    p.add_argument('--name',required=True,action='append')
    p.add_argument('--form-set-guid',required=True); p.add_argument('--question-id',required=True,type=int)
    p.add_argument('--expect',required=True); p.add_argument('--value',required=True)
    p=a.add_parser('trial-begin', help='Record original evidence for an operator-managed external test; no apply')
    p.add_argument('label'); p.add_argument('--name',required=True,action='append')
    p.add_argument('--form-set-guid',required=True); p.add_argument('--question-id',required=True,type=int)
    p.add_argument('--expect',required=True); p.add_argument('--value',required=True)
    p.add_argument('--recovery-access',action='store_true'); p.add_argument('--confirm-external-test',action='store_true')
    p.add_argument('--require-field-evidence',action='store_true',help='Require the same nonvolatile candidate field and alternate encodings throughout the external trial')
    p=a.add_parser('numlock-prepare', help='Record experimental MSI NumLock baseline, no write')
    p.add_argument('--confirm-recovery',action='store_true'); p.add_argument('--confirm-backend',action='store_true')
    p=a.add_parser('numlock-calibrate', help='Corroborate a manual physical BIOS change after reboot')
    p.add_argument('--confirm-bios-change',action='store_true')
    p=a.add_parser('numlock-write', help='Explicitly perform the next experimental NumLock write')
    p.add_argument('--confirm-write',action='store_true'); p.add_argument('--expect',required=True,choices=('On','Off')); p.add_argument('--value',required=True,choices=('On','Off'))
    a.add_parser('numlock-observe', help='Verify the last experimental write after a distinct boot')
    a.add_parser('numlock-diagnose', help='Compare live observations to the trial without changing it')
    p=a.add_parser('numlock-recover', help='Reconcile a legacy first restoration observation without writing firmware')
    p.add_argument('--confirm-legacy-observation', action='store_true', required=True)
    a.add_parser('numlock-check', help='Check current NumLock profile and baselines without preparing a trial')
    a.add_parser('numlock-status', help='Read experimental NumLock journal without writing firmware')
    for trial_action in ('trial-observe','trial-status','trial-quarantine'):
        p=a.add_parser(trial_action); p.add_argument('label')
    p=a.add_parser('capture'); p.add_argument('label'); p.add_argument('--name',required=True,action='append',help='Setting name substring; repeat for scope')
    p=a.add_parser('diff'); p.add_argument('before'); p.add_argument('after')
    p=a.add_parser('baseline'); p.add_argument('label'); p.add_argument('--confirm-healthy',action='store_true')
    a.add_parser('status'); a.add_parser('drift')
    p=a.add_parser('boot-check', help='Run read-only boot comparison'); p.add_argument('--journal',action='store_true')
    a.add_parser('boot-status', help='Read private last boot report')
    p=a.add_parser('runtime-baseline', help='Confirm private live runtime baseline'); p.add_argument('--confirm-healthy',action='store_true'); p.add_argument('--replace',action='store_true')
    a.add_parser('runtime-drift', help='Read-only fresh runtime comparison')
    a.add_parser('runtime-observe', help='Read current configured runtime limits')
    p=a.add_parser('health-configure', help='Opt in to explicit Linux health policy')
    p.add_argument('--service',required=True,action='append')
    p.add_argument('--max-cpu-temp-c',required=True,type=int)
    p.add_argument('--min-root-free-percent',required=True,type=int)
    p.add_argument('--min-memory-available-percent',required=True,type=int)
    p.add_argument('--min-uptime-seconds',type=int,default=120)
    p.add_argument('--replace',action='store_true')
    a.add_parser('health-check', help='Run selected Linux health observations now')
    a.add_parser('health-policy', help='Read explicit health policy')
    b.add_parser('probe'); b.add_parser('list'); b.add_parser('hii-read',help='Optional ACPI-only HII inspection; output may contain private settings')
    p=b.add_parser('set',help='Preview an advertised enum setting; explicit apply required'); p.add_argument('name'); p.add_argument('value'); p.add_argument('--apply',action='store_true'); p.add_argument('--expect'); p.add_argument('--recovery-access',action='store_true',help='Confirm physical or working out-of-band recovery is available')
    args=parser.parse_args(argv)
    try:
        if args.command in ('status','watch'):
            if not 0.2 <= args.interval <= 60: raise SiliconHelmError('Interval must be between 0.2 and 60 seconds')
            while True:
                show(status(args.interval))
                if args.command=='status': break
        elif args.command=='memory': show(memory())
        elif args.action=='assess':
            import siliconhelm_config
            show(siliconhelm_config.collect_assessment(args.name))
        elif args.action=='preflight':
            import siliconhelm_config
            show(siliconhelm_config.collect_preflight(args.form_set_guid,args.question_id,args.expect,args.value))
        elif args.action=='runtime':
            import siliconhelm_runtime
            result=siliconhelm_runtime.collect(args.name); show(result)
            if result['hii']['state']=='unavailable': return 2
        elif args.action=='snapshot':
            import siliconhelm_snapshot
            result = siliconhelm_snapshot.command(args)
            if args.snapshot_action == 'boot-check' and args.journal:
                print(('<4>' if result['severity'] == 'warning' else '<5>') + json.dumps(result))
            else:
                show(result)
            if result.get('health_pending') or result.get('diagnostic_error'):
                return 2
            if (args.snapshot_action in ('numlock-calibrate','numlock-write','numlock-observe')
                    and result.get('state') in ('quarantined','write interrupted')):
                return 2
        elif args.action=='probe': show(probe())
        elif args.action=='list': show(fw_settings())
        elif args.action=='hii-read': print(hii_read())
        elif args.action=='set':
            result=bios_change(args); show(result)
            if result['mode']=='unverified': return 2
        return 0
    except (SiliconHelmError,OSError,ValueError) as exc:
        print(f'siliconhelm: {exc}',file=sys.stderr); return 1
    except KeyboardInterrupt: return 130

if __name__=='__main__':
    if len(sys.argv)==1 or sys.argv[1]=='tui':
        import siliconhelm_tui
        raise SystemExit(siliconhelm_tui.main(sys.argv[2:] if len(sys.argv)>1 else []))
    raise SystemExit(main())
