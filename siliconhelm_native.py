# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only native IFR metadata from an extracted HII package list.
UEFI 2.10 chapter 33. No device reads or writes. Only literal conditions are evaluated.
The raw VarStoreInfo field is not automatically a byte offset (e.g. bitfields).
"""
import argparse
import json
import re
import struct
import uuid
from pathlib import Path
from collections import defaultdict
import siliconhelm

TYPES={5:'OneOf',6:'CheckBox',7:'Numeric'}
CONDITIONS={0x0a:'SuppressIf',0x19:'GrayOutIf',0x1e:'DisableIf'}
MAX=32*1024*1024

def guid(b): return str(uuid.UUID(bytes_le=b)).upper()
def u16(b,i): return struct.unpack_from('<H',b,i)[0]

def parse(data):
    if not data or len(data)>MAX: raise siliconhelm.SiliconHelmError('Invalid HII database size')
    records=[]; pos=0
    while pos<len(data):
        if data[pos:pos+20]==bytes(20) and not any(data[pos:]): break
        if len(data)-pos<20: raise siliconhelm.SiliconHelmError('Truncated package list')
        package=guid(data[pos:pos+16]); length=struct.unpack_from('<I',data,pos+16)[0]
        end=pos+length
        if length<24 or end>len(data): raise siliconhelm.SiliconHelmError('Invalid package list length; unsupported HII layout')
        p=pos+20
        while p<end:
            if end-p<4: raise siliconhelm.SiliconHelmError('Truncated package')
            n=int.from_bytes(data[p:p+3],'little'); kind=data[p+3]
            if n<4 or p+n>end: raise siliconhelm.SiliconHelmError('Invalid HII package length')
            if kind==2: records.extend(forms(data[p+4:p+n],package,p+4))
            p+=n
        pos=end
    if not records: raise siliconhelm.SiliconHelmError('No supported native question headers')
    counts=defaultdict(int)
    for r in records: counts[(r['package'],r['guid'],r['question_id'])]+=1
    for r in records:
        r['identity_unique']=bool(r['question_id']) and counts[(r['package'],r['guid'],r['question_id'])]==1
    return records


def literal_condition(data, offset):
    # UEFI IFR single-opcode expressions have no scope. Only TRUE/FALSE
    # followed by a known statement boundary is supported; everything else
    # (including compound expressions and question references) is unknown.
    if offset+4>len(data) or data[offset+1]!=2 or data[offset] not in (0x46,0x47): return None
    if data[offset+2] not in (1,2,3,5,6,7,0x0a,0x19,0x1e,0x29): return None
    return data[offset]==0x46


def condition_status(conditions):
    if any(c['kind']=='SuppressIf' and c['result'] is True for c in conditions): return 'literal suppression candidate'
    if any(c['kind'] in ('GrayOutIf','DisableIf') and c['result'] is True for c in conditions): return 'literal disabled candidate'
    if any(c['result'] is None for c in conditions): return 'unknown conditions'
    return 'no active supported literal condition'


def unsigned_bounds(b):
    # EFI_IFR_NUMERIC header: 13-byte question header including opcode,
    # numeric Flags at offset 13; MINMAXSTEP_DATA uses the selected width.
    # Only standard unsigned decimal flags; reject vendor/reserved encodings.
    if len(b)<14 or b[13]&0xfc!=0x10:
        return None
    size=1<<(b[13]&3)
    if len(b)<14+3*size:
        return None
    lo,hi,step=[int.from_bytes(b[14+i*size:14+(i+1)*size],'little') for i in range(3)]
    if lo>hi:
        return None
    return {'min':lo,'max':hi,'step':step}


def numeric_encoding(b):
    """Standard numeric display encoding, separate from unsigned preview bounds.

    UEFI 2.10A, EFI_IFR_NUMERIC: signed decimal bounds use signed min/max;
    step is unsigned. Reject reserved/vendor flag bits and truncated values.
    """
    if len(b) < 14 or b[13] & 0xfc not in (0x00, 0x20):
        return None
    width = 1 << (b[13] & 3)
    if len(b) < 14 + 3 * width:
        return None
    signed = (b[13] & 0xfc) == 0
    lo, hi, step = [int.from_bytes(b[14+i*width:14+(i+1)*width], 'little',
                                  signed=signed and i < 2) for i in range(3)]
    if lo > hi:
        return None
    return {'display': 'signed decimal' if signed else 'unsigned hexadecimal',
            'width': width, 'min': lo, 'max': hi, 'step': step}


def forms(data,package,base):
    pos=0; stack=[]; group=None; form=None; stores={}; out=[]; local=[]; active=None; vendor_extension=False
    while pos<len(data):
        if len(data)-pos<2: raise siliconhelm.SiliconHelmError('Truncated IFR opcode')
        op=data[pos]; length=data[pos+1]&127; scoped=bool(data[pos+1]&128)
        if length<2 or pos+length>len(data): raise siliconhelm.SiliconHelmError('Invalid IFR opcode length')
        b=data[pos:pos+length]
        if op==0x29:
            if not stack: raise siliconhelm.SiliconHelmError('Unbalanced IFR scopes')
            closed,_=stack.pop()
            if closed in TYPES: active=None
            if closed==1: form=None
            if closed==0x0e:
                for r in local:
                    r['store']=stores.get(r['varstore_id'])
                    # Vendor GUID opcodes may alter standard storage/encoding
                    # semantics, even outside the immediate question scope.
                    if vendor_extension:
                        r.pop('numeric_encoding', None)
                out.extend(local); local=[]; stores={}; group=None
        else:
            if op==0x0e:
                if length<23 or group is not None or not scoped: raise siliconhelm.SiliconHelmError('Invalid formset')
                group=guid(b[2:18]); stores={}; local=[]; vendor_extension=False
            elif op==0x5f and group:
                vendor_extension=True
            elif op==1 and group:
                if length<6 or not scoped: raise siliconhelm.SiliconHelmError('Invalid form')
                form=u16(b,2)
            elif op==0x24 and group and length>=23:
                ident=u16(b,18); entry={'type':'buffer','guid':guid(b[2:18]),'size':u16(b,20),'name':b[22:].split(b'\0',1)[0].decode('ascii',errors='replace')}
                stores[ident]=entry if ident not in stores else None
            elif op==0x25 and group and length>=20:
                ident=u16(b,2); entry={'type':'name/value','guid':guid(b[4:20])}; stores[ident]=entry if ident not in stores else None
            elif op==0x26 and group and length>=27:
                ident=u16(b,2); entry={'type':'EFI buffer','guid':guid(b[4:20]),'size':u16(b,24),'name':b[26:].split(b'\0',1)[0].decode('ascii',errors='replace')}
                stores[ident]=entry if ident not in stores else None
            elif op in TYPES and group and form is not None:
                if length<13: raise siliconhelm.SiliconHelmError('Short question header')
                active={'package':package,'guid':group,'form_id':form,'kind':TYPES[op],'question_id':u16(b,6),'prompt_id':u16(b,2),'help_id':u16(b,4),'varstore_id':u16(b,8),'varstore_info_raw':u16(b,10),'flags':b[12],'binary_offset':base+pos,'conditional_scopes':[CONDITIONS[x] for x,_ in stack if x in CONDITIONS], 'conditions':[{'kind':CONDITIONS[x],'result':v} for x,v in stack if x in CONDITIONS], 'visibility':condition_status([{'kind':CONDITIONS[x],'result':v} for x,v in stack if x in CONDITIONS]),'write_allowed':False,'option_values':[]}
                if op==7:
                    active['numeric_bounds']=unsigned_bounds(b)
                    encoding=numeric_encoding(b)
                    if encoding is not None:
                        active['numeric_encoding']=encoding
                local.append(active)
                if not scoped: active=None
            elif op==0x09 and active is not None and length>=6:
                # EFI_IFR_ONE_OF_OPTION: option string ID, flags, type, value.
                typ=b[5]; size={0:1,1:2,2:4,3:8}.get(typ)
                if size is not None and length>=6+size:
                    active['option_values'].append([typ,int.from_bytes(b[6:6+size],'little')])
                else:
                    active['option_values'].append(None)
            if scoped: stack.append((op,literal_condition(data,pos+length) if op in CONDITIONS else None))
        pos+=length
    if stack or group: raise siliconhelm.SiliconHelmError('Unclosed IFR scope')
    return out

def option_signature(row):
    """Only compare fully decoded numeric option sequences; unknown means no evidence."""
    values=[]
    for option in row.get('options',[]):
        match=re.fullmatch(r'NumSize(8|16|32|64)\((\d+)\)',option.get('raw') or '')
        if not match: return None
        width,value=map(int,match.groups())
        values.append([{8:0,16:1,32:2,64:3}[width],value])
    return values or None


def attach_candidates(text_forms, native):
    """Conservative display hints; never assign write identities.

    Reject entire form-set sequence mismatches; reject individual conflicting
    option encodings. Matching encodings are corroboration, not proof.
    """
    a=defaultdict(list); b=defaultdict(list)
    for r in text_forms:
        r.pop('native_candidate',None); r.pop('native_match',None)
        a[(r['package'].upper(),r['guid'].upper())].append(r)
    for r in native: b[(r['package'].upper(),r['guid'].upper())].append(r)
    count=0
    for key, rows in a.items():
        candidates=b[key]
        if len(rows)!=len(candidates) or [r['kind'] for r in rows]!=[r['kind'] for r in candidates]: continue
        for r,c in zip(rows,candidates):
            if not c.get('identity_unique',True):
                r['native_match']='duplicate or zero question ID; candidate withheld'
                continue
            expected=option_signature(r); observed=c.get('option_values')
            comparable=bool(expected and observed and None not in observed)
            if comparable and expected!=observed:
                r['native_match']='option encoding conflict; candidate withheld'
                continue
            r['native_candidate']={**c,'write_allowed':False}
            r['native_match']='sequence + option encoding' if comparable else 'sequence only'
            count+=1
    return count


def read_file(path):
    p=Path(path)
    if not p.is_file() or p.stat().st_size>MAX: raise siliconhelm.SiliconHelmError('Expected bounded HII database file')
    return parse(p.read_bytes())


def main(argv=None):
    parser=argparse.ArgumentParser(description='Read native metadata from a previously extracted HII binary; no hardware writes')
    parser.add_argument('hiidb'); args=parser.parse_args(argv)
    try: print(json.dumps(read_file(args.hiidb),indent=2))
    except (siliconhelm.SiliconHelmError,OSError,ValueError) as exc:
        parser.exit(1,f'Native IFR: {exc}\n')
    return 0

if __name__=='__main__':raise SystemExit(main())
