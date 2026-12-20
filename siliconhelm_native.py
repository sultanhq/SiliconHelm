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
from collections import defaultdict, Counter
import siliconhelm

TYPES={5:'OneOf',6:'CheckBox',7:'Numeric'}
CONDITIONS={0x0a:'SuppressIf',0x19:'GrayOutIf',0x1e:'DisableIf'}
MAX=32*1024*1024
# Public EDK II MdeModulePkg GUID declarations. Detection only: a bit-store
# marker changes the interpretation of VarStoreInfo; do not guess bit offsets.
BIT_VARSTORE_GUID='82DDD68B-9163-4187-9B27-20A8FD60A71D'
TIANO_IFR_GUID='0F0B1735-87A0-4193-B266-538C38AF48CE'
FRAMEWORK_IFR_GUID='31CA5D1A-D511-4931-B782-AE6B2B178CD7'
MAX_GUID_SHAPES=64

def guid(b): return str(uuid.UUID(bytes_le=b)).upper()
def u16(b,i): return struct.unpack_from('<H',b,i)[0]

def parse(data, *, trial_scan=None):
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
            if kind==2: records.extend(forms(data[p+4:p+n],package,p+4, trial_scan=trial_scan))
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


# UEFI 2.10 chapter 33: an expression is a single unscoped opcode or
# a sequence enclosed by the first opcode's scope. Decode a bounded subset
# as symbolic postfix instructions, never execute firmware expressions.
def expression_token(b):
    op = b[0]
    size = len(b)
    if op == 0x12 and size == 6:
        return {'op': 'EQ_ID_VAL', 'questions': [u16(b, 2)], 'value': u16(b, 4)}
    if op == 0x13 and size == 6:
        return {'op': 'EQ_ID_ID', 'questions': [u16(b, 2), u16(b, 4)]}
    if op == 0x14 and size >= 6 and size == 6 + 2*u16(b, 4):
        return {'op': 'EQ_ID_LIST', 'questions': [u16(b, 2)],
                'values': [u16(b, i) for i in range(6, size, 2)]}
    if op == 0x40 and size == 4:
        return {'op': 'QUESTION_REF1', 'questions': [u16(b, 2)]}
    widths = {0x42: 1, 0x43: 2, 0x44: 4, 0x45: 8}
    if op in widths and size == 2 + widths[op]:
        return {'op': 'UINT', 'value': int.from_bytes(b[2:], 'little')}
    simple = {0x15: 'AND', 0x16: 'OR', 0x17: 'NOT', 0x2f: 'EQUAL',
              0x30: 'NOT_EQUAL', 0x31: 'GREATER_THAN', 0x32: 'GREATER_EQUAL',
              0x33: 'LESS_THAN', 0x34: 'LESS_EQUAL', 0x46: 'TRUE', 0x47: 'FALSE'}
    if op in simple and size == 2:
        return {'op': simple[op]}
    return {'op': 'unsupported', 'opcode': f'0x{op:02x}'}


def decode_expression(data, offset):
    tokens = []
    complete = True
    depth = 0
    end = None
    for index in range(128):
        if offset + 2 > len(data):
            break
        op, header = data[offset:offset+2]
        length = header & 127
        scoped = bool(header & 128)
        if length < 2 or offset + length > len(data):
            break
        b = data[offset:offset+length]
        offset += length
        if op == 0x29:
            if length != 2 or scoped or depth == 0:
                break
            depth -= 1
            if depth == 0:
                end = offset
                break
            continue
        token = expression_token(b)
        if index and scoped or depth > 1:
            complete = False  # Nested expression semantics not implemented.
        if token['op'] == 'unsupported':
            complete = False
        tokens.append(token)
        if scoped:
            depth += 1
        if index == 0 and not scoped:
            end = offset
            break
    # Require a known statement/END boundary after the expression, rather
    # than guessing that an unexpected unscoped opcode was the entire test.
    boundary = end is not None and end < len(data) and data[end] in (
        1, 2, 3, 5, 6, 7, 0x08, 0x09, 0x0a, 0x0c, 0x0f, 0x19, 0x1e,
        0x24, 0x25, 0x26, 0x29, 0x5f)
    # Validate postfix arity; do not evaluate question references or cast types.
    stack = 0
    for token in tokens:
        op = token['op']
        if op in ('EQ_ID_VAL', 'EQ_ID_ID', 'EQ_ID_LIST', 'QUESTION_REF1', 'UINT', 'TRUE', 'FALSE'):
            stack += 1
        elif op == 'NOT':
            if stack < 1: complete = False
        elif op != 'unsupported':
            if stack < 2: complete = False
            stack -= 1
    complete = bool(complete and boundary and stack == 1)
    refs = sorted({qid for token in tokens for qid in token.get('questions', [])})
    return {'status': 'decoded symbolic expression' if complete else 'partial or unsupported expression',
            'postfix': tokens, 'question_ids': refs, 'evaluation': 'not evaluated'}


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


# MdeModulePkg/Include/Guid/MdeModuleHii.h in pinned EDK II 2970e569:
# the packed Tiano header is 18 bytes, then an ExtendOpCode byte.
# Validate the complete length and scope; an unknown subtype is not a label.
TIANO_SHAPES = {0: (21, 'label'), 1: (24, 'banner'), 2: (21, 'timeout'),
                3: (21, 'class'), 4: (21, 'subclass')}


def guid_shape(b, scoped):
    g = guid(b[2:18]) if len(b) >= 18 else 'malformed'
    subtype = b[18] if g == TIANO_IFR_GUID and len(b) >= 19 else -1
    known = TIANO_SHAPES.get(subtype)
    semantic = (known[1] if known and len(b) == known[0] and not scoped
                else 'unrecognized Tiano extension' if g == TIANO_IFR_GUID
                else 'bit-store marker' if g == BIT_VARSTORE_GUID
                else 'unknown extension')
    # Only report the known label's 16-bit identifier, never vendor data.
    label = u16(b, 19) if semantic == 'label' else -1
    return g, len(b), scoped, subtype, semantic, label


def guid_inventory(shapes, overflow):
    result = []
    for (g, size, scoped, subtype, semantic, label), count in sorted(shapes.items()):
        shape = {'guid': g, 'opcode_length': size, 'scoped': scoped, 'count': count,
                 'semantic': semantic}
        if subtype >= 0:
            shape['tiano_subtype'] = subtype
        if label >= 0:
            shape['label_number'] = label
        result.append(shape)
    return {'shapes': result, 'truncated': overflow,
            'all_known_tiano_labels': bool(result) and not overflow and
                all(shape['semantic'] == 'label' for shape in result)}


def forms(data,package,base, *, trial_scan=None):
    pos=0; stack=[]; group=None; form=None; stores={}; out=[]; local=[]; active=None; vendor_extension=False; extensions=Counter(); extension_overflow=False; refs=[]; declarations=[]
    while pos<len(data):
        if len(data)-pos<2: raise siliconhelm.SiliconHelmError('Truncated IFR opcode')
        op=data[pos]; length=data[pos+1]&127; scoped=bool(data[pos+1]&128)
        if length<2 or pos+length>len(data): raise siliconhelm.SiliconHelmError('Invalid IFR opcode length')
        b=data[pos:pos+length]
        # Optional narrow trial inventory. Preserve ordinary parser output
        # and snapshot schemas; no native bytes are exported.
        if trial_scan is not None:
            if op == 0x29 and (length != 2 or scoped):
                raise siliconhelm.SiliconHelmError('Malformed trial END opcode')
            if active is not None and op != 0x29:
                active['trial_shape']['children'].append([op, length, scoped])
            # Standard question headers, including unsupported scalar types.
            if group and form is not None and op in (5,6,7,8,0x0c,0x0f,0x1a,0x1b,0x1c,0x23):
                if length < 13:
                    raise siliconhelm.SiliconHelmError('Short trial question header')
                refs.append((u16(b,6), u16(b,8), u16(b,10)))
        if op==0x29:
            if not stack: raise siliconhelm.SiliconHelmError('Unbalanced IFR scopes')
            closed,_,_=stack.pop()
            if closed in TYPES: active=None
            if closed==1: form=None
            if closed==0x0e:
                if trial_scan is not None:
                    trial_scan.append({'package': package, 'guid': group,
                        'stores': declarations,
                        'refs': [{'id': qid, 'store': stores.get(sid), 'store_id': sid, 'offset': offset}
                                 for qid, sid, offset in refs],
                        'extensions': guid_inventory(extensions, extension_overflow)})
                for r in local:
                    r['store']=stores.get(r['varstore_id'])
                    r['vendor_extension_present']=vendor_extension
                    r['guid_opcode_inventory']=guid_inventory(extensions, extension_overflow)
                    # Vendor GUID opcodes may alter standard storage/encoding
                    # semantics, even outside the immediate question scope.
                    if vendor_extension:
                        r.pop('numeric_encoding', None)
                        r.pop('standard_width_candidate', None)
                out.extend(local); local=[]; stores={}; group=None
        else:
            if op==0x0e:
                if length<23 or group is not None or not scoped: raise siliconhelm.SiliconHelmError('Invalid formset')
                group=guid(b[2:18]); stores={}; local=[]; refs=[]; declarations=[]; vendor_extension=False; extensions=Counter(); extension_overflow=False
            elif op==0x5f and group:
                vendor_extension=True
                shape=guid_shape(b, scoped)
                if shape in extensions or len(extensions)<MAX_GUID_SHAPES:
                    extensions[shape]+=1
                else:
                    extension_overflow=True
            elif op==1 and group:
                if length<6 or not scoped: raise siliconhelm.SiliconHelmError('Invalid form')
                form=u16(b,2)
            elif op==0x24 and group and length>=23:
                ident=u16(b,18); entry={'type':'buffer','guid':guid(b[2:18]),'size':u16(b,20),'name':b[22:].split(b'\0',1)[0].decode('ascii',errors='replace')}
                stores[ident]=entry if ident not in stores else None
                if trial_scan is not None: declarations.append(entry)
            elif op==0x25 and group and length>=20:
                ident=u16(b,2); entry={'type':'name/value','guid':guid(b[4:20])}; stores[ident]=entry if ident not in stores else None
            elif op==0x26 and group and length>=27:
                ident=u16(b,2); entry={'type':'EFI buffer','guid':guid(b[4:20]),'attribute_mask':int.from_bytes(b[20:24],'little'),'size':u16(b,24),'name':b[26:].split(b'\0',1)[0].decode('ascii',errors='replace')}
                stores[ident]=entry if ident not in stores else None
                if trial_scan is not None: declarations.append(entry)
            elif op in TYPES and group and form is not None:
                if length<13: raise siliconhelm.SiliconHelmError('Short question header')
                active={'package':package,'guid':group,'form_id':form,'kind':TYPES[op],'question_id':u16(b,6),'prompt_id':u16(b,2),'help_id':u16(b,4),'varstore_id':u16(b,8),'varstore_info_raw':u16(b,10),'flags':b[12],'binary_offset':base+pos,'conditional_scopes':[CONDITIONS[x] for x,_,_ in stack if x in CONDITIONS], 'conditions':[{'kind':CONDITIONS[x],'result':v} for x,v,_ in stack if x in CONDITIONS], 'visibility':condition_status([{'kind':CONDITIONS[x],'result':v} for x,v,_ in stack if x in CONDITIONS]),'write_allowed':False,'option_values':[]}
                # Standard Numeric/OneOf flags encode width in their low two bits.
                # Hints only: vendor extensions invalidate them, and the raw
                # VarStoreInfo field is never treated as a verified byte offset.
                if op in (5,7) and length>=14:
                    active['scalar_header_hint']={'flags_raw':b[13],'opcode_length':length}
                if op in (5,7) and length>=14 and b[13]&0xfc in (0,0x10,0x20):
                    width=1<<(b[13]&3)
                    if length==14+3*width:
                        active['standard_width_candidate']=width
                        # Retain a purely hypothetical standard-header interpretation
                        # even when a GUID extension invalidates standard evidence.
                        active['scalar_header_hint']['width_if_standard']=width
                if op==7:
                    active['numeric_bounds']=unsigned_bounds(b)
                    encoding=numeric_encoding(b)
                    if encoding is not None:
                        active['numeric_encoding']=encoding
                active['condition_expressions']=[{'kind': CONDITIONS[x], **expr} for x,_,expr in stack if x in CONDITIONS]
                if trial_scan is not None:
                    active['trial_shape']={'ancestors': [x for x,_,_ in stack],
                                           'children': [], 'scoped': scoped}
                local.append(active)
                if not scoped: active=None
            elif op==0x09 and active is not None and length>=6:
                # EFI_IFR_ONE_OF_OPTION: option string ID, flags, type, value.
                typ=b[5]; size={0:1,1:2,2:4,3:8}.get(typ)
                if size is not None and length>=6+size:
                    active['option_values'].append([typ,int.from_bytes(b[6:6+size],'little')])
                else:
                    active['option_values'].append(None)
            if scoped:
                stack.append((op, literal_condition(data,pos+length) if op in CONDITIONS else None,
                              decode_expression(data,pos+length) if op in CONDITIONS else None))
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


def read_file(path, *, trial_scan=None):
    p=Path(path)
    if not p.is_file() or p.stat().st_size>MAX: raise siliconhelm.SiliconHelmError('Expected bounded HII database file')
    return parse(p.read_bytes(), trial_scan=trial_scan)


def main(argv=None):
    parser=argparse.ArgumentParser(description='Read native metadata from a previously extracted HII binary; no hardware writes')
    parser.add_argument('hiidb'); args=parser.parse_args(argv)
    try: print(json.dumps(read_file(args.hiidb),indent=2))
    except (siliconhelm.SiliconHelmError,OSError,ValueError) as exc:
        parser.exit(1,f'Native IFR: {exc}\n')
    return 0

if __name__=='__main__':raise SystemExit(main())
