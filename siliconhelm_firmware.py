# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed read-only backend commands and private snapshot/preview export."""
import json
import os
from pathlib import Path
import stat
import tempfile
import hashlib
from datetime import datetime, timezone
import siliconhelm
import siliconhelm_evidence as evidence


def trusted_backend():
    if os.geteuid()!=0: raise siliconhelm.SiliconHelmError('Run sudo siliconhelm for live HII discovery')
    p=Path('/usr/local/bin/uefisettings').resolve(strict=True)
    for node in (p,*p.parents):
        st=node.stat()
        if st.st_uid!=0 or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH): raise siliconhelm.SiliconHelmError('Untrusted HII backend path')
    if not p.is_file() or not os.access(p,os.X_OK): raise siliconhelm.SiliconHelmError('HII backend is not executable')
    return p


def collect():
    p=trusted_backend()
    questions=siliconhelm.checked(str(p),'hii','list-questions','--json',timeout=120)
    forms=None; warning=None
    try: forms=siliconhelm.checked(str(p),'hii','show-ifr',timeout=120)
    except siliconhelm.SiliconHelmError as exc: warning=str(exc)
    return questions,forms,warning


def collect_enhanced(access_level=None):
    """Fixed read commands only. An older backend keeps its existing behavior."""
    p=trusted_backend()
    notes=[]
    filtered=None
    try:
        help_text=siliconhelm.checked(str(p),'hii','list-questions','--help',timeout=15)
    except siliconhelm.SiliconHelmError:
        help_text=''
    selection=()
    if access_level is not None:
        if access_level not in ('administrator','user') or '--access-level' not in help_text or '--include' not in help_text:
            raise siliconhelm.SiliconHelmError('Requested access simulation unsupported by backend')
        selection=('--access-level',access_level)
        notes.append('SIMULATION: assumed '+access_level)
    questions=siliconhelm.checked(str(p),'hii','list-questions','--json',*selection,timeout=120)
    if '--include' in help_text:
        try:
            inclusive=siliconhelm.checked(str(p),'hii','list-questions','--json','--include',evidence.INCLUDE,*selection,timeout=120)
            filtered,questions=questions,inclusive
            notes.append('Extended backend; inclusive and filtered reads')
        except siliconhelm.SiliconHelmError:
            if access_level is not None: raise
            notes.append('Inclusive read failed; applicability unknown')
    else:
        notes.append('Legacy backend; applicability unknown')
    forms=None
    try:
        forms=siliconhelm.checked(str(p),'hii','show-ifr',timeout=120)
    except siliconhelm.SiliconHelmError as exc:
        notes.append('IFR unavailable: '+str(exc))
    return questions,forms,' | '.join(notes),filtered


def numeric_proposal(row,wanted,digest):
    if not digest:
        raise siliconhelm.SiliconHelmError('Missing snapshot digest')
    wanted=evidence.validate_number(row,wanted)
    q=row['question']
    return {'snapshot_sha256':digest,'row':row['row'],'name':q['name'],
            'stored':q['answer'],'proposed':wanted,'kind':'numeric preview',
            'candidate_lines':[],'applicability':'unverified','write_allowed':False}


def fingerprint(raw): return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def proposal(row, wanted, digest):
    q=row['question']; opts=q['options']; current=q['answer']
    if not digest or wanted not in opts or not wanted.strip() or current not in opts or len(set(opts))!=len(opts) or wanted==current:
        raise siliconhelm.SiliconHelmError('Preview requires a different, unambiguous advertised option and a known stored answer')
    if current.casefold() in ('unknown','unavailable') or current.startswith('<'):
        raise siliconhelm.SiliconHelmError('Current answer unavailable')
    return {'snapshot_sha256':digest,'row':row['row'],'name':q['name'],'stored':current,'proposed':wanted,'candidate_lines':[x['line'] for x in row.get('form_matches',[])], 'applicability':'unverified','write_allowed':False}


def save_bundle(questions,forms,proposals,base=None):
    # Never write into a user-chosen directory as root. New private directory and files only.
    base=Path('/var/lib/siliconhelm') if base is None else Path(base)
    base.mkdir(mode=0o700,exist_ok=True)
    for p in (base,*base.parents):
        st=p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o022:
            # /tmp is deliberately not a production destination.
            raise siliconhelm.SiliconHelmError('Snapshot directory or parent is not administrator-controlled')
    if base.stat().st_mode&0o077: raise siliconhelm.SiliconHelmError('Snapshot directory must be private (0700)')
    dest=Path(tempfile.mkdtemp(prefix='snapshot-',dir=base))
    def write(name,text):
        fd=os.open(dest/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w',encoding='utf-8') as f:f.write(text)
    write('uefi-questions.json',questions)
    if forms is not None: write('uefi-forms.txt',forms)
    write('preview.json',json.dumps({'created_utc':datetime.now(timezone.utc).isoformat(),'board':siliconhelm.identity(),'questions_sha256':fingerprint(questions),'forms_sha256':fingerprint(forms) if forms is not None else None,'proposals':proposals,'restore_supported':False,'note':'Read-only catalogue, not a restorable NVRAM backup; never an import file.'},indent=2))
    return dest
