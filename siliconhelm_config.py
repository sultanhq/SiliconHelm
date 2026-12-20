# SPDX-License-Identifier: GPL-3.0-or-later
"""Conservative configuration-path assessment, never a write or apply plan."""
from collections import Counter
from pathlib import Path
import tempfile
import siliconhelm
import siliconhelm_evidence as evidence
import siliconhelm_firmware as firmware
import siliconhelm_native as native


def classify(row, *, simulated=False, offline=False):
    q=row['question']
    n=row.get('direct_native',{})
    flags=q.get('flags',[])
    key=evidence.identity(q)
    state=row.get('evidence_state','unknown')
    store=n.get('store') or {}
    result={'name':q['name'],'question_id':key[1] if key else None,
            'form_set_guid':key[0] if key else None,
            'stored':evidence.answer_parts(row)[0],
            'state':state,'flags':flags,'native_kind':n.get('kind'),
            'storage_type':store.get('type'),'reset_required':isinstance(flags,list) and 'RESET_REQUIRED' in flags,
            'simulated':simulated,'offline':offline,'write_allowed':False,
            'configuration_supported':False}
    def decision(kind,reason):
        return {**result,'classification':kind,'reason':reason}
    if simulated or offline:
        return decision('inspection only','Simulated or offline observation is not live configuration evidence')
    if not row.get('extended_backend') or key is None:
        return decision('unverified backend','Extended live discovery and a valid native identifier are required')
    if not isinstance(flags,list) or any(not isinstance(f,str) for f in flags):
        return decision('unknown flags','Firmware flags could not be interpreted')
    if state in evidence.BLOCKED or 'READ_ONLY' in flags:
        return decision('blocked','Firmware reports a restricted setting')
    if 'CALLBACK' in flags:
        return decision('firmware callback','Vendor callback execution and configuration routing are not established')
    if state!='selectable candidate':
        return decision('unresolved applicability','Normal discovery did not establish selectable state')
    if not n.get('identity_unique') or evidence.native_identity(n)!=key:
        return decision('unverified native identity','Unique native record correlation is missing')
    if set(flags)-{'RESET_REQUIRED'} or type(n.get('flags')) is not int or n['flags'] & ~0x10:
        return decision('unverified flags','Other question flags require independent interpretation')
    if store.get('type')!='EFI buffer':
        return decision('unverified storage','Buffer/name-value or missing storage requires independent protocol evidence')
    if n.get('kind')=='Numeric':
        if evidence.numeric_bounds(row) is None:
            return decision('unverified value','Numeric range or stored value is not corroborated')
    elif n.get('kind')=='OneOf':
        opts=row.get('filtered_options',[])
        if q['answer'] not in opts or len(opts)<2:
            return decision('unverified value','Filtered alternatives or current value are not corroborated')
    else:
        return decision('unverified type','Only numeric and enum candidates are assessed in this release')
    return decision('EFI storage candidate','Runtime access, storage layout, backend write semantics and recovery still require validation')


def collect_rows(*, dependency_metadata=False, access_level=None, trial_scan=None):
    # Only the same trusted read commands as the existing TUI. No apply API.
    from siliconhelm_tui import parse_hii
    raw,forms_text,warning,filtered=firmware.collect_enhanced(access_level) if access_level is not None else firmware.collect_enhanced()
    rows=parse_hii(raw)
    records=[]
    notes=[warning] if warning else []
    try:
        with tempfile.TemporaryDirectory(prefix='siliconhelm-assess-') as tmp:
            path=Path(tmp)/'hiidb.bin'
            siliconhelm.checked(str(firmware.trusted_backend()),'hii','extract-db',str(path),timeout=120)
            records=native.read_file(path, trial_scan=trial_scan) if trial_scan is not None else native.read_file(path)
    except (siliconhelm.SiliconHelmError,OSError,ValueError) as exc:
        notes.append('Native extraction unavailable: '+str(exc))
    evidence.annotate(rows,parse_hii(filtered) if filtered is not None else [],records,enhanced=filtered is not None)
    if dependency_metadata and forms_text is not None and records:
        import siliconhelm_ifr as ifr
        from siliconhelm_dependencies import attach_option_maps
        try:
            forms = ifr.parse_forms(forms_text)
            native.attach_candidates(forms, records)
            attach_option_maps(rows, forms)
        except (siliconhelm.SiliconHelmError, ValueError):
            # Incomplete text metadata is an inspection blocker, not grounds
            # to infer option values from the backend's list order.
            for row in rows:
                row.pop('dependency_option_map', None)
            notes.append('Text/native option corroboration unavailable')
    return rows,notes


def collect_assessment(name=None):
    rows,notes=collect_rows()
    results=[classify(r) for r in rows if name is None or name.casefold() in r['question']['name'].casefold()]
    return {'mode':'read-only assessment','write_allowed':False,'board':siliconhelm.identity(),
            'notes':notes,'counts':dict(Counter(r['classification'] for r in results)),
            'questions':results}


def preflight(rows, guid, question_id, expected, proposed):
    """Assess a proposed value against fresh discovery, never an apply token."""
    key=evidence.identity({'form_set_guid':guid,'question_id':question_id})
    if key is None:
        raise ValueError('Expected a valid form-set UUID and question ID 1–65535')
    matches=[r for r in rows if evidence.identity(r['question'])==key]
    if len(matches)!=1:
        raise ValueError('Question identity missing or ambiguous')
    row=matches[0]
    q=row['question']
    assessment=classify(row)
    problems=[]
    if assessment['classification']!='EFI storage candidate':
        problems.append(assessment['reason'])
    displayed,annotation=evidence.answer_parts(row)
    if q['answer']!=expected:
        if annotation and displayed==expected:
            problems.append('Expected value matches displayed answer, but live answer has unresolved or restrictive firmware annotations')
        else:
            problems.append('Expected stored answer does not exactly match the live answer')
    if proposed==expected:
        problems.append('Proposed value is unchanged')
    n=row.get('direct_native',{})
    if n.get('kind')=='Numeric':
        try:
            evidence.validate_number(row,proposed)
        except ValueError as exc:
            problems.append(str(exc))
    elif n.get('kind')=='OneOf':
        if proposed not in row.get('filtered_options',[]):
            if proposed in row.get('inspection_options',[]):
                problems.append('Proposed option is observed for inspection only; configuration eligibility is not corroborated')
            else:
                problems.append('Proposed option is not an exact corroborated configuration choice')
    else:
        problems.append('Unsupported or unverified native question type')
    return {'mode':'read-only preflight','assessment':assessment,'expected':expected,
            'proposed':proposed,'value_checks_passed':not problems,
            'blockers':problems,'write_allowed':False,'apply_supported':False,
            'recovery':{'original_observed_answer':q['answer'],
                        'restoration_verified':False,'physical_or_oob_recovery_verified':False,
                        'requirements':['Independently verify a supported backend and safe operating value',
                                        'Establish and test recovery outside the running OS',
                                        'Re-read current state immediately before any future write',
                                        'Verify immediate readback and post-reboot persistence',
                                        'Verify restoration and post-reboot readback']},
            'note':'A passing value check is not a safe operating range, permission, or write authorization.'}


def collect_preflight(guid,question_id,expected,proposed):
    rows,notes=collect_rows()
    result=preflight(rows,guid,question_id,expected,proposed)
    return {**result,'board':siliconhelm.identity(),'notes':notes}
