# SPDX-License-Identifier: GPL-3.0-or-later
"""A private observer for explicitly operator-managed external firmware trials.

No firmware write, reboot, recovery automation, baseline promotion or authorization.
A physical change is not part of this CLI; disposable firmware labs exercise writes.
"""
from contextlib import contextmanager
import fcntl
import os

import siliconhelm
import siliconhelm_config as config
import siliconhelm_dependencies as deps
import siliconhelm_evidence as evidence
import siliconhelm_health as health
import siliconhelm_livebaseline as live
import siliconhelm_snapshot as snapshots

SCHEMA = 1
TERMINAL = {'restoration observed across boots', 'quarantined'}
PHASES = ('prepared', 'changed observed', 'changed observed across boots',
          'original observed', 'restoration observed across boots')
ERRORS = (siliconhelm.SiliconHelmError, OSError, ValueError, KeyError, TypeError)


def boot_id():
    from siliconhelm_bootcheck import boot_id as current
    return current()


@contextmanager
def lock(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def path_for(root, name):
    return root/('.trial-' + snapshots.label(name) + '.json')


def scope(snapshot):
    # Include unidentified/unknown observations and matched coverage without
    # comparing their unavailable values or treating them as verified.
    return (snapshot['filters'], snapshot['matched_counts'], snapshot['omitted_count'],
            sorted((r['id'] or '', r['name'], r['schema_hash'], r['comparable'])
                   for r in snapshot['entries']))


def target(snapshot, ident):
    matches = [entry for entry in snapshot['entries'] if entry['id'] == ident]
    if len(matches) != 1 or not matches[0]['comparable']:
        raise ValueError('Trial target missing, ambiguous or not comparable')
    return matches[0]


def collect(filters, ident, proposed=None, require_field=False):
    """Repeat ordinary discovery, never simulated. No hidden values become eligible."""
    platform = snapshots.hardware()
    if not platform.get('complete'):
        raise ValueError('Incomplete trial hardware identity')
    rows, notes = config.collect_rows(dependency_metadata=require_field) if require_field else config.collect_rows()
    repeated, notes2 = config.collect_rows(dependency_metadata=require_field) if require_field else config.collect_rows()
    if snapshots.hardware() != platform:
        raise ValueError('Hardware changed during trial observation')
    a = snapshots.observe(rows, filters, platform, notes)
    b = snapshots.observe(repeated, filters, platform, notes2)
    # Never persist even a potentially sensitive target discovered by help/store.
    selected = []
    for source in (rows, repeated):
        matches = [r for r in source if evidence.identity(r['question']) and
                   ':'.join(map(str, evidence.identity(r['question']))) == ident]
        if len(matches) != 1 or deps.sensitive(matches[0]):
            raise ValueError('Trial target missing, ambiguous or sensitive')
        selected.append(matches[0])
        if any(deps.sensitive(r) for r in source if any(f in r['question']['name'].casefold() for f in filters)):
            raise ValueError('Trial observation scope includes sensitive metadata')
    one, two = target(a, ident), target(b, ident)
    comparison = snapshots.diff(a, b)
    if scope(a) != scope(b) or one != two or comparison['changed'] or comparison['unchanged'] != sum(r['comparable'] for r in a['entries']) or comparison['unchanged'] != sum(r['comparable'] for r in b['entries']):
        raise ValueError('Repeated scoped observations disagree')
    if proposed is not None:
        for row in selected:
            n = row.get('direct_native', {})
            q = row['question']
            # A normal-mode comparable target is required. This is a label/
            # numeric validation for external use, NOT a supported write check.
            flags = q.get('flags')
            nf = n.get('flags')
            if (not isinstance(flags, list) or set(flags) - {'RESET_REQUIRED'}
                    or type(nf) is not int or nf not in (0, 16)
                    or ('RESET_REQUIRED' in flags) != bool(nf & 16)):
                raise ValueError('Trial target flags are not corroborated')
            if n.get('kind') == 'Numeric':
                if evidence.validate_number(row, proposed) != proposed:
                    raise ValueError('Use the canonical numeric value')
            elif n.get('kind') == 'OneOf':
                if proposed == q['answer'] or proposed not in row.get('filtered_options', []):
                    raise ValueError('Use a different corroborated option')
            else:
                raise ValueError('External trial requires a normal numeric or enum candidate')
    if require_field:
        import siliconhelm_fields as fields
        a['field_witness'] = fields.witness(rows, repeated, filters,
            siliconhelm.SYS/'firmware/efi/efivars', ident, one['observed'], proposed)
        if snapshots.hardware() != platform:
            raise ValueError('Hardware changed during field observation')
    return a


def observation(root, filters, ident, proposed=None, require_field=False):
    boot = boot_id()
    firmware = collect(filters, ident, proposed, require_field)
    runtime = live.collect()
    if runtime['hardware_fingerprint'] != firmware['hardware_fingerprint']:
        raise ValueError('Runtime and firmware hardware evidence disagree')
    policy = health.check(root)
    if boot != boot_id():
        raise ValueError('Boot changed during observation')
    if not policy.get('policy_passed') or not policy.get('policy_digest'):
        raise ValueError('Configured Linux health policy must pass')
    return {'boot_id': boot, 'checked_utc': snapshots.now(), 'firmware': firmware,
            'runtime': runtime, 'health': policy}


def read(root, name):
    try:
        return _read(root, name)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError('Malformed trial history') from exc


def field_matches(record, obs, phase):
    """Require the same layout, attributes, and distinct expected encoding."""
    if record.get('require_field_evidence', False) is not True:
        return False
    spec = record['field_trial']
    w = obs['firmware'].get('field_witness') or {}
    wanted = spec['proposed_encoded'] if phase in (1, 2) else spec['original_encoded']
    answer = record['proposed'] if phase in (1, 2) else record['original']
    return (w.get('identity') == record['id'] and w.get('field') == spec['field']
            and w.get('attribute_mask') == spec['attribute_mask']
            and type(w.get('observed_encoded')) is int and w['observed_encoded'] == wanted
            and w.get('observed_answer') == answer
            and w.get('layout_verified') is False and w.get('write_allowed') is False)


def _read(root, name):
    record = snapshots.read_private(path_for(root, name))
    if (not isinstance(record, dict) or record.get('schema') != SCHEMA or
            record.get('label') != name or record.get('state') not in set(PHASES) | TERMINAL
            or not isinstance(record.get('history'), list) or not record['history']
            or len(record['history']) > len(PHASES)+1
            or record['history'][-1].get('phase') != record['state']
            or not isinstance(record.get('original'), str) or not isinstance(record.get('proposed'), str)
            or record['original'] == record['proposed']
            or type(record.get('require_field_evidence', False)) is not bool
            or ('field_trial' in record) != record.get('require_field_evidence', False)):
        raise ValueError('Invalid trial record')
    initial = record['history'][0]
    if initial.get('phase') != 'prepared' or not isinstance(initial.get('observation'), dict):
        raise ValueError('Invalid initial trial evidence')
    expected = list(PHASES[:len(record['history'])])
    actual = [event.get('phase') for event in record['history']]
    if actual[-1] == 'quarantined':
        expected[-1] = 'quarantined'
    if actual != expected:
        raise ValueError('Invalid trial phase sequence')
    target(snapshots.validate(initial['observation']['firmware']), record['id'])
    if target(initial['observation']['firmware'], record['id'])['observed'] != record['original']:
        raise ValueError('Invalid original trial evidence')
    if record.get('require_field_evidence'):
        spec = record['field_trial']
        if (type(spec['original_encoded']) is not int or type(spec['proposed_encoded']) is not int
                or spec['original_encoded'] == spec['proposed_encoded']
                or type(spec['attribute_mask']) is not int or not spec['attribute_mask'] & 1
                or not isinstance(spec['field'], dict)
                or initial['observation']['firmware']['field_witness'].get('proposed_encoded') != spec['proposed_encoded']):
            raise ValueError('Invalid field-trial identity')
    for index, event in enumerate(record['history']):
        if event['phase'] == 'quarantined':
            continue
        obs = event['observation']
        if not isinstance(obs['boot_id'], str) or not obs['boot_id']:
            raise ValueError('Invalid trial boot evidence')
        firmware = snapshots.validate(obs['firmware'])
        if (firmware['hardware_fingerprint'] != initial['observation']['firmware']['hardware_fingerprint']
                or scope(firmware) != scope(initial['observation']['firmware'])
                or obs['health']['policy_passed'] is not True
                or obs['health']['policy_digest'] != initial['observation']['health']['policy_digest']
                or target(firmware, record['id'])['observed'] !=
                (record['proposed'] if index in (1, 2) else record['original'])):
            raise ValueError('Inconsistent trial evidence')
        if record.get('require_field_evidence') and not field_matches(record, obs, index):
            raise ValueError('Inconsistent field-trial evidence')
        if index in (2, 4) and obs['boot_id'] == record['history'][index-1]['observation']['boot_id']:
            raise ValueError('Persistence requires a distinct boot')
    return record


def list_records(root):
    records = []
    for path in sorted(root.glob('.trial-*.json')):
        if len(records) >= 128:
            raise ValueError('Trial history limit reached; archive records off-host')
        records.append(read(root, path.name[len('.trial-'):-len('.json')]))
    return records


def advisory(root):
    """Journal-safe status; boot service never advances a trial."""
    try:
        records = list_records(root)
        pending = sum(r['state'] not in TERMINAL for r in records)
        failed = sum(r['state'] == 'quarantined' for r in records)
        return {'pending_count': pending, 'quarantined_count': failed,
                'severity': 'warning' if pending or failed else 'notice',
                'state': 'manual trial review required' if pending or failed else 'no pending trials'}
    except ERRORS:
        return {'severity': 'warning', 'state': 'trial records unavailable'}


def result(record):
    return {**record, 'mode': 'operator-managed external trial observation',
            'write_allowed': False, 'restore_supported': False, 'health_verified': False,
            'linux_write_verified': False, 'admin_access_verified': False,
            'field_change_and_restoration_observed_across_boots': (
                record.get('require_field_evidence') is True and record['state'] == PHASES[-1]),
            'note': ('Observed backend answers and, if required, matching candidate bytes across distinct Linux boots. '
                     'Not proof of Linux writes, verified vendor layout, effective settings, stability '
                     'or automatic restoration. No known-good baseline changes.')}


def begin(root, name, filters, guid, question_id, expected, proposed, recovery, confirmed, require_field=False):
    if not recovery or not confirmed:
        raise ValueError('Require explicit tested recovery access and operator-confirmed external test')
    name = snapshots.label(name)
    filters = snapshots.normalize_filters(filters)
    key = evidence.identity({'form_set_guid': guid, 'question_id': question_id})
    if key is None or expected == proposed:
        raise ValueError('Require exact question identity and a different proposed value')
    ident = ':'.join(map(str, key))
    import siliconhelm_numlock
    physical = siliconhelm_numlock.advisory(root)
    if physical['state'] not in ('not prepared', 'complete', 'calibration restored'):
        raise ValueError('Review physical NumLock trial before starting another external trial')
    records = list_records(root)
    if len(records) >= 128:
        raise ValueError('Trial history limit reached; archive records off-host')
    if any(r['state'] not in TERMINAL for r in records):
        raise ValueError('Another trial is pending; review it first')
    obs = observation(root, filters, ident, proposed, require_field)
    original = target(obs['firmware'], ident)['observed']
    if original != expected:
        raise ValueError('Expected original value does not match repeated live observation')
    record = {'schema': SCHEMA, 'label': name, 'id': ident, 'filters': filters,
              'original': original, 'proposed': proposed, 'state': 'prepared',
              'operator_confirmed_recovery': True, 'operator_confirmed_external_test': True,
              'history': [{'phase': 'prepared', 'observation': obs}]}
    if require_field:
        w = obs['firmware'].get('field_witness') or {}
        if (type(w.get('observed_encoded')) is not int or type(w.get('proposed_encoded')) is not int
                or w['observed_encoded'] == w['proposed_encoded']
                or type(w.get('attribute_mask')) is not int or not w['attribute_mask'] & 1
                or not isinstance(w.get('field'), dict)):
            raise ValueError('Missing distinct nonvolatile field evidence')
        record['require_field_evidence'] = True
        record['field_trial'] = {'field': w['field'], 'attribute_mask': w['attribute_mask'],
            'original_encoded': w['observed_encoded'], 'proposed_encoded': w['proposed_encoded']}
        if not field_matches(record, obs, 0):
            raise ValueError('Original field evidence disagrees')
    snapshots.save_private(path_for(root, name), record)
    return result(record)


def save_phase(root, record, phase, obs=None, reason=None):
    event = {'phase': phase, 'checked_utc': snapshots.now()}
    if obs is not None:
        event['observation'] = obs
    if reason:
        event['reason'] = reason
    record = {**record, 'state': phase, 'history': [*record['history'], event]}
    snapshots.save_private(path_for(root, record['label']), record, replace=True)
    return result(record)


def advance(root, name):
    record = read(root, name)
    state = record['state']
    if state in TERMINAL:
        raise ValueError('Terminal trial; cannot advance or replay')
    initial = record['history'][0]['observation']
    prior = record['history'][-1]['observation']
    persistence_step = state in ('changed observed', 'original observed')
    next_phase = PHASES[PHASES.index(state)+1]
    wanted = record['proposed'] if state in ('prepared', 'changed observed') else record['original']
    reason = None
    obs = None
    try:
        # Missing or malformed boot identity is unavailable evidence, not a
        # retryable pending trial. Preserve the fast same-boot wait.
        if persistence_step and boot_id() == prior['boot_id']:
            return {**result(record), 'waiting_for_distinct_boot': True}
        obs = observation(root, record['filters'], record['id'], require_field=record.get('require_field_evidence', False))
        # Fresh scope and schema must match, and all other originally comparable
        # values must remain unchanged. Unknown coverage remains unknown.
        diff = snapshots.diff(initial['firmware'], obs['firmware'])
        original = target(initial['firmware'], record['id'])
        current = target(obs['firmware'], record['id'])
        if (diff['state'] not in ('compared', 'partial comparison')
                or scope(initial['firmware']) != scope(obs['firmware'])
                or original['schema_hash'] != current['schema_hash']
                or diff['unchanged'] + len(diff['changed']) != sum(r['comparable'] for r in initial['firmware']['entries'])
                or any(change['id'] != record['id'] for change in diff['changed'])):
            reason = 'Hardware, schema or baseline scope changed'
        elif obs['health']['policy_digest'] != initial['health']['policy_digest']:
            reason = 'Health policy changed'
        elif current['observed'] != wanted:
            reason = 'Unexpected target value'
        elif record.get('require_field_evidence') and not field_matches(record, obs, PHASES.index(next_phase)):
            reason = 'Candidate field identity, attributes or value changed unexpectedly'
        elif persistence_step and obs['boot_id'] == prior['boot_id']:
            return {**result(record), 'waiting_for_distinct_boot': True}
        else:
            obs['runtime_comparison_to_original'] = live.diff(initial['runtime'], obs['runtime'])
    except ERRORS:
        # No raw exception text or accidental partial data is persisted.
        obs = None
        reason = 'Fresh observation or health evidence unavailable'
    if reason:
        return save_phase(root, record, 'quarantined', obs, reason)
    return save_phase(root, record, next_phase, obs)


def command(root, args):
    with lock(root):
        action = args.snapshot_action
        if action == 'trial-begin':
            return begin(root, args.label, args.name, args.form_set_guid, args.question_id,
                         args.expect, args.value, args.recovery_access, args.confirm_external_test, args.require_field_evidence)
        if action == 'trial-observe':
            return advance(root, args.label)
        if action == 'trial-status':
            return result(read(root, args.label))
        if action == 'trial-quarantine':
            record = read(root, args.label)
            if record['state'] in TERMINAL:
                raise ValueError('Trial already terminal')
            return save_phase(root, record, 'quarantined', reason='Operator quarantined; no automatic restoration')
        raise ValueError('Unknown trial command')
