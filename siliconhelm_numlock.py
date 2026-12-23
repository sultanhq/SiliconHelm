# SPDX-License-Identifier: GPL-3.0-or-later
"""Experimental, platform-specific ordinary NumLock trial; never a generic writer.

Independent BIOS-UI calibration precedes the first Linux write. The reviewed
external backend, not this module, writes EFI data. The private journal is
durable before invoking it; a failed or interrupted attempt is never replayed.
"""
from typing import NamedTuple
import uuid
import hashlib
import subprocess
import re

import siliconhelm
import siliconhelm_access as access
import siliconhelm_config as config
import siliconhelm_evidence as evidence
import siliconhelm_fields as fields
import siliconhelm_firmware as firmware
import siliconhelm_health as health
import siliconhelm_livebaseline as live
import siliconhelm_snapshot as snapshots
import siliconhelm_trial as trial
import siliconhelm_writeplan as writeplan

FILE = '.numlock-trial.json'
FORMSET = '7B59104A-C00D-4158-87FF-F04D6396A915'


class Profile(NamedTuple):
    target: tuple
    alias: tuple
    dependency: int
    size: int
    schemas: tuple = ()

    @property
    def selector(self):
        return f'{FORMSET}:{self.target[1]}'


LEGACY = Profile((FORMSET, 3201), (FORMSET, 3324), 4136, 3245)
E0 = Profile((FORMSET, 3199), (FORMSET, 3328), 4156, 3237, (
    'b07a481e6f457a384383e21a29fa71dddb8f01f554d7214119c69d11a1499045',
    'de51efbef83ec8c9ae8d736eeedc3bc0b77ff410f0f49e667c8ca6b40d8f1151',
))
PROFILES = {'1.91': LEGACY, '1.E0': E0}
TARGET, ALIAS, SELECTOR, SIZE = LEGACY.target, LEGACY.alias, LEGACY.selector, LEGACY.size
OPTION_NAME = 'Bootup NumLock State'
EVIDENCE_KEYS = ('bios_baseline', 'runtime_baseline', 'health_policy')
STORE = ('Setup', 'ec87d643-eba4-4bb5-a1e5-3f3e36b20da9')
OPTIONS = {'On': 1, 'Off': 0}
BACKEND_VERSION = 'uefisettings 0.1.6'
# Digest observed on Nimbus; this binds the experiment to the reviewed
# installation, not a cryptographic attestation of its build provenance.
BACKEND_SHA256 = '452e6e71f6087d851b2dce53c231768ddad191b6f4ba03d6d64bb65b2e708320'
BOARD = {'board_vendor': 'Micro-Star International Co., Ltd.',
         'board_name': 'H410M-A PRO (MS-7C89)', 'board_version': '1.0',
         'bios_vendor': 'American Megatrends Inc.', 'bios_version': '1.91',
         'bios_date': '12/08/2020'}
ERRORS = (OSError, ValueError, TypeError, KeyError, siliconhelm.SiliconHelmError)
# First write restores the value changed manually. A separate explicit cycle
# then demonstrates Linux-originated alternate and restoration across boots.
WRITES = {
    'calibrated': ('Off', 'On', 'calibration restoration written'),
    'calibration restored': ('On', 'Off', 'alternate written'),
    'alternate persisted': ('Off', 'On', 'original written'),
}
BOOTS = {
    'calibration restoration written': ('On', 'calibration restored'),
    'alternate written': ('Off', 'alternate persisted'),
    'original written': ('On', 'complete'),
}
STATES = {'prepared', 'calibrated', *WRITES, *BOOTS, 'complete', 'write interrupted', 'quarantined'}


class TrialError(ValueError):
    """Controlled messages suitable for the private trial report."""


class HealthPending(TrialError):
    def __init__(self, observed, failed):
        self.observed = observed
        super().__init__('Health checks pending: ' + ', '.join(failed))


def failure(exc):
    # Never expose raw backend, OS or parser exception text.
    return str(exc) if isinstance(exc, TrialError) else 'Evidence unavailable: ' + type(exc).__name__


def require(ok, message):
    if not ok:
        raise TrialError(message)


def platform_profile(platform):
    board = platform.get('board') or {}
    version = board.get('bios_version')
    require(platform.get('complete') is True and version in PROFILES,
            'Incomplete identity or unsupported NumLock BIOS; expected 1.91 or 1.E0')
    expected = BOARD
    if version == '1.E0':
        expected = dict(BOARD, bios_version=version, bios_date='04/22/2026')
    require(board == expected, 'MSI board, vendor or BIOS build differs from NumLock profile')
    return PROFILES[version]


def reviewed_backend():
    d = writeplan.backend_description()
    require(d.get('version') == BACKEND_VERSION and d.get('binary_sha256') == BACKEND_SHA256
            and d.get('exact_selector_advertised') is True,
            'Experimental backend version, digest or exact selector differs from reviewed installation')
    return firmware.trusted_backend()


def supported_extensions(inv):
    # Standard Tiano class/subclass are form-set classifications, not bit
    # store markers. Only the measured complete shapes are accepted here.
    from siliconhelm_native import TIANO_IFR_GUID
    shapes = inv.get('shapes', [])
    return inv.get('truncated') is False and all(
        s.get('guid') == TIANO_IFR_GUID and s.get('opcode_length') == 21
        and s.get('scoped') is False
        and (s.get('semantic'), s.get('tiano_subtype')) in (('class', 3), ('subclass', 4))
        for s in shapes)


def simple_shape(n, alias):
    shape = n.get('trial_shape') or {}
    ancestors = shape.get('ancestors', [])
    children = shape.get('children', [])
    # Reject READ/WRITE/VALUE/SET, nested option expressions, unknown opcode
    # scopes and callbacks, rather than assuming the backend edits one byte.
    return (shape.get('scoped') is True and ancestors[:1] == [0x0e]
            and 1 in ancestors
            and all(op in ({0x0e, 1, 2, 0x19} if alias else {0x0e, 1, 2}) for op in ancestors)
            and sum(op == 9 for op, _, _ in children) == 2
            and all(not scoped and (op == 9 and 7 <= length <= 14
                                    or op == 0x5b and 6 <= length <= 13)
                    for op, length, scoped in children))


def alias_evidence(rows, repeated, scan, rescanned, profile=LEGACY):
    """Exact identities, same complete option map and all known raw overlaps.

    The restricted alias is inspected only; it is never a selectable target.
    Neither identical current bytes nor simulation establish layout by itself.
    """
    require(scan and scan == rescanned, 'Repeated complete native trial scan unavailable or different')
    pairs = fields.unique_pair(rows, repeated)
    result = {}
    for key in (profile.target, profile.alias):
        require(key in pairs, 'Exact ordinary question or restricted alias missing or ambiguous')
        a, b = pairs[key]
        n = a['direct_native']
        field, _ = fields.layout(n)
        require(field and (field['store'], field['guid']) == STORE
                and field['store_size'] == profile.size and field['store_type'] == 'buffer'
                and field['offset_if_standard'] == 0 and field['width_if_standard'] == 1,
                'Unexpected NumLock candidate layout')
        require(n.get('kind') == 'OneOf' and n.get('flags') in (0,16)
                and supported_extensions(n.get('guid_opcode_inventory') or {})
                and simple_shape(n, key == profile.alias), 'Unsupported NumLock IFR shape or expression')
        for r in (a,b):
            q = r['question']
            require(q['name'] == OPTION_NAME
                    and q.get('flags') == (['RESET_REQUIRED'] if n['flags'] == 16 else [])
                    and r.get('dependency_option_map') == OPTIONS
                    and n.get('option_values') in ([[0,0],[0,1]], [[0,1],[0,0]]),
                    'NumLock alias option map or flags not fully corroborated')
        if key == profile.target:
            require(not n.get('condition_expressions') and not n.get('conditional_scopes')
                    and all(r.get('evidence_state') == 'selectable candidate'
                            and set(r.get('filtered_options', [])) == set(OPTIONS)
                            and len(r.get('filtered_options', [])) == 2
                            and r['question']['answer'] in OPTIONS for r in (a,b))
                    and a['question']['answer'] == b['question']['answer'],
                    'Ordinary NumLock must be selectable without simulation or conditions')
        else:
            # The observed restricted alias must be the exact SystemAccess
            # GrayOutIf, not an unrelated overlapping or newly conditional field.
            conditions = n.get('condition_expressions', [])
            require(len(conditions) == 1 and conditions[0].get('kind') == 'GrayOutIf'
                    and conditions[0].get('status') == 'decoded symbolic expression'
                    and conditions[0].get('postfix') == [{'op':'EQ_ID_VAL','questions':[profile.dependency],'value':1}],
                    'Restricted alias dependency differs from reviewed form')
        result[key] = (n, field)
    require(result[profile.target][0]['package'] == result[profile.alias][0]['package'],
            'NumLock aliases are not in the same package')
    package = result[profile.target][0]['package']
    # The raw scan includes even unjoined and non-scalar standard questions.
    # At offset zero, another byte range can overlap only by starting at zero.
    # Extensions in a formset sharing this store must be classified first.
    overlaps = []
    for key in (profile.target, profile.alias):
        require(sum(ref['id'] == key[1] for group in scan if group['guid'] == key[0]
                    for ref in group['refs']) == 1,
                'Duplicate raw question identity across HII packages')
    for group in scan:
        matching = [s for s in group['stores'] if s and access.store_key(s) == STORE]
        if not matching:
            continue
        require(len(matching) == 1 and matching[0]['type'] == 'buffer'
                and matching[0]['size'] == profile.size and supported_extensions(group['extensions']),
                'Ambiguous Setup store or unsupported extension in sharing formset')
        for ref in group['refs']:
            if ref['store'] is None and ref['store_id'] and ref['offset'] == 0:
                raise ValueError('Unresolved zero-offset storage reference in sharing formset')
            if ref['store'] and access.store_key(ref['store']) == STORE and ref['offset'] == 0:
                overlaps.append((group['package'], group['guid'], ref['id']))
    require(sorted(overlaps) == sorted([(package, *profile.target), (package, *profile.alias)]),
            'Unexpected, ambiguous or missing Setup offset-zero references')
    if profile.schemas:
        # Ordinary fields reports omit the extra trial-only opcode trace.
        schemas = tuple(snapshots.digest({k: v for k, v in result[key][0].items()
                                          if k not in ('binary_offset', 'trial_shape')})
                        for key in (profile.target, profile.alias))
        require(schemas == profile.schemas, 'NumLock firmware schemas differ from measured BIOS profile')
    # Do not disclose maps for any other settings.
    return {'value': pairs[profile.target][0]['question']['answer'],
            'alias_schema': result[profile.alias][1]['field_schema_digest'],
            'target_schema': result[profile.target][1]['field_schema_digest']}


def read_store(profile):
    index = access.variable_index(siliconhelm.SYS/'firmware/efi/efivars')
    require(index and len(index.get(STORE, [])) == 1, 'Exact existing Setup variable unavailable')
    path = index[STORE][0]
    before = fields.read_variable(path, profile.size)
    require(before == fields.read_variable(path, profile.size), 'Setup changed during repeated reads')
    data, meta = before
    require(meta['attribute_mask'] == 7 and meta['nonvolatile'] is True
            and meta['runtime_access'] is True and meta['filesystem_readonly'] is False
            and meta['file_mode_has_write_bit'] is True
            and meta['authenticated_write_attribute'] is False
            and meta['immutable_file_flag'] is True,
            'Expected existing nonvolatile Setup and immutable protection not observed')
    return data, meta


def bios_baseline(root):
    """Reject a scope that would make the intended Off state look like drift."""
    from siliconhelm_bootcheck import baseline
    pointer, known = baseline(root)
    require(pointer is not None and known is not None, 'Operator-confirmed BIOS baseline required')
    # Check the filters as well as entries, even unknown or omitted
    # observations. Never silently exempt a changed target from the baseline.
    ids = {f'{FORMSET}:{key[1]}'.casefold() for p in PROFILES.values() for key in (p.target, p.alias)}
    name = OPTION_NAME.casefold()
    require(not any(f.casefold() in name for f in known['filters'])
            and not any((entry.get('id') or '').casefold() in ids
                        or entry['name'].strip().casefold() == name for entry in known['entries']),
            'BIOS baseline includes NumLock; use an independently confirmed scope excluding NumLock before preparing')
    return pointer, known


def evidence_identities(root):
    """Read current validated pointers/configuration, not cached observations."""
    pointer, _ = bios_baseline(root)
    cfg = health.policy(root)
    runtime = live.baseline(root)
    require(cfg is not None and runtime is not None, 'Configured health and runtime baseline required')
    return {'bios_baseline': snapshots.digest(pointer), 'runtime_baseline': snapshots.digest(runtime),
            'health_policy': snapshots.digest(cfg)}


def revalidate_evidence(root, observed):
    require(evidence_identities(root) == {key: observed.get(key) for key in EVIDENCE_KEYS},
            'Health policy or baseline identity changed; no write attempted')


def observation(root):
    pointer, known = bios_baseline(root)
    platform = snapshots.hardware()
    profile = platform_profile(platform)
    require(known['hardware_fingerprint'] == snapshots.digest(platform),
            'BIOS baseline predates current hardware or firmware; review and recapture baselines')
    boot = trial.boot_id()
    reviewed_backend()
    scan, rescanned = [], []
    rows, _ = config.collect_rows(dependency_metadata=True, trial_scan=scan)
    repeated, _ = config.collect_rows(dependency_metadata=True, trial_scan=rescanned)
    alias = alias_evidence(rows, repeated, scan, rescanned, profile)
    data, meta = read_store(profile)
    require(data[4] == OPTIONS[alias['value']], 'Ordinary backend and candidate byte disagree')
    for source in (rows, repeated):
        comparison = snapshots.diff(known, snapshots.observe(source, known['filters'], platform))
        require(comparison['unchanged'] > 0 and not comparison['changed'] and comparison['unchanged'] == sum(
                    r['comparable'] for r in known['entries']),
                'Previously comparable BIOS baseline no longer matches')
    policy = health.check(root)
    runtime = live.check(root)
    require(policy.get('policy_digest') and policy.get('checks'), 'Health policy evidence unavailable')
    require(runtime.get('severity') == 'notice' and not runtime.get('changed')
            and runtime.get('unchanged', 0) > 0 and not runtime.get('coverage_lost'),
            'Runtime baseline drift or insufficient coverage')
    require(platform == snapshots.hardware() and boot == trial.boot_id(),
            'Hardware or boot changed during trial observation')
    reviewed_backend()
    # Full other-byte fingerprint only in private journal; raw Setup bytes
    # never leave process memory, never become a raw restore file.
    observed = {**alias, 'bios_version': platform['board']['bios_version'], 'hardware': snapshots.digest(platform), 'boot': boot,
            'health_policy': policy['policy_digest'], 'runtime_baseline': runtime.get('baseline_digest'),
            'bios_baseline': snapshots.digest(pointer),
            'other_bytes': hashlib.sha256(data[:4]+data[5:]).hexdigest(),
            'attributes': meta['attribute_mask']}
    revalidate_evidence(root, observed)
    if policy.get('policy_passed') is not True:
        failed = sorted(k for k, v in policy['checks'].items() if v['state'] != 'pass')
        require(failed, 'Inconsistent health check evidence')
        raise HealthPending(observed, failed)
    return observed, data


def read(root):
    try:
        record = snapshots.read_private(root/FILE)
    except FileNotFoundError:
        return None
    require(isinstance(record, dict) and record.get('schema') == 1 and record.get('state') in STATES
            and isinstance(record.get('initial'), dict) and isinstance(record.get('last'), dict)
            and isinstance(record.get('history'), list) and len(record['history']) <= 20
            and record['history'] and record['history'][-1] == record['state'],
            'Malformed physical NumLock journal')
    for obs in (record['initial'], record['last']):
        require(isinstance(obs.get('bios_version', '1.91'), str)
                and obs.get('bios_version', '1.91') in PROFILES and obs.get('value') in OPTIONS and isinstance(obs.get('boot'), str)
                and obs.get('attributes') == 7
                and all(isinstance(obs.get(k), str) and re.fullmatch(r'[0-9a-f]{64}', obs[k])
                        for k in ('hardware','other_bytes','alias_schema','target_schema',
                                  'health_policy','runtime_baseline','bios_baseline')),
                'Malformed physical trial observation')
    prefix = ['prepared', 'calibrated', 'write interrupted', 'calibration restoration written',
              'calibration restored', 'write interrupted', 'alternate written', 'alternate persisted',
              'write interrupted', 'original written', 'complete']
    history = record['history']
    normal = history[:-1] if history[-1] == 'quarantined' else history
    require(normal and normal == prefix[:len(normal)], 'Invalid physical trial phase sequence')
    last_phase = next(p for p in reversed(normal) if p != 'write interrupted')
    require(record['last']['value'] == ('Off' if last_phase in ('calibrated','alternate written','alternate persisted')
                                        else 'On'), 'Invalid physical trial phase value')
    require(record['initial']['value'] == 'On' and compatible(record, record['last']),
            'Incompatible physical trial journal')
    return record


def differences(record, obs):
    keys = ('hardware', 'other_bytes', 'alias_schema', 'target_schema', 'health_policy',
            'runtime_baseline', 'bios_baseline', 'attributes')
    changed = [k for k in keys if obs.get(k) != record['initial'].get(k)]
    if obs.get('bios_version', '1.91') != record['initial'].get('bios_version', '1.91'):
        changed.append('bios_version')
    return changed


def compatible(record, obs):
    return not differences(record, obs)


def summary(record):
    state = record['state'] if record else 'not prepared'
    history = record['history'] if record else []
    return {'mode': 'experimental physical NumLock trial', 'state': state,
            'reason': record.get('reason') if record else None,
            'legacy_observation_recovered': bool(record and 'legacy_quarantine' in record),
            'last_observed': record['last']['value'] if record else None,
            'linux_write_and_persistence_observed': 'calibration restored' in history,
            'write_attempt_recorded': 'write interrupted' in history,
            'immediate_readback_observed': any(p in history for p in BOOTS),
            'linux_alternate_and_restoration_persisted': state == 'complete',
            'admin_access_verified': False, 'restore_supported': False, 'write_allowed': False,
            'next_action': {'prepared':'Change NumLock to Off in physical BIOS, save and boot Linux; then calibrate.',
                            'calibrated':'Explicitly write On (original) from Linux.',
                            'calibration restored':'First Linux write persisted. Optionally run the Linux-only alternate/restore cycle.',
                            'alternate persisted':'Explicitly restore On from Linux.',
                            'complete':'No more writes; original observed after reboot.',
                            'quarantined':'Review locally; restore via BIOS if necessary. No automatic retry.',
                            'write interrupted':'Do not retry; check BIOS and immutable protection locally.'}.get(
                                state, 'Reboot manually and observe' if state in BOOTS else 'Prepare first')}


def save(root, record, state, obs=None):
    updated = {**record, 'state': state, 'last': obs if obs is not None else record['last'],
               'history': [*record['history'], state]}
    snapshots.save_private(root/FILE, updated, replace=True)
    return updated


def quarantine(root, record, reason):
    return summary(save(root, {**record, 'reason': reason}, 'quarantined'))


def prepare(root, recovery, backend_confirmed):
    require(recovery and backend_confirmed, 'Explicit physical recovery and reviewed backend confirmation required')
    require(read(root) is None, 'Physical trial journal already exists; no automatic replacement')
    require(all(r['state'] == 'restoration observed across boots' for r in trial.list_records(root)),
            'Review previous external trials before physical trial')
    obs, _ = observation(root)
    require(obs['value'] == 'On' and obs.get('runtime_baseline'), 'Expected original On and a runtime baseline')
    record = {'schema':1, 'state':'prepared', 'initial':obs, 'last':obs, 'history':['prepared']}
    snapshots.save_private(root/FILE, record)
    return summary(record)


def calibrate(root, record, confirmed):
    require(record['state'] == 'prepared' and confirmed,
            'Require explicit operator confirmation of BIOS-UI change to Off')
    obs, _ = observation(root)
    require(obs['boot'] != record['last']['boot'], 'Calibration requires a distinct Linux boot')
    if not compatible(record, obs) or obs['value'] != 'Off':
        return quarantine(root, record, 'Calibration value or reference evidence differs')
    return summary(save(root, record, 'calibrated', obs))


def verify_boot(record, obs, wanted):
    require(obs['boot'] != record['last']['boot'] and obs['boot'] == trial.boot_id(),
            'Unexpected post-write boot identity')
    changed = differences(record, obs)
    require(not changed, 'Post-boot evidence differs: ' + ', '.join(changed))
    require(obs['value'] == wanted, 'Post-boot NumLock value differs')


def observe(root, record):
    state = record['state']
    require(state in BOOTS, 'No pending write persistence check')
    if trial.boot_id() == record['last']['boot']:
        return {**summary(record), 'waiting_for_distinct_boot': True}
    wanted, next_state = BOOTS[state]
    try:
        try:
            obs, _ = observation(root)
        except HealthPending as exc:
            # Health can delay observation only after all other evidence matches.
            verify_boot(record, exc.observed, wanted)
            return {**summary(record), 'health_pending': True, 'reason': str(exc),
                    'next_action': 'Resolve health checks and repeat numlock-observe without rebooting.'}
        verify_boot(record, obs, wanted)
    except ERRORS as exc:
        return quarantine(root, record, failure(exc))
    return summary(save(root, record, next_state, obs))


def diagnose(root, record):
    result = {**summary(record), 'mode': 'read-only NumLock diagnosis'}
    try:
        obs, _ = observation(root)
    except HealthPending as exc:
        obs = exc.observed
        result.update(health_pending=True, diagnostic_error=str(exc))
    except ERRORS as exc:
        return {**result, 'diagnostic_error': failure(exc)}
    phase = record['history'][-2] if record['state'] == 'quarantined' else record['state']
    expected = BOOTS.get(phase, (None,))[0]
    if expected is not None:
        result.update(expected_value=expected, value_matches=obs['value'] == expected)
    return {**result, 'current_value': obs['value'], 'compatible': compatible(record, obs),
            'differences': differences(record, obs), 'different_boot': obs['boot'] != record['last']['boot']}


def recover(root, record, confirmed):
    # v0.4.25 lost the reason. Require independent operator review of the
    # original failure and restrict this exception to the first On readback.
    require(confirmed and record['state'] == 'quarantined' and set(record) == {'schema', 'state', 'history', 'initial', 'last'}
            and record['history'] == ['prepared', 'calibrated', 'write interrupted',
                                      'calibration restoration written', 'quarantined']
            and record['last'].get('bios_version') == '1.E0',
            'Only a confirmed legacy 1.E0 first restoration quarantine is eligible')
    boots = [record[k]['boot'] for k in ('initial', 'last')]
    require(all(str(uuid.UUID(b)) == b for b in boots) and boots[0] != boots[1],
            'Invalid legacy boot sequence')
    require(all(r['state'] == 'restoration observed across boots' for r in trial.list_records(root)),
            'Review other external trials before recovery')
    obs, _ = observation(root)
    verify_boot(record, obs, 'On')
    require(obs['boot'] not in boots and read(root) == record, 'Stale recovery evidence')
    revalidate_evidence(root, obs)
    # Atomically preserve the complete original journal alongside the
    # reconciled sequence. No transition back to a pending write.
    reconciled = {**record, 'history': record['history'][:-1], 'legacy_quarantine': record}
    return summary(save(root, reconciled, 'calibration restored', obs))


def invoke_backend(path, proposed, profile):
    require(proposed in OPTIONS, 'Unsupported experimental value')
    # No caller-controlled backend environment, shell or output forwarding.
    result = subprocess.run([str(path), 'hii', 'set', '--question-id', profile.selector, '--json', proposed],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=120, check=False,
                            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL':'C', 'HOME':'/root'})
    require(result.returncode == 0, 'External backend refused or failed')


def apply(root, record, confirmed, requested_expected, requested_value):
    require(confirmed and record['state'] in WRITES,
            'No eligible phase or explicit write confirmation missing')
    expected, proposed, next_state = WRITES[record['state']]
    require((requested_expected, requested_value) == (expected, proposed),
            'Requested current/next values do not match the journal phase')
    require(all(r['state'] == 'restoration observed across boots' for r in trial.list_records(root)),
            'Review other external trials before physical write')
    obs, before = observation(root)
    require(compatible(record, obs) and obs['value'] == expected
            and obs['boot'] == record['last']['boot'],
            'Stale or changed pre-write observation; no write attempted')
    path = reviewed_backend()
    # Record interruption before the last check and before invoking the
    # external mutator. No automatic retry, even if the write might not run.
    record = save(root, record, 'write interrupted')
    stage = 'final pre-write check'
    try:
        require(reviewed_backend() == path, 'Backend changed immediately prior to write')
        revalidate_evidence(root, obs)
        profile = PROFILES[obs['bios_version']]
        require(read_store(profile)[0] == before and trial.boot_id() == obs['boot'],
                'Pre-write variable or boot changed')
        # Exactly one normal-mode HII question, fixed labels, no --include,
        # --access-level, unsafe flag, volatile write or raw file editing.
        stage = 'backend'
        invoke_backend(path, proposed, profile)
        stage = 'immediate readback'
        after, raw = observation(root)
        want = before[:4] + bytes([OPTIONS[proposed]]) + before[5:]
        require(raw == want and compatible(record, after) and after['value'] == proposed
                and after['boot'] == obs['boot'], 'Unexpected readback or immutable protection')
    except ERRORS + (subprocess.TimeoutExpired,) as exc:
        return quarantine(root, record, stage + ': ' + failure(exc))
    return summary(save(root, record, next_state, after))


def advisory(root):
    try:
        record = read(root)
        state = record['state'] if record else 'not prepared'
        return {'state':state, 'severity':'notice' if state in ('not prepared','complete','calibration restored') else 'warning'}
    except ERRORS:
        return {'state':'physical trial journal unavailable','severity':'warning'}


def command(root, args):
    with trial.lock(root):
        action = args.snapshot_action
        if action == 'numlock-check':
            obs, _ = observation(root)
            return {'mode': 'read-only NumLock profile and baseline check',
                    'bios_version': obs['bios_version'], 'value': obs['value'],
                    'write_allowed': False}
        if action == 'numlock-prepare':
            return prepare(root, args.confirm_recovery, args.confirm_backend)
        record = read(root)
        if action == 'numlock-status':
            return summary(record)
        require(record is not None, 'Prepare the physical trial first')
        if action == 'numlock-diagnose':
            return diagnose(root, record)
        if action == 'numlock-recover':
            return recover(root, record, args.confirm_legacy_observation)
        if action == 'numlock-calibrate':
            return calibrate(root, record, args.confirm_bios_change)
        if action == 'numlock-write':
            return apply(root, record, args.confirm_write, args.expect, args.value)
        if action == 'numlock-observe':
            return observe(root, record)
        raise ValueError('Unknown NumLock trial command')
