# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only provider interrogation and an explicit, tightly scoped trial preview.

Advertising a write command, a normal selectable candidate, or a Linux mode
bit is not proof that firmware accepts a change. No physical apply is exposed.
"""
import hashlib
import os
import re

import siliconhelm
import siliconhelm_config as config
import siliconhelm_evidence as evidence
import siliconhelm_fields as fields
import siliconhelm_firmware as firmware
import siliconhelm_snapshot as snapshots
import siliconhelm_trial as trial

# These are merely ordinary display/keyboard candidates to review manually.
# No boot order, security, hardware timing, voltage, fan or power limit tests.
TRIAL_NAMES = frozenset(('full screen logo display', 'full screen logo',
                         'boot logo display', 'boot logo',
                         'bootup numlock state', 'bootup numlock',
                         'boot numlock state', 'numlock state'))
DEFAULT_FILTERS = ('logo', 'numlock')
FLAGS = ('--question-id', '--json', '--access-level', '--include', '--expect',
         '--dry-run', '--allow-volatile', '--i-am-fine-to-brick-this-system')
ERRORS = (OSError, ValueError, siliconhelm.SiliconHelmError)


def advertised(text, flag):
    return bool(re.search(r'(?<![\w-])' + re.escape(flag) + r'(?![\w-])', text))


def backend_description():
    """Only fixed help/version invocations; never supply a setting or value."""
    result = {'state': 'backend unavailable', 'binary_sha256': None, 'version': None,
              'get_help': None, 'set_help': None, 'exact_selector_advertised': False,
              'admin_simulation_advertised': False, 'firmware_permission_verified': False,
              'write_allowed': False}
    try:
        path = firmware.trusted_backend()
        # Bound the hash read and compare before/after the help queries.
        def fingerprint():
            h = hashlib.sha256()
            with path.open('rb') as f:
                size = os.fstat(f.fileno()).st_size
                if not 0 < size <= 128 * 1024 * 1024:
                    raise ValueError('Unreasonable backend executable size')
                for block in iter(lambda: f.read(1024*1024), b''):
                    h.update(block)
            return h.hexdigest()
        before = fingerprint()
        try:
            version = siliconhelm.checked(str(path), '--version', timeout=15).strip()
            if re.fullmatch(r'[A-Za-z0-9 .+_-]{1,100}', version):
                result['version'] = version
        except ERRORS:
            pass
        for method in ('get', 'set'):
            try:
                help_text = siliconhelm.checked(str(path), 'hii', method, '--help', timeout=15)
            except ERRORS:
                continue
            result[method+'_help'] = {flag: advertised(help_text, flag) for flag in FLAGS}
        if fingerprint() != before:
            raise ValueError('Backend executable changed during observation')
        result['binary_sha256'] = before
        result['state'] = 'help capabilities observed' if result['set_help'] else 'write interface not advertised'
        result['exact_selector_advertised'] = all(
            (result[m+'_help'] or {}).get('--question-id') and (result[m+'_help'] or {}).get('--json')
            for m in ('get', 'set'))
        result['admin_simulation_advertised'] = bool((result['set_help'] or {}).get('--access-level'))
    except ERRORS:
        return {**result, 'state': 'backend unavailable or changed', 'binary_sha256': None,
                'version': None, 'get_help': None, 'set_help': None,
                'exact_selector_advertised': False, 'admin_simulation_advertised': False}
    return result


def ordinary_name(name):
    return name.strip().casefold() in TRIAL_NAMES


def trial_candidates(rows, repeated, report):
    """Report exact ordinary setting names, even if blocked; no apply token."""
    pairs = fields.unique_pair(rows, repeated)
    candidates = []
    for item in report['questions']:
        if item['scope'] != 'matched question' or not ordinary_name(item['name']):
            continue
        blockers = []
        field = item.get('field') or {}
        meta = item.get('store_evidence') or {}
        pair = None
        if item.get('id'):
            group, number = item['id'].rsplit(':', 1)
            pair = pairs.get((group, int(number)))
        options = []
        if pair:
            a, b = pair
            n = a['direct_native']
            q = a['question']
            flags = q.get('flags')
            nf = n.get('flags')
            if (not isinstance(flags, list) or set(flags)-{'RESET_REQUIRED'}
                    or type(nf) is not int or nf not in (0, 16)
                    or ('RESET_REQUIRED' in flags) != bool(nf & 16)):
                blockers.append('unsupported question flags')
            mapping = a.get('dependency_option_map')
            filtered = a.get('filtered_options')
            if (n.get('kind') == 'OneOf' and isinstance(mapping, dict)
                    and mapping == b.get('dependency_option_map')
                    and isinstance(filtered, list) and filtered == b.get('filtered_options')
                    and q['answer'] in filtered and mapping.get(q['answer']) == item['matching_encoded_value']
                    and item['matching_encoded_value'] is not None and field):
                # Require exactly two distinct known display/keyboard choices.
                if (len(filtered) == 2 and len(set(filtered)) == 2
                        and {v.casefold() for v in filtered} in ({'enabled', 'disabled'}, {'on', 'off'})):
                    for label in filtered:
                        value = mapping.get(label)
                        if (label != q['answer'] and type(value) is int
                                and 0 <= value < 1 << (field['width_if_standard'] * 8)
                                and value != item['matching_encoded_value']):
                            options.append({'value': label, 'candidate_encoding': value})
        else:
            blockers.append('no repeatable native identity')
        if (item['visibility'] != 'selectable candidate' or item['reference_context'] != 'normal'
                or item['matching_encoded_value'] is None):
            blockers.append('normal selectable field evidence unavailable')
        if meta.get('nonvolatile') is not True:
            blockers.append('nonvolatile storage not corroborated')
        if item.get('other_candidate_range_overlaps') != 0:
            blockers.append('overlap evidence unavailable or known overlap')
        if not options:
            blockers.append('no corroborated distinct ordinary alternate')
        route = item.get('write_route_assessment') or {}
        candidates.append({'id': item['id'], 'name': item['name'],
                           'original': item['normal_reported_value'], 'alternatives': options,
                           'field': field or None,
                           'candidate_evidence_complete': not blockers, 'candidate_blockers': blockers,
                           'file_level_barriers_observed': route.get('file_level_barriers_observed'),
                           'review_required': True, 'write_allowed': False})
    return candidates


def collect(filters=None):
    if os.geteuid() != 0:
        raise siliconhelm.SiliconHelmError('Run with sudo for read-only write readiness')
    filters = filters or DEFAULT_FILTERS
    platform = snapshots.hardware()
    if not platform.get('complete'):
        raise ValueError('Incomplete hardware identity')
    backend = backend_description()
    rows, _ = config.collect_rows(dependency_metadata=True)
    repeated, _ = config.collect_rows(dependency_metadata=True)
    report = fields.inventory(rows, repeated, filters, siliconhelm.SYS/'firmware/efi/efivars')
    if snapshots.hardware() != platform:
        raise ValueError('Hardware evidence changed during readiness investigation')
    return {'mode': 'read-only write readiness', 'hardware_fingerprint': snapshots.digest(platform),
            'backend': backend, 'fwupd': fields.provider_evidence(), 'fields': report,
            'ordinary_trial_candidates': trial_candidates(rows, repeated, report),
            'physical_write_verified': False, 'restore_supported': False, 'write_allowed': False,
            'note': 'Candidate evidence is not authorization, verified firmware routing or a recovery guarantee.'}


def preview(root, filters, guid, qid, expected, proposed):
    """Use the same real read/health checks as a trial, but create no record."""
    key = evidence.identity({'form_set_guid': guid, 'question_id': qid})
    if key is None or expected == proposed:
        raise ValueError('Require exact question identity and a distinct proposed value')
    ident = ':'.join(map(str, key))
    # Lock the same private directory as trial-begin, but do not promote a
    # baseline, create a trial, or make an authorization token.
    with trial.lock(root):
        if any(r['state'] not in trial.TERMINAL for r in trial.list_records(root)):
            raise ValueError('Another trial is pending; review it first')
        obs = trial.observation(root, snapshots.normalize_filters(filters), ident, proposed, True)
        target = trial.target(obs['firmware'], ident)
        if (not ordinary_name(target['name']) or target['observed'] != expected
                or not isinstance(expected, str) or not isinstance(proposed, str)
                or {expected.casefold(), proposed.casefold()} not in ({'enabled', 'disabled'}, {'on', 'off'})):
            raise ValueError('Require an exact ordinary display or keyboard enum with matching original')
        witness = obs['firmware']['field_witness']
        return {'mode': 'read-only external trial preview', 'id': ident, 'name': target['name'],
                'original': expected, 'proposed': proposed, 'field_witness': witness,
                'policy_passed': obs['health']['policy_passed'], 'boot_id': obs['boot_id'],
                'backend': backend_description(), 'trial_created': False,
                'operator_recovery_required': True, 'physical_write_verified': False,
                'restore_supported': False, 'write_allowed': False,
                'note': 'Review with maintainer and confirm physical recovery before trial-begin. No setting or firmware is modified.'}
