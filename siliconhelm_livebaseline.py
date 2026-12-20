# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only baseline of configured Linux runtime limits, separate from firmware."""
import json
from pathlib import Path
import re

import siliconhelm
import siliconhelm_runtime as runtime
import siliconhelm_snapshot as snapshots

FILE = '.runtime-baseline.json'
ERRORS = (siliconhelm.SiliconHelmError, OSError, ValueError, KeyError, TypeError)
STATIC_CONSTRAINTS = ('long_term', 'short_term', 'peak_power')


def number(value):
    if type(value) is int:
        return value if 0 <= value <= 10**20 else None
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,20}', value):
        return int(value)
    return None


def bit(value):
    value = number(value)
    return value if value in (0, 1) else None


def speed(value):
    # SMBIOS-reported configured transfer rate; not a measurement.
    match = re.fullmatch(r'([1-9][0-9]{0,6}) MT/s', value or '')
    return int(match[1]) if match else None


def key(*parts):
    return json.dumps(parts, ensure_ascii=True, separators=(',', ':'))


def observe(packages, policies, turbo, boost, dimms):
    fields = {}

    def add(value, *parts):
        k = key(*parts)
        if k in fields:
            raise ValueError('Ambiguous runtime field identity')
        fields[k] = value

    add(bit(turbo), 'cpu', 'intel_pstate', 'no_turbo')
    add(bit(boost), 'cpu', 'cpufreq', 'boost')
    for package in packages:
        prefix = ('rapl', package['zone'], package['name'])
        add(bit(package['enabled']), *prefix, 'enabled')
        for c in package['constraints']:
            if c['name'] not in STATIC_CONSTRAINTS:
                # No guess based on constraint number or vendor-specific names.
                continue
            add(number(c['power_limit_uw']), *prefix, c['name'], c['id'], 'power_limit_uw')
            add(number(c['time_window_us']), *prefix, c['name'], c['id'], 'time_window_us')
    for policy in policies:
        cpus = policy['cpus']
        driver = policy['scaling_driver']
        if not cpus or not driver:
            # No safe policy identity. Keep an explicit unknown instead.
            add(None, 'cpufreq-unidentified', policy['policy'])
            continue
        prefix = ('cpufreq', driver, ','.join(map(str, cpus)))
        for field in ('scaling_min_freq', 'scaling_max_freq'):
            v = number(policy[field])
            add(v if v and v > 0 else None, *prefix, field+'_khz')
    for d in dimms:
        if d.get('Locator'):
            add(speed(d.get('Configured Memory Speed')), 'smbios', d['Locator'], 'configured_speed_mts')
    return fields


def collect():
    before = snapshots.hardware()
    if not before['complete']:
        raise ValueError('Incomplete runtime hardware identity')
    sys = siliconhelm.SYS
    try:
        dimms = siliconhelm.parse_dimms(siliconhelm.checked('/usr/sbin/dmidecode', '-t', 'memory'),
                                       include_incomplete=True, include_serial=True)
        identity, complete = snapshots.dimm_identity(dimms, siliconhelm.read(Path('/etc/machine-id')))
        if not complete or identity != before['dimms']:
            raise ValueError('DIMM evidence changed during runtime observation')
    except (siliconhelm.SiliconHelmError, OSError):
        # Preserve expected slots as unknown rather than inventing a rate.
        dimms = [{'Locator': d['Locator']} for d in before['dimms']]
    fields = observe(runtime.package_limits(sys/'class/powercap'), siliconhelm.policies(),
                     runtime._number(sys/'devices/system/cpu/intel_pstate/no_turbo'),
                     runtime._number(sys/'devices/system/cpu/cpufreq/boost'), dimms)
    after = snapshots.hardware()
    if before != after:
        raise ValueError('Hardware changed during runtime observation')
    return {'schema': 1, 'hardware_fingerprint': snapshots.digest(before), 'fields': fields}


def validate(data):
    if (not isinstance(data, dict) or data.get('schema') != 1
            or not isinstance(data.get('hardware_fingerprint'), str)
            or not re.fullmatch(r'[0-9a-f]{64}', data['hardware_fingerprint'])
            or not isinstance(data.get('fields'), dict) or not data['fields']):
        raise ValueError('Invalid runtime observation')
    if any(not isinstance(k, str) or not k or (v is not None and number(v) != v)
           or (v is not None and type(v) is not int) for k, v in data['fields'].items()):
        raise ValueError('Invalid runtime observation fields')
    return data


def diff(old, current):
    old, current = validate(old), validate(current)
    report = {'mode': 'live runtime advisory', 'changed': [], 'unchanged': 0,
              'unknown': [], 'coverage_lost': [], 'newly_observed': [],
              'write_allowed': False, 'restore_supported': False}
    if old['hardware_fingerprint'] != current['hardware_fingerprint']:
        return {**report, 'state': 'hardware or firmware changed; recapture', 'severity': 'warning'}
    a, b = old['fields'], current['fields']
    for k in sorted(a.keys() | b.keys()):
        x, y = a.get(k), b.get(k)
        if x is None or y is None:
            report['unknown'].append(k)
            if x is not None:
                report['coverage_lost'].append(k)
            if x is None and y is not None:
                report['newly_observed'].append(k)
        elif x == y:
            report['unchanged'] += 1
        else:
            report['changed'].append({'field': k, 'before': x, 'after': y})
    if report['changed']:
        state, severity = 'runtime drift detected', 'warning'
    elif report['coverage_lost']:
        state, severity = 'runtime coverage reduced', 'warning'
    elif not report['unchanged']:
        state, severity = 'no comparable runtime observations', 'warning'
    elif report['unknown']:
        state, severity = 'runtime matched within partial scope', 'notice'
    else:
        state, severity = 'runtime matched', 'notice'
    return {**report, 'state': state, 'severity': severity}


def baseline(root):
    try:
        data = snapshots.read_private(root/FILE)
    except FileNotFoundError:
        return None
    if (not isinstance(data, dict) or data.get('operator_confirmed') is not True
            or data.get('observation_hash') != snapshots.digest(data.get('observation'))):
        raise ValueError('Invalid runtime baseline')
    validate(data['observation'])
    if not any(v is not None for v in data['observation']['fields'].values()):
        raise ValueError('Runtime baseline has no comparable evidence')
    return data


def designate(root, confirm, replace=False):
    with snapshots.recovery_lock(root):
        if not confirm:
            raise ValueError('Runtime baseline requires --confirm-healthy')
        first, second = validate(collect()), validate(collect())
        if first != second or not any(v is not None for v in first['fields'].values()):
            raise ValueError('Runtime observations are unstable or unavailable; refuse baseline')
        snapshots.save_private(root/FILE, {'operator_confirmed': True, 'confirmed_utc': snapshots.now(),
                               'observation': first, 'observation_hash': snapshots.digest(first)}, replace=replace)
        return {'status': 'runtime baseline saved', 'comparables': sum(v is not None for v in first['fields'].values()),
                'unknown': sum(v is None for v in first['fields'].values()), 'health_verified': False, 'write_allowed': False}


def check(root):
    try:
        old = baseline(root)
    except ERRORS:
        return {'state': 'runtime baseline invalid', 'severity': 'warning'}
    if old is None:
        return {'state': 'runtime baseline not configured', 'severity': 'notice'}
    d = snapshots.digest(old)
    try:
        report = diff(old['observation'], collect())
        if baseline(root) != old:
            return {'state': 'runtime baseline changed during check', 'severity': 'warning'}
        return {**report, 'baseline_digest': d}
    except ERRORS:
        return {'state': 'runtime observation unavailable', 'severity': 'warning', 'baseline_digest': d}


def summary(report):
    return {'state': report['state'], 'severity': report['severity'],
            'unchanged': report.get('unchanged', 0), 'changed_count': len(report.get('changed', [])),
            'unknown_count': len(report.get('unknown', [])), 'coverage_lost_count': len(report.get('coverage_lost', [])),
            'write_allowed': False, 'restore_supported': False}
