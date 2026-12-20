# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in, bounded Linux health observations. Not a stability or recovery guarantee."""
import math
import os
import re

import siliconhelm
import siliconhelm_snapshot as snapshots

FILE = '.health-policy.json'
ERRORS = (siliconhelm.SiliconHelmError, OSError, ValueError, KeyError, TypeError)
UNIT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,245}\.service')
BOUNDS = {'max_cpu_temp_c': (1, 150), 'min_root_free_percent': (1, 100),
          'min_memory_available_percent': (1, 100), 'min_uptime_seconds': (1, 86400)}


def validate(policy):
    if not isinstance(policy, dict) or policy.get('schema') != 1:
        raise ValueError('Invalid health policy schema')
    units = policy.get('services')
    if (not isinstance(units, list) or not 1 <= len(units) <= 16
            or any(not isinstance(x, str) or not UNIT.fullmatch(x)
                   or x == 'siliconhelm-boot-check.service' for x in units)
            or len(set(units)) != len(units)):
        raise ValueError('Select 1–16 unique explicit .service units; no glob or self-check')
    for name, (low, high) in BOUNDS.items():
        value = policy.get(name)
        if type(value) is not int or not low <= value <= high:
            raise ValueError('Invalid health threshold: ' + name)
    return policy


def policy(root):
    try:
        return validate(snapshots.read_private(root/FILE))
    except FileNotFoundError:
        return None


def configure(root, args):
    with snapshots.recovery_lock(root):
        value = validate({'schema': 1, 'services': sorted(args.service),
                          **{name: getattr(args, name) for name in BOUNDS}})
        snapshots.save_private(root/FILE, value, replace=args.replace)
        return {'state': 'health policy saved; not yet checked', 'policy': value,
                'policy_passed': False, 'health_verified': False, 'write_allowed': False}


def manager_state():
    raw = siliconhelm.checked('/usr/bin/systemctl', 'show', '--no-pager',
                               '--property=SystemState', '--value', timeout=5).strip()
    return (raw, 'pass' if raw == 'running' else 'fail' if raw in
            ('degraded', 'maintenance', 'stopping', 'starting', 'initializing') else 'unknown')


def service_state(unit):
    raw = siliconhelm.checked('/usr/bin/systemctl', 'show', '--no-pager',
                               '--property=Id,LoadState,ActiveState,SubState', '--', unit, timeout=5)
    values = {}
    for line in raw.splitlines():
        k, sep, v = line.partition('=')
        if not sep or k in values:
            return None, 'unknown'
        values[k] = v
    if not all(values.get(k) for k in ('Id', 'LoadState', 'ActiveState', 'SubState')):
        return None, 'unknown'
    # Aliases are legitimate: systemd may return a canonical Id rather than the requested name.
    load, active = values['LoadState'], values['ActiveState']
    if load == 'loaded' and active == 'active':
        state = 'pass'
    elif load in ('not-found', 'masked', 'error', 'bad-setting') or active in (
            'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'maintenance'):
        state = 'fail'
    else:
        state = 'unknown'
    return {k: values[k] for k in ('Id', 'LoadState', 'ActiveState', 'SubState')}, state


def uptime():
    raw = siliconhelm.read(siliconhelm.PROC/'uptime') or ''
    match = re.fullmatch(r'([0-9]+(?:\.[0-9]+)?)\s+[0-9]+(?:\.[0-9]+)?', raw)
    return float(match[1]) if match else None


def percent(available, total):
    if (type(available) is not int or type(total) is not int
            or not 0 <= available <= total or total <= 0):
        return None
    return 100 * available / total


def root_free():
    fs = os.statvfs('/')
    return percent(fs.f_bavail, fs.f_blocks)


def memory_available():
    mem = siliconhelm.meminfo()
    return percent(mem['MemAvailable'], mem['MemTotal'])


def cpu_temp():
    # Enumerate label and input names before reading. The generic sensors()
    # helper omits failed readings, which would hide lost package coverage.
    values = {}
    for hwmon in sorted((siliconhelm.SYS/'class/hwmon').glob('hwmon*')):
        if siliconhelm.read(hwmon/'name') != 'coretemp':
            continue
        channels = {m[1] for p in hwmon.iterdir()
                    if (m := re.fullmatch(r'(temp[0-9]+)_(?:label|input)', p.name))}
        package_seen = False
        for channel in sorted(channels):
            label = siliconhelm.read(hwmon/(channel+'_label'))
            if label is None:
                return None  # Cannot establish whether this is a package channel.
            match = re.fullmatch(r'Package id ([0-9]+)', label)
            if not match:
                continue
            package_seen = True
            package = int(match[1])
            raw = siliconhelm.read(hwmon/(channel+'_input'))
            if (package in values or raw is None
                    or not re.fullmatch(r'-?[0-9]{1,8}', raw)):
                return None
            value = int(raw)/1000
            if not -40 <= value <= 150:
                return None
            values[package] = value
        if not package_seen:
            return None
    return max(values.values()) if values else None


def threshold(read, limit, maximum=False):
    try:
        value = read()
    except ERRORS:
        value = None
    if type(value) not in (float, int) or not math.isfinite(value):
        return None, 'unknown'
    return value, 'pass' if (value <= limit if maximum else value >= limit) else 'fail'


def observation(value, state, **extra):
    return {'value': value, 'state': state, **extra}


def unavailable(state, severity='warning'):
    return {'state': state, 'severity': severity, 'policy_passed': False, 'checks': {},
            'health_verified': False, 'write_allowed': False, 'restore_supported': False}


def check(root):
    try:
        cfg = policy(root)
    except ERRORS:
        return unavailable('health policy invalid or unavailable')
    if cfg is None:
        return unavailable('health policy not configured', 'notice')
    checks = {}
    try:
        checks['systemd'] = observation(*manager_state())
    except ERRORS:
        checks['systemd'] = observation(None, 'unknown')
    for unit in cfg['services']:
        try:
            checks['service:'+unit] = observation(*service_state(unit))
        except ERRORS:
            checks['service:'+unit] = observation(None, 'unknown')
    for key, read, maximum in (
        ('min_uptime_seconds', uptime, False),
        ('min_root_free_percent', root_free, False),
        ('min_memory_available_percent', memory_available, False),
        ('max_cpu_temp_c', cpu_temp, True),
    ):
        checks[key] = observation(*threshold(read, cfg[key], maximum), threshold=cfg[key])
    try:
        if policy(root) != cfg:
            return unavailable('health policy changed during check')
    except ERRORS:
        return unavailable('health policy changed during check')
    states = {row['state'] for row in checks.values()}
    passed = states == {'pass'}
    state = ('configured health checks passed' if passed else
             'configured health checks failed' if 'fail' in states else 'health evidence incomplete')
    return {'state': state, 'severity': 'notice' if passed else 'warning', 'policy_passed': passed,
            'policy_digest': snapshots.digest(cfg), 'checks': checks, 'checked_utc': snapshots.now(),
            'health_verified': False, 'write_allowed': False, 'restore_supported': False,
            'note': 'Point-in-time selected Linux checks only; no app-level or stability guarantee.'}


def summary(report):
    checks = report.get('checks') or {}
    return {'state': report['state'], 'severity': report['severity'],
            'policy_passed': report['policy_passed'],
            **{state+'_count': sum(row['state'] == state for row in checks.values())
               for state in ('pass', 'fail', 'unknown')},
            'health_verified': False, 'write_allowed': False}
