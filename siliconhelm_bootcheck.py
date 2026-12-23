# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in boot observation. No firmware writes, health assertions or auto-restore."""
import fcntl
import os
import uuid
import time

import siliconhelm
import siliconhelm_snapshot as snapshots
import siliconhelm_livebaseline as live
import siliconhelm_health as health

REPORT = '.boot-check.json'
ERRORS = (siliconhelm.SiliconHelmError, OSError, ValueError, KeyError, TypeError)


def boot_id():
    raw = siliconhelm.read(siliconhelm.PROC/'sys/kernel/random/boot_id')
    if not raw:
        raise ValueError('Linux boot identifier unavailable')
    return str(uuid.UUID(raw))


def baseline(root):
    pointer = snapshots.baseline_pointer(root)
    if pointer is None:
        return None, None
    old = snapshots.load(root, pointer['label'])
    if snapshots.digest(old) != pointer['snapshot_hash']:
        raise ValueError('Baseline snapshot changed; refuse comparison')
    if not old['hardware'].get('complete') or not any(r['comparable'] for r in old['entries']):
        raise ValueError('Baseline has no compatible observations')
    return pointer, old


def classify(report, expected):
    if report['changed']:
        return 'drift detected', 'warning'
    if report['state'] not in ('compared', 'partial comparison'):
        return 'comparison unavailable', 'warning'
    if report['unchanged'] < expected:
        return 'baseline coverage reduced', 'warning'
    if report['state'] == 'partial comparison':
        return 'baseline matched within partial scope', 'notice'
    return 'baseline matched', 'notice'


def check(root):
    # Directory flock prevents overlapping manual/service checks. No extra lockfile.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Only defer a busy directory lock. Never swallow errors from the
        # actual inventory, report publication or other service operations.
        for attempt in range(31):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if attempt == 30:
                    return {'status': 'check skipped: recovery lock busy', 'severity': 'warning',
                            'health_verified': False, 'write_allowed': False, 'restore_supported': False}
                time.sleep(1)
        result = {'schema': 1, 'boot_id': boot_id(), 'checked_utc': snapshots.now(),
                  'status': 'check running or interrupted', 'severity': 'warning',
                  'baseline_digest': None, 'comparison': None,
                  'health_verified': False, 'write_allowed': False, 'restore_supported': False}
        path = root/REPORT
        snapshots.save_private(path, result, replace=True)
        try:
            pointer, old = baseline(root)
        except ERRORS:
            result['status'] = 'baseline unavailable or invalid'
        else:
            if pointer is None:
                result['status'] = 'no operator-confirmed baseline'
            else:
                result['baseline_digest'] = snapshots.digest(pointer)
                try:
                    report = snapshots.diff(old, snapshots.collect(old['filters']))
                except ERRORS:
                    result['status'] = 'inventory unavailable'
                else:
                    try:
                        # Re-read both pointer and snapshot; never compare against a replaced baseline.
                        fresh_pointer, _ = baseline(root)
                        if fresh_pointer != pointer:
                            raise ValueError('Baseline replaced')
                    except ERRORS:
                        result['status'] = 'baseline changed during check'
                    else:
                        result['comparison'] = report
                        expected = sum(r['comparable'] for r in old['entries'])
                        result['status'], result['severity'] = classify(report, expected)
                        result['baseline_comparables'] = expected
                        # Count only actual comparable differences; partial scope never proves reset.
                        count = len(report['changed'])
                        result['broad_observed_drift'] = count >= 5 and count * 2 >= expected
        result['runtime'] = live.check(root)
        # Keep persistent comparison status separate; any runtime warning raises journal priority.
        if result['runtime']['severity'] == 'warning':
            result['severity'] = 'warning'
        result['health'] = health.check(root)
        if result['health']['severity'] == 'warning':
            result['severity'] = 'warning'
        import siliconhelm_trial
        result['trials'] = siliconhelm_trial.advisory(root)
        import siliconhelm_numlock
        result['trials']['physical_numlock'] = siliconhelm_numlock.advisory(root)
        if result['trials']['physical_numlock']['severity'] == 'warning':
            result['trials']['severity'] = 'warning'
        if result['trials']['severity'] == 'warning':
            result['severity'] = 'warning'
        result['checked_utc'] = snapshots.now()
        snapshots.save_private(path, result, replace=True)
        return summary(result)
    finally:
        os.close(fd)


def summary(result):
    """Journal-safe status: no setting values, IDs, baseline labels or raw errors."""
    comparison = result.get('comparison') or {}
    runtime = live.summary(result.get('runtime', {'state': 'runtime not checked', 'severity': 'notice'}))
    health_summary = health.summary(result.get('health', health.unavailable('health not checked', 'notice')))
    return {'status': result['status'], 'severity': result['severity'], 'runtime': runtime,
            'health': health_summary, 'trials': result.get('trials'),
            'unchanged': comparison.get('unchanged', 0),
            'changed_count': len(comparison.get('changed', [])),
            'unknown_count': len(comparison.get('unknown', [])),
            'comparison_state': comparison.get('state'),
            'suspected_reset': comparison.get('suspected_reset', False),
            'broad_observed_drift': result.get('broad_observed_drift', False),
            'next_action': ('Review changed settings against known-good baseline; do not auto-restore.'
                            if comparison.get('changed') else
                            'Review live runtime changes or reduced coverage; no firmware restoration.'
                            if runtime['severity'] == 'warning' else
                            'Review configured Linux health checks.' if health_summary['severity'] == 'warning' else
                            'Review pending or quarantined external trials; no automatic restoration.'
                            if (result.get('trials') or {}).get('severity') == 'warning' else
                            'Review unavailable or reduced evidence.' if result['severity'] == 'warning'
                            else 'No action on observed values; unknown settings remain unverified.'),
            'health_verified': False, 'write_allowed': False, 'restore_supported': False}


def status(root):
    try:
        result = snapshots.read_private(root/REPORT)
    except FileNotFoundError:
        return {'status': 'no boot check recorded', 'current_boot': False, 'current_baseline': False,
                'health_verified': False, 'write_allowed': False, 'restore_supported': False}
    if not isinstance(result, dict) or result.get('schema') != 1:
        raise ValueError('Invalid boot check report')
    try:
        pointer, _ = baseline(root)
        current_baseline = bool(pointer and snapshots.digest(pointer) == result.get('baseline_digest'))
    except ERRORS:
        current_baseline = False
    try:
        runtime_baseline = live.baseline(root)
        current_runtime_baseline = bool(runtime_baseline and snapshots.digest(runtime_baseline)
                                        == (result.get('runtime') or {}).get('baseline_digest'))
    except ERRORS:
        current_runtime_baseline = False
    try:
        cfg = health.policy(root)
        current_health_policy = bool(cfg and snapshots.digest(cfg) == (result.get('health') or {}).get('policy_digest'))
    except ERRORS:
        current_health_policy = False
    return {'current_boot': result.get('boot_id') == boot_id(), 'current_baseline': current_baseline,
            'current_health_policy': current_health_policy,
            'current_runtime_baseline': current_runtime_baseline,
            'health_verified': False, 'write_allowed': False, 'restore_supported': False,
            'report': result}
