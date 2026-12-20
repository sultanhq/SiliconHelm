# SPDX-License-Identifier: GPL-3.0-or-later
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import siliconhelm_health as health
import siliconhelm_snapshot as snapshots
import siliconhelm_bootcheck as boot
from test_v049 import BOOT, observe, fixture

ARGS = dict(service=['ssh.service', 'docker.service'], max_cpu_temp_c=85,
            min_root_free_percent=10, min_memory_available_percent=10,
            min_uptime_seconds=120, replace=False)


class HealthTests(unittest.TestCase):
    def test_no_policy_does_not_query_system(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp, patch.object(health, 'manager_state') as manager:
            # Act
            result = health.check(Path(tmp))
            # Assert
            self.assertEqual(result['state'], 'health policy not configured')
            self.assertFalse(result['policy_passed'])
            manager.assert_not_called()

    def test_explicit_private_policy_and_replacement(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Act
            health.configure(root, SimpleNamespace(**ARGS))
            # Assert
            self.assertEqual((root/health.FILE).stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                health.configure(root, SimpleNamespace(**ARGS))
            health.configure(root, SimpleNamespace(**{**ARGS, 'replace': True, 'max_cpu_temp_c': 80}))
            self.assertEqual(health.policy(root)['max_cpu_temp_c'], 80)

    def test_policy_rejects_invalid_units_and_thresholds(self):
        # Arrange / Act / Assert
        with tempfile.TemporaryDirectory() as tmp:
            for changes in ({'service': ['*']}, {'service': ['--help.service']},
                            {'service': ['ssh.service', 'ssh.service']},
                            {'service': ['siliconhelm-boot-check.service']},
                            {'min_root_free_percent': 0}, {'max_cpu_temp_c': True}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    health.configure(Path(tmp), SimpleNamespace(**{**ARGS, **changes}))
            self.assertFalse((Path(tmp)/health.FILE).exists())

    def test_policy_pass_fail_unknown_and_no_global_health_claim(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            health.configure(root, SimpleNamespace(**ARGS))
            with patch.object(health, 'manager_state', return_value=('running', 'pass')), patch.object(
                health, 'service_state', return_value=({'ActiveState':'active'}, 'pass')
            ) as service, patch.object(health, 'uptime', return_value=300), patch.object(
                health, 'root_free', return_value=25
            ), patch.object(health, 'memory_available', return_value=20), patch.object(
                health, 'cpu_temp', return_value=55
            ) as temp:
                # Act
                passed = health.check(root)
                temp.return_value = None
                unknown = health.check(root)
                temp.return_value = 86
                failed = health.check(root)
                service.return_value = ({'ActiveState':'failed'}, 'fail')
                temp.return_value = 55
                failed_service = health.check(root)
                # Assert
                self.assertTrue(passed['policy_passed'])
                self.assertFalse(passed['health_verified'])
                self.assertEqual(unknown['state'], 'health evidence incomplete')
                self.assertEqual(failed['state'], 'configured health checks failed')
                self.assertEqual(failed_service['checks']['service:ssh.service']['state'], 'fail')
                self.assertFalse(failed_service['policy_passed'])
                self.assertFalse(failed_service['write_allowed'])

    def test_systemctl_read_only_state_parsing(self):
        # Arrange
        text = 'Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n'
        with patch.object(health.siliconhelm, 'checked', return_value=text) as checked:
            # Act
            _, state = health.service_state('ssh.service')
            # Assert
            self.assertEqual(state, 'pass')
            self.assertEqual(checked.call_args.args[:2], ('/usr/bin/systemctl','show'))
            self.assertEqual(checked.call_args.args[-2:], ('--','ssh.service'))
            checked.return_value = text.replace('ActiveState=active','ActiveState=failed')
            self.assertEqual(health.service_state('ssh.service')[1], 'fail')
            checked.return_value = 'ActiveState=active\n'
            self.assertEqual(health.service_state('ssh.service')[1], 'unknown')
            checked.return_value = 'degraded\n'
            self.assertEqual(health.manager_state(), ('degraded', 'fail'))

    def test_temperature_requires_intel_package_not_generic_sensor(self):
        # Arrange - two real-shaped synthetic hwmon devices and a generic sensor.
        with tempfile.TemporaryDirectory() as tmp:
            sys = Path(tmp)
            def device(index, name, label, reading):
                hw = sys/'class/hwmon'/f'hwmon{index}'
                hw.mkdir(parents=True)
                (hw/'name').write_text(name)
                (hw/'temp1_label').write_text(label)
                (hw/'temp1_input').write_text(reading)
                return hw
            device(0, 'coretemp', 'Package id 0', '51000')
            other = device(1, 'coretemp', 'Package id 1', '60000')
            device(2, 'acpitz', 'temp1', '97000')
            with patch.object(health.siliconhelm, 'SYS', sys):
                # Act / Assert - every discovered package must be readable.
                self.assertEqual(health.cpu_temp(), 60)
                (other/'temp1_input').write_text('malformed')
                self.assertIsNone(health.cpu_temp())
                (other/'temp1_input').unlink()
                self.assertIsNone(health.cpu_temp())
                (other/'temp1_input').write_text('60000')
                (other/'temp1_label').unlink()
                self.assertIsNone(health.cpu_temp())
                (other/'temp1_label').write_text('Package id 0')
                self.assertIsNone(health.cpu_temp())
                (other/'name').write_text('acpitz')
                self.assertEqual(health.cpu_temp(), 51)

    def test_empty_coretemp_device_cannot_establish_coverage(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            sys = Path(tmp)
            hw = sys/'class/hwmon/hwmon0'
            hw.mkdir(parents=True)
            (hw/'name').write_text('coretemp')
            with patch.object(health.siliconhelm, 'SYS', sys):
                # Act / Assert
                self.assertIsNone(health.cpu_temp())

    def test_replaced_policy_never_passes_stale_observations(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            health.configure(root, SimpleNamespace(**ARGS))
            old = health.policy(root)
            with patch.object(health, 'policy', side_effect=[old, {**old, 'max_cpu_temp_c':80}]), patch.object(
                health, 'manager_state', return_value=('running','pass')
            ), patch.object(health, 'service_state', return_value=({},'pass')), patch.object(
                health, 'threshold', return_value=(55,'pass')
            ):
                # Act
                result = health.check(root)
                # Assert
                self.assertEqual(result['state'], 'health policy changed during check')
                self.assertFalse(result['policy_passed'])

    def test_boot_health_warning_is_separate_and_journal_safe(self):
        # Arrange
        old = observe([fixture()])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots.save_private(root/'known.json', old)
            snapshots.save_private(root/'baseline.json', {'label':'known','snapshot_hash':snapshots.digest(old),
                                                           'operator_confirmed':True})
            health.configure(root, SimpleNamespace(**ARGS))
            cfg = health.policy(root)
            result = {**health.unavailable('configured health checks failed'),
                      'policy_digest': snapshots.digest(cfg),
                      'checks': {'service:private.service':{'value':'secret-state','state':'fail'}}}
            with patch.object(boot, 'boot_id', return_value=BOOT), patch.object(snapshots, 'collect', return_value=old), patch.object(
                health, 'check', return_value=result
            ):
                # Act
                summary = boot.check(root)
                status = boot.status(root)
                # Assert
                self.assertEqual(summary['status'], 'baseline matched')
                self.assertEqual(summary['severity'], 'warning')
                self.assertEqual(summary['health']['fail_count'], 1)
                self.assertNotIn('private.service', json.dumps(summary))
                self.assertNotIn('secret-state', json.dumps(summary))
                self.assertTrue(status['current_health_policy'])
                self.assertFalse(status['health_verified'])
                health.configure(root, SimpleNamespace(**{**ARGS, 'replace': True, 'max_cpu_temp_c': 80}))
                self.assertFalse(boot.status(root)['current_health_policy'])


if __name__ == '__main__':
    unittest.main()
