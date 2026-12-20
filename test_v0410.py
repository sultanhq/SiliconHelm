# SPDX-License-Identifier: GPL-3.0-or-later
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import siliconhelm_livebaseline as live
import siliconhelm_snapshot as snapshots
import siliconhelm_bootcheck as boot
from test_v048 import fixture, observe
from test_v049 import BOOT


def observation(fields, fingerprint='a'*64):
    return {'schema': 1, 'hardware_fingerprint': fingerprint, 'fields': fields}


class RuntimeBaselineTests(unittest.TestCase):
    def test_only_stable_runtime_limits_and_configured_memory_rate(self):
        # Arrange
        packages = [{'zone': 'intel-rapl:0', 'name': 'package-0', 'enabled': 1,
                     'constraints': [{'id': 'constraint_0', 'name': 'long_term', 'power_limit_uw': 65000000,
                                      'time_window_us': 8000000},
                                     {'id': 'constraint_1', 'name': 'short_term', 'power_limit_uw': 90000000,
                                      'time_window_us': 2440}]}]
        policies = [{'policy': 'policy0', 'cpus': [0, 1], 'scaling_driver': 'intel_pstate',
                     'scaling_min_freq': '800000', 'scaling_max_freq': '4300000', 'scaling_cur_freq': '1800000'}]
        dimms = [{'Locator': 'A1', 'Configured Memory Speed': '2133 MT/s', 'Speed': '3200 MT/s'},
                 {'Locator': 'B1', 'Configured Memory Speed': 'Unknown'}]
        # Act
        fields = live.observe(packages, policies, 0, None, dimms)
        # Assert
        self.assertEqual(fields[live.key('smbios', 'A1', 'configured_speed_mts')], 2133)
        self.assertIsNone(fields[live.key('smbios', 'B1', 'configured_speed_mts')])
        self.assertIn(65000000, fields.values())
        self.assertIn(90000000, fields.values())
        self.assertIn(2440, fields.values())
        self.assertNotIn(1800000, fields.values())
        self.assertNotIn(3200, fields.values())

    def test_drift_and_unknown_are_distinct(self):
        # Arrange
        old = observation({'pl1': 65, 'pl2': 90, 'ram': 2133, 'boost': None})
        new = observation({'pl1': 70, 'pl2': 90, 'ram': None, 'boost': 1})
        # Act
        report = live.diff(old, new)
        # Assert
        self.assertEqual(report['state'], 'runtime drift detected')
        self.assertEqual(report['changed'], [{'field': 'pl1', 'before': 65, 'after': 70}])
        self.assertEqual(report['unchanged'], 1)
        self.assertEqual(report['coverage_lost'], ['ram'])
        self.assertEqual(report['newly_observed'], ['boost'])
        self.assertFalse(report['write_allowed'])

    def test_hardware_mismatch_and_reduced_coverage(self):
        # Arrange
        a = observation({'pl1': 65, 'ram': 2133})
        # Act
        changed = live.diff(a, observation({'pl1': 70, 'ram': 2133}, 'b'*64))
        partial = live.diff(a, observation({'pl1': 65, 'ram': None}))
        # Assert
        self.assertEqual(changed['changed'], [])
        self.assertIn('hardware or firmware changed', changed['state'])
        self.assertEqual(partial['state'], 'runtime coverage reduced')
        self.assertEqual(partial['severity'], 'warning')

    def test_baseline_explicit_stable_private_and_never_silently_replaced(self):
        # Arrange
        old = observation({'pl1': 65, 'ram': None})
        new = observation({'pl1': 70, 'ram': None})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(live, 'collect', side_effect=[old, new]) as collect:
                # Act / Assert
                with self.assertRaises(ValueError):
                    live.designate(root, False)
                collect.assert_not_called()
                with self.assertRaisesRegex(ValueError, 'unstable'):
                    live.designate(root, True)
                self.assertFalse((root/live.FILE).exists())
            with patch.object(live, 'collect', return_value=old):
                # Act
                live.designate(root, True)
                # Assert
                self.assertEqual((root/live.FILE).stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    live.designate(root, True)
            with patch.object(live, 'collect', return_value=new):
                # Act
                report = live.check(root)
                # Assert
                self.assertEqual(report['changed'][0]['before'], 65)
                self.assertEqual(live.baseline(root)['observation'], old)

    def test_missing_runtime_baseline_does_not_collect(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp, patch.object(live, 'collect') as collect:
            # Act
            result = live.check(Path(tmp))
            # Assert
            self.assertEqual(result['state'], 'runtime baseline not configured')
            collect.assert_not_called()

    def test_boot_warning_is_separate_and_value_free(self):
        # Arrange
        old = observe([fixture()])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots.save_private(root/'known.json', old)
            snapshots.save_private(root/'baseline.json', {'label': 'known', 'snapshot_hash': snapshots.digest(old),
                                                           'operator_confirmed': True})
            with patch.object(live, 'collect', return_value=observation({'pl1': 65000000})):
                live.designate(root, True)
            with patch.object(live, 'collect', return_value=observation({'pl1': 68000000})), patch.object(
                boot, 'boot_id', return_value=BOOT
            ), patch.object(snapshots, 'collect', return_value=old):
                # Act
                summary = boot.check(root)
                report = boot.status(root)
                # Assert
                self.assertEqual(summary['status'], 'baseline matched')
                self.assertEqual(summary['severity'], 'warning')
                self.assertEqual(summary['runtime']['changed_count'], 1)
                self.assertNotIn('68000000', json.dumps(summary))
                self.assertTrue(report['current_runtime_baseline'])
                self.assertEqual(report['report']['runtime']['changed'][0]['after'], 68000000)

    def test_duplicate_runtime_fields_refused(self):
        # Arrange
        row = {'Locator': 'A1', 'Configured Memory Speed': '2133 MT/s'}
        # Act / Assert
        with self.assertRaisesRegex(ValueError, 'Ambiguous'):
            live.observe([], [], None, None, [row, row])


if __name__ == '__main__':
    unittest.main()
