# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import siliconhelm
import siliconhelm_bootcheck as boot
import siliconhelm_snapshot as snapshots
from test_v048 import fixture, observe

BOOT = '9a76e7f0-f4fb-47d2-bae9-ed36595d9d37'


class BootChecks(unittest.TestCase):
    def baseline(self, root, old):
        snapshots.save_private(root/'known.json', old)
        pointer = {'label': 'known', 'snapshot_hash': snapshots.digest(old),
                   'operator_confirmed': True, 'confirmed_utc': 'fixture'}
        snapshots.save_private(root/'baseline.json', pointer)
        return pointer

    def test_no_baseline_is_advisory_and_never_reads_firmware(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(boot, 'boot_id', return_value=BOOT), patch.object(snapshots, 'collect') as collect:
                # Act
                summary = boot.check(root)
                status = boot.status(root)
                # Assert
                self.assertEqual(summary['status'], 'no operator-confirmed baseline')
                self.assertEqual(summary['severity'], 'warning')
                self.assertFalse(summary['write_allowed'])
                self.assertFalse(status['current_baseline'])
                self.assertTrue(status['current_boot'])
                self.assertEqual((root/boot.REPORT).stat().st_mode & 0o777, 0o600)
                collect.assert_not_called()

    def test_partial_baseline_can_match_with_unknown_settings(self):
        # Arrange
        restricted = fixture(2)
        restricted['evidence_state'] = 'suppressed'
        old = observe([fixture(), restricted])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pointer = self.baseline(root, old)
            with patch.object(boot, 'boot_id', return_value=BOOT), patch.object(snapshots, 'collect', return_value=old):
                # Act
                summary = boot.check(root)
                status = boot.status(root)
                # Assert
                self.assertEqual(summary['status'], 'baseline matched within partial scope')
                self.assertEqual(summary['unchanged'], 1)
                self.assertEqual(summary['unknown_count'], 1)
                self.assertFalse(summary['health_verified'])
                self.assertTrue(status['current_boot'])
                self.assertTrue(status['current_baseline'])
                self.assertEqual(snapshots.read_private(root/'baseline.json'), pointer)

    def test_changes_alert_without_exposing_values_or_promoting(self):
        # Arrange
        old, new = observe([fixture()]), observe([fixture(answer='2400')])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pointer = self.baseline(root, old)
            with patch.object(boot, 'boot_id', return_value=BOOT), patch.object(snapshots, 'collect', return_value=new):
                # Act
                summary = boot.check(root)
                report = boot.status(root)['report']
                # Assert
                self.assertEqual(summary['status'], 'drift detected')
                self.assertEqual(summary['severity'], 'warning')
                self.assertEqual(summary['changed_count'], 1)
                self.assertNotIn('2400', json.dumps(summary))
                self.assertNotIn('Auto', json.dumps(summary))
                self.assertEqual(report['comparison']['changed'][0]['after'], '2400')
                self.assertEqual(snapshots.read_private(root/'baseline.json'), pointer)
                self.assertFalse(summary['restore_supported'])

    def test_broad_partial_drift_alert_does_not_claim_cmos_reset(self):
        # Arrange
        restricted = fixture(7)
        restricted['evidence_state'] = 'suppressed'
        old = observe([fixture(i) for i in range(1, 7)] + [restricted])
        new = observe([fixture(i, answer='2400') for i in range(1, 7)] + [restricted])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.baseline(root, old)
            with patch.object(boot, 'boot_id', return_value=BOOT), patch.object(snapshots, 'collect', return_value=new):
                # Act
                summary = boot.check(root)
                # Assert
                self.assertTrue(summary['broad_observed_drift'])
                self.assertFalse(summary['suspected_reset'])
                self.assertEqual(summary['changed_count'], 6)
                self.assertEqual(summary['severity'], 'warning')

    def test_lost_coverage_is_not_a_clean_match(self):
        # Arrange
        old = observe([fixture(1), fixture(2)])
        new = observe([fixture(1)])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.baseline(root, old)
            with patch.object(boot, 'boot_id', return_value=BOOT), patch.object(snapshots, 'collect', return_value=new):
                # Act
                summary = boot.check(root)
                # Assert
                self.assertEqual(summary['status'], 'baseline coverage reduced')
                self.assertEqual(summary['severity'], 'warning')

    def test_incompatible_platform_and_read_failure_are_warnings(self):
        # Arrange
        old = observe([fixture()])
        incompatible = observe([fixture()], {'complete': False})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.baseline(root, old)
            with patch.object(boot, 'boot_id', return_value=BOOT), patch.object(snapshots, 'collect', return_value=incompatible) as collect:
                # Act
                report = boot.check(root)
                collect.side_effect = siliconhelm.SiliconHelmError('private raw diagnostic')
                failure = boot.check(root)
                # Assert
                self.assertEqual(report['status'], 'comparison unavailable')
                self.assertEqual(failure['status'], 'inventory unavailable')
                self.assertNotIn('private raw diagnostic', json.dumps(boot.status(root)))

    def test_replaced_baseline_during_check_is_flagged(self):
        # Arrange
        old = observe([fixture()])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pointer = self.baseline(root, old)
            def replace(_):
                snapshots.save_private(root/'baseline.json', {**pointer, 'confirmed_utc': 'new'}, replace=True)
                return old
            with patch.object(boot, 'boot_id', return_value=BOOT), patch.object(snapshots, 'collect', side_effect=replace):
                # Act
                summary = boot.check(root)
                status = boot.status(root)
                # Assert
                self.assertEqual(summary['status'], 'baseline changed during check')
                self.assertFalse(status['current_baseline'])
                self.assertIsNone(status['report']['comparison'])

    def test_stale_report_and_interruption_are_visible(self):
        # Arrange
        old = observe([fixture()])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.baseline(root, old)
            with patch.object(boot, 'boot_id', return_value=BOOT) as bid, patch.object(snapshots, 'collect', return_value=old) as collect:
                # Act
                boot.check(root)
                bid.return_value = 'b3d9cf01-b647-458f-8ae3-2dcbf765cb8b'
                stale = boot.status(root)
                collect.side_effect = KeyboardInterrupt()
                with self.assertRaises(KeyboardInterrupt):
                    boot.check(root)
                interrupted = boot.status(root)
                # Assert
                self.assertFalse(stale['current_boot'])
                self.assertTrue(interrupted['current_boot'])
                self.assertEqual(interrupted['report']['status'], 'check running or interrupted')
                self.assertFalse(interrupted['health_verified'])

    def test_journal_output_is_single_sanitized_priority_line(self):
        # Arrange
        summary = {'status': 'drift detected', 'severity': 'warning'}
        with patch.object(snapshots, 'command', return_value=summary), contextlib.redirect_stdout(io.StringIO()) as output:
            # Act
            result = siliconhelm.main(['bios', 'snapshot', 'boot-check', '--journal'])
        # Assert
        self.assertEqual(result, 0)
        self.assertEqual(len(output.getvalue().splitlines()), 1)
        self.assertTrue(output.getvalue().startswith('<4>'))

    def test_boot_report_is_not_a_snapshot_label(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.baseline(root, observe([fixture()]))
            snapshots.save_private(root/boot.REPORT, {'schema': 1})
            with patch.object(snapshots, 'directory', return_value=root), patch.object(boot, 'boot_id', return_value=BOOT):
                # Act
                args = type('Args', (), {'snapshot_action': 'status'})()
                status = snapshots.command(args)
                # Assert
                self.assertEqual(status['snapshots'], ['known'])


if __name__ == '__main__':
    unittest.main()
