# SPDX-License-Identifier: GPL-3.0-or-later
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import siliconhelm_bootcheck as boot
import siliconhelm_numlock as nl
from test_v0424 import sample


class Coordination(unittest.TestCase):
    def test_busy_timer(self):
        # Arrange - independent file descriptors on the real recovery directory.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with nl.trial.lock(root), patch.object(boot.time, 'sleep') as wait:
                # Act - the timer races an ongoing manual observation.
                result = boot.check(root)
                # Assert - bounded deferral, no stale success or report replacement.
                self.assertEqual(result['severity'], 'warning')
                self.assertIn('busy', result['status'])
                self.assertFalse(result['write_allowed'])
                self.assertEqual(wait.call_count, 30)
                self.assertFalse((root / boot.REPORT).exists())

    def test_released_during_wait(self):
        # Arrange - simulate completion precisely during the retry interval.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner = nl.trial.lock(root)
            owner.__enter__()
            with patch.object(boot.time, 'sleep', side_effect=lambda _: owner.__exit__(None,None,None)), \
                    patch.object(boot, 'boot_id', return_value=str(uuid4())):
                # Act
                result = boot.check(root)
                # Assert
                self.assertEqual(result['status'], 'no operator-confirmed baseline')
                self.assertTrue((root / boot.REPORT).exists())

    def test_build_date(self):
        # Arrange
        board = dict(nl.BOARD, bios_version='1.E0', bios_date='04/22/2026')
        # Act
        profile = nl.platform_profile(dict(board=board, complete=True))
        # Assert
        self.assertIs(profile, nl.E0)
        with self.assertRaises(ValueError):
            nl.platform_profile(dict(board=dict(board, bios_date='04/21/2026'), complete=True))


class Persistence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / nl.FILE
        def obs():
            return dict(sample()[0], bios_version='1.E0', boot=str(uuid4()))
        self.now = obs()
        self.record = dict(schema=1, initial=obs(), last=obs(), state='quarantined',
                           history=['prepared','calibrated','write interrupted',
                                    'calibration restoration written','quarantined'])
        self.store()
        for obj, name, kwargs in (
            (nl, 'invoke_backend', dict(side_effect=AssertionError('unexpected writer'))),
            (nl, 'observation', dict(return_value=(self.now, b''))),
            (nl, 'evidence_identities', dict(return_value={k:self.now[k] for k in nl.EVIDENCE_KEYS})),
            (nl.trial, 'boot_id', dict(return_value=self.now['boot'])),
        ):
            context = patch.object(obj, name, **kwargs)
            self.addCleanup(context.stop)
            context.start()

    def store(self):
        nl.snapshots.save_private(self.path, self.record, replace=True)

    def run_action(self, name, confirm=True):
        return nl.command(self.root, SimpleNamespace(snapshot_action='numlock-'+name,
                                                    confirm_legacy_observation=confirm))

    def pending(self):
        self.record['history'].pop()
        self.record['state'] = self.record['history'][-1]
        self.store()

    def test_legacy_recovery_once(self):
        # Arrange
        before = self.path.read_bytes()
        # Act - independent diagnosis before journal-only recovery.
        report = self.run_action('diagnose')
        self.assertEqual(before, self.path.read_bytes())
        result = self.run_action('recover')
        # Assert - keep original evidence and advance only the observation.
        self.assertTrue(report['compatible'])
        self.assertEqual(result['state'], 'calibration restored')
        self.assertEqual(nl.read(self.root)['legacy_quarantine'], self.record)
        with self.assertRaises(ValueError):
            self.run_action('recover')

    def test_legacy_refusals(self):
        # Arrange - no confirmation, wrong boot, firmware drift or wrong value.
        before = self.path.read_bytes()
        for change in ({}, {'boot': self.record['last']['boot']}, {'value':'Off'},
                       {'other_bytes':'f'*64}, {'hardware':'f'*64}, {'attributes':6}):
            # Act and assert
            with patch.dict(self.now, change), self.assertRaises(ValueError):
                self.run_action('recover', bool(change))
            self.assertEqual(before, self.path.read_bytes())

    def test_interrupted_write_cannot_recover(self):
        # Arrange
        self.record['history'].pop(-2)
        self.record['last']['value'] = 'Off'
        self.store()
        # Act and assert
        with self.assertRaises(ValueError):
            self.run_action('recover')

    def test_health_wait_and_retry(self):
        # Arrange
        self.pending()
        before = self.path.read_bytes()
        # Act
        with patch.object(nl, 'observation', side_effect=nl.HealthPending(self.now, ['systemd'])):
            result = self.run_action('observe')
        # Assert
        self.assertTrue(result['health_pending'])
        self.assertEqual(before, self.path.read_bytes())
        self.assertEqual(self.run_action('observe')['state'], 'calibration restored')

    def test_health_cannot_hide_mismatch(self):
        # Arrange
        self.pending()
        self.now['other_bytes'] = 'b'*64
        # Act
        with patch.object(nl, 'observation', side_effect=nl.HealthPending(self.now, ['systemd'])):
            result = self.run_action('observe')
        # Assert
        self.assertEqual(result['state'], 'quarantined')
        self.assertIn('other_bytes', self.run_action('status')['reason'])
        with self.assertRaises(ValueError):
            self.run_action('recover')

    def test_diagnosis_health_and_wrong_value(self):
        # Arrange - a health check must not obscure a wrong stored value.
        self.now['value'] = 'Off'
        before = self.path.read_bytes()
        with patch.object(nl, 'observation', side_effect=nl.HealthPending(self.now, ['systemd'])):
            # Act
            result = self.run_action('diagnose')
            # Assert
            self.assertFalse(result['value_matches'])
            self.assertTrue(result['health_pending'])
            with self.assertRaises(nl.HealthPending):
                self.run_action('recover')
        self.assertEqual(before, self.path.read_bytes())

    def test_changed_policy_before_recovery(self):
        # Arrange
        before = self.path.read_bytes()
        with patch.object(nl, 'evidence_identities', return_value={}):
            # Act and assert
            with self.assertRaisesRegex(ValueError, 'baseline identity changed'):
                self.run_action('recover')
        self.assertEqual(before, self.path.read_bytes())

    def test_new_quarantine_is_terminal(self):
        # Arrange - v0.4.26 evidence errors cannot use the legacy exception.
        self.pending()
        with patch.object(nl, 'observation', side_effect=OSError('sensitive text')):
            # Act
            result = self.run_action('observe')
        # Assert
        self.assertEqual(result['reason'], 'Evidence unavailable: OSError')
        self.assertEqual(self.run_action('status')['reason'], result['reason'])
        with self.assertRaises(ValueError):
            self.run_action('recover')
