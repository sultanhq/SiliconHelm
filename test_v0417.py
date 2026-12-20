# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import siliconhelm
import siliconhelm_access as access
import siliconhelm_dependencies as deps
import siliconhelm_snapshot as snapshots
import siliconhelm_trial as trial
from test_v0414 import fixture as dependency_fixture
from test_v048 import fixture, observe, PLATFORM
from test_v044 import GUID

STORE_GUID = 'ec87d643-eba4-4bb5-a1e5-3f3e36b20da9'
IDENT = GUID + ':1'


class AccessTests(unittest.TestCase):
    def test_header_reads_only_four_bytes_and_does_not_imply_writes(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            variable = root/('Setup-'+STORE_GUID)
            variable.write_bytes(b'\x07\x00\x00\x00PRIVATE')
            store = {'type': 'buffer', 'name': 'Setup', 'guid': STORE_GUID, 'size': 7}
            # Act
            with patch.object(os, 'read', wraps=os.read) as reader:
                result = access.storage_evidence(store, access.variable_index(root))
            # Assert
            self.assertEqual(reader.call_count, 1)
            self.assertEqual(reader.call_args.args[1], 4)
            self.assertTrue(result['persistent_attribute_observed'])
            self.assertTrue(result['runtime_attribute_observed'])
            self.assertTrue(result['declared_size_matches'])
            self.assertFalse(result['write_verified'])
            self.assertFalse(result['payload_read'])
            self.assertNotIn('PRIVATE', json.dumps(result))

    def test_absent_ambiguous_sensitive_and_symlink_fail_closed(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = {'type': 'buffer', 'name': 'Setup', 'guid': STORE_GUID}
            (root/('Setup-'+STORE_GUID)).symlink_to('/dev/null')
            # Act / Assert
            self.assertIn('unreadable', access.storage_evidence(store, access.variable_index(root))['state'])
            self.assertIn('not listed', access.storage_evidence(store, {})['state'])
            self.assertIn('namespace unavailable', access.storage_evidence(store, None)['state'])
            self.assertIn('ambiguous', access.storage_evidence(store, {('Setup', STORE_GUID): [root, root]})['state'])
            self.assertIsNone(access.store_key({**store, 'name': 'PasswordStore'}))
            self.assertIsNone(access.store_key({**store, 'name': '../Setup'}))

    def test_hypothetical_access_does_not_resolve_actual_visibility(self):
        # Arrange - synthetic AMI diagnostic with a native same-package match.
        raw = dependency_fixture()
        raw[0]['direct_native']['store'].update(guid=STORE_GUID, size=8)
        raw[0]['direct_native']['varstore_info_raw'] = 2
        raw[0]['direct_native']['standard_width_candidate'] = 1
        raw[0]['question']['answer'] = ('0 <selectable or grayed-out: EFI_IFR_EQ_ID_VAL of question 0x1028: '
            '<ValueUnavailable: no EFI variable SystemAccess-' + deps.SYSTEM_ACCESS_GUID.lower()
            + '; HII buffer varstore requires EFI_HII_CONFIG_ACCESS_PROTOCOL; the AMI setup browser keeps its access level there (0 Administrator, 1 User); --access-level administrator|user states one>>')
        raw[1]['evidence_state'] = 'unknown'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/('Setup-'+STORE_GUID)).write_bytes(b'\x07\x00\x00\x00'+bytes(8))
            # Act
            report = access.inventory(raw, copy.deepcopy(raw), ['Power Limit'], root)
            # Assert
            child = next(x for x in report['questions'] if x['scope'] == 'matched question')
            parent = next(x for x in report['questions'] if x['scope'] == 'dependency')
            self.assertEqual(child['condition_results'][0]['result'], 'unknown')
            self.assertEqual(child['hypothetical_access_conditions'][0]['assumed_access_result'],
                             {'administrator': 'false', 'user': 'true'})
            self.assertFalse(child['field']['offset_verified'])
            self.assertTrue(child['field']['within_declared_size_if_byte_offset'])
            self.assertIn('routing not established', child['storage_route'])
            self.assertIn('not listed', parent['storage_probe']['state'])
            self.assertFalse(report['admin_access_verified'])
            self.assertFalse(report['restricted_write_verified'])
            self.assertFalse(report['reboot_persistence_verified'])

    def test_changed_native_metadata_withholds_probe(self):
        # Arrange
        raw = dependency_fixture()
        other = copy.deepcopy(raw)
        other[0]['direct_native']['varstore_info_raw'] = 99
        # Act
        with tempfile.TemporaryDirectory() as tmp:
            report = access.inventory(raw, other, ['Power Limit'], Path(tmp))
        # Assert
        child = next(x for x in report['questions'] if x['scope'] == 'matched question')
        self.assertIsNone(child['storage_probe'])
        self.assertIsNone(child['field'])

    def test_cli_access_does_not_open_snapshot_directory(self):
        # Arrange
        output = io.StringIO()
        with patch.object(access, 'collect', return_value={'write_allowed': False}) as collect, patch.object(
                snapshots, 'directory', side_effect=AssertionError('unexpected snapshot access')):
            # Act
            with contextlib.redirect_stdout(output):
                rc = siliconhelm.main(['bios', 'snapshot', 'access-paths', '--name', 'Power Limit'])
            # Assert
            self.assertEqual(rc, 0)
            collect.assert_called_once_with(['Power Limit'])
            self.assertFalse(json.loads(output.getvalue())['write_allowed'])


def sample(value='Auto', boot='boot-a', other='Auto', platform=PLATFORM, policy='policy'):
    firmware = observe([fixture(1, value), fixture(2, other)], platform)
    return {'boot_id': boot, 'firmware': firmware,
            'runtime': {'schema': 1, 'hardware_fingerprint': firmware['hardware_fingerprint'],
                        'fields': {'fixture': 1}},
            'health': {'policy_passed': True, 'policy_digest': policy}}


class TrialTests(unittest.TestCase):
    def begin(self, root):
        with patch.object(trial, 'observation', return_value=sample()):
            return trial.begin(root, 'fixture', ['Power Limit'], GUID, 1, 'Auto', '2400', True, True)

    def advance(self, root, obs):
        with patch.object(trial, 'boot_id', return_value=obs['boot_id']), patch.object(
                trial, 'observation', return_value=obs):
            return trial.advance(root, 'fixture')

    def test_record_change_reboot_restore_reboot_without_baseline_promotion(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = self.begin(root)
            # Act
            changed = self.advance(root, sample('2400'))
            waiting = self.advance(root, sample('2400'))
            persisted = self.advance(root, sample('2400', 'boot-b'))
            restored = self.advance(root, sample('Auto', 'boot-c'))
            final = self.advance(root, sample('Auto', 'boot-d'))
            # Assert
            self.assertEqual(result['state'], 'prepared')
            self.assertEqual(changed['state'], 'changed observed')
            self.assertTrue(waiting['waiting_for_distinct_boot'])
            self.assertEqual(persisted['state'], 'changed observed across boots')
            self.assertEqual(restored['state'], 'original observed')
            self.assertEqual(final['state'], 'restoration observed across boots')
            self.assertEqual(len(final['history']), 5)
            self.assertFalse(final['linux_write_verified'])
            self.assertFalse(final['write_allowed'])
            self.assertFalse(final['restore_supported'])
            self.assertEqual(trial.advisory(root)['pending_count'], 0)
            self.assertFalse((root/'baseline.json').exists())
            self.assertEqual((trial.path_for(root,'fixture').stat().st_mode & 0o777), 0o600)
            with self.assertRaises(ValueError):
                self.advance(root, sample())

    def test_unexpected_value_scope_hardware_or_policy_quarantines(self):
        cases = [sample('Auto'), sample('2400', other='2400'),
                 sample('2400', platform={'complete': True, 'board': {'bios_version': 'new'}}),
                 sample('2400', policy='different')]
        for obs in cases:
            with self.subTest(obs=obs), tempfile.TemporaryDirectory() as tmp:
                # Arrange
                root = Path(tmp)
                self.begin(root)
                # Act
                result = self.advance(root, obs)
                # Assert
                self.assertEqual(result['state'], 'quarantined')
                self.assertEqual(trial.advisory(root)['quarantined_count'], 1)
                self.assertFalse(result['write_allowed'])

    def test_missing_health_or_observation_quarantines_and_preserves_original(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.begin(root)
            # Act
            with patch.object(trial, 'boot_id', return_value='boot-b'), patch.object(
                    trial, 'observation', side_effect=ValueError('private diagnostic')):
                result = trial.advance(root, 'fixture')
            # Assert
            self.assertEqual(result['state'], 'quarantined')
            self.assertEqual(result['original'], 'Auto')
            self.assertNotIn('private diagnostic', json.dumps(result))
            self.assertEqual(trial.advisory(root)['severity'], 'warning')

    def test_unavailable_persistence_boot_identity_quarantines(self):
        for phase in ('changed observed', 'original observed'):
            for error in (ValueError('invalid private boot ID'), OSError('unavailable private boot ID')):
                with self.subTest(phase=phase, error=type(error).__name__), tempfile.TemporaryDirectory() as tmp:
                    # Arrange - reach either persistence phase using synthetic observations.
                    root = Path(tmp)
                    self.begin(root)
                    self.advance(root, sample('2400'))
                    if phase == 'original observed':
                        self.advance(root, sample('2400', 'boot-b'))
                        self.advance(root, sample('Auto', 'boot-c'))
                    self.assertEqual(trial.read(root, 'fixture')['state'], phase)
                    # Act - fail the preliminary boot identity read.
                    with patch.object(trial, 'boot_id', side_effect=error), patch.object(
                            trial, 'observation') as observation:
                        result = trial.advance(root, 'fixture')
                    # Assert - terminal quarantine is persisted and no further observation/replay occurs.
                    observation.assert_not_called()
                    self.assertEqual(result['state'], 'quarantined')
                    self.assertEqual(trial.read(root, 'fixture')['state'], 'quarantined')
                    self.assertEqual(result['original'], 'Auto')
                    self.assertNotIn(str(error), json.dumps(result))
                    self.assertFalse(result['write_allowed'])
                    self.assertEqual(trial.advisory(root)['pending_count'], 0)
                    self.assertEqual(trial.advisory(root)['quarantined_count'], 1)
                    with self.assertRaises(ValueError):
                        self.advance(root, sample('2400', 'boot-d'))

    def test_requires_operator_confirmation_and_only_one_pending_trial(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Act / Assert
            with self.assertRaises(ValueError):
                trial.begin(root, 'fixture', ['Power Limit'], GUID, 1, 'Auto', '2400', False, True)
            self.begin(root)
            with self.assertRaises(ValueError):
                trial.begin(root, 'another', ['Power Limit'], GUID, 1, 'Auto', '2400', True, True)

    def test_collect_checks_repeatability_and_advertised_options(self):
        # Arrange
        row = fixture()
        row['question']['flags'] = ['RESET_REQUIRED']
        rows = [row]
        with patch.object(snapshots, 'hardware', return_value=PLATFORM), patch.object(
                trial.config, 'collect_rows', return_value=(rows, [])):
            # Act
            captured = trial.collect(['power limit'], IDENT, '2400')
            # Assert
            self.assertEqual(trial.target(captured, IDENT)['observed'], 'Auto')
            with self.assertRaises(ValueError):
                trial.collect(['power limit'], IDENT, '3200')
        # Arrange - changing live backend values during discovery.
        changed = copy.deepcopy(row)
        changed['question']['answer'] = '2400'
        with patch.object(snapshots, 'hardware', return_value=PLATFORM), patch.object(
                trial.config, 'collect_rows', side_effect=[(rows, []), ([changed], [])]):
            # Act / Assert
            with self.assertRaises(ValueError):
                trial.collect(['power limit'], IDENT)

    def test_malformed_trial_warns_without_replaying_or_promoting(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots.save_private(trial.path_for(root, 'fixture'), {'schema': 1})
            # Act
            report = trial.advisory(root)
            # Assert
            self.assertEqual(report['severity'], 'warning')
            self.assertNotIn('fixture', json.dumps(report))


if __name__ == '__main__':
    unittest.main()
