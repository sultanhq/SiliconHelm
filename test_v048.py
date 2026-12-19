# SPDX-License-Identifier: GPL-3.0-or-later
import copy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import siliconhelm_snapshot as snapshots
from test_v045 import candidate

PLATFORM = {'board': {'bios_version': 'fixture'}, 'complete': True, 'dimms': []}


def fixture(index=1, answer='Auto'):
    r = candidate(store='buffer')
    r['question'].update(name=f'Fixture Power Limit {index}', question_id=index, answer=answer)
    r['direct_native'].update(question_id=index, package='fixture', form_id=1)
    r['filtered_options'] = ['Auto', '2400']
    return r


def observe(rows, platform=PLATFORM, filters=('Power Limit',)):
    return snapshots.observe(rows, filters, platform)


class SnapshotTests(unittest.TestCase):
    def test_detect_changed_and_unchanged_observations(self):
        # Arrange - synthetic firmware, never real hardware.
        a = observe([fixture(1), fixture(2)])
        b = observe([fixture(1, '2400'), fixture(2)])
        # Act
        report = snapshots.diff(a, b)
        # Assert
        self.assertEqual(report['state'], 'compared')
        self.assertEqual(len(report['changed']), 1)
        self.assertEqual(report['unchanged'], 1)
        self.assertFalse(report['write_allowed'])
        self.assertFalse(report['restore_supported'])

    def test_missing_restricted_and_duplicate_rows_are_unknown(self):
        # Arrange
        a = observe([fixture(1), fixture(2), fixture(3), fixture(4)])
        restricted = fixture(2, '2400')
        restricted['evidence_state'] = 'suppressed'
        b = observe([restricted, fixture(3), fixture(3), fixture(4)])
        # Act
        report = snapshots.diff(a, b)
        # Assert
        self.assertEqual(report['state'], 'partial comparison')
        self.assertEqual(report['unchanged'], 1)
        self.assertEqual(len(report['changed']), 0)
        self.assertEqual(len(report['unknown']), 3)
        self.assertEqual(report['unidentified_after'], 2)

    def test_hardware_or_schema_change_invalidates_comparison(self):
        # Arrange
        a = observe([fixture()])
        b = observe([fixture(1, '2400')], {'board': {'bios_version': 'other'}, 'complete': True})
        changed_schema = fixture(1, '2400')
        changed_schema['direct_native']['form_id'] = 2
        # Act
        hardware_report = snapshots.diff(a, b)
        schema_report = snapshots.diff(a, observe([changed_schema]))
        # Assert
        self.assertIn('hardware or firmware changed', hardware_report['state'])
        self.assertEqual(schema_report['state'], 'no comparable observations')
        self.assertFalse(schema_report['changed'])

    def test_broad_drift_heuristic_requires_complete_scope(self):
        # Arrange
        a = observe([fixture(i) for i in range(1, 7)])
        b = observe([fixture(i, '2400') for i in range(1, 7)])
        partial = observe([fixture(i, '2400') for i in range(1, 6)])
        # Act
        full_report = snapshots.diff(a, b)
        partial_report = snapshots.diff(a, partial)
        # Assert
        self.assertTrue(full_report['suspected_reset'])
        self.assertFalse(partial_report['suspected_reset'])

    def test_no_secrets_or_ambiguous_values_saved(self):
        # Arrange
        secret = fixture(1)
        secret['question'].update(name='Power Limit Password', answer='NOT A REAL SECRET')
        blocked = fixture(2, '2400')
        blocked['evidence_state'] = 'unknown'
        # Act
        s = observe([secret, blocked])
        # Assert
        self.assertEqual(s['omitted_count'], 1)
        self.assertEqual(len(s['entries']), 1)
        self.assertIsNone(s['entries'][0]['observed'])
        self.assertNotIn('NOT A REAL SECRET', str(s))

    def test_private_publish_never_overwrites_snapshot_and_rejects_symlink(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'first.json'
            other = Path(tmp)/'symlink.json'
            # Act
            snapshots.save_private(path, {'fixture': 1})
            other.symlink_to(path)
            # Assert
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                snapshots.save_private(path, {'fixture': 2})
            with self.assertRaises(OSError):
                snapshots.read_private(other)
            self.assertEqual(snapshots.read_private(path), {'fixture': 1})

    def test_snapshot_tampering_and_incomplete_platform(self):
        # Arrange
        a = observe([fixture()])
        changed = copy.deepcopy(a)
        changed['hardware']['board']['bios_version'] = 'tampered'
        incomplete = observe([fixture()], {'complete': False})
        # Act / Assert
        with self.assertRaises(ValueError):
            snapshots.diff(a, changed)
        self.assertEqual(snapshots.diff(a, incomplete)['state'], 'incomplete hardware evidence')

    def test_collection_refuses_hardware_change(self):
        # Arrange
        with patch.object(snapshots.os, 'geteuid', return_value=0), patch.object(
            snapshots, 'hardware', side_effect=[PLATFORM, {'complete': False}]
        ), patch.object(snapshots.config, 'collect_rows', return_value=([fixture()], [])):
            # Act / Assert
            with self.assertRaisesRegex(ValueError, 'changed during discovery'):
                snapshots.collect(['Power Limit'])

    def test_baseline_requires_fresh_observations_and_confirmation(self):
        # Arrange
        old = observe([fixture()])
        changed = observe([fixture(answer='2400')])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots.save_private(root/'first.json', old)
            args = SimpleNamespace(snapshot_action='baseline', label='first', confirm_healthy=False)
            with patch.object(snapshots, 'directory', return_value=root), patch.object(
                snapshots, 'collect', return_value=changed
            ) as collect:
                # Act / Assert - no approval and stale data both refuse promotion.
                with self.assertRaises(ValueError):
                    snapshots.command(args)
                collect.assert_not_called()
                args.confirm_healthy = True
                with self.assertRaisesRegex(ValueError, 'no longer matches'):
                    snapshots.command(args)
                self.assertFalse((root/'baseline.json').exists())
                # Act - approve an unchanged, freshly observed snapshot.
                collect.return_value = old
                result = snapshots.command(args)
                # Assert
                self.assertEqual(result['baseline'], 'first')
                self.assertFalse(result['health_verified'])
                self.assertFalse(result['write_allowed'])
                self.assertEqual(snapshots.read_private(root/'baseline.json')['snapshot_hash'], snapshots.digest(old))

    def test_hardware_requires_known_dimm_identity(self):
        # Arrange - realistic synthetic SMBIOS with an installed DIMM and empty slot.
        good = {'Locator': 'DIMM_A1', 'Size': '16 GB', 'Type': 'DDR4',
                'Manufacturer': 'G.Skill', 'Part Number': 'F4-3200C14-16GTZ', 'Rank': '2'}
        def dmi(*rows):
            return '\n'.join('Handle 0x%04X, DMI type 17, 40 bytes\nMemory Device\n' % i
                             + '\n'.join(f'  {k}: {v}' for k, v in row.items())
                             for i, row in enumerate(rows))
        empty = {'Locator': 'DIMM_B1', 'Size': 'No Module Installed'}
        with patch.object(snapshots.siliconhelm, 'identity', return_value={'board_name': 'Fixture'}), patch.object(
            snapshots.siliconhelm, 'read', side_effect=['model name : Fixture CPU', 'fixture-machine'] * 30
        ), patch.object(snapshots.siliconhelm, 'checked') as checked:
            # Act / Assert - an explicitly empty slot does not invalidate complete evidence.
            checked.return_value = dmi(good, empty)
            self.assertTrue(snapshots.hardware()['complete'])
            # Act / Assert - unknown or missing metadata must fail closed.
            for key, value in [('Size', 'Unknown'), ('Size', '0 MB'), ('Size', None),
                               ('Type', 'Unknown'), ('Manufacturer', 'Not Specified'),
                               ('Manufacturer', '0000'), ('Part Number', None),
                               ('Part Number', 'To Be Filled By O.E.M.'), ('Locator', 'Unknown')]:
                with self.subTest(key=key, value=value):
                    bad = {**good, 'Locator': 'DIMM_B1'}
                    if value is None:
                        bad.pop(key)
                    else:
                        bad[key] = value
                    checked.return_value = dmi(good, bad)
                    platform = snapshots.hardware()
                    self.assertFalse(platform['complete'])
                    self.assertEqual(len(platform['dimms']), 2)
                    s = observe([fixture()], platform)
                    self.assertEqual(snapshots.diff(s, s)['state'], 'incomplete hardware evidence')

    def test_serial_fallback_identifies_partless_dimm_without_exposing_serial(self):
        # Arrange - model identified module and partless module with distinct serial.
        first = {'Locator': 'ChannelA-DIMM0', 'Size': '16 GB', 'Type': 'DDR4',
                 'Manufacturer': '04CD', 'Part Number': 'F4-3200C14-16GTZ', 'Rank': '2'}
        second = {'Locator': 'ChannelB-DIMM0', 'Size': '8 GB', 'Type': 'DDR4',
                  'Manufacturer': '04CB', 'Part Number': '', 'Rank': '2', 'Serial Number': '7A3BC821'}
        # Act
        dimms, complete = snapshots.dimm_identity([first, second], 'fixture-machine')
        again, _ = snapshots.dimm_identity([second, first], 'fixture-machine')
        changed, _ = snapshots.dimm_identity([first, {**second, 'Serial Number': '9D28AB31'}], 'fixture-machine')
        other, _ = snapshots.dimm_identity([first, second], 'other-machine')
        # Assert - no raw serial leaks; identity is stable and changes on replacement.
        self.assertTrue(complete)
        self.assertEqual(dimms, again)
        self.assertNotEqual(dimms, changed)
        self.assertNotEqual(dimms, other)
        self.assertNotIn('7A3BC821', str(dimms))
        self.assertEqual(next(d for d in dimms if d['Locator'] == second['Locator'])['identity_source'],
                         'SMBIOS serial fallback')

    def test_serial_fallback_fails_closed_for_untrustworthy_input(self):
        # Arrange
        good = {'Locator': 'DIMM_A1', 'Size': '8 GB', 'Type': 'DDR4',
                'Manufacturer': '04CB', 'Part Number': '', 'Rank': '2', 'Serial Number': '7A3BC821'}
        # Act / Assert
        for value in (None, '', 'Unknown', '00000000', 'FFFFFFFF', '11111111',
                      '12345678', 'DEADBEEF', 'not-a-serial'):
            with self.subTest(serial=value):
                _, complete = snapshots.dimm_identity([{**good, 'Serial Number': value}], 'fixture-machine')
                self.assertFalse(complete)
        for key, value in [('Rank', 'Unknown'), ('Manufacturer', 'Unknown'), ('Size', 'Unknown')]:
            with self.subTest(key=key):
                _, complete = snapshots.dimm_identity([{**good, key: value}], 'fixture-machine')
                self.assertFalse(complete)
        _, complete = snapshots.dimm_identity([good], None)
        self.assertFalse(complete)
        _, complete = snapshots.dimm_identity(
            [good, {**good, 'Locator': 'DIMM_B1', 'Part Number': 'Known model'}], 'fixture-machine')
        self.assertFalse(complete)

    def test_serial_extraction_is_opt_in_and_used_only_for_snapshot(self):
        # Arrange
        raw = ('Handle 0x0017, DMI type 17, 40 bytes\nMemory Device\n'
               '  Locator: DIMM_B1\n  Size: 8 GB\n  Type: DDR4\n  Manufacturer: 04CB\n'
               '  Part Number: \n  Rank: 2\n  Serial Number: 7A3BC821\n')
        # Act
        normal = snapshots.siliconhelm.parse_dimms(raw)
        with patch.object(snapshots.siliconhelm, 'identity', return_value={'board_name': 'Fixture'}), patch.object(
            snapshots.siliconhelm, 'read', side_effect=['model name : Fixture CPU', 'fixture-machine']
        ), patch.object(snapshots.siliconhelm, 'checked', return_value=raw):
            platform = snapshots.hardware()
        # Assert
        self.assertNotIn('Serial Number', normal[0])
        self.assertTrue(platform['complete'])
        self.assertNotIn('7A3BC821', str(platform))
        self.assertIn('serial_fingerprint', platform['dimms'][0])

    def test_stored_comparable_observation_rejects_restricted_or_missing_state(self):
        # Arrange
        fresh = observe([fixture()])
        for state in ('suppressed', 'unknown', None):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as tmp:
                bad = copy.deepcopy(fresh)
                if state is None:
                    bad['entries'][0].pop('state')
                else:
                    bad['entries'][0]['state'] = state
                root = Path(tmp)
                snapshots.save_private(root/'bad.json', bad)
                args = SimpleNamespace(snapshot_action='baseline', label='bad', confirm_healthy=True)
                with patch.object(snapshots, 'directory', return_value=root), patch.object(
                    snapshots, 'collect', return_value=fresh
                ) as collect:
                    # Act / Assert - reject both direct comparison and promotion.
                    with self.assertRaisesRegex(ValueError, 'Malformed observation'):
                        snapshots.diff(bad, fresh)
                    with self.assertRaisesRegex(ValueError, 'Malformed observation'):
                        snapshots.command(args)
                    collect.assert_not_called()
                    self.assertFalse((root/'baseline.json').exists())

    def test_snapshot_requires_explicit_scope_and_rejects_path_labels(self):
        # Arrange / Act / Assert
        for name in ('../outside', 'baseline', 'a/b', ''):
            with self.assertRaises(ValueError):
                snapshots.label(name)
        with self.assertRaises(ValueError):
            observe([fixture()], filters=[])


if __name__ == '__main__':
    unittest.main()
