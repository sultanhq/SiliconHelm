# SPDX-License-Identifier: GPL-3.0-or-later
import copy
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import siliconhelm_numlock as nl
import siliconhelm_bootcheck as boot
from test_v0424 import alias_fixture, sample


def fixture():
    rows, scan = alias_fixture()
    scan[0]['stores'][0]['size'] = 3237
    for row, ref, ident in zip(rows, scan[0]['refs'], (3199, 3328)):
        ref['id'] = row['question']['question_id'] = row['direct_native']['question_id'] = ident
        row['direct_native']['store']['size'] = 3237
    rows[1]['direct_native']['condition_expressions'][0]['postfix'][0]['questions'] = [4156]
    # Synthetic schemas use the same ordinary report path as the physical measurements.
    schemas = tuple(nl.fields.layout({k: v for k, v in row['direct_native'].items()
                                      if k != 'trial_shape'})[0]['field_schema_digest'] for row in rows)
    return rows, scan, nl.E0._replace(schemas=schemas)


class Profiles(unittest.TestCase):
    def test_strict_platform(self):
        # Arrange - both known versions and several unsupported combinations.
        board = dict(nl.BOARD, bios_version='1.E0', bios_date='01/01/2025')
        # Act - resolve from full hardware identity.
        select = lambda b: nl.platform_profile({'complete': True, 'board': b})
        # Assert - no nearest-version fallback.
        self.assertIs(select(board), nl.E0)
        self.assertIs(select(nl.BOARD), nl.LEGACY)
        for change in (dict(board_name='other'), dict(bios_version='1.E1'), dict(bios_date=''),
                       dict(bios_version='1.91')):
            with self.assertRaises(ValueError):
                select(dict(board, **change))

    def test_repeated_e0_scan(self):
        # Arrange - unique pair with matching synthetic schemas.
        rows, scan, profile = fixture()
        # Act - validate the complete pair.
        result = nl.alias_evidence(rows, copy.deepcopy(rows), scan, copy.deepcopy(scan), profile)
        # Assert - mismatched pins, legacy profiles and changed evidence fail.
        self.assertEqual(result['value'], 'On')
        for other in (nl.E0, nl.LEGACY, profile._replace(dependency=4136), profile._replace(size=3245)):
            with self.assertRaises(ValueError):
                nl.alias_evidence(rows, rows, scan, scan, other)
        for index in (0, 1):
            changed = copy.deepcopy(rows)
            changed[index]['direct_native']['form_id'] += 1
            with self.assertRaisesRegex(ValueError, 'schemas differ'):
                nl.alias_evidence(changed, changed, scan, scan, profile)
        scan[0]['refs'].append(dict(scan[0]['refs'][0], id=3201))
        with self.assertRaisesRegex(ValueError, 'offset-zero'):
            nl.alias_evidence(rows, rows, scan, scan, profile)

    def test_baseline_exclusion_and_upgrade(self):
        # Arrange - renamed questions and a stale BIOS baseline.
        known = {'filters': ['power'], 'entries': [], 'hardware_fingerprint': 'old'}
        with patch.object(boot, 'baseline', return_value=({}, known)), patch.object(
                nl.snapshots, 'hardware', return_value={'complete': True, 'board': nl.BOARD}):
            # Act and assert - reject before reading the backend.
            with self.assertRaisesRegex(ValueError, 'recapture'):
                nl.observation(None)
            for ident in (3199, 3328):
                known['entries'] = [{'id': f'{nl.FORMSET}:{ident}', 'name': 'other'}]
                with self.assertRaisesRegex(ValueError, 'includes NumLock'):
                    nl.bios_baseline(None)

    def test_legacy_journal(self):
        # Arrange - old observations had no explicit profile.
        old, _ = sample()
        old.pop('bios_version')
        # Act - compare otherwise identical observations.
        matches = [nl.compatible({'initial': old}, dict(old, bios_version=v)) for v in ('1.91', '1.E0')]
        # Assert - old journals can never authorise 1.E0.
        self.assertEqual(matches, [True, False])

    def test_e0_calibration_and_backend(self):
        # Arrange - a disposable journal with synthetic EFI data and mocked process.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def observation(value, boot_id):
                obs, raw = sample(value, boot_id)
                return dict(obs, bios_version='1.E0'), raw[:3241]
            on, off, restored = observation('On','a'), observation('Off','b'), observation('On','b')
            with patch.object(nl, 'observation', side_effect=[on, on, off, off, restored]), patch.object(
                    nl.trial, 'list_records', return_value=[]), patch.object(nl.trial, 'boot_id', return_value='b'), patch.object(
                    nl, 'reviewed_backend', return_value='/mock'), patch.object(nl, 'revalidate_evidence'), patch.object(
                    nl, 'read_store', return_value=(off[1], {})) as read, patch.object(
                    nl.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as run:
                # Act - check, prepare and calibrate before the first explicit restoration.
                check = nl.command(root, SimpleNamespace(snapshot_action='numlock-check'))
                self.assertFalse(check['write_allowed'])
                self.assertIsNone(nl.read(root))
                nl.prepare(root, True, True)
                nl.calibrate(root, nl.read(root), True)
                run.assert_not_called()
                result = nl.apply(root, nl.read(root), True, 'Off', 'On')
                # Assert - the last read and ordinary selector share the same profile.
                read.assert_called_once_with(nl.E0)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args.args[0], ['/mock','hii','set','--question-id',
                                                        f'{nl.FORMSET}:3199','--json','On'])
                self.assertEqual(result['state'], 'calibration restoration written')
