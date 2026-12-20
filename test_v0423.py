# SPDX-License-Identifier: GPL-3.0-or-later
import copy
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import uuid

import siliconhelm_fields as fields
import siliconhelm_native as native
import siliconhelm_trial as trial
import siliconhelm_writeplan as plan
from lab.prepare import transaction_output, PHASES as LAB_PHASES
from lab.verify_transaction import verify, OFFSET
from test_v041 import opcode
from test_v0420 import layout_for, variable, trial_sample
from test_v044 import GUID
from test_v048 import fixture


class TianoTests(unittest.TestCase):
    def forms(self, extensions):
        g = uuid.UUID(GUID).bytes_le
        b = opcode(0x0e, g+bytes(5), True)
        b += opcode(0x24, g+struct.pack('<HH', 1, 12)+b'Setup\0')
        b += opcode(1, struct.pack('<HH', 9, 1), True)
        b += b''.join(extensions)
        b += opcode(7, struct.pack('<HHHHHB', 2, 3, 42, 1, 2, 0)
                    + bytes([0x11])+struct.pack('<HHH', 0, 65535, 1), True)
        return native.forms(b+opcode(0x29)*3, GUID, 0)[0]

    def test_decode_two_labels_of_same_size_without_claiming_layout(self):
        # Arrange
        g = uuid.UUID(native.TIANO_IFR_GUID).bytes_le
        ext = [opcode(0x5f, g+bytes([0])+struct.pack('<H', n)) for n in (1, 65535)]
        # Act
        row = self.forms(ext)
        inv = row['guid_opcode_inventory']
        # Assert
        self.assertTrue(inv['all_known_tiano_labels'])
        self.assertEqual([s['label_number'] for s in inv['shapes']], [1, 65535])
        self.assertTrue(all(s['semantic'] == 'label' and s['tiano_subtype'] == 0 for s in inv['shapes']))
        self.assertTrue(row['vendor_extension_present'])
        self.assertNotIn('standard_width_candidate', row)
        self.assertFalse(row['write_allowed'])

    def test_same_length_nonlabel_and_malformed_label_stay_distinct(self):
        # Arrange
        g = uuid.UUID(native.TIANO_IFR_GUID).bytes_le
        ext = [opcode(0x5f, g+bytes([i, 0, 0])) for i in (0, 2, 3, 4, 99)]
        ext += [opcode(0x5f, g+bytes([0, 0]))]
        # Act
        row = self.forms(ext)
        inv = row['guid_opcode_inventory']
        # Assert
        self.assertFalse(inv['all_known_tiano_labels'])
        self.assertEqual({s['semantic'] for s in inv['shapes']},
                         {'label', 'timeout', 'class', 'subclass', 'unrecognized Tiano extension'})
        for shape in inv['shapes']:
            if shape['semantic'] != 'label':
                self.assertNotIn('label_number', shape)
        self.assertTrue(row['vendor_extension_present'])


class ReadinessTests(unittest.TestCase):
    def test_backend_invokes_fixed_help_only(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'backend'
            path.write_bytes(b'fake trusted backend')
            args = []
            def command(*call, **kwargs):
                args.append(call[1:])
                return ('uefisettings 1.0' if call[-1] == '--version'
                        else '  --json  --question-id  --access-level-extra --include')
            # Act
            with patch.object(plan.firmware, 'trusted_backend', return_value=path), patch.object(
                    plan.siliconhelm, 'checked', side_effect=command):
                result = plan.backend_description()
            # Assert
            self.assertEqual(args, [('--version',), ('hii', 'get', '--help'), ('hii', 'set', '--help')])
            self.assertTrue(result['exact_selector_advertised'])
            self.assertFalse(result['admin_simulation_advertised'])
            self.assertEqual(len(result['binary_sha256']), 64)
            self.assertFalse(result['write_allowed'])

    def test_backend_replaced_during_probe_withholds_capability(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'backend'
            path.write_bytes(b'original')
            def command(*call, **kwargs):
                path.write_bytes(b'changed')
                return '--question-id --json'
            # Act
            with patch.object(plan.firmware, 'trusted_backend', return_value=path), patch.object(
                    plan.siliconhelm, 'checked', side_effect=command):
                result = plan.backend_description()
            # Assert
            self.assertIsNone(result['binary_sha256'])
            self.assertIsNone(result['set_help'])
            self.assertFalse(result['exact_selector_advertised'])

    def candidate(self, name='Full Screen Logo Display'):
        row = fixture(1, 'Enabled')
        row['question'].update(name=name, flags=[], options=['Enabled', 'Disabled'])
        row['filtered_options'] = ['Enabled', 'Disabled']
        row['dependency_option_map'] = {'Enabled': 1, 'Disabled': 0}
        row['direct_native']['flags'] = 0
        layout_for(row)
        return row

    def test_only_ordinary_candidates_with_distinct_encodings(self):
        # Arrange
        r = self.candidate()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            variable(path, value=1)
            # Act
            report = fields.inventory([r], [copy.deepcopy(r)], ['logo'], path)
            items = plan.trial_candidates([r], [copy.deepcopy(r)], report)
            # Assert
            self.assertEqual(len(items), 1)
            self.assertTrue(items[0]['candidate_evidence_complete'])
            self.assertEqual(items[0]['alternatives'], [{'value': 'Disabled', 'candidate_encoding': 0}])
            self.assertFalse(items[0]['write_allowed'])
            # A matching power-limit enum is not a physical test candidate.
            p = self.candidate('Power Limit 1 Override')
            report = fields.inventory([p], [copy.deepcopy(p)], ['power limit'], path)
            self.assertEqual(plan.trial_candidates([p], [copy.deepcopy(p)], report), [])

    def test_hidden_ordinary_name_not_promoted(self):
        # Arrange
        r = self.candidate()
        r['question']['answer'] = 'Enabled <suppressed>'
        r['evidence_state'] = 'suppressed'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            variable(path, value=1)
            # Act
            report = fields.inventory([r], [copy.deepcopy(r)], ['logo'], path)
            item = plan.trial_candidates([r], [copy.deepcopy(r)], report)[0]
            # Assert
            self.assertFalse(item['candidate_evidence_complete'])
            self.assertFalse(item['write_allowed'])

    def test_preview_is_not_an_apply_or_trial_record(self):
        # Arrange
        obs = trial_sample('Auto', 1, proposed=True)
        obs['firmware']['entries'][0].update(name='Full Screen Logo Display', observed='Enabled')
        obs['firmware']['field_witness'].update(proposed_encoded=0, observed_answer='Enabled')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Act
            with patch.object(trial, 'observation', return_value=obs), patch.object(
                    plan, 'backend_description', return_value={'write_allowed': False}):
                result = plan.preview(root, ['logo'], GUID, 1, 'Enabled', 'Disabled')
                obs['firmware']['entries'][0]['name'] = 'Power Limit 1 Override'
                with self.assertRaises(ValueError):
                    plan.preview(root, ['power limit'], GUID, 1, 'Enabled', 'Disabled')
            # Assert
            self.assertFalse(result['trial_created'])
            self.assertFalse(result['write_allowed'])
            self.assertEqual(list(root.iterdir()), [])


class TransactionLogTests(unittest.TestCase):
    def logs(self):
        initial = bytearray(OFFSET+4)
        initial[:4] = b'\x07\0\0\0'
        initial[OFFSET] = 18
        changed = initial[:]
        changed[OFFSET] = 19
        def phase(name, boot, before, after):
            backup = 'SH_FIXTURE_BACKUP '+before.hex()+'\n' if name != 'verified' else ''
            stale = 'SH_TX_STALE_REJECTED\n' if name == 'changed' else ''
            return (backup+stale+f'SH_TX phase={name} boot={uuid.UUID(int=boot)} before={before.hex()} after={after.hex()}\n'
                    +'test result: ok. 1 passed; 0 failed; 0 ignored;\n')
        return [phase('changed', 1, initial, changed), phase('restored', 2, changed, initial),
                phase('verified', 3, initial, initial)]

    def test_transaction_verifies_full_restoration_across_distinct_boots(self):
        # Arrange
        logs = self.logs()
        # Act
        digest = verify(logs)
        # Assert
        self.assertEqual(len(digest), 64)

    def test_duplicate_boot_missing_backup_and_collateral_change_refused(self):
        # Arrange
        logs = self.logs()
        duplicate = logs[:]
        duplicate[2] = duplicate[2].replace(str(uuid.UUID(int=3)), str(uuid.UUID(int=2)))
        no_backup = logs[:]
        no_backup[0] = no_backup[0].split('\n', 1)[1]
        collateral = logs[:]
        collateral[2] = collateral[2].replace('000000\ntest result', '000001\ntest result')
        # Act / Assert
        self.assertNotEqual(collateral, logs)
        for invalid in (duplicate, no_backup, collateral):
            with self.assertRaises(ValueError):
                verify(invalid)

    def test_guest_capture_only_for_transaction(self):
        # Arrange
        old = '    "/tests/$test" --test-threads=1 ${filter:+"$filter"} > "$tty" 2>&1'
        # Act
        result = transaction_output(old)
        # Assert
        self.assertEqual(result.count('--nocapture'), 1)
        self.assertIn('if [ "$test" = siliconhelm_transaction ]; then', result)
        self.assertIn(old, result)
        self.assertEqual(len(LAB_PHASES.split(',')), 5)
        with self.assertRaises(ValueError):
            transaction_output('wrong init')


if __name__ == '__main__':
    unittest.main()
