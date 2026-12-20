# SPDX-License-Identifier: GPL-3.0-or-later
import copy
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import uuid

import siliconhelm_fields as fields
import siliconhelm_native as native
import siliconhelm_trial as trial
from test_v041 import opcode
from test_v044 import GUID
from test_v0414 import fixture as dependency_fixture
from test_v0417 import sample
from test_v048 import fixture as snapshot_fixture

STORE = 'ec87d643-eba4-4bb5-a1e5-3f3e36b20da9'
ID = GUID + ':4008'


def layout_for(row, offset=2, kind='OneOf', width=1, extensions=None):
    n = row['direct_native']
    n.update(kind=kind, varstore_info_raw=offset,
             store={'type': 'buffer', 'name': 'Setup', 'guid': STORE, 'size': 12},
             scalar_header_hint={'flags_raw': 0x10 + {1:0,2:1,4:2,8:3}[width],
                                 'opcode_length': 14+3*width, 'width_if_standard': width},
             guid_opcode_inventory={'shapes': extensions or [], 'truncated': False},
             vendor_extension_present=bool(extensions))


def raw_fixture():
    raw = dependency_fixture()
    layout_for(raw[0], width=2, kind='Numeric',
               extensions=[{'guid': '12345678-1234-1234-1234-123456789abc', 'count': 2}])
    raw[0]['direct_native']['numeric_bounds'] = {'min': 0, 'max': 65535, 'step': 1}
    raw[0]['question'].update(answer='65 <suppressed>', options=[])
    layout_for(raw[1], offset=8)
    return raw


def variable(root, value=65, dependency=1):
    payload = bytearray(12)
    payload[2:4] = value.to_bytes(2, 'little')
    payload[8] = dependency
    dest = root/('Setup-'+STORE)
    dest.write_bytes(b'\x07\0\0\0'+payload)
    return dest


class FieldTests(unittest.TestCase):
    def test_unknown_vendor_layout_is_only_a_candidate(self):
        # Arrange
        rows = raw_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            variable(path)
            # Act
            report = fields.inventory(rows, copy.deepcopy(rows), ['Power Limit'], path)
            # Assert
            item = next(q for q in report['questions'] if q['id'] == ID)
            self.assertEqual(item['matching_encoded_value'], 65)
            self.assertEqual(item['reference_context'], 'normal')
            self.assertFalse(item['offset_verified'])
            self.assertFalse(item['encoding_verified'])
            self.assertFalse(report['write_allowed'])
            self.assertIn('unidentified GUID opcode', item['guid_opcode_kinds'])
            self.assertNotIn('payload', item['store_evidence'])

    def test_simulated_administrator_comparison_not_live_authentication(self):
        # Arrange
        rows = raw_fixture()
        rows[0]['question']['answer'] = 'Unavailable'
        rows[0]['evidence_state'] = 'unknown'
        sim = raw_fixture()
        sim[0]['question']['answer'] = '65'
        sim[0]['evidence_state'] = 'selectable candidate'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            variable(path)
            # Act
            report = fields.inventory(rows, copy.deepcopy(rows), ['Power Limit'], path,
                                      simulated=(sim, copy.deepcopy(sim)))
            # Assert
            item = next(q for q in report['questions'] if q['id'] == ID)
            self.assertEqual(item['matching_encoded_value'], 65)
            self.assertEqual(item['reference_context'], 'hypothetical administrator')
            self.assertEqual(item['visibility'], 'unknown')
            self.assertEqual(report['administrator_only_agreements'], 1)
            self.assertFalse(report['admin_access_verified'])
            self.assertFalse(report['restricted_write_verified'])

    def test_mismatching_and_unreferenced_payload_values_are_not_exported(self):
        # Arrange
        rows = raw_fixture()
        rows[1]['evidence_state'] = 'disabled'
        rows[1]['question']['answer'] = 'Unavailable'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            variable(path, value=49152, dependency=231)
            # Act
            report = fields.inventory(rows, copy.deepcopy(rows), ['Power Limit'], path)
            # Assert
            item = next(q for q in report['questions'] if q['id'] == ID)
            self.assertIn('disagree', item['comparison'])
            self.assertIsNone(item['matching_encoded_value'])
            dep = next(q for q in report['questions'] if q['scope'] == 'dependency')
            self.assertIsNone(dep['matching_encoded_value'])
            self.assertIn('value withheld', dep['comparison'])
            self.assertEqual(item['candidate_dependency_conditions'][0]['hypothesis'], 'false')
            self.assertFalse(item['candidate_dependency_conditions'][0]['live_verified'])
            self.assertNotIn('49152', json.dumps(report))
            self.assertNotIn('231', json.dumps(report))

    def test_known_bit_store_or_truncated_guid_inventory_blocks_read(self):
        # Arrange
        for shape, truncated in (({'guid': native.BIT_VARSTORE_GUID}, False),
                                  ({'guid': native.TIANO_IFR_GUID}, True)):
            rows = raw_fixture()
            rows[0]['direct_native']['guid_opcode_inventory'] = {'shapes':[shape], 'truncated':truncated}
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                variable(path)
                # Act
                report = fields.inventory(rows, copy.deepcopy(rows), ['Power Limit'], path, target_id=ID)
                # Assert
                self.assertIsNone(report['questions'][0]['field'])
                self.assertIsNone(report['questions'][0]['store_evidence'])

    def test_repeat_variable_bytes_and_metadata_required(self):
        # Arrange
        rows = raw_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            dest = variable(path)
            one = fields.read_variable(dest, 12)
            other = (one[0][:-1]+b'\x01', one[1])
            # Act
            with patch.object(fields, 'read_variable', side_effect=[one, other]):
                result = fields.inventory(rows, copy.deepcopy(rows), ['Power Limit'], path, target_id=ID)
            # Assert
            self.assertIn('changed', result['questions'][0]['comparison'])
            self.assertIsNone(result['questions'][0]['matching_encoded_value'])

    def test_read_only_bounded_file_and_symlink_refusal(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            dest = variable(path)
            link = path/'link'
            link.symlink_to(dest)
            # Act
            with patch.object(os, 'open', wraps=os.open) as opened, patch.object(os, 'read', wraps=os.read) as read:
                fields.read_variable(dest, 12)
            # Assert
            self.assertEqual(opened.call_args.args[1] & os.O_ACCMODE, os.O_RDONLY)
            self.assertEqual(read.call_args.args[1], 17)
            with self.assertRaises(OSError):
                fields.read_variable(link, 12)
            with self.assertRaises(ValueError):
                fields.read_variable(dest, 13)

    def test_guid_inventory_and_width_hint_preserved_without_standard_claim(self):
        # Arrange - synthetic HII formset with an unknown GUID extension.
        g = uuid.UUID(GUID).bytes_le
        ext = uuid.UUID('12345678-1234-1234-1234-123456789abc').bytes_le
        data = opcode(0x0e, g+bytes(5), True)
        data += opcode(0x24, g+struct.pack('<HH',1,12)+b'Setup\0')
        data += opcode(1, struct.pack('<HH',9,1), True)
        data += opcode(0x5f, ext+b'private extension bytes')
        data += opcode(7, struct.pack('<HHHHHB',2,3,42,1,2,0)+bytes([0x11])+struct.pack('<HHH',0,65535,1),True)
        data += opcode(0x29)*3
        # Act
        record = native.forms(data, GUID, 0)[0]
        # Assert
        self.assertEqual(record['scalar_header_hint']['width_if_standard'], 2)
        self.assertNotIn('standard_width_candidate', record)
        self.assertTrue(record['vendor_extension_present'])
        self.assertEqual(record['guid_opcode_inventory']['shapes'][0]['guid'], str(uuid.UUID(bytes_le=ext)).upper())
        self.assertNotIn('private extension bytes', json.dumps(record))

    def test_trial_witness_requires_distinct_normal_encoded_value_and_no_overlap(self):
        # Arrange
        rows = raw_fixture()
        rows[0]['question']['answer'] = '65'
        rows[0]['evidence_state'] = 'selectable candidate'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            variable(path)
            # Act
            result = fields.witness(rows, copy.deepcopy(rows), ['Power Limit'], path, ID, '65', '66')
            # Assert
            self.assertEqual(result['observed_encoded'], 65)
            self.assertEqual(result['proposed_encoded'], 66)
            self.assertFalse(result['layout_verified'])
            with self.assertRaises(ValueError):
                fields.witness(rows, copy.deepcopy(rows), ['Power Limit'], path, ID, '65', '65')
            rows[1]['direct_native']['varstore_info_raw'] = 3
            with self.assertRaises(ValueError):
                fields.witness(rows, copy.deepcopy(rows), ['Power Limit'], path, ID, '65', '66')

    def test_conflicting_simulated_and_normal_values_withhold_comparison(self):
        # Arrange
        rows = raw_fixture()
        sim = raw_fixture()
        sim[0]['question']['answer'] = '90'
        sim[0]['evidence_state'] = 'selectable candidate'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            variable(path)
            # Act
            report = fields.inventory(rows, copy.deepcopy(rows), ['Power Limit'], path,
                                      simulated=(sim, copy.deepcopy(sim)), target_id=ID)
            # Assert
            self.assertIn('disagree', report['questions'][0]['comparison'])
            self.assertIsNone(report['questions'][0]['matching_encoded_value'])


def trial_sample(value='Auto', encoded=0, boot='boot-a', proposed=False):
    obs = sample(value, boot)
    witness = {'identity': GUID+':1', 'field': {'field_schema_digest': 'fixture'},
               'attribute_mask':7, 'observed_encoded':encoded, 'observed_answer':value,
               'layout_verified':False, 'write_allowed':False}
    if proposed:
        witness['proposed_encoded'] = 1
    obs['firmware']['field_witness'] = witness
    return obs


class FieldTrialTests(unittest.TestCase):
    def begin(self, root):
        with patch.object(trial, 'observation', return_value=trial_sample(proposed=True)):
            return trial.begin(root, 'field', ['Power Limit'], GUID, 1, 'Auto', '2400', True, True, True)

    def advance(self, root, obs):
        with patch.object(trial,'boot_id',return_value=obs['boot_id']), patch.object(
                trial,'observation',return_value=obs):
            return trial.advance(root, 'field')

    def test_field_witness_required_across_change_and_restoration_boots(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            self.begin(path)
            # Act
            self.advance(path, trial_sample('2400',1,'boot-a'))
            self.advance(path, trial_sample('2400',1,'boot-b'))
            self.advance(path, trial_sample('Auto',0,'boot-b'))
            result = self.advance(path, trial_sample('Auto',0,'boot-c'))
            # Assert
            self.assertEqual(result['state'], trial.PHASES[-1])
            self.assertTrue(result['field_change_and_restoration_observed_across_boots'])
            self.assertFalse(result['linux_write_verified'])
            self.assertEqual(trial.read(path,'field')['state'],trial.PHASES[-1])

    def test_package_reordering_does_not_quarantine_cross_boot_field(self):
        # Arrange - two real synthetic HII package lists; the target question
        # remains byte-for-byte identical while the preceding package moves.
        def package(group, qid):
            g = uuid.UUID(group).bytes_le
            body = opcode(0x0e, g+bytes(5), True)
            body += opcode(0x24, uuid.UUID(STORE).bytes_le+struct.pack('<HH',1,12)+b'Setup\0')
            body += opcode(1, struct.pack('<HH',1,1), True)
            body += opcode(5, struct.pack('<HHHHHB',2,3,qid,1,2,0)+bytes([0x10,0,1,1]), True)
            body += opcode(9, struct.pack('<HBBB',4,0,0,0))
            body += opcode(9, struct.pack('<HBBB',5,0,0,1))
            body += opcode(0x29)*3
            forms = (4+len(body)).to_bytes(3,'little')+b'\x02'+body+b'\x04\x00\x00\xdf'
            return g+struct.pack('<I',20+len(forms))+forms

        target = package(GUID, 1)
        unrelated = package('12345678-1234-1234-1234-123456789abc', 7)
        initial = native.parse(target+unrelated)[0]
        reordered = native.parse(unrelated+target)[1]
        self.assertNotEqual(initial['binary_offset'], reordered['binary_offset'])
        self.assertEqual({k:v for k,v in initial.items() if k != 'binary_offset'},
                         {k:v for k,v in reordered.items() if k != 'binary_offset'})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            efivars = root/'efivars'
            efivars.mkdir()

            def observation(record, value, encoded, boot, proposed=None):
                row = snapshot_fixture(1, value)
                row['question']['flags'] = []
                row['direct_native'] = copy.deepcopy(record)
                row['dependency_option_map'] = {'Auto': 0, '2400': 1}
                variable(efivars, value=encoded)
                obs = sample(value, boot)
                obs['firmware']['field_witness'] = fields.witness(
                    [row], [copy.deepcopy(row)], ['Power Limit'], efivars,
                    GUID+':1', value, proposed)
                return obs

            prepared = observation(initial, 'Auto', 0, 'boot-a', '2400')
            with patch.object(trial, 'observation', return_value=prepared):
                trial.begin(root, 'field', ['Power Limit'], GUID, 1, 'Auto', '2400', True, True, True)
            # Act - change, reboot with reordered database, restore and reboot
            self.advance(root, observation(initial, '2400', 1, 'boot-a'))
            persisted = self.advance(root, observation(reordered, '2400', 1, 'boot-b'))
            # Assert - distinct boot with unrelated HII movement is accepted
            self.assertEqual(persisted['state'], trial.PHASES[2])
            self.advance(root, observation(reordered, 'Auto', 0, 'boot-b'))
            result = self.advance(root, observation(initial, 'Auto', 0, 'boot-c'))
            self.assertEqual(result['state'], trial.PHASES[-1])
            self.assertTrue(result['field_change_and_restoration_observed_across_boots'])
            self.assertFalse(result['linux_write_verified'])

    def test_digest_retains_semantic_field_changes(self):
        # Arrange
        n = raw_fixture()[0]['direct_native']
        original, _ = fields.layout(n)
        # Act / Assert - question metadata, option encodings, store location
        # and GUID opcode evidence must still invalidate the field digest.
        for change in ({'flags': 16}, {'option_values': [[0, 1]]},
                       {'varstore_info_raw': 4}, {'prompt_id': 999},
                       {'guid_opcode_inventory': {'shapes': [], 'truncated': False}}):
            with self.subTest(change=change):
                altered, _ = fields.layout({**n, **change})
                self.assertNotEqual(altered['field_schema_digest'], original['field_schema_digest'])

    def test_changed_backend_label_but_unchanged_bytes_quarantines(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            self.begin(path)
            # Act
            result = self.advance(path, trial_sample('2400',0,'boot-b'))
            # Assert
            self.assertEqual(result['state'],'quarantined')
            self.assertFalse(result['field_change_and_restoration_observed_across_boots'])

    def test_missing_or_changed_layout_on_restoration_quarantines(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            self.begin(path)
            self.advance(path, trial_sample('2400',1))
            self.advance(path, trial_sample('2400',1,'boot-b'))
            bad = trial_sample('Auto',0,'boot-b')
            bad['firmware']['field_witness']['field']['field_schema_digest'] = 'other'
            # Act
            result = self.advance(path,bad)
            # Assert
            self.assertEqual(result['state'],'quarantined')
            self.assertFalse(result['field_change_and_restoration_observed_across_boots'])

    def test_old_trial_evidence_cannot_be_promoted_to_field_witness(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            with patch.object(trial,'observation',return_value=sample()):
                # Act / Assert
                with self.assertRaises(ValueError):
                    trial.begin(path,'field',['Power Limit'],GUID,1,'Auto','2400',True,True,True)
                self.assertFalse(trial.path_for(path,'field').exists())


if __name__ == '__main__':
    unittest.main()
