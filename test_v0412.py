# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
import io
import json
import struct
import unittest
import uuid
from unittest.mock import patch

import siliconhelm
import siliconhelm_evidence as evidence
import siliconhelm_native as native
import siliconhelm_snapshot as snapshots
from test_v041 import opcode
from test_v044 import q, rows, GUID
from test_v048 import PLATFORM, fixture


def numeric_database(flags, data, vendor_extension=False):
    g = uuid.UUID(GUID).bytes_le
    body = opcode(0x0e, g+bytes(5), True)
    body += opcode(0x24, g+struct.pack('<HH', 1, 128)+b'Setup\0')
    body += opcode(1, struct.pack('<HH', 9, 1), True)
    body += opcode(7, struct.pack('<HHHHHB', 20, 21, 1, 1, 8, 0)+bytes([flags])+data)
    if vendor_extension:
        body += opcode(0x5f, g)
    body += opcode(0x29)*2
    package = (4+len(body)).to_bytes(3, 'little')+b'\x02'+body+b'\x04\x00\x00\xdf'
    return g+struct.pack('<I', 20+len(package))+package


def numeric_row(answer, flags, data, vendor_extension=False):
    question = q(answer=answer, options=[], flags=[])
    question['name'] = 'Fixture Power Limit'
    raw = rows(question)
    records = native.parse(numeric_database(flags, data, vendor_extension))
    evidence.annotate(raw, rows(question), records, enhanced=True)
    return raw[0]


class CoverageTests(unittest.TestCase):
    def test_signed_and_hex_observations_not_preview(self):
        # Arrange - actual native binary fixtures, no firmware reads.
        signed = numeric_row('-5', 0x00, bytes([246, 10, 5]))
        hexa = numeric_row('0x10', 0x21, struct.pack('<HHH', 0, 32, 4))
        # Act
        for row in (signed, hexa):
            with self.subTest(row=row['question']['answer']):
                report = snapshots.observe([row], ['Power Limit'], PLATFORM)
                # Assert
                self.assertTrue(report['entries'][0]['comparable'])
                self.assertEqual(report['entries'][0]['observed'], str(int(row['question']['answer'], 0)))
                self.assertIsNone(evidence.numeric_bounds(row))
                self.assertFalse(report['write_allowed'])
                self.assertFalse(report['restore_supported'])
                snapshots.validate(report)

    def test_new_encodings_fail_closed(self):
        # Arrange
        cases = [
            numeric_row('251', 0, bytes([246, 10, 5])),  # unsigned rendering of -5
            numeric_row('-4', 0, bytes([246, 10, 5])),  # step mismatch
            numeric_row('10', 0x20, bytes([0, 32, 1])),  # ambiguous hex
            numeric_row('0x21', 0x20, bytes([0, 32, 1])),
            numeric_row('0x01', 0x30, bytes([0, 32, 1])),  # reserved flags
            numeric_row('0x01', 0x20, bytes([0, 32])),  # truncated
            numeric_row('0x01', 0x20, bytes([0, 32, 1]), True),
        ]
        # Act
        reports = [snapshots.observe([r], ['Power Limit'], PLATFORM) for r in cases]
        # Assert
        self.assertTrue(all(not r['entries'][0]['comparable'] for r in reports))
        self.assertTrue(all(r['entries'][0]['observed'] is None for r in reports))

    def test_new_encodings_do_not_bypass_callback_or_native_flags(self):
        # Arrange
        row = numeric_row('-5', 0, bytes([246, 10, 5]))
        row['direct_native']['flags'] = 4
        # Act
        report = snapshots.observe([row], ['Power Limit'], PLATFORM)
        # Assert
        self.assertFalse(report['entries'][0]['comparable'])

    def test_changed_encoding_and_changed_value_distinguished(self):
        # Arrange
        a = numeric_row('0x10', 0x20, bytes([0, 32, 4]))
        b = numeric_row('0x14', 0x20, bytes([0, 32, 4]))
        c = numeric_row('0x14', 0x20, bytes([0, 40, 4]))
        # Act
        old, changed, schema = [snapshots.observe([r], ['Power Limit'], PLATFORM) for r in (a, b, c)]
        # Assert
        self.assertEqual(len(snapshots.diff(old, changed)['changed']), 1)
        self.assertFalse(snapshots.diff(old, schema)['changed'])
        self.assertEqual(len(snapshots.diff(old, schema)['unknown']), 1)

    def test_hex_spelling_changes_are_not_drift(self):
        # Arrange
        a = numeric_row('0x0A', 0x20, bytes([0, 32, 1]))
        b = numeric_row('0X0a', 0x20, bytes([0, 32, 1]))
        # Act
        report = snapshots.diff(*[snapshots.observe([r], ['Power Limit'], PLATFORM) for r in (a, b)])
        # Assert
        self.assertEqual(report['unchanged'], 1)
        self.assertFalse(report['changed'])

    def test_coverage_accounts_for_all_matches_and_omits_values(self):
        # Arrange
        good = fixture(1)
        secret = fixture(2)
        secret['question'].update(name='Power Limit Password', answer='NOT A REAL SECRET')
        ambiguous = fixture(3)
        callback = fixture(4)
        callback['evidence_state'] = 'unknown'
        callback['evidence_reason'] = 'firmware callback unresolved'
        missing = fixture(5)
        missing.pop('direct_native')
        # Act
        report = snapshots.observe([good, secret, ambiguous, ambiguous, callback, missing],
                                    ['Power Limit', 'Fixture'], PLATFORM, coverage=True)
        # Assert
        self.assertEqual(report['matched_questions'], 6)
        self.assertEqual(report['comparables'], 1)
        self.assertEqual(report['omitted_count'], 2)
        self.assertEqual(report['reason_counts'], {
            'comparable': 1, 'sensitive field omitted': 1,
            'missing or ambiguous native identity': 3, 'firmware callback unresolved': 1})
        self.assertNotIn('NOT A REAL SECRET', str(report))
        self.assertNotIn('Power Limit Password', str(report))
        self.assertTrue(all('observed' not in r for r in report['questions']))

    def test_actual_backend_disagreement_reason(self):
        # Arrange
        raw = rows(q(answer='Auto'))
        filtered = rows(q(answer='2400'))
        record = fixture()['direct_native']
        # Act
        evidence.annotate(raw, filtered, [record], enhanced=True)
        result = snapshots.observe(raw, ['DRAM Frequency'], PLATFORM, coverage=True)
        # Assert
        self.assertEqual(result['reason_counts'], {'normal and inclusive observations disagree': 1})
        self.assertEqual(result['comparables'], 0)

    def test_coverage_cli_does_not_access_saved_snapshots(self):
        # Arrange
        output = io.StringIO()
        with patch.object(snapshots, 'collect', return_value={'comparables': 15}) as collect, patch.object(
                snapshots, 'directory', side_effect=AssertionError('snapshot directory accessed')):
            # Act
            with contextlib.redirect_stdout(output):
                rc = siliconhelm.main(['bios', 'snapshot', 'coverage', '--name', 'Power Limit',
                                       '--name', 'DRAM Frequency'])
            # Assert
            self.assertEqual(rc, 0)
            collect.assert_called_once_with(['Power Limit', 'DRAM Frequency'], coverage=True)
            self.assertEqual(json.loads(output.getvalue()), {'comparables': 15})


if __name__ == '__main__':
    unittest.main()
