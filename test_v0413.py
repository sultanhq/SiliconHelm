# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
import copy
import io
import json
import struct
import unittest
from unittest.mock import patch

import siliconhelm
import siliconhelm_native as native
import siliconhelm_evidence as evidence
import siliconhelm_snapshot as snapshots
from test_v041 import opcode
from test_v043 import database
from test_v044 import q, rows


class HiddenDiscoveryTests(unittest.TestCase):
    def test_symbolic_question_comparisons_and_nested_boolean_expression(self):
        # Arrange - EQ_ID_VAL(10, 1), EQ_ID_LIST(11, [2,3]), NOT, AND.
        expr = (opcode(0x12, struct.pack('<HH', 10, 1), True)
                + opcode(0x14, struct.pack('<HHHH', 11, 2, 2, 3))
                + opcode(0x17) + opcode(0x15) + opcode(0x29))
        # Act
        rec = native.parse(database(expr))[0]
        decoded = rec['condition_expressions'][0]
        # Assert
        self.assertEqual(decoded['status'], 'decoded symbolic expression')
        self.assertEqual(decoded['question_ids'], [10, 11])
        self.assertEqual([t['op'] for t in decoded['postfix']], ['EQ_ID_VAL', 'EQ_ID_LIST', 'NOT', 'AND'])
        self.assertEqual(decoded['evaluation'], 'not evaluated')
        self.assertIsNone(rec['conditions'][0]['result'])
        self.assertFalse(rec['write_allowed'])

    def test_unsupported_and_bad_arity_never_report_complete(self):
        # Arrange
        inputs = [
            opcode(0x12, struct.pack('<HH', 10, 1), True)+opcode(0x56)+opcode(0x29),
            opcode(0x15),
            opcode(0x14, struct.pack('<HHH', 10, 2, 1)),
            opcode(0x46, b'', True)+opcode(0x47)+opcode(0x29),
        ]
        # Act
        reports = [native.parse(database(expr))[0]['condition_expressions'][0] for expr in inputs]
        # Assert
        self.assertTrue(all(r['status'] == 'partial or unsupported expression' for r in reports))
        self.assertEqual(reports[0]['question_ids'], [10])

    def test_hidden_value_and_dependency_remain_separate_from_applicability(self):
        # Arrange - both questions are found in inclusive discovery, dependency
        # outside the requested name filter.
        records = native.parse(database(opcode(0x12, struct.pack('<HH', 10, 1)), (42, 10)))
        records[0]['store'] = {'type': 'buffer'}
        hidden = q(42, answer='Auto <suppressed>', options=['Auto', '2400'], flags=[])
        hidden['name'] = 'Fixture DRAM Frequency'
        parent = q(10, flags=[])
        parent['name'] = 'Fixture controller'
        raw = rows(hidden, parent)
        evidence.annotate(raw, rows(parent), records, enhanced=True)
        # Act
        report = snapshots.hidden_inventory(raw, ['DRAM Frequency'], copy.deepcopy(raw))
        item = report['questions'][0]
        # Assert
        self.assertEqual(report['matched_questions'], 1)
        self.assertEqual(item['dependencies'], [{'question_id': 10, 'name': 'Fixture controller',
                                                  'identity': 'unique same-package candidate'}])
        self.assertEqual(item['visibility'], 'suppressed')
        self.assertEqual(item['reported_value'], 'Auto')
        self.assertEqual(item['advertised_options'], ['Auto', '2400'])
        self.assertEqual(item['value_state'], 'repeatable backend-reported value')
        self.assertFalse(item['applicability_verified'])
        self.assertFalse(report['write_allowed'])

    def test_hidden_repeated_value_withheld_for_changed_answers_or_callback(self):
        # Arrange
        hidden = q(42, answer='Auto <suppressed>', options=['Auto', '2400'], flags=[])
        raw = rows(hidden)
        evidence.annotate(raw, [], native.parse(database(opcode(0x46))), enhanced=True)
        changed = copy.deepcopy(raw)
        changed[0]['question']['answer'] = '2400 <suppressed>'
        callback = copy.deepcopy(raw)
        callback[0]['question']['flags'] = ['CALLBACK']
        # Act
        reports = [snapshots.hidden_inventory(raw, ['DRAM Frequency'], changed),
                   snapshots.hidden_inventory(callback, ['DRAM Frequency'], copy.deepcopy(callback)),
                   snapshots.hidden_inventory(raw, ['DRAM Frequency'])]
        # Assert
        self.assertTrue(all(r['questions'][0]['reported_value'] is None for r in reports))
        self.assertEqual(reports[0]['questions'][0]['value_state'], 'repeated observations disagree')
        self.assertEqual(reports[2]['questions'][0]['value_state'], 'not requested')

    def test_missing_or_duplicate_dependency_is_unresolved(self):
        # Arrange
        records = native.parse(database(opcode(0x12, struct.pack('<HH', 10, 1)), (42, 10, 10)))
        hidden = q(42, answer='Auto <suppressed>', flags=[])
        raw = rows(hidden, q(10), q(10))
        evidence.annotate(raw, [], records, enhanced=True)
        # Act
        report = snapshots.hidden_inventory(raw, ['DRAM Frequency'])
        item = next(r for r in report['questions'] if r['id'] and r['id'].endswith(':42'))
        # Assert
        self.assertEqual(item['dependencies'][0]['identity'], 'unresolved')
        self.assertEqual(item['dependency_status'], 'partial or unknown')

    def test_cli_never_accesses_baseline_directory(self):
        # Arrange
        output = io.StringIO()
        with patch.object(snapshots, 'collect_hidden', return_value={'mode': 'fixture'}) as collect, patch.object(
                snapshots, 'directory', side_effect=AssertionError('snapshot directory accessed')):
            # Act
            with contextlib.redirect_stdout(output):
                rc = siliconhelm.main(['bios', 'snapshot', 'hidden', '--name', 'Power Limit', '--values'])
            # Assert
            self.assertEqual(rc, 0)
            collect.assert_called_once_with(['Power Limit'], True)
            self.assertEqual(json.loads(output.getvalue()), {'mode': 'fixture'})


if __name__ == '__main__':
    unittest.main()
