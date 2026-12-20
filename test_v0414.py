# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
import copy
import io
import json
import struct
import unittest
from unittest.mock import patch

import siliconhelm
import siliconhelm_dependencies as deps
import siliconhelm_evidence as evidence
import siliconhelm_native as native
import siliconhelm_snapshot as snapshots
from test_v041 import opcode
from test_v043 import database
from test_v044 import q, rows


def condition(*tokens):
    return {'status': 'decoded symbolic expression', 'postfix': list(tokens)}


def fixture(answer='Enabled'):
    # Arrange a hidden question controlled by an unnamed same-package question.
    records = native.parse(database(opcode(0x12, struct.pack('<HH', 4136, 1)), (4008, 4136)))
    # The fixture generator applies the same expression to both questions.
    # Remove the second question's artificial self-dependency.
    records[1]['condition_expressions'] = []
    records[1]['conditions'] = []
    records[0]['store'] = {'type': 'buffer', 'name': 'Setup'}
    records[1]['store'] = {'type': 'buffer', 'name': 'SystemAccess', 'guid': deps.SYSTEM_ACCESS_GUID}
    hidden = q(4008, answer='Auto <suppressed>', options=['Auto', 'Manual'], flags=[])
    hidden['name'] = 'Fixture Power Limit'
    parent = q(4136, answer=answer, options=['Disabled', 'Enabled'], flags=[])
    parent['name'] = ''
    raw = rows(hidden, parent)
    evidence.annotate(raw, rows(parent), records, enhanced=True)
    raw[1]['dependency_option_map'] = {'Disabled': 0, 'Enabled': 1}
    return raw


class DependencyTests(unittest.TestCase):
    def test_evaluate_standard_expressions_and_fail_closed(self):
        # Arrange
        expr = condition({'op': 'EQ_ID_VAL', 'questions': [4136], 'value': 1},
                         {'op': 'EQ_ID_LIST', 'questions': [10], 'values': [2, 3]},
                         {'op': 'AND'})
        # Act / Assert
        self.assertIs(deps.evaluate(expr, {4136: 1, 10: 2}), True)
        self.assertIs(deps.evaluate(expr, {4136: 0, 10: 2}), False)
        self.assertIsNone(deps.evaluate(expr, {4136: 0}))
        self.assertIsNone(deps.evaluate(expr, {4136: True, 10: 2}))
        self.assertIsNone(deps.evaluate(condition({'op': 'AND'}), {}))
        self.assertIsNone(deps.evaluate(condition({'op': 'UINT', 'value': 1}), {}))

    def test_dependencies_expand_and_evaluate_unnamed_question(self):
        # Arrange
        raw = fixture()
        # Act
        result = deps.inventory(raw, ['Power Limit'], copy.deepcopy(raw))
        # Assert
        self.assertEqual(result['dependency_questions'], 1)
        parent = next(r for r in result['questions'] if r['scope'] == 'dependency')
        child = next(r for r in result['questions'] if r['scope'] == 'matched question')
        self.assertEqual(parent['storage']['name'], 'SystemAccess')
        self.assertEqual(parent['encoded_value'], 1)
        self.assertEqual(child['condition_results'][0]['result'], 'true')
        self.assertFalse(parent['applicability_verified'])
        self.assertFalse(result['write_allowed'])

    def test_option_mapping_conflict_withholds_numeric_evaluation(self):
        # Arrange
        raw = fixture()
        repeat = copy.deepcopy(raw)
        repeat[1]['dependency_option_map'] = {'Disabled': 1, 'Enabled': 0}
        # Act
        result = deps.inventory(raw, ['Power Limit'], repeat)
        # Assert
        child = next(r for r in result['questions'] if r['scope'] == 'matched question')
        self.assertEqual(child['condition_results'][0]['result'], 'unknown')

    def test_exact_systemaccess_diagnostic_is_not_id_guess(self):
        # Arrange
        raw = fixture()
        raw[0]['question']['answer'] = ('0 <selectable or grayed-out: EFI_IFR_EQ_ID_VAL of question 0x1028: '
            '<ValueUnavailable: no EFI variable SystemAccess-' + deps.SYSTEM_ACCESS_GUID.lower()
            + '; HII buffer varstore requires EFI_HII_CONFIG_ACCESS_PROTOCOL; the AMI setup browser keeps its access level there (0 Administrator, 1 User); --access-level administrator|user states one>>')
        # Act
        result = deps.inventory(raw, ['Power Limit'])
        child = next(r for r in result['questions'] if r['scope'] == 'matched question')
        # Assert
        self.assertEqual(child['backend_blockers'][0]['question_id'], 4136)
        self.assertTrue(child['backend_blockers'][0]['native_store_correlated'])
        self.assertFalse(child['backend_blockers'][0]['live_access_level_verified'])
        self.assertIsNone(deps.access_blocker(raw[0], raw[1], 4137))

    def test_option_labels_require_full_signature_and_identity(self):
        # Arrange
        raw = fixture()
        n = raw[1]['direct_native']
        n['option_values'] = [[0, 0], [0, 1]]
        form = {'native_candidate': copy.deepcopy(n), 'native_match': 'sequence + option encoding',
                'name': '', 'help': raw[1]['question'].get('help', ''),
                'options': [{'label': 'Disabled', 'raw': 'NumSize8(0)'},
                            {'label': 'Enabled', 'raw': 'NumSize8(1)'}]}
        # Act
        deps.attach_option_maps(raw, [form])
        # Assert
        self.assertEqual(raw[1]['dependency_option_map'], {'Disabled': 0, 'Enabled': 1})
        form['options'][0]['raw'] = 'NumSize8(1)'
        deps.attach_option_maps(raw, [form])
        self.assertNotIn('dependency_option_map', raw[1])

    def test_live_collection_attaches_maps_on_both_discovery_passes(self):
        # Arrange - mock only hardware/backend boundaries; actual text parser,
        # native correlation, option mapping and dependency collection run.
        raw = fixture()
        raw[1]['question']['name'] = 'Fixture controller'
        records = [copy.deepcopy(r['direct_native']) for r in raw]
        for n in records:
            n['option_values'] = [[0, 0], [0, 1]]
        questions = [r['question'] for r in raw]
        text = f"""Packagelist {records[0]['package']}OpCode: ROOT
    OpCode: FormSet - Setup - GUID {records[0]['guid']} - ClassGUID fixture
        OpCode: Form
            OpCode: OneOf - Q: Fixture Power Limit - Help: Memory frequency
                OpCode: OneOfOption - S: Auto
                -Value:NumSize8(0)
                OpCode: OneOfOption - S: Manual
                -Value:NumSize8(1)
            OpCode: OneOf - Q: Fixture controller - Help: Memory frequency
                OpCode: OneOfOption - S: Disabled
                -Value:NumSize8(0)
                OpCode: OneOfOption - S: Enabled
                -Value:NumSize8(1)
"""
        firmware = deps.config.firmware
        with patch.object(firmware, 'collect_enhanced', return_value=(
                json.dumps(questions), text, 'fixture', json.dumps([questions[1]]))) as backend, patch.object(
                firmware, 'trusted_backend', return_value='/fixture/uefisettings'), patch.object(
                siliconhelm, 'checked'), patch.object(native, 'read_file', return_value=records), patch.object(
                snapshots, 'hardware', return_value={'fixture': True}), patch.object(deps.os, 'geteuid', return_value=0):
            # Act
            report = deps.collect(['Power Limit'], values=True)
            # Assert
            self.assertEqual(backend.call_count, 2)
            parent = next(r for r in report['questions'] if r['scope'] == 'dependency')
            child = next(r for r in report['questions'] if r['scope'] == 'matched question')
            self.assertEqual(parent['encoded_value'], 1)
            self.assertEqual(child['condition_results'][0]['result'], 'true')
            ordinary, _ = deps.config.collect_rows()
            self.assertNotIn('dependency_option_map', ordinary[1])

    def test_sensitive_dependency_names_redacted_by_help_or_store(self):
        for field in ('help', 'store'):
            with self.subTest(field=field):
                # Arrange
                raw = fixture()
                raw[1]['question']['name'] = 'Sensitive dependency'
                if field == 'help':
                    raw[1]['question']['help'] = 'Administrator password secret'
                else:
                    raw[1]['direct_native']['store']['name'] = 'PasswordStore'
                # Act
                report = deps.inventory(raw, ['Power Limit'], copy.deepcopy(raw))
                # Assert
                self.assertEqual(report['dependency_questions'], 0)
                self.assertEqual(len(report['questions']), 1)
                self.assertIsNone(report['questions'][0]['dependencies'][0]['name'])
                self.assertNotIn('Sensitive dependency', json.dumps(report))
                self.assertEqual(report['questions'][0]['condition_results'][0]['result'], 'unknown')

    def test_simulation_explicit_and_no_baseline_access(self):
        # Arrange
        output = io.StringIO()
        with patch.object(deps, 'collect', return_value={'simulated_access_level': 'administrator'}) as collect, patch.object(
                snapshots, 'directory', side_effect=AssertionError('baseline accessed')):
            # Act
            with contextlib.redirect_stdout(output):
                rc = siliconhelm.main(['bios', 'snapshot', 'dependencies', '--name', 'Power Limit',
                                       '--values', '--simulate-access-level', 'administrator'])
            # Assert
            self.assertEqual(rc, 0)
            collect.assert_called_once_with(['Power Limit'], True, 'administrator')
            self.assertEqual(json.loads(output.getvalue())['simulated_access_level'], 'administrator')


if __name__ == '__main__':
    unittest.main()
