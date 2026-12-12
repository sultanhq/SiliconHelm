# SPDX-License-Identifier: GPL-3.0-or-later
import json
import struct
import unittest
import uuid
from unittest.mock import Mock

import siliconhelm_native as native
import siliconhelm_settings as settings
import siliconhelm_tui as tui
from test_v041 import opcode


def question(name, answer='Auto', options=None):
    return {'name': name, 'answer': answer, 'options': options or ['Auto', 'Enabled'], 'help': 'Example'}


def database(expression, ids=(42,)):
    g = uuid.UUID('7b59104a-c00d-4158-87ff-f04d6396a915').bytes_le
    body = opcode(0x0e,g+bytes(5),True)+opcode(1,struct.pack('<HH',9,1),True)
    body += opcode(0x0a,b'',True)+expression
    for qid in ids:
        body += opcode(5,struct.pack('<HHHHHB',20,21,qid,1,8,0)+bytes(4),True)+opcode(0x29)
    body += opcode(0x29)*3
    package=(4+len(body)).to_bytes(3,'little')+b'\x02'+body+b'\x04\x00\x00\xdf'
    return g+struct.pack('<I',20+len(package))+package


class SettingsTests(unittest.TestCase):
    def test_curated_groups_preserve_duplicates_and_exact_names(self):
        # Arrange - similar names must not be mistaken for a setting.
        rows=tui.parse_hii(json.dumps([question('DRAM Frequency'),question('DRAM Frequency','2400'),question('Hidden DRAM Frequency'),question('Long Duration Power Limit(W)     65W','0')]))
        # Act
        groups=settings.catalogue(rows)
        # Assert
        item=groups['Memory configuration'][0]
        self.assertEqual(item['label'],'DRAM frequency')
        self.assertEqual([r['row'] for r in item['variants']],[1,2])
        self.assertIn('Mixed stored values',settings.summary(item))
        self.assertEqual(groups['Power and thermal limits'][0]['variants'][0]['row'],4)
        self.assertFalse(groups['Cooling'])

    def test_navigation_and_explicit_variant_selection(self):
        # Arrange
        rows=tui.parse_hii(json.dumps([question('DRAM Frequency'),question('DRAM Frequency','2400')]))
        ui=tui.UI.__new__(tui.UI); ui.settings_group=None; ui.query=''; ui.index=ui.offset=0
        ui.choose=Mock(return_value=settings.variant_label(rows[1])+' | unknown'); ui.preview_question=Mock()
        # Act
        ui.settings_action({'settings_group':'Memory configuration'})
        item=settings.catalogue(rows)['Memory configuration'][0]
        ui.settings_action({'settings_item':item},preview=True)
        # Assert
        self.assertEqual(ui.settings_group,'Memory configuration')
        ui.preview_question.assert_called_once_with(rows[1])
        ui.settings_action({'settings_back':True})
        self.assertIsNone(ui.settings_group)

    def test_cancel_ambiguous_preview(self):
        # Arrange
        rows=tui.parse_hii(json.dumps([question('DRAM Frequency'),question('DRAM Frequency')]))
        ui=tui.UI.__new__(tui.UI); ui.choose=Mock(return_value=None); ui.preview_question=Mock()
        # Act
        ui.settings_action({'settings_item':settings.catalogue(rows)['Memory configuration'][0]},preview=True)
        # Assert
        ui.preview_question.assert_not_called()


class ConditionsTests(unittest.TestCase):
    def test_literal_conditions_and_unsupported_expression(self):
        # Arrange
        inputs=[opcode(0x46),opcode(0x47),opcode(0x46,b'',True)+opcode(0x47)+opcode(0x29)]
        # Act
        rows=[native.parse(database(expr))[0] for expr in inputs]
        # Assert
        self.assertEqual([r['conditions'][0]['result'] for r in rows],[True,False,None])
        self.assertEqual(rows[0]['visibility'],'literal suppression candidate')
        self.assertEqual(rows[2]['visibility'],'unknown conditions')
        self.assertTrue(all(r['write_allowed'] is False for r in rows))

    def test_duplicate_ids_withheld(self):
        # Arrange
        records=native.parse(database(opcode(0x47),(42,42)))
        forms=[{'package':r['package'],'guid':r['guid'],'kind':'OneOf'} for r in records]
        # Act
        count=native.attach_candidates(forms,records)
        # Assert
        self.assertEqual(count,0)
        self.assertTrue(all(not r['identity_unique'] for r in records))
        self.assertTrue(all('native_candidate' not in f for f in forms))
