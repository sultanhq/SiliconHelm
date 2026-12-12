# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
import struct
import uuid
import siliconhelm_native as native
from test_v041 import opcode


class NativeEvidenceTests(unittest.TestCase):
    def fixture(self):
        g=uuid.UUID('7b59104a-c00d-4158-87ff-f04d6396a915').bytes_le
        f=opcode(0x0e,g+bytes(5),True)+opcode(1,struct.pack('<HH',9,1),True)
        f+=opcode(5,struct.pack('<HHHHHB',20,21,42,1,8,0)+bytes(4),True)
        f+=opcode(9,struct.pack('<HBBB',25,0,0,23))
        f+=opcode(9,struct.pack('<HBBB',26,0,0,27))
        f+=opcode(0x29)*3
        package=(4+len(f)).to_bytes(3,'little')+b'\x02'+f+b'\x04\x00\x00\xdf'
        return g+struct.pack('<I',20+len(package))+package

    def test_option_values(self):
        # Arrange
        raw=self.fixture()
        # Act
        row=native.parse(raw)[0]
        # Assert
        self.assertEqual(row['option_values'],[[0,23],[0,27]])

    def test_matching_options_still_not_writable(self):
        # Arrange
        rows=native.parse(self.fixture()); r=rows[0]
        form={'package':r['package'],'guid':r['guid'],'kind':'OneOf','options':[{'raw':'NumSize8(23)'},{'raw':'NumSize8(27)'}]}
        # Act
        count=native.attach_candidates([form],rows)
        # Assert
        self.assertEqual(count,1)
        self.assertEqual(form['native_match'],'sequence + option encoding')
        self.assertFalse(form['native_candidate']['write_allowed'])

    def test_conflicting_options_remove_stale_candidate(self):
        # Arrange
        rows=native.parse(self.fixture()); r=rows[0]
        form={'package':r['package'],'guid':r['guid'],'kind':'OneOf','options':[{'raw':'NumSize8(99)'}],'native_candidate':{'write_allowed':True}}
        # Act
        count=native.attach_candidates([form],rows)
        # Assert
        self.assertEqual(count,0)
        self.assertNotIn('native_candidate',form)
        self.assertIn('conflict',form['native_match'])

    def test_unsupported_option_not_treated_as_verified(self):
        # Arrange
        rows=native.parse(self.fixture()); r=rows[0]
        form={'package':r['package'],'guid':r['guid'],'kind':'OneOf','options':[{'raw':'StringId(10)'}]}
        # Act
        count=native.attach_candidates([form],rows)
        # Assert
        self.assertEqual(count,1)
        self.assertEqual(form['native_match'],'sequence only')
        self.assertFalse(form['native_candidate']['write_allowed'])
