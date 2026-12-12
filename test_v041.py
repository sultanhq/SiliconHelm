# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from unittest.mock import Mock, patch
import curses
import struct
import uuid
import siliconhelm
import siliconhelm_native as native
import siliconhelm_controls as controls
import siliconhelm_monitor as monitor
import siliconhelm_tui as tui


def opcode(code, payload=b'', scoped=False):
    return bytes([code, (2+len(payload)) | (128 if scoped else 0)])+payload


def fixture():
    g=uuid.UUID('7b59104a-c00d-4158-87ff-f04d6396a915').bytes_le
    f=opcode(0x0e,g+bytes(5),True)+opcode(0x24,g+struct.pack('<HH',1,128)+b'Setup\0')
    f+=opcode(1,struct.pack('<HH',9,1),True)+opcode(0x0a,b'',True)
    f+=opcode(5,struct.pack('<HHHHHB',20,21,42,1,8,0)+bytes(4),True)
    f+=opcode(0x29)*4
    package=(4+len(f)).to_bytes(3,'little')+b'\x02'+f+b'\x04\x00\x00\xdf'
    return g+struct.pack('<I',20+len(package))+package

class NativeTests(unittest.TestCase):
    def test_native_question_and_condition(self):
        # Arrange - synthetic UEFI package with scoped question and buffer store
        raw=fixture()
        # Act
        row=native.parse(raw)[0]
        # Assert
        self.assertEqual((row['question_id'],row['form_id'],row['varstore_info_raw']),(42,9,8))
        self.assertEqual(row['store']['name'],'Setup')
        self.assertEqual(row['conditional_scopes'],['SuppressIf'])
        self.assertFalse(row['write_allowed'])
    def test_reject_truncated_package(self):
        # Arrange
        raw=fixture()[:-1]
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError):native.parse(raw)
    def test_candidate_not_identity(self):
        # Arrange
        rows=native.parse(fixture()); r=rows[0]
        forms=[{'package':r['package'],'guid':r['guid'],'kind':'OneOf'}]
        # Act
        count=native.attach_candidates(forms,rows)
        # Assert
        self.assertEqual(count,1);self.assertFalse(forms[0]['native_candidate']['write_allowed'])
    def test_mismatch_refused(self):
        # Arrange
        rows=native.parse(fixture()); r=rows[0]; forms=[{'package':r['package'],'guid':r['guid'],'kind':'Numeric'}]
        # Act / Assert
        self.assertEqual(native.attach_candidates(forms,rows),0)
        self.assertNotIn('native_candidate',forms[0])

class ControlsTests(unittest.TestCase):
    def test_curve_preview_only(self):
        # Arrange
        old=[(40,20),(55,40),(70,60),(85,100)]; new=[(35,20),*old[1:]]
        # Act
        result=controls.curve_preview('CPU Fan1',old,new,'hash')
        # Assert
        self.assertFalse(result['write_allowed'])
        self.assertIn('unverified',result['applicability'])
    def test_invalid_curve(self):
        # Arrange / Act / Assert
        self.assertFalse(controls.valid_curve([(40,40),(35,50),(70,30),(85,100)]))
    def test_duplicate_curve_excluded(self):
        # Arrange
        rows=[{'question':{'name':f'CPU Fan1 level {i} {k}','answer':str(v)}} for i in range(1,5) for k,v in [('Temperature',i*20),('Fan Speed',i*25)]]
        # Act / Assert
        self.assertIn('CPU Fan1',controls.curves(rows))
        self.assertNotIn('CPU Fan1',controls.curves(rows+[rows[0]]))
    def test_frequency_and_history(self):
        # Arrange / Act / Assert
        self.assertEqual(monitor.frequency('800000'),'0.80 GHz')
        self.assertEqual(monitor.frequency(None),'Unavailable')
        self.assertEqual(monitor.unicode_spark([0,100,None]),'▁█ ')

class DialogTests(unittest.TestCase):
    def ui(self,keys):
        u=tui.UI.__new__(tui.UI); u.s=Mock(); u.s.getmaxyx.return_value=(24,120);u.s.getch.side_effect=keys; u.put=Mock();u.colors={};u.proposals={};u.notice='';return u
    def test_arrow_selection(self):
        # Arrange
        u=self.ui([curses.KEY_DOWN,10])
        # Act
        value=u.choose('Preview',['Auto','2400'],'Auto')
        # Assert
        self.assertEqual(value,'2400')
    def test_escape_cancel(self):
        # Arrange
        u=self.ui([27])
        # Act / Assert
        self.assertIsNone(u.choose('Preview',['Auto','2400'],'Auto'))
    def test_review_clear_in_modal(self):
        # Arrange
        u=self.ui([ord('x'),27]);u.proposals={1:{'name':'Memory','stored':'Auto','proposed':'2400'}}
        # Act
        u.review()
        # Assert
        self.assertEqual(u.proposals,{})
        self.assertEqual(u.notice,'Proposals cleared')

if __name__=='__main__':unittest.main()
