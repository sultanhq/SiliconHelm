# SPDX-License-Identifier: GPL-3.0-or-later
import json
import unittest
from unittest.mock import patch
from pathlib import Path
import siliconhelm
import siliconhelm_tui as tui

class HiiTests(unittest.TestCase):
    def test_duplicates_preserved(self):
        # Arrange - firmware exposes multiple questions with identical labels
        raw=json.dumps([{'name':'DRAM Frequency','answer':'Auto','options':['Auto','DDR4-1600']},{'name':'DRAM Frequency','answer':'Auto','options':['Auto']}])
        # Act
        result=tui.parse_hii(raw)
        # Assert
        self.assertEqual([x['row'] for x in result],[1,2])
        self.assertEqual([x['duplicates'] for x in result],[2,2])
        self.assertNotEqual(result[0]['question']['options'],result[1]['question']['options'])
    def test_bad_response_fails_closed(self):
        # Arrange - backend error or malformed question
        for raw in ('not JSON','{"error":"oops"}','[]','[{"name":"a"}]'):
            # Act / Assert
            with self.assertRaises(siliconhelm.SiliconHelmError): tui.parse_hii(raw)
    def test_category(self):
        # Arrange
        row={'question':{'name':'SYS Fan1 Smart Fan Control'}}
        # Act / Assert
        self.assertTrue(tui.hii_category(row,'Fans'))
        self.assertFalse(tui.hii_category(row,'Memory'))
        self.assertFalse(tui.hii_category(row,'CPU / power'))
    @patch('siliconhelm_tui.os.geteuid',return_value=1000)
    @patch('siliconhelm.checked')
    def test_no_unprivileged_execution(self, checked, uid):
        # Arrange - non-root session
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError): tui.hii_questions()
        checked.assert_not_called()
    @patch('siliconhelm_tui.os.geteuid',return_value=0)
    @patch('siliconhelm.checked')
    def test_fixed_read_command(self,checked,uid):
        # Arrange - model an administrator-owned installed executable
        from types import SimpleNamespace
        p=Path('/usr/local/bin/uefisettings')
        checked.return_value='[{"name":"XMP","answer":"Disabled","options":["Disabled"]}]'
        with patch.object(Path,'resolve',return_value=p),patch.object(Path,'stat',return_value=SimpleNamespace(st_uid=0,st_mode=0o100755)),patch.object(Path,'is_file',return_value=True),patch('siliconhelm_tui.os.access',return_value=True):
            # Act
            result=tui.hii_questions()
        # Assert
        checked.assert_called_once_with(str(p),'hii','list-questions','--json',timeout=120)
        self.assertEqual(result[0]['question']['answer'],'Disabled')
