# SPDX-License-Identifier: GPL-3.0-or-later
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import siliconhelm
import siliconhelm_tui as tui

SAMPLE='''Setup Question = DRAM Frequency
Token = 123
Options =*[00]Auto // current
         [01]2666
         [02]2933

Setup Question = DRAM Frequency
Token = 456
Options = [00]Auto
         *[01]2400
'''

class TuiTests(unittest.TestCase):
    def test_ami_options_and_duplicates(self):
        # Arrange
        raw=SAMPLE
        # Act
        result=tui.parse_ami(raw)
        # Assert
        self.assertEqual([x['current'] for x in result],['Auto','2400'])
        self.assertEqual(result[0]['options'][1]['label'],'2666')
        self.assertIn('Token = 456',result[1]['raw'])

    def test_ami_unknown_selection(self):
        # Arrange
        raw='Setup Question = Voltage\nValue = 123\n'
        # Act
        result=tui.parse_ami(raw)
        # Assert
        self.assertEqual(result[0]['current'],'See raw details')

    @patch('siliconhelm.checked')
    @patch('siliconhelm_tui.os.geteuid',return_value=1000)
    def test_ami_requires_root(self,uid,checked):
        # Arrange
        binary='/not/installed'
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError):tui.ami_export(binary)
        checked.assert_not_called()

    @patch('siliconhelm.checked')
    @patch('siliconhelm_tui.os.geteuid',return_value=0)
    def test_ami_rejects_untrusted_path(self,uid,checked):
        # Arrange
        with tempfile.TemporaryDirectory() as temp:
            binary=Path(temp)/'SCELNX_64';binary.write_text('fake');binary.chmod(0o777)
            # Act / Assert
            with self.assertRaises(siliconhelm.SiliconHelmError):tui.ami_export(binary)
            checked.assert_not_called()

    @patch('siliconhelm_tui.os.geteuid',return_value=0)
    def test_governor(self,uid):
        # Arrange
        with tempfile.TemporaryDirectory() as temp, patch('siliconhelm.SYS',Path(temp)):
            p=Path(temp)/'devices/system/cpu/cpufreq/policy0';p.mkdir(parents=True)
            (p/'scaling_available_governors').write_text('powersave performance')
            (p/'scaling_governor').write_text('powersave')
            # Act
            result=tui.cpu_governor('policy0','performance','powersave')
            # Assert
            self.assertEqual(result,'performance')
            self.assertEqual((p/'scaling_governor').read_text().strip(),'performance')
            # Act / Assert: stale request never changes the current value.
            with self.assertRaises(siliconhelm.SiliconHelmError):tui.cpu_governor('policy0','powersave','powersave')
            self.assertEqual((p/'scaling_governor').read_text().strip(),'performance')

    def test_terminal_escape_removed(self):
        # Arrange
        text='hello\x1b[2J\x07'
        # Act
        result=tui.clean(text)
        # Assert
        self.assertNotIn('\x1b',result);self.assertNotIn('\x07',result)

if __name__=='__main__':unittest.main()
