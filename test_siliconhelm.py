# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import unittest
from unittest.mock import patch
import siliconhelm


def setting(**overrides):
    return dict(Name='MemoryFrequency', BiosSettingId='vendor.MemoryFrequency',
                BiosSettingCurrentValue='2133', BiosSettingReadOnly='false',
                BiosSettingPossibleValues=['2133','2400','2666'], **{}) | overrides


class SiliconHelmTests(unittest.TestCase):
    def test_cpu_delta(self):
        # Arrange: two samples with 100 elapsed ticks and 40 idle ticks.
        a, b = (100, 20, 2), (200, 60, 12)
        # Act
        result = siliconhelm.cpu_usage(a, b)
        # Assert
        self.assertEqual(result, {'busy_percent':60.0,'iowait_percent':10.0})

    def test_parse_dimm(self):
        # Arrange
        sample = 'Handle 0x0010, DMI type 17, 40 bytes\nMemory Device\n\tSize: 16 GB\n\tLocator: ChannelA-DIMM0\n\tConfigured Memory Speed: 2133 MT/s\nHandle 0x0011, DMI type 17, 40 bytes\nMemory Device\n\tSize: No Module Installed\n'
        # Act
        result = siliconhelm.parse_dimms(sample)
        # Assert
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]['Configured Memory Speed'],'2133 MT/s')

    def test_parse_spd(self):
        # Arrange
        sample = 'Decoding EEPROM: /sys/test\nMaximum module speed  2133 MT/s (PC4-17000)\nModule Manufacturer  G Skill Intl\nPart Number  F4-3200C14-16GTZ\n'
        # Act
        result = siliconhelm.parse_spd(sample)
        # Assert
        self.assertEqual(result[0]['Maximum module speed'],'2133 MT/s (PC4-17000)')
        self.assertEqual(result[0]['Part Number'],'F4-3200C14-16GTZ')

    def test_invalid_value(self):
        # Arrange
        settings=[setting()]
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError):
            siliconhelm.select_setting(settings,'MemoryFrequency','3200')

    def test_readonly(self):
        # Arrange
        settings=[setting(BiosSettingReadOnly='true')]
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError):
            siliconhelm.select_setting(settings,'MemoryFrequency','2666')

    def test_duplicate(self):
        # Arrange
        settings=[setting(),setting()]
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError):
            siliconhelm.select_setting(settings,'MemoryFrequency','2666')

    @patch('siliconhelm.run')
    @patch('siliconhelm.fw_settings',return_value=[setting()])
    def test_preview_no_write(self, settings, run):
        # Arrange
        args=argparse.Namespace(name='MemoryFrequency',value='2666',apply=False,expect=None,recovery_access=False)
        # Act
        result=siliconhelm.bios_change(args)
        # Assert
        self.assertEqual(result['mode'],'preview')
        run.assert_not_called()

    @patch('siliconhelm.run')
    @patch('siliconhelm.fw_settings',return_value=[setting()])
    def test_apply_requires_recovery(self, settings, run):
        # Arrange
        args=argparse.Namespace(name='MemoryFrequency',value='2666',apply=True,expect='2133',recovery_access=False)
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError): siliconhelm.bios_change(args)
        run.assert_not_called()

    @patch('siliconhelm.run')
    @patch('siliconhelm.os.geteuid',return_value=0)
    @patch('siliconhelm.fw_settings',return_value=[setting()])
    def test_stale_plan_no_write(self, settings, uid, run):
        # Arrange
        args=argparse.Namespace(name='MemoryFrequency',value='2666',apply=True,expect='2400',recovery_access=True)
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError): siliconhelm.bios_change(args)
        run.assert_not_called()

    @patch('siliconhelm.run')
    @patch('siliconhelm.fw_settings',side_effect=siliconhelm.SiliconHelmError('unsupported'))
    def test_unsupported_no_write(self, settings, run):
        # Arrange
        args=argparse.Namespace(name='MemoryFrequency',value='2666',apply=True,expect='2133',recovery_access=True)
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError): siliconhelm.bios_change(args)
        run.assert_not_called()

    @patch('siliconhelm.run',return_value=argparse.Namespace(returncode=0,stdout='',stderr=''))
    @patch('siliconhelm.os.geteuid',return_value=0)
    @patch('siliconhelm.fw_settings',side_effect=[[setting()],[setting(BiosSettingCurrentValue='2666')]])
    def test_apply_readback(self, settings, uid, run):
        # Arrange
        args=argparse.Namespace(name='MemoryFrequency',value='2666',apply=True,expect='2133',recovery_access=True)
        # Act
        result=siliconhelm.bios_change(args)
        # Assert
        self.assertEqual(result['mode'],'readback matches')
        run.assert_called_once_with('fwupdmgr','set-bios-setting','vendor.MemoryFrequency','2666','--no-reboot-check')

if __name__=='__main__': unittest.main()
