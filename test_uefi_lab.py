# SPDX-License-Identifier: GPL-3.0-or-later
import re
import unittest
from pathlib import Path

UEFI = Path(__file__).resolve().parent / 'uefi'


class UefiLabTests(unittest.TestCase):
    def test_marker_bytes_match_shell_fixture(self):
        # Arrange - read the independently defined fixture marker and shell command.
        source = (UEFI / 'SiliconHelmLab.c').read_text()
        runner = (UEFI / 'run.sh').read_text()
        # Act
        marker = re.search(r'LabMarker\[\] = \{([^}]+)\}', source)
        shell = re.search(r'setvar SiliconHelmLab [^\n]+?=H([0-9a-fA-F]+)', runner)
        self.assertIsNotNone(marker)
        self.assertIsNotNone(shell)
        expected = bytes(int(part.strip(), 16) for part in marker.group(1).split(','))
        supplied = bytes.fromhex(shell.group(1))
        # Assert
        self.assertEqual(supplied, expected)
        self.assertEqual(expected, b'SHLAB46')

    def test_hardware_inventory_has_no_configuration_calls(self):
        # Arrange
        source = (UEFI / 'SiliconHelm.c').read_text()
        # Act / Assert
        self.assertNotRegex(source, r'->\s*(?:ExtractConfig|RouteConfig|Callback|SetVariable)\s*\(')
        self.assertNotIn('SiliconHelmLab', source)


    def test_current_configuration_selected_before_decoding(self):
        # Arrange - inspect the fixture-specific read path.
        source = (UEFI / 'SiliconHelmLab.c').read_text()
        reader = source.split('STATIC EFI_STATUS ReadSample(', 1)[1].split(
            'EFI_STATUS EFIAPI UefiMain(', 1)[0]
        # Act
        extract = reader.index('Routing->ExtractConfig(')
        select = reader.index('Routing->GetAltConfig(')
        decode = reader.index('Routing->ConfigToBlock(')
        # Assert - alternate defaults are not fed to the single-response decoder.
        self.assertLess(extract, select)
        self.assertLess(select, decode)
        self.assertIn('DevicePath, NULL, &Current', reader)
        self.assertIn('ConfigToBlock(Routing, Current,', reader)
        self.assertNotIn('ConfigToBlock(Routing, Result,', reader)

    def test_independent_changed_boot_and_stale_expectation_check(self):
        # Arrange - inspect the lab-only runner and fixture guard.
        runner = (UEFI / 'run.sh').read_text()
        source = (UEFI / 'SiliconHelmLab.c').read_text()
        # Act
        phases = re.search(r'for phase in (.+); do', runner).group(1).split()
        guard = source.index('if (Before != Expected)')
        route = source.index('Routing->RouteConfig(')
        # Assert
        self.assertEqual(phases, ['change', 'verify-changed', 'restore', 'verify'])
        self.assertLess(guard, route)
        self.assertIn('SH_EXPECTATION_REJECT_OK', runner)
        self.assertIn('SH_CHANGED_PERSISTENCE_OK', runner)
        self.assertIn('SH_RESTORED_PERSISTENCE_OK', runner)
