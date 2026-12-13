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
