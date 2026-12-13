# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from lab.prepare import tcg_runner


class TcgRunnerTests(unittest.TestCase):
    def test_switches_only_normal_x86_guest_and_timeout(self):
        # Arrange
        original = (
            'qemu=(qemu-system-x86_64 -machine q35 -accel kvm -cpu host)\n'
            'secboot_qemu=(qemu-system-x86_64 -machine q35,smm=on -accel kvm -cpu host)\n'
            'timeout --foreground -k 10 120 "${boot_qemu[@]}" -nodefaults\n'
        )
        # Act
        result = tcg_runner(original)
        # Assert
        self.assertIn('qemu=(qemu-system-x86_64 -machine q35 -accel tcg -cpu max)', result)
        self.assertIn('secboot_qemu=(qemu-system-x86_64 -machine q35,smm=on -accel kvm -cpu host)', result)
        self.assertIn('timeout --foreground -k 10 600 "${boot_qemu[@]}" -nodefaults', result)

    def test_fails_closed_if_upstream_layout_changes(self):
        # Arrange
        unexpected = 'different upstream runner'
        # Act / Assert
        with self.assertRaises(ValueError):
            tcg_runner(unexpected)
