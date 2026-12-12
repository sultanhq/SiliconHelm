# SPDX-License-Identifier: GPL-3.0-or-later
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import siliconhelm
import siliconhelm_monitor as monitor
import siliconhelm_tui as tui


class MonitoringIdentityTests(unittest.TestCase):
    def test_shared_policy_membership_and_dashboard(self):
        # Arrange - policy numbers need not equal the logical CPU number.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / 'devices/system/cpu/cpufreq'
            for policy, files in {
                'policy0': {'related_cpus': '0 2', 'affected_cpus': '0', 'scaling_cur_freq': '1200000'},
                'policy4': {'affected_cpus': '1 3', 'scaling_cur_freq': '2400000'},
                'policy5': {'related_cpus': 'unknown', 'scaling_cur_freq': '900000'},
            }.items():
                folder = base / policy
                folder.mkdir(parents=True)
                for name, value in files.items():
                    (folder / name).write_text(value)
            with patch.object(siliconhelm, 'SYS', root):
                policies = siliconhelm.policies()
        mon = monitor.Monitor()
        mon.policies = policies
        mon.cpu = {f'cpu{i}': {'busy_percent': 10} for i in range(6)}
        mon.ram_percent = None
        ui = tui.UI.__new__(tui.UI)
        ui.monitor = mon
        ui.s = Mock()
        ui.s.getmaxyx.return_value = (30, 120)
        ui.board = {}
        ui.firmware_status = ui.native_status = ''
        rows = {}
        # Act
        ui.dashboard(lambda key, value: rows.update({key: value}))
        # Assert
        self.assertEqual([p['cpus'] for p in policies], [[0, 2], [1, 3], []])
        for cpu, expected in enumerate(['1.20 GHz', '2.40 GHz', '1.20 GHz', '2.40 GHz', 'Unavailable', 'Unavailable']):
            self.assertTrue(rows[f'cpu{cpu}'].endswith(' | ' + expected))

    def test_ambiguous_policy_is_unavailable(self):
        # Arrange - conflicting memberships must not select an arbitrary policy.
        policies = [{'cpus': [0, 1], 'scaling_cur_freq': '1200000'},
                    {'cpus': [1, 2], 'scaling_cur_freq': '2400000'}]
        # Act
        actual = monitor.cpu_frequency(policies, 1)
        # Assert
        self.assertEqual(actual, 'Unavailable')

    def test_duplicate_sensor_labels_have_independent_history_and_display(self):
        # Arrange - two devices, plus another channel with the same label.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hwmon = root / 'class/hwmon'
            hwmon.mkdir(parents=True)
            channels = []
            for index, values in enumerate([(30, 40), (70,)]):
                device = root / f'devices/nvme{index}/hwmon/hwmon{index}'
                device.mkdir(parents=True)
                (hwmon / f'hwmon{index}').symlink_to(device, target_is_directory=True)
                (device / 'name').write_text('nvme')
                for channel, value in enumerate(values, 1):
                    path = device / f'temp{channel}_input'
                    path.write_text(str(value * 1000))
                    (device / f'temp{channel}_label').write_text('Composite')
                    channels.append(path)
            mon = monitor.Monitor()
            with patch.object(siliconhelm, 'SYS', root), patch.object(monitor, 'counters', return_value={}), patch.object(monitor, 'rapl', return_value={}), patch.object(monitor, 'pressure', return_value=None), patch.object(siliconhelm, 'meminfo', return_value={'MemTotal': 100, 'MemAvailable': 75}), patch.object(siliconhelm, 'policies', return_value=[]):
                # Act - sample twice with different per-channel readings.
                mon.sample(1)
                for path, value in zip(channels, (34, 46, 78)):
                    path.write_text(str(value * 1000))
                mon.sample(2)
            ui = tui.UI.__new__(tui.UI)
            ui.tab = 3
            ui.query = ''
            ui.index = 0
            ui.monitor = mon
            with patch.object(tui.controls, 'sensor_inventory', return_value=[]):
                ui.build_rows()
                rows = ui.rows
            # Assert - physical channel identity is preserved end-to-end.
            self.assertEqual(len(mon.temps), 3)
            self.assertEqual(len(mon.temp_stats), 3)
            for path, expected in zip(channels, [(30, 34, 32, 2), (40, 46, 43, 2), (70, 78, 74, 2)]):
                self.assertEqual(mon.temp_stats[str(path.resolve())], expected)
            self.assertEqual(len({r[0] for r in rows[:3]}), 3)
            for row, expected in zip(rows, ['min 30.0 / max 34.0 / avg 32.0', 'min 40.0 / max 46.0 / avg 43.0', 'min 70.0 / max 78.0 / avg 74.0']):
                self.assertIn(expected, row[1])
            mon.reset()
            self.assertFalse(mon.temp_stats)


if __name__ == '__main__':
    unittest.main()
