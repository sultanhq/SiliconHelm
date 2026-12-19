# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import siliconhelm
import siliconhelm_runtime as runtime
from test_v045 import candidate

GUID = '12345678-1234-5678-9abc-123456789abc'


class RuntimeDiscoveryTests(unittest.TestCase):
    def test_variable_identity_is_exact_and_names_only(self):
        # Arrange - fake EFI namespace; file contents are deliberately unreadable as text.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/f'CpuSetup-{GUID.upper()}').write_bytes(b'\xff\xfe\x00\x01')
            (base/f'cpusetup-{GUID}').write_bytes(b'\x00')
            (base/'unrelated-no-guid').touch()
            row = candidate()
            row['direct_native']['store'].update(name='CpuSetup', guid=GUID.upper())
            # Act - enumeration must not read any variable bytes.
            with patch.object(Path, 'read_bytes', side_effect=AssertionError('raw read')), patch.object(
                Path, 'read_text', side_effect=AssertionError('raw read')
            ):
                state, names = runtime.namespace(base)
                report = runtime.store_presence(row, names, state)
            # Assert - GUID is canonical, name remains case-sensitive.
            self.assertEqual(state, 'listed')
            self.assertEqual(names, {('CpuSetup', GUID), ('cpusetup', GUID)})
            self.assertEqual(report['state'], 'exact variable name present')
            self.assertFalse(report['value_read_from_variable'])
            self.assertFalse(report['write_allowed'])
            self.assertEqual(runtime.store_presence(row, {('cpusetup', GUID)}, state)['state'],
                             'exact variable name not listed')

    def test_missing_namespace_and_buffer_identity_stay_unknown(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            row = candidate()
            row['direct_native']['store'].update(name='Setup', guid=GUID)
            buffer = candidate(store='buffer')
            buffer['direct_native']['store'].update(name='Setup', guid=GUID)
            # Act
            state, names = runtime.namespace(Path(tmp)/'absent')
            presence = runtime.store_presence(row, names, state)
            mismatch = runtime.store_presence(buffer, {('Setup', GUID)}, 'listed')
            # Assert
            self.assertEqual(state, 'unavailable')
            self.assertEqual(presence['state'], 'namespace unavailable')
            self.assertEqual(mismatch['state'], 'not a verified EFI variable storage candidate')

    def test_runtime_package_limits_keep_zones_and_units(self):
        # Arrange - MSR and MMIO zones can both refer to package-0; keep distinct.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for zone in ('intel-rapl:0', 'intel-rapl-mmio:0', 'intel-rapl:0:0'):
                p = base/zone
                p.mkdir()
                (p/'name').write_text('core' if zone.endswith(':0:0') else 'package-0')
                (p/'enabled').write_text('1')
                (p/'constraint_0_name').write_text('long_term')
                (p/'constraint_0_power_limit_uw').write_text('65000000')
                (p/'constraint_0_time_window_us').write_text('28000000')
                (p/'constraint_1_name').write_text('short_term')
                (p/'constraint_1_time_window_us').write_text('not a number')
            # Act
            result = runtime.package_limits(base)
            # Assert
            self.assertEqual({r['zone'] for r in result}, {'intel-rapl:0', 'intel-rapl-mmio:0'})
            for r in result:
                self.assertEqual(r['enabled'], 1)
                self.assertEqual(r['constraints'][0]['power_limit_uw'], 65000000)
                self.assertEqual(r['constraints'][0]['time_window_us'], 28000000)
                self.assertIsNone(r['constraints'][1]['power_limit_uw'])
                self.assertIsNone(r['constraints'][1]['time_window_us'])

    def test_default_does_not_invoke_firmware_backend(self):
        # Arrange - no actual hardware; all sysfs observations are read from a fixture.
        with tempfile.TemporaryDirectory() as tmp, patch.object(siliconhelm, 'SYS', Path(tmp)), patch.object(
            runtime.config, 'collect_rows', side_effect=AssertionError('unexpected backend call')
        ):
            # Act
            result = runtime.collect()
            # Assert
            self.assertEqual(result['hii']['state'], 'not requested')
            self.assertEqual(result['efi_namespace'], 'unavailable')
            self.assertFalse(result['write_allowed'])

    def test_filtered_backend_answers_and_failure_are_explicit(self):
        # Arrange
        row = candidate()
        row['direct_native']['store'].update(name='CpuSetup', guid=GUID)
        with tempfile.TemporaryDirectory() as tmp, patch.object(siliconhelm, 'SYS', Path(tmp)):
            with patch.object(runtime.config, 'collect_rows', return_value=([row], ['fixture'])):
                # Act
                result = runtime.collect(row['question']['name'])
                absent = runtime.collect('unmatched setting')
            with patch.object(runtime.config, 'collect_rows', side_effect=OSError('backend unavailable')):
                failed = runtime.collect('CPU')
            # Assert
            self.assertEqual(result['hii']['state'], 'observed')
            question = result['hii']['questions'][0]
            self.assertEqual(question['backend_answer'], row['question']['answer'])
            self.assertFalse(question['write_allowed'])
            self.assertEqual(absent['hii']['state'], 'no matching questions')
            self.assertEqual(failed['hii']['state'], 'unavailable')
            self.assertIn('backend unavailable', failed['hii']['error'])

    def test_cli_returns_partial_discovery_on_backend_failure(self):
        # Arrange
        out = io.StringIO()
        with patch.object(runtime, 'collect', return_value={'hii': {'state': 'unavailable'}, 'write_allowed': False}) as collect:
            # Act
            with contextlib.redirect_stdout(out):
                rc = siliconhelm.main(['bios', 'runtime', '--name', 'CPU'])
            # Assert
            collect.assert_called_once_with('CPU')
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out.getvalue())['hii']['state'], 'unavailable')


if __name__ == '__main__':
    unittest.main()
