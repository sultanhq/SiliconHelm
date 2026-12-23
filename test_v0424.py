# SPDX-License-Identifier: GPL-3.0-or-later
import copy
import hashlib
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
import struct
import uuid

import siliconhelm_numlock as nl
import siliconhelm_native as native
import siliconhelm_snapshot as snapshots
import siliconhelm_health as health
import siliconhelm_livebaseline as live
import siliconhelm_bootcheck as bootcheck
from test_v0411 import ARGS as HEALTH_ARGS
from test_v041 import opcode
from test_v048 import fixture


def alias_fixture():
    rows = []
    store = {'type':'buffer','name':nl.STORE[0],'guid':nl.STORE[1],'size':nl.SIZE}
    ext = {'truncated':False,'shapes':[
        {'guid':native.TIANO_IFR_GUID,'semantic':kind,'tiano_subtype':i,'opcode_length':21,'scoped':False}
        for i,kind in ((3,'class'),(4,'subclass'))]}
    for key in (nl.TARGET,nl.ALIAS):
        alias = key == nl.ALIAS
        r = fixture(key[1], 'On' if not alias else 'Unavailable')
        r['question'].update(form_set_guid=key[0], name='Bootup NumLock State',
                             options=['On','Off'], flags=[])
        r.update(evidence_state='unknown' if alias else 'selectable candidate',
                 dependency_option_map={'On':1,'Off':0},
                 filtered_options=[] if alias else ['On','Off'])
        r['direct_native'].update(guid=key[0], package='fixture', kind='OneOf',flags=0,
                                  store=store.copy(),varstore_info_raw=0,
                                  scalar_header_hint={'flags_raw':16,'opcode_length':17,'width_if_standard':1},
                                  option_values=[[0,1],[0,0]],guid_opcode_inventory=copy.deepcopy(ext),
                                  vendor_extension_present=True,
                                  conditional_scopes=['GrayOutIf'] if alias else [],
                                  condition_expressions=[{'kind':'GrayOutIf','status':'decoded symbolic expression',
                                      'postfix':[{'op':'EQ_ID_VAL','questions':[4136],'value':1}]}] if alias else [],
                                  trial_shape={'ancestors':[14,1]+([25] if alias else []),'scoped':True,
                                               'children':[[9,7,False],[9,7,False]]})
        rows.append(r)
    scan = [{'package':'fixture','guid':nl.FORMSET,'stores':[store],
             'refs':[{'id':key[1],'store':store,'store_id':1,'offset':0}
                     for key in (nl.TARGET,nl.ALIAS)],'extensions':ext}]
    return rows, scan


class AliasTests(unittest.TestCase):
    def test_alias_all_encodings_and_ordinary_question(self):
        # Arrange
        rows, scan = alias_fixture()
        # Act
        r = nl.alias_evidence(rows, copy.deepcopy(rows), scan, copy.deepcopy(scan))
        # Assert
        self.assertEqual(r['value'], 'On')
        self.assertNotEqual(r['target_schema'], r['alias_schema'])

    def test_refuse_conflicting_encoding_unjoined_overlap_and_write_expression(self):
        # Arrange
        for problem in ('map','overlap','write','duplicate','hidden','unknown_extension'):
            rows, scan = alias_fixture()
            if problem == 'map':
                rows[1]['dependency_option_map']['Off'] = 1
            elif problem == 'overlap':
                scan[0]['refs'].append({**scan[0]['refs'][0],'id':999})
            elif problem == 'write':
                rows[0]['direct_native']['trial_shape']['children'].append([0x2e,2,True])
            elif problem == 'duplicate':
                scan.append({**scan[0],'package':'other'})
            elif problem == 'hidden':
                rows[0]['evidence_state'] = 'unknown'
            else:
                rows[0]['direct_native']['guid_opcode_inventory']['shapes'][0]['semantic'] = 'unknown'
            # Act / Assert
            with self.subTest(problem=problem), self.assertRaises(ValueError):
                nl.alias_evidence(rows, copy.deepcopy(rows), scan, copy.deepcopy(scan))

    def test_native_scan_keeps_non_scalar_overlap_and_nested_write_shape(self):
        # Arrange
        g = uuid.UUID(nl.FORMSET).bytes_le
        store = uuid.UUID(nl.STORE[1]).bytes_le
        h = lambda q: struct.pack('<HHHHHB',2,3,q,1,0,0)
        content = opcode(0x0e,g+bytes(5),True)+opcode(0x24,store+struct.pack('<HH',1,nl.SIZE)+b'Setup\0')
        content += opcode(1,struct.pack('<HH',9,1),True)
        content += opcode(5,h(3201)+bytes([16,0,1,1]),True)
        content += opcode(9,struct.pack('<HBBB',8,0,0,1))+opcode(9,struct.pack('<HBBB',9,0,0,0))
        content += opcode(0x2e,b'',True)+opcode(0x29)+opcode(0x29)
        content += opcode(0x1c,h(999)+bytes([0,1,0]),True)+opcode(0x29)
        content += opcode(0x29)*2
        scan = []
        # Act
        records = native.forms(content,'fixture',0,trial_scan=scan)
        ordinary = native.forms(content,'fixture',0)
        # Assert
        self.assertIn([0x2e,2,True], records[0]['trial_shape']['children'])
        self.assertNotIn('trial_shape',ordinary[0])
        self.assertEqual([r['id'] for r in scan[0]['refs']], [3201,999])


def sample(value='On', boot='one', other=b'x'):
    raw = bytes([7,0,0,0,nl.OPTIONS[value]]) + other * (nl.SIZE-1)
    obs = {k:'a'*64 for k in ('alias_schema','target_schema','health_policy','runtime_baseline','bios_baseline','hardware')}
    obs.update(bios_version='1.91',value=value,boot=boot,attributes=7,other_bytes=hashlib.sha256(raw[:4]+raw[5:]).hexdigest())
    return obs, raw


class TrialTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.current = sample()
        self.calls = []
        def do_write(path, value, profile):
            self.assertIs(profile, nl.LEGACY)
            self.calls.append(value)
            self.assertEqual(nl.read(self.root)['state'], 'write interrupted')
            self.current = sample(value, self.current[0]['boot'])
        for obj, name, side_effect in (
            (nl,'observation',lambda root:self.current),
            (nl,'evidence_identities',lambda root:{k:self.current[0][k] for k in nl.EVIDENCE_KEYS}),
            (nl,'read_store',lambda profile:(self.current[1],{})),
            (nl,'reviewed_backend',lambda:Path('/reviewed/backend')),
            (nl,'invoke_backend',do_write),
            (nl.trial,'boot_id',lambda:self.current[0]['boot']),
            (nl.trial,'list_records',lambda root:[]),
        ):
            p = patch.object(obj,name,side_effect=side_effect)
            self.addCleanup(p.stop)
            p.start()

    def calibrate(self):
        nl.prepare(self.root, True, True)
        self.current = sample('Off','two')
        return nl.calibrate(self.root,nl.read(self.root),True)

    def write(self, old, new):
        return nl.apply(self.root,nl.read(self.root),True,old,new)

    def test_calibration_first_write_then_linux_only_cycle(self):
        # Arrange
        self.assertEqual(self.calibrate()['state'],'calibrated')
        # Act / Assert
        self.assertEqual(self.calls,[])
        self.assertEqual(self.write('Off','On')['state'],'calibration restoration written')
        self.assertTrue(nl.observe(self.root,nl.read(self.root))['waiting_for_distinct_boot'])
        self.current = sample('On','three')
        self.assertTrue(nl.observe(self.root,nl.read(self.root))['linux_write_and_persistence_observed'])
        self.assertEqual(self.write('On','Off')['state'],'alternate written')
        self.current = sample('Off','four')
        self.assertEqual(nl.observe(self.root,nl.read(self.root))['state'],'alternate persisted')
        self.assertEqual(self.write('Off','On')['state'],'original written')
        self.current = sample('On','five')
        self.assertTrue(nl.observe(self.root,nl.read(self.root))['linux_alternate_and_restoration_persisted'])
        self.assertEqual(self.calls,['On','Off','On'])
        with self.assertRaises(ValueError):
            self.write('On','Off')

    def test_unconfirmed_stale_or_wrong_expected_never_invokes_writer(self):
        # Arrange
        self.calibrate()
        # Act / Assert
        with self.assertRaises(ValueError):
            nl.apply(self.root,nl.read(self.root),False,'Off','On')
        with self.assertRaises(ValueError):
            self.write('On','Off')
        self.current = sample('On','two')
        with self.assertRaises(ValueError):
            self.write('Off','On')
        self.assertEqual(self.calls,[])

    def test_calibration_rejects_same_boot_and_collateral_changes(self):
        # Arrange
        nl.prepare(self.root, True, True)
        self.current = sample('Off','one')
        # Act / Assert
        with self.assertRaises(ValueError):
            nl.calibrate(self.root,nl.read(self.root),True)
        self.current = sample('Off','two',b'y')
        self.assertEqual(nl.calibrate(self.root,nl.read(self.root),True)['state'],'quarantined')
        self.assertEqual(self.calls,[])

    def test_changed_configuration_identity_before_backend_refuses_write(self):
        # Arrange
        self.calibrate()
        expected = {key:self.current[0][key] for key in nl.EVIDENCE_KEYS}
        # Act
        with patch.object(nl, 'evidence_identities', return_value={**expected, 'health_policy':'b'*64}):
            result = self.write('Off','On')
        # Assert
        self.assertEqual(result['state'],'quarantined')
        self.assertEqual(self.calls,[])
        self.assertFalse(result['immediate_readback_observed'])

    def test_interrupted_attempt_never_replayed(self):
        # Arrange
        self.calibrate()
        # Act
        with patch.object(nl,'invoke_backend',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.write('Off','On')
        # Assert
        self.assertEqual(nl.read(self.root)['state'],'write interrupted')
        self.assertEqual(nl.advisory(self.root)['severity'],'warning')
        with self.assertRaises(ValueError):
            self.write('Off','On')

    def test_unexpected_whole_store_readback_quarantines(self):
        # Arrange
        self.calibrate()
        def bad(path,value,profile):
            self.current = sample(value,'two',b'y')
        # Act
        with patch.object(nl,'invoke_backend', side_effect=bad):
            result = self.write('Off','On')
        # Assert
        self.assertEqual(result['state'],'quarantined')
        self.assertFalse(result['linux_write_and_persistence_observed'])
        with self.assertRaises(ValueError):
            self.write('Off','On')

    def test_backend_refusal_quarantines_without_retry(self):
        # Arrange
        self.calibrate()
        # Act
        with patch.object(nl,'invoke_backend',side_effect=ValueError('private error')):
            result = self.write('Off','On')
        # Assert
        self.assertEqual(result['state'],'quarantined')
        self.assertNotIn('private error',str(result))

    def test_protection_or_postboot_verification_failure_quarantines(self):
        # Arrange
        self.calibrate()
        self.write('Off','On')
        self.current = sample('On','three')
        # Act
        with patch.object(nl,'observation',side_effect=ValueError('immutable flag missing')):
            result = nl.observe(self.root,nl.read(self.root))
        # Assert
        self.assertEqual(result['state'],'quarantined')
        self.assertFalse(result['linux_write_and_persistence_observed'])


class BaselineGateTests(unittest.TestCase):
    def test_numlock_baseline_scope_rejected_before_prepare_or_hardware_access(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pointer = {'label':'known'}
            for known in ({'filters':['numlock'],'entries':[]},
                          {'filters':['bootup'],'entries':[]},
                          {'filters':['power limit'],'entries':[{'id':nl.SELECTOR,'name':'renamed'}]},
                          {'filters':['power limit'],'entries':[{'id':f'{nl.FORMSET}:3324','name':'restricted'}]}):
                with self.subTest(known=known), patch.object(bootcheck,'baseline',return_value=(pointer,known)), \
                        patch.object(snapshots,'hardware') as hardware:
                    # Act
                    with self.assertRaisesRegex(ValueError,'BIOS baseline includes NumLock'):
                        nl.prepare(root,True,True)
                    # Assert
                    hardware.assert_not_called()
                    self.assertFalse((root/nl.FILE).exists())

    def test_unrelated_baseline_scope_keeps_all_original_entries(self):
        # Arrange
        pointer = {'label':'known'}
        known = {'filters':['power limit','dram frequency'],'entries':[{'id':'other','name':'PL1'}]}
        # Act
        with patch.object(bootcheck,'baseline',return_value=(pointer,known)):
            result = nl.bios_baseline(Path('/unused'))
        # Assert
        self.assertEqual(result,(pointer,known))

    def test_all_configuration_identities_are_checked_and_missing_refused(self):
        # Arrange
        root = Path('/unused')
        pointer, cfg, runtime = {'label':'known'},{'max':85},{'observation_hash':'a'}
        observed = {'bios_baseline':snapshots.digest(pointer),'health_policy':snapshots.digest(cfg),
                    'runtime_baseline':snapshots.digest(runtime)}
        with patch.object(nl,'bios_baseline', return_value=(pointer,{})) as bios, \
                patch.object(health,'policy',return_value=cfg) as policy, \
                patch.object(live,'baseline',return_value=runtime) as runtime_baseline:
            # Act / Assert
            nl.revalidate_evidence(root,observed)
            for mock, original, changed in ((bios,(pointer,{}),({'label':'other'},{})),
                                             (policy,cfg,{'max':90}),
                                             (runtime_baseline,runtime,{'observation_hash':'b'})):
                mock.return_value = changed
                with self.assertRaisesRegex(ValueError,'identity changed'):
                    nl.revalidate_evidence(root,observed)
                mock.return_value = original
            policy.return_value = None
            with self.assertRaisesRegex(ValueError,'Configured health and runtime baseline required'):
                nl.revalidate_evidence(root,observed)

    def test_configuration_mutations_share_physical_trial_lock(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = SimpleNamespace(label='known',confirm_healthy=True)
            health_args = SimpleNamespace(**HEALTH_ARGS)
            with nl.trial.lock(root), patch.object(live,'collect') as collect, \
                    patch.object(snapshots,'load') as load:
                # Act / Assert - each independent open of the same directory
                # contends with the physical lock, before collecting or saving.
                with self.assertRaises(BlockingIOError):
                    health.configure(root,health_args)
                with self.assertRaises(BlockingIOError):
                    live.designate(root,True,replace=True)
                with self.assertRaises(BlockingIOError):
                    snapshots.designate_baseline(root,args)
                collect.assert_not_called()
                load.assert_not_called()
                self.assertEqual(list(root.iterdir()),[])
            # Act / Assert - lock is released when the physical operation exits.
            health.configure(root,health_args)
            self.assertIsNotNone(health.policy(root))


class BackendTests(unittest.TestCase):
    def test_exact_ordinary_invocation_and_sanitized_environment(self):
        # Arrange
        with patch.object(nl.subprocess,'run',return_value=SimpleNamespace(returncode=0)) as run:
            # Act
            nl.invoke_backend(Path('/reviewed/backend'),'On',nl.LEGACY)
            # Assert
            self.assertEqual(run.call_args.args[0], ['/reviewed/backend','hii','set','--question-id',nl.SELECTOR,'--json','On'])
            self.assertEqual(set(run.call_args.kwargs['env']), {'PATH','LC_ALL','HOME'})
            with self.assertRaises(ValueError):
                nl.invoke_backend(Path('/reviewed/backend'),'Admin',nl.LEGACY)
            self.assertEqual(run.call_count,1)

    def test_wrong_backend_digest_refuses(self):
        # Arrange
        d = {'version':nl.BACKEND_VERSION, 'binary_sha256':'wrong','exact_selector_advertised':True}
        # Act / Assert
        with patch.object(nl.writeplan,'backend_description',return_value=d):
            with self.assertRaises(ValueError):
                nl.reviewed_backend()


if __name__ == '__main__':
    unittest.main()
