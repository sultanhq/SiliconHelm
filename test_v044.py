# SPDX-License-Identifier: GPL-3.0-or-later
import json
import curses
import unittest
from unittest.mock import Mock, patch

import siliconhelm
import siliconhelm_evidence as e
import siliconhelm_firmware as f
import siliconhelm_native as n
import siliconhelm_settings as s
import siliconhelm_tui as tui

GUID='7B59104A-C00D-4158-87FF-F04D6396A915'


def q(ident=1,answer='Auto',options=None,flags=None):
    result={'name':'DRAM Frequency','answer':answer,'options':['Auto','2400'] if options is None else options,
            'help':'Memory frequency','question_id':ident,'form_set_guid':GUID}
    if flags is not None: result['flags']=flags
    return result


def rows(*questions):
    return tui.parse_hii(json.dumps(questions))


class EvidenceTests(unittest.TestCase):
    def test_filtered_options_and_explicit_suppression(self):
        # Arrange
        raw=rows(q(options=['Auto','2400','3200']),q(2,'Auto <suppressed>'))
        filtered=rows(q())
        # Act
        e.annotate(raw,filtered,[],enhanced=True)
        item=s.visible_catalogue(raw)['Memory configuration'][0]
        # Assert
        self.assertEqual(raw[0]['filtered_options'],['Auto','2400'])
        self.assertEqual(raw[1]['evidence_state'],'suppressed')
        self.assertEqual(item['hidden_count'],1)
        self.assertIs(s.preferred_variant(item),raw[0])
        self.assertEqual(len(s.visible_catalogue(raw,True)['Memory configuration'][0]['variants']),2)

    def test_ambiguity_and_changed_reads_are_unknown(self):
        # Arrange
        raw=rows(q(),q(2),q(3),q(3))
        filtered=rows(q(answer='2400'),q(2,answer='Auto <selectable or suppressed: unknown>'),q(3))
        # Act
        e.annotate(raw,filtered,[],enhanced=True)
        # Assert
        self.assertTrue(all(r['evidence_state']=='unknown' for r in raw))
        self.assertIsNone(s.preferred_variant(s.catalogue(raw)['Memory configuration'][0]))

    def test_offline_and_callback_not_promoted(self):
        # Arrange
        raw=rows(q(),q(2,flags=['CALLBACK']))
        # Act
        e.annotate(raw,raw,[],enhanced=False)
        self.assertTrue(all(r['evidence_state']=='unknown' for r in raw))
        e.annotate(raw,raw,[],enhanced=True)
        # Assert
        self.assertEqual(raw[1]['evidence_state'],'unknown')
        self.assertNotIn('filtered_options',raw[1])

    def test_numeric_preview_range_and_step(self):
        # Arrange
        raw=rows(q(answer='10',options=[]))
        record={'guid':GUID,'question_id':1,'identity_unique':True,'kind':'Numeric','numeric_bounds':{'min':0,'max':20,'step':5}}
        e.annotate(raw,raw,[record],enhanced=True)
        # Act
        plan=f.numeric_proposal(raw[0],'15','digest')
        # Assert
        self.assertEqual(plan['proposed'],'15')
        self.assertIs(plan['write_allowed'],False)
        for invalid in ['11','21','-5','10','0x10','']:
            with self.assertRaises(ValueError): f.numeric_proposal(raw[0],invalid,'digest')

    def test_numeric_opcode_unsigned_only(self):
        # Arrange
        header=bytes(13)
        # Act
        bounds=n.unsigned_bounds(header+bytes([0x11])+b'\x00\x00\x14\x00\x05\x00')
        # Assert
        self.assertEqual(bounds,{'min':0,'max':20,'step':5})
        self.assertIsNone(n.unsigned_bounds(header+bytes([0x01])+bytes(6)))
        self.assertIsNone(n.unsigned_bounds(header+bytes([0x11])+bytes(2)))

    def test_hardware_exact_profile_and_effective_values(self):
        # Arrange
        board={'board_name':'H410M-A PRO (MS-7C89)','board_vendor':'Micro-Star International Co., Ltd.'}
        cpu='model name\t: Intel(R) Core(TM) i3-10100 CPU @ 3.60GHz\n'
        # Act
        context=s.hardware_context(board,cpu,[{'Configured Memory Speed':'2133 MT/s'}])
        # Assert
        self.assertEqual(context['memory_limit'],2666)
        self.assertEqual(s.effective('DRAM frequency',context,{}),'2133 MT/s')
        self.assertEqual(s.option_note('DRAM frequency','DDR4-3200',context),'Above published platform ceiling')
        self.assertFalse(s.option_note('Maximum memory frequency','2667',context))
        self.assertIsNone(s.hardware_context(board,cpu.replace('10100','10105'),[])['memory_limit'])

    def test_pending_display(self):
        # Arrange
        item=s.catalogue(rows(q()))['Memory configuration'][0]
        # Act
        value=s.pending_value(item,{1:{'proposed':'2400'}})
        # Assert
        self.assertEqual(value,'2400')

    def test_enter_uses_preview(self):
        # Arrange
        ui=tui.UI.__new__(tui.UI);ui.tab=7;ui.settings_raw=False
        item=s.catalogue(rows(q()))['Memory configuration'][0]
        ui.rows=[('DRAM frequency','Auto',{'settings_item':item})];ui.index=0
        ui.preview_question=Mock()
        # Act
        ui.enter()
        # Assert
        ui.preview_question.assert_called_once_with(item['variants'][0])


class BackendTests(unittest.TestCase):
    @patch('siliconhelm_firmware.trusted_backend',return_value='/trusted/uefisettings')
    @patch('siliconhelm.checked')
    def test_enhanced_reads_only(self,checked,backend):
        # Arrange
        checked.side_effect=['--include <INCLUDE>','filtered','inclusive','forms']
        # Act
        raw,forms,note,filtered=f.collect_enhanced()
        # Assert
        self.assertEqual((raw,forms,filtered),('inclusive','forms','filtered'))
        self.assertEqual(checked.call_args_list[2].args,('/trusted/uefisettings','hii','list-questions','--json','--include',e.INCLUDE))
        self.assertTrue(all('set' not in call.args for call in checked.call_args_list))

    @patch('siliconhelm_firmware.trusted_backend',return_value='/trusted/uefisettings')
    @patch('siliconhelm.checked')
    def test_legacy_and_failed_include(self,checked,backend):
        # Arrange
        checked.side_effect=['legacy','raw','forms']
        # Act
        raw,forms,note,filtered=f.collect_enhanced()
        # Assert
        self.assertEqual((raw,forms,filtered),('raw','forms',None))
        checked.reset_mock();checked.side_effect=['--include','raw',siliconhelm.SiliconHelmError('failed'),'forms']
        raw,forms,note,filtered=f.collect_enhanced()
        self.assertEqual((raw,forms,filtered),('raw','forms',None))


class DisplayAndFallbackTests(unittest.TestCase):
    def test_conflicting_suppression_is_not_hidden(self):
        # Arrange
        raw=rows(q(answer='Auto <suppressed>'))
        default=rows(q())
        # Act
        e.annotate(raw,default,[],enhanced=True)
        # Assert
        self.assertEqual(raw[0]['evidence_state'],'unknown')
        self.assertEqual(len(s.visible_catalogue(raw)['Memory configuration']),1)

    def test_extended_without_filtered_options_refuses_preview(self):
        # Arrange
        raw=rows(q())
        e.annotate(raw,[],[],enhanced=True)
        ui=tui.UI.__new__(tui.UI);ui.loading=False;ui.choose=Mock()
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError):
            ui.preview_question(raw[0])
        ui.choose.assert_not_called()

    def test_responsive_display_and_pending_panel(self):
        # Arrange
        ui=tui.UI.__new__(tui.UI);ui.put=Mock();ui.colors={};ui.index=ui.offset=0
        ui.offline=True;ui.hardware={};ui.monitor=Mock()
        ui.notice='';ui.firmware_status='Loaded';ui.proposals={1:{'proposed':'2400'}}
        item=s.catalogue(rows(q()))['Memory configuration'][0]
        ui.rows=[('DRAM frequency','Auto',{'settings_item':item})]
        # Act
        ui.draw_settings(24,126)
        wide=ui.put.call_args_list[:]
        ui.put.reset_mock()
        ui.draw_settings(12,55)
        narrow=ui.put.call_args_list[:]
        # Assert
        self.assertTrue(any('CONTEXT / HELP' in c.args[2] for c in wide))
        self.assertTrue(any('Pending: 2400' in c.args[2] for c in wide))
        self.assertFalse(any('CONTEXT / HELP' in c.args[2] for c in narrow))
        for calls,h,w in ((wide,24,126),(narrow,12,55)):
            self.assertTrue(all(0<=c.args[0]<h and 0<=c.args[1]<w-1 for c in calls))


class AnnotationAndSimulationTests(unittest.TestCase):
    def test_display_does_not_mutate_raw_answer(self):
        # Arrange - real backend pattern with nested diagnostic brackets.
        answer='Auto <selectable or grayed-out: missing <ValueUnavailable: SystemAccess>>'
        raw=rows(q(answer=answer,flags=['CALLBACK','RESET_REQUIRED']))
        # Act
        e.annotate(raw,rows(q(answer=answer,flags=['CALLBACK','RESET_REQUIRED'])),[],enhanced=True)
        item=s.visible_catalogue(raw)['Memory configuration'][0]
        # Assert
        self.assertEqual(s.stored_value(item),'Auto')
        self.assertEqual(s.status(item),'Callback')
        self.assertEqual(raw[0]['question']['answer'],answer)
        self.assertIn('SystemAccess',e.answer_parts(raw[0])[1])
        self.assertEqual(raw[0]['evidence_state'],'unknown')

    def test_callback_filtered_inspection_does_not_allow_preview(self):
        # Arrange
        answer='Auto <selectable or grayed-out: missing <ValueUnavailable: SystemAccess>>'
        raw=rows(q(answer=answer,options=['Auto','2400','3200'],flags=['CALLBACK']))
        filtered=rows(q(answer=answer,flags=['CALLBACK']))
        # Act
        e.annotate(raw,filtered,[],enhanced=True)
        ui=tui.UI.__new__(tui.UI);ui.detail=Mock();ui.preview_question=Mock()
        ui.settings_action({'settings_item':s.catalogue(raw)['Memory configuration'][0]},preview=True)
        # Assert
        self.assertEqual(raw[0]['inspection_options'],['Auto','2400'])
        self.assertNotIn('filtered_options',raw[0])
        ui.preview_question.assert_not_called()
        self.assertIn('2400',ui.detail.call_args.args[1])
        self.assertNotIn('3200',ui.detail.call_args.args[1])
        lines=ui.detail.call_args.args[1]
        self.assertIn('Stored: Auto',lines)
        self.assertIn('Options: 2 filtered options / 3 catalogue options',lines)
        self.assertEqual(sum('SystemAccess' in line for line in lines),1)

    def test_simulation_inspection_retains_provenance(self):
        # Arrange
        raw=rows(q(flags=['CALLBACK']))
        e.annotate(raw,raw,[],enhanced=True)
        ui=tui.UI.__new__(tui.UI);ui.access_level='administrator'
        ui.detail=Mock();ui.preview_question=Mock()
        # Act
        ui.settings_action({'settings_item':s.catalogue(raw)['Memory configuration'][0]},preview=True)
        # Assert
        self.assertIn('SIMULATION: assumed administrator access; inspection only',ui.detail.call_args.args[1])
        ui.preview_question.assert_not_called()

    @patch('siliconhelm_firmware.trusted_backend',return_value='/trusted/uefisettings')
    @patch('siliconhelm.checked')
    def test_simulation_explicit_read_commands(self,checked,backend):
        # Arrange
        checked.side_effect=['--include --access-level','filtered','inclusive','forms']
        # Act
        raw,forms,note,filtered=f.collect_enhanced('administrator')
        # Assert
        self.assertIn('SIMULATION: assumed administrator',note)
        self.assertEqual(checked.call_args_list[1].args[-2:],('--access-level','administrator'))
        self.assertEqual(checked.call_args_list[2].args[-2:],('--access-level','administrator'))
        self.assertTrue(all('set' not in call.args for call in checked.call_args_list))

    @patch('siliconhelm_firmware.trusted_backend',return_value='/trusted/uefisettings')
    @patch('siliconhelm.checked',return_value='legacy help')
    def test_simulation_unsupported_fails_closed(self,checked,backend):
        # Arrange / Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError):
            f.collect_enhanced('user')
        self.assertEqual(checked.call_count,1)

    def test_simulation_blocks_preview_entry_points(self):
        # Arrange
        ui=tui.UI.__new__(tui.UI);ui.access_level='administrator'
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError):ui.preview_question(rows(q())[0])
        with self.assertRaises(siliconhelm.SiliconHelmError):ui.fan_preview()
