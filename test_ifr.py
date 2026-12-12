# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
import json
import siliconhelm_ifr as ifr
import siliconhelm_tui as tui
import siliconhelm

SAMPLE='''Packagelist AOpCode: ROOT
    OpCode: FormSet - Setup - GUID ABC-123 - ClassGUID DEF
        OpCode: Form
            OpCode: Subtitle - S: Memory
            OpCode: OneOf - Q: DRAM Frequency - Help: Frequency
            -Range8(Range8 { min_value: 0, max_value: 1, step: 0 })
            -Answer: 0
                OpCode: OneOfOption - S: Auto
                -Value:NumSize8(0)
            OpCode: CheckBox - Q: - Test - Help: - Checkbox help
            -Answer: 1
        OpCode: Form
            OpCode: OneOf - Q: DRAM Frequency - Help: Frequency
            -Answer: 0
                OpCode: OneOfOption - S: Auto
                -Value:NumSize8(0)
'''
class IfrTests(unittest.TestCase):
    def test_forms(self):
        # Arrange - two forms and one checkbox
        # Act
        result=ifr.parse_forms(SAMPLE)
        # Assert
        self.assertEqual(len(result),3)
        self.assertEqual([x['form'] for x in result],[1,1,2])
        self.assertEqual(result[0]['range'],{'min':0,'max':1,'step':0})
        self.assertEqual(result[0]['options'],[{'label':'Auto','raw':'NumSize8(0)'}])
        self.assertEqual(result[1]['name'],'Test')
        self.assertEqual(result[1]['help'],'Checkbox help')
    def test_ambiguous_candidates(self):
        # Arrange - identical labels/help in two forms
        rows=tui.parse_hii(json.dumps([{'name':'DRAM Frequency','answer':'Auto','options':['Auto'],'help':'Frequency'}]))
        # Act
        result=ifr.annotate(rows,ifr.parse_forms(SAMPLE))
        # Assert
        self.assertEqual(len(result[0]['form_matches']),2)
        self.assertEqual(result[0]['match_quality'],'label + help')
    def test_bad_input(self):
        # Arrange - malformed text
        # Act / Assert
        with self.assertRaises(siliconhelm.SiliconHelmError): ifr.parse_forms('no forms')
    def test_missing_candidate(self):
        # Arrange - unmatched question
        rows=tui.parse_hii(json.dumps([{'name':'Missing','answer':'Unknown','options':[]}]))
        # Act
        result=ifr.annotate(rows,ifr.parse_forms(SAMPLE))
        # Assert
        self.assertEqual(result[0]['form_matches'],[])
        self.assertEqual(result[0]['match_quality'],'unmatched')
