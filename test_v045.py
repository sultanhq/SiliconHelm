# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from unittest.mock import patch
import siliconhelm_config as c
from test_v044 import q, rows, GUID
import siliconhelm_evidence as e


def candidate(flags=None,store='EFI buffer'):
    raw=rows(q(flags=flags))
    rec={'guid':GUID,'question_id':1,'identity_unique':True,'kind':'OneOf',
         'flags':16,'store':{'type':store}}
    e.annotate(raw,raw,[rec],enhanced=True)
    return raw[0]


class ConfigurationTests(unittest.TestCase):
    def test_candidate_never_authorizes_write(self):
        # Arrange
        r=candidate()
        # Act
        result=c.classify(r)
        # Assert
        self.assertEqual(result['classification'],'EFI storage candidate')
        self.assertFalse(result['write_allowed'])
        self.assertFalse(result['configuration_supported'])

    def test_callback_and_access_uncertainty(self):
        # Arrange
        callback=candidate(['CALLBACK'])
        unresolved=candidate()
        unresolved['evidence_state']='unknown'
        # Act / Assert
        self.assertEqual(c.classify(callback)['classification'],'firmware callback')
        self.assertEqual(c.classify(unresolved)['classification'],'unresolved applicability')

    def test_buffer_and_native_identity(self):
        # Arrange
        buffer=candidate(store='buffer')
        bad=candidate()
        bad['direct_native']['question_id']=2
        # Act / Assert
        self.assertEqual(c.classify(buffer)['classification'],'unverified storage')
        self.assertEqual(c.classify(bad)['classification'],'unverified native identity')

    def test_simulation_and_offline_never_candidates(self):
        # Arrange
        r=candidate()
        # Act / Assert
        self.assertEqual(c.classify(r,simulated=True)['classification'],'inspection only')
        self.assertEqual(c.classify(r,offline=True)['classification'],'inspection only')

    def test_blocked_and_unknown_flags(self):
        # Arrange
        blocked=candidate(['READ_ONLY'])
        odd=candidate(['VENDOR_FLAG'])
        # Act / Assert
        self.assertEqual(c.classify(blocked)['classification'],'blocked')
        self.assertEqual(c.classify(odd)['classification'],'unverified flags')

    def test_numeric_without_range_refused(self):
        # Arrange
        r=candidate()
        r['direct_native']['kind']='Numeric'
        # Act / Assert
        self.assertEqual(c.classify(r)['classification'],'unverified value')


    def test_preflight_is_never_apply_authorization(self):
        # Arrange
        r=candidate()
        # Act
        plan=c.preflight([r],GUID,1,'Auto','2400')
        # Assert
        self.assertTrue(plan['value_checks_passed'])
        self.assertFalse(plan['write_allowed'])
        self.assertFalse(plan['apply_supported'])
        self.assertFalse(plan['recovery']['restoration_verified'])

    def test_preflight_rejects_stale_invalid_and_duplicate(self):
        # Arrange
        r=candidate()
        # Act / Assert
        self.assertFalse(c.preflight([r],GUID,1,'old','3200')['value_checks_passed'])
        with self.assertRaises(ValueError):
            c.preflight([r,r],GUID,1,'Auto','2400')

    def test_preflight_callback_cannot_pass(self):
        # Arrange
        r=candidate(['CALLBACK'])
        # Act
        plan=c.preflight([r],GUID,1,'Auto','2400')
        # Assert
        self.assertFalse(plan['value_checks_passed'])
        self.assertFalse(plan['write_allowed'])

    def test_preflight_numeric_validates_step(self):
        # Arrange
        raw=rows(q(answer='10',options=[]))
        rec={'guid':GUID,'question_id':1,'identity_unique':True,'kind':'Numeric',
             'flags':16,'store':{'type':'EFI buffer'},'numeric_bounds':{'min':0,'max':20,'step':5}}
        e.annotate(raw,raw,[rec],enhanced=True)
        # Act / Assert
        self.assertTrue(c.preflight(raw,GUID,1,'10','15')['value_checks_passed'])
        self.assertFalse(c.preflight(raw,GUID,1,'10','16')['value_checks_passed'])


    def test_preflight_distinguishes_annotated_answer_and_inspection_only_option(self):
        # Arrange - matching displayed answer and exact filtered inspection option,
        # but the live firmware condition and callback remain unresolved.
        answer='Auto <selectable or grayed-out: missing <ValueUnavailable: SystemAccess>>'
        raw=rows(q(answer=answer,flags=['CALLBACK','RESET_REQUIRED']))
        rec={'guid':GUID,'question_id':1,'identity_unique':True,'kind':'OneOf',
             'flags':16,'store':{'type':'buffer'}}
        e.annotate(raw,raw,[rec],enhanced=True)
        # Act
        plan=c.preflight(raw,GUID,1,'Auto','2400')
        # Assert
        self.assertIn('Expected value matches displayed answer, but live answer has unresolved or restrictive firmware annotations',plan['blockers'])
        self.assertIn('Proposed option is observed for inspection only; configuration eligibility is not corroborated',plan['blockers'])
        self.assertEqual(plan['recovery']['original_observed_answer'],answer)
        self.assertFalse(plan['value_checks_passed'])
        self.assertFalse(plan['write_allowed'])
