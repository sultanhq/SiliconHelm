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
