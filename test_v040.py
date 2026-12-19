# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile
import json
import siliconhelm
import siliconhelm_monitor as m
import siliconhelm_firmware as f
import siliconhelm_tui as tui
import siliconhelm_ifr as ifr

class TestMonitoring(unittest.TestCase):
    def test_per_cpu_counters(self):
        # Arrange - two valid counters and a malformed line
        with patch.object(siliconhelm,'read',return_value='cpu 10 0 20 40 5 1 2 0\ncpu0 5 0 10 20 2 0 1 0\ncpu1 bad\nintr 0'):
            # Act
            actual=m.counters()
        # Assert
        self.assertEqual(actual,{'cpu':(78,45,5),'cpu0':(38,22,2)})

    def test_energy_wrap(self):
        # Arrange
        a={'energy':9000000,'range':10000000}; b={'energy':3000000,'range':10000000}
        # Act / Assert
        self.assertEqual(m.energy_rate(a,b,2),2)
        self.assertIsNone(m.energy_rate(a,b,0))
        self.assertIsNone(m.energy_rate(a,{'energy':None,'range':None},2))

    def test_history_and_pressure(self):
        # Arrange
        with patch.object(siliconhelm,'read',return_value='some avg10=1.20 avg60=2.00 avg300=3.00 total=123'):
            # Act / Assert
            self.assertEqual(m.pressure('cpu'),(1.2,2.0,3.0))
        self.assertEqual(m.spark([None,0,100]),' .@')

    def test_sample(self):
        # Arrange
        mon=m.Monitor()
        with patch.object(m,'counters',side_effect=[{'cpu':(100,80,0),'cpu0':(100,80,0)},{'cpu':(200,130,0),'cpu0':(200,130,0)}]), patch.object(m,'rapl',return_value={}), patch.object(m,'pressure',return_value=None), patch.object(siliconhelm,'meminfo',return_value={'MemTotal':100,'MemAvailable':75,'SwapTotal':0,'SwapFree':0}), patch.object(siliconhelm,'policies',return_value=[]), patch.object(siliconhelm,'sensors',side_effect=[[{'unit':'C','chip':'coretemp','label':'Package id 0','sensor_id':'package0/temp1','value':35}],[{'unit':'C','chip':'coretemp','label':'Package id 0','sensor_id':'package0/temp1','value':45}]]):
            # Act
            mon.sample(1); mon.sample(2)
        # Assert
        self.assertEqual(mon.cpu['cpu0']['busy_percent'],50)
        self.assertEqual(mon.ram_percent,25)
        self.assertEqual(mon.temp_stats['package0/temp1'],(35,45,40,2))
        mon.reset(); self.assertFalse(mon.history['cpu']); self.assertFalse(mon.temp_stats)

class TestFirmware(unittest.TestCase):
    def setUp(self):
        self.row={'row':1,'question':{'name':'Example','answer':'Auto','options':['Auto','Other']},'form_matches':[{'line':7}]}
    def test_preview_never_writable(self):
        # Arrange / Act
        p=f.proposal(self.row,'Other','digest')
        # Assert
        self.assertEqual(p['candidate_lines'],[7]); self.assertFalse(p['write_allowed']); self.assertEqual(p['applicability'],'unverified')
    def test_reject_unadvertised_and_unchanged(self):
        for wanted in ['Auto','bad','']:
            with self.assertRaises(siliconhelm.SiliconHelmError): f.proposal(self.row,wanted,'digest')
    def test_collect_commands(self):
        # Arrange
        with patch.object(f,'trusted_backend',return_value=Path('/usr/local/bin/uefisettings')), patch.object(siliconhelm,'checked',side_effect=['[]','forms']) as run:
            # Act
            self.assertEqual(f.collect(),('[]','forms',None))
        # Assert
        self.assertEqual([c.args[1:] for c in run.call_args_list],[('hii','list-questions','--json'),('hii','show-ifr')])
    def test_collect_partial_failure(self):
        with patch.object(f,'trusted_backend',return_value=Path('/usr/local/bin/uefisettings')), patch.object(siliconhelm,'checked',side_effect=['[]',siliconhelm.SiliconHelmError('failure')]):
            self.assertEqual(f.collect(),('[]',None,'failure'))
    def test_untrusted_snapshot_path(self):
        # Arrange - an explicitly writable parent, even on runners with a private /tmp.
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)/'untrusted'
            parent.mkdir()
            parent.chmod(0o777)
            leaf = parent/'private'
            leaf.mkdir(mode=0o700)
            # Act / Assert
            with self.assertRaises(siliconhelm.SiliconHelmError): f.save_bundle('[]',None,[],leaf)
    def test_option_matching_is_only_a_hint(self):
        rows=tui.parse_hii(json.dumps([self.row['question']]))
        forms=[{'name':'Example','help':'','options':[{'label':'Auto'},{'label':'Other'}]},{'name':'Example','help':'','options':[{'label':'Auto'}]}]
        ifr.annotate(rows,forms)
        self.assertEqual(len(rows[0]['form_matches']),2)
        self.assertEqual(len(rows[0]['option_candidates']),1)

if __name__=='__main__': unittest.main()
