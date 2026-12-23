"""事后进程证据回归：只用假 proc 目录与隔离数据库。"""
import copy
import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.request import urlopen
import server
import process_evidence
import test_rules

sys.path.insert(0,str(Path(__file__).parent/'agent'))
import process_snapshot
import ebpf_bridge
from event_outbox import Outbox


def observed():
    return {'source':'procfs_after_event','status':'observed_unbound',
            'executable':'/usr/bin/fixture-python','ppid':123,'start_ticks':456,
            'checked_at':'2030-01-01T08:00:00+08:00'}


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        directory=self.root/'42';directory.mkdir()
        fields=['S','123']+['0']*17+['456']
        (directory/'stat').write_text('42 (odd ) process) '+' '.join(fields))
        (directory/'exe').symlink_to('/usr/bin/fixture-python')

    def tearDown(self):self.temp.cleanup()

    def test_snapshot_and_read_races(self):
        value=process_snapshot.snapshot(42,self.root)
        self.assertEqual(value['status'],'observed_unbound')
        self.assertEqual((value['ppid'],value['start_ticks']),(123,456))
        self.assertEqual(process_evidence.validate(value),value)
        with patch.object(process_snapshot,'_stat',side_effect=[('comm',123,456),('comm',123,457)]):
            value=process_snapshot.snapshot(42,self.root)
        self.assertEqual(value['status'],'changed_during_read');self.assertIsNone(value['executable'])
        with patch.object(process_snapshot.os,'readlink',side_effect=['/bin/old','/bin/new']):
            value=process_snapshot.snapshot(42,self.root)
        self.assertEqual(value['status'],'changed_during_read');self.assertIsNone(value['ppid'])

    def test_unavailable_and_bad_proc(self):
        self.assertEqual(process_snapshot.snapshot(43,self.root)['status'],'unavailable')
        self.assertEqual(process_snapshot.snapshot(0,self.root)['status'],'not_attempted')
        with patch.object(process_snapshot.platform,'system',return_value='Darwin'):
            self.assertEqual(process_snapshot.snapshot(42)['status'],'unsupported_platform')
        with patch.object(process_snapshot,'_stat',side_effect=PermissionError()):
            self.assertEqual(process_snapshot.snapshot(42,self.root)['status'],'permission_denied')
        (self.root/'42'/'stat').write_text('invalid stat')
        self.assertEqual(process_snapshot.snapshot(42,self.root)['status'],'invalid_proc_data')

    def test_validation_and_no_original_field_replacement(self):
        for field,value in [('ppid',True),('start_ticks',-1),('executable','relative'),
                            ('executable','/bin/evil\n'),('checked_at','2030-01-01'),
                            ('status','trusted'),('source','kernel')]:
            invalid=observed();invalid[field]=value
            with self.assertRaises(ValueError):process_evidence.validate(invalid)
        invalid=observed();invalid['status']='unavailable'
        with self.assertRaises(ValueError):process_evidence.validate(invalid)
        event={'event_type':'openat','pid':42,'ppid':0,'uid':0,'process_name':'fixture',
               'command_path':'','target':'/etc/shadow'}
        with patch.object(ebpf_bridge,'snapshot',return_value=observed()) as sample:
            enriched=ebpf_bridge.enrich_event(event,'fixture-host',{0:'root'})
        sample.assert_called_once_with(42)
        self.assertEqual(enriched['ppid'],0);self.assertEqual(enriched['command_path'],'')
        self.assertEqual(enriched['process_snapshot']['ppid'],123)
        self.assertIn('未绑定',process_evidence.describe('',enriched['process_snapshot']))
        self.assertIsNone(process_evidence.decode('{invalid'))

    def test_persisted_snapshot_not_resampled_on_retry(self):
        event={'event_type':'openat','pid':42,'ppid':0,'uid':0,'process_name':'fixture',
               'command_path':'','target':'/etc/shadow'}
        with patch.object(ebpf_bridge,'snapshot',return_value=observed()) as sample:
            enriched=ebpf_bridge.enrich_event(event,'fixture-host',{0:'root'})
            box=Outbox(self.root/'outbox.sqlite')
            try:
                box.enqueue({'host_id':'fixture-host'},enriched)
                saved=box.batch()[1]
                box.failure('fixture-transport')
                self.assertEqual(box.batch()[1],saved)
            finally:box.close()
            box=Outbox(self.root/'outbox.sqlite')
            try:self.assertEqual(box.batch()[1],saved)
            finally:box.close()
        sample.assert_called_once_with(42)


class EvidenceAPITest(unittest.TestCase):
    setUp=test_rules.RuleTest.setUp
    tearDown=test_rules.RuleTest.tearDown
    request=test_rules.RuleTest.request
    current=test_rules.RuleTest.current
    candidate=test_rules.RuleTest.candidate
    preview=test_rules.RuleTest.preview
    ingest=test_rules.RuleTest.ingest
    counts=test_rules.RuleTest.counts

    def test_roundtrip_dedup_rules_audit_and_group(self):
        legacy=self.ingest()
        new=self.ingest(process_snapshot=observed(),ppid=0)
        baseline=self.counts()
        replacement=observed();replacement['executable']='/bin/replacement'
        self.ingest(event_uid='rules-2',process_snapshot=replacement)
        self.assertEqual(self.counts(),baseline)
        code,result=self.preview(self.candidate());self.assertEqual(code,200)
        self.assertEqual(result['current_matches'],result['candidate_matches'])
        self.assertEqual(result['snapshot_id'],new)
        pattern=next(p for p in result['patterns'] if p['example_event_id']==new)
        self.assertEqual(pattern['command_path'],'')
        self.assertEqual(pattern['observed_executable'],observed()['executable'])
        self.assertIn('未绑定',pattern['path_evidence'])
        items=self.request('/api/audit/events?host_id=rules-test')[1]['items']
        item=next(e for e in items if e['id']==new)
        self.assertEqual(item['process_snapshot'],observed())
        self.assertEqual(item['ppid'],0);self.assertEqual(item['command_path'],'')
        self.assertIsNone(next(e for e in items if e['id']==legacy)['process_snapshot'])
        self.assertEqual(self.request('/api/audit/events?q=fixture-python')[1]['total'],0)
        with urlopen(self.base+'/api/audit/export.csv?host_id=rules-test') as response:
            rows=list(csv.reader(io.StringIO(response.read().decode('utf-8-sig'))))
        self.assertTrue(all(len(row)==13 for row in rows))
        self.assertNotIn('/usr/bin/fixture-python',str(rows))
        with server.connect() as conn:
            group=conn.execute('SELECT m.group_id FROM security_alert_members m JOIN alerts a ON a.id=m.alert_id WHERE a.event_id=?',(new,)).fetchone()[0]
        members=self.request('/api/security-alert-groups/'+str(group))[1]['members']
        self.assertEqual(next(e for e in members if e['event_id']==new)['process_snapshot'],observed())
        server.init_db()
        with server.connect() as conn:
            self.assertIsNone(conn.execute('SELECT process_snapshot_json FROM events WHERE id=?',(legacy,)).fetchone()[0])

    def test_invalid_batch_rolls_back_and_no_rule_exemption(self):
        good={'event_type':'openat','pid':42,'ppid':0,'uid':0,'process_name':'fixture',
              'target':'/etc/shadow','event_uid':'batch-good','process_snapshot':observed()}
        bad=copy.deepcopy(good);bad['event_uid']='batch-bad';bad['process_snapshot']['ppid']=True
        baseline=self.counts()
        code,_=self.request('/api/ingest/events',{'host':{'host_id':'rules-test'},'events':[good,bad]},
                            {'Authorization':'Bearer isolated-rules'})
        self.assertEqual(code,400);self.assertEqual(self.counts(),baseline)
        new=self.ingest(process_snapshot=observed(),uid=0,process_name='sudo')
        with server.connect() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM alerts WHERE event_id=?',(new,)).fetchone()[0],1)


if __name__=='__main__':unittest.main()
