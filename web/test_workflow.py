"""告警归组、保留原始证据、状态闭环、并发检查；只写隔离数据库。"""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request,urlopen
import server
from auth_test_support import FeatureHandler
import alert_workflow


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(server,'DB',Path(self.temp.name)/'db.sqlite')
        self.token_patch = patch.object(server,'INGEST_TOKEN','isolated-token')
        self.db_patch.start(); self.token_patch.start()
        server.init_db()
        self.web = ThreadingHTTPServer(('127.0.0.1',0),FeatureHandler)
        threading.Thread(target=self.web.serve_forever,daemon=True).start()
        self.base = f'http://127.0.0.1:{self.web.server_port}'
        self.csrf = self.request('/api/alert-actions/status')[1]['csrf_token']
        self.anchor = datetime(2030,1,1,tzinfo=timezone.utc)
        self.sequence = 0

    def tearDown(self):
        self.web.shutdown(); self.web.server_close()
        self.token_patch.stop(); self.db_patch.stop(); self.temp.cleanup()

    def request(self,path,payload=None,headers=None):
        req=Request(self.base+path,data=json.dumps(payload).encode() if payload is not None else None,
                    headers={'Content-Type':'application/json',**(headers or {})})
        try:
            with urlopen(req,timeout=5) as res:
                return res.status,json.load(res)
        except HTTPError as exc:
            return exc.code,json.load(exc)

    def event(self,seconds=0,**overrides):
        self.sequence+=1
        value={'event_type':'openat','pid':100,'ppid':1,'uid':1000,'username':'tester','process_name':'cat',
               'command_path':'/usr/bin/cat','target':'/etc/shadow','source':'ebpf',
               'event_uid':str(self.sequence),'happened_at':(self.anchor+timedelta(seconds=seconds)).isoformat()}
        value.update(overrides)
        return value

    def ingest(self,events,host='test-rocky'):
        status,result=self.request('/api/ingest/events',{'host':{'host_id':host,'hostname':host},'events':events},
                                    {'Authorization':'Bearer isolated-token'})
        self.assertEqual(status,201)
        return result

    def groups(self,host='test-rocky'):
        return [g for g in self.request('/api/alerts')[1] if g['host_id']==host and g['alert_source']=='security']

    def detail(self,group):
        return self.request('/api/security-alert-groups/'+str(group))[1]

    def action(self,group,state,note='已核对实验行为，记录依据。',version=None,headers=None):
        version=self.detail(group)['version'] if version is None else version
        return self.request(f'/api/security-alert-groups/{group}/action',
                            {'status':state,'note':note,'expected_version':version},
                            {'X-ProcWatch-Action-CSRF':self.csrf,'Origin':self.base,**(headers or {})})

    def test_group_boundaries_and_retention(self):
        events=[self.event(0),self.event(20,pid=101),self.event(59.999,pid=102),self.event(60,pid=103),self.event(80,pid=104)]
        self.ingest(events)
        counts=sorted(g['occurrence_count'] for g in self.groups())
        self.assertEqual(counts,[2,3])
        # 固定窗口，不因 59.999 秒处的最后事件继续无限延长。
        self.ingest([self.event(121)])
        self.assertEqual(sorted(g['occurrence_count'] for g in self.groups()),[1,2,3])
        self.ingest([events[0]])  # 网络重发的相同 event_uid 不增加成员。
        self.assertEqual(sum(g['occurrence_count'] for g in self.groups()),6)
        with server.connect() as conn:
            before=(conn.execute('SELECT COUNT(*) FROM events').fetchone()[0],conn.execute('SELECT COUNT(*) FROM alerts').fetchone()[0])
            group_count=conn.execute('SELECT COUNT(*) FROM security_alert_groups').fetchone()[0]
        server.init_db(); server.init_db()
        with server.connect() as conn:
            after=(conn.execute('SELECT COUNT(*) FROM events').fetchone()[0],conn.execute('SELECT COUNT(*) FROM alerts').fetchone()[0])
            self.assertEqual(group_count,conn.execute('SELECT COUNT(*) FROM security_alert_groups').fetchone()[0])
        self.assertEqual(before,after)
        self.ingest([self.event(10,uid=0),self.event(10,process_name='head'),self.event(10,target='/etc/sudoers'),
                     self.event(10,source='demo'),self.event(10,command_path='/bin/cat')])
        self.ingest([self.event(10)],host='other-host')
        self.assertEqual(len(self.groups()),8)
        self.assertEqual(len(self.groups('other-host')),1)

    def test_lifecycle_new_events_and_versions(self):
        self.ingest([self.event(0),self.event(1)])
        group=int(self.groups()[0]['alert_id'].rsplit('-',1)[-1])
        baseline=self.request('/api/summary')[1]['high_alerts']
        self.assertEqual(self.action(group,'acknowledged')[0],200)
        acknowledged=self.detail(group)
        self.assertEqual(self.request('/api/summary')[1]['high_alerts'],baseline)
        self.ingest([self.event(2)])
        changed=self.detail(group)
        self.assertEqual(changed['status'],'unhandled')
        self.assertEqual(changed['history'][0]['kind'],'new_occurrence')
        self.assertEqual(self.action(group,'handled',version=acknowledged['version'])[0],409)
        self.assertEqual(self.action(group,'handled',note='')[0],400)
        self.assertEqual(self.action(group,'handled',note='x'*1001)[0],400)
        code,res=self.action(group,'false_positive',note='<script>not executable</script>实验核验')
        self.assertEqual(code,200)
        self.assertIn('<script>',res['history'][0]['note'])
        self.assertEqual(res['history'][0]['actor'],'控制台账号：fixture-admin')
        self.assertEqual(self.request('/api/summary')[1]['high_alerts'],baseline-1)
        self.assertEqual(self.action(group,'handled')[0],409)
        self.ingest([self.event(3)])  # 误报不永久屏蔽未来事件。
        groups=self.groups()
        self.assertEqual(len(groups),2)
        self.assertTrue(any(g['status']=='unhandled' for g in groups))
        self.assertEqual(self.detail(group)['occurrence_count'],3)
        code,reopened=self.action(group,'unhandled',note='补充证据后重新排查')
        self.assertEqual(code,200)
        self.assertEqual(len(reopened['history']),4)
        self.assertEqual(self.action(group,'handled')[0],200)
        with server.connect() as conn:
            statuses=conn.execute('SELECT a.status FROM alerts a JOIN security_alert_members m ON m.alert_id=a.id WHERE m.group_id=?',(group,)).fetchall()
            self.assertTrue(all(r[0]=='handled' for r in statuses))
        server.init_db()
        self.assertEqual(len(self.detail(group)['history']),5)

    def test_pagination_and_auth(self):
        self.ingest([self.event(i/10,pid=100+i) for i in range(105)])
        group=int(self.groups()[0]['alert_id'].rsplit('-',1)[-1])
        first=self.detail(group)
        self.assertEqual(len(first['members']),100)
        self.assertTrue(first['has_more'])
        last=self.request(f'/api/security-alert-groups/{group}?offset=100')[1]
        self.assertEqual(len(last['members']),5)
        self.assertFalse(last['has_more'])
        self.assertEqual(self.request(f'/api/security-alert-groups/{group}?offset=-1')[0],400)
        self.assertEqual(self.request('/api/security-alert-groups/999')[0],404)
        self.assertEqual(self.action(group,'handled',headers={'Origin':'https://attacker.example'})[0],403)
        self.assertEqual(self.action(group,'handled',headers={'X-ProcWatch-Action-CSRF':'wrong'})[0],403)
        self.assertEqual(self.request('/api/alert-actions/status',headers={'Host':'attacker.example'})[0],403)
        self.assertEqual(self.action(group,'handled',headers={'Host':'attacker.example'})[0],403)
        self.assertEqual(self.action(group,'resolved')[0],400)
        self.assertEqual(self.detail(group)['status'],'unhandled')


if __name__=='__main__':
    unittest.main()
