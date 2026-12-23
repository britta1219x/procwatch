"""采集可靠性回归，只使用临时数据库、模拟发送器和本地测试 HTTP 服务。"""
import copy
import json
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime,timedelta,timezone
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.error import HTTPError,URLError
from urllib.parse import urlencode
from urllib.request import Request,urlopen
import server
from auth_test_support import FeatureHandler
import collector_health
sys.path.insert(0,str(Path(__file__).parent/'agent'))
import ebpf_bridge as bridge
from event_outbox import Outbox,inspect


def event(number=1):
    return bridge.enrich_event({'event_type':'execve','pid':number,'ppid':1,'uid':1000,
                               'process_name':'test','target':'/bin/test','command_path':'/bin/test'},'test-rocky',{1000:'tester'})


class OutboxTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)/'outbox.sqlite'
        self.box=Outbox(self.path,max_events=2)
        self.host={'host_id':'test-rocky','hostname':'test-rocky'}

    def tearDown(self):
        self.box.close();self.temp.cleanup()

    def test_restart_capacity_identity_and_permissions(self):
        first=event(1);second=event(2)
        self.assertTrue(self.box.enqueue(self.host,first));self.assertTrue(self.box.enqueue(self.host,second))
        self.assertTrue(self.box.enqueue(self.host,first)) # 队列内部相同 ID 不重复。
        self.assertFalse(self.box.enqueue(self.host,event(3)))
        self.box.failure('transport');self.box.invalid()
        original=self.box.batch()[1]
        status=self.box.snapshot()
        self.assertEqual(status['pending'],2);self.assertEqual(status['received_total'],3)
        self.assertEqual(status['dropped_capacity'],1);self.assertIsNone(status['kernel_dropped'])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode),0o600)
        self.assertEqual(inspect(self.path)['pending'],2)
        with self.assertRaises(BlockingIOError):
            Outbox(self.path)
        self.box.close();self.box=Outbox(self.path,max_events=2)
        self.assertEqual(self.box.batch()[1],original)
        self.assertEqual(self.box.snapshot()['failed_attempts'],1)
        self.box.acknowledge([original[0][0]])
        self.box.acknowledge([original[0][0]]) # 重复确认不重复增加计数。
        self.assertEqual(self.box.snapshot()['acknowledged_total'],1)
        self.assertEqual(self.box.snapshot()['pending'],1)
        self.assertTrue(self.box.enqueue(self.host,event(4)))
        self.assertIsNone(self.box.snapshot()['last_error'])

    def test_no_ack_on_failure_and_nonblocking_ingestion(self):
        self.box.enqueue(self.host,event())
        for reply in [{'ok':False},{'ok':True,'received':0,'inserted':0},{'ok':True,'received':1,'inserted':True}]:
            with patch.object(bridge,'post_json',return_value=reply):
                with self.assertRaises(ValueError): bridge.send_batch(self.box,'http://test','token')
            self.assertEqual(self.box.snapshot()['pending'],1)
        entered=threading.Event();release=threading.Event();errors=[]
        def post(*args):
            entered.set();release.wait(2)
            return {'ok':True,'received':1,'inserted':1}
        def send():
            try: bridge.send_batch(self.box,'http://test','token')
            except Exception as exc: errors.append(exc)
        with patch.object(bridge,'post_json',side_effect=post):
            thread=threading.Thread(target=send);thread.start();self.assertTrue(entered.wait(1))
            start=time.monotonic();self.assertTrue(self.box.enqueue(self.host,event(2)))
            self.assertLess(time.monotonic()-start,.5)
            release.set();thread.join(2)
        self.assertFalse(errors);self.assertFalse(thread.is_alive())
        self.assertEqual(self.box.snapshot()['pending'],1)
        self.box.max_bytes=1
        self.assertFalse(self.box.enqueue(self.host,event(3)))

    def test_retry_loop_and_line_framing(self):
        self.box.enqueue(self.host,event())
        class ClockStop:
            clock=0;stopped=False
            def is_set(self): return self.stopped
            def set(self): self.stopped=True
            def wait(self,seconds):
                self.clock+=seconds
                if self.clock>11:self.stopped=True
        stop=ClockStop();attempts=[];statuses=[]
        def post(url,path,token,payload):
            if path.endswith('/events'):
                attempts.append(copy.deepcopy(payload))
                if len(attempts)==1:raise URLError('simulated outage')
                return {'ok':True,'received':1,'inserted':1}
            statuses.append(payload['collector'])
            return {'ok':True}
        with patch.object(bridge,'post_json',side_effect=post),patch.object(bridge.time,'monotonic',side_effect=lambda:stop.clock):
            bridge.sender_loop(self.box,'http://test','token',self.host,stop,
                               {'procwatch_execve':'running','procwatch_openat':'running'},threading.Lock(),'test-run')
        self.assertEqual(len(attempts),2);self.assertEqual(attempts[0],attempts[1])
        self.assertEqual(self.box.snapshot()['pending'],0)
        self.assertEqual(self.box.snapshot()['failed_attempts'],1)
        self.assertEqual(statuses[-1]['pending'],0)
        decoder=bridge.LineDecoder(limit=8)
        self.assertEqual(decoder.feed(b'one\ntwo\npar'),([b'one',b'two'],0))
        self.assertEqual(decoder.feed(b't\n'),([b'part'],0))
        self.assertEqual(decoder.feed(b'123456789'),([],1))
        self.assertEqual(decoder.feed(b'tail\nok\n'),([b'ok'],0))
        self.assertEqual(decoder.feed(b'end'),([],0));self.assertEqual(decoder.finish(),1)
        for raw in [[],{'event_type':'connect'},{'event_type':'execve','pid':True},{'event_type':'execve','target':[]}]:
            with self.assertRaises(ValueError):bridge.enrich_event(raw,'test',{})


class ReliabilityRoutesTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.db_patch=patch.object(server,'DB',Path(self.temp.name)/'web.sqlite')
        self.token_patch=patch.object(server,'INGEST_TOKEN','isolated-reliability')
        self.db_patch.start();self.token_patch.start();server.init_db()
        self.web=ThreadingHTTPServer(('127.0.0.1',0),FeatureHandler)
        threading.Thread(target=self.web.serve_forever,daemon=True).start()
        self.base=f'http://127.0.0.1:{self.web.server_port}'
        self.host={'host_id':'test-rocky','hostname':'test-rocky','agent_version':'resources-test'}
        self.box=Outbox(Path(self.temp.name)/'queue/outbox.sqlite')

    def tearDown(self):
        self.box.close();self.web.shutdown();self.web.server_close()
        self.token_patch.stop();self.db_patch.stop();self.temp.cleanup()

    def request(self,path,payload=None,token='isolated-reliability'):
        req=Request(self.base+path,data=json.dumps(payload).encode() if payload is not None else None,
                    headers={'Content-Type':'application/json','Authorization':'Bearer '+token})
        try:res=urlopen(req,timeout=5)
        except HTTPError as exc:res=exc
        with res:return res.status,json.load(res)

    def test_commit_then_response_loss_dedup(self):
        value=event();self.box.enqueue(self.host,value)
        actual=bridge.post_json
        def commit_then_bad_reply(*args):
            actual(*args) # 后台已提交，但发送端未得到有效确认。
            return {'ok':False}
        with patch.object(bridge,'post_json',side_effect=commit_then_bad_reply):
            with self.assertRaises(ValueError):bridge.send_batch(self.box,self.base,'isolated-reliability')
        self.assertEqual(self.box.snapshot()['pending'],1)
        self.box.close();self.box=Outbox(Path(self.temp.name)/'queue/outbox.sqlite')
        self.assertEqual(self.box.batch()[1][0][1],value)
        self.assertTrue(bridge.send_batch(self.box,self.base,'isolated-reliability'))
        self.assertEqual(self.box.snapshot()['pending'],0)
        with server.connect() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM events WHERE event_uid=?',(value['event_uid'],)).fetchone()[0],1)
        self.box.enqueue(self.host,event(2))
        with self.assertRaises(HTTPError):bridge.send_batch(self.box,self.base,'wrong')
        self.assertEqual(self.box.snapshot()['pending'],1)

    def test_health_validation_auth_stale_and_version(self):
        with server.connect() as conn:server.upsert_host(conn,self.host,'127.0.0.1')
        status={**self.box.snapshot(),'probes':{'procwatch_execve':'running','procwatch_openat':'running'},
                'runtime_id':'run1','bridge_version':'test','collected_at':datetime.now().astimezone().isoformat()}
        payload={'host':{**self.host,'agent_version':'bridge-test'},'collector':status}
        self.assertEqual(self.request('/api/ingest/collector',payload,token='wrong')[0],401)
        self.assertEqual(self.request('/api/collector/status?host_id=test-rocky')[0],404)
        self.assertEqual(self.request('/api/ingest/collector',payload)[0],201)
        code,value=self.request('/api/collector/status?host_id=test-rocky')
        self.assertEqual(code,200);self.assertEqual(value['state'],'reporting');self.assertFalse(value['stale'])
        with server.connect() as conn:
            self.assertEqual(conn.execute('SELECT agent_version FROM hosts WHERE host_id=?',('test-rocky',)).fetchone()[0],'resources-test')
            conn.execute('UPDATE collector_status SET received_at=? WHERE host_id=?',
                         ((datetime.now().astimezone()-timedelta(seconds=60)).isoformat(),'test-rocky'))
        value=self.request('/api/collector/status?host_id=test-rocky')[1]
        self.assertTrue(value['stale']);self.assertEqual(value['state'],'unknown')
        for change in [{'pending':True},{'pending':-1},{'kernel_dropped':0},{'probes':{}},{'collected_at':'bad'},
                       {'runtime_id':'<script>'},{'last_error':'secret-token'}]:
            with self.subTest(change=change):
                self.assertEqual(self.request('/api/ingest/collector',{'host':self.host,'collector':{**status,**change}})[0],400)
        degraded={**status,'pending':1,'last_error':'transport'}
        self.assertEqual(collector_health.view(degraded,datetime.now().astimezone().isoformat())['state'],'degraded')
        self.assertEqual(self.request('/api/ingest/collector',[])[0],400)


if __name__=='__main__':unittest.main()
