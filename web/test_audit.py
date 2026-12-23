"""审计查询只写临时测试库，覆盖分页稳定性、过滤、导出与防护。"""
import csv
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from datetime import datetime,timedelta,timezone
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request,urlopen
import server
from auth_test_support import FeatureHandler
import audit_query


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.db_patch=patch.object(server,'DB',Path(self.temp.name)/'db.sqlite')
        self.db_patch.start(); server.init_db()
        # 明确只清空 setUp 创建的临时库，绝不连接实际数据。
        with server.connect() as conn:
            conn.execute('DELETE FROM events')
        self.web=ThreadingHTTPServer(('127.0.0.1',0),FeatureHandler)
        threading.Thread(target=self.web.serve_forever,daemon=True).start()
        self.base=f'http://127.0.0.1:{self.web.server_port}'
        self.anchor=datetime(2030,1,1,tzinfo=timezone.utc)

    def tearDown(self):
        self.web.shutdown();self.web.server_close();self.db_patch.stop();self.temp.cleanup()

    def add(self,count=1,**overrides):
        ids=[]
        with server.connect() as conn:
            for index in range(count):
                event={'happened_at':(self.anchor+timedelta(seconds=index)).isoformat(),
                       'event_type':'execve','pid':100+index,'ppid':1,'uid':1000,'username':'tester',
                       'process_name':'test-program','command_path':'/bin/test-program','target':'/tmp/example',
                       'risk_level':'low','host_id':'test-rocky','source':'ebpf'}
                event.update(overrides)
                names=list(event)
                cur=conn.execute('INSERT INTO events ('+','.join(names)+') VALUES ('+','.join('?' for _ in names)+')',list(event.values()))
                ids.append(cur.lastrowid)
        return ids

    def get(self,path='/api/audit/events',params=None,headers=None):
        req=Request(self.base+path+('?' + urlencode(params) if params else ''),headers=headers or {})
        try:
            response=urlopen(req,timeout=5)
        except HTTPError as exc:
            response=exc
        with response:
            body=response.read()
            value=json.loads(body) if 'application/json' in response.headers.get('Content-Type','') else body
            return response.status,value,response.headers

    def test_paging_watermark_and_legacy(self):
        self.add(121)
        code,first,_=self.get(params={'page_size':50})
        self.assertEqual(code,200);self.assertEqual(first['total'],121);self.assertEqual(first['pages'],3)
        self.assertEqual(len(first['items']),50)
        self.add(3,happened_at='2031-01-01T00:00:00+00:00')
        snapshot=first['snapshot_id']
        _,second,_=self.get(params={'page_size':50,'page':2,'snapshot_id':snapshot})
        _,third,_=self.get(params={'page_size':50,'page':3,'snapshot_id':snapshot})
        ids=[e['id'] for p in [first,second,third] for e in p['items']]
        self.assertEqual(len(ids),121);self.assertEqual(len(set(ids)),121)
        self.assertEqual(second['total'],121);self.assertEqual(len(third['items']),21)
        self.assertEqual(self.get()[1]['total'],124)
        _,body,headers=self.get('/api/audit/export.csv',{'snapshot_id':snapshot,'page':3})
        self.assertEqual(int(headers['X-ProcWatch-Event-Count']),121)
        csv_rows=list(csv.reader(io.StringIO(body.decode('utf-8-sig'))))
        self.assertEqual({int(row[0]) for row in csv_rows[1:]},set(ids))
        legacy=self.get('/api/events')[1]
        self.assertIsInstance(legacy,list);self.assertEqual(len(legacy),100)
        _,empty,_=self.get(params={'page':999,'snapshot_id':snapshot})
        self.assertEqual(empty['items'],[]);self.assertEqual(empty['total'],121)

    def test_filter_timezone_literal_and_injection(self):
        first=self.add(happened_at='2030-01-01T08:00:00+08:00',target='/tmp/a_100%',pid=88,uid=0,event_type='openat',risk_level='high')[0]
        self.add(happened_at='2030-01-01T00:00:01+00:00',target='/tmp/aX100Q')
        self.add(host_id='other',source='demo')
        filters={'host_id':'test-rocky','source':'ebpf','type':'openat','risk':'high','pid':88,'uid':0,
                 'start':'2030-01-01T00:00:00Z','end':'2030-01-01T08:00:00+08:00','q':'a_100%'}
        _,result,_=self.get(params=filters)
        self.assertEqual([e['id'] for e in result['items']],[first])
        self.assertEqual(self.get(params={'q':'% OR 1=1 --'})[1]['total'],0)
        self.assertEqual(self.get(params={'q':'a_100%'})[1]['total'],1)
        options=self.get('/api/audit/options')[1]
        self.assertIn('other',options['hosts']);self.assertIn('demo',options['sources'])
        self.assertTrue(options['export_allowed'])

    def test_validation(self):
        self.add()
        invalid=[{'type':'DROP TABLE events'},{'risk':'critical'},{'page':0},{'page_size':201},
                 {'pid':'-1'},{'uid':'1.5'},{'snapshot_id':'-1'},{'q':'x'*201},
                 {'host_id':'x\nunsafe'},{'start':'2030-01-01'},{'end':'bad-date'},
                 {'start':'2031-01-01T00:00:00Z','end':'2030-01-01T00:00:00Z'},
                 {'unknown':'1'},{'page':['1','2']}]
        for params in invalid:
            with self.subTest(params=params):
                if params.get('page')==['1','2']:
                    params=[('page','1'),('page','2')]
                self.assertEqual(self.get(params=params)[0],400)
        self.assertEqual(self.get(params={'snapshot_id':999999})[0],409)
        _,empty,_=self.get(params={'snapshot_id':0})
        self.assertEqual(empty['total'],0)

    def test_export_safety_limits_and_readonly(self):
        self.add(target='=HYPERLINK("example")',username='\t=command',process_name='<img src=x onerror=alert(1)>')
        self.add(target=' +cmd',username='ordinary')
        with server.connect() as conn:
            before=conn.execute('SELECT * FROM events ORDER BY id').fetchall()
        code,body,headers=self.get('/api/audit/export.csv')
        self.assertEqual(code,200);self.assertTrue(body.startswith(b'\xef\xbb\xbf'))
        self.assertIn('attachment',headers['Content-Disposition']);self.assertEqual(headers['Cache-Control'],'no-store')
        rows=list(csv.reader(io.StringIO(body.decode('utf-8-sig'))))
        self.assertEqual(rows[1][11],"' +cmd")
        self.assertEqual(rows[2][11],"'=HYPERLINK(\"example\")")
        self.assertEqual(rows[2][8],"'\t=command")
        self.assertIn('<img',rows[2][9])  # CSV 为文本；页面展示必须转义。
        with patch.object(audit_query,'EXPORT_LIMIT',1):
            self.assertEqual(self.get('/api/audit/export.csv')[0],413)
            self.assertEqual(self.get(params={'page_size':1})[1]['total'],2)
        self.assertEqual(self.get('/api/audit/export.csv',headers={'Host':'attacker.example'})[0],403)
        self.assertEqual(self.get('/api/audit/options',headers={'Host':'attacker.example'})[0],403)
        with server.connect() as conn:
            self.assertEqual(before,conn.execute('SELECT * FROM events ORDER BY id').fetchall())


if __name__=='__main__':
    unittest.main()
