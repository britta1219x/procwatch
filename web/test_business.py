"""隔离数据库及随机端口的登录业务集成验证，不改真实监控数据。"""
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import patch
from http.server import ThreadingHTTPServer

import server
from auth_test_support import FeatureHandler
from agent import demo_login


def request(base, path, payload=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = Request(base + path, data=json.dumps(payload).encode() if payload is not None else None, headers=headers)
    try:
        with urlopen(req, timeout=10) as res:
            return res.status, json.load(res)
    except HTTPError as exc:
        return exc.code, json.load(exc)


class BusinessTest(unittest.TestCase):
    def test_login_and_monitoring(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(server, 'DB', Path(folder) / 'db.sqlite'), patch.object(server, 'INGEST_TOKEN', 'test-only'):
            server.init_db()
            demo_login.LoginHandler.measurements = demo_login.Measurements()
            web = ThreadingHTTPServer(('127.0.0.1', 0), FeatureHandler)
            login = ThreadingHTTPServer(('127.0.0.1', 0), demo_login.LoginHandler)
            for http in (web, login):
                threading.Thread(target=http.serve_forever, daemon=True).start()
            base = f'http://127.0.0.1:{web.server_port}'
            local = f'http://127.0.0.1:{login.server_port}'
            try:
                empty = request(local, '/metrics')[1]
                self.assertIsNone(empty['login_success_rate'])
                self.assertIsNone(empty['p95_ms'])
                good = {'username': 'student', 'password': 'demo123'}
                bad = {'username': 'student', 'password': 'wrong'}
                with patch.object(demo_login, 'fault_active', return_value=False):
                    self.assertEqual(request(local, '/login', good)[0], 200)
                    self.assertEqual(request(local, '/login', bad)[0], 401)
                    snapshot = request(local, '/metrics')[1]
                self.assertEqual(snapshot['login_success_rate'], 50)
                self.assertEqual(snapshot['error_rate'], 0)
                self.assertEqual(snapshot['request_count'], 2)
                with patch.object(demo_login, 'fault_active', return_value=True):
                    # 第五次有效请求模拟服务错误，计算负载仍为真实 PBKDF2。
                    for _ in range(2):
                        self.assertEqual(request(local, '/login', good)[0], 200)
                    self.assertEqual(request(local, '/login', good)[0], 503)
                snapshot = request(local, '/metrics')[1]
                self.assertEqual(snapshot['server_errors'], 1)
                self.assertEqual(snapshot['auth_failures'], 1)
                payload = {'host': {'host_id':'test-rocky','hostname':'test-rocky'}, 'application':snapshot}
                self.assertEqual(request(base, '/api/ingest/application', payload)[0], 401)
                self.assertEqual(request(base, '/api/ingest/application', payload, 'test-only')[0], 201)
                latest = request(base, '/api/application/latest')[1]
                self.assertEqual(latest['metrics']['login_success_rate'], 60)
                all_alerts = request(base, '/api/alerts')[1]
                self.assertTrue(any(a['alert_source']=='application' for a in all_alerts))
                request(base, '/api/summary')
                normal = dict(snapshot, p95_ms=10, error_rate=0, login_success_rate=100,
                              auth_failures=0, server_errors=0, login_successes=5)
                payload['application'] = normal
                self.assertEqual(request(base, '/api/ingest/application', payload,'test-only')[0],201)
                alerts = request(base, '/api/application/latest')[1]['alerts']
                self.assertTrue(all(a['status']=='resolved' for a in alerts))
                payload['application'] = {'service_name':'student-login','up':False}
                request(base, '/api/ingest/application', payload,'test-only')
                self.assertFalse(request(base, '/api/application/latest')[1]['metrics']['up'])
                # 回到健康状态必须恢复不可用告警。
                payload['application'] = normal
                request(base, '/api/ingest/application', payload,'test-only')
                self.assertTrue(all(a['status']=='resolved' for a in request(base, '/api/application/latest')[1]['alerts']))
                with server.connect() as conn:
                    conn.row_factory = sqlite3.Row
                    alert = {'host_id':'test-rocky','metric_key':'cpu_percent','created_at':server.now_text(),
                             'evidence':{'collected_at':server.now_text(), 'top_processes':[
                                 {'pid':normal['service_pid'],'ppid':100,'cpu_percent':99,'command_line':'demo_login.py serve'}]}}
                    correlation = server.correlate_resource_events(conn, alert)
                    self.assertIsNotNone(correlation['application'])
                    alert['status'] = 'resolved'
                    correlation['application']['fault_active'] = True
                    diagnosis = server.build_diagnosis(alert, correlation)
                    self.assertIn('演示计算故障', diagnosis['conclusion'])
                    self.assertFalse(any(s['kind']=='演示恢复操作' for s in diagnosis['steps']))
                    alert['status'] = 'active'
                    diagnosis = server.build_diagnosis(alert, correlation)
                    self.assertTrue(any(s['kind']=='演示恢复操作' for s in diagnosis['steps']))
                invalid = dict(normal, error_rate=float('inf'))
                payload['application'] = invalid
                self.assertEqual(request(base,'/api/ingest/application',payload,'test-only')[0],400)
            finally:
                for http in (web, login):
                    http.shutdown()
                    http.server_close()


if __name__ == '__main__':
    unittest.main()
