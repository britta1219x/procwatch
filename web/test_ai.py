"""仅隔离 DB/模拟模型接口；测试结果不代表真实模型已接通。"""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from io import BytesIO
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from unittest.mock import patch, Mock

import ai_diagnosis as ai
import server
from auth_test_support import FeatureHandler


def sample():
    return {"host_id":"private-host", "metric_key":"cpu_percent", "status":"resolved", "peak_value":100,
            "threshold":85, "created_at":"2026-09-28T16:17:12+08:00", "resolved_at":"2026-09-28T16:18:42+08:00",
            "evidence":{"collected_at":"2026-09-28T16:17:12+08:00", "cpu_count":4, "top_processes":[
                {"name":"python3", "pid":34291, "ppid":1, "cpu_percent":386.2, "executable":"/usr/bin/python3",
                 "uid":1000, "command_line":"--api-key TOP_SECRET http://private.example/?password=SECRET", "parent_command":"SECRET"}]},
            "correlation":{"events":[{"event_type":"execve", "pid":34291, "ppid":1,
                "process_name":"python3", "target":"/home/private_user/TOP_SECRET", "username":"private_user"}],
                "application":{"service_name":"private-service", "service_pid":34291, "request_count":27, "p95_ms":1506.26,
                               "error_rate":18.52, "login_success_rate":81.48, "fault_active":True}}}


def output():
    return {"summary":"仅凭峰值快照不能确定内部根因。", "hypotheses":[{"cause":"计算负载升高的可能性。", "confidence":"medium",
            "evidence_ids":["A1","P1"], "verification":"核对对应时段的性能剖析。"}],
            "checks":["查看服务日志与指标时间线。"], "repair_proposals":["经人工验证后调整负载，保留回滚方案。"], "limitations":["没有日志和堆栈。"]}


class AdapterTest(unittest.TestCase):
    def test_config_and_privacy(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"config.json"
            self.assertFalse(ai.public_status(ai.read_config(path))["configured"])
            path.write_text(json.dumps({"enabled":True,"base_url":"https://api.example/v1", "model":"test-model", "api_key":"TOP_SECRET"}))
            config = ai.read_config(path)
            self.assertTrue(ai.public_status(config)["configured"])
            self.assertNotIn("TOP_SECRET", json.dumps(ai.public_status(config)))
            path.write_text(json.dumps(dict(config, base_url="http://api.example/v1")))
            with self.assertRaises(ai.AIError):
                ai.read_config(path)
        bundle = ai.evidence_bundle(sample())
        text = json.dumps(bundle)
        for private in ("TOP_SECRET", "private_user", "private-host", "private-service", "command_line", "username"):
            self.assertNotIn(private, text)
        self.assertEqual(bundle["facts"][0]["status"], "resolved")
        self.assertEqual(bundle["facts"][1]["cpu_single_core_percent"], 386.2)
        self.assertNotEqual(ai.fingerprint(bundle), ai.fingerprint(ai.evidence_bundle(dict(sample(), status="active"))))

    def test_provider_contract(self):
        config = {"enabled":True,"base_url":"https://api.example/v1","model":"test-model","api_key":"TOP_SECRET"}
        bundle = ai.evidence_bundle(sample())
        opener = Mock()
        def response(value):
            return BytesIO(json.dumps({"choices":[{"finish_reason":"stop","message":{"content":json.dumps(value)}}]}).encode())
        opener.open.return_value = response(output())
        with patch.object(ai, "build_opener", return_value=opener):
            result = ai.diagnose(config, bundle)
        self.assertEqual(result["source"], "ai")
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.example/v1/chat/completions")
        self.assertEqual(json.loads(req.data)["response_format"], {"type":"json_object"})
        wrong = output()
        wrong["hypotheses"][0]["evidence_ids"] = ["FAKE_LOG_1"]
        opener.open.return_value = response(wrong)
        with patch.object(ai, "build_opener", return_value=opener), self.assertRaises(ai.AIError) as caught:
            ai.diagnose(config, bundle)
        self.assertEqual(caught.exception.code, "invalid_response")
        opener.open.side_effect = URLError("SECRET_PRIVATE_PROVIDER_DETAIL")
        with patch.object(ai, "build_opener", return_value=opener), self.assertRaises(ai.AIError) as caught:
            ai.diagnose(config, bundle)
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertIsNone(ai.NoRedirect().redirect_request(None,None,302,"",{},"https://other.example"))


class RoutesTest(unittest.TestCase):
    def test_manual_call_and_cache(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(server,"DB",Path(folder)/"db.sqlite"), patch.object(server,"AI_CONFIG",Path(folder)/"config.json"), patch.object(server,"AI_LAST_CALL",0):
            server.init_db()
            alert = sample()
            with server.connect() as conn:
                conn.execute("""INSERT INTO resource_alerts(id,host_id,metric_key,rule_name,severity,title,detail,value,threshold,status,created_at,last_seen_at,peak_value,evidence_json)
                    VALUES(1,'private-host','cpu_percent','CPU 高负载','high','title','detail',10,85,'resolved',?,?,100,?)""",
                    (alert["created_at"], alert["resolved_at"], json.dumps(alert["evidence"])))
            http = ThreadingHTTPServer(('127.0.0.1',0),FeatureHandler)
            threading.Thread(target=http.serve_forever,daemon=True).start()
            base = f"http://127.0.0.1:{http.server_port}"
            def request(path, data=None, headers=None):
                req = Request(base+path,data=json.dumps(data).encode() if data is not None else None,
                              headers={"Content-Type":"application/json", **(headers or {})})
                try:
                    with urlopen(req, timeout=3) as res:
                        return res.status,json.load(res)
                except HTTPError as exc:
                    return exc.code,json.load(exc)
            try:
                preview = request('/api/resource-alerts/1/ai-evidence')[1]
                self.assertFalse(preview['ai']['configured'])
                self.assertIsNone(preview['saved'])
                payload = {"consent":True,"evidence_hash":preview['evidence_hash']}
                headers = {"X-ProcWatch-AI-CSRF":preview['ai']['csrf_token'], "Origin":base}
                path = '/api/resource-alerts/1/ai-diagnose'
                self.assertEqual(request(path,payload)[0],403)
                self.assertEqual(request(path,payload,dict(headers,Origin='https://attacker.example'))[0],403)
                self.assertEqual(request('/api/ai/status',headers={'Host':'attacker.example'})[1].get('csrf_token'),None)
                with patch.object(ai,'diagnose') as call:
                    self.assertEqual(request(path,payload,headers)[0],503)
                    call.assert_not_called()
                self.assertEqual(request(path,dict(payload,evidence_hash='old'),headers)[0],409)
                self.assertEqual(request(path,dict(payload,consent=False),headers)[0],400)
                # 打开隔离测试配置，仍以 mock 模型替代网络调用。
                server.AI_CONFIG.write_text(json.dumps({"enabled":True,"base_url":"https://api.example/v1", "model":"test-model","api_key":"TOP_SECRET"}))
                with patch.object(ai,'diagnose',return_value={"source":"ai","model":"test-model","result":output()}) as call:
                    self.assertEqual(request(path,payload,headers)[0],200)
                    self.assertTrue(request(path,payload,headers)[1]['cached'])
                    self.assertEqual(call.call_count,1)
                self.assertEqual(request('/api/resource-alerts/1/ai-evidence')[1]['saved']['source'],'ai')
                with server.connect() as conn:
                    conn.execute("UPDATE resource_alerts SET status='active' WHERE id=1")
                changed = request('/api/resource-alerts/1/ai-evidence')[1]
                self.assertIsNone(changed['saved'])
                self.assertNotEqual(preview['evidence_hash'],changed['evidence_hash'])
                self.assertEqual(request(path,dict(payload,evidence_hash=changed['evidence_hash']),headers)[0],429)
                self.assertEqual(request('/api/resource-alerts/999/ai-evidence')[0],404)
                self.assertEqual(request('/api/resource-alerts/1')[0],200)
            finally:
                http.shutdown()
                http.server_close()


if __name__ == '__main__':
    unittest.main()
