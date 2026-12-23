"""Real verified TLS sockets and staged migration, using only isolated DB/certificates."""
from datetime import datetime, timedelta
from contextlib import redirect_stdout
import io
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
import console_auth
import server
import ingest_tokens
import tls_setup
import web_transport
sys.path.insert(0,str(Path(__file__).parent/'agent'))
import secure_transport
import install_https
import tls_client_bundle
import ebpf_bridge
from event_outbox import Outbox

PASSWORD='isolated-tls-password-2026'


class TLSTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        cls.value,_=tls_setup.prepare(cls.root,'192.0.2.10')
        cls.ca=str(Path(cls.value['bundle'])/'ca.pem')
        cls.context=ssl.create_default_context(cafile=cls.ca)

    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()

    def setUp(self):
        self.case=tempfile.TemporaryDirectory();self.case_root=Path(self.case.name)
        account=self.case_root/'private/accounts.json'
        console_auth.save_user(account,'admin','admin',PASSWORD)
        token_path=self.case_root/'private/ingest-tokens.json'
        ingest_tokens.save(token_path,ingest_tokens.initial('tls-test-token'))
        self.patches=[patch.object(server,'DB',self.case_root/'data/procwatch.db'),
                      patch.object(server,'AUTH',console_auth.Auth(account)),patch.object(server,'INGEST_TOKEN','tls-test-token'),
                      patch.object(server,'TOKEN_STORE',token_path)]
        for p in self.patches:p.start()
        server.init_db()
        self.web=web_transport.WebServer(('127.0.0.1',0),server.Handler,'migration',8443,web_transport.server_context(self.value))
        self.http=web_transport.WebServer(('127.0.0.1',0),server.Handler,'migration',self.web.server_port)
        for web in (self.web,self.http): threading.Thread(target=web.serve_forever,daemon=True).start()
        self.url='https://127.0.0.1:'+str(self.web.server_port)
        self.host={'host_id':'tls-host','hostname':'tls-host'}

    def tearDown(self):
        for web in (self.web,self.http):web.shutdown();web.server_close()
        for p in reversed(self.patches):p.stop()
        self.case.cleanup()

    def request(self,path,payload=None,tls=True,headers=None):
        web=self.web if tls else self.http
        connection=(http.client.HTTPSConnection('127.0.0.1',web.server_port,context=self.context,timeout=5)
                    if tls else http.client.HTTPConnection('127.0.0.1',web.server_port,timeout=5))
        body=json.dumps(payload) if payload is not None else None
        origin=('https://' if tls else 'http://')+'127.0.0.1:'+str(web.server_port)
        connection.request('POST' if body is not None else 'GET',path,body,
                           {'Content-Type':'application/json','Origin':origin,**(headers or {})})
        response=connection.getresponse();raw=response.read();result=(response.status,raw,dict(response.getheaders()))
        connection.close();return result

    def test_verified_certificate_hostname_and_no_fallback(self):
        with patch.dict(os.environ,{'PROCWATCH_CA_FILE':self.ca,'PROCWATCH_REQUIRE_TLS':'1'}):
            self.assertEqual(secure_transport.request_json(self.url,'/api/ingest/health','tls-test-token'),{'ok':True,'transport':'https'})
            ctx=secure_transport.context();self.assertTrue(ctx.check_hostname);self.assertEqual(ctx.verify_mode,ssl.CERT_REQUIRED)
            self.assertGreaterEqual(ctx.minimum_version,ssl.TLSVersion.TLSv1_2)
            with self.assertRaises(ValueError):secure_transport.request_json('http://127.0.0.1:'+str(self.http.server_port),'/api/ingest/health','tls-test-token')
        with patch.dict(os.environ,{'PROCWATCH_CA_FILE':''}):
            with self.assertRaises(URLError):secure_transport.request_json(self.url,'/api/ingest/health','tls-test-token')
        with socket.create_connection(('127.0.0.1',self.web.server_port),timeout=5) as raw:
            with self.assertRaises(ssl.SSLCertVerificationError):self.context.wrap_socket(raw,server_hostname='127.0.0.2')
        self.assertEqual(self.request('/api/ingest/health')[0],401)
        self.assertEqual(self.request('/api/ingest/health',headers={'Authorization':'Bearer wrong'})[0],401)

    def test_secure_cookie_exact_origin_and_http_gate(self):
        body={'username':'admin','password':PASSWORD};header={'X-ProcWatch-Login':'1'}
        self.assertEqual(self.request('/api/auth/login',body,headers={**header,'Origin':self.url.replace('https:','http:')})[0],403)
        code,_,headers=self.request('/api/auth/login',body,headers=header)
        self.assertEqual(code,200);self.assertIn('; Secure',headers['Set-Cookie'])
        cookie=headers['Set-Cookie'].split(';')[0]
        self.assertEqual(self.request('/api/summary',headers={'Cookie':cookie})[0],200)
        self.assertEqual(self.request('/api/summary')[0],401)
        code,_,head=self.request('/',tls=False);self.assertEqual(code,303)
        self.assertEqual(head['Location'],self.url+'/')
        for path,payload in [('/api/summary',None),('/api/auth/login',body),('/api/ingest/health',None)]:
            self.assertEqual(self.request(path,payload,tls=False)[0],426)
        with patch.object(server.Handler,'local_page_request',return_value=False):
            self.assertEqual(self.request('/login.html')[0],403)
            self.assertEqual(self.request('/api/ingest/health',headers={'Authorization':'Bearer tls-test-token'})[0],200)

    def test_server_records_actual_socket_transport_and_strict_closure(self):
        header={'Authorization':'Bearer tls-test-token'}
        payload={'host':self.host,'metrics':{'cpu_percent':1,'memory_percent':1,'disk_percent':1},'transport':'https'}
        self.assertEqual(self.request('/api/ingest/metrics',payload,tls=False,headers=header)[0],201)
        with server.connect() as conn:self.assertEqual(conn.execute('SELECT last_metrics_transport FROM hosts WHERE host_id=?',('tls-host',)).fetchone()[0],'http')
        self.assertEqual(self.request('/api/ingest/metrics',payload,headers=header)[0],201)
        self.http.transport_mode='strict'
        self.assertEqual(self.request('/api/ingest/metrics',payload,tls=False,headers=header)[0],426)
        box=Outbox(self.case_root/'status.sqlite')
        try: status={**box.snapshot(),'collected_at':server.now_text(),'probes':{'procwatch_execve':'running','procwatch_openat':'running'},
                     'runtime_id':'isolated','bridge_version':'test'}
        finally:box.close()
        self.assertEqual(self.request('/api/ingest/collector',{'host':self.host,'collector':status},headers=header)[0],201)
        self.assertEqual(self.request('/api/ingest/events',{'host':self.host,'events':[{'event_type':'execve','target':'/bin/id'}]},headers=header)[0],201)
        tls_setup.confirm_https_agents(self.case_root,['tls-host'])
        with server.connect() as conn:conn.execute("UPDATE collector_status SET transport='http'")
        with self.assertRaises(ValueError):tls_setup.confirm_https_agents(self.case_root,['tls-host'])
        with server.connect() as conn:conn.execute("UPDATE collector_status SET transport='https',received_at=?",((datetime.now().astimezone()-timedelta(minutes=3)).isoformat(),))
        with self.assertRaises(ValueError):tls_setup.confirm_https_agents(self.case_root,['tls-host'])
        with self.assertRaises(ValueError):tls_setup.confirm_https_agents(self.case_root,[])

    def test_tls_failure_keeps_outbox_and_redirect_never_forwarded(self):
        box=Outbox(self.case_root/'outbox.sqlite')
        try:
            box.enqueue(self.host,ebpf_bridge.enrich_event({'event_type':'execve','pid':1,'ppid':0,'uid':1000,'process_name':'test','target':'/bin/id'},'tls-host',{}))
            with patch.dict(os.environ,{'PROCWATCH_CA_FILE':''}):
                with self.assertRaises(URLError):ebpf_bridge.send_batch(box,self.url,'tls-test-token')
            self.assertEqual(box.snapshot()['pending'],1)
            with patch.dict(os.environ,{'PROCWATCH_CA_FILE':self.ca,'PROCWATCH_REQUIRE_TLS':'1'}):
                self.assertEqual(ebpf_bridge.send_batch(box,self.url,'tls-test-token'),1)
            self.assertEqual(box.snapshot()['pending'],0)
        finally:box.close()
        received=[]
        class Redirect(BaseHTTPRequestHandler):
            def do_GET(handler):
                if handler.path=='/sink':received.append(handler.headers.get('Authorization'))
                handler.send_response(302);handler.send_header('Location','/sink');handler.end_headers()
            def log_message(*args):pass
        redirect=ThreadingHTTPServer(('127.0.0.1',0),Redirect)
        threading.Thread(target=redirect.serve_forever,daemon=True).start()
        try:
            with patch.dict(os.environ,{'PROCWATCH_REQUIRE_TLS':'0'}):
                with self.assertRaises(HTTPError):secure_transport.request_json('http://127.0.0.1:'+str(redirect.server_port),'/api/ingest/health','test-token')
            self.assertEqual(received,[])
        finally:redirect.shutdown();redirect.server_close()

    def test_private_settings_expiry_bundle_allowlist_and_no_auto_activation(self):
        value,manifest=tls_setup.prepare(self.root,'192.0.2.10')
        self.assertEqual(value['mode'],'off');self.assertEqual(value,self.value)
        with patch.object(tls_setup.time,'time',return_value=4102444800):
            with self.assertRaises(ValueError):tls_setup.verify(value)
        with self.assertRaises(ValueError):tls_setup.activate(self.root,'strict')
        with self.assertRaises(ValueError):tls_setup.prepare(self.root,'192.0.2.11')
        output=self.case_root/'publish';output.mkdir()
        path,digest=tls_client_bundle.build(self.root,Path(__file__).parent,output)
        self.assertEqual(len(digest),64)
        with tarfile.open(path) as archive:
            names=archive.getnames()
            self.assertEqual(set(names),{'procwatch-https-client/'+n for n in install_https.FILES+('install_https.py','ca.pem','client-manifest.json')})
            self.assertFalse(any(n.endswith('.key') or 'procwatch.env' in n for n in names))
        key=Path(value['bundle'])/'server.key';key.chmod(0o644)
        try:
            with self.assertRaises(ValueError):web_transport.server_context(value)
        finally:key.chmod(0o600)

    def test_installer_preserves_token_and_rejects_unsafe_inputs(self):
        text='# retained\nPROCWATCH_INGEST_TOKEN="synthetic token"\nPROCWATCH_SERVER="http://old:8000"\nPROCWATCH_HOST_ID=example\n'
        updated=install_https.updated_config(text,self.url,Path('/etc/procwatch/procwatch-ca.pem'))
        self.assertEqual(install_https.config_value(updated,'PROCWATCH_INGEST_TOKEN'),'synthetic token')
        self.assertIn('PROCWATCH_HOST_ID=example',updated);self.assertIn('PROCWATCH_REQUIRE_TLS=1',updated)
        with self.assertRaises(ValueError):install_https.config_value(text+'PROCWATCH_SERVER=duplicate\n','PROCWATCH_SERVER')
        for url in ('https://user:pass@localhost','https://localhost/path','http://localhost?q=1'):
            with self.assertRaises(ValueError):secure_transport.base_url(url)
        with self.assertRaises(ValueError):secure_transport.request_json(self.url,'/api/ingest/../summary','unused')

    def test_cli_distinguishes_strict_from_migration_message(self):
        for mode, expected in [('strict','重启后拒绝所有 HTTP 上报'),('migration','此模式仍保留旧 HTTP 上报')]:
            output=io.StringIO()
            with patch.object(sys,'argv',['tls_setup.py','status']), \
                 patch.object(web_transport,'settings',return_value={**self.value,'mode':mode}), \
                 redirect_stdout(output):
                tls_setup.main()
            self.assertIn(expected,output.getvalue())
            if mode=='strict': self.assertNotIn('仍保留旧 HTTP 上报',output.getvalue())


if __name__=='__main__':unittest.main()
