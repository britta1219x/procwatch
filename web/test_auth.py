"""Real HTTP authentication/authorization plus account/session lifecycle; isolated data only."""
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch
import console_auth as auth
import server
import ingest_tokens

PASSWORD = 'isolated-auth-password-2026'


class AccountTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'private' / 'accounts.json'

    def tearDown(self):
        self.temp.cleanup()

    def test_accounts_permissions_passwords_and_last_admin(self):
        auth.save_user(self.path, 'admin', 'admin', PASSWORD)
        auth.save_user(self.path, 'reader', 'viewer', PASSWORD)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)
        self.assertNotIn(PASSWORD, self.path.read_text())
        with self.assertRaises(auth.AuthError):auth.save_user(self.path, 'admin', 'viewer', PASSWORD, replace=True)
        with self.assertRaises(auth.AuthError):auth.save_user(self.path, 'admin', 'admin', disable=True)
        with self.assertRaises(auth.AuthError):auth.save_user(self.path, 'admin', 'admin', PASSWORD)
        with self.assertRaises(auth.AuthError):auth.save_user(self.path, '../bad', 'admin', PASSWORD)
        with self.assertRaises(auth.AuthError):auth.save_user(self.path, 'bad', 'viewer', 'short')
        auth.save_user(self.path, 'reader', 'viewer', disable=True)
        manager = auth.Auth(self.path)
        self.assertEqual(manager.login('reader', PASSWORD)[0], 'invalid_credentials')
        os.chmod(self.path, 0o644)
        with self.assertRaises(auth.AuthError):manager.configured()

    def test_expiry_logout_rotation_and_account_revocation(self):
        auth.save_user(self.path, 'admin', 'admin', PASSWORD)
        clock = [0]
        manager = auth.Auth(self.path, clock=lambda:clock[0])
        def login(previous=''):
            code, token, user = manager.login('admin', PASSWORD, previous)
            self.assertEqual(code, 'ok');return token, user
        token, user = login();cookie = auth.COOKIE + '=' + token
        second, _ = login(cookie)
        self.assertIsNone(manager.current(cookie))
        cookie = auth.COOKIE + '=' + second
        clock[0] = auth.IDLE_SECONDS
        self.assertIsNone(manager.current(cookie))
        token, _ = login();cookie = auth.COOKIE + '=' + token
        start = clock[0]
        for tick in range(start+600, start+auth.ABSOLUTE_SECONDS, 600):
            clock[0] = tick;self.assertIsNotNone(manager.current(cookie))
        clock[0] = start+auth.ABSOLUTE_SECONDS;self.assertIsNone(manager.current(cookie))
        token, _ = login();cookie = auth.COOKIE + '=' + token
        manager.logout(cookie);self.assertIsNone(manager.current(cookie))
        token, _ = login();cookie = auth.COOKIE + '=' + token
        auth.save_user(self.path, 'admin', 'admin', PASSWORD + '-new', replace=True)
        self.assertIsNone(manager.current(cookie))
        self.assertIsNone(auth.Auth(self.path).current(cookie))  # Server restart.

    def test_rate_limit_unknown_account_and_fail_closed(self):
        manager = auth.Auth(self.path, clock=lambda:0)
        self.assertEqual(manager.login('admin', PASSWORD)[0], 'not_configured')
        auth.save_user(self.path, 'admin', 'admin', PASSWORD)
        for unused in range(5):self.assertEqual(manager.login('unknown', PASSWORD)[0], 'invalid_credentials')
        self.assertEqual(manager.login('admin', PASSWORD)[0], 'rate_limited')
        os.chmod(self.path, 0o600);self.path.write_text('{bad')
        with self.assertRaises(auth.AuthError):manager.current('')
        link = self.path.parent/'link';link.symlink_to(self.path)
        with self.assertRaises(auth.AuthError):auth.read_accounts(link)


class HTTPAuthTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.path = root/'private/accounts.json'
        auth.save_user(self.path, 'admin', 'admin', PASSWORD)
        auth.save_user(self.path, 'reader', 'viewer', PASSWORD)
        self.manager = auth.Auth(self.path)
        token_path=root/'private/ingest-tokens.json'
        ingest_tokens.save(token_path,ingest_tokens.initial('auth-test-ingest'))
        self.patches = [patch.object(server, 'DB', root/'test.sqlite'),
                        patch.object(server, 'AUTH', self.manager), patch.object(server, 'INGEST_TOKEN', 'auth-test-ingest'),
                        patch.object(server,'TOKEN_STORE',token_path)]
        for p in self.patches:p.start()
        server.init_db()
        self.web = ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
        threading.Thread(target=self.web.serve_forever, daemon=True).start()
        self.origin = 'http://127.0.0.1:' + str(self.web.server_port)

    def tearDown(self):
        self.web.shutdown();self.web.server_close()
        for p in reversed(self.patches):p.stop()
        self.temp.cleanup()

    def request(self, path, payload=None, cookie='', headers=None, method=None):
        connection = http.client.HTTPConnection('127.0.0.1',self.web.server_port, timeout=5)
        body = json.dumps(payload) if payload is not None else None
        connection.request(method or ('POST' if body is not None else 'GET'), path, body,
                           {'Content-Type':'application/json','Origin':self.origin,'Cookie':cookie,**(headers or {})})
        response = connection.getresponse();raw = response.read();info = dict(response.getheaders())
        try:result = json.loads(raw)
        except ValueError:result = raw.decode(errors='replace')
        status = response.status;connection.close()
        return status, result, info

    def login(self, name='admin', cookie=''):
        code, value, headers = self.request('/api/auth/login', {'username':name,'password':PASSWORD}, cookie,
                                            {'X-ProcWatch-Login':'1'})
        self.assertEqual(code,200);self.assertEqual(value['username'],name)
        self.assertIn('HttpOnly',headers['Set-Cookie']);self.assertIn('SameSite=Strict',headers['Set-Cookie'])
        return headers['Set-Cookie'].split(';')[0]

    def test_anonymous_every_read_head_static_and_host_origin(self):
        for path in ('/api/summary','/api/events','/api/alerts','/api/hosts','/api/rules','/api/metrics/latest',
                     '/api/audit/events','/api/audit/export.csv','/api/collector/status','/api/application/latest',
                     '/api/rule-actions/status','/api/alert-actions/status','/api/ai/status',
                     '/api/security-alert-groups/1','/api/resource-alerts/1','/api/resource-alerts/1/ai-evidence'):
            self.assertEqual(self.request(path)[0],401,path)
            self.assertEqual(self.request(path,headers={'Authorization':'Bearer auth-test-ingest'})[0],401)
        for path in ('/','/overview.html','/alerts.html','/audit.html','/rules.html','/resources.js'):
            code, body, head = self.request(path);self.assertEqual(code,303);self.assertEqual(head['Location'],'/login.html')
        self.assertEqual(self.request('/overview.html',method='HEAD')[0],303)
        for path in ('/login.html','/login.js','/auth.css','/style.css'):
            self.assertEqual(self.request(path)[0],200)
        self.assertEqual(self.request('/api/auth/session',headers={'Host':'attacker.invalid'})[0],403)
        self.assertEqual(self.request('/api/auth/login',{'username':'admin','password':PASSWORD},headers={'X-ProcWatch-Login':'1','Origin':'https://evil.invalid'})[0],403)
        self.assertEqual(self.request('/api/auth/login',{'username':'admin','password':PASSWORD})[0],400)
        with patch.object(server.Handler,'local_page_request',return_value=False):
            self.assertEqual(self.request('/api/summary')[0],403)
            self.assertEqual(self.request('/login.html')[0],403)

    def test_admin_and_viewer_enforcement_and_server_selected_actor(self):
        reader = self.login('reader');admin = self.login()
        self.assertEqual(self.request('/api/summary',cookie=reader)[0],200)
        self.assertEqual(self.request('/overview.html',cookie=admin)[0],200)
        self.assertIsNone(self.request('/api/alert-actions/status',cookie=reader)[1]['csrf_token'])
        self.assertFalse(self.request('/api/rule-actions/status',cookie=reader)[1]['allowed'])
        self.assertEqual(self.request('/api/audit/export.csv',cookie=reader)[0],403)
        for path in ('/api/security-alert-groups/1/action','/api/rules/1/preview','/api/rules/1/change','/api/resource-alerts/1/ai-diagnose'):
            self.assertEqual(self.request(path,{},reader)[0],403)
            self.assertEqual(self.request(path,{})[0],401)
        alerts = self.request('/api/alerts',cookie=admin)[1]
        group = next(a for a in alerts if a['alert_source']=='security')
        group_id = int(group['alert_id'].rsplit('-',1)[-1])
        token = self.request('/api/alert-actions/status',cookie=admin)[1]['csrf_token']
        payload = {'status':'handled','note':'isolated test only','expected_version':group['version'],'actor':'forged'}
        path = '/api/security-alert-groups/'+str(group_id)+'/action'
        self.assertEqual(self.request(path,payload,admin)[0],403)
        headers = {'X-ProcWatch-Action-CSRF':token}
        self.assertEqual(self.request(path,payload,admin,{**headers,'Origin':'https://evil.invalid'})[0],403)
        self.assertEqual(self.request(path,payload,admin,headers)[0],200)
        with server.connect() as conn:
            self.assertEqual(conn.execute("SELECT actor FROM alert_action_history WHERE kind='manual' ORDER BY id DESC LIMIT 1").fetchone()[0],'控制台账号：admin')
        rule = next(r for r in self.request('/api/rules',cookie=admin)[1] if r['rule_key']=='sensitive_file')
        rule_token = self.request('/api/rule-actions/status',cookie=admin)[1]['csrf_token']
        prefix = '/api/rules/'+str(rule['id'])
        candidate = {'enabled':False,'config':rule['config']}
        header = {'X-ProcWatch-Rule-CSRF':rule_token}
        preview = self.request(prefix+'/preview',candidate,admin,header)[1]
        payload = {'candidate':candidate,'expected_version':rule['version'],'preview_token':preview['preview_token'],'confirmed':True,'note':'isolated test only'}
        self.assertEqual(self.request(prefix+'/change',payload,admin,header)[0],200)
        with server.connect() as conn:self.assertEqual(conn.execute('SELECT actor FROM rule_change_history ORDER BY id DESC LIMIT 1').fetchone()[0],'控制台账号：admin')

    def test_ingest_separate_logout_sessions_and_csrf(self):
        host = {'host_id':'auth-test','hostname':'auth-test'}
        event = {'event_type':'execve','pid':4,'uid':0,'target':'/bin/id','event_uid':'auth-test'}
        payload = {'host':host,'events':[event]}
        admin = self.login()
        self.assertEqual(self.request('/api/ingest/events',payload,admin)[0],401)
        self.assertEqual(self.request('/api/ingest/events',payload,headers={'Authorization':'Bearer auth-test-ingest'})[0],201)
        with patch.object(server.Handler,'local_page_request',return_value=False):
            self.assertEqual(self.request('/api/ingest/events',payload,headers={'Authorization':'Bearer auth-test-ingest'})[0],201)
        session = self.request('/api/auth/session',cookie=admin)[1]
        self.assertEqual(self.request('/api/auth/logout',cookie=admin,method='POST')[0],403)
        code, _, headers = self.request('/api/auth/logout',cookie=admin,method='POST',headers={'X-ProcWatch-Logout-CSRF':session['logout_csrf']})
        self.assertEqual(code,200);self.assertIn('Max-Age=0',headers['Set-Cookie'])
        self.assertEqual(self.request('/api/summary',cookie=admin)[0],401)
        self.assertEqual(self.request('/api/summary?procwatch_session=fake')[0],401)
        new = self.login()
        self.assertEqual(self.request('/api/security-alert-groups/1/action',{},new,{'X-ProcWatch-Action-CSRF':session['logout_csrf']})[0],403)
        auth.save_user(self.path,'admin','admin',PASSWORD+'reset',replace=True)
        self.assertEqual(self.request('/api/summary',cookie=new)[0],401)

    def test_no_config_corrupt_config_and_security_headers(self):
        self.path.unlink()
        self.assertFalse(self.request('/api/auth/session')[1]['configured'])
        self.assertEqual(self.request('/api/summary')[0],401)
        self.assertEqual(self.request('/api/auth/login',{'username':'admin','password':PASSWORD},headers={'X-ProcWatch-Login':'1'})[0],503)
        self.path.write_text('{broken');self.path.chmod(0o600)
        self.assertEqual(self.request('/api/summary')[0],503)
        code, _, headers = self.request('/login.html')
        self.assertEqual(code,200);self.assertEqual(headers['X-Frame-Options'],'DENY')
        self.assertEqual(headers['Referrer-Policy'],'no-referrer')
        self.assertIn("frame-ancestors 'none'",headers['Content-Security-Policy'])


if __name__ == '__main__':unittest.main()
