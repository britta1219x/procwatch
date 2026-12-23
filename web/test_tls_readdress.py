"""Isolated readdress tests; no production keys, services or environment writes."""
from http.server import BaseHTTPRequestHandler
import hashlib
import io
import os
from pathlib import Path
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
import tls_setup
import tls_readdress
import web_transport
sys.path.insert(0, str(Path(__file__).parent / 'agent'))
import readdress_https


class ServerAddressTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory()
        cls.value, _ = tls_setup.prepare(Path(cls.fixture.name), '192.0.2.10')

    @classmethod
    def tearDownClass(cls): cls.fixture.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)
        self.bundle = self.root / 'private/tls-bundle-fixture'
        shutil.copytree(self.value['bundle'], self.bundle)
        self.bundle.parent.chmod(0o700)
        self.path = self.root / 'private/tls-settings.json'
        self.value = {**type(self).value, 'bundle': str(self.bundle), 'mode': 'strict'}
        tls_setup.atomic_settings(self.path, self.value)

    def tearDown(self): self.temp.cleanup()

    def test_same_ca_strict_mode_backup_and_real_hostname_verification(self):
        original = self.path.read_bytes(); ca = (self.bundle / 'ca.pem').read_bytes()
        value, manifest, backup = tls_readdress.readdress(self.root, '192.0.2.20')
        self.assertEqual(value['mode'], 'strict')
        self.assertEqual((Path(value['bundle']) / 'ca.pem').read_bytes(), ca)
        self.assertEqual(manifest['ca_file_sha256'], hashlib.sha256(ca).hexdigest())
        self.assertEqual((backup / 'tls-settings.json').read_bytes(), original)
        self.assertEqual((backup / 'tls-settings.json').stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.bundle.exists())
        self.assertNotEqual((Path(value['bundle']) / 'server.pem').read_bytes(), (self.bundle / 'server.pem').read_bytes())
        self.assertEqual(web_transport.settings(self.path), value)
        context = ssl.create_default_context(cafile=str(self.bundle / 'ca.pem'))
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self): self.send_response(200); self.end_headers()
            def log_message(self, *args): pass
        class QuietWeb(web_transport.WebServer):
            def handle_error(self, *args): pass
        web = QuietWeb(('127.0.0.1', 0), Handler, 'strict', 8443, web_transport.server_context(value))
        threading.Thread(target=web.serve_forever, daemon=True).start()
        try:
            for name in ('127.0.0.1', '192.0.2.20', '192.0.2.10'):
                with socket.create_connection(web.server_address, timeout=3) as raw:
                    with context.wrap_socket(raw, server_hostname=name) as client:
                        client.sendall(b'GET / HTTP/1.0\r\n\r\n')
                        self.assertIn(b'200', client.recv(128))
            with socket.create_connection(web.server_address, timeout=3) as raw:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    context.wrap_socket(raw, server_hostname='192.0.2.21')
        finally: web.shutdown(); web.server_close()
        _, _, repeat_backup = tls_readdress.readdress(self.root, '192.0.2.20')
        self.assertIsNone(repeat_backup)

    def test_failure_does_not_change_current_settings(self):
        original = self.path.read_bytes()
        with patch.object(tls_setup, 'openssl', side_effect=ValueError('isolated failure')):
            with self.assertRaises(ValueError): tls_readdress.readdress(self.root, '192.0.2.20')
        self.assertEqual(self.path.read_bytes(), original)
        for ip in ('127.0.0.1', '8.8.8.8', '0.0.0.0', '224.0.0.1', 'invalid'):
            with self.assertRaises(ValueError): tls_readdress.readdress(self.root, ip)
        tls_setup.atomic_settings(self.path, {**self.value, 'mode': 'migration'})
        with self.assertRaises(ValueError): tls_readdress.readdress(self.root, '192.0.2.20')


class ClientAddressTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)
        self.env = self.root / 'procwatch.env'; self.ca = self.root / 'procwatch-ca.pem'
        self.ca.write_bytes(b'isolated-public-ca')
        self.digest = hashlib.sha256(self.ca.read_bytes()).hexdigest()
        self.token = 'isolated-secret-not-for-output'
        self.original = ('OTHER_SETTING=keep\nPROCWATCH_SERVER="https://192.0.2.10:8443"\n'
                         'PROCWATCH_REQUIRE_TLS=1\nPROCWATCH_CA_FILE="' + str(self.ca) + '"\n'
                         'PROCWATCH_INGEST_TOKEN="' + self.token + '"\n').encode()
        self.env.write_bytes(self.original); self.env.chmod(0o600)
        self.url = 'https://192.0.2.20:8443'
        self.p = patch.object(readdress_https, 'ENV_FILE', self.env); self.p.start()

    def tearDown(self): self.p.stop(); self.temp.cleanup()

    def test_preflight_success_changes_only_server(self):
        def request(url, path, token):
            self.assertEqual((url, path, token), (self.url, '/api/ingest/health', self.token))
            self.assertEqual(os.environ['PROCWATCH_CA_FILE'], str(self.ca))
            self.assertEqual(os.environ['PROCWATCH_REQUIRE_TLS'], '1')
            return {'ok': True, 'transport': 'https'}
        out = io.StringIO()
        with patch.object(readdress_https, 'ctl') as ctl, redirect_stdout(out):
            readdress_https.migrate(self.url, self.digest, request)
        text = self.env.read_text()
        for key in ('OTHER_SETTING', 'PROCWATCH_CA_FILE', 'PROCWATCH_INGEST_TOKEN', 'PROCWATCH_REQUIRE_TLS'):
            self.assertEqual(readdress_https.config_value(text, key), readdress_https.config_value(self.original.decode(), key))
        self.assertEqual(readdress_https.config_value(text, 'PROCWATCH_SERVER'), self.url)
        self.assertNotIn(self.token, out.getvalue())
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)
        self.assertEqual(ctl.call_args_list[0].args, ('restart', 'procwatch-agent', 'procwatch-ebpf'))
        backups = list(self.root.glob('address-backup-*/procwatch.env'))
        self.assertEqual(len(backups), 1); self.assertEqual(backups[0].read_bytes(), self.original)

    def test_ca_and_preflight_failure_never_write_or_restart(self):
        with patch.object(readdress_https, 'ctl') as ctl:
            with self.assertRaises(ValueError): readdress_https.migrate(self.url, '0' * 64, lambda *a: {})
            with self.assertRaises(ValueError): readdress_https.migrate(self.url, self.digest, lambda *a: {})
            ctl.assert_not_called()
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertEqual(list(self.root.glob('address-backup-*')), [])

    def test_restart_failure_restores_original(self):
        with patch.object(readdress_https, 'ctl', side_effect=[RuntimeError('isolated'), None]):
            with self.assertRaises(ValueError):
                readdress_https.migrate(self.url, self.digest, lambda *a: {'ok': True, 'transport': 'https'})
        self.assertEqual(self.env.read_bytes(), self.original)

    def test_refuses_downgrade_or_unsafe_files(self):
        for url in ('http://192.0.2.20:8443', 'https://x:y@192.0.2.20:8443', self.url + '/path'):
            with self.assertRaises(ValueError): readdress_https.migrate(url, self.digest, lambda *a: {})
        self.env.chmod(0o644)
        with self.assertRaises(ValueError): readdress_https.migrate(self.url, self.digest, lambda *a: {})


if __name__ == '__main__': unittest.main()
