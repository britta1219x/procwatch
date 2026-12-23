"""Synthetic credentials and temporary files only; no real clipboard/systemctl."""
from contextlib import redirect_stdout
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import ingest_tokens as tokens
import token_rotation as rotation
import test_tls
sys.path.insert(0,str(Path(__file__).parent/'agent'))
import rotate_ingest as rocky

OLD='isolated-old-token'
NEW='R'*43


class TokenStoreTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.path=self.root/'private/ingest-tokens.json';tokens.save(self.path,tokens.initial(OLD))
    def tearDown(self):self.temp.cleanup()

    def staged(self):
        return {**tokens.initial(NEW),'previous':tokens.identity(OLD),'rotation_started_at':900,'overlap_until':1000,'host_ids':['test']}

    def test_constant_identity_bounded_expiry_and_no_plaintext(self):
        value=self.staged();tokens.save(self.path,value)
        self.assertNotIn(NEW,self.path.read_text());self.assertNotIn(OLD,self.path.read_text())
        self.assertEqual(tokens.match(OLD,self.path,999),value['previous']['id'])
        self.assertEqual(tokens.match(NEW,self.path,1000),value['active']['id'])
        self.assertIsNone(tokens.match(OLD,self.path,1000));self.assertIsNone(tokens.match('',self.path,999))
        self.assertIsNone(tokens.match('é',self.path,999))
        value['previous']=None;value['overlap_until']=0;tokens.save(self.path,value)
        self.assertIsNone(tokens.match(OLD,self.path,901))  # Even a backward clock cannot revive revoked credentials.

    def test_private_missing_corrupt_or_invalid_stores_fail_closed(self):
        self.path.chmod(0o644)
        with self.assertRaises(tokens.TokenError):tokens.match(OLD,self.path)
        self.path.chmod(0o600);self.path.write_text('{bad')
        with self.assertRaises(tokens.TokenError):tokens.match(OLD,self.path)
        self.path.unlink()
        with self.assertRaises(tokens.TokenError):tokens.match(OLD,self.path)
        link=self.path;target=self.root/'other';target.write_text('{}');link.symlink_to(target)
        with self.assertRaises(tokens.TokenError):tokens.match(OLD,self.path)

    def test_bootstrap_reads_private_plist_without_secret_output(self):
        plist=self.root/'service.plist';plist.write_bytes(plistlib.dumps({'EnvironmentVariables':{'PROCWATCH_INGEST_TOKEN':OLD}}));plist.chmod(0o600)
        self.path.unlink();value=rotation.bootstrap(self.root,plist)
        self.assertEqual(value['active'],tokens.identity(OLD))
        self.assertNotIn(OLD,json.dumps(rotation.public(value)))
        again=rotation.bootstrap(self.root,plist);self.assertEqual(value,again)
        self.path.unlink();plist.chmod(0o644)
        with self.assertRaises(ValueError):rotation.bootstrap(self.root,plist)

    def test_prepare_private_clipboard_no_output_and_no_overlap_extension(self):
        config={'mode':'strict','server_ip':'192.0.2.10','https_port':8443}
        with patch.object(rotation.web_transport,'settings',return_value=config),patch.object(rotation.tls_setup,'verify'),\
             patch.object(rotation.tls_setup,'confirm_https_agents'):
            value=rotation.prepare(self.root,['test'])
            body=json.loads((self.root/'private'/rotation.TRANSFER).read_text());secret=body['token']
            self.assertEqual(len(secret),43);self.assertEqual(tokens.identity(secret),value['active'])
            self.assertEqual((self.root/'private'/rotation.TRANSFER).stat().st_mode & 0o777,0o600)
            self.assertNotIn(secret,json.dumps(rotation.public(value)))
            output=io.StringIO()
            with patch.object(rotation.subprocess,'run') as run,redirect_stdout(output):
                rotation.copy_token(self.root)
                self.assertEqual(run.call_args.kwargs['input'],secret.encode())
                self.assertNotIn(secret,output.getvalue())
            with self.assertRaises(ValueError):rotation.prepare(self.root,['test'])
            self.assertEqual(tokens.read(self.path)['overlap_until'],value['overlap_until'])

    def seed_proof(self,value,token_id):
        self.root.joinpath('data').mkdir(exist_ok=True)
        stamp=datetime.now().astimezone().isoformat()
        c=sqlite3.connect(self.root/'data/procwatch.db')
        c.execute('CREATE TABLE hosts(host_id,last_metrics_token_id,last_metrics_received_at,last_metrics_transport,last_events_token_id,last_events_received_at,last_events_transport)')
        c.execute('CREATE TABLE collector_status(host_id,token_id,received_at,transport,status_json)')
        c.execute('INSERT INTO hosts VALUES(?,?,?,?,?,?,?)',('test',token_id,stamp,'https',token_id,stamp,'https'))
        c.execute('INSERT INTO collector_status VALUES(?,?,?,?,?)',('test',token_id,stamp,'https',json.dumps({'pending':0,'probes':{'procwatch_execve':'running','procwatch_openat':'running'}})))
        c.commit();c.close()

    def test_proof_only_new_actual_token_ids_revoke_and_cleanup(self):
        value=self.staged();value['rotation_started_at']=int(time.time())-1;value['overlap_until']=int(time.time())+300
        tokens.save(self.path,value);rotation.tls_setup.write_private(self.root/'private'/rotation.TRANSFER,json.dumps({'token':NEW}))
        self.seed_proof(value,tokens.identity(OLD)['id'])
        with self.assertRaises(ValueError):rotation.finalize(self.root)
        self.assertIsNotNone(tokens.match(OLD,self.path))
        c=sqlite3.connect(self.root/'data/procwatch.db')
        c.execute('UPDATE hosts SET last_metrics_token_id=?,last_events_token_id=?',(value['active']['id'],value['active']['id']))
        c.execute('UPDATE collector_status SET token_id=?',(value['active']['id'],));c.commit();c.close()
        plist=self.root/'service.plist';plist.write_bytes(plistlib.dumps({'EnvironmentVariables':{'PROCWATCH_INGEST_TOKEN':OLD,'KEEP':'yes'}}));plist.chmod(0o600)
        rotation.finalize(self.root,plist)
        self.assertIsNone(tokens.match(OLD,self.path));self.assertIsNotNone(tokens.match(NEW,self.path))
        self.assertFalse((self.root/'private'/rotation.TRANSFER).exists())
        self.assertEqual(plistlib.loads(plist.read_bytes())['EnvironmentVariables'],{'KEEP':'yes'})
        rotation.finalize(self.root,plist)  # Retry after interruption / already consumed transfer.

    def test_rocky_preflight_failure_and_service_rollback_never_echo_token(self):
        env=self.root/'procwatch.env';original=('PROCWATCH_INGEST_TOKEN='+OLD+'\nPROCWATCH_SERVER=https://example:8443\nPROCWATCH_CA_FILE=/ca.pem\nPROCWATCH_REQUIRE_TLS=1\n').encode()
        env.write_bytes(original);env.chmod(0o600)
        with patch.object(rocky,'ENV_FILE',env):
            with patch.object(rocky,'ctl') as ctl:
                with self.assertRaises(OSError):rocky.rotate(NEW,lambda *args:(_ for _ in ()).throw(OSError('synthetic')))
                ctl.assert_not_called();self.assertEqual(env.read_bytes(),original)
            count=[0]
            def fail(*args):
                count[0]+=1
                if count[0]==1:raise OSError('synthetic restart failure')
            with patch.object(rocky,'ctl',side_effect=fail):
                with self.assertRaisesRegex(ValueError,'已恢复原配置'):rocky.rotate(NEW,lambda *args:{'ok':True,'transport':'https'})
            self.assertEqual(env.read_bytes(),original)
            output=io.StringIO()
            with patch.object(rocky,'ctl'),redirect_stdout(output):rocky.rotate(NEW,lambda *args:{'ok':True,'transport':'https'})
            self.assertNotIn(NEW,output.getvalue());self.assertIn(NEW,env.read_text())
            self.assertEqual(env.stat().st_mode & 0o777,0o600)


class RotationHTTPTest(test_tls.TLSTest):
    def test_real_server_hot_reload_revocation_and_no_env_fallback(self):
        import server
        path=server.TOKEN_STORE
        initial=tokens.read(path);old='tls-test-token'
        value={**tokens.initial(NEW),'previous':tokens.identity(old),'rotation_started_at':int(time.time()),
               'overlap_until':int(time.time())+300,'host_ids':['tls-host']}
        tokens.save(path,value)
        for token in (old,NEW):
            self.assertEqual(self.request('/api/ingest/health',headers={'Authorization':'Bearer '+token})[0],200)
        payload={'host':self.host,'metrics':{'cpu_percent':1,'memory_percent':1,'disk_percent':1},'token_id':'forged'}
        self.assertEqual(self.request('/api/ingest/metrics',payload,headers={'Authorization':'Bearer '+NEW})[0],201)
        with server.connect() as c:self.assertEqual(c.execute('SELECT last_metrics_token_id FROM hosts WHERE host_id=?',('tls-host',)).fetchone()[0],value['active']['id'])
        value['previous']=None;value['overlap_until']=0;tokens.save(path,value)
        self.assertEqual(self.request('/api/ingest/health',headers={'Authorization':'Bearer '+old})[0],401)
        self.assertEqual(self.request('/api/ingest/health',headers={'Authorization':'Bearer '+NEW})[0],200)
        self.assertEqual(self.request('/api/ingest/health',headers={'Authorization':'Bearer '+NEW,'X-ProcWatch-Token':old})[0],401)
        path.unlink()
        self.assertEqual(self.request('/api/ingest/health',headers={'Authorization':'Bearer '+old})[0],503)


if __name__=='__main__':unittest.main()
