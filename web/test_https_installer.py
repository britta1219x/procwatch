"""Installer preflight/rollback on synthetic files; no real systemctl/root changes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parent/'agent'))
import install_https as installer


class InstallerTest(unittest.TestCase):
    def test_preflight_success_and_explicit_rollback_preserve_queue(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);package=root/'package';package.mkdir();agent=root/'agent';agent.mkdir()
            config=root/'config';config.mkdir();env=config/'procwatch.env'
            original=b'PROCWATCH_INGEST_TOKEN="isolated-test-token"\nPROCWATCH_SERVER=http://old:8000\nPROCWATCH_HOST_ID=test\n'
            env.write_bytes(original);env.chmod(0o600)
            blobs={name:b'# synthetic updated code\n' for name in installer.FILES};blobs['ca.pem']=b'synthetic public CA'
            for name,data in blobs.items():(package/name).write_bytes(data)
            (package/'client-manifest.json').write_text(json.dumps({'format':1,'server':'https://192.0.2.10:8443',
                'files':{n:hashlib.sha256(d).hexdigest() for n,d in blobs.items()}}))
            for name in installer.FILES:(agent/name).write_bytes(b'# original code\n')
            queue=agent/'outbox.sqlite';queue.write_bytes(b'untouched queue placeholder')
            uid,gid=os.geteuid(),os.getegid()
            # Avoid any real chown while still exercise private atomic replacement.
            with patch.object(installer,'AGENT_DIR',agent),patch.object(installer,'ENV_FILE',env),\
                 patch.object(installer.os,'geteuid',return_value=0),patch.object(installer.os,'getegid',return_value=gid),\
                 patch.object(installer.os,'fchown'),patch.object(Path,'stat',autospec=True) as stat_mock:
                # Root-only validation is tested using the real file metadata wrapped to uid 0.
                original_stat=os.stat
                def stat_value(path,*args,**kwargs):
                    value=original_stat(str(path),*args,**kwargs)
                    if path==env:
                        values=list(value);values[4]=0;return os.stat_result(values)
                    return value
                stat_mock.side_effect=stat_value
                with patch.object(installer,'request_json',side_effect=OSError('TLS test failure')),patch.object(installer,'systemctl') as ctl:
                    with self.assertRaises(OSError):installer.install(package,agent)
                    ctl.assert_not_called();self.assertEqual(env.read_bytes(),original)
                with patch.object(installer,'request_json',return_value={'ok':True,'transport':'https'}),patch.object(installer,'systemctl'):
                    installer.install(package,agent)
                self.assertIn(b'PROCWATCH_REQUIRE_TLS=1',env.read_bytes());self.assertEqual(queue.read_bytes(),b'untouched queue placeholder')
                saved=env.read_bytes()
                calls=[]
                def fail_start(*args):
                    calls.append(args)
                    if len(calls)==2:raise subprocess.CalledProcessError(1,'synthetic systemctl')
                with patch.object(installer,'request_json',return_value={'ok':True,'transport':'https'}),patch.object(installer,'systemctl',side_effect=fail_start):
                    with self.assertRaisesRegex(ValueError,'已恢复原配置'):installer.install(package,agent)
                self.assertEqual(env.read_bytes(),saved);self.assertEqual(queue.read_bytes(),b'untouched queue placeholder')


if __name__=='__main__':unittest.main()
