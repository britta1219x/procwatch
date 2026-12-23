"""只写隔离测试库，验证在线备份、恢复副本与失败边界。"""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import alert_workflow
import db_backup
import rule_governance
import server


class BackupTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.database=self.root/'source.db'
        with patch.object(server,'DB',self.database):
            server.init_db()
            with server.connect() as conn:
                self.event_id=conn.execute('''INSERT INTO events(happened_at,event_type,pid,ppid,uid,
                    username,process_name,command_path,target,risk_level,host_id,event_uid,source,process_snapshot_json)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                    (server.now_text(),'openat',42,0,0,'test-user','test-program','',
                     '/etc/sudoers','high','fixture-host','fixture-backup','ebpf',json.dumps({'fixture':'preserve-only'}))).lastrowid
                server.generate_alerts(conn,[self.event_id])
                self.group_id=conn.execute('SELECT m.group_id FROM security_alert_members m JOIN alerts a ON a.id=m.alert_id WHERE a.event_id=?',(self.event_id,)).fetchone()[0]
                rule=conn.execute("SELECT id FROM rules WHERE rule_key='sensitive_file'").fetchone()[0]
                proposal={'enabled':True,'config':{'exact_targets':['/etc/shadow','/etc/sudoers','/etc/fixture'],'directory_prefixes':[]}}
                preview=rule_governance.preview(conn,rule,proposal,'fixture-secret')
                conn.commit()
                rule_governance.apply(conn,rule,{'candidate':proposal,'expected_version':preview['rule']['version'],
                    'preview_token':preview['preview_token'],'note':'隔离规则测试','confirmed':True},'fixture-secret',server.now_text())
                group=alert_workflow.detail(conn,self.group_id)
                conn.commit()
                alert_workflow.act(conn,self.group_id,{'status':'handled','note':'隔离处理记录','expected_version':group['version']},server.now_text())

    def tearDown(self):self.temp.cleanup()

    def create(self):return db_backup.backup(self.database,self.root/'backups')

    def test_backup_drill_preserve_records_schema_and_permissions(self):
        bundle=self.create();manifest=db_backup.verify(bundle)
        self.assertEqual(manifest['snapshot']['tables']['alert_action_history'],1)
        self.assertEqual(manifest['snapshot']['tables']['rule_change_history'],1)
        self.assertEqual(manifest['snapshot']['max_event_id'],self.event_id)
        restored,report=db_backup.drill(bundle,self.root/'drills')
        self.assertEqual(report['result'],'verified_offline_copy')
        self.assertEqual(db_backup.digest(bundle/'procwatch.db'),db_backup.digest(restored/'procwatch.db'))
        with closing(db_backup.readonly(restored/'procwatch.db')) as conn:
            group=alert_workflow.detail(conn,self.group_id)
            self.assertEqual(group['status'],'handled')
            self.assertEqual(group['history'][0]['note'],'隔离处理记录')
            rule=conn.execute("SELECT version,config_json FROM rules WHERE rule_key='sensitive_file'").fetchone()
            self.assertEqual(rule[0],2);self.assertIn('/etc/fixture',rule[1])
            self.assertEqual(conn.execute('SELECT process_snapshot_json FROM events WHERE id=?',(self.event_id,)).fetchone()[0],json.dumps({'fixture':'preserve-only'}))
        for directory in (bundle,restored):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode),0o700)
            for file in directory.iterdir():self.assertEqual(stat.S_IMODE(file.stat().st_mode),0o600)
        self.assertEqual({p.name for p in bundle.iterdir()},{'procwatch.db','manifest.json'})
        self.assertNotIn('fixture-secret',(bundle/'manifest.json').read_text())

    def test_wal_committed_snapshot_excludes_uncommitted(self):
        with closing(sqlite3.connect(self.database)) as writer:
            writer.execute('PRAGMA journal_mode=WAL')
            writer.execute("UPDATE rules SET description='committed WAL data' WHERE id=1")
            writer.commit()
            self.assertTrue(Path(str(self.database)+'-wal').exists())
            writer.execute("UPDATE rules SET description='uncommitted change' WHERE id=1")
            bundle=self.create()
            with closing(db_backup.readonly(bundle/'procwatch.db')) as conn:
                self.assertEqual(conn.execute('SELECT description FROM rules WHERE id=1').fetchone()[0],'committed WAL data')
                self.assertEqual(conn.execute('PRAGMA journal_mode').fetchone()[0],'delete')
            writer.rollback()
            self.assertFalse((bundle/'procwatch.db-wal').exists())
        db_backup.verify(bundle)

    def test_database_and_manifest_tampering_and_partial_refused(self):
        bundle=self.create()
        with closing(sqlite3.connect(bundle/'procwatch.db')) as conn:
            conn.execute("UPDATE rules SET description='changed'");conn.commit()
        with self.assertRaises(db_backup.BackupError):db_backup.verify(bundle)
        bundle=self.create()
        path=bundle/'manifest.json';manifest=json.loads(path.read_text())
        manifest['snapshot']['tables']['events']+=1;path.write_text(json.dumps(manifest))
        with self.assertRaises(db_backup.BackupError):db_backup.verify(bundle)
        manifest['database_file']='../../source.db';path.write_text(json.dumps(manifest))
        with self.assertRaises(db_backup.BackupError):db_backup.verify(bundle)
        partial=bundle.with_name('.partial-test');partial.mkdir(mode=0o700)
        with self.assertRaises(db_backup.BackupError):db_backup.verify(partial)

    def test_missing_symlinks_wrong_schema_and_foreign_key_failure(self):
        missing=self.root/'missing.db'
        with self.assertRaises(FileNotFoundError):db_backup.backup(missing,self.root/'backups')
        self.assertFalse(missing.exists())
        link=self.root/'link.db';link.symlink_to(self.database)
        with self.assertRaises(db_backup.BackupError):db_backup.backup(link,self.root/'backups')
        other=self.root/'other.db'
        with closing(sqlite3.connect(other)) as conn:conn.execute('CREATE TABLE unrelated(id INTEGER)');conn.commit()
        with self.assertRaises(db_backup.BackupError):db_backup.backup(other,self.root/'backups')
        self.assertEqual(list((self.root/'backups').glob('backup-*')),[])
        with closing(sqlite3.connect(self.database)) as conn:
            conn.execute('INSERT INTO security_alert_members(alert_id,group_id) VALUES(999999,999999)');conn.commit()
        with self.assertRaises(db_backup.BackupError):self.create()

    def test_new_backup_drill_never_overwrite_old_or_live(self):
        first=self.create();original=db_backup.digest(first/'procwatch.db')
        with closing(sqlite3.connect(self.database)) as conn:
            conn.execute("UPDATE rules SET description='new live data'");conn.commit()
        live=db_backup.digest(self.database)
        second=self.create();self.assertNotEqual(first,second)
        self.assertEqual(db_backup.latest(self.root/'backups'),second)
        one,_=db_backup.drill(first,self.root/'drills')
        two,_=db_backup.drill(first,self.root/'drills')
        self.assertNotEqual(one,two)
        self.assertEqual(db_backup.digest(self.database),live)
        self.assertEqual(db_backup.digest(first/'procwatch.db'),original)
        with closing(sqlite3.connect(second/'procwatch.db')) as conn:
            conn.execute("UPDATE rules SET description='bad newest'");conn.commit()
        self.assertEqual(db_backup.latest(self.root/'backups'),second)
        with self.assertRaises(db_backup.BackupError):db_backup.verify(db_backup.latest(self.root/'backups'))

    def test_insecure_output_and_timeout_do_not_publish(self):
        output=self.root/'wide';output.mkdir(mode=0o755)
        with self.assertRaises(db_backup.BackupError):db_backup.backup(self.database,output)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o755)
        with patch.object(db_backup.time,'monotonic',side_effect=[0,100]):
            with self.assertRaises(db_backup.BackupError):self.create()
        self.assertEqual(list((self.root/'backups').glob('backup-*')),[])
        self.assertTrue(list((self.root/'backups').glob('.partial-*')))

    def test_cli_backup_verify_drill_and_failure_codes(self):
        script=Path(db_backup.__file__)
        def run(*args):
            return subprocess.run([sys.executable,str(script),*map(str,args)],capture_output=True,text=True,timeout=10)
        result=run('backup','--database',self.database,'--output-dir',self.root/'backups')
        self.assertEqual(result.returncode,0,result.stderr)
        bundle=db_backup.latest(self.root/'backups')
        self.assertEqual(run('verify','--bundle',bundle).returncode,0)
        result=run('drill','--latest','--backup-dir',self.root/'backups','--output-dir',self.root/'drills')
        self.assertEqual(result.returncode,0,result.stderr);self.assertIn('线上库未替换',result.stdout)
        self.assertEqual(run('verify','--bundle',self.root/'missing').returncode,1)
        self.assertEqual(run('restore','--overwrite',self.database).returncode,2)


if __name__=='__main__':unittest.main()
