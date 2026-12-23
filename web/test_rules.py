"""规则预览、生命周期、迁移和权限回归；只使用隔离数据库。"""
import copy
import json
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.request import Request,urlopen
from urllib.error import HTTPError
import server
from auth_test_support import FeatureHandler
import rule_governance as governance


class RuleTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.db_patch=patch.object(server,'DB',Path(self.temp.name)/'db.sqlite')
        self.token_patch=patch.object(server,'INGEST_TOKEN','isolated-rules')
        self.db_patch.start();self.token_patch.start();server.init_db()
        self.web=ThreadingHTTPServer(('127.0.0.1',0),FeatureHandler)
        threading.Thread(target=self.web.serve_forever,daemon=True).start()
        self.base=f'http://127.0.0.1:{self.web.server_port}'
        self.csrf=self.request('/api/rule-actions/status')[1]['csrf_token']
        self.id=next(r['id'] for r in self.request('/api/rules')[1] if r['rule_key']=='sensitive_file')
        self.sequence=0

    def tearDown(self):
        self.web.shutdown();self.web.server_close();self.token_patch.stop();self.db_patch.stop();self.temp.cleanup()

    def request(self,path,payload=None,headers=None):
        req=Request(self.base+path,data=json.dumps(payload).encode() if payload is not None else None,
                    headers={'Content-Type':'application/json','Origin':self.base,'X-ProcWatch-Rule-CSRF':self.csrf if hasattr(self,'csrf') else '',**(headers or {})})
        try:response=urlopen(req,timeout=5)
        except HTTPError as exc:response=exc
        with response:return response.status,json.load(response)

    def current(self):
        return self.request('/api/rules/'+str(self.id))[1]

    def candidate(self):
        value=self.current()
        return {'enabled':value['enabled'],'config':value['config']}

    def preview(self,value):
        return self.request(f'/api/rules/{self.id}/preview',value)

    def change(self,value,note='隔离测试核验，非真实规则变更。',preview=None):
        if preview is None:
            code,preview=self.preview(value);self.assertEqual(code,200)
        payload={'candidate':value,'expected_version':preview['rule']['version'],'preview_token':preview['preview_token'],'note':note,'confirmed':True}
        return self.request(f'/api/rules/{self.id}/change',payload)

    def ingest(self,target='/etc/shadow',**fields):
        self.sequence+=1
        event={'event_type':'openat','pid':10,'ppid':1,'uid':0,'username':'root','process_name':'unix_chkpwd',
               'command_path':'','target':target,'source':'ebpf','event_uid':'rules-'+str(self.sequence)}
        event.update(fields)
        code,res=self.request('/api/ingest/events',{'host':{'host_id':'rules-test','hostname':'rules-test'},'events':[event]},
                              {'Authorization':'Bearer isolated-rules'})
        self.assertEqual(code,201)
        with server.connect() as conn:
            return conn.execute('SELECT id FROM events WHERE event_uid=?',(event['event_uid'],)).fetchone()[0]

    def counts(self):
        with server.connect() as conn:
            return tuple(conn.execute('SELECT COUNT(*) FROM '+table).fetchone()[0] for table in ('events','alerts','security_alert_groups','event_rule_evaluations','rule_change_history'))

    def test_preview_readonly_and_boundaries(self):
        self.ingest();self.ingest('/etc/sudoers.d/local');self.ingest('/etc/sudoers.danger/local');self.ingest('/etc/sudoers.d/')
        baseline=self.counts()
        value=self.candidate();value['config']['directory_prefixes']=['/etc/sudoers.d']
        code,result=self.preview(value)
        self.assertEqual(code,200);self.assertEqual(result['added'],2);self.assertEqual(result['removed'],0)
        self.assertEqual(self.counts(),baseline)
        root=[p for p in result['patterns'] if p['host_id']=='rules-test' and p['target']=='/etc/shadow'][0]
        self.assertEqual(root['uid'],0);self.assertEqual(root['command_path'],'');self.assertEqual(root['new_matches'],1)
        self.assertFalse(any(p['target']=='/etc/sudoers.danger/local' for p in result['patterns']))
        self.assertEqual(result['candidate']['config']['directory_prefixes'],['/etc/sudoers.d/'])
        # 注入、相对路径与通配符不是规则语法。
        for target in ['relative','/etc/../shadow','/etc/*','//etc/shadow','/','/etc/shadow\n']:
            invalid=self.candidate();invalid['config']['exact_targets']=[target]
            self.assertEqual(self.preview(invalid)[0],400)
        invalid=self.candidate();invalid['config']['uid_allowlist']=[0]
        self.assertEqual(self.preview(invalid)[0],400)

    def test_disabled_then_enabled_not_retroactive(self):
        first=self.ingest()
        disabled=self.candidate();disabled['enabled']=False
        code,detail=self.change(disabled);self.assertEqual(code,200);self.assertEqual(detail['version'],2)
        skipped=self.ingest();self.ingest('/etc/shadow',event_uid='rules-2') # 同 ID 重发。
        enabled=self.candidate();enabled['enabled']=True
        self.assertEqual(self.change(enabled)[0],200)
        last=self.ingest()
        server.init_db();server.init_db()
        with server.connect() as conn:
            ids={r[0] for r in conn.execute('SELECT event_id FROM alerts WHERE event_id IN(?,?,?)',(first,skipped,last))}
            self.assertEqual(ids,{first,last})
            verdict=conn.execute("SELECT decision,rule_version FROM event_rule_evaluations WHERE event_id=? AND rule_key='sensitive_file'",(skipped,)).fetchone()
            self.assertEqual(verdict,('disabled',2))
            self.assertEqual(conn.execute('SELECT rule_version FROM alerts WHERE event_id=?',(last,)).fetchone()[0],3)
        self.assertEqual(len(self.current()['history']),2)

    def test_change_preview_versions_and_notes(self):
        value=self.candidate();value['config']['exact_targets'].append('/etc/extra')
        code,preview=self.preview(value);self.assertEqual(code,200)
        self.assertEqual(self.request(f'/api/rules/{self.id}/change',{'candidate':value,'expected_version':preview['rule']['version'],'preview_token':preview['preview_token'],'note':'未确认影响','confirmed':False})[0],400)
        self.assertEqual(self.change(value,note='',preview=preview)[0],400)
        self.assertEqual(self.change(value,note='x'*1001,preview=preview)[0],400)
        changed=copy.deepcopy(value);changed['enabled']=False
        self.assertEqual(self.change(changed,preview=preview)[0],409)
        broken=copy.deepcopy(preview);broken['preview_token']+='x'
        self.assertEqual(self.change(value,preview=broken)[0],409)
        with patch.object(governance.time,'time',return_value=0):
            self.assertEqual(self.change(value,preview=preview)[0],409)
        self.assertEqual(self.change(value,note='<script>plain note</script>',preview=preview)[0],200)
        self.assertEqual(self.change(value,preview=preview)[0],409)
        current=self.current();self.assertEqual(current['history'][0]['note'],'<script>plain note</script>')
        self.assertEqual(current['history'][0]['actor'],'控制台账号：fixture-admin')
        self.assertEqual(current['history_total'],1)
        self.assertEqual(self.change(self.candidate())[0],400) # 不写无变化记录。

    def test_auth_and_old_toggle_closed(self):
        value=self.candidate()
        for headers in [{'Origin':'https://attacker.example'},{'Host':'attacker.example'}, {'X-ProcWatch-Rule-CSRF':'wrong'}]:
            self.assertEqual(self.request(f'/api/rules/{self.id}/preview',value,headers)[0],403)
        self.assertEqual(self.request('/api/rule-actions/status',headers={'Host':'attacker.example'})[0],403)
        baseline=self.current()
        self.assertEqual(self.request(f'/api/rules/{self.id}/toggle',{})[0],410)
        self.assertEqual(self.current(),baseline)
        self.assertEqual(self.request('/api/rules/999')[0],404)
        self.assertEqual(self.preview([])[0],400)

    def test_legacy_migration_and_retention(self):
        self.ingest()
        before=self.counts()[:3]
        with server.connect() as conn:
            conn.execute('DROP TABLE event_rule_evaluations') # 隔离 DB 模拟升级前旧 schema。
        server.init_db()
        self.assertEqual(self.counts()[:3],before)
        with server.connect() as conn:
            self.assertTrue(all(v[0]=='legacy' for v in conn.execute('SELECT decision FROM event_rule_evaluations')))
        self.ingest()
        self.assertEqual(self.counts()[1],before[1]+1)

    def test_bounded_preview_and_exact_target(self):
        for target in ['/etc/shadow','/etc/shadow.backup','/etc/shadow/child']:
            self.ingest(target)
        with patch.object(governance,'PREVIEW_LIMIT',2):
            code,result=self.preview(self.candidate())
        self.assertEqual(code,200);self.assertEqual(result['sampled'],2);self.assertTrue(result['truncated'])
        self.assertEqual(result['candidate_matches'],0)


if __name__=='__main__':unittest.main()
