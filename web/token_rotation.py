"""Local CLI only. Never print tokens or put them in URLs / argv / downloads."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import plistlib
import secrets
import sqlite3
import subprocess
import time
import console_auth
import ingest_tokens
import tls_setup
import web_transport

ROOT=Path(__file__).resolve().parent
TRANSFER='ingest-token-transfer.json'


def bootstrap(root,plist):
    path=root/'private/ingest-tokens.json'
    console_auth.private_directory(path.parent)
    with console_auth.account_lock(path):
        if path.exists() or path.is_symlink():return ingest_tokens.read(path)
        raw=web_transport.private_file(plist,65536)
        config=plistlib.loads(raw)
        token=config.get('EnvironmentVariables',{}).get('PROCWATCH_INGEST_TOKEN','')
        if not token or token=='procwatch-dev-token':raise ValueError('缺少正式旧令牌；未初始化')
        value=ingest_tokens.initial(token);ingest_tokens.save(path,value);return value


def prepare(root,hosts,minutes=30):
    if not hosts or len(set(hosts))!=len(hosts) or any(not h or len(h)>128 for h in hosts):raise ValueError('请列出全部真实主机 --host-id')
    if not 5<=minutes<=60:raise ValueError('过渡期须为5～60分钟')
    config=web_transport.settings(root/'private/tls-settings.json')
    if config['mode']!='strict':raise ValueError('轮换要求 HTTPS 严格模式')
    tls_setup.verify(config)
    tls_setup.confirm_https_agents(root,hosts)
    path=root/'private/ingest-tokens.json';transfer=root/'private'/TRANSFER
    with console_auth.account_lock(path):
        value=ingest_tokens.read(path)
        if value['previous'] is not None or transfer.exists() or transfer.is_symlink():
            raise ValueError('已有轮换或传输文件；请先查看状态，禁止覆盖/自动延长旧令牌有效期')
        now=int(time.time());token=secrets.token_urlsafe(32)
        new={**value,'active':ingest_tokens.identity(token),'previous':value['active'],
             'rotation_started_at':now,'overlap_until':now+minutes*60,'host_ids':hosts}
        # Transfer is private and contains a random token. It is NEVER published.
        body={'format':1,'server':'https://'+config['server_ip']+':'+str(config['https_port']),
              'token_id':new['active']['id'],'token':token}
        tls_setup.write_private(transfer,json.dumps(body))
        ingest_tokens.save(path,new)
        return new


def copy_token(root):
    path=root/'private/ingest-tokens.json'
    with console_auth.account_lock(path):
        value=ingest_tokens.read(path)
        transfer=json.loads(web_transport.private_file(root/'private'/TRANSFER,4096))
        if (transfer.get('format')!=1 or ingest_tokens.identity(transfer.get('token'))!=value['active']
                or transfer.get('token_id')!=value['active']['id'] or value['previous'] is None):
            raise ValueError('传输文件与当前轮换不一致')
        subprocess.run(['/usr/bin/pbcopy'],input=transfer['token'].encode('ascii'),check=True,timeout=5)
    print('新令牌已复制到 Mac 剪贴板（不显示内容）。仅粘贴到 Rocky 安装器的隐藏输入；不要发到聊天。')


def proof(root,value):
    if not value['host_ids'] or not value['rotation_started_at']:raise ValueError('没有待完成的轮换')
    tls_setup.confirm_https_agents(root,value['host_ids'])
    conn=sqlite3.connect((root/'data/procwatch.db').as_uri()+'?mode=ro',uri=True)
    try:
        for host in value['host_ids']:
            metric=conn.execute('SELECT last_metrics_token_id,last_metrics_received_at FROM hosts WHERE host_id=?',(host,)).fetchone()
            event=conn.execute('SELECT last_events_token_id,last_events_received_at FROM hosts WHERE host_id=?',(host,)).fetchone()
            collector=conn.execute('SELECT token_id,received_at FROM collector_status WHERE host_id=?',(host,)).fetchone()
            for row in (metric,event,collector):
                if not row or row[0]!=value['active']['id'] or datetime.fromisoformat(row[1]).timestamp()<value['rotation_started_at']:
                    raise ValueError('尚未确认全部主机使用新令牌上报资源、Bridge和事件；不提前停用旧令牌')
    except sqlite3.Error as exc:raise ValueError('后台结构未更新；请重启新版后台') from exc
    finally:conn.close()


def remove_plist_token(plist):
    original=web_transport.private_file(plist,65536)
    config=plistlib.loads(original)
    environment=config.get('EnvironmentVariables',{})
    if 'PROCWATCH_INGEST_TOKEN' not in environment:return
    # Only remove the obsolete token; never replace current user's other settings.
    del environment['PROCWATCH_INGEST_TOKEN']
    backup=plist.parent/('com.procwatch.web.pre-token-removal-'+secrets.token_hex(4)+'.backup')
    fd=os.open(str(backup),os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        stream.write(original);stream.flush();os.fsync(stream.fileno())
    import tempfile
    fd,tmp=tempfile.mkstemp(prefix='.procwatch-token-plist-',dir=str(plist.parent))
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(plistlib.dumps(config));stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,plist)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)


def finalize(root,plist=None):
    path=root/'private/ingest-tokens.json'
    with console_auth.account_lock(path):
        value=ingest_tokens.read(path);proof(root,value)
        new={**value,'previous':None,'overlap_until':0}
        ingest_tokens.save(path,new)  # Hot reload; environment legacy token cannot revive it.
        if plist:remove_plist_token(plist)
        # Only consume the specifically created private transfer file after validation.
        transfer=root/'private'/TRANSFER
        if transfer.exists() or transfer.is_symlink():
            body=json.loads(web_transport.private_file(transfer,4096))
            if ingest_tokens.identity(body.get('token'))!=new['active']:raise ValueError('旧令牌已停用，但传输文件不一致，请私下核验')
            transfer.unlink()
        return new


def public(value):
    return {'active_token_id':value['active']['id'],'previous_token_id':value['previous']['id'] if value['previous'] else None,
            'previous_still_accepted':bool(value['previous'] and time.time()<value['overlap_until']),
            'overlap_until':datetime.fromtimestamp(value['overlap_until']).astimezone().isoformat() if value['overlap_until'] else None,
            'host_ids':value['host_ids']}


def main():
    parser=argparse.ArgumentParser(description='ProcWatch 本机令牌轮换；不打印秘密，不自动重启服务')
    parser.add_argument('--root',type=Path,default=ROOT)
    sub=parser.add_subparsers(dest='command',required=True)
    boot=sub.add_parser('bootstrap');boot.add_argument('--plist',type=Path,required=True)
    prep=sub.add_parser('prepare');prep.add_argument('--host-id',action='append',required=True);prep.add_argument('--minutes',type=int,default=30)
    sub.add_parser('copy-client-token');sub.add_parser('status')
    finish=sub.add_parser('finalize');finish.add_argument('--plist',type=Path)
    args=parser.parse_args();root=args.root.resolve()
    try:
        if args.command=='bootstrap':value=bootstrap(root,args.plist)
        elif args.command=='prepare':value=prepare(root,args.host_id,args.minutes)
        elif args.command=='copy-client-token':copy_token(root);return
        elif args.command=='finalize':value=finalize(root,args.plist)
        else:value=ingest_tokens.read(root/'private/ingest-tokens.json')
        print(json.dumps(public(value),ensure_ascii=False,indent=2))
        if value['previous']:print('过渡期结束后旧令牌自动失效；请及时切换Rocky并验证。不要把新令牌或传输文件发到聊天/下载目录。')
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
        parser.exit(1,'轮换未完成；请核对配置、心跳或过渡状态。未打印令牌，请勿发送私有文件内容。\n')


if __name__=='__main__':main()
