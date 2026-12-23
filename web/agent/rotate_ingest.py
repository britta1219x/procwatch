"""Public installer. New token is read only from a TTY with echo disabled."""
import getpass
import hashlib
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile

ENV_FILE=Path('/etc/procwatch/procwatch.env')
AGENT_DIR=Path('/opt/procwatch/web/agent')
SERVICES=('procwatch-agent','procwatch-ebpf')


def config_value(text,name):
    found=[]
    for line in text.splitlines():
        if line.strip().startswith(name+'='):
            parts=shlex.split(line.strip().split('=',1)[1],comments=False)
            if len(parts)!=1:raise ValueError('环境配置格式不支持')
            found.append(parts[0])
    if len(found)!=1:raise ValueError('必要的环境配置缺失或重复')
    return found[0]


def replace_token(text,token):
    # Only generated base64url tokens; cannot inject systemd/shell assignments.
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',token):raise ValueError('新令牌格式无效；请重新复制，不要提供命令或令牌编号')
    config_value(text,'PROCWATCH_INGEST_TOKEN')
    lines=[line for line in text.splitlines() if not line.strip().startswith('PROCWATCH_INGEST_TOKEN=')]
    return '\n'.join(lines)+'\nPROCWATCH_INGEST_TOKEN="'+token+'"\n'


def atomic(path,data):
    fd,tmp=tempfile.mkstemp(prefix='.token-env-',dir=str(path.parent))
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,path)
        fd=os.open(str(path.parent),os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)


def ctl(*args):subprocess.run(['systemctl',*args],check=True,timeout=60,capture_output=True)


def rotate(token,request):
    info=ENV_FILE.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode & 0o077:
        raise ValueError('环境文件必须为root所有、权限600，且不能为符号链接')
    original=ENV_FILE.read_bytes();text=original.decode('utf-8')
    updated=replace_token(text,token).encode()
    url=config_value(text,'PROCWATCH_SERVER');ca=config_value(text,'PROCWATCH_CA_FILE')
    if not url.startswith('https://') or config_value(text,'PROCWATCH_REQUIRE_TLS')!='1':
        raise ValueError('当前不是已验证的HTTPS配置；未修改')
    old={k:os.environ.get(k) for k in ('PROCWATCH_CA_FILE','PROCWATCH_REQUIRE_TLS')}
    try:
        os.environ.update({'PROCWATCH_CA_FILE':ca,'PROCWATCH_REQUIRE_TLS':'1'})
        if request(url,'/api/ingest/health',token)!={'ok':True,'transport':'https'}:
            raise ValueError('新令牌HTTPS预检未通过；未修改')
    finally:
        for key,value in old.items():
            if value is None:os.environ.pop(key,None)
            else:os.environ[key]=value
    backup=Path(tempfile.mkdtemp(prefix='token-backup-',dir=str(ENV_FILE.parent)))
    atomic(backup/'procwatch.env',original)
    try:
        atomic(ENV_FILE,updated)
        ctl('restart',*SERVICES)
        for service in SERVICES:ctl('is-active','--quiet',service)
    except Exception:
        atomic(ENV_FILE,original)
        try:ctl('restart',*SERVICES)
        except Exception:raise ValueError('新配置未生效，原文件已恢复但服务需人工检查；请保留备份') from None
        raise ValueError('服务切换失败，已恢复原配置；旧令牌有时限，不能当作轮换完成') from None
    print('已安装新令牌，编号：'+hashlib.sha256(token.encode()).hexdigest()[:16])
    print('原环境备份：'+str(backup))
    print('请执行 /usr/bin/id，随后在Mac验证三种新令牌上报；active本身不是验收。')


def main():
    try:
        if os.geteuid()!=0 or not sys.stdin.isatty():raise ValueError('请通过sudo在交互式Rocky终端运行，不接受管道或命令参数中的令牌')
        sys.path.insert(0,str(AGENT_DIR))
        from secure_transport import request_json
        token=getpass.getpass('请粘贴Mac刚复制的新令牌（输入不显示，勿发到聊天）：')
        rotate(token.strip(),request_json)
    except ValueError as exc:
        print('令牌切换未完成：'+str(exc),file=sys.stderr);return 1
    except (OSError,KeyError,TypeError,subprocess.SubprocessError):
        print('令牌切换未完成：连接/证书/服务异常；未输出任何令牌。',file=sys.stderr);return 1
    return 0


if __name__=='__main__':sys.exit(main())
