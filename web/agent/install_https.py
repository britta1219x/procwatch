"""Run only after verifying the entire download's out-of-band SHA-256.

No system CA installation, token rotation, queue deletion or probe replacement.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import tempfile
from secure_transport import base_url, request_json

FILES = ('secure_transport.py', 'process_snapshot.py', 'event_outbox.py',
         'rocky_agent.py', 'ebpf_bridge.py', 'event_sender.py')
SERVICES = ('procwatch-agent', 'procwatch-ebpf')
AGENT_DIR = Path('/opt/procwatch/web/agent')
ENV_FILE = Path('/etc/procwatch/procwatch.env')


def regular(path):
    if not stat.S_ISREG(path.lstat().st_mode): raise ValueError('拒绝符号链接或非普通文件')
    return path.read_bytes()


def config_value(text, name):
    values = []
    for line in text.splitlines():
        if line.strip().startswith(name + '='):
            parts = shlex.split(line.strip().split('=', 1)[1], comments=False)
            if len(parts) != 1: raise ValueError('环境配置值格式不支持；未修改')
            values.append(parts[0])
    if len(values) != 1: raise ValueError('必要的环境配置缺失或重复；未修改')
    return values[0]


def updated_config(text, url, ca):
    names = ('PROCWATCH_SERVER', 'PROCWATCH_CA_FILE', 'PROCWATCH_REQUIRE_TLS')
    lines = [line for line in text.splitlines() if not any(line.strip().startswith(n+'=') for n in names)]
    # These values are validated URL / fixed absolute CA path, not arbitrary shell strings.
    return '\n'.join(lines) + '\nPROCWATCH_SERVER="' + url + '"\nPROCWATCH_CA_FILE="' + str(ca) + '"\nPROCWATCH_REQUIRE_TLS=1\n'


def atomic(path, data, mode, owner=None):
    if path.exists() or path.is_symlink(): regular(path)
    fd, temporary = tempfile.mkstemp(prefix='.https-stage-', dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        if owner: os.fchown(fd, *owner)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(str(path.parent), os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def systemctl(*arguments):
    subprocess.run(['systemctl', *arguments], check=True, timeout=60, capture_output=True)


def install(package, agent):
    if os.geteuid() != 0: raise ValueError('请通过 sudo 运行已经核验摘要的安装器')
    if agent != AGENT_DIR or not agent.is_dir() or agent.is_symlink():
        raise ValueError('当前安装器只支持已确认的 /opt/procwatch/web/agent')
    manifest = json.loads(regular(package/'client-manifest.json'))
    url, scheme = base_url(manifest['server'])
    if manifest.get('format') != 1 or scheme != 'https' or set(manifest['files']) != set(FILES + ('ca.pem',)):
        raise ValueError('安装清单格式无效')
    blobs = {name: regular(package/name) for name in FILES + ('ca.pem',)}
    for name, data in blobs.items():
        if hashlib.sha256(data).hexdigest() != manifest['files'][name]: raise ValueError('安装文件摘要不一致')
        if name.endswith('.py'): compile(data, name, 'exec')
    env = ENV_FILE; ca = env.parent/'procwatch-ca.pem'
    original = regular(env)
    if env.stat().st_uid != os.geteuid() or env.stat().st_mode & 0o077: raise ValueError('环境配置必须为 root 所有、权限 600')
    token = config_value(original.decode('utf-8'), 'PROCWATCH_INGEST_TOKEN')
    config_value(original.decode('utf-8'), 'PROCWATCH_SERVER')
    # Verify chain, hostname, token and endpoint BEFORE any service/config mutation.
    overrides = {'PROCWATCH_CA_FILE':str(package/'ca.pem'), 'PROCWATCH_REQUIRE_TLS':'1'}
    previous = {name:os.environ.get(name) for name in overrides}
    try:
        os.environ.update(overrides)
        result = request_json(url, '/api/ingest/health', token)
    finally:
        for name, old in previous.items():
            if old is None: os.environ.pop(name, None)
            else: os.environ[name] = old
    if result != {'ok':True, 'transport':'https'}: raise ValueError('HTTPS 预检响应异常；未修改')
    backup = Path(tempfile.mkdtemp(prefix='https-backup-', dir=str(env.parent)))
    backup.chmod(0o700)
    targets = {env:original, ca:regular(ca) if ca.exists() else None}
    for name in FILES: targets[agent/name] = regular(agent/name) if (agent/name).exists() else None
    metadata = {}
    for index, (path, data) in enumerate(targets.items()):
        if data is not None:
            info = path.stat(); metadata[path] = (stat.S_IMODE(info.st_mode), (info.st_uid,info.st_gid))
            atomic(backup/str(index), data, 0o600)
    atomic(backup/'mapping.json', json.dumps({str(p):str(i) for i,p in enumerate(targets)}).encode(), 0o600)
    owner_info = agent.stat(); owner = (owner_info.st_uid,owner_info.st_gid)
    try:
        systemctl('stop', *SERVICES)
        for name in FILES: atomic(agent/name, blobs[name], 0o644, owner)
        atomic(ca, blobs['ca.pem'], 0o644, (os.geteuid(),os.getegid()))
        atomic(env, updated_config(original.decode(),url,ca).encode(), 0o600, (os.geteuid(),os.getegid()))
        systemctl('start', *SERVICES)
        for service in SERVICES: systemctl('is-active', '--quiet', service)
    except Exception:
        # Restore only these exact files, never queue/probes/system-wide trust.
        try:
            systemctl('stop', *SERVICES)
            for path, data in targets.items():
                if data is None:
                    if path.exists(): path.unlink()
                else: atomic(path, data, *metadata[path])
            systemctl('start', *SERVICES)
        except Exception:
            raise ValueError('迁移失败且回退未完成；请保留备份并人工检查服务：' + str(backup)) from None
        raise ValueError('迁移失败，已恢复原配置（可能是 HTTP）；尚未完成加密迁移。备份：' + str(backup)) from None
    print('已切换至 ' + url + '；原配置备份：' + str(backup))
    print('active 不证明采集完整成功；请在 Mac 核验资源、Bridge 和事件通道均为 HTTPS、队列为 0。')


def main():
    parser = argparse.ArgumentParser(description='核验下载摘要后运行的 ProcWatch HTTPS 迁移器')
    parser.add_argument('--agent-dir', type=Path, default=Path('/opt/procwatch/web/agent'))
    args = parser.parse_args()
    try: install(Path(__file__).resolve().parent, args.agent_dir)
    except ValueError as exc:
        parser.exit(1, 'HTTPS 安装失败：' + str(exc) + '\n')
    except (OSError, KeyError, TypeError, subprocess.SubprocessError):
        # Do not print request/HTTP exception bodies, which could contain sensitive values.
        parser.exit(1, 'HTTPS 安装失败；请检查证书、连接或服务。已有备份请保留，勿删除队列。\n')


if __name__ == '__main__': main()
