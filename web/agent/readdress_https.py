"""Verified public helper: change only SERVER, preserving CA, token and queue."""
import argparse
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

ENV_FILE = Path('/etc/procwatch/procwatch.env')
AGENT_DIR = Path('/opt/procwatch/web/agent')
SERVICES = ('procwatch-agent', 'procwatch-ebpf')


def config_value(text, name):
    values = []
    for line in text.splitlines():
        if line.strip().startswith(name + '='):
            parts = shlex.split(line.strip().split('=', 1)[1], comments=False)
            if len(parts) != 1:
                raise ValueError('环境配置格式不支持')
            values.append(parts[0])
    if len(values) != 1:
        raise ValueError('环境配置缺失或重复')
    return values[0]


def atomic(path, data):
    fd, tmp = tempfile.mkstemp(prefix='.address-env-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data); stream.flush(); os.fsync(stream.fileno())
        os.replace(tmp, path)
        fd = os.open(str(path.parent), os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def ctl(*args):
    subprocess.run(['systemctl', *args], check=True, capture_output=True, timeout=60)


def migrate(url, ca_hash, request):
    parsed = urlparse(url)
    ip = ipaddress.ip_address(parsed.hostname)
    if (parsed.scheme != 'https' or parsed.username is not None or parsed.password is not None
            or parsed.path or parsed.query or parsed.fragment or parsed.port != 8443
            or ip.version != 4 or not ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast
            or not re.fullmatch(r'[0-9a-f]{64}', ca_hash)):
        raise ValueError('迁移地址或 CA 摘要无效')
    info = ENV_FILE.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('环境文件须为 root 所有、权限600的普通文件')
    original = ENV_FILE.read_bytes(); text = original.decode('utf-8')
    old_url = config_value(text, 'PROCWATCH_SERVER')
    ca = Path(config_value(text, 'PROCWATCH_CA_FILE'))
    if ca != ENV_FILE.parent / 'procwatch-ca.pem' or not stat.S_ISREG(ca.lstat().st_mode):
        raise ValueError('拒绝其他 CA 路径或符号链接')
    if hashlib.sha256(ca.read_bytes()).hexdigest() != ca_hash:
        raise ValueError('现有 CA 摘要不一致；未修改')
    if not old_url.startswith('https://') or config_value(text, 'PROCWATCH_REQUIRE_TLS') != '1':
        raise ValueError('当前不是 HTTPS 严格配置；未修改')
    token = config_value(text, 'PROCWATCH_INGEST_TOKEN')
    previous = {k: os.environ.get(k) for k in ('PROCWATCH_CA_FILE', 'PROCWATCH_REQUIRE_TLS')}
    try:
        os.environ.update({'PROCWATCH_CA_FILE': str(ca), 'PROCWATCH_REQUIRE_TLS': '1'})
        if request(url, '/api/ingest/health', token) != {'ok': True, 'transport': 'https'}:
            raise ValueError('新地址 HTTPS 与鉴权预检未通过；未修改')
    finally:
        for k, v in previous.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
    backup = Path(tempfile.mkdtemp(prefix='address-backup-', dir=str(ENV_FILE.parent)))
    atomic(backup / 'procwatch.env', original)
    lines = [line for line in text.splitlines() if not line.strip().startswith('PROCWATCH_SERVER=')]
    updated = ('\n'.join(lines) + '\nPROCWATCH_SERVER="' + url + '"\n').encode()
    try:
        atomic(ENV_FILE, updated)
        ctl('restart', *SERVICES)
        for service in SERVICES: ctl('is-active', '--quiet', service)
    except Exception:
        atomic(ENV_FILE, original)
        try: ctl('restart', *SERVICES)
        except Exception:
            raise ValueError('已恢复原文件，服务需人工检查；保留备份') from None
        raise ValueError('切换失败，已恢复原配置；旧地址仍可能不可达') from None
    print('上报地址已更新：' + url)
    print('原环境备份：' + str(backup))
    print('未改变令牌、CA、采集程序或队列。请执行 /usr/bin/id 后在 Mac 核验心跳与队列。')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--ca-sha256', required=True)
    args = parser.parse_args()
    try:
        if os.geteuid() != 0: raise ValueError('须使用 sudo 运行已核验的迁移器')
        if AGENT_DIR.is_symlink() or not AGENT_DIR.is_dir(): raise ValueError('采集目录无效')
        sys.path.insert(0, str(AGENT_DIR))
        from secure_transport import request_json
        migrate(args.server, args.ca_sha256, request_json)
    except ValueError as exc:
        parser.exit(1, '迁移未完成：' + str(exc) + '\n')
    except (OSError, KeyError, TypeError, subprocess.SubprocessError):
        parser.exit(1, '迁移未完成：连接、证书或服务异常；未输出令牌，勿删除队列。\n')


if __name__ == '__main__':
    main()
