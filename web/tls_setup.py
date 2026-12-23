"""Prepare private LAN certificates; enable TLS only via an explicit CLI step.

Never changes keychain trust, LaunchAgents, Agent tokens or the database.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import ssl
import sqlite3
import subprocess
import tempfile
import time
import console_auth
import web_transport

ROOT = Path(__file__).resolve().parent


def write_private(path, data):
    fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())


def openssl(*arguments):
    try:
        result = subprocess.run(['openssl', *map(str, arguments)], capture_output=True, text=True,
                                env={**os.environ, 'LC_ALL': 'C'}, timeout=60, check=True)
        return result.stdout.strip()
    except (subprocess.SubprocessError, OSError) as exc:
        raise ValueError('OpenSSL 操作失败；暂存文件保留，未启用或降级服务') from exc


def atomic_settings(path, value):
    fd, temporary = tempfile.mkstemp(prefix='.tls-settings-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(str(path.parent), os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def verify(value):
    bundle = Path(value['bundle'])
    web_transport.server_context(value)
    ca = web_transport.private_file(bundle/'ca.pem')
    certificate = web_transport.private_file(bundle/'server.pem')
    manifest = json.loads(web_transport.private_file(bundle/'manifest.json', 4096))
    if (manifest['server_ip'] != value['server_ip'] or manifest['https_port'] != value['https_port']
            or hashlib.sha256(ca).hexdigest() != manifest['ca_file_sha256']
            or hashlib.sha256(certificate).hexdigest() != manifest['server_file_sha256']):
        raise ValueError('TLS 证书与准备清单不一致')
    openssl('verify', '-CAfile', bundle/'ca.pem', '-purpose', 'sslserver', bundle/'server.pem')
    expiry = openssl('x509', '-in', bundle/'server.pem', '-noout', '-enddate').split('=', 1)[1]
    if ssl.cert_time_to_seconds(expiry) <= time.time(): raise ValueError('TLS 证书已过期')
    return manifest


def prepare(root, server_ip, port=8443):
    ip = ipaddress.ip_address(server_ip)
    if ip.version != 4 or not (ip.is_private or ip.is_loopback) or ip.is_unspecified or ip.is_multicast:
        raise ValueError('当前内网方案要求具体私有 IPv4 地址')
    if type(port) is not int or not 1024 <= port <= 65535 or port == 8000:
        raise ValueError('HTTPS 端口须为 1024～65535 且不同于旧端口 8000')
    path = root/'private/tls-settings.json'
    console_auth.private_directory(path.parent)
    with console_auth.account_lock(path):
        existing = web_transport.settings(path)
        if 'bundle' in existing:
            if existing['server_ip'] != str(ip) or existing['https_port'] != port:
                raise ValueError('已有证书地址不同；禁止自动轮换，请先规划重发证书与 Agent 更新')
            return existing, verify(existing)
        stage = Path(tempfile.mkdtemp(prefix='.partial-tls-', dir=str(path.parent)))
        ca_config = '''[req]
prompt=no
distinguished_name=dn
x509_extensions=ca_ext
[dn]
CN=ProcWatch dedicated LAN CA
[ca_ext]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
'''
        # macOS's bundled Python/LibreSSL rejects IP nameConstraints. The dedicated
        # CA is loaded only by ProcWatch; the leaf SAN still limits endpoint names.
        # Mac trust installation must use a user-domain SSL / 127.0.0.1 policy.
        server_config = '''[req]
prompt=no
distinguished_name=dn
req_extensions=server_ext
[dn]
CN=ProcWatch local server
[server_ext]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=@names
subjectKeyIdentifier=hash
[names]
DNS.1=localhost
IP.1=127.0.0.1
IP.2=''' + str(ip) + '\n'
        write_private(stage/'ca.cnf', ca_config)
        write_private(stage/'server.cnf', server_config)
        openssl('genrsa', '-out', stage/'ca.key', '3072')
        openssl('req', '-new', '-x509', '-key', stage/'ca.key', '-sha256', '-days', '3650', '-config', stage/'ca.cnf', '-out', stage/'ca.pem')
        openssl('genrsa', '-out', stage/'server.key', '3072')
        openssl('req', '-new', '-key', stage/'server.key', '-config', stage/'server.cnf', '-out', stage/'server.csr')
        openssl('x509', '-req', '-in', stage/'server.csr', '-CA', stage/'ca.pem', '-CAkey', stage/'ca.key',
                '-set_serial', str(secrets.randbits(128) or 1), '-days', '365', '-sha256', '-extfile', stage/'server.cnf',
                '-extensions', 'server_ext', '-out', stage/'server.pem')
        for item in stage.iterdir(): item.chmod(0o600)
        manifest = {'format':1, 'created_at':datetime.now(timezone.utc).isoformat(), 'server_ip':str(ip), 'https_port':port,
                    'ca_file_sha256':hashlib.sha256(web_transport.private_file(stage/'ca.pem')).hexdigest(),
                    'server_file_sha256':hashlib.sha256(web_transport.private_file(stage/'server.pem')).hexdigest(),
                    'ca_fingerprint':openssl('x509', '-in', stage/'ca.pem', '-noout', '-fingerprint', '-sha256'),
                    'server_fingerprint':openssl('x509', '-in', stage/'server.pem', '-noout', '-fingerprint', '-sha256'),
                    'server_not_after':openssl('x509', '-in', stage/'server.pem', '-noout', '-enddate')}
        write_private(stage/'manifest.json', json.dumps(manifest, ensure_ascii=False, indent=2))
        value = {'format':1, 'mode':'off', 'server_ip':str(ip), 'https_port':port, 'bundle':str(stage)}
        verify(value)
        bundle = path.parent/('tls-bundle-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + secrets.token_hex(4))
        stage.rename(bundle); value['bundle'] = str(bundle)
        atomic_settings(path, value)
        return value, manifest


def confirm_https_agents(root, host_ids):
    if not host_ids or any(not isinstance(h, str) or not h or len(h) > 128 for h in host_ids):
        raise ValueError('严格模式须指定全部真实上报主机 --host-id，并核验两种心跳')
    database = root/'data/procwatch.db'
    if not database.is_file(): raise ValueError('无法核验正式库心跳；未关闭 HTTP')
    conn = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)
    try:
        now = datetime.now().astimezone()
        for host in host_ids:
            metric = conn.execute('SELECT last_metrics_transport,last_metrics_received_at FROM hosts WHERE host_id=?', (host,)).fetchone()
            events = conn.execute('SELECT last_events_transport,last_events_received_at FROM hosts WHERE host_id=?', (host,)).fetchone()
            collector = conn.execute('SELECT transport,received_at,status_json FROM collector_status WHERE host_id=?', (host,)).fetchone()
            for row, deadline in ((metric, 90), (collector, 45), (events, 300)):
                if not row or row[0] != 'https' or not row[1]: raise ValueError('指定主机尚未通过 HTTPS 上报资源、Bridge 心跳与事件；未关闭 HTTP')
                age = (now - datetime.fromisoformat(row[1])).total_seconds()
                if not 0 <= age <= deadline: raise ValueError('HTTPS 心跳不够新；未关闭 HTTP')
            state = json.loads(collector[2])
            if state.get('pending') != 0 or any(v != 'running' for v in state.get('probes', {}).values()) or len(state.get('probes', {})) != 2:
                raise ValueError('Bridge 仍有积压或采集进程异常；未关闭 HTTP')
        # Any recently active host not listed, or any fresh legacy HTTP collector, blocks closure.
        for host, transport, stamp in conn.execute('SELECT host_id,last_metrics_transport,last_metrics_received_at FROM hosts WHERE last_metrics_received_at IS NOT NULL'):
            if (now - datetime.fromisoformat(stamp)).total_seconds() <= 90 and (host not in host_ids or transport != 'https'):
                raise ValueError('仍有未核验的活跃资源 Agent；未关闭 HTTP')
        for host, transport, stamp in conn.execute('SELECT host_id,transport,received_at FROM collector_status'):
            if (now - datetime.fromisoformat(stamp)).total_seconds() <= 45 and (host not in host_ids or transport != 'https'):
                raise ValueError('仍有未核验的活跃 Bridge；未关闭 HTTP')
    except sqlite3.Error as exc:
        raise ValueError('心跳结构尚未更新或不可读取；请先重启新版后台，未关闭 HTTP') from exc
    finally: conn.close()


def activate(root, mode, confirmed=False, host_ids=None):
    path = root/'private/tls-settings.json'
    if mode not in ('migration', 'strict'): raise ValueError('模式无效')
    if mode == 'strict' and not confirmed:
        raise ValueError('关闭 HTTP 上报前须显式确认所有 Agent 已改用 HTTPS 并完成心跳核验')
    with console_auth.account_lock(path):
        value = web_transport.settings(path)
        if 'bundle' not in value: raise ValueError('请先准备证书')
        if value['mode'] == 'strict' and mode == 'migration':
            raise ValueError('禁止把已关闭的 HTTP 上报重新打开；回退需另行授权')
        verify(value)
        if mode == 'strict': confirm_https_agents(root, host_ids)
        value['mode'] = mode; atomic_settings(path, value)
        return value


def main():
    parser = argparse.ArgumentParser(description='ProcWatch 内网 TLS 准备与分阶段启用；不自动修改证书信任或重启服务')
    parser.add_argument('--root', type=Path, default=ROOT)
    commands = parser.add_subparsers(dest='command', required=True)
    prep = commands.add_parser('prepare');prep.add_argument('--ip', required=True);prep.add_argument('--port', type=int, default=8443)
    enable = commands.add_parser('activate');enable.add_argument('--mode', choices=('migration', 'strict'), required=True)
    enable.add_argument('--confirmed-agents-https', action='store_true')
    enable.add_argument('--host-id', action='append', default=[])
    commands.add_parser('status')
    args = parser.parse_args()
    try:
        if args.command == 'prepare':
            value, manifest = prepare(args.root.resolve(), args.ip, args.port)
        elif args.command == 'activate':
            value = activate(args.root.resolve(), args.mode, args.confirmed_agents_https, args.host_id); manifest = verify(value)
        else:
            value = web_transport.settings(args.root.resolve()/'private/tls-settings.json')
            manifest = verify(value) if 'bundle' in value else None
        print(json.dumps({'settings':value, 'certificate':manifest}, ensure_ascii=False, indent=2))
        if value['mode'] == 'off': print('仅准备，未启用 HTTPS；现有 HTTP 服务保持不变。')
        elif value['mode'] == 'migration':
            print('迁移模式配置已保存；若尚未重启，请在 Mac 终端重启后台。此模式仍保留旧 HTTP 上报。')
        else:
            print('严格模式配置已保存；若尚未重启，请在 Mac 终端重启后台。重启后拒绝所有 HTTP 上报，旧 HTTP 端口仅限回环。')
    except (ValueError, OSError, KeyError, TypeError) as exc:
        parser.exit(1, 'TLS 操作失败：' + str(exc) + '\n')


if __name__ == '__main__': main()
