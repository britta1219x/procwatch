"""Reissue a LAN server leaf with the existing CA; never relax TLS or trust."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import secrets
import ssl
import tempfile
import time
import console_auth
import tls_setup
import web_transport


def readdress(root, address):
    ip = ipaddress.ip_address(address)
    if ip.version != 4 or not ip.is_private or ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise ValueError('须指定具体的内网 IPv4 地址')
    path = root / 'private/tls-settings.json'
    with console_auth.account_lock(path):
        value = web_transport.settings(path)
        if value.get('mode') != 'strict':
            raise ValueError('此迁移器只处理已启用的 HTTPS 严格模式，不会打开 HTTP')
        manifest = tls_setup.verify(value)
        if value['server_ip'] == str(ip):
            return value, manifest, None
        original = web_transport.private_file(path, 4096)
        old_bundle = Path(value['bundle'])
        ca = web_transport.private_file(old_bundle / 'ca.pem')
        ca_key = web_transport.private_file(old_bundle / 'ca.key')
        expiry = tls_setup.openssl('x509', '-in', old_bundle / 'ca.pem', '-noout', '-enddate').split('=', 1)[1]
        days = min(365, int((ssl.cert_time_to_seconds(expiry) - time.time()) // 86400))
        if days < 1:
            raise ValueError('现有 CA 即将过期；须另行规划 CA 轮换')
        stage = Path(tempfile.mkdtemp(prefix='.partial-address-', dir=str(path.parent)))
        # Keep the former endpoint SAN during transition, not a wildcard.
        config = '''[req]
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
IP.2=''' + str(ip) + '\nIP.3=' + value['server_ip'] + '\n'
        for name, data in (('ca.pem', ca), ('ca.key', ca_key)):
            tls_setup.write_private(stage / name, data.decode('ascii'))
        tls_setup.write_private(stage / 'server.cnf', config)
        tls_setup.openssl('genrsa', '-out', stage / 'server.key', '3072')
        (stage / 'server.key').chmod(0o600)
        tls_setup.openssl('req', '-new', '-key', stage / 'server.key', '-config', stage / 'server.cnf', '-out', stage / 'server.csr')
        tls_setup.openssl('x509', '-req', '-in', stage / 'server.csr', '-CA', stage / 'ca.pem',
                          '-CAkey', stage / 'ca.key', '-set_serial', str(secrets.randbits(128) or 1),
                          '-days', str(days), '-sha256', '-extfile', stage / 'server.cnf',
                          '-extensions', 'server_ext', '-out', stage / 'server.pem')
        for item in stage.iterdir():
            item.chmod(0o600)
        manifest = {
            'format': 1, 'created_at': datetime.now(timezone.utc).isoformat(),
            'server_ip': str(ip), 'https_port': value['https_port'],
            'ca_file_sha256': hashlib.sha256(ca).hexdigest(),
            'server_file_sha256': hashlib.sha256(web_transport.private_file(stage / 'server.pem')).hexdigest(),
            'ca_fingerprint': tls_setup.openssl('x509', '-in', stage / 'ca.pem', '-noout', '-fingerprint', '-sha256'),
            'server_fingerprint': tls_setup.openssl('x509', '-in', stage / 'server.pem', '-noout', '-fingerprint', '-sha256'),
            'server_not_after': tls_setup.openssl('x509', '-in', stage / 'server.pem', '-noout', '-enddate'),
        }
        tls_setup.write_private(stage / 'manifest.json', json.dumps(manifest))
        updated = {**value, 'server_ip': str(ip), 'bundle': str(stage)}
        tls_setup.verify(updated)
        if web_transport.private_file(stage / 'ca.pem') != ca:
            raise ValueError('CA 不一致；未启用')
        backup = Path(tempfile.mkdtemp(prefix='tls-address-backup-', dir=str(path.parent)))
        tls_setup.write_private(backup / 'tls-settings.json', original.decode('utf-8'))
        bundle = path.parent / ('tls-bundle-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + secrets.token_hex(4))
        stage.rename(bundle)
        updated['bundle'] = str(bundle)
        tls_setup.atomic_settings(path, updated)
        return updated, manifest, backup


def main():
    parser = argparse.ArgumentParser(description='保留现有 CA，更新内网地址；不重启、不修改钥匙串或令牌')
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--ip', required=True)
    args = parser.parse_args()
    try:
        value, manifest, backup = readdress(args.root.resolve(), args.ip)
        print(json.dumps({'server_ip': value['server_ip'], 'mode': value['mode'],
                          'ca_sha256': manifest['ca_file_sha256'], 'backup': str(backup) if backup else None}, indent=2))
        print('证书配置已保存；请在 Mac 终端重启后台。未更换 CA、令牌或开启 HTTP。')
    except (ValueError, OSError, KeyError, TypeError):
        parser.exit(1, '地址迁移未完成；请保留暂存文件与备份，不要关闭证书校验。\n')


if __name__ == '__main__':
    main()
