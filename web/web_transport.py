"""Explicit staged TLS listeners. Invalid TLS config must not fall back to HTTP."""
from http.server import ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import ssl
import stat

ROOT = Path(__file__).resolve().parent
SETTINGS = ROOT / 'private' / 'tls-settings.json'


def private_file(path, limit=None):
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('TLS 配置与私钥须为当前用户所有、权限 600 的普通文件')
        if limit and info.st_size > limit: raise ValueError('TLS 配置过大')
        return stream.read(limit + 1 if limit else -1)


def settings(path=SETTINGS):
    try: raw = private_file(path, 4096)
    except FileNotFoundError: return {'mode': 'off'}
    try:
        value = json.loads(raw)
        if set(value) != {'format', 'mode', 'https_port', 'bundle', 'server_ip'} or value['format'] != 1:
            raise ValueError()
        if value['mode'] not in ('off', 'migration', 'strict') or type(value['https_port']) is not int or not 1024 <= value['https_port'] <= 65535:
            raise ValueError()
        ip = ipaddress.ip_address(value['server_ip'])
        if ip.version != 4 or not (ip.is_private or ip.is_loopback) or ip.is_unspecified or ip.is_multicast:
            raise ValueError()
        bundle = Path(value['bundle'])
        # Never load key paths chosen outside this runtime's private directory.
        if not bundle.is_absolute() or bundle.parent != path.parent or not bundle.name.startswith('tls-bundle-'):
            raise ValueError()
        info = bundle.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError()
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise ValueError('TLS 配置无效；拒绝启动，不会降级为明文服务') from exc
    return value


def server_context(value):
    bundle = Path(value['bundle'])
    private_file(bundle / 'server.key')
    private_file(bundle / 'server.pem')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(bundle / 'server.pem'), str(bundle / 'server.key'))
    return context


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler, transport_mode='off', https_port=None, context=None):
        self.transport_mode = transport_mode
        self.https_port = https_port
        self.tls_context = context
        super().__init__(address, handler)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(15)
        if self.tls_context:
            try:
                # Handshake happens on first read in a request thread, not on the accept loop.
                sock = self.tls_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
            except Exception:
                sock.close(); raise
        return sock, address
