"""Verified HTTPS with an optional ProcWatch-only CA; never follow credential redirects."""
import json
import os
import ssl
from urllib.parse import urlparse
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def base_url(server):
    parsed = urlparse(server)
    try:
        if (parsed.scheme not in ('http', 'https') or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in ('', '/') or parsed.query or parsed.fragment
                or (parsed.port is not None and not 1 <= parsed.port <= 65535)):
            raise ValueError()
    except ValueError as exc:
        raise ValueError('服务地址须为不含凭据、路径或查询参数的 HTTP(S) 地址') from exc
    if os.environ.get('PROCWATCH_REQUIRE_TLS') == '1' and parsed.scheme != 'https':
        raise ValueError('已要求 HTTPS；拒绝 HTTP 降级')
    return server.rstrip('/'), parsed.scheme


def context():
    ca = os.environ.get('PROCWATCH_CA_FILE') or None
    value = ssl.create_default_context(cafile=ca)
    value.minimum_version = ssl.TLSVersion.TLSv1_2
    # Avoid accidental TLS key logging through a developer shell environment.
    if hasattr(value, 'keylog_filename'): value.keylog_filename = None
    return value


def request_json(server, path, token, payload=None, timeout=10):
    base, scheme = base_url(server)
    if path not in {'/api/ingest/health', '/api/ingest/metrics', '/api/ingest/events',
                    '/api/ingest/application', '/api/ingest/collector'}:
        raise ValueError('上报接口路径无效')
    request = Request(base + path, data=json.dumps(payload, ensure_ascii=False).encode('utf-8') if payload is not None else None,
                      headers={'Content-Type': 'application/json; charset=utf-8', 'Authorization': 'Bearer ' + token},
                      method='POST' if payload is not None else 'GET')
    handlers = [NoRedirect()]
    if scheme == 'https': handlers.append(HTTPSHandler(context=context()))
    with build_opener(*handlers).open(request, timeout=timeout) as response:
        raw = response.read(65537)
        if len(raw) > 65536: raise ValueError('响应过大')
        return json.loads(raw.decode('utf-8'))
