"""Private hashed ingest credentials, hot reload and bounded rotation overlap.

Missing/corrupt stores fail closed; never fall back to environment/demo tokens.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import time
import console_auth

ROOT = Path(__file__).resolve().parent
STORE = ROOT/'private/ingest-tokens.json'


class TokenError(ValueError): pass


def identity(token):
    if not isinstance(token,str) or not 1 <= len(token) <= 512 or not token.isascii() or any(c.isspace() for c in token):
        raise TokenError('令牌格式无效')
    digest=hashlib.sha256(token.encode('ascii')).hexdigest()
    return {'id':digest[:16], 'sha256':digest}


def read(path=STORE):
    try:
        info=path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077:
            raise TokenError('令牌目录权限无效')
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077 or info.st_size>16384:
                raise TokenError('令牌文件权限或大小无效')
            value=json.loads(stream.read(16385))
        if set(value)!={'format','active','previous','overlap_until','rotation_started_at','host_ids'} or value['format']!=1:
            raise TokenError('令牌配置结构无效')
        for entry in (value['active'],value['previous']):
            if entry is None and entry is value['previous']:continue
            if (not isinstance(entry,dict) or set(entry)!={'id','sha256'}
                    or not isinstance(entry['sha256'],str) or not re.fullmatch(r'[0-9a-f]{64}',entry['sha256'])
                    or entry['id']!=entry['sha256'][:16]):raise TokenError('令牌摘要结构无效')
        if value['active'] is None:raise TokenError('当前令牌缺失')
        if (type(value['overlap_until']) is not int or value['overlap_until']<0
                or type(value['rotation_started_at']) is not int or value['rotation_started_at']<0
                or not isinstance(value['host_ids'],list) or len(value['host_ids'])>128
                or any(not isinstance(h,str) or not h or len(h)>128 for h in value['host_ids'])):
            raise TokenError('轮换状态无效')
        if value['previous'] is not None and (value['previous']['id']==value['active']['id']
                or not value['host_ids'] or not 0<value['overlap_until']-value['rotation_started_at']<=3600):
            raise TokenError('轮换过渡期无效')
        return value
    except (OSError,ValueError,KeyError,TypeError) as exc:
        raise TokenError('上报鉴权配置不可用；拒绝请求，不回退旧令牌') from exc


def match(token,path=STORE,now=None):
    value=read(path)  # Validate even when token is missing; distinguish unavailable auth.
    try: candidate=identity(token)['sha256']
    except TokenError:return None
    clock=int(time.time()) if now is None else now
    if hmac.compare_digest(candidate,value['active']['sha256']):return value['active']['id']
    old=value['previous']
    if old and clock<value['overlap_until'] and hmac.compare_digest(candidate,old['sha256']):return old['id']
    return None


def save(path,value):
    console_auth.private_directory(path.parent)
    # Writes are serialized by the CLI; fsync + atomic replacement for request readers.
    import tempfile
    fd,temporary=tempfile.mkstemp(prefix='.ingest-tokens-',dir=str(path.parent))
    try:
        with os.fdopen(fd,'w') as stream:
            json.dump(value,stream);stream.flush();os.fsync(stream.fileno())
        os.replace(temporary,path)
        fd=os.open(str(path.parent),os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(temporary):os.unlink(temporary)


def initial(token):
    return {'format':1,'active':identity(token),'previous':None,'overlap_until':0,
            'rotation_started_at':0,'host_ids':[]}
