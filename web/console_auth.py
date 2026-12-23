"""Local console accounts and bounded, in-memory sessions; no ingest credentials."""
import argparse
from contextlib import contextmanager
import fcntl
import getpass
import hashlib
import hmac
from http.cookies import SimpleCookie, CookieError
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent
ACCOUNTS = ROOT / 'private' / 'console-accounts.json'
COOKIE = 'procwatch_session'
ITERATIONS = 600000
IDLE_SECONDS = 20 * 60
ABSOLUTE_SECONDS = 8 * 60 * 60
USERNAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\Z')


class AuthError(ValueError):
    pass


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise AuthError('账号目录须为当前用户所有、权限 700 的真实目录')


def read_accounts(path):
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AuthError('账号文件不可读取') from exc
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 65536:
            raise AuthError('账号文件须为当前用户所有、权限 600 的普通文件')
        raw = stream.read(65537)
    try:
        value = json.loads(raw)
        if set(value) != {'format', 'revision', 'users'} or value['format'] != 1:
            raise ValueError()
        if not isinstance(value['revision'], str) or not re.fullmatch(r'[0-9a-f]{32}', value['revision']):
            raise ValueError()
        users = value['users']
        if not isinstance(users, dict) or not 1 <= len(users) <= 32:
            raise ValueError()
        for name, user in users.items():
            if not USERNAME.fullmatch(name) or set(user) != {'role', 'enabled', 'salt', 'hash', 'iterations'}:
                raise ValueError()
            if user['role'] not in ('admin', 'viewer') or type(user['enabled']) is not bool:
                raise ValueError()
            if type(user['iterations']) is not int or user['iterations'] != ITERATIONS:
                raise ValueError()
            if not re.fullmatch(r'[0-9a-f]{32}', user['salt']) or not re.fullmatch(r'[0-9a-f]{64}', user['hash']):
                raise ValueError()
        if not any(u['enabled'] and u['role'] == 'admin' for u in users.values()):
            raise ValueError()
    except (TypeError, KeyError, ValueError) as exc:
        raise AuthError('账号配置无效；请在本机修复，不会降级为匿名访问') from exc
    # Hash the complete file, so even changes that forget to bump revision revoke sessions.
    return value, hashlib.sha256(raw).hexdigest()


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), ITERATIONS).hex()


@contextmanager
def account_lock(path):
    private_directory(path.parent)
    fd = os.open(str(path.parent / '.accounts.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise AuthError('账号锁文件权限无效')
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def save_user(path, name, role, password=None, replace=False, disable=False):
    if not isinstance(name, str) or not USERNAME.fullmatch(name) or role not in ('admin', 'viewer'):
        raise AuthError('账号名为 1～64 位字母、数字、点、横线或下划线；角色为 admin/viewer')
    if not disable and (not isinstance(password, str) or not 12 <= len(password) <= 256):
        raise AuthError('密码须为 12～256 个字符')
    with account_lock(path):
        old = read_accounts(path)
        users = dict(old[0]['users']) if old else {}
        if disable:
            if name not in users:
                raise AuthError('账号不存在')
            users[name] = {**users[name], 'enabled': False}
        else:
            if name in users and not replace:
                raise AuthError('账号已存在；重置密码/角色请显式添加 --replace')
            salt = secrets.token_hex(16)
            users[name] = {'role': role, 'enabled': True, 'salt': salt,
                           'hash': password_hash(password, salt), 'iterations': ITERATIONS}
        if len(users) > 32 or not any(u['enabled'] and u['role'] == 'admin' for u in users.values()):
            raise AuthError('必须保留至少一个启用的管理员，账号最多 32 个')
        value = {'format': 1, 'revision': secrets.token_hex(16), 'users': users}
        fd, temporary = tempfile.mkstemp(prefix='.accounts-', dir=str(path.parent))
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                json.dump(value, stream, ensure_ascii=False)
                stream.flush(); os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(str(path.parent), os.O_RDONLY)
            try: os.fsync(directory)
            finally: os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


class Auth:
    def __init__(self, path=ACCOUNTS, clock=time.monotonic):
        self.path = path
        self.clock = clock
        self.lock = threading.Lock()
        self.sessions = {}
        self.attempts = []
        self.revision = None
        self.dummy_salt = secrets.token_hex(16)

    def _accounts(self):
        try:
            loaded = read_accounts(self.path)
        except AuthError:
            self.sessions.clear()
            self.revision = None
            raise
        revision = loaded[1] if loaded else None
        if revision != self.revision:
            self.sessions.clear()
            self.revision = revision
        return loaded[0]['users'] if loaded else {}

    def _prune(self, now):
        self.sessions = {k: v for k, v in self.sessions.items()
                         if now - v['last'] < IDLE_SECONDS and now - v['created'] < ABSOLUTE_SECONDS}

    def current(self, cookie):
        try:
            parsed = SimpleCookie()
            parsed.load(cookie or '')
            token = parsed[COOKIE].value if COOKIE in parsed else ''
        except CookieError:
            token = ''
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}', token):
            token = ''
        with self.lock:
            self._accounts()
            now = self.clock(); self._prune(now)
            value = self.sessions.get(token)
            if value:
                value['last'] = now
                return dict(value)
        return None

    def configured(self):
        with self.lock:
            return bool(self._accounts())

    def login(self, name, password, previous_cookie=''):
        if not isinstance(name, str) or not isinstance(password, str) or len(name) > 64 or len(password) > 256:
            raise AuthError('账号或密码无效')
        with self.lock:
            users = self._accounts()
            if not users:
                return 'not_configured', None, None
            now = self.clock()
            self.attempts = [t for t in self.attempts if now - t < 60]
            if len(self.attempts) >= 5:
                return 'rate_limited', None, None
            self.attempts.append(now)
            user = users.get(name)
            # Unknown and disabled accounts pay the same KDF cost; no user enumeration detail.
            digest = password_hash(password, user['salt'] if user else self.dummy_salt)
            if not user or not user['enabled'] or not hmac.compare_digest(digest, user['hash']):
                return 'invalid_credentials', None, None
            # Re-read after expensive KDF: configuration might have changed concurrently via CLI.
            revision = self.revision
            self._accounts()
            if self.revision != revision:
                return 'invalid_credentials', None, None
            self._prune(now)
            # A successful re-login rotates the browser's existing session, not attacker input.
            try:
                previous = SimpleCookie(); previous.load(previous_cookie)
                if COOKIE in previous: self.sessions.pop(previous[COOKIE].value, None)
            except CookieError:
                pass
            if len(self.sessions) >= 128:
                return 'rate_limited', None, None
            token = secrets.token_urlsafe(32)
            value = {'username': name, 'role': user['role'], 'created': now, 'last': now,
                     'csrf': {kind: secrets.token_urlsafe(32) for kind in ('action', 'rule', 'ai', 'logout')}}
            self.sessions[token] = value
            return 'ok', token, dict(value)

    def logout(self, cookie):
        try:
            parsed = SimpleCookie(); parsed.load(cookie or '')
            with self.lock:
                if COOKIE in parsed: self.sessions.pop(parsed[COOKIE].value, None)
        except CookieError:
            pass


def main():
    parser = argparse.ArgumentParser(description='ProcWatch 本机账号管理；密码只通过隐藏提示输入')
    parser.add_argument('--accounts', type=Path, default=ACCOUNTS)
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('create-user')
    create.add_argument('username'); create.add_argument('--role', choices=('admin', 'viewer'), default='admin')
    create.add_argument('--replace', action='store_true')
    disable = commands.add_parser('disable-user'); disable.add_argument('username')
    commands.add_parser('list-users')
    args = parser.parse_args()
    try:
        if args.command == 'create-user':
            if not os.isatty(0):
                raise AuthError('请在交互式 Mac 终端执行，禁止通过命令参数或管道传入密码')
            password = getpass.getpass('新密码（至少 12 位，输入不显示）：')
            if password != getpass.getpass('再次输入密码：'):
                raise AuthError('两次密码不一致')
            save_user(args.accounts, args.username, args.role, password, args.replace)
            print('账号已保存；现有控制台会话全部失效。无需重启或更新 Rocky Agent。')
        elif args.command == 'disable-user':
            save_user(args.accounts, args.username, 'viewer', disable=True)
            print('账号已停用；现有控制台会话全部失效。')
        else:
            loaded = read_accounts(args.accounts)
            for name, user in (loaded[0]['users'] if loaded else {}).items():
                print(name, user['role'], '启用' if user['enabled'] else '停用')
    except (AuthError, OSError, EOFError) as exc:
        parser.exit(1, '账号操作失败：' + str(exc) + '\n')


if __name__ == '__main__':
    main()
