"""有界规则配置、只读预览与人工变更记录；不按 root/程序短名自动豁免。"""
import base64
import hashlib
import hmac
import json
import posixpath
import sqlite3
import time
import process_evidence

DEFAULTS = {'sensitive_file': {'exact_targets': ['/etc/shadow', '/etc/sudoers'], 'directory_prefixes': []},
            'outbound_connection': {}}
PREVIEW_LIMIT = 10000


class RuleError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def init_schema(conn):
    columns = {r[1] for r in conn.execute('PRAGMA table_info(rules)')}
    if 'version' not in columns:
        conn.execute('ALTER TABLE rules ADD COLUMN version INTEGER NOT NULL DEFAULT 1')
    if 'config_json' not in columns:
        conn.execute("ALTER TABLE rules ADD COLUMN config_json TEXT NOT NULL DEFAULT '{}'")
        for key, config in DEFAULTS.items():
            conn.execute('UPDATE rules SET config_json=? WHERE rule_key=?', (canonical(config), key))
    existed = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='event_rule_evaluations'").fetchone()
    conn.execute('''CREATE TABLE IF NOT EXISTS event_rule_evaluations(
        event_id INTEGER NOT NULL, rule_key TEXT NOT NULL, rule_version INTEGER NOT NULL,
        decision TEXT NOT NULL, evaluated_at TEXT NOT NULL, PRIMARY KEY(event_id,rule_key))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS rule_change_history(
        id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER NOT NULL,
        previous_json TEXT NOT NULL, new_json TEXT NOT NULL, note TEXT NOT NULL,
        actor TEXT NOT NULL, created_at TEXT NOT NULL, version INTEGER NOT NULL,
        preview_snapshot_id INTEGER NOT NULL)''')
    if not existed:
        # 历史事件保留旧结论；迁移不因新引擎重新生成、删除或改变已有告警。
        conn.execute('''INSERT INTO event_rule_evaluations(event_id,rule_key,rule_version,decision,evaluated_at)
            SELECT e.id,r.rule_key,r.version,'legacy','历史记录迁移，未重新评估'
            FROM events e CROSS JOIN rules r''')


def candidate(key, payload):
    if not isinstance(payload, dict) or set(payload) != {'enabled', 'config'}:
        raise RuleError('规则配置须且只能包含 enabled 与 config')
    if type(payload['enabled']) is not bool or not isinstance(payload['config'], dict):
        raise RuleError('启用状态须为布尔值，config 须为对象')
    config = payload['config']
    if key == 'sensitive_file':
        if set(config) != {'exact_targets', 'directory_prefixes'}:
            raise RuleError('敏感文件规则只支持精确目标与目录边界前缀')
        output = {}
        for field in ('exact_targets', 'directory_prefixes'):
            values = config[field]
            if not isinstance(values, list) or len(values) > 20:
                raise RuleError('每类路径最多 20 项')
            normalized = []
            for path in values:
                if (not isinstance(path, str) or not 1 < len(path) <= 256 or not path.startswith('/')
                        or path.startswith('//') or any(ord(c) < 32 for c in path)
                        or any(c in path for c in '*?[]') or posixpath.normpath(path) != path.rstrip('/')):
                    raise RuleError('路径须为规范绝对路径，不支持通配符、相对路径或 ..')
                if field == 'exact_targets' and path.endswith('/'):
                    raise RuleError('精确目标不能以 / 结尾')
                normalized.append(path.rstrip('/') + ('/' if field == 'directory_prefixes' else ''))
            output[field] = sorted(set(normalized))
        if not output['exact_targets'] and not output['directory_prefixes']:
            raise RuleError('敏感文件规则至少保留一个目标；停用须使用明确的启用开关')
        config = output
    elif key == 'outbound_connection':
        if config:
            raise RuleError('外连规则当前没有可配置目标；connect 演示不证明网络探针已实现')
    else:
        raise RuleError('不支持此规则配置')
    return {'enabled': payload['enabled'], 'config': config}


def row(conn, rule_id):
    conn.row_factory = sqlite3.Row
    item = conn.execute('SELECT * FROM rules WHERE id=?', (rule_id,)).fetchone()
    if item is None:
        raise RuleError('规则不存在', 404)
    return dict(item)


def current(item):
    return {'enabled': bool(item['enabled']), 'config': json.loads(item['config_json'])}


def match(key, config, event):
    target = event.get('target') or ''
    if key == 'sensitive_file':
        return event['event_type'] == 'openat' and (target in config['exact_targets'] or any(
            target.startswith(prefix) for prefix in config['directory_prefixes']))
    return key == 'outbound_connection' and event['event_type'] == 'connect' and bool(target)


def public(item):
    result = {k: item[k] for k in ('id', 'rule_key', 'name', 'description', 'severity', 'version')}
    return {**result, **current(item)}


def detail(conn, rule_id):
    item = row(conn, rule_id)
    changes = conn.execute('SELECT * FROM rule_change_history WHERE rule_id=? ORDER BY id DESC LIMIT 50', (rule_id,)).fetchall()
    return {**public(item), 'history': [dict(c) for c in changes],
            'history_total': conn.execute('SELECT COUNT(*) FROM rule_change_history WHERE rule_id=?', (rule_id,)).fetchone()[0]}


def sign(bundle, secret):
    data = canonical(bundle).encode()
    encoded = base64.urlsafe_b64encode(data).decode().rstrip('=')
    return encoded + '.' + hmac.new(secret.encode(), encoded.encode(), hashlib.sha256).hexdigest()


def verify(token, secret):
    try:
        if not isinstance(token, str) or len(token) > 20000:
            raise ValueError()
        encoded, signature = token.split('.')
        expected = hmac.new(secret.encode(), encoded.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError()
        bundle = json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
        if not 0 <= time.time() - bundle['issued_at'] <= 300:
            raise RuleError('预览已过期，请重新预览后提交', 409)
        return bundle
    except RuleError:
        raise
    except (ValueError, TypeError, KeyError):
        raise RuleError('预览凭证无效，请重新预览', 409)


def preview(conn, rule_id, payload, secret):
    item = row(conn, rule_id)
    proposed = candidate(item['rule_key'], payload)
    before = current(item)
    # 固定水位、只读取最近 N 条已接收事件，不写告警或评价结果。
    snapshot = conn.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0]
    total = conn.execute('SELECT COUNT(*) FROM events WHERE id<=?', (snapshot,)).fetchone()[0]
    events = [dict(e) for e in conn.execute('SELECT * FROM events WHERE id<=? ORDER BY id DESC LIMIT ?', (snapshot, PREVIEW_LIMIT))]
    old_count = new_count = added = removed = 0
    patterns = {}
    for event in events:
        old = before['enabled'] and match(item['rule_key'], before['config'], event)
        new = proposed['enabled'] and match(item['rule_key'], proposed['config'], event)
        old_count += bool(old); new_count += bool(new)
        added += bool(new and not old); removed += bool(old and not new)
        if old or new:
            process_snapshot = process_evidence.decode(event.get('process_snapshot_json'))
            key = tuple(event.get(k) or '' for k in ('host_id','source','process_name','command_path')) + (event.get('uid'),event['target'],
                process_snapshot['status'] if process_snapshot else '',process_snapshot['executable'] if process_snapshot else '')
            if key not in patterns:
                patterns[key] = dict(zip(('host_id','source','process_name','command_path','uid','target','snapshot_status','observed_executable'),key), count=0, old_matches=0, new_matches=0, example_event_id=event['id'],
                    path_evidence=process_evidence.describe(event.get('command_path') or '',process_snapshot))
            pattern = patterns[key]
            pattern['count'] += 1; pattern['old_matches'] += bool(old); pattern['new_matches'] += bool(new)
    ordered = sorted(patterns.values(), key=lambda p: (-p['count'], -p['example_event_id']))
    bundle = {'rule_id':rule_id, 'version':item['version'], 'candidate':proposed, 'snapshot_id':snapshot, 'issued_at':time.time()}
    return {'rule':public(item), 'candidate':proposed, 'snapshot_id':snapshot, 'sampled':len(events),
            'total_events':total, 'sample_limit':PREVIEW_LIMIT, 'truncated':total>len(events),
            'current_matches':old_count, 'candidate_matches':new_count, 'added':added, 'removed':removed,
            'patterns':ordered[:50], 'pattern_total':len(ordered), 'preview_token':sign(bundle,secret),
            'note':'只读回放，不改变历史事件风险、告警或处理状态。命中减少不代表误报已证实；程序短名、UID 0 与事后快照均不能证明行为正常或事件当时的程序身份。路径证据取自本模式的示例事件，非整组同一进程证明。目录前缀按 / 边界匹配，不解析符号链接或相对路径；未采集事件不能参与预览。'}


def apply(conn, rule_id, payload, secret, stamp, actor='本机操作（未绑定登录账号）'):
    if not isinstance(payload, dict) or set(payload) != {'candidate','expected_version','preview_token','note','confirmed'}:
        raise RuleError('变更请求字段无效')
    if payload['confirmed'] is not True:
        raise RuleError('须明确确认已核对配置与检测范围影响')
    note = payload['note']
    if not isinstance(note,str) or not 1 <= len(note.strip()) <= 1000:
        raise RuleError('须填写 1～1000 字核验依据/变更原因，不要填写密码或密钥')
    version = payload['expected_version']
    if type(version) is not int or version < 1:
        raise RuleError('规则版本无效')
    bundle = verify(payload['preview_token'],secret)
    conn.execute('BEGIN IMMEDIATE')
    item = row(conn,rule_id)
    proposed = candidate(item['rule_key'],payload['candidate'])
    if (item['version'] != version or bundle['version'] != version or bundle['rule_id'] != rule_id
            or bundle['candidate'] != proposed):
        raise RuleError('配置或规则版本已变化，请重新预览后提交',409)
    if proposed == current(item):
        raise RuleError('配置没有变化，无需提交')
    conn.execute('UPDATE rules SET enabled=?,config_json=?,version=version+1 WHERE id=?',
                 (int(proposed['enabled']),canonical(proposed['config']),rule_id))
    conn.execute('''INSERT INTO rule_change_history(rule_id,previous_json,new_json,note,actor,created_at,version,preview_snapshot_id)
        VALUES(?,?,?,?,?,?,?,?)''',(rule_id,canonical(current(item)),canonical(proposed),note.strip(),
        actor,stamp,version+1,bundle['snapshot_id']))
    return detail(conn,rule_id)
