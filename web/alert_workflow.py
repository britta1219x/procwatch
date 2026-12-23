"""安全告警分组与人工处理；所有原始事件及告警保留。"""
import hashlib
import json
import sqlite3
import process_evidence
from datetime import datetime, timezone

WINDOW_SECONDS = 60
TRANSITIONS = {
    "unhandled": {"acknowledged", "handled", "false_positive"},
    "acknowledged": {"unhandled", "handled", "false_positive"},
    "handled": {"unhandled"},
    "false_positive": {"unhandled"},
}


class WorkflowError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def init_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS security_alert_groups (
        id INTEGER PRIMARY KEY AUTOINCREMENT, group_key TEXT NOT NULL,
        rule_name TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
        detail TEXT NOT NULL, host_id TEXT, event_type TEXT, process_name TEXT,
        target TEXT, uid INTEGER, event_source TEXT,
        status TEXT NOT NULL DEFAULT 'unhandled', first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL, occurrence_count INTEGER NOT NULL DEFAULT 1,
        version INTEGER NOT NULL DEFAULT 1
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_security_group_key ON security_alert_groups(group_key,status,first_seen_at)")
    conn.execute("""CREATE TABLE IF NOT EXISTS security_alert_members (
        alert_id INTEGER PRIMARY KEY, group_id INTEGER NOT NULL,
        FOREIGN KEY(alert_id) REFERENCES alerts(id),
        FOREIGN KEY(group_id) REFERENCES security_alert_groups(id)
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_security_members_group ON security_alert_members(group_id,alert_id)")
    conn.execute("""CREATE TABLE IF NOT EXISTS alert_action_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL,
        previous_status TEXT NOT NULL, new_status TEXT NOT NULL,
        note TEXT NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL,
        created_at TEXT NOT NULL, version INTEGER NOT NULL,
        FOREIGN KEY(group_id) REFERENCES security_alert_groups(id)
    )""")


def group_pending(conn, now):
    """首次迁移及增量处理。以第一条发生时间锚定固定窗口，不无限滑动。"""
    conn.row_factory = sqlite3.Row
    pending = conn.execute("""SELECT a.*,e.host_id,e.event_type,e.process_name,e.target,
        e.uid,e.command_path,e.source AS event_source
        FROM alerts a JOIN events e ON e.id=a.event_id
        LEFT JOIN security_alert_members m ON m.alert_id=a.id
        WHERE m.alert_id IS NULL ORDER BY julianday(a.created_at),a.id""").fetchall()
    for alert in pending:
        keys = ("rule_name", "severity", "host_id", "event_type", "uid", "process_name", "command_path", "target", "event_source")
        digest = hashlib.sha256(json.dumps([alert[k] for k in keys], ensure_ascii=False).encode()).hexdigest()
        state = alert["status"] if alert["status"] in TRANSITIONS else "unhandled"
        group = None
        if state in {"unhandled", "acknowledged"}:
            group = conn.execute("""SELECT * FROM security_alert_groups WHERE group_key=?
                AND status IN ('unhandled','acknowledged')
                AND julianday(?) >= julianday(first_seen_at)
                AND (julianday(?)-julianday(first_seen_at))*86400 < ?
                ORDER BY id DESC LIMIT 1""", (digest,alert["created_at"],alert["created_at"],WINDOW_SECONDS+1)).fetchone()
            if group:
                # SQLite julianday 的浮点误差不能把恰好 60 秒的事件合并。
                try:
                    start = datetime.fromisoformat(group["first_seen_at"].replace('Z','+00:00'))
                    event_at = datetime.fromisoformat(alert["created_at"].replace('Z','+00:00'))
                    if start.tzinfo is None:
                        start = start.replace(tzinfo=timezone.utc)
                    if event_at.tzinfo is None:
                        event_at = event_at.replace(tzinfo=timezone.utc)
                    if not 0 <= (event_at-start).total_seconds() < WINDOW_SECONDS:
                        group = None
                except (ValueError,TypeError):
                    group = None
        if group:
            group_id = group["id"]
            version = group["version"] + 1
            conn.execute("""UPDATE security_alert_groups SET occurrence_count=occurrence_count+1,
                last_seen_at=CASE WHEN julianday(?)>julianday(last_seen_at) THEN ? ELSE last_seen_at END,
                version=?,status='unhandled' WHERE id=?""", (alert["created_at"],alert["created_at"],version,group_id))
            if group["status"] == "acknowledged":
                conn.execute("""INSERT INTO alert_action_history(group_id,previous_status,new_status,note,actor,kind,created_at,version)
                    VALUES(?,'acknowledged','unhandled',?,'系统','new_occurrence',?,?)""",
                    (group_id,"已确认后又收到新事件，恢复待处理；原有确认记录保留。",now,version))
                conn.execute("UPDATE alerts SET status='unhandled' WHERE id IN (SELECT alert_id FROM security_alert_members WHERE group_id=?)",(group_id,))
        else:
            cursor = conn.execute("""INSERT INTO security_alert_groups(group_key,rule_name,severity,title,detail,
                host_id,event_type,process_name,target,uid,event_source,status,first_seen_at,last_seen_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (digest,alert["rule_name"],alert["severity"],alert["title"],alert["detail"],
                    alert["host_id"],alert["event_type"],alert["process_name"],alert["target"],alert["uid"],alert["event_source"],
                    state,alert["created_at"],alert["created_at"]))
            group_id = cursor.lastrowid
        conn.execute("INSERT INTO security_alert_members(alert_id,group_id) VALUES(?,?)",(alert["id"],group_id))


def detail(conn, group_id, offset=0):
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM security_alert_groups WHERE id=?",(group_id,)).fetchone()
    if not row:
        raise WorkflowError("告警组不存在",404)
    result = dict(row)
    result.pop("group_key")
    members = conn.execute("""SELECT a.id AS alert_id,e.id AS event_id,e.happened_at,e.pid,e.ppid,e.uid,
        e.username,e.process_name,e.command_path,e.process_snapshot_json,e.target,e.event_type,e.source
        FROM security_alert_members m JOIN alerts a ON a.id=m.alert_id JOIN events e ON e.id=a.event_id
        WHERE m.group_id=? ORDER BY julianday(e.happened_at),e.id LIMIT 100 OFFSET ?""",(group_id,offset)).fetchall()
    result['members']=[]
    for record in members:
        item=dict(record)
        item['process_snapshot']=process_evidence.decode(item.pop('process_snapshot_json'))
        item['path_evidence']=process_evidence.describe(item['command_path'] or '',item['process_snapshot'])
        result['members'].append(item)
    result["member_offset"] = offset
    result["has_more"] = offset+len(members) < result["occurrence_count"]
    history = conn.execute("SELECT * FROM alert_action_history WHERE group_id=? ORDER BY id DESC",(group_id,)).fetchall()
    result["history"] = [dict(r) for r in history]
    result["grouping_note"] = "同主机、规则、事件来源、用户 UID、程序名/程序路径和目标，按第一条发生时间起的固定 60 秒窗口合并；不同 PID 可归组，不代表同一次操作或同一个进程。所有原始事件保留。"
    return result


def act(conn, group_id, payload, now, actor="本机操作（未绑定登录账号）"):
    if not isinstance(payload, dict):
        raise WorkflowError("请求应为 JSON 对象")
    status, note, version = payload.get("status"),payload.get("note"),payload.get("expected_version")
    if not isinstance(status,str) or status not in TRANSITIONS:
        raise WorkflowError("处理状态无效")
    if not isinstance(note,str) or not 1 <= len(note.strip()) <= 1000:
        raise WorkflowError("请填写 1～1000 字的处理原因；不应包含密码或密钥")
    if isinstance(version,bool) or not isinstance(version,int) or version < 1:
        raise WorkflowError("告警版本无效")
    # 序列化读写，防止新事件恰好到达时把未查看事件一并结案。
    conn.execute("BEGIN IMMEDIATE")
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM security_alert_groups WHERE id=?",(group_id,)).fetchone()
    if not row:
        raise WorkflowError("告警组不存在",404)
    if row["version"] != version:
        raise WorkflowError("告警已更新（可能有新事件或其他处理操作），请重新查看后提交。",409)
    if status not in TRANSITIONS[row["status"]]:
        raise WorkflowError("当前状态不支持此操作；已结案告警需先重新打开。",409)
    conn.execute("UPDATE security_alert_groups SET status=?,version=version+1 WHERE id=?",(status,group_id))
    conn.execute("UPDATE alerts SET status=? WHERE id IN (SELECT alert_id FROM security_alert_members WHERE group_id=?)",(status,group_id))
    conn.execute("""INSERT INTO alert_action_history(group_id,previous_status,new_status,note,actor,kind,created_at,version)
        VALUES(?,?,?,?,?,'manual',?,?)""", (group_id,row["status"],status,note.strip(),actor,now,version+1))
    return detail(conn,group_id)
