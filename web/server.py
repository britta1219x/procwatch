"""ProcWatch Web 控制台的最小后端：SQLite + 标准库 HTTP 服务。"""

from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
import json
import os
import sqlite3
import math
import ipaddress
import secrets
import threading
import time
import re
import ssl
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlparse
import ai_diagnosis
import alert_workflow
import audit_query
import collector_health
import rule_governance
import process_evidence
import console_auth
import web_transport
import ingest_tokens

ROOT = Path(__file__).parent
DB = ROOT / "data" / "procwatch.db"
INGEST_TOKEN = os.environ.get("PROCWATCH_INGEST_TOKEN", "procwatch-dev-token")
# Legacy feature-test fixture only. Production never falls back to this value.
TOKEN_STORE = ROOT / 'private' / 'ingest-tokens.json'
LISTEN_HOST = os.environ.get("PROCWATCH_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("PROCWATCH_PORT", "8000"))
AI_CONFIG = ROOT / "ai_config.json"
AI_CSRF = secrets.token_urlsafe(32)
ACTION_CSRF = secrets.token_urlsafe(32)
RULE_CSRF = secrets.token_urlsafe(32)
AUTH = console_auth.Auth()
AI_LOCK = threading.Lock()
AI_LAST_CALL = 0.0


def connect():
    DB.parent.mkdir(exist_ok=True)
    return sqlite3.connect(DB, timeout=10)


def now_text():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def ensure_column(conn, table, name, definition):
    columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    if name not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def init_db():
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                happened_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                pid INTEGER NOT NULL,
                ppid INTEGER,
                uid INTEGER,
                username TEXT,
                process_name TEXT,
                command_path TEXT,
                target TEXT,
                risk_level TEXT NOT NULL DEFAULT 'low'
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'unhandled',
                created_at TEXT NOT NULL,
                UNIQUE(event_id, rule_name),
                FOREIGN KEY(event_id) REFERENCES events(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_key TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            )
        """)
        alert_workflow.init_schema(conn)
        conn.execute('''CREATE TABLE IF NOT EXISTS collector_status(
            host_id TEXT PRIMARY KEY,collected_at TEXT NOT NULL,
            received_at TEXT NOT NULL,status_json TEXT NOT NULL)''')
        ensure_column(conn, 'collector_status', 'transport', "TEXT NOT NULL DEFAULT 'unknown'")
        ensure_column(conn, 'collector_status', 'token_id', "TEXT NOT NULL DEFAULT 'unknown'")
        ensure_column(conn, "events", "host_id", "TEXT")
        ensure_column(conn, "events", "event_uid", "TEXT")
        ensure_column(conn, "events", "source", "TEXT NOT NULL DEFAULT 'demo'")
        ensure_column(conn, 'events', 'process_snapshot_json', 'TEXT')
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_events_uid ON events(event_uid)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_host_pid_time ON events(host_id, pid, happened_at)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS hosts (
                host_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                ip_address TEXT,
                os_name TEXT,
                kernel_version TEXT,
                agent_version TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS host_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id TEXT NOT NULL,
                collected_at TEXT NOT NULL,
                cpu_percent REAL NOT NULL,
                memory_percent REAL NOT NULL,
                disk_percent REAL NOT NULL,
                load1 REAL NOT NULL,
                net_rx_bytes INTEGER NOT NULL,
                net_tx_bytes INTEGER NOT NULL,
                process_count INTEGER NOT NULL,
                top_processes_json TEXT NOT NULL DEFAULT '[]',
                FOREIGN KEY(host_id) REFERENCES hosts(host_id)
            )
        """)
        ensure_column(conn, 'hosts', 'last_metrics_transport', "TEXT NOT NULL DEFAULT 'unknown'")
        ensure_column(conn, 'hosts', 'last_metrics_received_at', 'TEXT')
        ensure_column(conn, 'hosts', 'last_events_transport', "TEXT NOT NULL DEFAULT 'unknown'")
        ensure_column(conn, 'hosts', 'last_events_received_at', 'TEXT')
        ensure_column(conn, 'hosts', 'last_metrics_token_id', "TEXT NOT NULL DEFAULT 'unknown'")
        ensure_column(conn, 'hosts', 'last_events_token_id', "TEXT NOT NULL DEFAULT 'unknown'")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_metrics_host_time ON host_metrics(host_id, collected_at DESC)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS resource_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id TEXT NOT NULL,
                metric_key TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                value REAL NOT NULL,
                threshold REAL NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                resolved_at TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_resource_alerts_status ON resource_alerts(status, last_seen_at DESC)")
        conn.execute("""CREATE TABLE IF NOT EXISTS ai_diagnoses (
            id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER NOT NULL,
            evidence_hash TEXT NOT NULL, created_at TEXT NOT NULL,
            evidence_json TEXT NOT NULL, result_json TEXT NOT NULL,
            UNIQUE(alert_id, evidence_hash)
        )""")
        ensure_column(conn, "resource_alerts", "peak_value", "REAL")
        ensure_column(conn, "resource_alerts", "evidence_json", "TEXT NOT NULL DEFAULT '{}'")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS application_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT NOT NULL,
                service_name TEXT NOT NULL, collected_at TEXT NOT NULL,
                up INTEGER NOT NULL, metrics_json TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_app_host_service ON application_metrics(host_id, service_name, id DESC)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS application_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT NOT NULL,
                service_name TEXT NOT NULL, metric_key TEXT NOT NULL,
                rule_name TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
                detail TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, resolved_at TEXT
            )
        """)
        conn.executemany("""
            INSERT OR IGNORE INTO rules (rule_key, name, description, severity)
            VALUES (?, ?, ?, ?)
        """, [
            ("sensitive_file", "敏感文件访问", "检测 /etc/shadow、/etc/sudoers 等敏感配置文件的访问行为。", "high"),
            ("outbound_connection", "外连行为审计", "记录进程对外发起的网络连接，用于辅助排查异常外联。", "medium"),
        ])
        rule_governance.init_schema(conn)
        ensure_column(conn, 'alerts', 'rule_key', 'TEXT')
        ensure_column(conn, 'alerts', 'rule_version', 'INTEGER')
        count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        if not count:
            now = datetime.now()
            samples = [
                (now, "execve", 2180, 1002, 0, "root", "bash", "/usr/bin/bash", "/usr/bin/curl", "low"),
                (now - timedelta(seconds=48), "openat", 2184, 2180, 1001, "developer", "cat", "/usr/bin/cat", "/etc/shadow", "high"),
                (now - timedelta(minutes=2), "connect", 2185, 2180, 0, "root", "curl", "/usr/bin/curl", "203.0.113.8:443", "medium"),
                (now - timedelta(minutes=3), "execve", 2190, 1, 0, "root", "systemctl", "/usr/bin/systemctl", "restart nginx", "low"),
            ]
            conn.executemany("""
                INSERT INTO events (happened_at,event_type,pid,ppid,uid,username,process_name,command_path,target,risk_level)
                VALUES (?,?,?,?,?,?,?,?,?,?)
            """, [(x[0].isoformat(timespec="seconds"), *x[1:]) for x in samples])
        generate_alerts(conn)


def upsert_host(conn, host, ip_address):
    host_id = str(host.get("host_id") or host.get("hostname") or "").strip()[:128]
    hostname = str(host.get("hostname") or host_id).strip()[:128]
    if not host_id or not hostname:
        raise ValueError("host_id 和 hostname 不能为空")
    seen_at = now_text()
    conn.execute("""
        INSERT INTO hosts (host_id, hostname, ip_address, os_name, kernel_version,
                           agent_version, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(host_id) DO UPDATE SET
            hostname=excluded.hostname,
            ip_address=excluded.ip_address,
            os_name=excluded.os_name,
            kernel_version=excluded.kernel_version,
            agent_version=excluded.agent_version,
            last_seen=excluded.last_seen
    """, (
        host_id, hostname, ip_address,
        str(host.get("os_name") or "")[:200],
        str(host.get("kernel_version") or "")[:200],
        str(host.get("agent_version") or "")[:50],
        seen_at, seen_at,
    ))
    return host_id


def event_risk(event_type, target, supplied):
    if supplied in {"low", "medium", "high"}:
        return supplied
    if event_type in {"openat", "file_write"} and any(
            marker in target for marker in ("/etc/shadow", "/etc/sudoers", "authorized_keys", "/etc/cron", "/etc/systemd")):
        return "high"
    if event_type == "connect":
        return "medium"
    return "low"


RESOURCE_RULES = (
    ("cpu_percent", "CPU 高负载", "high", 85.0, "CPU 使用率"),
    ("memory_percent", "内存高占用", "high", 90.0, "内存使用率"),
    ("disk_percent", "磁盘空间不足", "medium", 85.0, "磁盘使用率"),
)


def evaluate_resource_alerts(conn, host_id, metrics, collected_at):
    """维护每台主机每项资源规则的一条活动告警，并在指标恢复后自动关闭。"""
    for metric_key, rule_name, severity, threshold, label in RESOURCE_RULES:
        value = float(metrics[metric_key])
        active = conn.execute("""
            SELECT id, peak_value FROM resource_alerts
            WHERE host_id = ? AND metric_key = ? AND status = 'active'
            ORDER BY id DESC LIMIT 1
        """, (host_id, metric_key)).fetchone()
        detail = f"主机 {host_id} 的{label}为 {value:.1f}%，阈值为 {threshold:.1f}%。"
        if value >= threshold:
            evidence = json.dumps({
                "collected_at": collected_at, "cpu_count": metrics.get("cpu_count"),
                "load1": metrics.get("load1"), "top_processes": (metrics.get("top_processes") or [])[:10],
            }, ensure_ascii=False)
            if active:
                conn.execute("""
                    UPDATE resource_alerts
                    SET value = ?, detail = ?, last_seen_at = ?
                    WHERE id = ?
                """, (value, detail, collected_at, active[0]))
                if active[1] is None or value > active[1]:
                    conn.execute("UPDATE resource_alerts SET peak_value = ?, evidence_json = ? WHERE id = ?",
                                 (value, evidence, active[0]))
            else:
                conn.execute("""
                    INSERT INTO resource_alerts (
                        host_id, metric_key, rule_name, severity, title, detail,
                        value, threshold, created_at, last_seen_at, peak_value, evidence_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    host_id, metric_key, rule_name, severity,
                    f"{host_id}：{rule_name}", detail,
                    value, threshold, collected_at, collected_at, value, evidence,
                ))
        elif active:
            conn.execute("""
                UPDATE resource_alerts
                SET status = 'resolved', value = ?, detail = ?,
                    last_seen_at = ?, resolved_at = ?
                WHERE id = ?
            """, (value, detail, collected_at, collected_at, active[0]))


def validate_application(app):
    if not isinstance(app, dict):
        raise ValueError("application 必须是对象")
    service = str(app.get("service_name") or "").strip()[:128]
    if not service or not isinstance(app.get("up"), bool):
        raise ValueError("service_name 和布尔值 up 必填")
    result = {"service_name": service, "up": app["up"], "collected_at": now_text()}
    if not app["up"]:
        return result
    for key in ("service_pid", "window_seconds", "request_count", "login_attempts", "login_successes", "auth_failures", "server_errors"):
        value = app.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{key} 应为非负整数")
        result[key] = value
    if result["login_attempts"] != result["request_count"] or result["login_successes"] + result["auth_failures"] + result["server_errors"] > result["request_count"]:
        raise ValueError("登录计数不一致")
    for key in ("qps", "p95_ms", "error_rate", "login_success_rate"):
        value = app.get(key)
        if value is None and key != "qps" and result["request_count"] == 0:
            result[key] = None
            continue
        value = float(value)
        if not math.isfinite(value) or value < 0 or (key.endswith("rate") and value > 100):
            raise ValueError(f"{key} 超出范围")
        result[key] = value
    result["fault_active"] = bool(app.get("fault_active", False))
    return result


def evaluate_application_alerts(conn, host_id, app):
    checks = [("up", "登录服务不可用", "high", not app["up"],
               "Agent 无法访问登录服务指标接口。" if not app["up"] else "登录服务指标接口已恢复可访问。")]
    if app["up"] and app["request_count"] >= 5:
        checks.extend([
            ("p95_ms", "登录接口延迟升高", "medium", app["p95_ms"] >= 500, f"最近 60 秒 P95 为 {app['p95_ms']:.1f} ms，阈值 500 ms。"),
            ("error_rate", "登录服务错误率升高", "high", app["error_rate"] >= 5, f"最近 60 秒服务错误率为 {app['error_rate']:.1f}%，阈值 5%（仅 HTTP 5xx）。"),
            ("login_success_rate", "登录成功率下降", "medium", app["login_success_rate"] < 95, f"最近 60 秒登录成功率为 {app['login_success_rate']:.1f}%，目标不低于 95%；含密码错误与服务错误。"),
        ])
    for key, rule, severity, triggered, detail in checks:
        row = conn.execute("SELECT id FROM application_alerts WHERE host_id=? AND service_name=? AND metric_key=? AND status='active' LIMIT 1",
                           (host_id, app["service_name"], key)).fetchone()
        if triggered and row:
            conn.execute("UPDATE application_alerts SET detail=?, last_seen_at=? WHERE id=?", (detail, app["collected_at"], row[0]))
        elif triggered:
            conn.execute("""INSERT INTO application_alerts(host_id,service_name,metric_key,rule_name,severity,title,detail,created_at,last_seen_at)
                            VALUES(?,?,?,?,?,?,?,?,?)""",
                         (host_id, app["service_name"], key, rule, severity, f"{app['service_name']}：{rule}", detail, app["collected_at"], app["collected_at"]))
        elif row:
            conn.execute("UPDATE application_alerts SET status='resolved', detail=?, last_seen_at=?, resolved_at=? WHERE id=?",
                         (detail, app["collected_at"], app["collected_at"], row[0]))


def build_diagnosis(alert, correlation):
    """根据已采集证据生成规则式排查建议，不执行命令。"""
    app = correlation.get("application")
    processes = (alert.get("evidence") or {}).get("top_processes") or []
    resolved = alert["status"] == "resolved"
    result = {"method": "基于指标、进程快照与事件的规则分析",
              "state": "已恢复" if resolved else "待排查", "evidence": [], "steps": []}
    if alert["metric_key"] == "cpu_percent" and processes:
        p = processes[0]
        result["evidence"].append(f"峰值采样中 {p.get('name')}（PID {p.get('pid')}）CPU 占用 {p.get('cpu_percent', 0):.1f}%（单核口径）。")
        if app and app.get("request_count"):
            result["evidence"].append(f"服务 PID 与高占用进程一致：{app['service_name']} / {app['service_pid']}。")
            result["evidence"].append(f"附近业务采样 P95 {app['p95_ms']:.1f} ms，HTTP 5xx {app['error_rate']:.1f}%，登录成功率 {app['login_success_rate']:.1f}%。")
            if app.get("fault_active"):
                result["conclusion"] = "告警时登录服务启用了演示计算故障，且同一服务进程出现高 CPU 与登录性能下降。优先归因于该演示计算负载。"
                result["basis"] = "实验场景已知：服务在故障模式中增加 PBKDF2 计算，并注入部分 HTTP 503；实际采样与该机制一致。"
                result["evidence"].append("告警附近采样的 fault_active 为 true；这是历史标记，不代表当前仍在注入故障。")
            else:
                result["conclusion"] = "登录服务进程 CPU 占用升高，同时存在业务影响；具体代码或请求来源仍需验证。"
                result["basis"] = "服务 PID 与时间窗口匹配，可定位责任进程；无法仅由这些数据判断程序内部根因。"
            result["steps"] = [
                {"title": "核对服务状态", "purpose": "确认服务是否在线以及当前 PID。", "command": "systemctl status procwatch-login --no-pager", "kind": "只读检查"},
                {"title": "检查服务日志", "purpose": "核对异常时段的服务启动、退出或错误信息。", "command": "journalctl -u procwatch-login -n 50 --no-pager", "kind": "只读检查"},
            ]
            if app.get("fault_active") and not resolved:
                result["steps"].append({"title": "结束演示故障并验证业务恢复", "purpose": "在 Rocky 的 ~/procwatch-agent 中手动执行，随后观察 60 秒窗口指标。",
                                        "command": "python3 demo_login.py fault --seconds 0\npython3 demo_login.py load --seconds 80 --concurrency 4", "kind": "演示恢复操作"})
            elif resolved:
                result["steps"].append({"title": "核对业务是否恢复", "purpose": "CPU 告警已恢复；打开应用与业务页确认 P95、错误率和登录成功率。CPU 恢复不代表业务一定恢复。", "command": "", "kind": "页面核验"})
        else:
            result["conclusion"] = "已定位高 CPU 进程，尚缺少匹配的应用证据，不能确定业务影响与内部原因。"
            result["basis"] = "进程快照用于责任定位；关联事件提供行为线索。"
            result["steps"] = [{"title": "核对命令与父进程", "purpose": "结合快照判断是否为主动压测、正常批处理或意外工作负载，再查看对应应用日志。", "command": "", "kind": "人工排查"}]
    else:
        result["conclusion"] = "目前证据不足，尚不能生成具体原因判断。"
        result["basis"] = "需要补充故障时的进程、应用指标与日志。"
    return result


def correlate_resource_events(conn, alert):
    """同主机、有限时间窗、快照 PID/父 PID 匹配；只输出关联线索。"""
    evidence = alert.get("evidence") or {}
    processes = evidence.get("top_processes") or []
    # 排查业务进程，避免采集器自身的例行读取淹没时间线。
    candidates = [p for p in processes if float(p.get("cpu_percent", 0)) >= 20
                  and not any(name in str(p.get("command_line", ""))
                              for name in ("rocky_agent.py", "ebpf_bridge.py"))]
    if alert["metric_key"] != "cpu_percent" or not candidates:
        return {"events": [], "total": 0, "findings": [],
                "note": "缺少高 CPU 进程快照，无法关联行为。"}
    process_ids = {int(p["pid"]) for p in candidates if int(p.get("pid", 0)) > 0}
    parent_ids = {int(p["ppid"]) for p in candidates if int(p.get("ppid", 0)) > 1}
    ids = sorted(process_ids | parent_ids)
    if not ids:
        return {"events": [], "total": 0, "findings": [], "note": "没有可关联的进程 ID。"}
    try:
        start = datetime.fromisoformat(alert["created_at"])
        peak = datetime.fromisoformat(evidence.get("collected_at") or alert["created_at"])
        window_start = (start - timedelta(minutes=2)).isoformat()
        window_end = (peak + timedelta(seconds=30)).isoformat()
    except (TypeError, ValueError):
        return {"events": [], "total": 0, "findings": [], "note": "告警时间无效，无法关联行为。"}
    placeholders = ",".join("?" for _ in ids)
    where = f"""host_id = ? AND source = 'ebpf' AND pid IN ({placeholders})
                AND julianday(happened_at) >= julianday(?)
                AND julianday(happened_at) <= julianday(?)"""
    args = [alert["host_id"], *ids, window_start, window_end]
    total = conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", args).fetchone()[0]
    rows = conn.execute(f"SELECT * FROM events WHERE {where} ORDER BY julianday(happened_at), id LIMIT 50", args).fetchall()
    events = []
    for row in rows:
        item = dict(row)
        item["relation"] = "高占用进程" if item["pid"] in process_ids else "父进程"
        events.append(item)
    findings = []
    groups = {}
    for process in candidates:
        parent = int(process.get("ppid", 0))
        if parent > 1:
            groups.setdefault(parent, []).append(process)
    for parent, children in groups.items():
        if len(children) >= 2:
            findings.append(f"{len(children)} 个高 CPU 进程来自同一父进程 PID {parent}，优先检查该父进程启动的并行任务。")
    for event in events:
        if event["relation"] == "父进程" and event["event_type"] == "execve":
            findings.append(f"父进程 PID {event['pid']} 在 {event['happened_at']} 发起了 {event['target']} 的执行请求。")
            break
    findings.append(f"在同一主机的时间窗内，匹配到 {total} 条高占用进程或父进程的 eBPF 事件。")
    app_row = conn.execute("""SELECT * FROM application_metrics WHERE host_id=? AND up=1
                              AND ABS(julianday(collected_at)-julianday(?))*86400 <= 15
                              ORDER BY ABS(julianday(collected_at)-julianday(?)),id DESC LIMIT 1""",
                           (alert["host_id"], peak.isoformat(), peak.isoformat())).fetchone()
    application = None
    if app_row:
        app = json.loads(app_row["metrics_json"])
        if app.get("service_pid") in process_ids:
            application = {"service_name": app_row["service_name"], "collected_at": app_row["collected_at"], **app}
            if app.get("request_count", 0):
                findings.append(f"高占用进程 PID {app['service_pid']} 对应登录服务；附近采样的 60 秒窗口 P95 为 {app['p95_ms']:.1f} ms，服务错误率 {app['error_rate']:.1f}%，登录成功率 {app['login_success_rate']:.1f}%。")
            else:
                findings.append(f"高占用进程 PID {app['service_pid']} 对应登录服务，但附近应用采样没有已完成请求。")
    return {"events": events, "total": total, "findings": findings, "application": application,
            "window_start": window_start, "window_end": window_end,
            "note": "按主机、PID/父 PID 和时间关联；时间接近不证明因果。未匹配不代表没有行为，进程可能早于时间窗启动或事件未被采集。PID 重用也可能影响关联。"}


def generate_alerts(conn, event_ids=None):
    """新接收事件按当时的规则版本评价一次；停用/再启用不回放历史。"""
    conn.row_factory = sqlite3.Row
    if event_ids is not None:
        events = conn.execute('SELECT * FROM events WHERE id IN ('+','.join('?' for _ in event_ids)+')',event_ids).fetchall() if event_ids else []
    else:
        events = conn.execute('''SELECT e.* FROM events e WHERE EXISTS(
            SELECT 1 FROM rules r WHERE NOT EXISTS(SELECT 1 FROM event_rule_evaluations v
            WHERE v.event_id=e.id AND v.rule_key=r.rule_key))''').fetchall()
    rules = [dict(r) for r in conn.execute('SELECT * FROM rules')]
    stamp = now_text()
    for item in rules:
        config = json.loads(item['config_json'])
        for record in events:
            event = dict(record)
            if conn.execute('SELECT 1 FROM event_rule_evaluations WHERE event_id=? AND rule_key=?',(event['id'],item['rule_key'])).fetchone():
                continue
            matched = rule_governance.match(item['rule_key'],config,event)
            decision = 'disabled' if not item['enabled'] else 'match' if matched else 'no_match'
            conn.execute('INSERT INTO event_rule_evaluations VALUES(?,?,?,?,?)',
                         (event['id'],item['rule_key'],item['version'],decision,stamp))
            if decision != 'match':
                continue
            if item['rule_key'] == 'sensitive_file':
                title = '检测到敏感文件访问'
                message = f"用户 {event['username']}（UID {event['uid']}）通过 {event['process_name']} 访问 {event['target']}。"
            else:
                title = '检测到网络外连'
                message = f"进程 {event['process_name']}（PID {event['pid']}）连接至 {event['target']}。"
            conn.execute('''INSERT OR IGNORE INTO alerts(event_id,rule_name,severity,title,detail,created_at,rule_key,rule_version)
                VALUES(?,?,?,?,?,?,?,?)''',(event['id'],item['name'],item['severity'],title,message,event['happened_at'],item['rule_key'],item['version']))
    alert_workflow.group_pending(conn, now_text())


def resource_evidence(alert_id):
    with connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM resource_alerts WHERE id=?", (alert_id,)).fetchone()
        if not row:
            return None
        result = dict(row)
        result["evidence"] = json.loads(result.pop("evidence_json"))
        result["correlation"] = correlate_resource_events(conn, result)
    return result


def cached_ai(alert_id, evidence_hash):
    with connect() as conn:
        row = conn.execute("SELECT result_json FROM ai_diagnoses WHERE alert_id=? AND evidence_hash=?", (alert_id, evidence_hash)).fetchone()
    return json.loads(row[0]) if row else None


class Handler(SimpleHTTPRequestHandler):
    def is_https(self):
        return isinstance(self.connection, ssl.SSLSocket)

    def expected_origin(self):
        return ('https://' if self.is_https() else 'http://') + self.headers.get('Host', '')

    def session_cookie(self, token='', clear=False):
        return (console_auth.COOKIE + '=' + token + '; Path=/; HttpOnly; SameSite=Strict; Max-Age='
                + str(0 if clear else console_auth.ABSOLUTE_SECONDS) + ('; Secure' if self.is_https() else ''))

    def transport_gate(self):
        mode = getattr(self.server, 'transport_mode', 'off')
        if self.is_https() or mode == 'off': return True
        path = urlparse(self.path).path
        if mode == 'migration' and self.command == 'POST' and path in {
                '/api/ingest/collector', '/api/ingest/application', '/api/ingest/events', '/api/ingest/metrics'}:
            return True  # Temporary legacy ingestion only; authenticated by its own token below.
        if self.command in ('GET', 'HEAD') and not path.startswith('/api/') and self.local_page_request():
            self.send_response(303)
            self.send_header('Location', 'https://127.0.0.1:' + str(self.server.https_port) + '/')
            self.send_header('Content-Length', '0'); self.end_headers()
        else:
            self.send_json({'error': '此接口要求 HTTPS；不会通过重定向转发上报凭据。', 'code': 'https_required'}, 426)
        return False

    def __init__(self, *args, **kwargs):
        # Pin the static root, independent of process working directory.
        super().__init__(*args, directory=str(ROOT / 'static'), **kwargs)

    def end_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header('Cache-Control', 'no-store')
        super().end_headers()

    def list_directory(self, path):
        self.send_error(404)
        return None

    def log_request(self, code='-', size='-'):
        # Never log query strings, request bodies, cookies or Authorization headers.
        self.log_message('"%s %s" %s %s', self.command, urlparse(self.path).path, str(code), str(size))

    def console_user(self):
        return AUTH.current(self.headers.get('Cookie', ''))

    def require_console(self, admin=False):
        if not self.local_page_request():
            self.send_json({'error': '控制台仅限 Mac 本机访问；Agent 请使用上报接口。'}, 403)
            return False
        try:
            self.user = self.console_user()
        except (console_auth.AuthError, OSError):
            self.send_json({'error': '账号配置不可用，请在 Mac 终端修复。', 'code': 'auth_unavailable'}, 503)
            return False
        if not self.user:
            if urlparse(self.path).path.startswith('/api/'):
                self.send_json({'error': '请先登录控制台。', 'code': 'login_required'}, 401)
            else:
                self.send_response(303); self.send_header('Location', '/login.html'); self.send_header('Content-Length', '0'); self.end_headers()
            return False
        if admin and self.user['role'] != 'admin':
            self.send_json({'error': '此操作需要管理员账号。', 'code': 'admin_required'}, 403)
            return False
        return True

    def csrf_for(self, kind):
        return self.user['csrf'][kind]

    def same_origin(self):
        return self.headers.get('Origin') == self.expected_origin()

    def auth_get(self):
        if not self.local_page_request():
            self.send_json({'error': '登录仅限 Mac 本机页面。'}, 403)
            return
        try:
            user = self.console_user()
            self.send_json({'configured': AUTH.configured(), 'authenticated': bool(user),
                            'username': user['username'] if user else None, 'role': user['role'] if user else None,
                            'logout_csrf': user['csrf']['logout'] if user else None,
                            'idle_seconds': console_auth.IDLE_SECONDS, 'absolute_seconds': console_auth.ABSOLUTE_SECONDS})
        except (console_auth.AuthError, OSError):
            self.send_json({'error': '账号配置不可用，请在 Mac 终端修复。'}, 503)

    def auth_post(self, path):
        if not self.local_page_request() or not self.same_origin():
            self.send_json({'error': '登录操作来源无效。'}, 403)
            return
        if path == '/api/auth/logout':
            if not self.require_console(): return
            if self.headers.get('X-ProcWatch-Logout-CSRF', '') != self.csrf_for('logout'):
                self.send_json({'error': '退出校验失败。'}, 403); return
            AUTH.logout(self.headers.get('Cookie', ''))
            self.send_json({'ok': True}, cookie=self.session_cookie(clear=True))
            return
        if (self.headers.get('Content-Type', '').split(';')[0] != 'application/json'
                or self.headers.get('X-ProcWatch-Login') != '1'):
            self.send_json({'error': '登录请求格式无效。'}, 400); return
        try:
            payload = self.read_json(limit=4096)
            if not isinstance(payload, dict) or set(payload) != {'username', 'password'}:
                raise ValueError()
            if (not isinstance(payload['username'], str) or not isinstance(payload['password'], str)
                    or len(payload['username']) > 64 or len(payload['password']) > 256):
                raise ValueError()
            code, token, user = AUTH.login(payload['username'], payload['password'], self.headers.get('Cookie', ''))
            if code != 'ok':
                messages = {'not_configured': '请先在 Mac 终端创建管理员账号。',
                            'rate_limited': '登录尝试过于频繁，请约一分钟后重试。',
                            'invalid_credentials': '账号或密码无效。'}
                self.send_json({'error': messages[code], 'code': code}, 429 if code == 'rate_limited' else 503 if code == 'not_configured' else 401)
                return
            self.send_json({'ok': True, 'username': user['username'], 'role': user['role']},
                           cookie=self.session_cookie(token))
        except console_auth.AuthError:
            self.send_json({'error': '账号配置不可用，请在 Mac 终端修复。'}, 503)
        except (ValueError, TypeError):
            self.send_json({'error': '登录请求无效。'}, 400)
        except OSError:
            self.send_json({'error': '账号配置不可读取。'}, 503)

    def do_HEAD(self):
        if not self.transport_gate(): return
        path = urlparse(self.path).path
        if path not in ('/login.html', '/login.js', '/style.css', '/auth.css') and not self.require_console():
            return
        if not self.local_page_request():
            self.send_error(403); return
        if path.startswith('/api/'):
            self.send_error(405); return
        return super().do_HEAD()

    def send_json(self, value, status=200, cookie=None):
        body = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def read_json(self, limit=1024 * 1024):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Content-Length 无效") from exc
        if length <= 0 or length > limit:
            raise ValueError("请求体为空或超过 1 MiB")
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("请求体不是有效 JSON") from exc

    def ingest_authorized(self):
        auths=self.headers.get_all('Authorization',[])
        extras=self.headers.get_all('X-ProcWatch-Token',[])
        if len(auths)>1 or len(extras)>1:return False
        auth=auths[0] if auths else ''
        extra=extras[0] if extras else ''
        if auth and not auth.startswith('Bearer '):return False
        token=auth[7:] if auth else extra
        if not token.isascii() or not extra.isascii():return False
        if auth and extra and not secrets.compare_digest(token,extra):return False
        self.ingest_token_id=ingest_tokens.match(token,TOKEN_STORE)
        return self.ingest_token_id is not None

    def require_ingest_auth(self):
        try:
            if self.ingest_authorized():return True
        except ingest_tokens.TokenError:
            self.send_json({'error':'上报鉴权配置不可用'},503)
            return False
        self.send_json({"error": "上报令牌无效"}, 401)
        return False

    def local_page_request(self):
        # HTTP 控制台只在回环地址登录；拒绝 LAN/伪造 Host，不能当作 TLS 的替代。
        try:
            host = urlparse("http://" + self.headers.get("Host", ""))
            return (ipaddress.ip_address(self.client_address[0]).is_loopback
                    and host.hostname in {"127.0.0.1", "localhost", "::1"}
                    and host.port == self.server.server_port)
        except ValueError:
            return False

    def ai_status(self):
        try:
            result = ai_diagnosis.public_status(ai_diagnosis.read_config(AI_CONFIG))
        except ai_diagnosis.AIError as exc:
            result = {"configured": False, "message": str(exc), "code": exc.code}
        result["local_only"] = True
        if self.local_page_request() and self.user['role'] == 'admin':
            result["csrf_token"] = self.csrf_for('ai')
        return result

    def post_ai(self, alert_id):
        global AI_LAST_CALL
        origin = self.headers.get("Origin")
        if (not self.local_page_request() or self.headers.get("X-ProcWatch-AI-CSRF") != self.csrf_for('ai')
                or (origin and origin != self.expected_origin())):
            self.send_json({"error": "AI 调用仅限本机页面手动确认。", "code": "forbidden"}, 403)
            return
        try:
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                raise ValueError("必须提交 JSON")
            payload = self.read_json()
            if not isinstance(payload, dict) or payload.get("consent") is not True:
                raise ValueError("需要确认发送证据")
            alert = resource_evidence(alert_id)
            if not alert:
                self.send_json({"error": "告警不存在"}, 404)
                return
            bundle = ai_diagnosis.evidence_bundle(alert)
            digest = ai_diagnosis.fingerprint(bundle)
            if payload.get("evidence_hash") != digest:
                self.send_json({"error": "告警证据已变化，请重新预览并确认。", "code": "evidence_changed"}, 409)
                return
            saved = cached_ai(alert_id, digest)
            if saved:
                self.send_json({**saved, "cached": True})
                return
            config = ai_diagnosis.read_config(AI_CONFIG)
            if not ai_diagnosis.public_status(config)["configured"]:
                raise ai_diagnosis.AIError("not_configured", "AI 未配置；未调用真实模型。", 503)
            if not AI_LOCK.acquire(blocking=False):
                raise ai_diagnosis.AIError("busy", "已有 AI 分析在运行，请稍后。", 429)
            try:
                if AI_LAST_CALL and time.monotonic() - AI_LAST_CALL < 30:
                    raise ai_diagnosis.AIError("rate_limited", "两次模型调用至少间隔 30 秒。", 429)
                AI_LAST_CALL = time.monotonic()
                result = {**ai_diagnosis.diagnose(config, bundle), "created_at": now_text(), "evidence_hash": digest}
                with connect() as conn:
                    conn.execute("INSERT OR IGNORE INTO ai_diagnoses(alert_id,evidence_hash,created_at,evidence_json,result_json) VALUES(?,?,?,?,?)",
                                 (alert_id, digest, result["created_at"], json.dumps(bundle, ensure_ascii=False), json.dumps(result, ensure_ascii=False)))
            finally:
                AI_LOCK.release()
            self.send_json(result)
        except ai_diagnosis.AIError as exc:
            self.send_json({"error": str(exc), "code": exc.code}, exc.status)
        except (ValueError, TypeError):
            self.send_json({"error": "AI 分析请求格式无效。", "code": "invalid_request"}, 400)

    def do_GET(self):
        if not self.transport_gate(): return
        path = urlparse(self.path).path
        if path == '/api/ingest/health':
            if not self.is_https():
                self.send_json({'error': '连接核验只接受 HTTPS'}, 426); return
            if not self.require_ingest_auth(): return
            self.send_json({'ok': True, 'transport': 'https'}); return
        if path == '/api/auth/session':
            self.auth_get(); return
        if path in ('/login.html', '/login.js', '/style.css', '/auth.css'):
            if not self.local_page_request():
                self.send_error(403); return
            return super().do_GET()
        if not self.require_console(): return
        if path == '/api/rule-actions/status':
            allowed = self.user['role'] == 'admin'
            self.send_json({'allowed':allowed,'csrf_token':self.csrf_for('rule') if allowed else None})
            return
        rule_detail = re.fullmatch(r'/api/rules/(\d+)',path)
        if rule_detail:
            try:
                with connect() as conn:
                    self.send_json(rule_governance.detail(conn,int(rule_detail[1])))
            except rule_governance.RuleError as exc:
                self.send_json({'error':str(exc)},exc.status)
            return
        if path == '/api/collector/status':
            host_id=parse_qs(urlparse(self.path).query).get('host_id',[''])[0]
            with connect() as conn:
                conn.row_factory=sqlite3.Row
                row=conn.execute('SELECT * FROM collector_status WHERE host_id=?',(host_id,)).fetchone() if host_id else conn.execute('SELECT * FROM collector_status ORDER BY received_at DESC LIMIT 1').fetchone()
            if row is None:
                self.send_json({'error':'尚未收到该主机新版 Bridge 的采集状态'},404)
            else:
                self.send_json({'host_id':row['host_id'],**collector_health.view(json.loads(row['status_json']),row['received_at']),
                                'transport':row['transport'],'token_id':row['token_id']})
            return
        if path == '/api/audit/options':
            with connect() as conn:
                hosts = conn.execute("SELECT DISTINCT host_id FROM events WHERE host_id IS NOT NULL AND host_id != '' ORDER BY host_id").fetchall()
                sources = conn.execute("SELECT DISTINCT source FROM events WHERE source IS NOT NULL AND source != '' ORDER BY source").fetchall()
            self.send_json({'hosts':[r[0] for r in hosts], 'sources':[r[0] for r in sources],
                            'export_allowed':self.user['role'] == 'admin','export_limit':audit_query.EXPORT_LIMIT})
            return
        if path in ('/api/audit/events','/api/audit/export.csv'):
            export = path.endswith('.csv')
            if export and self.user['role'] != 'admin':
                self.send_json({'error':'审计导出需要本机管理员账号。'},403)
                return
            try:
                params = audit_query.parse(parse_qs(urlparse(self.path).query,keep_blank_values=True))
                with connect() as conn:
                    result = audit_query.read(conn,params,export=export)
                if not export:
                    self.send_json(result)
                else:
                    body = audit_query.csv_bytes(result['items'])
                    self.send_response(200)
                    self.send_header('Content-Type','text/csv; charset=utf-8')
                    self.send_header('Content-Disposition','attachment; filename="procwatch-audit-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'.csv"')
                    self.send_header('Content-Length',str(len(body)))
                    self.send_header('Cache-Control','no-store')
                    self.send_header('X-Content-Type-Options','nosniff')
                    self.send_header('X-ProcWatch-Event-Count',str(result['total']))
                    self.end_headers()
                    self.wfile.write(body)
            except audit_query.QueryError as exc:
                self.send_json({'error':str(exc)},exc.status)
            return
        if path == "/api/alert-actions/status":
            self.send_json({"local_only": True, "csrf_token": self.csrf_for('action') if self.user['role'] == 'admin' else None})
            return
        group_match = re.fullmatch(r"/api/security-alert-groups/(\d+)",path)
        if group_match:
            try:
                offset = int(parse_qs(urlparse(self.path).query).get("offset",["0"])[0])
                if not 0 <= offset <= 1000000:
                    raise ValueError("offset 无效")
                with connect() as conn:
                    result = alert_workflow.detail(conn,int(group_match[1]),offset)
                self.send_json(result)
            except alert_workflow.WorkflowError as exc:
                self.send_json({"error":str(exc)},exc.status)
            except ValueError:
                self.send_json({"error":"分页参数无效"},400)
            return
        if path == "/api/ai/status":
            self.send_json(self.ai_status())
            return
        ai_match = re.fullmatch(r"/api/resource-alerts/(\d+)/ai-evidence", path)
        if ai_match:
            alert_id = int(ai_match[1])
            alert = resource_evidence(alert_id)
            if not alert:
                self.send_json({"error": "告警不存在"}, 404)
                return
            bundle = ai_diagnosis.evidence_bundle(alert)
            digest = ai_diagnosis.fingerprint(bundle)
            self.send_json({"evidence": bundle, "evidence_hash": digest, "ai": self.ai_status(), "saved": cached_ai(alert_id, digest)})
            return
        if urlparse(self.path).path == "/api/application/latest":
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT a.*,h.hostname FROM application_metrics a JOIN hosts h ON h.host_id=a.host_id ORDER BY a.id DESC LIMIT 1").fetchone()
                if not row:
                    self.send_json({"error": "尚未收到应用指标"}, 404)
                    return
                result = dict(row)
                result["metrics"] = json.loads(result.pop("metrics_json"))
                result["stale"] = (datetime.now().astimezone() - datetime.fromisoformat(result["collected_at"])).total_seconds() > 20
                rows = conn.execute("SELECT * FROM application_metrics WHERE host_id=? AND service_name=? ORDER BY id DESC LIMIT 60", (row["host_id"],row["service_name"])).fetchall()
                result["history"] = [{"collected_at":r["collected_at"], **json.loads(r["metrics_json"])} for r in reversed(rows)]
                alerts = conn.execute("SELECT * FROM application_alerts WHERE host_id=? AND service_name=? ORDER BY id DESC LIMIT 10", (row["host_id"],row["service_name"])).fetchall()
                result["alerts"] = [dict(a) for a in alerts]
                resource = conn.execute("SELECT * FROM host_metrics WHERE host_id=? ORDER BY id DESC LIMIT 1", (row["host_id"],)).fetchone()
                result["host_cpu"] = dict(resource) if resource else None
            self.send_json(result)
            return
        if self.path.startswith("/api/resource-alerts/"):
            alert_id = urlparse(self.path).path.rsplit("/", 1)[-1]
            if not alert_id.isdigit():
                self.send_json({"error": "无效告警编号"}, 400)
                return
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT * FROM resource_alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                self.send_json({"error": "告警不存在"}, 404)
                return
            result = dict(row)
            result["evidence"] = json.loads(result.pop("evidence_json"))
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                result["correlation"] = correlate_resource_events(conn, result)
            result["diagnosis"] = build_diagnosis(result, result["correlation"])
            processes = result["evidence"].get("top_processes", [])
            if result["metric_key"] == "cpu_percent" and processes:
                leader = processes[0]
                result["analysis"] = f"采样时 CPU 占用最高的进程是 {leader.get('name', '-')}（PID {leader.get('pid', '-')}），占用 {leader.get('cpu_percent', 0):.1f}%（单核口径）。优先检查该进程的工作负载及其父进程。此结论为资源归因线索，不能单凭 CPU 占用认定程序故障或攻击。"
            else:
                result["analysis"] = "当前证据不足以定位具体原因。需要结合应用日志、资源变化和进程行为进一步排查。"
            self.send_json(result)
            return
        if self.path == "/api/summary":
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                event_total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                security_high = conn.execute("SELECT COUNT(*) FROM security_alert_groups WHERE severity='high' AND status IN ('unhandled','acknowledged')").fetchone()[0]
                resource_high = conn.execute("SELECT COUNT(*) FROM resource_alerts WHERE severity = 'high' AND status = 'active'").fetchone()[0]
                application_high = conn.execute("SELECT COUNT(*) FROM application_alerts WHERE severity='high' AND status='active'").fetchone()[0]
                active_rules = conn.execute("SELECT COUNT(*) FROM rules WHERE enabled = 1").fetchone()[0]
                type_rows = conn.execute("SELECT event_type, COUNT(*) AS count FROM events GROUP BY event_type").fetchall()
                recent_alerts = conn.execute("""
                    SELECT severity, title, detail, created_at FROM (
                        SELECT severity, title, detail, last_seen_at AS created_at FROM security_alert_groups
                        UNION ALL
                        SELECT severity, title, detail, created_at FROM resource_alerts
                        UNION ALL
                        SELECT severity, title, detail, created_at FROM application_alerts
                    ) ORDER BY created_at DESC LIMIT 3
                """).fetchall()
                online_since = (datetime.now().astimezone() - timedelta(seconds=90)).isoformat(timespec="seconds")
                online_hosts = conn.execute(
                    "SELECT COUNT(*) FROM hosts WHERE last_seen >= ?", (online_since,)
                ).fetchone()[0]
            self.send_json({
                "event_total": event_total,
                "high_alerts": security_high + resource_high + application_high,
                "active_rules": active_rules,
                "online_hosts": online_hosts,
                "types": {row["event_type"]: row["count"] for row in type_rows},
                "recent_alerts": [dict(row) for row in recent_alerts],
            })
            return
        if self.path == "/api/hosts":
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT * FROM hosts ORDER BY last_seen DESC").fetchall()
            self.send_json([dict(row) for row in rows])
            return
        if self.path.startswith("/api/metrics/latest"):
            query = parse_qs(urlparse(self.path).query)
            host_id = query.get("host_id", [""])[0]
            sql = """
                SELECT m.*, h.hostname, h.ip_address, h.os_name, h.kernel_version,
                       h.agent_version, h.last_seen, h.last_metrics_transport, h.last_metrics_received_at,
                       h.last_events_transport, h.last_events_received_at
                FROM host_metrics m JOIN hosts h ON h.host_id = m.host_id
            """
            values = []
            if host_id:
                sql += " WHERE m.host_id = ?"
                values.append(host_id)
            # 以服务端写入顺序判断“最新”，避免 Agent 时钟偏差或演示数据
            # 的未来时间戳遮住刚收到的真实指标。
            sql += " ORDER BY m.id DESC LIMIT 1"
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute(sql, values).fetchone()
            if not row:
                self.send_json({"error": "暂无资源指标"}, 404)
                return
            result = dict(row)
            result["top_processes"] = json.loads(result.pop("top_processes_json") or "[]")
            self.send_json(result)
            return
        if self.path.startswith("/api/metrics/history"):
            query = parse_qs(urlparse(self.path).query)
            host_id = query.get("host_id", [""])[0]
            try:
                limit = min(max(int(query.get("limit", ["60"])[0]), 1), 500)
            except ValueError:
                limit = 60
            sql = "SELECT * FROM host_metrics"
            values = []
            if host_id:
                sql += " WHERE host_id = ?"
                values.append(host_id)
            sql += " ORDER BY id DESC LIMIT ?"
            values.append(limit)
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(sql, values).fetchall()
            self.send_json([dict(row) for row in rows])
            return
        if self.path.startswith("/api/events"):
            query = parse_qs(urlparse(self.path).query)
            event_type = query.get("type", [""])[0]
            risk_level = query.get("risk", [""])[0]
            keyword = query.get("q", [""])[0].strip()
            sql = "SELECT * FROM events"
            conditions, values = [], []
            if event_type:
                conditions.append("event_type = ?")
                values.append(event_type)
            if risk_level:
                conditions.append("risk_level = ?")
                values.append(risk_level)
            if keyword:
                conditions.append("(process_name LIKE ? OR target LIKE ? OR username LIKE ?)")
                values.extend([f"%{keyword}%"] * 3)
            if conditions:
                sql += " WHERE " + " AND ".join(conditions)
            sql += " ORDER BY happened_at DESC LIMIT 100"
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(sql, values).fetchall()
            self.send_json([dict(r) for r in rows])
            return
        if path == "/api/alerts":
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("""
                    SELECT * FROM (
                        SELECT 'security-group-' || id AS alert_id,
                               rule_name,severity,title,detail,status,first_seen_at AS created_at,
                               event_type,process_name,target,host_id,'security' AS alert_source,
                               occurrence_count,last_seen_at,version
                        FROM security_alert_groups
                        UNION ALL
                        SELECT 'resource-' || resource_alerts.id AS alert_id,
                               resource_alerts.rule_name, resource_alerts.severity,
                               resource_alerts.title, resource_alerts.detail,
                               resource_alerts.status,
                               resource_alerts.created_at,
                               'metric' AS event_type, '' AS process_name,
                               resource_alerts.metric_key || ' = ' || printf('%.1f%%', resource_alerts.value) AS target,
                               resource_alerts.host_id, 'resource' AS alert_source,
                               1 AS occurrence_count,last_seen_at,0 AS version
                        FROM resource_alerts
                        UNION ALL
                        SELECT 'application-' || id, rule_name, severity, title, detail,
                               status, created_at, 'application', service_name, service_name,
                               host_id, 'application',1,last_seen_at,0
                        FROM application_alerts
                    ) ORDER BY last_seen_at DESC,alert_id DESC LIMIT 100
                """).fetchall()
            self.send_json([dict(r) for r in rows])
            return
        if self.path == "/api/rules":
            with connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT * FROM rules ORDER BY id").fetchall()
            self.send_json([rule_governance.public(dict(r)) for r in rows])
            return
        if self.path == "/":
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):
        if not self.transport_gate(): return
        path = urlparse(self.path).path
        if path in ('/api/auth/login', '/api/auth/logout'):
            self.auth_post(path); return
        ingest_paths = {'/api/ingest/collector', '/api/ingest/application', '/api/ingest/metrics', '/api/ingest/events'}
        if path not in ingest_paths and not self.require_console(admin=True): return
        # Exact path matching prevents query-string aliases from bypassing the console gate.
        if path in ingest_paths and self.path != path:
            self.send_json({'error': '上报接口不接受查询参数'}, 400); return
        rule_action = re.fullmatch(r'/api/rules/(\d+)/(preview|change)',urlparse(self.path).path)
        if rule_action:
            origin = self.headers.get('Origin')
            if (not self.local_page_request() or self.headers.get('X-ProcWatch-Rule-CSRF') != self.csrf_for('rule')
                    or (origin and origin != self.expected_origin())):
                self.send_json({'error':'规则预览与变更仅限 Mac 本机页面，经校验后操作。'},403)
                return
            try:
                if self.headers.get('Content-Type','').split(';')[0] != 'application/json':
                    raise rule_governance.RuleError('必须提交 JSON')
                payload = self.read_json()
                with connect() as conn:
                    if rule_action[2] == 'preview':
                        conn.execute('BEGIN')
                        result = rule_governance.preview(conn,int(rule_action[1]),payload,self.csrf_for('rule'))
                    else:
                        result = rule_governance.apply(conn,int(rule_action[1]),payload,self.csrf_for('rule'),now_text(),actor='控制台账号：' + self.user['username'])
                self.send_json(result)
            except rule_governance.RuleError as exc:
                self.send_json({'error':str(exc)},exc.status)
            except (TypeError,ValueError) as exc:
                self.send_json({'error':str(exc)},400)
            return
        if self.path == '/api/ingest/collector':
            if not self.require_ingest_auth():
                return
            try:
                payload=self.read_json()
                if not isinstance(payload,dict) or not isinstance(payload.get('host'),dict):
                    raise ValueError('host 格式无效')
                status=collector_health.validate(payload.get('collector'))
                host=payload['host']
                host_id=str(host.get('host_id') or host.get('hostname') or '').strip()[:128]
                if not host_id:
                    raise ValueError('host_id 不能为空')
                with connect() as conn:
                    if not conn.execute('SELECT 1 FROM hosts WHERE host_id=?',(host_id,)).fetchone():
                        upsert_host(conn,host,self.client_address[0])
                    # 状态心跳不覆盖资源 Agent 的版本与采集时间。
                    conn.execute('''INSERT INTO collector_status(host_id,collected_at,received_at,status_json,transport,token_id)
                        VALUES(?,?,?,?,?,?) ON CONFLICT(host_id) DO UPDATE SET
                        collected_at=excluded.collected_at,received_at=excluded.received_at,status_json=excluded.status_json,transport=excluded.transport,token_id=excluded.token_id''',
                        (host_id,status['collected_at'],now_text(),json.dumps(status,ensure_ascii=False),'https' if self.is_https() else 'http',self.ingest_token_id))
                self.send_json({'ok':True,'host_id':host_id},201)
            except (KeyError,TypeError,ValueError) as exc:
                self.send_json({'error':str(exc)},400)
            return
        group_match = re.fullmatch(r"/api/security-alert-groups/(\d+)/action",urlparse(self.path).path)
        if group_match:
            origin = self.headers.get("Origin")
            if (not self.local_page_request() or self.headers.get("X-ProcWatch-Action-CSRF") != self.csrf_for('action')
                    or (origin and origin != self.expected_origin())):
                self.send_json({"error":"告警处理仅限 Mac 本机页面操作。"},403)
                return
            try:
                if self.headers.get("Content-Type","").split(";")[0] != "application/json":
                    raise ValueError("必须提交 JSON")
                payload = self.read_json()
                with connect() as conn:
                    result = alert_workflow.act(conn,int(group_match[1]),payload,now_text(),actor='控制台账号：' + self.user['username'])
                self.send_json(result)
            except alert_workflow.WorkflowError as exc:
                self.send_json({"error":str(exc)},exc.status)
            except (ValueError,TypeError):
                self.send_json({"error":"请求格式无效"},400)
            return
        ai_match = re.fullmatch(r"/api/resource-alerts/(\d+)/ai-diagnose", urlparse(self.path).path)
        if ai_match:
            self.post_ai(int(ai_match[1]))
            return
        if self.path == "/api/ingest/application":
            if not self.require_ingest_auth():
                return
            try:
                payload = self.read_json()
                app = validate_application(payload.get("application"))
                with connect() as conn:
                    host_id = upsert_host(conn, payload.get("host") or {}, self.client_address[0])
                    conn.execute("INSERT INTO application_metrics(host_id,service_name,collected_at,up,metrics_json) VALUES(?,?,?,?,?)",
                                 (host_id,app["service_name"],app["collected_at"],int(app["up"]),json.dumps(app,ensure_ascii=False)))
                    evaluate_application_alerts(conn, host_id, app)
                self.send_json({"ok":True,"host_id":host_id},201)
            except (KeyError, TypeError, ValueError) as exc:
                self.send_json({"error": str(exc)},400)
            return
        if self.path == "/api/ingest/metrics":
            if not self.require_ingest_auth():
                return
            try:
                payload = self.read_json()
                host = payload.get("host") or {}
                metrics = payload.get("metrics") or {}
                with connect() as conn:
                    host_id = upsert_host(conn, host, self.client_address[0])
                    top_processes = metrics.get("top_processes") or []
                    collected_at = str(metrics.get("collected_at") or now_text())
                    conn.execute("""
                        INSERT INTO host_metrics (
                            host_id, collected_at, cpu_percent, memory_percent,
                            disk_percent, load1, net_rx_bytes, net_tx_bytes,
                            process_count, top_processes_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        host_id,
                        collected_at,
                        float(metrics["cpu_percent"]),
                        float(metrics["memory_percent"]),
                        float(metrics["disk_percent"]),
                        float(metrics.get("load1", 0)),
                        int(metrics.get("net_rx_bytes", 0)),
                        int(metrics.get("net_tx_bytes", 0)),
                        int(metrics.get("process_count", 0)),
                        json.dumps(top_processes[:10], ensure_ascii=False),
                    ))
                    evaluate_resource_alerts(conn, host_id, metrics, collected_at)
                    conn.execute('UPDATE hosts SET last_metrics_transport=?,last_metrics_received_at=?,last_metrics_token_id=? WHERE host_id=?',
                                 ('https' if self.is_https() else 'http', now_text(), self.ingest_token_id,host_id))
                self.send_json({"ok": True, "host_id": host_id}, 201)
            except (KeyError, TypeError, ValueError) as exc:
                self.send_json({"error": str(exc)}, 400)
            return

        if self.path == "/api/ingest/events":
            if not self.require_ingest_auth():
                return
            try:
                payload = self.read_json()
                host = payload.get("host") or {}
                events = payload.get("events")
                if events is None:
                    events = [payload.get("event") or {}]
                if not isinstance(events, list) or not 1 <= len(events) <= 500:
                    raise ValueError("events 必须包含 1～500 条事件")
                inserted = 0
                new_event_ids = []
                with connect() as conn:
                    host_id = upsert_host(conn, host, self.client_address[0])
                    for event in events:
                        if not isinstance(event,dict):
                            raise ValueError('事件须为对象')
                        process_snapshot=process_evidence.validate(event.get('process_snapshot'))
                        event_type = str(event.get("event_type") or "").strip()[:40]
                        if not event_type:
                            raise ValueError("event_type 不能为空")
                        target = str(event.get("target") or "")[:1024]
                        cursor = conn.execute("""
                            INSERT OR IGNORE INTO events (
                                happened_at, event_type, pid, ppid, uid, username,
                                process_name, command_path, target, risk_level,
                                host_id, event_uid, source, process_snapshot_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """, (
                            str(event.get("happened_at") or now_text()),
                            event_type,
                            int(event.get("pid", 0)),
                            int(event.get("ppid", 0)),
                            int(event.get("uid", 0)),
                            str(event.get("username") or "")[:128],
                            str(event.get("process_name") or "")[:256],
                            str(event.get("command_path") or "")[:1024],
                            target,
                            event_risk(event_type, target, event.get("risk_level")),
                            host_id,
                            str(event.get("event_uid") or "")[:128] or None,
                            str(event.get("source") or "ebpf")[:40],
                            json.dumps(process_snapshot,ensure_ascii=False) if process_snapshot is not None else None,
                        ))
                        inserted += cursor.rowcount
                        if cursor.rowcount:
                            new_event_ids.append(cursor.lastrowid)
                    generate_alerts(conn,new_event_ids)
                    conn.execute('UPDATE hosts SET last_events_transport=?,last_events_received_at=?,last_events_token_id=? WHERE host_id=?',
                                 ('https' if self.is_https() else 'http', now_text(), self.ingest_token_id,host_id))
                self.send_json({"ok": True, "received": len(events), "inserted": inserted}, 201)
            except (KeyError, TypeError, ValueError) as exc:
                self.send_json({"error": str(exc)}, 400)
            return

        prefix = "/api/rules/"
        if self.path.startswith(prefix) and self.path.endswith("/toggle"):
            rule_id = self.path[len(prefix):-len("/toggle")]
            if not rule_id.isdigit():
                self.send_json({"error": "无效规则编号"}, 400)
                return
            self.send_json({'error':'旧版直接切换入口已关闭；请在规则管理页预览，填写原因后提交。'},410)
            return
        self.send_json({"error": "未找到接口"}, 404)


def serve():
    settings = web_transport.settings(ROOT / 'private' / 'tls-settings.json')
    mode = settings['mode']
    context = web_transport.server_context(settings) if mode != 'off' else None
    if mode != 'off' and settings['https_port'] == LISTEN_PORT:
        raise ValueError('HTTP 与 HTTPS 不能使用相同端口')
    servers = []
    try:
        http = web_transport.WebServer(('127.0.0.1' if mode == 'strict' else LISTEN_HOST, LISTEN_PORT), Handler,
                                      transport_mode=mode, https_port=settings.get('https_port'))
        servers.append(http)
        if context:
            https = web_transport.WebServer((LISTEN_HOST, settings['https_port']), Handler, mode, settings['https_port'], context)
            servers.append(https)
        # Bind/validate every listener before changing DB or serving a legacy endpoint.
        ingest_tokens.read(TOKEN_STORE)
        init_db()
        if mode == 'off':
            print(f'ProcWatch HTTP 模式：http://127.0.0.1:{LISTEN_PORT}')
        else:
            print(f"ProcWatch HTTPS 控制台：https://127.0.0.1:{settings['https_port']} · 模式 {mode}")
            if mode == 'migration': print('迁移提醒：旧 HTTP 上报尚未关闭，不能声称链路已全部加密。')
        for item in servers[:-1]:
            threading.Thread(target=item.serve_forever, daemon=True).start()
        servers[-1].serve_forever()
    finally:
        for item in servers: item.server_close()


if __name__ == "__main__":
    serve()
