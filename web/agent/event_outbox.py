"""eBPF 用户态持久发送队列。只在确认完整批次后移除，不保证内核零漏采。"""
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
from datetime import datetime


def now():
    return datetime.now().astimezone().isoformat(timespec='seconds')


def _snapshot(conn):
    conn.row_factory=sqlite3.Row
    counters=dict(conn.execute('SELECT * FROM counters WHERE id=1').fetchone())
    counters.pop('id')
    queue=conn.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0),MIN(created_at) FROM outbox').fetchone()
    return {**counters,'pending':queue[0],'pending_bytes':queue[1],'oldest_pending_at':queue[2],
            'kernel_dropped':None}


def inspect(path):
    # 只读状态查看可与运行中的 Bridge 并存，不创建新队列。
    with sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True,timeout=5) as conn:
        conn.execute('BEGIN')
        return _snapshot(conn)


class Outbox:
    def __init__(self,path,max_events=10000,max_bytes=20*1024*1024):
        self.path=Path(path)
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        parent=self.path.parent.stat()
        if self.path.parent.is_symlink() or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise ValueError('队列目录必须由当前运行用户持有，且权限为 700。')
        self.lock=threading.RLock()
        self.max_events=max_events;self.max_bytes=max_bytes
        self.lock_fd=None;self.conn=None
        try:
            flags=os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0)
            self.lock_fd=os.open(str(self.path)+'.lock',flags,0o600)
            locked=os.fstat(self.lock_fd)
            if not stat.S_ISREG(locked.st_mode) or locked.st_uid!=os.geteuid():
                raise ValueError('队列锁文件类型或所有者无效')
            os.fchmod(self.lock_fd,0o600)
            fcntl.flock(self.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            fd=os.open(self.path,flags,0o600)
            try:
                opened=os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode) or opened.st_uid!=os.geteuid():
                    raise ValueError('队列文件类型或所有者无效')
                os.fchmod(fd,0o600)
            finally:
                os.close(fd)
            self.conn=sqlite3.connect(self.path,timeout=5,check_same_thread=False)
            self.conn.execute('PRAGMA journal_mode=WAL')
            self.conn.execute('PRAGMA synchronous=FULL')
            with self.conn:
                self.conn.execute('CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY AUTOINCREMENT,event_uid TEXT NOT NULL UNIQUE,payload TEXT NOT NULL,bytes INTEGER NOT NULL,created_at TEXT NOT NULL)')
                self.conn.execute('''CREATE TABLE IF NOT EXISTS counters(
                    id INTEGER PRIMARY KEY CHECK(id=1),received_total INTEGER NOT NULL DEFAULT 0,
                    acknowledged_total INTEGER NOT NULL DEFAULT 0,failed_attempts INTEGER NOT NULL DEFAULT 0,
                    dropped_capacity INTEGER NOT NULL DEFAULT 0,invalid_lines INTEGER NOT NULL DEFAULT 0,
                    last_success_at TEXT,last_error TEXT,created_at TEXT NOT NULL)''')
                self.conn.execute('INSERT OR IGNORE INTO counters(id,created_at) VALUES(1,?)',(now(),))
            # 目录私有；WAL/SHM 也不让其他用户读取原始审计记录。
            for suffix in ('-wal','-shm'):
                if Path(str(self.path)+suffix).exists():
                    os.chmod(str(self.path)+suffix,0o600)
        except Exception:
            self.close()
            raise

    def close(self):
        if self.conn is not None:
            self.conn.close();self.conn=None
        if self.lock_fd is not None:
            os.close(self.lock_fd);self.lock_fd=None

    def enqueue(self,host,event):
        payload=json.dumps({'host':host,'event':event},ensure_ascii=False,separators=(',',':'))
        size=len(payload.encode('utf-8'))
        with self.lock,self.conn:
            if self.conn.execute('SELECT 1 FROM outbox WHERE event_uid=?',(event['event_uid'],)).fetchone():
                return True
            self.conn.execute('UPDATE counters SET received_total=received_total+1 WHERE id=1')
            count,used=self.conn.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM outbox').fetchone()
            if count>=self.max_events or used+size>self.max_bytes:
                self.conn.execute('UPDATE counters SET dropped_capacity=dropped_capacity+1 WHERE id=1')
                return False  # 保留旧队列，丢弃新到达事件并显式计数。
            self.conn.execute('INSERT INTO outbox(event_uid,payload,bytes,created_at) VALUES(?,?,?,?)',
                              (event['event_uid'],payload,size,now()))
            return True

    def batch(self,limit=50,max_bytes=512*1024):
        with self.lock:
            rows=self.conn.execute('SELECT id,payload,bytes FROM outbox ORDER BY id LIMIT ?',(limit,)).fetchall()
        selected=[];host=None;size=0
        for row in rows:
            payload=json.loads(row[1])
            if host is not None and payload['host']!=host:
                break
            if size+row[2]>max_bytes:
                break
            host=payload['host'];size+=row[2]
            selected.append((row[0],payload['event']))
        return host,selected

    def acknowledge(self,ids):
        if not ids:
            return
        with self.lock,self.conn:
            cur=self.conn.execute('DELETE FROM outbox WHERE id IN ('+','.join('?' for _ in ids)+')',ids)
            self.conn.execute('UPDATE counters SET acknowledged_total=acknowledged_total+?,last_success_at=?,last_error=NULL WHERE id=1',(cur.rowcount,now()))

    def failure(self,category):
        with self.lock,self.conn:
            self.conn.execute('UPDATE counters SET failed_attempts=failed_attempts+1,last_error=? WHERE id=1',(category,))

    def invalid(self,count=1):
        with self.lock,self.conn:
            self.conn.execute('UPDATE counters SET invalid_lines=invalid_lines+? WHERE id=1',(count,))

    def snapshot(self):
        with self.lock:
            return {**_snapshot(self.conn),'max_events':self.max_events,'max_bytes':self.max_bytes}
