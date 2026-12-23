#!/usr/bin/env python3
"""启动 ProcWatch eBPF 监控器，将 JSON Lines 事件上报至 Web 控制台。"""

import argparse
import hashlib
import json
import os
import platform
import selectors
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler
from event_outbox import Outbox, inspect
from process_snapshot import snapshot
from secure_transport import request_json

VERSION = "0.4.0"
MAX_LINE = 65536


class LineDecoder:
    """按字节分帧，避免 TextIO 隐藏缓冲导致 selector 漏读同一批输出。"""
    def __init__(self,limit=MAX_LINE):
        self.limit=limit;self.buffer=b'';self.discarding=False

    def feed(self,chunk):
        lines=[];invalid=0
        parts=chunk.split(b'\n')
        for index,part in enumerate(parts):
            complete=index<len(parts)-1
            if self.discarding:
                if complete: self.discarding=False
                continue
            data=self.buffer+part;self.buffer=b''
            if len(data)>self.limit:
                invalid+=1
                if not complete: self.discarding=True
            elif not complete:
                self.buffer=data
            elif data.strip():
                lines.append(data)
        return lines,invalid

    def finish(self):
        invalid=int(bool(self.buffer.strip()))
        self.buffer=b'';self.discarding=False
        return invalid


def host_info(host_id):
    hostname = socket.gethostname()
    os_name = platform.system()
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_name = line.split("=", 1)[1].strip().strip('"')
                break
    except OSError:
        pass
    return {
        "host_id": host_id or hostname,
        "hostname": hostname,
        "os_name": os_name,
        "kernel_version": platform.release(),
        "agent_version": f"ebpf-bridge-{VERSION}",
    }


def load_users():
    """在 eBPF 探针启动前读取一次用户表，避免审计 /etc/passwd 形成反馈环。"""
    users = {}
    try:
        for line in Path("/etc/passwd").read_text(encoding="utf-8").splitlines():
            fields = line.split(":")
            if len(fields) >= 3:
                users[int(fields[2])] = fields[0]
    except (OSError, ValueError):
        pass
    return users


def enrich_event(event, host_id, users):
    if not isinstance(event,dict) or event.get('event_type') not in ('execve','openat'):
        raise ValueError('监控事件格式无效')
    if not {'pid','ppid','uid','process_name','target'} <= set(event):
        raise ValueError('监控事件缺少必要字段')
    for field in ('pid','ppid','uid'):
        value=event.get(field,0)
        if isinstance(value,bool) or not isinstance(value,int) or not 0<=value<=4294967295:
            raise ValueError('事件进程/用户编号无效')
    for field in ('process_name','command_path','target'):
        if not isinstance(event.get(field,''),str) or len(event.get(field,''))>4096:
            raise ValueError('事件文本字段无效')
    happened_at = datetime.now().astimezone().isoformat(timespec="microseconds")
    event["happened_at"] = happened_at
    event["source"] = "ebpf"
    uid = int(event.get("uid", 0))
    event["username"] = users.get(uid, str(uid))
    unique = "|".join([
        host_id, event.get("event_type", ""), str(event.get("pid", 0)),
        happened_at, event.get("target", ""),uuid.uuid4().hex,
    ])
    event["event_uid"] = hashlib.sha256(unique.encode()).hexdigest()[:32]
    if event['event_type']=='openat':
        # 与 command_path / ppid 分开保存，不把事后进程状态冒充内核事件字段。
        event['process_snapshot']=snapshot(event['pid'])
    return event


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return None


def post_json(server,path,token,payload):
    return request_json(server,path,token,payload,timeout=5)


def send_batch(outbox,server,token):
    host,batch=outbox.batch()
    if not batch:
        return False
    result=post_json(server,'/api/ingest/events',token,{'host':host,'events':[e for _,e in batch]})
    if (not isinstance(result,dict) or result.get('ok') is not True
            or type(result.get('received')) is not int or result['received']!=len(batch)
            or type(result.get('inserted')) is not int or not 0<=result['inserted']<=len(batch)):
        raise ValueError('未收到完整批次确认')
    outbox.acknowledge([row_id for row_id,_ in batch])
    return True


def category(exc):
    if isinstance(exc,HTTPError):
        return 'auth' if exc.code in (401,403) else 'http_'+str(exc.code)
    return 'transport' if isinstance(exc,(OSError,URLError)) else 'invalid_response'


def sender_loop(outbox,server,token,host,stop_event,probes,probe_lock,runtime_id):
    next_send=0.0;next_health=0.0;delay=1.0
    try:
        while not stop_event.is_set():
            current=time.monotonic()
            if current>=next_send:
                try:
                    sent=send_batch(outbox,server,token)
                    delay=1.0;next_send=time.monotonic()+(0 if sent else .5)
                except (OSError,HTTPError,URLError,ValueError) as exc:
                    error=category(exc);outbox.failure(error)
                    delay=30 if error=='auth' else min(delay*2,30)
                    next_send=time.monotonic()+delay
                    print(f'批次发送失败：{error}；事件已保留，约 {delay:.0f} 秒后重试',file=sys.stderr,flush=True)
            if stop_event.is_set():
                break
            if time.monotonic()>=next_health:
                with probe_lock:
                    status={**outbox.snapshot(),'probes':dict(probes),'runtime_id':runtime_id,
                            'bridge_version':VERSION,'collected_at':datetime.now().astimezone().isoformat(timespec='seconds')}
                try:
                    reply=post_json(server,'/api/ingest/collector',token,{'host':host,'collector':status})
                    if not isinstance(reply,dict) or reply.get('ok') is not True:
                        raise ValueError('状态上报响应无效')
                except (OSError,HTTPError,URLError,ValueError) as exc:
                    print('采集状态上报失败：'+category(exc),file=sys.stderr,flush=True)
                print(f"队列={status['pending']} 已确认={status['acknowledged_total']} 发送失败={status['failed_attempts']} 容量丢弃={status['dropped_capacity']} 无效行={status['invalid_lines']}",flush=True)
                next_health=time.monotonic()+10
            stop_event.wait(.1)
    except Exception:
        # SQLite 故障等不能仅杀死发送线程后继续假装正常采集。
        stop_event.set()
        print('发送线程发生本地故障，Bridge 将退出；请检查服务日志和队列磁盘。',file=sys.stderr,flush=True)
        raise


def main():
    parser = argparse.ArgumentParser(description="ProcWatch eBPF 事件上报桥接器")
    parser.add_argument("--server", default=os.environ.get("PROCWATCH_SERVER", "http://127.0.0.1:8000"))
    parser.add_argument("--token", default=os.environ.get("PROCWATCH_INGEST_TOKEN", ""))
    parser.add_argument("--host-id", default=os.environ.get("PROCWATCH_HOST_ID", ""))
    default_bin_dir = Path(__file__).resolve().parents[2]
    parser.add_argument("--bin-dir", default=os.environ.get("PROCWATCH_BIN_DIR", str(default_bin_dir)))
    parser.add_argument('--spool',default=os.environ.get('PROCWATCH_EBPF_SPOOL','/var/lib/procwatch/ebpf-outbox.sqlite3'))
    parser.add_argument('--max-events',type=int,default=10000)
    parser.add_argument('--max-bytes',type=int,default=20*1024*1024)
    parser.add_argument('--status',action='store_true',help='只读查看持久队列，不启动探针')
    args = parser.parse_args()
    if args.status:
        print(json.dumps(inspect(args.spool),ensure_ascii=False,indent=2))
        return
    if not args.token:
        parser.error("请先配置 PROCWATCH_INGEST_TOKEN")
    if os.geteuid() != 0:
        raise SystemExit("请使用 sudo 运行，eBPF 程序需要 root 权限")
    parsed=urlparse(args.server)
    if (parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username
            or parsed.password or parsed.query or parsed.fragment):
        raise SystemExit('后台地址必须是无凭据、查询和片段的 HTTP/HTTPS 地址')
    if not 1<=args.max_events<=100000 or not MAX_LINE<=args.max_bytes<=200*1024*1024:
        raise SystemExit('队列数量须为 1～100000，逻辑字节上限须为 64 KiB～200 MiB')
    bin_dir = Path(args.bin_dir)
    programs = [bin_dir / "procwatch_execve", bin_dir / "procwatch_openat"]
    for program in programs:
        if not program.is_file():
            raise SystemExit(f"找不到监控程序：{program}")

    host = host_info(args.host_id)
    users = load_users()
    os.umask(0o077)
    outbox=Outbox(args.spool,args.max_events,args.max_bytes)
    selector = selectors.DefaultSelector()
    children = []
    stop_event=threading.Event()
    probes={program.name:'starting' for program in programs}
    probe_lock=threading.Lock()
    sender=None
    failed=False
    sender_failed=threading.Event()

    def stop(_signum=None, _frame=None):
        stop_event.set()
        for child in children:
            if child.poll() is None:
                child.terminate()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    def send():
        try:
            sender_loop(outbox,args.server,args.token,host,stop_event,probes,probe_lock,uuid.uuid4().hex)
        except Exception:
            sender_failed.set()

    try:
        for program in programs:
            child = subprocess.Popen([str(program),'--json'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
            children.append(child)
            probes[program.name]='running'
            selector.register(child.stdout,selectors.EVENT_READ,(child,program.name,False))
            selector.register(child.stderr,selectors.EVENT_READ,(child,program.name,True))
        sender=threading.Thread(target=send,daemon=True)
        sender.start()
        decoders={};stop_deadline=None
        print(f"eBPF Bridge {VERSION} 已启动，持久队列：{args.spool}；不保证内核零漏采",flush=True)
        while selector.get_map():
            if stop_event.is_set() and stop_deadline is None:
                stop();stop_deadline=time.monotonic()+3
            if stop_deadline is not None and time.monotonic()>=stop_deadline:
                break
            for key, _ in selector.select(timeout=.2):
                child,source,is_stderr=key.data
                decoder=decoders.setdefault(key.fd,LineDecoder())
                chunk=os.read(key.fd,MAX_LINE)
                if not chunk:
                    invalid=decoder.finish()
                    if invalid and not is_stderr:
                        outbox.invalid(invalid)
                    selector.unregister(key.fileobj)
                    if not is_stderr and not stop_event.is_set():
                        with probe_lock: probes[source]='stdout_closed'
                        print(source+' 输出管道已关闭，Bridge 将重启。',file=sys.stderr,flush=True)
                        failed=True;stop()
                    continue
                lines,invalid=decoder.feed(chunk)
                if invalid and not is_stderr: outbox.invalid(invalid)
                for data in lines:
                    if is_stderr:
                        print(f'[{source}] '+data.decode('utf-8',errors='replace')[:500],file=sys.stderr,flush=True)
                        continue
                    try:
                        event=enrich_event(json.loads(data),host['host_id'],users)
                    except (ValueError,TypeError,KeyError,UnicodeDecodeError):
                        outbox.invalid();continue
                    outbox.enqueue(host,event)
            if not stop_event.is_set():
                for program,child in zip(programs,children):
                    if child.poll() is not None:
                        with probe_lock: probes[program.name]='exited'
                        print(f'{program.name} 已退出；Bridge 停止并等待 systemd 重启。',file=sys.stderr,flush=True)
                        failed=True;stop();break
    finally:
        stop()
        for child in children:
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
        selector.close()
        if sender is not None:
            sender.join(timeout=6)
        if sender is None or not sender.is_alive():
            outbox.close()
    if failed or sender_failed.is_set():
        raise SystemExit(1)


if __name__ == "__main__":
    main()
