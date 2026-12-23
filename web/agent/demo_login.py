#!/usr/bin/env python3
"""本地教学登录服务：滑动窗口指标、限时故障注入。不是生产身份认证系统。"""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import threading
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

FAULT_FILE = Path(__file__).with_name("demo_login_fault.json")


class Measurements:
    def __init__(self):
        self.lock = threading.Lock()
        self.started = time.monotonic()
        self.events = deque()
        self.sequence = 0

    def next_request(self):
        with self.lock:
            self.sequence += 1
            return self.sequence

    def record(self, status, elapsed_ms):
        with self.lock:
            now = time.monotonic()
            while self.events and self.events[0][0] < now - 60:
                self.events.popleft()
            self.events.append((now, status, elapsed_ms))

    def snapshot(self):
        now = time.monotonic()
        with self.lock:
            while self.events and self.events[0][0] < now - 60:
                self.events.popleft()
            events = list(self.events)
        count = len(events)
        durations = sorted(e[2] for e in events)
        successes = sum(e[1] == 200 for e in events)
        errors = sum(e[1] >= 500 for e in events)
        auth_failures = sum(e[1] == 401 for e in events)
        denominator = min(60, max(now - self.started, 1))
        return {
            "service_name": "student-login", "service_pid": os.getpid(), "up": True,
            "window_seconds": 60, "request_count": count, "login_attempts": count,
            "login_successes": successes, "auth_failures": auth_failures,
            "server_errors": errors, "qps": round(count / denominator, 2),
            "p95_ms": round(durations[max(math.ceil(count * .95) - 1, 0)], 2) if count else None,
            "error_rate": round(errors * 100 / count, 2) if count else None,
            "login_success_rate": round(successes * 100 / count, 2) if count else None,
            "fault_active": fault_active(),
        }


def fault_active():
    try:
        return float(json.loads(FAULT_FILE.read_text())["expires_at"]) > time.time()
    except (OSError, ValueError, KeyError, TypeError):
        return False


class LoginHandler(BaseHTTPRequestHandler):
    measurements = None
    slots = threading.BoundedSemaphore(16)

    def send_json(self, value, status=200):
        body = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/metrics":
            self.send_json(self.measurements.snapshot())
        elif self.path == "/health":
            self.send_json({"ok": True, "service": "student-login"})
        else:
            self.send_json({"error": "未找到接口"}, 404)

    def do_POST(self):
        if self.path != "/login":
            self.send_json({"error": "未找到接口"}, 404)
            return
        started = time.monotonic()
        status = 400
        response = {"error": "请求格式无效"}
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("请求体大小无效")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("请求体应为 JSON 对象")
            sequence = self.measurements.next_request()
            with self.slots:
                failing = fault_active()
                if failing:
                    # C 实现释放 GIL；多个登录请求可真实占用多个 CPU 核心。
                    hashlib.pbkdf2_hmac("sha256", b"demo-work", b"demo-salt", 1500000)
                if payload.get("username") != "student" or payload.get("password") != "demo123":
                    status, response = 401, {"ok": False, "error": "演示账号或密码错误"}
                elif failing and sequence % 5 == 0:
                    status, response = 503, {"ok": False, "error": "演示故障：登录服务暂时不可用"}
                else:
                    status, response = 200, {"ok": True, "message": "演示登录成功"}
        except (ValueError, TypeError, json.JSONDecodeError):
            pass
        finally:
            self.measurements.record(status, (time.monotonic() - started) * 1000)
        self.send_json(response, status)

    def log_message(self, fmt, *args):
        pass


def load_test(url, seconds, concurrency):
    end = time.monotonic() + seconds
    def worker():
        completed = failed = 0
        while time.monotonic() < end:
            request = Request(url.rstrip("/") + "/login", method="POST",
                              data=b'{"username":"student","password":"demo123"}',
                              headers={"Content-Type": "application/json"})
            try:
                with urlopen(request, timeout=15) as response:
                    response.read()
                completed += 1
            except HTTPError as exc:
                exc.read()
                completed += 1
                failed += 1
            except (URLError, OSError):
                failed += 1
            # 避免正常模式下产生无意义的极高请求量。
            time.sleep(.05)
        return completed, failed
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(lambda _: worker(), range(concurrency)))
    print(f"测试完成：收到响应 {sum(r[0] for r in results)} 次，失败 {sum(r[1] for r in results)} 次")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--port", type=int, default=9000)
    fault = sub.add_parser("fault")
    fault.add_argument("--seconds", type=int, default=45)
    load = sub.add_parser("load")
    load.add_argument("--url", default="http://127.0.0.1:9000")
    load.add_argument("--seconds", type=int, default=20)
    load.add_argument("--concurrency", type=int, default=8)
    args = parser.parse_args()
    if args.action == "serve":
        LoginHandler.measurements = Measurements()
        print(f"演示登录服务：http://127.0.0.1:{args.port}，指标窗口 60 秒", flush=True)
        ThreadingHTTPServer(("127.0.0.1", args.port), LoginHandler).serve_forever()
    elif args.action == "fault":
        seconds = max(0, min(args.seconds, 120))
        FAULT_FILE.write_text(json.dumps({"expires_at": time.time() + seconds}))
        print(f"演示故障已开启 {seconds} 秒，到期自动恢复" if seconds else "演示故障已关闭")
    else:
        load_test(args.url, max(1, min(args.seconds, 120)), max(1, min(args.concurrency, 16)))


if __name__ == "__main__":
    main()
