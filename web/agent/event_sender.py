#!/usr/bin/env python3
"""将 ProcWatch 事件 JSON 上报到平台；支持单个文件或标准输入 JSON Lines。"""

import argparse
import json
import os
import platform
import socket
import sys
from urllib.request import Request, urlopen
from secure_transport import request_json


def post(server, token, host, events):
    return json.dumps(request_json(server, '/api/ingest/events', token, {'host': host, 'events': events}), ensure_ascii=False)


def main():
    parser = argparse.ArgumentParser(description="ProcWatch 事件上报客户端")
    parser.add_argument("--server", default=os.environ.get("PROCWATCH_SERVER", "http://127.0.0.1:8000"))
    parser.add_argument("--token", default=os.environ.get("PROCWATCH_INGEST_TOKEN", ""))
    parser.add_argument("--host-id", default=os.environ.get("PROCWATCH_HOST_ID", socket.gethostname()))
    parser.add_argument("file", nargs="?", help="事件 JSON 文件；不指定时从标准输入逐行读取")
    args = parser.parse_args()
    if not args.token:
        parser.error("请先配置 PROCWATCH_INGEST_TOKEN")

    if args.file:
        with open(args.file, encoding="utf-8") as stream:
            value = json.load(stream)
        events = value if isinstance(value, list) else [value]
    else:
        events = [json.loads(line) for line in sys.stdin if line.strip()]
    if not events:
        raise SystemExit("没有读取到事件")

    host = {
        "host_id": args.host_id,
        "hostname": socket.gethostname(),
        "os_name": platform.platform(),
        "kernel_version": platform.release(),
        "agent_version": "event-sender-0.1.0",
    }
    print(post(args.server, args.token, host, events))


if __name__ == "__main__":
    main()
