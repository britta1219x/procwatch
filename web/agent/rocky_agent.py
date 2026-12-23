#!/usr/bin/env python3
"""ProcWatch Rocky Agent：采集主机资源并上报到 Web 平台。仅使用 Python 标准库。"""

import argparse
import json
import os
import platform
import shutil
import socket
import time
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from secure_transport import request_json

VERSION = "0.4.0"


def read_os_name():
    values = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip().strip('"')
    except OSError:
        pass
    return values.get("PRETTY_NAME", platform.system())


def host_info(host_id):
    hostname = socket.gethostname()
    return {
        "host_id": host_id or hostname,
        "hostname": hostname,
        "os_name": read_os_name(),
        "kernel_version": platform.release(),
        "agent_version": VERSION,
    }


def cpu_totals():
    fields = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()[1:]
    values = [int(value) for value in fields]
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    return sum(values), idle


def process_snapshot():
    result = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw_stat = (entry / "stat").read_text(encoding="utf-8")
            sampled_at = time.monotonic()
            stat = raw_stat[raw_stat.rfind(")") + 2:].split()
            ticks = int(stat[11]) + int(stat[12])
            ppid = int(stat[1])
            name = (entry / "comm").read_text(encoding="utf-8").strip()
            status_lines = (entry / "status").read_text(encoding="utf-8").splitlines()
            uid_line = next(line for line in status_lines if line.startswith("Uid:"))
            uid = int(uid_line.split()[1])
            result[int(entry.name)] = (ticks, name, ppid, uid, sampled_at, int(stat[19]))
        except (OSError, ValueError, IndexError):
            continue
    return result


def memory_percent():
    info = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        key, value = line.split(":", 1)
        info[key] = int(value.strip().split()[0])
    total = info["MemTotal"]
    available = info.get("MemAvailable", info.get("MemFree", 0))
    return round((total - available) * 100 / total, 2)


def process_details(pid, ppid):
    def read_command(process_id):
        try:
            return Path(f"/proc/{process_id}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace").strip()[:1024]
        except OSError:
            return ""
    try:
        executable = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        executable = ""
    try:
        parent_name = Path(f"/proc/{ppid}/comm").read_text().strip()
    except OSError:
        parent_name = ""
    return {"command_line": read_command(pid), "executable": executable,
            "parent_name": parent_name, "parent_command": read_command(ppid)}


def network_bytes():
    rx_total = tx_total = 0
    for line in Path("/proc/net/dev").read_text(encoding="utf-8").splitlines()[2:]:
        _, values = line.split(":", 1)
        fields = values.split()
        rx_total += int(fields[0])
        tx_total += int(fields[8])
    return rx_total, tx_total


def process_cpu_percent(delta_ticks, elapsed_seconds, clock_ticks):
    if elapsed_seconds <= 0:
        return 0.0
    return round(delta_ticks * 100 / (clock_ticks * elapsed_seconds), 2)


def collect_metrics(sample_seconds=0.5):
    total_before, idle_before = cpu_totals()
    processes_before = process_snapshot()
    time.sleep(sample_seconds)
    total_after, idle_after = cpu_totals()
    processes_after = process_snapshot()

    total_delta = max(total_after - total_before, 1)
    idle_delta = max(idle_after - idle_before, 0)
    cpu_percent = round((total_delta - idle_delta) * 100 / total_delta, 2)

    cpu_count = os.cpu_count() or 1
    top_processes = []
    clock_ticks = os.sysconf("SC_CLK_TCK")
    for pid, (ticks, name, ppid, uid, sampled_at, start_ticks) in processes_after.items():
        if pid not in processes_before or processes_before[pid][5] != start_ticks:
            continue
        delta = max(ticks - processes_before[pid][0], 0)
        elapsed = sampled_at - processes_before[pid][4]
        percent = process_cpu_percent(delta, elapsed, clock_ticks)
        if percent > 0:
            top_processes.append({
                "pid": pid, "ppid": ppid, "uid": uid,
                "name": name, "cpu_percent": percent,
            })
    top_processes.sort(key=lambda item: item["cpu_percent"], reverse=True)
    for process in top_processes[:5]:
        process.update(process_details(process["pid"], process["ppid"]))

    disk = shutil.disk_usage("/")
    rx_bytes, tx_bytes = network_bytes()
    return {
        "collected_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "cpu_percent": cpu_percent,
        "cpu_count": cpu_count,
        "memory_percent": memory_percent(),
        "disk_percent": round(disk.used * 100 / disk.total, 2),
        "load1": round(os.getloadavg()[0], 2),
        "net_rx_bytes": rx_bytes,
        "net_tx_bytes": tx_bytes,
        "process_count": len(processes_after),
        "top_processes": top_processes[:5],
    }


def post_json(server, path, token, payload):
    return request_json(server, path, token, payload)


def main():
    parser = argparse.ArgumentParser(description="ProcWatch Rocky 资源采集 Agent")
    parser.add_argument("--server", default=os.environ.get("PROCWATCH_SERVER", "http://127.0.0.1:8000"))
    parser.add_argument("--token", default=os.environ.get("PROCWATCH_INGEST_TOKEN", ""))
    parser.add_argument("--host-id", default=os.environ.get("PROCWATCH_HOST_ID", ""))
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--once", action="store_true", help="只采集并上报一次")
    parser.add_argument("--app-url", default=os.environ.get("PROCWATCH_APP_URL", "http://127.0.0.1:9000"))
    args = parser.parse_args()
    if not args.token:
        parser.error("请先配置 PROCWATCH_INGEST_TOKEN")

    host = host_info(args.host_id)
    while True:
        started = time.monotonic()
        try:
            metrics = collect_metrics()
            result = post_json(args.server, "/api/ingest/metrics", args.token, {
                "host": host,
                "metrics": metrics,
            })
            print(f"[{metrics['collected_at']}] 上报成功: {result}")
        except (OSError, ValueError, HTTPError, URLError) as exc:
            print(f"上报失败: {exc}")
        if args.app_url:
            try:
                try:
                    with urlopen(args.app_url.rstrip('/') + '/metrics', timeout=2) as response:
                        app = json.loads(response.read())
                except (OSError, ValueError, HTTPError, URLError):
                    app = {"service_name": "student-login", "up": False}
                app["collected_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
                post_json(args.server, "/api/ingest/application", args.token, {"host": host, "application": app})
            except (OSError, ValueError, HTTPError, URLError) as exc:
                print(f"应用指标上报失败: {exc}")
        if args.once:
            break
        time.sleep(max(args.interval - (time.monotonic() - started), 0.5))


if __name__ == "__main__":
    main()
