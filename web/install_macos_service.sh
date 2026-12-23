#!/bin/bash
set -euo pipefail
umask 077

SOURCE_DIR="$(cd "$(dirname "$0")" && pwd)"
RUNTIME_DIR="$HOME/Library/Application Support/ProcWatch"
LAUNCH_AGENT="$HOME/Library/LaunchAgents/com.procwatch.web.plist"
SERVICE="gui/$(id -u)/com.procwatch.web"

if [[ -e "$LAUNCH_AGENT" || -L "$LAUNCH_AGENT" || -e "$RUNTIME_DIR" || -L "$RUNTIME_DIR" ]]; then
    echo '检测到现有部署；此脚本仅用于首次安装，不覆盖已有服务或数据。' >&2
    exit 1
fi
mkdir -p "$RUNTIME_DIR/data" "$RUNTIME_DIR/logs" "$RUNTIME_DIR/static" "$HOME/Library/LaunchAgents"
cp "$SOURCE_DIR/server.py" "$RUNTIME_DIR/server.py"
cp "$SOURCE_DIR/ai_diagnosis.py" "$RUNTIME_DIR/ai_diagnosis.py"
cp "$SOURCE_DIR/alert_workflow.py" "$RUNTIME_DIR/alert_workflow.py"
cp "$SOURCE_DIR/audit_query.py" "$RUNTIME_DIR/audit_query.py"
cp "$SOURCE_DIR/collector_health.py" "$RUNTIME_DIR/collector_health.py"
cp "$SOURCE_DIR/rule_governance.py" "$RUNTIME_DIR/rule_governance.py"
cp "$SOURCE_DIR/process_evidence.py" "$RUNTIME_DIR/process_evidence.py"
cp "$SOURCE_DIR/db_backup.py" "$RUNTIME_DIR/db_backup.py"
cp "$SOURCE_DIR/console_auth.py" "$RUNTIME_DIR/console_auth.py"
cp "$SOURCE_DIR/web_transport.py" "$RUNTIME_DIR/web_transport.py"
cp "$SOURCE_DIR/tls_setup.py" "$RUNTIME_DIR/tls_setup.py"
cp "$SOURCE_DIR/tls_readdress.py" "$RUNTIME_DIR/tls_readdress.py"
cp "$SOURCE_DIR/ingest_tokens.py" "$RUNTIME_DIR/ingest_tokens.py"
cp "$SOURCE_DIR/token_rotation.py" "$RUNTIME_DIR/token_rotation.py"
# 账号仅在本机 CLI 创建，绝不从源码目录复制或覆盖用户账号。
cp "$SOURCE_DIR/ai_config.example.json" "$RUNTIME_DIR/ai_config.example.json"
# 用户配置与密钥不覆盖；首次安装仅放置关闭状态的空白配置。
if [[ ! -f "$RUNTIME_DIR/ai_config.json" ]]; then
    cp "$SOURCE_DIR/ai_config.example.json" "$RUNTIME_DIR/ai_config.json"
fi
chmod 600 "$RUNTIME_DIR/ai_config.json"
cp -R "$SOURCE_DIR/static/." "$RUNTIME_DIR/static/"

cp "$SOURCE_DIR/init_ingest.py" "$RUNTIME_DIR/init_ingest.py"
python3 "$RUNTIME_DIR/console_auth.py" create-user admin
python3 "$RUNTIME_DIR/init_ingest.py"
python3 - "$RUNTIME_DIR" "$LAUNCH_AGENT" <<'PY'
from pathlib import Path
import plistlib
import sys
root = Path(sys.argv[1])
config = {
    "Label": "com.procwatch.web",
    "ProgramArguments": [sys.executable, "-u", str(root / "server.py")],
    "WorkingDirectory": str(root),
    "RunAtLoad": True,
    "KeepAlive": True,
    "StandardOutPath": str(root / "logs/web.out.log"),
    "StandardErrorPath": str(root / "logs/web.err.log"),
}
with open(sys.argv[2], "xb") as stream:
    plistlib.dump(config, stream)
PY
launchctl bootstrap "gui/$(id -u)" "$LAUNCH_AGENT"
echo "ProcWatch LaunchAgent 已安装：$SERVICE"
echo "运行目录：$RUNTIME_DIR"
