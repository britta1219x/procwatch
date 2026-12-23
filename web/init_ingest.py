"""Initialize a fresh server without importing a live LaunchAgent or token."""
import getpass
import os
from pathlib import Path
import sys
import tempfile

import console_auth
import ingest_tokens


def initialize(token, path=ingest_tokens.STORE):
    if len(token) < 32:
        raise ValueError("请使用密码管理器生成至少 32 位的独立随机令牌")
    value = ingest_tokens.initial(token)
    console_auth.private_directory(path.parent)
    # Link the fully written file only if there is no existing store.
    with tempfile.TemporaryDirectory(dir=path.parent) as stage:
        tmp = Path(stage) / "new.json"
        ingest_tokens.save(tmp, value)
        os.link(tmp, path)


if __name__ == "__main__":
    if not sys.stdin.isatty():
        sys.exit("请在交互终端中初始化上报令牌")
    try:
        token = getpass.getpass("新上报令牌（输入不显示，请另存于密码管理器）：")
        if getpass.getpass("确认上报令牌：") != token:
            sys.exit("两次输入不一致")
        initialize(token)
    except FileExistsError:
        sys.exit("令牌配置已存在，不覆盖；需要更换时使用 token_rotation.py")
    except (OSError, ValueError, console_auth.AuthError) as exc:
        sys.exit(f"初始化失败：{exc}")
    print("上报令牌摘要已保存。请为 Agent 单独配置相同的令牌。")
