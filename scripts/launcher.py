"""独立可执行文件统一入口：
- 默认双击：启动可视化桌面配置与启停控制台（GUI）
- `--headless` / `--cli`：无界面命令行模式启动
- `--readonly-ssh ...`：内置只读 SSH 安全执行 CLI（供 local_ls 后端直接调用，无需外部 .venv）
- `--sync-ls [--root <dir>]`：供 Antigravity SessionStart Hook 同步最新连接凭据
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path


def _run_sync_ls(args: list[str]) -> None:
    try:
        if not sys.stdin.isatty():
            sys.stdin.read()
    except Exception:
        pass

    root_dir = Path(r"D:\project\antigravity\wecom-ops-bot")
    if "--root" in args:
        idx = args.index("--root")
        if idx + 1 < len(args):
            root_dir = Path(args[idx + 1])
    elif getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        if (exe_dir / ".env").exists() or not root_dir.exists():
            root_dir = exe_dir

    addr = os.getenv("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.getenv("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if addr and csrf:
        runtime_file = root_dir / "ls_runtime.json"
        payload = {
            "antigravity_ls_address": addr,
            "antigravity_csrf_token": csrf,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            runtime_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = runtime_file.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(runtime_file)
        except OSError:
            pass
    print("{}")


def main() -> None:
    argv = sys.argv[1:]
    if argv and argv[0] == "--readonly-ssh":
        from wecom_ops_bot.readonly_ssh import main as ssh_main

        sys.argv = [sys.argv[0], *argv[1:]]
        ssh_main()
        return

    if argv and argv[0] == "--sync-ls":
        _run_sync_ls(argv[1:])
        return

    if any(flag in argv for flag in ("--headless", "--cli", "-h", "--help")):
        from wecom_ops_bot.app import main as app_main

        sys.argv = [sys.argv[0], *[a for a in argv if a != "--headless"]]
        app_main()
        return

    from wecom_ops_bot.gui import main as gui_main

    gui_main()


if __name__ == "__main__":
    main()
