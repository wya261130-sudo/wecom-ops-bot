"""Antigravity SessionStart Hook：将官方注入的 LS 连接信息同步到 ls_runtime.json，供桌面独立运行的企微机器人热读取。"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path


def main() -> None:
    # 按官方 Hook 契约消费 stdin（不阻塞）
    try:
        if not sys.stdin.isatty():
            sys.stdin.read()
    except Exception:
        pass

    addr = os.getenv("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.getenv("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    root_dir = Path(__file__).resolve().parents[1]
    if addr and csrf:
        runtime_file = root_dir / "ls_runtime.json"
        # 若地址与令牌未变化则跳过写盘，避免 PreInvocation 高频触发产生多余 IO
        unchanged = False
        if runtime_file.exists():
            try:
                old = json.loads(runtime_file.read_text(encoding="utf-8"))
                unchanged = (
                    old.get("antigravity_ls_address") == addr
                    and old.get("antigravity_csrf_token") == csrf
                )
            except Exception:
                pass
        if not unchanged:
            payload = {
                "antigravity_ls_address": addr,
                "antigravity_csrf_token": csrf,
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            try:
                tmp = runtime_file.with_suffix(".json.tmp")
                tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
                tmp.replace(runtime_file)
            except OSError:
                pass
    else:
        try:
            log_file = root_dir / "logs" / "hook_sync.log"
            log_file.parent.mkdir(parents=True, exist_ok=True)
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} hook fired without LS env (addr={bool(addr)}, csrf={bool(csrf)})\n")
        except OSError:
            pass

    # 按官方 Hook 契约输出空 JSON 对象
    print("{}")


if __name__ == "__main__":
    main()
