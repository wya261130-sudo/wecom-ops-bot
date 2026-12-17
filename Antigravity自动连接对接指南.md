# 本机 Antigravity 自动识别与免密对接指南

> 适用于任意独立运行的外部项目（Python / Go / Node.js / 桌面 EXE / 后台服务），实现**自动发现本机 Antigravity 桌面端、免 API Key 调用、客户端重启自动重连**。

---

## 一、核心原理

Antigravity 桌面端每次打开或新建会话时，会自动触发官方 **`SessionStart` Hook**，并向 Hook 子进程的环境变量注入当前 Language Server（LS）的动态监听地址与令牌：

- `ANTIGRAVITY_LS_ADDRESS`（如 `127.0.0.1:xxxxx`）
- `ANTIGRAVITY_CSRF_TOKEN`（本次进程随机生成的 CSRF Token）

通过注册一个极简 Hook 脚本将这两个变量**原子写入**到本地 JSON 文件（`ls_runtime.json`），外部项目在每次调用前动态热读取该文件即可：

```text
Antigravity 打开/新建任意会话
  └─ 触发 ~/.gemini/config/hooks.json 中的 SessionStart Hook
       └─ 官方自动注入 ANTIGRAVITY_LS_ADDRESS + ANTIGRAVITY_CSRF_TOKEN
            └─ sync_ls_env.py 原子写入本地 ls_runtime.json
                 └─ 外部项目每次请求前动态读取 ls_runtime.json，直连本地 LS HTTP API
```

> **多项目共享建议**：如果本机有多个项目都需要连接 Antigravity，建议把落盘文件统一写到公共路径（如 `C:\Users\<用户名>\.gemini\antigravity_ls_runtime.json`）。全机只需配置 **1 个 Hook**，所有项目共用同一份连接信息。

---

## 二、3 步快速接入

### 第 1 步：创建 Hook 同步脚本（`scripts/sync_ls_env.py`）

严格遵守官方 Hook 契约：**消费 `stdin` → 原子写盘 → `stdout` 输出 `{}`**。

```python
"""Antigravity SessionStart Hook：同步本机 LS 地址与 CSRF Token 到本地 JSON 文件。"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path


def main() -> None:
    # 1. 按官方 Hook 契约消费 stdin，避免管道阻塞
    try:
        if not sys.stdin.isatty():
            sys.stdin.read()
    except Exception:
        pass

    # 2. 读取官方注入的 LS 连接信息
    addr = os.getenv("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.getenv("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if addr and csrf:
        # 单项目路径（也可改为公共路径：Path.home() / ".gemini" / "antigravity_ls_runtime.json"）
        runtime_file = Path(__file__).resolve().parents[1] / "ls_runtime.json"
        payload = {
            "antigravity_ls_address": addr,
            "antigravity_csrf_token": csrf,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            runtime_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = runtime_file.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(runtime_file)  # 原子替换，防止并发读到半截 JSON
        except OSError:
            pass

    # 3. 按官方 Hook 契约输出空 JSON 对象
    print("{}")


if __name__ == "__main__":
    main()
```

---

### 第 2 步：注册 Hook 到 `~/.gemini/config/hooks.json`

打开（或新建）`C:\Users\<用户名>\.gemini\config\hooks.json`，**合并添加**以下节点（切勿覆盖已有的其他 Hook）：

```json
{
  "my-project-ls-sync": {
    "enabled": true,
    "SessionStart": [
      {
        "type": "command",
        "command": "\"python\" \"D:\\path\\to\\your-project\\scripts\\sync_ls_env.py\"",
        "timeout": 5
      }
    ]
  }
}
```

#### 自动安装脚本示例（可选，嵌入你的项目初始化或 GUI 按钮）

```python
import json
import sys
from pathlib import Path


def install_antigravity_hook(sync_script: Path, hook_name: str = "my-project-ls-sync") -> Path:
    target = Path.home() / ".gemini" / "config" / "hooks.json"
    data = {}
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}

    data[hook_name] = {
        "enabled": True,
        "SessionStart": [
            {
                "type": "command",
                "command": f'"{sys.executable}" "{sync_script}"',
                "timeout": 5,
            }
        ],
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target
```

**触发验证**：保存 `hooks.json` 后，在 Antigravity 桌面端随便打开或新建一个对话，检查目标目录下是否已生成 `ls_runtime.json`。

---

### 第 3 步：外部项目动态读取并调用本地 LS API

#### 1. 通用 HTTP+JSON（ConnectRPC）调用封装（Python 示例）

```python
import json
import urllib.error
import urllib.request
from pathlib import Path


def call_antigravity(method: str, body: dict, runtime_file: Path, timeout: int = 20) -> dict:
    if not runtime_file.exists():
        raise RuntimeError("未找到 ls_runtime.json，请先打开 Antigravity 任意对话触发同步。")

    data = json.loads(runtime_file.read_text(encoding="utf-8"))
    addr = str(data.get("antigravity_ls_address") or "").strip()
    csrf = str(data.get("antigravity_csrf_token") or "").strip()
    if not addr or not csrf:
        raise RuntimeError("ls_runtime.json 缺少有效凭据。")

    url = f"http://{addr}/product.v1.ConversationService/{method}"
    req = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
    )
    # 关键：强制绕过系统代理，防止本地代理软件拦截 localhost 返回 HTTP 400/502
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Antigravity {method} HTTP {exc.code}: {detail or exc.reason}") from exc
```

#### 2. 常用 4 个核心接口

| 接口 Method | 用途 | 请求体示例 |
| :--- | :--- | :--- |
| `CreateConversation` | 创建新会话并发送首条提示词 | `{"title": "任务名", "model": "gemini-4-neon-medium", "prompt": [{"text": "提示词"}], "projectId": "可选"}` |
| `GetConversation` | 查询会话运行状态 | `{"conversationId": "<conv_id>"}`（读取 `conversation.state.runState`：`RUN_STATE_RUNNING` / `RUN_STATE_IDLE`） |
| `UpdateConversation` | 归档/隐藏旧会话或更新元数据 | `{"conversationId": "<conv_id>", "annotations": {"archived": true}}` |
| `ListConversations` | 列出本地会话（按需） | `{}` |

#### 3. 读取会话最终输出（`transcript.jsonl`）

Antigravity 会话日志实时落盘在：
```text
~/.gemini/antigravity/brain/<conv_id>/.system_generated/logs/transcript.jsonl
```

**读取终态回复的正确姿势（防止截胡中间过渡句）**：
1. 轮询 `GetConversation` 直到 `runState == "RUN_STATE_IDLE"`，且确认没有未完成的后台子任务；
2. 倒序检查 `transcript.jsonl`：
   - **只有当最后一条有效记录本身**是 `type == "PLANNER_RESPONSE"`、`status == "DONE"` 且 `tool_calls` 为空时，才视为最终回复；
   - 如果最后一条是工具输出、`SYSTEM_MESSAGE` 或带 `tool_calls` 的响应，说明模型仍在继续执行，前面出现过的短文本只是历史过渡句，**切勿提前截胡返回**。

```python
import json
from pathlib import Path


def read_terminal_reply(conv_id: str) -> str:
    logs_dir = Path.home() / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs"
    for filename in ("transcript_full.jsonl", "transcript.jsonl"):
        path = logs_dir / filename
        if not path.exists():
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for raw in reversed(lines):
            if not raw.strip():
                continue
            try:
                item = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if item.get("type") == "PLANNER_RESPONSE":
                content = (item.get("content") or "").strip()
                if content and not item.get("tool_calls") and item.get("status") in {"DONE", ""}:
                    return content
                return ""
            # 末尾是工具输出或系统消息 -> 之前的回复已过时，尚未结束
            return ""
    return ""
```

---

## 三、实战避坑清单

1. **必须绕过系统代理**：访问 `127.0.0.1` 时务必使用 `ProxyHandler({})`（或 Node/Go 中显式禁用代理），否则开启 VPN/代理软件时经常直接报 `HTTP 400/502`。
2. **必须热读取，切勿启动时缓存死**：每次发起请求都重新读一次 `ls_runtime.json`，这样 Antigravity 重启换端口后，外部程序无需重启即可自动重连。
3. **模型名兼容兜底**：若 `CreateConversation` 返回 `unknown model`，去掉请求体中的 `model` 字段重试一次即可自动使用客户端默认模型。
4. **重启后的刷新动作**：Antigravity 重启后端口与 Token 会刷新，只需在桌面端随便打开/新建任意一个对话，Hook 会在 1 秒内自动更新 `ls_runtime.json`。
5. **安全隔离**：`ls_runtime.json` 包含本机 CSRF Token，务必加入项目的 `.gitignore`，严禁提交到 Git 仓库。
