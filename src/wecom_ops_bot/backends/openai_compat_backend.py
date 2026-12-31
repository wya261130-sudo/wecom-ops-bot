"""通用 OpenAI 兼容 API 后端（带只读 SSH Function Calling 循环）。

兼容：DeepSeek、通义千问 (Qwen)、豆包/火山方舟、智谱 GLM、Kimi、OpenAI、Ollama、vLLM 及公司内网模型网关。
"""

from __future__ import annotations

import asyncio
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from wecom_ops_bot.backends.base import (
    SYSTEM_INSTRUCTIONS,
    BaseTroubleshootBackend,
    GuidancePopper,
    ProgressCallback,
    build_troubleshoot_prompt,
    format_preflight_summary,
)
from wecom_ops_bot.budget import OptimizationFlags, TaskBudget
from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.cost_ledger import JsonlCostLedgerStore, load_model_pricing
from wecom_ops_bot.readonly_ssh import NodeTarget, ReadOnlyCommandError, ReadOnlySSHClient
from wecom_ops_bot.redactor import redact_sensitive_text
from wecom_ops_bot.session_manager import IssueRequest
from wecom_ops_bot.telemetry import TailSampler, TraceExporter

READONLY_SSH_TOOL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": "run_readonly_ssh",
        "description": (
            "在目标服务器执行单条严格只读 Linux 命令（允许 | 管道，禁止 ;/&&/|| 拼接、重定向或任何写操作）。"
            "单机使用 node='direct'，双机使用 node='master' 或 node='slave'。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "要执行的单条只读命令，例如：tail -n 200 /opt/log/xanole.log | grep -i alarm",
                },
                "node": {
                    "type": "string",
                    "enum": ["direct", "master", "slave"],
                    "description": "目标节点：单机传 direct，双机传 master 或 slave",
                },
            },
            "required": ["command"],
        },
    },
}


class OpenAICompatBackend(BaseTroubleshootBackend):
    name = "openai_compat"
    description = "通用 OpenAI 兼容 API（DeepSeek / Qwen / 豆包 / OpenAI / Ollama 等，内置只读 SSH 工具循环）"

    def __init__(self, config: AppConfig, project_root: Path) -> None:
        self.config = config
        self.project_root = project_root

    async def troubleshoot(
        self,
        req: IssueRequest,
        model: str,
        on_progress: ProgressCallback | None = None,
        audit_file: Path | None = None,
        pop_guidance: GuidancePopper | None = None,
    ) -> str:
        base_url = self.config.openai_base_url.rstrip("/")
        api_key = self.config.openai_api_key
        effective_model = model or self.config.openai_model

        if not base_url or not effective_model:
            raise RuntimeError(
                "使用 `openai_compat` 后端需在 `.env` 中配置 `OPENAI_BASE_URL`、`OPENAI_API_KEY`（Ollama 可留空）和 `OPENAI_MODEL`。"
            )

        ssh_client = ReadOnlySSHClient(
            endpoint=req.endpoint,
            username=req.ssh_user,
            password=req.ssh_password,
            default_port=self.config.default_ssh_port,
            connect_timeout=self.config.ssh_connect_timeout,
            command_timeout=self.config.ssh_command_timeout,
            audit_file=audit_file,
            max_calls=self.config.effective_max_ssh_calls(req.deploy_mode),
        )

        header = format_preflight_summary(req, self.name, effective_model)
        if on_progress:
            await on_progress(header + f"\n\n⏳ 正在调用 `{effective_model}` 开始只读排查...")

        user_prompt = build_troubleshoot_prompt(req, self.project_root, include_ssh_creds=False)
        user_content: Any = user_prompt
        if req.image_paths:
            import base64

            parts: list[dict[str, Any]] = [{"type": "text", "text": user_prompt}]
            for img_str in req.image_paths:
                img_path = Path(img_str)
                if not img_path.exists():
                    continue
                try:
                    raw = img_path.read_bytes()
                    ext = img_path.suffix.lower().lstrip(".")
                    mime = "jpeg" if ext in {"jpg", "jpeg"} else (ext if ext in {"png", "gif", "webp"} else "png")
                    b64 = base64.b64encode(raw).decode("ascii")
                    parts.append({"type": "image_url", "image_url": {"url": f"data:image/{mime};base64,{b64}"}})
                except OSError:
                    continue
            if len(parts) > 1:
                user_content = parts

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_INSTRUCTIONS},
            {"role": "user", "content": user_content},
        ]

        endpoint_url = base_url if base_url.endswith("/chat/completions") else f"{base_url}/chat/completions"
        max_steps = self.config.openai_max_steps

        for step in range(1, max_steps + 1):
            # 热注入用户在运行中补充的引导线索（不中断当前排查进度）
            if pop_guidance is not None:
                hints = pop_guidance()
                if hints:
                    merged_hints = "\n".join(f"- {h}" for h in hints)
                    messages.append(
                        {
                            "role": "user",
                            "content": f"【运行中用户补充引导线索，请立即结合以下方向调整后续排查】：\n{merged_hints}",
                        }
                    )
                    if on_progress:
                        await on_progress(f"{header}\n\n💡 已热注入用户补充线索，继续第 {step}/{max_steps} 步排查...")

            resp = await asyncio.to_thread(
                self._call_chat_completions,
                endpoint_url,
                api_key,
                effective_model,
                messages,
            )
            choices = resp.get("choices") or []
            if not choices:
                raise RuntimeError(f"模型接口未返回 choices：{resp}")

            assistant_msg = choices[0].get("message") or {}
            tool_calls = assistant_msg.get("tool_calls") or []
            content = (assistant_msg.get("content") or "").strip()

            if not tool_calls:
                return content or "模型未返回有效排查报告。"

            messages.append(assistant_msg)

            for call in tool_calls:
                fn = call.get("function") or {}
                fn_name = fn.get("name", "")
                raw_args = fn.get("arguments", "{}")
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
                except json.JSONDecodeError:
                    args = {}

                if fn_name != "run_readonly_ssh":
                    tool_result: dict[str, Any] = {"ok": False, "error": f"不支持的工具：{fn_name}"}
                else:
                    cmd = str(args.get("command", "")).strip()
                    node_raw = str(args.get("node", "direct")).strip()
                    node: NodeTarget = node_raw if node_raw in ("direct", "master", "slave") else "direct"  # type: ignore[assignment]

                    if on_progress:
                        await on_progress(
                            f"{header}\n\n⏳ 第 {step}/{max_steps} 步只读核查（`{node}`）：`{cmd[:120]}`"
                        )

                    tool_result = await asyncio.to_thread(self._exec_ssh_safe, ssh_client, cmd, node)

                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", f"call_{step}"),
                        "name": fn_name,
                        "content": json.dumps(tool_result, ensure_ascii=False),
                    }
                )

        # 达到最大步数时，要求模型基于已收集证据输出总结报告
        messages.append(
            {
                "role": "user",
                "content": "已达到最大只读查询步数，请立即基于目前收集到的所有证据输出最终排查报告与建议。",
            }
        )
        final_resp = await asyncio.to_thread(
            self._call_chat_completions,
            endpoint_url,
            api_key,
            effective_model,
            messages,
            False,
        )
        final_choices = final_resp.get("choices") or []
        if final_choices:
            return ((final_choices[0].get("message") or {}).get("content") or "").strip()
        return "排查步数已达上限，未能生成最终报告。"

    @staticmethod
    def _exec_ssh_safe(ssh_client: ReadOnlySSHClient, cmd: str, node: NodeTarget) -> dict[str, Any]:
        try:
            res = ssh_client.execute(cmd, node=node)
            return {
                "ok": res.exit_code == 0,
                "node": res.node,
                "exit_code": res.exit_code,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "truncated": res.truncated,
            }
        except ReadOnlyCommandError as exc:
            return {"ok": False, "blocked": True, "reason": str(exc)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    @staticmethod
    def _call_chat_completions(
        url: str,
        api_key: str,
        model: str,
        messages: list[dict[str, Any]],
        enable_tools: bool = True,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": 0.1,
        }
        if enable_tools:
            body["tools"] = [READONLY_SSH_TOOL_SCHEMA]
            body["tool_choice"] = "auto"

        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        http_req = urllib.request.Request(
            url,
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(http_req, timeout=90) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"模型 API 返回 HTTP {exc.code}: {detail}") from exc
