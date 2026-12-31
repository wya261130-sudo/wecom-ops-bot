"""Antigravity 系列后端：local_ls（本机桌面端）、antigravity_sdk、dry_run。"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from wecom_ops_bot.backends.base import (
    SYSTEM_INSTRUCTIONS,
    BaseTroubleshootBackend,
    GuidancePopper,
    ProgressCallback,
    build_troubleshoot_prompt,
    format_preflight_summary,
)
from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.readonly_ssh import NodeTarget, ReadOnlyCommandError, ReadOnlySSHClient
from wecom_ops_bot.session_manager import IssueRequest


class DryRunBackend(BaseTroubleshootBackend):
    name = "dry_run"
    description = "联调模式（不调用大模型，仅返回解析与历史库检索结果）"

    async def troubleshoot(
        self,
        req: IssueRequest,
        model: str,
        on_progress: ProgressCallback | None = None,
        audit_file: Path | None = None,
        pop_guidance: GuidancePopper | None = None,
    ) -> str:
        header = format_preflight_summary(req, self.name, model)
        kb_lines = [
            f"- `{hit.doc.title}`（模块：{', '.join(hit.doc.modules) or '未知'}）"
            for hit in req.kb_hits
        ]
        kb_text = "\n".join(kb_lines) if kb_lines else "- 暂无相似历史案例"
        return (
            f"{header}\n\n"
            f"### 历史问题库检索结果\n{kb_text}\n\n"
            f"### 提示\n当前为 `dry_run` 模式，可发送 `/use local_ls`、`/use openai_compat` 或 `/use cli_agent` 动态切换执行引擎。"
        )


class AntigravitySDKBackend(BaseTroubleshootBackend):
    name = "sdk"
    description = "Antigravity Python SDK（需配置 GEMINI_API_KEY）"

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
        try:
            from google.antigravity import Agent, LocalAgentConfig
        except ImportError as exc:
            raise RuntimeError("未安装 `google-antigravity` SDK，请先安装或切换到其他后端。") from exc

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

        def run_readonly_ssh(command: str, node: str = "direct") -> dict[str, object]:
            """在目标环境执行严格只读 SSH 命令（单条命令，禁止分号拼接与任何写操作）。"""
            target_node: NodeTarget = node if node in ("direct", "master", "slave") else "direct"  # type: ignore[assignment]
            try:
                res = ssh_client.execute(command, node=target_node)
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

        header = format_preflight_summary(req, self.name, model)
        if on_progress:
            await on_progress(header + "\n\n⏳ 正在启动 Antigravity SDK 只读排查...")

        task_prompt = build_troubleshoot_prompt(req, self.project_root, include_ssh_creds=False)
        agent_cfg = LocalAgentConfig(
            system_instructions=SYSTEM_INSTRUCTIONS,
            tools=[run_readonly_ssh],
            workspaces=[str(self.config.history_kb_dir)],
            model=model or None,
        )

        chunks: list[str] = []
        last_push = 0.0
        loop = asyncio.get_running_loop()

        async with Agent(agent_cfg) as agent:
            response = await agent.chat(task_prompt)
            async for token in response:
                chunks.append(token)
                now = loop.time()
                if on_progress and (now - last_push) >= 1.5:
                    last_push = now
                    await on_progress(header + "\n\n---\n\n" + "".join(chunks))

        return "".join(chunks).strip() or "Antigravity SDK 未返回有效排查内容。"


class LocalLSBackend(BaseTroubleshootBackend):
    name = "local_ls"
    description = "本机 Antigravity 桌面端（免 API Key，复用桌面登录态）"

    def __init__(self, config: AppConfig, project_root: Path) -> None:
        self.config = config
        self.project_root = project_root

    def _resolve_ls_credentials(self) -> tuple[str, str]:
        """动态获取最新 Antigravity LS 地址与 CSRF 令牌（优先读取 SessionStart Hook 同步的 ls_runtime.json）。"""
        runtime_file = self.project_root / "ls_runtime.json"
        if runtime_file.exists():
            try:
                data = json.loads(runtime_file.read_text(encoding="utf-8"))
                addr = str(data.get("antigravity_ls_address") or "").strip()
                csrf = str(data.get("antigravity_csrf_token") or "").strip()
                if addr and csrf:
                    return addr, csrf
            except Exception:
                pass
        return self.config.antigravity_ls_address, self.config.antigravity_csrf_token

    def _resolve_readonly_ssh_prefix(self) -> str:
        """构造调用只读 SSH CLI 的命令前缀：优先使用项目 .venv 或系统 Python（确保 stdout JSON 完整输出）。"""
        if getattr(sys, "frozen", False):
            venv_py = self.project_root / ".venv" / "Scripts" / "python.exe"
            if venv_py.exists():
                return f'"{venv_py}" -m wecom_ops_bot.readonly_ssh'
            import shutil

            sys_py = shutil.which("python") or "python"
            return f'"{sys_py}" -m wecom_ops_bot.readonly_ssh'
        return f'"{sys.executable}" -m wecom_ops_bot.readonly_ssh'

    async def troubleshoot(
        self,
        req: IssueRequest,
        model: str,
        on_progress: ProgressCallback | None = None,
        audit_file: Path | None = None,
        pop_guidance: GuidancePopper | None = None,
        on_conv_created: Callable[[str], None] | None = None,
        custom_prompt: str | None = None,
        title_prefix: str = "企微排查",
    ) -> str:
        addr, csrf = self._resolve_ls_credentials()
        if not addr or not csrf:
            raise RuntimeError(
                "未检测到 `ANTIGRAVITY_LS_ADDRESS` / `ANTIGRAVITY_CSRF_TOKEN`。"
                "请先打开 Antigravity 桌面端并进入任意对话触发自动连接同步，或切换为 `codex` / `openai_compat` 后端。"
            )

        effective_model = model or self.config.agent_model or "gemini-4-neon-medium"
        header = format_preflight_summary(req, self.name, effective_model)
        if on_progress:
            await on_progress(header + "\n\n⏳ 正在向本机 Antigravity 桌面端发起只读排查会话...")

        audit_arg = f' --audit-file "{audit_file}"' if audit_file else ""
        effective_budget = self.config.effective_max_ssh_calls(req.deploy_mode)
        max_calls_arg = f" --max-calls {effective_budget}" if effective_budget > 0 else ""
        deploy_arg = f" --deploy-mode {req.deploy_mode}"
        ssh_cli_prefix = self._resolve_readonly_ssh_prefix()
        hops_hint = ""
        if req.deploy_mode in {"dual", "multi", "cluster"}:
            hops_hint = (
                f"\n- **多级跳转已开放（`{req.deploy_mode}` 模式，最多 3 跳）**：如需经入口机继续跳转到子机/容器/Pod，可附加 "
                f'`--hops "<跳1>,<跳2>"`（支持 SSH 主机/IP、`docker:<容器名>`、`k8s:<ns>/<pod>`，如 `--hops "master,docker:xanole"` 或 `--hops "172.19.49.11,172.19.49.12"`）。'
            )
        endpoint_cli_arg = req.endpoint or "<请先read_file截图提取目标IP或IP:端口>"
        cli_hint = (
            f"请通过本项目的只读 SSH CLI 执行远端命令（严禁直接调用裸 ssh，严禁任何写操作，每次仅传单条命令，务必保留 `--audit-file`、`--deploy-mode` 与 `--max-calls` 参数）：\n"
            f"`{ssh_cli_prefix} --endpoint {endpoint_cli_arg} "
            f"--user {req.ssh_user} --password {req.ssh_password} --node <direct|master|slave>{deploy_arg}{audit_arg}{max_calls_arg} --cmd \"<只读命令>\"`\n"
            f"- 提示：命令允许 `2>/dev/null`；若 SQL/正则包含复杂单双引号或管道（在 Windows PowerShell 下易被转义吃引号），请改用 `--cmd-b64 <UTF-8 Base64>` 传参，零转义报错。"
            f"{hops_hint}"
        )
        prompt = (
            custom_prompt
            if custom_prompt
            else (
                SYSTEM_INSTRUCTIONS
                + "\n\n"
                + cli_hint
                + "\n\n---\n\n"
                + build_troubleshoot_prompt(req, self.project_root, include_ssh_creds=True)
            )
        )

        conv_title = (
            f"{title_prefix}[追问#{req.followup_round}]：{req.problem[:20]}"
            if req.followup_round > 0
            else f"{title_prefix}：{req.problem[:24]}"
        )
        create_body: dict = {
            "title": conv_title,
            "model": effective_model,
            "tags": ["wecom-ops-bot"],
            "prompt": [{"text": prompt}],
        }
        if self.config.antigravity_project_id:
            create_body["projectId"] = self.config.antigravity_project_id

        try:
            created = await asyncio.to_thread(self._ls_post, "CreateConversation", create_body)
        except RuntimeError as exc:
            # 若指定的模型名不被当前 Antigravity 版本识别，自动回退默认模型重试一次
            if "unknown model" in str(exc).lower() and "model" in create_body:
                fallback_body = dict(create_body)
                fallback_body.pop("model", None)
                created = await asyncio.to_thread(self._ls_post, "CreateConversation", fallback_body)
            else:
                raise
        conv = created.get("conversation") or {}
        conv_id = conv.get("id", "")
        if not conv_id:
            raise RuntimeError(f"创建 Antigravity 会话失败：{created}")

        # 追问开启新轮次后，自动将上一轮旧会话归档隐藏出左侧列表（保留完整日志，避免同问题刷屏）
        if req.followup_round > 0 and req.previous_conv_id and req.previous_conv_id != conv_id:
            try:
                await asyncio.to_thread(
                    self._ls_post,
                    "UpdateConversation",
                    {
                        "conversationId": req.previous_conv_id,
                        "annotations": {"archived": True},
                    },
                )
            except Exception:
                pass

        if on_conv_created is not None:
            on_conv_created(conv_id)

        return await self.wait_for_conversation(
            conv_id=conv_id,
            header=header,
            on_progress=on_progress,
        )

    def _ls_post(self, method: str, body: dict) -> dict:
        addr, csrf = self._resolve_ls_credentials()
        if not addr or not csrf:
            raise RuntimeError("缺少 Antigravity LS 连接凭据，请先打开 Antigravity 任意对话触发自动同步。")
        url = f"http://{addr}/product.v1.ConversationService/{method}"
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        http_req = urllib.request.Request(
            url,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Connect-Protocol-Version": "1",
                "x-antigravity-csrf-token": csrf,
            },
        )
        # 本机环回接口强制绕过系统代理，避免代理软件误拦截 localhost 返回 400/502
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(http_req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            raise RuntimeError(f"Antigravity {method} HTTP {exc.code}: {detail or exc.reason}") from exc

    async def wait_for_conversation(
        self,
        conv_id: str,
        header: str = "",
        on_progress: ProgressCallback | None = None,
        max_wait_seconds: int = 900,
    ) -> str:
        """持续监听指定 Antigravity 会话直到结束，返回最终排查报告。"""
        brain_dir = Path.home() / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs"
        seen_running = False
        elapsed = 0
        poll_interval = 2
        stable_reply_ticks = 0
        last_reply_snapshot = ""

        while elapsed < max_wait_seconds:
            await asyncio.sleep(poll_interval)
            elapsed += poll_interval

            run_state = ""
            addr_now, csrf_now = self._resolve_ls_credentials()
            if addr_now and csrf_now:
                try:
                    state_resp = await asyncio.to_thread(
                        self._ls_post, "GetConversation", {"conversationId": conv_id}
                    )
                    run_state = ((state_resp.get("conversation") or {}).get("state") or {}).get("runState", "")
                except Exception:
                    run_state = ""

            if run_state == "RUN_STATE_RUNNING":
                seen_running = True

            has_bg_tasks = self._has_running_background_tasks(brain_dir)
            if has_bg_tasks:
                seen_running = True

            latest_reply = self._read_latest_planner_reply(brain_dir, require_terminal=True)
            if latest_reply:
                if latest_reply == last_reply_snapshot:
                    stable_reply_ticks += 1
                else:
                    last_reply_snapshot = latest_reply
                    stable_reply_ticks = 0
            else:
                last_reply_snapshot = ""
                stable_reply_ticks = 0

            # 判定完成：明确 IDLE 且无未完成的后台任务，且已产生终态回复
            is_idle = run_state in {"RUN_STATE_IDLE", ""} and not has_bg_tasks
            looks_interim = bool(latest_reply) and self._looks_like_interim_notice(latest_reply)
            if is_idle and latest_reply:
                if looks_interim:
                    # 疑似过渡句（如 "waiting for ... / 请稍候"）：多等 10s 确认无后续唤醒再返回
                    if stable_reply_ticks >= 5:
                        return latest_reply
                elif seen_running or stable_reply_ticks >= 3 or elapsed >= 12:
                    return latest_reply
            if run_state == "RUN_STATE_IDLE" and not has_bg_tasks and (seen_running or elapsed >= 20):
                await asyncio.sleep(1.5)
                latest_reply = self._read_latest_planner_reply(brain_dir, require_terminal=True)
                if latest_reply and not self._looks_like_interim_notice(latest_reply):
                    return latest_reply
                if not self._has_running_background_tasks(brain_dir) and latest_reply and stable_reply_ticks >= 5:
                    return latest_reply

            if on_progress and elapsed % 10 == 0:
                if has_bg_tasks:
                    status_tip = f"⏳ 正在等待后台只读命令返回（已运行 {elapsed}s，会话 `{conv_id[:8]}`）..."
                else:
                    status_tip = f"⏳ 正在只读排查中（已运行 {elapsed}s，会话 `{conv_id[:8]}`）..."
                prefix = f"{header}\n\n" if header else ""
                await on_progress(f"{prefix}{status_tip}")

        fallback = self._read_latest_planner_reply(brain_dir, require_terminal=False)
        if fallback:
            return fallback
        prefix = f"{header}\n\n" if header else ""
        return (
            f"{prefix}⚠️ Antigravity 会话（`{conv_id}`）暂未读取到最终文本报告，"
            f"请稍后发送 `/fetch {conv_id[:8]}` 拉取或在 Antigravity 桌面端查看。"
        )

    @staticmethod
    def resolve_conv_id(prefix: str) -> str | None:
        """根据前 8 位或完整 ID 在本地 brain 目录查找对应会话 ID。"""
        brain_root = Path.home() / ".gemini" / "antigravity" / "brain"
        if not brain_root.exists():
            return None
        cleaned = prefix.strip().lower()
        for entry in brain_root.iterdir():
            if entry.is_dir() and entry.name.lower().startswith(cleaned):
                return entry.name
        return None

    def read_conversation_report(self, conv_id: str) -> str:
        brain_dir = Path.home() / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs"
        return self._read_latest_planner_reply(brain_dir)

    @staticmethod
    def _parse_iso_ts(raw: str) -> float | None:
        if not raw:
            return None
        try:
            text = raw.strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            return datetime.fromisoformat(text).timestamp()
        except Exception:
            return None

    @staticmethod
    def _looks_like_final_report(content: str) -> bool:
        """判断最后一条 PLANNER_RESPONSE 是否已是完整的最终排查报告（而非“正在等待后台命令”的过渡话术）。"""
        if not content:
            return False
        markers = (
            "## 结论与根因摘要",
            "## 详细排查报告",
            "### 1. 现象与排查范围",
            "### 5. 代码仓库定位线索",
            "归档标题",
        )
        return any(m in content for m in markers)

    @classmethod
    def _has_running_background_tasks(cls, logs_dir: Path, stale_after_seconds: float = 150.0) -> bool:
        """检查会话 transcript 中是否仍有真正未完成的后台命令。

        注意：Antigravity 的 transcript.jsonl 为只追加日志，后台任务完成后会追加一条
        `SYSTEM_MESSAGE`（`sender=<task_id>` / `Task id "<task_id>" finished`），
        并不会回头改写原步骤的 `status == "RUNNING"`。因此必须：
        1. 匹配 task_id 并在收到完成通知后将其移除；
        2. 若最后一步已输出无 tool_calls 的正式最终排查报告，则不再阻塞；
        3. 对超过 stale_after_seconds（默认 150s，大于单条 SSH 60s 硬超时）的僵尸 RUNNING 行自动放行。
        """
        task_id_re = re.compile(r"task id:\s*([^\s\"'<>]+)", re.IGNORECASE)
        sender_re = re.compile(r"sender=([^\s\"'<>]+)")
        finished_id_re = re.compile(r'Task id\s+"([^"]+)"\s+(?:finished|failed|cancelled|killed)', re.IGNORECASE)

        for filename in ("transcript.jsonl", "transcript_full.jsonl"):
            path = logs_dir / filename
            if not path.exists():
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue

            items: list[dict] = []
            for raw_line in lines:
                if not raw_line.strip():
                    continue
                try:
                    items.append(json.loads(raw_line))
                except json.JSONDecodeError:
                    continue
            if not items:
                return False

            # 如果最后一步已经是无 tool_calls 且 DONE 的正式排查报告，直接判定无未完成后台任务
            last_item = items[-1]
            if (
                last_item.get("type") == "PLANNER_RESPONSE"
                and last_item.get("status") == "DONE"
                and not last_item.get("tool_calls")
                and cls._looks_like_final_report(str(last_item.get("content") or ""))
            ):
                return False

            active_tasks: dict[str, float | None] = {}
            unnamed_running: list[float | None] = []
            for item in items:
                content = str(item.get("content") or "")
                status = str(item.get("status") or "")
                ts = cls._parse_iso_ts(str(item.get("created_at") or ""))

                # 记录启动的后台任务
                if status == "RUNNING":
                    m_tid = task_id_re.search(content)
                    if m_tid:
                        active_tasks[m_tid.group(1)] = ts
                    else:
                        unnamed_running.append(ts)
                    continue

                # 匹配已完成的后台任务通知并移出活跃集合
                if active_tasks and content:
                    for m_fin in finished_id_re.finditer(content):
                        active_tasks.pop(m_fin.group(1), None)
                    if item.get("type") == "SYSTEM_MESSAGE" or "finished" in content.lower() or "exited" in content.lower():
                        for m_sender in sender_re.finditer(content):
                            active_tasks.pop(m_sender.group(1), None)

            now_ts = datetime.now(timezone.utc).timestamp()
            for tid, started_ts in list(active_tasks.items()):
                if started_ts is not None and (now_ts - started_ts) > stale_after_seconds:
                    active_tasks.pop(tid, None)
            if active_tasks:
                return True

            # 对于无 task_id 的 RUNNING 行，未超时且尚未产出正式报告时视为仍在运行
            for started_ts in unnamed_running:
                if started_ts is None or (now_ts - started_ts) <= stale_after_seconds:
                    return True
            return False
        return False

    @staticmethod
    def _looks_like_interim_notice(content: str) -> bool:
        """判断短回复是否为等待后台命令/排查中的过渡句，避免误当最终报告提前截胡。"""
        text = (content or "").strip()
        if not text or len(text) > 400:
            return False
        if LocalLSBackend._looks_like_final_report(text):
            return False
        low = text.lower()
        return any(
            k in low
            for k in (
                "waiting for",
                "please wait",
                "inspecting",
                "in progress",
                "请稍候",
                "请稍等",
                "正在排查",
                "正在核查",
                "正在等待",
                "正在通过只读方式",
                "后台命令",
            )
        )

    @staticmethod
    def _read_latest_planner_reply(logs_dir: Path, require_terminal: bool = True) -> str:
        """读取最新终态回复。

        当 require_terminal=True 时，仅当 transcript 末尾本身就是无 tool_calls 的 DONE PLANNER_RESPONSE
        才返回正文；若其后已有新的工具调用/系统消息/运行中步骤，说明前面的文本只是历史过渡句，返回空字符串。
        """
        for filename in ("transcript_full.jsonl", "transcript.jsonl"):
            path = logs_dir / filename
            if not path.exists():
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for raw_line in reversed(lines):
                if not raw_line.strip():
                    continue
                try:
                    item = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue
                step_type = item.get("type")
                if step_type == "PLANNER_RESPONSE":
                    content = (item.get("content") or "").strip()
                    has_tools = bool(item.get("tool_calls"))
                    status = str(item.get("status") or "")
                    if not require_terminal:
                        if content:
                            return content
                        continue
                    if content and not has_tools and status in {"DONE", ""}:
                        return content
                    # 末尾是带 tool_calls 的 PLANNER_RESPONSE 或仍在生成 -> 尚未结束
                    return ""
                if require_terminal:
                    # 末尾是工具输出 / SYSTEM_MESSAGE / GENERIC -> 之前的 PLANNER_RESPONSE 均已过时
                    return ""
        return ""
