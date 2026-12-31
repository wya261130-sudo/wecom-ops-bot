"""通用 CLI Agent 后端适配器。

支持一键对接任何命令行 AI 客户端，例如：
- Claude Code:  `claude -p --model {model}`
- Codex CLI:    `codex exec -`
- Gemini CLI:   `gemini -p`
- 自定义脚本:    `python my_agent.py`

Prompt 默认通过 stdin 传入，彻底规避 Windows 命令行长度与引号转义问题。
"""

from __future__ import annotations

import asyncio
import os
import re
import shlex
import shutil
import sys
import tempfile
from collections.abc import Callable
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
from wecom_ops_bot.session_manager import IssueRequest


class CLIAgentBackend(BaseTroubleshootBackend):
    name = "cli_agent"
    description = "外部 CLI Agent（支持 Claude Code / Codex / Gemini CLI 等任意命令行客户端）"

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
        cmd_template = self.config.cli_agent_cmd.strip()
        if not cmd_template:
            raise RuntimeError(
                "使用 `cli_agent` 后端需在 `.env` 中配置 `CLI_AGENT_CMD`，例如：`claude -p` 或 `codex exec -`。"
            )

        effective_model = model or self.config.agent_model
        header = format_preflight_summary(req, self.name, effective_model)
        if on_progress:
            await on_progress(header + f"\n\n⏳ 正在调用外部 CLI Agent（`{cmd_template}`）执行只读排查...")

        audit_arg = f' --audit-file "{audit_file}"' if audit_file else ""
        endpoint_cli_arg = req.endpoint or "<请先read_file截图提取目标IP或IP:端口>"
        cli_hint = (
            f"请通过本项目的只读 SSH CLI 执行远端命令（严禁直接调用裸 ssh，严禁任何写操作，每次仅传单条命令）：\n"
            f"`{sys.executable} -m wecom_ops_bot.readonly_ssh --endpoint {endpoint_cli_arg} "
            f"--user {req.ssh_user} --password {req.ssh_password} --node <direct|master|slave>{audit_arg} --cmd \"<只读命令>\"`"
        )
        full_prompt = (
            SYSTEM_INSTRUCTIONS
            + "\n\n"
            + cli_hint
            + "\n\n---\n\n"
            + build_troubleshoot_prompt(req, self.project_root, include_ssh_creds=True)
        )

        rendered = cmd_template.replace("{model}", effective_model)
        argv = shlex.split(rendered, posix=False)
        child_env = os.environ.copy()
        if audit_file:
            child_env["OPS_BOT_AUDIT_FILE"] = str(audit_file)
        effective_budget = self.config.effective_max_ssh_calls(req.deploy_mode)
        if effective_budget > 0:
            child_env["OPS_BOT_MAX_SSH_CALLS"] = str(effective_budget)

        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(self.project_root),
            env=child_env,
        )

        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(full_prompt.encode("utf-8")),
                timeout=self.config.cli_agent_timeout,
            )
        except asyncio.CancelledError:
            if proc.returncode is None:
                proc.kill()
                try:
                    await proc.wait()
                except Exception:
                    pass
            raise
        except asyncio.TimeoutError as exc:
            proc.kill()
            raise RuntimeError(f"外部 CLI Agent 执行超时（>{self.config.cli_agent_timeout}s）") from exc

        stdout = stdout_bytes.decode("utf-8", errors="replace").strip()
        stderr = stderr_bytes.decode("utf-8", errors="replace").strip()

        if proc.returncode != 0:
            raise RuntimeError(f"外部 CLI Agent 退出码 {proc.returncode}：{stderr or stdout[:500]}")

        return stdout or stderr or "外部 CLI Agent 未返回有效内容。"


class CodexCLIBackend(BaseTroubleshootBackend):
    """专用 OpenAI Codex CLI 后端（复用 ~/.codex 登录态与 config.toml）。"""

    name = "codex"
    description = "本机 Codex CLI（复用 ~/.codex 登录态，免额外 API Key）"

    ANTIGRAVITY_MODEL_ALIASES = {"flash", "pro", "flash_lite"}
    SESSION_ID_RE = re.compile(r"^session id:\s*([0-9a-fA-F-]{8,})$", re.IGNORECASE)

    def __init__(self, config: AppConfig, project_root: Path) -> None:
        self.config = config
        self.project_root = project_root

    def _resolve_codex_bin(self) -> str:
        if self.config.codex_bin and Path(self.config.codex_bin).exists():
            return self.config.codex_bin
        found = shutil.which("codex")
        if found:
            return found
        # 自动探测 Windows 本地 Codex 安装目录
        local_app = os.getenv("LOCALAPPDATA", "")
        if local_app:
            bin_root = Path(local_app) / "OpenAI" / "Codex" / "bin"
            if bin_root.exists():
                candidates = sorted(bin_root.glob("*/codex.exe"), key=lambda p: p.stat().st_mtime, reverse=True)
                if candidates:
                    return str(candidates[0])
        raise RuntimeError(
            "未找到 `codex.exe`。请在 `.env` 中设置 `CODEX_BIN=<codex.exe 完整路径>`。"
        )

    async def troubleshoot(
        self,
        req: IssueRequest,
        model: str,
        on_progress: ProgressCallback | None = None,
        audit_file: Path | None = None,
        pop_guidance: GuidancePopper | None = None,
        on_session_id: Callable[[str], None] | None = None,
        custom_prompt: str | None = None,
        stage_label: str = "Codex CLI",
        max_calls_override: int | None = None,
    ) -> str:
        codex_bin = self._resolve_codex_bin()
        # 避免把 Antigravity 的 flash/pro/gemini 别名传给 Codex
        effective_model = ""
        if model and model.lower() not in self.ANTIGRAVITY_MODEL_ALIASES and not model.lower().startswith("gemini"):
            effective_model = model
        elif self.config.codex_model:
            effective_model = self.config.codex_model

        use_resume = bool(req.followup_question and req.codex_session_id)
        header = format_preflight_summary(req, self.name, effective_model or "codex默认模型")
        if on_progress:
            if use_resume:
                await on_progress(
                    f"{header}\n\n⏳ 正在通过 `codex exec resume` 原生续接会话 `{req.codex_session_id[:8]}`..."
                )
            else:
                await on_progress(header + f"\n\n⏳ 正在启动 {stage_label} 执行只读采集/排查...")

        audit_arg = f' --audit-file "{audit_file}"' if audit_file else ""
        endpoint_cli_arg = req.endpoint or "<请先read_file截图提取目标IP或IP:端口>"
        cli_hint = (
            f"请通过本项目的只读 SSH CLI 执行远端命令（严禁直接调用裸 ssh，严禁任何写操作，每次仅传单条命令）：\n"
            f"`{sys.executable} -m wecom_ops_bot.readonly_ssh --endpoint {endpoint_cli_arg} "
            f"--user {req.ssh_user} --password {req.ssh_password} --node <direct|master|slave>{audit_arg} --cmd \"<只读命令>\"`\n"
            f"效率要求：请聚焦核心日志与关键证据，尽量在 12~15 次只读查询内完成定位并立即输出最终 Markdown 报告，不要无休止翻查无关文件。"
        )

        with tempfile.NamedTemporaryFile(prefix="codex_report_", suffix=".md", delete=False) as tmp:
            output_file = Path(tmp.name)

        sandbox_mode = self.config.codex_sandbox or "danger-full-access"
        if use_resume:
            # 原生续聊：支持自定义增量取证 Prompt（三层漏斗追问）或默认追问 Prompt
            full_prompt = (
                custom_prompt
                if custom_prompt
                else (
                    f"【第 {req.followup_round} 轮追问 / 续查】请直接基于当前会话已收集到的上下文继续只读深挖：\n"
                    f"> {req.followup_question}\n\n"
                    f"如需补充执行只读 SSH 命令，请继续使用：\n{cli_hint}\n\n"
                    f"请直接给出针对本次追问的确凿日志证据与根因结论。"
                )
            )
            argv = [
                codex_bin,
                "exec",
                "resume",
                "--skip-git-repo-check",
                "-c",
                f'sandbox_mode="{sandbox_mode}"',
                "-o",
                str(output_file),
            ]
            if effective_model:
                argv.extend(["-m", effective_model])
            argv.extend([req.codex_session_id, "-"])
        else:
            full_prompt = (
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
            # 去掉 --ephemeral，保留原生 session 供后续追问/超时续查 resume 复用
            argv = [
                codex_bin,
                "exec",
                "--skip-git-repo-check",
                "--color",
                "never",
                "-s",
                sandbox_mode,
                "-C",
                str(self.project_root),
                "-o",
                str(output_file),
            ]
            if effective_model:
                argv.extend(["-m", effective_model])
            argv.append("-")

        child_env = os.environ.copy()
        if audit_file:
            child_env["OPS_BOT_AUDIT_FILE"] = str(audit_file)
        effective_max_calls = (
            max_calls_override if max_calls_override is not None else self.config.effective_max_ssh_calls(req.deploy_mode)
        )
        if effective_max_calls > 0:
            child_env["OPS_BOT_MAX_SSH_CALLS"] = str(effective_max_calls)

        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(self.project_root),
            env=child_env,
        )

        assert proc.stdin is not None
        proc.stdin.write(full_prompt.encode("utf-8"))
        await proc.stdin.drain()
        proc.stdin.close()

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []
        latest_step_hint = ""
        captured_sid = req.codex_session_id

        async def _drain_stream(stream: asyncio.StreamReader | None, bucket: list[str]) -> None:
            nonlocal latest_step_hint, captured_sid
            if stream is None:
                return
            while True:
                raw = await stream.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip()
                bucket.append(line)
                stripped = line.strip()
                if stripped:
                    m_sid = self.SESSION_ID_RE.match(stripped)
                    if m_sid:
                        captured_sid = m_sid.group(1)
                        if on_session_id is not None:
                            on_session_id(captured_sid)
                    elif not stripped.startswith("warning:"):
                        latest_step_hint = stripped[:160]

        async def _progress_ticker() -> None:
            elapsed = 0
            while proc.returncode is None:
                await asyncio.sleep(10)
                elapsed += 10
                if proc.returncode is None and on_progress:
                    detail = f"\n> 最新动态：`{latest_step_hint}`" if latest_step_hint else ""
                    await on_progress(f"{header}\n\n⏳ Codex CLI 正在只读排查中（已运行 {elapsed}s）...{detail}")

        drain_out = asyncio.create_task(_drain_stream(proc.stdout, stdout_lines))
        drain_err = asyncio.create_task(_drain_stream(proc.stderr, stderr_lines))
        ticker_task = asyncio.create_task(_progress_ticker())
        try:
            await asyncio.wait_for(
                asyncio.gather(proc.wait(), drain_out, drain_err),
                timeout=self.config.codex_timeout,
            )
        except asyncio.CancelledError:
            if proc.returncode is None:
                proc.kill()
                try:
                    await proc.wait()
                except Exception:
                    pass
            raise
        except asyncio.TimeoutError:
            proc.kill()
            try:
                await proc.wait()
            except Exception:
                pass

            max_auto_resumes = max(0, self.config.codex_max_auto_resumes)
            current_auto_count = int(getattr(req, "_auto_resume_count", 0))

            # 若已拿到原生 session_id 且未达自动续聊上限（默认 3 次），自动触发 codex exec resume
            if captured_sid and current_auto_count < max_auto_resumes:
                next_count = current_auto_count + 1
                is_last_auto = next_count >= max_auto_resumes
                if on_progress:
                    await on_progress(
                        f"{header}\n\n⏳ 本轮执行已达 {self.config.codex_timeout}s 上限，"
                        f"正在自动触发第 {next_count}/{max_auto_resumes} 次 `codex exec resume` 续聊（会话 `{captured_sid[:8]}`）..."
                    )
                if is_last_auto:
                    resume_prompt = (
                        f"这是第 {next_count}/{max_auto_resumes} 次（最后一次）自动续聊。"
                        f"请不要再做大范围探索（最多补查 1~2 条最关键命令），"
                        f"请立刻基于当前会话已收集到的全部日志证据，输出完整的阶段性/最终 Markdown 排查报告，"
                        f"并明确列出尚未确认的疑点供人工决定是否继续深挖。"
                    )
                else:
                    resume_prompt = (
                        f"上一轮排查已达单次执行时间上限，现已自动触发第 {next_count}/{max_auto_resumes} 次续聊。"
                        f"请接着上一步未完成的进度继续只读排查，如核心证据已齐请尽快输出完整 Markdown 排查报告。"
                    )

                resume_req = IssueRequest(
                    endpoint=req.endpoint,
                    ssh_user=req.ssh_user,
                    ssh_password=req.ssh_password,
                    deploy_mode=req.deploy_mode,
                    modules=list(req.modules),
                    modules_inferred=req.modules_inferred,
                    device_or_point=req.device_or_point,
                    problem=req.problem,
                    requirement=req.requirement,
                    kb_hits=list(req.kb_hits),
                    followup_question=resume_prompt,
                    previous_report=req.previous_report,
                    followup_round=req.followup_round + 1,
                    codex_session_id=captured_sid,
                )
                setattr(resume_req, "_auto_resume_count", next_count)
                return await self.troubleshoot(
                    req=resume_req,
                    model=model,
                    on_progress=on_progress,
                    audit_file=audit_file,
                    pop_guidance=pop_guidance,
                    on_session_id=on_session_id,
                )

            # 达到自动续聊上限（默认 3 次）仍未结束：返回当前已拿到的阶段性结论与进度，由人工确认是否继续
            partial_report = ""
            if output_file.exists():
                try:
                    partial_report = output_file.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    partial_report = ""
            recent_output = "\n".join(stdout_lines[-20:]).strip()
            progress_snippet = partial_report or recent_output or latest_step_hint or "暂未输出文字结论，请结合下方审计命令明细查看已核查项。"
            sid_hint = f"（会话 `{captured_sid[:8]}` 已保留）" if captured_sid else ""
            return (
                f"### ⏸️ 已达自动续聊上限（{current_auto_count}/{max_auto_resumes} 次），暂停等待人工确认\n\n"
                f"本次排查耗时较长，经过 {max_auto_resumes} 次自动续聊后仍未彻底结束{sid_hint}。当前已获取的阶段性结论/进度如下：\n\n"
                f"{progress_snippet[:3500]}\n\n"
                f"---\n"
                f"> 如需基于当前进度**继续续聊深挖**，请直接 `@我` 回复 **继续**（或补充更具体的排查方向）；如已足够定位，可直接人工介入处理。"
            )
        finally:
            ticker_task.cancel()
            drain_out.cancel()
            drain_err.cancel()
            for t in (ticker_task, drain_out, drain_err):
                try:
                    await t
                except asyncio.CancelledError:
                    pass

        report = ""
        try:
            if output_file.exists():
                report = output_file.read_text(encoding="utf-8", errors="replace").strip()
        finally:
            try:
                output_file.unlink(missing_ok=True)
            except OSError:
                pass

        stdout = "\n".join(stdout_lines).strip()
        stderr = "\n".join(stderr_lines).strip()

        if proc.returncode != 0 and not report:
            raise RuntimeError(f"Codex CLI 退出码 {proc.returncode}：{stderr[-500:] or stdout[-500:]}")

        return report or stdout or stderr or "Codex CLI 未返回有效排查报告。"
