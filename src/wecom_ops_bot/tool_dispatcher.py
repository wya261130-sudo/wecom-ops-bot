"""统一 Tool Dispatcher：执行侧只读硬拦截、防提示注入隔离、脱敏与结构化审计（阶段 3）。

核心安全原则：
- 不把安全寄托在 System Prompt 上，所有只读与敏感边界必须在 Python 执行层硬拦截；
- 禁止 `sh -c` / `bash -c`、写操作、删除/重启、读取私钥/敏感凭证文件、SQL 写/多语句注入、HTTP 非 GET/HEAD 或元数据 SSRF；
- 越权命中直接返回 `permission_denied`，不执行任何底层操作，也不触发模型重试；
- 所有不可信工具返回均先脱敏、转义伪造闭合标签，再用 `<untrusted_tool_output>` 包裹后进入 LLM 上下文。
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from wecom_ops_bot.readonly_ssh import ReadOnlyCommandError, validate_readonly_command
from wecom_ops_bot.redactor import redact_sensitive_text
from wecom_ops_bot.reliability import validate_tool_arguments

# 高危命令/路径/注入硬拦截规则
_SHELL_WRAP_RE = re.compile(r"\b(?:sh|bash|zsh|dash|ksh)\s+-[a-zA-Z]*c\b", re.IGNORECASE)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/shadow|/root/\.ssh/|/\.ssh/id_|id_rsa|id_ed25519|\.pem\b|\.key\b|\.env\b|credentials\.json|ssh_credentials\.json)",
    re.IGNORECASE,
)
_ENV_DUMP_RE = re.compile(r"^\s*(?:env|printenv|export\s+-p|set)\s*(?:\||$)", re.IGNORECASE)
_SQL_WRITE_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|GRANT|REVOKE|LOAD\s+DATA|INTO\s+OUTFILE)\b",
    re.IGNORECASE,
)
_SQL_COMMENT_INJECT_RE = re.compile(r"(?:--[\s]|/\*|\*/)")
_HTTP_MUTATING_RE = re.compile(r"\bcurl\b.*(?:-X\s*(?:POST|PUT|DELETE|PATCH)|--data|--data-raw|-d\s|-F\s|-T\s)", re.IGNORECASE)
_SSRF_METADATA_RE = re.compile(r"(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)", re.IGNORECASE)
_UNTRUSTED_CLOSE_TAG_RE = re.compile(r"</\s*untrusted_tool_output\s*>", re.IGNORECASE)


def wrap_untrusted_output(tool_name: str, raw_text: str) -> str:
    """脱敏 + 转义伪造闭合标签 + 用显式 XML 边界包裹不可信外部输出，防提示注入。"""
    redacted = redact_sensitive_text(raw_text or "")
    escaped = _UNTRUSTED_CLOSE_TAG_RE.sub("&lt;/untrusted_tool_output&gt;", redacted)
    safe_tool = re.sub(r"[^A-Za-z0-9_.-]", "_", tool_name or "unknown")
    return f'<untrusted_tool_output tool="{safe_tool}">\n{escaped}\n</untrusted_tool_output>'


def check_readonly_policy(command: str) -> tuple[bool, str]:
    """执行层纵深只读策略校验：在既有白名单之上叠加 Shell 拼接、私钥路径、SQL 写注入、HTTP 写/SSRF 硬拦截。"""
    cmd = (command or "").strip()
    if not cmd:
        return False, "空命令被拒绝"
    if _SHELL_WRAP_RE.search(cmd):
        return False, "禁止通过 sh -c / bash -c 拼接执行命令"
    if _SENSITIVE_PATH_RE.search(cmd):
        return False, "禁止读取私钥、/etc/shadow 或凭证配置文件"
    if _ENV_DUMP_RE.search(cmd):
        return False, "禁止全量导出环境变量以防密钥泄露"
    if _SSRF_METADATA_RE.search(cmd):
        return False, "禁止访问云主机元数据地址（SSRF 防护）"
    if _HTTP_MUTATING_RE.search(cmd):
        return False, "HTTP 仅允许只读 GET/HEAD 请求，禁止 POST/PUT/DELETE"

    # 若包含数据库查询客户端，额外校验 SQL 只读边界（禁止写关键字、多语句分号、注释注入）
    if re.search(r"\b(?:mysql|psql|gsql|sqlite3|clickhouse-client)\b", cmd, re.IGNORECASE):
        if _SQL_WRITE_RE.search(cmd):
            return False, "SQL 仅允许只读 SELECT/SHOW/EXPLAIN，禁止任何写或 DDL 关键字"
        if _SQL_COMMENT_INJECT_RE.search(cmd):
            return False, "SQL 禁止包含注释注入符号（-- / /* */）"
        if ";" in cmd:
            return False, "SQL 禁止多语句分号注入"

    # 复用现有代码级只读命令白名单校验
    try:
        validate_readonly_command(cmd)
    except ReadOnlyCommandError as exc:
        return False, str(exc)

    return True, ""


@dataclass
class ToolAuditRecord:
    timestamp: str
    task_id: str
    operator: str
    tool_name: str
    redacted_args: str
    decision: str  # "allow" | "deny" | "validation_error"
    reason: str
    duration_ms: float


@dataclass
class DispatchResult:
    ok: bool
    decision: str  # "allow" | "deny" | "validation_error" | "error"
    error_code: str = ""
    llm_message: str = ""
    raw_output_redacted: str = ""
    audit: ToolAuditRecord | None = None


class ToolDispatcher:
    """统一受控只读工具分发器。"""

    def __init__(
        self,
        *,
        executor: Callable[[str, str], dict[str, Any]],
        audit_jsonl_path: Path | None = None,
        allowed_tools: tuple[str, ...] = ("run_readonly_ssh",),
    ) -> None:
        self.executor = executor
        self.audit_jsonl_path = Path(audit_jsonl_path) if audit_jsonl_path else None
        self.allowed_tools = set(allowed_tools)
        self.audit_records: list[ToolAuditRecord] = []

    def _emit_audit(self, rec: ToolAuditRecord) -> None:
        self.audit_records.append(rec)
        if self.audit_jsonl_path is not None:
            try:
                self.audit_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_jsonl_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(asdict(rec), ensure_ascii=False) + "\n")
            except OSError:
                pass

    def dispatch(
        self,
        tool_name: str,
        raw_arguments: str | dict[str, Any],
        *,
        task_id: str = "",
        operator: str = "",
    ) -> DispatchResult:
        t0 = time.perf_counter()
        raw_args_str = raw_arguments if isinstance(raw_arguments, str) else json.dumps(raw_arguments, ensure_ascii=False)
        redacted_args = redact_sensitive_text(raw_args_str)[:400]
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # 1. 工具名白名单硬拦截
        if tool_name not in self.allowed_tools:
            reason = f"工具 `{tool_name}` 不在只读白名单 {sorted(self.allowed_tools)} 中"
            rec = ToolAuditRecord(ts, task_id, operator, tool_name, redacted_args, "deny", reason, round((time.perf_counter() - t0) * 1000, 2))
            self._emit_audit(rec)
            return DispatchResult(
                ok=False,
                decision="deny",
                error_code="permission_denied",
                llm_message=json.dumps({"ok": False, "error_code": "permission_denied", "reason": reason}, ensure_ascii=False),
                audit=rec,
            )

        # 2. 强类型 Schema 参数校验（失败返回自修反馈）
        val = validate_tool_arguments(tool_name, raw_arguments)
        if not val.ok or val.parsed is None:
            rec = ToolAuditRecord(ts, task_id, operator, tool_name, redacted_args, "validation_error", val.repair_feedback[:200], round((time.perf_counter() - t0) * 1000, 2))
            self._emit_audit(rec)
            return DispatchResult(
                ok=False,
                decision="validation_error",
                error_code="invalid_arguments",
                llm_message=json.dumps({"ok": False, "error_code": "invalid_arguments", "feedback": val.repair_feedback}, ensure_ascii=False),
                audit=rec,
            )

        # 3. 执行侧只读策略硬拦截（越权直接 permission_denied，绝不执行底层命令）
        allowed, deny_reason = check_readonly_policy(val.parsed.command)
        if not allowed:
            rec = ToolAuditRecord(ts, task_id, operator, tool_name, redacted_args, "deny", deny_reason, round((time.perf_counter() - t0) * 1000, 2))
            self._emit_audit(rec)
            return DispatchResult(
                ok=False,
                decision="deny",
                error_code="permission_denied",
                llm_message=json.dumps({"ok": False, "error_code": "permission_denied", "reason": deny_reason}, ensure_ascii=False),
                audit=rec,
            )

        # 4. 通过校验后执行底层只读查询，并对输出执行双边界脱敏 + 防提示注入 XML 隔离
        try:
            res = self.executor(val.parsed.command, val.parsed.node)
            serialized = json.dumps(res, ensure_ascii=False)
            redacted_out = redact_sensitive_text(serialized)
            wrapped = wrap_untrusted_output(tool_name, redacted_out)
            rec = ToolAuditRecord(ts, task_id, operator, tool_name, redacted_args, "allow", "", round((time.perf_counter() - t0) * 1000, 2))
            self._emit_audit(rec)
            return DispatchResult(
                ok=bool(res.get("ok", True)),
                decision="allow",
                llm_message=wrapped,
                raw_output_redacted=redacted_out,
                audit=rec,
            )
        except Exception as exc:
            err_msg = redact_sensitive_text(str(exc))
            rec = ToolAuditRecord(ts, task_id, operator, tool_name, redacted_args, "error", err_msg[:200], round((time.perf_counter() - t0) * 1000, 2))
            self._emit_audit(rec)
            return DispatchResult(
                ok=False,
                decision="error",
                error_code="tool_execution_error",
                llm_message=wrap_untrusted_output(tool_name, json.dumps({"ok": False, "error": err_msg}, ensure_ascii=False)),
                raw_output_redacted=err_msg,
                audit=rec,
            )
