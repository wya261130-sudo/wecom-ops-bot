"""链路可靠性与优雅降级模块（阶段 2）。

包含：
1. Tool 参数强类型校验与结构化自修反馈（禁止未校验 map 直接执行）
2. 错误分类（Retryable vs Fatal/Fast-Fail）与带抖动指数退避
3. 连续重复失败防死循环检测（LoopGuard）
4. 主备模型 Fallback 切换链
5. 非 LLM 纯代码确定性兜底报告渲染器
6. 输出副作用（报告导出 / 企微推送）幂等键与 TTL 去重存储
7. 测试/演练用故障注入器（FaultInjector）
"""

from __future__ import annotations

import hashlib
import json
import random
import time
import urllib.error
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

ErrorClass = Literal["retryable", "fatal"]


class AgentReliabilityError(Exception):
    """带错误分类语义的基础异常。"""

    def __init__(self, message: str, *, error_class: ErrorClass, code: str = "") -> None:
        super().__init__(message)
        self.error_class = error_class
        self.code = code


class RetryableLLMError(AgentReliabilityError):
    def __init__(self, message: str, *, code: str = "retryable") -> None:
        super().__init__(message, error_class="retryable", code=code)


class FatalLLMError(AgentReliabilityError):
    def __init__(self, message: str, *, code: str = "fatal") -> None:
        super().__init__(message, error_class="fatal", code=code)


def classify_error(exc: Exception) -> ErrorClass:
    """严格区分可重试（429/5xx/临时超时）与不可重试（401/403/只读拦截/预算耗尽）。"""
    if isinstance(exc, AgentReliabilityError):
        return exc.error_class
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in {401, 403, 400, 404}:
            return "fatal"
        if exc.code == 429 or 500 <= exc.code <= 599:
            return "retryable"
        return "fatal"
    if isinstance(exc, (TimeoutError, ConnectionResetError, urllib.error.URLError)):
        return "retryable"
    low = str(exc).lower()
    if any(k in low for k in ("permission_denied", "budget_exceeded", "401", "403", "unauthorized", "forbidden", "invalid_api_key")):
        return "fatal"
    if any(k in low for k in ("429", "rate limit", "timeout", "timed out", "500", "502", "503", "504", "temporarily unavailable")):
        return "retryable"
    return "fatal"


def retry_with_backoff(
    fn: Callable[[], Any],
    *,
    max_retries: int = 2,
    base_delay_sec: float = 0.25,
    max_delay_sec: float = 4.0,
    remaining_budget_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    rng: random.Random | None = None,
) -> tuple[Any, int]:
    """对可重试错误执行指数退避 + 随机抖动；不可重试错误立即 fast-fail。返回 (结果, 实际重试次数)。"""
    r = rng or random.Random()
    retries = 0
    while True:
        try:
            return fn(), retries
        except Exception as exc:
            err_cls = classify_error(exc)
            if err_cls == "fatal" or retries >= max_retries:
                raise
            delay = min(max_delay_sec, base_delay_sec * (2**retries)) + r.uniform(0.0, 0.15)
            if remaining_budget_fn is not None:
                rem = remaining_budget_fn()
                if rem <= 0.05:
                    raise FatalLLMError(f"budget_exceeded:no_time_for_retry ({exc})", code="budget_exceeded") from exc
                delay = min(delay, max(0.01, rem * 0.5))
            retries += 1
            sleep_fn(delay)


@dataclass(frozen=True)
class ValidatedSSHArgs:
    command: str
    node: Literal["direct", "master", "slave"] = "direct"


@dataclass(frozen=True)
class ToolValidationResult:
    ok: bool
    parsed: ValidatedSSHArgs | None = None
    repair_feedback: str = ""


ALLOWED_NODES = ("direct", "master", "slave")


def validate_tool_arguments(tool_name: str, raw_arguments: str | dict[str, Any]) -> ToolValidationResult:
    """对模型生成的 tool call 参数做强类型解析与必填/枚举/长度校验；失败时返回结构化自修反馈。"""
    if tool_name != "run_readonly_ssh":
        return ToolValidationResult(
            ok=False,
            repair_feedback=(
                f"参数校验失败：未知工具 `{tool_name}`。"
                f"仅允许调用白名单工具 `run_readonly_ssh`，参数格式：{{\"command\": \"<单条只读命令>\", \"node\": \"direct|master|slave\"}}。"
            ),
        )

    if isinstance(raw_arguments, str):
        try:
            obj = json.loads(raw_arguments)
        except json.JSONDecodeError as exc:
            return ToolValidationResult(
                ok=False,
                repair_feedback=(
                    f"参数 JSON 解析失败（{exc.msg} at pos {exc.pos}）。"
                    f"请严格输出合法 JSON 对象，例如：{{\"command\": \"tail -n 50 /opt/log/app.log\", \"node\": \"direct\"}}。"
                ),
            )
    elif isinstance(raw_arguments, dict):
        obj = raw_arguments
    else:
        return ToolValidationResult(
            ok=False,
            repair_feedback="参数校验失败：顶层必须是 JSON 对象（object），包含必填字符串字段 `command` 和可选枚举字段 `node`。",
        )

    if not isinstance(obj, dict):
        return ToolValidationResult(
            ok=False,
            repair_feedback="参数校验失败：arguments 必须是 JSON object，不能是数组或标量。",
        )

    unknown_keys = sorted(set(obj.keys()) - {"command", "node"})
    if unknown_keys:
        return ToolValidationResult(
            ok=False,
            repair_feedback=(
                f"参数校验失败：包含非法字段 {unknown_keys}。"
                f"仅允许字段 `command`（必填，string）与 `node`（可选，枚举：{list(ALLOWED_NODES)}）。"
            ),
        )

    cmd = obj.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return ToolValidationResult(
            ok=False,
            repair_feedback="参数校验失败：必填字段 `command` 必须为非空字符串（单条只读 Linux 命令）。",
        )
    if len(cmd) > 2000:
        return ToolValidationResult(
            ok=False,
            repair_feedback="参数校验失败：`command` 长度不能超过 2000 字符，请精简为单条只读命令。",
        )

    node = obj.get("node", "direct")
    if not isinstance(node, str) or node not in ALLOWED_NODES:
        return ToolValidationResult(
            ok=False,
            repair_feedback=f"参数校验失败：字段 `node` 值为 `{node}` 不合法，合法枚举仅限 {list(ALLOWED_NODES)}。",
        )

    return ToolValidationResult(ok=True, parsed=ValidatedSSHArgs(command=cmd.strip(), node=node))  # type: ignore[arg-type]


class LoopGuard:
    """防死循环守卫：若连续两次调用完全相同的工具与相同参数且均失败，立即止损。"""

    def __init__(self, max_consecutive_same_failures: int = 2) -> None:
        self.max_consecutive = max(2, int(max_consecutive_same_failures))
        self._last_sig: str = ""
        self._same_fail_count: int = 0

    @staticmethod
    def _signature(tool_name: str, args_str: str) -> str:
        norm = f"{tool_name}::{args_str.strip()}"
        return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()[:16]

    def record_success(self) -> None:
        self._last_sig = ""
        self._same_fail_count = 0

    def record_failure(self, tool_name: str, args_str: str) -> bool:
        """记录一次工具失败；若达到连续同参失败阈值返回 True（触发止损）。"""
        sig = self._signature(tool_name, args_str)
        if sig == self._last_sig:
            self._same_fail_count += 1
        else:
            self._last_sig = sig
            self._same_fail_count = 1
        return self._same_fail_count >= self.max_consecutive


def render_deterministic_fallback_report(
    *,
    problem: str,
    endpoint: str = "",
    failure_reason: str = "",
    preflight_snapshot: str = "",
    evidence_snippets: list[str] | None = None,
    redact_fn: Callable[[str], str] | None = None,
) -> str:
    """非 LLM 纯代码确定性兜底报告：模型全失败或触发硬预算上限时绝不返回空白或报错。"""
    def _clean(s: str) -> str:
        return redact_fn(s) if redact_fn else s

    ev_lines: list[str] = []
    for idx, ev in enumerate((evidence_snippets or [])[:8], 1):
        ev_lines.append(f"{idx}. `{_clean(ev).replace(chr(10), ' ')[:240]}`")
    if not ev_lines and preflight_snapshot:
        # 从预检快照摘录前 6 行关键信息
        for ln in [x.strip() for x in preflight_snapshot.splitlines() if x.strip()][:6]:
            ev_lines.append(f"- {_clean(ln)[:200]}")

    ev_block = "\n".join(ev_lines) if ev_lines else "- 暂未采集到有效日志摘录，请检查目标机网络与只读 SSH 连通性。"

    return (
        "## 结论与根因摘要\n"
        "> ⚠️ **当前为降级报告（未完成完整 AI 推理）**\n\n"
        f"1. **归档标题**：降级兜底-{_clean(problem)[:24] or '现场排查未完成'}\n"
        f"2. **结论**：AI 推理链路触发保护中止（原因：`{_clean(failure_reason or '模型不可用或超出单任务预算')}`），"
        "以下为系统基于已采集的只读现场证据自动生成的确定性降级摘要。\n"
        "3. **已采集关键现象与证据**：\n"
        f"{ev_block}\n"
        "4. **建议人工排查项**：\n"
        "   - 核查目标机核心服务进程状态与最近 `FATAL`/`ERROR` 日志；\n"
        "   - 核查磁盘空间（`df -h`）、内存/OOM（`free -m`）及上游依赖连通性；\n"
        "   - 稍后可直接回复补充线索或缩小时间范围后重试排查。\n\n"
        "## 详细排查过程与证据\n"
        f"- **问题原文**：{_clean(problem)}\n"
        f"- **降级触发原因**：`{_clean(failure_reason or 'unknown')}`\n"
        f"- **目标环境**：`{_clean(endpoint) or '未指定'}`\n"
    )


def make_idempotency_key(*, task_id: str = "", alert_id: str = "", window_seconds: int = 300, now_ts: float | None = None) -> str:
    """为报告导出与企微消息推送生成稳定幂等键。"""
    if task_id:
        seed = f"task:{task_id.strip()}"
    else:
        ts = now_ts if now_ts is not None else time.time()
        bucket = int(ts // max(1, window_seconds))
        seed = f"alert:{alert_id.strip()}:w{bucket}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


class IdempotencyStore:
    """轻量带 TTL 的幂等去重存储，防止重试或并发请求引发企微群重复刷屏。"""

    def __init__(self, ttl_seconds: float = 600.0) -> None:
        self.ttl_seconds = max(1.0, float(ttl_seconds))
        self._seen: dict[str, float] = {}

    def _evict_expired(self, now: float) -> None:
        expired = [k for k, ts in self._seen.items() if (now - ts) > self.ttl_seconds]
        for k in expired:
            self._seen.pop(k, None)

    def acquire(self, key: str, *, now: float | None = None) -> bool:
        """首次见到该幂等键返回 True（允许推送/导出）；TTL 内重复则返回 False（幂等拦截）。"""
        ts = now if now is not None else time.time()
        self._evict_expired(ts)
        if key in self._seen:
            return False
        self._seen[key] = ts
        return True


FaultKind = Literal[
    "none",
    "rate_limit_429",
    "server_5xx",
    "timeout",
    "auth_403",
    "invalid_json_args",
    "tool_error",
]


class FaultInjector:
    """仅用于测试/演练的故障注入包装器，按预设故障序列触发各类异常。"""

    def __init__(self, fault_sequence: list[FaultKind] | None = None) -> None:
        self._queue: list[FaultKind] = list(fault_sequence or [])
        self.triggered_faults: list[FaultKind] = []

    def next_fault(self) -> FaultKind:
        if not self._queue:
            return "none"
        f = self._queue.pop(0)
        if f != "none":
            self.triggered_faults.append(f)
        return f

    def maybe_raise_llm_fault(self) -> FaultKind:
        f = self.next_fault()
        if f == "rate_limit_429":
            raise RetryableLLMError("HTTP 429 Too Many Requests (injected)", code="429")
        if f == "server_5xx":
            raise RetryableLLMError("HTTP 503 Service Unavailable (injected)", code="503")
        if f == "timeout":
            raise RetryableLLMError("LLM request timed out (injected)", code="timeout")
        if f == "auth_403":
            raise FatalLLMError("HTTP 403 Forbidden: invalid credentials (injected)", code="403")
        return f
