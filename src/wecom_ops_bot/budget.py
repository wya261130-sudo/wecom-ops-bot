"""单任务硬预算断路器与三级降本优化开关（支持 V0/V1 对比实测）。"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class OptimizationFlags:
    """三级降本开关（均支持独立开关，方便做 V0 全关 vs V1 全开对照）。"""

    enable_log_dedup_truncate: bool = True
    enable_static_prefix_order: bool = True
    enable_model_tier_routing: bool = True
    log_max_lines: int = 120
    log_max_bytes: int = 12000
    small_model: str = ""
    main_model: str = ""

    @classmethod
    def from_env(cls, main_model: str = "") -> OptimizationFlags:
        return cls(
            enable_log_dedup_truncate=_env_bool("OPT_LOG_DEDUP_TRUNCATE", True),
            enable_static_prefix_order=_env_bool("OPT_STATIC_PREFIX_ORDER", True),
            enable_model_tier_routing=_env_bool("OPT_MODEL_TIER_ROUTING", True),
            log_max_lines=max(10, int(os.getenv("OPT_LOG_MAX_LINES", "120") or "120")),
            log_max_bytes=max(512, int(os.getenv("OPT_LOG_MAX_BYTES", "12000") or "12000")),
            small_model=os.getenv("SMALL_MODEL", "").strip(),
            main_model=(os.getenv("MAIN_MODEL", "").strip() or main_model),
        )

    def select_model(self, task_kind: str = "reasoning", fallback_main: str = "") -> str:
        """分级模型路由：summary/classify/format 优先走 small_model，根因推理走 main_model。"""
        main = self.main_model or fallback_main
        if not self.enable_model_tier_routing:
            return main
        if task_kind in {"summary", "classify", "format"} and self.small_model:
            return self.small_model
        return main


@dataclass(frozen=True)
class TaskBudget:
    """单任务硬预算配置。"""

    max_iterations: int = 6
    max_total_tokens: int = 64000
    max_task_duration_sec: float = 300.0

    @classmethod
    def from_env(cls) -> TaskBudget:
        return cls(
            max_iterations=max(1, int(os.getenv("BUDGET_MAX_ITERATIONS", "6") or "6")),
            max_total_tokens=max(500, int(os.getenv("BUDGET_MAX_TOTAL_TOKENS", "64000") or "64000")),
            max_task_duration_sec=max(1.0, float(os.getenv("BUDGET_MAX_TASK_DURATION_SEC", "300") or "300")),
        )


@dataclass
class BudgetCheckResult:
    exceeded: bool = False
    reason: str = ""
    iterations_used: int = 0
    tokens_used: int = 0
    elapsed_sec: float = 0.0
    collected_evidence: list[str] = field(default_factory=list)


class BudgetTracker:
    """运行期硬预算断路器：触及任一上限立刻熔断并返回已采集证据。"""

    def __init__(self, budget: TaskBudget | None = None, started_at: float | None = None) -> None:
        self.budget = budget or TaskBudget()
        self.started_at = started_at if started_at is not None else time.monotonic()
        self.iterations_used = 0
        self.tokens_used = 0
        self.collected_evidence: list[str] = []

    def remaining_seconds(self) -> float:
        return max(0.0, self.budget.max_task_duration_sec - (time.monotonic() - self.started_at))

    def record_iteration(self, tokens_added: int = 0) -> None:
        self.iterations_used += 1
        self.tokens_used += max(0, int(tokens_added))

    def add_evidence(self, snippet: str) -> None:
        cleaned = (snippet or "").strip()
        if cleaned:
            self.collected_evidence.append(cleaned[:800])
            if len(self.collected_evidence) > 12:
                self.collected_evidence = self.collected_evidence[-12:]

    def check(self, *, next_iteration: bool = False) -> BudgetCheckResult:
        elapsed = time.monotonic() - self.started_at
        eff_iter = self.iterations_used + (1 if next_iteration else 0)
        reason = ""
        if eff_iter > self.budget.max_iterations:
            reason = f"budget_exceeded:max_iterations({self.iterations_used}/{self.budget.max_iterations})"
        elif self.tokens_used >= self.budget.max_total_tokens:
            reason = f"budget_exceeded:max_total_tokens({self.tokens_used}/{self.budget.max_total_tokens})"
        elif elapsed >= self.budget.max_task_duration_sec:
            reason = f"budget_exceeded:max_task_duration({elapsed:.1f}s/{self.budget.max_task_duration_sec:.1f}s)"
        return BudgetCheckResult(
            exceeded=bool(reason),
            reason=reason,
            iterations_used=self.iterations_used,
            tokens_used=self.tokens_used,
            elapsed_sec=round(elapsed, 2),
            collected_evidence=list(self.collected_evidence),
        )
