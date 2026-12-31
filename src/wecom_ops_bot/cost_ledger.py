"""单次排障成本账本（Cost per Resolved Issue）。

按 task_id / 会话聚合总轮次、输入 Token、输出 Token、命中缓存 Token、预估费用、
总耗时、完结状态与降级/熔断标记，并通过抽象存储接口默认落盘到 JSONL。
"""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class ModelPrice:
    """每百万 Token 单价（USD）。

    注意：默认表仅为可覆盖的参考占位配置，生产环境务必按实际服务商与最新官网价格
    通过环境变量 `MODEL_PRICING_JSON` 或配置文件覆盖，勿将参考价当作真实账单。
    """

    input_per_m: float
    output_per_m: float
    cached_input_per_m: float


# 需按实际服务商与最新价格配置，勿写死假价格（可通过 MODEL_PRICING_JSON 覆盖）
DEFAULT_MODEL_PRICING: dict[str, ModelPrice] = {
    "deepseek-chat": ModelPrice(input_per_m=0.27, output_per_m=1.10, cached_input_per_m=0.07),
    "deepseek-reasoner": ModelPrice(input_per_m=0.55, output_per_m=2.19, cached_input_per_m=0.14),
    "gemini-4-neon-medium": ModelPrice(input_per_m=1.25, output_per_m=5.00, cached_input_per_m=0.31),
    "gemini-2.5-flash": ModelPrice(input_per_m=0.15, output_per_m=0.60, cached_input_per_m=0.04),
    "gpt-4o-mini": ModelPrice(input_per_m=0.15, output_per_m=0.60, cached_input_per_m=0.075),
    "_default": ModelPrice(input_per_m=0.50, output_per_m=1.50, cached_input_per_m=0.125),
}


def load_model_pricing(override_json: str | None = None) -> dict[str, ModelPrice]:
    pricing = dict(DEFAULT_MODEL_PRICING)
    raw = override_json if override_json is not None else os.getenv("MODEL_PRICING_JSON", "").strip()
    if not raw:
        return pricing
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            for model_name, vals in parsed.items():
                if not isinstance(vals, dict):
                    continue
                pricing[str(model_name)] = ModelPrice(
                    input_per_m=float(vals.get("input_per_m", 0.0)),
                    output_per_m=float(vals.get("output_per_m", 0.0)),
                    cached_input_per_m=float(vals.get("cached_input_per_m", 0.0)),
                )
    except Exception:
        pass
    return pricing


def estimate_cost_usd(
    model: str,
    *,
    input_tokens: int,
    output_tokens: int,
    cached_input_tokens: int = 0,
    pricing: dict[str, ModelPrice] | None = None,
) -> float:
    table = pricing or DEFAULT_MODEL_PRICING
    price = table.get(model) or table.get("_default") or ModelPrice(0.5, 1.5, 0.125)
    cached = max(0, min(int(cached_input_tokens), int(input_tokens)))
    uncached_input = max(0, int(input_tokens) - cached)
    cost = (
        (uncached_input / 1_000_000.0) * price.input_per_m
        + (cached / 1_000_000.0) * price.cached_input_per_m
        + (max(0, int(output_tokens)) / 1_000_000.0) * price.output_per_m
    )
    return round(cost, 6)


def approx_token_count(text: str) -> int:
    """无真实 API usage 时的近似 Token 估算（中文 ~0.85 tok/字，ASCII ~0.30 tok/字）。"""
    if not text:
        return 0
    cn = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = len(text) - cn
    return max(1, int(cn * 0.85 + other * 0.30))


@dataclass
class TaskCostEntry:
    task_id: str
    session_key: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    provider: str = ""
    models_used: list[str] = field(default_factory=list)
    total_iterations: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    estimated_cost_usd: float = 0.0
    total_duration_sec: float = 0.0
    resolved: bool = False
    fallback_used: bool = False
    fallback_reason: str = ""
    budget_exceeded: bool = False
    budget_reason: str = ""
    degraded: bool = False
    usage_source: str = "api"  # "api" 或 "estimated"

    def add_usage(
        self,
        *,
        model: str,
        input_tokens: int,
        output_tokens: int,
        cached_input_tokens: int = 0,
        pricing: dict[str, ModelPrice] | None = None,
    ) -> None:
        self.total_iterations += 1
        if model and model not in self.models_used:
            self.models_used.append(model)
        self.input_tokens += max(0, int(input_tokens))
        self.output_tokens += max(0, int(output_tokens))
        self.cached_input_tokens += max(0, int(cached_input_tokens))
        inc_cost = estimate_cost_usd(
            model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_input_tokens=cached_input_tokens,
            pricing=pricing,
        )
        self.estimated_cost_usd = round(self.estimated_cost_usd + inc_cost, 6)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CostLedgerStore(ABC):
    @abstractmethod
    def save(self, entry: TaskCostEntry) -> None:
        """持久化一条任务成本账本记录。"""

    @abstractmethod
    def load_recent(self, limit: int = 100) -> list[TaskCostEntry]:
        """读取最近 N 条账本记录。"""


class JsonlCostLedgerStore(CostLedgerStore):
    """默认轻量 JSONL 落盘实现（零外部 DB 依赖，可选挂脱敏钩子）。"""

    def __init__(self, path: Path, redact_fn: Callable[[str], str] | None = None) -> None:
        self.path = Path(path)
        self.redact_fn = redact_fn

    def save(self, entry: TaskCostEntry) -> None:
        data = entry.to_dict()
        line = json.dumps(data, ensure_ascii=False)
        if self.redact_fn:
            line = self.redact_fn(line)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def load_recent(self, limit: int = 100) -> list[TaskCostEntry]:
        if not self.path.exists():
            return []
        entries: list[TaskCostEntry] = []
        try:
            lines = self.path.read_text(encoding="utf-8", errors="ignore").splitlines()
            for raw in lines[-limit:]:
                if not raw.strip():
                    continue
                obj = json.loads(raw)
                entries.append(TaskCostEntry(**obj))
        except Exception:
            return entries
        return entries
