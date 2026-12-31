"""OpenTelemetry GenAI 语义规范埋点与轻量导出器（零重型中间件依赖）。

严格遵循 OpenTelemetry GenAI 约定：
- 三层 Span：`invoke_agent`（根） -> `chat`（每次 LLM 调用） -> `execute_tool`（每次工具调用）
- 标准属性：`gen_ai.provider.name`（非已弃用的 gen_ai.system）、`gen_ai.request.model`、
  `gen_ai.usage.input_tokens`、`gen_ai.usage.output_tokens`、`gen_ai.response.finish_reasons`
- 标准指标：`gen_ai.client.operation.duration`（秒）、`gen_ai.client.token.usage`
- 尾部采样：失败、降级、超预算或红线拦截任务 100% 全量保留，正常成功任务按配置比例采样
- 安全边界：默认绝不写入未脱敏原始日志正文或凭证，预留 `redact_fn` 脱敏钩子
"""

from __future__ import annotations

import json
import random
import time
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

RedactFn = Callable[[str], str]


def _new_trace_id() -> str:
    return uuid.uuid4().hex


def _new_span_id() -> str:
    return uuid.uuid4().hex[:16]


@dataclass
class SpanRecord:
    trace_id: str
    span_id: str
    parent_span_id: str
    name: str
    start_time_ns: int
    end_time_ns: int = 0
    status: str = "OK"
    error_message: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def duration_sec(self) -> float:
        if self.end_time_ns <= self.start_time_ns:
            return 0.0
        return round((self.end_time_ns - self.start_time_ns) / 1e9, 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "name": self.name,
            "start_time_ns": self.start_time_ns,
            "end_time_ns": self.end_time_ns,
            "duration_sec": self.duration_sec,
            "status": self.status,
            "error_message": self.error_message,
            "attributes": dict(self.attributes),
        }


@dataclass
class MetricRecord:
    name: str
    value: float
    unit: str
    timestamp_ns: int
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value,
            "unit": self.unit,
            "timestamp_ns": self.timestamp_ns,
            "attributes": dict(self.attributes),
        }


class TailSampler:
    """尾部采样器：异常/降级/超预算/红线任务 100% 全量保留，正常成功任务按比例采样。"""

    def __init__(self, success_sample_rate: float = 1.0, rng: random.Random | None = None) -> None:
        self.success_sample_rate = max(0.0, min(1.0, float(success_sample_rate)))
        self._rng = rng or random.Random()

    def should_keep(
        self,
        *,
        failed: bool = False,
        degraded: bool = False,
        budget_exceeded: bool = False,
        red_line_triggered: bool = False,
    ) -> bool:
        if failed or degraded or budget_exceeded or red_line_triggered:
            return True
        if self.success_sample_rate >= 1.0:
            return True
        if self.success_sample_rate <= 0.0:
            return False
        return self._rng.random() < self.success_sample_rate


class TraceExporter:
    """轻量导出器：支持本地 JSONL、stdout 以及可选 OTLP/HTTP JSON。"""

    def __init__(
        self,
        jsonl_path: Path | None = None,
        emit_stdout: bool = False,
        otlp_endpoint: str = "",
        redact_fn: RedactFn | None = None,
    ) -> None:
        self.jsonl_path = Path(jsonl_path) if jsonl_path else None
        self.emit_stdout = emit_stdout
        self.otlp_endpoint = (otlp_endpoint or "").strip()
        self.redact_fn = redact_fn

    def _sanitize_value(self, val: Any) -> Any:
        if isinstance(val, str):
            return self.redact_fn(val) if self.redact_fn else val
        if isinstance(val, list):
            return [self._sanitize_value(v) for v in val]
        if isinstance(val, dict):
            return {str(k): self._sanitize_value(v) for k, v in val.items()}
        return val

    def export_bundle(self, spans: list[SpanRecord], metrics: list[MetricRecord]) -> None:
        payload = {
            "schema": "otel.gen_ai.v1",
            "exported_at_ns": time.time_ns(),
            "spans": [self._sanitize_value(s.to_dict()) for s in spans],
            "metrics": [self._sanitize_value(m.to_dict()) for m in metrics],
        }
        line = json.dumps(payload, ensure_ascii=False)
        if self.jsonl_path is not None:
            try:
                self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self.jsonl_path.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass
        if self.emit_stdout:
            print(line, flush=True)
        if self.otlp_endpoint:
            try:
                req = urllib.request.Request(
                    self.otlp_endpoint,
                    data=line.encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3):
                    pass
            except Exception:
                pass


class GenAITracer:
    """单次任务的三层 GenAI Trace 与 Metric 收集器。"""

    def __init__(
        self,
        *,
        task_id: str,
        provider_name: str,
        exporter: TraceExporter | None = None,
        sampler: TailSampler | None = None,
    ) -> None:
        self.task_id = task_id
        self.provider_name = provider_name
        self.trace_id = _new_trace_id()
        self.exporter = exporter
        self.sampler = sampler or TailSampler(success_sample_rate=1.0)
        self.spans: list[SpanRecord] = []
        self.metrics: list[MetricRecord] = []
        self._stack: list[SpanRecord] = []
        self._flushed = False

    def _current_parent_id(self) -> str:
        return self._stack[-1].span_id if self._stack else ""

    @contextmanager
    def start_span(self, name: str, attributes: dict[str, Any] | None = None) -> Iterator[SpanRecord]:
        attrs = dict(attributes or {})
        attrs.setdefault("gen_ai.provider.name", self.provider_name)
        attrs.setdefault("ops.task_id", self.task_id)
        span = SpanRecord(
            trace_id=self.trace_id,
            span_id=_new_span_id(),
            parent_span_id=self._current_parent_id(),
            name=name,
            start_time_ns=time.time_ns(),
            attributes=attrs,
        )
        self.spans.append(span)
        self._stack.append(span)
        try:
            yield span
        except Exception as exc:
            span.status = "ERROR"
            span.error_message = str(exc)[:300]
            raise
        finally:
            span.end_time_ns = time.time_ns()
            if self._stack and self._stack[-1] is span:
                self._stack.pop()
            # 自动记录 gen_ai.client.operation.duration 指标
            self.record_metric(
                "gen_ai.client.operation.duration",
                span.duration_sec,
                unit="s",
                attributes={
                    "gen_ai.operation.name": name,
                    "gen_ai.provider.name": span.attributes.get("gen_ai.provider.name", self.provider_name),
                    "gen_ai.request.model": span.attributes.get("gen_ai.request.model", ""),
                },
            )

    def record_chat_usage(
        self,
        span: SpanRecord,
        *,
        model: str,
        input_tokens: int,
        output_tokens: int,
        cached_input_tokens: int = 0,
        finish_reasons: list[str] | None = None,
    ) -> None:
        span.attributes["gen_ai.provider.name"] = self.provider_name
        span.attributes["gen_ai.request.model"] = model
        span.attributes["gen_ai.usage.input_tokens"] = int(input_tokens)
        span.attributes["gen_ai.usage.output_tokens"] = int(output_tokens)
        if cached_input_tokens > 0:
            span.attributes["gen_ai.usage.cached_input_tokens"] = int(cached_input_tokens)
        if finish_reasons:
            span.attributes["gen_ai.response.finish_reasons"] = list(finish_reasons)

        base_attrs = {
            "gen_ai.provider.name": self.provider_name,
            "gen_ai.request.model": model,
        }
        self.record_metric(
            "gen_ai.client.token.usage",
            float(input_tokens),
            unit="token",
            attributes={**base_attrs, "gen_ai.token.type": "input"},
        )
        self.record_metric(
            "gen_ai.client.token.usage",
            float(output_tokens),
            unit="token",
            attributes={**base_attrs, "gen_ai.token.type": "output"},
        )

    def record_metric(
        self,
        name: str,
        value: float,
        *,
        unit: str = "1",
        attributes: dict[str, Any] | None = None,
    ) -> None:
        self.metrics.append(
            MetricRecord(
                name=name,
                value=float(value),
                unit=unit,
                timestamp_ns=time.time_ns(),
                attributes=dict(attributes or {}),
            )
        )

    def flush(
        self,
        *,
        failed: bool = False,
        degraded: bool = False,
        budget_exceeded: bool = False,
        red_line_triggered: bool = False,
    ) -> bool:
        """按尾部采样策略决定是否导出本次 Trace/Metrics；返回 True 表示已导出。"""
        if self._flushed:
            return False
        self._flushed = True
        keep = self.sampler.should_keep(
            failed=failed,
            degraded=degraded,
            budget_exceeded=budget_exceeded,
            red_line_triggered=red_line_triggered,
        )
        if keep and self.exporter is not None:
            self.exporter.export_bundle(self.spans, self.metrics)
        return keep
