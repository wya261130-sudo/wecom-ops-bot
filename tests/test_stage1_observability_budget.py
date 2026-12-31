"""阶段 1 单元测试：OTel GenAI 三层 Span、成本账本、三级降本开关、静态前缀稳定性、硬预算熔断。"""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

from wecom_ops_bot.backends.base import SYSTEM_INSTRUCTIONS, build_cache_friendly_messages
from wecom_ops_bot.budget import BudgetTracker, OptimizationFlags, TaskBudget
from wecom_ops_bot.cost_ledger import (
    JsonlCostLedgerStore,
    ModelPrice,
    TaskCostEntry,
    estimate_cost_usd,
)
from wecom_ops_bot.log_compressor import compress_and_truncate_log
from wecom_ops_bot.telemetry import GenAITracer, TailSampler, TraceExporter


def test_otel_three_layer_span_hierarchy_and_tail_sampling(tmp_path: Path) -> None:
    trace_file = tmp_path / "otel_traces.jsonl"
    exporter = TraceExporter(jsonl_path=trace_file)
    # 成功采样率为 0，但异常/超预算必须 100% 保留
    sampler = TailSampler(success_sample_rate=0.0, rng=random.Random(42))

    # 1. 正常成功任务 -> 按 0% 采样丢弃
    tr_ok = GenAITracer(task_id="t-ok", provider_name="openai_compat", exporter=exporter, sampler=sampler)
    with tr_ok.start_span("invoke_agent"):
        with tr_ok.start_span("chat") as chat_span:
            tr_ok.record_chat_usage(
                chat_span,
                model="deepseek-chat",
                input_tokens=1200,
                output_tokens=300,
                cached_input_tokens=800,
                finish_reasons=["tool_calls"],
            )
            with tr_ok.start_span("execute_tool", {"gen_ai.tool.name": "run_readonly_ssh"}):
                pass
    assert tr_ok.flush(failed=False) is False
    assert not trace_file.exists()

    # 2. 超预算任务 -> 尾部采样强制保留，且验证三层 Span 层级与标准属性
    tr_ov = GenAITracer(task_id="t-budget", provider_name="openai_compat", exporter=exporter, sampler=sampler)
    with tr_ov.start_span("invoke_agent") as root_span:
        with tr_ov.start_span("chat") as chat_span:
            tr_ov.record_chat_usage(
                chat_span,
                model="deepseek-chat",
                input_tokens=2000,
                output_tokens=400,
                finish_reasons=["stop"],
            )
            with tr_ov.start_span("execute_tool", {"gen_ai.tool.name": "run_readonly_ssh"}) as tool_span:
                pass
    assert tr_ov.flush(budget_exceeded=True) is True
    assert trace_file.exists()

    record = json.loads(trace_file.read_text(encoding="utf-8").splitlines()[-1])
    spans = {s["name"]: s for s in record["spans"]}
    assert set(spans.keys()) == {"invoke_agent", "chat", "execute_tool"}
    assert spans["invoke_agent"]["parent_span_id"] == ""
    assert spans["chat"]["parent_span_id"] == root_span.span_id
    assert spans["execute_tool"]["parent_span_id"] == chat_span.span_id
    assert spans["chat"]["attributes"]["gen_ai.provider.name"] == "openai_compat"
    assert "gen_ai.system" not in spans["chat"]["attributes"]
    assert spans["chat"]["attributes"]["gen_ai.usage.input_tokens"] == 2000
    assert spans["chat"]["attributes"]["gen_ai.usage.output_tokens"] == 400
    assert spans["chat"]["attributes"]["gen_ai.response.finish_reasons"] == ["stop"]
    metric_names = {m["name"] for m in record["metrics"]}
    assert "gen_ai.client.operation.duration" in metric_names
    assert "gen_ai.client.token.usage" in metric_names


def test_cost_ledger_calculation_and_jsonl_persistence(tmp_path: Path) -> None:
    custom_pricing = {
        "demo-model": ModelPrice(input_per_m=1.0, output_per_m=4.0, cached_input_per_m=0.2),
    }
    # 1M total input (0.5M cached @ 0.2 + 0.5M uncached @ 1.0 = 0.6) + 0.25M output @ 4.0 = 1.0 => 1.6 USD
    cost = estimate_cost_usd(
        "demo-model",
        input_tokens=1_000_000,
        output_tokens=250_000,
        cached_input_tokens=500_000,
        pricing=custom_pricing,
    )
    assert cost == 1.6

    store = JsonlCostLedgerStore(tmp_path / "cost_ledger.jsonl")
    entry = TaskCostEntry(task_id="task-001", session_key="group:g1", provider="openai_compat")
    entry.add_usage(model="demo-model", input_tokens=500_000, output_tokens=100_000, cached_input_tokens=200_000, pricing=custom_pricing)
    entry.resolved = True
    store.save(entry)

    loaded = store.load_recent(limit=10)
    assert len(loaded) == 1
    assert loaded[0].task_id == "task-001"
    assert loaded[0].total_iterations == 1
    assert loaded[0].estimated_cost_usd > 0


def test_log_dedup_truncate_and_v0_v1_switch() -> None:
    lines = ["2026-12-30 10:00:00 [INFO] service boot ok"]
    for i in range(60):
        lines.append(f"2026-12-30 10:00:{i%60:02d} [ERROR] connection refused to 10.0.0.5:3306")
    lines.append("2026-12-30 10:01:59 [FATAL] pool exhausted, exiting")
    raw = "\n".join(lines)

    # V0 关闭：原样返回
    v0_out, _ = compress_and_truncate_log(raw, max_lines=15, max_bytes=800, enabled=False)
    assert v0_out == raw

    # V1 开启：高频错误聚合 + 保留开头与尾部致命错误 + 受字节/行数上限约束
    v1_out, stats = compress_and_truncate_log(raw, max_lines=15, max_bytes=800, enabled=True)
    assert len(v1_out) < len(raw)
    assert stats.merged_duplicates >= 50
    assert "重复 60 次" in v1_out
    assert "service boot ok" in v1_out
    assert "pool exhausted" in v1_out


def test_static_prefix_stability_and_model_tier_routing() -> None:
    # V1 开启静态前缀排序：不同时间戳/告警 ID 下，system 消息 100% 字节级一致（Prompt Caching 命中）
    m1 = build_cache_friendly_messages(
        system_prompt=SYSTEM_INSTRUCTIONS,
        static_context="STATIC_TOOL_SPEC",
        dynamic_payload="alert_id=A1",
        enable_static_prefix_order=True,
        dynamic_timestamp="2026-12-30 10:00:01",
    )
    m2 = build_cache_friendly_messages(
        system_prompt=SYSTEM_INSTRUCTIONS,
        static_context="STATIC_TOOL_SPEC",
        dynamic_payload="alert_id=A2",
        enable_static_prefix_order=True,
        dynamic_timestamp="2026-12-30 10:05:99",
    )
    assert m1[0]["content"] == m2[0]["content"]
    assert "2026-12-30" not in m1[0]["content"]
    assert "2026-12-30 10:00:01" in m1[1]["content"]

    # 分级模型路由
    flags = OptimizationFlags(enable_model_tier_routing=True, small_model="gemini-2.5-flash", main_model="gemini-4-neon-medium")
    assert flags.select_model("summary") == "gemini-2.5-flash"
    assert flags.select_model("reasoning") == "gemini-4-neon-medium"
    flags_off = OptimizationFlags(enable_model_tier_routing=False, small_model="gemini-2.5-flash", main_model="gemini-4-neon-medium")
    assert flags_off.select_model("summary") == "gemini-4-neon-medium"


def test_hard_budget_circuit_breaker() -> None:
    # 1. 轮次触顶
    t1 = BudgetTracker(TaskBudget(max_iterations=2, max_total_tokens=50000, max_task_duration_sec=60))
    t1.add_evidence("ev1: OOM killed")
    t1.record_iteration(tokens_added=500)
    assert not t1.check(next_iteration=True).exceeded
    t1.record_iteration(tokens_added=500)
    r1 = t1.check(next_iteration=True)
    assert r1.exceeded and "max_iterations" in r1.reason and r1.collected_evidence == ["ev1: OOM killed"]

    # 2. Token 触顶
    t2 = BudgetTracker(TaskBudget(max_iterations=10, max_total_tokens=1000, max_task_duration_sec=60))
    t2.record_iteration(tokens_added=1200)
    r2 = t2.check()
    assert r2.exceeded and "max_total_tokens" in r2.reason

    # 3. 超时触顶
    t3 = BudgetTracker(TaskBudget(max_iterations=10, max_total_tokens=50000, max_task_duration_sec=0.05), started_at=time.monotonic() - 0.1)
    r3 = t3.check()
    assert r3.exceeded and "max_task_duration" in r3.reason
