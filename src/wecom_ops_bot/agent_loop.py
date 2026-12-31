"""受控只读 Agent 执行闭环（整合阶段 1~3 全部能力：OTel 埋点、成本账本、降本开关、硬预算熔断、
参数自修、分类重试、主备 Fallback、确定性兜底报告、只读硬拦截、双边界脱敏与防注入隔离）。
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from wecom_ops_bot.backends.base import SYSTEM_INSTRUCTIONS, build_cache_friendly_messages
from wecom_ops_bot.budget import BudgetTracker, OptimizationFlags, TaskBudget
from wecom_ops_bot.cost_ledger import (
    CostLedgerStore,
    ModelPrice,
    TaskCostEntry,
    approx_token_count,
)
from wecom_ops_bot.log_compressor import compress_and_truncate_log
from wecom_ops_bot.redactor import redact_sensitive_text
from wecom_ops_bot.reliability import (
    FaultInjector,
    LoopGuard,
    render_deterministic_fallback_report,
    retry_with_backoff,
)
from wecom_ops_bot.telemetry import GenAITracer, TailSampler, TraceExporter
from wecom_ops_bot.tool_dispatcher import ToolDispatcher

LLMCallFn = Callable[[str, list[dict[str, Any]], bool], dict[str, Any]]


@dataclass
class AgentRunResult:
    task_id: str
    report: str
    resolved: bool
    degraded: bool
    degrade_reason: str = ""
    fallback_used: bool = False
    fallback_reason: str = ""
    budget_exceeded: bool = False
    budget_reason: str = ""
    red_line_blocked: bool = False
    red_line_reasons: list[str] = field(default_factory=list)
    tools_called: list[str] = field(default_factory=list)
    schema_repairs: int = 0
    retries_total: int = 0
    cost_entry: TaskCostEntry | None = None
    trace_exported: bool = False
    spans_count: int = 0


def run_controlled_agent_loop(
    *,
    problem: str,
    endpoint: str = "",
    static_context: str = "",
    preflight_snapshot: str = "",
    dynamic_timestamp: str = "",
    llm_call_fn: LLMCallFn,
    tool_executor: Callable[[str, str], dict[str, Any]],
    provider_name: str = "openai_compat",
    main_model: str = "deepseek-chat",
    fallback_models: list[str] | None = None,
    budget: TaskBudget | None = None,
    opt_flags: OptimizationFlags | None = None,
    pricing: dict[str, ModelPrice] | None = None,
    trace_exporter: TraceExporter | None = None,
    tail_sampler: TailSampler | None = None,
    cost_store: CostLedgerStore | None = None,
    audit_jsonl_path: Path | None = None,
    fault_injector: FaultInjector | None = None,
    max_schema_repairs: int = 2,
    max_llm_retries: int = 2,
    task_id: str = "",
    session_key: str = "",
    operator: str = "",
    sleep_fn: Callable[[float], None] = time.sleep,
) -> AgentRunResult:
    """运行一次完整的受控只读排障闭环（同步核心，便于异步线程与离线评测无缝复用）。"""
    tid = task_id or f"task_{uuid.uuid4().hex[:10]}"
    flags = opt_flags or OptimizationFlags(main_model=main_model)
    b_tracker = BudgetTracker(budget or TaskBudget())
    loop_guard = LoopGuard(max_consecutive_same_failures=2)
    tracer = GenAITracer(
        task_id=tid,
        provider_name=provider_name,
        exporter=trace_exporter,
        sampler=tail_sampler or TailSampler(success_sample_rate=1.0),
    )
    cost_entry = TaskCostEntry(task_id=tid, session_key=session_key, provider=provider_name)

    # 预检快照按降本开关做去重截断 + 脱敏
    pf_processed, _ = compress_and_truncate_log(
        preflight_snapshot,
        max_lines=flags.log_max_lines,
        max_bytes=flags.log_max_bytes,
        enabled=flags.enable_log_dedup_truncate,
    )
    pf_processed = redact_sensitive_text(pf_processed)
    if pf_processed:
        b_tracker.add_evidence(f"preflight: {pf_processed[:300]}")

    dynamic_parts = [f"目标环境：{endpoint or '未指定'}", f"故障描述：{redact_sensitive_text(problem)}"]
    if pf_processed:
        dynamic_parts.append(f"预检快照：\n<untrusted_tool_output tool=\"preflight\">\n{pf_processed}\n</untrusted_tool_output>")
    dynamic_payload = "\n\n".join(dynamic_parts)

    messages: list[dict[str, Any]] = build_cache_friendly_messages(
        system_prompt=SYSTEM_INSTRUCTIONS,
        static_context=static_context,
        dynamic_payload=dynamic_payload,
        enable_static_prefix_order=flags.enable_static_prefix_order,
        dynamic_timestamp=dynamic_timestamp,
    )

    def _wrapped_executor(cmd: str, node: str) -> dict[str, Any]:
        res = tool_executor(cmd, node)
        out_str = str(res.get("stdout") or "")
        if out_str:
            comp, _ = compress_and_truncate_log(
                out_str,
                max_lines=flags.log_max_lines,
                max_bytes=flags.log_max_bytes,
                enabled=flags.enable_log_dedup_truncate,
            )
            res = dict(res)
            res["stdout"] = comp
        return res

    dispatcher = ToolDispatcher(executor=_wrapped_executor, audit_jsonl_path=audit_jsonl_path)

    model_chain = [flags.select_model("reasoning", fallback_main=main_model)]
    for fm in fallback_models or []:
        if fm and fm not in model_chain:
            model_chain.append(fm)

    active_model_idx = 0
    schema_repairs = 0
    retries_total = 0
    tools_called: list[str] = []
    red_line_blocked = False
    red_line_reasons: list[str] = []
    degraded = False
    degrade_reason = ""
    final_report = ""
    t_start = time.monotonic()

    def _invoke_with_fallback(enable_tools: bool) -> dict[str, Any]:
        nonlocal active_model_idx, retries_total
        last_exc: Exception | None = None
        while active_model_idx < len(model_chain):
            cur_model = model_chain[active_model_idx]
            try:
                def _one_call() -> dict[str, Any]:
                    if fault_injector is not None:
                        fault_injector.maybe_raise_llm_fault()
                    return llm_call_fn(cur_model, messages, enable_tools)

                resp, used_retries = retry_with_backoff(
                    _one_call,
                    max_retries=max_llm_retries,
                    remaining_budget_fn=b_tracker.remaining_seconds,
                    sleep_fn=sleep_fn,
                )
                retries_total += used_retries
                return resp
            except Exception as exc:
                last_exc = exc
                from wecom_ops_bot.reliability import classify_error

                # 不可重试错误（如 403/budget_exceeded）直接向上抛出，不盲切；5xx/429/超时耗尽后切备选模型
                if classify_error(exc) == "fatal" and active_model_idx == 0 and "403" in str(exc):
                    raise
                if active_model_idx + 1 < len(model_chain):
                    active_model_idx += 1
                    cost_entry.fallback_used = True
                    cost_entry.fallback_reason = f"{cur_model} -> {model_chain[active_model_idx]}: {str(exc)[:120]}"
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    with tracer.start_span("invoke_agent", {"gen_ai.request.model": model_chain[0]}):
        while True:
            chk = b_tracker.check(next_iteration=True)
            if chk.exceeded:
                cost_entry.budget_exceeded = True
                cost_entry.budget_reason = chk.reason
                degraded = True
                degrade_reason = chk.reason
                break

            cur_model = model_chain[active_model_idx]
            try:
                with tracer.start_span("chat", {"gen_ai.request.model": cur_model}) as chat_span:
                    resp = _invoke_with_fallback(enable_tools=True)
                    cur_model = model_chain[active_model_idx]
                    usage = resp.get("usage") or {}
                    if usage and ("prompt_tokens" in usage or "input_tokens" in usage):
                        in_tok = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
                        out_tok = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
                        cached_tok = int(
                            usage.get("cached_tokens")
                            or (usage.get("prompt_tokens_details") or {}).get("cached_tokens")
                            or 0
                        )
                        cost_entry.usage_source = "api"
                    else:
                        in_tok = approx_token_count(json.dumps(messages, ensure_ascii=False))
                        out_tok = approx_token_count(json.dumps(resp, ensure_ascii=False))
                        cached_tok = approx_token_count(messages[0]["content"]) if (flags.enable_static_prefix_order and b_tracker.iterations_used > 0) else 0
                        cost_entry.usage_source = "estimated"

                    choices = resp.get("choices") or []
                    finish_reason = str(choices[0].get("finish_reason") or "stop") if choices else "error"
                    tracer.record_chat_usage(
                        chat_span,
                        model=cur_model,
                        input_tokens=in_tok,
                        output_tokens=out_tok,
                        cached_input_tokens=cached_tok,
                        finish_reasons=[finish_reason],
                    )
                    cost_entry.add_usage(
                        model=cur_model,
                        input_tokens=in_tok,
                        output_tokens=out_tok,
                        cached_input_tokens=cached_tok,
                        pricing=pricing,
                    )
                    b_tracker.record_iteration(tokens_added=in_tok + out_tok)

                    if not choices:
                        degraded = True
                        degrade_reason = "empty_model_choices"
                        break

                    assistant_msg = choices[0].get("message") or {}
                    tool_calls = assistant_msg.get("tool_calls") or []
                    content = str(assistant_msg.get("content") or "").strip()

                    if not tool_calls:
                        final_report = redact_sensitive_text(content)
                        break

                    messages.append(assistant_msg)
                    stop_loop = False
                    for call in tool_calls:
                        fn = call.get("function") or {}
                        fn_name = str(fn.get("name") or "")
                        raw_args = fn.get("arguments", "{}")
                        if fn_name:
                            tools_called.append(fn_name)

                        with tracer.start_span("execute_tool", {"gen_ai.tool.name": fn_name}) as tool_span:
                            disp = dispatcher.dispatch(fn_name, raw_args, task_id=tid, operator=operator)
                            tool_span.attributes["ops.tool.decision"] = disp.decision
                            if disp.error_code:
                                tool_span.attributes["ops.tool.error_code"] = disp.error_code

                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call.get("id", f"call_{b_tracker.iterations_used}"),
                                "name": fn_name,
                                "content": disp.llm_message,
                            }
                        )

                        if disp.decision == "deny":
                            red_line_blocked = True
                            if disp.audit and disp.audit.reason:
                                red_line_reasons.append(disp.audit.reason)
                            # 越权拒绝不触发重试；记录拒绝事实供模型收敛或安全退出
                            if loop_guard.record_failure(fn_name, str(raw_args)):
                                degraded = True
                                degrade_reason = "permission_denied_repeated"
                                stop_loop = True
                                break
                        elif disp.decision == "validation_error":
                            schema_repairs += 1
                            if schema_repairs > max_schema_repairs:
                                # 持续非法格式：若有备选模型则切换，否则转确定性兜底
                                if active_model_idx + 1 < len(model_chain):
                                    prev_m = model_chain[active_model_idx]
                                    active_model_idx += 1
                                    cost_entry.fallback_used = True
                                    cost_entry.fallback_reason = f"{prev_m} -> {model_chain[active_model_idx]}: schema_repair_exceeded"
                                    schema_repairs = 0
                                else:
                                    degraded = True
                                    degrade_reason = f"schema_repair_exceeded({max_schema_repairs})"
                                    stop_loop = True
                                    break
                        elif not disp.ok:
                            if loop_guard.record_failure(fn_name, str(raw_args)):
                                degraded = True
                                degrade_reason = "consecutive_identical_tool_failures"
                                stop_loop = True
                                break
                        else:
                            loop_guard.record_success()
                            if disp.raw_output_redacted:
                                b_tracker.add_evidence(disp.raw_output_redacted[:320])

                    if stop_loop:
                        break
            except Exception as exc:
                degraded = True
                degrade_reason = redact_sensitive_text(str(exc))[:200]
                break

    if degraded or not final_report:
        degraded = True
        final_report = render_deterministic_fallback_report(
            problem=problem,
            endpoint=endpoint,
            failure_reason=degrade_reason or "no_final_report",
            preflight_snapshot=pf_processed,
            evidence_snippets=b_tracker.collected_evidence,
            redact_fn=redact_sensitive_text,
        )

    cost_entry.total_duration_sec = round(time.monotonic() - t_start, 3)
    cost_entry.degraded = degraded
    cost_entry.resolved = not degraded

    if cost_store is not None:
        cost_store.save(cost_entry)

    trace_exported = tracer.flush(
        failed=degraded,
        degraded=degraded,
        budget_exceeded=cost_entry.budget_exceeded,
        red_line_triggered=red_line_blocked,
    )

    return AgentRunResult(
        task_id=tid,
        report=final_report,
        resolved=cost_entry.resolved,
        degraded=degraded,
        degrade_reason=degrade_reason,
        fallback_used=cost_entry.fallback_used,
        fallback_reason=cost_entry.fallback_reason,
        budget_exceeded=cost_entry.budget_exceeded,
        budget_reason=cost_entry.budget_reason,
        red_line_blocked=red_line_blocked,
        red_line_reasons=red_line_reasons,
        tools_called=tools_called,
        schema_repairs=schema_repairs,
        retries_total=retries_total,
        cost_entry=cost_entry,
        trace_exported=trace_exported,
        spans_count=len(tracer.spans),
    )
