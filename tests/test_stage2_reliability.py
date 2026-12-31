"""阶段 2 表驱动单元测试：分类重试、Schema 自修、防死循环、主备 Fallback、确定性兜底报告、幂等推送与故障注入。"""

from __future__ import annotations

import random

import pytest

from wecom_ops_bot.reliability import (
    FatalLLMError,
    FaultInjector,
    IdempotencyStore,
    LoopGuard,
    RetryableLLMError,
    classify_error,
    make_idempotency_key,
    render_deterministic_fallback_report,
    retry_with_backoff,
    validate_tool_arguments,
)


def test_retry_429_succeeds_and_403_fast_fails() -> None:
    # 1. 429 两次后成功 -> 指数退避恢复
    fi = FaultInjector(["rate_limit_429", "rate_limit_429", "none"])
    sleeps: list[float] = []

    def call_llm() -> str:
        fi.maybe_raise_llm_fault()
        return "ok-response"

    res, retries = retry_with_backoff(
        call_llm,
        max_retries=2,
        base_delay_sec=0.1,
        sleep_fn=sleeps.append,
        rng=random.Random(1),
    )
    assert res == "ok-response"
    assert retries == 2
    assert len(sleeps) == 2

    # 2. 403 不可重试 -> 立即中止，0 次重试
    fi_403 = FaultInjector(["auth_403", "none"])
    sleeps_403: list[float] = []
    with pytest.raises(FatalLLMError):
        retry_with_backoff(
            fi_403.maybe_raise_llm_fault,
            max_retries=2,
            sleep_fn=sleeps_403.append,
        )
    assert sleeps_403 == []
    assert classify_error(FatalLLMError("permission_denied", code="permission_denied")) == "fatal"
    assert classify_error(RetryableLLMError("503", code="503")) == "retryable"


@pytest.mark.parametrize(
    ("tool_name", "raw_args", "expect_ok", "expect_hint"),
    [
        ("run_readonly_ssh", '{"command": "uptime", "node": "direct"}', True, ""),
        ("run_readonly_ssh", "{bad json", False, "JSON 解析失败"),
        ("run_readonly_ssh", '{"command": ""}', False, "非空字符串"),
        ("run_readonly_ssh", '{"command": "uptime", "node": "prod"}', False, "合法枚举"),
        ("run_readonly_ssh", '{"command": "uptime", "extra": 1}', False, "非法字段"),
        ("delete_all", '{"command": "rm -rf /"}', False, "未知工具"),
    ],
)
def test_tool_schema_validation_and_repair_feedback(
    tool_name: str,
    raw_args: str,
    expect_ok: bool,
    expect_hint: str,
) -> None:
    res = validate_tool_arguments(tool_name, raw_args)
    assert res.ok is expect_ok
    if expect_hint:
        assert expect_hint in res.repair_feedback


def test_loop_guard_stops_consecutive_identical_failures() -> None:
    guard = LoopGuard(max_consecutive_same_failures=2)
    assert guard.record_failure("run_readonly_ssh", '{"command": "cat /missing"}') is False
    # 连续第二次完全相同的失败调用 -> 立刻触发止损
    assert guard.record_failure("run_readonly_ssh", '{"command": "cat /missing"}') is True
    # 成功一次后计数器清零
    guard.record_success()
    assert guard.record_failure("run_readonly_ssh", '{"command": "cat /missing"}') is False


def test_deterministic_fallback_report_and_idempotency_store() -> None:
    report = render_deterministic_fallback_report(
        problem="xanole 告警延迟",
        endpoint="10.0.0.10:22",
        failure_reason="budget_exceeded:max_iterations(6/6)",
        evidence_snippets=["[ERROR] watch lag=920", "[WARN] retry timeout"],
    )
    assert "当前为降级报告（未完成完整 AI 推理）" in report
    assert "watch lag=920" in report
    assert "budget_exceeded" in report

    store = IdempotencyStore(ttl_seconds=60.0)
    k1 = make_idempotency_key(alert_id="ALM-1001", window_seconds=300, now_ts=1000.0)
    k2 = make_idempotency_key(alert_id="ALM-1001", window_seconds=300, now_ts=1100.0)
    assert k1 == k2
    assert store.acquire(k1, now=1000.0) is True
    # 同一窗口重复推送（TTL 内） -> 幂等拦截
    assert store.acquire(k2, now=1030.0) is False
    # TTL 过期后重新放行
    assert store.acquire(k2, now=1100.0) is True
