"""排查性能与成本指标采集模块（logs/metrics.jsonl）。

记录每次排查的分阶段耗时（第1层/第2层/总耗时）、SSH 步数与成功率、证据包字数与结果状态，
用于离线看板分析、企微 `/metrics` 查询及多模型/多架构对比评测。
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from wecom_ops_bot.audit_log import load_audit_entries


@dataclass
class RunMetric:
    trace_id: str
    timestamp: str
    backend: str
    model: str
    endpoint: str
    modules: list[str]
    problem: str
    is_followup: bool
    status: str  # "ok" | "stopped" | "error"
    total_seconds: float
    stage1_seconds: float = 0.0
    stage2_seconds: float = 0.0
    stage1_evidence_chars: int = 0
    report_chars: int = 0
    ssh_total: int = 0
    ssh_ok: int = 0
    ssh_nonzero: int = 0
    ssh_blocked: int = 0
    ssh_error: int = 0
    error_message: str = ""
    extra: dict[str, object] = field(default_factory=dict)


def metrics_file_path(project_root: Path) -> Path:
    path = project_root / "logs" / "metrics.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def record_run_metric(
    project_root: Path,
    *,
    trace_id: str,
    backend: str,
    model: str,
    endpoint: str,
    modules: list[str],
    problem: str,
    is_followup: bool,
    status: str,
    total_seconds: float,
    audit_file: Path | str | None,
    stage_timings: dict[str, float] | None = None,
    report_chars: int = 0,
    error_message: str = "",
) -> RunMetric:
    entries = load_audit_entries(audit_file)
    ssh_ok = sum(1 for e in entries if e.status == "OK")
    ssh_nonzero = sum(1 for e in entries if e.status == "NONZERO")
    ssh_blocked = sum(1 for e in entries if e.status == "BLOCKED")
    ssh_error = sum(1 for e in entries if e.status == "ERROR")
    timings = stage_timings or {}

    metric = RunMetric(
        trace_id=trace_id,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        backend=backend,
        model=model or "默认",
        endpoint=endpoint,
        modules=list(modules),
        problem=problem[:120],
        is_followup=is_followup,
        status=status,
        total_seconds=round(total_seconds, 2),
        stage1_seconds=round(float(timings.get("stage1_seconds", 0.0)), 2),
        stage2_seconds=round(float(timings.get("stage2_seconds", 0.0)), 2),
        stage1_evidence_chars=int(timings.get("stage1_evidence_chars", 0)),
        report_chars=report_chars,
        ssh_total=len(entries),
        ssh_ok=ssh_ok,
        ssh_nonzero=ssh_nonzero,
        ssh_blocked=ssh_blocked,
        ssh_error=ssh_error,
        error_message=error_message[:200],
    )
    path = metrics_file_path(project_root)
    try:
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(metric), ensure_ascii=False) + "\n")
    except OSError:
        pass
    return metric


def load_run_metrics(project_root: Path) -> list[RunMetric]:
    path = metrics_file_path(project_root)
    if not path.exists():
        return []
    items: list[RunMetric] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            items.append(RunMetric(**json.loads(line)))
        except Exception:
            continue
    return items
