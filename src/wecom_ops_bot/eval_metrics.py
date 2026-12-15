"""性能指标看板与离线回放评测脚本。

用法：
1. 查看历史排查各步骤耗时、SSH 步数与架构对比看板：
   python -m wecom_ops_bot.eval_metrics

2. 对指定测试集批量回放并对比不同后端/模型（如 layered vs local_ls）：
   python -m wecom_ops_bot.eval_metrics --replay eval_cases.example.json --backends layered,local_ls
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from wecom_ops_bot.audit_log import create_trace_and_audit_file, load_audit_entries
from wecom_ops_bot.backends.registry import BackendRegistry
from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.kb_manager import HistoryKBManager
from wecom_ops_bot.metrics import RunMetric, load_run_metrics, record_run_metric
from wecom_ops_bot.session_manager import IssueRequest


def _summarize_legacy_audits(project_root: Path, known_trace_ids: set[str]) -> list[dict[str, object]]:
    """兼容统计 metrics.jsonl 上线前已生成的历史 audit/*.jsonl 耗时与命令数。"""
    audit_dir = project_root / "logs" / "audit"
    if not audit_dir.exists():
        return []
    rows: list[dict[str, object]] = []
    for f in sorted(audit_dir.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True):
        tid = f.stem
        if tid in known_trace_ids:
            continue
        entries = load_audit_entries(f)
        if not entries:
            continue
        ok_cnt = sum(1 for e in entries if e.status == "OK")
        blk_cnt = sum(1 for e in entries if e.status == "BLOCKED")
        try:
            t0 = datetime.strptime(entries[0].time, "%Y-%m-%d %H:%M:%S")
            t1 = datetime.strptime(entries[-1].time, "%Y-%m-%d %H:%M:%S")
            span_s = max(1, int((t1 - t0).total_seconds()))
        except Exception:
            span_s = 0
        rows.append(
            {
                "trace_id": tid,
                "endpoint": entries[0].endpoint,
                "ssh_total": len(entries),
                "ssh_ok": ok_cnt,
                "ssh_blocked": blk_cnt,
                "ssh_span_seconds": span_s,
                "first_time": entries[0].time,
            }
        )
    return rows


def build_metrics_dashboard_markdown(project_root: Path, recent_n: int = 10) -> str:
    """生成可直接展示在终端或企微的指标统计看板 Markdown。"""
    metrics = load_run_metrics(project_root)
    known_ids = {m.trace_id for m in metrics}
    legacy_rows = _summarize_legacy_audits(project_root, known_ids)

    lines = ["### 📊 运维 Agent 性能与评测指标看板"]

    if metrics:
        # 按后端+模型聚合对比
        grouped: dict[tuple[str, str], list[RunMetric]] = defaultdict(list)
        for m in metrics:
            grouped[(m.backend, m.model)].append(m)

        lines.extend(
            [
                "",
                "#### 1. 按执行引擎 / 模型汇总对比",
                "| 后端 | 模型 | 次数 | 成功率 | 平均总耗时 | 第1层均值 | 第2层均值 | 平均SSH条数 | 拦截数 |",
                "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for (backend, model), items in sorted(grouped.items()):
            cnt = len(items)
            ok_rate = round(sum(1 for x in items if x.status == "ok") / cnt * 100, 1)
            avg_total = round(sum(x.total_seconds for x in items) / cnt, 1)
            s1_items = [x.stage1_seconds for x in items if x.stage1_seconds > 0]
            s2_items = [x.stage2_seconds for x in items if x.stage2_seconds > 0]
            avg_s1 = f"{round(sum(s1_items)/len(s1_items), 1)}s" if s1_items else "-"
            avg_s2 = f"{round(sum(s2_items)/len(s2_items), 1)}s" if s2_items else "-"
            avg_ssh = round(sum(x.ssh_total for x in items) / cnt, 1)
            tot_blk = sum(x.ssh_blocked for x in items)
            lines.append(
                f"| `{backend}` | `{model}` | {cnt} | {ok_rate}% | {avg_total}s | {avg_s1} | {avg_s2} | {avg_ssh} | {tot_blk} |"
            )

        lines.extend(
            [
                "",
                f"#### 2. 最近 {min(recent_n, len(metrics))} 次排查明细",
                "| 时间 | 后端/模型 | 状态 | 总耗时 | 第1层 | 第2层 | SSH(成功/总) | 问题 |",
                "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
            ]
        )
        for m in reversed(metrics[-recent_n:]):
            s1 = f"{m.stage1_seconds}s" if m.stage1_seconds > 0 else "-"
            s2 = f"{m.stage2_seconds}s" if m.stage2_seconds > 0 else "-"
            badge = "✅" if m.status == "ok" else ("🛑" if m.status == "stopped" else "❌")
            short_ts = m.timestamp[5:16]
            lines.append(
                f"| {short_ts} | `{m.backend}`/`{m.model}` | {badge} | {m.total_seconds}s | {s1} | {s2} | {m.ssh_ok}/{m.ssh_total} | {m.problem[:24]} |"
            )
    else:
        lines.append("\n> 暂未产生新版 `metrics.jsonl` 排查记录（下次排查完成后自动记录各阶段精确耗时）。")

    if legacy_rows:
        lines.extend(
            [
                "",
                f"#### 历史审计记录回溯（共 {len(legacy_rows)} 次，仅含 SSH 阶段跨度）",
                "| 审计编号 | 首次命令时间 | 环境 | SSH(成功/总/拦截) | SSH执行跨度 |",
                "| :--- | :--- | :--- | :---: | :---: |",
            ]
        )
        for row in legacy_rows[:recent_n]:
            lines.append(
                f"| `{row['trace_id']}` | {row['first_time']} | `{row['endpoint']}` | "
                f"{row['ssh_ok']}/{row['ssh_total']}/{row['ssh_blocked']} | {row['ssh_span_seconds']}s |"
            )

    return "\n".join(lines)


async def run_replay_eval(
    project_root: Path,
    cases_file: Path,
    backends: list[str],
    model_override: str = "",
) -> Path:
    """对测试集批量回放多个后端，输出耗时、SSH 步数与预期关键词命中率对比报告。"""
    cases = json.loads(cases_file.read_text(encoding="utf-8"))
    config = AppConfig.from_env(project_root / ".env" if (project_root / ".env").exists() else None)
    kb = HistoryKBManager(config.history_kb_dir)
    kb.reload()

    rows: list[str] = [
        f"# 离线回放评测报告（{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}）",
        "",
        f"- 测试集：`{cases_file.name}`（共 {len(cases)} 条）",
        f"- 对比后端：{', '.join(f'`{b}`' for b in backends)}",
        "",
        "| 用例 | 后端 | 模型 | 状态 | 总耗时 | 第1层 | 第2层 | SSH(成功/总) | 关键词命中率 |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for case in cases:
        case_name = case.get("name") or case.get("problem", "未命名")[:20]
        expected_kws: list[str] = list(case.get("expected_keywords") or [])

        for backend_name in backends:
            registry = BackendRegistry(config=config, project_root=project_root)
            registry.switch_backend(backend_name)
            if model_override:
                registry.switch_model(model_override)

            req = IssueRequest(
                endpoint=case["endpoint"],
                ssh_user=case.get("ssh_user", config.default_ssh_user),
                ssh_password=case.get("ssh_password", config.default_ssh_password),
                deploy_mode=case.get("deploy_mode", "single"),
                modules=list(case.get("modules") or []),
                device_or_point=case.get("device_or_point", ""),
                problem=case["problem"],
                requirement="排查定位问题",
                kb_hits=kb.search(case["problem"], top_k=3),
            )

            trace_id, audit_file = create_trace_and_audit_file(project_root)
            timings: dict[str, float] = {}
            t0 = time.time()
            status = "ok"
            err_msg = ""
            report = ""
            try:
                report = await registry.troubleshoot(
                    req=req,
                    audit_file=audit_file,
                    stage_timings=timings,
                )
            except Exception as exc:
                status = "error"
                err_msg = str(exc)

            elapsed = time.time() - t0
            metric = record_run_metric(
                project_root,
                trace_id=trace_id,
                backend=registry.active_backend,
                model=registry.active_model,
                endpoint=req.endpoint,
                modules=req.modules,
                problem=req.problem,
                is_followup=False,
                status=status,
                total_seconds=elapsed,
                audit_file=audit_file,
                stage_timings=timings,
                report_chars=len(report),
                error_message=err_msg,
            )

            if expected_kws and report:
                low = report.lower()
                hit = sum(1 for kw in expected_kws if kw.lower() in low)
                hit_str = f"{hit}/{len(expected_kws)} ({round(hit/len(expected_kws)*100)}%)"
            else:
                hit_str = "-"

            s1 = f"{metric.stage1_seconds}s" if metric.stage1_seconds > 0 else "-"
            s2 = f"{metric.stage2_seconds}s" if metric.stage2_seconds > 0 else "-"
            badge = "✅" if status == "ok" else "❌"
            rows.append(
                f"| {case_name} | `{metric.backend}` | `{metric.model}` | {badge} | "
                f"{metric.total_seconds}s | {s1} | {s2} | {metric.ssh_ok}/{metric.ssh_total} | {hit_str} |"
            )

    out_dir = project_root / "logs"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"eval_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    out_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="运维 Agent 性能指标看板与离线回放评测工具")
    parser.add_argument("--replay", default="", help="可选：批量回放评测用例 JSON 文件路径")
    parser.add_argument("--backends", default="layered,local_ls", help="回放对比的后端列表，逗号分隔")
    parser.add_argument("--model", default="", help="可选：回放时强制指定模型名")
    parser.add_argument("--recent", type=int, default=10, help="看板展示最近 N 条明细")
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parents[2]
    if args.replay:
        cases_path = Path(args.replay)
        if not cases_path.is_absolute():
            cases_path = project_root / cases_path
        backend_list = [b.strip() for b in args.backends.split(",") if b.strip()]
        out_path = asyncio.run(run_replay_eval(project_root, cases_path, backend_list, args.model))
        print(out_path.read_text(encoding="utf-8"))
        print(f"\n评测报告已保存至：{out_path}")
    else:
        print(build_metrics_dashboard_markdown(project_root, recent_n=args.recent))


if __name__ == "__main__":
    main()
