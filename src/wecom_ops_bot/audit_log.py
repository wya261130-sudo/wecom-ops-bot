"""只读操作审计记录模块。

记录每次排查中对目标环境执行的每一条只读 SSH 命令（含时间、节点、命令、结果与安全拦截情况），
并在排查完成后生成结构化 Markdown 审计附录，随排查报告一并返回给企业微信及归档文档。
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

# 审计展示脱敏：防止将数据库/Redis/Token 密码明文输出到企微业务群
REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(--password\s*=?\s*)(?:'[^']*'|\"[^\"]*\"|\S+)", re.IGNORECASE), r"\1***"),
    (re.compile(r"(-p\s*)(?:'[^']+'|\"[^\"]+\")"), r"\1'***'"),
    (re.compile(r"(\bmysql\b[^\n]*?\s-p)([^\s'\"]+)"), r"\1***"),
    (re.compile(r"(\bredis-cli\b[^\n]*?\s(?:-a|--pass)\s+)(?:'[^']*'|\"[^\"]*\"|\S+)", re.IGNORECASE), r"\1***"),
    (re.compile(r"(Authorization\s*:\s*Bearer\s+)(\S+)", re.IGNORECASE), r"\1***"),
]


def redact_sensitive_command(command: str) -> str:
    """对命令中的数据库/Redis 密码与 Bearer Token 做安全脱敏。"""
    s = command
    for pattern, repl in REDACT_PATTERNS:
        s = pattern.sub(repl, s)
    return s


@dataclass
class AuditEntry:
    time: str
    endpoint: str
    node: str
    command: str
    status: str  # "OK" | "NONZERO" | "BLOCKED" | "ERROR"
    exit_code: int | None = None
    reason: str = ""


def create_trace_and_audit_file(project_root: Path) -> tuple[str, Path]:
    """为单次排查生成唯一审计编号和审计日志文件路径。"""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    trace_id = f"tr_{ts}_{uuid.uuid4().hex[:6]}"
    audit_dir = project_root / "logs" / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    return trace_id, audit_dir / f"{trace_id}.jsonl"


def append_audit_entry(audit_file: Path | str | None, entry: AuditEntry) -> None:
    """将单条只读 SSH 执行/拦截记录追加写入 JSONL 审计文件。"""
    if not audit_file:
        return
    path = Path(audit_file)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")
    except OSError:
        pass


def load_audit_entries(audit_file: Path | str | None) -> list[AuditEntry]:
    if not audit_file:
        return []
    path = Path(audit_file)
    if not path.exists():
        return []
    entries: list[AuditEntry] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
                entries.append(AuditEntry(**raw))
            except Exception:
                continue
    except OSError:
        return []
    return entries


def format_audit_section(
    audit_file: Path | str | None,
    *,
    trace_id: str,
    operator: str,
    endpoint: str,
    backend: str,
    model: str,
    duration_seconds: int,
    max_rows: int = 30,
) -> str:
    """将审计记录格式化为附加在排查报告末尾的 Markdown 区块。"""
    entries = load_audit_entries(audit_file)
    total = len(entries)
    blocked = sum(1 for e in entries if e.status == "BLOCKED")
    executed = total - blocked

    lines = [
        "---",
        "## 附录：只读操作审计记录",
        f"- **审计编号**：`{trace_id}`",
        f"- **触发人**：`{operator or 'unknown'}`",
        f"- **目标环境**：`{endpoint}`",
        f"- **执行引擎**：`{backend}` / 模型：`{model or '默认'}`",
        f"- **排查耗时**：`{duration_seconds}s`",
        f"- **安全校验**：全程强制只读（共执行 `{executed}` 条只读命令，硬拦截危险命令 `{blocked}` 条）",
    ]

    if not entries:
        lines.append("- **命令明细**：本次排查未产生远端 SSH 命令调用记录。")
        return "\n".join(lines)

    lines.extend(
        [
            "",
            "| 序号 | 时间 | 节点 | 状态 | 执行命令 |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )

    display_entries = entries[:max_rows]
    for idx, item in enumerate(display_entries, 1):
        if item.status == "OK":
            status_badge = "✅ OK"
        elif item.status == "PREFLIGHT":
            status_badge = "🔍 预检"
        elif item.status == "BLOCKED":
            status_badge = "🛡️ 已拦截"
        elif item.status == "NONZERO":
            status_badge = f"⚠️ exit={item.exit_code}"
        else:
            status_badge = "❌ ERROR"

        # 先脱敏敏感密码，再转义竖线与反引号防破坏 Markdown 表格
        safe_cmd = redact_sensitive_command(item.command).replace("|", "\\|").replace("`", "'")
        if len(safe_cmd) > 120:
            safe_cmd = safe_cmd[:120] + "..."
        short_time = item.time.split(" ")[-1] if " " in item.time else item.time
        lines.append(f"| {idx} | {short_time} | `{item.node}` | {status_badge} | `{safe_cmd}` |")

    if total > max_rows:
        lines.append(f"\n> 注：共记录 {total} 条命令，仅展示前 {max_rows} 条，完整审计日志保存在 `logs/audit/{trace_id}.jsonl`。")

    return "\n".join(lines)
