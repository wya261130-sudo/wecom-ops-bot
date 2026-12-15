"""排查报告双层输出格式化模块：
1. 企业微信侧：仅展示面向工程/非专业人士的精简「结论 + 根因 + 建议」卡片（不刷屏）；
2. 完整详情侧：自动落盘为独立 Markdown 文档（含完整时间线、原始日志证据与只读审计表）。
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from wecom_ops_bot.audit_log import load_audit_entries

SUMMARY_HEADING_RE = re.compile(
    r"(?:^|\n)#{1,3}\s*(?:\d+[\.\、]\s*)?(?:结论与根因摘要|结论摘要|核心结论|根因与结论)\s*\n",
    re.IGNORECASE,
)
DETAIL_HEADING_RE = re.compile(
    r"(?:^|\n)#{1,3}\s*(?:\d+[\.\、]\s*)?(?:详细排查过程与证据|详细排查过程|详细证据|排查详情|关键时间线|关键日志证据|附录)\b",
    re.IGNORECASE,
)
ROOT_CAUSE_HEADING_RE = re.compile(
    r"(?:^|\n)#{1,3}\s*(?:\d+[\.\、]\s*)?(?:根因结论|根因分析|根因|结论与建议|恢复建议|处理建议)[^\n]*\n",
    re.IGNORECASE,
)
CODE_BLOCK_RE = re.compile(r"```[\s\S]*?```")
ARCHIVE_TITLE_RE = re.compile(
    r"(?:^|\n)\s*(?:[-*•]|\d+\.)?\s*\*{0,2}(?:归档标题|文档标题|问题标题)\*{0,2}\s*[:：]\s*(.+)",
    re.IGNORECASE,
)
CONCLUSION_LINE_RE = re.compile(
    r"(?:^|\n)\s*(?:[-*•]|\d+\.)?\s*\*{0,2}(?:结论|核心结论)\*{0,2}\s*[:：]\s*(.+)",
    re.IGNORECASE,
)


def _clean_archive_title(raw: str, max_len: int = 38) -> str:
    text = re.sub(r"[`*#<>\"'《》【】\[\]]+", "", raw).strip()
    text = re.sub(r"(?:只读)?(?:问题)?(?:排查|定位)报告$", "", text).strip(" -—:：_。")
    text = re.split(r"[。！？\n]", text, maxsplit=1)[0].strip(" -—:：_")
    return text[:max_len].strip(" -—:：_")


def extract_archive_title(report: str, fallback: str = "线上问题排查") -> str:
    """从最终排查报告中提炼与根因一致的归档标题（优先级：归档标题 > H1标题 > 结论首句 > 原始问题兜底）。"""
    text = (report or "").strip()
    if text:
        m_title = ARCHIVE_TITLE_RE.search(text)
        if m_title:
            candidate = _clean_archive_title(m_title.group(1))
            if len(candidate) >= 4:
                return candidate

        m_h1 = re.search(r"(?:^|\n)#\s+([^\n]+)", text)
        if m_h1:
            candidate = _clean_archive_title(m_h1.group(1))
            if len(candidate) >= 4 and "结论与根因摘要" not in candidate:
                return candidate

        m_conc = CONCLUSION_LINE_RE.search(text)
        if m_conc:
            candidate = _clean_archive_title(m_conc.group(1))
            if len(candidate) >= 6:
                return candidate

    return _clean_archive_title(fallback) or "线上问题排查"


def _safe_filename(name: str, max_len: int = 36) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\r\n\t]+', "_", name).strip(" ._")
    cleaned = re.sub(r"_+", "_", cleaned)
    return (cleaned[:max_len] or "troubleshoot_report").rstrip(" ._")


def save_detail_report(
    project_root: Path,
    *,
    title: str,
    trace_id: str,
    full_markdown: str,
    output_dir: Path | None = None,
) -> Path:
    """将完整排查报告（含详细日志证据与只读审计表）落盘保存为独立 Markdown 文档。"""
    target_dir = output_dir or (project_root / "logs" / "reports")
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_title = _safe_filename(title)
    short_id = trace_id.split("_")[-1] if "_" in trace_id else trace_id[:8]
    file_path = target_dir / f"{ts}_{safe_title}_{short_id}.md"
    file_path.write_text(full_markdown.strip() + "\n", encoding="utf-8")
    return file_path


def extract_brief_summary(report: str, max_chars: int = 1200) -> str:
    """从完整报告中提取面向企微展示的精简「结论 + 根因 + 建议」，去除长日志代码块。"""
    text = (report or "").strip()
    if not text:
        return "（本次排查未返回有效文本结论）"

    # 1. 优先精准提取模型按规范输出的 `## 结论与根因摘要` 段落
    m_start = SUMMARY_HEADING_RE.search(text)
    if m_start:
        rest = text[m_start.end() :]
        m_end = DETAIL_HEADING_RE.search(rest)
        brief = rest[: m_end.start()].strip() if m_end else rest.strip()
        brief = CODE_BLOCK_RE.sub("（日志片段详见完整报告文档）", brief).strip()
        if brief:
            if len(brief) > max_chars:
                brief = brief[:max_chars].rstrip() + "\n...（更多详情见下方完整报告文档）"
            return brief

    # 2. 兜底：若报告本身就很短且无长代码块，直接返回
    no_code = CODE_BLOCK_RE.sub("（日志片段详见完整报告文档）", text).strip()
    if len(no_code) <= max_chars:
        return no_code

    # 3. 兜底提取「根因/结论/建议」段
    m_rc = ROOT_CAUSE_HEADING_RE.search(no_code)
    if m_rc:
        rc_part = no_code[m_rc.start() :].strip()
        if len(rc_part) <= max_chars:
            return rc_part
        return rc_part[:max_chars].rstrip() + "\n...（更多详情见下方完整报告文档）"

    return no_code[:max_chars].rstrip() + "\n...（更多详情见下方完整报告文档）"


def format_wecom_brief_reply(
    *,
    report: str,
    endpoint: str,
    modules: list[str],
    detail_path: Path,
    audit_file: Path | str | None,
    duration_seconds: int,
    is_followup: bool = False,
    followup_round: int = 0,
    conv_id: str = "",
) -> str:
    """组装发往企业微信的精简版排查卡片（只展示结论与根因，详情指向落盘文档）。"""
    brief = extract_brief_summary(report, max_chars=1200)
    entries = load_audit_entries(audit_file)
    executed = sum(1 for e in entries if e.status != "BLOCKED")
    blocked = sum(1 for e in entries if e.status == "BLOCKED")
    mod_str = "、".join(modules) if modules else "自动识别"
    title_line = (
        f"### 第 {followup_round} 轮追问结论（`{endpoint}` / {mod_str}）"
        if is_followup and followup_round > 0
        else f"### 排查结论与根因（`{endpoint}` / {mod_str}）"
    )
    short_cid = (conv_id or "").strip()[:8]
    audit_tip = f"耗时 `{duration_seconds}s` · 只读命令 `{executed}` 条"
    if blocked > 0:
        audit_tip += f" · 安全拦截 `{blocked}` 条"
    if short_cid:
        audit_tip += f" · 会话ID `{short_cid}`"

    resume_hint = f" ｜ 私聊发 **`/resume {short_cid}`** 跨窗口续问" if short_cid else ""
    return (
        f"{title_line}\n\n"
        f"{brief}\n\n"
        f"---\n"
        f"- **执行概况**：{audit_tip}（全程只读）\n"
        f"- **📄 获取离线完整报告**：回复 **`下载文档`**（Word `.docx`）或 **`下载文档 md`**（Markdown）即可直接下载\n"
        f"> 其他操作：回复 **`查看详情`** 展开全文 ｜ 直接发消息继续**追问** ｜ 回复 **`确认归档`** 入库{resume_hint} ｜ 发 **`新问题`** 切换环境"
    )


def _add_formatted_runs(paragraph, text: str) -> None:
    """将 Markdown 行内 **粗体** 和 `代码` 转为 Word 富文本 Run。"""
    from docx.shared import Pt

    pattern = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`)")
    pos = 0
    for m in pattern.finditer(text):
        if m.start() > pos:
            paragraph.add_run(text[pos : m.start()])
        token = m.group(0)
        if token.startswith("**") and token.endswith("**"):
            run = paragraph.add_run(token[2:-2])
            run.bold = True
        elif token.startswith("`") and token.endswith("`"):
            run = paragraph.add_run(token[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(9.5)
        pos = m.end()
    if pos < len(text):
        paragraph.add_run(text[pos:])


def _flush_table(doc, table_lines: list[str]) -> None:
    """将 Markdown 表格行渲染为 Word 原生表格。"""
    rows: list[list[str]] = []
    for raw in table_lines:
        stripped = raw.strip().strip("|")
        cells = [c.strip() for c in stripped.split("|")]
        # 跳过表头分隔行（如 | :--- | --- |）
        if all(re.match(r"^:?-{2,}:?$", c.replace(" ", "")) for c in cells if c):
            continue
        rows.append(cells)
    if not rows:
        return
    col_count = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=col_count)
    table.style = "Table Grid"
    for r_idx, row_cells in enumerate(rows):
        for c_idx in range(col_count):
            val = row_cells[c_idx] if c_idx < len(row_cells) else ""
            cell_p = table.cell(r_idx, c_idx).paragraphs[0]
            _add_formatted_runs(cell_p, val)
            if r_idx == 0:
                for run in cell_p.runs:
                    run.bold = True


def export_markdown_to_docx(md_text: str, output_docx: Path) -> Path:
    """将完整 Markdown 排查报告导出为排版清晰的 Word (.docx) 离线文档，便于企微预览和下载。"""
    from docx import Document
    from docx.shared import Pt

    doc = Document()
    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Microsoft YaHei"
    normal_style.font.size = Pt(10.5)

    lines = md_text.splitlines()
    in_code_block = False
    code_buf: list[str] = []
    table_buf: list[str] = []

    def _flush_pending_table() -> None:
        nonlocal table_buf
        if table_buf:
            _flush_table(doc, table_buf)
            table_buf = []

    for raw_line in lines:
        stripped = raw_line.strip()

        if stripped.startswith("```"):
            _flush_pending_table()
            if in_code_block:
                if code_buf:
                    p = doc.add_paragraph()
                    run = p.add_run("\n".join(code_buf))
                    run.font.name = "Consolas"
                    run.font.size = Pt(9)
                code_buf = []
                in_code_block = False
            else:
                in_code_block = True
            continue

        if in_code_block:
            code_buf.append(raw_line)
            continue

        if stripped.startswith("|") and "|" in stripped[1:]:
            table_buf.append(stripped)
            continue
        _flush_pending_table()

        if not stripped or stripped == "---":
            continue

        m_head = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m_head:
            level = min(len(m_head.group(1)), 4)
            doc.add_heading(m_head.group(2).strip(), level=level)
            continue

        if stripped.startswith(">"):
            p = doc.add_paragraph()
            _add_formatted_runs(p, stripped.lstrip("> "))
            continue

        m_list = re.match(r"^(?:[-*•]|\d+\.)\s+(.*)$", stripped)
        if m_list:
            style_name = "List Bullet" if stripped[0] in "-*•" else "List Number"
            p = doc.add_paragraph(style=style_name)
            _add_formatted_runs(p, m_list.group(1).strip())
            continue

        p = doc.add_paragraph()
        _add_formatted_runs(p, stripped)

    _flush_pending_table()
    if code_buf:
        p = doc.add_paragraph()
        run = p.add_run("\n".join(code_buf))
        run.font.name = "Consolas"
        run.font.size = Pt(9)

    output_docx.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(output_docx))
    return output_docx
