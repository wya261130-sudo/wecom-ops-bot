"""固定核查清单（SOP）按需匹配与共性只读命令自动提炼模块。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from wecom_ops_bot.audit_log import load_audit_entries
from wecom_ops_bot.readonly_ssh import ReadOnlyCommandError, validate_readonly_command

# 泛化脱敏规则：把具体实例值替换为通用占位符，提取可复用的共性命令模板
POINT_ID_RE = re.compile(r"\b\d+_\d+(?:_\d+){1,4}\b")
ISO_DATE_RE = re.compile(r"\b20\d{2}[-/]\d{2}[-/]\d{2}(?:T\d{2}(?::\d{2})?(?::\d{2})?)?\b")
IP_ADDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MYSQL_PASS_RE = re.compile(r"(-p\s*)(?:'[^']*'|\"[^\"]*\"|\S+)")

# 只提炼对后续排查真正有复用价值的只读命令（过滤掉纯 ls / pwd / date 等过于基础的命令）
VALUABLE_CMD_RE = re.compile(
    r"(/opt/log/|/opt/xbrother/|127\.0\.0\.1:\d+|/debug/|HA current status|systemctl status|docker logs|xanole|xalarmgo|xbroker|xsouth|xenvoyproxy|grpc-json)",
    re.IGNORECASE,
)


@dataclass
class SOPSection:
    title: str
    keywords: list[str]
    body: str


# 从排查文档正文中识别候选只读命令（行内反引号、代码块行、或明确命令开头）
DOC_CMD_START_RE = re.compile(
    r"^(?:[$#]\s*)?((?:cat|head|tail|grep|egrep|fgrep|zgrep|zcat|ls|stat|wc|du|find|ps|ss|netstat|df|free|lsof|systemctl|service|journalctl|docker|crictl|supervisorctl|curl|redis-cli|mysql)\s+.+)$"
)
INLINE_CODE_RE = re.compile(r"`([^`\r\n]{8,240})`")


def extract_readonly_commands_from_text(text: str) -> list[str]:
    """从排查文档正文中提取合法、安全且有复用价值的只读排查命令（自动过滤写/重启命令）。"""
    raw_candidates: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("-*•· ")
        if not line:
            continue
        # 1. 整行命令（常见于代码块或命令行记录）
        m = DOC_CMD_START_RE.match(line)
        if m:
            raw_candidates.append(m.group(1).strip())
        # 2. 行内反引号或 Markdown 审计表格单元格里的命令
        for inline in INLINE_CODE_RE.findall(line):
            cleaned = inline.replace("\\|", "|").strip()
            m2 = DOC_CMD_START_RE.match(cleaned)
            if m2:
                raw_candidates.append(m2.group(1).strip())

    results: list[str] = []
    seen: set[str] = set()
    for cmd in raw_candidates:
        if not VALUABLE_CMD_RE.search(cmd):
            continue
        # 强制走只读白名单校验，绝不把文档中的“恢复/重启命令”混进只读 SOP
        try:
            validated = validate_readonly_command(cmd)
        except ReadOnlyCommandError:
            continue
        gen = generalize_command(validated)
        if gen not in seen:
            seen.add(gen)
            results.append(gen)
    return results


def generalize_command(command: str) -> str:
    """将单次排查中的具体只读命令脱敏泛化为可复用模板。"""
    s = command.strip()
    s = MYSQL_PASS_RE.sub(r"\1'<PASSWORD>'", s)
    s = POINT_ID_RE.sub("<测点ID>", s)
    s = ISO_DATE_RE.sub("<日期>", s)
    # 保留 127.0.0.1 本地调试地址，其余内网 IP 泛化为 <HOST>
    s = IP_ADDR_RE.sub(lambda m: m.group(0) if m.group(0) == "127.0.0.1" else "<HOST>", s)
    return s


class SOPManager:
    """管理 sop_checklist.md：按需匹配注入 + 归档时自动提炼共性只读命令。"""

    def __init__(self, sop_path: Path) -> None:
        self.sop_path = Path(sop_path)
        self._sections: list[SOPSection] = []
        self.reload()

    def reload(self) -> int:
        if not self.sop_path.exists():
            self._sections = []
            return 0
        text = self.sop_path.read_text(encoding="utf-8", errors="replace")
        self._sections = self._parse_sections(text)
        return len(self._sections)

    @staticmethod
    def _parse_sections(text: str) -> list[SOPSection]:
        sections: list[SOPSection] = []
        parts = re.split(r"(?m)^##\s+", text)
        for part in parts[1:]:
            lines = part.splitlines()
            if not lines:
                continue
            title = lines[0].strip()
            body = "\n".join(lines[1:]).strip()
            kw_match = re.search(r"关键词\*\*[:：]\s*(.+)", body)
            keywords: list[str] = []
            if kw_match:
                keywords = [
                    k.strip(" `，,、").lower()
                    for k in re.split(r"[,，、]+", kw_match.group(1))
                    if k.strip(" `，,、")
                ]
            sections.append(SOPSection(title=title, keywords=keywords, body=body))
        return sections

    def match_for_issue(self, modules: list[str], problem: str, top_k: int = 2) -> str:
        """按涉及模块与问题描述匹配最相关的 SOP 小节，返回精简 Markdown。"""
        if not self._sections:
            self.reload()
        if not self._sections:
            return ""

        haystack = (" ".join(modules) + " " + problem).lower()
        scored: list[tuple[float, SOPSection]] = []
        for sec in self._sections:
            score = 0.0
            for kw in sec.keywords:
                if kw and kw in haystack:
                    # 英文模块名命中权重更高
                    score += 3.0 if kw.isascii() else 2.0
            if score > 0:
                scored.append((score, sec))

        scored.sort(key=lambda x: x[0], reverse=True)
        picked = [sec for _, sec in scored[:top_k]]
        if not picked:
            return ""

        blocks = [f"### {sec.title}\n{sec.body}" for sec in picked]
        return "\n\n".join(blocks)

    def extract_and_merge_from_audit(
        self,
        audit_file: Path | str | None,
        modules: list[str],
        problem: str,
    ) -> list[str]:
        """从本次排查成功的只读审计命令中自动提炼共性命令，脱敏去重后合并进 sop_checklist.md。

        返回本次新增沉淀的命令模板列表。
        """
        if not audit_file or not self.sop_path.exists():
            return []

        entries = load_audit_entries(audit_file)
        candidates: list[str] = []
        seen_local: set[str] = set()
        for entry in entries:
            if entry.status != "OK":
                continue
            if not VALUABLE_CMD_RE.search(entry.command):
                continue
            gen = generalize_command(entry.command)
            if gen not in seen_local:
                seen_local.add(gen)
                candidates.append(gen)

        if not candidates:
            return []
        return self._merge_commands(candidates, modules, problem)

    def extract_and_merge_from_text(
        self,
        text: str,
        modules: list[str],
        problem: str,
        max_new: int = 8,
    ) -> list[str]:
        """从导入的历史排查文档正文中自动提取只读排查命令，脱敏去重后合并进 sop_checklist.md。"""
        if not text or not self.sop_path.exists():
            return []
        candidates = extract_readonly_commands_from_text(text)
        if not candidates:
            return []
        return self._merge_commands(candidates, modules, problem, max_new=max_new)

    def _merge_commands(
        self,
        candidates: list[str],
        modules: list[str],
        problem: str,
        max_new: int = 5,
    ) -> list[str]:
        content = self.sop_path.read_text(encoding="utf-8", errors="replace")
        # 过滤掉清单里已经存在的命令
        new_cmds = [c for c in candidates if f"`{c}`" not in content][:max_new]
        if not new_cmds:
            return []

        # 找到最匹配的已有场景小节；若无匹配则追加到“场景：自动沉淀的通用共性核查命令”
        haystack = (" ".join(modules) + " " + problem).lower()
        self.reload()
        best_sec: SOPSection | None = None
        best_score = 0.0
        for sec in self._sections:
            score = sum(2.0 for kw in sec.keywords if kw and kw in haystack)
            if score > best_score:
                best_score = score
                best_sec = sec

        add_lines = "\n".join(f"  - `{c}`" for c in new_cmds)
        if best_sec is not None:
            marker = f"## {best_sec.title}"
            start = content.find(marker)
            if start != -1:
                next_sec = content.find("\n## ", start + len(marker))
                if next_sec == -1:
                    updated = content.rstrip() + "\n" + add_lines + "\n"
                else:
                    updated = content[:next_sec].rstrip() + "\n" + add_lines + "\n\n" + content[next_sec:].lstrip("\n")
                self.sop_path.write_text(updated, encoding="utf-8")
                self.reload()
                return new_cmds

        # 无匹配已有小节时，归入自动沉淀通用小节
        auto_title = "## 场景：自动沉淀的共性核查命令"
        if auto_title in content:
            updated = content.rstrip() + "\n" + add_lines + "\n"
        else:
            kw_list = ", ".join(f"`{m}`" for m in modules) if modules else "`通用`"
            updated = (
                content.rstrip()
                + f"\n\n{auto_title}\n"
                + f"- **关键词**：{kw_list}\n"
                + f"- **常用只读命令**：\n{add_lines}\n"
            )
        self.sop_path.write_text(updated, encoding="utf-8")
        self.reload()
        return new_cmds
