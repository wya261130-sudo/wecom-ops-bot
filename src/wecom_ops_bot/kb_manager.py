"""历史线上问题处理记录检索与归档模块。

支持读取 Markdown (.md)、文本 (.txt) 与 Word (.docx) 文档，
用于在“涉及模块”为空时自动推断模块，并在问题确认后归档新的排查报告。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from docx import Document

# 常见业务/现场模块名匹配规则（优先识别业务模块）
MODULE_PATTERN = re.compile(
    r"\b("
    r"xanole|xbroker(?:\.v2)?|xsouth_[a-z0-9_]+|xpm2|xmonitor|xalarm|xstore|xauth|xweb|"
    r"xcollect[a-z0-9_]*|xedge[a-z0-9_]*|xportal|xapi|xgateway|"
    r"nginx|openresty|mysql|mariadb|redis|emqx|mosquitto|influxdb|tdengine|kafka"
    r")\b",
    re.IGNORECASE,
)

# 简单分词：英文/数字标识符 + 连续中文双字/单字特征
TOKEN_EN_RE = re.compile(r"[a-zA-Z0-9_.-]{2,}")
TOKEN_ZH_RE = re.compile(r"[\u4e00-\u9fff]{2,}")


@dataclass
class KnowledgeDoc:
    path: Path
    title: str
    content: str
    modules: list[str] = field(default_factory=list)
    remote_id: str = ""
    updated_at: float = 0.0
    file_type: str = ""


@dataclass
class SearchHit:
    doc: KnowledgeDoc
    score: float
    excerpt: str


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for en in TOKEN_EN_RE.findall(text.lower()):
        tokens.append(en)
    for zh_seq in TOKEN_ZH_RE.findall(text):
        tokens.append(zh_seq)
        # 2-gram 提升中文短语召回（如“电量仪”“告警”“实时值”“双机”）
        for i in range(len(zh_seq) - 1):
            tokens.append(zh_seq[i : i + 2])
    return tokens


def _read_docx(path: Path) -> str:
    doc = Document(str(path))
    parts: list[str] = []
    for para in doc.paragraphs:
        text = para.text.strip()
        if text:
            parts.append(text)
    for table in doc.tables:
        for row in table.rows:
            cells = [c.text.strip() for c in row.cells if c.text.strip()]
            if cells:
                parts.append(" | ".join(cells))
    return "\n".join(parts)


def _read_text(path: Path) -> str:
    for encoding in ("utf-8", "utf-8-sig", "gb18030", "gbk"):
        try:
            return path.read_text(encoding=encoding)
        except UnicodeDecodeError:
            continue
    return path.read_text(encoding="utf-8", errors="ignore")


def extract_modules(text: str) -> list[str]:
    found: dict[str, str] = {}
    for m in MODULE_PATTERN.finditer(text):
        raw = m.group(1)
        key = raw.lower()
        if key not in found:
            found[key] = raw
    return list(found.values())


def _sanitize_filename(name: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\r\n\t]+', "_", name).strip(" ._")
    return cleaned[:60] or "线上问题排查"


class HistoryKBManager:
    """管理本地历史线上问题处理记录目录。"""

    SUPPORTED_SUFFIXES = {".md", ".txt", ".docx"}

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = Path(root_dir)
        self._docs: list[KnowledgeDoc] = []

    def reload(self) -> int:
        """重新扫描目录并加载所有历史文档。"""
        docs: list[KnowledgeDoc] = []
        if not self.root_dir.exists():
            self._docs = []
            return 0

        skip_dirs = {"logs", "reports", ".venv", "__pycache__", ".pytest_cache", ".git"}
        for path in sorted(self.root_dir.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(self.root_dir).parts
            if any(part in skip_dirs for part in rel_parts[:-1]):
                continue
            if path.name.startswith("~$"):  # 跳过 Office 临时锁文件
                continue
            if path.suffix.lower() not in self.SUPPORTED_SUFFIXES:
                continue
            try:
                content = _read_docx(path) if path.suffix.lower() == ".docx" else _read_text(path)
            except Exception:
                continue
            if not content.strip():
                continue
            title = path.parent.name if path.parent != self.root_dir else path.stem
            modules = extract_modules(f"{title}\n{content}")
            docs.append(KnowledgeDoc(path=path, title=title, content=content, modules=modules))

        self._docs = docs
        return len(docs)

    def list_docs_sorted(self, refresh: bool = True) -> list[KnowledgeDoc]:
        """返回按最后修改时间倒序排列的所有已归档问题文档。"""
        if refresh:
            self.reload()
        return sorted(
            self._docs,
            key=lambda d: d.path.stat().st_mtime if d.path.exists() else 0.0,
            reverse=True,
        )

    def get_doc_by_index(self, index: int, refresh: bool = True) -> KnowledgeDoc | None:
        """按 1-based 序号获取对应的历史归档文档。"""
        ordered = self.list_docs_sorted(refresh=refresh)
        if 1 <= index <= len(ordered):
            return ordered[index - 1]
        return None

    def format_archive_list(self, keyword: str = "") -> str:
        """纯本地渲染所有已归档问题列表（不走 AI，毫秒级返回）。"""
        ordered = self.list_docs_sorted(refresh=True)
        if not ordered:
            return f"当前历史归档目录暂无已归档问题（目录：`{self.root_dir}`）。"

        kw = keyword.strip().lower()
        indexed_items: list[tuple[int, KnowledgeDoc]] = []
        for idx, doc in enumerate(ordered, 1):
            if kw:
                haystack = f"{doc.title} {' '.join(doc.modules)} {doc.path.name}".lower()
                if kw not in haystack:
                    continue
            indexed_items.append((idx, doc))

        if not indexed_items:
            return f"未找到包含关键词 `{keyword.strip()}` 的已归档问题（当前共 {len(ordered)} 篇归档）。"

        header = (
            f"### 已归档历史问题列表（筛选 `{keyword.strip()}`：命中 {len(indexed_items)}/{len(ordered)} 篇）"
            if kw
            else f"### 已归档历史问题列表（共 {len(ordered)} 篇，按时间倒序）"
        )
        lines = [header, ""]
        for idx, doc in indexed_items[:40]:
            mtime_str = ""
            if doc.path.exists():
                mtime_str = datetime.fromtimestamp(doc.path.stat().st_mtime).strftime("%Y-%m-%d")
            mods = "、".join(doc.modules[:3]) if doc.modules else "未标注"
            suffix = doc.path.suffix.lower().lstrip(".")
            lines.append(f"{idx}. **{doc.title}**（模块：{mods} ｜ `{suffix}` ｜ {mtime_str}）")

        if len(indexed_items) > 40:
            lines.append(f"\n> 仅展示前 40 篇，可用 `/kb <关键词>` 按关键词筛选。")

        lines.extend(
            [
                "",
                "---",
                "> 回复 **`查看归档 <编号>`**（如 `查看归档 1`）直接阅读正文 ｜ 回复 **`下载归档 <编号>`** 获取离线文档 ｜ 回复 **`/kb <关键词>`** 筛选",
            ]
        )
        return "\n".join(lines)

    @property
    def docs(self) -> list[KnowledgeDoc]:
        if not self._docs:
            self.reload()
        return self._docs

    def search(self, query: str, top_k: int = 3, min_score: float = 4.0) -> list[SearchHit]:
        """按词项重叠度检索高相关的历史问题文档（过滤低相关噪声，避免锚定干扰）。"""
        if not query.strip():
            return []
        query_tokens = set(_tokenize(query))
        if not query_tokens:
            return []

        hits: list[SearchHit] = []
        for doc in self.docs:
            title_tokens = set(_tokenize(doc.title))
            body_tokens = set(_tokenize(doc.content))
            title_overlap = len(query_tokens & title_tokens)
            body_overlap = len(query_tokens & body_tokens)
            if title_overlap == 0 and body_overlap == 0:
                continue

            # 标题命中权重更高
            score = title_overlap * 3.0 + body_overlap * 1.0
            if score < min_score:
                continue
            excerpt = self._build_excerpt(doc.content, query_tokens)
            hits.append(SearchHit(doc=doc, score=score, excerpt=excerpt))

        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:top_k]

    def infer_modules(self, problem_description: str, max_modules: int = 3) -> tuple[list[str], list[SearchHit]]:
        """当用户未提供涉及模块时，根据历史问题记录推断可能涉及的模块。"""
        # 先看问题描述本身有没有直接提到模块名
        direct_modules = extract_modules(problem_description)
        hits = self.search(problem_description, top_k=3)

        module_scores: dict[str, float] = {}
        for mod in direct_modules:
            module_scores[mod] = module_scores.get(mod, 0.0) + 100.0

        for hit in hits:
            for mod in hit.doc.modules:
                module_scores[mod] = module_scores.get(mod, 0.0) + hit.score

        ranked = sorted(module_scores.items(), key=lambda kv: kv[1], reverse=True)
        inferred = [mod for mod, _ in ranked[:max_modules]]
        return inferred, hits

    def find_similar_doc(
        self,
        title: str,
        content: str,
        modules: list[str] | None = None,
        threshold: float = 0.32,
    ) -> tuple[KnowledgeDoc, float] | None:
        """在已有历史文档中查找高度相似的记录，避免同类问题重复持久化。"""
        query_title_tokens = set(_tokenize(title))
        query_body_tokens = set(_tokenize(content[:3000]))
        query_mods = {m.lower() for m in (modules or []) if m}

        best_doc: KnowledgeDoc | None = None
        best_sim = 0.0

        for doc in self.docs:
            doc_title_tokens = set(_tokenize(doc.title))
            doc_body_tokens = set(_tokenize(doc.content[:3000]))
            doc_mods = {m.lower() for m in doc.modules}

            title_sim = (
                len(query_title_tokens & doc_title_tokens) / max(1, len(query_title_tokens | doc_title_tokens))
                if (query_title_tokens or doc_title_tokens)
                else 0.0
            )
            body_sim = (
                len(query_body_tokens & doc_body_tokens) / max(1, len(query_body_tokens | doc_body_tokens))
                if (query_body_tokens or doc_body_tokens)
                else 0.0
            )
            mod_sim = (
                len(query_mods & doc_mods) / max(1, len(query_mods | doc_mods))
                if (query_mods and doc_mods)
                else 0.0
            )

            # 标题与正文特征加权综合相似度；同名既有 .md 又有 .docx 时优先选 .md 以便直接追加
            sim = title_sim * 0.50 + body_sim * 0.35 + mod_sim * 0.15
            if doc.path.suffix.lower() in {".md", ".txt"}:
                sim += 0.02
            if sim > best_sim:
                best_sim = sim
                best_doc = doc

        if best_doc is not None and best_sim >= threshold:
            return best_doc, round(best_sim, 2)
        return None

    def append_to_doc(
        self,
        target_path: Path,
        markdown_content: str,
        date_str: str | None = None,
    ) -> Path:
        """将本次排查作为补充案例追加到已有文档（若原文件为 .docx 则在同目录下建补充 .md）。"""
        now_label = datetime.now().strftime("%Y-%m-%d %H:%M")
        date_tag = date_str or datetime.now().strftime("%Y%m%d")

        if target_path.suffix.lower() in {".md", ".txt"} and target_path.exists():
            existing = _read_text(target_path).rstrip()
            appended = (
                f"{existing}\n\n"
                f"---\n\n"
                f"## 补充案例记录（{now_label}）\n\n"
                f"{markdown_content.strip()}\n"
            )
            target_path.write_text(appended, encoding="utf-8")
            self.reload()
            return target_path

        # 若最相似的是 .docx，不破坏原 Word 文件，在同一问题目录下保存补充 Markdown
        folder = target_path.parent
        folder.mkdir(parents=True, exist_ok=True)
        supplement = folder / f"补充案例_{date_tag}.md"
        counter = 1
        while supplement.exists():
            supplement = folder / f"补充案例_{date_tag}_{counter}.md"
            counter += 1
        supplement.write_text(
            f"# 补充案例记录（{now_label}）\n\n{markdown_content.strip()}\n",
            encoding="utf-8",
        )
        self.reload()
        return supplement

    def archive_report(
        self,
        problem_title: str,
        markdown_content: str,
        date_str: str | None = None,
    ) -> Path:
        """在用户确认后，将新排查报告归档到历史问题目录，绝不覆盖已有文件。"""
        self.root_dir.mkdir(parents=True, exist_ok=True)
        safe_title = _sanitize_filename(problem_title)
        date_tag = date_str or datetime.now().strftime("%Y%m%d")

        folder = self.root_dir / safe_title
        folder.mkdir(parents=True, exist_ok=True)

        base_name = f"{safe_title}_排查报告_{date_tag}.md"
        target = folder / base_name
        counter = 1
        while target.exists():
            target = folder / f"{safe_title}_排查报告_{date_tag}_{counter}.md"
            counter += 1

        target.write_text(markdown_content, encoding="utf-8")
        # 刷新内存索引，使新文档立即可被后续排查检索
        self.reload()
        return target

    @staticmethod
    def _build_excerpt(content: str, query_tokens: Iterable[str], max_chars: int = 400) -> str:
        lines = [line.strip() for line in content.splitlines() if line.strip()]
        tokens = list(query_tokens)
        matched_lines: list[str] = []
        for line in lines:
            lower = line.lower()
            if any(t in lower for t in tokens):
                matched_lines.append(line)
                if sum(len(x) for x in matched_lines) >= max_chars:
                    break
        if not matched_lines:
            matched_lines = lines[:6]
        text = "\n".join(matched_lines)
        return text[:max_chars] + ("..." if len(text) > max_chars else "")
