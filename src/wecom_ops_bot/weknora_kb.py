"""WeKnora 远端知识库检索与归档适配器。

完整兼容 HistoryKBManager 接口，实现：
1. 登录态自动获取与 401 自动续期（支持 X-API-Key 或 邮箱+密码登录）
2. 分页加载知识库文档列表与元数据（支持查看已归档问题、关键词筛选）
3. 懒加载下载原文档内容（支持查看归档正文、企微离线文档下载）
4. 调用 WeKnora 原生 hybrid-search 进行语义 + 全文混合检索与模块推断
5. 确认归档 / 追加归档时自动以 Markdown 文件上传至 WeKnora 知识库并绑定标签
"""

from __future__ import annotations

import json
import logging
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from wecom_ops_bot.kb_manager import (
    HistoryKBManager,
    KnowledgeDoc,
    SearchHit,
    _read_docx,
    _read_text,
    _sanitize_filename,
    _tokenize,
    extract_modules,
)

logger = logging.getLogger(__name__)

_KB_URL_RE = re.compile(r"^(https?://[^/]+?)(?:/platform)?/knowledge-bases/([0-9a-fA-F-]+)")


def parse_weknora_kb_url(kb_url: str) -> tuple[str, str]:
    """从 WeKnora 浏览器地址解析出 (base_url, kb_id)。

    示例：
      http://10.0.0.15/platform/knowledge-bases/ee340af4-f112-4e85-8f61-6841f542195d
      -> ("http://10.0.0.15", "ee340af4-f112-4e85-8f61-6841f542195d")
    """
    raw = (kb_url or "").strip().rstrip("/")
    m = _KB_URL_RE.match(raw)
    if not m:
        raise ValueError(
            f"无法解析 WeKnora 知识库地址：{kb_url!r}，"
            "期望格式如 http://<host>/platform/knowledge-bases/<kb_id>"
        )
    return m.group(1).rstrip("/"), m.group(2)


def _parse_iso_timestamp(value: str | None) -> float:
    if not value:
        return 0.0
    text = str(value).strip()
    if not text:
        return 0.0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        # 兼容纳秒精度或非标准微秒长度
        m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?([+-]\d{2}:\d{2})?$", text)
        if m:
            norm = m.group(1) + (m.group(2) or "")
            try:
                return datetime.fromisoformat(norm).timestamp()
            except ValueError:
                pass
    return 0.0


def _build_multipart_body(
    fields: dict[str, str],
    file_field: str,
    filename: str,
    file_bytes: bytes,
    content_type: str = "text/markdown; charset=utf-8",
) -> tuple[bytes, str]:
    """纯标准库构造 multipart/form-data 请求体，避免引入额外依赖。"""
    boundary = f"----WeKnoraBoundary{uuid.uuid4().hex}"
    parts: list[bytes] = []

    for name, val in fields.items():
        if val is None or val == "":
            continue
        parts.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                f"{val}\r\n"
            ).encode("utf-8")
        )

    safe_name = filename.replace('"', "_")
    parts.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{file_field}"; filename="{safe_name}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n"
        ).encode("utf-8")
    )
    parts.append(file_bytes)
    parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class WeKnoraClient:
    """WeKnora /api/v1 HTTP 客户端（绕过系统代理、支持自动登录与 401 重试）。"""

    def __init__(
        self,
        base_url: str,
        kb_id: str,
        api_key: str = "",
        email: str = "",
        password: str = "",
        timeout: int = 20,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.kb_id = kb_id.strip()
        self.api_key = api_key.strip()
        self.email = email.strip()
        self.password = password
        self.timeout = max(5, int(timeout))
        self._token: str = ""
        self._lock = threading.Lock()
        # 内网地址直连，避免系统 HTTP 代理拦截 192.168.x.x
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @property
    def kb_web_url(self) -> str:
        return f"{self.base_url}/platform/knowledge-bases/{self.kb_id}"

    def _login_locked(self) -> str:
        if not self.email or not self.password:
            raise RuntimeError("未配置 WeKnora API Key 或登录账号密码，无法认证。")
        body = json.dumps({"email": self.email, "password": self.password}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/v1/auth/login",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"WeKnora 登录失败 (HTTP {exc.code}): {detail}") from exc
        token = str(data.get("token") or "").strip()
        if not token:
            raise RuntimeError(f"WeKnora 登录响应中未包含 token: {data}")
        self._token = token
        return token

    def _auth_headers(self, force_relogin: bool = False) -> dict[str, str]:
        if self.api_key:
            return {"X-API-Key": self.api_key}
        with self._lock:
            if force_relogin or not self._token:
                self._login_locked()
            return {"Authorization": f"Bearer {self._token}"}

    def _request_raw(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str | None = "application/json",
        timeout: int | None = None,
    ) -> bytes:
        url = f"{self.base_url}{path}"
        req_timeout = timeout or self.timeout
        for attempt in range(2):
            headers = self._auth_headers(force_relogin=(attempt > 0))
            if content_type:
                headers["Content-Type"] = content_type
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with self._opener.open(req, timeout=req_timeout) as resp:
                    return resp.read()
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and not self.api_key and attempt == 0:
                    logger.info("WeKnora Token 已失效，正在自动重新登录...")
                    continue
                detail = exc.read().decode("utf-8", errors="replace")[:400]
                raise RuntimeError(f"WeKnora 请求失败 [{method} {path}] HTTP {exc.code}: {detail}") from exc
        raise RuntimeError(f"WeKnora 请求失败 [{method} {path}]: 认证重试耗尽")

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        raw = self._request_raw(
            method,
            path,
            body=body,
            content_type="application/json" if payload is not None else None,
            timeout=timeout,
        )
        return json.loads(raw.decode("utf-8", errors="replace"))

    def list_knowledge(self, page_size: int = 100, max_pages: int = 20) -> list[dict[str, Any]]:
        """分页拉取指定知识库下的全部文档元数据。"""
        items: list[dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            qs = urllib.parse.urlencode({"page": page, "page_size": page_size})
            res = self._request_json("GET", f"/api/v1/knowledge-bases/{self.kb_id}/knowledge?{qs}")
            batch = res.get("data") or []
            if not isinstance(batch, list):
                break
            items.extend(batch)
            total = int(res.get("total") or 0)
            if not batch or (total > 0 and len(items) >= total) or len(batch) < page_size:
                break
        return items

    def list_tags(self) -> list[dict[str, Any]]:
        """获取知识库下的所有标签。"""
        res = self._request_json("GET", f"/api/v1/knowledge-bases/{self.kb_id}/tags?page=1&page_size=100")
        data = res.get("data")
        if isinstance(data, dict):
            return list(data.get("data") or [])
        if isinstance(data, list):
            return data
        return []

    def hybrid_search(self, query_text: str, match_count: int = 10) -> list[dict[str, Any]]:
        """调用 WeKnora 原生语义 + 关键词混合检索接口。"""
        res = self._request_json(
            "POST",
            f"/api/v1/knowledge-bases/{self.kb_id}/hybrid-search",
            payload={"query_text": query_text, "match_count": match_count},
            timeout=25,
        )
        data = res.get("data")
        return data if isinstance(data, list) else []

    def download_knowledge(self, doc_id: str) -> bytes:
        """下载单篇知识库文档的原始文件字节。"""
        return self._request_raw("GET", f"/api/v1/knowledge/{doc_id}/download", content_type=None, timeout=30)

    def upload_markdown(
        self,
        filename: str,
        markdown_content: str,
        tag_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """上传 Markdown 文档至 WeKnora 知识库。"""
        fields: dict[str, str] = {}
        if tag_ids:
            fields["tag_ids"] = ",".join(t for t in tag_ids if t)
        body, content_type = _build_multipart_body(
            fields=fields,
            file_field="file",
            filename=filename,
            file_bytes=markdown_content.encode("utf-8"),
            content_type="text/markdown; charset=utf-8",
        )
        raw = self._request_raw(
            "POST",
            f"/api/v1/knowledge-bases/{self.kb_id}/knowledge/file",
            body=body,
            content_type=content_type,
            timeout=60,
        )
        return json.loads(raw.decode("utf-8", errors="replace"))


class WeKnoraKBManager(HistoryKBManager):
    """基于 WeKnora 远端知识库的 HistoryKBManager 兼容实现。"""

    def __init__(
        self,
        kb_url: str,
        *,
        api_key: str = "",
        email: str = "",
        password: str = "",
        tag_name: str = "企业微信故障报告",
        cache_dir: Path | None = None,
        local_backup_dir: Path | None = None,
    ) -> None:
        base_url, kb_id = parse_weknora_kb_url(kb_url)
        self.kb_url = f"{base_url}/platform/knowledge-bases/{kb_id}"
        self.base_url = base_url
        self.kb_id = kb_id
        self.tag_name = (tag_name or "").strip()
        self.cache_dir = Path(cache_dir or "./logs/weknora_cache")
        self.local_backup_dir = Path(local_backup_dir) if local_backup_dir else None
        super().__init__(root_dir=self.cache_dir)

        self.client = WeKnoraClient(
            base_url=base_url,
            kb_id=kb_id,
            api_key=api_key,
            email=email,
            password=password,
        )
        self._doc_by_id: dict[str, KnowledgeDoc] = {}
        self._tag_id_cache: str | None = None
        self._last_archive_notice: str = ""

    @property
    def source_label(self) -> str:
        return f"WeKnora 知识库（{self.kb_url}）"

    def _resolve_tag_id(self) -> str:
        if not self.tag_name:
            return ""
        if self._tag_id_cache is not None:
            return self._tag_id_cache
        try:
            tags = self.client.list_tags()
            for t in tags:
                if str(t.get("name") or "").strip() == self.tag_name:
                    self._tag_id_cache = str(t.get("id") or "").strip()
                    return self._tag_id_cache
        except Exception as exc:
            logger.warning("查询 WeKnora 标签失败（将无标签上传）: %s", exc)
        self._tag_id_cache = ""
        return ""

    def _item_to_doc(self, item: dict[str, Any]) -> KnowledgeDoc:
        doc_id = str(item.get("id") or "").strip()
        raw_title = str(item.get("title") or item.get("file_name") or doc_id).strip()
        file_name = str(item.get("file_name") or raw_title).strip()
        file_type = str(item.get("file_type") or Path(file_name).suffix.lstrip(".")).strip().lower()

        # 去掉展示标题末尾的文件扩展名，提升阅读体验
        display_title = raw_title
        for ext in (".md", ".docx", ".doc", ".txt", ".pdf"):
            if display_title.lower().endswith(ext):
                display_title = display_title[: -len(ext)]
                break

        desc = str(item.get("description") or "").strip()
        profile = item.get("profile") if isinstance(item.get("profile"), dict) else {}
        gist = str(profile.get("gist") or "").strip()
        topics = profile.get("topics") if isinstance(profile.get("topics"), list) else []
        tag_names = [
            str(t.get("name") or "").strip()
            for t in (item.get("tags") or [])
            if isinstance(t, dict) and t.get("name")
        ]

        summary_parts = [p for p in (gist, desc) if p]
        if topics:
            summary_parts.append("主题：" + "、".join(str(x) for x in topics if x))
        if tag_names:
            summary_parts.append("标签：" + "、".join(tag_names))
        summary = "\n".join(summary_parts)

        modules = extract_modules(f"{display_title}\n{file_name}\n{summary}")
        ts = _parse_iso_timestamp(item.get("updated_at") or item.get("created_at"))
        # 虚拟路径保留文件名与扩展名，方便现有逻辑读取 .name / .suffix
        virtual_path = self.cache_dir / f"{doc_id}__{_sanitize_filename(Path(file_name).stem)}.{file_type or 'md'}"
        return KnowledgeDoc(
            path=virtual_path,
            title=display_title,
            content=summary,
            modules=modules,
            remote_id=doc_id,
            updated_at=ts,
            file_type=file_type,
        )

    def reload(self) -> int:
        """从 WeKnora 重新拉取知识库文档元数据列表。"""
        try:
            items = self.client.list_knowledge()
        except Exception as exc:
            logger.warning("刷新 WeKnora 知识库失败（保留已有缓存 %d 篇）: %s", len(self._docs), exc)
            return len(self._docs)

        docs: list[KnowledgeDoc] = []
        by_id: dict[str, KnowledgeDoc] = {}
        for item in items:
            if item.get("deleted_at"):
                continue
            doc = self._item_to_doc(item)
            docs.append(doc)
            if doc.remote_id:
                by_id[doc.remote_id] = doc

        self._docs = docs
        self._doc_by_id = by_id
        return len(docs)

    def list_docs_sorted(self, refresh: bool = True) -> list[KnowledgeDoc]:
        if refresh:
            self.reload()
        return sorted(self._docs, key=lambda d: d.updated_at, reverse=True)

    def _materialize_doc(self, doc: KnowledgeDoc) -> KnowledgeDoc:
        """懒加载下载远端原始文档，返回包含完整正文与本地缓存路径的 KnowledgeDoc。"""
        if not doc.remote_id:
            return doc
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        local_file = doc.path
        try:
            raw = self.client.download_knowledge(doc.remote_id)
            local_file.write_bytes(raw)
            suffix = local_file.suffix.lower()
            if suffix == ".docx":
                full_text = _read_docx(local_file)
            elif suffix in {".md", ".txt", ".json", ".log", ".yaml", ".yml"}:
                full_text = _read_text(local_file)
            else:
                full_text = doc.content or f"（该文档为 `{suffix or doc.file_type}` 格式，请回复 `下载归档 <编号>` 获取原文件）"
            if full_text.strip():
                merged_mods = extract_modules(f"{doc.title}\n{full_text}")
                return KnowledgeDoc(
                    path=local_file,
                    title=doc.title,
                    content=full_text,
                    modules=merged_mods or doc.modules,
                    remote_id=doc.remote_id,
                    updated_at=doc.updated_at,
                    file_type=doc.file_type,
                )
        except Exception as exc:
            logger.warning("下载 WeKnora 文档 %s 失败，回退摘要: %s", doc.remote_id, exc)
        return doc

    def get_doc_by_index(self, index: int, refresh: bool = True) -> KnowledgeDoc | None:
        ordered = self.list_docs_sorted(refresh=refresh)
        if 1 <= index <= len(ordered):
            return self._materialize_doc(ordered[index - 1])
        return None

    def format_archive_list(self, keyword: str = "") -> str:
        ordered = self.list_docs_sorted(refresh=True)
        if not ordered:
            return f"当前 WeKnora 知识库暂无已归档问题（地址：`{self.kb_url}`）。"

        kw = keyword.strip().lower()
        indexed_items: list[tuple[int, KnowledgeDoc]] = []
        for idx, doc in enumerate(ordered, 1):
            if kw:
                haystack = f"{doc.title} {' '.join(doc.modules)} {doc.content[:300]} {doc.path.name}".lower()
                if kw not in haystack:
                    continue
            indexed_items.append((idx, doc))

        if not indexed_items:
            return f"在 WeKnora 知识库中未找到包含关键词 `{keyword.strip()}` 的文档（当前共 {len(ordered)} 篇）。"

        header = (
            f"### WeKnora 知识库文档列表（筛选 `{keyword.strip()}`：命中 {len(indexed_items)}/{len(ordered)} 篇）"
            if kw
            else f"### WeKnora 知识库文档列表（共 {len(ordered)} 篇，按更新时间倒序）"
        )
        lines = [header, f"> 知识库地址：{self.kb_url}", ""]
        for idx, doc in indexed_items[:40]:
            mtime_str = (
                datetime.fromtimestamp(doc.updated_at).strftime("%Y-%m-%d")
                if doc.updated_at > 0
                else ""
            )
            mods = "、".join(doc.modules[:3]) if doc.modules else "未标注"
            suffix = doc.file_type or doc.path.suffix.lower().lstrip(".") or "doc"
            lines.append(f"{idx}. **{doc.title}**（模块：{mods} ｜ `{suffix}` ｜ {mtime_str}）")

        if len(indexed_items) > 40:
            lines.append("\n> 仅展示前 40 篇，可用 `/kb <关键词>` 按关键词筛选。")

        lines.extend(
            [
                "",
                "---",
                "> 回复 **`查看归档 <编号>`**（如 `查看归档 1`）直接阅读正文 ｜ 回复 **`下载归档 <编号>`** 获取离线文档 ｜ 回复 **`/kb <关键词>`** 筛选",
            ]
        )
        return "\n".join(lines)

    def search(self, query: str, top_k: int = 3, min_score: float = 0.005) -> list[SearchHit]:
        """优先调用 WeKnora 原生 hybrid-search 语义+全文检索（含自适应高门槛降噪、过滤培训PPT、按标题去重），异常时降级为元数据检索。"""
        if not query.strip():
            return []
        allow_training_docs = any(k in query for k in ("培训", "必知必会", "概念", "原理", "架构介绍", "PPT", "ppt"))
        try:
            chunks = self.client.hybrid_search(query_text=query.strip(), match_count=max(top_k * 4, 12))
            if chunks:
                # 自适应分数门槛：兼容 rerank 0~1 分数（最高分>=0.5 时门槛 0.55）与 RRF 原始分数（如 0.018）
                max_chunk_score = max((float(c.get("score") or 0.0) for c in chunks), default=0.0)
                eff_min_score = max(min_score, 0.55) if max_chunk_score >= 0.5 else min_score
                grouped: dict[str, dict[str, Any]] = {}
                for chunk in chunks:
                    kid = str(chunk.get("knowledge_id") or "").strip()
                    if not kid:
                        continue
                    score = float(chunk.get("score") or 0.0)
                    if score < eff_min_score:
                        continue
                    text = str(chunk.get("content") or chunk.get("matched_content") or "").strip()
                    title = str(chunk.get("knowledge_title") or chunk.get("knowledge_filename") or kid).strip()
                    fname = str(chunk.get("knowledge_filename") or f"{title}.md").strip()
                    # 过滤非故障类培训课件噪声（如 .pptx / 必知必会培训），避免挤占 top_k 名额
                    if not allow_training_docs:
                        low_fn = fname.lower()
                        if low_fn.endswith((".pptx", ".ppt")) or any(
                            noise in title for noise in ("必知必会", "基础培训", "产品介绍", "入门培训")
                        ):
                            continue
                    for ext in (".md", ".docx", ".doc", ".txt", ".pdf", ".pptx", ".ppt"):
                        if title.lower().endswith(ext):
                            title = title[: -len(ext)]
                            break
                    desc = str(chunk.get("knowledge_description") or "").strip()

                    entry = grouped.get(kid)
                    if entry is None:
                        grouped[kid] = {
                            "kid": kid,
                            "title": title,
                            "filename": fname,
                            "desc": desc,
                            "score": score,
                            "snippets": [text] if text else [],
                        }
                    else:
                        if score > entry["score"]:
                            entry["score"] = score
                        if text and len(entry["snippets"]) < 2:
                            entry["snippets"].append(text)

                hits: list[SearchHit] = []
                seen_titles: set[str] = set()
                for entry in sorted(grouped.values(), key=lambda x: x["score"], reverse=True):
                    # 按归一化标题去重，防止知识库内同名不同 ID 的重复文档占据多个席位
                    norm_t = re.sub(r"[\s_\-()（）]+", "", entry["title"]).lower()
                    if norm_t and norm_t in seen_titles:
                        continue
                    if norm_t:
                        seen_titles.add(norm_t)
                    kid = entry["kid"]
                    excerpt = "\n...\n".join(entry["snippets"])[:420]
                    cached_doc = self._doc_by_id.get(kid)
                    if cached_doc is not None:
                        doc = KnowledgeDoc(
                            path=cached_doc.path,
                            title=cached_doc.title,
                            content=excerpt or cached_doc.content,
                            modules=cached_doc.modules or extract_modules(f"{cached_doc.title}\n{excerpt}"),
                            remote_id=kid,
                            updated_at=cached_doc.updated_at,
                            file_type=cached_doc.file_type,
                        )
                    else:
                        mods = extract_modules(f"{entry['title']}\n{entry['desc']}\n{excerpt}")
                        doc = KnowledgeDoc(
                            path=self.cache_dir / entry["filename"],
                            title=entry["title"],
                            content=excerpt or entry["desc"],
                            modules=mods,
                            remote_id=kid,
                        )
                    hits.append(SearchHit(doc=doc, score=entry["score"], excerpt=excerpt or entry["desc"][:360]))
                    if len(hits) >= top_k:
                        break
                if hits:
                    return hits
                # hybrid-search 正常返回但全部低于高相关阈值 -> 宁缺毋滥，不硬塞弱相关旧文
                return []
        except Exception as exc:
            logger.warning("WeKnora hybrid-search 调用失败，降级为本地元数据匹配: %s", exc)

        # 降级：对已加载的远端文档标题/摘要做本地关键词检索
        return super().search(query, top_k=top_k, min_score=4.0)

    def find_similar_doc(
        self,
        title: str,
        content: str,
        modules: list[str] | None = None,
        threshold: float = 0.35,
    ) -> tuple[KnowledgeDoc, float] | None:
        """在 WeKnora 知识库中查重，避免同类问题重复上传。"""
        if not self._docs:
            self.reload()
        return super().find_similar_doc(title=title, content=content, modules=modules, threshold=threshold)

    def _save_local_backup(self, filename: str, markdown_content: str) -> Path | None:
        if self.local_backup_dir is None:
            return None
        try:
            self.local_backup_dir.mkdir(parents=True, exist_ok=True)
            backup_path = self.local_backup_dir / filename
            counter = 1
            while backup_path.exists():
                backup_path = self.local_backup_dir / f"{Path(filename).stem}_{counter}.md"
                counter += 1
            backup_path.write_text(markdown_content, encoding="utf-8")
            return backup_path
        except Exception as exc:
            logger.warning("写入本地备份失败（不影响 WeKnora 归档）: %s", exc)
            return None

    def archive_report(
        self,
        problem_title: str,
        markdown_content: str,
        date_str: str | None = None,
    ) -> Path:
        """将排查报告以 Markdown 文件上传归档到 WeKnora 知识库。"""
        safe_title = _sanitize_filename(problem_title)
        date_tag = date_str or datetime.now().strftime("%Y%m%d")
        filename = f"{safe_title}_排查报告_{date_tag}.md"

        tag_id = self._resolve_tag_id()
        res = self.client.upload_markdown(
            filename=filename,
            markdown_content=markdown_content,
            tag_ids=[tag_id] if tag_id else None,
        )
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        remote_id = str(data.get("id") or "").strip()
        logger.info("已上传归档文档至 WeKnora: %s (id=%s)", filename, remote_id)

        self._save_local_backup(filename, markdown_content)
        self.reload()
        return Path(f"WeKnora/{filename}" + (f" (ID: {remote_id})" if remote_id else ""))

    def append_to_doc(
        self,
        target_path: Path,
        markdown_content: str,
        date_str: str | None = None,
    ) -> Path:
        """追加归档到 WeKnora：若原文档为 .md/.txt 则合并后上传补充版本，否则上传独立补充案例。"""
        now_label = datetime.now().strftime("%Y-%m-%d %H:%M")
        date_tag = date_str or datetime.now().strftime("%Y%m%d")

        # 从虚拟路径中提取 remote_id（格式：<uuid>__<stem>.<ext>）
        target_doc: KnowledgeDoc | None = None
        name = Path(target_path).name
        if "__" in name:
            rid = name.split("__", 1)[0]
            target_doc = self._doc_by_id.get(rid)
        if target_doc is None:
            for d in self._docs:
                if str(d.path) == str(target_path) or d.path.name == name:
                    target_doc = d
                    break

        base_title = _sanitize_filename(target_doc.title if target_doc else Path(target_path).stem)
        if target_doc is not None and (target_doc.file_type in {"md", "txt"} or target_doc.path.suffix.lower() in {".md", ".txt"}):
            materialized = self._materialize_doc(target_doc)
            merged = (
                f"{materialized.content.rstrip()}\n\n"
                f"---\n\n"
                f"## 补充案例记录（{now_label}）\n\n"
                f"{markdown_content.strip()}\n"
            )
            filename = f"{base_title}_补充归档_{date_tag}.md"
        else:
            merged = f"# {base_title} — 补充案例记录（{now_label}）\n\n{markdown_content.strip()}\n"
            filename = f"{base_title}_补充案例_{date_tag}.md"

        tag_id = self._resolve_tag_id()
        res = self.client.upload_markdown(
            filename=filename,
            markdown_content=merged,
            tag_ids=[tag_id] if tag_id else None,
        )
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        remote_id = str(data.get("id") or "").strip()
        logger.info("已上传追加归档文档至 WeKnora: %s (id=%s)", filename, remote_id)

        self._save_local_backup(filename, merged)
        self.reload()
        return Path(f"WeKnora/{filename}" + (f" (ID: {remote_id})" if remote_id else ""))


class CompositeKBManager(HistoryKBManager):
    """双库模式：联合检索 WeKnora 在线知识库与本地自定义目录，归档时同步双写。"""

    def __init__(self, remote: WeKnoraKBManager, local: HistoryKBManager) -> None:
        super().__init__(root_dir=local.root_dir)
        self.remote = remote
        self.local = local

    @property
    def kb_url(self) -> str:
        return self.remote.kb_url

    @property
    def source_label(self) -> str:
        return f"双库模式（在线：{self.remote.kb_url} + 本地：{self.local.root_dir}）"

    def reload(self) -> int:
        r_cnt = self.remote.reload()
        l_cnt = self.local.reload()
        self._docs = list(self.remote.docs) + list(self.local.docs)
        return r_cnt + l_cnt

    def list_docs_sorted(self, refresh: bool = True) -> list[KnowledgeDoc]:
        if refresh:
            self.reload()
        r_docs = self.remote.list_docs_sorted(refresh=False)
        l_docs = self.local.list_docs_sorted(refresh=False)
        combined: list[tuple[float, KnowledgeDoc]] = []
        for d in r_docs:
            combined.append((d.updated_at, d))
        for d in l_docs:
            ts = d.path.stat().st_mtime if d.path.exists() else 0.0
            combined.append((ts, d))
        combined.sort(key=lambda item: item[0], reverse=True)
        return [d for _, d in combined]

    def get_doc_by_index(self, index: int, refresh: bool = True) -> KnowledgeDoc | None:
        ordered = self.list_docs_sorted(refresh=refresh)
        if 1 <= index <= len(ordered):
            doc = ordered[index - 1]
            if doc.remote_id:
                return self.remote._materialize_doc(doc)
            return doc
        return None

    def format_archive_list(self, keyword: str = "") -> str:
        ordered = self.list_docs_sorted(refresh=True)
        if not ordered:
            return f"当前在线与本地知识库均暂无已归档问题（在线：`{self.remote.kb_url}`，本地：`{self.local.root_dir}`）。"

        kw = keyword.strip().lower()
        indexed_items: list[tuple[int, KnowledgeDoc]] = []
        for idx, doc in enumerate(ordered, 1):
            if kw:
                haystack = f"{doc.title} {' '.join(doc.modules)} {doc.content[:300]} {doc.path.name}".lower()
                if kw not in haystack:
                    continue
            indexed_items.append((idx, doc))

        if not indexed_items:
            return f"在在线与本地知识库中未找到包含关键词 `{keyword.strip()}` 的文档（当前共 {len(ordered)} 篇）。"

        header = (
            f"### 双库已归档问题列表（筛选 `{keyword.strip()}`：命中 {len(indexed_items)}/{len(ordered)} 篇）"
            if kw
            else f"### 双库已归档问题列表（共 {len(ordered)} 篇：在线 {len(self.remote.docs)} + 本地 {len(self.local.docs)}）"
        )
        lines = [header, f"> 在线：{self.remote.kb_url} ｜ 本地：`{self.local.root_dir}`", ""]
        for idx, doc in indexed_items[:40]:
            is_remote = bool(doc.remote_id)
            tag = "在线" if is_remote else "本地"
            ts = doc.updated_at if is_remote else (doc.path.stat().st_mtime if doc.path.exists() else 0.0)
            mtime_str = datetime.fromtimestamp(ts).strftime("%Y-%m-%d") if ts > 0 else ""
            mods = "、".join(doc.modules[:3]) if doc.modules else "未标注"
            suffix = doc.file_type or doc.path.suffix.lower().lstrip(".") or "doc"
            lines.append(f"{idx}. [{tag}] **{doc.title}**（模块：{mods} ｜ `{suffix}` ｜ {mtime_str}）")

        if len(indexed_items) > 40:
            lines.append("\n> 仅展示前 40 篇，可用 `/kb <关键词>` 按关键词筛选。")

        lines.extend(
            [
                "",
                "---",
                "> 回复 **`查看归档 <编号>`** 直接阅读正文 ｜ 回复 **`下载归档 <编号>`** 获取离线文档 ｜ 回复 **`/kb <关键词>`** 筛选",
            ]
        )
        return "\n".join(lines)

    def search(self, query: str, top_k: int = 3, min_score: float = 0.005) -> list[SearchHit]:
        remote_hits = self.remote.search(query, top_k=top_k, min_score=min_score)
        local_hits = self.local.search(query, top_k=top_k)
        seen_titles: set[str] = set()
        merged: list[SearchHit] = []
        # 优先纳入在线语义检索命中，再补充本地自定义目录命中
        for h in remote_hits + local_hits:
            key = h.doc.title.strip().lower()
            if key in seen_titles:
                continue
            seen_titles.add(key)
            merged.append(h)
            if len(merged) >= top_k:
                break
        return merged

    def infer_modules(self, problem_description: str, max_modules: int = 3) -> tuple[list[str], list[SearchHit]]:
        direct_modules = extract_modules(problem_description)
        hits = self.search(problem_description, top_k=4)
        module_scores: dict[str, float] = {}
        for mod in direct_modules:
            module_scores[mod] = module_scores.get(mod, 0.0) + 100.0
        for idx, hit in enumerate(hits):
            weight = max(1.0, 10.0 - idx * 2.0)
            for mod in hit.doc.modules:
                module_scores[mod] = module_scores.get(mod, 0.0) + weight
        ranked = sorted(module_scores.items(), key=lambda kv: kv[1], reverse=True)
        return [mod for mod, _ in ranked[:max_modules]], hits

    def find_similar_doc(
        self,
        title: str,
        content: str,
        modules: list[str] | None = None,
        threshold: float = 0.35,
    ) -> tuple[KnowledgeDoc, float] | None:
        r_sim = self.remote.find_similar_doc(title, content, modules=modules, threshold=threshold)
        l_sim = self.local.find_similar_doc(title, content, modules=modules, threshold=threshold)
        if r_sim and l_sim:
            return r_sim if r_sim[1] >= l_sim[1] else l_sim
        return r_sim or l_sim

    def archive_report(
        self,
        problem_title: str,
        markdown_content: str,
        date_str: str | None = None,
    ) -> Path:
        remote_saved = self.remote.archive_report(problem_title, markdown_content, date_str=date_str)
        local_saved = self.local.archive_report(problem_title, markdown_content, date_str=date_str)
        self._docs = list(self.remote.docs) + list(self.local.docs)
        return Path(f"{remote_saved} ｜ 本地：{local_saved}")

    def append_to_doc(
        self,
        target_path: Path,
        markdown_content: str,
        date_str: str | None = None,
    ) -> Path:
        name = Path(target_path).name
        is_remote = "__" in name and name.split("__", 1)[0] in self.remote._doc_by_id
        if is_remote:
            remote_saved = self.remote.append_to_doc(target_path, markdown_content, date_str=date_str)
            local_saved = self.local.archive_report(Path(target_path).stem, markdown_content, date_str=date_str)
            self._docs = list(self.remote.docs) + list(self.local.docs)
            return Path(f"{remote_saved} ｜ 本地：{local_saved}")
        local_saved = self.local.append_to_doc(target_path, markdown_content, date_str=date_str)
        remote_saved = self.remote.archive_report(Path(target_path).stem, markdown_content, date_str=date_str)
        self._docs = list(self.remote.docs) + list(self.local.docs)
        return Path(f"{remote_saved} ｜ 本地：{local_saved}")


def create_kb_manager(config: Any, project_root: Path | None = None) -> HistoryKBManager:
    """根据 KB_MODE 配置创建在线 WeKnora、本地自定义目录或双库知识库管理器。

    支持模式：
    - weknora（默认）：使用在线 WeKnora 知识库（若未填写 WEKNORA_KB_URL 自动回退本地目录）
    - local：仅使用本地自定义知识库目录（HISTORY_KB_DIR）
    - hybrid：在线 WeKnora + 本地自定义目录双库联合检索与双写归档
    """
    mode = str(getattr(config, "kb_mode", "weknora") or "weknora").strip().lower()
    weknora_url = str(getattr(config, "weknora_kb_url", "") or "").strip()
    cache_dir = (project_root / "logs" / "weknora_cache") if project_root else Path("./logs/weknora_cache")

    if mode == "local":
        return HistoryKBManager(config.history_kb_dir)

    if not weknora_url:
        logger.info("KB_MODE=%s 但未配置 WEKNORA_KB_URL，自动回退到本地自定义知识库目录：%s", mode, config.history_kb_dir)
        return HistoryKBManager(config.history_kb_dir)

    remote_mgr = WeKnoraKBManager(
        kb_url=weknora_url,
        api_key=str(getattr(config, "weknora_api_key", "") or "").strip(),
        email=str(getattr(config, "weknora_email", "") or "").strip(),
        password=str(getattr(config, "weknora_password", "") or ""),
        tag_name=str(getattr(config, "weknora_tag_name", "企业微信故障报告") or "").strip(),
        cache_dir=cache_dir,
        local_backup_dir=None,
    )
    if mode == "hybrid":
        local_mgr = HistoryKBManager(config.history_kb_dir)
        return CompositeKBManager(remote=remote_mgr, local=local_mgr)
    return remote_mgr
