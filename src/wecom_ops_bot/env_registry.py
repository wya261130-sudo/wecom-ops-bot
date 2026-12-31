"""真实环境与机器身份标记台账（自动过滤跳板机/端口映射入口如 10.0.0.10:xxx）。

每次排查完成后，根据登录目标机后实查到的真实主机名（hostname）、真实内网 IP、
所属项目/站点名称、涉及模块与问题摘要，自动记录到 `logs/env_registry.json`，
并在报告与企微回复中附带清晰的真实环境标记，同时支持 `/env` 随时检索历史台账。
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

DEFAULT_JUMP_HOST_IPS = ("10.0.0.10",)
_IGNORED_INTERNAL_IPS = {"127.0.0.1", "0.0.0.0", "172.17.0.1", "172.18.0.1", "255.255.255.255"}
_IPV4_RE = re.compile(r"\b((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))\b")


def get_jump_host_ips() -> set[str]:
    raw = os.getenv("JUMP_HOST_IPS", "").strip()
    ips = set(DEFAULT_JUMP_HOST_IPS)
    if raw:
        for item in re.split(r"[,;\s]+", raw):
            item = item.strip()
            if item:
                ips.add(item)
    return ips


def is_jump_host_endpoint(endpoint: str, jump_ips: set[str] | None = None) -> bool:
    if not endpoint:
        return False
    host = endpoint.strip().split(":", 1)[0].strip()
    return host in (jump_ips if jump_ips is not None else get_jump_host_ips())


@dataclass
class RealMachineIdentity:
    hostname: str = ""
    real_ips: list[str] = field(default_factory=list)
    project_name: str = ""
    deploy_mode: str = "single"
    modules: list[str] = field(default_factory=list)

    @property
    def machine_key(self) -> str:
        if self.hostname and self.real_ips:
            return f"{self.hostname} ({self.real_ips[0]})"
        if self.hostname:
            return self.hostname
        if self.real_ips:
            return self.real_ips[0]
        if self.project_name:
            return f"项目:{self.project_name}"
        return "待确认真实主机"

    @property
    def has_real_machine_info(self) -> bool:
        return bool(self.hostname or self.real_ips or self.project_name)


def _extract_section_from_preflight(preflight_snapshot: str, label: str) -> str:
    if not preflight_snapshot:
        return ""
    pattern = re.compile(
        rf"###\s*\[[^\]]+\]\s*{re.escape(label)}[^\n]*\n```text\n(.*?)\n```",
        re.DOTALL,
    )
    m = pattern.search(preflight_snapshot)
    return m.group(1).strip() if m else ""


def _filter_real_ips(candidates: list[str], jump_ips: set[str]) -> list[str]:
    result: list[str] = []
    for ip in candidates:
        ip = ip.strip()
        if not ip or ip in jump_ips or ip in _IGNORED_INTERNAL_IPS:
            continue
        if ip.startswith(("127.", "169.254.", "255.", "0.")):
            continue
        if ip not in result:
            result.append(ip)
    return result


def _extract_project_name(problem: str, title: str, report_text: str) -> str:
    # 1. 优先从报告的结构化字段提取
    for pat in (
        r"(?:所属项目|项目名称|站点名称|客户名称|项目/站点)\s*[:：]\s*`?([^`\n|，,。；;]{2,36})`?",
        r"\*\*(?:所属项目|项目名称|站点|客户)\*\*\s*[:：]\s*`?([^`\n|，,。；;]{2,36})`?",
    ):
        m = re.search(pat, report_text or "")
        if m:
            val = m.group(1).strip(" *`")
            if val and not any(bad in val for bad in ("未指定", "未知", "待确认", "跳板")):
                return val

    # 2. 从问题原文或归档标题中提取常见项目/客户命名（如“上证项目”、“火山引擎长三角算力中心”、“中金所DCIM”）
    for source in (title or "", problem or ""):
        m = re.search(
            r"([\u4e00-\u9fffA-Za-z0-9_-]{2,18}(?:项目|算力中心|数据中心|机房|基地|银行|证券|交易所|DCIM|园区))",
            source,
        )
        if m:
            val = m.group(1).strip()
            if val not in {"本项目", "该项目", "新机房", "旧机房", "某机房"}:
                return val
    return ""


def extract_real_machine_identity(
    *,
    preflight_snapshot: str = "",
    report_text: str = "",
    problem: str = "",
    title: str = "",
    endpoint: str = "",
    deploy_mode: str = "single",
    modules: list[str] | None = None,
    jump_ips: set[str] | None = None,
) -> RealMachineIdentity:
    """从登录后的真实体检输出与报告正文中提取机器与项目身份，严格排除跳板机入口 IP。"""
    j_ips = jump_ips if jump_ips is not None else get_jump_host_ips()

    # 1. 真实主机名（优先 preflight 的 `hostname` 输出，其次报告正文）
    hostname = ""
    pf_host = _extract_section_from_preflight(preflight_snapshot, "真实主机名")
    if pf_host:
        first_line = pf_host.splitlines()[0].strip()
        if first_line and len(first_line) <= 80 and " " not in first_line:
            hostname = first_line
    if not hostname and report_text:
        m_h = re.search(
            r"(?:真实主机名|主机名|hostname)\s*[:：]\s*`?([A-Za-z0-9][A-Za-z0-9._-]{1,63})`?",
            report_text,
            re.IGNORECASE,
        )
        if m_h:
            hostname = m_h.group(1).strip()

    # 2. 真实内网 IP（优先 preflight 的 `hostname -I`，其次报告中的真实IP字段，严禁记录跳板机 IP）
    ip_candidates: list[str] = []
    pf_ips = _extract_section_from_preflight(preflight_snapshot, "本机真实内网IP")
    if pf_ips:
        ip_candidates.extend(_IPV4_RE.findall(pf_ips))

    if report_text:
        for pat in (
            r"(?:真实(?:内网)?IP|本机(?:内网)?IP|内网IP|宿主机IP|节点IP|真实地址)\s*[:：]\s*([^\n]{7,120})",
            r"\*\*(?:真实(?:内网)?IP|本机(?:内网)?IP|内网IP|节点IP)\*\*\s*[:：]\s*([^\n]{7,120})",
        ):
            for m in re.finditer(pat, report_text, re.IGNORECASE):
                ip_candidates.extend(_IPV4_RE.findall(m.group(1)))

    real_ips = _filter_real_ips(ip_candidates, j_ips)

    # 仅当直连入口本身不是跳板机且未采到其他内网 IP 时，才使用直连主机 IP
    if not real_ips and endpoint and not is_jump_host_endpoint(endpoint, j_ips):
        ep_host = endpoint.strip().split(":", 1)[0].strip()
        if _IPV4_RE.fullmatch(ep_host):
            real_ips = _filter_real_ips([ep_host], j_ips)

    project_name = _extract_project_name(problem, title, report_text)

    return RealMachineIdentity(
        hostname=hostname,
        real_ips=real_ips[:4],
        project_name=project_name,
        deploy_mode=deploy_mode,
        modules=list(modules or []),
    )


def format_env_tag_block(identity: RealMachineIdentity, title: str = "") -> str:
    """生成追加在排查摘要/详情中的真实环境标记（绝不含跳板机 10.0.0.10:xxx）。"""
    parts: list[str] = []
    if identity.project_name:
        parts.append(f"**项目**：`{identity.project_name}`")
    if identity.hostname:
        parts.append(f"**主机名**：`{identity.hostname}`")
    if identity.real_ips:
        parts.append(f"**真实IP**：`{', '.join(identity.real_ips)}`")
    if identity.modules:
        parts.append(f"**模块**：`{', '.join(identity.modules[:4])}`")
    if title:
        parts.append(f"**问题标记**：{title}")
    if not parts:
        return ""
    return "🏷️ **真实环境标记**（已自动过滤跳板机）：" + " ｜ ".join(parts)


class EnvRegistry:
    """本地真实机器-项目-历史问题台账（持久化至 logs/env_registry.json）。"""

    def __init__(self, registry_path: Path) -> None:
        self.path = Path(registry_path)
        self._records: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            self._records = {}
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._records = raw
        except Exception:
            self._records = {}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self._records, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass

    def record_issue(
        self,
        identity: RealMachineIdentity,
        *,
        title: str,
        problem: str,
        modules: list[str] | None = None,
        report_path: str = "",
        trace_id: str = "",
    ) -> dict:
        """按真实机器标识归档本次问题（不记录跳板机地址）。"""
        key = identity.machine_key
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = self._records.get(key) or {
            "machine_key": key,
            "hostname": identity.hostname,
            "real_ips": list(identity.real_ips),
            "project_name": identity.project_name,
            "deploy_mode": identity.deploy_mode,
            "modules": [],
            "first_seen": now_str,
            "last_seen": now_str,
            "issues": [],
        }

        if identity.hostname:
            entry["hostname"] = identity.hostname
        for ip in identity.real_ips:
            if ip not in entry["real_ips"]:
                entry["real_ips"].append(ip)
        if identity.project_name:
            entry["project_name"] = identity.project_name
        if identity.deploy_mode:
            entry["deploy_mode"] = identity.deploy_mode
        for m in list(modules or identity.modules or []):
            if m and m not in entry["modules"]:
                entry["modules"].append(m)
        entry["last_seen"] = now_str

        issue_item = {
            "time": now_str,
            "title": title,
            "problem": (problem or "")[:200],
            "modules": list(modules or identity.modules or []),
            "report_path": report_path,
            "trace_id": trace_id,
        }
        entry["issues"] = ([issue_item] + list(entry.get("issues") or []))[:20]
        self._records[key] = entry
        self._save()
        return entry

    def format_registry_list(self, keyword: str = "") -> str:
        self._load()
        if not self._records:
            return "📋 当前真实环境台账为空（排查完成后会自动根据登录识别的真实主机名/内网IP/项目打标入账，已自动过滤跳板机）。"

        kw = keyword.strip().lower()
        items = sorted(self._records.values(), key=lambda x: str(x.get("last_seen", "")), reverse=True)
        if kw:
            items = [
                it
                for it in items
                if kw in json.dumps(it, ensure_ascii=False).lower()
            ]
        if not items:
            return f"📋 未在真实环境台账中匹配到关键字 `{keyword}`。"

        lines = [f"### 🏷️ 真实环境与机器问题台账（共 {len(items)} 台/项，已过滤跳板机）"]
        for idx, it in enumerate(items[:15], 1):
            proj = it.get("project_name") or "未标项目"
            host = it.get("hostname") or "-"
            ips = ", ".join(it.get("real_ips") or []) or "-"
            issues = it.get("issues") or []
            latest = issues[0].get("title", "") if issues else ""
            lines.append(
                f"{idx}. **{proj}** ｜ 主机：`{host}` ｜ 真实IP：`{ips}` ｜ 历史问题：**{len(issues)} 条**\n"
                f"   - 最近排查（{it.get('last_seen', '')}）：{latest}"
            )
        lines.append("\n> 支持发送 `/env <项目名/主机名/IP/问题词>` 按关键字检索。")
        return "\n".join(lines)
