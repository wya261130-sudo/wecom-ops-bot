"""系统有向数据链路按需注入器（基于本地 data_flows.json）。

在问题排查前，根据本次涉及的模块、问题描述与部署形态，纯代码毫秒级裁剪出：
1. 最相关的 1~2 条端到端业务主线（紧凑有向链路 + 线上只读二分排查点）；
2. 命中模块的 Debug 只读接口、关键日志关键字、主备/缓存同步要点；
3. 命中模块直接相连的高价值跨仓有向边（含源码锚点）。

注意：data_flows.json 仅存放本地，不上传公开仓库；若文件不存在则静默跳过。
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_.-]{2,}|[\u4e00-\u9fff]{2,}")


def _norm_mod(name: str) -> str:
    return re.sub(r"[\s_-]+", "", (name or "").strip().lower())


def _tokenize_simple(text: str) -> set[str]:
    tokens: set[str] = set()
    for t in _TOKEN_RE.findall((text or "").lower()):
        tokens.add(t)
        if re.fullmatch(r"[\u4e00-\u9fff]{3,}", t):
            for i in range(len(t) - 1):
                tokens.add(t[i : i + 2])
    return tokens


class DataFlowGraph:
    """加载并按需裁剪本地 data_flows.json 的有向数据链路图。"""

    def __init__(self, json_path: Path) -> None:
        self.json_path = Path(json_path)
        self._modules: dict[str, dict[str, Any]] = {}
        self._norm_to_name: dict[str, str] = {}
        self._flows: list[dict[str, Any]] = []
        self._edges: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> int:
        if not self.json_path.is_file():
            self._modules = {}
            self._norm_to_name = {}
            self._flows = []
            self._edges = []
            return 0
        try:
            raw = json.loads(self.json_path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("加载 data_flows.json 失败（%s）: %s", self.json_path, exc)
            return 0

        mods: dict[str, dict[str, Any]] = {}
        norm_map: dict[str, str] = {}
        for m in raw.get("modules", []) or []:
            if not isinstance(m, dict) or not m.get("name"):
                continue
            name = str(m["name"]).strip()
            mods[name] = m
            norm_map[_norm_mod(name)] = name

        self._modules = mods
        self._norm_to_name = norm_map
        self._flows = [f for f in (raw.get("flows", []) or []) if isinstance(f, dict)]
        self._edges = [e for e in (raw.get("edges", []) or []) if isinstance(e, dict)]
        return len(self._flows)

    @property
    def is_loaded(self) -> bool:
        return bool(self._modules or self._flows)

    def resolve_module_name(self, name: str) -> str | None:
        return self._norm_to_name.get(_norm_mod(name))

    def _select_flows(
        self,
        matched_modules: list[str],
        problem: str,
        deploy_mode: str,
        top_k: int = 2,
    ) -> list[dict[str, Any]]:
        if not self._flows:
            return []
        mod_set = {_norm_mod(m) for m in matched_modules}
        q_tokens = _tokenize_simple(problem)
        want_ha = (deploy_mode == "dual") or any(k in (problem or "") for k in ("双机", "主备", "切换", "容灾", "HA", "备机"))

        scored: list[tuple[float, dict[str, Any]]] = []
        for flow in self._flows:
            score = 0.0
            fname = str(flow.get("name") or "")
            fid = str(flow.get("id") or "")
            chains_text = " ".join(str(c) for c in (flow.get("compact_chains") or []))
            hops_mods: set[str] = set()
            for hop in flow.get("hops") or []:
                if isinstance(hop, dict):
                    for field in ("from", "to"):
                        for part in re.split(r"[/,、\s]+", str(hop.get(field) or "")):
                            if part:
                                hops_mods.add(_norm_mod(part))

            # 1. 模块命中加权
            for nm in mod_set:
                if nm in hops_mods:
                    score += 12.0
                elif nm and nm in _norm_mod(chains_text):
                    score += 8.0

            # 2. 问题描述关键词命中主线标题与链路描述
            flow_tokens = _tokenize_simple(f"{fname} {chains_text}")
            overlap = len(q_tokens & flow_tokens)
            score += overlap * 2.5

            # 3. 双机/主备场景优先召回 HA 控制面主线
            if want_ha and ("ha" in fid.lower() or "双机" in fname or "主备" in fname):
                score += 15.0

            if score >= 8.0:
                scored.append((score, flow))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [f for _, f in scored[:top_k]]

    def _select_module_edges(self, mod_name: str, limit: int = 4) -> list[dict[str, Any]]:
        nm = _norm_mod(mod_name)
        matched: list[tuple[int, dict[str, Any]]] = []
        for e in self._edges:
            fn = _norm_mod(str(e.get("from") or ""))
            tn = _norm_mod(str(e.get("to") or ""))
            if fn != nm and tn != nm:
                continue
            # 优先展示跨仓已闭环的高价值边
            prio = 2 if e.get("resolution") == "cross_repo_resolved" else 1
            matched.append((prio, e))
        matched.sort(key=lambda x: x[0], reverse=True)
        seen: set[tuple[str, str, str]] = set()
        out: list[dict[str, Any]] = []
        for _, e in matched:
            key = (str(e.get("from")), str(e.get("to")), str(e.get("carrier")))
            if key in seen:
                continue
            seen.add(key)
            out.append(e)
            if len(out) >= limit:
                break
        return out

    @staticmethod
    def needs_upstream_bisection(
        problem: str,
        modules: list[str],
        deploy_mode: str = "single",
        preflight_snapshot: str = "",
    ) -> bool:
        """自动判断当前问题是否需要沿上下游有向链路做二分定位。

        触发条件（满足任一即自动注入精简二分图）：
        1. 现象属于典型跨模块/链路症状（数据不更新、告警不同步/未恢复、位置错位、视图空白、主备切换、掉电恢复等）；
        2. 涉及 2 个及以上模块，或为双机/多机/容器集群环境；
        3. 首轮预检已执行但当前模块未出现直接 FATAL/panic 崩溃（提示问题可能在上游/依赖层）。
        """
        cross_module_re = re.compile(
            r"(不更新|没更新|未更新|卡住|延迟|滞后|同步|不一致|错位|旧位置|未恢复|没恢复|不恢复|"
            r"不推送|未推送|没东西|没有东西|空白|缺失|断流|中断|双机|主备|切换|掉电|级联|上游|下游|链路)"
        )
        if cross_module_re.search(problem or ""):
            return True
        if len(modules or []) >= 2 or deploy_mode in {"dual", "multi", "cluster"}:
            return True
        if preflight_snapshot:
            # 预检中若直接出现了 FATAL / panic 堆栈，优先盯死当前模块本身，不必首轮塞上下游图
            has_direct_crash = bool(re.search(r"\b(FATAL|panic:)\b", preflight_snapshot))
            if not has_direct_crash:
                return True
        return False

    def format_prompt_hint(
        self,
        modules: list[str],
        problem: str = "",
        deploy_mode: str = "single",
        max_chars: int = 950,
        preflight_snapshot: str = "",
    ) -> str:
        """自动判别并生成高密度、防发散的局部有向链路与二分排查提示。"""
        if not self.is_loaded:
            return ""

        resolved_mods: list[str] = []
        for m in modules or []:
            rm = self.resolve_module_name(m)
            if rm and rm not in resolved_mods:
                resolved_mods.append(rm)
        if not resolved_mods and problem:
            low_p = problem.lower()
            for name in self._modules:
                if name.lower() in low_p or name.lower().replace("-", "_") in low_p:
                    resolved_mods.append(name)

        # 自动门控：明确为单模块直接崩溃/简单查询时，不硬塞上下游图，仅留按需查阅入口
        if not self.needs_upstream_bisection(problem, resolved_mods, deploy_mode, preflight_snapshot):
            return (
                "## 上下游数据链路（按需查阅）\n"
                "当前倾向单模块直接定位；若排查中发现当前模块无直接报错或属于下游被动症状，可随时 `read_file` 项目根目录 `data_flows.json` 沿上下游追查第一故障源。"
            )

        selected_flows = self._select_flows(resolved_mods, problem, deploy_mode, top_k=1)
        if not resolved_mods and not selected_flows:
            return ""

        parts: list[str] = [
            "## 跨模块根因二分定位图（按需自动激活，严禁顺带扫描无异常旁支）",
            "仅当当前模块无直接报错或日志指向依赖层时，按以下主线二分检查点向上游追查**第一故障源**；拿到根因铁证立即收敛：",
        ]

        if selected_flows:
            flow = selected_flows[0]
            parts.append(f"- **主线**：{flow.get('name')}")
            for chain in (flow.get("compact_chains") or [])[:2]:
                parts.append(f"  - 链路：`{chain}`")
            for cp in (flow.get("bisection_checkpoints") or [])[:3]:
                parts.append(f"  - 二分检查点：{cp}")

        if resolved_mods:
            for mname in resolved_mods[:2]:
                m = self._modules[mname]
                eps = m.get("debug_endpoints")
                ep_str = "；".join(str(x) for x in eps[:2]) if isinstance(eps, list) else str(eps or "")
                port_ep = f"{m.get('debug_ports', '')} {ep_str}".strip()
                if port_ep:
                    parts.append(f"- **`{mname}` 只读 Debug**：{port_ep[:160]}")
                edges = self._select_module_edges(mname, limit=2)
                for e in edges:
                    parts.append(f"  - 依赖边：`{e.get('from')}` --[{e.get('protocol')}: `{e.get('carrier')}`]--> `{e.get('to')}`")

        text = "\n".join(parts).strip()
        if len(text) > max_chars:
            text = text[:max_chars].rstrip() + "\n...（如需完整链路请 read_file data_flows.json）"
        return text
