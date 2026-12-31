"""模块资产与业务标签目录管理（支持企微 `/mod` 指令可视化增删改查）。

每个模块维护：
- tags：业务能力标签（如 实时告警、实时值、历史值、历史告警）
- logs：核心日志路径
- version_file：版本文件路径（可选）
- debug_apis：Debug 只读接口
- biz_apis：业务只读查询接口 / 关键只读表说明
- upstream / downstream：上下游模块链路
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class ModuleProfile:
    name: str
    tags: list[str] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    version_file: str = ""
    debug_apis: list[str] = field(default_factory=list)
    biz_apis: list[str] = field(default_factory=list)
    upstream: list[str] = field(default_factory=list)
    downstream: list[str] = field(default_factory=list)
    notes: str = ""


DEFAULT_MODULES: list[ModuleProfile] = [
    ModuleProfile(
        name="xanole",
        tags=["实时告警", "告警规则", "告警延迟", "生效时间", "双机切换", "电量仪"],
        logs=["/opt/log/xanole.log", "/opt/log/xanole-*.log.gz"],
        version_file="/opt/xbrother/xanole/VERSION",
        debug_apis=[
            "GET http://127.0.0.1:16880/debug/event_rules?name=<测点ID>",
            "GET http://127.0.0.1:16880/debug/pprof/heap",
        ],
        biz_apis=[
            "GET http://127.0.0.1:16880/xanole/v1/rules/v1/controllers/0/configs",
        ],
        upstream=["xbroker.v2"],
        downstream=["xalarmgo"],
        notes="双机环境优先用 grep -a 'HA current status' /opt/log/xanole.log 确认 active 节点",
    ),
    ModuleProfile(
        name="xalarmgo",
        tags=["实时告警", "历史告警", "告警入库", "告警推送"],
        logs=["/opt/log/xalarmgo.log", "/opt/log/xalarmgo-*.log.gz"],
        upstream=["xanole"],
    ),
    ModuleProfile(
        name="xbroker.v2",
        tags=["实时值", "采集链路", "数据转发", "子系统中断"],
        logs=["/opt/log/xbroker.v2.log"],
        upstream=["xsouth_xbt_mqtt", "xsouth_ds"],
        downstream=["xanole"],
    ),
    ModuleProfile(
        name="xsouth_xbt_mqtt",
        tags=["实时值", "采集插件", "子系统中断", "mqtt"],
        logs=["/opt/log/xpm2/xsouth_xbt_mqtt.xmg.d.0.stderr"],
        downstream=["xbroker.v2"],
    ),
    ModuleProfile(
        name="xenvoyproxy",
        tags=["502", "BadGateway", "页面报错", "网关转发", "蓄电池监控"],
        logs=["/opt/log/xenvoyproxy.log", "/opt/log/grpc-json-transcoder.log"],
    ),
    ModuleProfile(
        name="xsisyphus",
        tags=["实时告警栏", "小铃铛", "告警位置", "实时告警", "活动告警", "告警展示"],
        logs=["/opt/log/xsisyphus.log", "/opt/log/xsisyphus-*.log.gz"],
        version_file="/opt/xbrother/xsisyphus/VERSION",
        upstream=["xanole", "xe_store", "xtwin-builder"],
        notes="实时告警栏与小铃铛展示服务，周期与 xe_store 对账，告警位置依赖 xtwin-builder / xtwin_mmkv",
    ),
    ModuleProfile(
        name="xtwin",
        tags=["物模型", "实例", "数字孪生", "空间关系"],
        logs=["/opt/log/xtwin.log", "/opt/log/xtwin-*.log.gz"],
        downstream=["xtwin-builder"],
    ),
    ModuleProfile(
        name="xtwin-builder",
        tags=["逻辑设备", "空间视图", "绑定关系", "设备导入", "CMDB", "位置查询"],
        logs=["/opt/log/xtwin-builder.log", "/opt/log/xtwin-builder-*.log.gz"],
        upstream=["xtwin"],
        downstream=["xsisyphus", "xanole"],
        notes="替代旧版 CMDB 服务，承接 6500/6502 设备与空间视图查询请求",
    ),
    ModuleProfile(
        name="xe_store",
        tags=["历史告警", "告警查询", "活动告警", "热告警", "告警受理"],
        logs=["/opt/log/xe_store.log", "/opt/log/xe_store.stderr.log"],
        upstream=["xanole"],
        downstream=["xsisyphus"],
    ),
]

# 纯代码运维同义词扩展表（零 AI 调用，提升口语化描述的标签召回率）
TAG_SYNONYMS: dict[str, tuple[str, ...]] = {
    "告警延迟": ("延迟告警", "晚报", "滞后", "延迟不生效"),
    "告警位置": ("位置查询", "位置不对", "位置不一致", "空间位置"),
    "小铃铛": ("铃铛", "右上角告警", "告警弹窗"),
    "实时告警栏": ("告警栏", "实时告警列表", "活动告警列表"),
    "双机切换": ("主备切换", "主备不一致", "主备机", "双机"),
    "实时值": ("测点值", "数据不刷新", "数值不更新"),
    "设备导入": ("导入设备", "批量导入"),
    "绑定关系": ("测点绑定", "设备绑定", "关联关系"),
    "历史告警": ("历史记录", "告警历史", "已恢复告警"),
    "告警查询": ("查不到告警", "告警查不到", "查询告警"),
}


def _split_list(val: str) -> list[str]:
    return [x.strip() for x in re.split(r"[,，、;；]+", val) if x.strip()]


def _merge_unique(existing: list[str], additions: list[str]) -> list[str]:
    result = list(existing)
    for item in additions:
        if item and item not in result:
            result.append(item)
    return result


class ModuleCatalog:
    """持久化管理 module_catalog.json，提供标签路由、Prompt 注入与企微 `/mod` 可视化管理。"""

    def __init__(self, catalog_path: Path) -> None:
        self.catalog_path = Path(catalog_path)
        self._modules: dict[str, ModuleProfile] = {}
        self.reload()

    def reload(self) -> int:
        from wecom_ops_bot.config import load_preset_defaults

        preset = load_preset_defaults(self.catalog_path.parent)
        preset_modules_raw = preset.get("modules") if isinstance(preset.get("modules"), list) else []

        if not self.catalog_path.exists():
            if preset_modules_raw:
                loaded_preset: dict[str, ModuleProfile] = {}
                for item in preset_modules_raw:
                    try:
                        prof = ModuleProfile(**item)
                        loaded_preset[prof.name.lower()] = prof
                    except TypeError:
                        continue
                self._modules = loaded_preset
            else:
                self._modules = {m.name.lower(): m for m in DEFAULT_MODULES}
            self._save()
            return len(self._modules)
        try:
            raw = json.loads(self.catalog_path.read_text(encoding="utf-8"))
        except Exception:
            self._modules = {}
            return 0
        loaded: dict[str, ModuleProfile] = {}
        # 先加载 company_preset.json 中的公司内部模块预设，再由本地 module_catalog.json 覆盖/补充
        for item in preset_modules_raw:
            try:
                prof = ModuleProfile(**item)
                loaded[prof.name.lower()] = prof
            except TypeError:
                continue
        for item in raw.get("modules", []):
            try:
                prof = ModuleProfile(**item)
                loaded[prof.name.lower()] = prof
            except TypeError:
                continue
        self._modules = loaded
        return len(self._modules)

    def _save(self) -> None:
        self.catalog_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"modules": [asdict(m) for m in self._modules.values()]}
        self.catalog_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def list_all(self) -> list[ModuleProfile]:
        return list(self._modules.values())

    def get(self, name: str) -> ModuleProfile | None:
        return self._modules.get(name.strip().lower())

    def upsert(self, profile: ModuleProfile) -> ModuleProfile:
        self._modules[profile.name.lower()] = profile
        self._save()
        return profile

    def delete(self, name: str) -> bool:
        key = name.strip().lower()
        if key in self._modules:
            del self._modules[key]
            self._save()
            return True
        return False

    def match_modules_detailed(
        self,
        problem: str,
        max_modules: int = 3,
    ) -> list[tuple[str, float, list[str]]]:
        """纯代码反向路由引擎：倒排索引 + 专属标签 IDF 加权 + 同义词容错，返回 [(模块名, 得分, 命中标签列表)]。"""
        if not problem.strip():
            return []
        low = problem.lower()

        # 1. 构建“标签 -> 拥有该标签的模块数”倒排计数（专属标签权重更高）
        tag_df: dict[str, int] = {}
        for prof in self._modules.values():
            seen_in_mod: set[str] = set()
            for t in prof.tags:
                tl = t.strip().lower()
                if tl and tl not in seen_in_mod:
                    seen_in_mod.add(tl)
                    tag_df[tl] = tag_df.get(tl, 0) + 1

        scored: list[tuple[float, str, list[str]]] = []
        for prof in self._modules.values():
            score = 0.0
            matched_labels: list[str] = []

            if prof.name.lower() in low:
                score += 10.0
                matched_labels.append(f"模块名:{prof.name}")

            for tag in prof.tags:
                t_clean = tag.strip()
                if not t_clean:
                    continue
                tl = t_clean.lower()
                df = tag_df.get(tl, 1)
                # 专属标签（df==1）权重最高，共有泛标签权重递减
                idf_weight = 5.0 if df == 1 else (3.0 if df == 2 else 1.5)
                if len(t_clean) <= 2:
                    idf_weight *= 0.8

                if tl in low:
                    score += idf_weight
                    matched_labels.append(t_clean)
                    continue

                # 同义词容错匹配（命中同义词按 0.8 折计分）
                syns = TAG_SYNONYMS.get(t_clean, ())
                hit_syn = next((s for s in syns if s.lower() in low), "")
                if hit_syn:
                    score += idf_weight * 0.8
                    matched_labels.append(f"{t_clean}≈{hit_syn}")

            if score > 0:
                scored.append((score, prof.name, matched_labels))

        scored.sort(key=lambda x: (-x[0], x[1]))
        return [(name, round(sc, 2), labels) for sc, name, labels in scored[:max_modules]]

    def match_modules_by_tags(self, problem: str, max_modules: int = 3) -> list[str]:
        """根据问题描述匹配业务标签，精准推断可能涉及的模块名列表。"""
        return [name for name, _, _ in self.match_modules_detailed(problem, max_modules=max_modules)]

    def render_prompt_section(self, modules: list[str], problem: str, max_profiles: int = 3) -> str:
        """为命中的模块（及其直接上下游）生成精简高信噪比的日志与接口地图，注入 Prompt。"""
        picked_keys: list[str] = []
        for m in modules:
            k = m.strip().lower()
            if k in self._modules and k not in picked_keys:
                picked_keys.append(k)

        for inferred in self.match_modules_by_tags(problem, max_modules=max_profiles):
            k = inferred.lower()
            if k in self._modules and k not in picked_keys:
                picked_keys.append(k)

        # 若只命中 1 个模块，顺带把其直接上游/下游也在目录里的补上 1 个以便跨链路核查
        if len(picked_keys) == 1:
            primary = self._modules[picked_keys[0]]
            for rel in primary.upstream + primary.downstream:
                rk = rel.strip().lower()
                if rk in self._modules and rk not in picked_keys and len(picked_keys) < max_profiles:
                    picked_keys.append(rk)

        if not picked_keys:
            return ""

        blocks: list[str] = []
        for k in picked_keys[:max_profiles]:
            p = self._modules[k]
            lines = [f"### 模块：`{p.name}`"]
            if p.tags:
                lines.append(f"- **业务标签**：{', '.join(p.tags)}")
            if p.logs:
                lines.append(f"- **日志路径**：{', '.join(f'`{x}`' for x in p.logs)}")
            if p.version_file:
                lines.append(f"- **版本文件**：`{p.version_file}`")
            if p.debug_apis:
                lines.append("- **Debug 只读接口**：\n" + "\n".join(f"  - `{x}`" for x in p.debug_apis))
            if p.biz_apis:
                lines.append("- **业务只读接口**：\n" + "\n".join(f"  - `{x}`" for x in p.biz_apis))
            if p.upstream or p.downstream:
                up = ", ".join(p.upstream) or "无"
                down = ", ".join(p.downstream) or "无"
                lines.append(f"- **上下游链路**：上游 `{up}` → `{p.name}` → 下游 `{down}`")
            if p.notes:
                lines.append(f"- **排查备注**：{p.notes}")
            blocks.append("\n".join(lines))

        return "\n\n".join(blocks)

    # ---------- 企业微信 `/mod` 可视化管理指令 ----------

    def handle_wecom_command(self, arg_text: str) -> str:
        """解析并执行企微 `/mod ...` 可视化管理指令。"""
        text = arg_text.strip()
        if not text or text.lower() in {"list", "ls", "all"}:
            return self._render_list_markdown()

        first_line, *rest_lines = text.splitlines()
        tokens = first_line.strip().split(maxsplit=2)
        sub = tokens[0].lower()

        if sub in {"help", "?"}:
            return self._render_help_markdown()

        if sub in {"show", "get", "info"}:
            if len(tokens) < 2:
                return "用法：`/mod show <模块名>`，例如 `/mod show xanole`"
            return self._render_detail_markdown(tokens[1])

        if sub == "tag":
            if len(tokens) < 2:
                return "用法：`/mod tag <标签名>`，例如 `/mod tag 实时告警`"
            return self._render_by_tag_markdown(tokens[1])

        if sub in {"match", "route", "test"}:
            query = text[len(tokens[0]) :].strip()
            if not query:
                return "用法：`/mod match <一句话问题描述>`，例如 `/mod match 小铃铛告警位置查不到，空间视图绑定关系异常`"
            hits = self.match_modules_detailed(query, max_modules=5)
            if not hits:
                return f"未命中任何模块标签（测试语句：`{query}`）。可用 `/mod set <模块> 标签 +<新标签>` 补充。"
            lines = [f"### 纯代码标签反向路由结果", f"- **测试描述**：{query}", ""]
            for idx, (mod_name, sc, labels) in enumerate(hits, 1):
                prof = self.get(mod_name)
                up_down = ""
                if prof and (prof.upstream or prof.downstream):
                    up = "、".join(prof.upstream) or "无"
                    down = "、".join(prof.downstream) or "无"
                    up_down = f" ｜ 链路：`{up}` → `{mod_name}` → `{down}`"
                lines.append(f"{idx}. **`{mod_name}`**（权重 `{sc}`，命中：`{'`、`'.join(labels)}`{up_down}）")
            return "\n".join(lines)

        if sub in {"del", "delete", "rm"}:
            if len(tokens) < 2:
                return "用法：`/mod del <模块名>`"
            name = tokens[1].strip()
            if self.delete(name):
                return f"🗑️ 已删除模块 **`{name}`**，配置已即时生效。"
            return f"❌ 未找到模块 `{name}`。"

        if sub in {"add", "edit", "upsert"}:
            if len(tokens) < 2:
                return self._render_help_markdown()
            name = tokens[1].strip()
            body = "\n".join(rest_lines).strip()
            if len(tokens) >= 3 and tokens[2].strip():
                body = (tokens[2].strip() + "\n" + body).strip()
            return self._handle_add_or_edit(name, body)

        if sub == "set":
            # /mod set <模块名> <字段> <值>
            parts = first_line.strip().split(maxsplit=3)
            if len(parts) < 4:
                return (
                    "用法：`/mod set <模块名> <字段> <值>`（值前加 `+` 表示追加，不加表示覆盖）\n"
                    "支持字段：`标签`、`日志`、`版本`、`debug接口`、`业务接口`、`上游`、`下游`、`备注`\n"
                    "示例：`/mod set xanole 标签 +电量仪告警,规则触发`"
                )
            _, name, field_name, value = parts
            return self._handle_set_field(name, field_name, value)

        # 如果直接输入 `/mod xanole`，当作查看详情
        if self.get(sub) is not None:
            return self._render_detail_markdown(sub)

        return f"❌ 未知子指令 `{sub}`。\n\n" + self._render_help_markdown()

    def _handle_add_or_edit(self, name: str, body: str) -> str:
        existing = self.get(name)
        prof = (
            ModuleProfile(**asdict(existing))
            if existing is not None
            else ModuleProfile(name=name)
        )
        field_map = {
            "标签": "tags",
            "业务标签": "tags",
            "tags": "tags",
            "日志": "logs",
            "日志路径": "logs",
            "logs": "logs",
            "版本": "version_file",
            "版本文件": "version_file",
            "version": "version_file",
            "debug接口": "debug_apis",
            "debug": "debug_apis",
            "业务接口": "biz_apis",
            "接口": "biz_apis",
            "biz": "biz_apis",
            "上游": "upstream",
            "upstream": "upstream",
            "下游": "downstream",
            "downstream": "downstream",
            "备注": "notes",
            "notes": "notes",
        }

        updated_fields: list[str] = []
        for raw_line in body.splitlines():
            line = raw_line.strip().lstrip("-*•· ")
            if not line:
                continue
            m = re.match(r"^([A-Za-z\u4e00-\u9fff]{1,10})\s*[:：]\s*(.+)$", line)
            if not m:
                continue
            raw_k = m.group(1).strip().lower()
            val = m.group(2).strip()
            attr = field_map.get(raw_k)
            if not attr:
                continue
            if attr in {"version_file", "notes"}:
                setattr(prof, attr, val)
            else:
                if val.startswith("+"):
                    new_vals = _split_list(val[1:])
                    setattr(prof, attr, _merge_unique(getattr(prof, attr), new_vals))
                else:
                    setattr(prof, attr, _split_list(val))
            updated_fields.append(attr)

        self.upsert(prof)
        action = "更新" if existing else "新增"
        tip = f"（已更新字段：{', '.join(updated_fields)}）" if updated_fields else "（已创建空模块骨架，可用 `/mod set` 补充字段）"
        return f"✅ 已{action}模块 **`{prof.name}`** {tip}：\n\n" + self._render_detail_markdown(prof.name)

    def _handle_set_field(self, name: str, field_name: str, value: str) -> str:
        prof = self.get(name)
        if prof is None:
            prof = ModuleProfile(name=name)
        else:
            prof = ModuleProfile(**asdict(prof))

        alias = {
            "标签": "tags",
            "tags": "tags",
            "tag": "tags",
            "日志": "logs",
            "logs": "logs",
            "log": "logs",
            "版本": "version_file",
            "version": "version_file",
            "debug接口": "debug_apis",
            "debug": "debug_apis",
            "业务接口": "biz_apis",
            "biz": "biz_apis",
            "上游": "upstream",
            "upstream": "upstream",
            "下游": "downstream",
            "downstream": "downstream",
            "备注": "notes",
            "notes": "notes",
        }
        attr = alias.get(field_name.strip().lower())
        if not attr:
            return f"❌ 不支持的字段 `{field_name}`。支持：`标签`、`日志`、`版本`、`debug接口`、`业务接口`、`上游`、`下游`、`备注`。"

        val = value.strip()
        if attr in {"version_file", "notes"}:
            setattr(prof, attr, val)
        elif val.startswith("+"):
            setattr(prof, attr, _merge_unique(getattr(prof, attr), _split_list(val[1:])))
        else:
            setattr(prof, attr, _split_list(val))

        self.upsert(prof)
        return f"✅ 已更新模块 **`{prof.name}`** 的 `{field_name}` 并即时生效：\n\n" + self._render_detail_markdown(prof.name)

    def _render_list_markdown(self) -> str:
        mods = self.list_all()
        if not mods:
            return "当前模块目录为空。发送 `/mod help` 查看如何新增模块。"
        lines = [
            f"### 🧩 模块资产与业务标签目录（共 {len(mods)} 个）",
            "",
            "| 模块 | 业务标签 | 日志数 | Debug/业务接口数 | 上下游 |",
            "| :--- | :--- | :---: | :---: | :--- |",
        ]
        for m in mods:
            tags_str = "、".join(m.tags[:4]) + ("..." if len(m.tags) > 4 else "") if m.tags else "-"
            api_cnt = len(m.debug_apis) + len(m.biz_apis)
            rel = f"{','.join(m.upstream) or '-'} → {','.join(m.downstream) or '-'}"
            lines.append(f"| `{m.name}` | {tags_str} | {len(m.logs)} | {api_cnt} | {rel} |")

        lines.extend(
            [
                "",
                "> 快捷指令：`/mod show <模块名>` 查看详情 · `/mod tag <标签>` 按标签筛选 · `/mod add <模块名>` 新增/编辑 · `/mod set <模块> <字段> +<值>` 追加字段 · `/mod help` 看完整示例",
            ]
        )
        return "\n".join(lines)

    def _render_detail_markdown(self, name: str) -> str:
        p = self.get(name)
        if p is None:
            return f"❌ 未找到模块 `{name}`，发送 `/mod` 查看所有模块。"
        lines = [
            f"### 📦 模块详情：`{p.name}`",
            f"- **业务标签**：{('、'.join(p.tags)) if p.tags else '无'}",
            f"- **日志路径**：{(', '.join(f'`{x}`' for x in p.logs)) if p.logs else '无'}",
            f"- **版本文件**：`{p.version_file}`" if p.version_file else "- **版本文件**：无",
            "- **Debug 只读接口**：" + ("" if p.debug_apis else "无"),
        ]
        for api in p.debug_apis:
            lines.append(f"  - `{api}`")
        lines.append("- **业务只读接口**：" + ("" if p.biz_apis else "无"))
        for api in p.biz_apis:
            lines.append(f"  - `{api}`")
        lines.append(f"- **上下游链路**：上游 `{', '.join(p.upstream) or '无'}` → `{p.name}` → 下游 `{', '.join(p.downstream) or '无'}`")
        if p.notes:
            lines.append(f"- **排查备注**：{p.notes}")
        return "\n".join(lines)

    def _render_by_tag_markdown(self, tag_query: str) -> str:
        q = tag_query.strip().lower()
        matched = [
            m
            for m in self.list_all()
            if any(q in t.lower() for t in m.tags) or q in m.name.lower()
        ]
        if not matched:
            return f"未找到包含标签 `{tag_query}` 的模块。发送 `/mod` 查看全部模块。"
        lines = [f"### 🏷️ 标签 `{tag_query}` 命中的模块（{len(matched)} 个）"]
        for m in matched:
            lines.append(f"- **`{m.name}`**（标签：{'、'.join(m.tags)}）— 日志：{', '.join(f'`{x}`' for x in m.logs) or '无'}")
        return "\n".join(lines)

    @staticmethod
    def _render_help_markdown() -> str:
        return (
            "### 🧩 `/mod` 模块可视化管理指令指南\n\n"
            "- **查看全部模块**：`/mod`\n"
            "- **查看单个详情**：`/mod show xanole`\n"
            "- **按业务标签筛选**：`/mod tag 实时告警`\n"
            "- **删除模块**：`/mod del xstore`\n"
            "- **快速追加单字段（值前加 `+` 追加，不加覆盖）**：\n"
            "  `/mod set xanole 标签 +阈值触发,电量仪`\n"
            "  `/mod set xanole debug接口 +GET http://127.0.0.1:16880/debug/rules`\n"
            "- **多行新增 / 编辑完整模块**：\n"
            "```text\n"
            "/mod add xstore\n"
            "标签：历史值, 历史曲线, 时序入库\n"
            "日志：/opt/log/xstore.log\n"
            "debug接口：GET http://127.0.0.1:18080/debug/stats\n"
            "业务接口：GET http://127.0.0.1:18080/api/v1/history?point=<测点ID>\n"
            "上游：xbroker.v2\n"
            "下游：xweb\n"
            "```"
        )
