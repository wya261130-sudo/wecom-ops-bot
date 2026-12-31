"""企业微信智能机器人 × 多后端只读运维助手主入口。

支持：
- 默认模式：连接企业微信智能机器人 WebSocket 长连接
- 断网/重启自动恢复：持久化未完成任务，重连后通过 aibot_send_msg 主动推回最终报告
- 运行中交互控制：`/stop`（立即停止）、`/hint <线索>`（不中断引导/排队接力）、`/steer <方向>`（立即转向）
- 动态切换与拉取指令：`/status`、`/use <后端>`、`/model <模型>`、`/reload`、`/fetch <会话ID>`
- 本地调试模式：`python -m wecom_ops_bot.app --cli`
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from wecom_ops_bot.audit_log import (
    create_trace_and_audit_file,
    format_audit_section,
    load_audit_entries,
    redact_sensitive_command,
)
from wecom_ops_bot.backends.registry import BackendRegistry
from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.env_registry import (
    EnvRegistry,
    extract_real_machine_identity,
    format_env_tag_block,
    is_jump_host_endpoint,
)
from wecom_ops_bot.eval_metrics import build_metrics_dashboard_markdown
from wecom_ops_bot.import_docs import format_import_summary, import_documents
from wecom_ops_bot.kb_manager import HistoryKBManager
from wecom_ops_bot.weknora_kb import create_kb_manager
from wecom_ops_bot.metrics import record_run_metric
from wecom_ops_bot.module_catalog import ModuleCatalog
from wecom_ops_bot.pending_tasks import PendingTask, PendingTaskStore
from wecom_ops_bot.preflight import run_preflight_triage
from wecom_ops_bot.readonly_ssh import (
    ReadOnlyCommandError,
    ReadOnlySSHClient,
    parse_safe_write_dirs,
    validate_controlled_write_command,
)
from wecom_ops_bot.reliability import IdempotencyStore, make_idempotency_key
from wecom_ops_bot.report_formatter import (
    export_markdown_to_docx,
    extract_archive_title,
    format_wecom_brief_reply,
    save_detail_report,
)
from wecom_ops_bot.image_ocr import extract_env_from_images
from wecom_ops_bot.session_manager import (
    ENDPOINT_RE,
    IssueRequest,
    PendingExec,
    SessionManager,
    detect_deploy_mode,
    strip_at_mentions,
)
from wecom_ops_bot.sop_manager import SOPManager
from wecom_ops_bot.wecom_client import (
    IncomingWeComMessage,
    StreamCallback,
    WeComAIBotClient,
    download_and_decrypt_image,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("wecom_ops_bot")

STOP_CMD_RE = re.compile(r"^(?:/stop|停止|取消|停止排查|中止)[!！。.\s]*$", re.IGNORECASE)
HINT_CMD_RE = re.compile(r"^(?:/hint|引导|补充线索|补充)\s*[:：]?\s*(.+)$", re.IGNORECASE | re.DOTALL)
STEER_CMD_RE = re.compile(r"^(?:/steer|转向|改查|换方向)\s*[:：]?\s*(.+)$", re.IGNORECASE | re.DOTALL)
HELP_CMD_RE = re.compile(
    r"^(?:/help|/commands|/menu|帮助|指令|命令|菜单|用法|指令列表|所有指令|帮助文档)[?？!！。.\s]*$",
    re.IGNORECASE,
)
OPS_EXEC_BLOCK_RE = re.compile(r"```ops-exec\s*\n(.*?)\n```", re.DOTALL | re.IGNORECASE)


def extract_ops_exec_commands(report: str) -> list[str]:
    """从排查报告中提取 AI 建议执行的受控运维命令（```ops-exec ... ``` 代码块）。"""
    cmds: list[str] = []
    for m in OPS_EXEC_BLOCK_RE.finditer(report or ""):
        for raw_line in m.group(1).splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            cmds.append(line)
    return cmds


def build_help_markdown() -> str:
    """生成机器人常用场景与全部指令速查手册（企微与桌面控制台共用）。"""
    return (
        "### 📖 只读运维排查机器人 — 常用场景与指令手册\n\n"
        "#### 🎯 常用场景速查（照着发就行）\n"
        "1. **现场出故障，发起排查**\n"
        "   ```text\n"
        "   环境信息：10.0.0.10:4902\n"
        "   问题描述：电量仪实时值不更新\n"
        "   需求：排查定位根因\n"
        "   ```\n"
        "   > 可选补充：`涉及模块`、`设备/测点`、`部署形态：双机/容器集群`，以及任意自定义条件（如 `方案ID：...`、`时间范围：...`）。\n"
        "2. **带报错截图排查（群聊 / 私聊）**\n"
        "   - **群聊推荐**：对已发出的截图**右键「引用」再 `@机器人`**（引用文字/截图均可自动读取），或在同一输入框里**图文混排一起 `@机器人`**（群里单独发图不 `@` 机器人收不到）。\n"
        "   - **私聊**：直接先发截图再发文字，或图文一起发，机器人会自动关联截图一起分析。\n"
        "3. **多轮追问规则（24 小时内有效）**\n"
        "   - **继续追问**：排查完成后直接发文字（或引用截图+文字），自动沿用上一轮环境与上下文深挖（例如：`再查下备机 xtwin 日志 10:30 的报错`）。\n"
        "   - **群聊转私聊续问**：私聊发 `/resume` 查看最近 24h 会话列表，再发 `/resume <编号或会话ID前8位>` 即可把群里的问题接管到私聊继续查（不刷群屏）。\n"
        "   - **不误断保护**：追问中随口提到内网 IP（如 `查下 172.17.30.19:4006 数据库`）**不会**打断追问；追问中声明“双机/容器集群”会自动升级部署形态与步数预算。\n"
        "   - **切换新问题**：显式带 `环境信息：<新IP>`，或先发 `新问题` / `/reset` 清空上下文。\n"
        "4. **排查跑偏或太慢，中途干预**\n"
        "   - 不中断补充线索：`/hint 重点查 xbroker.v2 队列积压`（也可以在运行中直接发文字）\n"
        "   - 立刻换方向重查：`/steer 改查数据库连接池和慢查询`\n"
        "   - 立刻叫停：`/stop`（或直接发 `停止`）\n"
        "5. **导出报告 & 归档到知识库**\n"
        "   - 看完整版正文：`查看详情` ｜ 拿离线 Word 发同事：`下载文档`（或 `下载文档 md`）\n"
        "   - 确认没问题后入库：`确认归档`（可自定义标题，如 `确认归档 xanole主备告警不一致`）\n"
        "6. **翻查历史知识库案例（不走 AI，秒回）**\n"
        "   - 列全部：`查看已归档` ｜ 按词搜：`/kb 告警` ｜ 读正文：`查看归档 1` ｜ 下原文件：`下载归档 1`\n"
        "7. **看状态 / 切模型 / 拉取后台任务**\n"
        "   - 看当前引擎、知识库与进行中任务：`/status` ｜ 自动拉取后台结果：`/fetch` ｜ 切模型：`/model flash` ｜ 改完配置热生效：`/reload`\n\n"
        "---\n\n"
        "#### 📋 全部指令速查\n"
        "- **会话与排查**：`新问题` / `/reset`（清空上下文）｜ `/resume [编号或会话ID]`（跨窗口接管排查）\n"
        "- **运行中控制**：`/stop`（停止）｜ `/hint <线索>`（不中断引导）｜ `/steer <方向>`（立刻转向）\n"
        "- **报告与归档**：`查看详情` / `/detail` ｜ `下载文档 [docx|md]` ｜ `确认归档 [标题]` ｜ `追加归档` / `新建归档` / `取消归档`\n"
        "- **知识库管理**：`查看已归档` / `/kb [关键词]` ｜ `查看归档 <编号>` ｜ `下载归档 <编号>` ｜ `/import [路径]`\n"
        "- **真实环境台账**：`/env [关键词]`（按项目/真实主机名/真实内网IP查历史问题标记，自动过滤跳板机）\n"
        "- **模块标签目录**：`/mod` ｜ `/mod show <模块>` ｜ `/mod tag <标签>` ｜ `/mod match <描述>` ｜ `/mod set <模块> <字段> +<值>` ｜ `/mod add` / `/mod del` / `/mod help`\n"
        "- **系统与运维**：`/help`（或 `帮助`/`指令`）｜ `/status` ｜ `/use <后端>` ｜ `/model <模型>` ｜ `/reload` ｜ `/fetch <会话ID前8位>` ｜ `/metrics`\n"
        "- **受控运维执行（需人工二次确认，仅限安全目录 `/tmp`、`/opt/data/backup`）**：`/exec <命令（可多行）>` → 核对后回复 `确认执行 <确认码>` 放行 ｜ `取消执行` 放弃（支持 `mkdir`/`chown`/`su - <用户> -c ...`/`gs_dump`/`mysqldump`/`pg_dump`/`tar`）"
    )


@dataclass
class RunningTaskControl:
    """跟踪某个会话当前正在执行的排查任务，支持停止、不中断引导与立即转向。"""

    session_key: str
    req: IssueRequest
    task: asyncio.Task[str] | None = None
    guidance_queue: list[str] = field(default_factory=list)
    stopped_by_user: bool = False
    steer_target: str | None = None

    def add_guidance(self, text: str) -> None:
        cleaned = text.strip()
        if cleaned:
            self.guidance_queue.append(cleaned)

    def pop_guidance(self) -> list[str]:
        if not self.guidance_queue:
            return []
        items = list(self.guidance_queue)
        self.guidance_queue.clear()
        return items

    def request_stop(self) -> None:
        self.stopped_by_user = True
        if self.task is not None and not self.task.done():
            self.task.cancel()

    def request_steer(self, new_direction: str) -> None:
        self.steer_target = new_direction.strip()
        if self.task is not None and not self.task.done():
            self.task.cancel()


class OpsBotService:
    """编排消息解析、动态引擎切换、运行中控制、历史库检索、只读排查、断点恢复与归档确认。"""

    def __init__(self, config: AppConfig, project_root: Path, env_path: Path | None = None) -> None:
        self.config = config
        self.project_root = project_root
        self.env_path = env_path
        self.kb = create_kb_manager(config, project_root=project_root)
        loaded = self.kb.reload()
        kb_source = getattr(self.kb, "source_label", str(config.history_kb_dir))
        logger.info("已加载历史问题处理记录 %d 份（来源：%s）", loaded, kb_source)

        self.sop_manager = SOPManager(project_root / "sop_checklist.md")
        self.module_catalog = ModuleCatalog(project_root / "module_catalog.json")
        self.env_registry = EnvRegistry(project_root / "logs" / "env_registry.json")
        self.sessions = SessionManager(
            kb=self.kb,
            default_ssh_user=config.default_ssh_user,
            default_ssh_password=config.default_ssh_password,
            context_file=project_root / "session_context.json",
            sop_manager=self.sop_manager,
            module_catalog=self.module_catalog,
        )
        self.registry = BackendRegistry(config=config, project_root=project_root)
        self.pending_store = PendingTaskStore(project_root / "pending_tasks.json")
        self.push_idempotency = IdempotencyStore(ttl_seconds=600.0)
        self._active_recovery_ids: set[str] = set()
        self._running_controls: dict[str, RunningTaskControl] = {}
        self._concurrency_sem = asyncio.Semaphore(config.max_concurrent_tasks)
        self._active_count = 0
        self._queued_count = 0
        self.wecom_client: WeComAIBotClient | None = None
        logger.info(
            "当前执行引擎：%s，模型：%s，全局最大并发：%d",
            self.registry.active_backend,
            self.registry.active_model or "默认",
            config.max_concurrent_tasks,
        )

    def _handle_running_control(self, session_key: str, raw_text: str) -> str | None:
        """处理 /stop、/hint、/steer 以及排查进行中的自动引导。"""
        text = strip_at_mentions(raw_text)
        ctrl = self._running_controls.get(session_key)

        # 1. 停止指令
        if STOP_CMD_RE.match(text):
            if ctrl is None:
                return "当前会话没有正在运行中的排查任务。"
            ctrl.request_stop()
            return "🛑 已收到停止指令，正在中止当前排查并整理截至目前的只读审计记录..."

        # 2. 不中断引导指令
        m_hint = HINT_CMD_RE.match(text)
        if m_hint:
            hint_text = m_hint.group(1).strip()
            if ctrl is not None:
                ctrl.add_guidance(hint_text)
                if self.registry.active_backend == "openai_compat":
                    return f"💡 已收到引导线索（**不中断当前排查**，将在下一轮推理立即热注入）：\n> {hint_text}"
                return f"💡 已收到引导线索（**不中断当前排查**，本轮出报告后将自动带着该线索无缝接力深挖）：\n> {hint_text}"
            # 没有运行中任务时，若存在上次完成上下文，直接按追问处理（返回 None 交给后续追问流程）
            return None

        # 3. 立即转向指令
        m_steer = STEER_CMD_RE.match(text)
        if m_steer:
            steer_text = m_steer.group(1).strip()
            if ctrl is None:
                return "当前没有正在运行中的排查任务，如需追问请直接 `@我` 说出你的问题。"
            ctrl.request_steer(steer_text)
            return f"🧭 已收到立即转向指令，正在中止当前偏航任务并立刻按新方向重新排查：\n> {steer_text}"

        # 4. 当前会话正在排查中，又发来普通非控制文本 -> 自动作为不中断引导线索入队，避免并发撞车
        if ctrl is not None and not text.startswith("/"):
            ctrl.add_guidance(text)
            return (
                f"💡 当前正在排查 `{ctrl.req.endpoint}`，已将你的补充内容登记为**不中断引导线索**（不会打断当前进度）：\n"
                f"> {text}\n\n"
                f"- 如需立刻停掉当前方向并改查此线索，请发 `/steer {text[:30]}`\n"
                f"- 如需直接终止当前排查，请发 `/stop`"
            )

        return None

    @staticmethod
    def _parse_id_and_chained_download(raw_arg: str) -> tuple[str, str]:
        """解析 `/resume fadeeb0e 下载文档 md` 或 `/fetch fadeeb0e\\n下载文档 md`，
        返回 (selector_id, chained_download_fmt)，若无顺带下载则 fmt 为空字符串。
        """
        cleaned = (raw_arg or "").strip()
        if not cleaned:
            return "", ""
        tokens = cleaned.split()
        target_id = tokens[0].strip()
        rest = cleaned[len(target_id) :].strip()
        if not rest:
            return target_id, ""
        m = re.match(
            r"^(?:下载文档|导出文档|发文档|下载报告|导出报告|离线文档|/doc)(?:\s+(md|docx))?[!！。.\s]*$",
            rest,
            re.IGNORECASE,
        )
        if m:
            return target_id, (m.group(1) or "docx").lower()
        return target_id, ""

    def _attach_fetched_conv(self, session_key: str, conv_prefix: str) -> tuple[bool, str, str]:
        """从本机 Antigravity 历史会话拉取报告并正式挂载到当前窗口上下文（支持紧接着下载文档/查看详情/归档）。"""
        local_ls = self.registry.get_local_ls_backend()
        conv_id = local_ls.resolve_conv_id(conv_prefix)
        if not conv_id:
            return False, f"❌ 未找到前缀为 `{conv_prefix}` 的排查会话。", ""
        report = local_ls.read_conversation_report(conv_id)
        if not report:
            return False, f"⏳ 会话 `{conv_id[:8]}` 仍在排查中，暂未生成最终报告，请稍后再试或等待自动推送。", ""

        archive_title = extract_archive_title(report, fallback=f"排查报告_{conv_id[:8]}")
        detail_path = save_detail_report(
            self.project_root,
            title=archive_title,
            trace_id=conv_id[:8],
            full_markdown=report,
        )
        ep_match = ENDPOINT_RE.search(report[:2000])
        inferred_ep = ep_match.group(0) if ep_match else ""
        attached_req = IssueRequest(
            endpoint=inferred_ep,
            ssh_user=self.config.default_ssh_user,
            ssh_password=self.config.default_ssh_password,
            problem=archive_title,
            requirement="跨窗口拉取历史会话报告",
        )
        self.sessions.record_completed(
            session_key,
            attached_req,
            report,
            last_conv_id=conv_id,
            last_detail_path=str(detail_path),
        )
        self.sessions.set_pending_archive(
            session_key,
            title=archive_title,
            markdown_content=report,
            problem=archive_title,
        )
        self.pending_store.remove(conv_id)
        return True, report, conv_id

    def _handle_control_command(self, session_key: str, raw_text: str) -> str | None:
        """处理运行时动态切换与手动拉取指令（无需重启机器人）。"""
        text = strip_at_mentions(raw_text)
        if HELP_CMD_RE.match(text):
            return build_help_markdown()
        if not text.startswith("/"):
            return None

        parts = text.split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd in {"/mod", "/module", "/modules"}:
            return self.module_catalog.handle_wecom_command(arg)

        if cmd in {"/metrics", "/eval", "/stats"}:
            return build_metrics_dashboard_markdown(self.project_root, recent_n=8)

        if cmd == "/import":
            target = Path(arg.strip("\"' ")) if arg else self.config.history_kb_dir
            try:
                results = import_documents(source_path=target, kb=self.kb, sop=self.sop_manager, mode="auto")
                return format_import_summary(results)
            except Exception as exc:
                return f"❌ 文档导入失败：{exc}"

        if cmd in {"/status", "/backend"}:
            pending_tasks = self.pending_store.list_all()
            pending_count = len(pending_tasks)
            running_flag = "运行中" if session_key in self._running_controls else "空闲"
            kb_source = getattr(self.kb, "source_label", f"本地目录（{self.config.history_kb_dir}）")
            pending_lines = ""
            if pending_tasks:
                rows = [
                    f"  - `/fetch {t.conv_id[:8]}` ｜ `{t.endpoint or '未知环境'}` ｜ {t.title[:45]}"
                    for t in pending_tasks[:8]
                ]
                pending_lines = "\n" + "\n".join(rows)
            extra = (
                f"\n- **当前知识库**：`{self.config.kb_mode}` ｜ {kb_source}"
                f"\n- **当前会话状态**：{running_flag}（运行中支持 `/stop` 停止、`/hint <线索>` 不中断引导、`/steer <方向>` 立即转向）"
                f"\n- **全局并发状态**：运行中 {self._active_count}/{self.config.max_concurrent_tasks}（排队 {self._queued_count}）"
                f"\n- **待恢复/进行中任务**：{pending_count} 个（直接发 `/fetch` 自动拉取或查看列表）{pending_lines}"
                f"\n- **全部指令**：发送 `/help` 或 `指令` 查看完整用法手册"
            )
            return self.registry.format_status() + extra

        if cmd == "/use":
            if not arg:
                return "用法：`/use <后端名>`，例如 `/use local_ls`、`/use codex`、`/use openai_compat`\n\n" + self.registry.format_status()
            try:
                switched = self.registry.switch_backend(arg)
                return f"✅ 已动态切换执行客户端为 **`{switched}`**（当前模型：`{self.registry.active_model or '默认'}`），无需重启，下次排查立即生效。"
            except ValueError as exc:
                return f"❌ {exc}"

        if cmd == "/model":
            if not arg:
                return f"当前模型为 `{self.registry.active_model or '默认'}`。用法：`/model <模型名>`（例如 `/model pro`、`/model deepseek-chat`）。"
            try:
                switched = self.registry.switch_model(arg)
                return f"✅ 已动态切换当前模型为 **`{switched}`**（当前后端：`{self.registry.active_backend}`），下次排查立即生效。"
            except ValueError as exc:
                return f"❌ {exc}"

        if cmd == "/reload":
            new_cfg = AppConfig.from_env(
                self.env_path if (self.env_path and self.env_path.exists()) else None,
                override=True,
            )
            self.config = new_cfg
            self.kb = create_kb_manager(new_cfg, project_root=self.project_root)
            self.sessions.kb = self.kb
            loaded = self.kb.reload()
            sop_count = self.sop_manager.reload()
            mod_count = self.module_catalog.reload()
            prev_backend = self.registry.active_backend
            prev_model = self.registry.active_model
            self.registry = BackendRegistry(config=new_cfg, project_root=self.project_root)
            if self._active_count == 0 and self._queued_count == 0:
                self._concurrency_sem = asyncio.Semaphore(new_cfg.max_concurrent_tasks)
            kb_source = getattr(self.kb, "source_label", str(new_cfg.history_kb_dir))
            return (
                f"✅ 已热重载 `.env`、知识库（{loaded} 份，模式：`{new_cfg.kb_mode}`，来源：{kb_source}）、固定核查清单（{sop_count} 类）与模块标签目录（{mod_count} 个）。\n"
                f"- 当前后端：`{self.registry.active_backend}`（重载前：`{prev_backend}`）\n"
                f"- 当前模型：`{self.registry.active_model or '默认'}`（重载前：`{prev_model or '默认'}`）"
            )

        if cmd in {"/env", "/machines", "/envs"}:
            return self.env_registry.format_registry_list(keyword=arg)

        if cmd in {"/exec", "/run"}:
            return self._stage_controlled_exec(session_key, arg)

        if cmd == "/resume":
            if not arg:
                return self.sessions.format_recent_sessions()
            target_id, chain_fmt = self._parse_id_and_chained_download(arg)
            ok, msg = self.sessions.resume_session_into(session_key, target_id)
            if not ok:
                # 若该 ID 已被同群后续追问覆盖出最新槽位，自动回退到本机历史会话接管并挂载
                fetched_ok, fetched_res, conv_id = self._attach_fetched_conv(session_key, target_id)
                if not fetched_ok:
                    return msg
                ok = True
                msg = (
                    f"✅ 已从历史会话记录接管 **`{conv_id[:8]}`** 到当前窗口：\n"
                    f"- **标题**：{extract_archive_title(fetched_res, fallback=conv_id[:8])}\n\n"
                    f"现在可直接回复 **`下载文档`** / **`下载文档 md`** / **`查看详情`** / **`确认归档`**，或继续追问。"
                )
            if ok and chain_fmt:
                return f"__CHAIN_DOWNLOAD__:{chain_fmt}"
            return msg

        if cmd in {"/fetch", "/featch"}:
            if not arg:
                pending_tasks = self.pending_store.list_all()
                if not pending_tasks:
                    return "当前没有待恢复/进行中的排查任务。如需拉取历史会话，可发 `/fetch <会话ID前8位>`。"
                if len(pending_tasks) == 1:
                    target_id, chain_fmt = pending_tasks[0].conv_id[:8], ""
                else:
                    lines = ["### 当前待恢复/进行中任务列表（复制对应 `/fetch` 指令即可拉取）", ""]
                    for idx, t in enumerate(pending_tasks, 1):
                        lines.append(f"{idx}. `/fetch {t.conv_id[:8]}` ｜ `{t.endpoint or '未知环境'}` ｜ {t.title[:50]}")
                    return "\n".join(lines)
            else:
                target_id, chain_fmt = self._parse_id_and_chained_download(arg)
            fetched_ok, fetched_res, conv_id = self._attach_fetched_conv(session_key, target_id)
            if not fetched_ok:
                return fetched_res
            if chain_fmt:
                return f"__CHAIN_DOWNLOAD__:{chain_fmt}"
            return (
                f"{fetched_res}\n\n"
                f"---\n"
                f"> ✅ 已拉取并绑定会话 `{conv_id[:8]}` 到当前窗口。现在可直接回复 **`下载文档`** / **`下载文档 md`** 获取离线文件，或回复 **`确认归档`** 入库。"
            )

        return None

    def _stage_controlled_exec(self, session_key: str, raw_arg: str) -> str:
        """解析 /exec 多行命令，校验安全目录白名单并生成人工二次确认卡片（不直接执行）。"""
        safe_dirs = parse_safe_write_dirs(self.config.safe_write_dirs)
        if not raw_arg.strip():
            return (
                "### 受控运维命令执行（需人工二次确认）\n"
                f"- **允许的受控写/导出命令**：`mkdir`、`chown`、`chmod`、`su - <用户> -c \"...\"`、`gs_dump`、`gs_dumpall`、`mysqldump`、`pg_dump`、`cp`、`mv`、`tar`\n"
                f"- **允许写入的安全目录**：`{'`、`'.join(safe_dirs)}`\n"
                "- **用法示例**（支持多行依次执行，自动沿用当前会话环境）：\n"
                "  ```text\n"
                "  /exec\n"
                "  mkdir -p /tmp/db_dump\n"
                "  chown omm:dbgrp /tmp/db_dump\n"
                "  su - omm -c \"gs_dump -f /tmp/db_dump/xtwin.sql -p 15400 xtwin\"\n"
                "  ```"
            )

        lines = [ln.strip() for ln in raw_arg.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        endpoint = ""
        ssh_user = self.config.default_ssh_user
        ssh_password = self.config.default_ssh_password
        deploy_mode = "single"
        commands: list[str] = []

        # 优先沿用当前会话已有的环境与凭据
        active = self.sessions.get_active_endpoint_creds(session_key)
        if active is not None:
            endpoint, ssh_user, ssh_password, deploy_mode = active

        for ln in lines:
            m_ep = re.match(r"^(?:环境信息|环境|目标|endpoint)\s*[:：]\s*(.+)$", ln, re.IGNORECASE)
            if m_ep:
                ep_val = m_ep.group(1).strip()
                m_ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b", ep_val)
                if m_ip:
                    endpoint = m_ip.group(0)
                continue
            m_ssh = re.match(r"^(?:ssh\s*信息|ssh)\s*[:：]\s*(.+)$", ln, re.IGNORECASE)
            if m_ssh:
                ssh_val = m_ssh.group(1)
                m_u = re.search(r"(?:账号|用户|user)\s*[:：=]?\s*(\S+)", ssh_val, re.IGNORECASE)
                m_p = re.search(r"(?:密码|口令|password|pass)\s*[:：=]?\s*(\S+)", ssh_val, re.IGNORECASE)
                if m_u:
                    ssh_user = m_u.group(1)
                if m_p:
                    ssh_password = m_p.group(1)
                continue
            commands.append(ln)

        if not endpoint:
            return "❌ 当前会话没有目标环境信息。请先发起一次排查，或在 `/exec` 第一行写 `环境信息：<IP:端口>`。"
        if not commands:
            return "❌ 未检测到待执行的命令，请在 `/exec` 后写明命令。"

        validated_cmds: list[str] = []
        for idx, c in enumerate(commands, 1):
            try:
                validated_cmds.append(validate_controlled_write_command(c, safe_dirs=safe_dirs))
            except ReadOnlyCommandError as exc:
                return f"🛡️ **第 {idx} 条命令未通过安全校验，已拦截**：\n- 命令：`{c}`\n- 原因：{exc}"

        pe = self.sessions.set_pending_exec(
            session_key,
            endpoint=endpoint,
            ssh_user=ssh_user,
            ssh_password=ssh_password,
            commands=validated_cmds,
            deploy_mode=deploy_mode,  # type: ignore[arg-type]
            source_desc="用户 /exec 发起",
        )
        return self._format_exec_confirm_card(pe, safe_dirs)

    @staticmethod
    def _format_exec_confirm_card(pe: PendingExec, safe_dirs: tuple[str, ...]) -> str:
        cmd_block = "\n".join(f"{i}. {c}" for i, c in enumerate(pe.commands, 1))
        return (
            f"### ⚠️ 受控运维命令待人工确认（确认码：`{pe.code}`）\n"
            f"- **目标环境**：`{pe.endpoint}`（账号：`{pe.ssh_user}`）\n"
            f"- **安全目录校验**：✅ 仅限 `{'`、`'.join(safe_dirs)}`\n"
            f"- **待执行命令（共 {len(pe.commands)} 条，按顺序执行，遇错即停）**：\n"
            f"```bash\n{cmd_block}\n```\n"
            f"> 请核对无误后回复 **`确认执行 {pe.code}`** 放行执行（10 分钟内有效）｜ 回复 **`取消执行`** 放弃"
        )

    async def _run_confirmed_exec(
        self,
        pe: PendingExec,
        send_stream: StreamCallback,
        operator: str = "",
    ) -> None:
        safe_dirs = parse_safe_write_dirs(self.config.safe_write_dirs)
        audit_dir = self.project_root / "logs" / "audit"
        audit_dir.mkdir(parents=True, exist_ok=True)
        audit_file = audit_dir / f"exec_{time.strftime('%Y%m%d_%H%M%S')}_{pe.code.lower()}.jsonl"

        await send_stream(
            f"⏳ 已收到人工确认（`{pe.code}`），正在 `{pe.endpoint}` 上按序执行 {len(pe.commands)} 条受控运维命令...",
            False,
        )

        client = ReadOnlySSHClient(
            endpoint=pe.endpoint,
            username=pe.ssh_user,
            password=pe.ssh_password,
            default_port=self.config.default_ssh_port,
            connect_timeout=self.config.ssh_connect_timeout,
            command_timeout=self.config.ssh_command_timeout,
            audit_file=audit_file,
            max_calls=max(len(pe.commands) + 2, 10),
            deploy_mode=pe.deploy_mode,
        )

        results_md: list[str] = [
            f"### ✅ 受控运维命令执行结果（任务码：`{pe.code}` ｜ 环境：`{pe.endpoint}`）",
            f"- **确认执行人**：`{operator or '未知'}` ｜ **审计日志**：`{audit_file.name}`",
            "",
        ]
        all_ok = True
        for idx, cmd in enumerate(pe.commands, 1):
            await send_stream(
                f"⏳ 正在执行第 {idx}/{len(pe.commands)} 条受控命令：\n`{cmd}`",
                False,
            )
            try:
                res = await asyncio.to_thread(
                    client.execute,
                    cmd,
                    pe.node,  # type: ignore[arg-type]
                    False,
                    pe.hops or None,
                    allow_controlled_write=True,
                    safe_write_dirs=safe_dirs,
                )
                status_icon = "✅" if res.exit_code == 0 else "❌"
                results_md.append(f"#### {idx}. {status_icon} `{cmd}`（退出码 `{res.exit_code}`）")
                if res.stdout.strip():
                    out_preview = res.stdout.strip()[:1500]
                    results_md.append(f"```text\n{out_preview}\n```")
                if res.stderr.strip():
                    err_preview = res.stderr.strip()[:800]
                    results_md.append(f"**stderr**：\n```text\n{err_preview}\n```")
                if res.exit_code != 0:
                    all_ok = False
                    results_md.append(f"> ⚠️ 第 {idx} 条命令返回非零退出码，已中止后续命令执行。")
                    break
            except Exception as exc:
                all_ok = False
                results_md.append(f"#### {idx}. ❌ `{cmd}`\n- 执行异常：`{exc}`")
                results_md.append(f"> ⚠️ 第 {idx} 条命令执行异常，已中止后续命令执行。")
                break

        if not all_ok:
            results_md[0] = f"### ⚠️ 受控运维命令执行中断（任务码：`{pe.code}` ｜ 环境：`{pe.endpoint}`）"
        await send_stream("\n".join(results_md), True)

    async def process_wecom_message(
        self,
        msg: IncomingWeComMessage,
        send_stream: StreamCallback,
    ) -> None:
        """统一处理企业微信入站消息：第一时间下载并解密附带/引用的加密截图，再交给核心会话编排。"""
        saved_images: list[str] = []
        if msg.images:
            img_dir = self.project_root / "logs" / "images"
            for img in msg.images[:6]:
                try:
                    p = await asyncio.to_thread(download_and_decrypt_image, img, img_dir)
                    saved_images.append(str(p))
                    logger.info("已下载并解密企微截图 (%s): %s", img.source, p.name)
                except Exception as exc:
                    logger.warning("企微截图下载/解密失败 (%s): %s", img.source, exc)

        await self.process_message(
            session_key=msg.session_key,
            raw_text=msg.text,
            send_stream=send_stream,
            target_chatid=msg.target_chatid,
            chattype=msg.chattype,
            operator=msg.userid,
            image_paths=saved_images,
            quoted_text=msg.quoted_text,
        )

    async def process_message(
        self,
        session_key: str,
        raw_text: str,
        send_stream: StreamCallback,
        target_chatid: str = "",
        chattype: str = "single",
        operator: str = "",
        image_paths: list[str] | None = None,
        quoted_text: str = "",
    ) -> None:
        # 1. 优先处理 /stop、/hint、/steer 及运行中自动引导
        running_reply = self._handle_running_control(session_key, raw_text)
        if running_reply is not None:
            await send_stream(running_reply, True)
            return

        # 2. 处理动态切换 / 查询 / 拉取指令（支持 `/resume <id> 下载文档 md` / `/fetch <id> 下载文档 md` 一步直达）
        ctrl_reply = self._handle_control_command(session_key, raw_text)
        if ctrl_reply is not None:
            if ctrl_reply.startswith("__CHAIN_DOWNLOAD__:"):
                chained_fmt = ctrl_reply.split(":", 1)[1].strip().lower() or "docx"
                action, payload = "download_doc", chained_fmt
            else:
                await send_stream(ctrl_reply, True)
                return
        else:
            # 2.5 若附带了截图且纯文本中未写明 IP，先做一次快速本地离线 OCR 预提取（<1s，失败/多机时无缝交由多模态 AI 看图识别）
            ocr_endpoints: list[str] = []
            if image_paths and not ENDPOINT_RE.search(raw_text or ""):
                try:
                    ocr_res = await asyncio.to_thread(extract_env_from_images, image_paths)
                    ocr_endpoints = ocr_res.all_endpoints
                    if ocr_endpoints:
                        logger.info("离线 OCR 从附带截图提取到候选地址: %s", ocr_endpoints)
                except Exception as exc:
                    logger.debug("离线 OCR 预提取跳过: %s", exc)

            # 3. 解析触发条件 / 追问 / 归档确认 / 重置 / 按需下载离线文档 / 浏览已归档问题
            action, payload = self.sessions.handle_incoming(
                session_key,
                raw_text,
                image_paths=image_paths,
                quoted_text=quoted_text,
                ocr_endpoints=ocr_endpoints,
            )

        if action == "exec_confirmed" and isinstance(payload, PendingExec):
            await self._run_confirmed_exec(payload, send_stream=send_stream, operator=operator or session_key)
            return

        if action == "download_archive":
            idx = int(str(payload or "0"))
            doc = self.kb.get_doc_by_index(idx, refresh=True)
            if doc is None:
                await send_stream(f"未找到编号为 `{idx}` 的归档问题，请先回复 **`查看已归档`** 查看最新编号。", True)
                return
            if doc.path.suffix.lower() in {".docx", ".pdf", ".doc", ".xlsx", ".xls", ".pptx", ".ppt"} and doc.path.exists():
                file_to_send = doc.path
            else:
                export_dir = self.project_root / "logs" / "reports"
                export_dir.mkdir(parents=True, exist_ok=True)
                docx_path = export_dir / f"archive_{idx}_{doc.path.stem}.docx"
                file_to_send = await asyncio.to_thread(export_markdown_to_docx, doc.content, docx_path)

            if self.wecom_client is not None and target_chatid:
                try:
                    await send_stream(f"⏳ 正在上传归档文档 `{file_to_send.name}`...", False)
                    await self.wecom_client.send_proactive_file(
                        chatid=target_chatid,
                        chattype=chattype,
                        file_path=file_to_send,
                    )
                    await send_stream(
                        f"✅ 归档文档 **#{idx} `{file_to_send.name}`** 已发送到当前对话，请直接点击预览或下载。",
                        True,
                    )
                except Exception as exc:
                    logger.exception("推送归档文档到企微失败: %s", exc)
                    await send_stream(f"⚠️ 企微文件推送失败（`{exc}`），本地路径：`{file_to_send}`", True)
            else:
                await send_stream(f"✅ 归档文档已准备就绪：`{file_to_send}`", True)
            return

        if action == "download_doc":
            fmt = str(payload or "docx").lower()
            title, md_path, md_content = self.sessions.get_last_detail_report(session_key)
            if not md_content:
                await send_stream("当前会话暂无可导出的排查报告内容，请先发起一次排查。", True)
                return
            if md_path is None or not md_path.exists():
                md_path = save_detail_report(
                    self.project_root,
                    title=title,
                    trace_id="export",
                    full_markdown=md_content,
                )
            if fmt == "md":
                file_to_send = md_path
            else:
                docx_path = md_path.with_suffix(".docx")
                file_to_send = await asyncio.to_thread(export_markdown_to_docx, md_content, docx_path)

            if self.wecom_client is not None and target_chatid:
                try:
                    await send_stream(f"⏳ 正在生成并上传离线文档 `{file_to_send.name}`...", False)
                    await self.wecom_client.send_proactive_file(
                        chatid=target_chatid,
                        chattype=chattype,
                        file_path=file_to_send,
                    )
                    await send_stream(
                        f"✅ 离线完整报告文档 **`{file_to_send.name}`** 已发送到当前对话，请直接点击预览或下载。",
                        True,
                    )
                except Exception as exc:
                    logger.exception("推送离线文档到企微失败: %s", exc)
                    await send_stream(
                        f"⚠️ 企微文件推送失败（`{exc}`）。\n"
                        f"- 离线文档已生成在本机：`{file_to_send}`\n"
                        f"- 你也可以直接回复 **`查看详情`** 在聊天内查看完整报告。",
                        True,
                    )
            else:
                await send_stream(f"✅ 离线完整报告文档已生成：`{file_to_send}`", True)
            return

        if action in {"reset", "archive_saved", "need_more_info"}:
            assert isinstance(payload, str)
            await send_stream(payload, True)
            return

        assert isinstance(payload, IssueRequest)
        current_req: IssueRequest = payload
        title_seed = (
            f"{'-'.join(current_req.modules[:2])}_{current_req.problem}"
            if current_req.modules
            else current_req.problem
        )

        # 支持：正常排查 + /steer 立即转向 + /hint 本轮结束后自动无缝接力
        while True:
            trace_id, audit_file = create_trace_and_audit_file(self.project_root)
            started_ts = time.time()
            used_backend = self.registry.active_backend
            used_model = self.registry.active_model
            ctrl = RunningTaskControl(session_key=session_key, req=current_req)
            self._running_controls[session_key] = ctrl

            # 全局并发上限控制（超出上限时自动排队，且排队期间支持 /stop 取消）
            if self._concurrency_sem.locked():
                self._queued_count += 1
                pos = self._queued_count
                await send_stream(
                    f"⏳ 当前已有 {self._active_count}/{self.config.max_concurrent_tasks} 个排查任务并发运行中，"
                    f"你的请求已自动排队（当前排第 {pos} 位），空闲后将自动开始...\n"
                    f"> 排队期间可发送 `/stop` 取消本次请求。",
                    False,
                )
                wait_task = asyncio.create_task(self._concurrency_sem.acquire())
                ctrl.task = wait_task
                try:
                    await wait_task
                except asyncio.CancelledError:
                    self._queued_count = max(0, self._queued_count - 1)
                    if self._running_controls.get(session_key) is ctrl:
                        self._running_controls.pop(session_key, None)
                    if ctrl.stopped_by_user:
                        await send_stream("🛑 已取消排队中的排查请求。", True)
                        return
                    raise
                self._queued_count = max(0, self._queued_count - 1)
            else:
                await self._concurrency_sem.acquire()

            self._active_count += 1
            await send_stream(
                f"⏳ 已收到完整信息，正在通过 `{used_backend}`（模型：`{used_model or '默认'}`）初始化只读排查..."
                f"\n> 运行中可发送 `/stop` 停止、`/hint <线索>` 不中断引导、`/steer <方向>` 立即转向。",
                False,
            )

            created_conv_id: str | None = None

            def on_conv_created(conv_id: str) -> None:
                nonlocal created_conv_id
                created_conv_id = conv_id
                if target_chatid:
                    self.pending_store.add(
                        PendingTask(
                            conv_id=conv_id,
                            chatid=target_chatid,
                            chattype=chattype,
                            session_key=session_key,
                            title=title_seed,
                            created_at=started_ts,
                            trace_id=trace_id,
                            audit_file=str(audit_file),
                            operator=operator or session_key,
                            endpoint=current_req.endpoint,
                            backend=used_backend,
                            model=used_model,
                        )
                    )
                    logger.info("已登记持久化排查任务 conv_id=%s -> %s", conv_id[:8], target_chatid)

            async def on_progress(partial_text: str) -> None:
                try:
                    await send_stream(partial_text, False)
                except Exception as exc:
                    logger.warning("流式进度推送失败（已保留后台任务等待重连推送）: %s", exc)

            def on_codex_session(sid: str) -> None:
                self.sessions.save_codex_session(session_key, current_req, sid)
                logger.info("已持久化 Codex 原生会话 session_id=%s（支持无损 resume 续聊）", sid[:8])

            stage_timings: dict[str, float] = {}
            if not current_req.endpoint and current_req.image_paths:
                await send_stream(
                    f"🖼️ 已检测到 {len(current_req.image_paths)} 张现场截图（环境 IP 待从截图识别），"
                    f"已自动放行并交由后台 `{used_backend}` 看图提取目标服务器地址后开展只读排查..."
                    f"\n> 运行中可发送 `/stop` 停止、`/hint <线索>` 不中断引导、`/steer <方向>` 立即转向。",
                    False,
                )
            elif not current_req.followup_question and used_backend != "dry_run" and not current_req.preflight_snapshot and current_req.endpoint:
                await send_stream(
                    f"🔍 正在并发执行首轮只读体检（资源/进程/版本/FATAL/最新日志，预计 3~6s）..."
                    f"\n> 运行中可发送 `/stop` 停止、`/hint <线索>` 不中断引导、`/steer <方向>` 立即转向。",
                    False,
                )
                pf_t0 = time.monotonic()
                try:
                    snapshot, pf_stats = await run_preflight_triage(
                        current_req,
                        catalog=self.module_catalog,
                        audit_file=audit_file,
                    )
                    current_req.preflight_snapshot = snapshot
                    stage_timings["preflight"] = round(time.monotonic() - pf_t0, 2)
                    logger.info(
                        "首轮只读体检完成: ok=%s/%s elapsed=%.2fs",
                        pf_stats.get("ok", 0),
                        pf_stats.get("total", 0),
                        stage_timings["preflight"],
                    )
                except Exception as exc:
                    logger.warning("首轮只读体检异常（已降级跳过）: %s", exc)

            run_task = asyncio.create_task(
                self.registry.troubleshoot(
                    current_req,
                    on_progress=on_progress,
                    audit_file=audit_file,
                    pop_guidance=ctrl.pop_guidance,
                    on_conv_created=on_conv_created,
                    on_codex_session=on_codex_session,
                    stage_timings=stage_timings,
                )
            )
            ctrl.task = run_task

            try:
                report = await run_task
            except asyncio.CancelledError:
                if created_conv_id:
                    self.pending_store.remove(created_conv_id)

                duration_s = max(1, int(time.time() - started_ts))
                record_run_metric(
                    self.project_root,
                    trace_id=trace_id,
                    backend=used_backend,
                    model=used_model,
                    endpoint=current_req.endpoint,
                    modules=current_req.modules,
                    problem=current_req.problem,
                    is_followup=bool(current_req.followup_question),
                    status="stopped",
                    total_seconds=time.time() - started_ts,
                    audit_file=audit_file,
                    stage_timings=stage_timings,
                )
                audit_section = format_audit_section(
                    audit_file,
                    trace_id=trace_id,
                    operator=operator or session_key,
                    endpoint=current_req.endpoint,
                    backend=used_backend,
                    model=used_model,
                    duration_seconds=duration_s,
                )

                # 如果是 /steer 立即转向：用新方向开启下一轮排查
                if ctrl.steer_target:
                    new_dir = ctrl.steer_target
                    self._running_controls.pop(session_key, None)
                    steer_cmds = [
                        redact_sensitive_command(e.command)
                        for e in load_audit_entries(audit_file)
                        if e.status != "BLOCKED"
                    ]
                    current_req = IssueRequest(
                        endpoint=current_req.endpoint,
                        ssh_user=current_req.ssh_user,
                        ssh_password=current_req.ssh_password,
                        deploy_mode=detect_deploy_mode(new_dir, current=current_req.deploy_mode),
                        modules=list(current_req.modules),
                        modules_inferred=current_req.modules_inferred,
                        device_or_point=current_req.device_or_point,
                        problem=current_req.problem,
                        requirement="按用户转向指令重新定向只读排查",
                        extra_notes=list(current_req.extra_notes),
                        raw_messages=list(current_req.raw_messages),
                        kb_hits=list(current_req.kb_hits),
                        followup_question=f"【用户立即转向的新方向】{new_dir}",
                        previous_report=f"上一轮排查被用户主动转向中止。\n{audit_section}",
                        followup_round=current_req.followup_round + 1,
                        codex_session_id=current_req.codex_session_id,
                        previous_conv_id=created_conv_id or current_req.previous_conv_id,
                        previous_commands=(list(current_req.previous_commands) + steer_cmds)[-40:],
                    )
                    continue

                # 如果是 /stop 主动停止：优雅封存气泡并附上截至目前的审计记录
                if ctrl.stopped_by_user:
                    self._running_controls.pop(session_key, None)
                    await send_stream(
                        f"🛑 **本次排查已按你的指令停止**（环境：`{current_req.endpoint}`）。\n\n{audit_section}",
                        True,
                    )
                    return
                raise
            finally:
                self._active_count = max(0, self._active_count - 1)
                self._concurrency_sem.release()
                if self._running_controls.get(session_key) is ctrl:
                    self._running_controls.pop(session_key, None)

            # 正常完成一轮排查
            total_elapsed = time.time() - started_ts
            duration_s = max(1, int(total_elapsed))
            record_run_metric(
                self.project_root,
                trace_id=trace_id,
                backend=used_backend,
                model=used_model,
                endpoint=current_req.endpoint,
                modules=current_req.modules,
                problem=current_req.problem,
                is_followup=bool(current_req.followup_question),
                status="ok",
                total_seconds=total_elapsed,
                audit_file=audit_file,
                stage_timings=stage_timings,
                report_chars=len(report),
            )
            archive_title = extract_archive_title(report, fallback=title_seed)
            real_identity = extract_real_machine_identity(
                preflight_snapshot=current_req.preflight_snapshot,
                report_text=report,
                problem=current_req.problem,
                title=archive_title,
                endpoint=current_req.endpoint,
                deploy_mode=current_req.deploy_mode,
                modules=current_req.modules,
            )
            display_endpoint = (
                real_identity.machine_key
                if (is_jump_host_endpoint(current_req.endpoint) and real_identity.has_real_machine_info)
                else (real_identity.machine_key if not current_req.endpoint else current_req.endpoint)
            )
            env_tag_line = format_env_tag_block(real_identity, title=archive_title)

            audit_section = format_audit_section(
                audit_file,
                trace_id=trace_id,
                operator=operator or session_key,
                endpoint=display_endpoint,
                backend=used_backend,
                model=used_model,
                duration_seconds=duration_s,
            )
            full_report_with_audit = (
                f"{env_tag_line}\n\n{report}\n\n{audit_section}" if env_tag_line else f"{report}\n\n{audit_section}"
            )
            detail_path = save_detail_report(
                self.project_root,
                title=archive_title,
                trace_id=trace_id,
                full_markdown=full_report_with_audit,
            )
            if real_identity.has_real_machine_info:
                self.env_registry.record_issue(
                    real_identity,
                    title=archive_title,
                    problem=current_req.problem,
                    modules=current_req.modules,
                    report_path=str(detail_path),
                    trace_id=trace_id,
                )

            executed_cmds = [
                redact_sensitive_command(e.command)
                for e in load_audit_entries(audit_file)
                if e.status != "BLOCKED"
            ]
            self.sessions.record_completed(
                session_key,
                current_req,
                report,
                last_conv_id=created_conv_id or "",
                last_commands=executed_cmds,
                last_detail_path=str(detail_path),
            )
            self.sessions.set_pending_archive(
                session_key,
                title=archive_title,
                markdown_content=full_report_with_audit,
                modules=current_req.modules,
                problem=current_req.problem,
                audit_file=str(audit_file),
            )

            if created_conv_id:
                self.pending_store.remove(created_conv_id)

            brief_reply = format_wecom_brief_reply(
                report=report,
                endpoint=display_endpoint,
                modules=current_req.modules,
                detail_path=detail_path,
                audit_file=audit_file,
                duration_seconds=duration_s,
                is_followup=bool(current_req.followup_question),
                followup_round=current_req.followup_round,
                conv_id=created_conv_id or current_req.previous_conv_id,
            )
            if env_tag_line:
                brief_reply = f"{env_tag_line}\n\n{brief_reply}"

            # 若 AI 报告中包含 ```ops-exec``` 受控命令建议，校验通过后自动挂载人工二次确认卡片
            suggested_cmds = extract_ops_exec_commands(report)
            if suggested_cmds:
                safe_dirs = parse_safe_write_dirs(self.config.safe_write_dirs)
                valid_suggested: list[str] = []
                for sc in suggested_cmds:
                    try:
                        valid_suggested.append(validate_controlled_write_command(sc, safe_dirs=safe_dirs))
                    except ReadOnlyCommandError:
                        continue
                if valid_suggested:
                    pe = self.sessions.set_pending_exec(
                        session_key,
                        endpoint=current_req.endpoint,
                        ssh_user=current_req.ssh_user,
                        ssh_password=current_req.ssh_password,
                        commands=valid_suggested,
                        deploy_mode=current_req.deploy_mode,
                        source_desc="AI 排查建议",
                    )
                    brief_reply += "\n\n---\n" + self._format_exec_confirm_card(pe, safe_dirs)

            # 检查是否有外部后端（codex / local_ls）尚未消费的 /hint 引导线索 -> 自动无缝接力！
            remaining_hints = ctrl.pop_guidance()
            if remaining_hints:
                merged_hints = "；".join(remaining_hints)
                await send_stream(
                    f"{brief_reply}\n\n---\n"
                    f"💡 本轮排查已完成，正在自动带着你刚刚补充的线索继续无缝深挖：\n> {merged_hints}",
                    False,
                )
                current_req = IssueRequest(
                    endpoint=current_req.endpoint,
                    ssh_user=current_req.ssh_user,
                    ssh_password=current_req.ssh_password,
                    deploy_mode=detect_deploy_mode(merged_hints, current=current_req.deploy_mode),
                    modules=list(current_req.modules),
                    modules_inferred=current_req.modules_inferred,
                    device_or_point=current_req.device_or_point,
                    problem=current_req.problem,
                    requirement="按用户运行中补充的引导线索继续只读深挖",
                    extra_notes=list(current_req.extra_notes),
                    raw_messages=list(current_req.raw_messages),
                    kb_hits=list(current_req.kb_hits),
                    followup_question=merged_hints,
                    previous_report=report[:5000],
                    followup_round=current_req.followup_round + 1,
                    codex_session_id=current_req.codex_session_id,
                    previous_conv_id=created_conv_id or current_req.previous_conv_id,
                    previous_commands=(list(current_req.previous_commands) + executed_cmds)[-40:],
                )
                continue

            await send_stream(brief_reply, True)
            return

    async def recover_pending_tasks(self, client: WeComAIBotClient) -> None:
        """重启或断网重连后，自动接管所有未完成任务并在完成后主动推送到企微。"""
        tasks = self.pending_store.list_all()
        if not tasks:
            return
        logger.info("检测到 %d 个待恢复的排查任务，开始后台监听并准备主动推送...", len(tasks))
        for task in tasks:
            if task.conv_id in self._active_recovery_ids:
                continue
            self._active_recovery_ids.add(task.conv_id)
            asyncio.create_task(self._watch_and_push(client, task))

    async def _watch_and_push(self, client: WeComAIBotClient, task: PendingTask) -> None:
        try:
            local_ls = self.registry.get_local_ls_backend()
            logger.info("正在接管恢复任务 conv_id=%s (%s)", task.conv_id[:8], task.title)
            report = await local_ls.wait_for_conversation(
                conv_id=task.conv_id,
                header="",
                on_progress=None,
                max_wait_seconds=1200,
            )
            duration_s = max(1, int(time.time() - task.created_at))
            audit_section = format_audit_section(
                task.audit_file or None,
                trace_id=task.trace_id or f"rec_{task.conv_id[:8]}",
                operator=task.operator or task.session_key,
                endpoint=task.endpoint or "见报告",
                backend=task.backend or "local_ls",
                model=task.model,
                duration_seconds=duration_s,
            )
            full_report_with_audit = f"{report}\n\n{audit_section}"
            self.sessions.set_pending_archive(
                task.session_key,
                title=task.title,
                markdown_content=full_report_with_audit,
                problem=task.title,
                audit_file=task.audit_file,
            )
            push_body = (
                f"### 排查完成自动补发（会话 `{task.conv_id[:8]}`）\n\n"
                f"{full_report_with_audit}\n\n"
                f"---\n"
                f"> 如确认本次排查结论无误，回复 **确认归档** 即可将报告（含审计记录）保存至 `线上问题处理记录` 目录。"
            )
            await client.send_proactive_markdown(
                chatid=task.chatid,
                chattype=task.chattype,
                content=push_body,
            )
            self.pending_store.remove(task.conv_id)
            logger.info("恢复任务 conv_id=%s 已主动推送完成并清理。", task.conv_id[:8])
        except Exception as exc:
            logger.exception("恢复任务 conv_id=%s 推送失败（将保留等待下次重连）: %s", task.conv_id[:8], exc)
        finally:
            self._active_recovery_ids.discard(task.conv_id)


async def run_cli_mode(service: OpsBotService) -> None:
    """本机命令行模拟对话，无需配置企微即可联调全流程。"""
    print("=== 企微只读运维助手 - 本机 CLI 调试模式 ===")
    print("提示：支持多行输入，输入单独一行 `END` 发送；支持 `/status` `/use` `/model` `/reload` `/fetch` `/stop` `/hint` `/steer`；输入 `exit` 退出。\n")

    session_key = "cli:local"
    while True:
        print("请输入消息（多行以单独一行 END 结束）：")
        lines: list[str] = []
        while True:
            try:
                line = input()
            except EOFError:
                return
            if line.strip().lower() == "exit" and not lines:
                return
            if line.strip() == "END":
                break
            lines.append(line)

        text = "\n".join(lines).strip()
        if not text:
            continue

        async def cli_stream(content: str, finish: bool) -> None:
            if finish:
                print("\n[机器人最终回复]\n" + content + "\n" + "=" * 50 + "\n")
            else:
                print("[进度更新] " + content.splitlines()[0])

        await service.process_message(session_key, text, cli_stream)


async def run_wecom_mode(config: AppConfig, service: OpsBotService) -> None:
    client = WeComAIBotClient(
        bot_id=config.wecom_bot_id,
        secret=config.wecom_bot_secret,
        ws_url=config.wecom_ws_url,
        heartbeat_interval=config.wecom_heartbeat_interval,
    )
    service.wecom_client = client

    async def on_wecom_msg(msg: IncomingWeComMessage, send_stream: StreamCallback) -> None:
        logger.info(
            "收到企微消息 [%s] from=%s (imgs=%d): %s",
            msg.session_key,
            msg.userid,
            len(msg.images),
            msg.text[:80],
        )
        await service.process_wecom_message(msg, send_stream)

    async def on_connected() -> None:
        await asyncio.sleep(1.5)
        await service.recover_pending_tasks(client)

    await client.run_forever(on_wecom_msg, on_connected=on_connected)


def _resolve_project_root() -> Path:
    env_root = os.getenv("WECOM_OPS_BOT_ROOT", "").strip()
    if env_root:
        return Path(env_root)
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        if (exe_dir / ".env").exists():
            return exe_dir
        default_proj = Path(r"D:\project\antigravity\wecom-ops-bot")
        if default_proj.exists():
            return default_proj
        return exe_dir
    return Path(__file__).resolve().parents[2]


def main() -> None:
    parser = argparse.ArgumentParser(description="企业微信智能机器人 × 多后端只读运维助手")
    parser.add_argument("--cli", action="store_true", help="启动本机 CLI 模拟调试模式")
    parser.add_argument("--env", default=".env", help="环境变量文件路径，默认 .env")
    args = parser.parse_args()

    project_root = _resolve_project_root()
    env_path = Path(args.env)
    if not env_path.is_absolute():
        env_path = project_root / env_path

    config = AppConfig.from_env(env_path if env_path.exists() else None)
    service = OpsBotService(config=config, project_root=project_root, env_path=env_path)

    if args.cli:
        asyncio.run(run_cli_mode(service))
    else:
        asyncio.run(run_wecom_mode(config, service))


if __name__ == "__main__":
    main()
