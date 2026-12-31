"""消息解析、触发条件校验与多轮补全会话管理（方案 C）。

触发排查必须满足：
1. 环境信息（必填，如 10.0.0.10:20010）
2. 问题 / 问题描述（必填，如 电量仪产生了告警）
3. 需求（明确为排查/定位问题，如 需求：排查定位问题）

可选项与自动补全：
- ssh 信息：未填时默认使用配置的 root / your_ssh_password
- 涉及模块：可空，为空时结合历史问题处理记录自动推断
- 涉及设备或测点：可空
- 主备模式：默认 single；若提及双机/主备则设为 dual（ssh master / ssh slave）
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from wecom_ops_bot.kb_manager import HistoryKBManager, SearchHit
from wecom_ops_bot.module_catalog import ModuleCatalog
from wecom_ops_bot.sop_manager import SOPManager

DeployMode = Literal["single", "dual", "multi", "cluster"]
VALID_DEPLOY_MODES = {"single", "dual", "multi", "cluster"}


def detect_deploy_mode(text: str, current: DeployMode = "single") -> DeployMode:
    """从消息文本自动识别部署形态（容器化集群 > 多机 > 双机 > 单机）。"""
    low = text.lower()
    if any(k in low for k in ("容器化", "容器集群", "k8s", "kubernetes", "docker集群", "集群", "pod", "容器")):
        return "cluster"
    if any(k in low for k in ("多机", "多节点", "跳板机", "多级跳转", "多跳")):
        return "multi"
    if any(k in low for k in ("双机", "主备", "master", "slave")):
        return "dual"
    return current

# 剥离企微群聊中的 @机器人（支持开头 @xxx，以及任意位置的中文机器人名 @问题排查助手-远程版，绝不误伤密码 your_ssh_password 或邮箱）
AT_PREFIX_RE = re.compile(r"^(?:@\S+\s*)+")
AT_CN_BOT_RE = re.compile(r"@[\u4e00-\u9fff][^\s，。,;；!?！？]*")
AT_TRAILING_RE = re.compile(r"(?:\s+@[^\s@]+)+$")
# IP 或 IP:Port 匹配
ENDPOINT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
# 测点 ID 典型模式（如 0_4171_1_1_0）
POINT_ID_RE = re.compile(r"\b\d+_\d+(?:_\d+){1,4}\b")

# 触发只读排查/查询意图关键词（用于未显式写“需求：”时的自动补全）
TROUBLESHOOT_INTENT_RE = re.compile(
    r"(排查|定位|分析|查一下|查下|查询|列出|列出来|统计|导出|汇总|核对|整理|确认|看看|看下|"
    r"原因|为啥|为什么|怎么回事|故障|异常|报错|告警|没有东西|没东西|打不开|不更新|失败|连不上|掉电|损坏|重启|卡死|超时)"
)
IMAGE_PLACEHOLDER_RE = re.compile(r"(?:\[图片\]|\[image\])", re.IGNORECASE)
_PATH_PREFIX_BLACKLIST = {
    "http", "https", "ftp", "ssh", "opt", "var", "etc", "usr", "home", "tmp", "log", "logs", "bin", "dev", "proc",
}
ARCHIVE_CONFIRM_RE = re.compile(r"^(?:确认归档|确认入库|保存文档|归档|入库|保存报告)(?:\s+(.+?))?[!！。.\s]*$")
ARCHIVE_APPEND_RE = re.compile(r"^(?:追加归档|追加|合并归档)[!！。.\s]*$")
ARCHIVE_NEW_RE = re.compile(r"^(?:新建归档|强制新建|独立归档)[!！。.\s]*$")
ARCHIVE_CANCEL_RE = re.compile(r"^(?:取消归档|不归档|放弃归档)[!！。.\s]*$")
EXEC_CONFIRM_RE = re.compile(r"^(?:确认执行|同意执行|执行确认)(?:\s+([A-Za-z0-9]{4,8}))?[!！。.\s]*$", re.IGNORECASE)
EXEC_CANCEL_RE = re.compile(r"^(?:取消执行|拒绝执行|放弃执行)[!！。.\s]*$", re.IGNORECASE)
RESET_CMD_RE = re.compile(r"^(?:重置|清空|重新开始|新问题|/reset|/clear|/new)[!！。.\s]*$", re.IGNORECASE)
VIEW_DETAIL_CMD_RE = re.compile(r"^(?:查看详情|详情|完整报告|看详情|展开详情|查看报告|/detail)[!！。.\s]*$", re.IGNORECASE)
DOWNLOAD_DOC_CMD_RE = re.compile(
    r"^(?:下载文档|导出文档|发文档|下载报告|导出报告|离线文档|/doc)(?:\s+(md|docx))?[!！。.\s]*$",
    re.IGNORECASE,
)
LIST_ARCHIVE_CMD_RE = re.compile(
    r"^(?:"
    r"(?:查看|列出|看看|查询)(?:所有|全部)?(?:已经|已)?归档(?:的)?(?:问题|记录|文档|列表)?"
    r"|(?:所有|全部)?(?:已经|已)归档(?:的)?(?:问题|记录|文档|列表)?"
    r"|归档(?:列表|记录|问题|文档)"
    r"|历史(?:归档|问题)(?:列表)?"
    r"|/kb|/archives|/history"
    r")(?:\s+(.+?))?[!！。.\s]*$",
    re.IGNORECASE,
)
DOWNLOAD_ARCHIVE_CMD_RE = re.compile(
    r"^(?:(?:下载|导出|发)归档|/kb\s+download)\s*#?(\d+)[!！。.\s]*$",
    re.IGNORECASE,
)
FOLLOWUP_PREFIX_RE = re.compile(r"^(?:追问|继续查|补充问)\s*[:：]?\s*", re.IGNORECASE)


@dataclass
class IssueRequest:
    """结构化问题定位请求（支持首次排查与基于上次结论的追问）。"""

    endpoint: str = ""
    ssh_user: str = ""
    ssh_password: str = ""
    deploy_mode: DeployMode = "single"
    modules: list[str] = field(default_factory=list)
    modules_inferred: bool = False
    matched_tag_hints: list[str] = field(default_factory=list)
    device_or_point: str = ""
    problem: str = ""
    requirement: str = ""
    extra_notes: list[str] = field(default_factory=list)
    raw_messages: list[str] = field(default_factory=list)
    kb_hits: list[SearchHit] = field(default_factory=list)
    # 追问上下文（首次排查为空）
    followup_question: str = ""
    previous_report: str = ""
    followup_round: int = 0
    codex_session_id: str = ""
    previous_conv_id: str = ""
    previous_commands: list[str] = field(default_factory=list)
    previous_detail_paths: list[str] = field(default_factory=list)
    case_dossier_path: str = ""
    previous_qa_history: list[str] = field(default_factory=list)
    preflight_snapshot: str = ""
    image_paths: list[str] = field(default_factory=list)
    endpoint_from_image: bool = False

    def missing_required_fields(self) -> list[str]:
        missing: list[str] = []
        # 放宽策略：若文字未直接给 IP，但用户已附带截图且描述了问题与排查意图，放行交由后台 AI 自动识图提取环境信息
        if not self.endpoint and not self.image_paths:
            missing.append("环境信息")
        if not self.problem:
            missing.append("问题")
        if not self.requirement or len(self.requirement.strip()) < 2:
            missing.append("需求")
        return missing

    def is_ready(self) -> bool:
        return len(self.missing_required_fields()) == 0


@dataclass
class PendingArchive:
    """等待用户确认入库的排查报告（支持相似度查重与共性命令自动提炼）。"""

    title: str
    markdown_content: str
    modules: list[str] = field(default_factory=list)
    problem: str = ""
    audit_file: str = ""
    similar_doc_path: str = ""
    similar_doc_title: str = ""
    similar_score: float = 0.0
    awaiting_dedup_choice: bool = False
    created_at: float = field(default_factory=time.time)


@dataclass
class CompletedContext:
    """最近一次已完成的排查上下文，用于支持多轮自然语言追问与 Codex 原生 resume。"""

    request: IssueRequest
    last_report: str
    round_count: int = 0
    codex_session_id: str = ""
    last_conv_id: str = ""
    last_commands: list[str] = field(default_factory=list)
    last_detail_path: str = ""
    detail_paths: list[str] = field(default_factory=list)
    case_dossier_path: str = ""
    qa_history: list[str] = field(default_factory=list)
    completed_at: float = field(default_factory=time.time)


@dataclass
class PendingExec:
    """等待人工在企微二次确认的受控写/导出运维命令批次（10 分钟有效）。"""

    code: str
    endpoint: str
    ssh_user: str
    ssh_password: str
    commands: list[str]
    deploy_mode: DeployMode = "single"
    node: str = "direct"
    hops: list[str] = field(default_factory=list)
    source_desc: str = ""
    created_at: float = field(default_factory=time.time)


@dataclass
class SessionState:
    """按群聊/私聊维度保存的短时会话状态。"""

    draft: IssueRequest = field(default_factory=IssueRequest)
    draft_updated_at: float = 0.0
    pending_archive: PendingArchive | None = None
    pending_exec: PendingExec | None = None
    last_completed: CompletedContext | None = None
    updated_at: float = field(default_factory=time.time)


def strip_at_mentions(text: str) -> str:
    cleaned = AT_PREFIX_RE.sub("", text.strip()).strip()
    cleaned = AT_CN_BOT_RE.sub("", cleaned).strip()
    cleaned = AT_TRAILING_RE.sub("", cleaned).strip()
    cleaned = IMAGE_PLACEHOLDER_RE.sub("", cleaned).strip()
    return cleaned


def _extract_inline_ssh_credentials(text: str) -> tuple[str, str]:
    """从自然语言自由文本中安全提取 SSH 凭据，如 `(root/your_ssh_password)`、`账号 root 密码 xxx`。"""
    if not text:
        return "", ""
    # 1. 优先匹配显式 账号/用户 + 密码
    u_match = re.search(r"(?:账号|用户|用户名|user)\s*[:：=]?\s*([A-Za-z_][A-Za-z0-9_.-]{1,24})", text, re.IGNORECASE)
    p_match = re.search(r"(?:密码|口令|pass|password)\s*[:：=]?\s*([^\s/，。,;；)）\]】]+)", text, re.IGNORECASE)
    if u_match and p_match:
        return u_match.group(1).strip(), p_match.group(1).strip()

    # 2. 匹配括号内的 user/pass（如 `(root/your_ssh_password)` 或 `（root / your_ssh_password）`）
    paren_match = re.search(
        r"[(\[（【]\s*([A-Za-z_][A-Za-z0-9_.-]{1,24})\s*/\s*([^\s/，。,;；)）\]】]{3,40})\s*[)\]）】]",
        text,
    )
    if paren_match:
        u, p = paren_match.group(1).strip(), paren_match.group(2).strip()
        if u.lower() not in _PATH_PREFIX_BLACKLIST:
            return u, p

    # 3. 匹配常见运维账号直接斜杠写法（如 `root/your_ssh_password`）
    common_match = re.search(
        r"(?<![A-Za-z0-9_/.-])(root|admin|ops|ubuntu|centos|xbrother)\s*/\s*([^\s/，。,;；)）\]】]{4,40})",
        text,
        re.IGNORECASE,
    )
    if common_match:
        return common_match.group(1).strip(), common_match.group(2).strip()

    return "", ""


def _extract_labeled_fields(text: str) -> tuple[dict[str, str], list[str]]:
    """解析 `字段名：值` 形式的结构化行，支持多行值，并将未预定义的自定义字段（如 `方案ID：...`）完整保留在 extra_notes 中。"""
    fields: dict[str, str] = {}
    extra_notes: list[str] = []
    label_map = {
        "环境信息": "endpoint",
        "环境入口": "endpoint",
        "环境": "endpoint",
        "地址": "endpoint",
        "ip": "endpoint",
        "ssh信息": "ssh",
        "ssh": "ssh",
        "主备": "deploy_mode",
        "主备切换": "deploy_mode",
        "部署模式": "deploy_mode",
        "涉及模块": "modules",
        "模块": "modules",
        "涉及设备或测点": "device_or_point",
        "设备或测点": "device_or_point",
        "测点": "device_or_point",
        "设备": "device_or_point",
        "问题描述": "problem",
        "问题": "problem",
        "现象": "problem",
        "需求": "requirement",
    }

    current_key: str | None = None
    multiline_keys = {"problem", "device_or_point", "requirement"}

    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("-*•· ")
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9_\u4e00-\u9fff\s]{1,16})\s*[:：]\s*(.*)$", line)
        if m:
            raw_key = re.sub(r"\s+", "", m.group(1)).lower()
            canonical = label_map.get(raw_key)
            if canonical:
                val = m.group(2).strip()
                current_key = canonical
                if val:
                    fields[canonical] = val
                continue
            # 未在 label_map 中的自定义字段（如 方案ID、接口、时间、现象补充 等）绝不丢弃！
            current_key = None
            extra_notes.append(line)
            continue

        # 未匹配到新字段标签，若是多行字段（如 `问题：\nD4-L103...`）则追加到当前字段
        if current_key in multiline_keys:
            prev = fields.get(current_key, "")
            fields[current_key] = f"{prev}\n{line}".strip() if prev else line
        else:
            extra_notes.append(line)

    return fields, extra_notes


def _parse_ssh_credentials(ssh_text: str) -> tuple[str, str]:
    """解析 `账号 root 密码 your_ssh_password` 或 `root / your_ssh_password`。"""
    user = ""
    password = ""
    u_match = re.search(r"(?:账号|用户|用户名|user)\s*[:：=]?\s*([^\s/]+)", ssh_text, re.IGNORECASE)
    p_match = re.search(r"(?:密码|口令|pass|password)\s*[:：=]?\s*([^\s/]+)", ssh_text, re.IGNORECASE)
    if u_match:
        user = u_match.group(1).strip()
    if p_match:
        password = p_match.group(1).strip()
    if not user and "/" in ssh_text:
        parts = [p.strip() for p in ssh_text.split("/", 1)]
        if len(parts) == 2:
            user, password = parts[0], parts[1]
    return user, password


def build_missing_info_template(draft: IssueRequest, default_user: str, default_password: str) -> str:
    """方案 C：信息不全时回复简短模板，仅列出必填项，并明确提示可自由附加其他条件。"""
    missing = draft.missing_required_fields()
    missing_str = "、".join(missing)

    env_val = draft.endpoint or "10.0.0.10:20010"
    prob_val = draft.problem or "（请描述故障现象或报错）"
    req_val = draft.requirement or "排查定位问题"

    # 若草稿中已识别出可选/自定义条件，一并回显让用户确认已保留
    extra_preview_lines: list[str] = []
    if draft.ssh_user or draft.ssh_password:
        extra_preview_lines.append(
            f"ssh 信息：账号 {draft.ssh_user or default_user} 密码 {draft.ssh_password or default_password}"
        )
    if draft.deploy_mode != "single":
        mode_labels = {"dual": "双机", "multi": "多机", "cluster": "容器化集群"}
        extra_preview_lines.append(f"部署模式：{mode_labels.get(draft.deploy_mode, draft.deploy_mode)}")
    if draft.modules:
        extra_preview_lines.append(f"涉及模块：{', '.join(draft.modules)}")
    if draft.device_or_point:
        extra_preview_lines.append(f"涉及设备或测点：{draft.device_or_point}")
    for note in draft.extra_notes:
        extra_preview_lines.append(note)
    if draft.image_paths:
        extra_preview_lines.append(f"已附带截图：{len(draft.image_paths)} 张（已自动保留）")

    extra_block = ("\n" + "\n".join(extra_preview_lines)) if extra_preview_lines else ""

    return (
        f"当前还缺少必填信息：**{missing_str}**，暂未触发环境定位。\n"
        f"请直接回复补充以下**必填项**（已识别的内容我已保留）：\n\n"
        f"```text\n"
        f"环境信息：{env_val}\n"
        f"问题：{prob_val}\n"
        f"需求：{req_val}{extra_block}\n"
        f"```\n"
        f"**可按需额外添加任意条件**（另起一行写 `条件名：内容` 即可，排查时会完整保留并优先参考）：\n"
        f"- 常用可选：`ssh 信息`（默认 `{default_user} / {default_password}`）、`涉及模块`（留空自动推断）、`涉及设备或测点`、`双机`/`多机`/`容器化集群`\n"
        f"- 自定义条件：如 `方案ID：...`、`时间范围：...`、`告警ID：...` 等；群聊带图排查请**右键引用截图再 `@我`**，或同框图文一起发送\n"
        f"> 注：排查全程严格只读，绝不修改环境内原有文件。"
    )


class SessionManager:
    """管理每个群/私聊的槽位收集、默认凭据填充、历史模块推断及归档确认。"""

    def __init__(
        self,
        kb: HistoryKBManager,
        default_ssh_user: str = "root",
        default_ssh_password: str = "your_ssh_password",
        session_ttl_seconds: int = 3600,
        followup_ttl_seconds: int = 86400,
        context_file: Path | None = None,
        sop_manager: SOPManager | None = None,
        module_catalog: ModuleCatalog | None = None,
    ) -> None:
        self.kb = kb
        self.default_ssh_user = default_ssh_user
        self.default_ssh_password = default_ssh_password
        self.session_ttl_seconds = session_ttl_seconds
        self.followup_ttl_seconds = followup_ttl_seconds
        self.context_file = Path(context_file) if context_file else None
        self.sop_manager = sop_manager
        self.module_catalog = module_catalog
        self._sessions: dict[str, SessionState] = {}
        self._load_persisted_contexts()

    def _load_persisted_contexts(self) -> None:
        if not self.context_file or not self.context_file.exists():
            return
        try:
            raw = json.loads(self.context_file.read_text(encoding="utf-8"))
        except Exception:
            return
        now = time.time()
        for session_key, item in raw.items():
            completed_at = float(item.get("completed_at", 0))
            if (now - completed_at) > self.followup_ttl_seconds:
                continue
            req_data = item.get("request") or {}
            base_req = IssueRequest(
                endpoint=str(req_data.get("endpoint", "")),
                ssh_user=str(req_data.get("ssh_user", self.default_ssh_user)),
                ssh_password=str(req_data.get("ssh_password", self.default_ssh_password)),
                deploy_mode=req_data.get("deploy_mode") if req_data.get("deploy_mode") in VALID_DEPLOY_MODES else "single",
                modules=list(req_data.get("modules") or []),
                modules_inferred=bool(req_data.get("modules_inferred", False)),
                device_or_point=str(req_data.get("device_or_point", "")),
                problem=str(req_data.get("problem", "")),
                requirement=str(req_data.get("requirement", "排查定位问题")),
                extra_notes=list(req_data.get("extra_notes") or []),
                raw_messages=list(req_data.get("raw_messages") or []),
            )
            state = SessionState(
                last_completed=CompletedContext(
                    request=base_req,
                    last_report=str(item.get("last_report", "")),
                    round_count=int(item.get("round_count", 0)),
                    codex_session_id=str(item.get("codex_session_id", "")),
                    last_conv_id=str(item.get("last_conv_id", "")),
                    last_commands=list(item.get("last_commands") or []),
                    last_detail_path=str(item.get("last_detail_path", "")),
                    detail_paths=list(item.get("detail_paths") or []),
                    case_dossier_path=str(item.get("case_dossier_path", "")),
                    qa_history=list(item.get("qa_history") or []),
                    completed_at=completed_at,
                ),
                updated_at=completed_at,
            )
            self._sessions[session_key] = state

    def _save_persisted_contexts(self) -> None:
        if not self.context_file:
            return
        now = time.time()
        payload: dict[str, dict] = {}
        for session_key, state in self._sessions.items():
            ctx = state.last_completed
            if ctx is None or (now - ctx.completed_at) > self.followup_ttl_seconds:
                continue
            payload[session_key] = {
                "completed_at": ctx.completed_at,
                "round_count": ctx.round_count,
                "codex_session_id": ctx.codex_session_id,
                "last_conv_id": ctx.last_conv_id,
                "last_commands": list(ctx.last_commands),
                "last_detail_path": ctx.last_detail_path,
                "detail_paths": list(ctx.detail_paths),
                "case_dossier_path": ctx.case_dossier_path,
                "qa_history": list(ctx.qa_history),
                "last_report": ctx.last_report,
                "request": {
                    "endpoint": ctx.request.endpoint,
                    "ssh_user": ctx.request.ssh_user,
                    "ssh_password": ctx.request.ssh_password,
                    "deploy_mode": ctx.request.deploy_mode,
                    "modules": ctx.request.modules,
                    "modules_inferred": ctx.request.modules_inferred,
                    "device_or_point": ctx.request.device_or_point,
                    "problem": ctx.request.problem,
                    "requirement": ctx.request.requirement,
                    "extra_notes": list(ctx.request.extra_notes),
                    "raw_messages": list(ctx.request.raw_messages),
                },
            }
        try:
            self.context_file.parent.mkdir(parents=True, exist_ok=True)
            self.context_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _get_session(self, session_key: str) -> SessionState:
        now = time.time()
        state = self._sessions.get(session_key)
        if state is None:
            state = SessionState(updated_at=now)
            self._sessions[session_key] = state
            return state
        # 草稿单独按短 TTL 清理，绝不误删仍在 24h 有效期内的追问上下文
        if state.draft_updated_at and (now - state.draft_updated_at) > self.session_ttl_seconds:
            state.draft = IssueRequest()
            state.draft_updated_at = 0.0
        if state.last_completed is not None and (now - state.last_completed.completed_at) > self.followup_ttl_seconds:
            state.last_completed = None
        state.updated_at = now
        return state

    def reset_session(self, session_key: str) -> None:
        self._sessions.pop(session_key, None)
        self._save_persisted_contexts()

    def set_pending_archive(
        self,
        session_key: str,
        title: str,
        markdown_content: str,
        modules: list[str] | None = None,
        problem: str = "",
        audit_file: str = "",
    ) -> None:
        state = self._get_session(session_key)
        state.pending_archive = PendingArchive(
            title=title,
            markdown_content=markdown_content,
            modules=list(modules or []),
            problem=problem,
            audit_file=audit_file,
        )

    def set_pending_exec(
        self,
        session_key: str,
        *,
        endpoint: str,
        ssh_user: str,
        ssh_password: str,
        commands: list[str],
        deploy_mode: DeployMode = "single",
        node: str = "direct",
        hops: list[str] | None = None,
        source_desc: str = "",
    ) -> PendingExec:
        import uuid

        code = uuid.uuid4().hex[:4].upper()
        pe = PendingExec(
            code=code,
            endpoint=endpoint,
            ssh_user=ssh_user or self.default_ssh_user,
            ssh_password=ssh_password or self.default_ssh_password,
            commands=list(commands),
            deploy_mode=deploy_mode,
            node=node,
            hops=list(hops or []),
            source_desc=source_desc,
        )
        state = self._get_session(session_key)
        state.pending_exec = pe
        return pe

    def get_active_endpoint_creds(self, session_key: str) -> tuple[str, str, str, DeployMode] | None:
        """获取当前会话最近一次排查的环境入口与 SSH 凭据（供 /exec 沿用）。"""
        state = self._get_session(session_key)
        if state.last_completed is not None and state.last_completed.request.endpoint:
            r = state.last_completed.request
            return r.endpoint, r.ssh_user, r.ssh_password, r.deploy_mode
        if state.draft.endpoint:
            d = state.draft
            return d.endpoint, d.ssh_user or self.default_ssh_user, d.ssh_password or self.default_ssh_password, d.deploy_mode
        return None

    def _finalize_archive_with_sop(self, pending: PendingArchive, saved_path: Path, mode_label: str) -> str:
        kb_url = getattr(self.kb, "kb_url", "")
        if kb_url:
            msg = f"✅ 已{mode_label}到 WeKnora 知识库：\n- 文档：`{saved_path}`\n- 知识库：{kb_url}"
        else:
            msg = f"✅ 已{mode_label}到：\n`{saved_path}`"
        if self.sop_manager and pending.audit_file:
            new_cmds = self.sop_manager.extract_and_merge_from_audit(
                audit_file=pending.audit_file,
                modules=pending.modules,
                problem=pending.problem or pending.title,
            )
            if new_cmds:
                cmd_lines = "\n".join(f"- `{c}`" for c in new_cmds)
                msg += f"\n\n📌 已自动从本次审计中提炼 **{len(new_cmds)} 条**共性只读命令沉淀至 `sop_checklist.md`：\n{cmd_lines}"
        return msg

    def save_codex_session(self, session_key: str, req: IssueRequest, codex_session_id: str) -> None:
        """Codex 启动拿到 session_id 后立即持久化，即使中途超时也能原生 resume 续查。"""
        if not codex_session_id:
            return
        req.codex_session_id = codex_session_id
        state = self._get_session(session_key)
        if state.last_completed is not None:
            state.last_completed.codex_session_id = codex_session_id
            state.last_completed.completed_at = time.time()
        else:
            state.last_completed = CompletedContext(
                request=IssueRequest(
                    endpoint=req.endpoint,
                    ssh_user=req.ssh_user,
                    ssh_password=req.ssh_password,
                    deploy_mode=req.deploy_mode,
                    modules=list(req.modules),
                    modules_inferred=req.modules_inferred,
                    device_or_point=req.device_or_point,
                    problem=req.problem,
                    requirement=req.requirement,
                    extra_notes=list(req.extra_notes),
                    raw_messages=list(req.raw_messages),
                    kb_hits=list(req.kb_hits),
                    codex_session_id=codex_session_id,
                ),
                last_report="（上一轮 Codex 排查尚未完整结束，可通过原生会话继续衔接）",
                round_count=req.followup_round,
                codex_session_id=codex_session_id,
                completed_at=time.time(),
            )
        self._save_persisted_contexts()

    def record_completed(
        self,
        session_key: str,
        req: IssueRequest,
        report: str,
        last_conv_id: str = "",
        last_commands: list[str] | None = None,
        last_detail_path: str = "",
    ) -> None:
        """保存并持久化最近一次排查上下文，支持重启后继续自然语言追问与原生 resume。"""
        state = self._get_session(session_key)
        prev_round = req.followup_round
        existing_sid = req.codex_session_id or (state.last_completed.codex_session_id if state.last_completed else "")
        effective_conv_id = last_conv_id or req.previous_conv_id or (state.last_completed.last_conv_id if state.last_completed else "")
        effective_detail_path = last_detail_path or (state.last_completed.last_detail_path if state.last_completed else "")

        # 累积每轮完整详情文件路径（首轮重新开始，追问持续追加）
        prev_detail_paths = list(req.previous_detail_paths) if prev_round > 0 else []
        if effective_detail_path and effective_detail_path not in prev_detail_paths:
            prev_detail_paths.append(effective_detail_path)
        prev_detail_paths = prev_detail_paths[-10:]

        # 维护本排查主题的累积现场档案（logs/cases/case_*.md），完整保存所有轮次证据不丢失
        dossier_path = req.case_dossier_path if (prev_round > 0 and req.case_dossier_path) else ""
        if self.context_file is not None:
            cases_dir = self.context_file.parent / "logs" / "cases"
            try:
                cases_dir.mkdir(parents=True, exist_ok=True)
                if not dossier_path:
                    safe_ep = re.sub(r"[^0-9A-Za-z._-]+", "_", req.endpoint or "env")[:32]
                    ts_tag = time.strftime("%Y%m%d_%H%M%S")
                    dossier_path = str(cases_dir / f"case_{ts_tag}_{safe_ep}.md")
                p_dossier = Path(dossier_path)
                round_label = "首轮排查" if prev_round == 0 else f"第 {prev_round} 轮追问"
                q_text = req.problem if prev_round == 0 else (req.followup_question or req.problem)
                section_block = (
                    f"\n\n---\n\n## {round_label}（{time.strftime('%Y-%m-%d %H:%M:%S')} ｜ 会话 `{effective_conv_id[:8] or 'N/A'}`）\n"
                    f"- **提问**：{q_text}\n"
                    f"- **详情文件**：`{effective_detail_path or '无'}`\n\n"
                    f"{report.strip()}\n"
                )
                if not p_dossier.exists():
                    header_block = (
                        f"# 排查现场累积档案\n\n"
                        f"- **环境信息**：`{req.endpoint}`（部署模式：`{req.deploy_mode}`）\n"
                        f"- **涉及模块**：`{', '.join(req.modules) or '待确认'}`\n"
                        f"- **原始问题**：{req.problem}\n"
                    )
                    p_dossier.write_text(header_block + section_block, encoding="utf-8")
                else:
                    with p_dossier.open("a", encoding="utf-8") as fh:
                        fh.write(section_block)
            except OSError:
                pass

        # 累积前序轮次问答脉络，防止多轮追问遗忘第 1 轮结论
        prev_qa = list(req.previous_qa_history) if prev_round > 0 else []
        round_tag = "首轮" if prev_round == 0 else f"第{prev_round}轮追问"
        q_brief = (req.problem if prev_round == 0 else (req.followup_question or req.problem)).replace("\n", " ")[:120]
        r_brief = report.strip().replace("\r\n", "\n")[:500]
        prev_qa.append(f"[{round_tag}] 提问：{q_brief}\n核心发现：{r_brief}")
        prev_qa = prev_qa[-8:]

        merged_cmds: list[str] = []
        for cmd in list(req.previous_commands) + list(last_commands or []):
            if cmd and cmd not in merged_cmds:
                merged_cmds.append(cmd)
        merged_cmds = merged_cmds[-60:]
        base_req = IssueRequest(
            endpoint=req.endpoint,
            ssh_user=req.ssh_user,
            ssh_password=req.ssh_password,
            deploy_mode=req.deploy_mode,
            modules=list(req.modules),
            modules_inferred=req.modules_inferred,
            device_or_point=req.device_or_point,
            problem=req.problem,
            requirement=req.requirement,
            extra_notes=list(req.extra_notes),
            raw_messages=list(req.raw_messages),
            kb_hits=list(req.kb_hits),
            codex_session_id=existing_sid,
            previous_conv_id=effective_conv_id,
            previous_commands=merged_cmds,
            previous_detail_paths=prev_detail_paths,
            case_dossier_path=dossier_path,
            previous_qa_history=prev_qa,
        )
        # 提升上轮报告保留上限至 10000 字，避免丢失关键配置/DB/版本证据
        trimmed_report = report[:10000] + ("\n...[上轮报告后半部分已精简，完整原文请用 read_file 读取累积现场档案]" if len(report) > 10000 else "")
        state.last_completed = CompletedContext(
            request=base_req,
            last_report=trimmed_report,
            round_count=prev_round,
            codex_session_id=existing_sid,
            last_conv_id=effective_conv_id,
            last_commands=merged_cmds,
            last_detail_path=effective_detail_path,
            detail_paths=prev_detail_paths,
            case_dossier_path=dossier_path,
            qa_history=prev_qa,
            completed_at=time.time(),
        )
        state.draft = IssueRequest()
        state.draft_updated_at = 0.0
        self._save_persisted_contexts()

    def get_last_detail_report(self, session_key: str) -> tuple[str, Path | None, str]:
        """获取最近一次完整排查报告的 (标题, 本地文件路径, Markdown 正文)。"""
        state = self._get_session(session_key)
        ctx = state.last_completed
        if ctx is None:
            return "", None, ""
        title = (
            f"{'-'.join(ctx.request.modules[:2])}_{ctx.request.problem}"
            if ctx.request.modules
            else ctx.request.problem
        ) or "排查报告"
        if ctx.last_detail_path:
            p = Path(ctx.last_detail_path)
            if p.exists():
                try:
                    return title, p, p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    pass
        return title, None, ctx.last_report

    def list_recent_sessions(self) -> list[tuple[str, CompletedContext]]:
        """返回 24 小时内所有有效的排查会话上下文（按完成时间倒序）。"""
        now = time.time()
        items: list[tuple[str, CompletedContext]] = []
        for sk, st in self._sessions.items():
            ctx = st.last_completed
            if ctx is None or (now - ctx.completed_at) > self.followup_ttl_seconds:
                continue
            items.append((sk, ctx))
        items.sort(key=lambda pair: pair[1].completed_at, reverse=True)
        return items

    def format_recent_sessions(self) -> str:
        """渲染可跨窗口接管的最近排查会话列表。"""
        items = self.list_recent_sessions()
        if not items:
            return "最近 24 小时内暂无可接管的排查会话。"
        lines = ["### 最近 24 小时排查会话（支持跨窗口接管续问）", ""]
        for idx, (sk, ctx) in enumerate(items[:15], 1):
            scope = "群聊" if sk.startswith("group:") else "私聊"
            cid = (ctx.last_conv_id or "")[:8] or "无ID"
            ep = ctx.request.endpoint or "未知环境"
            prob = (ctx.request.problem or "未命名问题").replace("\n", " ")[:45]
            rd = f"第 {ctx.round_count} 轮" if ctx.round_count > 0 else "首轮"
            lines.append(f"{idx}. [{scope}] **{prob}**（`{ep}` ｜ {rd} ｜ 会话ID `{cid}`）")
        lines.extend(
            [
                "",
                "> 回复 **`/resume <编号>`** 或 **`/resume <会话ID前8位>`**（如 `/resume 1`）即可将该会话上下文接管到当前窗口继续追问、下载或归档。",
            ]
        )
        return "\n".join(lines)

    def resume_session_into(self, target_session_key: str, selector: str) -> tuple[bool, str]:
        """按编号或会话 ID 前缀将源会话的排查上下文复制到当前窗口（不破坏原窗口）。"""
        sel = selector.strip().lower()
        items = self.list_recent_sessions()
        if not items:
            return False, "最近 24 小时内暂无可接管的排查会话。"

        matched: tuple[str, CompletedContext] | None = None
        if sel.isdigit():
            idx = int(sel)
            if 1 <= idx <= len(items):
                matched = items[idx - 1]
        else:
            for sk, ctx in items:
                if ctx.last_conv_id and ctx.last_conv_id.lower().startswith(sel):
                    matched = (sk, ctx)
                    break

        if matched is None:
            return False, f"❌ 未找到编号或会话 ID 匹配 `{selector}` 的排查记录，发送 `/resume` 查看列表。"

        src_key, src_ctx = matched
        cloned_req = IssueRequest(
            endpoint=src_ctx.request.endpoint,
            ssh_user=src_ctx.request.ssh_user,
            ssh_password=src_ctx.request.ssh_password,
            deploy_mode=src_ctx.request.deploy_mode,
            modules=list(src_ctx.request.modules),
            modules_inferred=src_ctx.request.modules_inferred,
            device_or_point=src_ctx.request.device_or_point,
            problem=src_ctx.request.problem,
            requirement=src_ctx.request.requirement,
            extra_notes=list(src_ctx.request.extra_notes),
            raw_messages=list(src_ctx.request.raw_messages),
        )
        cloned_ctx = CompletedContext(
            request=cloned_req,
            last_report=src_ctx.last_report,
            round_count=src_ctx.round_count,
            codex_session_id=src_ctx.codex_session_id,
            last_conv_id=src_ctx.last_conv_id,
            last_commands=list(src_ctx.last_commands),
            last_detail_path=src_ctx.last_detail_path,
            detail_paths=list(src_ctx.detail_paths),
            case_dossier_path=src_ctx.case_dossier_path,
            qa_history=list(src_ctx.qa_history),
            completed_at=time.time(),
        )
        dst_state = self._get_session(target_session_key)
        dst_state.last_completed = cloned_ctx
        dst_state.draft = IssueRequest()
        dst_state.draft_updated_at = 0.0

        # 若源会话还有待归档内容，一并复制到当前窗口方便私聊直接确认归档
        src_state = self._sessions.get(src_key)
        if src_state and src_state.pending_archive is not None:
            pa = src_state.pending_archive
            dst_state.pending_archive = PendingArchive(
                title=pa.title,
                markdown_content=pa.markdown_content,
                modules=list(pa.modules),
                problem=pa.problem,
                audit_file=pa.audit_file,
            )
        self._save_persisted_contexts()

        cid = (cloned_ctx.last_conv_id or "")[:8] or "无ID"
        scope = "群聊" if src_key.startswith("group:") else "私聊"
        return (
            True,
            f"✅ 已接管来自{scope}的排查上下文：\n"
            f"- **问题**：{cloned_req.problem}\n"
            f"- **环境**：`{cloned_req.endpoint}` ｜ **会话ID**：`{cid}`\n\n"
            f"现在直接在当前窗口发文字即可**继续追问**，也可以回复 `查看详情`、`下载文档` 或 `确认归档`。",
        )

    def handle_incoming(
        self,
        session_key: str,
        raw_text: str,
        image_paths: list[str] | None = None,
        quoted_text: str = "",
        ocr_endpoints: list[str] | None = None,
    ) -> tuple[str, IssueRequest | str]:
        """解析消息并返回动作类型：
        - ("reset", message)
        - ("archive_saved", message)
        - ("need_more_info", template_message)
        - ("ready", IssueRequest)
        """
        text = strip_at_mentions(raw_text)
        state = self._get_session(session_key)
        incoming_images = [p for p in (image_paths or []) if p]

        # 仅发送了图片、没有文字（典型场景：私聊先发截图，下一条再打字描述或追问）
        if not text and incoming_images:
            for p in incoming_images:
                if p not in state.draft.image_paths:
                    state.draft.image_paths.append(p)
            state.draft.image_paths = state.draft.image_paths[-6:]
            state.draft_updated_at = time.time()
            n_img = len(state.draft.image_paths)
            if state.last_completed is not None:
                return (
                    "need_more_info",
                    f"🖼️ 已收到并暂存 **{n_img} 张**截图！\n"
                    f"- 如要基于上次环境（`{state.last_completed.request.endpoint}`）结合截图**继续追问**，直接回复你的问题即可；\n"
                    f"- 如要开启**新环境排查**，请发送 `环境信息`、`问题`、`需求`（已暂存的截图会自动一起带入）。",
                )
            return (
                "need_more_info",
                f"🖼️ 已收到并暂存 **{n_img} 张**截图！\n\n"
                + build_missing_info_template(state.draft, self.default_ssh_user, self.default_ssh_password),
            )

        if RESET_CMD_RE.match(text):
            self.reset_session(session_key)
            return "reset", "已清空当前会话的排查草稿与追问上下文，可以重新发送新的问题信息。"

        if EXEC_CANCEL_RE.match(text):
            if state.pending_exec is not None:
                state.pending_exec = None
                return "archive_saved", "已取消待执行的受控运维命令，未对目标环境做任何改动。"
            return "need_more_info", "当前没有待确认执行的运维命令。"

        m_exec_ok = EXEC_CONFIRM_RE.match(text)
        if m_exec_ok:
            pe = state.pending_exec
            if pe is None:
                return "need_more_info", "当前没有待确认执行的运维命令。如需发起受控操作，请先发送 `/exec <命令>`。"
            if (time.time() - pe.created_at) > 600:
                state.pending_exec = None
                return "need_more_info", f"待执行任务 `{pe.code}` 已超过 10 分钟有效期并自动失效，请重新发起 `/exec`。"
            given_code = (m_exec_ok.group(1) or "").strip().upper()
            if given_code and given_code != pe.code:
                return (
                    "need_more_info",
                    f"❌ 确认码不匹配（当前待执行任务码为 **`{pe.code}`**，你输入了 `{given_code}`）。请核对后回复 `确认执行 {pe.code}` 或 `取消执行`。",
                )
            state.pending_exec = None
            return "exec_confirmed", pe

        m_dl_arch = DOWNLOAD_ARCHIVE_CMD_RE.match(text)
        if m_dl_arch:
            return "download_archive", m_dl_arch.group(1)

        m_list_arch = LIST_ARCHIVE_CMD_RE.match(text)
        if m_list_arch:
            arg = (m_list_arch.group(1) or "").strip()
            if arg.isdigit():
                doc = self.kb.get_doc_by_index(int(arg), refresh=True)
                if doc is None:
                    return "archive_saved", f"未找到编号为 `{arg}` 的归档问题，请先回复 `查看已归档` 查看最新编号。"
                body = doc.content.strip()
                if len(body) > 4000:
                    body = (
                        body[:4000].rstrip()
                        + f"\n\n...（正文较长，已截断显示；回复 **`下载归档 {arg}`** 可获取完整离线文档）"
                    )
                return (
                    "archive_saved",
                    f"### 归档文档 #{arg}：{doc.title}\n"
                    f"- 文件：`{doc.path.name}` ｜ 模块：{('、'.join(doc.modules) or '未标注')}\n\n"
                    f"{body}\n\n---\n"
                    f"> 回复 **`下载归档 {arg}`** 可直接下载离线文档 ｜ 回复 **`查看已归档`** 返回列表",
                )
            return "archive_saved", self.kb.format_archive_list(keyword=arg)

        m_dl = DOWNLOAD_DOC_CMD_RE.match(text)
        if m_dl:
            if state.last_completed is None:
                return "need_more_info", "当前会话暂无可下载的排查报告，请先发起一次排查。"
            fmt = (m_dl.group(1) or "docx").lower()
            return "download_doc", fmt

        if VIEW_DETAIL_CMD_RE.match(text):
            ctx = state.last_completed
            if ctx is None:
                return "need_more_info", "当前会话暂无最近一次排查详情。请先发起排查。"
            if ctx.last_detail_path:
                detail_file = Path(ctx.last_detail_path)
                if detail_file.exists():
                    try:
                        return "archive_saved", detail_file.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        pass
            if ctx.last_report:
                return "archive_saved", ctx.last_report
            return "need_more_info", "未找到上次排查的详细报告内容。"

        # 处理相似度查重后的三选一确认（追加归档 / 新建归档 / 取消归档）
        if state.pending_archive is not None and state.pending_archive.awaiting_dedup_choice:
            pending = state.pending_archive
            if ARCHIVE_CANCEL_RE.match(text):
                state.pending_archive = None
                return "archive_saved", "已取消本次归档，未写入历史问题目录。"
            if ARCHIVE_APPEND_RE.match(text) and pending.similar_doc_path:
                try:
                    saved_path = self.kb.append_to_doc(
                        target_path=Path(pending.similar_doc_path),
                        markdown_content=pending.markdown_content,
                    )
                except Exception as exc:
                    return "need_more_info", f"⚠️ 追加归档失败：`{exc}`\n请稍后重试回复 `追加归档` 或 `新建归档`。"
                state.pending_archive = None
                return "archive_saved", self._finalize_archive_with_sop(pending, saved_path, "追加归档")
            if ARCHIVE_NEW_RE.match(text):
                try:
                    saved_path = self.kb.archive_report(
                        problem_title=pending.title,
                        markdown_content=pending.markdown_content,
                    )
                except Exception as exc:
                    return "need_more_info", f"⚠️ 新建归档失败：`{exc}`\n请稍后重试回复 `新建归档`。"
                state.pending_archive = None
                return "archive_saved", self._finalize_archive_with_sop(pending, saved_path, "独立新建归档")

        m_arch = ARCHIVE_CONFIRM_RE.match(text)
        if m_arch:
            if state.pending_archive is None:
                return "need_more_info", "当前没有待归档的排查报告。请先发起一次问题排查后再确认归档。"
            pending = state.pending_archive
            custom_title = (m_arch.group(1) or "").strip()
            if custom_title:
                pending.title = custom_title
            # 归档前先与历史库查重，避免同类问题重复持久化
            similar = self.kb.find_similar_doc(
                title=pending.title,
                content=pending.markdown_content,
                modules=pending.modules,
            )
            if similar is not None:
                sim_doc, sim_score = similar
                pending.similar_doc_path = str(sim_doc.path)
                pending.similar_doc_title = sim_doc.title
                pending.similar_score = sim_score
                pending.awaiting_dedup_choice = True
                pct = int(round(sim_score * 100))
                return (
                    "need_more_info",
                    f"⚠️ 检测到历史记录中已存在相似文档（匹配度约 **{pct}%**）：\n"
                    f"- 已有文档：**{sim_doc.title}**\n"
                    f"- 文件路径：`{sim_doc.path}`\n\n"
                    f"为避免重复持久化，请选择归档方式：\n"
                    f"- 回复 **`追加归档`**：作为补充案例追加到该已有问题下\n"
                    f"- 回复 **`新建归档`**：仍作为独立新文档保存\n"
                    f"- 回复 **`取消归档`**：放弃保存",
                )

            try:
                saved_path = self.kb.archive_report(
                    problem_title=pending.title,
                    markdown_content=pending.markdown_content,
                )
            except Exception as exc:
                return "need_more_info", f"⚠️ 归档写入失败：`{exc}`\n请检查知识库服务状态后重新回复 `确认归档`。"
            state.pending_archive = None
            return "archive_saved", self._finalize_archive_with_sop(pending, saved_path, "将本次排查文档归档")

        labeled, extra_notes = _extract_labeled_fields(text)

        # 追问判定（24 小时内有效）：
        # 1. 仅当用户显式写了 `环境信息：...` 或同时给出结构化 `问题：` 才视为开启新问题；
        #    追问中随口提到内网 IP（如“查一下 172.17.30.19:4006 数据库”）不再误断追问！
        # 2. 若残留草稿超过 5 分钟未补全，自动丢弃残片，优先走追问。
        if state.last_completed is not None and state.draft_updated_at and (time.time() - state.draft_updated_at) > 300:
            state.draft = IssueRequest()
            state.draft_updated_at = 0.0

        starts_new_issue = "endpoint" in labeled or ("problem" in labeled and "requirement" in labeled)
        has_active_draft = bool(state.draft.endpoint or state.draft.problem)
        if (
            state.last_completed is not None
            and not starts_new_issue
            and not has_active_draft
            and len(text) >= 2
        ):
            followup_q = FOLLOWUP_PREFIX_RE.sub("", text).strip() or text
            if quoted_text.strip():
                followup_q = f"{followup_q}\n（引用消息内容：{quoted_text.strip()}）"
            prev = state.last_completed
            upgraded_mode = detect_deploy_mode(text, current=prev.request.deploy_mode)
            merged_images: list[str] = []
            for p in list(state.draft.image_paths) + incoming_images:
                if p and p not in merged_images:
                    merged_images.append(p)
            state.draft.image_paths.clear()
            followup_req = IssueRequest(
                endpoint=prev.request.endpoint,
                ssh_user=prev.request.ssh_user,
                ssh_password=prev.request.ssh_password,
                deploy_mode=upgraded_mode,
                modules=list(prev.request.modules),
                modules_inferred=prev.request.modules_inferred,
                device_or_point=prev.request.device_or_point,
                problem=prev.request.problem,
                requirement="针对上次排查结论继续只读深挖追问",
                extra_notes=list(prev.request.extra_notes),
                raw_messages=list(prev.request.raw_messages),
                kb_hits=list(prev.request.kb_hits),
                followup_question=followup_q,
                previous_report=prev.last_report,
                followup_round=prev.round_count + 1,
                codex_session_id=prev.codex_session_id,
                previous_conv_id=prev.last_conv_id,
                previous_commands=list(prev.last_commands),
                previous_detail_paths=list(prev.detail_paths or ([prev.last_detail_path] if prev.last_detail_path else [])),
                case_dossier_path=prev.case_dossier_path,
                previous_qa_history=list(prev.qa_history),
                image_paths=merged_images[-6:],
            )
            return "ready", followup_req

        draft = state.draft
        state.draft_updated_at = time.time()
        for p in incoming_images:
            if p not in draft.image_paths:
                draft.image_paths.append(p)
        draft.image_paths = draft.image_paths[-6:]
        if quoted_text.strip():
            q_note = f"引用消息原文：{quoted_text.strip()}"
            if q_note not in draft.extra_notes:
                draft.extra_notes.append(q_note)
        if text:
            draft.raw_messages.append(text)
        for note in extra_notes:
            if note not in draft.extra_notes:
                draft.extra_notes.append(note)

        # 1. 环境信息（文字显式 > 自由文本 IP > 截图 OCR 单一候选 > 交由多模态 AI 看图识别）
        if "endpoint" in labeled:
            ep_match = ENDPOINT_RE.search(labeled["endpoint"])
            draft.endpoint = ep_match.group(0) if ep_match else labeled["endpoint"]
            draft.endpoint_from_image = False
        elif not draft.endpoint:
            ep_match = ENDPOINT_RE.search(text)
            if ep_match:
                draft.endpoint = ep_match.group(0)
                draft.endpoint_from_image = False
            elif ocr_endpoints:
                if len(ocr_endpoints) == 1:
                    draft.endpoint = ocr_endpoints[0]
                    draft.endpoint_from_image = True
                else:
                    # 截图包含多台主机 IP（如集群/应用与DB并列），保留全部候选交由多模态 AI 看图精准挑选
                    ocr_note = f"截图离线OCR候选地址（请结合截图核对目标机器）：{', '.join(ocr_endpoints[:8])}"
                    if ocr_note not in draft.extra_notes:
                        draft.extra_notes.append(ocr_note)
                    draft.endpoint_from_image = True

        # 2. SSH 信息（支持 `ssh:` 标签，也支持自由文本中的 `(root/xxx)`、`账号 root 密码 xxx`）
        if "ssh" in labeled:
            u, p = _parse_ssh_credentials(labeled["ssh"])
            if u:
                draft.ssh_user = u
            if p:
                draft.ssh_password = p
        elif not draft.ssh_user or not draft.ssh_password:
            u, p = _extract_inline_ssh_credentials(text)
            if u and not draft.ssh_user:
                draft.ssh_user = u
            if p and not draft.ssh_password:
                draft.ssh_password = p

        # 3. 部署形态（双机 / 多机 / 容器化集群 自动开放多级只读跳转）
        mode_source = labeled.get("deploy_mode", "") + " " + text
        draft.deploy_mode = detect_deploy_mode(mode_source, current=draft.deploy_mode)

        # 4. 涉及模块
        if "modules" in labeled:
            raw_mods = re.split(r"[,，、/\s]+", labeled["modules"])
            cleaned_mods = [m.strip() for m in raw_mods if m.strip() and m.strip() not in {"无", "空", "未知", "自动"}]
            if cleaned_mods:
                draft.modules = cleaned_mods
                draft.modules_inferred = False

        # 5. 涉及设备或测点
        if "device_or_point" in labeled:
            draft.device_or_point = labeled["device_or_point"]
        elif not draft.device_or_point:
            pt = POINT_ID_RE.search(text)
            if pt:
                draft.device_or_point = pt.group(0)

        # 6. 问题描述（放宽：未写 `问题：` 标签时，若具备自然语言故障描述与排查语境/截图/环境信息，自动提取）
        if "problem" in labeled:
            draft.problem = labeled["problem"]
        elif not draft.problem and text:
            # 去掉已识别的标签行，提取自由文本正文
            free_lines = [ln.strip() for ln in extra_notes if ln.strip()]
            free_text = " ".join(free_lines).strip() if free_lines else text
            # 过滤纯指令/极短闲聊（如“你好”、“192.168.1.1”）
            cleaned_for_check = ENDPOINT_RE.sub("", free_text)
            cleaned_for_check = re.sub(r"[\s，。！？!?,.;；:：()（）\[\]【】/\\_-]+", "", cleaned_for_check)
            has_context_signal = bool(
                draft.image_paths
                or draft.endpoint
                or draft.ssh_user
                or TROUBLESHOOT_INTENT_RE.search(free_text)
            )
            if len(cleaned_for_check) >= 6 and has_context_signal:
                draft.problem = free_text[:600]

        # 7. 需求（放宽：自然语言命中排查/定位/原因/异常等意图即自动补全）
        if "requirement" in labeled:
            draft.requirement = labeled["requirement"]
        elif not draft.requirement and TROUBLESHOOT_INTENT_RE.search(text):
            draft.requirement = "排查定位问题"

        if not draft.endpoint and draft.image_paths:
            draft.endpoint_from_image = True

        # 校验必填项
        if not draft.is_ready():
            return (
                "need_more_info",
                build_missing_info_template(draft, self.default_ssh_user, self.default_ssh_password),
            )

        # 满足触发条件：填充默认 SSH 凭据 & 自动推断模块（若为空）
        if not draft.ssh_user:
            draft.ssh_user = self.default_ssh_user
        if not draft.ssh_password:
            draft.ssh_password = self.default_ssh_password

        query_for_kb = " ".join(
            filter(None, [draft.problem, " ".join(draft.modules), draft.device_or_point, " ".join(draft.extra_notes)])
        )
        if not draft.modules:
            # 优先按模块目录的纯代码标签反向路由（倒排索引+IDF加权+同义词），再结合历史问题记录补全
            detailed_hits = self.module_catalog.match_modules_detailed(query_for_kb, max_modules=3) if self.module_catalog else []
            tag_mods = [name for name, _, _ in detailed_hits]
            draft.matched_tag_hints = [f"{name}({', '.join(tags)})" for name, _, tags in detailed_hits if tags]
            kb_mods, hits = self.kb.infer_modules(query_for_kb)
            merged_mods: list[str] = []
            for m in tag_mods + kb_mods:
                if m not in merged_mods:
                    merged_mods.append(m)
            draft.modules = merged_mods[:3]
            draft.modules_inferred = bool(draft.modules)
            draft.kb_hits = hits
        else:
            draft.kb_hits = self.kb.search(query_for_kb, top_k=2)

        # 触发后重置当前草稿，避免下次提问串台
        ready_request = draft
        state.draft = IssueRequest()
        return "ready", ready_request
