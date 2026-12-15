"""三层漏斗协同排查后端（LayeredPipelineBackend）。

架构：
- 第 0 层（纯代码，0 Token）：readonly_ssh.py 自动执行 log_compressor（去空行、滤无意义心跳、合并重复并统计次数）
- 第 1 层（本地 Codex）：只做客观信息采集、提取与归纳，严禁主观下根因结论，强制保留原始精确时间戳 + 原始报错关键字/堆栈原文
- 第 2 层（本机 Antigravity）：基于第 1 层高信噪比证据包进行深度根因分析；若觉得某处证据不够细，可使用 `--raw` 定向回查原始日志
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from pathlib import Path

from wecom_ops_bot.backends.antigravity_backends import LocalLSBackend
from wecom_ops_bot.backends.base import (
    SYSTEM_INSTRUCTIONS,
    BaseTroubleshootBackend,
    GuidancePopper,
    ProgressCallback,
    build_troubleshoot_prompt,
    format_preflight_summary,
)
from wecom_ops_bot.backends.cli_agent_backend import CodexCLIBackend
from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.session_manager import IssueRequest

STAGE1_CODEX_EXTRACT_RULES = """你是三层运维排查架构中的【第 1 层：客观信息提取与归纳员】。

## 严格职责边界（不可违反）
1. **只做客观提取、去重与归纳，严禁下主观根因结论**（不要猜测“可能是某某 bug 导致的”，把推理留给第 2 层专家）。
2. **强制保留原文关键信息**：
   - 必须保留**原始精确时间戳**（精确到秒或毫秒，不可模糊写成“上午十点左右”）；
   - 必须保留**原始报错关键字、错误码、完整堆栈原文**（原样放进代码块，禁止改写或删减关键帧）；
   - 必须注明每条证据对应的**节点（direct/master/slave）与日志文件路径**。
3. **绝对只读**：严禁修改任何文件、重启服务或切换主备；每次只读 SSH 调用只传单条命令（允许 `|` 管道，禁止 `;`/`&&`/`||`）。
4. **控制采集效率**：聚焦采集主备状态、目标模块进程与版本、与问题/测点相关的异常日志与当前规则/配置，尽量在 8~12 条只读命令内完成客观采集。

## 输出格式（严格按以下结构输出《客观现场证据包》）
### 1. 环境与进程客观状态
- 主备状态（active/standby）、相关模块进程与版本
### 2. 去重归纳后的客观事件时间线
- 按时间正序列出客观事实：`[精确时间戳] [节点] [来源文件] 关键事件（如重复则标注次数）`
### 3. 原始报错关键字与堆栈原文摘录
- 原样保留核心报错行、配置片段或接口返回 JSON
### 4. 已核查范围与未覆盖项
- 客观列出已查过的日志文件和尚未查到的项（供第 2 层决定是否定向下钻）
"""

STAGE2_ANTIGRAVITY_ANALYZE_RULES = """你是三层运维排查架构中的【第 2 层：资深根因分析专家】。

第 0 层（纯代码降噪压缩）与第 1 层（本地 Codex 客观信息采集与提炼）已经为你整理好了高信噪比的《客观现场证据包》。

## 你的工作方式
1. **优先基于第 1 层证据包与历史问题案例做深度因果推理**，不要无意义重复执行第 1 层已经跑过的基础查询。
2. **按需定向回查原始日志（下钻能力）**：
   - 如果你觉得第 1 层某条证据不够细、或者怀疑被压缩合并的重复行里藏有细节，**可以定向调用只读 SSH 工具并加上 `--raw` 参数**（跳过第 0 层降噪压缩），精准回查目标日志的特定几十行原文！
3. **绝对只读红线**：依然严禁任何写操作、重启或切换主备；每次只传单条只读命令。
4. **改方向先问人**：若当前证据明确不足且需要跨模块大范围翻查，输出阶段性发现与 2~3 个候选方向等待人工确认。
"""


class LayeredPipelineBackend(BaseTroubleshootBackend):
    """第0层代码降噪 -> 第1层Codex客观提取 -> 第2层Antigravity根因分析与按需回查。"""

    name = "layered"
    description = "三层漏斗协同（第0层代码降噪 → 第1层Codex客观提取 → 第2层Antigravity根因精判与--raw回查）"

    def __init__(
        self,
        config: AppConfig,
        project_root: Path,
        codex_backend: CodexCLIBackend,
        local_ls_backend: LocalLSBackend,
    ) -> None:
        self.config = config
        self.project_root = project_root
        self.codex = codex_backend
        self.local_ls = local_ls_backend

    async def troubleshoot(
        self,
        req: IssueRequest,
        model: str,
        on_progress: ProgressCallback | None = None,
        audit_file: Path | None = None,
        pop_guidance: GuidancePopper | None = None,
        on_conv_created: Callable[[str], None] | None = None,
        on_codex_session: Callable[[str], None] | None = None,
        stage_timings: dict[str, float] | None = None,
    ) -> str:
        stage2_model = model or self.config.agent_model or "flash"
        header = format_preflight_summary(req, self.name, f"Codex提炼 -> Antigravity({stage2_model})")

        audit_arg = f' --audit-file "{audit_file}"' if audit_file else ""
        total_budget = self.config.effective_max_ssh_calls(req.deploy_mode)
        # 分层预算隔离：第 1 层最多使用 70%（如 20 -> 14 条），强制保留 30%（6 条）给第 2 层做 --raw 定向回查
        stage1_budget = max(1, int(total_budget * 0.7)) if total_budget > 0 else 0
        stage1_max_arg = f" --max-calls {stage1_budget}" if stage1_budget > 0 else ""
        stage2_max_arg = f" --max-calls {total_budget}" if total_budget > 0 else ""

        # ---------- 第 1 层：Codex 客观采集与归纳（底层 SSH 默认自动走第 0 层降噪压缩） ----------
        use_stage1_resume = bool(req.followup_question and req.codex_session_id)
        if on_progress:
            mode_tip = (
                f"原生续接会话 `{req.codex_session_id[:8]}` 做增量客观取证"
                if use_stage1_resume
                else "仅客观采集与去重归纳（保留精确时间戳与报错原文），暂不下主观结论"
            )
            await on_progress(
                f"{header}\n\n"
                f"### 阶段 1/2：第 0 层代码降噪 + 第 1 层 Codex 客观信息提取中...\n"
                f"> {mode_tip}（第 1 层预算 {stage1_budget or '不限'} 条，为第 2 层预留回查配额）。"
            )

        stage1_cli = (
            f"请使用以下只读 SSH 命令采集现场客观信息（工具已内置第 0 层自动去空行/滤心跳/合并重复行）：\n"
            f"`{sys.executable} -m wecom_ops_bot.readonly_ssh --endpoint {req.endpoint} "
            f"--user {req.ssh_user} --password {req.ssh_password} --node <direct|master|slave>{audit_arg}{stage1_max_arg} --cmd \"<只读命令>\"`"
        )
        if use_stage1_resume:
            stage1_prompt = (
                f"【三层漏斗第 1 层：第 {req.followup_round} 轮增量客观取证】\n"
                f"请直接复用本会话已采集过的上下文，**不要重复跑已执行过的基础命令**。\n"
                f"仅围绕以下用户追问点，补充采集客观日志/配置证据（只做客观提取与精确时间戳/原文保留，不下主观根因结论）：\n"
                f"> {req.followup_question}\n\n"
                f"{stage1_cli}\n\n"
                f"请输出本次新增的《增量客观现场证据包》。"
            )
        else:
            stage1_prompt = (
                STAGE1_CODEX_EXTRACT_RULES
                + "\n\n"
                + stage1_cli
                + "\n\n---\n\n"
                + build_troubleshoot_prompt(req, self.project_root, include_ssh_creds=True)
            )

        async def stage1_progress(msg: str) -> None:
            if on_progress:
                # 取最后一行动态透传
                tail = "\n".join(msg.splitlines()[-2:])
                await on_progress(f"{header}\n\n### 阶段 1/2：Codex 客观提取中...\n{tail}")

        t_s1 = time.time()
        evidence_pack = await self.codex.troubleshoot(
            req=req,
            model="",  # 第 1 层始终使用 Codex 自身配置的默认模型
            on_progress=stage1_progress,
            audit_file=audit_file,
            pop_guidance=pop_guidance,
            on_session_id=on_codex_session,
            custom_prompt=stage1_prompt,
            stage_label="第1层 Codex 客观提取员",
            max_calls_override=stage1_budget,
        )
        if stage_timings is not None:
            stage_timings["stage1_seconds"] = round(time.time() - t_s1, 2)
            stage_timings["stage1_evidence_chars"] = float(len(evidence_pack))

        # ---------- 第 2 层：Antigravity 深度根因分析（支持 --raw 定向回查原始日志） ----------
        if on_progress:
            await on_progress(
                f"{header}\n\n"
                f"✅ 阶段 1/2 完成（已提炼客观证据包，约 {len(evidence_pack)} 字）。\n"
                f"### 阶段 2/2：正在移交 Antigravity（`{stage2_model}`）进行根因分析（支持 `--raw` 定向回查原始日志）..."
            )

        stage2_cli = (
            f"如需定向回查某几行**未经压缩的原始日志原文**，请调用只读 SSH 并加上 `--raw` 参数（已为你预留专属回查步数）：\n"
            f"`{sys.executable} -m wecom_ops_bot.readonly_ssh --endpoint {req.endpoint} "
            f"--user {req.ssh_user} --password {req.ssh_password} --node <direct|master|slave>{audit_arg}{stage2_max_arg} --raw --cmd \"<只读命令>\"`"
        )
        stage2_prompt = (
            SYSTEM_INSTRUCTIONS
            + "\n\n"
            + STAGE2_ANTIGRAVITY_ANALYZE_RULES
            + "\n\n"
            + stage2_cli
            + "\n\n---\n\n"
            + build_troubleshoot_prompt(req, self.project_root, include_ssh_creds=True)
            + "\n\n---\n\n"
            + "## 第 1 层（Codex）采集提炼的《客观现场证据包》\n\n"
            + evidence_pack[:12000]
            + "\n\n请基于以上客观证据包（必要时使用 `--raw` 定向回查关键几十行原始日志）完成最终根因分析并输出规范 Markdown 排查报告。"
        )

        async def stage2_progress(msg: str) -> None:
            if on_progress:
                tail = "\n".join(msg.splitlines()[-2:])
                await on_progress(f"{header}\n\n### 阶段 2/2：Antigravity（`{stage2_model}`）根因分析中...\n{tail}")

        t_s2 = time.time()
        result = await self.local_ls.troubleshoot(
            req=req,
            model=stage2_model,
            on_progress=stage2_progress,
            audit_file=audit_file,
            pop_guidance=pop_guidance,
            on_conv_created=on_conv_created,
            custom_prompt=stage2_prompt,
            title_prefix="三层精判",
        )
        if stage_timings is not None:
            stage_timings["stage2_seconds"] = round(time.time() - t_s2, 2)
        return result
