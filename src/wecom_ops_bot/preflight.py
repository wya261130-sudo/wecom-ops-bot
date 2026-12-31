"""首轮确定性并发只读体检包（Preflight Triage）。

在将首次排查请求交给大模型前，用确定性代码在 3~6 秒内并发采集：
1. 磁盘与内存基础健康（排除磁盘满/OOM）；
2. 目标模块进程状态与日志目录近期变更；
3. 目标模块版本文件（若在 /mod 中配置）；
4. 目标模块日志的 FATAL/panic 铁证速扫与最新压缩日志尾部；
5. 用户指定的测点 ID / 方案 ID 等定向线索速扫。

所有命令均严格经过 ReadOnlySSHClient 代码级只读白名单校验，
并记录到本次审计日志（status=PREFLIGHT，不扣减模型推理步数预算）。
"""

from __future__ import annotations

import asyncio
import logging
import re
import shlex
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from wecom_ops_bot.audit_log import AuditEntry, append_audit_entry
from wecom_ops_bot.module_catalog import ModuleCatalog
from wecom_ops_bot.readonly_ssh import NodeTarget, ReadOnlySSHClient, parse_host_port
from wecom_ops_bot.session_manager import IssueRequest

logger = logging.getLogger("wecom_ops_bot.preflight")

SAFE_LOG_PATH_RE = re.compile(r"^/[A-Za-z0-9._/\-]+$")
SAFE_MOD_NAME_RE = re.compile(r"^[A-Za-z0-9._\-]{2,40}$")
ID_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{2,64}")


@dataclass(frozen=True)
class PreflightProbe:
    """单条确定性只读体检项。"""

    label: str
    node: NodeTarget
    command: str
    max_chars: int = 1200


def extract_search_tokens(req: IssueRequest, limit: int = 2) -> list[str]:
    """从设备/测点及自定义补充字段（如 方案ID：xxx）提取高价值定向检索词。"""
    candidates: list[str] = []

    if req.device_or_point:
        for tok in ID_TOKEN_RE.findall(req.device_or_point):
            if tok not in candidates:
                candidates.append(tok)

    for note in req.extra_notes:
        # 优先取 `键：值` 中的值部分
        val = re.split(r"[:：]", note, maxsplit=1)[-1].strip()
        for tok in ID_TOKEN_RE.findall(val):
            # 跳过纯数字短词或明显 IP/端口
            if tok.isdigit() and len(tok) < 4:
                continue
            if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", tok):
                continue
            if tok not in candidates:
                candidates.append(tok)

    # 优先保留包含下划线/横杠/字母数字混合的高区分度 ID
    candidates.sort(key=lambda t: (not ("_" in t or "-" in t), -len(t)))
    return candidates[:limit]


def _resolve_module_log_and_version(
    mod: str,
    catalog: ModuleCatalog | None,
) -> tuple[str, str]:
    """从模块目录解析主日志路径与版本文件路径，未配置时回退默认 `/opt/log/<mod>.log`。"""
    log_path = ""
    version_file = ""
    if catalog is not None:
        profile = catalog.get(mod)
        if profile is not None:
            for candidate in profile.logs:
                c = candidate.strip()
                if c and "*" not in c and not c.endswith(".gz") and SAFE_LOG_PATH_RE.match(c):
                    log_path = c
                    break
            vf = (profile.version_file or "").strip()
            if vf and SAFE_LOG_PATH_RE.match(vf):
                version_file = vf

    if not log_path and SAFE_MOD_NAME_RE.match(mod):
        log_path = f"/opt/log/{mod}.log"
    return log_path, version_file


def build_preflight_plan(
    req: IssueRequest,
    catalog: ModuleCatalog | None = None,
) -> list[PreflightProbe]:
    """根据排查请求生成确定性只读体检命令清单。"""
    nodes: list[NodeTarget] = ["master", "slave"] if req.deploy_mode == "dual" else ["direct"]
    target_mods = [m.strip() for m in req.modules if SAFE_MOD_NAME_RE.match(m.strip())][:2]
    search_tokens = extract_search_tokens(req, limit=2)

    probes: list[PreflightProbe] = []
    for node in nodes:
        probes.append(
            PreflightProbe(
                label="真实主机名",
                node=node,
                command="hostname",
                max_chars=120,
            )
        )
        probes.append(
            PreflightProbe(
                label="本机真实内网IP",
                node=node,
                command="hostname -I",
                max_chars=240,
            )
        )
        probes.append(
            PreflightProbe(
                label="磁盘空间",
                node=node,
                command="df -h / /opt",
                max_chars=500,
            )
        )
        probes.append(
            PreflightProbe(
                label="内存使用",
                node=node,
                command="free -m",
                max_chars=400,
            )
        )
        probes.append(
            PreflightProbe(
                label="日志目录近期更新",
                node=node,
                command="ls -lt /opt/log | head -n 15",
                max_chars=900,
            )
        )
        if req.deploy_mode == "cluster":
            probes.append(
                PreflightProbe(
                    label="运行中容器概览",
                    node=node,
                    command="docker ps --format '{{.Names}}\\t{{.Status}}' 2>/dev/null | head -n 30",
                    max_chars=1000,
                )
            )

        if target_mods:
            mod_pattern = "|".join(target_mods)
            probes.append(
                PreflightProbe(
                    label=f"目标模块进程 ({','.join(target_mods)})",
                    node=node,
                    command=f"ps -ef | grep -Ei {shlex.quote(mod_pattern)} | grep -v grep",
                    max_chars=900,
                )
            )

        for idx, mod in enumerate(target_mods):
            log_path, version_file = _resolve_module_log_and_version(mod, catalog)
            if version_file:
                probes.append(
                    PreflightProbe(
                        label=f"{mod} 版本文件",
                        node=node,
                        command=f"cat {shlex.quote(version_file)}",
                        max_chars=300,
                    )
                )
            if log_path:
                probes.append(
                    PreflightProbe(
                        label=f"{mod} FATAL/panic 速扫",
                        node=node,
                        command=f"grep -aEi 'FATAL|panic' {shlex.quote(log_path)} | tail -n 30",
                        max_chars=1200,
                    )
                )
                probes.append(
                    PreflightProbe(
                        label=f"{mod} 最新日志摘要",
                        node=node,
                        command=f"tail -n 120 {shlex.quote(log_path)}",
                        max_chars=1400,
                    )
                )
                # 定向 ID 速扫仅对首个核心模块执行，避免并发命令过多
                if idx == 0:
                    for tok in search_tokens:
                        probes.append(
                            PreflightProbe(
                                label=f"{mod} 定向线索 `{tok}`",
                                node=node,
                                command=f"grep -aF {shlex.quote(tok)} {shlex.quote(log_path)} | tail -n 25",
                                max_chars=1200,
                            )
                        )

    return probes


async def run_preflight_triage(
    req: IssueRequest,
    catalog: ModuleCatalog | None = None,
    audit_file: Path | str | None = None,
    per_cmd_timeout: int = 10,
    total_timeout: int = 20,
    max_total_chars: int = 6000,
) -> tuple[str, dict[str, int]]:
    """并发执行首轮确定性只读体检，返回 (Markdown 快照, 统计指标)。"""
    probes = build_preflight_plan(req, catalog=catalog)
    if not probes or not req.endpoint:
        return "", {"total": 0, "ok": 0, "failed": 0}

    host, port = parse_host_port(req.endpoint)
    sem = asyncio.Semaphore(6)
    started = time.monotonic()

    def _run_one_sync(probe: PreflightProbe) -> tuple[PreflightProbe, bool, str]:
        client = ReadOnlySSHClient(
            endpoint=req.endpoint,
            username=req.ssh_user,
            password=req.ssh_password,
            connect_timeout=8,
            command_timeout=per_cmd_timeout,
            max_output_chars=probe.max_chars,
            audit_file=None,
            max_calls=0,
            deploy_mode=req.deploy_mode,
        )
        try:
            res = client.execute(probe.command, node=probe.node, compress=True)
            append_audit_entry(
                audit_file,
                AuditEntry(
                    time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    endpoint=f"{host}:{port}",
                    node=probe.node,
                    command=probe.command,
                    status="PREFLIGHT",
                    exit_code=res.exit_code,
                    reason="" if res.exit_code == 0 else (res.stderr.strip()[:120] or "empty/nonzero"),
                ),
            )
            body = res.stdout.strip()
            if not body and res.stderr.strip():
                body = f"[stderr] {res.stderr.strip()}"
            if not body:
                body = "（无匹配输出）"
            return probe, True, body[: probe.max_chars]
        except Exception as exc:
            append_audit_entry(
                audit_file,
                AuditEntry(
                    time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    endpoint=f"{host}:{port}",
                    node=probe.node,
                    command=probe.command,
                    status="PREFLIGHT",
                    exit_code=None,
                    reason=str(exc)[:120],
                ),
            )
            return probe, False, f"（体检采集失败：{exc}）"

    async def _run_one(probe: PreflightProbe) -> tuple[PreflightProbe, bool, str]:
        async with sem:
            return await asyncio.to_thread(_run_one_sync, probe)

    tasks = [asyncio.create_task(_run_one(p)) for p in probes]
    done, pending = await asyncio.wait(tasks, timeout=total_timeout)
    for t in pending:
        t.cancel()

    results: list[tuple[PreflightProbe, bool, str]] = []
    for t in tasks:
        if t in done and not t.cancelled():
            try:
                results.append(t.result())
            except Exception as exc:
                logger.warning("首轮体检单项异常: %s", exc)

    elapsed_ms = int((time.monotonic() - started) * 1000)
    ok_count = sum(1 for _, ok, _ in results if ok)
    fail_count = len(probes) - ok_count
    stats = {"total": len(probes), "ok": ok_count, "failed": fail_count, "elapsed_ms": elapsed_ms}

    if not results:
        return "", stats

    sections: list[str] = [
        f"> 系统已在 **{elapsed_ms / 1000:.1f}s** 内并发完成 {ok_count}/{len(probes)} 项只读体检（不扣减本轮推理预算）。请直接基于以下现场事实推进，**严禁重复执行相同基础命令**。"
    ]
    used_chars = len(sections[0])

    for probe, _, output in results:
        block = (
            f"### [{probe.node}] {probe.label}\n"
            f"- 命令：`{probe.command}`\n"
            f"```text\n{output}\n```"
        )
        if used_chars + len(block) > max_total_chars:
            remaining = max_total_chars - used_chars - 80
            if remaining > 120:
                sections.append(block[:remaining] + "\n...[体检快照已达上限，其余项已省略]\n```")
            break
        sections.append(block)
        used_chars += len(block) + 2

    return "\n\n".join(sections), stats
