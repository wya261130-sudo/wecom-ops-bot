"""只读 SSH 执行器与命令安全拦截器。

安全红线：
1. 绝对禁止对目标环境已有文件进行任何写、删、改、重命名、权限变更操作。
2. 绝对禁止重启/停止服务、杀进程、切换主备、修改配置。
3. 所有远端命令必须经过白名单 + 语法级硬拦截，不允许依赖大模型自觉。
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import posixpath
import re
import shlex
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

import paramiko

from wecom_ops_bot.audit_log import AuditEntry, append_audit_entry, load_audit_entries
from wecom_ops_bot.ssh_credentials import build_credential_candidates, save_cached_credential
from wecom_ops_bot.log_compressor import compress_log_output

NodeTarget = Literal["direct", "master", "slave"]
DeployMode = Literal["single", "dual", "multi", "cluster"]
MULTI_HOP_ALLOWED_MODES = frozenset({"dual", "multi", "cluster"})
MAX_JUMP_HOPS = 3

SAFE_SSH_HOST_RE = re.compile(r"^(?:(?P<user>[A-Za-z0-9_.\-]{1,32})@)?(?P<host>[A-Za-z0-9][A-Za-z0-9_.\-]{0,127})(?::(?P<port>\d{1,5}))?$")
SAFE_CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")
SAFE_K8S_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,127}$")

# 禁止的 shell 控制符与重定向元字符（引号外）
FORBIDDEN_SHELL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"[\r\n]"), "禁止多行命令注入"),
    (re.compile(r"(?:^|[^0-9])(?:[0-9]&?)?>"), "禁止输出重定向 (>, >>)"),
    (re.compile(r"<>"), "禁止读写重定向 (<>)"),
    (re.compile(r";"), "禁止分号拼接多条命令 (;)"),
    (re.compile(r"&&|\|\|"), "禁止逻辑连接多条命令 (&&, ||)"),
    (re.compile(r"(?:^|\s)&(?:\s|$)"), "禁止后台执行 (&)"),
    (re.compile(r"`"), "禁止反引号命令替换 (`...`)"),
    (re.compile(r"\$\("), "禁止子命令替换 ($(...))"),
    (re.compile(r"<\(|>\("), "禁止进程替换 (<(...), >(...))"),
]

# 允许的纯只读基础命令白名单
ALLOWED_BASE_COMMANDS: set[str] = {
    # 文件与日志只读
    "cat",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "zgrep",
    "zcat",
    "xzcat",
    "bzcat",
    "tar",
    "unzip",
    "gzip",
    "ls",
    "stat",
    "file",
    "wc",
    "du",
    "find",
    "readlink",
    "realpath",
    "md5sum",
    "sha256sum",
    "awk",
    "sed",
    "cut",
    "sort",
    "uniq",
    "tr",
    "strings",
    "hexdump",
    "xxd",
    "diff",
    "jq",
    # 进程、网络、系统状态只读
    "ps",
    "top",
    "uptime",
    "free",
    "df",
    "ss",
    "netstat",
    "tcpdump",
    "ping",
    "traceroute",
    "dig",
    "nslookup",
    "ethtool",
    "arp",
    "ip",
    "ifconfig",
    "route",
    "lsof",
    "iostat",
    "vmstat",
    "mpstat",
    "sar",
    "hostname",
    "uname",
    "date",
    "timedatectl",
    "who",
    "w",
    "last",
    "dmesg",
    "lsblk",
    "mount",
    "env",
    "printenv",
    "id",
    "pwd",
    "which",
    "whereis",
    "timeout",
    # 服务/容器/日志只读（会进一步校验子命令）
    "systemctl",
    "service",
    "journalctl",
    "docker",
    "crictl",
    "kubectl",
    "supervisorctl",
    # 受控只读客户端（会进一步校验参数）
    "curl",
    "redis-cli",
    "mysql",
}

ALLOWED_SYSTEMCTL_SUBCMDS = {
    "status",
    "is-active",
    "is-enabled",
    "is-failed",
    "list-units",
    "list-unit-files",
    "show",
    "cat",
}

ALLOWED_DOCKER_SUBCMDS = {
    "ps",
    "logs",
    "inspect",
    "stats",
    "images",
    "info",
    "version",
    "top",
    "port",
}

ALLOWED_KUBECTL_SUBCMDS = {
    "get",
    "describe",
    "logs",
    "top",
    "cluster-info",
    "version",
    "api-resources",
}

ALLOWED_SUPERVISORCTL_SUBCMDS = {"status", "tail", "pid", "version"}

ALLOWED_REDIS_CMDS = {
    "get",
    "mget",
    "hget",
    "hgetall",
    "hmget",
    "hlen",
    "hkeys",
    "keys",
    "scan",
    "ttl",
    "pttl",
    "type",
    "exists",
    "info",
    "ping",
    "dbsize",
    "llen",
    "lrange",
    "smembers",
    "scard",
    "zrange",
    "zcard",
}

FORBIDDEN_FIND_ARGS = {
    "-delete",
    "-exec",
    "-execdir",
    "-ok",
    "-okdir",
    "-fprint",
    "-fprint0",
    "-fprintf",
    "-fls",
}

FORBIDDEN_CURL_WRITE_FLAGS = {
    "-o",
    "--output",
    "-O",
    "--remote-name",
    "-T",
    "--upload-file",
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "-F",
    "--form",
    "-D",
    "--dump-header",
}


class ReadOnlyCommandError(ValueError):
    """命令违反只读安全策略时抛出。"""


class SSHBudgetExceededError(RuntimeError):
    """单轮排查只读命令调用次数达到预算上限时抛出。"""

    def __init__(self, used_calls: int, max_calls: int) -> None:
        self.used_calls = used_calls
        self.max_calls = max_calls
        super().__init__(
            f"本轮只读查询步数预算已用完（已执行 {used_calls}/{max_calls} 条）。"
            f"请立即停止继续探索，基于现有证据输出阶段性结论，并列出 2~3 个下一步候选排查方向供人工确认后再继续。"
        )


def _strip_quoted_strings(cmd: str) -> str:
    """移除单/双引号内部内容，避免把 grep 'a>b' 误判为重定向。"""
    result: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in cmd:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if not in_single and not in_double:
            result.append(ch)
    return "".join(result)


def _split_pipeline(cmd: str) -> list[str]:
    """按引号外的单竖线 `|` 切分管道段。"""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in cmd:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if ch == "|" and not in_single and not in_double:
            segments.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _validate_single_segment(segment: str) -> None:
    try:
        tokens = shlex.split(segment, posix=True)
    except ValueError as exc:
        raise ReadOnlyCommandError(f"命令语法无法解析，已拒绝执行: {exc}") from exc

    if not tokens:
        raise ReadOnlyCommandError("禁止空管道段")

    base = tokens[0]
    # 拒绝路径形式的任意二进制（仅允许白名单命令名或 /usr/bin/<allowed>）
    cmd_name = base.rsplit("/", 1)[-1]
    if cmd_name not in ALLOWED_BASE_COMMANDS:
        raise ReadOnlyCommandError(f"命令 `{cmd_name}` 不在只读白名单内，已拒绝执行")

    args = tokens[1:]

    if cmd_name == "sed":
        for a in args:
            if a == "-i" or a.startswith("-i") or a.startswith("--in-place"):
                raise ReadOnlyCommandError("禁止 sed 原地修改文件 (-i)")
            if re.search(r"(?:^|;)\s*w\s+", a):
                raise ReadOnlyCommandError("禁止 sed 写文件指令 (w)")

    elif cmd_name == "awk":
        joined = " ".join(args)
        if re.search(r"\bsystem\s*\(", joined) or ">" in joined or "getline" in joined:
            raise ReadOnlyCommandError("禁止 awk 执行外部命令或写文件")

    elif cmd_name == "find":
        for a in args:
            if a in FORBIDDEN_FIND_ARGS:
                raise ReadOnlyCommandError(f"禁止 find 使用危险参数 `{a}`")

    elif cmd_name == "mount":
        if args:
            raise ReadOnlyCommandError("mount 仅允许无参数只读查看挂载状态")

    elif cmd_name == "systemctl":
        subcmds = [a for a in args if not a.startswith("-")]
        if not subcmds or subcmds[0] not in ALLOWED_SYSTEMCTL_SUBCMDS:
            raise ReadOnlyCommandError(
                f"systemctl 仅允许只读子命令 {sorted(ALLOWED_SYSTEMCTL_SUBCMDS)}"
            )

    elif cmd_name == "service":
        if not args or ("status" not in args and "--status-all" not in args):
            raise ReadOnlyCommandError("service 仅允许 status / --status-all 只读查询")

    elif cmd_name in {"docker", "crictl"}:
        subcmds = [a for a in args if not a.startswith("-")]
        if not subcmds or subcmds[0] not in ALLOWED_DOCKER_SUBCMDS:
            raise ReadOnlyCommandError(
                f"{cmd_name} 仅允许只读子命令 {sorted(ALLOWED_DOCKER_SUBCMDS)}"
            )

    elif cmd_name == "kubectl":
        subcmds = [a for a in args if not a.startswith("-")]
        if not subcmds or subcmds[0] not in ALLOWED_KUBECTL_SUBCMDS:
            raise ReadOnlyCommandError(
                f"kubectl 仅允许只读子命令 {sorted(ALLOWED_KUBECTL_SUBCMDS)}（容器内只读排查请使用 --hops k8s:<ns>/<pod>）"
            )

    elif cmd_name == "supervisorctl":
        subcmds = [a for a in args if not a.startswith("-")]
        if not subcmds or subcmds[0] not in ALLOWED_SUPERVISORCTL_SUBCMDS:
            raise ReadOnlyCommandError(
                f"supervisorctl 仅允许只读子命令 {sorted(ALLOWED_SUPERVISORCTL_SUBCMDS)}"
            )

    elif cmd_name == "curl":
        for idx, a in enumerate(args):
            if a in FORBIDDEN_CURL_WRITE_FLAGS or a.startswith("--output=") or a.startswith("--data="):
                raise ReadOnlyCommandError(f"curl 禁止写操作或落盘参数 `{a}`")
            if a in {"-X", "--request"} and idx + 1 < len(args):
                method = args[idx + 1].upper()
                if method not in {"GET", "HEAD", "OPTIONS"}:
                    raise ReadOnlyCommandError(f"curl 禁止非只读 HTTP 方法 `{method}`")

    elif cmd_name == "redis-cli":
        # 跳过选项及其值，检查实际执行的 redis 命令
        i = 0
        redis_cmd = None
        opts_with_val = {"-h", "-p", "-a", "-n", "-s", "--user", "--pass", "-u"}
        while i < len(args):
            if args[i] in opts_with_val:
                i += 2
                continue
            if args[i].startswith("-"):
                i += 1
                continue
            redis_cmd = args[i].lower()
            break
        if not redis_cmd or redis_cmd not in ALLOWED_REDIS_CMDS:
            raise ReadOnlyCommandError(f"redis-cli 仅允许只读命令，已拒绝 `{redis_cmd or '交互模式'}`")

    elif cmd_name == "mysql":
        # 必须通过 -e 执行明确只读 SQL
        sql = None
        for idx, a in enumerate(args):
            if a in {"-e", "--execute"} and idx + 1 < len(args):
                sql = args[idx + 1].strip()
                break
            if a.startswith("--execute="):
                sql = a.split("=", 1)[1].strip()
                break
        if not sql:
            raise ReadOnlyCommandError("mysql 仅允许通过 -e 执行单条只读查询")
        if not re.match(r"^(SELECT|SHOW|DESCRIBE|DESC|EXPLAIN)\b", sql, re.IGNORECASE):
            raise ReadOnlyCommandError("mysql 仅允许 SELECT / SHOW / DESCRIBE / EXPLAIN 只读语句")
        if re.search(r"\b(INTO\s+OUTFILE|INTO\s+DUMPFILE|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|SET\s+GLOBAL)\b", sql, re.IGNORECASE):
            raise ReadOnlyCommandError("mysql 查询包含写操作关键字，已拒绝")

    elif cmd_name == "tar":
        _validate_tar_args(args)

    elif cmd_name == "unzip":
        _validate_unzip_args(args)

    elif cmd_name == "gzip":
        _validate_gzip_args(args)

    elif cmd_name == "tcpdump":
        _validate_tcpdump_args(args)

    elif cmd_name == "ping":
        has_count = any(a == "-c" or (a.startswith("-c") and a[2:].isdigit()) for a in args)
        if not has_count:
            raise ReadOnlyCommandError("ping 必须指定 -c <次数>（如 ping -c 4 <host>），禁止无限运行")

    elif cmd_name == "timeout":
        _validate_timeout_args(args)


def _extract_tar_short_flags(args: list[str]) -> set[str]:
    """提取 tar 短选项字符（兼容 `tar -ztvf` 及无短横旧式 `tar ztvf`）。"""
    flags: set[str] = set()
    for idx, a in enumerate(args):
        if a == "--":
            break
        if a.startswith("--"):
            continue
        if a.startswith("-") and len(a) > 1:
            # 跳过 -f / -C 后紧跟的参数值（仅收集字母开关）
            for ch in a[1:]:
                flags.add(ch)
                if ch in {"f", "C", "T", "X"}:
                    break
        elif idx == 0 and re.fullmatch(r"[A-Za-z]+", a):
            for ch in a:
                flags.add(ch)
                if ch in {"f", "C", "T", "X"}:
                    break
    return flags


def _validate_tar_args(args: list[str]) -> None:
    if not args:
        raise ReadOnlyCommandError("tar 缺少参数，仅允许 -t（列出目录）或 -xO（解压到标准输出）只读模式")
    forbidden_long = (
        "--create",
        "--append",
        "--update",
        "--delete",
        "--concatenate",
        "--catenate",
        "--to-command",
        "--checkpoint-action",
        "--rsh-command",
        "--use-compress-program",
        "--remove-files",
    )
    for a in args:
        low = a.lower()
        if any(low == fl or low.startswith(fl + "=") for fl in forbidden_long):
            raise ReadOnlyCommandError(f"tar 禁止写盘或命令执行参数 `{a}`")

    short_flags = _extract_tar_short_flags(args)
    if short_flags & {"c", "r", "u", "A", "I"}:
        raise ReadOnlyCommandError("tar 禁止创建/追加/更新归档或自定义压缩程序（-c/-r/-u/-A/-I）")

    is_list = ("t" in short_flags) or ("--list" in args)
    is_extract = ("x" in short_flags) or ("--extract" in args) or ("--get" in args)
    to_stdout = ("O" in short_flags) or ("--to-stdout" in args)

    if is_list and not is_extract:
        return
    if is_extract and to_stdout:
        return
    if is_extract and not to_stdout:
        raise ReadOnlyCommandError("tar 解压禁止直接写盘，请加上 -O / --to-stdout 输出到标准输出（如 tar -xOf backup.tar.gz path/to/file）")
    raise ReadOnlyCommandError("tar 仅允许只读列目录（-t/--list）或解压到标准输出（-xO/--to-stdout）")


def _validate_unzip_args(args: list[str]) -> None:
    if not args:
        raise ReadOnlyCommandError("unzip 仅允许只读模式（-l 列目录 / -p 解压到标准输出 / -t 校验）")
    if any(a == "-d" or a.startswith("-d") for a in args):
        raise ReadOnlyCommandError("unzip 禁止 -d 解压落盘")
    readonly_flags = {"-l", "-v", "-p", "-c", "-t", "-Z"}
    if not any(a in readonly_flags for a in args):
        raise ReadOnlyCommandError("unzip 禁止直接解压落盘，仅允许 -l（列表）/-p（输出到 stdout）/-t（测试）")


def _validate_gzip_args(args: list[str]) -> None:
    short_flags: set[str] = set()
    for a in args:
        if a.startswith("-") and not a.startswith("--"):
            short_flags.update(a[1:])
    if ("l" in short_flags or "--list" in args) or ("t" in short_flags or "--test" in args):
        return
    has_decompress = ("d" in short_flags) or ("--decompress" in args) or ("--uncompress" in args)
    has_stdout = ("c" in short_flags) or ("--stdout" in args) or ("--to-stdout" in args)
    if has_decompress and has_stdout:
        return
    raise ReadOnlyCommandError("gzip 仅允许 -l（列表）、-t（测试）或 -dc（解压到标准输出，不修改原文件）")


def _validate_tcpdump_args(args: list[str], wrapped_by_timeout: bool = False) -> None:
    forbidden_flags = {"-w", "-W", "-C", "-G", "-z", "--postrotate-command"}
    for a in args:
        if a in forbidden_flags or any(a.startswith(f + "=") for f in ("--postrotate-command",)):
            raise ReadOnlyCommandError(f"tcpdump 禁止写文件或执行外部脚本参数 `{a}`")
        if len(a) > 2 and a[:2] in {"-w", "-W", "-C", "-G", "-z"}:
            raise ReadOnlyCommandError(f"tcpdump 禁止写文件或执行外部脚本参数 `{a}`")

    # 读取已有 pcap 文件（-r）天然会结束；实时抓包必须带 -c 限制包数或由 timeout 包裹
    has_read_file = any(a == "-r" or a.startswith("-r") for a in args)
    if has_read_file or wrapped_by_timeout:
        return

    count_val: int | None = None
    for idx, a in enumerate(args):
        if a == "-c" and idx + 1 < len(args) and args[idx + 1].isdigit():
            count_val = int(args[idx + 1])
            break
        if a.startswith("-c") and a[2:].isdigit():
            count_val = int(a[2:])
            break
    if count_val is None:
        raise ReadOnlyCommandError(
            "tcpdump 实时抓包必须指定 -c <包数> 或用 `timeout <秒> tcpdump ...` 包裹，防止无限阻塞"
        )
    if count_val <= 0 or count_val > 5000:
        raise ReadOnlyCommandError(f"tcpdump -c 抓包条数必须在 1~5000 之间（当前 {count_val}）")


def _validate_timeout_args(args: list[str]) -> None:
    # 跳过 timeout 自身的可选标志，定位 <duration> 和 <subcommand>
    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        if args[idx] in {"-k", "-s", "--kill-after", "--signal"}:
            idx += 2
        else:
            idx += 1
    if idx + 1 >= len(args):
        raise ReadOnlyCommandError("timeout 用法错误，期望：`timeout <秒数> <只读命令>`")
    duration = args[idx]
    m = re.fullmatch(r"(\d+(?:\.\d+)?)s?", duration)
    if not m or float(m.group(1)) <= 0 or float(m.group(1)) > 300:
        raise ReadOnlyCommandError(f"timeout 时长必须在 1~300 秒内（当前 `{duration}`）")
    sub_tokens = args[idx + 1 :]
    sub_cmd_name = sub_tokens[0].rsplit("/", 1)[-1]
    if sub_cmd_name == "timeout":
        raise ReadOnlyCommandError("禁止嵌套使用 timeout")
    if sub_cmd_name == "tcpdump":
        _validate_tcpdump_args(sub_tokens[1:], wrapped_by_timeout=True)
        return
    sub_seg = " ".join(shlex.quote(t) for t in sub_tokens)
    _validate_single_segment(sub_seg)


SLOW_SCAN_BASE_CMDS = frozenset({"zgrep", "zcat", "xzcat", "bzcat", "tar", "unzip", "gzip"})
MIN_SLOW_SCAN_TIMEOUT = 180
DUMP_WRITE_BASE_CMDS = frozenset({"gs_dump", "gs_dumpall", "mysqldump", "pg_dump", "su"})
MIN_DUMP_TIMEOUT = 300

DEFAULT_SAFE_WRITE_DIRS: tuple[str, ...] = ("/tmp", "/opt/data/backup")
ALLOWED_CONTROLLED_WRITE_COMMANDS: frozenset[str] = frozenset(
    {"su", "mkdir", "chown", "chmod", "gs_dump", "gs_dumpall", "mysqldump", "pg_dump", "cp", "mv"}
)
SAFE_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.\-]{0,31}$", re.IGNORECASE)


def parse_safe_write_dirs(raw: str | tuple[str, ...] | list[str] | None) -> tuple[str, ...]:
    if raw is None:
        return DEFAULT_SAFE_WRITE_DIRS
    items = [x.strip() for x in raw.split(",")] if isinstance(raw, str) else [str(x).strip() for x in raw]
    cleaned: list[str] = []
    for item in items:
        if not item:
            continue
        norm = posixpath.normpath(item)
        if norm.startswith("/") and norm != "/":
            cleaned.append(norm)
    return tuple(cleaned) or DEFAULT_SAFE_WRITE_DIRS


def _is_path_under_safe_dirs(raw_path: str, safe_dirs: tuple[str, ...]) -> bool:
    """严格校验远端路径必须为绝对路径，且归一化后严格位于安全写目录白名单内（禁止 .. 越狱与写根目录本身）。"""
    p = (raw_path or "").strip()
    if not p.startswith("/"):
        return False
    if any(ch in p for ch in ("*", "?", "[", "]")):
        return False
    norm = posixpath.normpath(p)
    for base in safe_dirs:
        b = posixpath.normpath(base)
        if norm == b or norm.startswith(b + "/"):
            return True
    return False


def _require_safe_path(raw_path: str, safe_dirs: tuple[str, ...], cmd_label: str) -> None:
    if not _is_path_under_safe_dirs(raw_path, safe_dirs):
        allowed_txt = "、".join(safe_dirs)
        raise ReadOnlyCommandError(
            f"{cmd_label} 目标路径 `{raw_path}` 不在允许的安全写目录（{allowed_txt}）内，已拦截"
        )


def _validate_controlled_write_segment(segment: str, safe_dirs: tuple[str, ...], depth: int = 0) -> None:
    """校验单段受控写/导出命令（仅在企微人工「确认执行」后调用）。"""
    if depth > 2:
        raise ReadOnlyCommandError("受控命令嵌套层级过深，已拦截")
    try:
        tokens = shlex.split(segment, posix=True)
    except ValueError as exc:
        raise ReadOnlyCommandError(f"命令语法无法解析，已拒绝执行: {exc}") from exc
    if not tokens:
        raise ReadOnlyCommandError("禁止空管道段")

    cmd_name = tokens[0].rsplit("/", 1)[-1]
    args = tokens[1:]

    # 1. 普通只读命令复用原有严格白名单（tar 在受控写模式下额外支持 -c/-x 写入安全目录）
    if cmd_name == "tar":
        _validate_controlled_tar_args(args, safe_dirs)
        return
    if cmd_name in ALLOWED_BASE_COMMANDS:
        _validate_single_segment(segment)
        return
    if cmd_name not in ALLOWED_CONTROLLED_WRITE_COMMANDS:
        raise ReadOnlyCommandError(
            f"命令 `{cmd_name}` 不在受控执行白名单内，已拒绝执行（允许的受控写/导出命令：{', '.join(sorted(ALLOWED_CONTROLLED_WRITE_COMMANDS))}）"
        )

    if cmd_name == "mkdir":
        targets: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in {"-m", "--mode", "-Z", "--context"}:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            targets.append(a)
            i += 1
        if not targets:
            raise ReadOnlyCommandError("mkdir 缺少目标目录路径")
        for t in targets:
            _require_safe_path(t, safe_dirs, "mkdir")

    elif cmd_name in {"chown", "chmod"}:
        positional: list[str] = []
        for a in args:
            if a.startswith("-"):
                continue
            positional.append(a)
        if len(positional) < 2:
            raise ReadOnlyCommandError(f"{cmd_name} 缺少属主/权限或目标路径")
        for t in positional[1:]:
            _require_safe_path(t, safe_dirs, cmd_name)

    elif cmd_name in {"gs_dump", "gs_dumpall", "pg_dump", "mysqldump"}:
        # 校验输出文件参数（-f / --file / -r / --result-file）必须在安全目录内
        out_paths: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in {"-f", "--file", "-r", "--result-file"} and i + 1 < len(args):
                out_paths.append(args[i + 1])
                i += 2
                continue
            for pref in ("-f=", "--file=", "-r=", "--result-file="):
                if a.startswith(pref):
                    out_paths.append(a.split("=", 1)[1])
                    break
            else:
                if len(a) > 2 and a[:2] in {"-f", "-r"} and a[2] == "/":
                    out_paths.append(a[2:])
            i += 1
        for op in out_paths:
            _require_safe_path(op, safe_dirs, cmd_name)

    elif cmd_name == "cp":
        positional = [a for a in args if not a.startswith("-")]
        if len(positional) < 2:
            raise ReadOnlyCommandError("cp 缺少源路径或目标路径")
        _require_safe_path(positional[-1], safe_dirs, "cp")

    elif cmd_name == "mv":
        positional = [a for a in args if not a.startswith("-")]
        if len(positional) < 2:
            raise ReadOnlyCommandError("mv 缺少源路径或目标路径")
        # mv 源与目标都必须在安全目录内，防止移走系统/业务文件
        for p in positional:
            _require_safe_path(p, safe_dirs, "mv")

    elif cmd_name == "su":
        # 仅允许 su [-] <user> -c "<受控单条命令>"，禁止交互式 shell
        inner_cmd: str | None = None
        target_user: str | None = None
        i = 0
        while i < len(args):
            a = args[i]
            if a in {"-", "-l", "--login", "-m", "-p", "--preserve-environment"}:
                i += 1
                continue
            if a in {"-s", "--shell", "-g", "--group", "-G", "--supp-group"}:
                i += 2
                continue
            if a in {"-c", "--command"} and i + 1 < len(args):
                inner_cmd = args[i + 1]
                i += 2
                continue
            if a.startswith("--command="):
                inner_cmd = a.split("=", 1)[1]
                i += 1
                continue
            if a.startswith("-"):
                raise ReadOnlyCommandError(f"su 不支持参数 `{a}`")
            if target_user is None:
                target_user = a
                i += 1
                continue
            raise ReadOnlyCommandError(f"su 存在多余位置参数 `{a}`")
        if target_user and not SAFE_USERNAME_RE.match(target_user):
            raise ReadOnlyCommandError(f"su 目标用户名非法：`{target_user}`")
        if not inner_cmd or not inner_cmd.strip():
            raise ReadOnlyCommandError("su 必须通过 -c 指定单条受控命令，禁止交互式切换")
        validate_controlled_write_command(inner_cmd, safe_dirs=safe_dirs, _depth=depth + 1)


def _validate_controlled_tar_args(args: list[str], safe_dirs: tuple[str, ...]) -> None:
    """受控写模式下的 tar：允许只读模式，或写入/解压到安全目录（仍禁 --to-command 等危险参数）。"""
    try:
        _validate_tar_args(args)
        return
    except ReadOnlyCommandError:
        pass

    forbidden_long = ("--to-command", "--checkpoint-action", "--rsh-command", "--use-compress-program", "--remove-files")
    for a in args:
        low = a.lower()
        if any(low == fl or low.startswith(fl + "=") for fl in forbidden_long):
            raise ReadOnlyCommandError(f"tar 禁止危险执行参数 `{a}`")

    short_flags = _extract_tar_short_flags(args)
    is_create = ("c" in short_flags) or ("--create" in args)
    is_extract = ("x" in short_flags) or ("--extract" in args) or ("--get" in args)

    f_path = ""
    c_dir = ""
    for idx, a in enumerate(args):
        if a in {"-f", "--file"} and idx + 1 < len(args):
            f_path = args[idx + 1]
        elif a.startswith("--file="):
            f_path = a.split("=", 1)[1]
        elif a.startswith("-") and not a.startswith("--") and "f" in a[1:] and idx + 1 < len(args):
            f_path = args[idx + 1]
        if a in {"-C", "--directory"} and idx + 1 < len(args):
            c_dir = args[idx + 1]
        elif a.startswith("--directory="):
            c_dir = a.split("=", 1)[1]

    if is_create:
        if not f_path:
            raise ReadOnlyCommandError("tar 创建归档必须通过 -f 指定输出路径（且在安全目录内）")
        _require_safe_path(f_path, safe_dirs, "tar -c")
        return
    if is_extract:
        if not c_dir:
            raise ReadOnlyCommandError("tar 解压落盘必须通过 -C 指定目标目录（且在安全目录内）")
        _require_safe_path(c_dir, safe_dirs, "tar -x")
        return
    raise ReadOnlyCommandError("tar 参数不合法，仅允许只读模式或向安全目录创建/解压归档")


def validate_controlled_write_command(
    command: str,
    safe_dirs: tuple[str, ...] = DEFAULT_SAFE_WRITE_DIRS,
    _depth: int = 0,
) -> str:
    """校验经人工二次确认的受控写/导出命令（严禁破坏性命令、严禁越权写非安全目录、严禁 shell 注入）。"""
    cleaned = command.strip()
    if not cleaned:
        raise ReadOnlyCommandError("命令不能为空")
    check_text = SAFE_STDERR_DEVNULL_RE.sub(" ", cleaned).strip()
    unquoted = _strip_quoted_strings(check_text)
    for pattern, reason in FORBIDDEN_SHELL_PATTERNS:
        if pattern.search(unquoted):
            raise ReadOnlyCommandError(reason)

    segments = _split_pipeline(check_text)
    if not segments:
        raise ReadOnlyCommandError("命令不能为空")
    for seg in segments:
        _validate_controlled_write_segment(seg, safe_dirs=safe_dirs, depth=_depth)
    return cleaned


def effective_command_timeout(command: str, base_timeout: int, allow_controlled_write: bool = False) -> int:
    """对 zgrep/tar 等大压缩包扫描放宽至 >=180s；受控导出命令（gs_dump/mysqldump/su）放宽至 >=300s。"""
    eff = base_timeout
    for seg in _split_pipeline(command):
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue
        cmd_name = tokens[0].rsplit("/", 1)[-1]
        if cmd_name == "timeout":
            for tok in tokens[1:]:
                if not tok.startswith("-") and not re.fullmatch(r"\d+(?:\.\d+)?s?", tok):
                    cmd_name = tok.rsplit("/", 1)[-1]
                    break
        if allow_controlled_write and cmd_name in DUMP_WRITE_BASE_CMDS:
            eff = max(eff, MIN_DUMP_TIMEOUT)
        elif cmd_name in SLOW_SCAN_BASE_CMDS:
            eff = max(eff, MIN_SLOW_SCAN_TIMEOUT)
    return eff


SAFE_STDERR_DEVNULL_RE = re.compile(r"(?:^|\s)2\s*>\s*/dev/null(?=\s|\||$)")
NO_COMPRESS_BASE_CMDS = frozenset(
    {"mysql", "redis-cli", "cat", "head", "ls", "ps", "df", "free", "ss", "netstat", "stat", "file", "tar", "unzip", "jq", "diff"}
)


def should_compress_output(command: str, raw_out: str, compress_flag: bool) -> bool:
    """仅对超长非结构化日志输出（>3000 字符）启用 Layer 0 压缩，SQL/配置/短定向检索 100% 保留原文。"""
    if not compress_flag or not raw_out or len(raw_out) <= 3000:
        return False
    first_seg = _split_pipeline(command)[0] if command.strip() else ""
    try:
        tokens = shlex.split(first_seg, posix=True)
    except ValueError:
        tokens = first_seg.split()
    if tokens:
        base = tokens[0].rsplit("/", 1)[-1]
        if base in NO_COMPRESS_BASE_CMDS:
            return False
    return True


def validate_readonly_command(command: str) -> str:
    """校验命令是否严格满足只读约束，不合规直接抛出 ReadOnlyCommandError。"""
    cleaned = command.strip()
    if not cleaned:
        raise ReadOnlyCommandError("命令不能为空")

    # 放行仅丢弃标准错误的 `2>/dev/null`（纯静默报错，不写入任何文件），其余重定向一律拦截
    check_text = SAFE_STDERR_DEVNULL_RE.sub(" ", cleaned).strip()

    unquoted = _strip_quoted_strings(check_text)
    for pattern, reason in FORBIDDEN_SHELL_PATTERNS:
        if pattern.search(unquoted):
            raise ReadOnlyCommandError(reason)

    segments = _split_pipeline(check_text)
    if not segments:
        raise ReadOnlyCommandError("命令不能为空")

    for seg in segments:
        _validate_single_segment(seg)

    return cleaned


def truncate_keep_head_and_tail(text: str, max_chars: int) -> tuple[str, bool]:
    """超长输出时保留头部 25% + 尾部 75%，防止截断丢弃日志最末尾的最新 FATAL/panic 报错。"""
    if len(text) <= max_chars:
        return text, False
    head_len = max(500, int(max_chars * 0.25))
    tail_len = max(500, max_chars - head_len)
    omitted = len(text) - head_len - tail_len
    merged = (
        f"{text[:head_len]}\n"
        f"...[中间省略 {omitted} 字符，已保留头部与尾部最新日志]...\n"
        f"{text[-tail_len:]}"
    )
    return merged, True


def parse_host_port(endpoint: str, default_port: int = 22) -> tuple[str, int]:
    """解析 `10.0.0.10:20010` 或 `10.0.0.10` 格式。"""
    text = endpoint.strip()
    if ":" in text:
        host, port_str = text.rsplit(":", 1)
        return host.strip(), int(port_str.strip())
    return text, default_port


@dataclass
class SSHExecResult:
    node: NodeTarget
    command: str
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool = False
    used_calls: int = 0
    remaining_calls: int | None = None


def parse_hops_arg(hops_raw: str) -> list[str]:
    """解析 `--hops` 参数（支持逗号 `,` 或 `->` 分隔的多级跳转路径）。"""
    if not hops_raw or not hops_raw.strip():
        return []
    parts = re.split(r"(?:\s*->\s*|\s*,\s*)", hops_raw.strip())
    return [p.strip() for p in parts if p.strip()]


def build_multihop_remote_command(
    validated_cmd: str,
    *,
    node: NodeTarget = "direct",
    hops: list[str] | None = None,
    deploy_mode: DeployMode = "single",
) -> tuple[str, str]:
    """根据部署模式与跳链构造受控多级跳转命令（内层命令必须已通过只读白名单校验）。

    安全门控：
    - 仅 `dual`（双机）、`multi`（多机）、`cluster`（容器化集群）模式开放跳转；
    - `single` 单机模式禁止任何 `--hops` 或跨节点跳转；
    - 最多允许 3 级跳转，每一跳的目标名均做严格白名单字符校验并逐层 `shlex.quote` 封装。
    """
    effective_hops: list[str] = [h.strip() for h in (hops or []) if h and h.strip()]
    if node in {"master", "slave"}:
        if not effective_hops or effective_hops[0].lower() != node:
            effective_hops.insert(0, node)
    elif node != "direct":
        raise ReadOnlyCommandError(f"不支持的目标节点: {node}")

    if not effective_hops:
        return validated_cmd, "direct"

    # 双机快捷 node=master/slave 兼容旧用法；若显式传入 hops 则必须为 dual/multi/cluster
    if deploy_mode not in MULTI_HOP_ALLOWED_MODES:
        if hops or node == "direct":
            raise ReadOnlyCommandError(
                f"当前为单机模式（single），未开放多级跳转（`{' -> '.join(effective_hops)}`）；"
                f"仅在双机、多机或容器化集群环境下开放。"
            )

    if len(effective_hops) > MAX_JUMP_HOPS:
        raise ReadOnlyCommandError(f"最多仅允许 {MAX_JUMP_HOPS} 级受控跳转，当前请求了 {len(effective_hops)} 级")

    wrapped = validated_cmd
    # 从最内层跳向外层逐级封装
    for hop in reversed(effective_hops):
        low_hop = hop.lower()
        if low_hop.startswith("docker:"):
            container = hop.split(":", 1)[1].strip()
            if not SAFE_CONTAINER_RE.match(container):
                raise ReadOnlyCommandError(f"非法 Docker 容器名：`{container}`")
            wrapped = f"docker exec {shlex.quote(container)} sh -c {shlex.quote(wrapped)}"
            continue

        if low_hop.startswith("k8s:") or low_hop.startswith("pod:"):
            target = hop.split(":", 1)[1].strip()
            ns = ""
            pod = target
            if "/" in target:
                ns, pod = target.split("/", 1)
                ns, pod = ns.strip(), pod.strip()
                if not SAFE_K8S_NAME_RE.match(ns):
                    raise ReadOnlyCommandError(f"非法 K8s Namespace 名：`{ns}`")
            if not SAFE_K8S_NAME_RE.match(pod):
                raise ReadOnlyCommandError(f"非法 K8s Pod 名：`{pod}`")
            ns_arg = f"-n {shlex.quote(ns)} " if ns else ""
            wrapped = f"kubectl exec {ns_arg}{shlex.quote(pod)} -- sh -c {shlex.quote(wrapped)}"
            continue

        # SSH 节点跳：支持 alias（master/slave/node1）、IP、user@host、host:port
        m = SAFE_SSH_HOST_RE.match(hop)
        if not m:
            raise ReadOnlyCommandError(f"非法 SSH 跳转目标：`{hop}`（仅允许主机名/IP/user@host[:port]）")
        user = m.group("user")
        host = m.group("host")
        port_str = m.group("port")
        port_arg = ""
        if port_str:
            port_num = int(port_str)
            if not (1 <= port_num <= 65535):
                raise ReadOnlyCommandError(f"非法 SSH 跳转端口：`{port_str}`")
            port_arg = f"-p {port_num} "
        ssh_target = f"{user}@{host}" if user else host
        wrapped = (
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8 "
            f"{port_arg}{shlex.quote(ssh_target)} {shlex.quote(wrapped)}"
        )

    route_label = " -> ".join(effective_hops)
    return wrapped, route_label


class ReadOnlySSHClient:
    """封装受控只读 SSH 执行能力，支持单机直连、双机/多机/容器集群受控多级跳转、只读审计与单轮步数预算。"""

    def __init__(
        self,
        endpoint: str,
        username: str = "root",
        password: str = "your_ssh_password",
        default_port: int = 22,
        connect_timeout: int = 10,
        command_timeout: int = 60,
        max_output_chars: int = 12000,
        audit_file: Path | str | None = None,
        max_calls: int | None = None,
        deploy_mode: DeployMode = "single",
        credentials_book_path: Path | str | None = None,
        credentials_cache_path: Path | str | None = None,
    ) -> None:
        self.endpoint = endpoint
        self.host, self.port = parse_host_port(endpoint, default_port=default_port)
        self.username = username
        self.password = password
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout
        self.max_output_chars = max_output_chars
        self.audit_file = audit_file or os.getenv("OPS_BOT_AUDIT_FILE", "").strip() or None
        self.deploy_mode: DeployMode = deploy_mode
        self.credentials_book_path = Path(credentials_book_path) if credentials_book_path else None
        self.credentials_cache_path = Path(credentials_cache_path) if credentials_cache_path else None
        if max_calls is not None:
            self.max_calls = max_calls
        else:
            env_max = os.getenv("OPS_BOT_MAX_SSH_CALLS", "0").strip()
            self.max_calls = int(env_max) if env_max.isdigit() else 0
        self._local_calls = 0

    def _count_used_calls(self) -> int:
        if self.audit_file:
            entries = load_audit_entries(self.audit_file)
            return sum(1 for e in entries if e.status not in {"BLOCKED", "PREFLIGHT"})
        return self._local_calls

    def _record_audit(
        self,
        node: NodeTarget,
        command: str,
        status: str,
        exit_code: int | None = None,
        reason: str = "",
    ) -> None:
        append_audit_entry(
            self.audit_file,
            AuditEntry(
                time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                endpoint=f"{self.host}:{self.port}",
                node=node,
                command=command,
                status=status,
                exit_code=exit_code,
                reason=reason,
            ),
        )

    def _build_remote_command(
        self,
        validated_cmd: str,
        node: NodeTarget,
        hops: list[str] | None = None,
    ) -> tuple[str, str]:
        return build_multihop_remote_command(
            validated_cmd,
            node=node,
            hops=hops,
            deploy_mode=self.deploy_mode,
        )

    def _connect_with_fallback(self) -> paramiko.SSHClient:
        """连接远端 SSH；若认证失败则自动按本地密码本逐一尝试，成功后缓存凭据供同环境复用。"""
        ep_key = f"{self.host}:{self.port}"
        candidates = build_credential_candidates(
            endpoint=ep_key,
            primary_user=self.username,
            primary_password=self.password,
            book_path=self.credentials_book_path,
            cache_path=self.credentials_cache_path,
        )
        last_auth_err: Exception | None = None
        for idx, cred in enumerate(candidates):
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=cred.user,
                    password=cred.password,
                    timeout=self.connect_timeout,
                    banner_timeout=self.connect_timeout,
                    auth_timeout=self.connect_timeout,
                    look_for_keys=False,
                    allow_agent=False,
                )
                self.username = cred.user
                self.password = cred.password
                if cred.note != "cache":
                    save_cached_credential(
                        ep_key,
                        cred.user,
                        cred.password,
                        cache_path=self.credentials_cache_path,
                    )
                return client
            except paramiko.AuthenticationException as exc:
                last_auth_err = exc
                try:
                    client.close()
                except Exception:
                    pass
                continue
            except Exception:
                try:
                    client.close()
                except Exception:
                    pass
                raise

        tried_users = ", ".join(dict.fromkeys(c.user for c in candidates))
        raise paramiko.AuthenticationException(
            f"SSH 认证失败（已依次尝试主凭据及本地密码本共 {len(candidates)} 组凭据，涉及账号：{tried_users}，均未通过）。"
            f"请核对账号密码或补充本地 `ssh_credentials.json`。"
        ) from last_auth_err

    def execute(
        self,
        command: str,
        node: NodeTarget = "direct",
        compress: bool = True,
        hops: list[str] | None = None,
        *,
        allow_controlled_write: bool = False,
        safe_write_dirs: tuple[str, ...] | None = None,
    ) -> SSHExecResult:
        """先校验步数预算、跳转门控与安全白名单，再连接远端执行，按需启用智能日志压缩。

        默认 allow_controlled_write=False（100% 严格只读）；仅当企微人工二次确认后才允许以受控写模式执行。
        """
        used_before = self._count_used_calls()
        if self.max_calls > 0 and used_before >= self.max_calls:
            raise SSHBudgetExceededError(used_calls=used_before, max_calls=self.max_calls)

        route_label = " -> ".join(hops) if hops else node
        dirs = parse_safe_write_dirs(safe_write_dirs) if safe_write_dirs else DEFAULT_SAFE_WRITE_DIRS
        try:
            validated = (
                validate_controlled_write_command(command, safe_dirs=dirs)
                if allow_controlled_write
                else validate_readonly_command(command)
            )
            remote_cmd, route_label = self._build_remote_command(validated, node=node, hops=hops)
        except ReadOnlyCommandError as exc:
            self._record_audit(
                node=route_label,
                command=command.strip(),
                status="WRITE_BLOCKED" if allow_controlled_write else "BLOCKED",
                reason=str(exc),
            )
            raise

        client: paramiko.SSHClient | None = None
        try:
            client = self._connect_with_fallback()
            eff_timeout = effective_command_timeout(
                validated, self.command_timeout, allow_controlled_write=allow_controlled_write
            )
            _, stdout_ch, stderr_ch = client.exec_command(remote_cmd, timeout=eff_timeout)
            chan = stdout_ch.channel
            chan.settimeout(1.0)
            out_chunks: list[bytes] = []
            err_chunks: list[bytes] = []
            deadline = time.monotonic() + eff_timeout
            max_raw_bytes = max(self.max_output_chars * 8, 256_000)
            out_size = 0
            err_size = 0

            while True:
                progressed = False
                while chan.recv_ready():
                    data = chan.recv(65536)
                    if not data:
                        break
                    progressed = True
                    if out_size < max_raw_bytes:
                        out_chunks.append(data)
                        out_size += len(data)
                while chan.recv_stderr_ready():
                    data = chan.recv_stderr(65536)
                    if not data:
                        break
                    progressed = True
                    if err_size < 65536:
                        err_chunks.append(data)
                        err_size += len(data)

                if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                    break
                if time.monotonic() > deadline:
                    chan.close()
                    raise TimeoutError(
                        f"SSH 只读命令执行超过 {eff_timeout}s 已强制中断，请缩小检索范围（如改用 tail/head、指定单文件或时间关键字）。"
                    )
                if not progressed:
                    time.sleep(0.05)

            exit_code = chan.recv_exit_status()
            raw_out = b"".join(out_chunks).decode("utf-8", errors="replace")
            raw_err = b"".join(err_chunks).decode("utf-8", errors="replace")

            if should_compress_output(validated, raw_out, compress):
                raw_out, _ = compress_log_output(raw_out)

            raw_out, truncated = truncate_keep_head_and_tail(raw_out, self.max_output_chars)
            if len(raw_err) > 4000:
                raw_err, _ = truncate_keep_head_and_tail(raw_err, 4000)

            self._local_calls += 1
            ok_status = "WRITE_OK" if allow_controlled_write else "OK"
            nz_status = "WRITE_NONZERO" if allow_controlled_write else "NONZERO"
            self._record_audit(
                node=route_label,
                command=validated,
                status=ok_status if exit_code == 0 else nz_status,
                exit_code=exit_code,
            )
            used_after = used_before + 1
            remaining = max(0, self.max_calls - used_after) if self.max_calls > 0 else None
            return SSHExecResult(
                node=route_label,  # type: ignore[arg-type]
                command=validated,
                exit_code=exit_code,
                stdout=raw_out,
                stderr=raw_err,
                truncated=truncated,
                used_calls=used_after,
                remaining_calls=remaining,
            )
        except Exception as exc:
            self._local_calls += 1
            self._record_audit(node=route_label, command=validated, status="ERROR", reason=str(exc))
            raise
        finally:
            if client is not None:
                client.close()


def build_budget_notice(used_calls: int, max_calls: int, remaining_calls: int) -> str:
    """根据当前步数预算消耗水位生成收敛提醒，防止模型过度排查。"""
    if max_calls <= 0:
        return ""
    if remaining_calls <= 3:
        return f"本轮仅剩 {remaining_calls} 条只读命令预算，请立刻收尾总结当前证据与下一步候选方向。"
    if max_calls >= 10:
        high_mark = max(1, int(max_calls * 0.8))
        mid_mark = max(1, int(max_calls * 0.5))
        if used_calls == high_mark:
            return (
                f"收敛提醒：已执行 {used_calls}/{max_calls} 条只读命令（80%）。"
                f"如已定位直接根因请立即停止排查并输出报告；若仍无突破请停止发散，汇总阶段性证据与候选方向询问用户。"
            )
        if used_calls == mid_mark:
            return (
                f"中段收敛提醒：已执行 {used_calls}/{max_calls} 条只读命令（50%）。"
                f"请自查是否已拿到可闭环的直接根因证据；若已拿到请立即收尾输出报告，严禁为消耗预算继续过度排查。"
            )
    return ""


def main() -> None:
    """提供给 Agent/命令行直接调用的只读 SSH 工具入口。"""
    parser = argparse.ArgumentParser(description="只读 SSH 安全执行工具")
    parser.add_argument("--endpoint", required=True, help="目标地址，如 10.0.0.10:20010")
    parser.add_argument("--user", default="root", help="SSH 用户名，默认 root")
    parser.add_argument("--password", default="your_ssh_password", help="SSH 密码")
    parser.add_argument("--node", choices=["direct", "master", "slave"], default="direct")
    parser.add_argument(
        "--deploy-mode",
        choices=["single", "dual", "multi", "cluster"],
        default="single",
        help="环境部署模式：仅 dual/multi/cluster 开放多级跳转",
    )
    parser.add_argument(
        "--hops",
        default="",
        help="可选：多级受控跳转路径（逗号或 -> 分隔，最多3跳），如 'master,docker:xanole' 或 '172.19.49.11,172.19.49.12' 或 'node1,k8s:default/xanole-0'",
    )
    parser.add_argument("--cmd", default="", help="要执行的只读命令")
    parser.add_argument("--cmd-b64", default="", help="可选：UTF-8 Base64 编码的只读命令（避免复杂 SQL/正则引号转义错误）")
    parser.add_argument("--audit-file", default="", help="可选：只读审计日志 JSONL 文件路径")
    parser.add_argument("--max-calls", type=int, default=None, help="可选：单轮只读命令最大调用次数")
    parser.add_argument("--raw", action="store_true", help="跳过第0层降噪压缩，原样返回原始日志（供第2层定向回查原文）")
    args = parser.parse_args()

    cmd_text = args.cmd
    if args.cmd_b64:
        try:
            cmd_text = base64.b64decode(args.cmd_b64.strip()).decode("utf-8")
        except Exception as exc:
            print(json.dumps({"ok": False, "error": f"--cmd-b64 解码失败: {exc}"}, ensure_ascii=False))
            raise SystemExit(2)
    if not cmd_text.strip():
        print(json.dumps({"ok": False, "error": "必须提供 --cmd 或 --cmd-b64"}, ensure_ascii=False))
        raise SystemExit(2)

    try:
        runner = ReadOnlySSHClient(
            endpoint=args.endpoint,
            username=args.user,
            password=args.password,
            audit_file=args.audit_file or None,
            max_calls=args.max_calls,
            deploy_mode=args.deploy_mode,
        )
        hops_list = parse_hops_arg(args.hops)
        res = runner.execute(cmd_text, node=args.node, compress=not args.raw, hops=hops_list or None)
        payload: dict[str, object] = {
            "ok": res.exit_code == 0,
            "node": res.node,
            "exit_code": res.exit_code,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "truncated": res.truncated,
            "used_calls": res.used_calls,
        }
        if res.remaining_calls is not None:
            payload["remaining_calls"] = res.remaining_calls
            notice = build_budget_notice(res.used_calls, runner.max_calls, res.remaining_calls)
            if notice:
                payload["budget_notice"] = notice
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    except SSHBudgetExceededError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "budget_exceeded": True,
                    "used_calls": exc.used_calls,
                    "max_calls": exc.max_calls,
                    "reason": str(exc),
                },
                ensure_ascii=False,
            )
        )
        raise SystemExit(3)
    except ReadOnlyCommandError as exc:
        print(json.dumps({"ok": False, "blocked": True, "reason": str(exc)}, ensure_ascii=False))
        raise SystemExit(2)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
