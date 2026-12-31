"""第 0 层纯代码日志预处理与降噪模块（0 Token，毫秒级）。

能力：
1. 去除空行与纯空白行
2. 过滤无意义的高频正常心跳日志（自动保护含 ERROR/WARN/PANIC/FAIL/TIMEOUT 等关键字的行）
3. 合并重复/模板相同的刷屏日志并统计重复次数与起止时间窗
4. 保留原始精确时间戳与异常堆栈原文
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# 严禁被心跳规则误杀的高优先级异常关键字
IMPORTANT_LINE_RE = re.compile(
    r"\b(error|err|warn|warning|fatal|panic|exception|traceback|fail|failed|timeout|refused|denied|disconnect|broken|crash|oom|killed|standby|active|alarm|alert)\b",
    re.IGNORECASE,
)

# 常见的无意义正常心跳 / 健康检查刷屏日志特征
HEARTBEAT_LINE_RE = re.compile(
    r"(?:"
    r"\bheartbeat\b.*\b(ok|success|ack|alive|received|sent)\b|"
    r"\b(ping|pong)\b.*\b(ok|success|alive)\b|"
    r"\bhealth\s*check\b.*\b(ok|pass|passed|healthy|200)\b|"
    r"\bkeepalive\b.*\b(ok|ack|success)\b|"
    r"心跳(?:正常|成功|回复|保活)|"
    r"健康检查(?:通过|正常|成功)"
    r")",
    re.IGNORECASE,
)

# 提取行首或行内常见时间戳（如 2026-12-07 10:42:01 / 2026-12-07T10:42:01.123 / 10:42:01）
TIMESTAMP_RE = re.compile(
    r"\b(?:\d{4}[-/]\d{2}[-/]\d{2}[T\s])?\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?\b"
)

# 用于去重指纹归一化：把时间戳、纯数字耗时/序号、十六进制指针归一，保留日志语义骨架
NORMALIZE_NUM_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
NORMALIZE_TS_RE = TIMESTAMP_RE


@dataclass
class CompressionStats:
    raw_lines: int
    kept_lines: int
    dropped_empty: int
    dropped_heartbeat: int
    merged_duplicates: int


def _fingerprint(line: str) -> str:
    """生成用于合并刷屏重复行的模板指纹（忽略时间戳和十六进制地址差异）。"""
    s = NORMALIZE_TS_RE.sub("<TS>", line.strip())
    s = NORMALIZE_NUM_RE.sub("<HEX>", s)
    s = re.sub(r"\s+", " ", s)
    return s


def _extract_ts(line: str) -> str:
    m = TIMESTAMP_RE.search(line)
    return m.group(0) if m else ""


def compress_log_output(text: str, min_lines_to_compress: int = 8) -> tuple[str, CompressionStats]:
    """对只读 SSH 输出做第 0 层降噪：去空行、去无意义心跳、合并重复行并统计次数。

    短输出（如 `ls`、`ps` 几行结果）仅去空行不破坏排版；超过阈值才启用心跳与重复聚合。
    """
    if not text:
        return "", CompressionStats(0, 0, 0, 0, 0)

    raw_lines = text.splitlines()
    total_raw = len(raw_lines)
    dropped_empty = 0
    dropped_heartbeat = 0

    non_empty: list[str] = []
    for line in raw_lines:
        if not line.strip():
            dropped_empty += 1
            continue
        non_empty.append(line)

    if len(non_empty) < min_lines_to_compress:
        stats = CompressionStats(
            raw_lines=total_raw,
            kept_lines=len(non_empty),
            dropped_empty=dropped_empty,
            dropped_heartbeat=0,
            merged_duplicates=0,
        )
        return "\n".join(non_empty), stats

    # 过滤无意义心跳行（保留包含错误/告警/主备关键字的行）
    filtered: list[str] = []
    for line in non_empty:
        if HEARTBEAT_LINE_RE.search(line) and not IMPORTANT_LINE_RE.search(line):
            dropped_heartbeat += 1
            continue
        filtered.append(line)

    # 合并连续及局部重复行，同时保留首次与末次精确时间戳
    # 每个条目：[representative_line, count, first_ts, last_ts, fingerprint]
    groups: list[list[object]] = []
    fp_to_index: dict[str, int] = {}
    merged_duplicates = 0

    for line in filtered:
        fp = _fingerprint(line)
        ts = _extract_ts(line)

        # 1. 优先与上一行连续合并
        if groups and groups[-1][4] == fp:
            groups[-1][1] = int(groups[-1][1]) + 1
            if ts:
                groups[-1][3] = ts
            merged_duplicates += 1
            continue

        # 2. 非连续但全局完全相同模板（且非堆栈缩进行，避免打乱 traceback 结构）
        is_stack_line = line.startswith((" ", "\t")) or ".go:" in line or 'File "' in line
        if not is_stack_line and fp in fp_to_index:
            idx = fp_to_index[fp]
            groups[idx][1] = int(groups[idx][1]) + 1
            if ts:
                groups[idx][3] = ts
            merged_duplicates += 1
            continue

        idx = len(groups)
        groups.append([line, 1, ts, ts, fp])
        if not is_stack_line:
            fp_to_index[fp] = idx

    out_lines: list[str] = []
    for rep_line, count, first_ts, last_ts, _ in groups:
        cnt = int(count)
        rep = str(rep_line)
        if cnt == 1:
            out_lines.append(rep)
        else:
            if first_ts and last_ts and first_ts != last_ts:
                out_lines.append(f"[重复 {cnt} 次 | {first_ts} ~ {last_ts}] {rep}")
            else:
                out_lines.append(f"[重复 {cnt} 次] {rep}")

    stats = CompressionStats(
        raw_lines=total_raw,
        kept_lines=len(out_lines),
        dropped_empty=dropped_empty,
        dropped_heartbeat=dropped_heartbeat,
        merged_duplicates=merged_duplicates,
    )

    result_text = "\n".join(out_lines)
    if dropped_heartbeat > 0 or merged_duplicates > 0:
        summary_banner = (
            f"[第0层自动降噪: 原始 {stats.raw_lines} 行 -> 精简 {stats.kept_lines} 行"
            f"（去空行 {stats.dropped_empty}，滤心跳 {stats.dropped_heartbeat}，合并重复 {stats.merged_duplicates}）]"
        )
        result_text = f"{summary_banner}\n{result_text}"

    return result_text, stats


def compress_and_truncate_log(
    text: str,
    *,
    max_lines: int = 120,
    max_bytes: int = 12000,
    enabled: bool = True,
) -> tuple[str, CompressionStats]:
    """配置化日志去重与头尾截断（支持 V0/V1 开关对比）。

    - enabled=False（V0 基线）：原样返回，不做去重和截断；
    - enabled=True（V1 优化）：先做高频去重聚合（附出现次数），再按 max_lines/max_bytes
      保留开头上下文与尾部最新报错。
    """
    if not text:
        return "", CompressionStats(0, 0, 0, 0, 0)
    raw_lines = text.splitlines()
    if not enabled:
        return text, CompressionStats(len(raw_lines), len(raw_lines), 0, 0, 0)

    compressed, stats = compress_log_output(text, min_lines_to_compress=4)
    lines = compressed.splitlines()
    if max_lines > 0 and len(lines) > max_lines:
        head_n = max(2, max_lines // 3)
        tail_n = max(2, max_lines - head_n - 1)
        omitted = len(lines) - head_n - tail_n
        lines = lines[:head_n] + [f"...（已按行数上限截断中间 {omitted} 行，保留开头上下文与尾部最新日志）..."] + lines[-tail_n:]
        compressed = "\n".join(lines)

    encoded = compressed.encode("utf-8", errors="replace")
    if max_bytes > 0 and len(encoded) > max_bytes:
        head_b = max(128, max_bytes // 3)
        tail_b = max(128, max_bytes - head_b - 96)
        head_str = encoded[:head_b].decode("utf-8", errors="ignore")
        tail_str = encoded[-tail_b:].decode("utf-8", errors="ignore")
        compressed = f"{head_str}\n...（已按字节上限 {max_bytes}B 截断中间内容）...\n{tail_str}"

    stats.kept_lines = len(compressed.splitlines())
    return compressed, stats
