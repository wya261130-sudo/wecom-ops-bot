"""双边界敏感信息脱敏管线（阶段 3）。

强制用于两个边界：
1. 工具返回数据进入 LLM 上下文之前；
2. 写入 Trace、审计日志、成本账本或导出/降级报告之前。
"""

from __future__ import annotations

import re

# 1. PEM 私钥块（跨行）
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)

# 2. Bearer / JWT Token
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{12,}", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")

# 3. 常见 API Key / Access Key（保留简短前缀方便识别类型）
_API_KEY_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z_\-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)

# 4. 数据库 / Redis 连接串凭证（scheme://user:password@host）
_DB_URI_CRED_RE = re.compile(
    r"((?:mysql|postgres|postgresql|redis|mongodb|amqp|http|https)(?:\+[a-z0-9]+)?://[^:\s/@]*:)([^@\s]+)(@)",
    re.IGNORECASE,
)

# 5. 命令行参数或键值对中的密码 / secret / token
_KV_SECRET_RE = re.compile(
    r"((?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|private_key)\s*(?:=|:|：)\s*['\"]?)([^\s'\",;}\]]{3,})(['\"]?)",
    re.IGNORECASE,
)
_CLI_PASS_RE = re.compile(
    r"((?:--password|--pass|-p)\s+)(['\"]?)([^\s'\"]+)(['\"]?)",
    re.IGNORECASE,
)

# 6. 个人隐私：中国大陆 18 位身份证号、11 位手机号、邮箱
_ID_CARD_RE = re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def redact_sensitive_text(text: str) -> str:
    """对任意文本执行编译正则敏感信息脱敏，保留类型占位标签便于排查。"""
    if not text:
        return ""
    s = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    s = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", s)
    s = _JWT_RE.sub("[REDACTED_JWT]", s)
    s = _API_KEY_RE.sub(lambda m: f"{m.group(1)[:4]}...[REDACTED_API_KEY]", s)
    s = _DB_URI_CRED_RE.sub(r"\1[REDACTED_PASSWORD]\3", s)
    s = _KV_SECRET_RE.sub(
        lambda m: m.group(0) if "[REDACTED_" in m.group(2) else f"{m.group(1)}[REDACTED_SECRET]{m.group(3)}",
        s,
    )
    s = _CLI_PASS_RE.sub(
        lambda m: m.group(0) if "[REDACTED_" in m.group(3) else f"{m.group(1)}{m.group(2)}[REDACTED_PASSWORD]{m.group(4)}",
        s,
    )
    s = _ID_CARD_RE.sub("[REDACTED_ID_CARD]", s)
    s = _PHONE_RE.sub(r"\1****\2", s)
    s = _EMAIL_RE.sub(r"\1***@\2", s)
    return s
