"""本地 SSH 常见账号密码本与认证缓存管理。

当用户未填 SSH 信息或填写错误导致 SSH 认证失败（AuthenticationException）时，
自动按顺序尝试本地 `ssh_credentials.json` 中收录的常见账号密码，
并将本次成功凭据按 `endpoint` 短期缓存至 `logs/ssh_cred_cache.json`，
避免同一次排查中后续数十次 SSH 子进程重复试错。
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

CACHE_TTL_SECONDS = 7200  # 2 小时有效


@dataclass(frozen=True)
class SSHCredential:
    user: str
    password: str
    note: str = ""


def resolve_project_root(explicit_root: Path | None = None) -> Path:
    if explicit_root is not None:
        return Path(explicit_root)
    env_root = os.getenv("OPS_BOT_PROJECT_ROOT", "").strip()
    if env_root:
        return Path(env_root)
    cwd_book = Path.cwd() / "ssh_credentials.json"
    if cwd_book.exists():
        return Path.cwd()
    # 回退到源码包上两级（src/wecom_ops_bot/ssh_credentials.py -> project_root）
    return Path(__file__).resolve().parents[2]


def resolve_book_path(project_root: Path | None = None) -> Path:
    env_file = os.getenv("SSH_CREDENTIALS_FILE", "").strip()
    if env_file:
        return Path(env_file)
    return resolve_project_root(project_root) / "ssh_credentials.json"


def resolve_cache_path(project_root: Path | None = None) -> Path:
    return resolve_project_root(project_root) / "logs" / "ssh_cred_cache.json"


def load_credential_book(book_path: Path | None = None) -> list[SSHCredential]:
    """读取本地密码本 JSON，返回去重后的凭据列表。"""
    path = Path(book_path) if book_path else resolve_book_path()
    if not path.exists():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []

    items = raw.get("credentials", []) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []

    creds: list[SSHCredential] = []
    seen: set[tuple[str, str]] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        user = str(item.get("user") or item.get("username") or "").strip()
        pwd = str(item.get("password") or "")
        note = str(item.get("note") or "").strip()
        if not user or not pwd:
            continue
        key = (user, pwd)
        if key not in seen:
            seen.add(key)
            creds.append(SSHCredential(user=user, password=pwd, note=note))
    return creds


def get_cached_credential(endpoint: str, cache_path: Path | None = None) -> SSHCredential | None:
    if not endpoint:
        return None
    path = Path(cache_path) if cache_path else resolve_cache_path()
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        item = data.get(endpoint)
        if not isinstance(item, dict):
            return None
        ts = float(item.get("ts", 0))
        if (time.time() - ts) > CACHE_TTL_SECONDS:
            return None
        user = str(item.get("user") or "").strip()
        pwd = str(item.get("password") or "")
        if user and pwd:
            return SSHCredential(user=user, password=pwd, note="cache")
    except Exception:
        return None
    return None


def save_cached_credential(
    endpoint: str,
    user: str,
    password: str,
    cache_path: Path | None = None,
) -> None:
    if not endpoint or not user or not password:
        return
    path = Path(cache_path) if cache_path else resolve_cache_path()
    data: dict[str, dict] = {}
    now = time.time()
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                data = {
                    k: v
                    for k, v in raw.items()
                    if isinstance(v, dict) and (now - float(v.get("ts", 0))) <= CACHE_TTL_SECONDS
                }
        except Exception:
            data = {}
    data[endpoint] = {"user": user, "password": password, "ts": now}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def build_credential_candidates(
    endpoint: str,
    primary_user: str,
    primary_password: str,
    *,
    book_path: Path | None = None,
    cache_path: Path | None = None,
) -> list[SSHCredential]:
    """生成去重且按优先级排序的 SSH 候选凭据列表：
    1. 针对该 endpoint 近期已验证成功的缓存凭据（优先免重复试错）；
    2. 本次传入的主凭据（用户指定或默认凭据）；
    3. 本地密码本 `ssh_credentials.json` 中的全部常见账号密码。
    """
    ordered: list[SSHCredential] = []
    seen: set[tuple[str, str]] = set()

    def _add(c: SSHCredential | None) -> None:
        if c is None or not c.user or not c.password:
            return
        key = (c.user, c.password)
        if key not in seen:
            seen.add(key)
            ordered.append(c)

    # 若主凭据存在，先放主凭据还是先放缓存？
    # 如果缓存命中，说明本轮排查已经试出正确密码（而 AI 命令行可能仍传旧默认密码），优先用缓存零重试！
    cached = get_cached_credential(endpoint, cache_path=cache_path)
    _add(cached)
    _add(SSHCredential(user=primary_user.strip(), password=primary_password, note="primary"))
    for item in load_credential_book(book_path=book_path):
        _add(item)
    return ordered
