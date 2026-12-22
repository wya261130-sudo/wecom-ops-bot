"""应用配置加载模块。"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv


def load_preset_defaults(base_dir: Path | None = None) -> dict[str, Any]:
    """从项目根目录的 company_preset.json（或 OPS_BOT_PRESET_FILE 指定路径）加载组织内部默认配置。

    文件不存在时返回空字典，便于开源版与企业内部预设包彻底解耦。
    """
    candidates: list[Path] = []
    env_preset = os.getenv("OPS_BOT_PRESET_FILE", "").strip()
    if env_preset:
        candidates.append(Path(env_preset))
    if base_dir is not None:
        candidates.append(Path(base_dir) / "company_preset.json")
    candidates.append(Path.cwd() / "company_preset.json")

    for path in candidates:
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                continue
    return {}


@dataclass(frozen=True)
class AppConfig:
    """运行配置，全部从环境变量 / .env 加载。"""

    wecom_bot_id: str
    wecom_bot_secret: str
    wecom_ws_url: str
    wecom_heartbeat_interval: int

    default_ssh_user: str
    default_ssh_password: str
    default_ssh_port: int
    ssh_connect_timeout: int
    ssh_command_timeout: int
    max_ssh_calls_per_turn: int
    max_concurrent_tasks: int

    history_kb_dir: Path

    agent_backend: str
    agent_model: str
    antigravity_ls_address: str
    antigravity_csrf_token: str
    antigravity_project_id: str

    # OpenAI 兼容 API（DeepSeek / Qwen / 豆包 / OpenAI / Ollama / vLLM 等）
    openai_base_url: str
    openai_api_key: str
    openai_model: str
    openai_max_steps: int

    # 外部 CLI Agent（Claude Code / Gemini CLI 等）
    cli_agent_cmd: str
    cli_agent_timeout: int

    # Codex CLI 专用配置（复用 ~/.codex 登录态）
    codex_bin: str
    codex_model: str
    codex_sandbox: str
    codex_timeout: int
    codex_max_auto_resumes: int

    # 知识库模式：weknora（默认在线知识库） / local（本地自定义目录） / hybrid（在线+本地双库）
    kb_mode: str = "weknora"
    # WeKnora 远端知识库配置
    weknora_kb_url: str = ""
    weknora_api_key: str = ""
    weknora_email: str = ""
    weknora_password: str = ""
    weknora_tag_name: str = "企业微信故障报告"
    # 受控写/导出操作允许的安全目录白名单（逗号分隔，仅人工二次「确认执行」后生效）
    safe_write_dirs: str = "/tmp,/opt/data/backup"

    def effective_max_ssh_calls(self, deploy_mode: str = "single") -> int:
        """按部署形态自动分级计算单轮只读 SSH 步数预算（单机 1x、双机 1.5x、多机/容器集群 2x）。"""
        base = self.max_ssh_calls_per_turn
        if base <= 0:
            return 0
        mode = (deploy_mode or "single").strip().lower()
        if mode in {"multi", "cluster"}:
            return int(round(base * 2.0))
        if mode == "dual":
            return int(round(base * 1.5))
        return base

    @classmethod
    def from_env(cls, env_file: str | Path | None = None, override: bool = False) -> "AppConfig":
        if env_file is not None:
            load_dotenv(env_file, override=override)
            preset_dir = Path(env_file).resolve().parent
        else:
            load_dotenv(override=override)
            preset_dir = Path.cwd()

        preset_root = load_preset_defaults(preset_dir)
        preset_env = preset_root.get("env_defaults") if isinstance(preset_root.get("env_defaults"), dict) else preset_root

        def _get(key: str, fallback: str = "") -> str:
            val = os.getenv(key)
            if val is not None and val != "":
                return val
            p_val = preset_env.get(key) if isinstance(preset_env, dict) else None
            if p_val is not None and str(p_val) != "":
                return str(p_val)
            return fallback

        return cls(
            wecom_bot_id=_get("WECOM_BOT_ID", "").strip(),
            wecom_bot_secret=_get("WECOM_BOT_SECRET", "").strip(),
            wecom_ws_url=_get("WECOM_WS_URL", "wss://openws.work.weixin.qq.com").strip(),
            wecom_heartbeat_interval=int(_get("WECOM_HEARTBEAT_INTERVAL", "30")),
            default_ssh_user=_get("DEFAULT_SSH_USER", "root").strip(),
            default_ssh_password=_get("DEFAULT_SSH_PASSWORD", ""),
            default_ssh_port=int(_get("DEFAULT_SSH_PORT", "22")),
            ssh_connect_timeout=int(_get("SSH_CONNECT_TIMEOUT", "10")),
            ssh_command_timeout=int(_get("SSH_COMMAND_TIMEOUT", "60")),
            max_ssh_calls_per_turn=int(_get("MAX_SSH_CALLS_PER_TURN", "50")),
            max_concurrent_tasks=max(1, int(_get("MAX_CONCURRENT_TASKS", "10"))),
            history_kb_dir=Path(
                _get("HISTORY_KB_DIR", "").strip() or "./kb_records"
            ),
            agent_backend=_get("AGENT_BACKEND", "local_ls").strip().lower(),
            agent_model=_get("AGENT_MODEL", "gemini-4-neon-medium").strip(),
            antigravity_ls_address=_get("ANTIGRAVITY_LS_ADDRESS", "").strip(),
            antigravity_csrf_token=_get("ANTIGRAVITY_CSRF_TOKEN", "").strip(),
            antigravity_project_id=_get("TARGET_PROJECT_ID", "").strip(),
            openai_base_url=_get("OPENAI_BASE_URL", "").strip(),
            openai_api_key=_get("OPENAI_API_KEY", "").strip(),
            openai_model=_get("OPENAI_MODEL", "deepseek-chat").strip(),
            openai_max_steps=int(_get("OPENAI_MAX_STEPS", "12")),
            cli_agent_cmd=_get("CLI_AGENT_CMD", "").strip(),
            cli_agent_timeout=int(_get("CLI_AGENT_TIMEOUT", "300")),
            codex_bin=_get("CODEX_BIN", "").strip(),
            codex_model=_get("CODEX_MODEL", "").strip(),
            codex_sandbox=_get("CODEX_SANDBOX", "danger-full-access").strip(),
            codex_timeout=int(_get("CODEX_TIMEOUT", "600")),
            codex_max_auto_resumes=int(_get("CODEX_MAX_AUTO_RESUMES", "3")),
            kb_mode=_get("KB_MODE", "local").strip().lower() or "local",
            weknora_kb_url=_get("WEKNORA_KB_URL", "").strip(),
            weknora_api_key=_get("WEKNORA_API_KEY", "").strip(),
            weknora_email=_get("WEKNORA_EMAIL", "").strip(),
            weknora_password=_get("WEKNORA_PASSWORD", ""),
            weknora_tag_name=_get("WEKNORA_TAG_NAME", "").strip(),
            safe_write_dirs=_get("SAFE_WRITE_DIRS", "/tmp,/opt/data/backup").strip() or "/tmp,/opt/data/backup",
        )
