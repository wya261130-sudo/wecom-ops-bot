"""后端注册中心与运行时动态热切换管理。"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from wecom_ops_bot.backends.antigravity_backends import (
    AntigravitySDKBackend,
    DryRunBackend,
    LocalLSBackend,
)
from wecom_ops_bot.backends.base import BaseTroubleshootBackend, GuidancePopper, ProgressCallback
from wecom_ops_bot.backends.cli_agent_backend import CLIAgentBackend, CodexCLIBackend
from wecom_ops_bot.backends.layered_backend import LayeredPipelineBackend
from wecom_ops_bot.backends.openai_compat_backend import OpenAICompatBackend
from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.session_manager import IssueRequest


class BackendRegistry:
    """统一注册并动态切换对接的客户端与模型，支持持久化到 runtime_state.json。"""

    def __init__(self, config: AppConfig, project_root: Path, state_file: Path | None = None) -> None:
        self.config = config
        self.project_root = project_root
        self.state_file = state_file or (project_root / "runtime_state.json")

        local_ls = LocalLSBackend(config, project_root)
        codex = CodexCLIBackend(config, project_root)
        self._backends: dict[str, BaseTroubleshootBackend] = {
            "layered": LayeredPipelineBackend(config, project_root, codex_backend=codex, local_ls_backend=local_ls),
            "local_ls": local_ls,
            "codex": codex,
            "openai_compat": OpenAICompatBackend(config, project_root),
            "cli_agent": CLIAgentBackend(config, project_root),
            "sdk": AntigravitySDKBackend(config, project_root),
            "dry_run": DryRunBackend(),
        }

        self.active_backend: str = config.agent_backend if config.agent_backend in self._backends else "local_ls"
        self.active_model: str = config.agent_model
        self._load_state()

    def _load_state(self) -> None:
        if not self.state_file.exists():
            return
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except Exception:
            return
        saved_backend = str(data.get("active_backend", "")).strip().lower()
        saved_model = str(data.get("active_model", "")).strip()
        if saved_backend in self._backends:
            self.active_backend = saved_backend
        if saved_model:
            self.active_model = saved_model

    def _save_state(self) -> None:
        try:
            self.state_file.write_text(
                json.dumps(
                    {
                        "active_backend": self.active_backend,
                        "active_model": self.active_model,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
        except OSError:
            pass

    def list_backends(self) -> dict[str, str]:
        return {name: b.description for name, b in self._backends.items()}

    def switch_backend(self, backend_name: str) -> str:
        key = backend_name.strip().lower()
        aliases = {
            "pipeline": "layered",
            "funnel": "layered",
            "三层": "layered",
            "antigravity": "local_ls",
            "antigravity_sdk": "sdk",
            "openai": "openai_compat",
            "deepseek": "openai_compat",
            "qwen": "openai_compat",
            "ollama": "openai_compat",
            "cli": "cli_agent",
        }
        key = aliases.get(key, key)
        if key not in self._backends:
            available = ", ".join(f"`{k}`" for k in self._backends)
            raise ValueError(f"未知后端 `{backend_name}`，可用后端：{available}")

        self.active_backend = key
        # 切换到 openai_compat 且当前模型仍是 antigravity 别名时，自动切为 OPENAI_MODEL
        if key == "openai_compat" and self.active_model in {"flash", "pro", "flash_lite", ""} and self.config.openai_model:
            self.active_model = self.config.openai_model
        elif key == "codex" and self.active_model in {"flash", "pro", "flash_lite"}:
            self.active_model = self.config.codex_model
        self._save_state()
        return self.active_backend

    def switch_model(self, model_name: str) -> str:
        cleaned = model_name.strip()
        if not cleaned:
            raise ValueError("模型名称不能为空，例如：`/model pro` 或 `/model deepseek-chat`")
        self.active_model = cleaned
        self._save_state()
        return self.active_model

    def format_status(self) -> str:
        lines = [
            "### 当前执行引擎状态",
            f"- **当前客户端后端**：`{self.active_backend}`",
            f"- **当前模型**：`{self.active_model or '默认'}`",
            "",
            "### 可用后端列表（发送 `/use <后端名>` 即刻热切换）",
        ]
        for name, desc in self.list_backends().items():
            mark = " ✅" if name == self.active_backend else ""
            lines.append(f"- `{name}`{mark}：{desc}")
        lines.extend(
            [
                "",
                "### 动态切换指令",
                "- `/use layered`（三层漏斗：代码降噪 → Codex提取 → Antigravity根因分析）",
                "- `/use local_ls` / `/use codex` / `/use openai_compat` / `/use cli_agent` / `/use sdk`",
                "- `/model gemini-4-neon-medium` / `/model pro` / `/model flash` / `/model deepseek-chat`",
                "- `/status`：查看当前引擎与模型",
            ]
        )
        return "\n".join(lines)

    def get_local_ls_backend(self) -> LocalLSBackend:
        backend = self._backends["local_ls"]
        assert isinstance(backend, LocalLSBackend)
        return backend

    async def troubleshoot(
        self,
        req: IssueRequest,
        on_progress: ProgressCallback | None = None,
        audit_file: Path | None = None,
        pop_guidance: GuidancePopper | None = None,
        on_conv_created: Callable[[str], None] | None = None,
        on_codex_session: Callable[[str], None] | None = None,
        stage_timings: dict[str, float] | None = None,
    ) -> str:
        backend = self._backends[self.active_backend]
        if isinstance(backend, LayeredPipelineBackend):
            return await backend.troubleshoot(
                req=req,
                model=self.active_model,
                on_progress=on_progress,
                audit_file=audit_file,
                pop_guidance=pop_guidance,
                on_conv_created=on_conv_created,
                on_codex_session=on_codex_session,
                stage_timings=stage_timings,
            )
        if isinstance(backend, LocalLSBackend):
            return await backend.troubleshoot(
                req=req,
                model=self.active_model,
                on_progress=on_progress,
                audit_file=audit_file,
                pop_guidance=pop_guidance,
                on_conv_created=on_conv_created,
            )
        if isinstance(backend, CodexCLIBackend):
            return await backend.troubleshoot(
                req=req,
                model=self.active_model,
                on_progress=on_progress,
                audit_file=audit_file,
                pop_guidance=pop_guidance,
                on_session_id=on_codex_session,
            )
        return await backend.troubleshoot(
            req=req,
            model=self.active_model,
            on_progress=on_progress,
            audit_file=audit_file,
            pop_guidance=pop_guidance,
        )
