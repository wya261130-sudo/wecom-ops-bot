"""向后兼容的 Agent 调度入口，底层委托给可插拔 BackendRegistry。"""

from __future__ import annotations

from pathlib import Path

from wecom_ops_bot.backends.base import (
    SYSTEM_INSTRUCTIONS,
    ProgressCallback,
    build_troubleshoot_prompt,
)
from wecom_ops_bot.backends.registry import BackendRegistry
from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.session_manager import IssueRequest

__all__ = [
    "AntigravityRunner",
    "BackendRegistry",
    "ProgressCallback",
    "SYSTEM_INSTRUCTIONS",
    "build_troubleshoot_prompt",
]


class AntigravityRunner(BackendRegistry):
    """兼容旧类名，直接继承 BackendRegistry 的全部多后端与动态切换能力。"""

    def __init__(self, config: AppConfig, project_root: Path) -> None:
        super().__init__(config=config, project_root=project_root)

    async def troubleshoot(
        self,
        req: IssueRequest,
        on_progress: ProgressCallback | None = None,
    ) -> str:
        return await super().troubleshoot(req=req, on_progress=on_progress)
