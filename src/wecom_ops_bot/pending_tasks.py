"""持久化未完成排查任务表，支持断网重连与进程重启后自动接管并主动推送结果。"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class PendingTask:
    conv_id: str
    chatid: str  # 群聊为群 chatid，单聊为 userid
    chattype: str  # "single" or "group"
    session_key: str
    title: str
    created_at: float = field(default_factory=time.time)
    trace_id: str = ""
    audit_file: str = ""
    operator: str = ""
    endpoint: str = ""
    backend: str = "local_ls"
    model: str = ""


class PendingTaskStore:
    """将进行中的 Antigravity 排查任务持久化到 JSON 文件。"""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, dict]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save(self, data: dict[str, dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def add(self, task: PendingTask) -> None:
        data = self._load()
        data[task.conv_id] = asdict(task)
        self._save(data)

    def remove(self, conv_id: str) -> None:
        data = self._load()
        if conv_id in data:
            del data[conv_id]
            self._save(data)

    def list_all(self) -> list[PendingTask]:
        data = self._load()
        tasks: list[PendingTask] = []
        for item in data.values():
            try:
                tasks.append(PendingTask(**item))
            except TypeError:
                continue
        return tasks
