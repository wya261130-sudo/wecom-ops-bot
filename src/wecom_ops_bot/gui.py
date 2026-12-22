"""企业微信只读运维排查机器人 — 极简桌面图形化配置与启停控制台（Tkinter）。

设计原则：
1. 首页极简：仅展示「企微 Bot ID / Secret」+「执行引擎」+「当前引擎所需的 2~3 个必填项」（按引擎动态切换显示）；
2. 低频项（网关地址、默认 SSH、步数上限、历史归档目录）收纳到「高级与运维设置」页签；
3. 留出充足的实时日志区，一眼看清连接与排查状态。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

from wecom_ops_bot.app import OpsBotService, build_help_markdown, _resolve_project_root
from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.wecom_client import IncomingWeComMessage, StreamCallback, WeComAIBotClient


def upsert_env_file(env_path: Path, updates: dict[str, str]) -> None:
    """安全更新 .env 文件：保留已有注释与未修改键，原位覆盖已修改键，新增缺失键。"""
    existing_lines: list[str] = []
    if env_path.exists():
        existing_lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()

    remaining = dict(updates)
    new_lines: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            new_lines.append(line)
            continue
        key = stripped.split("=", 1)[0].strip()
        if key in remaining:
            val = remaining.pop(key)
            new_lines.append(f"{key}={val}")
        else:
            new_lines.append(line)

    if remaining:
        if new_lines and new_lines[-1].strip():
            new_lines.append("")
        for key, val in remaining.items():
            new_lines.append(f"{key}={val}")

    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


def install_antigravity_hook(project_root: Path, hooks_path: Path | None = None) -> Path:
    """将官方 SessionStart Hook 合并写入 ~/.gemini/config/hooks.json（不覆盖用户已有其他 Hook）。"""
    target = hooks_path or (Path.home() / ".gemini" / "config" / "hooks.json")
    data: dict = {}
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}

    if getattr(sys, "frozen", False):
        venv_py = project_root / ".venv" / "Scripts" / "python.exe"
        py_cmd = str(venv_py) if venv_py.exists() else "python"
        sync_script = project_root / "scripts" / "sync_ls_env.py"
        cmd = f'"{py_cmd}" "{sync_script}"'
    else:
        sync_script = project_root / "scripts" / "sync_ls_env.py"
        cmd = f'"{sys.executable}" "{sync_script}"'

    data["wecom-ops-bot-ls-sync"] = {
        "enabled": True,
        "SessionStart": [
            {
                "type": "command",
                "command": cmd,
                "timeout": 5,
            }
        ],
        "PreInvocation": [
            {
                "type": "command",
                "command": cmd,
                "timeout": 5,
            }
        ],
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target


class _QueueLogHandler(logging.Handler):
    """将 logging 日志安全转发到 Tkinter 主线程队列。"""

    def __init__(self, log_queue: queue.Queue[str]) -> None:
        super().__init__()
        self._queue = log_queue
        self.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._queue.put_nowait(self.format(record))
        except Exception:
            pass


class OpsBotGUI:
    """企微只读运维排查机器人极简图形化控制窗口。"""

    BACKEND_CHOICES = [
        ("local_ls", "Antigravity 桌面端（免 API Key）"),
        ("openai_compat", "OpenAI / DeepSeek / 通义千问 API"),
        ("codex", "Codex CLI（本机登录态）"),
        ("dry_run", "离线演练模式（不调大模型）"),
    ]

    KB_MODE_CHOICES = [
        ("weknora", "在线知识库（WeKnora，默认）"),
        ("local", "本地自定义知识库（本机目录）"),
        ("hybrid", "双库模式（在线 WeKnora + 本地目录）"),
    ]

    def __init__(self, project_root: Path | None = None) -> None:
        self.project_root = project_root or _resolve_project_root()
        self.env_path = self.project_root / ".env"

        self.root = tk.Tk()
        self.root.title("企业微信只读运维排查机器人")
        self.root.geometry("760x720")
        self.root.minsize(700, 640)

        self._log_queue: queue.Queue[str] = queue.Queue()
        self._bot_thread: threading.Thread | None = None
        self._bot_loop: asyncio.AbstractEventLoop | None = None
        self._bot_client: WeComAIBotClient | None = None
        self._is_running = False

        self._vars: dict[str, tk.StringVar] = {}
        self._show_secret = tk.BooleanVar(value=False)
        self._secret_entries: list[ttk.Entry] = []
        self._backend_panels: dict[str, ttk.Frame] = {}

        self._load_initial_values()
        self._build_ui()
        self._switch_backend_panel()
        self._switch_kb_panel()
        self._attach_log_handler()
        self._poll_logs()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _load_initial_values(self) -> None:
        cfg = AppConfig.from_env(self.env_path if self.env_path.exists() else None, override=True)
        # 优先同步 runtime_state.json 里热切换过的当前后端与模型
        active_backend = cfg.agent_backend or "local_ls"
        active_model = cfg.agent_model or "gemini-4-neon-medium"
        rt_path = self.project_root / "runtime_state.json"
        if rt_path.exists():
            try:
                rt = json.loads(rt_path.read_text(encoding="utf-8"))
                if rt.get("active_backend"):
                    active_backend = str(rt["active_backend"])
                if rt.get("active_model"):
                    active_model = str(rt["active_model"])
            except Exception:
                pass

        defaults = {
            "WECOM_BOT_ID": cfg.wecom_bot_id,
            "WECOM_BOT_SECRET": cfg.wecom_bot_secret,
            "WECOM_WS_URL": cfg.wecom_ws_url or "wss://openws.work.weixin.qq.com",
            "AGENT_BACKEND": active_backend,
            "AGENT_MODEL": active_model,
            "TARGET_PROJECT_ID": cfg.antigravity_project_id,
            "OPENAI_BASE_URL": cfg.openai_base_url,
            "OPENAI_API_KEY": cfg.openai_api_key,
            "OPENAI_MODEL": cfg.openai_model or "deepseek-chat",
            "CODEX_BIN": cfg.codex_bin,
            "CODEX_MODEL": cfg.codex_model or "deepseek-v4-flash",
            "KB_MODE": cfg.kb_mode or "weknora",
            "WEKNORA_KB_URL": cfg.weknora_kb_url,
            "WEKNORA_EMAIL": cfg.weknora_email,
            "WEKNORA_PASSWORD": cfg.weknora_password,
            "WEKNORA_API_KEY": cfg.weknora_api_key,
            "WEKNORA_TAG_NAME": cfg.weknora_tag_name or "企业微信故障报告",
            "HISTORY_KB_DIR": str(cfg.history_kb_dir),
            "DEFAULT_SSH_USER": cfg.default_ssh_user or "root",
            "DEFAULT_SSH_PASSWORD": cfg.default_ssh_password,
            "MAX_SSH_CALLS_PER_TURN": str(cfg.max_ssh_calls_per_turn),
            "SSH_COMMAND_TIMEOUT": str(cfg.ssh_command_timeout),
            "MAX_CONCURRENT_TASKS": str(cfg.max_concurrent_tasks),
        }
        for k, v in defaults.items():
            self._vars[k] = tk.StringVar(value=v)

    def _build_ui(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except Exception:
            pass

        top_bar = ttk.Frame(self.root, padding=(14, 10, 14, 4))
        top_bar.pack(fill=tk.X)
        ttk.Label(
            top_bar,
            text="企业微信只读运维排查机器人",
            font=("Microsoft YaHei UI", 13, "bold"),
        ).pack(side=tk.LEFT)
        self._status_label = ttk.Label(
            top_bar,
            text="● 已停止",
            foreground="#666666",
            font=("Microsoft YaHei UI", 10, "bold"),
        )
        self._status_label.pack(side=tk.RIGHT)

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill=tk.X, padx=14, pady=(4, 6))

        tab_basic = ttk.Frame(notebook, padding=10)
        tab_adv = ttk.Frame(notebook, padding=10)
        notebook.add(tab_basic, text="  快速配置（必填）  ")
        notebook.add(tab_adv, text="  高级与运维设置（可选）  ")

        self._build_basic_tab(tab_basic)
        self._build_advanced_tab(tab_adv)

        # 主操作栏
        btn_bar = ttk.Frame(self.root, padding=(14, 4))
        btn_bar.pack(fill=tk.X)

        self._start_btn = ttk.Button(btn_bar, text="▶ 启动机器人", command=self._start_bot, width=14)
        self._start_btn.pack(side=tk.LEFT, padx=(0, 6))

        self._stop_btn = ttk.Button(btn_bar, text="⏹ 停止机器人", command=self._stop_bot, width=14, state=tk.DISABLED)
        self._stop_btn.pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(btn_bar, text="💾 保存配置", command=self._save_config_clicked, width=12).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(btn_bar, text="📖 指令手册", command=self._show_help_dialog, width=12).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(btn_bar, text="📂 项目目录", command=self._open_project_dir).pack(side=tk.RIGHT)
        ttk.Button(btn_bar, text="清空日志", command=self._clear_logs).pack(side=tk.RIGHT, padx=(0, 6))

        # 实时日志区（占据窗口下半部分主要空间）
        log_frame = ttk.LabelFrame(self.root, text=" 运行日志 ", padding=6)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=14, pady=(4, 12))

        self._log_text = scrolledtext.ScrolledText(
            log_frame,
            height=15,
            font=("Consolas", 9),
            bg="#1E1E1E",
            fg="#DCDCDC",
            insertbackground="#FFFFFF",
            state=tk.DISABLED,
            wrap=tk.WORD,
        )
        self._log_text.pack(fill=tk.BOTH, expand=True)

    def _add_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        var_key: str,
        *,
        secret: bool = False,
        browse_dir: bool = False,
        browse_file: bool = False,
        hint: str = "",
    ) -> ttk.Entry:
        ttk.Label(parent, text=label, width=16, anchor=tk.E).grid(row=row, column=0, sticky=tk.E, padx=(0, 8), pady=4)
        entry = ttk.Entry(parent, textvariable=self._vars[var_key], show="*" if secret else "")
        entry.grid(row=row, column=1, sticky=tk.EW, pady=4)
        if secret:
            self._secret_entries.append(entry)
        if browse_dir:
            ttk.Button(parent, text="浏览...", width=8, command=lambda k=var_key: self._pick_dir(k)).grid(
                row=row, column=2, padx=(6, 0), pady=4
            )
        elif browse_file:
            ttk.Button(parent, text="浏览...", width=8, command=lambda k=var_key: self._pick_file(k)).grid(
                row=row, column=2, padx=(6, 0), pady=4
            )
        elif hint:
            ttk.Label(parent, text=hint, foreground="#666666").grid(row=row, column=2, sticky=tk.W, padx=(8, 0), pady=4)
        return entry

    def _build_basic_tab(self, parent: ttk.Frame) -> None:
        # 1. 企业微信对接（仅保留 Bot ID 和 Secret 两项）
        wecom_box = ttk.LabelFrame(parent, text=" 1. 企业微信机器人对接 ", padding=8)
        wecom_box.pack(fill=tk.X, pady=(0, 8))
        wecom_box.columnconfigure(1, weight=1)

        self._add_row(wecom_box, 0, "Bot ID：", "WECOM_BOT_ID", hint="必填")
        self._add_row(wecom_box, 1, "Bot Secret：", "WECOM_BOT_SECRET", secret=True, hint="必填")

        ttk.Checkbutton(
            wecom_box,
            text="显示密钥/密码",
            variable=self._show_secret,
            command=self._toggle_secrets,
        ).grid(row=2, column=1, sticky=tk.W, pady=(2, 0))

        # 2. 后端模型配置（按所选引擎动态显隐，只展示当前引擎需要的字段）
        model_box = ttk.LabelFrame(parent, text=" 2. 排查模型配置 ", padding=8)
        model_box.pack(fill=tk.X)
        model_box.columnconfigure(1, weight=1)

        ttk.Label(model_box, text="执行引擎：", width=16, anchor=tk.E).grid(row=0, column=0, sticky=tk.E, padx=(0, 8), pady=4)
        backend_labels = [label for _, label in self.BACKEND_CHOICES]
        self._backend_combo = ttk.Combobox(model_box, values=backend_labels, state="readonly")
        cur_backend = self._vars["AGENT_BACKEND"].get()
        selected_idx = 0
        for idx, (code, _) in enumerate(self.BACKEND_CHOICES):
            if code == cur_backend:
                selected_idx = idx
                break
        self._backend_combo.current(selected_idx)
        self._backend_combo.grid(row=0, column=1, sticky=tk.EW, pady=4)
        self._backend_combo.bind("<<ComboboxSelected>>", self._on_backend_selected)

        # 动态子面板容器
        panel_holder = ttk.Frame(model_box)
        panel_holder.grid(row=1, column=0, columnspan=3, sticky=tk.EW, pady=(4, 0))
        panel_holder.columnconfigure(0, weight=1)

        # (a) local_ls 面板
        p_ls = ttk.Frame(panel_holder)
        p_ls.columnconfigure(1, weight=1)
        self._add_row(p_ls, 0, "使用模型：", "AGENT_MODEL", hint="如 gemini-4-neon-medium / flash")
        self._add_row(p_ls, 1, "项目 ID：", "TARGET_PROJECT_ID", hint="可选，留空默认")
        ttk.Button(
            p_ls,
            text="🔗 安装 Antigravity 自动连接（重启自动重连）",
            command=self._install_hook_clicked,
        ).grid(row=2, column=1, sticky=tk.W, pady=(4, 0))
        self._backend_panels["local_ls"] = p_ls

        # (b) openai_compat 面板
        p_oa = ttk.Frame(panel_holder)
        p_oa.columnconfigure(1, weight=1)
        self._add_row(p_oa, 0, "API Base URL：", "OPENAI_BASE_URL", hint="如 https://api.deepseek.com/v1")
        self._add_row(p_oa, 1, "API Key：", "OPENAI_API_KEY", secret=True, hint="必填")
        self._add_row(p_oa, 2, "模型名称：", "OPENAI_MODEL", hint="如 deepseek-chat / qwen-max")
        self._backend_panels["openai_compat"] = p_oa

        # (c) codex 面板
        p_cx = ttk.Frame(panel_holder)
        p_cx.columnconfigure(1, weight=1)
        self._add_row(p_cx, 0, "Codex 路径：", "CODEX_BIN", browse_file=True)
        self._add_row(p_cx, 1, "模型名称：", "CODEX_MODEL", hint="如 deepseek-v4-flash")
        self._backend_panels["codex"] = p_cx

        # (d) dry_run 面板
        p_dr = ttk.Frame(panel_holder)
        ttk.Label(
            p_dr,
            text="离线演练模式无需配置模型或 API Key，仅用于测试企微消息收发。",
            foreground="#666666",
            padding=(120, 6, 0, 6),
        ).pack(anchor=tk.W)
        self._backend_panels["dry_run"] = p_dr

    def _build_advanced_tab(self, parent: ttk.Frame) -> None:
        kb_box = ttk.LabelFrame(parent, text=" 知识库与企微网关 ", padding=8)
        kb_box.pack(fill=tk.X, pady=(0, 8))
        kb_box.columnconfigure(1, weight=1)

        ttk.Label(kb_box, text="知识库模式：", width=14, anchor=tk.E).grid(row=0, column=0, padx=(0, 6), pady=4, sticky=tk.E)
        kb_labels = [label for _, label in self.KB_MODE_CHOICES]
        cur_kb_mode = self._vars["KB_MODE"].get() or "weknora"
        kb_idx = next((i for i, (code, _) in enumerate(self.KB_MODE_CHOICES) if code == cur_kb_mode), 0)
        self._kb_mode_combo = ttk.Combobox(kb_box, values=kb_labels, state="readonly")
        self._kb_mode_combo.current(kb_idx)
        self._kb_mode_combo.grid(row=0, column=1, columnspan=2, pady=4, sticky=tk.EW)
        self._kb_mode_combo.bind("<<ComboboxSelected>>", self._on_kb_mode_selected)

        # 在线 WeKnora 面板
        self._kb_weknora_frame = ttk.Frame(kb_box)
        self._kb_weknora_frame.columnconfigure(1, weight=1)
        self._add_row(self._kb_weknora_frame, 0, "WeKnora 地址：", "WEKNORA_KB_URL", hint="粘贴知识库页面链接")
        self._add_row(self._kb_weknora_frame, 1, "WeKnora 账号：", "WEKNORA_EMAIL", hint="登录邮箱")
        self._add_row(self._kb_weknora_frame, 2, "WeKnora 密码：", "WEKNORA_PASSWORD", secret=True, hint="登录密码")
        self._add_row(self._kb_weknora_frame, 3, "WeKnora API Key：", "WEKNORA_API_KEY", secret=True, hint="可选，填了优先用 Key")
        self._add_row(self._kb_weknora_frame, 4, "归档默认标签：", "WEKNORA_TAG_NAME", hint="如 企业微信故障报告")

        # 本地自定义目录面板
        self._kb_local_frame = ttk.Frame(kb_box)
        self._kb_local_frame.columnconfigure(1, weight=1)
        self._add_row(self._kb_local_frame, 0, "本地知识库目录：", "HISTORY_KB_DIR", browse_dir=True)

        # 企微网关地址固定展示在底部
        self._add_row(kb_box, 3, "企微网关地址：", "WECOM_WS_URL", hint="默认无需修改")

        ssh_box = ttk.LabelFrame(parent, text=" 默认只读 SSH 与安全预算 ", padding=8)
        ssh_box.pack(fill=tk.X)
        ssh_box.columnconfigure(1, weight=1)
        self._add_row(ssh_box, 0, "默认 SSH 账号：", "DEFAULT_SSH_USER", hint="默认 root")
        self._add_row(ssh_box, 1, "默认 SSH 密码：", "DEFAULT_SSH_PASSWORD", secret=True, hint="可选")
        self._add_row(ssh_box, 2, "单轮最大步数：", "MAX_SSH_CALLS_PER_TURN", hint="建议 50")
        self._add_row(ssh_box, 3, "单命令超时(秒)：", "SSH_COMMAND_TIMEOUT", hint="建议 60")
        self._add_row(ssh_box, 4, "最大并发数：", "MAX_CONCURRENT_TASKS", hint="建议 5~10")

    def _switch_kb_panel(self) -> None:
        mode = self._vars["KB_MODE"].get() or "weknora"
        if mode in {"weknora", "hybrid"}:
            self._kb_weknora_frame.grid(row=1, column=0, columnspan=3, sticky=tk.EW)
        else:
            self._kb_weknora_frame.grid_forget()

        if mode in {"local", "hybrid"}:
            self._kb_local_frame.grid(row=2, column=0, columnspan=3, sticky=tk.EW)
        else:
            self._kb_local_frame.grid_forget()

    def _on_kb_mode_selected(self, _event: object = None) -> None:
        idx = self._kb_mode_combo.current()
        if 0 <= idx < len(self.KB_MODE_CHOICES):
            self._vars["KB_MODE"].set(self.KB_MODE_CHOICES[idx][0])
            self._switch_kb_panel()

    def _switch_backend_panel(self) -> None:
        code = self._vars["AGENT_BACKEND"].get() or "local_ls"
        for k, frame in self._backend_panels.items():
            if k == code:
                frame.grid(row=0, column=0, sticky=tk.EW)
            else:
                frame.grid_forget()

    def _on_backend_selected(self, _event: object = None) -> None:
        idx = self._backend_combo.current()
        if 0 <= idx < len(self.BACKEND_CHOICES):
            self._vars["AGENT_BACKEND"].set(self.BACKEND_CHOICES[idx][0])
            self._switch_backend_panel()

    def _toggle_secrets(self) -> None:
        show_char = "" if self._show_secret.get() else "*"
        for entry in self._secret_entries:
            entry.configure(show=show_char)

    def _pick_dir(self, key: str) -> None:
        chosen = filedialog.askdirectory(initialdir=self._vars[key].get() or str(self.project_root))
        if chosen:
            self._vars[key].set(chosen)

    def _pick_file(self, key: str) -> None:
        chosen = filedialog.askopenfilename(title="选择可执行文件")
        if chosen:
            self._vars[key].set(chosen)

    def _collect_updates(self) -> dict[str, str]:
        self._on_backend_selected()
        return {k: v.get().strip() for k, v in self._vars.items()}

    def _save_config(self) -> bool:
        updates = self._collect_updates()
        try:
            upsert_env_file(self.env_path, updates)
            active_backend = updates["AGENT_BACKEND"]
            active_model = updates["AGENT_MODEL"]
            if active_backend == "openai_compat":
                active_model = updates.get("OPENAI_MODEL", active_model)
            elif active_backend == "codex":
                active_model = updates.get("CODEX_MODEL", active_model)
            rt_path = self.project_root / "runtime_state.json"
            rt_payload = {"active_backend": active_backend, "active_model": active_model}
            rt_path.write_text(json.dumps(rt_payload, ensure_ascii=False, indent=2), encoding="utf-8")
            self._append_log(f"✅ 已保存配置到 {self.env_path}")
            return True
        except Exception as exc:
            messagebox.showerror("保存失败", f"写入配置失败：{exc}")
            return False

    def _save_config_clicked(self) -> None:
        if self._save_config():
            messagebox.showinfo("保存成功", f"配置已保存到：\n{self.env_path}")

    def _install_hook_clicked(self) -> None:
        try:
            hook_file = install_antigravity_hook(self.project_root)
            self._append_log(f"✅ 已写入 Antigravity 自动连接 Hook：{hook_file}")
            messagebox.showinfo(
                "配置成功",
                f"已将 Antigravity 自动连接 Hook 写入：\n{hook_file}\n\n"
                "下次重启 Antigravity 客户端后，只需随便打开任意一个对话，机器人就会自动刷新连接。",
            )
        except Exception as exc:
            messagebox.showerror("配置失败", f"写入 hooks.json 失败：{exc}")

    def _start_bot(self) -> None:
        if self._is_running:
            return
        if not self._save_config():
            return
        updates = self._collect_updates()
        if not updates.get("WECOM_BOT_ID") or not updates.get("WECOM_BOT_SECRET"):
            messagebox.showwarning("缺少必填项", "请先填写企业微信 Bot ID 和 Bot Secret 再启动。")
            return

        self._is_running = True
        self._start_btn.configure(state=tk.DISABLED)
        self._stop_btn.configure(state=tk.NORMAL)
        self._status_label.configure(text="● 运行中", foreground="#1B8A3D")
        self._append_log("▶ 正在启动企业微信只读运维排查机器人...")

        self._bot_thread = threading.Thread(target=self._run_bot_thread, daemon=True)
        self._bot_thread.start()

    def _run_bot_thread(self) -> None:
        loop = asyncio.new_event_loop()
        self._bot_loop = loop
        asyncio.set_event_loop(loop)
        try:
            config = AppConfig.from_env(self.env_path if self.env_path.exists() else None, override=True)
            service = OpsBotService(config=config, project_root=self.project_root, env_path=self.env_path)
            client = WeComAIBotClient(
                bot_id=config.wecom_bot_id,
                secret=config.wecom_bot_secret,
                ws_url=config.wecom_ws_url,
                heartbeat_interval=config.wecom_heartbeat_interval,
            )
            service.wecom_client = client
            self._bot_client = client

            async def on_wecom_msg(msg: IncomingWeComMessage, send_stream: StreamCallback) -> None:
                logging.getLogger("wecom_ops_bot").info(
                    "收到企微消息 [%s] from=%s (imgs=%d): %s",
                    msg.session_key,
                    msg.userid,
                    len(msg.images),
                    msg.text[:80],
                )
                await service.process_wecom_message(msg, send_stream)

            async def on_connected() -> None:
                await asyncio.sleep(1.5)
                await service.recover_pending_tasks(client)

            loop.run_until_complete(client.run_forever(on_wecom_msg, on_connected=on_connected))
        except Exception as exc:
            logging.getLogger("wecom_ops_bot").exception("机器人运行异常退出: %s", exc)
        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for t in pending:
                    t.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            loop.close()
            self._bot_loop = None
            self._bot_client = None
            self.root.after(0, self._on_bot_stopped)

    def _stop_bot(self) -> None:
        if not self._is_running:
            return
        self._append_log("⏹ 正在停止机器人...")
        self._stop_btn.configure(state=tk.DISABLED)
        if self._bot_client is not None and self._bot_loop is not None:
            try:
                self._bot_loop.call_soon_threadsafe(self._bot_client.stop)
                for task in asyncio.all_tasks(self._bot_loop):
                    self._bot_loop.call_soon_threadsafe(task.cancel)
            except Exception:
                pass

    def _on_bot_stopped(self) -> None:
        self._is_running = False
        self._start_btn.configure(state=tk.NORMAL)
        self._stop_btn.configure(state=tk.DISABLED)
        self._status_label.configure(text="● 已停止", foreground="#666666")
        self._append_log("■ 机器人已停止。")

    def _attach_log_handler(self) -> None:
        from logging.handlers import RotatingFileHandler

        handler = _QueueLogHandler(self._log_queue)
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.INFO)
        root_logger.addHandler(handler)
        try:
            log_file = self.project_root / "logs" / "bot.log"
            log_file.parent.mkdir(parents=True, exist_ok=True)
            fh = RotatingFileHandler(log_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
            fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            root_logger.addHandler(fh)
        except OSError:
            pass

    def _append_log(self, msg: str) -> None:
        self._log_queue.put_nowait(msg)

    def _poll_logs(self) -> None:
        try:
            batch: list[str] = []
            while len(batch) < 50:
                batch.append(self._log_queue.get_nowait())
        except queue.Empty:
            pass
        if batch:
            self._log_text.configure(state=tk.NORMAL)
            self._log_text.insert(tk.END, "\n".join(batch) + "\n")
            self._log_text.see(tk.END)
            self._log_text.configure(state=tk.DISABLED)
        self.root.after(150, self._poll_logs)

    def _clear_logs(self) -> None:
        self._log_text.configure(state=tk.NORMAL)
        self._log_text.delete("1.0", tk.END)
        self._log_text.configure(state=tk.DISABLED)

    def _show_help_dialog(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("企业微信运维机器人 — 全部指令与用法")
        win.geometry("720x560")
        win.transient(self.root)

        content = build_help_markdown()
        txt = scrolledtext.ScrolledText(win, wrap=tk.WORD, font=("Microsoft YaHei UI", 10), padx=12, pady=10)
        txt.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 6))
        txt.insert("1.0", content)
        txt.configure(state=tk.DISABLED)

        bottom = ttk.Frame(win, padding=(10, 4, 10, 10))
        bottom.pack(fill=tk.X)

        def _copy() -> None:
            self.root.clipboard_clear()
            self.root.clipboard_append(content)
            messagebox.showinfo("已复制", "已将全部指令手册复制到剪贴板，可直接粘贴发送到企业微信群。", parent=win)

        ttk.Button(bottom, text="📋 复制全部（可发企微群）", command=_copy).pack(side=tk.LEFT)
        ttk.Button(bottom, text="关闭", command=win.destroy, width=10).pack(side=tk.RIGHT)

    def _open_project_dir(self) -> None:
        try:
            os.startfile(str(self.project_root))  # type: ignore[attr-defined]
        except Exception:
            pass

    def _on_close(self) -> None:
        if self._is_running:
            if not messagebox.askyesno("确认退出", "机器人正在运行中，关闭窗口将同时停止机器人，确定退出吗？"):
                return
            self._stop_bot()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    app = OpsBotGUI()
    app.run()


if __name__ == "__main__":
    main()
