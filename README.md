# 企业微信智能机器人 × 只读运维排查助手 (wecom-ops-bot)

基于企业微信智能机器人 API 长连接（WebSocket）的**严格只读**线上/测试环境智能排查助手，支持多后端热切换、首轮并发体检、代码级只读白名单、归档知识库沉淀、按需导出 Word 离线报告以及桌面图形化控制台。

## 一、项目目录结构

```text
wecom-ops-bot/
├── src/wecom_ops_bot/
│   ├── gui.py                 # 桌面图形化配置与启停控制台（Tkinter）
│   ├── app.py                 # 核心编排入口（企微长连接 + CLI 调试）
│   ├── wecom_client.py        # 企微 WebSocket 长连接、流式回复、离线文件分片上传
│   ├── readonly_ssh.py        # 代码级只读 SSH 白名单、60s 防死锁硬超时、Base64 防转义
│   ├── preflight.py           # 首轮确定性并发只读体检包（3~6s 采集资源/进程/FATAL）
│   ├── log_compressor.py      # Layer 0 零 Token 日志降噪压缩
│   ├── session_manager.py     # 必填项校验、24h 追问上下文、归档与查看详情
│   ├── report_formatter.py    # 企微精简结论卡片、完整详情落盘与 Word (.docx) 导出
│   ├── kb_manager.py          # 历史归档检索、去重查重、纯本地归档列表浏览
│   ├── sop_manager.py         # 固定核查清单与只读命令自动提炼
│   ├── module_catalog.py      # 模块资产与业务标签目录（支持企微 /mod CRUD）
│   ├── audit_log.py           # 全链路只读操作审计与密码脱敏
│   ├── metrics.py             # 分阶段耗时与 SSH 命中率指标采集
│   └── backends/              # 可插拔推理后端（local_ls / openai_compat / codex / layered / dry_run）
├── scripts/
│   ├── setup.ps1              # 一键创建 .venv 并安装依赖（需 Python 3.11+）
│   ├── build_exe.ps1          # 一键编译桌面 GUI 可执行文件（企微运维机器人.exe）
│   ├── launcher.py            # exe 统一入口（GUI / --headless / --readonly-ssh / --sync-ls）
│   └── sync_ls_env.py         # Antigravity SessionStart Hook 连接同步脚本
├── tests/test_core.py         # 完整单元测试套件
├── module_catalog.json        # 模块日志/接口/上下游地图模板
├── sop_checklist.md           # 现场只读固定核查清单
├── .env.example               # 配置模板（不含任何真实密钥）
└── pyproject.toml             # Python 项目与依赖声明
```

## 二、快速上手（需本机安装 Python 3.11+）

### 方式 1：双击一键启动（最简单，推荐）
1. 双击 **`1_一键安装依赖.bat`**（自动创建 `.venv` 虚拟环境并安装依赖）；
2. 双击 **`2_启动机器人控制台.bat`** 打开图形化配置窗口；
3. 在窗口中填写：
   - **企业微信对接**：`Bot ID`、`Bot Secret`；
   - **排查模型配置**：选择 `Antigravity 桌面端`（免 API Key）、`OpenAI / DeepSeek / 通义千问 API` 或 `Codex CLI`；
   - （可选）切到第二页签修改历史归档目录、默认 SSH 凭据与步数上限；
4. 点击 **「▶ 启动机器人」** 即可上线（若用 Antigravity 桌面端，点一下 **「🔗 安装 Antigravity 自动连接」**，以后重启 Antigravity 后打开任意对话会自动重连）。

### 方式 2：编译为桌面独立 `.exe`
双击 **`3_编译桌面EXE.bat`**，会在你桌面生成独立可双击的 **`企微运维机器人.exe`**。

## 三、企微常用指令
- 发起排查：必填 `环境信息`、`问题`、`需求`（可自由附加 `方案ID`、`测点ID`、`双机` 等任意条件）
- 追问与查看：直接发消息继续追问 ｜ `下载文档`（获取 Word `.docx`）｜ `查看详情` ｜ `查看已经归档的问题` ｜ `确认归档 [自定义标题]`
- 运行中控制：`/stop` ｜ `/hint <线索>` ｜ `/steer <新方向>`
- 运维管理：`/status` ｜ `/use <后端>` ｜ `/model <模型>` ｜ `/mod` ｜ `/metrics` ｜ `/reload`
