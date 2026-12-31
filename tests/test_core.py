"""核心模块单元测试：只读 SSH 拦截、触发条件校验、历史知识库检索与归档。"""

from __future__ import annotations

from pathlib import Path

import pytest

from wecom_ops_bot.kb_manager import HistoryKBManager
from wecom_ops_bot.readonly_ssh import ReadOnlyCommandError, validate_readonly_command
from wecom_ops_bot.session_manager import IssueRequest, SessionManager


class TestReadOnlySSHGuard:
    """验证只读命令白名单与危险写操作硬拦截。"""

    @pytest.mark.parametrize(
        "cmd",
        [
            "ls -la /opt/log/",
            "tail -n 200 /opt/log/xanole.log | grep -i alarm | head -n 50",
            "ps aux | grep xanole",
            "systemctl status xanole",
            "docker ps",
            "docker logs --tail 100 xanole",
            "ss -tlnp",
            "df -h",
            "free -m",
            "find /opt/log -name '*.log' -maxdepth 2",
            "grep 'a>b' /opt/log/xanole.log",
            "mysql -uroot -e 'SELECT id, status FROM alarm LIMIT 10'",
            "redis-cli -p 6379 GET point:0_4171_1_1_0",
        ],
    )
    def test_allowed_readonly_commands(self, cmd: str) -> None:
        assert validate_readonly_command(cmd) == cmd

    @pytest.mark.parametrize(
        "cmd",
        [
            "rm -rf /opt/log/test.log",
            "echo test > /tmp/a.txt",
            "cat /opt/log/a.log >> /tmp/b.log",
            "sed -i 's/foo/bar/g' /opt/conf/app.conf",
            "vi /opt/conf/app.conf",
            "chmod 777 /opt/log/a.log",
            "systemctl restart xanole",
            "systemctl stop xanole",
            "docker rm -f xanole",
            "find /opt/log -name '*.tmp' -delete",
            "find /opt/log -exec rm {} \\;",
            "awk '{system(\"rm -rf /tmp/x\")}' /opt/log/a.log",
            "cat /opt/log/a.log; rm /tmp/x",
            "cat /opt/log/a.log && touch /tmp/x",
            "cat $(whoami)",
            "cat `id`",
            "mysql -uroot -e 'DELETE FROM alarm WHERE id=1'",
            "redis-cli FLUSHALL",
            "curl -X POST http://127.0.0.1:8080/restart",
            "curl http://127.0.0.1/a -o /tmp/a",
        ],
    )
    def test_blocked_write_or_dangerous_commands(self, cmd: str) -> None:
        with pytest.raises(ReadOnlyCommandError):
            validate_readonly_command(cmd)


class TestSessionTriggerAndArchive:
    """验证必须满足信息才触发定位、多轮补全、模块自动推断与确认归档。"""

    def _make_manager(self, tmp_path: Path) -> SessionManager:
        sample_dir = tmp_path / "告警延迟不生效"
        sample_dir.mkdir()
        (sample_dir / "记录.md").write_text(
            "# 电量仪告警延迟不生效\n涉及模块：xanole、xbroker.v2\n测点告警日志在 /opt/log/xanole.log",
            encoding="utf-8",
        )
        kb = HistoryKBManager(tmp_path)
        kb.reload()
        return SessionManager(kb=kb, default_ssh_user="root", default_ssh_password="your_ssh_password")

    def test_exact_user_example_triggers_immediately(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        msg = (
            "@运维机器人\n"
            "环境信息：10.0.0.10:20010\n"
            "ssh 信息：账号 root 密码 your_ssh_password\n"
            "涉及模块：xanole\n"
            "问题：电量仪产生了告警\n"
            "需求：排查定位问题"
        )
        action, payload = mgr.handle_incoming("group:1001", msg)
        assert action == "ready"
        assert isinstance(payload, IssueRequest)
        assert payload.endpoint == "10.0.0.10:20010"
        assert payload.ssh_user == "root"
        assert payload.ssh_password == "your_ssh_password"
        assert payload.modules == ["xanole"]
        assert payload.modules_inferred is False
        assert payload.problem == "电量仪产生了告警"
        assert payload.requirement == "排查定位问题"

    def test_multiline_problem_after_newline_triggers(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        msg = (
            "环境信息：10.0.0.10:9401\n"
            "ssh 信息：账号 root 密码 your_ssh_password\n"
            "涉及模块：xanole\n"
            "问题：\n"
            "D4-L103B 电量仪产生误告警\n"
            "测点 0_4171_1_1_0 异常\n"
            "需求：排查定位问题"
        )
        action, payload = mgr.handle_incoming("group:1003", msg)
        assert action == "ready"
        assert isinstance(payload, IssueRequest)
        assert payload.endpoint == "10.0.0.10:9401"
        assert "D4-L103B" in payload.problem
        assert "0_4171_1_1_0" in payload.problem

    def test_custom_fields_like_plan_id_are_preserved_in_prompt(self, tmp_path: Path) -> None:
        from wecom_ops_bot.backends.base import build_troubleshoot_prompt

        mgr = self._make_manager(tmp_path)
        msg = (
            "环境信息：10.0.0.10:11007\n"
            "ssh 信息：账号 root 密码 your_ssh_password\n"
            "涉及模块：xanole\n"
            "方案ID：EventRule-custom-9988\n"
            "问题：enable_plan 与 rules:list 不一致\n"
            "需求：排查定位问题"
        )
        action, payload = mgr.handle_incoming("group:1009", msg)
        assert action == "ready"
        assert isinstance(payload, IssueRequest)
        assert any("EventRule-custom-9988" in x for x in payload.extra_notes)
        prompt = build_troubleshoot_prompt(payload, tmp_path)
        assert "EventRule-custom-9988" in prompt

    def test_missing_fields_returns_template_then_completes(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)

        # 第一轮：只给了问题，缺环境与需求 -> 必须拦住并返回补全模板
        action1, payload1 = mgr.handle_incoming("group:1002", "@机器人 问题：电量仪产生了告警")
        assert action1 == "need_more_info"
        assert isinstance(payload1, str)
        assert "环境信息" in payload1
        assert "需求" in payload1

        # 第二轮：补全环境和需求（不填 ssh 与模块 -> 自动填默认 ssh + 自动推断模块）
        action2, payload2 = mgr.handle_incoming(
            "group:1002",
            "环境信息：10.0.0.10:20010\n双机\n需求：排查定位问题",
        )
        assert action2 == "ready"
        assert isinstance(payload2, IssueRequest)
        assert payload2.endpoint == "10.0.0.10:20010"
        assert payload2.ssh_user == "root"
        assert payload2.ssh_password == "your_ssh_password"
        assert payload2.deploy_mode == "dual"
        assert "xanole" in payload2.modules
        assert payload2.modules_inferred is True

    def test_archive_report_dedup_and_sop_auto_extract(self, tmp_path: Path) -> None:
        from wecom_ops_bot.audit_log import AuditEntry, append_audit_entry
        from wecom_ops_bot.sop_manager import SOPManager

        sop_file = tmp_path / "sop_checklist.md"
        sop_file.write_text(
            "# SOP\n\n## 场景：xanole 告警异常\n- **关键词**：`xanole`, `告警`\n- **常用只读命令**：\n  - `cat /opt/xbrother/xanole/VERSION`\n",
            encoding="utf-8",
        )
        sop = SOPManager(sop_file)
        kb_dir = tmp_path / "kb"
        kb_dir.mkdir()
        kb = HistoryKBManager(kb_dir)
        mgr = SessionManager(kb=kb, sop_manager=sop)

        audit_file = tmp_path / "tr_1.jsonl"
        append_audit_entry(
            audit_file,
            AuditEntry(
                time="2026-12-07 11:00:01",
                endpoint="10.0.0.10:9401",
                node="slave",
                command="grep -a '0_2022_2_12_0' /opt/log/xalarmgo.log | tail -n 50",
                status="OK",
                exit_code=0,
            ),
        )

        # 1. 首次归档无重复 -> 直接归档，并自动从审计中脱敏提炼共性命令到 sop_checklist.md
        mgr.set_pending_archive(
            "single:u1",
            "xanole_电量仪告警定位",
            "# 报告内容1\n涉及模块 xanole，测点 0_2022_2_12_0 告警异常",
            modules=["xanole"],
            problem="电量仪告警异常",
            audit_file=str(audit_file),
        )
        action, msg = mgr.handle_incoming("single:u1", "确认归档")
        assert action == "archive_saved"
        assert "xanole_电量仪告警定位" in str(msg)
        assert "已自动从本次审计中提炼" in str(msg)
        assert "grep -a '<测点ID>' /opt/log/xalarmgo.log | tail -n 50" in sop_file.read_text(encoding="utf-8")

        # 2. 再次归档相似问题 -> 触发查重三选一提示
        mgr.set_pending_archive(
            "single:u1",
            "xanole_电量仪告警定位",
            "# 报告内容2\n涉及模块 xanole，测点 0_2022_2_12_0 告警异常",
            modules=["xanole"],
            problem="电量仪告警异常",
        )
        action_dup, msg_dup = mgr.handle_incoming("single:u1", "确认归档")
        assert action_dup == "need_more_info"
        assert "追加归档" in str(msg_dup) and "新建归档" in str(msg_dup)

        # 3. 选择“追加归档” -> 追加到已有文档末尾而非新建重复目录
        action_app, msg_app = mgr.handle_incoming("single:u1", "追加归档")
        assert action_app == "archive_saved"
        assert "追加归档" in str(msg_app)

        # 4. 再次相似并选择“新建归档” -> 自动递增 _1.md 不覆盖旧文件
        mgr.set_pending_archive(
            "single:u1",
            "xanole_电量仪告警定位",
            "# 报告内容3\n涉及模块 xanole，测点 0_2022_2_12_0 告警异常",
            modules=["xanole"],
            problem="电量仪告警异常",
        )
        mgr.handle_incoming("single:u1", "确认归档")
        action_new, msg_new = mgr.handle_incoming("single:u1", "新建归档")
        assert action_new == "archive_saved"
        assert "_1.md" in str(msg_new)

    def test_natural_language_followup_reuses_context_and_new_problem_resets(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        first_msg = (
            "环境信息：10.0.0.10:9401\n"
            "ssh 信息：账号 root 密码 your_ssh_password\n"
            "涉及模块：xanole\n"
            "双机\n"
            "问题：D4-L103B 告警异常\n"
            "需求：排查定位问题"
        )
        action, req = mgr.handle_incoming("group:2001", first_msg)
        assert action == "ready"
        assert isinstance(req, IssueRequest)
        mgr.record_completed("group:2001", req, "# 第一轮排查报告：发现 09:56 主备切换")

        # 同一群里直接 @ 追问（不重复填环境信息）-> 自动沿用上下文进入第 1 轮追问
        action2, req2 = mgr.handle_incoming(
            "group:2001",
            "@wya-测试机器人 不对劲，没有查出来，为什么昨天配置完告警规则之后，没有立马触发告警",
        )
        assert action2 == "ready"
        assert isinstance(req2, IssueRequest)
        assert req2.endpoint == "10.0.0.10:9401"
        assert req2.deploy_mode == "dual"
        assert req2.followup_round == 1
        assert "为什么昨天配置完告警规则之后" in req2.followup_question
        assert "09:56 主备切换" in req2.previous_report

        # 2 字短追问（如“继续”）也应直接识别为追问
        action_short, req_short = mgr.handle_incoming("group:2001", "@wya-测试机器人 继续")
        assert action_short == "ready"
        assert isinstance(req_short, IssueRequest)
        assert req_short.followup_question == "继续"

        # 发送“新问题”清空追问上下文
        action3, _ = mgr.handle_incoming("group:2001", "新问题")
        assert action3 == "reset"
        action4, _ = mgr.handle_incoming("group:2001", "为什么没有触发告警")
        assert action4 == "need_more_info"


class TestBackendRegistryAndHotSwitch:
    """验证可插拔后端热切换、别名映射与持久化。"""

    def test_switch_backend_and_model_persists(self, tmp_path: Path) -> None:
        from wecom_ops_bot.backends.registry import BackendRegistry
        from wecom_ops_bot.config import AppConfig

        cfg = AppConfig(
            wecom_bot_id="",
            wecom_bot_secret="",
            wecom_ws_url="wss://openws.work.weixin.qq.com",
            wecom_heartbeat_interval=30,
            default_ssh_user="root",
            default_ssh_password="your_ssh_password",
            default_ssh_port=22,
            ssh_connect_timeout=10,
            ssh_command_timeout=20,
            max_ssh_calls_per_turn=20,
            max_concurrent_tasks=10,
            history_kb_dir=tmp_path,
            agent_backend="local_ls",
            agent_model="flash",
            antigravity_ls_address="",
            antigravity_csrf_token="",
            antigravity_project_id="",
            openai_base_url="https://api.deepseek.com/v1",
            openai_api_key="sk-test",
            openai_model="deepseek-chat",
            openai_max_steps=12,
            cli_agent_cmd="claude -p",
            cli_agent_timeout=300,
            codex_bin="",
            codex_model="",
            codex_sandbox="danger-full-access",
            codex_timeout=600,
            codex_max_auto_resumes=3,
        )
        state_file = tmp_path / "runtime_state.json"
        reg = BackendRegistry(config=cfg, project_root=tmp_path, state_file=state_file)
        assert reg.active_backend == "local_ls"
        assert reg.active_model == "flash"

        # 切换到 codex 时自动清掉 antigravity 的 flash 别名（改用 codex 默认模型）
        assert reg.switch_backend("codex") == "codex"
        assert reg.active_model == ""

        # 别名切换 deepseek -> openai_compat，并自动切到 deepseek-chat
        assert reg.switch_backend("deepseek") == "openai_compat"
        assert reg.active_model == "deepseek-chat"

        # 动态切换模型与 cli 后端
        assert reg.switch_model("qwen-max") == "qwen-max"
        assert reg.switch_backend("cli") == "cli_agent"

        # 重新加载应保留上次热切换的状态
        reg2 = BackendRegistry(config=cfg, project_root=tmp_path, state_file=state_file)
        assert reg2.active_backend == "cli_agent"
        assert reg2.active_model == "qwen-max"

        with pytest.raises(ValueError):
            reg2.switch_backend("unknown_backend")


class TestAuditLogRendering:
    """验证只读 SSH 拦截/执行审计记录写入与 Markdown 表格渲染。"""

    def test_blocked_command_recorded_and_rendered(self, tmp_path: Path) -> None:
        from wecom_ops_bot.audit_log import AuditEntry, append_audit_entry, format_audit_section
        from wecom_ops_bot.readonly_ssh import ReadOnlySSHClient

        audit_file = tmp_path / "audit.jsonl"
        append_audit_entry(
            audit_file,
            AuditEntry(
                time="2026-12-04 16:00:01",
                endpoint="10.0.0.10:20010",
                node="direct",
                command="ps -ef | grep xanole",
                status="OK",
                exit_code=0,
            ),
        )

        # 危险命令应被拦截且写入 BLOCKED 审计记录
        client = ReadOnlySSHClient(endpoint="10.0.0.10:20010", audit_file=audit_file)
        with pytest.raises(ReadOnlyCommandError):
            client.execute("rm -rf /opt/log/xanole.log")

        md = format_audit_section(
            audit_file,
            trace_id="tr_test_001",
            operator="user_a",
            endpoint="10.0.0.10:20010",
            backend="codex",
            model="deepseek-v4-pro",
            duration_seconds=35,
        )
        assert "## 附录：只读操作审计记录" in md
        assert "共执行 `1` 条只读命令，硬拦截危险命令 `1` 条" in md
        assert "ps -ef \\| grep xanole" in md
        assert "🛡️ 已拦截" in md

    def test_audit_redacts_mysql_and_redis_passwords(self, tmp_path: Path) -> None:
        from wecom_ops_bot.audit_log import AuditEntry, append_audit_entry, format_audit_section

        audit_file = tmp_path / "redact.jsonl"
        append_audit_entry(
            audit_file,
            AuditEntry(
                time="2026-12-07 11:15:01",
                endpoint="10.0.0.10:9401",
                node="master",
                command="mysql -h172.19.87.10 -P4006 -ugj -p'SecretPass123=' xanole -e 'SELECT 1'",
                status="OK",
                exit_code=0,
            ),
        )
        append_audit_entry(
            audit_file,
            AuditEntry(
                time="2026-12-07 11:15:02",
                endpoint="10.0.0.10:9401",
                node="master",
                command="redis-cli -a MyRedisPwd GET foo",
                status="OK",
                exit_code=0,
            ),
        )
        md = format_audit_section(
            audit_file,
            trace_id="tr_redact",
            operator="u1",
            endpoint="10.0.0.10:9401",
            backend="layered",
            model="gemini-4-neon-medium",
            duration_seconds=20,
        )
        assert "SecretPass123=" not in md
        assert "MyRedisPwd" not in md
        assert "-p'***'" in md
        assert "-a ***" in md

    def test_ssh_budget_limit_blocks_excess_calls(self, tmp_path: Path) -> None:
        from wecom_ops_bot.audit_log import AuditEntry, append_audit_entry
        from wecom_ops_bot.readonly_ssh import ReadOnlySSHClient, SSHBudgetExceededError

        audit_file = tmp_path / "budget_audit.jsonl"
        for i in range(2):
            append_audit_entry(
                audit_file,
                AuditEntry(
                    time=f"2026-12-04 17:20:0{i}",
                    endpoint="10.0.0.10:9401",
                    node="direct",
                    command="ps -ef",
                    status="OK",
                    exit_code=0,
                ),
            )

        client = ReadOnlySSHClient(endpoint="10.0.0.10:9401", audit_file=audit_file, max_calls=2)
        with pytest.raises(SSHBudgetExceededError):
            client.execute("ls /opt/log")


class TestRunningTaskControls:
    """验证运行中 /stop、/hint（不中断引导）与 /steer（立即转向）控制逻辑。"""

    def test_running_task_stop_hint_steer(self) -> None:
        import asyncio

        from wecom_ops_bot.app import RunningTaskControl

        async def _run() -> None:
            ctrl = RunningTaskControl(session_key="group:1", req=IssueRequest(endpoint="10.0.0.10:9401"))
            ctrl.add_guidance("重点看昨天18点后的规则加载日志")
            assert ctrl.pop_guidance() == ["重点看昨天18点后的规则加载日志"]
            assert ctrl.pop_guidance() == []

            dummy = asyncio.create_task(asyncio.sleep(10))
            ctrl.task = dummy
            ctrl.request_steer("别查主备，直接查规则表")
            assert ctrl.steer_target == "别查主备，直接查规则表"
            with pytest.raises(asyncio.CancelledError):
                await dummy

            dummy2 = asyncio.create_task(asyncio.sleep(10))
            ctrl2 = RunningTaskControl(session_key="group:2", req=IssueRequest(endpoint="10.0.0.10:9401"), task=dummy2)
            ctrl2.request_stop()
            assert ctrl2.stopped_by_user is True
            with pytest.raises(asyncio.CancelledError):
                await dummy2

        asyncio.run(_run())


class TestLayer0LogCompressor:
    """验证第 0 层纯代码日志降噪：去空行、滤无意义心跳、合并重复统计次数并保留异常原文。"""

    def test_compress_dedup_heartbeat_and_preserve_errors(self) -> None:
        from wecom_ops_bot.log_compressor import compress_log_output

        raw = "\n".join(
            [
                "",
                "2026-12-07 10:00:01 INFO heartbeat ok from slave",
                "2026-12-07 10:00:02 INFO heartbeat ok from slave",
                "2026-12-07 10:00:03 INFO health check passed 200",
                "2026-12-07 10:00:04 ERROR heartbeat failed: connection refused",
                "2026-12-07 10:00:05 ERROR connect 172.19.87.10:4006 refused",
                "2026-12-07 10:00:06 ERROR connect 172.19.87.10:4006 refused",
                "2026-12-07 10:00:07 ERROR connect 172.19.87.10:4006 refused",
                "2026-12-07 10:00:08 WARN HA current status: standby",
                "   ",
                "panic: runtime error: index out of range [282]",
                "    go.xbrother.com/south-modules/xsouth_xbt_mqtt/session.go:620",
            ]
        )
        compressed, stats = compress_log_output(raw)
        assert stats.dropped_empty == 2
        assert stats.dropped_heartbeat == 3
        assert stats.merged_duplicates == 2
        # 含 ERROR 的心跳失败行必须保留，不能被心跳规则误杀
        assert "ERROR heartbeat failed: connection refused" in compressed
        # 连续重复 3 次的错误必须合并并保留起止精确时间戳
        assert "[重复 3 次 | 2026-12-07 10:00:05 ~ 2026-12-07 10:00:07]" in compressed
        # 异常堆栈原文必须完整保留
        assert "session.go:620" in compressed
        assert "HA current status: standby" in compressed

    def test_truncate_preserves_tail_fatal_log(self) -> None:
        from wecom_ops_bot.readonly_ssh import truncate_keep_head_and_tail

        head_part = "HEAD_INFO_LINE\n" * 50
        middle_noise = ("2026-12-07 WARN normal noise line\n") * 500
        tail_fatal = "2026-12-07T11:46:54 FATAL startup event migration failed: unexpected end of JSON input\n"
        out, truncated = truncate_keep_head_and_tail(head_part + middle_noise + tail_fatal, max_chars=2000)
        assert truncated is True
        assert "HEAD_INFO_LINE" in out
        assert "FATAL startup event migration failed" in out


class TestDocumentImportAndSOPExtraction:
    """验证直接导入排查文档：提取合法只读命令（过滤重启/写命令）+ 防重落库持久化。"""

    def test_import_external_doc_extracts_readonly_cmds_and_persists(self, tmp_path: Path) -> None:
        from wecom_ops_bot.import_docs import import_documents
        from wecom_ops_bot.sop_manager import SOPManager

        kb_dir = tmp_path / "kb"
        kb_dir.mkdir()
        sop_file = tmp_path / "sop_checklist.md"
        sop_file.write_text(
            "# SOP\n\n## 场景：xanole 告警异常\n- **关键词**：`xanole`, `告警`\n- **常用只读命令**：\n  - `cat /opt/xbrother/xanole/VERSION`\n",
            encoding="utf-8",
        )
        ext_doc = tmp_path / "外部导入_xanole规则失效.md"
        ext_doc.write_text(
            "# xanole 告警规则失效排查\n"
            "1. 排查命令：\n"
            "```bash\n"
            "grep -a '0_4171_1_1_0' /opt/log/xanole.log | tail -n 80\n"
            "systemctl restart xanole\n"
            "```\n"
            "2. 调试接口：`curl -s http://127.0.0.1:16880/debug/rules`\n",
            encoding="utf-8",
        )

        kb = HistoryKBManager(kb_dir)
        sop = SOPManager(sop_file)
        results = import_documents(ext_doc, kb=kb, sop=sop, mode="auto")
        assert len(results) == 1
        r = results[0]
        assert r.status == "imported_new"
        assert r.target_path is not None and r.target_path.exists()
        # 合法只读命令必须被泛化提炼，重启写命令必须被安全过滤
        sop_text = sop_file.read_text(encoding="utf-8")
        assert "grep -a '<测点ID>' /opt/log/xanole.log | tail -n 80" in sop_text
        assert "curl -s http://127.0.0.1:16880/debug/rules" in sop_text
        assert "systemctl restart" not in sop_text

        # 再次导入同一外部文档 -> 应命中相似度查重并自动追加，不新建重复目录
        results2 = import_documents(ext_doc, kb=kb, sop=sop, mode="auto")
        assert results2[0].status == "appended"


class TestModuleCatalogWeComManagement:
    """验证企微 /mod 可视化增删改查、标签路由与 Prompt 按需注入。"""

    def test_mod_crud_and_tag_routing(self, tmp_path: Path) -> None:
        from wecom_ops_bot.module_catalog import ModuleCatalog

        cat = ModuleCatalog(tmp_path / "module_catalog.json")
        # 初始应预置默认模块并可可视化列出
        listing = cat.handle_wecom_command("")
        assert "xanole" in listing and "实时告警" in listing

        # 多行新增 xstore 模块
        add_reply = cat.handle_wecom_command(
            "add xstore\n"
            "标签：历史值, 历史曲线\n"
            "日志：/opt/log/xstore.log\n"
            "debug接口：GET http://127.0.0.1:18080/debug/stats\n"
            "上游：xbroker.v2"
        )
        assert "已新增模块" in add_reply
        assert "历史曲线" in add_reply

        # 快速追加标签
        set_reply = cat.handle_wecom_command("set xstore 标签 +历史数据缺失")
        assert "历史数据缺失" in set_reply

        # 按标签自动路由
        matched = cat.match_modules_by_tags("测点历史曲线断了，历史数据缺失")
        assert matched[0] == "xstore"

        # 按标签可视化筛选与删除
        tag_view = cat.handle_wecom_command("tag 历史曲线")
        assert "xstore" in tag_view
        del_reply = cat.handle_wecom_command("del xstore")
        assert "已删除模块" in del_reply
        assert cat.get("xstore") is None


def test_budget_convergence_notices() -> None:
    """验证 50% / 80% / 收尾三档预算收敛提醒，防止过度排查。"""
    from wecom_ops_bot.readonly_ssh import build_budget_notice

    assert build_budget_notice(10, 50, 40) == ""
    mid = build_budget_notice(25, 50, 25)
    assert "50%" in mid and "严禁为消耗预算" in mid
    high = build_budget_notice(40, 50, 10)
    assert "80%" in high and "停止发散" in high
    tail = build_budget_notice(47, 50, 3)
    assert "仅剩 3 条" in tail


def test_local_ls_detects_running_background_tasks(tmp_path: Path) -> None:
    """验证存在 RUNNING 后台任务时不提前判定 Antigravity 会话结束。"""
    from wecom_ops_bot.backends.antigravity_backends import LocalLSBackend

    t = tmp_path / "transcript.jsonl"
    t.write_text(
        '{"step_index":14,"status":"RUNNING","type":"GENERIC"}\n'
        '{"step_index":17,"status":"DONE","type":"PLANNER_RESPONSE","content":"I am waiting..."}\n',
        encoding="utf-8",
    )
    assert LocalLSBackend._has_running_background_tasks(tmp_path) is True

    t.write_text(
        '{"step_index":14,"status":"DONE","type":"GENERIC"}\n'
        '{"step_index":18,"status":"DONE","type":"PLANNER_RESPONSE","content":"最终排查报告"}\n',
        encoding="utf-8",
    )
    assert LocalLSBackend._has_running_background_tasks(tmp_path) is False


def test_followup_preserves_conv_id_commands_and_extra_notes(tmp_path: Path) -> None:
    """验证追问时透传上轮会话 ID（用于自动归档旧轮次）、已执行命令与自定义条件。"""
    from wecom_ops_bot.backends.base import build_troubleshoot_prompt

    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb, context_file=tmp_path / "session_context.json")
    action, req = mgr.handle_incoming(
        "group:2001",
        "环境信息：10.0.0.10:9202\n方案ID：Plan-ABC-123\n问题：告警值不对\n需求：排查定位问题",
    )
    assert action == "ready" and isinstance(req, IssueRequest)
    mgr.record_completed(
        "group:2001",
        req,
        "第一轮报告：发现疑似规则异常",
        last_conv_id="conv-round-1",
        last_commands=["tail -n 50 /opt/log/xanole.log"],
    )

    action2, followup = mgr.handle_incoming("group:2001", "按方向B继续查")
    assert action2 == "ready" and isinstance(followup, IssueRequest)
    assert followup.followup_round == 1
    assert followup.previous_conv_id == "conv-round-1"
    assert "tail -n 50 /opt/log/xanole.log" in followup.previous_commands
    prompt = build_troubleshoot_prompt(followup, tmp_path)
    assert "Plan-ABC-123" in prompt
    assert "tail -n 50 /opt/log/xanole.log" in prompt


def test_preflight_plan_readonly_validation_and_prompt_injection(tmp_path: Path) -> None:
    """验证首轮并发体检计划生成、所有命令通过只读白名单、不扣模型预算且注入 Prompt。"""
    from wecom_ops_bot.audit_log import AuditEntry, append_audit_entry, format_audit_section
    from wecom_ops_bot.backends.base import build_troubleshoot_prompt
    from wecom_ops_bot.module_catalog import ModuleCatalog
    from wecom_ops_bot.preflight import build_preflight_plan, extract_search_tokens
    from wecom_ops_bot.readonly_ssh import ReadOnlySSHClient, validate_readonly_command

    cat = ModuleCatalog(tmp_path / "module_catalog.json")
    req = IssueRequest(
        endpoint="10.0.0.10:9202",
        deploy_mode="dual",
        modules=["xanole"],
        device_or_point="0_4171_1_1_0",
        problem="告警触发值不对",
        requirement="排查定位问题",
        extra_notes=["方案ID：EventRule-custom-9988"],
    )
    tokens = extract_search_tokens(req)
    assert "0_4171_1_1_0" in tokens and "EventRule-custom-9988" in tokens

    probes = build_preflight_plan(req, catalog=cat)
    assert len(probes) >= 12  # 双机 master + slave
    nodes = {p.node for p in probes}
    assert nodes == {"master", "slave"}
    # 所有预检命令必须 100% 通过代码级只读白名单校验
    for p in probes:
        validate_readonly_command(p.command)

    # 预检记录应显示为 🔍 预检，且不占用模型推理步数预算
    audit_file = tmp_path / "audit.jsonl"
    append_audit_entry(
        audit_file,
        AuditEntry(
            time="2026-12-07 19:15:00",
            endpoint="10.0.0.10:9202",
            node="direct",
            command="df -h / /opt",
            status="PREFLIGHT",
            exit_code=0,
        ),
    )
    client = ReadOnlySSHClient("10.0.0.10:9202", audit_file=audit_file, max_calls=50)
    assert client._count_used_calls() == 0
    md = format_audit_section(
        audit_file,
        trace_id="tr_test",
        operator="tester",
        endpoint="10.0.0.10:9202",
        backend="local_ls",
        model="gemini-4-neon-medium",
        duration_seconds=5,
    )
    assert "🔍 预检" in md

    req.preflight_snapshot = "### [master] xanole FATAL/panic 速扫\nFATAL: test error"
    prompt = build_troubleshoot_prompt(req, tmp_path)
    assert "首轮自动体检快照" in prompt
    assert "FATAL: test error" in prompt


def test_readonly_allows_stderr_devnull_and_smart_compression(tmp_path: Path) -> None:
    """验证放行 2>/dev/null（其余重定向仍拦截）、智能压缩与历史库低分过滤。"""
    from wecom_ops_bot.readonly_ssh import ReadOnlyCommandError, should_compress_output, validate_readonly_command

    # 放行仅静默 stderr 的 2>/dev/null
    ok_cmd = "grep -aF 'guid-123' /opt/log/xe*.log 2>/dev/null | tail -n 30"
    assert validate_readonly_command(ok_cmd) == ok_cmd

    # 任何写入文件或 stdout 重定向仍必须硬拦截
    for bad in [
        "grep -aF 'guid-123' /opt/log/xe*.log 2>/tmp/err.log",
        "echo hi >/dev/null",
        "cat /opt/log/xanole.log > /tmp/out.log",
    ]:
        with pytest.raises(ReadOnlyCommandError):
            validate_readonly_command(bad)

    # 短输出与 mysql/cat 100% 不压缩，仅超长日志输出触发压缩
    long_text = "line\n" * 1000
    assert should_compress_output("grep -a foo /opt/log/a.log", "short", True) is False
    assert should_compress_output("mysql -uroot -e 'SELECT 1'", long_text, True) is False
    assert should_compress_output("cat /opt/conf/a.json", long_text, True) is False
    assert should_compress_output("tail -n 500 /opt/log/xanole.log", long_text, True) is True

    # 历史库仅命中 1 个弱泛词时不硬塞进 Prompt
    d = tmp_path / "电量仪告警延迟"
    d.mkdir()
    (d / "记录.md").write_text("电量仪在 xanole 模块出现告警延迟", encoding="utf-8")
    kb = HistoryKBManager(tmp_path)
    kb.reload()
    assert kb.search("xtwin_builder 端口 6500 连接超时") == []
    assert len(kb.search("电量仪 告警延迟 xanole")) == 1


def test_followup_resilience_and_brief_report_output(tmp_path: Path) -> None:
    """验证追问 24h 不断开、提及内网 IP 不误断、精简卡片输出与查看详情文档。"""
    import time as _time
    from wecom_ops_bot.report_formatter import extract_brief_summary, format_wecom_brief_reply, save_detail_report

    full_md = (
        "## 结论与根因摘要\n"
        "- **结论**：MySQL 主备切换回退导致历史旧告警重新展示。\n"
        "- **核心根因**：16:01 数据库断连后切到了 7 月份旧数据实例。\n"
        "- **处理建议**：核查 172.17.30.19:4006 数据库主备同步状态。\n\n"
        "## 详细排查过程与证据\n"
        "```text\n" + ("2026-12-07T16:01:01 ERROR invalid connection\n" * 40) + "```"
    )
    detail_path = save_detail_report(tmp_path, title="xanole_历史告警重现", trace_id="tr_20261208_abc123", full_markdown=full_md)
    assert detail_path.exists()

    brief = extract_brief_summary(full_md)
    assert "MySQL 主备切换回退" in brief
    assert "详细排查过程与证据" not in brief
    assert "invalid connection" not in brief

    card = format_wecom_brief_reply(
        report=full_md,
        endpoint="10.0.0.10:11007",
        modules=["xanole"],
        detail_path=detail_path,
        audit_file=None,
        duration_seconds=42,
    )
    assert "查看详情" in card and "下载文档" in card

    # 验证离线 Word (.docx) 导出与可读性
    from docx import Document
    from wecom_ops_bot.report_formatter import export_markdown_to_docx

    docx_path = export_markdown_to_docx(full_md + "\n\n| 时间 | 事件 |\n| :--- | :--- |\n| 16:01 | 断连 |\n", tmp_path / "out.docx")
    assert docx_path.exists() and docx_path.stat().st_size > 1000
    loaded_doc = Document(str(docx_path))
    all_text = "\n".join(p.text for p in loaded_doc.paragraphs)
    assert "MySQL 主备切换回退" in all_text
    assert len(loaded_doc.tables) == 1

    # 模拟 3 小时前完成的一次排查（>1h 且 <24h）
    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb, context_file=tmp_path / "ctx.json")
    _, req = mgr.handle_incoming("single:u1", "环境信息：10.0.0.10:11007\n问题：告警异常\n需求：排查定位问题")
    assert isinstance(req, IssueRequest)
    mgr.record_completed("single:u1", req, full_md, last_detail_path=str(detail_path))
    mgr._sessions["single:u1"].last_completed.completed_at = _time.time() - 3 * 3600

    # 1. 追问中提到内网 IP（172.17.30.19:4006）绝不误断追问
    act, payload = mgr.handle_incoming("single:u1", "帮我查一下 172.17.30.19:4006 这个数据库是不是主备切换了")
    assert act == "ready" and isinstance(payload, IssueRequest)
    assert payload.followup_round == 1
    assert payload.endpoint == "10.0.0.10:11007"

    # 2. 回复“查看详情”应直接返回落盘的完整详情文档
    act_d, detail_text = mgr.handle_incoming("single:u1", "查看详情")
    assert act_d == "archive_saved" and "详细排查过程与证据" in detail_text

    # 3. 按需触发离线文档下载（默认 docx，支持指定 md）
    act_dl1, fmt1 = mgr.handle_incoming("single:u1", "下载文档")
    assert act_dl1 == "download_doc" and fmt1 == "docx"
    act_dl2, fmt2 = mgr.handle_incoming("single:u1", "下载文档 md")
    assert act_dl2 == "download_doc" and fmt2 == "md"


def test_list_and_view_archived_issues_without_ai(tmp_path: Path) -> None:
    """验证查看已归档问题纯本地秒回、不触发 AI 追问，且不冲突于确认归档。"""
    d1 = tmp_path / "电量仪告警延迟"
    d1.mkdir()
    (d1 / "记录.md").write_text("# 电量仪告警延迟\n涉及模块：xanole\n根因：延迟配置未生效。", encoding="utf-8")

    kb = HistoryKBManager(tmp_path)
    kb.reload()
    mgr = SessionManager(kb=kb, context_file=tmp_path / "ctx.json")
    _, req = mgr.handle_incoming("single:u2", "环境信息：10.0.0.10:4902\n问题：测试\n需求：排查定位问题")
    assert isinstance(req, IssueRequest)
    mgr.record_completed("single:u2", req, "第一轮完成")

    # 即使在 24h 追问上下文内，发“查看已经归档的问题”也必须纯本地秒回列表，绝不走追问 AI
    act, text = mgr.handle_incoming("single:u2", "查看已经归档的问题")
    assert act == "archive_saved" and isinstance(text, str)
    assert "电量仪告警延迟" in text and "已归档历史问题列表" in text

    # 按编号查看正文
    act_v, body = mgr.handle_incoming("single:u2", "查看归档 1")
    assert act_v == "archive_saved" and "延迟配置未生效" in body

    # 按关键词筛选
    act_k, filtered = mgr.handle_incoming("single:u2", "/kb xanole")
    assert act_k == "archive_saved" and "电量仪告警延迟" in filtered

    # 按编号下载归档离线文档
    act_d, idx = mgr.handle_incoming("single:u2", "下载归档 1")
    assert act_d == "download_archive" and idx == "1"


def test_archive_title_extraction_and_custom_rename(tmp_path: Path) -> None:
    """验证归档标题优先从报告根因提炼，且支持 `确认归档 <自定义名称>` 覆盖。"""
    from wecom_ops_bot.report_formatter import extract_archive_title

    md = (
        "## 结论与根因摘要\n"
        "- **归档标题**：主备告警位置不一致-xtwin缓存未同步\n"
        "- **结论**：备机 xtwin-builder 未同步最新位置。\n"
    )
    assert extract_archive_title(md, fallback="xanole_随便写的现象") == "主备告警位置不一致-xtwin缓存未同步"

    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb)
    mgr.set_pending_archive("single:u3", title="默认标题", markdown_content=md, modules=["xanole"])
    act, reply = mgr.handle_incoming("single:u3", "确认归档 自定义根因标题-主备缓存不同步")
    assert act == "archive_saved" and "自定义根因标题-主备缓存不同步" in str(reply)


def test_gui_env_upsert_and_hook_install(tmp_path: Path) -> None:
    """验证 GUI 保存 .env（保留注释与未修改项）以及安装 Antigravity 自动连接 Hook。"""
    import json
    from wecom_ops_bot.gui import install_antigravity_hook, upsert_env_file

    env_file = tmp_path / ".env"
    env_file.write_text("# 注释保留\nWECOM_BOT_ID=old_id\nCUSTOM_KEEP=123\n", encoding="utf-8")
    upsert_env_file(env_file, {"WECOM_BOT_ID": "new_id", "AGENT_BACKEND": "openai_compat"})
    content = env_file.read_text(encoding="utf-8")
    assert "# 注释保留" in content
    assert "WECOM_BOT_ID=new_id" in content
    assert "CUSTOM_KEEP=123" in content
    assert "AGENT_BACKEND=openai_compat" in content

    hooks_file = tmp_path / "hooks.json"
    hooks_file.write_text('{"other-hook": {"enabled": true}}', encoding="utf-8")
    install_antigravity_hook(tmp_path, hooks_path=hooks_file)
    parsed = json.loads(hooks_file.read_text(encoding="utf-8"))
    assert "other-hook" in parsed
    assert "wecom-ops-bot-ls-sync" in parsed
    assert parsed["wecom-ops-bot-ls-sync"]["enabled"] is True


def test_pure_code_tag_reverse_routing_and_mod_match(tmp_path: Path) -> None:
    """验证新增 4 模块与纯代码标签反向路由（IDF 加权、同义词容错、/mod match 秒测）。"""
    from wecom_ops_bot.module_catalog import ModuleCatalog

    cat = ModuleCatalog(tmp_path / "module_catalog.json")
    # 1. 小铃铛 + 位置查询 -> 精准反推 xsisyphus 与 xtwin-builder
    hits = cat.match_modules_detailed("右上角小铃铛的告警位置不对，空间视图绑定关系也有问题")
    names = [m for m, _, _ in hits]
    assert "xsisyphus" in names and "xtwin-builder" in names

    # 2. 物模型与实例 -> 精准反推 xtwin
    hits2 = cat.match_modules_detailed("物模型下新建实例失败")
    assert hits2[0][0] == "xtwin"

    # 3. 历史告警查询 -> 精准反推 xe_store
    hits3 = cat.match_modules_detailed("历史告警页面告警查询超时")
    assert hits3[0][0] == "xe_store"

    # 4. 企微 /mod match 秒测输出命中标签与链路
    match_md = cat.handle_wecom_command("match 设备导入后小铃铛位置不对")
    assert "xtwin-builder" in match_md and "xsisyphus" in match_md and "纯代码标签反向路由结果" in match_md


def test_multihop_ssh_gate_and_container_cluster_routing(tmp_path: Path) -> None:
    """验证仅双机/多机/容器化集群开放多级跳转，单机拦截，且防注入与 kubectl 写操作拦截。"""
    from wecom_ops_bot.preflight import build_preflight_plan
    from wecom_ops_bot.readonly_ssh import (
        ReadOnlyCommandError,
        build_multihop_remote_command,
        parse_hops_arg,
        validate_readonly_command,
    )
    from wecom_ops_bot.session_manager import detect_deploy_mode

    # 1. 部署模式识别
    assert detect_deploy_mode("单机环境") == "single"
    assert detect_deploy_mode("主备双机环境") == "dual"
    assert detect_deploy_mode("多机跳板机环境") == "multi"
    assert detect_deploy_mode("K8s 容器化集群环境") == "cluster"

    # 2. 单机模式严禁多级跳转
    with pytest.raises(ReadOnlyCommandError):
        build_multihop_remote_command("ps aux", hops=["172.19.49.11"], deploy_mode="single")

    # 3. 多机两级 SSH 跳转
    cmd_multi, route_multi = build_multihop_remote_command(
        "tail -n 50 /opt/log/xanole.log",
        hops=parse_hops_arg("172.19.49.11 -> root@172.19.49.12:2222"),
        deploy_mode="multi",
    )
    assert route_multi == "172.19.49.11 -> root@172.19.49.12:2222"
    assert "ssh -o BatchMode=yes" in cmd_multi and "-p 2222" in cmd_multi

    # 4. 容器化集群 SSH -> Docker / K8s 只读跳转
    cmd_docker, route_docker = build_multihop_remote_command(
        "grep -a FATAL /opt/log/xanole.log",
        node="master",
        hops=["docker:xanole"],
        deploy_mode="dual",
    )
    assert route_docker == "master -> docker:xanole"
    assert "docker exec xanole sh -c" in cmd_docker

    cmd_k8s, route_k8s = build_multihop_remote_command(
        "cat /etc/hosts",
        hops=["node1", "k8s:prod/xanole-0"],
        deploy_mode="cluster",
    )
    assert route_k8s == "node1 -> k8s:prod/xanole-0"
    assert "kubectl exec -n prod xanole-0 -- sh -c" in cmd_k8s

    # 5. 超过 3 跳或目标名注入必须硬拦截
    with pytest.raises(ReadOnlyCommandError):
        build_multihop_remote_command("ps", hops=["n1", "n2", "n3", "n4"], deploy_mode="multi")
    with pytest.raises(ReadOnlyCommandError):
        build_multihop_remote_command("ps", hops=["n1;rm -rf /"], deploy_mode="multi")
    with pytest.raises(ReadOnlyCommandError):
        build_multihop_remote_command("ps", hops=["docker:xanole$(id)"], deploy_mode="cluster")

    # 6. kubectl 仅放行只读子命令，写操作硬拦截
    assert validate_readonly_command("kubectl get pods -A") == "kubectl get pods -A"
    with pytest.raises(ReadOnlyCommandError):
        validate_readonly_command("kubectl delete pod xanole-0")

    # 7. 容器化集群首轮体检应自动附加运行中容器概览
    req = IssueRequest(endpoint="10.0.0.10:20010", deploy_mode="cluster", modules=["xanole"], problem="容器重启")
    probes = build_preflight_plan(req)
    assert any("docker ps" in p.command for p in probes)
    for p in probes:
        validate_readonly_command(p.command)

    # 8. 追问中补充“容器化集群环境”应立刻将 single 升级为 cluster 并开放多级跳转
    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb, context_file=tmp_path / "ctx_hop.json")
    _, req1 = mgr.handle_incoming("group:hop1", "环境信息：10.0.0.10:3341\n问题：组件缺失\n需求：定位根因")
    assert isinstance(req1, IssueRequest) and req1.deploy_mode == "single"
    mgr.record_completed("group:hop1", req1, "第一轮报告")
    act2, req2 = mgr.handle_incoming("group:hop1", "环境是容器化集群环境，定位根因")
    assert act2 == "ready" and isinstance(req2, IssueRequest)
    assert req2.deploy_mode == "cluster"

    # 9. 按部署形态自动分级预算：单机 1x (50)、双机 1.5x (75)、多机/容器集群 2x (100)
    from wecom_ops_bot.config import AppConfig

    cfg = AppConfig.from_env(None)
    cfg_50 = AppConfig(**{**cfg.__dict__, "max_ssh_calls_per_turn": 50})
    assert cfg_50.effective_max_ssh_calls("single") == 50
    assert cfg_50.effective_max_ssh_calls("dual") == 75
    assert cfg_50.effective_max_ssh_calls("multi") == 100
    assert cfg_50.effective_max_ssh_calls("cluster") == 100


def test_wecom_image_quote_mixed_aes_decrypt_and_prompt(tmp_path: Path) -> None:
    """验证企微 image/mixed/quote 引用图片解析、AES-256-CBC 解密、私聊暂存图与 Prompt 注入。"""
    import base64
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from wecom_ops_bot.backends.base import build_troubleshoot_prompt
    from wecom_ops_bot.wecom_client import WeComAIBotClient, decrypt_wecom_media, detect_image_suffix

    # 1. 验证 AES-256-CBC 解密（43 位无等号 Base64 aeskey + PKCS7 填充）
    raw_png = b"\x89PNG\r\n\x1a\n" + b"fake_png_payload_1234567890"
    key_bytes = b"0123456789abcdef0123456789abcdef"  # 32 bytes
    aeskey_43 = base64.b64encode(key_bytes).decode("ascii").rstrip("=")
    pad_len = 16 - (len(raw_png) % 16)
    padded = raw_png + bytes([pad_len] * pad_len)
    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(key_bytes[:16]))
    enc = cipher.encryptor().update(padded) + cipher.encryptor().finalize()
    decrypted = decrypt_wecom_media(enc, aeskey_43)
    assert decrypted == raw_png
    assert detect_image_suffix(decrypted) == ".png"

    # 2. 验证群聊“右键引用截图 + @机器人”回调解析
    quote_frame = {
        "headers": {"req_id": "req_q1"},
        "body": {
            "msgid": "m1",
            "chattype": "group",
            "chatid": "grp_1",
            "from": {"userid": "u1"},
            "msgtype": "text",
            "text": {"content": "@运维机器人 帮我查一下这张报错截图"},
            "quote": {
                "msgtype": "mixed",
                "mixed": {
                    "msg_item": [
                        {"msgtype": "image", "image": {"url": "https://res.wx.qq.com/img1", "aeskey": aeskey_43}},
                        {"msgtype": "text", "text": {"content": "页面报502"}},
                    ]
                },
            },
        },
    }
    parsed = WeComAIBotClient._parse_message(quote_frame)
    assert parsed is not None
    assert len(parsed.images) == 1 and parsed.images[0].source == "quote"
    assert parsed.quoted_text == "页面报502"

    # 3. 验证私聊先发纯图暂存 -> 再发文字自动合并进 IssueRequest 与 Prompt
    img_file = tmp_path / "shot.png"
    img_file.write_bytes(raw_png)
    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb, context_file=tmp_path / "ctx_img.json")
    act1, tip1 = mgr.handle_incoming("single:u1", "", image_paths=[str(img_file)])
    assert act1 == "need_more_info" and "已收到并暂存" in str(tip1)

    act2, req = mgr.handle_incoming("single:u1", "环境信息：10.0.0.10:20010\n问题：看截图报错\n需求：排查定位问题")
    assert act2 == "ready" and isinstance(req, IssueRequest)
    assert str(img_file) in req.image_paths
    prompt = build_troubleshoot_prompt(req, tmp_path)
    assert "用户附带的现场截图" in prompt and str(img_file) in prompt and "read_file" in prompt


def test_background_task_completion_detection(tmp_path: Path) -> None:
    """验证 append-only transcript 中后台任务完成后不再误判 RUNNING，且未完成时继续等待。"""
    import json
    from datetime import datetime, timedelta, timezone
    from wecom_ops_bot.backends.antigravity_backends import LocalLSBackend

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    old_iso = (datetime.now(timezone.utc) - timedelta(seconds=300)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. 后台任务仍在运行 + 模型仅回复等待话术 -> True（继续等）
    d1 = tmp_path / "case1"
    d1.mkdir()
    (d1 / "transcript.jsonl").write_text(
        "\n".join([
            json.dumps({"step_index": 14, "type": "GENERIC", "status": "RUNNING", "created_at": now_iso,
                        "content": "Tool is running as a background task with task id: conv1/task-14"}),
            json.dumps({"step_index": 15, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": now_iso,
                        "content": "I am waiting for task-14 to complete."}),
        ]),
        encoding="utf-8",
    )
    assert LocalLSBackend._has_running_background_tasks(d1) is True

    # 2. 后台任务随后收到 SYSTEM_MESSAGE 完成通知 -> False（即使原步骤仍标 RUNNING）
    d2 = tmp_path / "case2"
    d2.mkdir()
    (d2 / "transcript.jsonl").write_text(
        "\n".join([
            json.dumps({"step_index": 72, "type": "GENERIC", "status": "RUNNING", "created_at": now_iso,
                        "content": "Tool is running as a background task with task id: conv2/task-72"}),
            json.dumps({"step_index": 75, "type": "SYSTEM_MESSAGE", "status": "DONE", "created_at": now_iso,
                        "content": "[Message] sender=conv2/task-72 Task id \"conv2/task-72\" finished with result: ok"}),
            json.dumps({"step_index": 81, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": now_iso,
                        "content": "普通短结论"}),
        ]),
        encoding="utf-8",
    )
    assert LocalLSBackend._has_running_background_tasks(d2) is False

    # 3. 最后一步已输出包含“## 结论与根因摘要”的正式最终报告 -> False（立刻放行）
    d3 = tmp_path / "case3"
    d3.mkdir()
    (d3 / "transcript.jsonl").write_text(
        "\n".join([
            json.dumps({"step_index": 10, "type": "GENERIC", "status": "RUNNING", "created_at": now_iso,
                        "content": "Tool is running as a background task with task id: conv3/task-10"}),
            json.dumps({"step_index": 20, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": now_iso,
                        "content": "## 结论与根因摘要\n1. **归档标题**：测试根因\n2. **结论**：已完成。"}),
        ]),
        encoding="utf-8",
    )
    assert LocalLSBackend._has_running_background_tasks(d3) is False

    # 4. 僵尸 RUNNING 行已超时（>150s） -> False（防止死锁）
    d4 = tmp_path / "case4"
    d4.mkdir()
    (d4 / "transcript.jsonl").write_text(
        json.dumps({"step_index": 5, "type": "GENERIC", "status": "RUNNING", "created_at": old_iso,
                    "content": "Tool is running as a background task with task id: conv4/task-5"}),
        encoding="utf-8",
    )
    assert LocalLSBackend._has_running_background_tasks(d4) is False


def test_readonly_tar_tcpdump_and_zgrep_timeout() -> None:
    """验证 tar / unzip / gzip / tcpdump / ping / timeout 只读放行与写/阻塞拦截，以及 zgrep 超时自动放宽。"""
    from wecom_ops_bot.readonly_ssh import (
        ReadOnlyCommandError,
        effective_command_timeout,
        validate_readonly_command,
    )

    # 1. 合法只读命令必须放行
    allowed = [
        "tar -ztvf /opt/backup/xanole_bak.tar.gz",
        "tar -xOf /opt/backup/xanole_bak.tar.gz etc/rules.json",
        "tar -zxOf /opt/backup/xanole_bak.tar.gz etc/rules.json | grep -n alarm",
        "tar --list -f /opt/backup/a.tar",
        "unzip -l /opt/backup/a.zip",
        "unzip -p /opt/backup/a.zip rules.json | head -n 50",
        "gzip -dc /opt/log/xanole.log.gz | tail -n 100",
        "tcpdump -i any -nn port 1883 -c 50",
        "timeout 10 tcpdump -i any -nn host 192.168.1.10 and port 3306",
        "tcpdump -r /tmp/cap.pcap -nn -c 20",
        "ping -c 4 10.0.0.10",
        "iostat -xz 1 2",
        "jq . /opt/conf/xanole.json",
    ]
    for cmd in allowed:
        assert validate_readonly_command(cmd) == cmd

    # 2. 写盘、命令注入、无限阻塞必须硬拦截
    blocked = [
        "tar -xf /opt/backup/xanole_bak.tar.gz",
        "tar -zxf /opt/backup/xanole_bak.tar.gz -C /tmp",
        "tar -czf /tmp/out.tar.gz /etc/hosts",
        "tar -xOf /opt/backup/a.tar --to-command=sh",
        "unzip /opt/backup/a.zip",
        "unzip -p /opt/backup/a.zip -d /tmp",
        "gzip -d /opt/log/xanole.log.gz",
        "tcpdump -i any -nn -w /tmp/out.pcap -c 10",
        "tcpdump -i any -nn port 1883",
        "tcpdump -i any -nn port 1883 -c 99999",
        "ping 10.0.0.10",
        "timeout 10 rm -rf /tmp/test",
        "timeout 999 tcpdump -i any",
    ]
    for cmd in blocked:
        with pytest.raises(ReadOnlyCommandError, match=".+"):
            validate_readonly_command(cmd)

    # 3. zgrep / zcat / tar 大文件扫描命令自动放宽超时至 180s，普通命令保持 60s
    assert effective_command_timeout("zgrep -n rules /opt/log/*.gz", 60) == 180
    assert effective_command_timeout("tar -zxOf /opt/bak/a.tar.gz rules.json | grep foo", 60) == 180
    assert effective_command_timeout("zcat /opt/log/a.log.gz | head -n 20", 60) == 180
    assert effective_command_timeout("ls -la /opt/log", 60) == 60
    assert effective_command_timeout("zgrep -n rules /opt/log/*.gz", 240) == 240


def test_local_ls_does_not_return_stale_interim_reply(tmp_path: Path) -> None:
    """复现 83c9704e 缺陷：过渡句后若已有新的工具调用/系统消息，严禁将旧过渡句当最终报告提前返回。"""
    import json
    from wecom_ops_bot.backends.antigravity_backends import LocalLSBackend

    d = tmp_path / "conv_interim"
    d.mkdir()
    t = d / "transcript.jsonl"
    # 1. step 25 说了过渡句，step 26~27 又恢复执行工具调用 -> require_terminal=True 必须返回 ""
    t.write_text(
        "\n".join([
            json.dumps({"step_index": 25, "type": "PLANNER_RESPONSE", "status": "DONE",
                        "content": "I am inspecting the bundle; waiting for grep commands to return."}),
            json.dumps({"step_index": 26, "type": "SYSTEM_MESSAGE", "status": "DONE",
                        "content": "Task finished"}),
            json.dumps({"step_index": 27, "type": "PLANNER_RESPONSE", "status": "DONE",
                        "tool_calls": [{"name": "run_command"}], "content": ""}),
        ]),
        encoding="utf-8",
    )
    assert LocalLSBackend._read_latest_planner_reply(d, require_terminal=True) == ""
    assert LocalLSBackend._looks_like_interim_notice("I am inspecting the bundle; waiting for grep commands to return.") is True

    # 2. step 88 产出最终正式报告且位于末尾 -> 立刻返回完整报告
    with t.open("a", encoding="utf-8") as f:
        f.write("\n" + json.dumps({
            "step_index": 88,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "## 结论与根因摘要\n1. **归档标题**：能效总览实时功率单位显示auto-模型unit字段透传缺陷",
        }))
    final_rep = LocalLSBackend._read_latest_planner_reply(d, require_terminal=True)
    assert "能效总览实时功率单位显示auto" in final_rep
    assert LocalLSBackend._looks_like_interim_notice(final_rep) is False


def test_relaxed_natural_language_and_image_endpoint_bypass(tmp_path: Path) -> None:
    """验证口语化提问 + 截图内含环境信息 + 括号写 SSH 凭据自动识别并放行，同时不误伤纯闲聊。"""
    from wecom_ops_bot.backends.base import build_troubleshoot_prompt
    from wecom_ops_bot.image_ocr import _pick_best_endpoints

    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb, context_file=tmp_path / "ctx_relaxed.json")

    img1 = str(tmp_path / "env1.png")
    img2 = str(tmp_path / "env2.png")

    # 1. 真实用户原话：无模板标签、无纯文本 IP、带两张截图、括号写账号密码
    user_msg = (
        "@问题排查助手-远程版  [图片][图片]这个之前强行掉电过，有分区损坏，"
        "已经修复把服务都拉起来了，但是连接视图和空间视图没有东西了，看日志没看出来啥。 "
        "登录一台 应用服务器后台(root/your_ssh_password)，定位下原因。"
    )
    action, payload = mgr.handle_incoming("group:g1", user_msg, image_paths=[img1, img2])
    assert action == "ready"
    assert isinstance(payload, IssueRequest)
    assert payload.endpoint == ""
    assert payload.endpoint_from_image is True
    assert payload.ssh_user == "root"
    assert payload.ssh_password == "your_ssh_password"
    assert "连接视图和空间视图没有东西了" in payload.problem
    assert "[图片]" not in payload.problem
    assert payload.requirement == "排查定位问题"
    assert payload.image_paths == [img1, img2]

    prompt = build_troubleshoot_prompt(payload, tmp_path, include_ssh_creds=True)
    assert "待从附带截图自动识别" in prompt
    assert "第一步务必调用 `read_file`" in prompt

    # 2. 截图 OCR 提取唯一 IP -> 自动填充 endpoint；多个 IP -> 保留候选交由多模态 AI 看图挑选
    act_single, req_single = mgr.handle_incoming(
        "group:g2",
        "@机器人 视图没有东西了，帮我定位下原因(root/your_ssh_password_2)",
        image_paths=[img1],
        ocr_endpoints=["10.0.0.10:20010"],
    )
    assert act_single == "ready" and isinstance(req_single, IssueRequest)
    assert req_single.endpoint == "10.0.0.10:20010"
    assert req_single.ssh_password == "your_ssh_password_2"

    act_multi, req_multi = mgr.handle_incoming(
        "group:g3",
        "@机器人 登录一台应用服务器后台(root/your_ssh_password)，定位下原因",
        image_paths=[img1, img2],
        ocr_endpoints=["192.168.20.11", "192.168.20.12"],
    )
    assert act_multi == "ready" and isinstance(req_multi, IssueRequest)
    assert req_multi.endpoint == ""
    assert any("192.168.20.11" in n and "192.168.20.12" in n for n in req_multi.extra_notes)

    # 3. 无图但自由文本含 IP + 口语化问题 + 排查意图 -> 直接放行
    act_free, req_free = mgr.handle_incoming(
        "group:g4",
        "@机器人 10.0.0.10:10001 (root/your_ssh_password_2) 连接视图和空间视图没东西了，帮我定位下原因",
    )
    assert act_free == "ready" and isinstance(req_free, IssueRequest)
    assert req_free.endpoint == "10.0.0.10:10001"
    assert req_free.ssh_user == "root" and req_free.ssh_password == "your_ssh_password_2"

    # 4. 纯闲聊不误触发
    act_chat, _ = mgr.handle_incoming("group:g5", "@机器人 你好呀")
    assert act_chat == "need_more_info"

    # 5. OCR IP 筛选：过滤 127.0.0.1 / 0.0.0.0，优先带端口
    assert _pick_best_endpoints("localhost 127.0.0.1 addr 10.0.0.10:10001 and 10.0.0.10 and 0.0.0.0") == [
        "10.0.0.10:10001"
    ]


def test_ssh_credential_book_fallback_and_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """验证 SSH 主凭据认证失败时自动逐一尝试本地密码本，并缓存成功凭据供后续免重试。"""
    import json
    import paramiko
    from wecom_ops_bot.readonly_ssh import ReadOnlySSHClient

    book = tmp_path / "ssh_credentials.json"
    cache = tmp_path / "ssh_cred_cache.json"
    book.write_text(
        json.dumps(
            {
                "credentials": [
                    {"user": "root", "password": "bad_password_1"},
                    {"user": "ops", "password": "real_ok_password"},
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    attempts: list[tuple[str, str]] = []

    class FakeSSHClient:
        def set_missing_host_key_policy(self, _policy: object) -> None:
            pass

        def connect(self, **kwargs: object) -> None:
            u = str(kwargs.get("username", ""))
            p = str(kwargs.get("password", ""))
            attempts.append((u, p))
            if (u, p) != ("ops", "real_ok_password"):
                raise paramiko.AuthenticationException("auth failed")

        def close(self) -> None:
            pass

    monkeypatch.setattr(paramiko, "SSHClient", FakeSSHClient)

    # 第 1 次连接：传入错误主密码 -> 自动尝试密码本 -> 命中 ("ops", "real_ok_password")
    c1 = ReadOnlySSHClient(
        "10.0.0.8:22",
        username="root",
        password="wrong_initial_password",
        credentials_book_path=book,
        credentials_cache_path=cache,
    )
    ssh_conn = c1._connect_with_fallback()
    assert ssh_conn is not None
    assert c1.username == "ops"
    assert c1.password == "real_ok_password"
    assert attempts == [
        ("root", "wrong_initial_password"),
        ("root", "bad_password_1"),
        ("ops", "real_ok_password"),
    ]
    assert cache.exists()

    # 第 2 次新建客户端连同一台机器（仍传旧默认密码）-> 直接命中缓存，1 次即连上
    attempts.clear()
    c2 = ReadOnlySSHClient(
        "10.0.0.8:22",
        username="root",
        password="wrong_initial_password",
        credentials_book_path=book,
        credentials_cache_path=cache,
    )
    c2._connect_with_fallback()
    assert attempts == [("ops", "real_ok_password")]


def test_env_registry_filters_jump_host_and_records_real_machine(tmp_path: Path) -> None:
    """验证排查完成后按登录识别的真实主机名/内网IP/项目打标入账，彻底过滤跳板机 10.0.0.10:xxx。"""
    from wecom_ops_bot.env_registry import (
        EnvRegistry,
        extract_real_machine_identity,
        format_env_tag_block,
        is_jump_host_endpoint,
    )

    assert is_jump_host_endpoint("10.0.0.10:28477") is True
    assert is_jump_host_endpoint("10.20.30.41:22") is False

    pf_snapshot = (
        "### [direct] 真实主机名\n```text\ndcim-app-01\n```\n\n"
        "### [direct] 本机真实内网IP\n```text\n10.20.30.41 172.17.0.1 10.0.0.10\n```\n"
    )
    report_md = (
        "## 结论与根因摘要\n"
        "1. 归档标题：上证项目掉电后连接视图与空间视图空白\n"
        "## 详细排查过程与证据\n"
        "- 所属项目：上证项目\n"
        "- 真实主机名：dcim-app-01\n"
    )

    ident = extract_real_machine_identity(
        preflight_snapshot=pf_snapshot,
        report_text=report_md,
        problem="上证项目掉电后连接视图和空间视图没有东西了",
        title="上证项目掉电后连接视图与空间视图空白",
        endpoint="10.0.0.10:28477",
        modules=["xtwin", "xhouse"],
    )
    assert ident.hostname == "dcim-app-01"
    assert ident.real_ips == ["10.20.30.41"]
    assert ident.project_name == "上证项目"
    assert "10.0.0.10" not in ident.machine_key

    tag_line = format_env_tag_block(ident, title="上证项目掉电后连接视图与空间视图空白")
    assert "上证项目" in tag_line and "dcim-app-01" in tag_line and "10.20.30.41" in tag_line
    assert "10.0.0.10" not in tag_line

    reg = EnvRegistry(tmp_path / "env_registry.json")
    reg.record_issue(ident, title="上证项目掉电后连接视图与空间视图空白", problem="掉电后视图空白", modules=["xtwin"])
    raw_saved = (tmp_path / "env_registry.json").read_text(encoding="utf-8")
    assert "10.0.0.10" not in raw_saved
    assert "dcim-app-01" in raw_saved and "10.20.30.41" in raw_saved

    listing = reg.format_registry_list("上证")
    assert "上证项目" in listing and "dcim-app-01" in listing and "10.20.30.41" in listing


def test_trailing_at_mention_command_matching(tmp_path: Path) -> None:
    """验证末尾 @机器人（如 `下载文档@问题排查助手-远程版`）正确识别为指令，不误触追问，且不误伤密码和邮箱。"""
    from wecom_ops_bot.session_manager import strip_at_mentions

    assert strip_at_mentions("下载文档@问题排查助手-远程版") == "下载文档"
    assert strip_at_mentions("下载文档 md @问题排查助手-远程版") == "下载文档 md"
    assert strip_at_mentions("@问题排查助手-远程版 下载文档") == "下载文档"
    assert strip_at_mentions("密码 your_ssh_password 邮箱 test@example.com") == "密码 your_ssh_password 邮箱 test@example.com"

    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb, context_file=tmp_path / "ctx_at.json")
    act0, req0 = mgr.handle_incoming("group:at1", "环境信息：10.0.0.1:22\n问题：告警异常\n需求：排查")
    assert act0 == "ready" and isinstance(req0, IssueRequest)
    mgr.record_completed("group:at1", req0, "## 结论\n测试报告")

    act_dl, fmt = mgr.handle_incoming("group:at1", "下载文档@问题排查助手-远程版")
    assert act_dl == "download_doc" and fmt == "docx"


def test_fetch_and_resume_history_bind_download_doc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """验证 /fetch(/featch) 与 /resume 回退历史会话时正确绑定 last_completed，且支持合写下载文档 md。"""
    import asyncio
    from dataclasses import replace
    from unittest.mock import MagicMock
    from wecom_ops_bot.app import OpsBotService
    from wecom_ops_bot.config import AppConfig

    (tmp_path / "kb").mkdir(exist_ok=True)
    cfg = replace(
        AppConfig.from_env(None),
        history_kb_dir=tmp_path / "kb",
        kb_mode="local",
        agent_backend="dry_run",
    )
    svc = OpsBotService(cfg, project_root=tmp_path)

    fake_ls = MagicMock()
    fake_ls.resolve_conv_id.side_effect = lambda p: "fadeeb0e-1111-2222-3333-444455556666" if p == "fadeeb0e" else ""
    fake_ls.read_conversation_report.return_value = (
        "## 结论与根因摘要\n"
        "1. 归档标题：策略导出缺失与点表错位排查\n"
        "2. 结论：已定位。\n"
    )
    monkeypatch.setattr(svc.registry, "get_local_ls_backend", lambda: fake_ls)

    # 1. /resume 在 session_context.json 里完全没有该 ID 时，自动回退从历史会话记录接管
    reply_hist = svc._handle_control_command("single:u_test2", "/resume fadeeb0e")
    assert reply_hist is not None and "已从历史会话记录接管" in reply_hist and "fadeeb0e" in reply_hist

    # 2. /featch 拼写容错 & /fetch 挂载后直接支持下载对应报告
    reply1 = svc._handle_control_command("single:u_test", "/featch fadeeb0e")
    assert reply1 is not None and "已拉取并绑定会话 `fadeeb0e`" in reply1
    title, md_path, md_text = svc.sessions.get_last_detail_report("single:u_test")
    assert md_path is not None and md_path.exists()
    assert "策略导出缺失与点表错位排查" in md_text

    # 3. 合写 `/resume fadeeb0e 下载文档 md` 和 `/fetch fadeeb0e\n下载文档 md` 直接一步下载 md
    outputs: list[str] = []

    async def fake_send(text: str, finish: bool) -> None:
        if finish:
            outputs.append(text)

    asyncio.run(svc.process_message("single:u_test3", "/resume fadeeb0e 下载文档 md", send_stream=fake_send))
    assert any("离线完整报告文档已生成" in o and ".md" in o for o in outputs)

    outputs.clear()
    asyncio.run(svc.process_message("single:u_test4", "/fetch fadeeb0e\n下载文档 md", send_stream=fake_send))
    assert any("离线完整报告文档已生成" in o and ".md" in o for o in outputs)
