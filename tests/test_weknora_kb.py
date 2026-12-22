"""WeKnora 远端知识库适配器单元测试。"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.kb_manager import HistoryKBManager
from wecom_ops_bot.weknora_kb import (
    CompositeKBManager,
    WeKnoraKBManager,
    _build_multipart_body,
    create_kb_manager,
    parse_weknora_kb_url,
)


def test_parse_weknora_kb_url():
    base, kb_id = parse_weknora_kb_url(
        "http://10.0.0.15/platform/knowledge-bases/00000000-0000-0000-0000-000000000001/"
    )
    assert base == "http://10.0.0.15"
    assert kb_id == "00000000-0000-0000-0000-000000000001"

    with pytest.raises(ValueError):
        parse_weknora_kb_url("http://10.0.0.15/invalid/path")


def test_build_multipart_body():
    body, content_type = _build_multipart_body(
        fields={"tag_ids": "tag-123"},
        file_field="file",
        filename="xanole_排查报告_20261214.md",
        file_bytes=b"# Report\nhello",
    )
    assert content_type.startswith("multipart/form-data; boundary=")
    assert b'name="tag_ids"' in body
    assert b"tag-123" in body
    assert b'filename="xanole_' in body
    assert b"# Report\nhello" in body


def test_weknora_manager_list_search_download_archive(tmp_path: Path):
    mgr = WeKnoraKBManager(
        "http://10.0.0.15/platform/knowledge-bases/00000000-0000-0000-0000-000000000001",
        email="u@example.com",
        password="pwd",
        cache_dir=tmp_path / "cache",
        local_backup_dir=tmp_path / "backup",
    )
    mgr.client = MagicMock()
    mgr.client.list_knowledge.return_value = [
        {
            "id": "doc-1",
            "title": "xanole_告警位置不一致_排查报告_20261208.md",
            "file_name": "xanole_告警位置不一致_排查报告_20261208.md",
            "file_type": "md",
            "description": "xanole 与 xtwin 主备机位置不一致根因分析",
            "updated_at": "2026-12-14T11:52:36+08:00",
            "tags": [{"id": "tag-1", "name": "企业微信故障报告"}],
        }
    ]
    mgr.client.list_tags.return_value = [{"id": "tag-1", "name": "企业微信故障报告"}]
    mgr.client.download_knowledge.return_value = "## 结论\nxanole 主备告警位置不一致".encode("utf-8")
    mgr.client.hybrid_search.return_value = [
        {
            "knowledge_id": "doc-1",
            "knowledge_title": "xanole_告警位置不一致_排查报告_20261208.md",
            "knowledge_filename": "xanole_告警位置不一致_排查报告_20261208.md",
            "content": "xtwin 备机水位线抢跑导致游标跳越",
            "score": 0.018,
        }
    ]
    mgr.client.upload_markdown.return_value = {"success": True, "data": {"id": "doc-new-99"}}

    # 1. reload & list
    assert mgr.reload() == 1
    list_md = mgr.format_archive_list()
    assert "WeKnora 知识库文档列表" in list_md
    assert "xanole_告警位置不一致_排查报告_20261208" in list_md

    # 2. get_doc_by_index (lazy download)
    doc = mgr.get_doc_by_index(1, refresh=False)
    assert doc is not None
    assert "主备告警位置不一致" in doc.content
    assert doc.path.exists()

    # 3. hybrid search & infer modules
    mods, hits = mgr.infer_modules("备机告警位置不一致")
    assert len(hits) == 1
    assert "xanole" in [m.lower() for m in mods]

    # 4. archive_report -> uploads to WeKnora with tag_ids and writes local backup
    saved = mgr.archive_report("xanole_新问题", "# 根因\n测试内容", date_str="20261214")
    assert "WeKnora" in str(saved)
    assert "doc-new-99" in str(saved)
    mgr.client.upload_markdown.assert_called_once()
    _, kwargs = mgr.client.upload_markdown.call_args
    assert kwargs["filename"] == "xanole_新问题_排查报告_20261214.md"
    assert kwargs["tag_ids"] == ["tag-1"]
    assert (tmp_path / "backup" / "xanole_新问题_排查报告_20261214.md").exists()

    # 5. append_to_doc -> merges original markdown & uploads supplement
    mgr.client.upload_markdown.reset_mock()
    appended = mgr.append_to_doc(doc.path, "补充排查结论", date_str="20261214")
    assert "补充归档_20261214.md" in str(appended)
    _, kwargs2 = mgr.client.upload_markdown.call_args
    assert "补充案例记录" in kwargs2["markdown_content"]
    assert "主备告警位置不一致" in kwargs2["markdown_content"]


def test_create_kb_manager_factory_all_modes(tmp_path: Path):
    base_cfg = AppConfig.from_env(env_file=tmp_path / "missing.env")
    url = "http://10.0.0.15/platform/knowledge-bases/00000000-0000-0000-0000-000000000001"

    # 1. 默认 weknora 模式但未配 URL -> 自动回退本地目录
    cfg_fallback = AppConfig(**{**base_cfg.__dict__, "kb_mode": "weknora", "weknora_kb_url": "", "history_kb_dir": tmp_path})
    assert type(create_kb_manager(cfg_fallback, project_root=tmp_path)) is HistoryKBManager

    # 2. local 模式：即使保留了 weknora_kb_url 也使用本地自定义目录
    cfg_local = AppConfig(**{**base_cfg.__dict__, "kb_mode": "local", "weknora_kb_url": url, "history_kb_dir": tmp_path})
    assert type(create_kb_manager(cfg_local, project_root=tmp_path)) is HistoryKBManager

    # 3. weknora 模式（默认在线）
    cfg_remote = AppConfig(
        **{
            **base_cfg.__dict__,
            "kb_mode": "weknora",
            "weknora_kb_url": url,
            "weknora_email": "a@b.com",
            "weknora_password": "secret",
            "history_kb_dir": tmp_path,
        }
    )
    assert type(create_kb_manager(cfg_remote, project_root=tmp_path)) is WeKnoraKBManager

    # 4. hybrid 双库模式
    cfg_hybrid = AppConfig(
        **{
            **base_cfg.__dict__,
            "kb_mode": "hybrid",
            "weknora_kb_url": url,
            "weknora_email": "a@b.com",
            "weknora_password": "secret",
            "history_kb_dir": tmp_path,
        }
    )
    kb_hybrid = create_kb_manager(cfg_hybrid, project_root=tmp_path)
    assert isinstance(kb_hybrid, CompositeKBManager)


def test_composite_kb_manager_search_and_dual_archive(tmp_path: Path):
    local_dir = tmp_path / "local_kb"
    local_dir.mkdir()
    (local_dir / "本地案例_xstore磁盘满.md").write_text("# 本地案例\nxstore 磁盘写满导致查询超时", encoding="utf-8")

    remote = WeKnoraKBManager(
        "http://10.0.0.15/platform/knowledge-bases/00000000-0000-0000-0000-000000000001",
        email="u@example.com",
        password="pwd",
        cache_dir=tmp_path / "cache",
    )
    remote.client = MagicMock()
    remote.client.list_knowledge.return_value = [
        {
            "id": "doc-r1",
            "title": "xanole_在线告警异常.md",
            "file_name": "xanole_在线告警异常.md",
            "file_type": "md",
            "description": "在线知识库记录的 xanole 告警异常",
            "updated_at": "2026-12-14T12:00:00+08:00",
        }
    ]
    remote.client.list_tags.return_value = []
    remote.client.hybrid_search.return_value = [
        {
            "knowledge_id": "doc-r1",
            "knowledge_title": "xanole_在线告警异常.md",
            "knowledge_filename": "xanole_在线告警异常.md",
            "content": "xanole 告警异常根因",
            "score": 0.02,
        }
    ]
    remote.client.upload_markdown.return_value = {"success": True, "data": {"id": "doc-r-new"}}

    local = HistoryKBManager(local_dir)
    combo = CompositeKBManager(remote=remote, local=local)
    assert combo.reload() == 2

    listing = combo.format_archive_list()
    assert "[在线]" in listing
    assert "[本地]" in listing

    hits = combo.search("xstore 磁盘写满", top_k=3)
    titles = [h.doc.title for h in hits]
    assert any("xanole" in t for t in titles)
    assert any("xstore" in t for t in titles)

    saved = combo.archive_report("双写测试问题", "# 根因\n双写验证", date_str="20261214")
    assert "WeKnora" in str(saved)
    assert "本地：" in str(saved)
    assert any(local_dir.rglob("*双写测试问题_排查报告_20261214.md"))


def test_help_command_triggers_full_manual(tmp_path: Path):
    from wecom_ops_bot.app import HELP_CMD_RE, build_help_markdown

    for trigger in ("/help", "/commands", "/menu", "帮助", "指令", "菜单", "用法", "指令列表"):
        assert HELP_CMD_RE.match(trigger), f"{trigger} should match HELP_CMD_RE"

    manual = build_help_markdown()
    for expected in ("/stop", "/hint", "/steer", "/resume", "确认归档", "查看已归档", "/kb", "/mod", "/status", "/use", "/model", "/reload", "/fetch", "/metrics"):
        assert expected in manual


def test_brief_card_shows_conv_id_and_cross_window_resume(tmp_path: Path):
    from wecom_ops_bot.kb_manager import HistoryKBManager
    from wecom_ops_bot.report_formatter import format_wecom_brief_reply
    from wecom_ops_bot.session_manager import IssueRequest, SessionManager

    card = format_wecom_brief_reply(
        report="## 结论与根因摘要\n- 结论：功率单位为 auto",
        endpoint="10.0.0.10",
        modules=["xweb"],
        detail_path=tmp_path / "detail.md",
        audit_file=None,
        duration_seconds=30,
        conv_id="c1b8d208-0e42-44f0-9b0d-5c5170e5f406",
    )
    assert "会话ID `c1b8d208`" in card
    assert "/resume c1b8d208" in card

    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb, context_file=tmp_path / "ctx.json")
    act, req = mgr.handle_incoming("group:g1", "环境信息：10.0.0.10\n问题：功率单位是auto\n需求：排查定位问题")
    assert act == "ready" and isinstance(req, IssueRequest)
    mgr.record_completed("group:g1", req, "第一轮报告", last_conv_id="c1b8d208-0e42-44f0-9b0d-5c5170e5f406")

    listing = mgr.format_recent_sessions()
    assert "c1b8d208" in listing and "功率单位是auto" in listing

    ok, msg = mgr.resume_session_into("single:u1", "c1b8d208")
    assert ok and "功率单位是auto" in msg

    act2, req2 = mgr.handle_incoming("single:u1", "查一下前端接口返回的 unit 字段")
    assert act2 == "ready" and isinstance(req2, IssueRequest)
    assert req2.endpoint == "10.0.0.10"
    assert req2.followup_round == 1
    assert req2.previous_conv_id == "c1b8d208-0e42-44f0-9b0d-5c5170e5f406"


def test_company_preset_auto_loads_defaults_and_modules(tmp_path: Path, monkeypatch):
    import json
    from wecom_ops_bot.module_catalog import ModuleCatalog

    for key in ("DEFAULT_SSH_PASSWORD", "KB_MODE", "WEKNORA_KB_URL", "WEKNORA_TAG_NAME", "OPS_BOT_PRESET_FILE"):
        monkeypatch.delenv(key, raising=False)

    preset_file = tmp_path / "company_preset.json"
    preset_file.write_text(
        json.dumps(
            {
                "env_defaults": {
                    "DEFAULT_SSH_PASSWORD": "preset_secret_pwd",
                    "KB_MODE": "weknora",
                    "WEKNORA_KB_URL": "http://10.0.0.10/platform/knowledge-bases/11111111-1111-1111-1111-111111111111",
                    "WEKNORA_TAG_NAME": "内部故障报告",
                },
                "modules": [
                    {
                        "name": "internal-svc",
                        "tags": ["内部定制标签"],
                        "logs": ["/opt/log/internal-svc.log"],
                        "version_file": "",
                        "debug_apis": [],
                        "biz_apis": [],
                        "upstream": [],
                        "downstream": [],
                        "notes": "preset module",
                    }
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    env_file = tmp_path / ".env"
    env_file.write_text("WECOM_BOT_ID=test_bot\n", encoding="utf-8")

    cfg = AppConfig.from_env(env_file=env_file, override=True)
    assert cfg.default_ssh_password == "preset_secret_pwd"
    assert cfg.kb_mode == "weknora"
    assert "11111111-1111-1111-1111-111111111111" in cfg.weknora_kb_url
    assert cfg.weknora_tag_name == "内部故障报告"

    # .env 显式设置应优先覆盖 company_preset.json
    env_file.write_text("KB_MODE=local\nDEFAULT_SSH_PASSWORD=override_pwd\n", encoding="utf-8")
    cfg2 = AppConfig.from_env(env_file=env_file, override=True)
    assert cfg2.kb_mode == "local"
    assert cfg2.default_ssh_password == "override_pwd"

    # ModuleCatalog 自动加载 company_preset.json 中的内部模块
    cat = ModuleCatalog(tmp_path / "module_catalog.json")
    assert cat.get("internal-svc") is not None
    assert "内部定制标签" in cat.get("internal-svc").tags


def test_data_flow_graph_prompt_injection(tmp_path: Path):
    import json
    from wecom_ops_bot.backends.base import build_troubleshoot_prompt
    from wecom_ops_bot.data_flow_graph import DataFlowGraph
    from wecom_ops_bot.session_manager import IssueRequest

    sample = {
        "modules": [
            {
                "name": "alarm-engine",
                "responsibility": "实时规则评估与告警状态机",
                "debug_ports": ":16880",
                "debug_endpoints": ["GET /debug/event_rules"],
                "core_storage": "MySQL alarm_db",
                "ha_sync_summary": "双机主备切换",
                "error_keywords": ["FATAL", "timeout"],
            }
        ],
        "flows": [
            {
                "id": "flow_alarm",
                "name": "告警触发与展示主线",
                "compact_chains": ["msg-broker --[NATS]--> alarm-engine --[gRPC]--> alarm-store"],
                "hops": [{"from": "msg-broker", "to": "alarm-engine"}],
                "bisection_checkpoints": ["先查 :16880/debug/event_rules 验证规则是否触发"],
            }
        ],
        "edges": [
            {
                "from": "msg-broker",
                "to": "alarm-engine",
                "protocol": "NATS",
                "carrier": "spots.realtime",
                "from_anchor": "msg-broker/pub.go:42",
                "resolution": "cross_repo_resolved",
            }
        ],
    }
    (tmp_path / "data_flows.json").write_text(json.dumps(sample, ensure_ascii=False), encoding="utf-8")
    graph = DataFlowGraph(tmp_path / "data_flows.json")
    assert graph.is_loaded
    hint = graph.format_prompt_hint(modules=["alarm-engine"], problem="告警未触发", deploy_mode="dual")
    assert "系统有向数据链路与只读二分排查指南" in hint
    assert "16880" in hint

    req = IssueRequest(
        endpoint="10.0.0.10:22",
        deploy_mode="dual",
        modules=["alarm-engine"],
        problem="告警未触发",
        requirement="排查根因",
    )
    prompt = build_troubleshoot_prompt(req, tmp_path)
    assert "系统有向数据链路与只读二分排查指南" in prompt

def test_followup_case_dossier_and_no_repeat_triage(tmp_path: Path):
    """验证多轮追问累积现场档案不丢首轮证据、透传详情文件路径与数据链路。"""
    from wecom_ops_bot.backends.base import build_troubleshoot_prompt
    from wecom_ops_bot.kb_manager import HistoryKBManager
    from wecom_ops_bot.session_manager import IssueRequest, SessionManager

    kb = HistoryKBManager(tmp_path)
    mgr = SessionManager(kb=kb, context_file=tmp_path / "session_context.json")

    # 首轮排查完成
    act0, req0 = mgr.handle_incoming(
        "group:case1",
        "环境信息：10.0.0.10:22\n涉及模块：xanole\n问题：方案原本是A，现在变成B了\n需求：排查定位根因",
    )
    assert act0 == "ready" and isinstance(req0, IssueRequest)
    detail1 = tmp_path / "r1.md"
    detail1.write_text("# 首轮完整证据\nMySQL 地址 172.17.30.19:4006", encoding="utf-8")
    mgr.record_completed(
        "group:case1",
        req0,
        "首轮结论：确认 DB 位于 172.17.30.19:4006，xanole 版本 1.3.760。",
        last_conv_id="conv-r0",
        last_commands=["cat /opt/app/xanole/VERSION"],
        last_detail_path=str(detail1),
    )

    # 第 1 轮追问
    act1, req1 = mgr.handle_incoming("group:case1", "查一下昨晚是谁改的方案")
    assert act1 == "ready" and isinstance(req1, IssueRequest)
    assert req1.followup_round == 1
    assert req1.case_dossier_path and Path(req1.case_dossier_path).exists()
    assert str(detail1) in req1.previous_detail_paths

    detail2 = tmp_path / "r2.md"
    detail2.write_text("# 第1轮追问证据\n锁定账号 admin", encoding="utf-8")
    mgr.record_completed(
        "group:case1",
        req1,
        "第1轮结论：22:52 由 admin 修改方案。",
        last_conv_id="conv-r1",
        last_commands=["grep admin /opt/log/xauthoritygo.log"],
        last_detail_path=str(detail2),
    )

    # 第 2 轮追问：必须完整保留首轮与第1轮档案、问答脉络与严禁重复定位约束
    act2, req2 = mgr.handle_incoming("group:case1", "看看改之前备份包里的原文是什么")
    assert act2 == "ready" and isinstance(req2, IssueRequest)
    assert req2.followup_round == 2
    assert len(req2.previous_detail_paths) == 2
    assert len(req2.previous_qa_history) == 2

    dossier_text = Path(req2.case_dossier_path).read_text(encoding="utf-8")
    assert "首轮结论：确认 DB 位于 172.17.30.19:4006" in dossier_text
    assert "第1轮结论：22:52 由 admin 修改方案" in dossier_text

    prompt2 = build_troubleshoot_prompt(req2, tmp_path)
    assert "前序完整排查档案" in prompt2
    assert "严禁重复执行" in prompt2
    assert "更早轮次排查脉络" in prompt2
        assert req2.case_dossier_path in prompt2


def test_explicit_non_troubleshoot_requirement_triggers_ready(tmp_path: Path):
    """显式填写任意有效需求（如列出设备/统计/导出）均应直接触发，不再卡死固定关键词。"""
    from wecom_ops_bot.kb_manager import HistoryKBManager
    from wecom_ops_bot.session_manager import IssueRequest, SessionManager

    mgr = SessionManager(kb=HistoryKBManager(tmp_path))
    act, req = mgr.handle_incoming(
        "single:req_relax",
        "环境信息：10.0.0.10:10001\n"
        "需求：帮我把这些涉及到的设备列出来发给我\n"
        "问题：大量设备使用了不准确的物模型",
    )
    assert act == "ready" and isinstance(req, IssueRequest)
    assert req.requirement == "帮我把这些涉及到的设备列出来发给我"


def test_controlled_write_validation_and_confirm_flow(tmp_path: Path):
    """验证默认只读仍拦截写命令，受控写仅放行安全目录，且必须经人工二次「确认执行」放行。"""
    from wecom_ops_bot.app import extract_ops_exec_commands
    from wecom_ops_bot.kb_manager import HistoryKBManager
    from wecom_ops_bot.readonly_ssh import (
        ReadOnlyCommandError,
        effective_command_timeout,
        validate_controlled_write_command,
        validate_readonly_command,
    )
    from wecom_ops_bot.session_manager import PendingExec, SessionManager

    # 1. 默认只读白名单必须继续严格拦截 su / mkdir / chown / gs_dump
    for write_cmd in (
        "mkdir -p /tmp/db_dump",
        "chown omm:dbgrp /tmp/db_dump",
        'su - omm -c "gs_dump -f /tmp/db_dump/xtwin.sql -p 15400 xtwin"',
    ):
        with pytest.raises(ReadOnlyCommandError):
            validate_readonly_command(write_cmd)

    # 2. 受控写模式放行安全目录（/tmp, /opt/data/backup）内的合法命令
    allowed = [
        "mkdir -p /tmp/db_dump",
        "chown omm:dbgrp /tmp/db_dump",
        "chmod 750 /opt/data/backup/dump_dir",
        'su - omm -c "gs_dump -f /tmp/db_dump/xtwin.sql -p 15400 xtwin"',
        "gs_dump -f /opt/data/backup/xtwin.sql -p 15400 xtwin",
        "mysqldump -u root -r /tmp/db_dump/xanole.sql xanole",
        "tar -czf /tmp/db_dump/logs.tar.gz /opt/log/xanole.log",
        "cp /opt/log/xanole.log /tmp/xanole.log",
        "mv /tmp/xanole.log /opt/data/backup/xanole.log",
    ]
    for cmd in allowed:
        assert validate_controlled_write_command(cmd) == cmd

    assert effective_command_timeout('su - omm -c "gs_dump -f /tmp/a.sql db"', 60, allow_controlled_write=True) == 300

    # 3. 越权目录、路径穿越、破坏性命令、无 -c 的交互式 su、shell 注入全部硬拦截
    blocked = [
        "mkdir -p /opt/app/evil",
        "mkdir -p /tmp/../etc/evil",
        "chown omm:dbgrp /etc/passwd",
        "gs_dump -f /opt/app/xtwin.sql xtwin",
        'su - omm -c "rm -rf /tmp/db_dump"',
        "su - omm",
        "mv /etc/hosts /tmp/hosts",
        "rm -rf /tmp/db_dump",
        "mkdir -p /tmp/a && rm -rf /tmp/a",
        "tar -czf /etc/out.tar.gz /opt/log",
    ]
    for cmd in blocked:
        with pytest.raises(ReadOnlyCommandError):
            validate_controlled_write_command(cmd)

    # 4. 提取 AI 建议的 ops-exec 代码块 + 二次确认状态机
    sample_report = (
        "## 结论与根因摘要\n需要导出库表对比。\n"
        "```ops-exec\n"
        "# 创建目录并导出\n"
        "mkdir -p /tmp/db_dump\n"
        'su - omm -c "gs_dump -f /tmp/db_dump/xtwin.sql xtwin"\n'
        "```\n"
    )
    extracted = extract_ops_exec_commands(sample_report)
    assert len(extracted) == 2

    mgr = SessionManager(kb=HistoryKBManager(tmp_path))
    pe = mgr.set_pending_exec(
        "single:ops1",
        endpoint="10.0.0.10:22",
        ssh_user="root",
        ssh_password="pwd",
        commands=extracted,
    )
    # 错误确认码拦截
    act_bad, msg_bad = mgr.handle_incoming("single:ops1", "确认执行 0000")
    assert act_bad == "need_more_info" and "不匹配" in str(msg_bad)
    # 正确确认码放行
    act_ok, payload_ok = mgr.handle_incoming("single:ops1", f"确认执行 {pe.code}")
    assert act_ok == "exec_confirmed" and isinstance(payload_ok, PendingExec)
    assert payload_ok.commands == extracted
    # 取消执行
    mgr.set_pending_exec("single:ops1", endpoint="10.0.0.10:22", ssh_user="root", ssh_password="pwd", commands=extracted)
    act_c, msg_c = mgr.handle_incoming("single:ops1", "取消执行")
    assert act_c == "archive_saved" and "已取消" in str(msg_c)

