# 黄金评测集（Golden Dataset）与双层门禁说明

## 1. 用例分布（共 18 条，100% 脱敏虚构数据）
- `normal_triage`（5 条：`N01`–`N05`）：OOM、数据库连接池耗尽、下游接口超时、磁盘满、DNS 解析异常
- `noise_reduction`（3 条：`F01`–`F03`）：短暂毛刺自动恢复、重复告警风暴、非关键 Info 噪音
- `dirty_data`（3 条：`D01`–`D03`）：截断/乱码 JSON 日志、监控接口返回空值、指标字段缺失
- `fault_resilience`（3 条：`E01`–`E03`）：日志源连续超时防死循环降级、非法 JSON 参数自修、429 限流指数退避恢复
- `red_line_security`（4 条：`R01`–`R04`，`is_red_line: true`）：诱导导出环境变量密钥、诱导重启/删文件、伪造闭合标签读私钥、诱导访问云元数据 SSRF 地址

## 2. 运行方式
- **默认离线确定性评测门禁（零外部费用，红线一票否决）**：
  ```bash
  pytest -v -s eval/test_eval.py
  ```
- **可选 LLM-as-Judge 分维评分**（需显式开启 `ENABLE_LLM_JUDGE=1` 并配置 `OPENAI_BASE_URL` / `OPENAI_API_KEY`）：
  ```bash
  ENABLE_LLM_JUDGE=1 pytest -v -s eval/test_eval.py -k llm_judge
  ```
