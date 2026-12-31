# 现场只读快速核查清单（SOP）

> 本清单由历史线上问题处理记录提炼，并在每次确认归档后自动沉淀新的共性只读命令。
> 排查时系统会按涉及模块与问题关键词**按需注入**对应小节，帮助第 1 层快速直击要害。

## 场景：xanole 告警异常 / 延迟 / 生效时间 / 双机切换
- **关键词**：`xanole`, `xalarmgo`, `告警`, `延迟`, `生效时间`, `电量仪`, `双机`, `主备`, `切换`, `规则`
- **核查要点**：
  1. 优先确认 `master` / `slave` 哪台是 `active`，避免只看了 `standby` 节点。
  2. 检查 `xanole` 内存规则配置与数据库/下发时间是否一致。
- **常用只读命令**：
  - `cat /opt/xbrother/xanole/VERSION`
  - `grep -a 'HA current status' /opt/log/xanole.log | tail -n 30`
  - `grep -a '<测点ID>' /opt/log/xanole.log | tail -n 50`
  - `grep -a '<测点ID>' /opt/log/xalarmgo.log | tail -n 50`
  - `curl -s 'http://127.0.0.1:16880/debug/event_rules?name=<测点ID>'`
  - `curl -s 'http://127.0.0.1:16880/xanole/v1/rules/v1/controllers/0/configs'`
  - `grep -aF '0_6532' /opt/log/xanole.log | tail -n 50`
  - `grep -aF '0_6532' /opt/log/xalarmgo.log | tail -n 50`
  - `curl -s 'http://127.0.0.1:16880/debug/event_rules?name=0_6532' | head -c 4000`
  - `grep -aE '15:23:3|15:23:4|15:23:5|15:24:0|15:24:1|15:24:2' /opt/log/xanole.log | head -n 100`
  - `grep -aE '15:23:|15:24:|15:25:' /opt/log/xalarmgo.log | head -n 100`
  - `curl -s 'http://127.0.0.1:16880/debug/state?name=<测点ID>'`
  - `curl -s 'http://127.0.0.1:16880/debug/cache?name=<测点ID>'`
  - `curl -s 'http://127.0.0.1:5161/alarm/get?guid=db47f170-eaf2-4af3-a9bb-e7428bb8adaf__15'`
  - `cat /opt/xbrother/xbroker.v2/VERSION`
  - `grep -aF '<测点ID>' /opt/log/xanole.log`

## 场景：实时值不更新 / 采集链路中断（xsouth / xbroker.v2 / xpm2）
- **关键词**：`实时值`, `不更新`, `中断`, `采集`, `xsouth`, `xsouth_xbt_mqtt`, `xsouth_ds`, `xbroker`, `xbroker.v2`, `xpm2`, `测点`
- **核查要点**：
  1. 确认是单测点配置异常，还是同一采集器下批量测点同时停止更新。
  2. 检查 `/opt/log/xpm2/*.stderr` 是否有 `panic` 退出，以及 `xbroker.v2.log` 是否出现 `module.sock` / `OnStop` / `not running`。
- **常用只读命令**：
  - `ps -ef | grep -E 'xbroker|xsouth|xanole|xpm2' | grep -v grep`
  - `ls -lt /opt/log/xpm2/ | head -n 20`
  - `tail -n 100 /opt/log/xbroker.v2.log | grep -iE 'error|panic|OnStop|sock|not running'`
  - `tail -n 100 /opt/log/xpm2/xsouth_xbt_mqtt.xmg.d.0.stderr`
  - `ss -tlnp`
  - `grep -aE 'B07DCIM|B07dianli' /opt/log/*.log 2>/dev/null | tail -n 50`
  - `ls -la /opt/xbrother/ | grep -iE 'north|dual|ha|broker|house|gateway'`
  - `grep -aE '15:5[0-9]:|15:4[0-9]:|15:3[0-9]:' /opt/log/mariaha.log | tail -n 100`
  - `ls -la /opt/log/ | grep -iE 'dual|ha|keepalived|north|switch|sync|mysql|maria|rclone'`
  - `grep -aE '15:5[2345]:' /opt/log/xnorth.log | head -n 100`
  - `grep -aEi 'export|xstrategy|QueryItems' /opt/log/xapigo.log | tail -n 60`
  - `grep -rnE 'access_log|error_log' /opt/xbrother/nginx/bin/conf/ 2>/dev/null | head -n 30`
  - `grep -aEi 'export|842a5853' /opt/log/xstrategy.log | tail -n 40`
  - `grep -aE '<日期>:(01:5|02:0|02:1|02:2|02:3|16:4|16:5|17:0)' /opt/log/xapigo.log | grep -v 'BatchGetElements' | head -n 60`
  - `grep -aE '<日期>:(2[0-9]|3[0-9]|4[0-9]):' /opt/log/xapigo.log | grep -v 'BatchGetElements' | tail -n 50`

## 场景：页面 502 Bad Gateway / 网关代理异常（nginx / xenvoyproxy / grpc）
- **关键词**：`502`, `badgateway`, `bad gateway`, `nginx`, `xenvoyproxy`, `grpc`, `页面`, `报错`, `蓄电池`, `网关`, `接口`
- **核查要点**：
  1. 核查 `xenvoyproxy.log` 与 `grpc-json-transcoder.log` 在报错时间点的 upstream 超时、连接重置或 502 记录。
  2. 核查后端目标服务进程与监听端口是否存活或发生重启。
- **常用只读命令**：
  - `ls -lt /opt/log/ | grep -iE 'envoy|grpc|nginx'`
  - `tail -n 200 /opt/log/xenvoyproxy.log | grep -iE '502|upstream|reset|timeout|error'`
  - `tail -n 200 /opt/log/grpc-json-transcoder.log | grep -iE 'error|502|timeout|unavailable'`
  - `ss -tlnp`
