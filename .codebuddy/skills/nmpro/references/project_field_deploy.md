---
name: 现场 NMpro 的部署形态（D:\NMpro 便携）
description: 现场机器把 NMpro 放在 D:\NMpro 便携跑，数据目录是 D:\NMpro\data；当前以 SYSTEM(会话0)+--headless 运行，没有托盘图标
type: project
---

2026-10-13 排查现场「database is locked」时确认：那台机器上跑的是 `D:\NMpro\NMpro.exe`（Administrator 会话），而 `C:\Program Files\NMpro` **不存在** —— 没走安装包，是把发布目录 `dist\NMpro` 直接拷到 D 盘便携运行。按 `resolve_data_dir` 的规则，数据目录 = exe 所在目录下的 `data\`，即 `D:\NMpro\data`（除非 `D:\NMpro\data_dir.txt` 另指）。

**Why:** 记忆里「5.10 起安装目录是 `C:\Program Files\NMpro`」描述的是**安装包**的行为；现场这台是便携形态。我按 Program Files 去查数据目录直接扑空（`Get-ChildItem "C:\Program Files\NMpro\data"` 报路径不存在），绕了一轮。

**How to apply:** 查现场数据目录前先看进程的 Path（`Get-Process NMpro | Select Id,Path`），exe 在哪个目录，数据目录就从哪算起（`<exe目录>\data_dir.txt` → `<exe目录>\data` → 兜底 ProgramData）。别默认 Program Files，也别默认 ProgramData。同一台机器上如果出现两个 NMpro.exe，先看它们的 Path 和命令行 `--data-dir`——路径相同且都没带 `--data-dir`，就是共用同一个 audit.db，必然互锁。

**当前运行形态（2026-10-13 下午再次确认）：** 现场只跑着**一个** `NMpro.exe`，PID 6772，`SessionId 0`（Services 会话、`NT AUTHORITY\SYSTEM`），命令行 `"D:\NMpro\NMpro.exe" --headless`，`tasklist /v` 窗口标题「暂缺」——「后台服务式」形态：`--headless` 不进 `ServerGUI`，会话 0 又没有 explorer 通知区，所以**没有托盘图标是预期行为，不是故障**（当天上午那条「Administrator 会话」的双实例描述已被此形态取代）。用户 2026-10-13 曾提出想改成「桌面会话里的托盘形态、能随时点开看状态」，评估后**决定暂不改**：托盘图标只属于启动它的那个会话，注销/重启即停服务，与服务器无人值守相冲突；要看状态直接开网页端 `http://<服务器>:8080/` 即可。**How to apply:** 以后再提「现场程序在跑但没托盘图标」，先说清这是 `--headless` + 会话 0 的预期行为，别重复建议改形态，除非用户主动要求。

**当前版本**：现场 2026-11-23 14:47 已升级到 `NMpro_5.48`（停进程 → 旧 exe 改名 `NMpro.exe.bak547` → sftp 覆盖 exe → `schtasks /run /tn NMpro` 拉起 → `_sync_web.py` 同步前端），程序目录仍是 `D:\NMpro`、数据仍是 `D:\NMpro\data`，单实例 pid 4408 监听 8080/8443。升级脚本模板见 `_deploy_548.py`（复制改版本号、临时名 `.548`、`BAK` 名即可）。日志在 `D:\NMpro\data\logs`（不是 `D:\NMpro\logs`）。

**现场的飞书告警其实没走长连接**（2026-11-23 部署 5.48 时查到）：`data\config.json` 里 `monitor.webhook.alert_mode=ws`、`feishu_ws_enabled=true`，但 `feishu_app_id` 为空、无 secret，`D:\NMpro\data\logs` 下一个 feishu_ws 日志都没有；只有群机器人 webhook 地址（`feishu_webhook_set=true`）。**How to apply:** 说「现场告警卡上的确认按钮没生效」时先看这两项——卡片按钮、确认人昵称都依赖自建应用长连接（app_id + secret + `\NMpro` 计划任务拉起），webhook 群机器人发的是纯文本，没有按钮。要启用得先让用户给应用凭据。

**5.37 现场实测（冷启动成本）**：`/api/overview` 第一次调用时缓存为空，后台「概览统计」实测 903s、「概览分页」再花约 6 分钟，合计约 **20 分钟**才出结果（当日 62.9 万行、库里 1226 万行，磁盘只有 15MB/s 随机读）。索引是齐的（`idx_records_visit_ts`），慢在随机 IO 而不是缺索引；照 `/api/records?start=&end=` 当天计数都要 145s 可以印证。**How to apply:** 升级完当场打开页面看到「共 0 个用户」时，先看 `/api/progress` 里有没有「非法记录 · 概览统计/分页」在跑，别当成查询写坏了；要真正加速只能上 `(visit_ts, user_name)` 覆盖索引，那在 12M 行 + 这块盘上要几十分钟且有 10-22 事故前科，必须先问用户。
