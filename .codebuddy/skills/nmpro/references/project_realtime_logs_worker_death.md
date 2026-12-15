---
name: URL 实时日志静默停摆（worker 线程因写库异常退出）
description: 页面"实时日志"空但 1514 端口仍在监听时，是 service._worker_loop 被 database is locked 打死，不是网络问题
type: project
---

2026-10-22 11:00~14:28 现场「URL 审计 - 实时日志」页面没有新数据，`illegal_records` 最新记录停在 10:59:57，但 1514 端口一直在监听。

**Why:** `server/service.py` 的 `_worker_loop` 里，`database.insert_records(pending_rows)` 和 `self._persist_counters()` 写在 `try/except` 之外。`database.connect()` 的 `busy_timeout` 是 15 秒，一旦等锁超时抛 `database is locked`，异常直接跳出 while、走 finally 关连接，**worker 线程永久结束**。接收线程还在 recvfrom 往 `self.queue` 塞包，队列满就丢，于是：包在进（pktmon 抓 20 秒 2786 个 `10.20.0.3.514 > 10.20.1.5.1514`）、计数冻结、页面空、`illegal_records` 不写。整个过程没有任何日志，只有重启实例才能恢复。

10:58:37 重启实例后 `init_schema` 在 22GB 慢盘上检查 16 个索引，与网页查询抢锁，10:59:57 写入失败，正好卡在这个窗口。

**How to apply:** 页面「实时日志」空但端口在监听时，别先怀疑防火墙或网络——用 `pktmon filter add -p 1514` 抓 20 秒，看包有没有到。包到了就是在程序侧，查 `counters` 表里的 `received`/`daily_received` 是否停住，停住就是 worker 已死，重启实例恢复（`taskkill` + `schtasks /run /tn NMpro`）。重启后 3.5 小时的 URL 日志永久丢失（UDP 无重传），合规审计要说明这个缺口。

**已修（2026-10-22，源码 5.23 之后）**：`_worker_loop` 每轮刷新 `self._worker_last_tick`，循环体整体包 try/except，写库失败只丢当前批次并调 `_note_worker_error` 记录（实时日志留一条「处理异常」+ 运行日志 10 秒限流），线程不再退出；`_persist_counters` 内部也吞掉异常。新增 `worker_running` / `worker_stalled` / `worker_stall_seconds` / `worker_queue` / `worker_errors` / `worker_restarts` / `worker_last_error` 字段，`status()`、`launcher_status()`、`/api/logs/recent` 都带上；`_ensure_worker_alive()` 在 status / launcher_status / recent_logs 三处调用，发现端口在监听但线程已死就自动拉起并计数。前端首页卡片、运行状态行、告警条、实时日志空态，以及 Tk 启动器和桌面工具窗都会区分「没流量」和「线程停了/卡住」。

本地回归脚本 `_t_heartbeat.py`：写库抛 `database is locked` 时线程存活且记了 2 次错误、恢复后 250 行正常落库、强杀线程后 `_ensure_worker_alive` 拉起 1 次、status 字段齐全。

**现场已升 5.24**（2026-10-22 14:54 上传补丁、apply_patch 重启）：`/api/status` 返回 `NMpro_5.24`、`receiver_running` 与 `worker_running` 均为 true、`worker_stalled=false`、`worker_errors=0`；实时日志 14:55 已正常出新记录，`counters.daily_received` 每 20 秒约 +1150。补丁 `NMpro-patch-NMpro_5.24-20261022-1450.zip` 23.46 MB、3 个文件（`NMpro.exe`、`_internal/base_library.zip`、`_internal/web/app.js`）。回退包在现场 `D:\NMpro\patch-backup-20261022-145400.zip`。
