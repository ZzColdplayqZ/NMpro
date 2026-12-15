---
name: 2026-10-14 现场日志中心卡顿：log_records 千万行 + 每次真算聚合
description: 现场 10.20.1.5:8443 报「日志监听实例页面卡顿、实时日志卡顿」的排查与修复：log_records 1127 万行；sources 整表 GROUP BY、每 3 秒一次的 COUNT(*)、前端 setInterval 请求堆积、首屏未就绪就发 after_id=0 四条叠加；源码已改（三个新索引 + 缓存/闸门 + 前端串行链），已随 5.17 补丁 20261014-1538 交付
type: project
---

2026-10-14 下午，用户报 `https://10.20.1.5:8443/` 的「日志监听实例」页面卡顿、实时日志卡顿。现场只读探针实测（15:1x）：

- 现场版本已是 `NMpro_5.16`；`log_records` **11,268,729 行**（与 `illegal_records` 同一个 `audit.db`），实例 1「URL日志-21F」9,938,632 条、实例 4「系统日志」1,371,341 条（约 9 天量，`retention_days=30`）
- `/api/logcenter/overview` 0.06s 正常，但实例的 `record_count` 全显示 **0**；`listeners/1/sources` 与 `listeners/1/records?page=1` 直接超时（180s）；`listeners/4/records?page=1` 0.53s，但同一个实例带 `keyword=` 要 85s、带 `severity=` 要 102s
- 探针里「后发的请求被前一个还没跑完的查询拖死」：`sources` 客户端超时了，服务端线程仍在扫表，后续请求全被压住

四条叠加的根因（本地 220 万行临时库复现并量化）：

1. `records_by_source` 的整表 `GROUP BY src_ip` —— **进详情页必拉一次**，本地 220 万行就要 3.9s（现场 993 万行更久），且原先无缓存；
2. `query_records` 每次都裸算 `COUNT(*)`，而前端实时刷新**每 3 秒**就来一发；
3. `web/logcenter.js` 的 `setInterval(follow, 3000)` **不等上一次返回**，慢查询时请求堆成一串；而且首屏还没回来时 `S.lastId=0`，照样发 `after_id=0`，等于每 3 秒重复一次最重的那一支全量查询；
4. `logcenter._cached_value` 的单飞在「没有旧值可给」时返回 `None`，`listener_stats(...) or {}` 就变成空 → 列表页「明明一千万条，却显示 0 条」。

**Why:** 日志中心的表跟 URL 审计共用同一个 SQLite，`log_records` 是 URL 日志的副本（每天上百万条）；页面把它当小表用（每次进详情页都整表聚合、每 3 秒重算总数），数据一过千万行就把库占满，连带整站都卡 —— 与「现场网页端卡死」是同一类病，只是这次长在日志中心这条链路上。

**How to apply:** 现场再报日志中心/实例日志卡，先量 `listeners/<id>/sources` 与 `listeners/<id>/records`（`page=1` 和 `after_id=` 各量一次），别先重启；确认真是这条路再看下面的改动有没有到位。判断库里规模直接看 `/api/status` 的 `log_center.records`。

**改动（2026-10-14 晚写完源码，2026-10-14 15:38 随 5.17 补丁交付）：**

- `server/logcenter.py`：
  - 三个新联合索引：`idx_log_records_listener_src(listener_id, src_ip, ts)`（给 sources 的 GROUP BY —— 把 `ts` 也放进索引，`COUNT(*)`/`MAX(ts)` 都免回表）、`idx_log_records_listener_src_id(listener_id, src_ip, id)`（按来源 IP 筛明细 + 按 id 倒序）、`idx_log_records_listener_sev(listener_id, severity, id)`（按级别筛）。**老库首次启动建这三个索引会花十几秒到一分钟（一次性）**
  - `query_records`：`after_id` 增量分支**不算 total**（返回 0，前端 `res.total || S.total` 会保留原数字）；分页分支的 total 走 `_cached_value`（新常量 `RECORDS_TTL=30.0`）；带 `keyword` 的主查询也过闸门
  - `records_by_source` 加缓存 + 单飞 + 闸门
  - `_cached_value(key, loader, ttl, wait=None)` 新增 `wait`：`count_records` / `listener_stats` 用 `STATUS_WAIT=3.0`（`/api/status` 基本一秒一轮询，不能被闸门拖住，等不到就自己算）
  - 单飞拿不到旧值时改为**自己重算**，不再把 `None` 交出去
- `web/logcenter.js`：
  - `follow()` 加在途标志 `following`，并**在 `S.lastId` 就绪前不发请求**
  - 定时器从 `setInterval` 改为「上一轮回来再排下一轮」的 `setTimeout` 链（`scheduleFollow`），`S.page !== "log-detail"` 时不再续链（防止离开页面后被打回来的请求重新接上）；`log-follow` 重新勾选时手动 `scheduleFollow()` 把链接回去

**实测（本地 220 万行临时库 + 浏览器端到端，2026-10-14）：** sources `(listener_id,src_ip,id)` **4.24s → `(…,ts)` 0.28s（15x）**、缓存命中 0.00s；来源 IP / 级别筛选优化器自动选对了新索引（0.00s）；增量分支与旧实现逐行一致；闸门被占用时 `count_records` 等 3.04s 后返回真实值（不是 0）；浏览器里进详情页只有一发 `sources` + 一发 `page=1`，之后每 3 秒 `after_id=<lastId>`，**没有 `after_id=0`**，取消勾选后 9 秒内无新请求、重新勾选恢复。

**还没做（用户没点名）：** 把 `log_records` 的 30 天保留期收得更短 / 让 URL 日志不必在日志中心再存一份副本（这是产品口径问题）；以及「现场网页端卡死」那条里列的 `distinct_firewalls` 改写与 `ANALYZE`。

**2026-10-14 15:38 交付 5.17 补丁**（用户点名「出补丁」，版本号 5.16 → 5.17）：这次补丁把「网页端卡死」那案的全局重查询闸门 + 拆 `query_overview`，以及本轮的日志中心改动一起带上。产物 `dist\patch\NMpro-patch-NMpro_5.17-20261014-1538.zip`（22.95MB，11 个文件 = `NMpro.exe` + `_internal\base_library.zip` + 整个 `_internal\web\`）、同版本安装包 `dist\NMpro_5.17.exe`（37.6MB）、源码备份 `versions\NMpro_5.17`。

**这次补丁故意把 web 前端全量打进去**（做法：跑 `make_patch.ps1` 前先删掉基线里的 `dist\_patch_baseline\_internal\web`，让它按「新增文件」进补丁）：5.17 相对 5.16 只改了 `logcenter.js`，若按纯差分，现场还停在 5.15 的 `app.js` / `monitor.js` / `style.css` 就补不上 5.16 的前端改动。代价只是补丁大几百 KB。

冒烟（临时目录起 exe + 预置 `config.json` + 动态端口）：`version=NMpro_5.17`、`base_dir` 等于本次临时程序目录、7 个读接口全 200、日志中心建实例 → 注入测试日志 → `sources` / `records?page=1` / `records?after_id=0` 都正常（`after_id=0` 仍走分页分支带 total，因为代码判的是 `if after_id:`）、`PRAGMA index_list('log_records')` 里三个新索引都在。

**现场实测修正（2026-10-14 15:49 首启）：** 上面「老库首次启动建这三个索引会花十几秒到一分钟」的预估**严重偏小**。现场 `audit.db` 21.6GB + 待 checkpoint 的 `audit.db-wal` 9.96GB、`log_records` 1153 万行，建索引期间进程**单线程、`wait=PageIn`、D 盘持续 150MB/s**，主库从 21.6GB 涨到 22.5GB，前后约 **20 分钟**（15:49:16 启动 → 16:09:34 主库最后一次写 → 16:10 端口监听）。期间**没有端口、没有窗口**，但 `responding=True`、CPU 时间在涨 —— 是干活不是死锁。
