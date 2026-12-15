---
name: 5.25 日志库/设备库拆分与右上角进度浮层
description: 5.25 起 audit.db 只放日志、devices.db 放设备表，首次启动自动迁移；页面右上角有重查询进度浮层
type: project
---

2026-10-23 交付 5.25：`audit.db` 只保留日志侧（illegal_records / rules / skip_entries / counters / log_records / log_listeners），设备侧 19 张表搬进 `devices.db`。`server/split_db.py` 在启动时自动迁移（`devices.db` 不存在才做），原表留在 audit.db 里不删 —— 回滚就是停程序、删 `data\devices.db`、换回旧 exe。

**Why:** 现场整表统计（概览、日志中心）会把同一把库锁和设备查询抢在一起，设备页面跟着卡。

**How to apply:**
- 待办任何「跨日志/设备」的统计分析前先确认没有跨库 JOIN，两个库是独立连接。
- 现场实测：设备表全量复制 1,133,664 行 / 113 秒，devices.db 574MB；日志 WAL 先 checkpoint（3.78GB 花了约 6 分钟）才轮到复制，所以首次启动的总等待主要是 checkpoint。
- 迁移期间网页打不开、UDP 1514 不监听，日志会丢；升级要挑低峰。
- 索引按迁移前记下的建表语句重建（不是重放 SCHEMA），UNIQUE 撞重复行会先按 rowid 去重再建。
- 右上角进度浮层：`/api/progress` 只读内存，`server/progress.py` 估算式（已用时间 / 同类查询最近 5 次均值），0.8 秒内跑完的查询不显示。
- 日志侧概览仍然慢：现场 `GET /api/overview?days=7` 冷起 90 秒、热态 35 秒，属于 log 库本身的问题，与本次分库无关。
