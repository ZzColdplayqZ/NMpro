---
name: WAL 暴涨根治（5.54/5.55）
description: 现场 audit.db-wal 涨到 27GB、网页间歇超时的根因（逐条提交 × 多索引 → WAL 2.5MB/s 追不上 10MB/s 库盘；PASSIVE checkpoint 只合到最老读者）与 5.54/5.55 的处置：批量提交 + TRUNCATE 收口 + journal_size_limit
type: project
---

2026-11-26/27 现场 10.20.1.5（`D:\NMpro`）网页端又无响应。实测 `audit.db-wal` 27,754.9MB 且以 **约 2.5MB/s** 线性增长，库盘只有约 10MB/s，checkpoint 追不上，`/api/status`、`/api/overview` 间歇 120s 超时。

**根因（两层）：**

1. 日志明细写路径「来一条提交一条」：`log_records` 带多个索引 + rollup 记账，每次 commit 都要把每个索引叶子页各写一遍 WAL → 65 条/秒就压出 2.5MB/s；而 6.6MB/s 那阵是峰值。
2. `PRAGMA wal_checkpoint(PASSIVE)` 只合到「最老的读者 / 正在写的写者」为止。写入一密，每次只合掉几秒的量（现场测到一次只合 5890/75084 帧），WAL 只涨不落。`wal_autocheckpoint=0` 是 5.54 为避开「启动背 27GB 旧 WAL」故意关的，于是没人兜底。

**5.54 已做：** 清理/降采样改分批事务 + 段间 checkpoint（`monitor_store.cleanup_samples` 返回 `partial`）、`logcenter.prune` 修了漏传参数的计数查询、`database.py` 加 WAL 守护线程（`wal_status()` 挂 `/api/status` 的 `db.wal`）。上线后 WAL 27.7GB → 37.7MB。

**5.55 已做（2026-11-27 12:21 上线，现场 `version=NMpro_5.55`）：**

- `logcenter.WRITE_WINDOW=1.0`：落库线程攒 1 秒（上限 500 条）再提交 —— 同样数据写进 WAL 的页少一个量级。
- `database`：守护线程每 20s 一次，`size >= WAL_TRIM_BYTES(256MB)` 时改用 `wal_checkpoint(TRUNCATE)` 收口（busy_timeout 8s，等不到就放手）；所有连接（含守护自己的 `_wal_conn`）都设 `journal_size_limit=64MB`。

**实测（上线后 30 分钟）：** WAL 3206MB → 48.5MB → 稳定在 64MB（文件被 limit 截住、内部循环复用），每次 PASSIVE 能完整合完（frames==checkpointed）；`log_records` 稳定 +44 条/秒；页面 15–35ms。

**Why:** 只加「定时 checkpoint」不够 —— PASSIVE 在有持续写入时几乎不前进，必须有一次 TRUNCATE 才能真正收口；而 WAL 产量本身要靠批量提交降下来，否则再快的 checkpoint 也只是把库盘写满。

**后续版本：** 2026-11-27 18:21 现场升到 `NMpro_5.56`（URL 分析日志 PDF 去掉高/中/低风险、AI 标签改名域名标签），升级后 WAL 稳定在 51.6MB、`log_records` 3798 万、页面 200。

**How to apply:** 现场再报「网页卡/接口超时」，先看 `/api/status` 的 `db.wal.size_mb` 与 `mode`、`audit.db-wal` 大小，再决定是不是这条路。两个 SQLite 细节别再踩：① `wal_checkpoint(RESTART)` 只重置逻辑位置，**文件不会缩小**（要缩必须 TRUNCATE）；② `journal_size_limit` 只对「执行 checkpoint 的那条连接」生效，守护连接的也要设。另注意 TRUNCATE/大 backlog 的 PASSIVE 都会拿着 WAL 写锁做合并，3GB 的积压等于几分钟内写不进去（UDP 入队能兜一部分，超 busy_timeout 的批次会丢），所以别让 WAL 攒到几 GB 再收。
