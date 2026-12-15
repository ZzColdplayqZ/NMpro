---
name: 非法明细改「内存库 + 当日冷备」（2026-11-18 起）
description: URL 审计明细从 30GB 的 audit.db 搬进内存库，磁盘只留当天冷备、每天 0 点归档 CSV；现场迁移待确认、迁移默认保留日志中心历史
type: project
---

现场把 30.2GB 的 `audit.db.illegal_records` 改成「内存库当主库、`audit_today.db` 当冷备」：查询全走内存，写入时同步写内存、异步（≤2 秒）批量落冷备，跨天由 `dayarchive` 按「用户+URL」聚合成 `data\illegal\illegal_url_<日>.csv`（16 列照访问明细 + 访问次数，时间取首次）后清空。

**Why:** 现场磁盘顺序读 157.5 MB/s 但 4K 随机读只有 44 IOPS / 22ms，任何对千万行明细的查询都被随机 IO 拖死；用户直接要求取消索引优化、改成内存库方案，并删除旧库与清理功能。

**How to apply:**
- 主库 `illegal_records` 现在是死表，不要再往里写或建索引；`server/database.py:_migrate` 里那条建索引的语句已删（否则没跑迁移的现场首启会对 30GB 死表建索引卡 20 分钟）。
- 历史趋势仍靠 `rollup_day`/`rollup_meta`；`Rollup` 里的整表回填、当日对账、启动补账、`enabled` 开关已于 2026-11-18 整段删除（只剩日志条数补账），别再按老代码找 `schedule_seed`/`_backfill_illegal`。
- 迁移工具 `tools/migrate_daystore.py`：**默认保留日志中心历史 `log_records`**（它也在 audit.db 里，和非法明细无关，别一起删），需要连日志一起清才加 `--drop-logs`；搬表走 ATTACH + INSERT SELECT，需要约等于「日志明细体积」的空闲磁盘。
- 自测：`tools/test_daystore.py`（32 项）、`tools/test_migrate_daystore.py`（17 项）、`tools/smoke_daystore_web.py`（22 项，临时实例走真实 HTTP，含首页 HTML、未登录被拒、导出下载头）。
- 部署仍需「exe + `_internal\web`」两步（见 feedback_deploy_web）；现场删 30GB 旧库必须用户单独确认。
