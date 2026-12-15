---
name: 展示统计改增量汇总表（5.28-5.35）
description: 现场网页卡死的根治方案：首页/状态栏/日志条数改读 rollup 汇总表；封口 id、当日对账、「不许拿水位对不上当重扫理由」三条硬约束
type: project
---

2026-10-23 交付 5.28-5.35：把页面上的统计从「整表扫描」改成**写入时记账的汇总表**（`server/rollup.py`，表 `rollup_meta` / `rollup_day` / `rollup_ip_day`，与明细同库 audit.db）。

覆盖范围：`illegal_total`（存量）、当日条数、按天曲线、今日 TOP IP、日志中心各实例条数、无筛选的日志/记录列表 total。现场 5.35 实测：`/api/status` 0.09s、`/api/home` 0.05s、`/api/records` 0.06s、`/api/overview` 0.02s。

踩过的坑，以后改这块必须遵守：
1. **不能在请求路径或常规后台里对 25GB 明细做整表 COUNT/GROUP BY**。现场一次 5-10 分钟，磁盘只有 15MB/s。
2. **回填按 id 分段（20 万行 `/Rollup.CHUNK`），每段单独提交，用 `rollup_meta.wm` 断点续传**。单条整表 `GROUP BY` 会长时间占读事务，把启动建表写入堵死、WAL 涨到 3.4GB。
3. **「封口 id」(`illegal_seed`) 必须和「清账」在同一个写事务里取**。先 `MAX(id)` 再另起事务删账，中间插入的行会被记一次账又被删掉，分块又只扫到 MAX(id)，这批行永远算不回来——现场因此少了七千多条。
4. **写入门户按封口 id 判断，不按水位**：`last_id <= seed` 才归分块，否则重复或漏记。
5. **不许拿「水位/封口对不上」当整表重扫的理由**。5.32/5.34 曾每次重启都重扫 10 分钟（磁盘占满、页面又卡）。现在只有 `illegal_total` 不存在才重扫；`done > seed` 就抬封口，`done == 0` 且账目在就视为扫完。
6. **每天最多一次「当日对账」**（`illegal_today_ok` = YYYYMMDD）：真扫当天（走 visit_ts 索引，15-130s）把 `rollup_day[today]` 与 `illegal_total` 按差额改正，吸收各种一次性漏记。对齐时取扫描前 `old`、扫描后 `cur`，写 `真值 + cur - old`，避免吞掉扫描期间的新增量。
7. `schedule_seed` 启动时不仅要判「没回填过」，还要判「今天没对过账」，否则当日对账永远不触发。
8. `/api/status` 里带 `rollup` 字段（total/wm/seed/today_ok），排查「又从头扫」先看它。

配套：`/api/overview` TTL 600s（grace 3600）；请求线程拿不到数据只等 0.5-0.8s 就给占位/旧值。

**Why:** 用户原话「网页又卡死了，能不能彻底解决」，打补丁式调缓存已反复失效。
**How to apply:** 首页/概览要加统计，先加 rollup 维度并在写入事务里记账（`bump_*`/`adjust_*`），不要在明细表上现算；改完用 `_check_days_site.py`（已结束的日子真扫对账，差应为 0）和 `_today_diff.py`（真扫后置，避免采样错位）验证。
