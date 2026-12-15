---
name: 2026-10-14 现场网页端卡死：数据量压垮全表统计
description: 现场 10.20.1.5:8443 网页端转圈的四轮处理：① 缓存+单飞+轮询串行（5.15 补丁 1103 已上线，/api/status 300s→0.03s）；② 概览页仍卡，根因是多路全表统计抢库；③ 5.16 补丁（20261014-1312）把默认口径收成当天，现场待升级；④ 全局重查询闸门 + 拆 query_overview（已随 5.17 补丁 20261014-1538 交付）；仍未做：改写 distinct_firewalls、ANALYZE
type: project
---

2026-10-14 上午，用户报 `10.20.1.5:8443`「加载缓慢、功能看不到数据、后台有程序在跑」。现场没给 shell，只能走 HTTP 只读探针远程定位。

实测（同一时段，10:25–10:30）：

- 秒级正常：`/`、静态资源、`/api/auth/login`、`/api/rules`、`/api/records`（0.3–0.5s）、`/api/monitor/logs`、`/api/stats/daily`（2.5s）
- 卡死：`/api/status` >300s、`/api/overview` >300s、`/api/monitor/status` >90s、`/api/config` >60s（`/api/config` 与 `/api/status` 同源：它也调 `service.status()`）
- `illegal_records` 2,894,176 行，正以 **25.6 行/秒（≈221 万行/天）** 增长；白名单本身正常（近 200 条里 131 条命中规则、69 条真非法）
- 运行日志里只有 10:12:55 一条 `database is locked`（写入偶发被锁，不是主因）

根因：`service.status()` 每次都做全表统计 —— `monitor_status()` → `monitor_store.sample_stats()` 对 `metric_samples` 做 `GROUP BY res`、`log_center_status()` 数 `log_records`、两次 `count_illegal`；而 `web/app.js` **每 5 秒**轮询一次 `/api/status`。`sample_stats` 的注释自己写着「千万行量级、实测约 5 秒」，现场早已远超这个量级（采样保留默认原始 30 天 / 分钟 90 天 / 小时 730 天，见 `config.py` 的 `retention_*`）。多开几个标签页就是几十路 90 秒级全表扫描互相排队，连本来 2.5 秒的查询也被拖成 80 秒，前端自然转圈无数据。

**Why:** 桌面启动器早就为同一个问题做了 `launcher_status()` 精简状态（注释写着「网页端一轮询一次无所谓」），但网页端是 5 秒一轮询，这个假设不成立；数据量一旦过线就整站不可用。

**How to apply:** 现场再报「网页打不开 / 没数据」，先量 `/api/status`、`/api/overview`、`/api/monitor/status` 三个接口的耗时，别先重启。确认是这条路后的两条线：短期靠调小 `retention_*` 并清理采样（`POST /api/monitor/cleanup`）与历史记录（`POST /api/cleanup`）让表瘦下来；长期就是下面这次做的「重统计单飞 + 长缓存 + 轮询串行」。

**2026-10-14 修复已完成并交付：** 用户要求「全部修复，带上 5.15 的补丁重新发布 5.15 升级补丁」（现场跑 5.14）。改动：

- 缓存 + 单飞：`logcenter.py` 新增 `_cached_value(key, loader, ttl)`（`COUNT_TTL` 15→120s），`count_records` / `listener_stats` 走它；`monitor_store.py` `SAMPLE_STATS_TTL` 120→900s，过期改由后台线程重算（请求先拿旧值），冷启动无旧值才返回 `sample_stats` 的 `pending: True`，前端显示「统计中…」
- `database.py` 的 `_clear_count_cache` 不再清 `daily:` / `slow:` 前缀键；`count_illegal(ttl, slow=)` 支持 `slow=True`（60s 长缓存），`service.status()` 与精简状态都改用它
- `web_api.py`：`/api/overview`、`/api/filters/options` 改走 `page_cache_serve`（含冷启动单飞 owner/waiter 模式、`PAGE_CACHE_COLD_WAIT=300s`），清理接口后做 `page_cache_invalidate`；`warm_page_cache` 加 `heavy_stats` 后台线程
- `web/app.js`、`web/monitor.js`：轮询从 `setInterval` 改成「上一次返回后再排下一次」的 `setTimeout` 链（`STATUS_REFRESH_MS=15000`，看板额外数据 60s），`sm.pending` 时显示「统计中…」
- `config.py`：`retention_raw_days` 30→7、`retention_min_days` 90→30、`retention_hour_days` 730→365

验证手段（可复用）：接口冒烟 + 并发单飞验证——在 SQLite 连接上挂 `set_trace_callback` 数真实执行的统计 SQL，并发 10 个请求时 `sample_stats` / `count_records` / `listener_stats` 各只扫表 1 次、缓存新鲜期内 0 次、`page_cache_serve` 的 builder 只跑 1 次。

交付物：`dist\patch\NMpro-patch-NMpro_5.15-20261014-1103.zip`（22.8MB，含 `NMpro.exe` + `_internal\base_library.zip` + `_internal\web\app.js` + `_internal\web\monitor.js`），同版本安装包 `dist\NMpro_5.15.exe` 同步重出。因 5.15 第一版补丁（1013）不含任何 web 文件，所以新补丁从现场 5.14 直接覆盖即为完整修复版。现场已于 2026-10-14 11:24 装上并重启生效。

**2026-10-14 当天第二次报障（11:26–11:45）——同一问题的「第二层」，修复思路不同：** 用户报「软件又卡死了」。只读探针复诊：现场确实是修复版（`version=NMpro_5.15`、`/app.js` 含 `STATUS_REFRESH_MS`），`/api/status` 从 300s+ 降到 **0.03s**、`/api/monitor/status` 0.04s、`/api/home?days=14` 0.27s；**但概览页仍卡**：`/api/overview` 150～300s 超时、`/api/filters/options` >150s 超时，`/api/records` 7.6s。

关键对照实验（排除了「数据量」这个假设）：`/api/overview?start=2026-10-14`（今天）**27.3s**，`?start=2026-10-08`（近 7 天）**4.4s**，`?start=2026-10-01`（近 14 天）4.4s，`?src_ip=...` 0.05s —— 数据最少的「今天」反而最慢。

真正的根因：**单飞只按缓存 key 隔离，不同 key 之间不互斥**。实例 11:24 重启后，这几路全表统计同时爆发、互相抢同一个 SQLite：① 预热线程 `sample_stats(ttl=0)` 要数 **3313 万行** `metric_samples`；② `query_overview` 对 **297 万行** `illegal_records` 做 `GROUP BY src_ip` + `COUNT(DISTINCT domain)`；③ `filters/options` 的 `distinct_firewalls` 用 `COALESCE(NULLIF(syslog_host,''), sender_ip)` 表达式，**索引完全用不上**，只能全表扫；④ 其它缓存包。

现场可自救（已告知用户）：概览页填上「开始日期」（近 7 天）再查 → 4.4s；筛选下拉没法带参数自救，只能靠瘦库。

**二次修复方案（①② 已于 2026-10-14 晚做完，见文末；③④ 还没做）：** ① 全局重查询闸门（所有全表统计共享信号量，并发 1～2，取代只按 key 生效的单飞）；② 拆 `query_overview`——先取本页 20 个 IP 的计数/首末时间，再只对这 20 个 IP 算 `COUNT(DISTINCT domain)`；③ 改写 `distinct_firewalls` 避开 `COALESCE(NULLIF(...))`；④ 给老库跑一次 `ANALYZE`。

**顺带发现的重要坑：** 现场 `config.json` 里 `retention_*` 仍是旧值（raw 30 / min 90 / hour 730）——**改 `config.py` 的默认值对已有 `config.json` 不生效**，所以采样表涨到 3313 万行。以后调这类默认值必须同时考虑「现场已存在的配置文件」，或让新默认值对老配置做一次迁移提示。

**2026-10-14 下午出 5.16 补丁（用户点名「出补丁」）——用「默认口径收成当天」绕开全表统计这条主线：** 用户提的需求本身是「IP 汇总表和筛选下拉/域名排行默认只显示当天的」，正好命中概览页慢的根因，所以没等重活方案，先让页面默认口径变轻：

- `web_api.py` 新增 `default_today_range()`：`/api/overview`、`/api/filters/options` 不带日期时按「今天 00:00:00～23:59:59」算；`filters/options` 的 `filter_options_key` 带上日期，跨天自动换缓存
- `database.py` 加 `_time_clause()`，`distinct_values` / `distinct_firewalls` / `domain_stats` 都接受 `start_ts/end_ts`
- 域名排行榜 `domain_stats(10)`（TOP 20 → TOP 10），首页两卡等高（`style.css` 的 `.grid-2.even`）
- 新增 `audit.retention_days`（默认 30 天）+ `start_illegal_cleanup()` 后台线程每 6 小时调 `database.delete_expired_illegal()`，删完作废 overview/filters/home 缓存
- `web/app.js`：进 IP 汇总页与点重置都预填当天日期

交付物：`dist\patch\NMpro-patch-NMpro_5.16-20261014-1312.zip`（22.8MB，含 `NMpro.exe`、`_internal\base_library.zip`、`_internal\web\` 三件套），同版本安装包 `dist\NMpro_5.16.exe`（37.6MB），源码备份 `versions\NMpro_5.16`。冒烟（临时目录起 exe、预置今天+昨天各一条）：`version=NMpro_5.16`、不传日期时 `filters/options` 与 `overview` 只出当天数据、传日期时按日期出。**现场待升级到 5.16。**

**注意 5.16 只是让「默认口径」变轻：** 现场若主动查历史区间（比如近 7 天），仍会走全表聚合、仍会慢；真正治全表统计的是下面这轮改动。

**2026-10-14 晚，用户点名「全局重查询闸门 / 拆 query_overview 下次更新时加上」——已写完源码，2026-10-14 15:38 随 5.17 补丁交付：**

- 新增 `server/heavy.py`：进程内单例 `heavy.gate`，`BoundedSemaphore` 并发默认 1；**可重入**（同线程嵌套直接放行，内部统计互调不会自我死锁）；两类超时策略——前台 `bypass`（等满 `wait_seconds` 默认 120s 仍没空位就直接算，宁可慢也不能没数据）、后台 `skip`（拿不到跳过本轮，不动缓存）；统计 `runs/waits/bypassed/skipped/peak`，`set_logger()` 可把超时/跳过写进运行日志（同类事件 60s 合并，避免刷屏）。`heavy.background()` 标记后台刷新线程
- 接入点（都是「会整表聚合」的）：`database._cached_stat`（覆盖 `count_illegal` 等所有计数）、`query_overview` 两段、`query_records` 的 total、`distinct_values`/`distinct_firewalls`/`domain_stats`/`src_ip_stats`、`logcenter._cached_value`、`monitor_store._compute_sample_stats`（唯一用 `skip` 的点，它自己管缓存、跳过不会写脏数据）与 `_series_many_buckets`
- `config.py` 新增 `heavy_query: {enabled, concurrency, wait_seconds}`，`service._init_storage` 里 `heavy.configure()` + `heavy.set_logger(self.monitor_log)` —— 现场要是发现排队反而更慢，改配置就能一键退回旧行为
- 拆 `query_overview`：先 `COUNT(DISTINCT src_ip)` 拿总数 + 分页取本页 IP 的次数/首末时间（不带 `COUNT(DISTINCT domain)`，这是原来最贵的一步），再只对本页 IP 用 `INDEXED BY idx_records_src_ip_domain_ts` 算去重域名数、`INDEXED BY idx_records_src_ip_mac_ts` 取关联 MAC；顺手给 MAC 查询也加上了时间范围条件（跟页面口径一致）

实测（临时 40 万行库）：结果与旧实现逐条一致（total/次数/首末时间/域名数/MAC）；全表口径 **1.30s → 0.45s（2.9x）**；4 路并发时 `peak=1`、总耗时 1.54s vs 顺序 2.37s；嵌套重入不死锁；超时放行、后台跳过均符合预期。接口冒烟（3 万行临时实例）`/api/overview`、`/api/records`、`/api/filters/options`、`/api/status`、`/api/home`、`/api/stats/daily`、`/api/monitor/status`、`/api/servers/overview` 全部 200、默认当天口径正确。

**拆分的收益边界（下次看效果前先知道）：** 只有在「按 `visit_ts` 范围过滤 → 无 where」这类能走 `idx_records_src_ip` 覆盖索引 GROUP BY 的场景，2.9x 那种提升才拿得到；如果时间范围只占全库一小部分（比如库里 3 天数据只查当天），按 `visit_ts` 过滤后还要回表取 `src_ip` 才能分组，拆分收益就掉到 1.1x —— 要再进一步得加 `(visit_ts, src_ip)` 联合索引。现场当天数据 ≈ 全库（221 万行/天），所以吃得到全表那档收益。

**还没做的两件（用户没点名）：** ③ 改写 `distinct_firewalls` 避开 `COALESCE(NULLIF(syslog_host, ''), sender_ip)`（表达式让索引完全失效、只能整段扫）；④ 给老库跑一次 `ANALYZE`。

**2026-10-14 15:38 随 5.17 补丁交付**：用户点名「出补丁」，5.16 → 5.17，这次补丁把本轮的日志中心修复一并带上（详见 `project_logcenter_slow.md`，含「web 前端全量进补丁」的做法）。产物 `dist\patch\NMpro-patch-NMpro_5.17-20261014-1538.zip`（22.95MB，11 个文件）、`dist\NMpro_5.17.exe`（37.6MB）、`versions\NMpro_5.17`。冒烟覆盖了接口与索引是否正常（闸门与拆分的量化对比在写源码那轮已做）；**现场仍停在 5.15，升级到 5.17 之后才真正吃到闸门与拆分**。

**2026-10-14 15:48 现场已装上 5.17**（D 盘留下 `patch-backup-20261014-154820.zip`），15:49:16 进程起来，16:09 端口才监听、16:11 服务应答、**16:13 `/api/status` 已从 110s 降到 2.10s**（`version=NMpro_5.17`、`log_center.records=1153 万`）—— 闸门与拆分吃到生效，现场升级闭环完成。首启那 20 分钟「打开软件没动静」的排查见 `project_field_startup_silence.md`。
