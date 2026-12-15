---
name: 生产实例的僵尸告警状态
description: 现场两类僵尸告警的自愈与排查：①规则范围缩小导致的残留状态（随 5.2/5.3 打包，线上未应用）；②状态行已不在的「孤儿记录」（2026-10-13 补的 _close_orphan_records，未打包）
type: project
---

2026-09-30 排查「日志服务器-1 恢复告警后行还在闪」：**不是恢复告警没生效，而是另一条规则的僵尸状态。**

事实（只读接口查生产实例 10.20.1.5 得到）：日志服务器-1（server id=1）`active_alerts=1`，名下唯一「进行中」记录是 #142 —— 规则1「CPU占用率过高」（`cpu > 80`），2026-09-29 17:31:47 起一直未恢复；而当时实测 `cpu=40%`、`mem=40.17%`。规则1 现在的 `scope=device`、`device_ids` 只有 `net:2..net:24`（23 台网络设备，不含任何服务器），所以 `applies()` 恒为 False，引擎每轮直接 `continue`，「条件恢复」分支永远走不到。用户收到的那条恢复来自规则6「服务器资源告警」（`cpu>95 or mem>80`，覆盖 server:1..4），是**另一条规则、另一份状态**。

**Why:** `monitor_store.reconcile_alert_states()` 只在启动时自愈「规则已删/已停用、设备已删/已停用」四种情况，漏了「规则仍启用、但适用范围缩小到不再覆盖这台设备」——而这正是函数 docstring 说的「再也判定不到的活动告警状态」。所以重启实例也不清。规则更新接口（PUT /api/monitor/alert-rules/<id>）里有 expr/scope/device_ids 改动就 `close_alert_states(rule_id=...)` 的兜底，但这条僵尸状态是在那之前留下的，之后没有任何分支回来清它。

**How to apply:** 用户再反馈某台设备「没告警却一直闪」时，先查 `/api/servers`、`/api/monitor/devices` 的 `active_alerts`，再用 `/api/monitor/alert-records?device_kind=server&device_id=N&status=active` 找那条进行中记录的 `rule_id`，对照 `/api/monitor/alert-rules` 的 `device_refs` 判断规则是否还覆盖它——覆盖不上就是这类残留。临时解法（不推消息、无需改代码）：把该设备加进规则适用范围保存，或把规则停用再启用，都会触发 `close_alert_states`。**已治本（2026-09-30，用户明确「先不推送升级补丁」，所以只改了代码、没打包没升版本号）**：`monitor_store.py` 新增 `MonitorStore._close_out_of_scope_states()`，补上「规则仍启用、scope=device、但该设备不在 `alert_rule_refs(rule)` 里」这一种，由 `reconcile_alert_states()` 一并调用；`collector.py` 新增 `RECONCILE_INTERVAL = 60` 与 `Collector._maybe_reconcile()`，采集线程每 60 秒核对一次，启动自愈不再是唯一入口。比对口径与 `AlertEngine.applies` 完全一致（复用 `alert_rule_refs`，老规则纯数字 `device_ids` 按 `device_kind` 还原），所以不会误伤「只对服务器生效」的老规则。用临时小库跑过 7 项断言（残留被清、记录标恢复、正常告警/all 范围/老规则不误伤、幂等）全部通过，临时脚本已删。

**已打包（2026-09-30，等用户点名后执行）**：版本号升到 `70NM_5.2`（nsi 的 APP_VERSION/APP_VERSION4 + `server\__init__.py` + README 三处同步），补丁 `dist\patch\UrlAuditServer-patch-70NM_5.2-20260930-1704.zip`（22.51 MB，2 个文件：`UrlAuditServer.exe` + `_internal\base_library.zip`）、同版本安装包 `dist\70NM_5.2.exe`，备份在 `versions\70NM_5.2\`（含 dist 里的包与补丁）；冒烟验证临时实例 `GET /api/status` 返回 `version=70NM_5.2`、monitor 与飞书 SDK 加载正常。**线上实例（10.20.1.5）尚未应用**，应用并重启后现存那条残留会被顺带清掉。

**仍待办**：① 在 10.20.1.5 应用这批补丁（应用前该机器的僵尸状态只能靠「规则加回该设备」或「规则停用再启用」临时化解）；② 规则1 的推送模板把 CPU 值写成了 `{net.mem}`，属用户界面里的配置，未替用户改；③ 规则1（`cpu>80`）与规则6（`cpu>95`）语义重叠会重复告警，是否合并听用户的。

**2026-10-09 现状**：该自愈化代码已随 `70NM_5.2` 打包，又被打进 `70NM_5.3`（补丁 `dist\patch\UrlAuditServer-patch-70NM_5.3-20261009-1544.zip`，22.6 MB / 5 个文件）。线上 10.20.1.5 依旧未应用，应用后现存残留会被启动自愈顺带清掉。发 5.3 时应直接用它，不必再单独推 5.2。

**2026-10-13 又一类僵尸：「状态行已经不在」的孤儿记录。** 用户报「总览顶部的告警信息有问题」。只读查现场（10.20.1.5:8443，已升到 `NMpro_5.13`，进程 17:46 启动）看到：顶部横幅挂着 7 条 2026-09-24 10:18:25 的「设备恢复在线」告警（rule_id=4，规则已从 `/api/monitor/alert-rules` 里消失）；库里另有 rule_id=5 同名规则 69 条（级别「提示」，不进横幅）与 rule_id=3「设备离线」28 条（都已确认过，而设备实际都在线）。全库告警记录 209 条，其中 120 条 `recovered_ts=0`。

**Why:** `reconcile_alert_states()` 是拿 `alert_states` 当入口的，而 `delete_alert_rule()` 当初先 `DELETE FROM alert_states WHERE rule_id=?` 再删规则，记录侧没人收尾；现场这批的状态行早就不存在了，所以启动自愈和 60 秒核对都扫不到，`recovered_ts` 永远停在 0 → 横幅永远挂着（前端「确认」只能一条条点）。

**How to apply:** 判断口径——`alert_records` 里 `recovered_ts=0` 却没有任何 `active=1` 的状态行为它背书，就不该算「进行中」（与设备列表「告警中」标记同源）。2026-10-13 已改，并随 **NMpro_5.14** 打包交付（补丁 `dist\patch\NMpro-patch-NMpro_5.14-20261013-1819.zip`，4 个文件 22.8 MB；安装包 `dist\NMpro_5.14.exe`；快照 `versions\NMpro_5.14\`）：① `delete_alert_rule()` 删状态行前先 `close_alert_states`；② 新增 `MonitorStore._close_orphan_records()`（宽限期 120 秒，避开引擎「先写记录、再写状态行」两步之间被别的监控线程核对误判），由 `reconcile_alert_states()` 一并调用；③ `alert_records(recovered_ts) WHERE recovered_ts=0` 部分索引；④ 告警记录页新增「一键确认」（`ack_alerts(filters)` + `POST /api/monitor/alert-records/ack` 带 `{"filters":{...}}`，按当前筛选跨页确认未确认记录）；⑤ 确认后调 `page_cache_invalidate("home")`，免得多留一分钟缓存。本地临时库 20 项断言 + 另起数据目录起实例在浏览器点过（一次确认 3 条、提示「已确认 3 条告警（admin）」）全通过。现场那 92 条（rule 4/5）要靠下次升级/重启后的自愈清掉，在那之前用告警记录页的「一键确认」先压住（注意默认筛选是最近 7 天，老记录要先把日期放宽）。
