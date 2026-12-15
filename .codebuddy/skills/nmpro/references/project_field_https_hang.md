---
name: 现场 8443 重启后十几分钟“TCP 通但网页不应答”
description: 升级重启后 10.20.1.5:8443 TCP 能连、TLS 握手不回、8080 只回 302，后台进程活；约 15 分钟自愈，库 41.7GB + WAL 9.96GB 是根子
type: project
---

2026-10-20 17:10 现场装完 5.23 补丁重启（`D:\NMpro\NMpro.exe --headless`，PID 4908），17:11–17:25 用户报「8443 没响应，但后台在」。实测：

- 从公司网段：`Test-NetConnection 10.20.1.5:8443` 为 True，但 `curl -k` 总超时、`time_appconnect=0`（TLS 握手没完成）；`netstat` 里 8443 有 19 条 `CLOSE_WAIT` + 1 条 `ESTABLISHED`，都是 10.21.206.25
- 同一进程的 8080 秒回 `302`（跳转到 https），所以「后台在」不是错觉
- 服务器本机 `curl -k https://127.0.0.1:8443/` **秒回 200**（0.06s）→ 服务本身没坏，卡的是从外部进来的那条链路
- 进程 `StartTime=17:10:59`，10 分钟烧了 130s CPU、WorkingSet 约 100MB、40 线程全是 `Wait/UserRequest`（没有死循环占 GIL）
- 约 17:25 自行恢复：首次连接 TLS 握手 3.05s，之后稳定 0.02s、HTTP 200

真正的雷在库上：`D:\NMpro\data\audit.db` **41.7GB**、`audit.db-wal` **9.96GB 且不回落**（`wal_autocheckpoint` 早已失效，checkpoint 长期做不完）。重启后进程要先收拾这个量级的 WAL/索引，期间 8443 的 accept 队列积压、握手排不上队；8080 只有跳转逻辑不碰库，所以还能应答。

**Why:** 现象很像「补丁把网站改坏了」，但补丁只动了 `server/units.py`，且同进程的 8080 正常、本机回环正常 —— 这条对照能立刻把责任从「代码」挪到「启动期重活」。

**How to apply:** 再遇到「页面打不开但进程在」，按顺序做三件事：① SSH 上服务器本机 `curl -k https://127.0.0.1:8443/`（回环通=程序没坏）；② `curl http://<ip>:8080/` 看是否只回 302（能回=进程活）；③ `netstat -ano | findstr :8443` 数 CLOSE_WAIT、看进程 StartTime 与 CPU 累计。是启动期就等，别急着重启 —— 越重启越久。要根治得先瘦库：清历史/采样、把 WAL checkpoint 掉（停程序后 `PRAGMA wal_checkpoint(TRUNCATE)`），并在重启前避开数据写入高峰。

**2026-10-21 已根治一轮：** WAL 先 `checkpoint(TRUNCATE)` 回收到 0，再按「日志 3 天 / 采样 raw 7 天（更早的 raw 聚成 hour1）/ 非法记录 15 天」删数据并 `VACUUM INTO` 重建，库 41.68GB → **21.44GB**（16 个索引在新库重建，`integrity_check=ok`），旧库留作 `D:\NMpro\data\audit.db.old-20261021`。保留策略已落到 `config.json`：`logcenter.retention_days=3`（原值其实是 **2**，被我按用户选的 3 天设成 3）、`monitor.retention_raw_days=7`、`monitor.retention_min_days=7`、`audit.retention_days=15`。

**这台机器的磁盘只有 13–15MB/s**：删 4000 万行耗时 40 分钟、`VACUUM INTO` 21GB 用了 27 分钟、`integrity_check` 44 分钟、16 个索引每个约 220 秒，整轮停机近 5 小时。下次估时按 15MB/s 算，别按 SSD 估。

**2026-11-10 查明这 15MB/s 的来历（只读探测，未改现场）**：用户问「服务器磁盘、ESXi 上搭的，为什么只有 15MB/s」。实测：① `Get-PhysicalDisk` 报 `VMware Virtual disk / MediaType=HDD / BusType=SAS`，1224GB 单块虚拟盘上分了 C(99GB)、D(1120GB) 两个卷；② SCSI 控制器是 **LSI Adapter SAS 3000 series (1068)**，不是 VMware Paravirtual (PVSCSI)，队列深度只有 32；③ 磁盘计数器 `Avg. Disk sec/Read = 8.3ms`、348 reads/s、3.3MB/s —— **8.3ms 随机读延迟是机械盘特征**（SSD 0.1–0.5ms）；④ **VMware Tools 没装**（`vmtoolsd` 进程与 VMTools 服务都不存在）；⑤ Windows Defender 实时保护开着且 **D:\NMpro 没有任何排除项**；⑥ NTFS 簇 4KB、16GB 内存空闲 13.4GB（内存不是瓶颈）。
结论：15MB/s 不是"磁盘顺序带宽"，而是 **SQLite 单线程小块随机 IO 在机械盘上的有效吞吐**（VACUUM 还要额外重建 16 个索引，混合读写磁头寻道）。真要提速只有两条：给这台 VM 挂一块 SSD datastore 的虚拟盘把 `D:\NMpro\data` 迁过去（比任何代码优化都值），或在 ESXi 侧换 PVSCSI + 确认 datastore 介质类型与快照链。Windows 侧零成本的两件事：给 `D:\NMpro\data` 加 Defender 排除、装 VMware Tools。

**教训：** 批量删之前 `DROP INDEX` 是快的（16 个索引 1 小时），但删完不要再用 `SELECT count(*)` 核对 —— 索引没了会全表扫 41GB（两条 count 白花 12 分钟），改用 `SELECT changes()` 或直接看 `VACUUM` 后的行数。
