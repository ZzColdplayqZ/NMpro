---
name: 2026-10-22 现场瘫痪：清理脚本 drop 索引后没恢复
description: 清理脚本 _nm_clean2.ps1 先 DROP 原库 16 个索引、再在新库重建，新库唯一索引撞重复失败后原库索引永久丢失，导致 22GB 库全表扫描、页面瘫痪；修复手法与脚本缺陷
type: project
---

2026-10-22 上午现场 8443 瘫痪的直接原因不是程序 bug，而是**昨晚的清理任务留下了"原库无索引"的状态**。

## 事情经过

`D:\NMpro\data\cleanup.log`（清理脚本是 `_nm_clean2.ps1`，由一次性计划任务 `\NMclean` 在 10-21 23:59 启动，脚本被放在 `C:\Windows\Temp\nm_clean2.ps1`）：

1. `[23:59:28] collected 16 index ddl` → 把 `metric_samples` / `log_records` / `illegal_records` 的 **16 个索引从原库 DROP**（脚本注释：删索引后批量删除快很多）
2. 删旧数据 → `VACUUM INTO audit_vac.db`
3. `[00:55:27] create index rc=19 UNIQUE constraint failed: metric_samples(device_id, metric_id, res, ts)` → 新库重建索引时唯一索引失败
4. `catch` 里**只关闭连接，不恢复原库索引**，任务 `FAILED` 收场

从 23:59 到 10:58 修复完，整整 11 小时，`audit.db` 里这三张大表一张索引都没有（`log_records` 790 万行、`illegal_records` 919 万行、`metric_samples` 878 万行，库 22GB，磁盘只有 15MB/s）。所有查询退化成全表扫 → CPU 2.8 核、磁盘队列 17、页面 10 秒超时。代码里 `INDEXED BY idx_records_src_ip_domain_ts` 这类硬引用在索引缺失时还会直接报错。

## 重复数据怎么来的

DROP 索引（23:59）到 VACUUM 完成（00:49）这 50 分钟，程序一直在写 raw 采样点，**没有唯一约束拦着**，同一 `(device_id, metric_id, res, ts)` 被写了多次。实测清理前 1241 组重复、多出 1907 行（全是 `res=hour1`），这就是新库 `CREATE UNIQUE INDEX` 失败的根因。**只要"先删索引后导数"的流程不变，这个失败是必然而非偶然。**

## 这次的修复手法（可复用）

1. 停实例 → 用 `winsqlite3.dll` + C# `sqlite3_exec` 直连 `audit.db`（现场没装 sqlite3 客户端，这是唯一可用的 SQL 通道）
2. 逐个 `CREATE INDEX IF NOT EXISTS` 重建（22GB 库、15MB/s 慢盘，单个索引 4 分钟左右；已有索引 0 秒跳过）
3. 去重：`DELETE FROM metric_samples WHERE rowid NOT IN (SELECT MIN(rowid) ... GROUP BY device_id, metric_id, res, ts)`（878 万行，28.7 秒）
4. `DROP INDEX` + `CREATE UNIQUE INDEX`（16.3 秒）
5. 启动实例

## 踩过的坑

- **`Start-Process` 起的后台 PowerShell 会随 SSH 会话关闭被杀**，长任务必须走 `schtasks /run`（SYSTEM 身份）或同步 `exec_command` 等待，别用 `Start-Process -WindowStyle Hidden`
- **`-EncodedCommand` 的内容超过 8191 字符（cmd 行上限）会静默失败**，输出空、0.2 秒返回。长脚本要先 sftp 上传成 `.ps1` 再 `-File` 执行
- 进程"看起来在初始化"不一定在干活：比对 10 秒内 `CPU` 增量和 `audit.db/-wal` 的 mtime，都不动就是卡死了，别傻等

## 已修（2026-10-22 11:06）

`_nm_clean2.ps1` + `_step3c_run.py` + `_step3d_finish.py` 已改掉三处，并用缩微库实测过：

- **新库建索引前去重**（`DELETE ... WHERE rowid NOT IN (SELECT MAX(rowid) ... GROUP BY ...)`）。用 `MAX(rowid)` 而不是 `MIN`，因为 `INSERT OR REPLACE` 语义是后写生效。实测：库里有重复 + `sqlite_master` 里是 `CREATE UNIQUE INDEX`（用 `PRAGMA writable_schema` 复刻现场），去重后 5 个索引全部建成。
- **catch 里用 `$indexDdl` 回滚原库索引**，唯一索引撞重复时先去重再重试。实测：`-Out` 指向不存在目录让 VACUUM 失败，日志出现 `restore original db indexes (5)` → 唯一索引 `rc=19` → `dedupe for restore` → 重试成功 → `total indexes = 5`。
- **失败时删掉无效的 `$Out`**，不再留十几 GB 残骸。
- 成功时写 `cleanup.ok` 标记；`_step3d_finish.py` 换库前先查这个标记，没有就拒绝换库。换库本身改成 `Move-Item` + `try/catch` 回滚，不会再出现"原库改名成功、新库改名失败、audit.db 直接消失"。

另外：

- `_step3c_run.py` 建任务改成 `/st 00:00 /sd 2000/01/01`（下次运行时间 N/A，永不自动触发），watch 到 `__DONE__` 后自动删任务。**原来写 `/st 23:59` 是 10-21 那次半夜二次触发的直接原因**，而当时实例没停，DROP 索引后的写入才产生重复键。
- 现场 `C:\Windows\Temp\nm_clean2.ps1` 已换成修复版，旧链路 `nm_clean.ps1` / `nm_clean_launch.ps1` 和残留的 `NMclean` 计划任务已删除；本地 `_step3_clean.py` / `_nm_clean.ps1` / `_nm_clean_launch.ps1` 已标废弃。

## 下次跑清理前仍要确认

- 实例必须真的停了（`_step3b_kill.py` 之后 `tasklist` 要看不到 NMpro.exe）。修复只保证"出错不会丢索引"，不保证"没停实例也不会产生重复"。
- 换库后用 `_step3e_verify.py` / `_step3f_verify2.py` 复核索引数和大表行数。
