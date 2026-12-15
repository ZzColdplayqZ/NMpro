"""把设备监控相关的表从 ``audit.db`` 搬到独立的 ``devices.db``（5.25 起）。

为什么拆：日志的 ``GROUP BY src_ip`` 要扫上千万行、现场八十秒起步，而设备页面的
统计和它抢的是同一个 SQLite 文件、同一把重查询闸门，于是设备页面跟着一起转圈。
拆成两个文件后，两边读写互不影响（闸门也按库各一把，见 :mod:`server.heavy`）。

迁移原则：

- **先写临时文件，最后改名**：``devices.db.migrating`` 全部写完才 ``os.replace``
  成 ``devices.db``。中途断电/失败，下次启动重来，不会留下半套数据。
- **原表留在 audit.db**：只复制不删除。真出问题，删掉 ``devices.db`` 换回旧程序，
  设备数据一行没少。等观察几天确认无误，再单独做清理 + ``VACUUM``。
- **失败就回退**：返回 ``ok=False``，调用方继续用原来的单库模式，下次启动再试。

复制大表（现场 ``metric_samples`` 三千多万行）时先删索引、分批按 ``rowid`` 走，
复制完再按原 SCHEMA 重建索引，比带索引逐行插入快好几倍，也不会让内存事务失控。
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import time

from .database import Database
from .monitor_store import MonitorStore
from .nac_store import NacStore
from .notify_tasks import NotifyStore

# 归属设备库的表：设备清单、分组、指标模板/采样点、告警、NAC、通知任务。
# 注意 ``alerts`` 相关的三张表跟着设备库走 —— 日志告警也写这几张表，但它读写的是
# 同一个 MonitorStore 连接，不会跨库。
DEVICE_TABLES = (
    "item_groups",
    "devices",
    "servers",
    "metric_templates",
    "template_metrics",
    "device_metrics",
    "metric_samples",
    "server_samples",
    "var_mappings",
    "alert_rules",
    "alert_states",
    "alert_records",
    "conn_devs",
    "conn_items",
    "nac_accounts",
    "nac_templates",
    "nac_records",
    "nac_tasks",
    "notify_tasks",
)

# 每批复制多少行。太大容易把内存事务撑爆，太小又慢。
BATCH_ROWS = 200_000


def _log_writer(log_path: str, logger=None):
    """迁移发生在 web 启动之前，页面上看不到，所以同时写文件一份。"""
    def write(text: str) -> None:
        line = "%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text)
        try:
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass
        if logger is not None:
            try:
                logger(text)
            except Exception:
                pass
    return write


def _table_exists(conn: sqlite3.Connection, name: str, schema: str = "main") -> bool:
    row = conn.execute(
        "SELECT 1 FROM %s.sqlite_master WHERE type='table' AND name=?" % schema, (name,)
    ).fetchone()
    return bool(row)


def _columns(conn: sqlite3.Connection, table: str, schema: str = "main") -> list:
    try:
        rows = conn.execute('PRAGMA %s.table_info("%s")' % (schema, table)).fetchall()
    except sqlite3.Error:
        return []
    return [row[1] for row in rows]


def _copy_table(conn: sqlite3.Connection, table: str, write) -> int:
    """按 rowid 分批把 ``olddb.<table>`` 复制到主库（``main``，即新设备库）。

    进度分母用 ``MAX(rowid)`` 而不是 ``COUNT(*)``：三千多万行整表数一遍要几十秒到
    几分钟，纯粹为了日志里的百分比不值当；rowid 上限走 B 树最右端点，是瞬时的。
    """
    src_cols = _columns(conn, table, "olddb")
    dst_cols = _columns(conn, table, "main")
    if not src_cols or not dst_cols:
        return 0
    # 老库可能少了后加的列：只复制两边都有的，缺的列走默认值
    cols = [name for name in src_cols if name in dst_cols]
    if not cols:
        return 0
    col_list = ",".join('"%s"' % name for name in cols)

    max_rowid = conn.execute('SELECT MAX(rowid) FROM olddb."%s"' % table).fetchone()[0]
    if not max_rowid:
        write("  %s：空表，跳过" % table)
        return 0
    max_rowid = int(max_rowid)

    done = 0
    last_pct = -10
    began = time.time()
    pos = 0
    while pos < max_rowid:
        upper = pos + BATCH_ROWS
        cur = conn.execute(
            'INSERT INTO main."%s" (%s) SELECT %s FROM olddb."%s" '
            "WHERE rowid > ? AND rowid <= ?" % (table, col_list, col_list, table),
            (pos, upper),
        )
        conn.commit()
        done += cur.rowcount or 0
        pos = upper
        pct = min(100, int(pos * 100 / max_rowid))
        if pct >= last_pct + 10:
            last_pct = pct - pct % 10
            write("  %s：%d%%（%d 行）" % (table, last_pct, done))
    cost = time.time() - began
    write("  %s：完成 %d 行，用时 %.1f 秒" % (table, done, cost))
    return done


def _collect_indexes(conn: sqlite3.Connection) -> list:
    """记下所有显式索引的建表语句，供复制完原样重建。

    不能只重放各 store 的 SCHEMA —— ``_migrate()`` 里补的索引（例如
    ``idx_alert_kind_dev``）不在 SCHEMA 里，漏掉就等于迁移后少索引。
    """
    items = []
    tables = [
        row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    ]
    for table in tables:
        try:
            rows = conn.execute('PRAGMA index_list("%s")' % table).fetchall()
        except sqlite3.Error:
            continue
        for row in rows:
            name = row[1]
            try:
                found = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type='index' AND name=?", (name,)
                ).fetchone()
            except sqlite3.Error:
                continue
            # UNIQUE 约束自动生成的索引 sql 为 NULL，建表语句里已经包含，不用管
            if not found or not found[0]:
                continue
            items.append({"name": name, "table": table, "sql": found[0]})
    return items


def _index_columns(conn: sqlite3.Connection, name: str) -> list:
    try:
        rows = conn.execute('PRAGMA index_info("%s")' % name).fetchall()
    except sqlite3.Error:
        return []
    return [row[2] for row in rows if row[2]]


def _rebuild_indexes(conn: sqlite3.Connection, indexes: list, write) -> None:
    """重建索引；UNIQUE 撞重复行时先去重再建。

    现场 2026-10-22 出过索引被删后没恢复的事故，那之后手工补的数可能留下重复行。
    这种库如果直接建 UNIQUE 索引会整段迁移失败、退回单库，而少一个索引的代价
    远小于「永远拆不出来」，所以这里去重后重试一次，并把删掉的行数写进日志。
    """
    for item in indexes:
        try:
            conn.execute(item["sql"])
            continue
        except sqlite3.IntegrityError as exc:
            cols = _index_columns(conn, item["name"])
            if not cols:
                write("  索引 %s 重建失败，先跳过：%s" % (item["name"], exc))
                continue
            col_list = ",".join('"%s"' % name for name in cols)
            try:
                cur = conn.execute(
                    'DELETE FROM "%s" WHERE rowid NOT IN '
                    '(SELECT MAX(rowid) FROM "%s" GROUP BY %s)'
                    % (item["table"], item["table"], col_list)
                )
                conn.commit()
                conn.execute(item["sql"])
                write("  索引 %s：去重删除 %d 行后重建成功"
                      % (item["name"], cur.rowcount or 0))
            except sqlite3.Error as exc2:
                write("  索引 %s 重建失败，先跳过：%s" % (item["name"], exc2))
    conn.commit()


def migrate_if_needed(audit_path: str, devices_path: str, secret: str = "",
                      logger=None) -> dict:
    """需要时把设备表搬到新库。

    返回 ``{"ok": True/False, "migrated": bool, "reason": str, ...}``。
    ``ok=False`` 时调用方应当继续使用 ``audit.db``（回退到单库模式）。
    """
    if os.path.isfile(devices_path):
        return {"ok": True, "migrated": False, "reason": "设备库已存在"}
    if not os.path.isfile(audit_path):
        return {"ok": True, "migrated": False, "reason": "还没有数据库，按新装处理"}

    log_path = os.path.join(os.path.dirname(devices_path) or ".", "split_db.log")
    write = _log_writer(log_path, logger)
    tmp_path = devices_path + ".migrating"

    # 上次迁移失败的残留，先清掉
    for suffix in ("", "-wal", "-shm"):
        try:
            os.remove(tmp_path + suffix)
        except OSError:
            pass

    began = time.time()
    write("开始拆分设备库 -> %s" % devices_path)

    # 设备表全量复制等于在同一个盘上再写一份，磁盘不够中途失败更麻烦：
    # 先在动手前看余量，明显不够就直接跳过、下次启动再试。
    try:
        free = shutil.disk_usage(os.path.dirname(devices_path) or ".").free
        write("数据目录剩余空间 %.1f GB" % (free / 1073741824.0))
        if free < 2 * 1024 ** 3:
            write("剩余空间不足 2GB，本次不拆库（下次启动会再试）")
            return {"ok": False, "migrated": False, "error": "磁盘剩余不足 2GB"}
    except OSError as exc:
        write("读取磁盘余量失败（继续迁移）：%s" % exc)

    src = None
    dst_db = None
    try:
        # 先把旧库的 WAL 合并回主文件：现场 WAL 有两三个 GB，不合并的话每一页
        # 读取都要先过大日志，迁移会慢一倍以上。
        src = sqlite3.connect(audit_path, timeout=30.0)
        src.row_factory = sqlite3.Row
        try:
            src.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            write("旧库 WAL 已合并")
        except sqlite3.Error as exc:
            write("旧库 WAL 合并失败（不影响迁移）：%s" % exc)

        if not _table_exists(src, "devices"):
            write("老库里没有设备表，按全新安装处理（空库由启动流程自己建）")
            src.close()
            src = None
            return {"ok": True, "migrated": False, "reason": "老库无设备表"}

        # 建临时库：用 Database 打开一次以复用各 store 的建表/补列逻辑，
        # 随后立刻切成 MEMORY 日志模式 —— 迁移是「一次性重写」，不需要 WAL，
        # 而且能避免几千万行复制把 WAL 撑到几个 GB。
        dst_db = Database(tmp_path)
        conn = dst_db.connect()
        conn.execute("PRAGMA journal_mode=MEMORY")
        conn.execute("PRAGMA synchronous=OFF")
        # 复制期间把页缓存调到 128MB，少跑几趟磁盘（现场机械盘只有十几 MB/s）
        conn.execute("PRAGMA cache_size=-131072")

        MonitorStore(dst_db, secret).init_schema()
        NacStore(dst_db, secret).init_schema()
        NotifyStore(dst_db).init_schema()
        write("临时库表结构已就绪")

        # init_schema 会写入内置模板/映射；这里要按老库的数据整体覆盖，先清空
        for table in DEVICE_TABLES:
            if _table_exists(conn, table):
                conn.execute('DELETE FROM "%s"' % table)
        conn.commit()

        # 先记下所有索引的建表语句、再删掉：带索引灌几千万行，等于每行多写三棵 B 树
        indexes = _collect_indexes(conn)
        for item in indexes:
            conn.execute('DROP INDEX IF EXISTS "%s"' % item["name"])
        conn.commit()

        # 主库就是这个临时库，旧库挂成 olddb 只读地复制过来
        conn.execute("ATTACH DATABASE ? AS olddb", (audit_path,))

        present = [t for t in DEVICE_TABLES if _table_exists(conn, t, "olddb")]
        write("待复制 %d 张表（行数按 rowid 上界估算，不为统计再扫一遍）" % len(present))

        copied = 0
        for index, table in enumerate(DEVICE_TABLES, 1):
            if table not in present:
                continue
            if not _table_exists(conn, table):
                write("  跳过 %s（新库没有这张表）" % table)
                continue
            write("[%d/%d] %s" % (index, len(DEVICE_TABLES), table))
            copied += _copy_table(conn, table, write)

        conn.execute("DETACH DATABASE olddb")
        conn.commit()

        # 重建索引与统计信息
        _rebuild_indexes(conn, indexes, write)
        try:
            conn.execute("ANALYZE")
            conn.commit()
        except sqlite3.Error:
            pass

        # 老库某些表本来就是空的（例如新建的 NAC 模板），补一遍内置数据
        try:
            MonitorStore(dst_db, secret).seed_defaults()
            NacStore(dst_db, secret).seed_templates()
        except Exception as exc:
            write("补内置数据失败（不影响主流程）：%s" % exc)

        dst_db.close()
        dst_db = None
        src.close()
        src = None

        if os.path.isfile(devices_path):
            os.remove(devices_path)
        os.replace(tmp_path, devices_path)
        cost = time.time() - began
        write("迁移完成：%d 行，用时 %.1f 秒" % (copied, cost))
        return {"ok": True, "migrated": True, "rows": copied, "seconds": round(cost, 1)}
    except Exception as exc:
        write("迁移失败，继续使用单库模式：%s" % exc)
        try:
            if dst_db is not None:
                dst_db.close()
        except Exception:
            pass
        try:
            if src is not None:
                src.close()
        except Exception:
            pass
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(tmp_path + suffix)
            except OSError:
                pass
        return {"ok": False, "migrated": False, "error": str(exc)}
