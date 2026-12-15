"""把旧的 audit.db 换成「明细只留当天」的新库。

做三件事（全部在**停止服务**后执行）：

1. 新建一个空库，带全部表结构（含日志中心、汇总表）；
2. 把旧库的小表搬过去：规则 / 跳过项 / 计数器 / 日志监听配置 / 按天汇总；
   默认**连日志中心历史（log_records）一起保留**——那部分和非法 URL 无关，
   别因为换库把它们误删了；确实要一起清掉时加 ``--drop-logs``。
3. 删掉旧库文件 —— 历史非法明细一并消失（按需求「不备份」）。

用法::

    python tools/migrate_daystore.py D:\\NMpro\\data\\audit.db            # 演练，只看计划
    python tools/migrate_daystore.py D:\\NMpro\\data\\audit.db --apply    # 真正执行
    python tools/migrate_daystore.py D:\\NMpro\\data\\audit.db --apply --drop-logs

``rollup_meta`` 里的 ``illegal_seed`` / ``illegal_wm`` 会被清掉：它们记的是旧库
自增 id 的水位，留着会让新库的记账逻辑以为「已经回填过」，首页趋势就停更了。

搬表走的是 SQLite 的 ``ATTACH`` + ``INSERT ... SELECT``，由数据库自己拷，
不把整表读进 Python 内存（log_records 可能有上千万行）。
"""
from __future__ import annotations

import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server.database import SCHEMA  # noqa: E402
from server.logcenter import SCHEMA as LOG_SCHEMA  # noqa: E402
from server.rollup import SCHEMA as ROLLUP_SCHEMA  # noqa: E402

#: 需要保留的小表（配置 + 轻量汇总），非法明细一律不带
KEEP_TABLES = (
    "rules",
    "skip_entries",
    "counters",
    "log_listeners",
    "rollup_day",
    "rollup_ip_day",
    "rollup_meta",
)

#: 日志中心的明细与汇总记账；默认保留，``--drop-logs`` 时丢掉
LOG_TABLES = ("log_records",)

#: 旧库自增水位，新库必须从 0 开始记账
DROP_META = ("illegal_seed", "illegal_wm")


def columns(conn: sqlite3.Connection, table: str, schema: str = "main") -> list:
    try:
        rows = conn.execute("PRAGMA %s.table_info(%s)" % (schema, table)).fetchall()
    except sqlite3.Error:
        return []
    return [row[1] for row in rows]


def copy_table(conn: sqlite3.Connection, table: str, where: str = "",
               params: tuple = ()) -> int:
    """从挂载的 ``old`` 库整表复制到 ``main``；返回行数（-1 表示旧库没有这张表）。"""
    src_cols = columns(conn, table, "old")
    if not src_cols:
        return -1
    dst_cols = set(columns(conn, table))
    use = [col for col in src_cols if col in dst_cols]
    if not use:
        return 0
    if params:
        count = conn.execute(
            "SELECT COUNT(*) FROM old.%s%s" % (table, where), params).fetchone()[0]
    else:
        count = conn.execute("SELECT COUNT(*) FROM old.%s" % table).fetchone()[0]
    if count:
        col_sql = ", ".join('"%s"' % col for col in use)
        conn.execute(
            "INSERT INTO main.%s (%s) SELECT %s FROM old.%s%s"
            % (table, col_sql, col_sql, table, where),
            params,
        )
    return int(count)


def drop_old(path: str) -> bool:
    for suffix in ("", "-wal", "-shm"):
        try:
            if os.path.isfile(path + suffix):
                os.remove(path + suffix)
        except OSError as exc:
            print("删除 %s%s 失败：%s" % (path, suffix, exc))
            return False
    return True


def main(argv: list) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        print("用法: python tools/migrate_daystore.py <audit.db 路径> [--apply] [--drop-logs]")
        return 2
    path = os.path.abspath(args[0])
    apply = "--apply" in argv
    keep_logs = "--drop-logs" not in argv
    if not os.path.isfile(path):
        print("找不到数据库：%s" % path)
        return 1

    new_path = path + ".new"
    drop_old(new_path)

    size_mb = os.path.getsize(path) / 1024 / 1024
    print("旧库：%s（%.1f MB）" % (path, size_mb))

    conn = sqlite3.connect(new_path, timeout=30.0)
    try:
        conn.executescript(SCHEMA)
        conn.executescript(ROLLUP_SCHEMA)
        conn.executescript(LOG_SCHEMA)
        conn.commit()
        conn.execute("ATTACH DATABASE ? AS old", (path,))
        conn.commit()

        plan = {}
        with conn:
            for table in KEEP_TABLES:
                if table == "rollup_meta":
                    marks = ",".join("?" for _ in DROP_META)
                    n = copy_table(conn, table, " WHERE key NOT IN (%s)" % marks, DROP_META)
                else:
                    n = copy_table(conn, table)
                plan[table] = n
                print("  %-14s %s" % (table, "旧库无此表" if n < 0 else "%d 行" % n))

            for table in LOG_TABLES:
                if not keep_logs:
                    print("  %-14s 按要求丢弃" % table)
                    plan[table] = 0
                    continue
                n = copy_table(conn, table)
                plan[table] = n
                print("  %-14s %s" % (table, "旧库无此表" if n < 0 else "%d 行" % n))

        total = conn.execute("SELECT COUNT(*) FROM old.illegal_records").fetchone()[0] \
            if columns(conn, "illegal_records", "old") else 0
        rules = conn.execute("SELECT COUNT(*) FROM old.rules").fetchone()[0] \
            if columns(conn, "rules", "old") else 0
        logs = plan.get("log_records", 0) if keep_logs else 0
    finally:
        conn.close()

    print("\n将丢弃非法明细 %s 条，保留规则 %s 条、日志明细 %s 条"
          % (format(total, ","), format(rules, ","), format(max(logs, 0), ",")))
    print("新库体积：%.1f MB" % (os.path.getsize(new_path) / 1024 / 1024))

    if not apply:
        print("\n[演练] 未改动任何文件。确认无误后加 --apply 执行。")
        drop_old(new_path)
        return 0

    # 最后一步才动旧库：先确认新库能正常打开、规则条数对得上
    check = sqlite3.connect(new_path)
    try:
        new_rules = check.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
        if rules and new_rules != rules:
            print("校验失败：新库规则条数不一致（%s != %s），已中止，旧库未动。"
                  % (new_rules, rules))
            return 1
        if keep_logs and logs > 0:
            new_logs = check.execute("SELECT COUNT(*) FROM log_records").fetchone()[0]
            if new_logs != logs:
                print("校验失败：新库日志条数不一致（%s != %s），已中止，旧库未动。"
                      % (new_logs, logs))
                return 1
    finally:
        check.close()

    if not drop_old(path):
        print("旧库删除失败，新库保留在 %s，旧库未被替换。" % new_path)
        return 1
    os.replace(new_path, path)
    print("\n完成（%s）：历史非法明细已删除，配置/汇总%s已迁移到新库。"
          % (time.strftime("%Y%m%d%H%M%S"), "与日志明细" if keep_logs else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
