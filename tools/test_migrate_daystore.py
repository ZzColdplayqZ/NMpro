"""迁移脚本自测：造一个「旧库」跑一遍演练/正式/丢日志三种情况，全在临时目录。

    python tools/test_migrate_daystore.py
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from server.database import SCHEMA  # noqa: E402
from server.logcenter import SCHEMA as LOG_SCHEMA  # noqa: E402
from server.rollup import SCHEMA as ROLLUP_SCHEMA  # noqa: E402
from tools import migrate_daystore  # noqa: E402

PASS, FAIL = [], []


def check(name: str, cond: bool, detail: str = "") -> None:
    (PASS if cond else FAIL).append(name)
    print("%s %s%s" % ("[ok]" if cond else "[FAIL]", name,
                       (" -> " + detail) if detail and not cond else ""))


def build_old(path: str, logs: int = 500) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.executescript(ROLLUP_SCHEMA)
    conn.executescript(LOG_SCHEMA)
    with conn:
        conn.executemany(
            "INSERT INTO rules(list_type, pattern, remark) VALUES(?,?,?)",
            [("blacklist", "bad.com", ""), ("whitelist", "ok.com", "")])
        conn.execute("INSERT INTO skip_entries(entry_type, value) VALUES('ip','10.0.0.1')")
        conn.execute("INSERT INTO counters(key, value) VALUES('received', 12345)")
        conn.execute(
            "INSERT INTO log_listeners(name, bind_ip, port) VALUES('l1','0.0.0.0',1514)")
        conn.executemany(
            "INSERT INTO log_records(listener_id, ts, src_ip, message) VALUES(1,?,?,?)",
            [(1700000000 + i, "10.9.9.9", "msg-%d" % i) for i in range(logs)])
        conn.executemany(
            "INSERT INTO illegal_records(src_ip, src_mac, domain, url, visit_ts) "
            "VALUES(?,?,?,?,?)",
            [("10.1.1.%d" % (i % 3), "aa:bb:cc:dd:ee:ff", "x.com",
              "http://x.com/%d" % i, 1700000000 + i) for i in range(300)])
        conn.executemany(
            "INSERT INTO rollup_day(day, records) VALUES(?,?)",
            [("2026-11-15", 100), ("2026-11-16", 200)])
        conn.execute("INSERT INTO rollup_ip_day(day, src_ip, records, last_ts) "
                     "VALUES('2026-11-16','10.1.1.1',5,1700000000)")
        conn.executemany(
            "INSERT INTO rollup_meta(key, value) VALUES(?,?)",
            [("illegal_total", 300), ("illegal_wm", 300), ("illegal_seed", 300),
             ("log_total", 500)])
    conn.close()


def q(path: str, sql: str):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchone()[0]
    finally:
        conn.close()


def main() -> int:
    root = tempfile.mkdtemp(prefix="migrate-test-")
    try:
        # 1) 演练不该动旧库
        p1 = os.path.join(root, "dry.db")
        build_old(p1)
        before = os.path.getsize(p1)
        code = migrate_daystore.main(["migrate", p1])
        check("演练退出码 0", code == 0)
        check("演练不动旧库", os.path.getsize(p1) == before)
        check("演练清理 .new", not os.path.isfile(p1 + ".new"))

        # 2) 正式迁移：保留日志中心明细
        p2 = os.path.join(root, "apply.db")
        build_old(p2)
        code = migrate_daystore.main(["migrate", p2, "--apply"])
        check("正式迁移退出码 0", code == 0, str(code))
        check("非法明细已清空", q(p2, "SELECT COUNT(*) FROM illegal_records") == 0)
        check("规则保留", q(p2, "SELECT COUNT(*) FROM rules") == 2)
        check("跳过项保留", q(p2, "SELECT COUNT(*) FROM skip_entries") == 1)
        check("计数器保留",
              q(p2, "SELECT value FROM counters WHERE key='received'") == 12345)
        check("日志监听保留", q(p2, "SELECT COUNT(*) FROM log_listeners") == 1)
        check("日志明细保留", q(p2, "SELECT COUNT(*) FROM log_records") == 500,
              str(q(p2, "SELECT COUNT(*) FROM log_records")))
        check("按天汇总保留", q(p2, "SELECT COUNT(*) FROM rollup_day") == 2)
        check("历史累计保留",
              q(p2, "SELECT value FROM rollup_meta WHERE key='illegal_total'") == 300)
        check("旧水位已清掉",
              q(p2, "SELECT COUNT(*) FROM rollup_meta "
                    "WHERE key IN ('illegal_wm','illegal_seed')") == 0)
        check("日志汇总键保留",
              q(p2, "SELECT value FROM rollup_meta WHERE key='log_total'") == 500)

        # 3) 明确要求连日志历史一起丢
        p3 = os.path.join(root, "droplogs.db")
        build_old(p3)
        code = migrate_daystore.main(["migrate", p3, "--apply", "--drop-logs"])
        check("丢日志模式退出码 0", code == 0, str(code))
        check("丢日志模式日志为空", q(p3, "SELECT COUNT(*) FROM log_records") == 0)
        check("丢日志模式仍保留配置", q(p3, "SELECT COUNT(*) FROM rules") == 2)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print("\n通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        print("失败：" + "，".join(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
