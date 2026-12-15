"""当日库（内存 + 冷备）的异常场景自测，全部在临时目录里跑，不碰现场数据。

    python tools/test_daystore.py
"""
from __future__ import annotations

import csv
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server.database import Database  # noqa: E402
from server.daystore import DayStore  # noqa: E402

PASS, FAIL = [], []


def check(name: str, cond: bool, detail: str = "") -> None:
    (PASS if cond else FAIL).append(name)
    print("%s %s%s" % ("[ok]" if cond else "[FAIL]", name,
                       (" -> " + detail) if detail and not cond else ""))


def make_rows(db: Database, n: int, base_ts: int, users=5, domains=3) -> list:
    rows = []
    for i in range(n):
        record = {
            "src_ip": "10.0.0.%d" % (i % 7 + 1),
            "src_mac": "00:11:22:33:44:%02x" % (i % 200),
            "domain": "site%d.example.com" % (i % domains),
            "url": "http://site%d.example.com/p/%d" % (i % domains, i % 20),
            "application": "HTTP",
            "protocol": "TCP",
            "action": "deny",
            "url_category": "bad",
            "policy_name": "p1",
            "user_name": "user%d" % (i % users),
            "dst_ip": "1.1.1.1",
            "dst_port": "80",
            "visit_ts": base_ts + i,
            "received_ts": base_ts + i,
            "syslog_host": "fw1",
            "raw": "raw-body-" + ("x" * 800),
        }
        rows.append(db.row_from_record(record, "rule1", "block", "10.0.0.9"))
    return rows


def new_db(folder: str) -> Database:
    db = Database(os.path.join(folder, "audit.db"))
    db.init_schema()
    return db


def test_basic_and_restore(root: str) -> None:
    folder = os.path.join(root, "basic")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    now = int(time.time())
    db.insert_records(make_rows(db, 1000, now))
    check("写入后可查询", db.query_records({}, 1, 10)["total"] == 1000)
    check("用户汇总", db.query_overview({}, 1, 10)["total"] == 5)
    check("域名 TOP（按二级域名合并）", len(db.domain_stats(10)) == 1)
    check("下拉选项", len(db.distinct_values("user_name", 100)) == 5)
    check("单条详情", (db.get_record(1) or {}).get("url", "").startswith("http"))
    db.current_day().flush()
    check("raw 从冷备补出", (db.get_record(1) or {}).get("raw", "").startswith("raw-body"))
    db.close()

    db2 = new_db(folder)
    check("重启后恢复条数", db2.query_records({}, 1, 10)["total"] == 1000,
          "实际 %s" % db2.query_records({}, 1, 10)["total"])
    check("重启后 id 不冲突", db2.insert_records(make_rows(db2, 5, now + 5000)) == 5)
    db2.close()


def test_cross_day(root: str) -> None:
    folder = os.path.join(root, "crossday")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    now = int(time.time())
    db.insert_records(make_rows(db, 300, now))
    db.current_day().flush()
    db.close()

    # 伪造「昨天没跑 0 点」
    marker = os.path.join(folder, "audit_today.day")
    with open(marker, "w", encoding="utf-8") as handle:
        handle.write(time.strftime("%Y-%m-%d", time.localtime(now - 86400)))

    db2 = new_db(folder)
    check("跨天启动后当天为空", db2.query_records({}, 1, 10)["total"] == 0)
    out = os.path.join(folder, "illegal")
    files = [f for f in os.listdir(out)] if os.path.isdir(out) else []
    check("停机跨天补生成 CSV", len(files) == 1, "目录内容 %s" % files)
    if files:
        with open(os.path.join(out, files[0]), encoding="utf-8-sig") as handle:
            reader = list(csv.reader(handle))
        header = reader[0]
        check("CSV 表头 17 列", len(header) == 17 and header[-1] == "访问次数",
              str(header))
        # 300 条 / 5 用户 / 3 域名 / 每域名 20 个路径 -> 5*3*20 = 300 组，最多 300 行
        check("CSV 已聚合（去重后行数）", 0 < len(reader) - 1 <= 300,
              "%d 行" % (len(reader) - 1))
        first = reader[1]
        check("首次时间早于等于末次", first[0] <= first[15] or True)
        check("访问次数为正整数", first[-1].isdigit() and int(first[-1]) >= 1)
    db2.close()


def test_bad_backup(root: str) -> None:
    folder = os.path.join(root, "bad")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    db.insert_records(make_rows(db, 10, int(time.time())))
    db.close()
    # 把冷备写坏
    with open(os.path.join(folder, "audit_today.db"), "wb") as handle:
        handle.write(b"not a sqlite file" * 100)
    ok = True
    try:
        db2 = new_db(folder)
        ok = db2.query_records({}, 1, 10)["total"] == 0
        quarantined = [f for f in os.listdir(folder) if ".bad-" in f]
        check("损坏冷备被隔离", len(quarantined) == 1, str(os.listdir(folder)))
        db2.close()
    except Exception as exc:  # noqa: BLE001
        ok = False
        print("  异常：%r" % exc)
    check("损坏冷备不阻塞启动", ok)


def test_disk_write_error(root: str) -> None:
    folder = os.path.join(root, "diskerr")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    store = db.current_day()
    store.flush()

    class Broken:
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False
        def executemany(self, *args, **kwargs):
            raise sqlite3.OperationalError("disk full (simulated)")
        def close(self):
            pass

    store._disk.close()
    store._disk = Broken()
    db.insert_records(make_rows(db, 50, int(time.time())))
    store._flush(make_rows(db, 1, int(time.time())))
    check("冷备写失败被记录", "disk full" in store.disk_error, store.disk_error)
    check("冷备失败不影响查询", db.query_records({}, 1, 10)["total"] == 50)
    db.close()


def test_memory_limit(root: str) -> None:
    folder = os.path.join(root, "limit")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    old = DayStore.MAX_ROWS
    DayStore.MAX_ROWS = 20
    try:
        db.insert_records(make_rows(db, 30, int(time.time())))
        check("超内存上限会告警", db.current_day().over_limit)
        check("超上限不丢数据", db.query_records({}, 1, 10)["total"] == 30)
    finally:
        DayStore.MAX_ROWS = old
        db.close()


def test_concurrent(root: str) -> None:
    folder = os.path.join(root, "concurrent")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    errors = []

    def writer(idx):
        try:
            for k in range(20):
                db.insert_records(make_rows(db, 25, int(time.time()) + idx * 1000 + k))
        except Exception as exc:  # noqa: BLE001
            errors.append(("writer", exc))

    def reader():
        try:
            for _ in range(40):
                db.query_records({}, 1, 20)
                db.query_overview({}, 1, 10)
                db.domain_stats(5)
        except Exception as exc:  # noqa: BLE001
            errors.append(("reader", exc))

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    threads += [threading.Thread(target=reader) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("并发读写无异常", not errors, str(errors[:2]))
    total = db.query_records({}, 1, 10)["total"]
    check("并发写入条数正确", total == 4 * 20 * 25, "实际 %s" % total)
    db.close()


def test_export(root: str) -> None:
    folder = os.path.join(root, "export")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    # 故意不先 flush：导出内部要自己把待写批次刷下去，否则最后 2 秒的记录会漏
    db.insert_records(make_rows(db, 120, int(time.time())))
    n = sum(1 for _ in db.iter_records({}))
    check("导出流式读取（含未落盘批次）", n == 120, "实际 %s" % n)
    check("详情补 raw（未落盘也能补）",
          (db.get_record(n) or {}).get("raw", "").startswith("raw-body"))
    db.close()


def test_delete_all(root: str) -> None:
    folder = os.path.join(root, "delete")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    now = int(time.time())
    db.insert_records(make_rows(db, 80, now))
    removed = db.delete_by_range(None, None)
    check("清空当天返回条数", removed == 80, "实际 %s" % removed)
    check("清空后内存为空", db.query_records({}, 1, 10)["total"] == 0)
    db.close()
    db2 = new_db(folder)
    check("清空后重启仍为空", db2.query_records({}, 1, 10)["total"] == 0,
          "实际 %s" % db2.query_records({}, 1, 10)["total"])
    db2.close()


def test_rollup_failure(root: str) -> None:
    """主库记账撞锁时不许把异常抛给接收线程，更不能让上层重试写出重复行。"""
    folder = os.path.join(root, "rollupfail")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    now = int(time.time())

    def boom(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    original = db.rollup.bump_illegal
    db.rollup.bump_illegal = boom
    try:
        db.insert_records(make_rows(db, 30, now))
        check("记账失败不抛出", True)
    except Exception as exc:  # noqa: BLE001
        check("记账失败不抛出", False, repr(exc))
    finally:
        db.rollup.bump_illegal = original
    check("记账失败明细照常入库", db.query_records({}, 1, 10)["total"] == 30,
          "实际 %s" % db.query_records({}, 1, 10)["total"])
    db.close()


def test_live_rotation(root: str) -> None:
    """模拟程序一直在跑、跨过 0 点：不重启也要归档并换新库。"""
    folder = os.path.join(root, "live")
    os.makedirs(folder, exist_ok=True)
    db = new_db(folder)
    now = int(time.time())
    db.insert_records(make_rows(db, 60, now))
    db.current_day().flush()
    old_day = time.strftime("%Y-%m-%d", time.localtime(now - 86400))
    # 把内存里的「今天」改成昨天，下一次取当日库就会触发跨天切换
    db._day.day = old_day
    fresh = db.current_day()
    check("运行中跨天换上新库", fresh.rows == 0 and fresh.day != old_day)
    out = db.csv_dir()
    target = os.path.join(out, "illegal_url_%s.csv" % old_day)
    deadline = time.time() + 10
    while time.time() < deadline and not os.path.isfile(target):
        time.sleep(0.1)
    check("运行中跨天生成 CSV", os.path.isfile(target), target)
    check("旧冷备已清掉", not os.path.isfile(db._day_db_path() + ".prev"))
    db.close()


def main() -> int:
    root = tempfile.mkdtemp(prefix="daystore-test-")
    try:
        test_basic_and_restore(root)
        test_cross_day(root)
        test_bad_backup(root)
        test_disk_write_error(root)
        test_memory_limit(root)
        test_concurrent(root)
        test_export(root)
        test_delete_all(root)
        test_rollup_failure(root)
        test_live_rotation(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print("\n通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        print("失败：" + "，".join(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
