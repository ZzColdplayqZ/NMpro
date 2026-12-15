"""当日非法记录：内存库当主库，磁盘当冷备（最多落后 2 秒）。

查询全走内存 SQLite，不再受机械盘随机 IO 拖累；写入同时异步落 `audit_today.db`，
重启时整表搬回内存。跨天由 dayarchive 聚合成 CSV 后丢弃。历史数字仍由 rollup_day
维护，本模块只管当天明细。

线程模型：内存库单连接 + RLock 串行化（操作是微秒级，比共享缓存的表锁简单可靠）；
磁盘库由独立写线程独占。
"""
from __future__ import annotations

import os
import queue
import sqlite3
import threading
import time

RECORD_COLUMNS = (
    "src_ip", "src_mac", "domain", "url", "application", "protocol", "action",
    "url_category", "policy_name", "user_name", "dst_ip", "dst_port",
    "matched_rule", "report_mode", "visit_ts", "received_ts",
    "syslog_host", "sender_ip", "raw",
)

RAW_INDEX = len(RECORD_COLUMNS) - 1

INSERT_SQL = (
    "INSERT INTO illegal_records ("
    + ", ".join(RECORD_COLUMNS)
    + ") VALUES ("
    + ", ".join("?" for _ in RECORD_COLUMNS)
    + ")"
)

DAY_SCHEMA = """
CREATE TABLE IF NOT EXISTS illegal_records (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    src_ip        TEXT NOT NULL DEFAULT '',
    src_mac       TEXT NOT NULL DEFAULT '',
    domain        TEXT NOT NULL DEFAULT '',
    url           TEXT NOT NULL DEFAULT '',
    application   TEXT NOT NULL DEFAULT '',
    protocol      TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL DEFAULT '',
    url_category  TEXT NOT NULL DEFAULT '',
    policy_name   TEXT NOT NULL DEFAULT '',
    user_name     TEXT NOT NULL DEFAULT '',
    dst_ip        TEXT NOT NULL DEFAULT '',
    dst_port      TEXT NOT NULL DEFAULT '',
    matched_rule  TEXT NOT NULL DEFAULT '',
    report_mode   TEXT NOT NULL DEFAULT '',
    visit_ts      INTEGER NOT NULL DEFAULT 0,
    received_ts   INTEGER NOT NULL DEFAULT 0,
    syslog_host   TEXT NOT NULL DEFAULT '',
    sender_ip     TEXT NOT NULL DEFAULT '',
    raw           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_records_visit_ts
    ON illegal_records(visit_ts);
CREATE INDEX IF NOT EXISTS idx_records_user_ts
    ON illegal_records(user_name, visit_ts);
CREATE INDEX IF NOT EXISTS idx_records_src_ip_ts
    ON illegal_records(src_ip, visit_ts);
CREATE INDEX IF NOT EXISTS idx_records_domain_ts
    ON illegal_records(domain, visit_ts);
CREATE INDEX IF NOT EXISTS idx_records_src_ip_domain_ts
    ON illegal_records(src_ip, domain, visit_ts);
CREATE INDEX IF NOT EXISTS idx_records_src_ip_mac_ts
    ON illegal_records(src_ip, src_mac, visit_ts);
CREATE INDEX IF NOT EXISTS idx_records_sender
    ON illegal_records(sender_ip);
"""

CSV_HEADER = [
    "访问时间", "用户", "姓名", "源IP", "源MAC", "域名", "URL", "应用", "协议", "动作",
    "URL分类", "策略名", "命中规则", "判定模式", "来源防火墙", "接收时间", "访问次数",
]


class DayStore:
    FLUSH_ROWS = 2000
    FLUSH_INTERVAL = 2.0
    MAX_ROWS = 3_000_000

    def __init__(self, day: str, disk_path: str, logger=None):
        self.day = day
        self.disk_path = disk_path
        self.logger = logger
        self.disk_error = ""
        self.over_limit = False
        self.rows = 0
        self._lock = threading.RLock()
        self._mem = self._open_mem()
        try:
            self._disk = self._open_disk()
        except sqlite3.DatabaseError as exc:
            # 冷备文件损坏（断电写半截）：挪开留证，重建一个空的继续跑
            self._note("当日冷备无法打开（%s），已隔离并重建" % exc)
            self._quarantine()
            self._disk = self._open_disk()
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        #: 已入队但还没真正写进磁盘的行数（flush() 靠它判断是否落完）
        self._pending_rows = 0
        self._pending_lock = threading.Lock()
        self._writer = threading.Thread(
            target=self._write_loop, name="daystore-flush", daemon=True)
        self._writer.start()

    # ---------------------------------------------------------------- 连接
    def _open_mem(self) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=MEMORY")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-262144")
        conn.executescript(DAY_SCHEMA)
        return conn

    def _open_disk(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.disk_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=15000")
            conn.execute("PRAGMA wal_autocheckpoint=2000")
            conn.execute("PRAGMA cache_size=-16384")
            conn.executescript(DAY_SCHEMA)
        except sqlite3.Error:
            # 必须先把句柄放开，否则 Windows 上文件改不了名，损坏的冷备会一直挡路
            conn.close()
            raise
        return conn

    # ---------------------------------------------------------------- 恢复
    def load_from_disk(self) -> int:
        if not os.path.isfile(self.disk_path):
            return 0
        try:
            with self._lock:
                self._mem.execute("ATTACH DATABASE ? AS old", (self.disk_path,))
                try:
                    count = self._mem.execute(
                        "SELECT COUNT(*) FROM old.illegal_records").fetchone()[0]
                    if count:
                        self._mem.execute(
                            "INSERT INTO main.illegal_records "
                            "SELECT * FROM old.illegal_records")
                finally:
                    self._mem.execute("DETACH DATABASE old")
            self.rows = int(count or 0)
            return self.rows
        except sqlite3.Error as exc:
            self._note("当日冷备读取失败，本次从空库开始：%s" % exc)
            self._quarantine()
            return 0

    def _quarantine(self) -> None:
        try:
            if os.path.isfile(self.disk_path):
                bad = self.disk_path + ".bad-" + time.strftime("%Y%m%d%H%M%S")
                os.replace(self.disk_path, bad)
                for suffix in ("-wal", "-shm"):
                    if os.path.isfile(self.disk_path + suffix):
                        os.remove(self.disk_path + suffix)
                self._note("损坏的冷备已改名留档：%s" % bad)
        except OSError:
            pass

    # ---------------------------------------------------------------- 写入
    def insert(self, rows: list) -> int:
        if not rows:
            return 0
        slim = [row[:RAW_INDEX] + ("",) for row in rows]
        with self._lock:
            self._mem.executemany(INSERT_SQL, slim)
            self.rows += len(slim)
            if not self.over_limit and self.rows > self.MAX_ROWS:
                self.over_limit = True
                self._note("当日非法记录已达 %d 条，超过内存上限 %d 条，请关注进程内存"
                           % (self.rows, self.MAX_ROWS))
        with self._pending_lock:
            self._pending_rows += len(rows)
        self._queue.put(rows)
        return len(rows)

    _EMPTY = object()

    def _write_loop(self) -> None:
        buf: list = []
        last = time.time()
        while True:
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                item = self._EMPTY
            stop = item is None
            if item is not self._EMPTY and not stop:
                buf.extend(item)
            now = time.time()
            if buf and (len(buf) >= self.FLUSH_ROWS
                        or now - last >= self.FLUSH_INTERVAL
                        or stop):
                self._flush(buf)
                buf = []
                last = now
            if stop:
                break
        if buf:
            self._flush(buf)

    def _flush(self, rows: list) -> None:
        if not rows:
            return
        try:
            with self._disk:
                self._disk.executemany(INSERT_SQL, rows)
            if self.disk_error:
                self.disk_error = ""
                self._note("冷备写入已恢复")
        except sqlite3.Error as exc:
            # 落盘失败不影响接收：数据还在内存里，页面照常可查，只是冷备落后
            if not self.disk_error:
                self._note("冷备写入失败（数据仍保存在内存）：%s" % exc)
            self.disk_error = str(exc)
        finally:
            with self._pending_lock:
                self._pending_rows = max(0, self._pending_rows - len(rows))

    def flush(self, timeout: float = 10.0) -> None:
        """等队列里所有批次真正写完（跨天归档、正常退出前用）。"""
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._pending_lock:
                if not self._pending_rows:
                    return
            time.sleep(0.03)

    def stop_writer(self) -> None:
        """停掉磁盘写线程并关闭冷备连接（跨天换库时先把文件让出来）。"""
        self._stop.set()
        try:
            self._queue.put(None)
        except Exception:
            pass
        self._writer.join(timeout=8.0)
        try:
            self._disk.close()
        except sqlite3.Error:
            pass

    def close(self) -> None:
        self.stop_writer()
        try:
            self._mem.close()
        except sqlite3.Error:
            pass

    # ---------------------------------------------------------------- 查询
    def count_all(self) -> int:
        with self._lock:
            return int(self._mem.execute(
                "SELECT COUNT(*) FROM illegal_records").fetchone()[0])

    def count_since(self, start_ts: int) -> int:
        with self._lock:
            return int(self._mem.execute(
                "SELECT COUNT(*) FROM illegal_records WHERE visit_ts >= ?",
                (int(start_ts),)).fetchone()[0])

    def top_ips(self, since_ts: int, limit: int) -> list:
        with self._lock:
            rows = self._mem.execute(
                """
                SELECT src_ip AS ip, COUNT(*) AS cnt, MAX(visit_ts) AS last_ts
                FROM illegal_records
                WHERE src_ip <> '' AND visit_ts >= ?
                GROUP BY src_ip
                ORDER BY cnt DESC, last_ts DESC
                LIMIT ?
                """, (int(since_ts), int(limit))).fetchall()
        return [dict(row) for row in rows]

    def overview(self, where: str, params: list, page: int, page_size: int) -> dict:
        offset = max(0, (page - 1) * page_size)
        with self._lock:
            total = self._mem.execute(
                f"SELECT COUNT(DISTINCT user_name) FROM illegal_records{where}",
                params).fetchone()[0]
            rows = self._mem.execute(
                f"""
                SELECT user_name,
                       COUNT(*)      AS illegal_count,
                       MAX(visit_ts) AS last_ts,
                       MIN(visit_ts) AS first_ts
                FROM illegal_records
                {where}
                GROUP BY user_name
                ORDER BY last_ts DESC
                LIMIT ? OFFSET ?
                """, params + [page_size, offset]).fetchall()
            items = [dict(row) for row in rows]
            if items:
                placeholders = ",".join("?" for _ in items)
                user_list = [item["user_name"] for item in items]
                extra = (" AND " if where else " WHERE ") + \
                        f"user_name IN ({placeholders})"
                detail_rows = self._mem.execute(
                    f"""
                    SELECT user_name,
                           COUNT(DISTINCT domain) AS domain_count,
                           GROUP_CONCAT(DISTINCT NULLIF(src_ip, ''))  AS ip_list,
                           GROUP_CONCAT(DISTINCT NULLIF(src_mac, '')) AS mac_list
                    FROM illegal_records
                    {where}{extra}
                    GROUP BY user_name
                    """, params + user_list).fetchall()
                detail = {row["user_name"]: row for row in detail_rows}
                for item in items:
                    row = detail.get(item["user_name"])
                    item["domain_count"] = row["domain_count"] if row else 0
                    item["ips"] = ((row["ip_list"] or "").split(",")[:20]
                                   if row and row["ip_list"] else [])
                    item["macs"] = ((row["mac_list"] or "").split(",")[:20]
                                    if row and row["mac_list"] else [])
        return {"total": total, "page": page, "page_size": page_size, "items": items}

    def query_page(self, where: str, params: list, page: int, page_size: int,
                   want_total: bool = True) -> dict:
        offset = max(0, (page - 1) * page_size)
        with self._lock:
            total = int(self._mem.execute(
                f"SELECT COUNT(*) FROM illegal_records{where}", params
            ).fetchone()[0]) if want_total else None
            rows = self._mem.execute(
                f"""
                SELECT id, src_ip, src_mac, domain, url, application, protocol, action,
                       url_category, policy_name, user_name, dst_ip, dst_port,
                       matched_rule, report_mode, visit_ts, received_ts,
                       syslog_host, sender_ip
                FROM illegal_records
                {where}
                ORDER BY visit_ts DESC, id DESC
                LIMIT ? OFFSET ?
                """, params + [page_size, offset]).fetchall()
        return {"total": total, "page": page, "page_size": page_size,
                "items": [dict(row) for row in rows]}

    def get_record(self, record_id: int) -> dict | None:
        with self._lock:
            row = self._mem.execute(
                """
                SELECT id, src_ip, src_mac, domain, url, application, protocol, action,
                       url_category, policy_name, user_name, dst_ip, dst_port,
                       matched_rule, report_mode, visit_ts, received_ts,
                       syslog_host, sender_ip, raw
                FROM illegal_records WHERE id = ?
                """, (int(record_id),)).fetchone()
        return dict(row) if row else None

    def distinct(self, column: str, limit: int, start_ts=None, end_ts=None) -> list:
        if column not in ("src_ip", "src_mac", "domain", "user_name"):
            raise ValueError("不支持的列")
        where, params = _time_clause(start_ts, end_ts)
        extra = (" AND " if where else " WHERE ") + f"{column} <> ''"
        with self._lock:
            rows = self._mem.execute(
                f"SELECT DISTINCT {column} AS v FROM illegal_records{where}{extra} "
                f"ORDER BY v LIMIT ?", params + [limit]).fetchall()
        return [row["v"] for row in rows]

    def distinct_firewalls(self, limit: int, start_ts=None, end_ts=None) -> list:
        where, params = _time_clause(start_ts, end_ts)
        extra = (" AND " if where else " WHERE ") + \
                "COALESCE(NULLIF(syslog_host, ''), sender_ip) <> ''"
        with self._lock:
            rows = self._mem.execute(
                f"SELECT DISTINCT COALESCE(NULLIF(syslog_host, ''), sender_ip) AS v "
                f"FROM illegal_records{where}{extra} ORDER BY v LIMIT ?",
                params + [limit]).fetchall()
        return [row["v"] for row in rows]

    def domain_rows(self, start_ts=None, end_ts=None) -> list:
        where, params = _time_clause(start_ts, end_ts)
        with self._lock:
            rows = self._mem.execute(
                "SELECT domain, COUNT(*) AS cnt, MAX(visit_ts) AS last_ts "
                f"FROM illegal_records{where} GROUP BY domain", params).fetchall()
        return [dict(row) for row in rows]

    def domain_rows_since(self, cursor: int = 0) -> tuple:
        """按自增 id 做增量聚合：只统计 id 大于 ``cursor`` 的记录。

        每分钟的域名库同步用它代替全表 ``GROUP BY``，返回 ``(rows, new_cursor)``。
        游标只增不减：清空明细、超限淘汰旧行都不会让它回退，重启后第一次传 0
        走全量（由上层用同步水位抵消重复）。
        """
        try:
            start = max(0, int(cursor or 0))
        except (TypeError, ValueError):
            start = 0
        with self._lock:
            rows = self._mem.execute(
                "SELECT domain, COUNT(*) AS cnt, MAX(visit_ts) AS last_ts "
                "FROM illegal_records WHERE id > ? GROUP BY domain", (start,)).fetchall()
            tail = self._mem.execute(
                "SELECT MAX(id) AS max_id FROM illegal_records").fetchone()
        new_cursor = int((tail["max_id"] if tail else 0) or 0)
        return [dict(row) for row in rows], max(start, new_cursor)

    def delete_all(self) -> int:
        # 先等队列落完再删，否则删完之后那些在途批次会把记录又写回冷备
        self.flush(10.0)
        with self._lock:
            removed = self._mem.execute(
                "DELETE FROM illegal_records").rowcount or 0
            self.rows = 0
            self.over_limit = False
        try:
            with self._disk:
                self._disk.execute("DELETE FROM illegal_records")
        except sqlite3.Error:
            pass
        return removed

    def _note(self, message: str) -> None:
        if self.logger:
            try:
                self.logger(message)
            except Exception:
                pass


def _time_clause(start_ts, end_ts) -> tuple:
    clauses, params = [], []
    if start_ts:
        clauses.append("visit_ts >= ?")
        params.append(int(start_ts))
    if end_ts:
        clauses.append("visit_ts <= ?")
        params.append(int(end_ts))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params
