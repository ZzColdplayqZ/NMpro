"""页面上的「统计数字」改成增量汇总表，不再靠整表扫描。

现场（10.20.1.5）的 audit.db 曾把非法明细攒到 25GB、一千万条，而那块磁盘只有
15MB/s：一次 ``COUNT(*)`` 要跑几分钟，"按源 IP 分组"要跑四五分钟。这些数字偏偏
挂在每秒轮询的状态栏和首页上 —— 只要缓存一过期，后台就得再扫一遍，磁盘永远是满
的，网页在用户看来就是"又卡死了"。

这里换个口径：**写的时候顺手记账**。

- ``rollup_day``：按天条数（首页折线、按天趋势）
- ``rollup_ip_day``：按天按源 IP 的条数与最后时间（历史区间 TOP IP）
- ``rollup_meta``：历史累计条数、日志条数、日志最后时间

读写都是几条毫秒级的 SQL。2026-11 起非法明细只在当日库里，这几张表就纯粹是
「历史账本」，只由写入/删除路径加减，不再有整表回填。
"""
import queue
import threading
import time

from . import heavy

SCHEMA = """
CREATE TABLE IF NOT EXISTS rollup_day (
    day     TEXT PRIMARY KEY,
    records INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rollup_ip_day (
    day     TEXT NOT NULL,
    src_ip  TEXT NOT NULL,
    records INTEGER NOT NULL DEFAULT 0,
    last_ts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, src_ip)
);
CREATE TABLE IF NOT EXISTS rollup_meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);
"""

# 非法记录侧：历史累计条数（明细本身只在当日库里，这里只留一个总数）
M_TOTAL = "illegal_total"
# 日志侧：某个监听实例的条数与最后时间（key 带 id 后缀），以及回填水位
M_LOG_TOTAL = "log_total"
M_LOG_LAST = "log_last"
M_LOG_WM = "log_wm"


def day_of(ts) -> str:
    """时间戳 -> 本地日期 ``YYYY-MM-DD``（和 SQL 里的 date(...,'localtime') 一致）。"""
    return time.strftime("%Y-%m-%d", time.localtime(int(ts or 0)))


def day_start_ts(ts) -> int:
    """某个时间戳当天 00:00:00 的时间戳。"""
    return int(time.mktime(time.localtime(int(ts or 0))[:3] + (0, 0, 0, 0, 0, -1)))


class Rollup:
    """汇总表的读写（含日志条数补账）。所有方法都可以从多个线程调用。"""

    def __init__(self, db):
        self.db = db
        self._lock = threading.Lock()
        self._queue = queue.Queue()
        self._queued = set()
        # 表必须先在：写入路径会在事务里直接 UPDATE 汇总表，缺表就等于写入失败
        try:
            self.ensure()
        except Exception:
            pass
        threading.Thread(target=self._worker, name="rollup-backfill", daemon=True).start()

    # ---------------------------------------------------------------- 基础
    def ensure(self) -> None:
        conn = self.db.connect()
        with conn:
            conn.executescript(SCHEMA)

    def _meta(self, conn, key: str, default=None):
        row = conn.execute("SELECT value FROM rollup_meta WHERE key = ?", (key,)).fetchone()
        return default if row is None else int(row[0])

    @staticmethod
    def _set_meta(conn, key: str, value: int) -> None:
        conn.execute(
            "INSERT INTO rollup_meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, int(value)),
        )

    # ------------------------------------------------------------ 非法记录
    def illegal_total(self):
        """历史累计非法记录数；没有记账时按 rollup_day 求和兜底。"""
        conn = self.db.connect()
        value = self._meta(conn, M_TOTAL)
        if value is None:
            row = conn.execute("SELECT COALESCE(SUM(records), 0) FROM rollup_day").fetchone()
            return int(row[0] or 0)
        return value

    def illegal_day(self, day: str) -> int:
        row = self.db.connect().execute(
            "SELECT records FROM rollup_day WHERE day = ?", (day,)).fetchone()
        return int(row[0] or 0) if row else 0

    def illegal_days(self, start_ts: int) -> dict:
        """``{日期: 条数}``，覆盖 ``start_ts`` 所在日期及以后。"""
        start_day = day_of(day_start_ts(start_ts))
        rows = self.db.connect().execute(
            "SELECT day, records FROM rollup_day WHERE day >= ? ORDER BY day", (start_day,)
        ).fetchall()
        return {row[0]: int(row[1]) for row in rows}

    def top_ips(self, since_ts: int, limit: int) -> list:
        """区间内访问次数最多的源 IP（按天汇总后再合并）。"""
        start_day = day_of(day_start_ts(since_ts))
        rows = self.db.connect().execute(
            "SELECT src_ip, SUM(records) AS cnt, MAX(last_ts) AS last_ts "
            "FROM rollup_ip_day WHERE day >= ? GROUP BY src_ip "
            "ORDER BY cnt DESC, last_ts DESC LIMIT ?",
            (start_day, int(limit)),
        ).fetchall()
        return [{"ip": row[0], "count": int(row[1]), "last_ts": int(row[2] or 0)}
                for row in rows]

    def bump_illegal(self, conn, rows: list) -> None:
        """写入成功后记账（和插入同一个事务，失败一起回滚）。"""
        if not rows:
            return
        days: dict = {}
        ips: dict = {}
        for visit_ts, src_ip in rows:
            day = day_of(visit_ts)
            days[day] = days.get(day, 0) + 1
            if src_ip:
                key = (day, src_ip)
                cnt, last = ips.get(key, (0, 0))
                ips[key] = (cnt + 1, max(last, int(visit_ts or 0)))
        self._apply_illegal(conn, days, ips, len(rows))

    @staticmethod
    def _apply_illegal(conn, days: dict, ips: dict, total_delta: int) -> None:
        for day, cnt in days.items():
            conn.execute(
                "INSERT INTO rollup_day(day, records) VALUES(?, ?) "
                "ON CONFLICT(day) DO UPDATE SET records = records + excluded.records",
                (day, int(cnt)))
        for (day, ip), (cnt, last_ts) in ips.items():
            conn.execute(
                "INSERT INTO rollup_ip_day(day, src_ip, records, last_ts) VALUES(?, ?, ?, ?) "
                "ON CONFLICT(day, src_ip) DO UPDATE SET "
                "records = records + excluded.records, "
                "last_ts = MAX(last_ts, excluded.last_ts)",
                (day, ip, int(cnt), int(last_ts)))
        row = conn.execute("SELECT value FROM rollup_meta WHERE key = ?", (M_TOTAL,)).fetchone()
        if row is not None:
            Rollup._set_meta(conn, M_TOTAL, int(row[0]) + int(total_delta))

    def adjust_illegal(self, conn, day_rows: list, ip_rows: list, deleted: int) -> None:
        """删数据后扣账。

        ``day_rows``/``ip_rows`` 是删除**之前**在同一区间聚合出来的
        ``(day, cnt)`` 与 ``(day, src_ip, cnt)``，所以不用整表重算也不会算错。
        """
        if not deleted:
            return
        for day, cnt in day_rows:
            conn.execute(
                "UPDATE rollup_day SET records = MAX(records - ?, 0) WHERE day = ?",
                (int(cnt), day))
        for day, ip, cnt in ip_rows:
            conn.execute(
                "UPDATE rollup_ip_day SET records = MAX(records - ?, 0) "
                "WHERE day = ? AND src_ip = ?", (int(cnt), day, ip))
        row = conn.execute("SELECT value FROM rollup_meta WHERE key = ?", (M_TOTAL,)).fetchone()
        if row is not None:
            self._set_meta(conn, M_TOTAL, max(0, int(row[0]) - int(deleted)))

    # ---------------------------------------------------------------- 日志
    def log_total(self, listener_id: int = 0):
        key = (M_LOG_TOTAL if not listener_id else "%s:%d" % (M_LOG_TOTAL, int(listener_id)))
        value = self._meta(self.db.connect(), key)
        if value is None:
            self.request("log")
        return value

    def log_listeners(self) -> dict:
        """``{实例 id: {'cnt': n, 'last_ts': ts}}``。"""
        conn = self.db.connect()
        rows = conn.execute(
            "SELECT key, value FROM rollup_meta WHERE key LIKE ?", (M_LOG_TOTAL + ":%",)
        ).fetchall()
        stats = {}
        for key, value in rows:
            try:
                listener_id = int(key.rsplit(":", 1)[1])
            except (IndexError, ValueError):
                continue
            last = self._meta(conn, "%s:%d" % (M_LOG_LAST, listener_id), 0)
            stats[listener_id] = {"listener_id": listener_id, "cnt": int(value),
                                  "last_ts": int(last or 0)}
        return stats

    def bump_log(self, conn, listener_counts: dict, listener_last: dict) -> None:
        if not listener_counts:
            return
        total = 0
        for listener_id, cnt in listener_counts.items():
            total += cnt
            key = "%s:%d" % (M_LOG_TOTAL, int(listener_id))
            row = conn.execute("SELECT value FROM rollup_meta WHERE key = ?", (key,)).fetchone()
            if row is not None:
                self._set_meta(conn, key, int(row[0]) + int(cnt))
            last_key = "%s:%d" % (M_LOG_LAST, int(listener_id))
            last = int(listener_last.get(listener_id) or 0)
            row = conn.execute("SELECT value FROM rollup_meta WHERE key = ?",
                               (last_key,)).fetchone()
            if row is None or last > int(row[0]):
                self._set_meta(conn, last_key, last)
        row = conn.execute("SELECT value FROM rollup_meta WHERE key = ?", (M_LOG_TOTAL,)).fetchone()
        if row is not None:
            self._set_meta(conn, M_LOG_TOTAL, int(row[0]) + total)

    def adjust_log(self, conn, per_listener: dict, deleted: int) -> None:
        """删日志后扣账：``per_listener`` 是删除**之前**按实例聚合出的条数。"""
        if not deleted:
            return
        for listener_id, cnt in per_listener.items():
            key = "%s:%d" % (M_LOG_TOTAL, int(listener_id))
            row = conn.execute("SELECT value FROM rollup_meta WHERE key = ?", (key,)).fetchone()
            if row is not None:
                self._set_meta(conn, key, max(0, int(row[0]) - int(cnt)))
        row = conn.execute("SELECT value FROM rollup_meta WHERE key = ?", (M_LOG_TOTAL,)).fetchone()
        if row is not None:
            self._set_meta(conn, M_LOG_TOTAL, max(0, int(row[0]) - int(deleted)))

    def reset_log(self, listener_id: int = 0) -> None:
        """清空（某个实例的）日志后把账归零，不用再回填整表。"""
        conn = self.db.connect()
        with conn:
            if listener_id:
                self._set_meta(conn, "%s:%d" % (M_LOG_TOTAL, int(listener_id)), 0)
                self._set_meta(conn, "%s:%d" % (M_LOG_LAST, int(listener_id)), 0)
                total = self._meta(conn, M_LOG_TOTAL, 0) or 0
                self._set_meta(conn, M_LOG_TOTAL, 0)
                if total:
                    # 总数按剩下的实例重新加一遍（实例数很少，几条小查询）
                    rows = conn.execute(
                        "SELECT value FROM rollup_meta WHERE key LIKE ?",
                        (M_LOG_TOTAL + ":%",)).fetchall()
                    self._set_meta(conn, M_LOG_TOTAL, sum(int(row[0]) for row in rows))
            else:
                conn.execute("DELETE FROM rollup_meta WHERE key LIKE ?", (M_LOG_TOTAL + "%",))
                conn.execute("DELETE FROM rollup_meta WHERE key LIKE ?", (M_LOG_LAST + "%",))
                self._set_meta(conn, M_LOG_TOTAL, 0)

    def mark_log_dirty(self) -> None:
        conn = self.db.connect()
        with conn:
            conn.execute("DELETE FROM rollup_meta WHERE key LIKE ?", (M_LOG_TOTAL + "%",))
            conn.execute("DELETE FROM rollup_meta WHERE key LIKE ?", (M_LOG_LAST + "%",))
            conn.execute("DELETE FROM rollup_meta WHERE key = ?", (M_LOG_WM,))
        self.request("log")

    # ------------------------------------------------------------ 后台补账
    # 2026-11 起非法明细只留当天（内存库 + 当日冷备），主库那张表的回填、
    # 当日对账、启动补账整段已经删掉：它们扫的是已经不再写入的死表，
    # 真跑起来只会把 rollup_day 的历史趋势清零。这里只剩日志条数补账。
    def request(self, kind: str) -> None:
        """排一次补账任务（同一个 kind 不重复排队）。"""
        with self._lock:
            if kind in self._queued:
                return
            self._queued.add(kind)
        self._queue.put(kind)

    def _worker(self) -> None:
        heavy.enter_background(hard=True)
        while True:
            kind = self._queue.get()
            try:
                # 现在只会排 "log"；别的 kind 一律当日志补账处理
                with heavy.heavy_query("rollup:" + kind):
                    self._backfill_log()
            except Exception:
                pass
            finally:
                with self._lock:
                    self._queued.discard(kind)

    def meta(self) -> dict:
        """汇总表记账水位（只读，几行）。排「数字对不上」这类问题时要看它。"""
        try:
            conn = self.db.connect()
            rows = conn.execute("SELECT key, value FROM rollup_meta").fetchall()
            return {str(row[0]): int(row[1] or 0) for row in rows}
        except Exception:
            return {}

    def _backfill_log(self) -> None:
        conn = self.db.connect()
        wm = int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM log_records").fetchone()[0])
        rows = conn.execute(
            "SELECT listener_id, COUNT(*) AS cnt, MAX(ts) AS last_ts "
            "FROM log_records WHERE id <= ? GROUP BY listener_id", (wm,)).fetchall()
        with conn:
            conn.execute("DELETE FROM rollup_meta WHERE key LIKE ?", (M_LOG_TOTAL + "%",))
            conn.execute("DELETE FROM rollup_meta WHERE key LIKE ?", (M_LOG_LAST + "%",))
            total = 0
            for row in rows:
                listener_id = int(row[0] or 0)
                cnt = int(row[1] or 0)
                total += cnt
                self._set_meta(conn, "%s:%d" % (M_LOG_TOTAL, listener_id), cnt)
                self._set_meta(conn, "%s:%d" % (M_LOG_LAST, listener_id), int(row[2] or 0))
            self._set_meta(conn, M_LOG_TOTAL, total)
            self._set_meta(conn, M_LOG_WM, wm)
