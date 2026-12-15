"""SQLite 数据访问层：只保存非法访问记录，另外维护规则、跳过名单与累计计数。"""

from __future__ import annotations

import json
import os
import queue
import sqlite3
import threading
import time

from . import dayarchive, heavy
from .daystore import RECORD_COLUMNS, DayStore
from .parser import format_ts, is_ip_host, normalize_mac, registrable_domain
from .rollup import Rollup, day_of, day_start_ts

SCHEMA = """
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
CREATE INDEX IF NOT EXISTS idx_records_src_ip     ON illegal_records(src_ip);
CREATE INDEX IF NOT EXISTS idx_records_src_mac    ON illegal_records(src_mac);
CREATE INDEX IF NOT EXISTS idx_records_domain     ON illegal_records(domain);
CREATE INDEX IF NOT EXISTS idx_records_visit_ts   ON illegal_records(visit_ts);
-- 「分组列 + visit_ts」的联合索引：域名 TOP 榜与 IP 汇总都要按分组列做聚合，
-- 有了覆盖索引就不必回表全表扫（百万条实测 5 秒 -> 0.2 秒）
CREATE INDEX IF NOT EXISTS idx_records_domain_ts
    ON illegal_records(domain, visit_ts);
CREATE INDEX IF NOT EXISTS idx_records_src_ip_domain_ts
    ON illegal_records(src_ip, domain, visit_ts);
-- IP 汇总页还要给每个源 IP 列出它关联过的 MAC，同样靠覆盖索引避免回表
CREATE INDEX IF NOT EXISTS idx_records_src_ip_mac_ts
    ON illegal_records(src_ip, src_mac, visit_ts);

CREATE TABLE IF NOT EXISTS rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    list_type   TEXT NOT NULL,
    pattern     TEXT NOT NULL,
    remark      TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL DEFAULT '',
    -- contains = 老的通配符包含匹配；root = 根域名匹配（命中自身与所有子域）
    match_type  TEXT NOT NULL DEFAULT 'contains'
);
CREATE INDEX IF NOT EXISTS idx_rules_list_type ON rules(list_type);
CREATE UNIQUE INDEX IF NOT EXISTS idx_rules_unique ON rules(list_type, pattern);

-- 域名库：把「收到过的每一个根域名」累计下来（明细只留当天，域名却要长期可查）
CREATE TABLE IF NOT EXISTS domain_catalog (
    root_domain TEXT PRIMARY KEY,
    hits        INTEGER NOT NULL DEFAULT 0,   -- 累计非法访问次数
    first_ts    INTEGER NOT NULL DEFAULT 0,   -- 第一次被记录的时间（近似：首次同步时的最近访问）
    last_ts     INTEGER NOT NULL DEFAULT 0,   -- 最近一次访问
    sample_host TEXT NOT NULL DEFAULT '',     -- 见过的完整主机名，给人看
    tags        TEXT NOT NULL DEFAULT '',     -- JSON 数组字符串（AI 生成，人工可改）
    risk_level  TEXT NOT NULL DEFAULT '',     -- low / mid / high，人工确认后的结论
    risk_by     TEXT NOT NULL DEFAULT '',
    risk_ts     INTEGER NOT NULL DEFAULT 0,
    ai_level    TEXT NOT NULL DEFAULT '',     -- AI 建议等级（不直接生效）
    ai_note     TEXT NOT NULL DEFAULT '',     -- AI 一句话说明
    ai_model    TEXT NOT NULL DEFAULT '',
    ai_ts       INTEGER NOT NULL DEFAULT 0,
    ai_fail     INTEGER NOT NULL DEFAULT 0,   -- AI 连续没给出结果的次数，满 3 次不再自动送
    source      TEXT NOT NULL DEFAULT 'auto'  -- auto = 从明细同步；demo = 演示数据
);
CREATE INDEX IF NOT EXISTS idx_domain_catalog_last ON domain_catalog(last_ts);
CREATE INDEX IF NOT EXISTS idx_domain_catalog_risk ON domain_catalog(risk_level);

-- 当天已同步到域名库的数量：下次只把增量加上去，避免重复累加
CREATE TABLE IF NOT EXISTS domain_day_sync (
    day         TEXT NOT NULL,
    root_domain TEXT NOT NULL,
    hits        INTEGER NOT NULL DEFAULT 0,
    last_ts     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, root_domain)
);

CREATE TABLE IF NOT EXISTS skip_entries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_type  TEXT NOT NULL,
    value       TEXT NOT NULL,
    remark      TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL DEFAULT '',
    -- 0 = 永久有效；否则是到期时间（epoch 秒），到点后自动失效
    expires_at  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_skip_type ON skip_entries(entry_type);
CREATE UNIQUE INDEX IF NOT EXISTS idx_skip_unique ON skip_entries(entry_type, value);

CREATE TABLE IF NOT EXISTS counters (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);
"""

# RECORD_COLUMNS 从 daystore 导入（内存库与冷备库共用同一份列定义）


def now_ts() -> int:
    """当前时间戳（秒）。全项目统一从这里取，不要再各写一份。"""
    return int(time.time())


def now_text() -> str:
    """当前时间文本 ``YYYY-MM-DD HH:MM:SS``。"""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def parse_domain_tags(raw) -> list:
    """域名标签存在一个 JSON 数组字符串里，这里读成 list；脏数据当空处理。"""
    if not raw:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(item).strip() for item in raw if str(item).strip()]
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [str(item).strip() for item in data if str(item).strip()]


# 缓存里「有值但值是 None」和「没缓存」要区分开
_UNSET = object()


class Database:
    """轻量 SQLite 封装，每个线程持有独立连接。"""

    # 冷启动（从没算过）时请求最多等这么久；等不到先用 0 / 空列表，后台继续算。
    STAT_COLD_WAIT = 0.5

    # WAL 守护：日志明细 + 汇总记账一直在写，归档/清理这类大事务又会把成批的页压进
    # WAL。WAL 一旦涨到几十 GB，每个查询都得先在日志里找页，整站跟着变慢 ——
    # 现场"网页又没响应"就是这个形态（库盘只有 10MB/s，checkpoint 追不上）。
    # 这里每 20 秒看一眼，超过 64MB 就合并一次，大小挂到 /api/status。
    WAL_KEEP_SECONDS = 20.0
    WAL_KEEP_BYTES = 64 * 1024 * 1024
    # 被动合并只合到"最老的读者 / 正在写的写者"为止；写入很密时每次只合掉几秒的量，
    # WAL 就只涨不落。涨过这个线就换 RESTART 收口（等读者结束、整体重置日志文件）。
    WAL_TRIM_BYTES = 256 * 1024 * 1024
    # 重置之后日志文件最多还占多大（真正还给系统要等下一次 reset）
    WAL_SIZE_LIMIT = 64 * 1024 * 1024
    WAL_WARN_BYTES = 1024 * 1024 * 1024
    WAL_WARN_SECONDS = 600.0

    def __init__(self, path: str):
        self.path = path
        self.data_dir = os.path.dirname(os.path.abspath(path))
        self._local = threading.local()
        # 当日非法记录：内存主库 + 磁盘冷备（见 server/daystore.py）
        self._day_lock = threading.Lock()
        self._day: DayStore | None = None
        self._day_messages: list = []
        self.name_provider = None
        self._count_lock = threading.Lock()
        self._count_cache: dict = {}
        # 归档 CSV 之前的回调：service 用它先跑一次「未分析域名的 AI 分析」
        self._before_archive = None
        # 归档 CSV 之后的回调：service 用它自动生成当天的 URL 分析日志 PDF
        self._after_archive = None
        # 域名库汇总的短缓存（到期时间, 数值）：每次请求全表聚合太重
        self._domain_cache = (0.0, {})
        # 统计的后台重算：排队、串行、每个 key 只算一份
        self._stat_waiters: dict = {}
        self._stat_queued: set = set()
        self._stat_running: set = set()
        self._stat_queue_lock = threading.Lock()
        self._stat_queue = queue.Queue()
        threading.Thread(target=self._stat_worker, name="stat-refresh", daemon=True).start()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        # 展示用统计走增量汇总表（写入时记账），不靠整表扫描，见 server/rollup.py
        self.rollup = Rollup(self)
        # WAL 守护线程：专治"WAL 涨到几十 GB、checkpoint 追不上、整站变慢"
        self._wal_lock = threading.Lock()
        self._wal_conn: sqlite3.Connection | None = None
        self._wal_info = {"size_mb": 0.0, "frames": 0, "checkpointed": 0,
                          "busy": 0, "mode": "", "last_ts": 0, "last_error": ""}
        threading.Thread(target=self._wal_keeper, name="wal-keeper", daemon=True).start()

    # ------------------------------------------------------------ 连接管理
    def connect(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=15000")
            # 合并只由 wal-keeper 线程做，写入线程绝不自己带 checkpoint：
            # 默认阈值下，启动时背上几十 GB 旧 WAL，第一个 commit 就会在写线程里
            # 把整段日志合并一遍（现场库盘 10MB/s，要几十分钟），入库直接僵住。
            # 守护线程每 20 秒合并一次，阈值 64MB，正常情况下 WAL 不会超过百兆。
            conn.execute("PRAGMA wal_autocheckpoint=0")
            # 整段日志合完/重置之后把文件收回到这个大小，别让一个几十 GB 的文件
            # 永远留在盘上（现场 audit.db-wal 就是这么涨到 27GB 的）
            conn.execute("PRAGMA journal_size_limit=%d" % self.WAL_SIZE_LIMIT)
            self._local.conn = conn
        return conn

    # ------------------------------------------------------------ WAL 守护
    def wal_path(self) -> str:
        return self.path + "-wal"

    def wal_size(self) -> int:
        try:
            return os.path.getsize(self.wal_path())
        except OSError:
            return 0

    def wal_status(self) -> dict:
        """/api/status 里的 ``db.wal_*``：现场一旦又涨起来，一眼就能看出来。"""
        with self._wal_lock:
            info = dict(self._wal_info)
        info["size_mb"] = round(self.wal_size() / 1048576.0, 1)
        return info

    def maintain_wal(self, force: bool = False) -> dict:
        """把 WAL 里的页合并回主库。

        平时用 PASSIVE，不抢读锁；有长查询读者在时它停在读者开始的位置，等读者
        结束下一次接着合。只有涨过 ``WAL_TRIM_BYTES`` 才换成 TRUNCATE 收一次口：
        不然写入一密，被动合并每次只合掉最老读者之前那几秒的量，WAL 只涨不落
        （现场 5.54 就是这个形态：合并速度 0.4MB/s，写入 2.5MB/s）。
        TRUNCATE 最多等 8 秒，等不到就放手，绝不把写路径堵死。
        """
        size = self.wal_size()
        if not force and size < self.WAL_KEEP_BYTES:
            return {"size_mb": round(size / 1048576.0, 1), "skipped": True}
        conn = self._wal_conn
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=5.0)
            conn.execute("PRAGMA busy_timeout=3000")
            # 截断是按「执行 checkpoint 的那条连接」的设置来的：不在这里设一遍，
            # RESTART 合完之后文件照样留着几十 GB
            conn.execute("PRAGMA journal_size_limit=%d" % self.WAL_SIZE_LIMIT)
            self._wal_conn = conn
        error = ""
        mode = "passive"
        started = time.monotonic()
        try:
            row = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            busy, frames, done = (int(row[0] or 0), int(row[1] or 0), int(row[2] or 0))
            if size >= self.WAL_TRIM_BYTES:
                # 涨过线了就别只做被动合并：写入很密的时候它每次只合掉"最老读者"
                # 之前的那一小段，等于白合。TRUNCATE 会等读者/写者结束、把日志
                # 合完并把文件截回 0（RESTART 只重置逻辑位置，文件还占着盘）。
                # 最多等 8 秒，等不到就算了，下一轮再来。
                mode = "truncate"
                conn.execute("PRAGMA busy_timeout=8000")
                row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                busy, frames, done = (int(row[0] or 0), int(row[1] or 0), int(row[2] or 0))
                conn.execute("PRAGMA busy_timeout=3000")
        except sqlite3.Error as exc:
            busy, frames, done, error = 1, 0, 0, str(exc)
        spent = time.monotonic() - started
        if spent >= 60.0:
            # 合并压着旧日志跑的时候耗时会很长（现场 25GB / 10MB/s），
            # 记一条，免得下次看到"页面慢"又从头猜
            try:
                self._note("WAL 合并耗时 %.0f 秒（本次合并 %d/%d 帧）" % (spent, done, frames))
            except Exception:
                pass
        size = self.wal_size()
        now = time.time()
        with self._wal_lock:
            warned = self._wal_info.get("warned_ts", 0.0)
            self._wal_info = {
                "size_mb": round(size / 1048576.0, 1),
                "frames": frames,
                "checkpointed": done,
                "busy": busy,
                "mode": mode,
                "last_ts": int(now),
                "last_error": error,
                "warned_ts": warned,
            }
        if size >= self.WAL_WARN_BYTES and now - warned >= self.WAL_WARN_SECONDS:
            with self._wal_lock:
                self._wal_info["warned_ts"] = now
            try:
                self._note(
                    "WAL 已 %.1f GB（checkpoint busy=%d，本次合并 %d/%d 帧）："
                    "库盘跟不上写入时页面会整体变慢" % (size / 1073741824.0, busy, done, frames))
            except Exception:
                pass
        return {"size_mb": round(size / 1048576.0, 1), "busy": busy, "mode": mode,
                "frames": frames, "checkpointed": done, "error": error}

    def _wal_keeper(self) -> None:
        time.sleep(min(20.0, self.WAL_KEEP_SECONDS))
        while True:
            try:
                self.maintain_wal()
            except Exception:
                pass
            time.sleep(self.WAL_KEEP_SECONDS)

    def init_schema(self) -> None:
        conn = self.connect()
        with conn:
            conn.executescript(SCHEMA)
            self._migrate(conn)
        self.rollup.ensure()
        # 明细只剩当天，主库 illegal_records 已经不再写入；Rollup 里那套「整表回填 /
        # 当日对账」也随之删掉了，否则它扫空表会把 rollup_day 的历史趋势清零。
        self._bootstrap_day()

    @staticmethod
    def _migrate(conn: sqlite3.Connection) -> None:
        """给旧版本留下的数据库补上后来新增的列与索引。

        注意：新列的索引必须在这里建，不能写在 SCHEMA 里 ——
        否则打开老库时，CREATE INDEX 会先于 ALTER TABLE 执行而直接报错。
        """
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(illegal_records)")}
        if "sender_ip" not in existing:
            conn.execute(
                "ALTER TABLE illegal_records ADD COLUMN sender_ip TEXT NOT NULL DEFAULT ''"
            )
        # user_name 是更早的版本就有的列，但 5.37 起「用户汇总」依赖它，
        # 万一老库缺这一列，查询会直接 no such column —— 这里补齐（不建索引：
        # 千万行的表上建新索引会让首次启动卡十几分钟）
        if "user_name" not in existing:
            conn.execute(
                "ALTER TABLE illegal_records ADD COLUMN user_name TEXT NOT NULL DEFAULT ''"
            )
        # 这里以前还会给主库的 illegal_records 补一个 sender_ip 索引。现在明细只在当日
        # 内存库里，主库这张表已经不再查询；留着这行只会让「没跑迁移就换新 exe」的现场
        # 在首次启动时对一张几十 GB、几千万行的死表建索引，白白卡上十几二十分钟。
        # 规则表新增 match_type：老库全是 contains，补列即可，不用动数据
        rule_cols = {row["name"] for row in conn.execute("PRAGMA table_info(rules)")}
        if "match_type" not in rule_cols:
            conn.execute(
                "ALTER TABLE rules ADD COLUMN match_type TEXT NOT NULL DEFAULT 'contains'"
            )
        # 域名库新增「AI 失败次数」：模型答不出的域名每天都会被优先重送，
        # 连续失败 3 次后不再自动分析，留给人工处理
        domain_cols = {row["name"] for row in conn.execute("PRAGMA table_info(domain_catalog)")}
        if "ai_fail" not in domain_cols:
            conn.execute(
                "ALTER TABLE domain_catalog ADD COLUMN ai_fail INTEGER NOT NULL DEFAULT 0"
            )
        # 跳过名单新增「生效时长」：老库补一列，默认 0 表示永久
        skip_cols = {row["name"] for row in conn.execute("PRAGMA table_info(skip_entries)")}
        if "expires_at" not in skip_cols:
            conn.execute(
                "ALTER TABLE skip_entries ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0"
            )

    # ------------------------------------------------- 当日库（内存 + 冷备）
    def _day_db_path(self) -> str:
        return os.path.join(self.data_dir, "audit_today.db")

    def _day_marker(self) -> str:
        return os.path.join(self.data_dir, "audit_today.day")

    def csv_dir(self) -> str:
        return os.path.join(self.data_dir, "illegal")

    def _note(self, message: str) -> None:
        self._day_messages.append("%s %s" % (now_text(), message))
        del self._day_messages[:-50]

    def day_messages(self) -> list:
        return list(self._day_messages)

    def day_status(self) -> dict:
        """当日存储的健康状态，给状态接口/页面排查用。"""
        day = self._day
        if day is None:
            return {"day": "", "rows": 0, "disk_error": "", "over_limit": False,
                    "csv_dir": self.csv_dir(), "messages": self.day_messages()[-5:]}
        return {
            "day": day.day,
            "rows": day.rows,
            "disk_error": day.disk_error,
            "over_limit": day.over_limit,
            "csv_dir": self.csv_dir(),
            "messages": self.day_messages()[-5:],
        }

    def _names(self) -> dict:
        provider = self.name_provider
        if not provider:
            return {}
        try:
            return provider() or {}
        except Exception:
            return {}

    def current_day(self) -> DayStore:
        """拿到「今天」的存储；日期变了就顺手换一份（跨天由这里触发）。"""
        day = self._day
        today = day_of(now_ts())
        if day is not None and day.day == today:
            return day
        with self._day_lock:
            if self._day is None or self._day.day != today:
                self._rotate_day(today)
            return self._day

    def _bootstrap_day(self) -> None:
        today = day_of(now_ts())
        db_path = self._day_db_path()
        stored = ""
        try:
            if os.path.isfile(self._day_marker()):
                with open(self._day_marker(), "r", encoding="utf-8") as handle:
                    stored = handle.read().strip()
        except OSError:
            stored = ""
        if not stored and os.path.isfile(db_path):
            stored = day_of(os.path.getmtime(db_path))
        # 停机跨了一天：先把那天归档成 CSV，再丢掉冷备
        if os.path.isfile(db_path) and stored and stored != today:
            self._archive_file(db_path, stored)
            self._remove_day_files(db_path)
        store = DayStore(today, db_path, self._note)
        if os.path.isfile(db_path):
            restored = store.load_from_disk()
            if restored:
                self._note("已从冷备恢复当日非法记录 %d 条" % restored)
        self._day = store
        self._write_marker(today)

    def _rotate_day(self, today: str) -> None:
        old = self._day
        old_day = old.day if old else ""
        db_path = self._day_db_path()
        prev = ""
        if old is not None:
            old.flush(15.0)
            old.stop_writer()
            try:
                if os.path.isfile(db_path):
                    prev = db_path + ".prev"
                    os.replace(db_path, prev)
            except OSError:
                prev = ""
        self._day = DayStore(today, db_path, self._note)
        self._write_marker(today)
        self._note("跨天切换：%s -> %s" % (old_day or "-", today))
        if old is not None:
            threading.Thread(target=self._finish_rotation,
                             args=(old, prev, old_day), daemon=True).start()

    def _finish_rotation(self, old: DayStore, prev: str, old_day: str) -> None:
        if prev and old_day:
            self._run_before_archive(old_day)
            info = self._archive_file(prev, old_day)
            self._remove_day_files(prev)
            if info.get("ok"):
                self._run_after_archive(old_day)
        old.close()

    def set_before_archive(self, hook) -> None:
        """注册归档前的回调（service 用它先跑每日 AI 分析）。"""
        self._before_archive = hook

    def set_after_archive(self, hook) -> None:
        """注册归档后的回调（service 用它生成 URL 分析日志 PDF）。"""
        self._after_archive = hook

    def _run_after_archive(self, day: str) -> None:
        """归档 CSV 后的钩子：生成当天的 URL 分析日志 PDF。"""
        hook = getattr(self, "_after_archive", None)
        if not callable(hook):
            return
        try:
            hook(day)
        except Exception as exc:  # noqa: BLE001 - 钩子失败不能挡住归档
            self._note("归档后任务失败（%s）：%s" % (day, exc))

    def _run_before_archive(self, day: str) -> None:
        """归档 CSV 之前的钩子：service 在这里先把没分析过的域名跑一遍 AI。"""
        hook = getattr(self, "_before_archive", None)
        if not callable(hook):
            return
        try:
            hook(day)
        except Exception as exc:  # noqa: BLE001 - 钩子失败不能挡住归档
            self._note("归档前任务失败（%s）：%s" % (day, exc))

    def _archive_file(self, path: str, day: str) -> dict:
        info = dayarchive.archive(path, day, self.csv_dir(), self._names(), self._note)
        if not info.get("ok"):
            self._note("每日 CSV 生成失败（%s）：%s" % (day, info.get("error")))
        return info

    @staticmethod
    def _remove_day_files(path: str) -> None:
        for suffix in ("", "-wal", "-shm"):
            try:
                if os.path.isfile(path + suffix):
                    os.remove(path + suffix)
            except OSError:
                pass

    def _write_marker(self, day: str) -> None:
        try:
            with open(self._day_marker(), "w", encoding="utf-8") as handle:
                handle.write(day)
        except OSError:
            pass

    def close(self) -> None:
        store = self._day
        if store is not None:
            try:
                store.close()
            except Exception:
                pass
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            finally:
                self._local.conn = None

    def checkpoint(self) -> None:
        """把 WAL 里的内容合并回主数据库文件，便于整库复制/迁移。"""
        try:
            self.connect().execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass

    # -------------------------------------------------------------- 写入
    def insert_records(self, rows: list[tuple]) -> int:
        """写内存库（同步，页面立刻可见）并异步落当日冷备。"""
        if not rows:
            return 0
        store = self.current_day()
        count = store.insert(rows)
        idx_ts = RECORD_COLUMNS.index("visit_ts")
        idx_ip = RECORD_COLUMNS.index("src_ip")
        # 记账失败不能让异常冒出去：上层（_write_rows）遇到锁冲突会重试整批，
        # 而明细此时已经进了内存库，重试就会写重复。宁可这一批少记几笔数，
        # 也不能让页面上出现重复行。
        try:
            conn = self.connect()
            with conn:
                self.rollup.bump_illegal(
                    conn, [(row[idx_ts], row[idx_ip]) for row in rows]
                )
        except sqlite3.Error as exc:
            self._note("汇总记账失败（明细已写入内存库，不影响查询）：%s" % exc)
        self._clear_count_cache()
        return count

    def row_from_record(
        self, record: dict, matched_rule: str, report_mode: str, sender_ip: str = ""
    ) -> tuple:
        return (
            record.get("src_ip", ""),
            record.get("src_mac", ""),
            record.get("domain", ""),
            record.get("url", ""),
            record.get("application", ""),
            record.get("protocol", ""),
            record.get("action", ""),
            record.get("url_category", ""),
            record.get("policy_name", ""),
            record.get("user_name", ""),
            record.get("dst_ip", ""),
            record.get("dst_port", ""),
            matched_rule,
            report_mode,
            int(record.get("visit_ts") or 0),
            int(record.get("received_ts") or 0),
            record.get("syslog_host", ""),
            sender_ip,
            record.get("raw", ""),
        )

    # -------------------------------------------------------------- 计数
    def get_counters(self) -> dict:
        conn = self.connect()
        rows = conn.execute("SELECT key, value FROM counters").fetchall()
        return {row["key"]: row["value"] for row in rows}

    def set_counters(self, values: dict) -> None:
        if not values:
            return
        conn = self.connect()
        with conn:
            conn.executemany(
                "INSERT INTO counters(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                list(values.items()),
            )

    def _cached_stat(self, key: str, loader, ttl: float):
        """带缓存地取一份统计结果；**请求线程不再等慢统计**。

        规则和页面缓存（``web_api.page_cache_serve``）一致：

        - 缓存还新鲜：直接给；
        - 缓存过期：先把旧值给出去，同时把它排进后台重算队列；
        - 从没算过：排进队列，最多等 ``STAT_COLD_WAIT`` 秒，等不到就返回 ``None``
          （调用方用 0 / 空列表兜底），后台算完下一次就有值了。

        以前这里是同步算的：现场一次 ``COUNT(*)`` 要一两百秒，页面轮询撞上冷启动
        就整页挂死；几路统计还会同时开跑，把 15MB/s 的磁盘彻底压死。
        """
        now = time.time()
        stale = _UNSET
        with self._count_lock:
            cached = self._count_cache.get(key)
            if cached and now - cached[0] < ttl:
                return cached[1]
            if cached is not None:
                stale = cached[1]
            waiter = self._stat_waiters.get(key)
            if waiter is None and stale is _UNSET:
                self._stat_waiters[key] = waiter = threading.Event()
        self._queue_stat(key, loader, ttl)
        if stale is not _UNSET:
            return stale
        if waiter is not None:
            waiter.wait(self.STAT_COLD_WAIT)
            with self._count_lock:
                cached = self._count_cache.get(key)
            if cached is not None:
                return cached[1]
        return None

    # ------------------------------------------------------ 统计的后台重算
    def _queue_stat(self, key: str, loader, ttl: float) -> None:
        with self._stat_queue_lock:
            # 正在跑的那份也别再排：现场一次整表统计好几分钟，TTL 早就过了，
            # 一排队就变成「跑完立刻再跑」，磁盘 24 小时没空过，汇总表回填永远
            # 排不上队
            if key in self._stat_queued or key in self._stat_running:
                return
            self._stat_queued.add(key)
        self._stat_queue.put((key, loader, ttl))

    def _stat_worker(self) -> None:
        """后台串行重算统计：同时只跑一份，避免几路全表扫把磁盘打成一团。"""
        heavy.enter_background(hard=True)
        while True:
            key, loader, ttl = self._stat_queue.get()
            with self._stat_queue_lock:
                self._stat_queued.discard(key)
                self._stat_running.add(key)
            value = None
            try:
                with heavy.heavy_query("db:" + str(key)):
                    value = loader()
            except Exception:
                value = None
            with self._count_lock:
                if value is not None:
                    self._count_cache[key] = (time.time(), value)
                waiter = self._stat_waiters.pop(key, None)
            with self._stat_queue_lock:
                self._stat_running.discard(key)
            if waiter is not None:
                waiter.set()

    def _cached_count(self, key: str, sql: str, params: tuple, ttl: float) -> int:
        value = self._cached_stat(
            key, lambda: self.connect().execute(sql, params).fetchone()[0], ttl
        )
        return int(value or 0)

    def _clear_count_cache(self, include_daily: bool = False) -> None:
        """写入新记录后计数会变，清掉计数缓存。

        按天曲线（``daily:`` 前缀）变化慢，且有自己更长的存活时间，默认留着继续用 ——
        日志持续流入时每批都要清一次缓存，否则曲线缓存等于没有。
        ``slow:`` 前缀是「存量」类计数（已存库总条数 / 当日条数）：现场每秒上百条
        记录往里写，每批都清等于缓存不存在，于是每次页面轮询都要重扫一遍几百万行
        的表。它同样默认留着，靠自己的 TTL 自然过期；实时数字另有内存计数器。
        手动清理历史数据时传 include_daily=True，让这些数字立刻反映删了多少。
        """
        with self._count_lock:
            for key in list(self._count_cache):
                if include_daily or not key.startswith(("daily:", "slow:", "opt:")):
                    self._count_cache.pop(key, None)

    def count_illegal(self, ttl: float = 2.0, slow: bool = False) -> int:
        """已保存的非法记录数。

        走汇总表（``rollup_meta.illegal_total``，写入时增量维护）：现场那张表
        一千万行、磁盘 15MB/s，真跑一次 ``COUNT(*)`` 要几分钟，而这个数字挂在
        每秒轮询的状态栏上 —— 只读一行才是唯一撑得住的做法。
        ``slow=False`` 保留旧语义（高精度、短缓存），给导出/对账这类场合用。
        """
        if slow:
            return int(self.rollup.illegal_total() or 0)
        # 明细只剩当天，内存里 COUNT(*) 是微秒级，不再需要缓存兜底
        return self.current_day().count_all()

    def count_illegal_since(self, start_ts: int, ttl: float = 2.0, slow: bool = False) -> int:
        """某个时间点之后（含）的非法记录数，用于“当日非法记录”。

        ``slow=True`` 且起点正好是当天 0 点时直接读汇总表的当日数（O(1)）。
        """
        return self.current_day().count_since(start_ts)

    def daily_illegal_stats(self, start_ts: int, ttl: float = 30.0) -> list:
        """按天统计非法记录条数，用于折线图。返回 [{'date': 'YYYY-MM-DD', 'count': n}]。

        读汇总表 ``rollup_day``：每天一行，几十行的小查询。以前这里是
        ``GROUP BY date(visit_ts)`` 整表聚合，现场一次要好几分钟。
        """
        found = self.rollup.illegal_days(int(start_ts))
        return [{"date": day, "count": count} for day, count in sorted(found.items())]

    def src_ip_stats(self, limit: int = 5, since_ts: int = 0) -> list:
        """非法访问次数最多的源 IP，用于首页 TOP 列表与概览。

        返回 ``[{'ip': .., 'count': n, 'last_ts': ts, 'last_time': 'YYYY-mm-dd HH:MM:SS'}]``。
        """
        since = int(since_ts)
        if since >= day_start_ts(time.time()):
            # 当天：内存库按 src_ip 聚合（几十毫秒），实时反映新写入的记录
            items = self.current_day().top_ips(since, int(limit))
            for item in items:
                stamp = int(item.get("last_ts") or 0)
                item["last_time"] = format_ts(stamp) if stamp else ""
            return items
        # 历史区间：明细已不在库里，只能读汇总表的按天记账
        items = self.rollup.top_ips(since, int(limit))
        for item in items:
            stamp = int(item.get("last_ts") or 0)
            item["last_time"] = format_ts(stamp) if stamp else ""
        return items

    # ------------------------------------------------------------ 规则表
    def list_rules(self, list_type: str | None = None, enabled_only: bool = False) -> list:
        sql = "SELECT * FROM rules"
        clauses, params = [], []
        if list_type:
            clauses.append("list_type = ?")
            params.append(list_type)
        if enabled_only:
            clauses.append("enabled = 1")
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC"
        return [dict(row) for row in self.connect().execute(sql, params).fetchall()]

    def add_rule(self, list_type: str, pattern: str, remark: str = "", enabled: bool = True,
                 match_type: str = "contains"):
        conn = self.connect()
        with conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO rules"
                "(list_type, pattern, remark, enabled, created_at, match_type) "
                "VALUES(?, ?, ?, ?, ?, ?)",
                (list_type, pattern, remark, 1 if enabled else 0, now_text(), match_type),
            )
        return cursor.lastrowid if cursor.rowcount else None

    def update_rule(self, rule_id: int, **fields) -> bool:
        allowed = {k: v for k, v in fields.items()
                   if k in ("list_type", "pattern", "remark", "enabled", "match_type")}
        if not allowed:
            return False
        assignments = ", ".join(f"{key} = ?" for key in allowed)
        params = list(allowed.values()) + [rule_id]
        conn = self.connect()
        with conn:
            cursor = conn.execute(f"UPDATE rules SET {assignments} WHERE id = ?", params)
        return cursor.rowcount > 0

    def delete_rules(self, rule_ids: list) -> int:
        """批量删除规则，返回实际删除的条数。"""
        ids = []
        for value in rule_ids or []:
            try:
                ids.append(int(value))
            except (TypeError, ValueError):
                continue
        if not ids:
            return 0
        placeholders = ",".join("?" for _ in ids)
        conn = self.connect()
        with conn:
            cursor = conn.execute(f"DELETE FROM rules WHERE id IN ({placeholders})", ids)
        return cursor.rowcount

    def delete_rule(self, rule_id: int) -> bool:
        conn = self.connect()
        with conn:
            cursor = conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
        return cursor.rowcount > 0

    # ---------------------------------------------------------- 域名库表
    def sync_domains(self, white_check=None, store=None, day=None,
                     cursor: int = 0) -> dict:
        """把当天明细里的域名聚合增量并入域名库（同一个根域名只累加一次）。

        明细只保留当天，域名库却要「收到过的都记得」，所以由后台线程每隔一阵
        调一次。``cursor`` 大于 0 时只聚合 id 大于它的新增记录（每分钟的常规路径），
        为 0 时走全量并用 ``domain_day_sync`` 水位抵消重复（进程启动、跨天、
        归档前那次）。

        ``white_check(root)`` 用来跳过已加白的域名：加白后它们会从列表里隐藏，
        这里也不能再累加它们的访问量。
        """
        today = day or time.strftime("%Y-%m-%d")
        incremental = False
        try:
            source = store if store is not None else self.current_day()
            if cursor and cursor > 0 and hasattr(source, "domain_rows_since"):
                rows, next_cursor = source.domain_rows_since(cursor)
                incremental = True
            else:
                rows = source.domain_rows()
                next_cursor = 0
        except Exception:  # noqa: BLE001 - 内存库正在换天等情况，下一轮再来
            return {"ok": False, "domains": 0, "added": 0, "day": today,
                    "cursor": cursor}
        # 纯 IP 不进域名库：URL 分析里只关心域名，IP 访问量多且没有分析价值
        if getattr(self, "_ip_purge_day", "") != today:
            self._ip_purge_day = today
            try:
                self.purge_ip_domains()
            except Exception:  # noqa: BLE001 - 清理失败不影响本次同步
                pass
        merged = {}
        for row in rows:
            host = str(row.get("domain") or "").strip()
            root = registrable_domain(host)
            if not root or is_ip_host(root):
                continue
            if callable(white_check):
                try:
                    if white_check(root):
                        continue
                except Exception:  # noqa: BLE001 - 单条规则异常不影响同步
                    pass
            item = merged.get(root)
            if item is None:
                item = merged[root] = {"hits": 0, "last_ts": 0, "host": host}
            item["hits"] += int(row.get("cnt") or 0)
            item["last_ts"] = max(item["last_ts"], int(row.get("last_ts") or 0))
        if not merged:
            return {"ok": True, "domains": 0, "added": 0, "day": today,
                    "cursor": next_cursor}
        conn = self.connect()
        added = 0
        with conn:
            synced = {row["root_domain"]: int(row["hits"]) for row in conn.execute(
                "SELECT root_domain, hits FROM domain_day_sync WHERE day = ?", (today,))}
            for root, item in merged.items():
                # 增量片段直接累加；全量模式才需要减水位，避免重启后重复计入
                delta = item["hits"] if incremental else item["hits"] - synced.get(root, 0)
                if delta > 0:
                    updated = conn.execute(
                        "UPDATE domain_catalog SET hits = hits + ?, "
                        "last_ts = MAX(last_ts, ?), "
                        "sample_host = CASE WHEN sample_host = '' THEN ? ELSE sample_host END "
                        "WHERE root_domain = ?",
                        (delta, item["last_ts"], item["host"], root))
                    if updated.rowcount == 0:
                        # 第一次见到这个域名：first_ts 只能拿最近访问时间近似
                        conn.execute(
                            "INSERT INTO domain_catalog"
                            "(root_domain, hits, first_ts, last_ts, sample_host) "
                            "VALUES(?, ?, ?, ?, ?)",
                            (root, delta, item["last_ts"], item["last_ts"], item["host"]))
                        added += 1
                # 水位只增不减：增量模式下累加，全量模式下取较大值
                keep = synced.get(root, 0) + max(0, delta)
                conn.execute(
                    "INSERT INTO domain_day_sync(day, root_domain, hits, last_ts) "
                    "VALUES(?, ?, ?, ?) ON CONFLICT(day, root_domain) DO UPDATE SET "
                    "hits = MAX(domain_day_sync.hits, excluded.hits), "
                    "last_ts = MAX(domain_day_sync.last_ts, excluded.last_ts)",
                    (today, root, keep, item["last_ts"]))
            # 同步水位只管当天，7 天前的清掉，免得更久以后误判成增量
            cutoff = time.strftime("%Y-%m-%d", time.localtime(time.time() - 7 * 86400))
            conn.execute("DELETE FROM domain_day_sync WHERE day < ?", (cutoff,))
        return {"ok": True, "domains": len(merged), "added": added, "day": today,
                "cursor": next_cursor}

    def purge_ip_domains(self) -> int:
        """删掉域名库里以 IP 访问的条目（历史版本累计下来的，新版不再入库）。"""
        conn = self.connect()
        rows = conn.execute("SELECT root_domain FROM domain_catalog").fetchall()
        ips = [str(row[0]) for row in rows if is_ip_host(str(row[0] or ""))]
        if not ips:
            return 0
        with conn:
            conn.executemany("DELETE FROM domain_catalog WHERE root_domain = ?",
                             [(root,) for root in ips])
            conn.executemany("DELETE FROM domain_day_sync WHERE root_domain = ?",
                             [(root,) for root in ips])
        return len(ips)

    def pending_ai_domains(self, limit: int = 500, is_white=None) -> list:
        """还没 AI 分析过的域名（``ai_ts = 0`` 且没有标签），按访问量从高到低。

        ``ai_fail`` 满 3 次的排到最后并不再自动送：模型答不出的域名不该每天
        反复占用当天的分析名额。白名单/IP 只能在 Python 里过滤，所以 SQL
        多取一倍，过滤后再截断。
        """
        try:
            limit = max(1, int(limit))
        except (TypeError, ValueError):
            limit = 500
        rows = self.connect().execute(
            "SELECT root_domain FROM domain_catalog "
            "WHERE ai_ts = 0 AND tags = '' AND ai_fail < 3 "
            "ORDER BY ai_fail ASC, hits DESC, last_ts DESC LIMIT ?",
            (limit * 2,)).fetchall()
        roots = [str(row[0]).strip().lower() for row in rows if str(row[0] or "").strip()]
        roots = [root for root in roots if not is_ip_host(root)]
        if callable(is_white):
            roots = [root for root in roots if not is_white(root)]
        return roots[:limit]

    def _domain_query_rows(self, keyword: str = "", tag: str = "", risk: str = "",
                           state: str = "", is_white=None,
                           limit: int = 20000) -> list:
        """按筛选条件取出域名行（不分页），列表和导出共用。

        ``state`` 的 white / unwhite 与「加白后从列表隐藏」都在 Python 里按
        ``is_white(root)`` 判定：白名单是通配符规则，SQL 里表达不了。
        """
        clauses, params = [], []
        kw = (keyword or "").strip().lower()
        if kw:
            clauses.append("root_domain LIKE ?")
            params.append("%" + kw + "%")
        if tag:
            # tags 存的是 JSON 数组，按 '"标签"' 做精确匹配，避免「视频」命中「短视频」
            clauses.append("tags LIKE ?")
            params.append('%"' + str(tag).replace('"', "") + '"%')
        if risk == "none":
            # 真正没定级：人工和 AI 都没给结论
            clauses.append("risk_level = '' AND ai_level = ''")
        elif risk:
            clauses.append(
                "CASE WHEN risk_level <> '' THEN risk_level ELSE ai_level END = ?")
            params.append(str(risk))
        if state == "unlabeled":
            clauses.append("ai_ts = 0 AND tags = ''")
        elif state == "labeled":
            clauses.append("(ai_ts > 0 OR tags <> '')")
        elif state == "suggested":
            clauses.append("ai_level <> '' AND risk_level = ''")
        sql = "SELECT * FROM domain_catalog"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY hits DESC, last_ts DESC LIMIT ?"
        rows = [dict(row) for row in
                self.connect().execute(sql, params + [max(1, int(limit))]).fetchall()]
        # 纯 IP 不参与域名分析（后台清理之前也先在这里挡掉，页面上立刻看不到）
        rows = [row for row in rows if not is_ip_host(row["root_domain"])]
        if callable(is_white):
            if state == "white":
                rows = [row for row in rows if is_white(row["root_domain"])]
            else:
                # 默认（以及 unwhite）都不显示已加白的域名：加白即从分析列表隐藏，
                # 但记录还在库里，撤销加白后标签和定级不会丢
                rows = [row for row in rows if not is_white(row["root_domain"])]
        return rows

    @staticmethod
    def _decorate_domain(item: dict, is_white=None) -> dict:
        item["tags"] = parse_domain_tags(item.get("tags"))
        # 有效等级：人工定过就用人工的，没定级才拿 AI 建议顶上
        manual = str(item.get("risk_level") or "").strip().lower()
        auto = str(item.get("ai_level") or "").strip().lower()
        item["level"] = manual or auto or ""
        item["level_source"] = "manual" if manual else ("ai" if auto else "")
        item["whitelisted"] = bool(is_white(item["root_domain"])) if callable(is_white) else False
        return item

    def domain_export(self, keyword: str = "", tag: str = "", risk: str = "",
                      state: str = "", is_white=None) -> list:
        """导出用：返回全部命中的域名行（带上解析后的标签与有效等级）。"""
        rows = self._domain_query_rows(keyword, tag, risk, state, is_white)
        return [self._decorate_domain(row, is_white) for row in rows]

    def domain_list(self, keyword: str = "", tag: str = "", risk: str = "",
                    state: str = "", page: int = 1, page_size: int = 50,
                    is_white=None) -> dict:
        """域名库分页查询。``is_white(root)`` 用来算「是否已加白」。

        默认不显示已加白的域名（加白即从分析列表隐藏，记录保留在库里）；
        ``state=white`` 只显示已加白，``state=unwhite`` 只显示没加白的。

        等级一律按「人工优先、AI 兜底」：``risk_level`` 没填时用 ``ai_level``，
        所以筛选 low/mid/high 命中的是有效等级，而不是只看人工结论。
        """
        rows = self._domain_query_rows(keyword, tag, risk, state, is_white)
        total = len(rows)
        try:
            page = max(1, int(page))
        except (TypeError, ValueError):
            page = 1
        try:
            size = min(200, max(10, int(page_size)))
        except (TypeError, ValueError):
            size = 50
        start = (page - 1) * size
        items = [self._decorate_domain(row, is_white)
                 for row in rows[start:start + size]]
        return {"total": total, "page": page, "page_size": size, "items": items}

    def domain_summary(self, is_white=None) -> dict:
        """域名库汇总。默认口径排除已加白域名，与列表一致。

        每次请求都做一遍全表聚合，所以加 2 秒缓存：AI 分析刚写完、加白刚改完
        时由调用方 ``clear_domain_cache()`` 主动清掉，用户看到的仍是新数字。
        """
        cached = self._domain_cache
        now = time.monotonic()
        if cached and cached[0] > now:
            return dict(cached[1])
        level = "COALESCE(NULLIF(risk_level, ''), ai_level)"
        rows = self.connect().execute(
            "SELECT root_domain, risk_level, ai_level, tags, ai_ts FROM domain_catalog"
        ).fetchall()
        data = {"total": 0, "labeled": 0, "low": 0, "mid": 0, "high": 0,
                "suggested": 0, "unrated": 0}
        for row in rows:
            root = str(row["root_domain"] or "")
            if callable(is_white):
                try:
                    if is_white(root):
                        continue
                except Exception:  # noqa: BLE001 - 单条规则异常按未加白处理
                    pass
            manual = str(row["risk_level"] or "").strip().lower()
            auto = str(row["ai_level"] or "").strip().lower()
            effective = manual or auto
            data["total"] += 1
            if int(row["ai_ts"] or 0) > 0 or str(row["tags"] or ""):
                data["labeled"] += 1
            if effective in ("low", "mid", "high"):
                data[effective] += 1
            if auto and not manual:
                data["suggested"] += 1
            if not manual and not auto:
                data["unrated"] += 1
        self._domain_cache = (time.monotonic() + 2.0, dict(data))
        return data

    def clear_domain_cache(self) -> None:
        """加白/删规则/分析完成后调用，让汇总数字立刻变。"""
        self._domain_cache = (0.0, {})

    def domain_tag_counts(self, limit: int = 80, is_white=None) -> list:
        """标签候选：把域名库里的 JSON 标签摊开计数，供筛选下拉用。

        已加白的域名不参与统计，否则下拉里的标签计数会虚高、点进去又查不到。
        """
        counts = {}
        for row in self.connect().execute(
                "SELECT root_domain, tags FROM domain_catalog WHERE tags <> ''").fetchall():
            if callable(is_white):
                try:
                    if is_white(row["root_domain"]):
                        continue
                except Exception:  # noqa: BLE001 - 单条规则异常按未加白处理
                    pass
            for tag in parse_domain_tags(row["tags"]):
                counts[tag] = counts.get(tag, 0) + 1
        ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        return [{"tag": tag, "count": count} for tag, count in ordered[:limit]]

    def get_domains(self, roots: list) -> list:
        cleaned = [str(root).strip().lower() for root in roots or [] if str(root).strip()]
        if not cleaned:
            return []
        placeholders = ",".join("?" for _ in cleaned)
        rows = self.connect().execute(
            "SELECT * FROM domain_catalog WHERE root_domain IN (%s) ORDER BY hits DESC"
            % placeholders, cleaned).fetchall()
        items = [dict(row) for row in rows]
        for item in items:
            item["tags"] = parse_domain_tags(item.get("tags"))
        return items

    def save_domain_ai(self, root: str, tags: list, ai_level: str, note: str,
                       model: str) -> bool:
        """写入 AI 分析结果：标签直接生效，等级只作为「建议」。"""
        conn = self.connect()
        with conn:
            cursor = conn.execute(
                "UPDATE domain_catalog SET tags = ?, ai_level = ?, ai_note = ?, "
                "ai_model = ?, ai_ts = ?, ai_fail = 0 WHERE root_domain = ?",
                (json.dumps(list(tags or []), ensure_ascii=False), ai_level or "",
                 note or "", model or "", int(time.time()), str(root)))
        self.clear_domain_cache()
        return cursor.rowcount > 0

    def mark_ai_fail(self, roots: list) -> int:
        """模型没给出结果的域名记一次失败，满 3 次后不再自动送分析。"""
        cleaned = [str(root).strip().lower() for root in roots or [] if str(root).strip()]
        if not cleaned:
            return 0
        placeholders = ",".join("?" for _ in cleaned)
        conn = self.connect()
        with conn:
            cursor = conn.execute(
                "UPDATE domain_catalog SET ai_fail = ai_fail + 1 "
                "WHERE root_domain IN (%s) AND ai_ts = 0" % placeholders, cleaned)
        return cursor.rowcount

    def set_domain_risk(self, roots: list, level: str, operator: str = "") -> int:
        cleaned = [str(root).strip().lower() for root in roots or [] if str(root).strip()]
        if not cleaned or level not in ("", "low", "mid", "high"):
            return 0
        placeholders = ",".join("?" for _ in cleaned)
        conn = self.connect()
        with conn:
            cursor = conn.execute(
                "UPDATE domain_catalog SET risk_level = ?, risk_by = ?, risk_ts = ? "
                "WHERE root_domain IN (%s)" % placeholders,
                [level, operator or "", int(time.time())] + cleaned)
        return cursor.rowcount

    def set_domain_tags(self, roots: list, tags: list, mode: str = "set") -> int:
        """人工改标签：``set`` 整组覆盖，``append`` 合并去重。

        一次读出再批量写，别在事务里对每个域名各查一次（批量 200 个时是 400 次往返）。
        """
        cleaned = [str(root).strip().lower() for root in roots or [] if str(root).strip()]
        if not cleaned:
            return 0
        placeholders = ",".join("?" for _ in cleaned)
        conn = self.connect()
        updates = []
        with conn:
            rows = conn.execute(
                "SELECT root_domain, tags FROM domain_catalog WHERE root_domain IN (%s)"
                % placeholders, cleaned).fetchall()
            for row in rows:
                current = parse_domain_tags(row["tags"])
                merged = list(tags or []) if mode == "set" else current + list(tags or [])
                unique = []
                for tag in merged:
                    text = str(tag).strip()
                    if text and text not in unique:
                        unique.append(text)
                updates.append((json.dumps(unique, ensure_ascii=False), row["root_domain"]))
            if updates:
                conn.executemany(
                    "UPDATE domain_catalog SET tags = ? WHERE root_domain = ?", updates)
        if updates:
            self.clear_domain_cache()
        return len(updates)

    # -------------------------------------------------------- 跳过名单表
    def list_skip_entries(self, enabled_only: bool = False) -> list:
        sql = "SELECT * FROM skip_entries"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY entry_type, value"
        return [dict(row) for row in self.connect().execute(sql).fetchall()]

    def add_skip_entry(self, entry_type: str, value: str, remark: str = "",
                       enabled: bool = True, expires_at: int = 0):
        conn = self.connect()
        with conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO skip_entries"
                "(entry_type, value, remark, enabled, created_at, expires_at) "
                "VALUES(?, ?, ?, ?, ?, ?)",
                (entry_type, value, remark, 1 if enabled else 0, now_text(),
                 int(expires_at or 0)),
            )
        return cursor.lastrowid if cursor.rowcount else None

    def update_skip_entry(self, entry_id: int, **fields) -> bool:
        allowed = {k: v for k, v in fields.items()
                   if k in ("entry_type", "value", "remark", "enabled", "expires_at")}
        if not allowed:
            return False
        assignments = ", ".join(f"{key} = ?" for key in allowed)
        params = list(allowed.values()) + [entry_id]
        conn = self.connect()
        with conn:
            cursor = conn.execute(f"UPDATE skip_entries SET {assignments} WHERE id = ?", params)
        return cursor.rowcount > 0

    def delete_skip_entry(self, entry_id: int) -> bool:
        conn = self.connect()
        with conn:
            cursor = conn.execute("DELETE FROM skip_entries WHERE id = ?", (entry_id,))
        return cursor.rowcount > 0

    # ------------------------------------------------------------ 记录查询
    @staticmethod
    def _build_filters(filters: dict) -> tuple[str, list]:
        clauses, params = [], []
        start = filters.get("start_ts")
        end = filters.get("end_ts")
        if start:
            clauses.append("visit_ts >= ?")
            params.append(int(start))
        if end:
            clauses.append("visit_ts <= ?")
            params.append(int(end))
        ip = (filters.get("src_ip") or "").strip()
        if ip:
            clauses.append("src_ip = ?")
            params.append(ip)
        user = (filters.get("user_name") or "").strip()
        if user:
            # 用户（UserName）来自防火墙日志，可能带域前缀，这里按「包含」模糊匹配
            clauses.append("LOWER(user_name) LIKE ?")
            params.append(f"%{user.lower()}%")
        mac = normalize_mac(filters.get("src_mac") or "")
        if mac:
            clauses.append("src_mac = ?")
            params.append(mac)
        domain = (filters.get("domain") or "").strip().lower()
        if domain:
            clauses.append("LOWER(domain) LIKE ?")
            params.append(f"%{domain}%")
        report_mode = (filters.get("report_mode") or "").strip()
        if report_mode:
            clauses.append("report_mode = ?")
            params.append(report_mode)
        # 来源防火墙：主机名或发送方 IP 任一匹配即可
        firewall = (filters.get("firewall") or "").strip()
        if firewall:
            clauses.append("(syslog_host = ? OR sender_ip = ?)")
            params.extend([firewall, firewall])
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    def query_overview(self, filters: dict, page: int, page_size: int) -> dict:
        """按用户（UserName）汇总：非法次数、首次/最近时间、涉及域名数、关联 IP/MAC。

        分两段查：先把「每个用户的次数 / 首次 / 最近时间」聚合出来并分页，再只对**本页
        这几个用户**算去重域名数与关联 IP/MAC。原因是 ``COUNT(DISTINCT domain)`` 会让
        这一轮 GROUP BY 给每个用户各维护一份域名临时表，几百万行时比不带它的聚合慢一个
        量级（现场实测：概览最慢的就是这一步）；拆开之后第二段只扫本页这些用户的行。
        """
        where, params = self._build_filters(filters)
        # 明细只在内存库里，聚合是毫秒级，不再需要 heavy 闸门和分两段查
        return self.current_day().overview(where, params, page, page_size)

    def query_records(self, filters: dict, page: int, page_size: int) -> dict:
        where, params = self._build_filters(filters)
        return self.current_day().query_page(where, params, page, page_size)

    def get_record(self, record_id: int) -> dict | None:
        """按 id 取单条记录（含原始报文），供“查看原始日志”使用。"""
        item = self.current_day().get_record(record_id)
        if item is None:
            return None
        if not item.get("raw"):
            item["raw"] = self._raw_from_disk(record_id)
        return item

    def _raw_from_disk(self, record_id: int) -> str:
        """内存库不收原始报文，详情页要正文时按 id 去当日冷备取一次。

        冷备是异步批量落盘的（最多滞后 2 秒），刚收到的记录点开详情时按 id
        可能还查不到。这里先正常读一次，没读到就把待写队列刷下去再读一次——
        宁可多等几毫秒，也别让详情页显示「原始日志为空」。
        """
        text = self._read_raw_file(record_id)
        if text:
            return text
        try:
            self.current_day().flush()
        except Exception:
            return ""
        return self._read_raw_file(record_id)

    def _read_raw_file(self, record_id: int) -> str:
        path = self._day_db_path()
        if not os.path.isfile(path):
            return ""
        try:
            conn = sqlite3.connect(path, timeout=5.0)
            try:
                row = conn.execute(
                    "SELECT raw FROM illegal_records WHERE id = ?", (int(record_id),)
                ).fetchone()
                return (row[0] or "") if row else ""
            finally:
                conn.close()
        except sqlite3.Error:
            return ""

    def iter_records(self, filters: dict):
        """导出用：从当日冷备顺序读，不占内存库的锁（几万行也就几秒）。

        冷备是异步批量落盘的，导出前必须先把待写队列刷下去，否则最后 2 秒
        收到的记录会漏在 CSV 外面（现场就出现过「导出比页面少一截」）。
        """
        where, params = self._build_filters(filters)
        day = self.current_day()
        path = day.disk_path

        def gen():
            try:
                day.flush()
            except Exception:
                pass
            conn = sqlite3.connect(path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            try:
                cursor = conn.execute(
                    f"""
                    SELECT src_ip, src_mac, domain, url, application, protocol, action,
                           url_category, policy_name, user_name, dst_ip, dst_port,
                           matched_rule, report_mode, visit_ts, received_ts,
                           syslog_host, sender_ip
                    FROM illegal_records
                    {where}
                    ORDER BY visit_ts DESC, id DESC
                    """,
                    params,
                )
                for row in cursor:
                    yield row
            finally:
                conn.close()

        return gen()

    @staticmethod
    def _time_clause(start_ts: int | None, end_ts: int | None) -> tuple:
        """按 visit_ts 拼一个范围条件。

        下拉候选、域名排行榜这些都是整表聚合：不限定范围时现场几百万行要跑几十秒，
        带上范围就能走 idx_records_visit_ts 把要扫的行数压下来（页面默认只统计当天）。
        """
        clauses, params = [], []
        if start_ts:
            clauses.append("visit_ts >= ?")
            params.append(int(start_ts))
        if end_ts:
            clauses.append("visit_ts <= ?")
            params.append(int(end_ts))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    # 下拉候选 / 域名排行这类整表聚合：结果进 opt: 缓存（写入不清它，自然过期），
    # 过期后由后台线程重算，请求线程拿旧值走人 —— 它们单个就是几十秒到几分钟。
    OPTION_STAT_TTL = 900.0

    def distinct_values(self, column: str, limit: int = 300,
                        start_ts: int | None = None, end_ts: int | None = None) -> list:
        return self.current_day().distinct(column, limit, start_ts, end_ts)

    def distinct_firewalls(self, limit: int = 100, start_ts: int | None = None,
                           end_ts: int | None = None) -> list:
        """出现过的来源防火墙（优先主机名，没有就退回发送方 IP）。"""
        return self.current_day().distinct_firewalls(limit, start_ts, end_ts)

    def domain_stats(self, limit: int = 10, start_ts: int | None = None,
                     end_ts: int | None = None) -> list:
        """非法访问最多的域名 TOP N —— 按二级域名合并后统计。"""
        merged: dict = {}
        for row in self.current_day().domain_rows(start_ts, end_ts):
            root = registrable_domain(row["domain"]) or row["domain"] or "(空)"
            last_ts = row["last_ts"] or 0
            item = merged.get(root)
            if item is None:
                merged[root] = {"domain": root, "cnt": row["cnt"], "last_ts": last_ts}
            else:
                item["cnt"] += row["cnt"]
                if last_ts > item["last_ts"]:
                    item["last_ts"] = last_ts
        items = sorted(merged.values(),
                       key=lambda entry: (-entry["cnt"], -entry["last_ts"]))[:limit]
        for item in items:
            item["last_time"] = format_ts(item["last_ts"])
        return items

    # -------------------------------------------------------------- 清理
    def delete_by_range(self, start_ts: int | None, end_ts: int | None) -> int:
        """清空当天的明细。

        明细只保留当天，历史数据在每天 00:00 已归档成 CSV，库里没有可删的历史区间；
        这里只保留「清空今天」的语义，供运维脚本/接口使用。

        同步水位要一起清掉：否则重启后全量模式拿「新数据 - 旧水位」会算出负数，
        清空后的新访问就再也进不了域名库。
        """
        today = self.current_day().day
        removed = self.current_day().delete_all()
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM domain_day_sync WHERE day = ?", (today,))
        self._clear_count_cache(include_daily=True)
        return removed

    def delete_expired_illegal(self, days: int) -> int:
        """兼容旧调用：新架构下明细每天自动归档，没有「过期」可删。"""
        return 0
