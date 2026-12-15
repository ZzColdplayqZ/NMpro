"""全局重查询闸门：几路全表统计排队过，别同时抢同一个 SQLite。

现场那次「网页端整体卡死」的根因不是某一路统计慢，而是**几路全表统计同时开跑**：
预热线程要数 3313 万行 ``metric_samples``、``/api/overview`` 要对 297 万行
``illegal_records`` 做 ``GROUP BY src_ip`` + ``COUNT(DISTINCT domain)``、
``/api/filters/options`` 的 ``distinct_firewalls`` 又因为 ``COALESCE(NULLIF(...))``
只能整段扫…… 这些统计各自都有「按 key 单飞 + 长缓存」，但 **key 之间不互斥**，
同一时刻仍在抢同一个 SQLite 连接池/磁盘，谁都被拖成几十秒。

这里放一把闸门：所有「重查询」（整表 COUNT、GROUP BY、DISTINCT）在真正跑
SQL 之前都先过一遍，并发默认 1（``config.json`` 的 ``heavy_query.concurrency``
可以调到 2）。轻查询（主键取单条、走索引的几十毫秒级）**不要**用闸门，否则会把
正常请求也串成一队。

5.25 起数据库拆成两个文件（``audit.db`` 放日志、``devices.db`` 放设备），闸门也
**按库各一把**：日志的 ``GROUP BY src_ip`` 跑八十秒时，设备页面的统计不必跟在后面
排队——它们读写的是另一个文件，本来就不冲突。用 :func:`gate_for` 取对应库的闸门，
:func:`heavy_query` 多了 ``db`` 参数。

两类等待策略，由调用方（或「是不是后台线程」）决定：

- 请求线程：等不到空位就照旧直接算（``bypass``）—— 慢一点总比页面没数据好；
- 后台刷新/预热线程：等不到就跳过这一轮（``skip``），留着旧缓存，把闸门让给
  正在等结果的请求。后台线程用 :func:`background` 标记一下即可，内部所有重查询
  自动变成「让路」模式。

另外，每次占闸门都会在 :mod:`server.progress` 上登记一条，页面右上角据此显示
「正在算什么、已用多久」。估算靠历史耗时，不需要改 SQL。
"""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager

from . import progress

DEFAULT_CONCURRENCY = 1
DEFAULT_WAIT = 120.0
# 同类事件的日志合并窗口：同一个 name 每分钟最多记一条，别让运行日志被刷满
LOG_COOLDOWN = 60.0

_TLS = threading.local()


class HeavyQueryGate:
    """一个库一把的重查询闸门。"""

    def __init__(self, concurrency: int = DEFAULT_CONCURRENCY, wait: float = DEFAULT_WAIT):
        self._sem = threading.BoundedSemaphore(max(1, int(concurrency)))
        self._concurrency = max(1, int(concurrency))
        self._wait = float(wait)
        self._enabled = True
        self._lock = threading.Lock()
        self._holder = ""
        self._waiting = 0
        self._active = 0
        self._peak = 0
        self._logger = None
        self._log_at: dict = {}
        self._stats = {"runs": 0, "waits": 0, "wait_seconds": 0.0,
                       "bypassed": 0, "skipped": 0}

    # ------------------------------------------------------------ 配置
    def configure(self, concurrency: int | None = None, wait: float | None = None,
                  enabled: bool | None = None) -> None:
        """按配置调整闸门。

        ``enabled=False`` 时所有重查询直接放行（现场若发现排队反而更慢，可以一键关掉
        退回旧行为，不用改代码）。
        """
        with self._lock:
            if concurrency is not None:
                concurrency = max(1, int(concurrency))
                if concurrency != self._concurrency:
                    self._concurrency = concurrency
                    self._sem = threading.BoundedSemaphore(concurrency)
            if wait is not None:
                self._wait = max(0.0, float(wait))
            if enabled is not None:
                self._enabled = bool(enabled)

    def set_logger(self, logger) -> None:
        """挂一个 ``logger(str)``，等待超时/跳过时记一条（同类事件有合并窗口）。"""
        self._logger = logger

    @property
    def enabled(self) -> bool:
        return self._enabled

    def snapshot(self) -> dict:
        """当前占用与累计统计（排查用）。``peak`` 是见过的最大同时重查询路数。"""
        with self._lock:
            data = dict(self._stats)
            data.update({"holder": self._holder, "waiting": self._waiting,
                         "active": self._active, "peak": self._peak,
                         "concurrency": self._concurrency, "enabled": self._enabled})
        return data

    def reset_stats(self) -> None:
        """清零累计统计（排查/自测用）。"""
        with self._lock:
            for key in self._stats:
                self._stats[key] = 0.0 if key == "wait_seconds" else 0
            self._peak = self._active

    # ------------------------------------------------------------ 闸门本体
    def _note(self, kind: str, name: str, waited: float = 0.0) -> None:
        logger = None
        holder = ""
        with self._lock:
            self._stats[kind] = self._stats.get(kind, 0) + 1
            now = time.time()
            fire = now - self._log_at.get(kind, 0.0) >= LOG_COOLDOWN
            if fire:
                self._log_at[kind] = now
                logger, holder = self._logger, self._holder
        if not fire or logger is None:
            return
        try:
            if kind == "skipped":
                logger("重查询闸门：%s 等不到空位（当前在跑 %s），本轮跳过、稍后再算"
                       % (name, holder or "未知"))
            else:
                logger("重查询闸门：%s 等了 %.0f 秒仍没空位（当前在跑 %s），本次直接放行"
                       % (name, waited, holder or "未知"))
        except Exception:
            pass

    @contextmanager
    def hold(self, name: str, wait: float | None = None, on_timeout: str | None = None):
        """占一个重查询名额。

        产出 ``True``（可以算）/ ``False``（本轮跳过，调用方要用旧值或直接返回）。
        同一线程内部嵌套调用的（闸门内部自己调另一处统计）直接放行，不会自我死锁。
        """
        depth = getattr(_TLS, "depth", 0)
        if not self._enabled or depth:
            _TLS.depth = depth + 1
            try:
                yield True
            finally:
                _TLS.depth = depth - 1 if depth else 0
            return

        bg = bool(getattr(_TLS, "background", False))
        # 「排队执行」的后台线程：它们是唯一真正跑重查询的人，必须老老实实排队。
        # 以前后台线程只是「不等，拿不到就跳过」，可调用方并不看 hold() 产出的
        # True/False，结果照样开算 —— 九个整包统计就是这么同时压在库上的。
        hard = bool(getattr(_TLS, "must_wait", False))
        if on_timeout is None:
            on_timeout = "wait" if hard else ("skip" if bg else "bypass")
        if wait is None:
            # 后台线程不为一份展示数字干等，拿不到就下轮再说
            wait = 0.0 if (bg and not hard) else (-1.0 if hard else self._wait)

        started = time.time()
        # 先登记再排队：页面能看出「它在等闸门」，而不是等结果时一片空白
        tid = progress.begin(name, source="后台刷新" if bg else "")
        with self._lock:
            self._waiting += 1
        try:
            if wait < 0:
                # 后台重算线程：一直等到轮到自己。请求线程不等它，所以等多久都不伤人。
                acquired = self._sem.acquire()
            elif wait > 0:
                acquired = self._sem.acquire(timeout=wait)
            else:
                acquired = self._sem.acquire(blocking=False)
        finally:
            with self._lock:
                self._waiting -= 1

        if not acquired:
            if on_timeout == "skip":
                self._note("skipped", name)
                progress.end(tid, ok=False, note="闸门被占用，本轮跳过")
                yield False
                return
            # 闸门是保护，不是拒绝服务：等不到就直接放行，最坏退回旧行为。
            # 标记 depth，免得这段里再调别的统计又去排一次队。
            self._note("bypassed", name, time.time() - started)
            progress.step(tid, "闸门被占用，直接计算")
            _TLS.depth = 1
            try:
                yield True
            finally:
                _TLS.depth = 0
                progress.end(tid, ok=True)
            return

        waited = time.time() - started
        _TLS.depth = 1
        with self._lock:
            self._holder = name
            self._active += 1
            self._peak = max(self._peak, self._active)
            self._stats["runs"] += 1
            if waited > 0.05:
                self._stats["waits"] += 1
                self._stats["wait_seconds"] += waited
        try:
            yield True
        finally:
            _TLS.depth = 0
            with self._lock:
                self._holder = ""
                self._active -= 1
            self._sem.release()
            progress.end(tid, ok=True)


# 闸门按库分开：日志库（audit.db）和设备库（devices.db）各一把，互不排队。
_GATES: dict = {}
_GATE_LOCK = threading.Lock()
_SETTINGS = {"concurrency": DEFAULT_CONCURRENCY, "wait": DEFAULT_WAIT, "enabled": True}
_LOGGER = None


def enter_background(hard: bool = True) -> None:
    """把当前线程标记成「后台重算」。

    ``hard=True`` 时会**排队等闸门**而不是跳过：后台重算线程是唯一真正跑重查询的
    人，跳过就等于没闸门（以前的现场就是这样九路一起跑）。
    """
    _TLS.background = True
    _TLS.must_wait = bool(hard)


def gate_for(db: str = "log") -> HeavyQueryGate:
    """取某个库的闸门；第一次用到时按当前配置创建。"""
    name = str(db or "log")
    with _GATE_LOCK:
        found = _GATES.get(name)
        if found is None:
            found = HeavyQueryGate(concurrency=_SETTINGS["concurrency"],
                                   wait=_SETTINGS["wait"])
            found._enabled = bool(_SETTINGS["enabled"])
            found.set_logger(_LOGGER)
            _GATES[name] = found
        return found


gate = None  # 占位，真正的对象在下面创建（保持 ``heavy.gate`` 的旧写法可用）


def configure(concurrency: int | None = None, wait: float | None = None,
              enabled: bool | None = None) -> None:
    with _GATE_LOCK:
        if concurrency is not None:
            _SETTINGS["concurrency"] = max(1, int(concurrency))
        if wait is not None:
            _SETTINGS["wait"] = max(0.0, float(wait))
        if enabled is not None:
            _SETTINGS["enabled"] = bool(enabled)
        gates = list(_GATES.values())
    for item in gates:
        item.configure(concurrency=concurrency, wait=wait, enabled=enabled)


def set_logger(logger) -> None:
    global _LOGGER
    with _GATE_LOCK:
        _LOGGER = logger
        gates = list(_GATES.values())
    for item in gates:
        item.set_logger(logger)


def snapshot() -> dict:
    """所有闸门的快照（``{"log": {...}, "devices": {...}}``）。"""
    with _GATE_LOCK:
        names = list(_GATES.keys())
    return {name: _GATES[name].snapshot() for name in names}


def attach_progress(path: str) -> None:
    """把耗时统计挂到 ``data/progress_stats.json``（重启后仍有估算基准）。"""
    progress.board.attach(path, logger=_LOGGER)


gate = gate_for("log")


@contextmanager
def background():
    """``with heavy.background():`` —— 标记当前线程是「后台刷新/预热」。

    这之后该线程里的重查询都走「让路」模式：拿不到空位就跳过这一轮（``skip``），
    留着旧缓存，把闸门让给正在等结果的请求线程。
    """
    old = getattr(_TLS, "background", False)
    _TLS.background = True
    try:
        yield
    finally:
        _TLS.background = old


def heavy_query(name: str, wait: float | None = None, on_timeout: str = "bypass",
                db: str = "log"):
    """重查询的统一入口：``with heavy_query("overview"): ...``。

    默认 ``bypass``：等不到空位也照样放行 —— 闸门是保护（别几路一起压库），不是拒绝
    服务（宁可慢一点，也不能让页面没数据）。自己管缓存、可以「这一轮不算」的后台补数
    请直接用 :meth:`HeavyQueryGate.hold` 且不传 ``on_timeout``（后台线程自动走 skip）。

    ``db="devices"`` 时走设备库那把闸门，和日志库的统计互不排队。
    """
    return gate_for(db).hold(name, wait=wait, on_timeout=on_timeout)
