"""日志中心：独立的 syslog 监听实例（绑定地址 / 端口 / 来源 IP 白名单）。

和 URL 审计那条接收链路（``server/receiver.py`` + ``server/parser.py``）完全分开：
那边只认深信服 / 网康那类 URL 审计日志，格式对不上就丢；这边是通用的
RFC3164 / RFC5424 解析，**认不出来的报文也照样留一条**（原文进 Message 列），
保证「收到的日志一条都不丢」。

一个监听端口一条 UDP 接收线程：同一个「监听地址 + 端口」上的实例共用一个 socket，
收到报文后按来源 IP 分发（有白名单的实例各收各的，留空的那个兜底收没人认领的），
再进同一个队列，由落库线程批量写进 ``log_records`` 表 —— 页面按 ``id`` 增量拉取，
看到的就是实时日志。
「定时保存」按时把**上次保存之后的增量**追加导出成文本文件，老数据不会重复写。

数据表：``log_listeners``（监听实例）、``log_records``（日志明细）。
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import os
import queue
import re
import socket
import sqlite3
import threading
import time

from . import heavy
from .database import now_ts
from .receiver import IS_WINDOWS, diagnose_udp_port

# ---------------------------------------------------------------- syslog 常量
FACILITIES = (
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
    "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
)
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")

# 页面（以及告警表达式变量）里用的列名，顺序即表格列顺序
COLUMNS = ("Time", "Host", "Facility", "Priority", "Tag", "Message")

_MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
           "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

_PRI_RE = re.compile(r"^<(\d{1,3})>")
# RFC5424: 1 2003-10-11T22:14:15.003Z host app procid msgid sd msg
_RFC5424_RE = re.compile(r"^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", re.S)
# RFC3164: Oct 11 22:14:15 host tag: msg
_RFC3164_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})\s+(.*)$", re.S)
# tag 后面可能带进程号：sshd[1234]:
_TAG_RE = re.compile(r"^([^\s:\]]+)(?:\[(\d+)\])?:\s?(.*)$", re.S)
_ISO_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")
# H3C/华为把年份缀在时间后面：``Oct 10 13:11:04 2026 hx-1 %%10SHELL/...``
_YEAR_RE = re.compile(r"^(\d{4})\s+(?=\S)")

DEFAULT_SAVE_MINUTES = 60
DEFAULT_RETENTION_DAYS = 30

# 定时保存一次从库里取多少条。以前取一批（10 万条）就收工，现场单实例一天
# 一百多万条，等于每天只导 10 万条、文件永远是 64MB —— 现在按批循环导到追平。
SAVE_BATCH = 50_000
# 一轮定时保存最多占用多久：攒了几天的积压要一次补完（几百 MB 级写入），
# 给足时间；到点还没导完就交回给 20 秒后的下一轮，不会占死后台线程。
SAVE_DEFAULT_SECONDS = 900
# 页面上点「立即保存」：请求别挂太久，导不完剩下的交给后台定时任务。
SAVE_MANUAL_SECONDS = 60
SAVE_MANUAL_ROWS = 200_000

# 清理过期明细时**一次事务删多少条**。以前是一条 DELETE 删掉几天积压（现场 1200 万
# 条级），SQLite 会把这次删除涉及的每一页都先写进 WAL：WAL 一涨就是二三十 GB，
# checkpoint 追不上，整个库的读都得先过大日志 —— 现场就是这么"网页突然没响应"的。
# 现在改成小批提交，批与批之间顺手 checkpoint，WAL 涨不过几十 MB。
PRUNE_BATCH = 20_000
# 一轮清理最多占多久（后台每小时跑一次，没删完下一轮接着删，不会拖死整轮）
PRUNE_SECONDS = 600.0

# 落库线程攒多久再提交一次。log_records 上带好几个索引，来一条提交一条等于
# 每次 commit 都要把每个索引的叶子页各写一遍 WAL —— 现场 65 条/秒就压出
# 2~3MB/s 的 WAL，库盘只有 10MB/s，checkpoint 追不上、网页跟着卡。
# 攒 1 秒一次提交，同样多的数据 WAL 小一个量级（页面按 id 增量拉，看不出差别）。
WRITE_WINDOW = 1.0

# 缓存里「这个键还没有任何值」与「值是 None」要区分开：前者要等后台算完，
# 后者直接按「没有」返回。
_UNSET = object()


def facility_name(num) -> str:
    if num is None:
        return ""
    return FACILITIES[int(num)] if 0 <= int(num) < len(FACILITIES) else str(num)


def severity_name(num) -> str:
    if num is None:
        return ""
    return SEVERITIES[int(num)] if 0 <= int(num) < len(SEVERITIES) else str(num)


def format_ts(stamp) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(stamp or 0)))


# ------------------------------------------------------------------ 报文解析
def parse_syslog(text: str, src_ip: str = "", now: int | None = None) -> dict:
    """把一条 syslog 报文解析成字段表。

    依次尝试 RFC5424、RFC3164，都不匹配就退化成「整条原文进 Message」。
    解析失败绝不抛异常 —— 一条畸形报文不该把整条链路打断。
    """
    received = int(now if now is not None else time.time())
    raw = (text or "").rstrip("\r\n")
    body, facility, severity = raw, None, None

    match = _PRI_RE.match(body)
    if match:
        try:
            candidate = int(match.group(1))
        except ValueError:
            candidate = -1
        if 0 <= candidate <= 191:
            facility, severity = candidate // 8, candidate % 8
            body = body[match.end():]

    ts, host, tag, message = received, "", "", body

    m = _RFC5424_RE.match(body)
    if m:
        parsed = _parse_iso_time(m.group(2))
        if parsed:
            ts = parsed
        host = "" if m.group(3) in ("-", "") else m.group(3)
        tag = "" if m.group(4) in ("-", "") else m.group(4)
        tail = m.group(7)
        if tail.startswith("-"):
            message = tail[1:].lstrip(" ")
        elif tail.startswith("["):
            end = _structured_end(tail)
            message = tail[end:].lstrip(" ") if end > 0 else tail
        else:
            message = tail
        message = message.lstrip("\ufeff")
        return _result(raw, received, ts, host, src_ip, facility, severity, tag, message)

    m = _RFC3164_RE.match(body)
    if m:
        year, rest = _split_vendor_year(m.group(6))
        ts = _parse_rfc3164_time(m.group(1), int(m.group(2)), int(m.group(3)),
                                 int(m.group(4)), int(m.group(5)), received, year)
        head, _, tail = rest.partition(" ")
        # 有的设备不带主机名，第一段直接就是 tag（以冒号结尾）
        if head.endswith(":"):
            host, tail = "", rest
        else:
            host = head
        tag, message = _split_tag(tail)
        return _result(raw, received, ts, host, src_ip, facility, severity, tag, message)

    # 完全没有标准头：整条进 Message，主机名退回来源 IP
    tag, message = _split_tag(body)
    return _result(raw, received, ts, host, src_ip, facility, severity, tag, message)


def _result(raw, received, ts, host, src_ip, facility, severity, tag, message) -> dict:
    return {
        "ts": int(ts),
        "recv_ts": int(received),
        "src_ip": src_ip or "",
        "host": (host or "").strip(),
        "facility": facility_name(facility),
        "priority": int(severity) if severity is not None else 0,
        "severity": severity_name(severity),
        "tag": (tag or "").strip(),
        "message": (message or "").strip(),
        "raw": raw,
    }


def _split_tag(text: str):
    match = _TAG_RE.match(text or "")
    if match and not match.group(1).startswith("<") and len(match.group(1)) <= 48:
        return match.group(1), match.group(3)
    return "", (text or "")


def _structured_end(text: str) -> int:
    """跳过 RFC5424 的结构化数据（``[a b="c"]``，可能有多个），返回结束位置。"""
    pos = 0
    while pos < len(text) and text[pos] == "[":
        depth, escaped = 0, False
        for index in range(pos, len(text)):
            char = text[index]
            if escaped:
                escaped = False
                continue
            if char == "\\":
                escaped = True
            elif char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if depth == 0:
                    pos = index + 1
                    break
        else:
            return -1
    return pos


def _parse_iso_time(text: str):
    if not text or text == "-":
        return None
    match = _ISO_RE.match(text)
    if not match:
        return None
    try:
        parts = [int(match.group(i)) for i in range(1, 7)]
        stamp = int(_dt.datetime(*parts).timestamp())
    except (ValueError, OSError):
        return None
    return stamp - _tz_offset(text[match.end():])


def _tz_offset(tail: str) -> int:
    """把 ``+08:00`` / ``Z`` 这类时区换算成秒数偏移。"""
    tail = (tail or "").strip()
    if not tail or tail[0] in ("Z", "z"):
        return 0
    match = re.match(r"([+-])(\d{2}):?(\d{2})", tail)
    if not match:
        return 0
    seconds = int(match.group(2)) * 3600 + int(match.group(3)) * 60
    return seconds if match.group(1) == "+" else -seconds


def _split_vendor_year(text: str):
    """切掉 H3C/华为缀在时间后面的年份，返回 ``(年份, 剩余报文)``。

    RFC3164 的时间是 ``Oct 10 13:11:04``，紧跟着便是主机名；H3C 会在中间插一个
    年份（``Oct 10 13:11:04 2026 hx-1 %%10SHELL/4/SHELL_CMD_MATCHFAIL: ...``）。
    不切掉的话主机名会被当成 ``2026``，真正的 ``hx-1`` 反而混进 Tag / Message。

    只有年份后面还跟着内容（主机名）时才认，免得把一个真叫 ``2026`` 的主机名吃掉。
    """
    match = _YEAR_RE.match(text or "")
    if match:
        year = int(match.group(1))
        if 1970 <= year <= 2099:
            return year, (text or "")[match.end():]
    return None, text


def _parse_rfc3164_time(month: str, day: int, hour: int, minute: int, second: int,
                        received: int, year: int | None = None) -> int:
    """RFC3164 的年是省掉的：先按今年算，比"现在"晚一天以上就认为是去年。

    报文里带了年份的（H3C 那种）直接用报文里的，不再猜。
    """
    number = _MONTHS.get(month)
    if not number:
        return received
    explicit = year is not None
    guess = int(year) if explicit else _dt.datetime.fromtimestamp(received).year
    try:
        stamp = int(_dt.datetime(guess, number, day, hour, minute, second).timestamp())
        if not explicit and stamp - received > 86400:
            stamp = int(_dt.datetime(guess - 1, number, day, hour, minute, second).timestamp())
    except (ValueError, OSError):
        return received
    return stamp


# -------------------------------------------------------------- 来源 IP 白名单
def parse_sources(text: str) -> list:
    """把 ``10.20.1.5, 10.21.0.0/24`` 解析成网络对象列表；空 = 不限。"""
    networks = []
    for item in re.split(r"[,;，；]", str(text or "")):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return networks


def port_group_key(listener: dict) -> tuple:
    """接收分组键：同一个「监听地址 + 端口」上的实例共用一个 socket。

    操作系统不允许同一个 UDP 端口绑两次（Windows 上第二个会直接报 10048），
    所以同端口的实例只能共用一个 socket、按来源 IP 分流，不能各绑各的。
    """
    return (str(listener.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0",
            int(listener.get("port") or 0))


def group_conflict(candidate: dict, others: list) -> str:
    """判断实例能否和同端口的其它实例共用一个端口，返回错误文案（空 = 可以）。

    两条规则：
    · 有白名单的实例之间来源 IP 不能重叠 —— 否则一个报文会同时进两个实例；
    · 白名单留空（「不限」）的实例最多一个 —— 它兜底收其它实例没认领的报文。
    """
    port = int(candidate.get("port") or 0)
    bind_ip = str(candidate.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
    mine = parse_sources(candidate.get("source_ips"))
    for other in others:
        name = other.get("name") or ("#%s" % other.get("id"))
        other_bind = str(other.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
        if other_bind != bind_ip:
            return ("端口 %d 上已有实例「%s」在 %s 上监听；同一个端口只能有一个监听地址，"
                    "请改成一致或换一个端口" % (port, name, other_bind))
        their = parse_sources(other.get("source_ips"))
        if not mine and not their:
            return ("端口 %d 上已有实例「%s」的来源也是「不限」；同一个端口最多只能有一个"
                    "不限来源的实例兜底" % (port, name))
        for net in their:
            if any(net.version == item.version and net.overlaps(item) for item in mine):
                return ("来源 IP 与实例「%s」（%s）重叠；同一个端口下各实例的来源 IP 不能重叠"
                        % (name, str(other.get("source_ips") or "").strip()))
    return ""


def source_allowed(networks: list, ip: str) -> bool:
    if not networks:
        return True
    try:
        address = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return any(address.version == net.version and address in net for net in networks)


def _safe_name(text: str) -> str:
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(text or "")) or "unknown"


def default_save_subdir(listener: dict) -> str:
    """默认保存子目录：来源 IP + 端口（多个来源 IP 取第一个）。"""
    sources = re.split(r"[,;，；]", str(listener.get("source_ips") or ""))
    first = sources[0].strip() if sources else ""
    host = first or str(listener.get("bind_ip") or "0.0.0.0")
    return "%s_%s" % (_safe_name(host), int(listener.get("port") or 0))


def resolve_save_dir(listener: dict, root: str) -> str:
    """实例的最终保存目录：填了绝对路径就用它，否则挂在保存根目录下。"""
    configured = str(listener.get("save_path") or "").strip()
    if not configured:
        return os.path.join(root, default_save_subdir(listener))
    configured = os.path.expandvars(configured)
    return configured if os.path.isabs(configured) else os.path.join(root, configured)


def record_day(row: dict) -> str:
    """一条明细该落到哪天的文件：按**记录时间**，不按保存那一刻。

    以前按保存时刻命名，一天导一次就把「昨天 18:30 到今天 18:30」的内容
    全写进今天的文件，文件里根本不是自然日的数据。设备时间解析不出来时
    退回接收时间。
    """
    stamp = int(row.get("ts") or 0)
    if stamp <= 0:
        stamp = int(row.get("recv_ts") or 0)
    if stamp <= 0:
        stamp = now_ts()
    return time.strftime("%Y-%m-%d", time.localtime(stamp))


def group_rows_by_day(rows: list) -> list:
    """把一批明细按日期分组（保持原来的 id 升序，组内顺序不变）。"""
    groups, index = [], {}
    for row in rows:
        day = record_day(row)
        pos = index.get(day)
        if pos is None:
            index[day] = len(groups)
            groups.append((day, []))
            pos = index[day]
        groups[pos][1].append(row)
    return groups


# ---------------------------------------------------------------------- 数据层
SCHEMA = """
CREATE TABLE IF NOT EXISTS log_listeners (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL DEFAULT '',
    bind_ip       TEXT NOT NULL DEFAULT '0.0.0.0',
    port          INTEGER NOT NULL DEFAULT 0,
    source_ips    TEXT NOT NULL DEFAULT '',
    save_path     TEXT NOT NULL DEFAULT '',
    save_minutes  INTEGER NOT NULL DEFAULT 60,
    enabled       INTEGER NOT NULL DEFAULT 1,
    remark        TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT '',
    last_save_ts  INTEGER NOT NULL DEFAULT 0,
    last_save_id  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_log_listeners_port ON log_listeners(port);

CREATE TABLE IF NOT EXISTS log_records (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    listener_id INTEGER NOT NULL DEFAULT 0,
    ts          INTEGER NOT NULL DEFAULT 0,
    recv_ts     INTEGER NOT NULL DEFAULT 0,
    src_ip      TEXT NOT NULL DEFAULT '',
    host        TEXT NOT NULL DEFAULT '',
    facility    TEXT NOT NULL DEFAULT '',
    priority    INTEGER NOT NULL DEFAULT 0,
    severity    TEXT NOT NULL DEFAULT '',
    tag         TEXT NOT NULL DEFAULT '',
    message     TEXT NOT NULL DEFAULT '',
    raw         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_log_records_listener ON log_records(listener_id, id);
CREATE INDEX IF NOT EXISTS idx_log_records_ts ON log_records(ts);
CREATE INDEX IF NOT EXISTS idx_log_records_src ON log_records(src_ip);
-- 页面上要筛的：来源 IP 下拉、级别。老库里 log_records 是千万行级，只有 src_ip 单列
-- 索引的话，配上 listener_id 和排序都要回表扫。
--   listener_src    ：给「来源 IP 分布」那个 GROUP BY 用 —— 把 ts 也放进索引，
--                     COUNT(*) 和 MAX(ts) 都能直接从索引里取，不用回表，
--                     200 万行上从 3.8s 降到 0.23s。
--   listener_src_id ：给「按来源 IP 筛明细、按 id 倒序」用（组内本来就有序）。
--   listener_sev    ：给「按级别筛明细、按 id 倒序」用。
-- 首次在已经攒了数据的库上建会花十几秒到一分钟（一次性），之后是 IF NOT EXISTS 跳过。
CREATE INDEX IF NOT EXISTS idx_log_records_listener_src ON log_records(listener_id, src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_log_records_listener_src_id ON log_records(listener_id, src_ip, id);
CREATE INDEX IF NOT EXISTS idx_log_records_listener_sev ON log_records(listener_id, severity, id);
"""


class LogCenterStore:
    """日志中心的表读写。复用 URL 审计那个 Database（同一个 audit.db）。"""

    # 「一共收了多少条」是整张 log_records 的 COUNT，而这表是随采集时间一直变大的：
    # 它挂在 ``/api/status`` 上，而每个页面都在轮询，等于全站都在为这一个展示数字
    # 重复扫表。页面上的条数晚几分钟对上没有任何影响，而清空 / 清理这类用户动作
    # 会显式让缓存失效，不会出现清完还显示旧数字。
    # 现场 25GB 的库、磁盘只有 15MB/s，一次整表 COUNT 就要一两分钟：TTL 必须比
    # 单次耗时大一个量级，否则后台线程会「扫完立刻再扫下一遍」把磁盘永远占满。
    COUNT_TTL = 600.0
    # 明细的「共 N 条」（分页器）与来源 IP 分布同样是整表聚合。页面上晚一两分钟看到准确
    # 数字没人介意，但每翻一页、每 3 秒一次的实时轮询都真算一次，几路一并发就能把库
    # 压死（现场 1514 端口的实例有一千万条明细）。这里按 RECORDS_TTL 缓存 + 单飞。
    RECORDS_TTL = 120.0
    # ``ttl<=0`` 强制真算时最多等闸门这么久（用户主动清空 / 清理完要立刻看到新数字）。
    STATUS_WAIT = 3.0

    # 请求线程最多等这么久：等不到就先给旧值 / 0，后台算完下一轮自然就有了。
    BG_WAIT = 0.5

    def __init__(self, db):
        self.db = db
        self._count_lock = threading.Lock()
        self._count_cache: dict = {}
        # 正在算的键：同一份统计只让一个线程去扫表，其它线程拿旧值顶着（单飞）
        self._count_busy: set = set()
        # 后台重算队列：整表 COUNT 一律交给这条线程，请求线程绝不自己扫
        self._bg_lock = threading.Lock()
        self._bg_queue: queue.Queue = queue.Queue()
        self._bg_queued: set = set()
        # 正在跑的那份：不再重复排队（整表统计要几分钟，TTL 早过了，否则跑完立刻再跑）
        self._bg_running: set = set()
        self._bg_waiters: dict = {}
        threading.Thread(target=self._bg_worker, name="logcenter-refresh",
                         daemon=True).start()

    def connect(self):
        return self.db.connect()

    def _clear_count_cache(self) -> None:
        with self._count_lock:
            self._count_cache.clear()

    def init_schema(self) -> None:
        conn = self.connect()
        with conn:
            conn.executescript(SCHEMA)

    # ------------------------------------------------------------ 监听实例
    def list_listeners(self) -> list:
        rows = self.connect().execute("SELECT * FROM log_listeners ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    def get_listener(self, listener_id: int) -> dict:
        row = self.connect().execute(
            "SELECT * FROM log_listeners WHERE id = ?", (int(listener_id),)).fetchone()
        return dict(row) if row else {}

    def add_listener(self, data: dict) -> int:
        values = {
            "name": str(data.get("name") or "").strip(),
            "bind_ip": str(data.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0",
            "port": int(data.get("port") or 0),
            "source_ips": str(data.get("source_ips") or "").strip(),
            "save_path": str(data.get("save_path") or "").strip(),
            "save_minutes": max(0, int(data.get("save_minutes") or 0)),
            "enabled": 1 if data.get("enabled", True) else 0,
            "remark": str(data.get("remark") or "").strip(),
            "created_at": format_ts(now_ts()),
            # 保存游标从"创建这一刻"开始：第一次定时保存导出的就是创建之后收到的日志
            "last_save_ts": now_ts(),
            "last_save_id": 0,
        }
        conn = self.connect()
        with conn:
            cursor = conn.execute(
                "INSERT INTO log_listeners (%s) VALUES (%s)"
                % (", ".join(values), ", ".join("?" for _ in values)),
                list(values.values()))
        return int(cursor.lastrowid)

    def update_listener(self, listener_id: int, data: dict) -> bool:
        allowed = {key: data[key] for key in (
            "name", "bind_ip", "port", "source_ips", "save_path",
            "save_minutes", "enabled", "remark") if key in data}
        if "port" in allowed:
            allowed["port"] = int(allowed["port"] or 0)
        if "save_minutes" in allowed:
            allowed["save_minutes"] = max(0, int(allowed["save_minutes"] or 0))
        if "enabled" in allowed:
            allowed["enabled"] = 1 if allowed["enabled"] else 0
        if not allowed:
            return False
        conn = self.connect()
        with conn:
            cursor = conn.execute(
                "UPDATE log_listeners SET %s WHERE id = ?"
                % ", ".join("%s = ?" % key for key in allowed),
                list(allowed.values()) + [int(listener_id)])
        return cursor.rowcount > 0

    def delete_listener(self, listener_id: int, keep_records: bool = False) -> None:
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM log_listeners WHERE id = ?", (int(listener_id),))
            if not keep_records:
                conn.execute("DELETE FROM log_records WHERE listener_id = ?", (int(listener_id),))
        if not keep_records:
            self.db.rollup.reset_log(int(listener_id or 0))
            self._clear_count_cache()

    def mark_saved(self, listener_id: int, last_id: int, ts: int) -> None:
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE log_listeners SET last_save_ts = ?, last_save_id = ? WHERE id = ?",
                (int(ts), int(last_id), int(listener_id)))

    def mark_cursor(self, listener_id: int, last_id: int) -> None:
        """只推进导出游标，不动 ``last_save_ts``。

        保存是一批一批导的，每批落盘后就记下进度；只要还没导完，就不刷新
        「上次保存时间」—— 这样下一轮定时任务（20 秒后）会接着导，
        而不是白等一个保存周期。
        """
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE log_listeners SET last_save_id = ? WHERE id = ?",
                (int(last_id), int(listener_id)))

    def reset_cursor(self, listener_id: int) -> None:
        """游标归零：下次保存会把库里留存的全部日志再导出一遍。"""
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE log_listeners SET last_save_ts = ?, last_save_id = 0 WHERE id = ?",
                (now_ts(), int(listener_id)))

    def find_listener_by_port(self, port: int, exclude_id: int = 0) -> dict:
        row = self.connect().execute(
            "SELECT * FROM log_listeners WHERE port = ? AND id <> ? LIMIT 1",
            (int(port), int(exclude_id))).fetchone()
        return dict(row) if row else {}

    # ------------------------------------------------------------ 日志明细
    def insert_records(self, rows: list) -> int:
        if not rows:
            return 0
        conn = self.connect()
        counts: dict = {}
        last: dict = {}
        for row in rows:
            listener_id = int(row[0] or 0)
            counts[listener_id] = counts.get(listener_id, 0) + 1
            stamp = int(row[1] or 0)
            if stamp > last.get(listener_id, 0):
                last[listener_id] = stamp
        with conn:
            conn.executemany(
                "INSERT INTO log_records (listener_id, ts, recv_ts, src_ip, host, "
                "facility, priority, severity, tag, message, raw) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
            # 条数汇总跟着写，同一个事务
            self.db.rollup.bump_log(conn, counts, last)
        return len(rows)

    def _filters(self, listener_id: int, after_id: int, keyword: str, severity: str,
                 start_ts: int, end_ts: int, src_ip: str = ""):
        clauses, params = ["listener_id = ?"], [int(listener_id)]
        if after_id:
            clauses.append("id > ?")
            params.append(int(after_id))
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if (src_ip or "").strip():
            clauses.append("src_ip = ?")
            params.append(src_ip.strip())
        if start_ts:
            clauses.append("ts >= ?")
            params.append(int(start_ts))
        if end_ts:
            clauses.append("ts <= ?")
            params.append(int(end_ts))
        if (keyword or "").strip():
            clauses.append("(message LIKE ? OR tag LIKE ? OR host LIKE ? OR src_ip LIKE ?)")
            params.extend(["%%%s%%" % keyword.strip()] * 4)
        return " WHERE " + " AND ".join(clauses), params

    def query_records(self, listener_id: int, page: int = 1, page_size: int = 100,
                      after_id: int = 0, keyword: str = "", severity: str = "",
                      start_ts: int = 0, end_ts: int = 0, ascending: bool = False,
                      src_ip: str = "") -> dict:
        where, params = self._filters(listener_id, after_id, keyword, severity,
                                      start_ts, end_ts, src_ip)
        conn = self.connect()
        page = max(1, int(page or 1))
        page_size = max(1, min(1000, int(page_size or 100)))
        order = "ASC" if ascending else "DESC"
        if after_id:
            # 实时增量那一支是「接着往下看」：页面只把新行插到最前面，压根不用总数。
            # 而这边最贵的一步恰恰是 COUNT(*)（千万行级，翻一页算一次、实时刷新每 3 秒
            # 再来一次，几路一并发就把库压死）。所以增量分支不算总数、返回 0，页面用
            # ``res.total || S.total`` 会保留原来的数字。
            total = 0
        else:
            simple = (not severity and not str(src_ip or "").strip()
                      and not (keyword or "").strip()
                      and not int(start_ts or 0) and not int(end_ts or 0))
            recorded = self.db.rollup.log_total(int(listener_id or 0)) if simple else None
            if recorded is not None:
                # 没筛选就是「整表 / 某个实例」的条数，汇总表里现成的，何必翻一千万行
                total = int(recorded)
            else:
                # 分页器要的「共 N 条」：缓存 + 单飞 + 全局闸门，别再每页真扫一遍
                key = ("records_total", int(listener_id or 0), str(severity or ""),
                       str(src_ip or ""), int(start_ts or 0), int(end_ts or 0),
                       str(keyword or "").strip())
                total = self._cached_value(
                    key,
                    lambda: conn.execute("SELECT COUNT(*) FROM log_records" + where,
                                         params).fetchone()[0],
                    self.RECORDS_TTL)
                total = int(total or 0)
        statement = (
            "SELECT id, listener_id, ts, src_ip, host, facility, priority, severity, "
            "tag, message FROM log_records" + where +
            " ORDER BY id %s LIMIT ? OFFSET ?" % order)
        if str(keyword or "").strip():
            # 关键字是 LIKE '%x%'，没有索引可用：可能整表扫。让它也排进闸门，
            # 别在大统计跑着的时候再插一路全表扫进来。
            with heavy.heavy_query("logcenter:records:search"):
                rows = conn.execute(statement,
                                    params + [page_size, (page - 1) * page_size]).fetchall()
        else:
            rows = conn.execute(statement,
                                params + [page_size, (page - 1) * page_size]).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["time_text"] = format_ts(item["ts"])
            items.append(item)
        return {"total": total, "page": page, "page_size": page_size, "items": items}

    def records_after(self, listener_id: int, last_id: int, limit: int = 100_000) -> list:
        rows = self.connect().execute(
            "SELECT id, ts, recv_ts, src_ip, host, facility, severity, tag, message "
            "FROM log_records WHERE listener_id = ? AND id > ? ORDER BY id LIMIT ?",
            (int(listener_id), int(last_id), int(limit))).fetchall()
        return [dict(row) for row in rows]

    def get_record_raw(self, record_id: int) -> dict:
        row = self.connect().execute(
            "SELECT * FROM log_records WHERE id = ?", (int(record_id),)).fetchone()
        return dict(row) if row else {}

    def _cached_value(self, key, loader, ttl: float, wait: float | None = None):
        """带缓存 + 单飞地取一份统计。

        缓存过期后只让一个线程去扫表；同一时刻进来的其它请求（多个页面、多个标签页
        一起轮询）立刻拿上一次的旧值返回，绝不再各自扫一遍 —— 现场就是被这种「每次
        轮询都全表扫」的并发请求把库占满的。``ttl <= 0`` 时强制真算（用户刚清空 /
        清理完，要立刻看到新数字）。

        ``wait`` 是等全局闸门（见 server/heavy.py）的秒数，``None`` 用配置里的默认值。
        挂在 ``/api/status`` 上的那几份统计给个短等待：状态栏基本一秒轮询一次，为了
        排队把它拖住会让整站都显得在卡，等不到就自己算。
        """
        if ttl <= 0:
            with heavy.heavy_query("logcenter:" + str(key), wait=wait):
                value = loader()
            with self._count_lock:
                self._count_cache[key] = (time.time(), value)
            return value
        now = time.time()
        stale = _UNSET
        with self._count_lock:
            cached = self._count_cache.get(key)
            if cached and now - cached[0] < ttl:
                return cached[1]
            if cached is not None:
                stale = cached[1]
            waiter = self._bg_waiters.get(key)
            if waiter is None and stale is _UNSET:
                self._bg_waiters[key] = waiter = threading.Event()
        self._queue_bg(key, loader, ttl)
        if stale is not _UNSET:
            # 旧值先顶着，后台算新的
            return stale
        if waiter is not None:
            waiter.wait(self.BG_WAIT)
            with self._count_lock:
                cached = self._count_cache.get(key)
            if cached is not None:
                return cached[1]
        return None

    def _queue_bg(self, key, loader, ttl: float) -> None:
        with self._bg_lock:
            if key in self._bg_queued or key in self._bg_running:
                return
            self._bg_queued.add(key)
        self._bg_queue.put((key, loader, ttl))

    def _bg_worker(self) -> None:
        """后台串行重算日志侧统计；请求线程永远不等它。

        以前这里是「等闸门 3 秒，等不到就自己算」—— 现场整表 COUNT 要一两百秒，
        于是每次状态轮询都把请求线程按在那里扫一千万行，页面就是「卡死」。
        """
        heavy.enter_background(hard=True)
        while True:
            key, loader, ttl = self._bg_queue.get()
            with self._bg_lock:
                self._bg_queued.discard(key)
                self._bg_running.add(key)
            value = None
            try:
                with heavy.heavy_query("logcenter:" + str(key)):
                    value = loader()
            except Exception:
                value = None
            with self._count_lock:
                if value is not None:
                    self._count_cache[key] = (time.time(), value)
                waiter = self._bg_waiters.pop(key, None)
            with self._bg_lock:
                self._bg_running.discard(key)
            if waiter is not None:
                waiter.set()

    def count_records(self, listener_id: int = 0, ttl: float | None = None) -> int:
        """日志条数（全部，或某个监听实例的）。按 ``ttl`` 秒缓存。

        ``ttl <= 0`` 时强制真算，给「清空 / 清理完要立刻看到新数字」的场合用。
        """
        ttl = self.COUNT_TTL if ttl is None else float(ttl)
        key = int(listener_id or 0)
        rollup = self.db.rollup
        if ttl > 0:
            # 常态：读汇总里记的条数（一行 meta，毫秒级）。现场 log_records 是
            # 千万行、磁盘 15MB/s，这个数字挂在每秒轮询的状态栏上，只能这么取。
            total = rollup.log_total(key)
            if total is not None:
                return int(total)
        if key:
            loader = lambda: self.connect().execute(
                "SELECT COUNT(*) FROM log_records WHERE listener_id = ?",
                (key,)).fetchone()[0]
        else:
            loader = lambda: self.connect().execute(
                "SELECT COUNT(*) FROM log_records").fetchone()[0]
        total = self._cached_value(key, loader, ttl, wait=self.STATUS_WAIT)
        return int(total or 0)

    def listener_stats(self) -> dict:
        """每个实例的明细条数与最近一条日志时间，供列表页显示。

        读汇总（``rollup_meta``）：以前是 ``log_records`` 整表 ``GROUP BY``，
        现场一次要好几分钟，而且它挂在 ``/api/status`` 上、每秒都在被问。
        """
        stats = self.db.rollup.log_listeners()
        if stats:
            return stats
        return self._cached_value("listeners", self._load_listeners,
                                  self.COUNT_TTL, wait=self.STATUS_WAIT) or {}

    def _load_listeners(self) -> dict:
        rows = self.connect().execute(
            "SELECT listener_id, COUNT(*) AS cnt, MAX(ts) AS last_ts "
            "FROM log_records GROUP BY listener_id").fetchall()
        return {int(row["listener_id"]): dict(row) for row in rows}

    def clear_records(self, listener_id: int = 0) -> int:
        conn = self.connect()
        with conn:
            if listener_id:
                cursor = conn.execute(
                    "DELETE FROM log_records WHERE listener_id = ?", (int(listener_id),))
            else:
                cursor = conn.execute("DELETE FROM log_records")
        # 清完必须立刻看到新数字：直接把账归零，不用回头再扫一遍空表
        self.db.rollup.reset_log(int(listener_id or 0))
        self._clear_count_cache()
        return cursor.rowcount

    def prune(self, days: int, batch: int = PRUNE_BATCH,
              seconds: float = PRUNE_SECONDS) -> int:
        """删掉超过保留天数、且**已经导出到文件**的明细，返回删除条数。

        开了定时保存的实例（``save_minutes > 0``）只清理游标之前的部分：
        还没导出的记录（``id > last_save_id``）先留着。否则「保留 3 天」会把
        积压里超过 3 天的记录直接删掉，日志文件就永远补不回来了。
        没开保存的实例照旧按天清理。

        **按批删**：一批一个事务（``batch`` 条），批间做一次被动 checkpoint。
        一条 DELETE 删掉几百万行会把整轮删除涉及的页全压进 WAL（现场实测单轮
        25GB、库写入只有 10MB/s，checkpoint 根本追不上，页面就整体卡住）；
        小批提交时 WAL 只有几十 MB，删得完也追得上。一轮没删完不要紧，
        ``_prune_due`` 每小时会再来一次，记录只多不少地按保留期往下走。
        """
        days = int(days or 0)
        if days <= 0:
            return 0
        cutoff = now_ts() - days * 86400
        conn = self.connect()
        where = "ts < ?"
        params = [cutoff]
        saving = conn.execute(
            "SELECT id, last_save_id FROM log_listeners WHERE save_minutes > 0").fetchall()
        for row in saving:
            # 这个实例：要么不是它的记录，要么已经导出过
            where += " AND (listener_id <> ? OR id <= ?)"
            params.extend([int(row[0] or 0), int(row[1] or 0)])
        deadline = time.monotonic() + max(5.0, float(seconds))
        removed = 0
        rounds = 0
        while True:
            try:
                ids = [int(row[0]) for row in conn.execute(
                    "SELECT id FROM log_records WHERE " + where + " LIMIT ?",
                    params + [int(batch)]).fetchall()]
            except sqlite3.Error as exc:
                self._note("清理过期日志取批次失败：%s" % exc)
                break
            if not ids:
                break
            marks = ",".join("?" for _ in ids)
            try:
                with conn:
                    per_listener = {
                        int(row[0] or 0): int(row[1]) for row in conn.execute(
                            "SELECT listener_id, COUNT(*) FROM log_records "
                            "WHERE id IN (%s) GROUP BY listener_id" % marks,
                            ids).fetchall()}
                    cursor = conn.execute(
                        "DELETE FROM log_records WHERE id IN (%s)" % marks, ids)
                    deleted = int(cursor.rowcount or 0)
                    self.db.rollup.adjust_log(conn, per_listener, deleted)
            except sqlite3.Error as exc:
                # 写锁抢不过（比如当日归档正在跑）：这一轮先收手，下一小时再来
                self._note("清理过期日志中断（本轮已删 %d 条）：%s" % (removed, exc))
                break
            removed += deleted
            rounds += 1
            if rounds % 5 == 0:
                self._wal_checkpoint(conn)
            if time.monotonic() > deadline:
                self._note("清理过期日志本轮到点：已删 %d 条，剩下的下一轮继续" % removed)
                break
        if removed:
            self._wal_checkpoint(conn)
            self._clear_count_cache()
        return removed

    @staticmethod
    def _wal_checkpoint(conn) -> None:
        """批间把 WAL 合并回主库；被读者挡住也没关系，别让清理失败。"""
        try:
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
        except sqlite3.Error:
            pass

    def _note(self, message: str) -> None:
        """清理过程里的异常写进当日库消息，页面「运行状态」能看到。"""
        try:
            self.db._note(message)
        except Exception:
            pass

    def records_by_source(self, listener_id: int = 0, limit: int = 20) -> list:
        """来源 IP 分布，列表页用来一眼看出"谁在发日志"。

        整表 ``GROUP BY src_ip``，进「实例日志」就拉一次，所以同样缓存 + 单飞 +
        闸门（见 :attr:`RECORDS_TTL`）；下拉里的候选晚半分钟刷新没关系。
        """
        listener_id = int(listener_id or 0)
        limit = int(limit)

        def load() -> list:
            where, params = "", []
            if listener_id:
                where = " WHERE listener_id = ?"
                params.append(listener_id)
            rows = self.connect().execute(
                "SELECT src_ip, COUNT(*) AS cnt, MAX(ts) AS last_ts FROM log_records"
                + where + " GROUP BY src_ip ORDER BY cnt DESC LIMIT ?",
                params + [limit]).fetchall()
            return [dict(row) for row in rows]

        items = self._cached_value(("records_sources", listener_id, limit), load,
                                   self.RECORDS_TTL)
        return items or []


# ------------------------------------------------------------------ 接收线程
class RouteTable:
    """一个共享端口上的分发规则：按来源 IP 决定报文给哪几个实例。

    构造好之后整体替换、不做原地修改，收包线程取到哪一份就用哪一份，
    所以改白名单、加实例都不用重启 socket。
    """

    def __init__(self, listeners: list):
        self.entries = []      # [(listener_id, networks)]：有白名单的实例
        self.fallback = 0      # 白名单留空的实例：只收没人认领的报文
        for listener in sorted(listeners, key=lambda item: int(item.get("id") or 0)):
            listener_id = int(listener.get("id") or 0)
            if not listener_id:
                continue
            networks = parse_sources(listener.get("source_ips"))
            if networks:
                self.entries.append((listener_id, networks))
            elif not self.fallback:
                self.fallback = listener_id

    def ids(self) -> list:
        ids = [listener_id for listener_id, _ in self.entries]
        if self.fallback:
            ids.append(self.fallback)
        return ids

    def route(self, src_ip: str) -> list:
        """命中的实例：有白名单的按白名单，都没命中才轮到兜底的那个。"""
        hits = [listener_id for listener_id, networks in self.entries
                if source_allowed(networks, src_ip)]
        if hits:
            return hits
        return [self.fallback] if self.fallback else []


class LogPortThread(threading.Thread):
    """一个监听端口 = 一条 UDP 接收线程；同端口的实例按来源 IP 分发。

    同端口必须共用一个 socket —— 系统不会替我们按来源 IP 分流，重复绑同一个
    端口只会变成「谁后绑谁收」。
    """

    def __init__(self, listeners: list, sink, logger=None):
        members = [item for item in listeners if int(item.get("id") or 0)]
        first = members[0] if members else {}
        bind_ip = str(first.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
        port = int(first.get("port") or 0)
        super().__init__(daemon=True, name="logcenter-%s:%d" % (bind_ip, port))
        self.bind_ip = bind_ip
        self.port = port
        self.sink = sink
        self.logger = logger
        self.error: str | None = None
        self.started_ts = 0
        self.ready = threading.Event()
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._table = RouteTable([])
        self._stats: dict = {}
        self.sock: socket.socket | None = None
        self.update_group(members)

    @property
    def running(self) -> bool:
        return self.is_alive() and not self._stop_event.is_set() and self.error is None

    def update_group(self, listeners: list) -> None:
        """重算组内实例与分发规则；计数器按实例保留，改配置不会白归零。"""
        table = RouteTable(listeners)
        with self._lock:
            stats = {}
            for listener_id in table.ids():
                stats[listener_id] = self._stats.get(listener_id) \
                    or {"received": 0, "filtered": 0, "dropped": 0}
            self._stats = stats
            self._table = table

    def run(self) -> None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # 与 URL 审计接收一致：Windows 上不设 SO_REUSEADDR，否则端口被占时会
            # 变成 10013（拒绝访问）而不是 10048（已被占用），排查起来很费劲。
            if not IS_WINDOWS:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
            except OSError:
                pass
            sock.bind((self.bind_ip, self.port))
            sock.settimeout(0.5)
            self.sock = sock
        except OSError as exc:
            self.error = self._friendly_error(exc)
            self.ready.set()
            return

        self.started_ts = now_ts()
        self.ready.set()
        while not self._stop_event.is_set():
            try:
                data, address = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self._dispatch(address[0] if address else "", data)

    def _dispatch(self, src_ip: str, data: bytes) -> None:
        """一个报文按来源 IP 分给组内实例：命中的收，没命中的记一次「过滤」。"""
        text = data.decode("utf-8", errors="replace").strip()
        if not text:
            return
        with self._lock:
            table = self._table
            stats = self._stats
        hits = table.route(src_ip)
        for listener_id in table.ids():
            if listener_id not in hits:
                stats[listener_id]["filtered"] += 1
        for listener_id in hits:
            stats[listener_id]["received"] += 1
            try:
                self.sink(listener_id, src_ip, text)
            except Exception:
                stats[listener_id]["dropped"] += 1

    def _friendly_error(self, exc: OSError) -> str:
        errno = getattr(exc, "winerror", None) or exc.errno
        message = str(exc)
        lowered = message.lower()
        if errno in (10048, 48) or "in use" in lowered:
            return self._compose("端口 %d 已被其它程序占用。" % self.port)
        if errno in (10013, 13) or "permission" in lowered or "access" in lowered:
            return self._compose("无法绑定端口 %d（系统返回“拒绝访问”）。" % self.port)
        if errno in (10049, 99):
            return "监听地址 %s 在本机不存在，请检查配置。" % self.bind_ip
        return "启动监听失败：%s" % message

    def _compose(self, headline: str) -> str:
        return "\n".join([headline, "排查结果："] +
                         ["· " + hint for hint in diagnose_udp_port(self.port)])

    def status(self, listener: dict) -> dict:
        """单个实例的状态：共享端口时计数取自本实例那一份。"""
        listener_id = int(listener.get("id") or 0)
        with self._lock:
            counters = dict(self._stats.get(listener_id) or {})
        return {
            "id": listener_id,
            "name": listener.get("name") or "",
            "bind_ip": self.bind_ip,
            "port": self.port,
            "running": self.running,
            "error": self.error or "",
            "received": int(counters.get("received") or 0),
            "filtered": int(counters.get("filtered") or 0),
            "dropped": int(counters.get("dropped") or 0),
            "started_ts": self.started_ts,
        }

    def stop(self) -> None:
        self._stop_event.set()
        sock = self.sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        self.sock = None


# ------------------------------------------------------------------ 调度中心
class LogCenter:
    """日志中心：管一组端口接收线程 + 落库线程 + 定时保存 / 过期清理线程。"""

    def __init__(self, store: LogCenterStore, config, data_dir: str, logger=None):
        self.store = store
        self.config = config
        self.data_dir = data_dir
        self.logger = logger
        # 落库后的回调 (listener, [记录...])：交给告警引擎判定日志规则
        self.on_records = None
        self.queue: "queue.Queue" = queue.Queue(maxsize=100_000)
        self.dropped = 0
        self._threads: dict = {}   # 键 = (bind_ip, port)，值 = 该端口的接收线程
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._timer: threading.Thread | None = None
        self._last_prune_ts = 0
        # 定时任务和页面上的「立即保存」会同时进来，两边都读同一个游标、
        # 往同一个文件追加，不串行就会把同一批写两遍。
        self._save_lock = threading.Lock()

    # ------------------------------------------------------------ 配置项
    def settings(self) -> dict:
        conf = self.config.get("logcenter", default={}) or {}
        custom = str(conf.get("save_root") or "").strip()
        try:
            days = int(conf.get("retention_days"))
        except (TypeError, ValueError):
            days = DEFAULT_RETENTION_DAYS
        return {
            "save_root": custom or os.path.join(self.data_dir, "logs", "syslog"),
            "save_root_custom": custom,
            "default_save_root": os.path.join(self.data_dir, "logs", "syslog"),
            "retention_days": max(0, days),
        }

    def update_settings(self, save_root: str | None = None,
                        retention_days: int | None = None) -> dict:
        if save_root is not None:
            self.config.set("logcenter", "save_root", value=str(save_root or "").strip())
        if retention_days is not None:
            days = max(0, int(retention_days or 0))
            self.config.set("logcenter", "retention_days", value=days)
        self.config.save()
        return self.settings()

    # ------------------------------------------------------------ 生命周期
    def start(self) -> None:
        self._stop_event.clear()
        self.reload()
        self._start_worker()
        self._start_timer()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            threads = list(self._threads.values())
            self._threads = {}
        for thread in threads:
            thread.stop()
        for thread in threads:
            thread.join(timeout=2)
        for worker in (self._worker, self._timer):
            if worker and worker.is_alive():
                worker.join(timeout=3)
        self._worker = None
        self._timer = None
        self._drain_queue()

    @property
    def running(self) -> bool:
        return bool(self._threads)

    def reload(self) -> None:
        """按库里的监听实例重排端口分组（改端口、停用、删除都在这里收口）。

        只有整个端口组消失才停线程；组内加实例、改白名单就地更新分发规则，
        同端口的其它实例不会有收包空档。
        """
        listeners = {int(item["id"]): item for item in self.store.list_listeners()}
        groups: dict = {}
        for listener in listeners.values():
            if listener.get("enabled"):
                groups.setdefault(port_group_key(listener), []).append(listener)
        with self._lock:
            for key in list(self._threads):
                if key in groups:
                    continue
                thread = self._threads.pop(key)
                thread.stop()
                thread.join(timeout=1)
            for key, members in groups.items():
                thread = self._threads.get(key)
                if thread is None:
                    thread = LogPortThread(members, self._enqueue, self.logger)
                    self._threads[key] = thread
                    thread.start()
                else:
                    thread.update_group(members)

        for key, thread in list(self._threads.items()):
            thread.ready.wait(timeout=3)
            if not thread.error or not self.logger:
                continue
            # 共享端口的组里每个实例都起不来，逐个记一条，别让人以为是单个实例的问题
            for member in groups.get(key, []):
                self.logger("日志中心：实例「%s」监听 UDP %s:%d 失败：%s"
                            % (member.get("name") or member["id"],
                               thread.bind_ip, thread.port, thread.error))

    def statuses(self) -> list:
        listeners = {int(item["id"]): item for item in self.store.list_listeners()}
        items = []
        for listener_id, listener in listeners.items():
            thread = self._threads.get(port_group_key(listener)) \
                if listener.get("enabled") else None
            if thread is not None:
                items.append(thread.status(listener))
            else:
                items.append({
                    "id": listener_id, "name": listener.get("name") or "",
                    "bind_ip": listener.get("bind_ip") or "", "port": int(listener.get("port") or 0),
                    "running": False,
                    "error": "" if not listener.get("enabled") else "监听未启动",
                    "received": 0, "filtered": 0, "dropped": 0, "started_ts": 0,
                })
        return items

    def _enqueue(self, listener_id: int, src_ip: str, text: str) -> None:
        try:
            self.queue.put_nowait((int(listener_id), src_ip, text))
        except queue.Full:
            self.dropped += 1

    def inject(self, listener_id: int, src_ip: str, text: str) -> None:
        """手工塞一条报文走完整条链路（页面上的「测试」按钮用）。

        走的是和真实收包完全相同的队列 → 解析 → 落库 → 告警判定，
        所以能不能收到，一试就知道，不用先去配一台设备。
        """
        self._enqueue(int(listener_id), src_ip, text)

    # ------------------------------------------------------------ 落库线程
    def _start_worker(self) -> None:
        if self._worker and self._worker.is_alive():
            return
        self._worker = threading.Thread(target=self._worker_loop,
                                        name="logcenter-writer", daemon=True)
        self._worker.start()

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                first = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            batch = [first]
            # 攒一小会儿再一起提交（见 WRITE_WINDOW）：批越大，单位数据要写的
            # WAL 页越少。上限 500 条，来得多的时候不用等满窗口。
            deadline = time.monotonic() + WRITE_WINDOW
            while len(batch) < 500:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                try:
                    batch.append(self.queue.get(timeout=left))
                except queue.Empty:
                    break
            self._flush(batch)

    def _flush(self, batch: list) -> None:
        """批量入库；同一实例的明细归成一组，落库后回调告警引擎。"""
        received = now_ts()
        rows, grouped = [], {}
        for listener_id, src_ip, text in batch:
            item = parse_syslog(text, src_ip, received)
            rows.append((listener_id, item["ts"], item["recv_ts"], item["src_ip"],
                         item["host"], item["facility"], item["priority"],
                         item["severity"], item["tag"], item["message"], item["raw"]))
            grouped.setdefault(listener_id, []).append(item)
        try:
            self.store.insert_records(rows)
        except Exception as exc:
            self.dropped += len(rows)
            if self.logger:
                self.logger("日志中心：写入日志明细失败：%s" % exc)
            return
        if not self.on_records:
            return
        listeners = {int(item["id"]): item for item in self.store.list_listeners()}
        for listener_id, items in grouped.items():
            listener = listeners.get(listener_id)
            if not listener:
                continue
            try:
                self.on_records(listener, items)
            except Exception as exc:
                if self.logger:
                    self.logger("日志中心：日志告警判定失败：%s" % exc)

    def _drain_queue(self) -> None:
        batch = []
        while True:
            try:
                batch.append(self.queue.get_nowait())
            except queue.Empty:
                break
        if batch:
            self._flush(batch)

    # ------------------------------------------------------------ 定时保存
    def _start_timer(self) -> None:
        if self._timer and self._timer.is_alive():
            return
        self._timer = threading.Thread(target=self._timer_loop,
                                       name="logcenter-timer", daemon=True)
        self._timer.start()

    def _timer_loop(self) -> None:
        while not self._stop_event.wait(20):
            try:
                self.save_due()
                self._prune_due()
            except Exception as exc:
                if self.logger:
                    self.logger("日志中心：定时任务出错：%s" % exc)

    def save_due(self) -> list:
        """到点的实例逐个导出增量，返回每个实例的导出结果。"""
        results = []
        now = now_ts()
        due = []
        for listener in self.store.list_listeners():
            if not listener.get("enabled"):
                continue
            minutes = int(listener.get("save_minutes") or 0)
            if minutes <= 0:
                continue
            last = int(listener.get("last_save_ts") or 0)
            if last and now - last < minutes * 60:
                continue
            due.append(listener)
        # 几个实例同时到点就平分这一轮的时间预算，别让第一个把时间吃光
        budget = max(120.0, SAVE_DEFAULT_SECONDS / max(1, len(due)))
        for listener in due:
            try:
                results.append(self.save_now(int(listener["id"]), max_seconds=budget))
            except Exception as exc:
                if self.logger:
                    self.logger("日志中心：实例「%s」定时保存失败：%s"
                                % (listener.get("name") or listener["id"], exc))
        return results

    def save_now(self, listener_id: int, since_id: int = None,
                 max_seconds: float = None, max_rows: int = 0,
                 lock_wait: float = 30.0) -> dict:
        """把「上次保存之后」的明细追加进日志文件，按记录时间分天。

        一次调用会一直取到没有新记录为止（每批 :data:`SAVE_BATCH` 条），
        攒了几天的积压也能一次补齐 —— 以前只取一批（默认 10 万条）就收工，
        而现场单实例一天一百多万条，结果每天的文件都是 10 万行、永远 64MB。

        ``max_seconds`` / ``max_rows`` 是兜底：到点、到量就停，游标停在已落盘
        的最后一条，下一轮定时任务接着导。
        """
        if not self._save_lock.acquire(timeout=max(1.0, float(lock_wait))):
            raise RuntimeError("上一轮保存还没结束，请稍后再试")
        try:
            return self._save_rows(listener_id, since_id, max_seconds, max_rows)
        finally:
            self._save_lock.release()

    def _save_rows(self, listener_id: int, since_id, max_seconds, max_rows) -> dict:
        listener = self.store.get_listener(listener_id)
        if not listener:
            raise ValueError("监听实例不存在")
        cursor = int(listener.get("last_save_id") or 0) if since_id is None else int(since_id)
        budget = SAVE_DEFAULT_SECONDS if max_seconds is None else float(max_seconds)
        started = time.monotonic()
        directory = resolve_save_dir(listener, self.settings()["save_root"])
        written: dict = {}      # 文件路径 -> 本次写入条数
        total = 0
        pending = False
        while True:
            rows = self.store.records_after(int(listener_id), cursor, SAVE_BATCH)
            if not rows:
                break
            os.makedirs(directory, exist_ok=True)
            for day, items in group_rows_by_day(rows):
                path = os.path.join(directory, day + ".log")
                # 空文件（上次写到一半被打断）也要补表头
                fresh = (not os.path.exists(path)) or os.path.getsize(path) == 0
                with open(path, "a", encoding="utf-8", errors="replace") as fp:
                    if fresh:
                        fp.write("# %s\tSourceIP\n" % "\t".join(COLUMNS))
                    for row in items:
                        fp.write("%s\t%s\t%s\t%s\t%s\t%s\t%s\n" % (
                            format_ts(row["ts"]), row["host"], row["facility"],
                            row["severity"], row["tag"], row["message"], row["src_ip"]))
                written[path] = written.get(path, 0) + len(items)
            cursor = int(rows[-1]["id"])
            total += len(rows)
            # 每批落盘后立刻记进度：中途断了最多重导最后一批，不会从头再来
            self.store.mark_cursor(int(listener_id), cursor)
            if len(rows) < SAVE_BATCH:
                break
            if max_rows and total >= max_rows:
                pending = True
                break
            if time.monotonic() - started >= budget:
                pending = True
                break
        if not pending:
            # 追平了才刷新「上次保存时间」；没导完就留着旧值，
            # 20 秒后的下一轮定时任务会接着导，不用再等一个完整周期
            self.store.mark_saved(int(listener_id), cursor, now_ts())
        files = [{"path": path, "count": count} for path, count in written.items()]
        return {"id": int(listener_id), "count": total, "path": directory,
                "file": files[-1]["path"] if files else "",
                "files": files, "pending": pending}

    def _prune_due(self) -> None:
        if now_ts() - self._last_prune_ts < 3600:
            return
        self._last_prune_ts = now_ts()
        days = self.settings()["retention_days"]
        if days <= 0:
            return
        removed = self.store.prune(days)
        if removed and self.logger:
            self.logger("日志中心：已清理 %d 条超过 %d 天的日志明细" % (removed, days))
