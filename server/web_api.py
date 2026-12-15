"""Web 后端：提供网页端静态页面与 JSON 查询接口。"""

from __future__ import annotations

import base64
import csv
import functools
import hashlib
import io
import json
import os
import queue
import re
import socket
import tempfile
import threading
import time
import urllib.parse

from flask import (Flask, Response, after_this_request, jsonify, request, send_file,
                   send_from_directory, session)
from werkzeug.exceptions import HTTPException

from . import __version__ as APP_VERSION
from . import ai_client
from . import url_report
from . import certtool
from . import heavy
from . import expr as monitor_expr
from . import nac
from . import nac_output
from . import progress as progress_board
from . import name_map
from . import nac_plan
from . import nac_portal
from . import nac_tasks
from . import card_image
from . import notify_tasks
from . import sshconn
from . import sshmon
from .nac_store import KIND_LABELS as NAC_KIND_LABELS
from .nac_store import KIND_OTHER as NAC_KIND_OTHER
from . import feishu_app as monitor_feishu
from . import feishu_ws as feishu_longconn
from . import logcenter
from . import sysinfo
from . import tftp as tftp_tool
from . import units
from . import webhook as monitor_webhook
from .alerts import DEFAULT_RECOVER_TPL, DEFAULT_TPL
from .collector import (
    Collector,
    agg_mode,
    as_number,
    build_client,
    normalize_value,
    subtree_value,
)
from .monitor_store import (
    BLANK_PREFIXES,
    CONN_ITEM_FIELDS,
    KIND_CONN,
    KIND_DEVICE,
    KIND_LOG,
    KIND_NAMESPACES,
    KIND_NAMES,
    KIND_SERVER,
    LEVELS,
    LEVEL_WARNING,
    NAMESPACES,
    NS_CONN,
    NS_KINDS,
    NS_LABELS,
    NS_NET,
    NS_SERVER,
    SERVER_FIELDS,
    SERVER_METRICS,
    TYPES,
    MonitorStore,
    RES_HOUR1,
    RES_MIN1,
    RES_RAW,
    alert_rule_refs,
    ip_namespaced,
    norm_kind,
    now_ts,
    parse_ref,
    split_ref,
)
from .parser import build_record, format_ts, normalize_mac
from .rules import (MATCH_ROOT, PAIR_SEP, normalize_match_type, normalize_pattern,
                    root_pattern, validate_skip_value)
from .service import today_start_ts
from .sshmon import ServerMonitor
from .snmp import (
    OID_ENT_PHYS_MFG_NAME,
    OID_ENT_PHYS_MODEL_NAME,
    OID_ENT_PHYS_SERIAL_NUM,
    OID_SYS_DESCR,
    OID_SYS_LOCATION,
    OID_SYS_NAME,
    OID_SYS_OBJECT_ID,
    OID_SYS_UPTIME,
    SnmpError,
    clear_engine_cache,
)

# 页面级的聚合结果都不轻（总览页要算当天 TOP IP、14 天曲线、三处告警汇总；
# 概览页要算二级域名 TOP 20 和各筛选下拉），而它们都是按固定间隔轮询的。
# 按参数缓存几秒：并发的重复请求直接命中，页面数字最多滞后一个缓存周期。
PAGE_CACHE_TTL = 5.0
# 缓存过期后还能「先拿旧的顶着」的宽限时长。页面级取数要扫几千万行、算一次几十秒，
# 而首页每 10 秒就轮询一次：一过期就同步重算，等于每次轮询都杵在那儿干等。宽限期内
# 一律先返回旧值、后台线程接着刷新新的；超过宽限（例如刷新线程一直失败）才退回同步重算。
PAGE_CACHE_GRACE = 300.0
# 总览整包、带曲线的设备列表这两包都是「几十秒 / 十几秒算一次」的重活，沿用 5 秒的
# TTL 会变成：刚算完就过期，页面每 10 秒一轮询又把它逼着重算，后台线程等于常驻吃满
# 一个核。这两包各自放宽刷新间隔，页面数字最多滞后这么久，换来打开就有数据、后台不
# 再连轴转。
HOME_CACHE_TTL = 60.0
DEVICES_CACHE_TTL = 30.0
_page_cache: dict = {}
_page_cache_lock = threading.Lock()
# 每个 key 当前排队 / 正在跑的是第几代（见 _cache_epoch）
_page_cache_refreshing: dict = {}
# 每一类缓存的「代数」：page_cache_drop 扔掉旧值时加一，用来挡住
# 「drop 之前就已经在后台重算、算完还想把旧结果写回来」的那一路
_cache_epoch: dict = {}
# 冷启动时请求线程最多等这么久就拿占位数据走人。以前这里是 300 秒 ——
# 现场的整包统计一旦要算几百秒，请求线程就挂在那里等，浏览器早就转圈转到人以为
# 死机了。现在请求线程只等一小会儿：有旧值（含磁盘快照）就先给旧值，没有就给
# 占位结构，真正的结果由后台线程算完填进来，页面下一轮轮询自然就对了。
# 现场那块盘 15MB/s，整包统计动辄几十秒，多等这一会儿只是把用户的点击变慢，换不来
# 任何数据，所以上限压到 0.8 秒：够快的小库当场给结果，慢的立刻给占位。
PAGE_CACHE_COLD_WAIT = 0.8
# 冷启动时负责算的那一路跑完要唤醒等它的人（只等 PAGE_CACHE_COLD_WAIT）
_page_cache_waiters: dict = {}
# 后台重算一律进这个队列串行执行：同时只跑一个整包统计，磁盘不会被几路全表扫
# 打成一团。以前是「每个 key 各起一个线程」，缓存集中失效时就是四五路同时开跑。
_refresh_queue = queue.Queue()
_refresh_queued: dict = {}
_queue_lock = threading.Lock()
# 页面缓存落盘目录（能跨重启复用上一次的结果，避免升级/重启后首屏空几十秒）
_disk_cache_dir = ""
_disk_cache_ready = False


def page_cache_get(key):
    with _page_cache_lock:
        hit = _page_cache.get(key)
        if hit and hit[0] > time.time():
            return hit[1]
    return None


def page_cache_put(key, payload, ttl: float = PAGE_CACHE_TTL,
                   grace: float = PAGE_CACHE_GRACE) -> None:
    now = time.time()
    with _page_cache_lock:
        _page_cache[key] = (now + ttl, payload, now + grace)


def _cache_disk_path(key) -> str:
    if not _disk_cache_dir:
        return ""
    try:
        raw = json.dumps(list(key) if isinstance(key, tuple) else key,
                         ensure_ascii=False, default=str)
    except Exception:
        return ""
    return os.path.join(_disk_cache_dir, hashlib.sha1(raw.encode("utf-8")).hexdigest() + ".json")


def _cache_save(key, payload) -> None:
    """把一份结果写进磁盘快照：重启后首屏直接拿它顶着，不必等重算。"""
    path = _cache_disk_path(key)
    if not path:
        return
    try:
        os.makedirs(_disk_cache_dir, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"key": list(key) if isinstance(key, tuple) else key,
                       "ts": time.time(), "payload": payload},
                      fh, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def _queue_refresh(key, builder, ttl: float, grace: float) -> None:
    """把一个 key 排进后台重算队列（同 key 同一代只排一次）。"""
    # 带上入队时的代数：如果这趟算的过程中有人 page_cache_drop 过这个 key，
    # 说明用户刚改过数据，这一趟的结果就是旧口径，收工时直接丢掉
    epoch = _cache_epoch.get(key, 0)
    with _queue_lock:
        # 同一代已经在排队或正在跑就不重复排：现场一次整包统计好几分钟，而 TTL
        # 才几十秒，否则就是「跑完立刻再跑」，后台队列永不清空。
        # 代数不同则必须排 —— 那是用户刚改完数据后要的新一份。
        if _refresh_queued.get(key) == epoch:
            return
        if _page_cache_refreshing.get(key) == epoch:
            return
        _refresh_queued[key] = epoch
    _refresh_queue.put((key, builder, ttl, grace, epoch))


def _refresh_worker() -> None:
    """后台重算线程：**串行**执行所有整包统计。

    串行是关键 —— 以前是每个 key 各起一个线程，缓存集中失效时四五路全表扫描同时
    压在 25GB 的库上，磁盘被拖到 15MB/s，每一路都变成几百秒，页面全白。现在同时
    只有一个重查询在跑，其余排队，单路耗时反而短得多。
    """
    heavy.enter_background(hard=True)
    while True:
        key, builder, ttl, grace, epoch = _refresh_queue.get()
        with _queue_lock:
            # 从「排队」挪到「在跑」：这期间新的读取不再重复排队
            if _refresh_queued.get(key) == epoch:
                _refresh_queued.pop(key, None)
            _page_cache_refreshing[key] = epoch
        payload = None
        try:
            payload = builder()
        except Exception:
            payload = None
        with _queue_lock:
            if _page_cache_refreshing.get(key) == epoch:
                _page_cache_refreshing.pop(key, None)
        with _page_cache_lock:
            # 入队之后这个 key 被 page_cache_drop 扔掉过：结果已经是旧口径，不能写回
            fresh = _cache_epoch.get(key, 0) == epoch
            if payload is not None and fresh:
                now = time.time()
                _page_cache[key] = (now + ttl, payload, now + grace)
            waiter = _page_cache_waiters.pop(key, None)
        if payload is not None and fresh:
            _cache_save(key, payload)
        if waiter is not None:
            waiter.set()


def page_cache_start(data_dir: str) -> None:
    """起后台重算线程，并把上一次运行留下的磁盘快照读回内存。

    快照一律按「已过期、宽限期内」放进去：请求来了立刻能拿到旧结果，同时后台去算新的。
    """
    global _disk_cache_dir, _disk_cache_ready
    if _disk_cache_ready:
        return
    _disk_cache_ready = True
    _disk_cache_dir = os.path.join(data_dir, "page_cache") if data_dir else ""
    threading.Thread(target=_refresh_worker, name="page-cache-refresh", daemon=True).start()
    if not _disk_cache_dir or not os.path.isdir(_disk_cache_dir):
        return
    now = time.time()
    for name in os.listdir(_disk_cache_dir):
        if not name.endswith(".json"):
            continue
        path = os.path.join(_disk_cache_dir, name)
        try:
            if now - os.path.getmtime(path) > 7 * 86400:
                os.remove(path)
                continue
            with open(path, "r", encoding="utf-8") as fh:
                blob = json.load(fh)
            key = tuple(blob["key"]) if isinstance(blob["key"], list) else blob["key"]
            with _page_cache_lock:
                _page_cache[key] = (now - 1, blob["payload"], now + PAGE_CACHE_GRACE)
        except Exception:
            continue


def page_cache_serve(key, builder, ttl: float = PAGE_CACHE_TTL,
                     grace: float = PAGE_CACHE_GRACE, empty=None):
    """缓存优先取数：新鲜直接给；过期给旧值 + 后台刷新；没有旧值就给占位。

    请求线程**永远不等慢查询**（最多 ``PAGE_CACHE_COLD_WAIT`` 秒）：现场整包统计要
    几十秒到几分钟，让它挂在那儿就是「网页卡死」。拿不到真数据时返回 ``empty``
    占位结构，前端照常渲染，下一轮轮询就有值了。
    """
    now = time.time()
    with _page_cache_lock:
        hit = _page_cache.get(key)
        if hit is not None:
            fresh_until, payload, stale_until = hit
            if fresh_until > now:
                return payload
            if stale_until > now:
                _queue_refresh(key, builder, ttl, grace)
                return payload
        waiter = _page_cache_waiters.get(key)
        if waiter is None:
            _page_cache_waiters[key] = waiter = threading.Event()
    _queue_refresh(key, builder, ttl, grace)
    if waiter is not None:
        waiter.wait(PAGE_CACHE_COLD_WAIT)
        with _page_cache_lock:
            hit = _page_cache.get(key)
        if hit is not None:
            return hit[1]
    if callable(empty):
        try:
            return empty()
        except Exception:
            return None
    return empty


def page_cache_invalidate(prefix: str) -> None:
    """把某一类页面缓存标记成「该刷新了」。

    只把新鲜期提前结束、旧值原样留着：下一次请求照旧拿旧值返回（不会让请求线程
    同步重算几十秒），但后台刷新线程会立刻起来算新的。确认告警、恢复告警这类操作
    想让总览尽快反映出来时调用——否则最多要等一个 TTL（总览 60 秒）才开始刷新。
    """
    stale_at = time.time() - 1
    with _page_cache_lock:
        for key, hit in list(_page_cache.items()):
            if key[0] == prefix:
                _page_cache[key] = (stale_at, hit[1], hit[2])


def page_cache_drop(prefix: str) -> None:
    """把某一类页面缓存的旧值整份扔掉（连磁盘快照一起）。

    和 :func:`page_cache_invalidate` 的区别：那个只是提前结束新鲜期，旧值还会被
    返回最多 ``PAGE_CACHE_GRACE`` 秒（300 秒）；这个直接删掉，下一次请求重新算。
    用在「用户刚加了 / 改了 / 删了设备，列表必须立刻反映」的写操作上 —— 这时候
    再拿旧值就是明摆着少一台设备或者名字还是旧的。

    正在后台重算的那一路如果是在删除之前入队的，收工时会被代数挡住，不会把旧
    结果又塞回缓存。
    """
    with _queue_lock:
        inflight = [key for key in _page_cache_refreshing if key and key[0] == prefix]
    with _page_cache_lock:
        keys = [key for key in list(_page_cache) if key and key[0] == prefix]
        for key in keys + inflight:
            _page_cache.pop(key, None)
            _cache_epoch[key] = _cache_epoch.get(key, 0) + 1
    # 落盘的快照也一起删：不然重启后首屏又把它当旧值读回来
    for key in keys + inflight:
        path = _cache_disk_path(key)
        if not path:
            continue
        try:
            os.remove(path)
        except OSError:
            pass


# 2026-11 起非法明细只保留当天：每天 00:00 归档成 CSV 后自动丢弃，
# 不再有「按天数保留」的清理线程，也没有删除旧数据的配置项。


MAX_PAGE_SIZE = 500
DEFAULT_PAGE_SIZE = 20

# 监控设置的取值范围：键 -> (类型, 最小值, 最大值)
MONITOR_SETTING_SPEC = {
    "enabled": (bool, None, None),
    "interval": (int, 1, 3600),
    "timeout": (float, 0.2, 60.0),
    "retries": (int, 0, 10),
    "offline_rounds": (int, 1, 100),
    "silence_minutes": (int, 0, 1440),
    "retention_raw_days": (int, 1, 3650),
    "retention_min_days": (int, 1, 3650),
    "retention_hour_days": (int, 1, 3650),
    "max_workers": (int, 1, 64),
    # 服务器监控：PING 间隔 / 每多少轮取一次 CPU 内存 / 并发线程数
    "server_interval": (float, 2.0, 3600.0),
    "server_ssh_rounds": (int, 1, 720),
    "server_workers": (int, 1, 64),
}

# 设备里需要转成数字的字段：键 -> (类型, 最小值, 最大值)
DEVICE_NUM_FIELDS = {
    "port": (int, 1, 65535),
    "timeout": (float, 0.2, 60.0),
    "retries": (int, 0, 10),
    "interval": (int, 0, 3600),
}

# 告警表达式里可以直接使用的内置变量（与设备指标变量名一起展示给运维）
BUILTIN_EXPR_VARS = (
    ("online", "设备在线状态（1 = 在线，0 = 离线）"),
)

# 告警内容模板的内置占位符（页面「插入占位符」按钮用）
BUILTIN_TPL_VARS = (
    ("time", "当前时间"),
    ("device", "设备名称"),
    ("ip", "设备地址"),
    ("rule", "规则名称"),
    ("level", "告警级别"),
    ("metric", "主指标名称"),
    ("value", "指标当前值"),
    ("threshold", "表达式里的阈值"),
    ("unit", "指标单位"),
)

# 连通性探测项的变量：规则弹窗选中「网络连通性」后，表达式变量与占位符都取这些。
# 触发表达式按判定结果算：连续丢包到阈值才算不通（state = 0），没到阈值仍算通，
# 但 loss / loss_rate / rtt 如实反映这一轮的实测值。
CONN_VARS = (
    ("state", "连通状态（1 = 通，0 = 连续丢包已达阈值判不通）"),
    ("loss", "这一轮丢包（0 = 通，1 = 全部丢失）"),
    ("loss_rate", "这一轮实测丢包率（%）"),
    ("rtt", "这一轮平均时延（ms，丢包时 -1）"),
)
CONN_TPL_VARS = CONN_VARS + (
    ("target", "目标地址 ip2"),
)

# 日志监听实例的变量（= 日志表格的表头列名，外加来源 IP）：既能写进触发表达式，
# 也能当占位符插进告警内容 / 恢复消息模板
LOG_VAR_LABELS = {
    "Time": "日志时间",
    "Host": "主机名 / 设备名",
    "Facility": "日志facility（auth、local0…）",
    "Priority": "日志级别（err、warning、info…）",
    "Tag": "日志标签（程序名）",
    "Message": "日志内容",
    "PriorityNum": "日志级别的数字值（0 最紧急 ~ 7 最详细）",
    # 不是表头列，但日志规则里最常用：这条日志到底是谁发的
    "ip": "来源 IP（发这条日志的设备）",
}

# 从 sysObjectID（1.3.6.1.4.1.<企业号>）反推设备厂商
VENDOR_ENTERPRISES = {
    "9": "思科",
    "2011": "华为",
    "4881": "锐捷",
    "6486": "阿尔卡特",
    "8905": "神州数码",
    "10002": "中兴",
    "11863": "TP-LINK",
    "14823": "Aruba",
    "14988": "MikroTik",
    "25506": "H3C",
    "35047": "腾达",
}

# sysObjectID 取不到时的兜底：在 sysDescr 里找品牌关键字
VENDOR_KEYWORDS = (
    ("new h3c", "H3C"),
    ("h3c", "H3C"),
    ("huawei", "华为"),
    ("cisco", "思科"),
    ("ruijie", "锐捷"),
    ("maipu", "迈普"),
    ("dptech", "迪普"),
    ("sangfor", "深信服"),
    ("zte", "中兴"),
    ("tp-link", "TP-LINK"),
    ("mikrotik", "MikroTik"),
    ("aruba", "Aruba"),
)

# 设备不提供 ENTITY-MIB 时，从 sysDescr 文本里猜型号
MODEL_PATTERNS = (
    re.compile(
        r"\b(?:H3C|HUAWEI|CISCO|RUIJIE|MAIPU|ZTE|DPTECH|Quidway)\s+"
        r"([A-Za-z]{0,3}\d{3,}[A-Za-z0-9\-/]{0,20})",
        re.I,
    ),
    re.compile(r"\b(WS-C\d{4}[A-Za-z0-9\-]{0,10})\b"),
    re.compile(r"\b([A-Z]{2,4}-[A-Z]?\d{3,}[A-Za-z0-9\-/]{0,14})"),
    re.compile(r"\b(S\d{4}[A-Za-z0-9\-]{0,15})\b"),
)


# ------------------------------------------------------ 监控：参数整理工具
def as_list(value) -> list:
    """把 ``"a,b"`` / ``["a", "b"]`` / ``"a"`` 统一成列表。"""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value]
    text = str(value).replace("\n", ",")
    return [part.strip() for part in text.split(",")]


def as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "on", "是")


def _group_payload() -> dict:
    """分组接口的请求体；空 body / 非法 JSON 一律当空字典处理。"""
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


def device_fields(payload: dict) -> dict:
    """挑出设备可写字段并做类型归一化，非法值抛 :class:`ValueError`。"""
    data: dict = {}
    for key in MonitorStore.DEVICE_FIELDS:
        if key not in payload:
            continue
        value = payload.get(key)
        if value is None:
            continue
        # 口令留空表示“保持原值”（编辑设备时不想改口令）
        if key in MonitorStore.SECRET_FIELDS and not str(value).strip():
            continue
        data[key] = value

    for key, (cast, low, high) in DEVICE_NUM_FIELDS.items():
        if key not in data:
            continue
        try:
            number = cast(data[key])
        except (TypeError, ValueError):
            raise ValueError(f"{key} 的取值不合法：{data[key]!r}")
        data[key] = max(low, min(high, number))

    if "snmp_version" in data:
        version = str(data["snmp_version"]).strip().lower()
        data["snmp_version"] = {"1": "v1", "v1": "v1", "3": "v3", "v3": "v3"}.get(version, "2c")

    for key in ("name", "ip", "vendor", "model", "serial_no", "username", "remark", "sec_level",
                "community", "auth_algo", "priv_algo", "auth_key", "priv_key", "group_name"):
        if key in data:
            data[key] = str(data[key]).strip()

    if "group_id" in data:
        try:
            data["group_id"] = max(0, int(data["group_id"] or 0))
        except (TypeError, ValueError):
            raise ValueError("分组选择不合法")

    if "enabled" in data:
        data["enabled"] = 1 if as_bool(data["enabled"]) else 0
    return data


def chart_style(value) -> str:
    """图例样式白名单：空值表示按数据类型自动判断，沿用默认样式。"""
    text = str(value or "").strip()
    return text if text in units.CHART_STYLES else ""


def agg_value(value) -> str:
    """采集方式白名单：'' 当前值 / 'avg' 子树平均 / 'sum' 子树求和。

    ``'cur'``（页面下拉框里的「当前值」）归一成空串，跟老数据保持一致。
    """
    text = str(value or "").strip().lower()
    return text if text in ("avg", "sum") else ""


def metric_rows(rows) -> list:
    """把页面提交的指标列表整理成数据层需要的字典列表。"""
    out: list = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        oid = str(row.get("oid") or "").strip()
        name = str(row.get("name") or "").strip()
        if not oid and not name:
            continue
        item = {
            "name": name or oid,
            "oid": oid,
            "dtype": row.get("dtype") if row.get("dtype") in TYPES else "Gauge32",
            "unit": str(row.get("unit") or "").strip(),
            "unit_from": str(row.get("unit_from") or "").strip(),
            "chart_style": chart_style(row.get("chart_style")),
            "var_name": str(row.get("var_name") or "").strip(),
            "agg": agg_value(row.get("agg")),
            "alert_enabled": 1 if as_bool(row.get("alert_enabled", 1)) else 0,
            "source": str(row.get("source") or "custom"),
        }
        if row.get("id"):
            try:
                item["id"] = int(row["id"])
            except (TypeError, ValueError):
                pass
        out.append(item)
    return out


def metric_patch(payload: dict) -> dict:
    """指标局部更新：只取页面真正传来的字段，不强制带 name/OID。"""
    data: dict = {}
    for key in ("name", "oid", "var_name"):
        if payload.get(key) is None:
            continue
        text = str(payload[key]).strip()
        if text:
            data[key] = text
    if payload.get("unit") is not None:
        data["unit"] = str(payload["unit"]).strip()
    if payload.get("unit_from") is not None:
        data["unit_from"] = str(payload["unit_from"]).strip()
    if payload.get("chart_style") is not None:
        data["chart_style"] = chart_style(payload["chart_style"])
    if payload.get("source") is not None:
        data["source"] = str(payload["source"]).strip()
    if payload.get("dtype"):
        data["dtype"] = payload["dtype"] if payload["dtype"] in TYPES else "Gauge32"
    if payload.get("sort_order") is not None:
        try:
            data["sort_order"] = int(payload["sort_order"])
        except (TypeError, ValueError):
            pass
    if payload.get("alert_enabled") is not None:
        data["alert_enabled"] = 1 if as_bool(payload["alert_enabled"]) else 0
    if payload.get("agg") is not None:
        data["agg"] = agg_value(payload["agg"])
    return data


def template_rows(rows) -> list:
    """模板指标接受字典或数组两种写法。

    统一成 ``[名称, OID, 类型, 展示单位, 采集单位, 图例样式, 变量, 告警]``；
    老格式的 6 项数组（名称、OID、类型、单位、变量、告警）会自动补齐中间三项。
    """
    out: list = []
    for row in rows or []:
        if isinstance(row, dict):
            values = [
                str(row.get("name") or "").strip(),
                str(row.get("oid") or "").strip(),
                row.get("dtype") if row.get("dtype") in TYPES else "Gauge32",
                str(row.get("unit") or "").strip(),
                str(row.get("unit_from") or "").strip(),
                chart_style(row.get("chart_style")),
                str(row.get("var_name") or "").strip(),
                1 if as_bool(row.get("alert_enabled", 1)) else 0,
                agg_value(row.get("agg")),
            ]
        elif isinstance(row, (list, tuple)):
            values = list(row)
            if len(values) <= 6:
                # 老格式：名称、OID、类型、单位、变量、告警
                old = list(values) + [None] * (6 - len(values))
                values = [old[0], old[1], old[2], old[3], "", "", old[4], old[5]]
            else:
                values = values[:9]
                # 第 9 项是采集方式：老模板可能写 'avg'，页面上现在是「当前值 / 平均值 / 和值」
                if len(values) > 8:
                    values[8] = agg_value(values[8])
        else:
            continue
        if str(values[0] or "").strip() or str(values[1] or "").strip():
            out.append(values)
    return out


def template_metric_rows(store, template_id) -> list:
    """把模板里的指标整理成可直接写到设备上的字典列表。"""
    if not template_id:
        return []
    try:
        template = store.get_template(int(template_id))
    except (TypeError, ValueError):
        return []
    if not template:
        return []
    rows = []
    for metric in template.get("metrics") or []:
        rows.append({
            "name": metric.get("name") or "",
            "oid": metric.get("oid") or "",
            "dtype": metric.get("dtype") or "Gauge32",
            "unit": metric.get("unit") or "",
            "unit_from": metric.get("unit_from") or "",
            "chart_style": metric.get("chart_style") or "",
            "var_name": metric.get("var_name") or "",
            "agg": agg_value(metric.get("agg")),
            "alert_enabled": 1 if metric.get("alert_enabled") else 0,
            "source": "template",
        })
    return rows


def fill_var_names(store, rows: list) -> list:
    """指标没填变量名时，用映射规则猜一个，免得告警表达式写不出来。"""
    for row in rows:
        if not row.get("var_name"):
            row["var_name"] = store.suggest_var(row.get("name") or "", row.get("oid") or "")
    return rows


def rule_fields(payload: dict) -> dict:
    """整理告警规则的可写字段。"""
    data: dict = {}
    for key in MonitorStore.RULE_FIELDS:
        if key in payload and payload.get(key) is not None:
            data[key] = payload[key]
    if "name" in data:
        data["name"] = str(data["name"]).strip()
    if "expr" in data:
        data["expr"] = str(data["expr"]).strip()
    if "channels" in data:
        data["channels"] = ",".join(part for part in as_list(data["channels"]) if part) or "dingtalk"
    if "device_ids" in data:
        # 指定设备统一存成带命名空间的引用（net:3 / server:2）：规则两类设备
        # 通用，而两类设备的自增 id 会重复，光看 id 分不清是哪一台
        refs = [parse_ref(part) for part in as_list(data["device_ids"])]
        data["device_ids"] = ",".join(ref for ref in refs if ref)
    if "duration_sec" in data:
        try:
            data["duration_sec"] = max(0, int(data["duration_sec"] or 0))
        except (TypeError, ValueError):
            raise ValueError("持续时间必须是数字")
    if "scope" in data and data["scope"] not in ("all", "device"):
        data["scope"] = "all"
    if "device_kind" in data:
        data["device_kind"] = norm_kind(data["device_kind"])
    if "level" in data and data["level"] not in LEVELS:
        data["level"] = LEVEL_WARNING
    if "enabled" in data:
        data["enabled"] = 1 if as_bool(data["enabled"]) else 0
    if "recover_enabled" in data:
        data["recover_enabled"] = 1 if as_bool(data["recover_enabled"]) else 0
    return data


def server_fields(payload: dict) -> dict:
    """整理服务器设备的可写字段。"""
    data: dict = {}
    for key in SERVER_FIELDS:
        if key in payload and payload.get(key) is not None:
            # 空口令一律当「不修改」：库里存的是密文，被空串覆盖后真口令就再也解不回来了
            if key == "password" and not str(payload.get(key) or "").strip():
                continue
            data[key] = payload[key]
    for key in ("name", "ip", "group_name", "username", "script_path", "remark"):
        if key in data:
            data[key] = str(data[key]).strip()
    if "ssh_port" in data:
        try:
            port = int(data["ssh_port"] or 22)
        except (TypeError, ValueError):
            raise ValueError("SSH 端口必须是数字")
        data["ssh_port"] = min(65535, max(1, port))
    if "group_id" in data:
        try:
            data["group_id"] = max(0, int(data["group_id"] or 0))
        except (TypeError, ValueError):
            raise ValueError("分组选择不合法")
    if "enabled" in data:
        data["enabled"] = 1 if as_bool(data["enabled"]) else 0
    return data


def thin_rows(rows: list, points: int) -> list:
    """按索引等间隔抽稀，避免把上万条原始点原样丢给浏览器。

    末点强制取最后一条：等间隔抽样时 ``points < count``，最后一个索引落在
    ``int((points-1) * count / points)``，尾巴上会留下 sweep 一整段没取到。
    折线图上肉眼看不出，但总览自定义卡片的图例是拿最后一点当「当前值」显示的，
    丢掉尾巴就会比设备列表晚好几分钟 —— 现场 5 秒一个点、24 小时 13221 点抽成
    180 点，末点差 75 个点约 6 分钟，流量这种抖动大的指标对不上就是这个原因。
    """
    count = len(rows)
    if count <= points or points <= 0:
        return rows
    step = count / points
    picked = [rows[min(count - 1, int(index * step))] for index in range(points)]
    picked[-1] = rows[-1]
    return picked


def spark_resolution(hours: float, points: int) -> str:
    """迷你曲线该读哪一档聚合点：点数够用就取粗的。

    列表页 24 小时只画 24 个点，读小时聚合点是每组合 24 行，读分钟点是 1440 行，
    而抽稀出来的曲线形状几乎一样大——同一张图，取数差 60 倍（50 台设备 × 6 指标
    实测 2449 ms → 19 ms，50 台服务器 489 ms → 4 ms）。窗口内凑不出这么多点时
    :meth:`MonitorStore.series_many` 会自己往细粒度回退，所以取粗的是安全的。
    """
    if points <= 0:
        return RES_RAW
    if hours >= points:
        return RES_HOUR1
    if hours * 60.0 >= points:
        return RES_MIN1
    return RES_RAW


def server_sparks(store, servers: list, points: int = 24, hours: float = 24) -> dict:
    """一批服务器的迷你曲线：``{服务器 id: {指标键: {...}}}``。

    取数、抽稀与网络设备的 ``device_sparks`` 完全一致，页面上两边的折线样式因此保持统一。
    逐台逐指标查库会变成「服务器数 × 指标数」次 SQL，所以先整批取回来
    （见 :meth:`MonitorStore.server_series_many`）再按服务器组装。
    """
    end = now_ts()
    start = int(end - hours * 3600)
    pairs = [(int(server.get("id") or 0), key)
             for server in servers for key, _name, _unit in SERVER_METRICS]
    try:
        data = store.server_series_many(pairs, start, end,
                                        spark_resolution(hours, points))
    except Exception:
        data = {}

    result: dict = {}
    for server in servers:
        server_id = int(server.get("id") or 0)
        latest = server.get("values") or {}
        curves: dict = {}
        for key, name, unit in SERVER_METRICS:
            values = [row["value"] for row in data.get((server_id, key), [])]
            last = values[-1] if values else (latest.get(key) or {}).get("value")
            curves[key] = {
                "values": thin_rows(values, points),
                "unit": unit,
                "name": name,
                "last": last,
            }
        result[server_id] = curves
    return result


def ack_targets(payload: dict) -> list:
    """从请求体里取出要处理的告警记录号，兼容单个 id 和批量 ids。"""
    ids = payload.get("ids")
    if not isinstance(ids, list):
        ids = [payload.get("id")]
    targets = []
    for value in ids:
        text = str(value or "").strip()
        if text.isdigit():
            targets.append(int(text))
    return targets


def alert_filters(args) -> dict:
    return {
        "start_ts": parse_ts(args.get("start")),
        "end_ts": parse_ts(args.get("end"), end_of_day=True),
        "device_kind": (args.get("device_kind") or "").strip(),
        "device_id": args.get("device_id") or "",
        "level": (args.get("level") or "").strip(),
        # 当前状态：空 = 全部，active = 进行中，recovered = 已恢复
        "status": (args.get("status") or "").strip(),
        "keyword": (args.get("keyword") or "").strip(),
    }


def format_series(rows: list) -> list:
    items = []
    for row in rows:
        stamp = int(row["ts"])
        items.append({
            "ts": stamp,
            "date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(stamp)),
            "time": time.strftime("%H:%M:%S", time.localtime(stamp)),
            "value": row["value"],
        })
    return items


def scale_metric_values(metric: dict, values) -> list:
    """按指标配置的单位，把一串原始采样值换成展示值。"""
    factor = units.conversion_factor(metric.get("unit_from"), metric.get("unit"))
    if not factor or factor == 1.0:
        return list(values)
    return [None if value is None else value * factor for value in values]


def scale_metric_value(metric: dict, value):
    """按指标配置的单位，把单个原始值换成展示值；换不了时原样返回。"""
    return units.convert(value, metric.get("unit_from"), metric.get("unit"))


def metric_unit_meta(metric: dict) -> dict:
    """页面渲染指标要用的单位信息（``unit`` 本身就是展示单位）。"""
    return {
        "unit": (metric.get("unit") or "").strip(),
        "unit_from": (metric.get("unit_from") or "").strip(),
        "chart_style": (metric.get("chart_style") or "").strip(),
    }


def device_sparks(store, devices: list, points: int = 24, hours: float = 24) -> dict:
    """一批设备的列表页迷你曲线：``{设备 id: {变量名: {...}}}``。

    每台设备一次性返回它配置的**所有**监控指标（不再只挑参与告警的那几个），页面
    按指标名称分列展示。同时带上变量类型，TimeTicks 一类"累计时长"的指标在
    页面上改成「天-时-分-秒」文本而不是画折线。

    逐台逐指标查库会变成「设备数 × 指标数」次 SQL，所以先整批取回来
    （见 :meth:`MonitorStore.series_many`）再按设备组装。取数时按目标点数分桶，
    让聚合在 SQL 里完成——列表页要的 24 小时 24 个点，如果整段原始点捞回来再
    抽稀，现场是几百万行。
    """
    end = now_ts()
    start = int(end - hours * 3600)
    pairs = []
    for device in devices:
        device_id = int(device.get("id") or 0)
        for metric in device.get("metrics") or []:
            metric_id = metric.get("id")
            if metric_id:
                pairs.append((device_id, int(metric_id)))
    try:
        data = store.series_many(pairs, start, end,
                                 res=spark_resolution(hours, points),
                                 bucket=max(0, int(hours * 3600 // max(1, points))))
    except Exception:
        data = {}

    result: dict = {}
    for device in devices:
        device_id = int(device.get("id") or 0)
        curves: dict = {}
        for metric in device.get("metrics") or []:
            key = (metric.get("var_name") or metric.get("name") or "").strip()
            if not key or key in curves:
                continue
            metric_id = metric.get("id")
            rows = data.get((device_id, int(metric_id))) if metric_id else None
            values = scale_metric_values(metric, [row["value"] for row in rows or []])
            # 曲线分桶之后，最后一点是「最后一个桶的均值」，拿它当当前值会偏低
            # （累计时长这类指标尤其明显），所以当前值优先取库里记录的最新采样
            last = scale_metric_value(metric, metric.get("last_value"))
            if last is None:
                last = values[-1] if values else None
            curves[key] = {
                "values": thin_rows(values, points),
                "unit": (metric.get("unit") or "").strip(),
                "unit_from": (metric.get("unit_from") or "").strip(),
                "chart_style": (metric.get("chart_style") or "").strip(),
                "name": metric.get("name") or key,
                "var_name": (metric.get("var_name") or "").strip(),
                "dtype": metric.get("dtype") or "Gauge32",
                "last": last,
            }
        result[device_id] = curves
    return result


def probe_device(device: dict, settings: dict, metrics: list) -> dict:
    """测试连接：既校验凭据连通性，也顺带把要采集的指标读一次。

    同时借助 sysDescr / sysObjectID 以及通用的 ENTITY-MIB 识别设备厂商、型号和
    序列号，供「新增设备」时自动填表（设备不支持时对应字段为空）。
    """
    client = build_client(device, settings)
    oids = [OID_SYS_DESCR, OID_SYS_OBJECT_ID, OID_SYS_NAME, OID_SYS_LOCATION, OID_SYS_UPTIME]
    wanted: list = []
    sub_specs = {}   # (oid, mode) -> dtype：平均值 / 和值，按子树采集
    for metric in metrics or []:
        oid = str(metric.get("oid") or "").strip()
        if not oid:
            continue
        mode = agg_mode(metric)
        if mode:
            sub_specs.setdefault((oid, mode), metric.get("dtype") or "Gauge32")
        elif oid not in wanted:
            wanted.append(oid)
    # 子树根不是标量，不能混进 GET
    sub_oids = {oid for oid, _mode in sub_specs}
    wanted = [oid for oid in wanted if oid not in sub_oids]
    raw = client.get(oids + wanted)
    sub_raw = {}
    for (oid, mode), dtype in sub_specs.items():
        try:
            sub_raw[(oid, mode)] = subtree_value(client, oid, dtype, mode)
        except (SnmpError, OSError, ValueError):
            sub_raw[(oid, mode)] = None
    descr = _text(raw.get(OID_SYS_DESCR))
    object_id = _text(raw.get(OID_SYS_OBJECT_ID))
    vendor = _guess_vendor(object_id, descr)
    if not vendor:
        vendor = _subtree_first(client, OID_ENT_PHYS_MFG_NAME)
    model = _subtree_first(client, OID_ENT_PHYS_MODEL_NAME) or _guess_model(descr)
    serial_no = _subtree_first(client, OID_ENT_PHYS_SERIAL_NUM)
    info = {
        "sys_descr": descr,
        "sys_object_id": object_id,
        "sys_name": _text(raw.get(OID_SYS_NAME)),
        "sys_location": _text(raw.get(OID_SYS_LOCATION)),
        "uptime": int((as_number(raw.get(OID_SYS_UPTIME)) or 0) / 100),
        "vendor": vendor,
        "model": model,
        "serial_no": serial_no,
    }
    values = []
    for metric in metrics or []:
        mode = agg_mode(metric)
        if mode:
            value = normalize_value(sub_raw.get((metric.get("oid"), mode)),
                                    metric.get("dtype"))
        else:
            value = normalize_value(raw.get(metric.get("oid")), metric.get("dtype"))
        shown = scale_metric_value(metric, value)
        values.append({
            "name": metric.get("name") or metric.get("oid") or "",
            "oid": metric.get("oid") or "",
            "unit": (metric.get("unit") or "").strip(),
            "unit_from": (metric.get("unit_from") or "").strip(),
            "chart_style": (metric.get("chart_style") or "").strip(),
            "value": shown,
            "display": _text(shown) if shown is not None else "",
        })
    return {"info": info, "values": values}


def _server_ip() -> str:
    """本机在局域网中的 IPv4 地址，用于页面左下角提示同事该访问哪个地址。

    先尝试对外拨号拿到默认出口网卡的地址（不会真的发包），失败再退回主机名解析。
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
        finally:
            sock.close()
    except OSError:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace").split("\x00", 1)[0].strip()
    return str(value)


def _walk_text(value) -> str:
    """MIB 查询结果的可读形式：能当文本读的给文本，二进制给十六进制。"""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return "0x" + data.hex()
        if all(32 <= ord(ch) < 127 or ch in "\t\r\n" for ch in text):
            return text
        return "0x" + data.hex()
    return str(value)


def _json_safe(values: dict) -> dict:
    """把取值整理成能安全 jsonify 的形式（SNMP 取值可能是 bytes 等）。"""
    result: dict = {}
    for key, value in values.items():
        if value is None or isinstance(value, (int, float, str, bool)):
            result[key] = value
        else:
            result[key] = str(value)
    return result


def _subtree_first(client, base: str, limit: int = 32) -> str:
    """在 SNMP 表（如 ENTITY-MIB）里取第一个非空文本值。

    ENTITY-MIB 是按实体索引存放的表，索引 1 一般是机箱；这里用 GetNext 从头遍历，
    遇到第一个能读出内容的行就返回，走完整张表或离开该子树则视为设备不支持。
    """
    oid = base
    for _ in range(limit):
        try:
            pairs = client.get_next([oid])
        except Exception:
            return ""
        if not pairs:
            return ""
        name, value = pairs[0]
        if not str(name).startswith(base + "."):
            return ""
        text = _text(value)
        if text:
            return text
        oid = str(name)
    return ""


def _guess_vendor(sys_object_id: str, descr: str) -> str:
    """先看 sysObjectID 里的企业号，再退回 sysDescr 里的品牌关键字。"""
    parts = [item for item in str(sys_object_id or "").split(".") if item]
    # 1.3.6.1.4.1.<企业号>[.<子分支>...]
    if len(parts) >= 7 and parts[:6] == ["1", "3", "6", "1", "4", "1"]:
        name = VENDOR_ENTERPRISES.get(parts[6])
        if name:
            return name
    text = str(descr or "").lower()
    for keyword, name in VENDOR_KEYWORDS:
        if keyword in text:
            return name
    return ""


def _guess_model(descr: str) -> str:
    """从 sysDescr 文本里猜型号（设备不提供 ENTITY-MIB 时的兜底）。"""
    text = str(descr or "")
    for pattern in MODEL_PATTERNS:
        hit = pattern.search(text)
        if hit:
            return hit.group(1).strip()
    return ""


# ---------------------------------------------------------------- 工具函数
def parse_ts(value, end_of_day: bool = False):
    """支持 ``2026-09-11`` 与 ``2026-09-11 14:30:00`` 两种写法。"""
    if value in (None, ""):
        return None
    text = str(value).strip()
    patterns = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"]
    for pattern in patterns:
        try:
            struct = time.strptime(text, pattern)
        except ValueError:
            continue
        if pattern == "%Y-%m-%d" and end_of_day:
            struct = time.struct_time(
                (struct.tm_year, struct.tm_mon, struct.tm_mday, 23, 59, 59, 0, 0, -1)
            )
        return int(time.mktime(struct))
    return None


def collect_filters(args) -> dict:
    return {
        "start_ts": parse_ts(args.get("start")),
        "end_ts": parse_ts(args.get("end"), end_of_day=True),
        "src_ip": (args.get("src_ip") or "").strip(),
        "src_mac": (args.get("src_mac") or "").strip(),
        "user_name": (args.get("user_name") or "").strip(),
        "domain": (args.get("domain") or "").strip(),
        "report_mode": (args.get("report_mode") or "").strip(),
        "firewall": (args.get("firewall") or "").strip(),
    }


def default_today_range(filters: dict) -> dict:
    """日期都没填时，把统计范围收成「当天」。

    概览（按源 IP 聚合 + 去重域名数）、筛选下拉、域名排行榜都是对 illegal_records 的
    整表聚合 —— 现场几百万行时一次要跑几十秒，页面就是这么转圈的。页面的默认口径本来
    就是「今天」，这里做兜底：前端日期框留空、或接口被直接调用时都走同一个口径。
    """
    if filters.get("start_ts") or filters.get("end_ts"):
        return filters
    start = int(today_start_ts())
    merged = dict(filters)
    merged["start_ts"] = start
    merged["end_ts"] = start + 86399
    return merged


def get_int(args, key: str, default: int, minimum: int = 1, maximum: int | None = None) -> int:
    try:
        value = int(args.get(key, default))
    except (TypeError, ValueError):
        return default
    value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


# ------------------------------------------------------------ 总览卡片布局
# 内置卡片的固定 id（和 web/index.html 里的 data-hm-card 一一对应）；
# 自定义卡片用 "c-" 开头。页面推上来的东西只认这些字段，别的直接丢。
HOME_CARD_IDS = ("sys", "kpi", "srv", "dev", "audit", "listener", "alerts", "daily")
HOME_LAYOUT_MAX_CARDS = 24


def _home_key(value) -> str:
    key = str(value or "").strip()
    return key if re.match(r"^[A-Za-z0-9_-]{1,40}$", key) else ""


def _home_num(value, default: int = 0, low: int = 0, high: int = 20000) -> int:
    try:
        num = int(float(value))
    except (TypeError, ValueError):
        return default
    return max(low, min(high, num))


def _normalize_home_card(item) -> dict | None:
    """一张自定义卡片：一台设备 + 一到多个指标。"""
    if not isinstance(item, dict):
        return None
    cid = _home_key(item.get("id"))
    if not cid:
        return None
    metrics = []
    raw_metrics = item.get("metrics")
    for metric in (raw_metrics if isinstance(raw_metrics, list) else [])[:8]:
        if not isinstance(metric, dict):
            continue
        key = str(metric.get("key") or "").strip()[:60]
        if not key:
            continue
        metrics.append({
            "id": _home_num(metric.get("id"), 0, 0, 10 ** 9) or None,
            "key": key,
            "name": str(metric.get("name") or "").strip()[:40] or key,
            "unit": str(metric.get("unit") or "").strip()[:12],
        })
    if not metrics:
        return None
    return {
        "id": cid,
        "title": str(item.get("title") or "").strip()[:18],
        "kind": "server" if item.get("kind") == "server" else "device",
        "deviceId": _home_num(item.get("deviceId"), 0, 0, 10 ** 9),
        "deviceName": str(item.get("deviceName") or "").strip()[:60],
        "hours": _home_num(item.get("hours"), 24, 1, 720),
        "metrics": metrics,
    }


def normalize_home_layout(payload) -> dict:
    """清洗总览布局：字段白名单 + 数值夹范围，避免配置里被塞进垃圾。"""
    payload = payload if isinstance(payload, dict) else {}
    limit = HOME_LAYOUT_MAX_CARDS + len(HOME_CARD_IDS)

    geom = {}
    raw_geom = payload.get("geom")
    for key, value in (raw_geom if isinstance(raw_geom, dict) else {}).items():
        if len(geom) >= limit:
            break
        cid = _home_key(key)
        if cid and isinstance(value, dict):
            geom[cid] = {
                "x": _home_num(value.get("x"), 0),
                "y": _home_num(value.get("y"), 0),
                "w": _home_num(value.get("w"), 320, 120),
                "h": _home_num(value.get("h"), 320, 120),
            }

    names = {}
    raw_names = payload.get("names")
    for key, value in (raw_names if isinstance(raw_names, dict) else {}).items():
        if len(names) >= limit:
            break
        cid = _home_key(key)
        text = str(value or "").strip()[:18]
        if cid and text:
            names[cid] = text

    hidden = []
    raw_hidden = payload.get("hidden")
    for item in (raw_hidden if isinstance(raw_hidden, list) else []):
        if item in HOME_CARD_IDS and item not in hidden:
            hidden.append(item)

    cards = []
    raw_cards = payload.get("cards")
    for item in (raw_cards if isinstance(raw_cards, list) else [])[:HOME_LAYOUT_MAX_CARDS]:
        card = _normalize_home_card(item)
        if card:
            cards.append(card)

    return {
        "geom": geom,
        "names": names,
        "hidden": hidden,
        "cards": cards,
        "base_w": _home_num(payload.get("base_w"), 0, 0, 8000),
    }


# ---------------------------------------------------------------- 应用工厂
def resolve_web_dir(base_dir: str) -> str:
    """定位网页静态资源目录（兼容 PyInstaller 打包后的临时解包目录）。"""
    return resolve_bundled_dir(base_dir, "web")


def resolve_bundled_dir(base_dir: str, name: str) -> str:
    """定位随程序分发的资源目录（web / assets），兼容 PyInstaller 打包。"""
    import sys

    if getattr(sys, "frozen", False):
        bundled = os.path.join(getattr(sys, "_MEIPASS", base_dir), name)
        if os.path.isdir(bundled):
            return bundled
    return os.path.join(base_dir, name)


# 「设备 - SSH 安装向导」里提供的 OpenSSH 安装包（随程序一起打包分发）
OPENSSH_MSI_NAME = "OpenSSH-Win64-v10.0.0.0.msi"


def create_app(service) -> Flask:
    web_dir = resolve_web_dir(service.base_dir)
    app = Flask(__name__, static_folder=None)
    app.secret_key = service.config.secret_key
    app.config["JSON_AS_ASCII"] = False
    # 会话 Cookie 只在 HTTPS 真的启用时才加 Secure：证书出问题自动退回明文时
    # 必须去掉它，否则浏览器根本不会把 Cookie 发回来，直接登录不上。
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(service.web_https_active),
    )

    # 关掉每个请求一行的访问日志，避免刷屏（GUI/后台运行时没有意义）
    import logging

    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    def login_required(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            if not session.get("authenticated"):
                return jsonify({"ok": False, "error": "未登录或登录已过期"}), 401
            return view(*args, **kwargs)

        return wrapper

    # ------------------------------------------------------------ 静态页面
    @app.route("/")
    def index():
        return send_from_directory(web_dir, "index.html")

    @app.route("/<path:filename>")
    def static_files(filename: str):
        return send_from_directory(web_dir, filename)

    # ------------------------------------------------------ OpenSSH 安装包
    @app.get("/api/openssh/package")
    @login_required
    def openssh_package():
        """「SSH 安装向导」里下载 OpenSSH 安装包，需要登录后取。"""
        assets_dir = resolve_bundled_dir(service.base_dir, "assets")
        if not os.path.isfile(os.path.join(assets_dir, OPENSSH_MSI_NAME)):
            return jsonify({"ok": False, "error": "程序目录里缺少 OpenSSH 安装包"}), 404
        return send_from_directory(assets_dir, OPENSSH_MSI_NAME, as_attachment=True)

    # ---------------------------------------------------------------- 认证
    @app.post("/api/auth/login")
    def login():
        payload = request.get_json(silent=True) or {}
        username = (payload.get("username") or "").strip()
        password = payload.get("password") or ""
        if not service.config.check_credentials(username, password):
            return jsonify({"ok": False, "error": "账号或密码错误"}), 401
        session["authenticated"] = True
        session["username"] = username
        session.permanent = True
        return jsonify({"ok": True, "username": username})

    @app.post("/api/auth/logout")
    def logout():
        session.clear()
        return jsonify({"ok": True})

    @app.get("/api/auth/status")
    def auth_status():
        return jsonify(
            {
                "ok": True,
                "authenticated": bool(session.get("authenticated")),
                "username": session.get("username", ""),
            }
        )

    @app.post("/api/auth/password")
    @login_required
    def change_password():
        payload = request.get_json(silent=True) or {}
        old_password = payload.get("old_password") or ""
        new_password = (payload.get("new_password") or "").strip()
        username = session.get("username", "")
        if not service.config.check_credentials(username, old_password):
            return jsonify({"ok": False, "error": "原密码不正确"}), 400
        if len(new_password) < 6:
            return jsonify({"ok": False, "error": "新密码至少 6 位"}), 400
        service.config.set_password(new_password)
        return jsonify({"ok": True})

    # ------------------------------------------------------------ 运行状态
    @app.get("/api/status")
    @login_required
    def status():
        data = service.status()
        # 左下角要显示版本号和服务器的 IP，方便同事直接照着地址访问
        data["version"] = APP_VERSION
        data["server_ip"] = _server_ip()
        return jsonify({"ok": True, "status": data})

    @app.get("/api/progress")
    @login_required
    def query_progress():
        """页面右上角的重查询进度：只读进程内存，不碰数据库，1 秒一次也不会加压。

        SQLite 给不出真实百分比，这里的 percent 是「已用时间 / 同类查询最近几次的
        平均耗时」，封顶 95%，算完才到 100。第一次跑没有基准时 percent 为 null，
        页面只显示已用秒数（见 server/progress.py）。
        """
        return jsonify({"ok": True, "tasks": progress_board.board.snapshot()})

    # -------------------------------------------------------- 汇总 / 明细
    def overview_payload(filters: dict, page: int, page_size: int) -> dict:
        data = service.db.query_overview(filters, page, page_size)
        for item in data["items"]:
            item["last_time"] = format_ts(item.get("last_ts"))
            item["first_time"] = format_ts(item.get("first_ts"))
        return {"ok": True, "data": data}

    def portal_name_map() -> dict:
        """Portal 用户名 → 中文姓名（「Portal 认证管理」里维护的对照表）。

        映射表在设备库、审计数据在日志库，这里取一份小表回内存里对名字。
        姓名只是界面上的补充，老进程没有 NAC 模块或者查询失败时一律当「没有映射」，
        绝不能因为拿不到姓名把用户汇总和实时日志拖挂。
        """
        store = getattr(service, "nac_store", None)
        if store is None:
            return {}
        try:
            return store.portal_name_map()
        except Exception:  # noqa: BLE001 - 姓名是锦上添花，出错就不显示
            return {}

    # 每日 CSV 归档时也要带「姓名」列，这里把映射表交给存储层
    service.db.name_provider = portal_name_map

    def with_user_names(items: list) -> list:
        """复制一份记录、补上 ``name``（映射表里查不到就是空串）。

        每次都现查映射表而不进重查询缓存：对照表就几百行、走主键，几毫秒的事；
        这样在 Portal 页改完映射，用户汇总和实时日志马上就能看到新姓名，
        不用等概览那份十分钟的重查询缓存过期。
        """
        if not items:
            return []
        names = portal_name_map()
        out = []
        for item in items:
            item = dict(item)
            user = item.get("user_name") or (item.get("fields") or {}).get("user_name") or ""
            item["name"] = names.get(str(user).strip().lower(), "")
            out.append(item)
        return out

    @app.get("/api/overview")
    @login_required
    def overview():
        # 2026-11 起明细只在内存库里保留「当天」：统计日期固定为今天，开始/结束参数一律
        # 不认（页面上也只剩一个只读的日期框），但用户名/IP/MAC/域名这几个筛选照旧生效。
        filters = collect_filters(request.args)
        filters["start_ts"] = None
        filters["end_ts"] = None
        filters = default_today_range(filters)
        page = get_int(request.args, "page", 1)
        page_size = get_int(request.args, "page_size", DEFAULT_PAGE_SIZE, maximum=MAX_PAGE_SIZE)
        # 内存聚合是毫秒级，直接算，不再走「先给旧值/占位、后台再刷新」的页面缓存——
        # 那套是为现场几十秒一次的整表统计准备的，用在这里只会让轮询拿到空占位闪一下。
        payload = overview_payload(filters, page, page_size)
        data = dict(payload.get("data") or {})
        data["items"] = with_user_names(data.get("items") or [])
        return jsonify(dict(payload, data=data))

    @app.get("/api/records")
    @login_required
    def records():
        filters = collect_filters(request.args)
        page = get_int(request.args, "page", 1)
        page_size = get_int(request.args, "page_size", DEFAULT_PAGE_SIZE, maximum=MAX_PAGE_SIZE)
        data = service.db.query_records(filters, page, page_size)
        for item in data["items"]:
            item["visit_time"] = format_ts(item.get("visit_ts"))
            item["received_time"] = format_ts(item.get("received_ts"))
            item["firewall"] = item.get("syslog_host") or item.get("sender_ip") or ""
        # 姓名跟着「用户名映射」走：访问明细只看当前页，现查一次映射表（几百行主键）就够
        data["items"] = with_user_names(data["items"])
        return jsonify({"ok": True, "data": data})

    @app.get("/api/records/<int:record_id>/raw")
    @login_required
    def record_raw(record_id: int):
        record = service.db.get_record(record_id)
        if record is None:
            return jsonify({"ok": False, "error": "记录不存在，可能已经被清理"}), 404
        record["visit_time"] = format_ts(record.get("visit_ts"))
        record["received_time"] = format_ts(record.get("received_ts"))
        return jsonify({"ok": True, "record": record})

    def filter_options_key(start_ts, end_ts):
        # 键带上日期：跨天后自动换一份新缓存，不用手动作废；
        # page_cache_invalidate 是按 key[0] 找前缀的，所以首项仍是 "filters"
        return ("filters", start_ts, end_ts)

    def filter_options_payload(start_ts, end_ts) -> dict:
        return {
            "ok": True,
            "ips": service.db.distinct_values("src_ip", start_ts=start_ts, end_ts=end_ts),
            "macs": service.db.distinct_values("src_mac", start_ts=start_ts, end_ts=end_ts),
            "users": service.db.distinct_values("user_name", start_ts=start_ts, end_ts=end_ts),
            "domains": service.db.distinct_values("domain", start_ts=start_ts, end_ts=end_ts),
            "firewalls": service.db.distinct_firewalls(start_ts=start_ts, end_ts=end_ts),
            # 首页看板只展示前 10 名：够看，卡片也不会比旁边的「运行状态」高出一截
            "top_domains": service.db.domain_stats(10, start_ts=start_ts, end_ts=end_ts),
        }

    @app.get("/api/filters/options")
    @login_required
    def filter_options():
        # 下拉候选与「非法访问最多的二级域名」都在扫 illegal_records，页面口径是当天：
        # 不带日期就按今天算（整表统计在现场要几十秒）。缓存五分钟，过期也先给旧值、
        # 后台再刷 —— 别让状态轮询把这几个统计变成压在库上的常态负载。
        filters = default_today_range(collect_filters(request.args))
        start_ts, end_ts = filters.get("start_ts"), filters.get("end_ts")
        return jsonify(page_cache_serve(
            filter_options_key(start_ts, end_ts),
            lambda: filter_options_payload(start_ts, end_ts),
            ttl=300.0, grace=1800.0,
            empty={"ok": True, "pending": True, "ips": [], "macs": [], "users": [],
                   "domains": [], "firewalls": [], "top_domains": []}))

    # -------------------------------------------------------- 实时日志
    @app.get("/api/logs/recent")
    @login_required
    def recent_logs():
        limit = get_int(request.args, "limit", 60, maximum=200)
        return jsonify({
            "ok": True,
            # 姓名跟着记录一起给：实时日志表里「用户」后面那一列
            "items": with_user_names(service.recent_logs(limit)),
            # 空列表有两种可能：真的没流量，或者处理线程停了在丢包。
            # 页面必须能区分，否则只能靠人去抓包（2026-10-22 那次就是）。
            "receiver_running": service.receiver_running,
            "worker_running": service.worker_running,
            "worker_stalled": service.worker_stalled,
            "worker_stall_seconds": round(service.worker_stall_seconds, 1),
            "worker_queue": service.queue.qsize(),
        })

    @app.post("/api/parse/preview")
    @login_required
    def parse_preview():
        payload = request.get_json(silent=True) or {}
        raw = (payload.get("raw") or "").strip()
        if not raw:
            return jsonify({"ok": False, "error": "请先粘贴一条日志报文"}), 400
        record = build_record(raw)
        return jsonify(
            {
                "ok": True,
                "record": {
                    "domain": record.get("domain", ""),
                    "url": record.get("url", ""),
                    "src_ip": record.get("src_ip", ""),
                    "src_mac": record.get("src_mac", ""),
                    "application": record.get("application", ""),
                    "protocol": record.get("protocol", ""),
                    "action": record.get("action", ""),
                    "url_category": record.get("url_category", ""),
                    "policy_name": record.get("policy_name", ""),
                    "user_name": record.get("user_name", ""),
                    "visit_time": format_ts(record.get("visit_ts")),
                    "syslog_host": record.get("syslog_host", ""),
                },
            }
        )

    @app.get("/api/stats/daily")
    @login_required
    def daily_stats():
        """最近 N 天的非法记录条数，用于概览折线图。"""
        days = get_int(request.args, "days", 14, minimum=1, maximum=90)
        today_start = today_start_ts()
        start_ts = int(today_start - (days - 1) * 86400)

        found = {row["date"]: row["count"] for row in service.db.daily_illegal_stats(start_ts)}
        items = []
        for offset in range(days):
            stamp = int(today_start - (days - 1 - offset) * 86400)
            date = time.strftime("%Y-%m-%d", time.localtime(stamp))
            items.append({"date": date, "count": found.get(date, 0)})
        return jsonify({"ok": True, "days": days, "items": items})

    def home_summary_payload(days: int, top: int, fast: bool = False) -> dict:
        """总览页要的整包数据。

        单独拎成函数，是为了能放到后台线程里重算（:func:`page_cache_serve`）并支持
        启动预热（:func:`warm_page_cache`）——现场这一包要扫几千万行、算一次几十秒，
        不能挂在请求线程上让打开页面的人干等。

        ``fast=True`` 是给「连旧值都还没有」时用的占位版：只取内存计数和设备库里的
        当前值，跳过按天曲线与 TOP 源 IP 这两处日志侧扫描，先把页面骨架画出来。
        """
        today_start = today_start_ts()
        status = service.launcher_status() if fast else service.status()
        counters = status.get("counters") or {}
        start_ts = today_start - (days - 1) * 86400

        if fast:
            # 日志侧按天曲线要扫几百万行，占位版先全 0，后台那一路算完下一轮就有了
            daily = []
            for offset in range(days):
                stamp = today_start - (days - 1 - offset) * 86400
                daily.append({"date": time.strftime("%Y-%m-%d", time.localtime(stamp)),
                              "count": 0})
        else:
            found = {row["date"]: row["count"]
                     for row in service.db.daily_illegal_stats(start_ts)}
            daily = []
            for offset in range(days):
                stamp = today_start - (days - 1 - offset) * 86400
                date = time.strftime("%Y-%m-%d", time.localtime(stamp))
                daily.append({"date": date, "count": found.get(date, 0)})

        store = service.monitor_store
        active = store.active_alert_counts()
        # 首页只看当前值，窗口取最近 2 小时，避免全量扫描；曲线整批取数
        device_list = store.list_devices()
        device_curves = device_sparks(store, device_list, points=12, hours=2)
        devices = []
        for device in device_list:
            device_id = device.get("id")
            devices.append(
                {
                    "id": device_id,
                    "name": device.get("name") or device.get("ip") or "",
                    "ip": device.get("ip") or "",
                    "status": device.get("status") or "",
                    "enabled": bool(device.get("enabled")),
                    "location": device.get("location") or "",
                    # 已运行时长（SNMP sysUpTime，秒）：总览网络设备卡片显示在 CPU 之前
                    "uptime": int(device.get("uptime") or 0),
                    "active_alerts": active.get(device_id, 0),
                    "spark": device_curves.get(device_id, {}),
                }
            )

        # 服务器只看当前值：CPU / 内存取最近一次采样，在线状态来自 PING
        server_active = store.active_alert_counts(KIND_SERVER)
        server_list = store.list_servers()
        # CPU / 内存画迷你折线，和服务器列表、网络设备列保持同一套样式；
        # 与设备卡片同样只看最近 2 小时，避免首页轮询时全量扫描，曲线整批取数
        server_curves = server_sparks(store, server_list, points=12, hours=2)
        servers = []
        for server in server_list:
            server_id = server.get("id")
            values = server.get("values") or {}
            servers.append(
                {
                    "id": server_id,
                    "name": server.get("name") or server.get("ip") or "",
                    "ip": server.get("ip") or "",
                    "status": server.get("status") or "",
                    "enabled": bool(server.get("enabled")),
                    "group_name": server.get("group_name") or "",
                    "remark": server.get("remark") or "",
                    "active_alerts": server_active.get(server_id, 0),
                    "cpu": (values.get("cpu") or {}).get("value"),
                    "mem": (values.get("mem") or {}).get("value"),
                    # 内存容量 / 已使用内存（GB）来自采集脚本，显示在内存折线后面
                    "mem_total": float(server.get("mem_total") or 0),
                    "mem_used": float(server.get("mem_used") or 0),
                    # 已运行时长来自采集脚本，首页显示在 CPU 之前
                    "uptime_secs": int(server.get("uptime_secs") or 0),
                    "boot_time": server.get("boot_time") or "",
                    # 各分区占用（采集脚本回报）：总览服务器卡片按行显示每个盘的利用率
                    "disks": server.get("disks") or [],
                    "spark": server_curves.get(server_id, {}),
                }
            )

        return {
            "ok": True,
            "days": days,
            "system": sysinfo.latest(),
            # 总览页「系统时间」卡片下面展示的告警方式（长连接模式带连接状态）
            "notify": service.alert_notify_status(),
            "audit": {
                "received_today": counters.get("received_today", 0),
                "legal_today": counters.get("legal_today", 0),
                "illegal_today": status.get("illegal_today", 0),
                "illegal_stored": status.get("illegal_stored", 0),
                "mode": status.get("mode", ""),
                "top_ips": [] if fast else service.db.src_ip_stats(top, today_start),
            },
            "monitor": {
                "running": bool(status.get("monitor_running")),
                "counts": store.count_devices(),
                "alert_devices": len(active),
                "devices": devices,
                # 设备卡片只看网络设备的告警，服务器告警单独走 servers.alerts
                "alerts": store.alert_summary(int(time.time()) - 86400, KIND_DEVICE),
                "samples": store.sample_stats(),
            },
            "servers": {
                "running": service.server_monitor_running,
                "counts": store.count_servers(),
                "alert_servers": len(server_active),
                "items": servers,
                # 首页「服务器告警信息」和「设备告警信息」口径一致，都看最近 24 小时
                "alerts": store.alert_summary(int(time.time()) - 86400, KIND_SERVER),
            },
            # 首页「告警信息」把网络设备与服务器合并成一张卡片（kind 留空 = 两类都算），
            # 记录里自带 device_kind，页面据此标注「网络设备 / 服务器」
            "alerts": store.alert_summary(int(time.time()) - 86400),
            # 「当日告警数」从今天 0 点起算，和「当日非法记录」同样的口径
            "alerts_today": store.count_alert_records(today_start),
            # 总览页第一行上挂的「进行中告警」横幅：恢复或点过确认就自动消失
            "ongoing": store.ongoing_alerts(),
            # 总览页「正在监听的日志实例」卡片：实例清单 + 监听状态 + 收到多少条
            "logcenter": home_logcenter(),
            "daily": daily,
        }

    def warm_page_cache(delay: float = 8.0) -> None:
        """启动后在后台先算一轮「重活页」的缓存：总览整包 + 设备列表（带曲线）。

        实例刚起来时缓存是空的，第一个打开页面的人要等整包算完（现场几十秒）。提前
        算一次，之后所有人拿到的都是缓存；缓存过期也是「旧值先顶着 + 后台刷新」。
        两个页面的参数跟前端默认请求一致，否则预热出来的键对不上、等于白算。

        另外单独一路先暖「采样点数 / 日志条数」这两张整表统计（现场一次要一分多钟）：
        它们挂在状态轮询上，冷启动时虽然不是请求线程在算，但页面会先显示「统计中…」。
        """

        def heavy_stats():
            for load in (lambda: service.monitor_store.sample_stats(ttl=0),
                         lambda: service.log_center_status(ttl=0)):
                try:
                    load()
                except Exception:
                    pass

        def worker():
            time.sleep(delay)
            # 整表统计和页面缓存互不依赖：分开跑，免得那两趟扫描把首屏预热一起拖住
            threading.Thread(target=heavy_stats, daemon=True).start()
            targets = (
                (("home", 14, 5, today_start_ts()),
                 lambda: home_summary_payload(14, 5), HOME_CACHE_TTL),
                (("devices", "", "", True),
                 lambda: devices_payload("", "", True), DEVICES_CACHE_TTL),
            )
            for key, builder, ttl in targets:
                try:
                    page_cache_serve(key, builder, ttl=ttl)
                except Exception:
                    pass

        threading.Thread(target=worker, daemon=True).start()

    @app.get("/api/home")
    @login_required
    def home_summary():
        """首页总览：宿主资源 + URL 审计概览 + 设备监控概览，一次取齐。"""
        days = get_int(request.args, "days", 14, minimum=1, maximum=90)
        top = get_int(request.args, "top", 5, minimum=1, maximum=20)
        # 同一自然日内同参数复用；过期也让旧值先顶着（见 page_cache_serve）。
        # 这一包现场要算几十秒，绝不能每次都同步等它。
        key = ("home", days, top, today_start_ts())
        return jsonify(page_cache_serve(
            key, lambda: home_summary_payload(days, top), ttl=HOME_CACHE_TTL,
            empty=lambda: home_summary_payload(days, top, fast=True)))

    # ------------------------------------------------------ 总览卡片布局
    # 布局存在 config.json 的 home 段里：谁登录网页看到的都是同一套，
    # 换台电脑（屏幕宽度不一样）按 base_w 等比换算。
    @app.get("/api/home/layout")
    @login_required
    def home_layout_get():
        saved = service.config.get("home", default={}) or {}
        return jsonify({
            "ok": True,
            "layout": normalize_home_layout(saved),
            "rev": int(saved.get("updated_at") or 0),
        })

    @app.put("/api/home/layout")
    @login_required
    def home_layout_put():
        payload = request.get_json(silent=True) or {}
        layout = normalize_home_layout(payload)
        layout["updated_at"] = int(time.time() * 1000)
        service.config.set("home", value=layout)
        try:
            service.config.save()
        except OSError as exc:
            return jsonify({"ok": False, "error": "布局保存失败：%s" % exc}), 500
        return jsonify({"ok": True, "rev": layout["updated_at"]})

    @app.get("/api/export.csv")
    @login_required
    def export_csv():
        filters = collect_filters(request.args)
        cursor = service.db.iter_records(filters)
        # 姓名只查一次映射表，整份导出都拿它对照（跟页面上的「姓名」列同源）
        names = portal_name_map()

        def generate():
            buffer = io.StringIO()
            writer = csv.writer(buffer)

            def flush():
                data = buffer.getvalue()
                buffer.seek(0)
                buffer.truncate(0)
                return data

            yield "\ufeff"  # BOM，方便 Excel 直接打开
            writer.writerow(
                ["访问时间", "用户", "姓名", "源IP", "源MAC", "域名", "URL", "应用", "协议", "动作",
                 "URL分类", "策略名", "命中规则", "判定模式", "来源防火墙", "接收时间"]
            )
            yield flush()
            for row in cursor:
                writer.writerow(
                    [
                        format_ts(row["visit_ts"]),
                        row["user_name"],
                        names.get(str(row["user_name"] or "").strip().lower(), ""),
                        row["src_ip"],
                        row["src_mac"],
                        row["domain"],
                        row["url"],
                        row["application"],
                        row["protocol"],
                        row["action"],
                        row["url_category"],
                        row["policy_name"],
                        row["matched_rule"],
                        row["report_mode"],
                        row["syslog_host"] or row["sender_ip"],
                        format_ts(row["received_ts"]),
                    ]
                )
                yield flush()

        filename = f"illegal_url_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        return Response(
            generate(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # ------------------------------------------------------ 每日归档 CSV
    # 每天 00:00 由 dayarchive 在 data\illegal\ 下生成 illegal_url_YYYY-MM-DD.csv，
    # 「数据管理」页把文件列出来点一下就能下载，省得远程去服务端翻目录。
    ARCHIVE_CSV_RE = re.compile(r"^illegal_url_(\d{4}-\d{2}-\d{2})\.csv$")

    @app.get("/api/data/archives")
    @login_required
    def data_archives():
        root = service.db.csv_dir()
        try:
            names = os.listdir(root)
        except OSError:
            names = []
        items = []
        for name in names:
            match = ARCHIVE_CSV_RE.match(name)
            if not match:
                continue
            try:
                stat = os.stat(os.path.join(root, name))
            except OSError:
                continue
            items.append({"name": name, "day": match.group(1),
                          "size": stat.st_size, "mtime": stat.st_mtime})
        items.sort(key=lambda item: item["day"], reverse=True)
        total_bytes = sum(item["size"] for item in items)
        # 默认只给最近 7 天（7 个文件，缺天时自动少几个），更早的按页往前翻
        try:
            page = max(1, int(request.args.get("page") or 1))
        except (TypeError, ValueError):
            page = 1
        try:
            page_size = min(60, max(1, int(request.args.get("page_size") or 7)))
        except (TypeError, ValueError):
            page_size = 7
        total = len(items)
        start = (page - 1) * page_size
        page_items = items[start:start + page_size]
        days = [item["day"] for item in page_items]
        return jsonify({
            "ok": True, "dir": root,
            "items": page_items,
            # total/count 都是文件数（分页器用），bytes 是所有归档的体积合计
            "total": total, "count": total, "bytes": total_bytes,
            "page": page, "page_size": page_size,
            "day_from": days[-1] if days else "",
            "day_to": days[0] if days else "",
        })

    @app.get("/api/data/archives/download")
    @login_required
    def data_archives_download():
        name = (request.args.get("name") or "").strip()
        if not ARCHIVE_CSV_RE.match(name):
            return jsonify({"ok": False, "error": "文件名不合法"}), 400
        root = service.db.csv_dir()
        if not os.path.isfile(os.path.join(root, name)):
            return jsonify({"ok": False, "error": "归档文件不存在"}), 404
        return send_from_directory(root, name, as_attachment=True)

    # ------------------------------------------------------ URL 分析日志（PDF）
    # 每天一份：把归档 CSV 按域名库的人工风险等级汇总成 PDF，放在「历史归档
    # 文件」卡片下面按天列出；点开时再生成，避免每天凌晨多跑一个重任务。
    DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

    @app.get("/api/data/url-reports")
    @login_required
    def data_url_reports():
        root = service.db.csv_dir()
        data_dir = service.db.data_dir
        try:
            names = os.listdir(root)
        except OSError:
            names = []
        days = []
        for name in names:
            match = ARCHIVE_CSV_RE.match(name)
            if match:
                days.append(match.group(1))
        days.sort(reverse=True)
        # 与「历史归档文件」一致：默认每页 7 天，更早的往前翻
        try:
            page = max(1, int(request.args.get("page") or 1))
        except (TypeError, ValueError):
            page = 1
        try:
            page_size = min(60, max(1, int(request.args.get("page_size") or 7)))
        except (TypeError, ValueError):
            page_size = 7
        total = len(days)
        start = (page - 1) * page_size
        page_days = days[start:start + page_size]

        items = []
        for day in page_days:
            pdf = url_report.report_path(data_dir, day)
            try:
                pdf_stat = os.stat(pdf)
                pdf_info = {"pdf": True, "pdf_size": pdf_stat.st_size,
                            "pdf_mtime": pdf_stat.st_mtime}
            except OSError:
                pdf_info = {"pdf": False, "pdf_size": 0, "pdf_mtime": 0}
            item = {"day": day, "name": "url_report_%s.pdf" % day}
            item.update(pdf_info)
            items.append(item)
        return jsonify({
            "ok": True, "items": items,
            "total": total, "count": total,
            "page": page, "page_size": page_size,
            "day_from": page_days[-1] if page_days else "",
            "day_to": page_days[0] if page_days else "",
        })

    @app.get("/api/data/url-report")
    @login_required
    def data_url_report():
        day = (request.args.get("day") or "").strip()
        if not DAY_RE.match(day):
            return jsonify({"ok": False, "error": "日期不合法"}), 400
        csv_root = service.db.csv_dir()
        if not os.path.isfile(url_report.csv_path(csv_root, day)):
            return jsonify({"ok": False, "error": "该日期没有归档文件"}), 404
        try:
            path = url_report.ensure_pdf(
                service.db, service.db.data_dir, csv_root, day,
                force=request.args.get("force") == "1",
                is_white=service.domain_is_white)
        except Exception as exc:
            return jsonify({"ok": False, "error": "生成 PDF 失败：%s" % exc}), 500
        return send_file(
            path, mimetype="application/pdf",
            as_attachment=request.args.get("download") == "1",
            download_name="URL分析日志_%s.pdf" % day,
            max_age=0,
        )

    # 手动按时间段分析：选起止日期，汇总区间内归档 CSV 成一份 PDF 直接下载。
    # 不落盘缓存——这是临时分析，每次按当前域名库/白名单重算。
    @app.get("/api/data/url-report/range")
    @login_required
    def data_url_report_range():
        start = (request.args.get("start") or "").strip()
        end = (request.args.get("end") or "").strip()
        if not DAY_RE.match(start) or not DAY_RE.match(end):
            return jsonify({"ok": False, "error": "日期格式不合法"}), 400
        csv_root = service.db.csv_dir()
        try:
            report = url_report.build_range_report(
                service.db, csv_root, start, end,
                is_white=service.domain_is_white)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except FileNotFoundError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except Exception as exc:  # noqa: BLE001
            return jsonify({"ok": False, "error": "生成报告失败：%s" % exc}), 500
        tmp_dir = tempfile.mkdtemp(prefix="nmpro_range_")
        target = os.path.join(tmp_dir, "range_%s_%s.pdf" % (start, end))
        try:
            url_report.render_pdf(report, target)
            return send_file(
                target, mimetype="application/pdf", as_attachment=True,
                download_name="URL分析报告_%s_%s.pdf" % (start, end), max_age=0)
        except Exception as exc:  # noqa: BLE001
            return jsonify({"ok": False, "error": "生成 PDF 失败：%s" % exc}), 500
        finally:
            # send_file 对普通文件是流式返回，不能在这里删；交给响应结束后清理
            @after_this_request
            def cleanup(resp):
                try:
                    os.remove(target)
                except OSError:
                    pass
                try:
                    os.rmdir(tmp_dir)
                except OSError:
                    pass
                return resp

    # 手动补生成：前端按 60 天一批调用，已是最新的直接跳过，
    # 避免把几百天塞进一个请求里等太久。
    @app.post("/api/data/url-report/generate")
    @login_required
    def data_url_report_generate():
        payload = request.get_json(silent=True) or {}
        raw = payload.get("days")
        if raw is None:
            raw = request.form.get("days") or ""
        if isinstance(raw, str):
            raw = raw.split(",")
        days = []
        for value in raw if isinstance(raw, (list, tuple)) else []:
            day = str(value or "").strip()
            if DAY_RE.match(day) and day not in days:
                days.append(day)
        if not days:
            return jsonify({"ok": False, "error": "没有指定日期"}), 400
        force = bool(payload.get("force"))
        csv_root = service.db.csv_dir()
        data_dir = service.db.data_dir
        result = {"generated": [], "skipped": [], "failed": []}
        for day in days[:60]:
            if not os.path.isfile(url_report.csv_path(csv_root, day)):
                result["failed"].append({"day": day, "error": "该日期没有归档文件"})
                continue
            try:
                if not force and url_report.report_fresh(
                        service.db, data_dir, csv_root, day):
                    result["skipped"].append(day)
                    continue
                url_report.ensure_pdf(service.db, data_dir, csv_root, day,
                                      is_white=service.domain_is_white)
                result["generated"].append(day)
            except Exception as exc:
                result["failed"].append({"day": day, "error": str(exc)})
        return jsonify(dict(ok=True, **result))

    # ------------------------------------------------------ AI 域名分析
    def _ai_settings_view(data: dict) -> dict:
        """回给前端的 AI 配置：api_key 只给打码，避免明文到处传。"""
        key = str((data or {}).get("api_key") or "")
        return {
            "enabled": bool((data or {}).get("enabled")),
            "base_url": (data or {}).get("base_url") or "",
            "model": (data or {}).get("model") or "",
            "timeout": int((data or {}).get("timeout") or 60),
            "batch_size": int((data or {}).get("batch_size") or 20),
            "auto_daily": bool((data or {}).get("auto_daily", True)),
            "key_set": bool(key),
            "key_hint": ("****" + key[-4:]) if len(key) >= 8 else ("****" if key else ""),
        }

    @app.get("/api/ai/settings")
    @login_required
    def ai_settings_get():
        return jsonify({"ok": True, "settings": _ai_settings_view(service.ai_settings())})

    @app.put("/api/ai/settings")
    @login_required
    def ai_settings_put():
        payload = request.get_json(silent=True) or {}
        saved = service.save_ai_settings(payload)
        return jsonify({"ok": True, "settings": _ai_settings_view(saved)})

    @app.post("/api/ai/test")
    @login_required
    def ai_settings_test():
        payload = request.get_json(silent=True) or {}
        merged = dict(service.ai_settings())
        for field in ("base_url", "model", "timeout"):
            if str(payload.get(field) or "").strip():
                merged[field] = payload[field]
        # 页面上刚填还没保存的 key 也能直接测
        if str(payload.get("api_key") or "").strip():
            merged["api_key"] = str(payload["api_key"]).strip()
        ok, message = ai_client.test(merged)
        return jsonify({"ok": ok, "message": message})

    @app.get("/api/domains")
    @login_required
    def domain_list():
        args = request.args
        result = service.db.domain_list(
            keyword=args.get("q") or "",
            tag=args.get("tag") or "",
            risk=args.get("risk") or "",
            state=args.get("state") or "",
            page=args.get("page") or 1,
            page_size=args.get("page_size") or 50,
            is_white=service.domain_is_white,
        )
        result["ok"] = True
        result["summary"] = service.db.domain_summary(is_white=service.domain_is_white)
        result["ai_configured"] = bool(str(service.ai_settings().get("api_key") or "").strip())
        result["auto_analyze"] = service.auto_analyze_status()
        return jsonify(result)

    @app.get("/api/domains/tags")
    @login_required
    def domain_tag_options():
        return jsonify({
            "ok": True,
            "items": service.db.domain_tag_counts(is_white=service.domain_is_white),
            "summary": service.db.domain_summary(is_white=service.domain_is_white),
        })

    @app.get("/api/domains/export.csv")
    @login_required
    def domain_export_csv():
        """按当前筛选导出域名库（UTF-8 BOM，Excel 直接打开不乱码）。"""
        args = request.args
        rows = service.db.domain_export(
            keyword=args.get("q") or "",
            tag=args.get("tag") or "",
            risk=args.get("risk") or "",
            state=args.get("state") or "",
            is_white=service.domain_is_white,
        )
        labels = {"low": "低", "mid": "中", "high": "高", "": "未定级"}

        def ts_text(value):
            try:
                stamp = int(value or 0)
            except (TypeError, ValueError):
                return ""
            return time.strftime("%Y-%m-%d %H:%M:%S",
                                 time.localtime(stamp)) if stamp else ""

        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["根域名", "有效等级", "等级来源", "标签", "域名信息", "访问次数",
                         "首次访问", "最近访问", "样例主机"])
        for row in rows:
            writer.writerow([
                row.get("root_domain", ""),
                labels.get(str(row.get("level") or ""), str(row.get("level") or "")),
                "人工" if row.get("level_source") == "manual" else (
                    "AI" if row.get("level_source") == "ai" else ""),
                "、".join(row.get("tags") or []),
                row.get("ai_note", ""),
                int(row.get("hits") or 0),
                ts_text(row.get("first_ts")),
                ts_text(row.get("last_ts")),
                row.get("sample_host", ""),
            ])
        body = "\ufeff" + buffer.getvalue()
        filename = "域名库_%s.csv" % time.strftime("%Y%m%d_%H%M")
        return Response(body, mimetype="text/csv; charset=utf-8",
                        headers={"Content-Disposition":
                                 "attachment; filename*=UTF-8''%s"
                                 % urllib.parse.quote(filename)})

    @app.post("/api/domains/analyze")
    @login_required
    def domain_analyze():
        payload = request.get_json(silent=True) or {}
        roots = payload.get("domains")
        if not isinstance(roots, list) or not roots:
            return jsonify({"ok": False, "error": "请先勾选要分析的域名"}), 400
        if len(roots) > 40:
            return jsonify({"ok": False, "error": "一次最多分析 40 个域名，分批来"}), 400
        result = service.analyze_domains(roots)
        if not result.get("ok"):
            return jsonify(result), 400
        return jsonify(result)

    @app.post("/api/domains/whitelist")
    @login_required
    def domain_whitelist():
        payload = request.get_json(silent=True) or {}
        roots = [str(item).strip().lower() for item in (payload.get("domains") or [])
                 if str(item).strip()]
        if not roots:
            return jsonify({"ok": False, "error": "请先勾选要加白的域名"}), 400
        remark = (payload.get("remark") or "域名分析批量加白").strip()
        added, skipped, added_roots = 0, 0, []
        for root in roots:
            pattern = root_pattern(root)
            if not pattern:
                skipped += 1
                continue
            if service.db.add_rule("white", pattern, remark, True, MATCH_ROOT) is None:
                skipped += 1
            else:
                added += 1
                added_roots.append(root)
        if added_roots:
            # 加白只让域名从分析列表隐藏，记录仍留在库里：撤销加白后
            # 原来的 AI 标签和人工定级都还在，不用重新分析
            service.engine.reload()
            service.db.clear_domain_cache()
        return jsonify({"ok": True, "added": added, "skipped": skipped,
                        "hidden": len(added_roots)})

    @app.post("/api/domains/risk")
    @login_required
    def domain_set_risk():
        payload = request.get_json(silent=True) or {}
        roots = [str(item).strip().lower() for item in (payload.get("domains") or [])
                 if str(item).strip()]
        level = str(payload.get("level") or "").strip().lower()
        if not roots:
            return jsonify({"ok": False, "error": "请先勾选域名"}), 400
        if level not in ("", "low", "mid", "high"):
            return jsonify({"ok": False, "error": "等级只能是 low / mid / high，留空表示清除"}), 400
        changed = service.db.set_domain_risk(
            roots, level, str(session.get("username") or ""))
        return jsonify({"ok": True, "changed": changed, "level": level})

    @app.post("/api/domains/tags")
    @login_required
    def domain_set_tags():
        payload = request.get_json(silent=True) or {}
        roots = [str(item).strip().lower() for item in (payload.get("domains") or [])
                 if str(item).strip()]
        tags = [str(item).strip() for item in (payload.get("tags") or [])
                if str(item).strip()]
        mode = "append" if payload.get("mode") == "append" else "set"
        if not roots:
            return jsonify({"ok": False, "error": "请先勾选域名"}), 400
        changed = service.db.set_domain_tags(roots, tags[:5], mode)
        return jsonify({"ok": True, "changed": changed})

    # --------------------------------------------------------------- 规则
    @app.get("/api/rules")
    @login_required
    def list_rules():
        list_type = request.args.get("list_type") or None
        return jsonify({"ok": True, "items": service.db.list_rules(list_type)})

    @app.post("/api/rules")
    @login_required
    def add_rule():
        payload = request.get_json(silent=True) or {}
        list_type = payload.get("list_type")
        match_type = normalize_match_type(payload.get("match_type"))
        raw_pattern = payload.get("pattern") or ""
        # 根域名规则只留根域名本身，不做 *xxx* 的补全
        pattern = root_pattern(raw_pattern) if match_type == MATCH_ROOT else normalize_pattern(raw_pattern)
        if list_type not in ("black", "white"):
            return jsonify({"ok": False, "error": "list_type 必须是 black 或 white"}), 400
        if not pattern or pattern == "**":
            return jsonify({"ok": False, "error": "规则内容不能为空"}), 400
        rule_id = service.db.add_rule(
            list_type, pattern, (payload.get("remark") or "").strip(),
            bool(payload.get("enabled", True)), match_type,
        )
        if rule_id is None:
            return jsonify({"ok": False, "error": "该规则已存在"}), 409
        service.engine.reload()
        return jsonify({"ok": True, "id": rule_id})

    @app.post("/api/rules/bulk")
    @login_required
    def bulk_add_rules():
        payload = request.get_json(silent=True) or {}
        list_type = payload.get("list_type")
        if list_type not in ("black", "white"):
            return jsonify({"ok": False, "error": "list_type 必须是 black 或 white"}), 400
        text = payload.get("text") or ""
        remark = (payload.get("remark") or "").strip()
        match_type = normalize_match_type(payload.get("match_type"))
        added, skipped = 0, 0
        for line in text.replace("\r", "\n").split("\n"):
            raw_line = line.strip()
            if not raw_line or raw_line.startswith("#"):
                continue
            pattern = root_pattern(raw_line) if match_type == MATCH_ROOT else normalize_pattern(raw_line)
            if not pattern:
                skipped += 1
                continue
            if service.db.add_rule(list_type, pattern, remark, True, match_type) is None:
                skipped += 1
            else:
                added += 1
        service.engine.reload()
        return jsonify({"ok": True, "added": added, "skipped": skipped, "match_type": match_type})

    @app.put("/api/rules/<int:rule_id>")
    @login_required
    def update_rule(rule_id: int):
        payload = request.get_json(silent=True) or {}
        fields = {}
        current = {item["id"]: item for item in service.db.list_rules()}.get(rule_id) or {}
        match_type = normalize_match_type(payload.get("match_type", current.get("match_type")))
        if "match_type" in payload:
            fields["match_type"] = match_type
        if "pattern" in payload:
            raw_pattern = payload.get("pattern") or ""
            fields["pattern"] = (root_pattern(raw_pattern) if match_type == MATCH_ROOT
                                 else normalize_pattern(raw_pattern))
        if "remark" in payload:
            fields["remark"] = (payload.get("remark") or "").strip()
        if "enabled" in payload:
            fields["enabled"] = 1 if payload.get("enabled") else 0
        if "list_type" in payload and payload["list_type"] in ("black", "white"):
            fields["list_type"] = payload["list_type"]
        if not fields:
            return jsonify({"ok": False, "error": "没有需要更新的字段"}), 400
        if service.db.update_rule(rule_id, **fields):
            service.engine.reload()
            return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "规则不存在或未发生变化"}), 404

    @app.delete("/api/rules/<int:rule_id>")
    @login_required
    def delete_rule(rule_id: int):
        if service.db.delete_rule(rule_id):
            service.engine.reload()
            return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "规则不存在"}), 404

    @app.post("/api/rules/batch-delete")
    @login_required
    def batch_delete_rules():
        payload = request.get_json(silent=True) or {}
        ids = payload.get("ids")
        if not isinstance(ids, list) or not ids:
            return jsonify({"ok": False, "error": "请先勾选要删除的规则"}), 400
        deleted = service.db.delete_rules(ids)
        if deleted:
            service.engine.reload()
        return jsonify({"ok": True, "deleted": deleted})

    # ----------------------------------------------------------- 跳过名单
    def skip_expires_at(hours) -> int:
        """生效小时数 → 到期时间戳；0 / 空 / 非法一律按永久（0）处理。"""
        try:
            hours = float(hours or 0)
        except (TypeError, ValueError):
            return 0
        if hours <= 0:
            return 0
        return int(time.time() + hours * 3600)

    def skip_pair_value(payload: dict) -> str:
        """「姓名 + 域名」组合条统一存成 姓名|域名。"""
        user = (payload.get("user_name") or "").strip()
        domain = (payload.get("domain") or "").strip()
        if not user and not domain:
            # 兼容直接按 value 传「姓名|域名」
            return (payload.get("value") or "").strip()
        return user + PAIR_SEP + domain

    @app.get("/api/skip")
    @login_required
    def list_skip():
        now = int(time.time())
        items = service.db.list_skip_entries()
        for item in items:
            if item.get("entry_type") == "user_domain":
                user, _, domain = (item.get("value") or "").partition(PAIR_SEP)
                item["user_name"] = user
                item["domain"] = domain
            expires_at = int(item.get("expires_at") or 0)
            item["expired"] = bool(expires_at and expires_at <= now)
        return jsonify({"ok": True, "items": items})

    @app.post("/api/skip")
    @login_required
    def add_skip():
        payload = request.get_json(silent=True) or {}
        entry_type = payload.get("entry_type")
        raw_value = (payload.get("value") or "").strip()
        if entry_type == "mac":
            raw_value = normalize_mac(raw_value)
        elif entry_type == "user_domain":
            raw_value = skip_pair_value(payload)
        valid, error = validate_skip_value(entry_type, raw_value)
        if not valid:
            return jsonify({"ok": False, "error": error}), 400
        entry_id = service.db.add_skip_entry(
            entry_type, raw_value, (payload.get("remark") or "").strip(),
            bool(payload.get("enabled", True)),
            expires_at=skip_expires_at(payload.get("hours")),
        )
        if entry_id is None:
            return jsonify({"ok": False, "error": "该条目已存在"}), 409
        service.engine.reload()
        return jsonify({"ok": True, "id": entry_id})

    @app.post("/api/skip/bulk")
    @login_required
    def bulk_add_skip():
        payload = request.get_json(silent=True) or {}
        entry_type = payload.get("entry_type")
        remark = (payload.get("remark") or "").strip()
        expires_at = skip_expires_at(payload.get("hours"))
        added, skipped = 0, 0
        for line in (payload.get("text") or "").replace("\r", "\n").split("\n"):
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            if entry_type == "mac":
                value = normalize_mac(value)
            elif entry_type == "user_domain":
                # 每行「姓名,域名」或「姓名|域名」
                value = value.replace(",", PAIR_SEP).replace("，", PAIR_SEP)
                user, _, domain = value.partition(PAIR_SEP)
                value = user.strip() + PAIR_SEP + domain.strip()
            valid, _ = validate_skip_value(entry_type, value)
            if not valid:
                skipped += 1
                continue
            if service.db.add_skip_entry(entry_type, value, remark, True,
                                         expires_at=expires_at) is None:
                skipped += 1
            else:
                added += 1
        service.engine.reload()
        return jsonify({"ok": True, "added": added, "skipped": skipped})

    @app.put("/api/skip/<int:entry_id>")
    @login_required
    def update_skip(entry_id: int):
        payload = request.get_json(silent=True) or {}
        fields = {}
        if "value" in payload:
            fields["value"] = (payload.get("value") or "").strip()
        if "remark" in payload:
            fields["remark"] = (payload.get("remark") or "").strip()
        if "enabled" in payload:
            fields["enabled"] = 1 if payload.get("enabled") else 0
        if "hours" in payload:
            # 重新设定生效时长：0 / 空 = 永久
            fields["expires_at"] = skip_expires_at(payload.get("hours"))
        if not fields:
            return jsonify({"ok": False, "error": "没有需要更新的字段"}), 400
        if service.db.update_skip_entry(entry_id, **fields):
            service.engine.reload()
            return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "条目不存在"}), 404

    @app.delete("/api/skip/<int:entry_id>")
    @login_required
    def delete_skip(entry_id: int):
        if service.db.delete_skip_entry(entry_id):
            service.engine.reload()
            return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "条目不存在"}), 404

    # --------------------------------------------------------------- 配置
    @app.get("/api/config")
    @login_required
    def get_config():
        return jsonify({"ok": True, "config": service.config.as_dict(), "status": service.status()})

    @app.put("/api/config")
    @login_required
    def update_config():
        payload = request.get_json(silent=True) or {}
        messages = []

        if "mode" in payload:
            mode = payload["mode"]
            if mode not in ("blacklist", "whitelist"):
                return jsonify({"ok": False, "error": "模式只能是 blacklist 或 whitelist"}), 400
            service.config.mode = mode
            messages.append("判定模式已更新")

        syslog_changed = False
        if "syslog" in payload:
            data = payload["syslog"] or {}
            current = dict(service.config.get("syslog", default={}) or {})
            if "listeners" in data:
                # URL 概览 - 运行状态里改的就是这份列表：可以挂多个接收端口
                listeners, seen = [], set()
                for item in (data.get("listeners") or []):
                    if not isinstance(item, dict):
                        continue
                    bind_ip = str(item.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
                    try:
                        port = int(item.get("port") or 0)
                    except (TypeError, ValueError):
                        return jsonify({"ok": False, "error": "接收端口必须是数字"}), 400
                    if not (1 <= port <= 65535):
                        return jsonify({"ok": False, "error": "接收端口范围应为 1-65535"}), 400
                    if port in seen:
                        return jsonify({"ok": False,
                                        "error": "接收端口 %d 重复了" % port}), 400
                    taken = service.log_store.find_listener_by_port(port) \
                        if service.log_store else {}
                    if taken:
                        return jsonify({"ok": False, "error": "端口 %d 已被日志中心的实例「%s」占用"
                                        % (port, taken.get("name") or taken["id"])}), 400
                    seen.add(port)
                    listeners.append({"bind_ip": bind_ip, "port": port,
                                      "enabled": bool(item.get("enabled", True))})
                if not listeners:
                    return jsonify({"ok": False, "error": "请至少保留一个日志接收端口"}), 400
                current["listeners"] = listeners
                # 头一个回填到老字段上：日志接收状态、诊断这些都还在读 bind_ip / port
                current["bind_ip"] = listeners[0]["bind_ip"]
                current["port"] = listeners[0]["port"]
                syslog_changed = True
            else:
                bind_ip = (data.get("bind_ip") or "0.0.0.0").strip()
                try:
                    port = int(data.get("port"))
                except (TypeError, ValueError):
                    return jsonify({"ok": False, "error": "接收端口必须是数字"}), 400
                if not (1 <= port <= 65535):
                    return jsonify({"ok": False, "error": "接收端口范围应为 1-65535"}), 400
                if current.get("bind_ip") != bind_ip or int(current.get("port", 0)) != port:
                    syslog_changed = True
                current["bind_ip"] = bind_ip
                current["port"] = port
                current["listeners"] = [{"bind_ip": bind_ip, "port": port, "enabled": True}]
            service.config.set("syslog", value=current)

        web_changed = False
        if "web" in payload:
            data = payload["web"] or {}
            bind_ip = (data.get("bind_ip") or "0.0.0.0").strip()
            try:
                port = int(data.get("port"))
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "Web 端口必须是数字"}), 400
            if not (1 <= port <= 65535):
                return jsonify({"ok": False, "error": "Web 端口范围应为 1-65535"}), 400

            # https 是 web 下面的子配置：这里只更新传来的字段，不能整体替换，
            # 否则界面上只改端口也会把证书路径之类的设置抹掉
            https = dict(service.config.get("web", "https", default={}) or {})
            if "https" in data:
                incoming = data["https"] or {}
                if "enabled" in incoming:
                    https["enabled"] = bool(incoming.get("enabled"))
                if "port" in incoming:
                    try:
                        https_port = int(incoming.get("port"))
                    except (TypeError, ValueError):
                        return jsonify({"ok": False, "error": "HTTPS 端口必须是数字"}), 400
                    if not (1 <= https_port <= 65535):
                        return jsonify({"ok": False, "error": "HTTPS 端口范围应为 1-65535"}), 400
                    if https_port == port:
                        return jsonify({"ok": False, "error": "HTTPS 端口不能和普通端口相同"}), 400
                    https["port"] = https_port
                for key, label in (("cert", "证书"), ("key", "私钥")):
                    if key in incoming:
                        https[key] = str(incoming.get(key) or "").strip()

            current = service.config.get("web", default={}) or {}
            if (current.get("bind_ip") != bind_ip
                    or int(current.get("port", 0)) != port
                    or dict(current.get("https") or {}) != https):
                web_changed = True
            service.config.set("web", value={"bind_ip": bind_ip, "port": port, "https": https})

        service.config.save()

        if syslog_changed:
            service.restart_receiver()
            messages.append("接收服务已重启" + (f"（{service.receiver_error}）" if service.receiver_error else ""))
        if web_changed:
            messages.append("Web 配置已保存，需要重启程序后生效")

        return jsonify({"ok": True, "messages": messages, "status": service.status()})

    # ------------------------------------------------------------ HTTPS 证书
    @app.post("/api/web/cert")
    @login_required
    def make_web_cert():
        """生成自签证书：SAN 自动覆盖本机主机名和所有本机 IP。"""
        payload = request.get_json(silent=True) or {}
        conf = service.web_https_conf()
        extra = payload.get("hosts") or []
        if isinstance(extra, str):
            extra = [extra]
        try:
            info = certtool.generate_self_signed(
                conf["cert_path"], conf["key_path"],
                days=int(payload.get("days") or certtool.MAX_DAYS),
                extra_hosts=extra,
                force=bool(payload.get("force")),
            )
        except certtool.CertToolError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        # 配置里没写过路径的话顺手写上，省得用户再填一遍
        https = dict(service.config.get("web", "https", default={}) or {})
        if not (https.get("cert") or "").strip():
            https["cert"] = certtool.to_config_path(service.base_dir, conf["cert_path"])
            https["key"] = certtool.to_config_path(service.base_dir, conf["key_path"])
            web = dict(service.config.get("web", default={}) or {})
            web["https"] = https
            service.config.set("web", value=web)
            service.config.save()

        return jsonify({"ok": True, "cert": info, "message": info.get("reason", "")})

    # --------------------------------------------------------------- 数据
    # 2026-11：明细只保留当天，历史数据由每日 CSV 归档，不再提供「按日期清理」接口

    # ========================================================== 设备监控
    # 页面上的“设备监控”菜单统一走 /api/monitor/*，与 URL 审计接口分开。

    # ------------------------------------------------------ 状态与控制
    @app.get("/api/monitor/status")
    @login_required
    def monitor_status():
        return jsonify({"ok": True, "status": service.monitor_status()})

    @app.get("/api/monitor/logs")
    @login_required
    def monitor_logs():
        limit = get_int(request.args, "limit", 100, maximum=300)
        return jsonify({"ok": True, "items": service.monitor_logs_list(limit)})

    @app.post("/api/monitor/start")
    @login_required
    def monitor_start():
        service.start_monitor()
        return jsonify({"ok": True, "status": service.monitor_status()})

    @app.post("/api/monitor/stop")
    @login_required
    def monitor_stop():
        service.stop_monitor()
        return jsonify({"ok": True, "status": service.monitor_status()})

    @app.post("/api/monitor/restart")
    @login_required
    def monitor_restart():
        service.restart_monitor()
        return jsonify({"ok": True, "status": service.monitor_status()})

    # ------------------------------------------------------ 监控设置
    @app.get("/api/monitor/settings")
    @login_required
    def monitor_settings():
        current = dict(service.config.get("monitor", default={}) or {})
        # 混淆密钥绝不出网，只告诉页面“已经生成好了”
        current.pop("secret", None)
        current["secret_set"] = bool(service.config.monitor_secret)
        return jsonify({"ok": True, "settings": current})

    @app.put("/api/monitor/settings")
    @login_required
    def update_monitor_settings():
        payload = request.get_json(silent=True) or {}
        settings = dict(service.config.get("monitor", default={}) or {})
        changed: set = set()
        # 通知渠道里跟长连接有关的字段变了，才需要把长连接重连一次
        ws_touched = False

        for key, (cast, low, high) in MONITOR_SETTING_SPEC.items():
            if key not in payload or payload.get(key) is None:
                continue
            raw = payload[key]
            if cast is bool:
                value = as_bool(raw)
            else:
                try:
                    value = cast(raw)
                except (TypeError, ValueError):
                    return jsonify({"ok": False, "error": f"{key} 必须是数字"}), 400
                if low is not None:
                    value = max(low, min(high, value))
            if settings.get(key) != value:
                changed.add(key)
            settings[key] = value

        if "webhook" in payload:
            webhook = payload.get("webhook") or {}
            if not isinstance(webhook, dict):
                return jsonify({"ok": False, "error": "通知地址格式不正确"}), 400
            merged = dict(settings.get("webhook") or {})
            keys = ("dingtalk", "feishu", "feishu_app_id", "feishu_app_secret",
                    "feishu_chat_id", "feishu_urgent_ids", "feishu_cmd_users")
            for kind in keys:
                if kind in webhook:
                    merged[kind] = str(webhook.get(kind) or "").strip()
            # 长连接开关是布尔值，走不了上面的字符串归一化
            if "feishu_ws_enabled" in webhook:
                merged["feishu_ws_enabled"] = as_bool(webhook.get("feishu_ws_enabled"))
            # 远程执行开关也是布尔值；白名单跟着一起存，改完立即生效（不用重连）
            if "feishu_cmd_enabled" in webhook:
                merged["feishu_cmd_enabled"] = as_bool(webhook.get("feishu_cmd_enabled"))
            # 告警功能开关：关掉后所有告警 / 恢复都不推送（记录照常生成）
            if "alert_enabled" in webhook:
                merged["alert_enabled"] = as_bool(webhook.get("alert_enabled"))
            # 告警方式二选一：只有长连接模式才开长连接（按钮回调要靠它收回）
            if "alert_mode" in webhook:
                mode = str(webhook.get("alert_mode") or "").strip().lower()
                if mode not in monitor_webhook.MODE_NAMES:
                    return jsonify({"ok": False, "error": "告警方式只支持 webhook / ws"}), 400
                merged["alert_mode"] = mode
                merged["feishu_ws_enabled"] = mode == monitor_webhook.MODE_WS
            before = settings.get("webhook") or {}
            if merged != before:
                changed.add("webhook")
                # 只有应用凭据 / 长连接开关变了才需要重连，改个地址不用动连接
                ws_touched = any(
                    merged.get(key) != before.get(key)
                    for key in ("feishu_app_id", "feishu_app_secret",
                                "feishu_ws_enabled", "alert_mode")
                )
            settings["webhook"] = merged

        if not changed:
            return jsonify({"ok": True, "messages": [], "settings": settings})

        service.config.set("monitor", value=settings)
        service.config.save()

        messages = ["监控设置已保存"]
        if not settings.get("enabled", True):
            service.stop_monitor()
            messages.append("设备监控已关闭")
        elif changed & {"interval", "max_workers", "timeout", "retries"}:
            service.restart_monitor()
            messages.append("采集器已按新设置重启")
        if "webhook" in changed:
            if not ws_touched:
                messages.append("通知渠道已保存")
            else:
                status = service.restart_feishu_ws()
                mode = monitor_webhook.alert_mode(settings.get("webhook") or {})
                if mode != monitor_webhook.MODE_WS:
                    messages.append("告警方式：Webhook 模式（钉钉 / 飞书群机器人）")
                elif not status.get("enabled"):
                    messages.append("告警方式：长连接模式，但飞书自建应用没配齐"
                                    "（需要 App ID / App Secret / 目标群 chat_id）")
                elif status.get("connected"):
                    messages.append("告警方式：长连接模式，飞书长连接已连接")
                elif status.get("running"):
                    # start() 只代表连接线程起来了，握手结果异步回来
                    messages.append("告警方式：长连接模式，正在连接飞书："
                                    + (status.get("last_error")
                                       or "连接状态看总览页的告警方式"))
                else:
                    messages.append("告警方式：长连接模式，飞书长连接未连接："
                                    + (status.get("note") or "请检查应用配置"))
            if not monitor_webhook.alert_enabled(settings.get("webhook") or {}):
                messages.append("告警功能已关闭：不再推送任何告警，记录照常生成")
        return jsonify({"ok": True, "messages": messages, "status": service.monitor_status()})

    @app.post("/api/monitor/webhook/test")
    @login_required
    def monitor_webhook_test():
        """给机器人发一条测试消息，让页面能直接验证通道是否配通。

        飞书如果配了自建应用，就按「严重」级别发一张测试卡片并触发官方加急，
        这样一次测试就能把卡片配色和加急这两条链路都验证掉。
        """
        payload = request.get_json(silent=True) or {}
        kind = str(payload.get("kind") or "").strip()
        if kind not in monitor_webhook.KIND_NAMES:
            return jsonify({"ok": False, "error": "只支持钉钉 / 飞书机器人"}), 400
        saved = (service.config.get("monitor", default={}) or {}).get("webhook") or {}
        level = str(payload.get("level") or "严重").strip()
        if level not in ("严重", "警告", "提示"):
            level = "严重"
        title = "【%s】网络综合管理系统 · 设备监控测试" % level
        text = (
            "这是一条测试消息，收到即表示「" + monitor_webhook.KIND_NAMES[kind] + "」通道配置正常。\n\n"
            "发送时间：" + time.strftime("%Y-%m-%d %H:%M:%S")
        )
        notice = ""
        record_id = 0
        # 按当前告警方式试：Webhook 模式发群机器人纯文本，长连接模式才发应用卡片
        mode = monitor_webhook.alert_mode(saved)
        used_app = (kind == "feishu" and mode == monitor_webhook.MODE_WS
                    and monitor_feishu.configured(saved))
        if used_app:
            # 测试卡也挂一个「确认处理」按钮：先落一条测试记录，按钮回调才有地方
            # 写确认人和状态。直接标成已恢复，免得「正在进行的告警」里多一条假告警。
            if feishu_longconn.configured(saved):
                try:
                    record_id = service.monitor_store.add_alert_record({
                        "device_kind": KIND_DEVICE, "device_id": 0,
                        "device_name": "通道测试", "rule_id": 0,
                        "rule_name": "飞书通道测试", "level": level,
                        "content": text, "channel": "飞书",
                        "pushed": True, "recovered_ts": int(time.time()),
                    })
                except Exception:  # noqa: BLE001 - 记录没落上只是少个按钮，消息照发
                    record_id = 0
            ok, error, notice = monitor_feishu.send(
                saved.get("feishu_app_id"), saved.get("feishu_app_secret"),
                saved.get("feishu_chat_id"), title, text, level=level,
                urgent_ids=saved.get("feishu_urgent_ids"),
                record_id=record_id,
            )
        else:
            url = str(payload.get("url") or "").strip()
            if not url:
                url = str(saved.get(kind) or "").strip()
            if not url:
                return jsonify({"ok": False,
                                "error": "「%s」还没有配置 Webhook 地址" % monitor_webhook.KIND_NAMES[kind]}), 400
            ok, error = monitor_webhook.send(kind, url, title, text)
        if not ok:
            # 502：本机没问题，是上游机器人接口没能接收
            return jsonify({"ok": False, "error": (error or "推送失败")}), 502
        if record_id:
            notice = ("%s；" % notice if notice else "") + \
                     "卡片上带「确认处理」按钮，点一下可验证确认人（记录 #%s）" % record_id
        return jsonify({"ok": True, "kind": kind, "card": used_app,
                        "urgent": used_app and level == "严重", "notice": notice,
                        # 带确认按钮的测试卡：后台告警记录里也能看到这条「通道测试」
                        "record_id": record_id, "confirm": bool(record_id),
                        # 测试消息是手动触发的，即使告警开关关着也照发，只提示一句
                        "alert_disabled": not monitor_webhook.alert_enabled(saved)})

    def _selftest_png() -> bytes:
        """画一张自检图：能上传成功就说明「应用能往飞书传图」这条链路是通的。"""
        import io

        from PIL import Image as _Image, ImageDraw, ImageFont
        font_path = "C:/Windows/Fonts/msyh.ttc"
        try:
            font = ImageFont.truetype(font_path, 30)
            small = ImageFont.truetype(font_path, 20)
        except Exception:
            font = small = ImageFont.load_default()
        img = _Image.new("RGB", (760, 200), "#ffffff")
        draw = ImageDraw.Draw(img)
        draw.rectangle([(0, 0), (759, 199)], outline="#e3e8f0", width=2)
        draw.text((28, 46), "飞书图片上传自检", font=font, fill="#1f2937")
        draw.text((28, 104), time.strftime("%Y-%m-%d %H:%M:%S"), font=small, fill="#6b7280")
        draw.text((28, 140), "能看到这张图，说明卡片图片链路正常", font=small, fill="#6b7280")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()

    @app.post("/api/monitor/webhook/feishu-image-test")
    @login_required
    def monitor_feishu_image_test():
        """只验证上传图片那一步：不往群里发消息，只看能不能换到 image_key。

        自建应用发卡片图片要先调 ``/im/v1/images`` 换 image_key，这一步需要
        ``im:resource`` 权限；缺权限时接口会报错，卡片照发、图没有。
        """
        saved = (service.config.get("monitor", default={}) or {}).get("webhook") or {}
        if not monitor_feishu.configured(saved):
            return jsonify({"ok": False,
                            "error": "飞书自建应用没配齐（需要 App ID / App Secret / 群 chat_id）"}), 400
        if not card_image.available():
            return jsonify({"ok": False, "error": "本机没装 Pillow，画不出卡片图"}), 400
        token, error = monitor_feishu.get_token(saved.get("feishu_app_id"),
                                               saved.get("feishu_app_secret"))
        if not token:
            return jsonify({"ok": False, "error": error or "取不到 tenant_access_token"}), 502
        png = _selftest_png()
        key, error = monitor_feishu.upload_image(token, png, "selftest.png")
        if not key:
            hints = "（多半是开放平台没开「im:resource 获取与上传图片或文件资源」，" \
                    "或者权限加了但没发布版本）"
            return jsonify({"ok": False, "error": (error or "上传失败") + hints}), 502
        return jsonify({"ok": True, "image_key": key, "bytes": len(png),
                        "note": "上传成功：图片链路是通的，收到图片的消息才说明卡片 img 元素没问题"})

    # ------------------------------------------------------------ 分组
    # 网络设备与服务器各自一套两级分组。设备列表、服务器列表、MAC 认证选设备
    # 都通过这里维护的分组来筛选 / 归类；成员挂载只改归属，不动设备本身。
    @app.get("/api/groups")
    @login_required
    def group_list():
        store = service.monitor_store
        kind = norm_kind(request.args.get("kind"))
        return jsonify({"ok": True, "kind": kind, "kind_name": KIND_NAMES.get(kind, ""),
                        "items": store.list_groups(kind),
                        "options": store.list_group_options(kind)})

    @app.post("/api/groups")
    @login_required
    def group_add():
        payload = _group_payload()
        store = service.monitor_store
        kind = norm_kind(payload.get("kind"))
        try:
            group_id = store.add_group(kind, payload.get("name"),
                                       payload.get("parent_id") or 0,
                                       payload.get("remark") or "")
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "id": group_id,
                        "items": store.list_groups(kind),
                        "options": store.list_group_options(kind)})

    @app.put("/api/groups/<int:group_id>")
    @login_required
    def group_update(group_id: int):
        store = service.monitor_store
        payload = _group_payload()
        group = store.get_group(group_id)
        if not group:
            return jsonify({"ok": False, "error": "分组不存在"}), 404
        kind = norm_kind(group.get("kind"))
        try:
            store.update_group(group_id, payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        # 分组名 / 层级改了，设备列表里那一列的分组路径也跟着变
        if kind == KIND_DEVICE:
            page_cache_drop("devices")
        return jsonify({"ok": True,
                        "items": store.list_groups(kind),
                        "options": store.list_group_options(kind)})

    @app.delete("/api/groups/<int:group_id>")
    @login_required
    def group_delete(group_id: int):
        store = service.monitor_store
        group = store.get_group(group_id)
        if not group:
            return jsonify({"ok": False, "error": "分组不存在"}), 404
        kind = norm_kind(group.get("kind"))
        # 子分组一起删掉，组内成员退回「未分组」；不会删设备本身
        result = store.delete_group(group_id)
        if kind == KIND_DEVICE:
            page_cache_drop("devices")
        return jsonify({"ok": True, "released": result["items"], "removed_groups": result["groups"],
                        "items": store.list_groups(kind),
                        "options": store.list_group_options(kind)})

    @app.post("/api/groups/<int:group_id>/members")
    @login_required
    def group_members(group_id: int):
        """批量把设备 / 服务器挂进分组（action=add）或从分组里移出（action=remove）。"""
        store = service.monitor_store
        group = store.get_group(group_id)
        if not group:
            return jsonify({"ok": False, "error": "分组不存在"}), 404
        payload = _group_payload()
        action = "remove" if str(payload.get("action") or "").lower() == "remove" else "add"
        try:
            changed = store.set_group_members(group_id, payload.get("ids") or [], action)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        kind = norm_kind(group.get("kind"))
        if kind == KIND_DEVICE:
            page_cache_drop("devices")
        return jsonify({"ok": True, "changed": changed,
                        "items": store.list_groups(kind),
                        "options": store.list_group_options(kind)})

    # ------------------------------------------------------------ 设备
    def devices_payload(keyword: str, status: str, with_spark: bool) -> dict:
        """设备列表整包数据（含迷你曲线）。

        单独拎成函数，是为了能放进 :func:`page_cache_serve` 缓存、由后台线程刷新，
        也可以被 :func:`warm_page_cache` 在启动后预热一轮。
        """
        store = service.monitor_store
        items = store.list_devices(keyword, status)
        active = store.active_alert_counts()
        # 迷你曲线整批取数：逐台查库会变成「设备数 × 指标数」次 SQL
        sparks = device_sparks(store, items) if with_spark else {}
        for item in items:
            item["active_alerts"] = active.get(item["id"], 0)
            if with_spark:
                item["spark"] = sparks.get(item["id"], {})
        return {"ok": True, "items": items, "counts": store.count_devices()}

    @app.get("/api/monitor/devices")
    @login_required
    def monitor_devices():
        keyword = request.args.get("keyword") or ""
        status = request.args.get("status") or ""
        with_spark = as_bool(request.args.get("spark"))
        # 带曲线的整包现场要十几秒（扫原始点），不能挂在请求线程上让打开列表的人干等：
        # 缓存 + 宽限期先给上一次的结果，后台线程慢慢刷新。
        key = ("devices", keyword.strip(), status.strip(), with_spark)
        return jsonify(page_cache_serve(
            key,
            lambda: devices_payload(keyword, status, with_spark),
            ttl=DEVICES_CACHE_TTL,
            empty={"ok": True, "pending": True, "items": [], "counts": {}},
        ))

    @app.post("/api/monitor/devices")
    @login_required
    def monitor_add_device():
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        try:
            data = device_fields(payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        rows = metric_rows(payload.get("metrics"))
        if not rows and payload.get("template_id"):
            rows = template_metric_rows(store, payload.get("template_id"))
        if rows:
            fill_var_names(store, rows)

        try:
            device_id = store.add_device(data)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if rows:
            store.replace_device_metrics(device_id, rows)
        service.alert_engine.invalidate()
        # 列表整包（含迷你曲线）有缓存：不作废的话，保存完回头刷新看到的还是旧列表，
        # 现场表现就是「加了设备但列表里没有」
        page_cache_drop("devices")
        return jsonify({"ok": True, "id": device_id, "device": store.get_device(device_id)})

    @app.get("/api/monitor/devices/<int:device_id>")
    @login_required
    def monitor_device_detail(device_id: int):
        store = service.monitor_store
        device = store.get_device(device_id, reveal=True)
        if not device:
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        device["active_alerts"] = store.active_alert_counts().get(device_id, 0)
        # 指标当前值先按配置的单位换算成展示单位，详情页与列表页显示的才是同一口径
        device["metrics"] = [
            dict(metric, last_value=scale_metric_value(metric, metric.get("last_value")))
            for metric in device.get("metrics") or []
        ]
        return jsonify({"ok": True, "device": device})

    @app.put("/api/monitor/devices/<int:device_id>")
    @login_required
    def monitor_update_device(device_id: int):
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        if not store.get_device(device_id, reveal=False):
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        try:
            data = device_fields(payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        # 名称/地址是必填项，传空字符串时按“不改”处理
        for key in ("name", "ip"):
            if key in data and not data[key]:
                data.pop(key)
        try:
            store.update_device(device_id, data)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        # 设备停用后不再采集，告警引擎也不会再为它求值：就地结束其告警状态
        if "enabled" in data and not data["enabled"]:
            store.close_alert_states(device_id=device_id, kind=KIND_DEVICE)

        if "metrics" in payload:
            rows = metric_rows(payload.get("metrics"))
            # 只允许带着本设备的指标 id 回传，避免误改到别的设备
            owned = {m["id"] for m in store.list_device_metrics(device_id)}
            for row in rows:
                if row.get("id") and row["id"] not in owned:
                    row.pop("id", None)
            fill_var_names(store, rows)
            store.replace_device_metrics(device_id, rows)

        device = store.get_device(device_id, reveal=False) or {}
        clear_engine_cache(data.get("ip") or device.get("ip"), data.get("port") or device.get("port"))
        service.alert_engine.invalidate()
        page_cache_drop("devices")
        return jsonify({"ok": True, "device": store.get_device(device_id)})

    @app.delete("/api/monitor/devices/<int:device_id>")
    @login_required
    def monitor_delete_device(device_id: int):
        device = service.monitor_store.get_device(device_id, reveal=False)
        if not device or not service.monitor_store.delete_device(device_id):
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        clear_engine_cache(device.get("ip"), device.get("port"))
        service.alert_engine.invalidate()
        page_cache_drop("devices")
        return jsonify({"ok": True})

    @app.post("/api/monitor/devices/<int:device_id>/test")
    @login_required
    def monitor_test_device(device_id: int):
        """用库里保存的凭据测试，页面上临时改的参数可以覆盖。"""
        store = service.monitor_store
        device = store.get_device(device_id, reveal=True)
        if not device:
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        payload = request.get_json(silent=True) or {}
        try:
            overrides = device_fields(payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        device.update(overrides)
        metrics = metric_rows(payload.get("metrics")) or store.list_device_metrics(device_id)
        return _probe_response(device, metrics)

    @app.post("/api/monitor/test")
    @login_required
    def monitor_test_new():
        """新增设备时“测试连接”：还没入库，直接用页面填的参数。"""
        payload = request.get_json(silent=True) or {}
        try:
            device = device_fields(payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if not str(device.get("ip") or "").strip():
            return jsonify({"ok": False, "error": "请先填写设备地址"}), 400
        return _probe_response(device, metric_rows(payload.get("metrics")))

    def _probe_response(device: dict, metrics: list) -> Response:
        settings = service.config.get("monitor", default={}) or {}
        try:
            result = probe_device(device, settings, metrics)
        except (SnmpError, OSError, ValueError) as exc:
            # 连不上是预期内的结果，不算请求错误，返回 200 让页面展示原因
            return jsonify({"ok": False, "error": str(exc), "info": {}, "values": []})
        return jsonify({"ok": True, "info": result["info"], "values": result["values"]})

    @app.post("/api/monitor/devices/<int:device_id>/read")
    @login_required
    def monitor_read_device_oid(device_id: int):
        """读取单个 OID 的实时值：编辑指标时的「测试取值」按钮用。

        连不上设备属于预期内的结果，同样返回 200，让页面把原因显示出来。
        """
        store = service.monitor_store
        device = store.get_device(device_id, reveal=True)
        if not device:
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        payload = request.get_json(silent=True) or {}
        oid = str(payload.get("oid") or "").strip()
        if not oid:
            return jsonify({"ok": False, "error": "请先填写 OID 再测试取值"}), 400
        settings = service.config.get("monitor", default={}) or {}
        dtype = payload.get("dtype")
        # 采集方式跟指标落库保持一致：当前值直接读该 OID，平均值/和值遍历子树
        agg = agg_value(payload.get("agg"))
        try:
            client = build_client(device, settings)
            if agg:
                value_raw = subtree_value(client, oid, dtype, agg)
            else:
                raw = client.get([oid])
                value_raw = normalize_value(raw.get(oid), dtype)
        except (SnmpError, OSError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc), "oid": oid,
                            "value": None, "display": "", "empty": True})
        # 页面上选好的「采集单位 -> 展示单位」直接用上，测试时的读数与实际展示一致
        shown = units.convert(value_raw, payload.get("unit_from"), payload.get("unit"))
        return jsonify({
            "ok": True,
            "oid": oid,
            "value": shown,
            "display": _text(shown) if shown is not None else "",
            "empty": shown is None,
        })

    @app.post("/api/monitor/devices/<int:device_id>/walk")
    @login_required
    def monitor_walk_device_oid(device_id: int):
        """MIB 查询：遍历指定 OID 下的所有子 OID，返回各自的类型与取值。

        连不上设备属于预期内的结果，同样返回 200，让页面把原因显示出来。
        """
        store = service.monitor_store
        device = store.get_device(device_id, reveal=True)
        if not device:
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        payload = request.get_json(silent=True) or {}
        oid = str(payload.get("oid") or "").strip().strip(".")
        if not oid:
            return jsonify({"ok": False, "error": "请先填写要遍历的 OID"}), 400
        if not all(part.isdigit() for part in oid.split(".") if part != ""):
            return jsonify({"ok": False, "error": "OID 只能由数字和点组成，例如 1.3.6.1.2.1.1"}), 400
        try:
            max_rows = int(payload.get("max_rows") or 500)
        except (TypeError, ValueError):
            max_rows = 500
        max_rows = max(1, min(max_rows, 10000))
        settings = service.config.get("monitor", default={}) or {}
        started = time.time()
        try:
            client = build_client(device, settings)
            walked = client.walk_typed(oid, max_rows)
            # 输的正好是可取值的节点（标量实例）时，子节点为空，把节点自身也列出来
            base_value = client.get([oid]).get(oid)
            if base_value is None and not walked:
                base_value = client.get([oid + ".0"]).get(oid + ".0")
        except (SnmpError, OSError, ValueError) as exc:
            service.monitor_log("MIB 查询 %s（设备 %s）失败：%s"
                                % (oid, device.get("ip"), exc))
            return jsonify({"ok": False, "error": str(exc), "oid": oid, "rows": []})
        except Exception as exc:      # 兜底：不能让页面只看到一句「请求失败」
            service.monitor_log("MIB 查询 %s（设备 %s）异常：%r"
                                % (oid, device.get("ip"), exc))
            return jsonify({"ok": False, "error": "查询失败：%s" % exc, "oid": oid, "rows": []})
        items = []
        if base_value is not None:
            items.append({"oid": oid, "suffix": "", "type": "—",
                          "display": _walk_text(base_value)})
        for name, value, kind in walked:
            suffix = name[len(oid) + 1:] if name.startswith(oid + ".") else name
            items.append({"oid": name, "suffix": suffix, "type": kind,
                          "display": _walk_text(value)})
        return jsonify({
            "ok": True,
            "oid": oid,
            "device": {"id": device.get("id"), "name": device.get("name"),
                       "ip": device.get("ip")},
            "rows": items,
            "count": len(walked),
            "truncated": len(walked) >= max_rows,
            "max_rows": max_rows,
            "elapsed": round(time.time() - started, 2),
        })

    @app.post("/api/monitor/devices/<int:device_id>/poll")
    @login_required
    def monitor_poll_device(device_id: int):
        """手动采集一次（不改变采集器运行状态）。"""
        store = service.monitor_store
        if not store.get_device(device_id, reveal=False):
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        collector = service.collector
        own = False
        if collector is None:
            collector = Collector(store, service.config, service.alert_engine,
                                  logger=service._monitor_log)
            own = True
        try:
            ok = collector.poll_device(device_id)
        except Exception as exc:
            return jsonify({"ok": False, "error": f"采集失败：{exc}"}), 500
        finally:
            if own:
                collector.pusher.stop()
        device = store.get_device(device_id, reveal=False)
        # 刚采完的状态 / 最近采集时间要尽快反映到列表上：只提前新鲜期让后台去重算，
        # 不整份扔掉（列表带曲线，重算要十几秒，手动采集没必要每次都逼它重来）
        page_cache_invalidate("devices")
        return jsonify({"ok": True, "collected": bool(ok), "device": device})

    def _apply_template_to_device(store, device_id: int, rows: list, mode: str) -> None:
        """把模板指标写进一台设备。

        ``replace`` 覆盖设备现有指标（同 OID 的复用原记录，保留历史采样），
        ``append`` 只补设备上还没有的指标。
        """
        if mode == "append":
            existing = {m.get("oid") for m in store.list_device_metrics(device_id)}
            for row in rows:
                if row.get("oid") and row["oid"] in existing:
                    continue
                store.add_device_metric(device_id, row)
            return
        merged = []
        by_oid = {m.get("oid"): m for m in store.list_device_metrics(device_id) if m.get("oid")}
        for row in rows:
            old = by_oid.get(row.get("oid"))
            if old:
                row["id"] = old["id"]  # 复用原指标，保留历史采样
            merged.append(row)
        store.replace_device_metrics(device_id, merged)

    @app.post("/api/monitor/devices/<int:device_id>/apply-template")
    @login_required
    def monitor_apply_template(device_id: int):
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        if not store.get_device(device_id, reveal=False):
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        template_id = payload.get("template_id")
        rows = template_metric_rows(store, template_id)
        if not rows:
            return jsonify({"ok": False, "error": "模板不存在或模板里没有指标"}), 404
        fill_var_names(store, rows)

        mode = payload.get("mode") or "replace"
        _apply_template_to_device(store, device_id, rows, mode)
        # 记下这台设备用的是哪个模板，「一键应用到所有设备」才能找到同款设备
        if template_id:
            store.update_device(device_id, {"template_id": int(template_id)})
        page_cache_drop("devices")
        return jsonify({"ok": True, "device": store.get_device(device_id)})

    @app.post("/api/monitor/templates/<int:template_id>/apply-all")
    @login_required
    def monitor_apply_template_all(template_id: int):
        """把一个指标模板一键应用到所有使用该模板的设备上。"""
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        template = store.get_template(template_id)
        if not template:
            return jsonify({"ok": False, "error": "模板不存在"}), 404
        rows = template_metric_rows(store, template_id)
        if not rows:
            return jsonify({"ok": False, "error": "模板里没有指标，无法应用"}), 400
        fill_var_names(store, rows)

        devices = store.list_devices_by_template(template_id)
        if not devices:
            return jsonify({
                "ok": True, "applied": 0, "failed": [], "total": 0,
                "message": "还没有设备使用该模板，可先到设备详情里应用一次模板。",
            })

        mode = payload.get("mode") or "replace"
        applied, failed = 0, []
        for device in devices:
            try:
                # 每台设备传一份副本：写入过程中会回填指标 id
                _apply_template_to_device(store, device["id"], [dict(r) for r in rows], mode)
                applied += 1
            except Exception as exc:
                failed.append({
                    "id": device["id"],
                    "name": device.get("name") or device.get("ip") or "",
                    "error": str(exc),
                })
        page_cache_drop("devices")
        return jsonify({
            "ok": True,
            "applied": applied,
            "failed": failed,
            "total": len(devices),
            "template": template.get("name") or "",
        })

    # -------------------------------------------------------- 服务器监控
    @app.get("/api/servers")
    @login_required
    def server_list():
        store = service.monitor_store
        items = store.list_servers(request.args.get("keyword") or "",
                                   request.args.get("status") or "")
        counts = store.active_alert_counts(KIND_SERVER)
        with_spark = as_bool(request.args.get("spark"))
        # 列表 / 概览页的 CPU、内存列画迷你折线，和网络设备列表一个做法（整批取数）
        sparks = server_sparks(store, items) if with_spark else {}
        for item in items:
            item["active_alerts"] = counts.get(item["id"], 0)
            if with_spark:
                item["spark"] = sparks.get(item["id"], {})
        return jsonify({"ok": True, "items": items, "counts": store.count_servers()})

    @app.post("/api/servers")
    @login_required
    def server_add():
        store = service.monitor_store
        try:
            data = server_fields(request.get_json(silent=True) or {})
            server_id = store.add_server(data)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        service.alert_engine.invalidate()
        return jsonify({"ok": True, "id": server_id, "server": store.get_server(server_id)})

    @app.get("/api/servers/overview")
    @login_required
    def server_overview():
        """服务器概览：台数统计 + 今天的告警 + 采集节奏。"""
        store = service.monitor_store
        counts = store.count_servers()
        counts["alerting"] = len(store.active_alert_counts(KIND_SERVER))
        # 今天 0 点（本地时区），与 /api/home、/api/stats/daily 口径一致
        today_start = today_start_ts()
        return jsonify({
            "ok": True,
            "counts": counts,
            "alerts": store.alert_summary(today_start, KIND_SERVER),
            "monitor": service.monitor_status().get("server_monitor", {}),
            "metrics": [{"key": key, "name": name, "unit": unit}
                        for key, name, unit in SERVER_METRICS],
        })

    @app.get("/api/servers/<int:server_id>")
    @login_required
    def server_detail(server_id: int):
        store = service.monitor_store
        server = store.get_server(server_id, reveal=True)
        if not server:
            return jsonify({"ok": False, "error": "服务器不存在"}), 404
        server["active_alerts"] = store.active_alert_counts(KIND_SERVER).get(server_id, 0)
        return jsonify({"ok": True, "server": server})

    @app.put("/api/servers/<int:server_id>")
    @login_required
    def server_update(server_id: int):
        store = service.monitor_store
        before = store.get_server(server_id, reveal=False)
        if not before:
            return jsonify({"ok": False, "error": "服务器不存在"}), 404
        try:
            data = server_fields(request.get_json(silent=True) or {})
            if not store.update_server(server_id, data):
                return jsonify({"ok": False, "error": "没有需要更新的内容"}), 400
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        # 服务器停用后不再采集，就地结束其告警状态，别让列表一直停在「告警中」
        if "enabled" in data and not data["enabled"] and before.get("enabled"):
            store.close_alert_states(device_id=server_id, kind=KIND_SERVER)
        service.alert_engine.invalidate()
        return jsonify({"ok": True, "server": store.get_server(server_id)})

    @app.delete("/api/servers/<int:server_id>")
    @login_required
    def server_delete(server_id: int):
        store = service.monitor_store
        if not store.get_server(server_id, reveal=False):
            return jsonify({"ok": False, "error": "服务器不存在"}), 404
        store.delete_server(server_id)
        service.alert_engine.invalidate()
        return jsonify({"ok": True})

    @app.get("/api/servers/<int:server_id>/series")
    @login_required
    def server_series(server_id: int):
        """CPU / 内存曲线，粒度与抽稀方式和网络设备保持一致。"""
        store = service.monitor_store
        if not store.get_server(server_id, reveal=False):
            return jsonify({"ok": False, "error": "服务器不存在"}), 404
        start_ts = parse_ts(request.args.get("start")) or (now_ts() - 6 * 3600)
        end_ts = parse_ts(request.args.get("end"), end_of_day=True) or now_ts()
        res = (request.args.get("res") or "").strip()
        series = {}
        for key, name, unit in SERVER_METRICS:
            series[key] = {
                "key": key,
                "name": name,
                "unit": unit,
                "points": format_series(
                    store.server_series(server_id, key, start_ts, end_ts, res)
                ),
            }
        return jsonify({"ok": True, "start": start_ts, "end": end_ts, "series": series})

    @app.post("/api/servers/test")
    @login_required
    def server_test():
        """测试 SSH 连接：连上以后顺手把脚本下发过去，再取一次数据。

        表单里没保存过的地址 / 口令也能测，只要带上 ``id`` 就会用库里的值补齐。
        """
        payload = request.get_json(silent=True) or {}
        try:
            data = server_fields(payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        server = None
        if payload.get("id"):
            try:
                server = service.monitor_store.get_server(int(payload["id"]), reveal=True)
            except (TypeError, ValueError):
                server = None
            if not server:
                return jsonify({"ok": False, "error": "服务器不存在"}), 404
            server = dict(server)
            server.update(data)
        else:
            server = data

        if not str(server.get("ip") or "").strip():
            return jsonify({"ok": False, "error": "请先填写服务器地址"}), 400
        if not str(server.get("username") or "").strip():
            return jsonify({"ok": False, "error": "请先填写登录账号"}), 400
        try:
            result = sshmon.test_server(server, deploy=as_bool(payload.get("deploy", 1)))
        except Exception as exc:
            # 连不上属于常见情况，用 200 + ok=False 返回，页面直接展示原因
            return jsonify({"ok": False, "error": "连接失败：%s" % sshmon.ssh_error_text(exc)})
        return jsonify({"ok": True, "result": result})

    @app.post("/api/servers/<int:server_id>/poll")
    @login_required
    def server_poll(server_id: int):
        """立即采一次：PING + SSH 取 CPU / 内存，不用等下一轮。"""
        if not service.monitor_store.get_server(server_id, reveal=False):
            return jsonify({"ok": False, "error": "服务器不存在"}), 404
        monitor = service.server_monitor
        if monitor is None or not monitor.is_alive():
            # 监控没在跑（例如被停掉了）也要能手动采一次，临时造一个采集器即可；
            # 告警记录一样会入库，只是没有推送线程，Webhook 这一轮不发。
            monitor = ServerMonitor(service.monitor_store, service.config, service.alert_engine)
        try:
            online = monitor.poll_server(server_id, True)
        except Exception as exc:
            return jsonify({"ok": False, "error": "采集失败：%s" % exc})
        return jsonify({
            "ok": True,
            "online": bool(online),
            "server": service.monitor_store.get_server(server_id),
        })

    # -------------------------------------------------------- 设备指标
    @app.get("/api/monitor/devices/<int:device_id>/metrics")
    @login_required
    def monitor_device_metrics(device_id: int):
        if not service.monitor_store.get_device(device_id, reveal=False):
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        items = [
            dict(metric, last_value=scale_metric_value(metric, metric.get("last_value")))
            for metric in service.monitor_store.list_device_metrics(device_id)
        ]
        return jsonify({"ok": True, "items": items})

    @app.post("/api/monitor/devices/<int:device_id>/metrics")
    @login_required
    def monitor_add_metric(device_id: int):
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        if not store.get_device(device_id, reveal=False):
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        rows = metric_rows([payload])
        if not rows:
            return jsonify({"ok": False, "error": "请填写指标名称或 OID"}), 400
        fill_var_names(store, rows)
        metric_id = store.add_device_metric(device_id, rows[0])
        page_cache_drop("devices")
        return jsonify({"ok": True, "id": metric_id})

    @app.put("/api/monitor/metrics/<int:metric_id>")
    @login_required
    def monitor_update_metric(metric_id: int):
        payload = request.get_json(silent=True) or {}
        data = metric_patch(payload)
        if not data:
            return jsonify({"ok": False, "error": "没有需要更新的字段"}), 400
        if not service.monitor_store.update_device_metric(metric_id, data):
            return jsonify({"ok": False, "error": "指标不存在"}), 404
        page_cache_drop("devices")
        return jsonify({"ok": True})

    @app.delete("/api/monitor/metrics/<int:metric_id>")
    @login_required
    def monitor_delete_metric(metric_id: int):
        if service.monitor_store.delete_device_metric(metric_id):
            page_cache_drop("devices")
            return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "指标不存在"}), 404

    # ------------------------------------------------------ 采样曲线
    @app.get("/api/monitor/devices/<int:device_id>/series")
    @login_required
    def monitor_device_series(device_id: int):
        store = service.monitor_store
        if not store.get_device(device_id, reveal=False):
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        metric_id = get_int(request.args, "metric_id", 0, minimum=0)
        if not metric_id:
            return jsonify({"ok": False, "error": "请指定 metric_id"}), 400
        hours = get_int(request.args, "hours", 24, minimum=1, maximum=24 * 365)
        end = now_ts()
        start = int(end - hours * 3600)
        res = request.args.get("res") or None
        if res not in (None, "raw", "min1", "hour1"):
            res = None
        rows = store.series(device_id, metric_id, start, end, res)
        # 曲线也按指标配置的单位换算成展示值，图例与纵轴才和列表页同一个口径
        metric = next(
            (m for m in store.list_device_metrics(device_id)
             if int(m.get("id") or 0) == metric_id),
            None,
        )
        if metric:
            factor = units.conversion_factor(metric.get("unit_from"), metric.get("unit"))
            if factor and factor != 1.0:
                rows = [dict(row, value=row["value"] * factor) for row in rows]
        points = get_int(request.args, "points", 300, minimum=0, maximum=2000)
        if points:
            rows = thin_rows(rows, points)
        payload = {
            "ok": True,
            "items": format_series(rows),
            "start": start,
            "end": end,
            "res": res or "auto",
        }
        if metric:
            # 指标名/单位以库里当前配置为准：总览自定义卡片建卡时把单位存了快照，
            # 之后有人把展示单位从 MB/s 改成 Mbps，卡片图例还顶着旧单位，数值是新
            # 换算出来的，看着就跟设备列表「差了个单位」。
            payload["name"] = metric.get("name") or ""
            payload["unit"] = (metric.get("unit") or "").strip()
            payload["unit_from"] = (metric.get("unit_from") or "").strip()
            payload["chart_style"] = (metric.get("chart_style") or "").strip()
        return jsonify(payload)

    # ------------------------------------------------------------ 单位
    @app.get("/api/monitor/units")
    @login_required
    def monitor_units():
        """指标单位清单：页面上的「采集单位 / 展示单位」下拉用。"""
        return jsonify({
            "ok": True,
            "groups": units.groups_payload(),
            "styles": list(units.CHART_STYLES),
        })

    # ------------------------------------------------------ 连通性探测
    # 两级：探测设备（要 SSH 登录进去的那台）→ 它下面的探测项（ip1 → ip2）。
    def _conn_item_payload(payload: dict) -> dict:
        """探测项字段：界面内部用 src_ip / dst_ip，写成 ip1 / ip2 也认。"""
        data = dict(payload or {})
        for alias, key in (("ip1", "src_ip"), ("ip2", "dst_ip"),
                           ("src", "src_ip"), ("dst", "dst_ip")):
            if alias in data and key not in data:
                data[key] = data[alias]
        return data

    @app.get("/api/monitor/conn-devs")
    @login_required
    def monitor_conn_devs():
        """探测设备清单，每台带自己下面的探测项（列表页与规则弹窗都用它）。"""
        return jsonify({"ok": True, "items": service.monitor_store.list_conn_devs()})

    @app.post("/api/monitor/conn-devs")
    @login_required
    def monitor_add_conn_dev():
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        try:
            dev_id = store.add_conn_dev(payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        service.alert_engine.invalidate()
        return jsonify({"ok": True, "id": dev_id, "item": store.get_conn_dev(dev_id)})

    @app.put("/api/monitor/conn-devs/<int:dev_id>")
    @login_required
    def monitor_update_conn_dev(dev_id: int):
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        try:
            changed = store.update_conn_dev(dev_id, payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if not changed:
            return jsonify({"ok": False, "error": "探测设备不存在，或没有需要更新的字段"}), 400
        return jsonify({"ok": True, "item": store.get_conn_dev(dev_id)})

    @app.delete("/api/monitor/conn-devs/<int:dev_id>")
    @login_required
    def monitor_delete_conn_dev(dev_id: int):
        store = service.monitor_store
        if not store.delete_conn_dev(dev_id):
            return jsonify({"ok": False, "error": "探测设备不存在"}), 404
        service.alert_engine.invalidate()
        return jsonify({"ok": True})

    @app.post("/api/monitor/conn-devs/<int:dev_id>/items")
    @login_required
    def monitor_add_conn_item(dev_id: int):
        payload = _conn_item_payload(request.get_json(silent=True) or {})
        store = service.monitor_store
        try:
            item_id = store.add_conn_item(dev_id, payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        service.alert_engine.invalidate()
        return jsonify({"ok": True, "id": item_id, "item": store.get_conn_dev(dev_id)})

    @app.put("/api/monitor/conn-devs/<int:dev_id>/items/<int:item_id>")
    @login_required
    def monitor_update_conn_item(dev_id: int, item_id: int):
        payload = _conn_item_payload(request.get_json(silent=True) or {})
        store = service.monitor_store
        try:
            changed = store.update_conn_item(dev_id, item_id, payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if not changed:
            return jsonify({"ok": False, "error": "探测项不存在，或没有需要更新的字段"}), 400
        return jsonify({"ok": True, "item": store.get_conn_dev(dev_id)})

    @app.delete("/api/monitor/conn-devs/<int:dev_id>/items/<int:item_id>")
    @login_required
    def monitor_delete_conn_item(dev_id: int, item_id: int):
        store = service.monitor_store
        if not store.delete_conn_item(dev_id, item_id):
            return jsonify({"ok": False, "error": "探测项不存在"}), 404
        service.alert_engine.invalidate()
        return jsonify({"ok": True})

    @app.post("/api/monitor/conn-devs/<int:dev_id>/test")
    @login_required
    def monitor_test_conn_dev(dev_id: int):
        """立即测试：真登一次设备，把它下面启用的探测项挨个 ping 一遍。

        只读回显、不写探测结果也不动告警状态；登录失败或设备回显判定不了时，
        原因直接写在回显文本里返回，界面照原样展示。
        """
        store = service.monitor_store
        payload = request.get_json(silent=True) or {}
        dev = store.get_conn_dev(dev_id)
        if not dev:
            return jsonify({"ok": False, "error": "探测设备不存在"}), 404
        try:
            item_id = int(payload.get("item_id") or 0)
        except (TypeError, ValueError):
            item_id = 0
        items = [item for item in dev.get("items") or [] if item.get("enabled")]
        if item_id:
            items = [item for item in items if int(item["id"]) == item_id]
        if not items:
            return jsonify({"ok": True, "echo": "该设备下没有启用的探测项，先添加一条 ip1 → ip2。"})
        label = dev.get("device_name") or dev.get("device_ip") or ("#%d" % dev_id)
        try:
            pack = sshconn.test_probe(
                store, dev, items,
                credentials=service.nac_store.device_ssh_credentials)
        except Exception as exc:
            return jsonify({"ok": True, "echo": "SSH 登录 %s（%s）失败：%s"
                            % (label, dev.get("device_ip") or "--", exc)})
        lines = ["# 已登录 %s（%s），本轮 %d 条探测"
                 % (label, dev.get("device_ip") or "--", len(items)), ""]
        for row in pack.get("results") or []:
            if row.get("state") == "可达":
                tail = "可达 · 平均时延 %.1f ms · 丢包 %.1f%%" % (
                    float(row.get("rtt") or 0.0), float(row.get("loss_rate") or 0.0))
            elif row.get("state") == "不可达":
                tail = "不通 · 丢包 %.1f%%" % float(row.get("loss_rate") or 100.0)
            else:
                tail = "没能判定：" + (row.get("error") or "设备没有回显")
            lines.append("<%s> %s    [%s]" % (label, row.get("command") or "", tail))
            if row.get("echo"):
                lines.append(row["echo"])
            lines.append("")
        return jsonify({"ok": True, "echo": "\n".join(lines),
                        "results": pack.get("results") or []})

    # ------------------------------------------------------------ 模板
    @app.get("/api/monitor/templates")
    @login_required
    def monitor_templates():
        return jsonify({"ok": True, "items": service.monitor_store.list_templates()})

    @app.get("/api/monitor/templates/<int:template_id>")
    @login_required
    def monitor_template_detail(template_id: int):
        template = service.monitor_store.get_template(template_id)
        if not template:
            return jsonify({"ok": False, "error": "模板不存在"}), 404
        return jsonify({"ok": True, "template": template})

    @app.post("/api/monitor/templates")
    @login_required
    def monitor_add_template():
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        try:
            template_id = store.create_template(
                payload.get("name"), (payload.get("description") or "").strip()
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        rows = template_rows(payload.get("metrics"))
        if rows:
            store.set_template_metrics(template_id, rows)
        return jsonify({"ok": True, "id": template_id, "template": store.get_template(template_id)})

    @app.put("/api/monitor/templates/<int:template_id>")
    @login_required
    def monitor_update_template(template_id: int):
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        if not store.get_template(template_id):
            return jsonify({"ok": False, "error": "模板不存在"}), 404
        name = payload.get("name")
        description = payload.get("description")
        try:
            store.update_template(
                template_id,
                name=str(name).strip() if name not in (None, "") else None,
                description=str(description).strip() if description is not None else None,
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if "metrics" in payload:
            store.set_template_metrics(template_id, template_rows(payload.get("metrics")))
        return jsonify({"ok": True, "template": store.get_template(template_id)})

    @app.put("/api/monitor/templates/<int:template_id>/metrics")
    @login_required
    def monitor_set_template_metrics(template_id: int):
        store = service.monitor_store
        if not store.get_template(template_id):
            return jsonify({"ok": False, "error": "模板不存在"}), 404
        payload = request.get_json(silent=True) or {}
        store.set_template_metrics(template_id, template_rows(payload.get("metrics")))
        return jsonify({"ok": True, "template": store.get_template(template_id)})

    @app.delete("/api/monitor/templates/<int:template_id>")
    @login_required
    def monitor_delete_template(template_id: int):
        if service.monitor_store.delete_template(template_id):
            return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "模板不存在"}), 404

    # -------------------------------------------------------- 变量映射
    @app.get("/api/monitor/mappings")
    @login_required
    def monitor_mappings():
        return jsonify({"ok": True, "items": service.monitor_store.list_var_mappings()})

    @app.put("/api/monitor/mappings")
    @login_required
    def monitor_save_mappings():
        payload = request.get_json(silent=True) or {}
        rows = payload.get("items")
        if not isinstance(rows, list):
            return jsonify({"ok": False, "error": "映射列表格式不正确"}), 400
        service.monitor_store.replace_var_mappings(rows)
        service.alert_engine.invalidate()
        return jsonify({"ok": True, "items": service.monitor_store.list_var_mappings()})

    @app.get("/api/monitor/mappings/suggest")
    @login_required
    def monitor_mapping_suggest():
        name = request.args.get("name") or ""
        oid = request.args.get("oid") or ""
        return jsonify({"ok": True, "var_name": service.monitor_store.suggest_var(name, oid)})

    # ------------------------------------------------------ 告警表达式
    @app.post("/api/monitor/expr/check")
    @login_required
    def monitor_expr_check():
        payload = request.get_json(silent=True) or {}
        text = (payload.get("expr") or "").strip()
        valid, error, variables = monitor_expr.check(text)
        threshold = monitor_expr.extract_threshold(text) if valid else None
        result = {"valid": valid, "error": error, "variables": variables, "threshold": threshold}
        template = (payload.get("content_tpl") or "").strip()
        if valid and template:
            sample = {name: 1 for name in variables}
            sample.update({"device": "核心交换机", "ip": "192.168.1.1",
                           "rule": payload.get("name") or "CPU 过高",
                           "metric": "CPU 利用率", "value": 91,
                           "threshold": threshold if threshold is not None else 80,
                           "unit": "%", "level": payload.get("level") or LEVEL_WARNING})
            # 消息模板里的 {net.cpu} / {server.cpu} 也拿真实采样值来预览
            for key, value in _rule_sample().items():
                sample.setdefault(key, value)
            result["preview"] = monitor_expr.render(
                template, sample, blank_prefixes=BLANK_PREFIXES)
        return jsonify({"ok": True, "result": result})

    def _rule_sample() -> dict:
        """预览用样例：两类设备各自第一台启用设备最近一次的指标取值（带前缀）。

        ``{net.cpu}`` / ``{server.cpu}`` 在预览里都要有东西看，否则一片空白分不清
        是写错了还是真的没值；用真实采样值最贴近实际推送。真告警只针对触发的那
        一台设备，模板里另一类变量会渲染成空。
        """
        store = service.monitor_store
        sample: dict = {}
        try:
            for ns in NAMESPACES:
                if NS_KINDS[ns] == KIND_SERVER:
                    rows = [s for s in store.list_servers() if s.get("enabled")]
                    cached = (store.latest_server_samples([rows[0]["id"]]).get(rows[0]["id"]) or {}
                              if rows else {})
                else:
                    rows = [d for d in store.list_devices() if d.get("enabled")]
                    cached = (store.latest_samples([rows[0]["id"]]).get(rows[0]["id"]) or {}
                              if rows else {})
                for key, item in cached.items():
                    if item.get("value") is not None:
                        sample["%s.%s" % (ns, key)] = item.get("value")
        except Exception:
            return sample
        # 按 IP 指定设备的变量（{net.10.20.1.5.cpu}）也补进来，预览里能直接看到值
        try:
            for key, value in ip_namespaced(store).items():
                sample.setdefault(key, value)
        except Exception:
            pass
        return sample

    def _rule_target(rule: dict):
        """规则生效范围内第一个已启用的对象 → ``(kind, id)``，没有则 ``None``。

        连通性规则的判定对象是**探测项**（id 就是探测项 id）；日志规则由调用方
        自己挑监听实例，这里不管。
        """
        store = service.monitor_store
        rule_kind = norm_kind(rule.get("device_kind"))
        if rule_kind == KIND_CONN:
            sources = ((KIND_CONN, store.list_conn_items(True)),)
        elif rule_kind == KIND_LOG:
            sources = ()
        else:
            sources = ((KIND_DEVICE, store.list_devices()),
                       (KIND_SERVER, store.list_servers()))
        for kind, source in sources:
            for item in source:
                if item.get("enabled") and service.alert_engine.applies(rule, item["id"], kind):
                    return kind, int(item["id"])
        return None

    @app.post("/api/monitor/alert-rules/preview")
    @login_required
    def monitor_rule_preview():
        """预览推送文案：``kind=recover`` 时预览「恢复消息模板」。"""
        payload = request.get_json(silent=True) or {}
        recover = str(payload.get("kind") or "").strip() == "recover"
        if recover:
            template = (payload.get("recover_tpl") or "").strip() or DEFAULT_RECOVER_TPL
        else:
            template = (payload.get("content_tpl") or "").strip() or DEFAULT_TPL
        options = payload.get("values") if isinstance(payload.get("values"), dict) else {}
        options = dict(options)
        options.setdefault("device", "核心交换机")
        options.setdefault("ip", "192.168.1.1")
        options.setdefault("rule", payload.get("name") or "CPU 过高")
        options.setdefault("metric", "CPU 利用率")
        options.setdefault("value", 91)
        options.setdefault("threshold", 80)
        options.setdefault("level", payload.get("level") or LEVEL_WARNING)
        options.setdefault("unit", "%")
        # 连通性规则：占位符是探测项的口径（{ip} 是源地址 ip1、{target} 是目标 ip2），
        # 拿第一条探测项最近一次的结果来预览
        if norm_kind(payload.get("device_kind")) == KIND_CONN:
            item = next(iter(service.monitor_store.list_conn_items(False)), None)
            if item:
                lost = item.get("state") == "lost"
                loss_rate = 100.0 if lost else 0.0
                options.update({
                    "device": item.get("device_name") or "SW-Core-01",
                    "ip": item.get("src_ip") or "10.20.100.1",
                    "target": item.get("dst_ip") or "223.5.5.5",
                    "rtt": -1.0 if lost else float(item.get("rtt") or 0.0),
                    "loss": 1 if lost else 0,
                    "loss_rate": loss_rate,
                    "state": 0 if lost else 1,
                    "metric": "连通状态",
                    "value": 0 if lost else 1,
                    "unit": "",
                    "threshold": 0,
                })
        # 带前缀的指标变量（net.cpu / server.cpu）拿两类设备各自第一台最近一次的
        # 真实取值来预览：写进模板的变量都能看到效果
        for key, value in _rule_sample().items():
            options.setdefault(key, value)
        return jsonify({"ok": True, "content": monitor_expr.render(
            template, options, blank_prefixes=BLANK_PREFIXES)})

    # -------------------------------------------------------- 告警规则
    @app.get("/api/monitor/alert-rules")
    @login_required
    def monitor_alert_rules():
        items = service.monitor_store.list_alert_rules()
        for rule in items:
            valid, error, variables = monitor_expr.check(rule.get("expr") or "")
            rule["expr_valid"] = valid
            rule["expr_error"] = error
            rule["variables"] = variables
            # 指定设备统一成 net:3 / server:2（老规则的纯数字按原类型还原），界面
            # 按引用统计两类台数；规则不再有"适用对象"这一说
            rule["device_refs"] = sorted(alert_rule_refs(rule))
            rule["scope_text"] = _rule_scope_text(rule)
        return jsonify({"ok": True, "items": items})

    def _rule_scope_text(rule: dict) -> str:
        """规则范围的界面文案：两类设备合起来算，不再是"全部设备 / 全部服务器"。"""
        refs = rule.get("device_refs") or sorted(alert_rule_refs(rule))
        if norm_kind(rule.get("device_kind")) == KIND_LOG:
            if rule.get("scope") != "device" or not refs:
                return "全部日志监听实例"
            return "指定（日志监听实例 %d 个）" % len(refs)
        if norm_kind(rule.get("device_kind")) == KIND_CONN:
            if not refs:
                return "全部探测项"
            return "指定（探测项 %d 条）" % len(refs)
        if rule.get("scope") != "device" or not refs:
            return "全部设备（网络设备 + 服务器）"
        parts = []
        for ns in NAMESPACES:
            count = sum(1 for ref in refs if split_ref(ref)[0] == ns)
            if count:
                parts.append("%s %d 台" % (NS_LABELS[ns], count))
        return "指定（%s）" % "、".join(parts) if parts else "全部设备（网络设备 + 服务器）"

    @app.get("/api/monitor/alert-rules/variables")
    @login_required
    def monitor_rule_variables():
        """规则可用的变量名 / 占位符清单，供「添加变量」「插入占位符」按钮展示。

        规则两类设备通用：触发表达式不带前缀（``cpu > 80``）时两类设备一起判定，
        加前缀（``server.cpu`` / ``net.cpu``）则只对那一类判定，同类变量只列一条。
        消息模板里的指标变量带命名空间前缀（``{net.cpu}`` / ``{server.cpu}``），
        两类分开列。「前缀 + IP」（``server.10.20.1.8.cpu``）表达式与模板都能写，
        IP 由使用者自己填，清单里不列。网络设备指标来自各设备已配置的指标（按
        变量名去重），服务器是固定的 cpu / mem，数量用已启用的服务器台数。
        """
        net_metrics: dict = {}
        for device in service.monitor_store.list_devices():
            for metric in device.get("metrics") or []:
                name = (metric.get("var_name") or "").strip()
                if not name:
                    continue
                item = net_metrics.setdefault(name, {
                    "var_name": name,
                    "name": metric.get("name") or name,
                    "unit": metric.get("unit") or "",
                    "devices": 0,
                })
                item["devices"] += 1
        servers = [s for s in service.monitor_store.list_servers() if s.get("enabled")]
        ns_metrics = {
            NS_NET: [net_metrics[key] for key in sorted(net_metrics)],
            NS_SERVER: [
                {"var_name": key, "name": name, "unit": unit, "devices": len(servers)}
                for key, name, unit in SERVER_METRICS
            ],
        }
        # 表达式变量名两类合并去重：cpu 在两边都有，只列一条
        expr_metrics: dict = {}
        for ns in NAMESPACES:
            for item in ns_metrics[ns]:
                row = expr_metrics.setdefault(item["var_name"], {
                    "key": item["var_name"], "name": item["name"], "unit": item["unit"],
                    "devices": 0, "kinds": [],
                })
                if item["devices"]:
                    row["kinds"].append(NS_LABELS[ns])
                row["devices"] += item["devices"]
        return jsonify({
            "ok": True,
            "expr_vars": [{"key": key, "label": label} for key, label in BUILTIN_EXPR_VARS],
            "expr_metrics": [expr_metrics[key] for key in sorted(expr_metrics)],
            "tpl_vars": [{"key": key, "label": label} for key, label in BUILTIN_TPL_VARS],
            # 日志监听实例的变量：表头列名即变量名，同一条规则里既能写进表达式，
            # 也能当占位符插进消息模板；末尾的 ip 不是表头列，是这条日志的来源 IP
            "log_vars": [{"key": name, "label": LOG_VAR_LABELS[name]}
                         for name in logcenter.COLUMNS + ("PriorityNum", "ip")],
            # 连通性探测项：表达式变量与占位符是同一批（state / loss / loss_rate / rtt，
            # 模板里还能用 {target} 取目标地址 ip2）
            "conn_vars": [{"key": key, "label": label} for key, label in CONN_VARS],
            "conn_tpl_vars": [{"key": key, "label": label} for key, label in CONN_TPL_VARS],
            "namespaces": [{"ns": ns, "label": NS_LABELS[ns], "metrics": ns_metrics[ns]}
                           for ns in NAMESPACES],
        })

    @app.post("/api/monitor/alert-rules")
    @login_required
    def monitor_add_alert_rule():
        payload = request.get_json(silent=True) or {}
        try:
            data = rule_fields(payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        valid, error, _ = monitor_expr.check(data.get("expr") or "")
        if not valid:
            return jsonify({"ok": False, "error": f"触发条件有误：{error}"}), 400
        try:
            rule_id = service.monitor_store.add_alert_rule(data)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        service.alert_engine.invalidate()
        return jsonify({"ok": True, "id": rule_id})

    @app.put("/api/monitor/alert-rules/<int:rule_id>")
    @login_required
    def monitor_update_alert_rule(rule_id: int):
        payload = request.get_json(silent=True) or {}
        before = service.monitor_store.get_alert_rule(rule_id)
        if not before:
            return jsonify({"ok": False, "error": "规则不存在"}), 404
        try:
            data = rule_fields(payload)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if data.get("expr"):
            valid, error, _ = monitor_expr.check(data["expr"])
            if not valid:
                return jsonify({"ok": False, "error": f"触发条件有误：{error}"}), 400
        if not data:
            return jsonify({"ok": False, "error": "没有需要更新的字段"}), 400
        try:
            service.monitor_store.update_alert_rule(rule_id, data)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        # 规则停用、或判定口径（表达式 / 适用范围）被改掉之后，旧的活动状态再也
        # 没有分支会回来清它，就地收尾，否则设备列表会一直停在「告警中」
        stale = bool(before.get("enabled")) and "enabled" in data and not data["enabled"]
        if not stale:
            for key in ("expr", "scope", "device_ids"):
                if key in data and str(data[key]) != str(before.get(key) or ""):
                    stale = True
                    break
        if stale:
            count = service.monitor_store.close_alert_states(rule_id=rule_id)
            service.monitor_log("规则「%s」的判定口径已变，结束其 %d 条告警状态"
                                % (before.get("name") or rule_id, count))
        service.alert_engine.invalidate()
        return jsonify({"ok": True})

    def _send_test_push(channels: list, title: str, content: str, level: str,
                        recover: bool) -> list:
        """把一条测试内容发到规则配置的每个通道，返回每个通道的结果。"""
        urls = (service.config.get("monitor", default={}) or {}).get("webhook") or {}
        results = []
        for channel in channels:
            notice = ""
            ok, error = False, "未配置该通道的地址"
            if channel == "feishu" and monitor_feishu.configured(urls):
                # 和真实告警走同一条链路：彩色卡片，严重级别会真的触发官方加急
                ok, error, notice = monitor_feishu.send(
                    urls.get("feishu_app_id"), urls.get("feishu_app_secret"),
                    urls.get("feishu_chat_id"), title, content,
                    level=level, recover=recover,
                    urgent_ids=urls.get("feishu_urgent_ids"))
            else:
                url = str(urls.get(channel) or "").strip()
                if url:
                    ok, error = monitor_webhook.send(channel, url, title, content)
            results.append({
                "kind": channel,
                "name": monitor_webhook.KIND_NAMES.get(channel, channel),
                "ok": bool(ok),
                "error": error or "",
                "notice": notice or "",
            })
        return results

    def _sample_log_record() -> dict:
        """实例上一条日志都没有时，造一条样本，让测试推送一定有内容可看。"""
        return {
            "ts": int(time.time()), "recv_ts": int(time.time()),
            "src_ip": "127.0.0.1", "host": "test-host",
            "facility": "auth", "priority": 3, "severity": "err",
            "tag": "sshd", "message": "Failed password for root from 10.20.1.5",
            "time_text": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    def _pick_log_listener(wanted: str, rule: dict) -> dict:
        """测试推送的目标日志实例：前端给了引用就用它，否则取生效范围内第一个。

        与设备那条路径同一个思路——规则可以是"全部日志监听实例"，这时界面
        没必要逼用户先挑一个，取第一个启用的实例渲染就行。
        """
        listeners = service.log_store.list_listeners()
        if wanted:
            _, number = split_ref(wanted)
            return next((item for item in listeners if int(item["id"]) == number), {})
        for item in listeners:
            if item.get("enabled") and service.alert_engine.applies(rule, item["id"], KIND_LOG):
                return item
        return {}

    def _test_log_rule(rule: dict, channels: list, payload: dict):
        """日志规则的测试推送：拿实例上最近一条日志渲染模板，发到规则配置的通道。"""
        listener = _pick_log_listener(
            payload.get("device_ref") or payload.get("device_id"), rule)
        if not listener:
            return jsonify({"ok": False, "error": "所选日志监听实例不存在" if payload.get("device_ref")
                            or payload.get("device_id") else
                            "规则生效范围内没有已启用的日志监听实例"}), 400
        if not listener.get("enabled"):
            return jsonify({"ok": False, "error": "所选日志监听实例已停用"}), 400
        # 实例上一条日志都没有时用样本，保证测试推送一定有内容可看
        latest = service.log_store.query_records(int(listener["id"]), page=1, page_size=1)
        record = ((latest.get("items") or [{}])[0]) or _sample_log_record()
        recover = str(payload.get("kind") or "").strip() == "recover"
        try:
            content, _primary = service.alert_engine.compose_log(
                rule, listener, record, recovering=recover)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        level = rule.get("level") or LEVEL_WARNING
        name = rule.get("name") or "日志告警"
        title = ("【已恢复】%s（测试）" % name if recover
                 else "【%s】%s（测试）" % (level, name))
        return jsonify({
            "ok": True,
            "kind": "recover" if recover else "alert",
            "title": title,
            "content": content,
            "device": {
                "id": int(listener["id"]),
                "ns": KIND_NAMESPACES[KIND_LOG],
                "ref": "%s:%d" % (KIND_NAMESPACES[KIND_LOG], int(listener["id"])),
                "name": listener.get("name") or "",
                "ip": listener.get("bind_ip") or "",
            },
            "values": _json_safe(service.alert_engine.log_context(listener, record)),
            "online": True,
            "live_error": "",
            "results": _send_test_push(channels, title, content, level, recover),
        })

    def _pick_conn_item(wanted: str, rule: dict) -> dict:
        """测试推送的目标探测项：前端给了 ``conn:11`` 就用它，否则取生效范围内第一条。"""
        items = service.monitor_store.list_conn_items(False)
        if wanted:
            ns, number = split_ref(wanted)
            if ns != NS_CONN:
                return {}
            return next((item for item in items if int(item["id"]) == number), {})
        for item in items:
            if item.get("enabled") and service.alert_engine.applies(rule, item["id"], KIND_CONN):
                return item
        return {}

    def _test_conn_rule(rule: dict, channels: list, payload: dict):
        """连通性规则的测试推送：真登一次设备 ping 一遍，拿实测值渲染模板。

        SSH 登不上（或设备回显判定不了）时退回这条探测项最近一次的结果，保证
        测试推送一定有内容可看，同时把原因写在 ``live_error`` 里。
        """
        store = service.monitor_store
        wanted = str(payload.get("device_ref") or payload.get("device_id") or "").strip()
        item = _pick_conn_item(wanted, rule)
        if not item:
            return jsonify({"ok": False,
                            "error": "所选探测项不存在" if wanted else
                            "规则生效范围内没有已启用的探测项"}), 400
        if not item.get("enabled"):
            return jsonify({"ok": False, "error": "所选探测项已停用"}), 400
        dev = store.get_conn_dev(int(item["dev_id"])) or {}
        rtt = float(item.get("rtt") or -1.0)
        values = {
            "state": 0.0 if item.get("state") == "lost" else 1.0,
            "loss": 0.0 if rtt >= 0 else 1.0,
            "loss_rate": 0.0 if rtt >= 0 else 100.0,
            "rtt": rtt,
            "target": item.get("dst_ip") or "",
        }
        online = values["state"] > 0
        live_error = ""
        try:
            pack = sshconn.test_probe(store, dev, [item],
                                      credentials=service.nac_store.device_ssh_credentials)
            first = (pack.get("results") or [{}])[0]
            if first.get("error"):
                live_error = first["error"]
            elif first.get("state") == "可达":
                values.update({"state": 1.0, "loss": 0.0,
                               "loss_rate": float(first.get("loss_rate") or 0.0),
                               "rtt": float(first.get("rtt") or -1.0)})
                online = True
            elif first.get("state") == "不可达":
                values.update({"state": 0.0, "loss": 1.0,
                               "loss_rate": float(first.get("loss_rate") or 100.0),
                               "rtt": -1.0})
                online = False
            elif first.get("state") == "未判定":
                live_error = "设备回显判定不了，已改用最近一次结果"
        except Exception as exc:
            live_error = str(exc)
        entity = {
            "id": int(item["id"]),
            # {device} = 执行 ping 的那台设备；{ip} = 源地址 ip1
            "name": item.get("device_name") or item.get("device_ip") or "",
            "ip": item.get("src_ip") or "",
            "dst_ip": item.get("dst_ip") or "",
        }
        metric_map = {
            "state": {"name": "连通状态", "unit": ""},
            "loss": {"name": "丢包", "unit": ""},
            "loss_rate": {"name": "丢包率", "unit": "%"},
            "rtt": {"name": "时延", "unit": "ms"},
        }
        recover = str(payload.get("kind") or "").strip() == "recover"
        try:
            content, _primary = service.alert_engine.compose(
                rule, entity, values, online, metric_map,
                recovering=recover, kind=KIND_CONN)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        level = rule.get("level") or LEVEL_WARNING
        name = rule.get("name") or "连通性告警"
        title = ("【已恢复】%s（测试）" % name if recover
                 else "【%s】%s（测试）" % (level, name))
        return jsonify({
            "ok": True,
            "kind": "recover" if recover else "alert",
            "title": title,
            "content": content,
            "device": {
                "id": int(item["id"]),
                "ns": KIND_NAMESPACES[KIND_CONN],
                "ref": "%s:%d" % (KIND_NAMESPACES[KIND_CONN], int(item["id"])),
                "name": "%s（%s → %s）" % (item.get("device_name") or "",
                                          item.get("src_ip") or "",
                                          item.get("dst_ip") or ""),
                "ip": item.get("src_ip") or "",
            },
            "values": _json_safe(values),
            "online": online,
            "live_error": live_error,
            "results": _send_test_push(channels, title, content, level, recover),
        })

    @app.post("/api/monitor/alert-rules/<int:rule_id>/test")
    @login_required
    def monitor_test_alert_rule(rule_id: int):
        """测试推送：用真实设备的取值渲染告警模板，发到规则已配置的通道。

        规则两类设备通用，可以挑网络设备也可以挑服务器（前端传设备引用）；
        日志规则（``device_kind = log``）则挑监听实例，用实例上最近一条日志
        渲染。只发送、不写告警记录，也不改动告警状态；设备读不到数据时退回
        最近一次采集到的值，日志实例还没有日志时用一条样本，保证测试推送
        一定有内容。
        """
        store = service.monitor_store
        rule = store.get_alert_rule(rule_id)
        if not rule:
            return jsonify({"ok": False, "error": "规则不存在"}), 404
        channels = [c.strip() for c in str(rule.get("channels") or "").split(",") if c.strip()]
        if not channels:
            return jsonify({"ok": False, "error": "该规则还没有选择推送通道"}), 400

        payload = request.get_json(silent=True) or {}
        if norm_kind(rule.get("device_kind")) == KIND_LOG:
            # 日志规则跟设备规则不是一套取值逻辑，各走各的渲染与推送准备
            return _test_log_rule(rule, channels, payload)
        if norm_kind(rule.get("device_kind")) == KIND_CONN:
            # 连通性规则的对象是探测项：真登一次设备 ping 一遍取实测值
            return _test_conn_rule(rule, channels, payload)

        # 设备用引用传（net:3 / server:2）：规则两类通用，两类 id 会重复，得靠
        # 引用里的类型才知道是哪一台
        wanted = str(payload.get("device_ref") or payload.get("device_id") or "").strip()
        values: dict = {}
        metric_map: dict = {}
        online = True
        live_error = ""

        if wanted:
            ns, number = split_ref(wanted)
            kind = NS_KINDS[ns]
            word = NS_LABELS[ns]
            source = (store.list_servers() if kind == KIND_SERVER else store.list_devices())
            target = next((item for item in source if int(item["id"]) == number
                           and item.get("enabled")), None)
            if not target:
                return jsonify({"ok": False, "error": "所选%s不存在或已停用" % word}), 400
            if not service.alert_engine.applies(rule, number, kind):
                return jsonify({"ok": False, "error": "所选%s不在规则生效范围内" % word}), 400
        else:
            picked = _rule_target(rule)
            if not picked:
                return jsonify({"ok": False,
                                "error": "规则生效范围内没有已启用的设备或服务器"}), 400
            kind, number = picked

        if kind == KIND_SERVER:
            device = store.get_server(number, reveal=True) or {}
            metric_map = {key: {"name": name, "unit": unit} for key, name, unit in SERVER_METRICS}
            online, ping_error = sshmon.ping_host(device.get("ip") or "")
            if online:
                # 实时取一次 CPU / 内存；服务器上没脚本或 SSH 不通时退回最近采样值
                try:
                    probe = sshmon.test_server(device, deploy=False)
                    values = dict(probe.get("values") or {})
                except Exception as exc:
                    live_error = str(exc)
            else:
                live_error = ping_error or "PING 不通"
            if not values:
                cached = store.latest_server_samples([device["id"]]).get(device["id"]) or {}
                for key, item in cached.items():
                    values.setdefault(key, item.get("value"))
        else:
            device = store.get_device(number, reveal=True)
            metrics = [m for m in (device or {}).get("metrics") or [] if (m.get("oid") or "").strip()]

            for metric in metrics:
                key = (metric.get("var_name") or "").strip() or (metric.get("name") or "").strip()
                if key:
                    metric_map[key] = metric

            if metrics:
                settings = service.config.get("monitor", default={}) or {}
                try:
                    client = build_client(device, settings)
                    raw = client.get([m["oid"] for m in metrics])
                    for metric in metrics:
                        key = (metric.get("var_name") or "").strip() or (metric.get("name") or "").strip()
                        if key:
                            values[key] = normalize_value(raw.get(metric["oid"]), metric.get("dtype"))
                except (SnmpError, OSError, ValueError) as exc:
                    online = False
                    live_error = str(exc)

            if not values:
                cached = store.latest_samples([device["id"]]).get(device["id"]) or {}
                for key, item in cached.items():
                    values.setdefault(key, item.get("value"))

        # kind=recover：用「恢复消息模板」渲染一条恢复通知
        recover = str(payload.get("kind") or "").strip() == "recover"
        try:
            content, _primary = service.alert_engine.compose(
                rule, device, values, online, metric_map, recovering=recover, kind=kind)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        urls = (service.config.get("monitor", default={}) or {}).get("webhook") or {}
        level = rule.get("level") or LEVEL_WARNING
        if recover:
            title = "【已恢复】%s（测试）" % (rule.get("name") or "设备告警")
        else:
            title = "【%s】%s（测试）" % (level, rule.get("name") or "设备告警")
        results = []
        for channel in channels:
            notice = ""
            if channel == "feishu" and monitor_feishu.configured(urls):
                # 和真实告警走同一条链路：彩色卡片，严重级别会真的触发官方加急
                ok, error, notice = monitor_feishu.send(
                    urls.get("feishu_app_id"), urls.get("feishu_app_secret"),
                    urls.get("feishu_chat_id"), title, content,
                    level=level, recover=recover,
                    urgent_ids=urls.get("feishu_urgent_ids"),
                )
            else:
                url = str(urls.get(channel) or "").strip()
                ok, error = monitor_webhook.send(channel, url, title, content)
            results.append({
                "kind": channel,
                "name": monitor_webhook.KIND_NAMES.get(channel, channel),
                "ok": bool(ok),
                "error": error or "",
                "notice": notice or "",
            })
        return jsonify({
            "ok": True,
            "kind": "recover" if recover else "alert",
            "title": title,
            "content": content,
            "device": {
                "id": device["id"],
                # 规则两类通用，回显时要让界面知道刚才测的是哪一类
                "ns": KIND_NAMESPACES[kind],
                "ref": "%s:%d" % (KIND_NAMESPACES[kind], int(device["id"])),
                "name": device.get("name") or "",
                "ip": device.get("ip") or "",
            },
            "values": _json_safe(values),
            "online": online,
            "live_error": live_error,
            "results": results,
        })

    @app.delete("/api/monitor/alert-rules/<int:rule_id>")
    @login_required
    def monitor_delete_alert_rule(rule_id: int):
        if service.monitor_store.delete_alert_rule(rule_id):
            service.alert_engine.invalidate()
            return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "规则不存在"}), 404

    # -------------------------------------------------------- 告警记录
    @app.get("/api/monitor/alert-records")
    @login_required
    def monitor_alert_records():
        filters = alert_filters(request.args)
        page = get_int(request.args, "page", 1)
        page_size = get_int(request.args, "page_size", DEFAULT_PAGE_SIZE, maximum=MAX_PAGE_SIZE)
        data = service.monitor_store.query_alert_records(filters, page, page_size)
        for item in data["items"]:
            item["time"] = format_ts(item.get("ts"))
            item["recovered_time"] = format_ts(item.get("recovered_ts"))
            # 处理状态：飞书卡片按钮和网页端「确认」都写这两个字段
            item["acked"] = bool(item.get("ack_ts"))
            item["ack_time"] = format_ts(item.get("ack_ts")) if item.get("ack_ts") else ""
            item["ack_by"] = str(item.get("ack_by") or "")
        summary = {level: 0 for level in LEVELS}
        for level, count in service.monitor_store.count_alert_records_by_level(filters).items():
            if level in summary:
                summary[level] = count
        data["summary"] = summary
        return jsonify({"ok": True, "data": data})

    @app.post("/api/monitor/alert-records/delete")
    @login_required
    def monitor_delete_alert_records():
        payload = request.get_json(silent=True) or {}
        ids = payload.get("ids")
        if not isinstance(ids, list) or not ids:
            return jsonify({"ok": False, "error": "请先勾选要删除的告警"}), 400
        return jsonify({"ok": True, "deleted": service.monitor_store.delete_alert_records_by_ids(ids)})

    @app.post("/api/monitor/alert-records/clear")
    @login_required
    def monitor_clear_alert_records():
        payload = request.get_json(silent=True) or {}
        if payload.get("all"):
            deleted = service.monitor_store.delete_alert_records(now_ts() + 1)
        else:
            days = payload.get("days")
            if days in (None, ""):
                days = 30
            try:
                cut = now_ts() - max(1, int(days)) * 86400
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "天数必须是数字"}), 400
            deleted = service.monitor_store.delete_alert_records(cut)
        return jsonify({"ok": True, "deleted": deleted})

    @app.post("/api/monitor/alert-records/ack")
    @login_required
    def monitor_ack_alert_records():
        """网页端确认处理：记下登录用户，并停掉该故障后续的重复推送。

        请求体两种形式：``{"id": N}`` / ``{"ids": [...]}`` 确认指定记录（行内按钮、
        「确认选中」）；带 ``{"filters": {...}}`` 时按告警记录页当前的筛选条件批量
        确认（「一键确认」，跨页、不必逐条勾选）。
        """
        payload = request.get_json(silent=True) or {}
        who = str(session.get("username") or "").strip() or "运维"
        filters = payload.get("filters")
        if isinstance(filters, dict):
            done = service.monitor_store.ack_alerts(filters, who)
            if not done:
                return jsonify({"ok": False, "error": "当前条件下没有未确认的告警"}), 404
            # 总览第一行的「进行中告警」横幅跟着少几条，别让页面缓存再把它多留一分钟
            page_cache_invalidate("home")
            return jsonify({"ok": True, "acked": done, "by": who})
        targets = ack_targets(payload)
        if not targets:
            return jsonify({"ok": False, "error": "请先勾选要确认的告警"}), 400
        done = 0
        for record_id in targets:
            if service.monitor_store.ack_alert(record_id, who):
                done += 1
        if not done:
            return jsonify({"ok": False, "error": "告警记录已不存在"}), 404
        page_cache_invalidate("home")
        return jsonify({"ok": True, "acked": done, "by": who})

    @app.get("/api/monitor/alert-records/export.csv")
    @login_required
    def monitor_export_alert_records():
        filters = alert_filters(request.args)
        cursor = service.monitor_store.iter_alert_records(filters)

        def generate():
            buffer = io.StringIO()
            writer = csv.writer(buffer)

            def flush():
                data = buffer.getvalue()
                buffer.seek(0)
                buffer.truncate(0)
                return data

            yield "\ufeff"
            writer.writerow(["告警时间", "设备", "级别", "规则", "指标", "数值",
                             "内容", "当前状态", "通知方式", "推送结果", "处理状态",
                             "处理人", "恢复时间"])
            yield flush()
            for row in cursor:
                writer.writerow([
                    format_ts(row["ts"]),
                    row["device_name"],
                    row["level"],
                    row["rule_name"],
                    row["metric_name"],
                    "" if row["value"] is None else row["value"],
                    row["content"],
                    "已恢复" if row["recovered_ts"] else "进行中",
                    row["channel"],
                    "已推送" if row["pushed"] else (row["push_error"] or "未推送"),
                    ("已确认 " + format_ts(row["ack_ts"])) if row["ack_ts"] else "未确认",
                    row["ack_by"] or "",
                    format_ts(row["recovered_ts"]) if row["recovered_ts"] else "",
                ])
                yield flush()

        filename = f"device_alerts_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        return Response(
            generate(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # ------------------------------------------------------------ 清理
    @app.post("/api/monitor/cleanup")
    @login_required
    def monitor_cleanup():
        settings = service.config.get("monitor", default={}) or {}
        result = service.monitor_store.cleanup_samples(
            int(settings.get("retention_raw_days") or 7),
            int(settings.get("retention_min_days") or 30),
            int(settings.get("retention_hour_days") or 365),
        )
        payload = request.get_json(silent=True) or {}
        alerts = 0
        if payload.get("alert_days"):
            cut = now_ts() - get_int(payload, "alert_days", 30, minimum=1, maximum=3650) * 86400
            alerts = service.monitor_store.delete_alert_records(cut)
        result["alerts"] = alerts
        # 清完要立刻看到删完的数字，不能拿缓存里的旧值：ttl=0 强制真算
        result["samples"] = service.monitor_store.sample_stats(ttl=0)
        return jsonify({"ok": True, "result": result})

    # ------------------------------------------------------- 网络访问控制（NAC）
    def _nac():
        """NAC 的数据层；老进程（未重启）里没有这个属性时给出人话提示。"""
        store = getattr(service, "nac_store", None)
        if store is None:
            raise nac.NacError("服务尚未加载网络访问控制模块，请重启程序")
        return store

    def _nac_device_for_ssh(device_id: int) -> tuple:
        """取设备 + 解析出可直接使用的 SSH 凭据。"""
        store = service.monitor_store
        device = store.get_device(int(device_id), reveal=True)
        if not device:
            raise nac.NacError("设备不存在")
        creds = _nac().device_ssh_credentials(device)
        if not creds.get("host"):
            raise nac.NacError("设备地址为空")
        if not (creds.get("username") or "").strip():
            raise nac.NacError("这台设备还没配置 SSH 登录凭据")
        return device, creds

    def _nac_view(item: dict) -> dict:
        """设备列表里只暴露"是否配了凭据"，不把密码发到前端。"""
        return {
            "id": item.get("id"),
            "name": item.get("name") or "",
            "ip": item.get("ip") or "",
            "vendor": item.get("vendor") or "",
            "model": item.get("model") or "",
            "status": item.get("status") or "",
            "enabled": bool(item.get("enabled")),
            "remark": item.get("remark") or "",
            "ssh_enabled": bool(item.get("ssh_enabled")),
            "ssh_port": int(item.get("ssh_port") or 22),
            "ssh_user": item.get("ssh_user") or "",
            "ssh_account_id": int(item.get("ssh_account_id") or 0),
            "ssh_password_set": bool(item.get("ssh_pass_set")),
            "ssh_status": item.get("ssh_status") or "",
            "ssh_last_ts": int(item.get("ssh_last_ts") or 0),
            "ssh_last_error": item.get("ssh_last_error") or "",
            # 分组：MAC 认证里按网络设备分组筛选设备要用到（两级路径）
            "group_id": int(item.get("group_id") or 0),
            "group_parent_id": int(item.get("group_parent_id") or 0),
            "group_name": item.get("group_name") or "",
            "group_path": item.get("group_path") or "",
            "group_root": item.get("group_root") or "",
            "group_root_sort": int(item.get("group_root_sort") or 0),
            "group_sort": int(item.get("group_sort") or 0),
        }

    def _nac_device_ssh_view(item: dict, accounts: dict) -> dict:
        view = _nac_view(item)
        account = accounts.get(view["ssh_account_id"]) if view["ssh_account_id"] else None
        view["ssh_account_name"] = (account or {}).get("name") or ""
        view["ssh_user_effective"] = view["ssh_user"] or (account or {}).get("username") or ""
        view["ssh_ready"] = bool(view["ssh_user_effective"]) and (
            view["ssh_password_set"] or bool((account or {}).get("password_set"))
        )
        return view

    # ------------------------------------------------------- Portal 认证管理
    # 一个 portal 服务器 = 设备 + 用户组，页面上每个选项卡对应一条记录。
    def _portal_view(portal: dict) -> dict:
        """给界面的视图：设备当前名字 / 地址优先，设备被删了也要能显示出来。"""
        item = dict(portal or {})
        device = service.monitor_store.get_device(int(item.get("device_id") or 0),
                                                  reveal=False)
        item["device_exists"] = bool(device)
        item["device_name"] = (device or {}).get("name") or item.get("device_name") or ""
        item["device_ip"] = (device or {}).get("ip") or ""
        item["last_ok"] = bool(item.get("last_ok"))
        return item

    @app.get("/api/nac/portal/servers")
    @login_required
    def nac_portal_servers():
        store = _nac()
        items = [_portal_view(item) for item in store.list_portals()]
        accounts = {a["id"]: a for a in store.list_accounts(reveal=False)}
        devices = [_nac_device_ssh_view(d, accounts)
                   for d in service.monitor_store.list_devices()]
        # 下拉里只留能用 SSH 连的，省得选完才提示"还没配凭据"
        devices = [item for item in devices if item["ssh_enabled"] or item["ssh_ready"]]
        return jsonify({"ok": True, "items": items, "devices": devices,
                        "status": service.nac_portal_status()})

    @app.post("/api/nac/portal/servers")
    @login_required
    def nac_portal_save():
        payload = request.get_json(silent=True) or {}
        device_id = int(payload.get("device_id") or 0)
        device = service.monitor_store.get_device(device_id, reveal=False)
        if not device:
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        try:
            portal_id = _nac().save_portal({
                "device_id": device_id,
                "device_name": device.get("name") or "",
                "user_group": payload.get("user_group") or "system",
            })
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "id": portal_id,
                        "portal": _portal_view(_nac().get_portal(portal_id))})

    @app.delete("/api/nac/portal/servers/<int:portal_id>")
    @login_required
    def nac_portal_delete(portal_id):
        if not _nac().delete_portal(portal_id):
            return jsonify({"ok": False, "error": "portal 服务器不存在"}), 404
        return jsonify({"ok": True})

    @app.get("/api/nac/portal/users")
    @login_required
    def nac_portal_users():
        """一个选项卡的数据：按用户名合并后的行（多 IP / 多 MAC 各自成列表）。

        online 是在线的用户数，online_ips 是在线的 IP 数（页面顶上的「在线设备」）。
        """
        portal_id = int(request.args.get("portal_id") or 0)
        store = _nac()
        portal = store.get_portal(portal_id)
        if not portal:
            return jsonify({"ok": False, "error": "portal 服务器不存在"}), 404
        rows = nac_portal.merge_user_rows(store.portal_users(portal_id))
        names = store.portal_name_map()        # {小写用户名: 姓名}
        for item in rows:
            item["name"] = names.get(str(item.get("username") or "").strip().lower(), "")
        return jsonify({"ok": True, "portal": _portal_view(portal), "items": rows,
                        "count": len(rows),
                        "online": sum(1 for item in rows if item["online"]),
                        "online_ips": nac_portal.count_online_ips(rows)})

    @app.post("/api/nac/portal/users")
    @login_required
    def nac_portal_user_create():
        """在 Portal 服务器对应的设备上建一个本地认证用户。

        命令序列写死在 nac.portal_user_commands 里（前端只能传用户名 / 密码 / 用户组），
        姓名只进「用户名映射」表，不写进设备配置。
        """
        payload = request.get_json(silent=True) or {}
        store = _nac()
        portal = store.get_portal(int(payload.get("portal_id") or 0))
        if not portal:
            return jsonify({"ok": False, "error": "portal 服务器不存在"}), 404
        device_id = int(portal.get("device_id") or 0)
        try:
            device, creds = _nac_device_for_ssh(device_id)
        except nac.NacError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        group = payload.get("user_group") or portal.get("user_group") or "system"
        try:
            result = nac.create_portal_user(creds, payload.get("username"),
                                            payload.get("password"), group)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except nac.NacError as exc:
            store.mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001 - 设备侧异常统一兜住
            store.mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": f"下发命令失败：{exc}"}), 400
        store.mark_device_ssh(device_id, True, "")
        # 姓名顺手记进映射表：设备上建成功与否都不影响这条，回列表就能看到中文名
        mapping = None
        if str(payload.get("name") or "").strip():
            try:
                mapping = store.save_portal_name(payload.get("username"), payload.get("name"))
            except ValueError:
                mapping = None
        return jsonify({"ok": bool(result.get("ok")), "created": bool(result.get("ok")),
                        "existed": bool(result.get("existed")),
                        "output": result.get("output") or "",
                        "errors": result.get("errors") or [],
                        "commands": result.get("commands") or [],
                        "username": result.get("username") or "",
                        "group": result.get("group") or "",
                        "device_name": (device or {}).get("name") or "",
                        "mapping": mapping})

    # ------------------------------------------- Portal 用户名 → 姓名对照表
    @app.get("/api/nac/portal/names")
    @login_required
    def nac_portal_names():
        items = _nac().list_portal_names()
        return jsonify({"ok": True, "items": items, "count": len(items)})

    @app.post("/api/nac/portal/names")
    @login_required
    def nac_portal_name_save():
        """新增/修改一条映射；姓名留空就是删掉这条。"""
        payload = request.get_json(silent=True) or {}
        try:
            item = _nac().save_portal_name(payload.get("username"), payload.get("name"))
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "item": item,
                        "count": len(_nac().list_portal_names())})

    @app.post("/api/nac/portal/names/import")
    @login_required
    def nac_portal_names_import():
        """导入对照表（xlsx / csv）：覆盖同用户名的旧映射，改完立即生效。"""
        upload = request.files.get("file")
        if upload is None or not (upload.filename or "").strip():
            return jsonify({"ok": False, "error": "请先选择一个表格文件"}), 400
        data = upload.read()
        if not data:
            return jsonify({"ok": False, "error": "文件是空的"}), 400
        if len(data) > 8 * 1024 * 1024:
            return jsonify({"ok": False, "error": "文件太大了（最多 8MB）"}), 400
        try:
            parsed = name_map.read_name_pairs(data, upload.filename)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        pairs = parsed["pairs"]
        if not pairs:
            return jsonify({"ok": False, "error": "表格里没读到「用户名 / 姓名」两列"}), 400
        result = _nac().save_portal_names(pairs)
        result.update({"ok": True, "rows": len(pairs), "skipped": parsed["skipped"],
                       "columns": parsed["columns"],
                       "count": len(_nac().list_portal_names())})
        return jsonify(result)

    @app.post("/api/nac/portal/sync")
    @login_required
    def nac_portal_sync():
        """手动同步：带 portal_id 就同步一条，不带就全部同步（可能等十几秒）。"""
        payload = request.get_json(silent=True) or {}
        portal_id = int(payload.get("portal_id") or 0)
        if portal_id and not _nac().get_portal(portal_id):
            return jsonify({"ok": False, "error": "portal 服务器不存在"}), 404
        try:
            result = service.portal_sync(portal_id)
        except nac.NacError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "result": result,
                        "status": service.nac_portal_status()})

    # ------------------------------------------- Portal 行操作（命令模板按钮）
    # 一条操作 = 一个按钮文字 + 一条命令模板；模板里写 {用户名} {IP} {MAC} 这些变量，
    # 点行尾按钮时按这一行的取值渲染，确认后下发到该 Portal 服务器的设备上。
    def _portal_action_items(store) -> list:
        """带上模板内容和缺失标记：模板被删了也要让界面知道该重挂。"""
        templates = {int(item["id"]): item for item in store.list_templates()}
        items = []
        for action in store.list_portal_actions():
            item = dict(action)
            template = templates.get(int(item.get("template_id") or 0))
            item["template_missing"] = template is None
            item["content"] = (template or {}).get("content") or ""
            item["template_name"] = (template or {}).get("name") or item.get("template_name") or ""
            item["variables"] = nac.template_variables(item["content"])
            items.append(item)
        return items

    def _portal_action_values(store, portal: dict, username: str,
                              ip: str, mac: str) -> dict:
        """按当前行算变量取值；IP / MAC 必须是这台设备上这个用户真实的取值。

        不从界面拿现成的值直接拼命令：只认库里这条用户的 IP / MAC 名单，
        免得命令里被塞进别的地址（模板是把值直接插进命令行的）。
        """
        rows = nac_portal.merge_user_rows(store.portal_users(int(portal["id"])))
        row = next((one for one in rows
                    if str(one.get("username") or "") == str(username or "")), None)
        if not row:
            raise ValueError("这个用户已经不在列表里了，先同步一下再点")
        ips, macs = row.get("ips") or [], row.get("macs") or []
        if ip and ip not in ips:
            raise ValueError("这个 IP 不属于该用户，先同步一下再点")
        if mac and mac not in macs:
            raise ValueError("这个 MAC 不属于该用户，先同步一下再点")
        ip_value = ip or (ips[0] if ips else "")
        mac_value = mac or (macs[0] if macs else "")
        device = service.monitor_store.get_device(int(portal.get("device_id") or 0),
                                                  reveal=False) or {}
        name = store.portal_name_map().get(str(username).strip().lower(), "")
        group = str(portal.get("user_group") or "system")
        device_name = device.get("name") or portal.get("device_name") or ""
        device_ip = device.get("ip") or ""
        values = {
            "用户名": str(username), "姓名": name, "IP": ip_value, "MAC": mac_value,
            "用户组": group, "设备": device_name, "设备IP": device_ip,
            # 也认小写英文别名，手写模板时少打几个中文
            "username": str(username), "name": name, "ip": ip_value, "mac": mac_value,
            "group": group, "device": device_name, "device_ip": device_ip,
        }
        return {"values": values, "ip": ip_value, "mac": mac_value, "name": name,
                "device": device, "device_name": device_name, "device_ip": device_ip,
                "group": group}

    @app.get("/api/nac/portal/actions")
    @login_required
    def nac_portal_actions():
        store = _nac()
        return jsonify({
            "ok": True,
            "items": _portal_action_items(store),
            "templates": [{"id": item["id"], "name": item["name"],
                           "kind": item["kind"], "content": item["content"],
                           "variables": nac.template_variables(item["content"])}
                          for item in store.list_templates()],
            "vars": [{"name": name, "label": label}
                     for name, label in nac.PORTAL_ACTION_VARS],
        })

    @app.post("/api/nac/portal/actions")
    @login_required
    def nac_portal_action_save():
        payload = request.get_json(silent=True) or {}
        store = _nac()
        template = store.get_template(int(payload.get("template_id") or 0))
        if not template:
            return jsonify({"ok": False, "error": "命令模板不存在，先建一条再用"}), 400
        try:
            store.save_portal_action({"label": payload.get("label"),
                                      "template_id": int(template["id"]),
                                      "template_name": template["name"]},
                                     int(payload.get("id") or 0) or None)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "items": _portal_action_items(store)})

    @app.delete("/api/nac/portal/actions/<int:action_id>")
    @login_required
    def nac_portal_action_delete(action_id: int):
        store = _nac()
        if not store.delete_portal_action(action_id):
            return jsonify({"ok": False, "error": "这个按钮已经没了"}), 404
        return jsonify({"ok": True, "items": _portal_action_items(store)})

    @app.post("/api/nac/portal/actions/run")
    @login_required
    def nac_portal_action_run():
        """确认后执行：按当前行渲染模板命令，下发到该 Portal 服务器的设备并留一条记录。"""
        payload = request.get_json(silent=True) or {}
        if not payload.get("confirm"):
            return jsonify({"ok": False, "error": "写设备配置前需要确认"}), 400
        store = _nac()
        action = store.get_portal_action(int(payload.get("action_id") or 0))
        if not action:
            return jsonify({"ok": False, "error": "这个按钮已经没了"}), 404
        template = store.get_template(int(action.get("template_id") or 0))
        if not template:
            return jsonify({"ok": False,
                            "error": "按钮引用的命令模板已经删了，请在「操作」里重新挂一个"}), 400
        portal = store.get_portal(int(payload.get("portal_id") or 0))
        if not portal:
            return jsonify({"ok": False, "error": "portal 服务器不存在"}), 404
        try:
            ctx = _portal_action_values(store, portal, payload.get("username"),
                                        payload.get("ip"), payload.get("mac"))
            rendered = nac.render_template(template.get("content"), ctx["values"])
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        lines = [line.strip() for line in rendered.splitlines() if line.strip()]
        if not lines:
            return jsonify({"ok": False, "error": "这条命令模板是空的"}), 400
        device_id = int(portal.get("device_id") or 0)
        try:
            _device, creds = _nac_device_for_ssh(device_id)
            result = nac.execute_commands(creds, lines)
        except nac.NacError as exc:
            store.mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001 - 设备侧异常统一兜住
            store.mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": f"下发命令失败：{exc}"}), 400
        store.mark_device_ssh(device_id, True, "")
        operator = (session.get("username") or session.get("user") or "admin")
        errors = result.get("errors") or []
        record_id = store.add_record({
            "kind": NAC_KIND_OTHER,
            "mac": ctx["mac"], "device_id": device_id,
            "device_name": ctx["device_name"], "device_ip": ctx["device_ip"],
            "template_id": int(template["id"]), "template_name": template["name"],
            "commands": "\n".join(lines), "output": result.get("output") or "",
            "ok": bool(result.get("ok")),
            "error": "；".join(str(item.get("line") or "") for item in errors)[:500],
            "operator": operator,
        })
        # ok 固定为 True：请求本身跑完了；命令有没有报错看 cmd_ok / errors。
        # 前端 api() 见到 ok=false 会当请求失败抛出，那样就把设备回显丢了。
        return jsonify({"ok": True,
                        "cmd_ok": bool(result.get("ok")),
                        "record_id": record_id,
                        "username": ctx["values"]["用户名"],
                        "ip": ctx["ip"], "mac": ctx["mac"],
                        "user_group": ctx["group"],
                        "commands": lines,
                        "output": result.get("output") or "",
                        "errors": errors,
                        "device_name": ctx["device_name"],
                        "device_ip": ctx["device_ip"]})

    @app.get("/api/nac/devices")
    @login_required
    def nac_devices():
        keyword = (request.args.get("q") or "").strip()
        nac_store = _nac()
        accounts = {a["id"]: a for a in nac_store.list_accounts(reveal=False)}
        only_ssh = (request.args.get("ssh") or "") == "1"
        devices = service.monitor_store.list_devices(keyword=keyword)
        items = [_nac_device_ssh_view(item, accounts) for item in devices]
        if only_ssh:
            items = [item for item in items if item["ssh_enabled"] or item["ssh_ready"]]
        return jsonify({"ok": True, "items": items,
                        "accounts": nac_store.list_accounts(reveal=False)})

    @app.post("/api/nac/devices/save")
    @login_required
    def nac_device_save():
        """新增/编辑一台设备的访问控制凭据。

        设备仍然存在设备监控的 devices 表里：地址对得上就复用那条记录，
        对不上就新建一条（默认不加入 SNMP 监控，避免误报离线）。
        """
        payload = request.get_json(silent=True) or {}
        store = service.monitor_store
        ip = str(payload.get("ip") or "").strip()
        name = str(payload.get("name") or "").strip()
        device_id = int(payload.get("id") or 0)
        if not ip:
            return jsonify({"ok": False, "error": "请填写设备地址"}), 400

        fields = {
            "ssh_enabled": 1 if payload.get("ssh_enabled", True) else 0,
            "ssh_port": int(payload.get("ssh_port") or 22),
            "ssh_user": str(payload.get("ssh_user") or "").strip(),
            "ssh_account_id": int(payload.get("ssh_account_id") or 0),
        }
        if payload.get("ssh_pass"):
            fields["ssh_pass"] = str(payload["ssh_pass"])
        if payload.get("remark") is not None:
            fields["remark"] = str(payload.get("remark") or "")

        try:
            if device_id:
                current = store.get_device(device_id, reveal=False)
                if not current:
                    return jsonify({"ok": False, "error": "设备不存在"}), 404
                if name and name != current.get("name"):
                    fields["name"] = name
                if ip != current.get("ip"):
                    fields["ip"] = ip
                store.update_device(device_id, fields)
            else:
                found = [d for d in store.list_devices() if d.get("ip") == ip]
                if found:
                    device_id = int(found[0]["id"])
                    store.update_device(device_id, fields)
                else:
                    fields.update({
                        "name": name or ip,
                        "ip": ip,
                        "port": 161,
                        "enabled": 1 if payload.get("monitor_enabled") else 0,
                    })
                    device_id = store.add_device(fields)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        item = store.get_device(device_id, reveal=False)
        accounts = {a["id"]: a for a in _nac().list_accounts(reveal=False)}
        return jsonify({"ok": True, "device": _nac_device_ssh_view(item, accounts)})

    @app.delete("/api/nac/devices/<int:device_id>")
    @login_required
    def nac_device_delete(device_id: int):
        """删除设备（连同它的 SNMP 指标、告警状态一起清掉）。"""
        if not service.monitor_store.delete_device(device_id):
            return jsonify({"ok": False, "error": "设备不存在"}), 404
        return jsonify({"ok": True})

    @app.post("/api/nac/devices/<int:device_id>/test")
    @login_required
    def nac_device_test(device_id: int):
        """测试 SSH 连接：跑一条只读 `display version`，顺带回填型号。"""
        store = service.monitor_store
        try:
            _device, creds = _nac_device_for_ssh(device_id)
        except nac.NacError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        try:
            result = nac.test_connection(creds)
        except nac.NacError as exc:
            _nac().mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": str(exc), "output": ""})
        except Exception as exc:  # noqa: BLE001 - 设备侧异常五花八门，统一兜住
            _nac().mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": f"连接失败：{exc}", "output": ""})
        _nac().mark_device_ssh(device_id, True, "")
        if result.get("model") and not (store.get_device(device_id, reveal=False) or {}).get("model"):
            try:
                store.update_device(device_id, {"model": result["model"]})
            except ValueError:
                pass
        return jsonify({"ok": True, "output": result.get("output") or "",
                        "model": result.get("model") or "",
                        "device": _nac_view(store.get_device(device_id, reveal=False))})

    @app.post("/api/nac/devices/<int:device_id>/silent-macs")
    @login_required
    def nac_device_silent_macs(device_id: int):
        """跑固定只读命令，读这台设备上还没认证（静默）的终端 MAC。

        命令写死在 nac.SILENT_MAC_COMMANDS 里，前端只能传设备 id，不能传命令。
        """
        try:
            _device, creds = _nac_device_for_ssh(device_id)
        except nac.NacError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        try:
            result = nac.read_silent_macs(creds)
        except nac.NacError as exc:
            _nac().mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001 - 设备侧异常统一兜住
            _nac().mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": f"读取失败：{exc}"}), 400
        _nac().mark_device_ssh(device_id, True, "")
        return jsonify(dict(result, ok=True))

    # ---------------------------------------------------------- SSH 账号库
    @app.get("/api/nac/accounts")
    @login_required
    def nac_accounts():
        return jsonify({"ok": True, "items": _nac().list_accounts(reveal=False)})

    @app.post("/api/nac/accounts")
    @login_required
    def nac_account_save():
        payload = request.get_json(silent=True) or {}
        account_id = int(payload.get("id") or 0) or None
        try:
            saved = _nac().save_account(payload, account_id)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "id": saved,
                        "items": _nac().list_accounts(reveal=False)})

    @app.delete("/api/nac/accounts/<int:account_id>")
    @login_required
    def nac_account_delete(account_id: int):
        if not _nac().delete_account(account_id):
            return jsonify({"ok": False, "error": "账号不存在"}), 404
        return jsonify({"ok": True, "items": _nac().list_accounts(reveal=False)})

    # ------------------------------------------------------- 远程连接（控制台）
    @app.get("/api/nac/sessions")
    @login_required
    def nac_session_list():
        return jsonify({"ok": True, "items": nac.SESSIONS.list()})

    @app.post("/api/nac/sessions")
    @login_required
    def nac_session_open():
        """开一条到设备的 SSH 会话，浏览器之后靠 sid 轮询收发。"""
        payload = request.get_json(silent=True) or {}
        device_id = int(payload.get("device_id") or 0)
        if not device_id:
            return jsonify({"ok": False, "error": "请先选择设备"}), 400
        try:
            device, creds = _nac_device_for_ssh(device_id)
        except nac.NacError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        try:
            info = nac.SESSIONS.open(device, creds)
        except nac.NacError as exc:
            _nac().mark_device_ssh(device_id, False, str(exc))
            return jsonify({"ok": False, "error": str(exc)}), 400
        _nac().mark_device_ssh(device_id, True, "")
        data = nac.SESSIONS.read(info["sid"], 0)
        data["ok"] = True
        data["username"] = info["username"]
        return jsonify(data)

    @app.get("/api/nac/sessions/<sid>/poll")
    @login_required
    def nac_session_poll(sid: str):
        try:
            cursor = int(request.args.get("cursor") or 0)
        except ValueError:
            cursor = 0
        try:
            data = nac.SESSIONS.read(sid, cursor)
        except nac.NacError as exc:
            return jsonify({"ok": False, "error": str(exc), "alive": False}), 404
        data["ok"] = True
        return jsonify(data)

    @app.post("/api/nac/sessions/<sid>/input")
    @login_required
    def nac_session_input(sid: str):
        payload = request.get_json(silent=True) or {}
        text = payload.get("text")
        if text is None:
            text = ""
        try:
            return jsonify(dict(nac.SESSIONS.write(sid, str(text)), ok=True))
        except nac.NacError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    @app.delete("/api/nac/sessions/<sid>")
    @login_required
    def nac_session_close(sid: str):
        return jsonify({"ok": True, "closed": nac.SESSIONS.close(sid)})

    @app.post("/api/nac/sessions/close-all")
    @login_required
    def nac_session_close_all():
        count = len(nac.SESSIONS.list())
        nac.SESSIONS.close_all()
        return jsonify({"ok": True, "closed": count})

    # ------------------------------------------------------------ 命令模板
    # 变量类型：文本 / 整数 / MAC 地址（带下发格式）/ 枚举下拉 / 当前时间 / 设备信息 /
    # TFTP 服务器地址。后四类（MAC、当前时间、设备信息、TFTP 服务器地址）下发时自动填，
    # 界面只填文本、整数、枚举。
    NAC_VAR_TYPES = (
        {"value": "text", "label": "文本"},
        {"value": "int", "label": "整数"},
        {"value": "mac", "label": "MAC 地址"},
        {"value": "enum", "label": "枚举（下拉）"},
        {"value": "time", "label": "当前时间"},
        {"value": "device", "label": "设备信息"},
        {"value": "tftp_server", "label": "TFTP 服务器地址"},
    )

    def _nac_template_payload(payload: dict) -> dict:
        """把前端提交的模板整理成数据层要的形状，并做一次校验。

        校验重点：模板里出现的每个 `{变量}` 都必须有定义 —— 否则执行时才报
        "变量没有赋值"，那会儿已经在设备跟前了，不如保存时就拦住。
        """
        variables = payload.get("variables")
        if variables is None:
            variables = []
        if not isinstance(variables, list):
            raise ValueError("变量定义必须是列表")
        clean = []
        for item in variables:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                raise ValueError("变量名不能为空")
            # 变量名允许中文：Portal 行操作用的就是 {用户名} {IP} {MAC} 这一套
            if not re.fullmatch(r"[^\W\d]\w*", name):
                raise ValueError(f"变量名只能用字母、数字、下划线或汉字，且不能以数字开头：{name}")
            var_type = str(item.get("type") or "text")
            if var_type not in [option["value"] for option in NAC_VAR_TYPES]:
                var_type = "text"
            fmt = str(item.get("format") or nac.DEFAULT_MAC_FORMAT)
            if fmt not in nac.MAC_FORMATS:
                fmt = nac.DEFAULT_MAC_FORMAT
            # 时间变量的 strftime 格式：只收单行、别太长（运行时写坏了会退回默认格式）
            time_format = str(item.get("time_format")
                              or nac.DEFAULT_TIME_FORMAT).strip() or nac.DEFAULT_TIME_FORMAT
            if len(time_format) > 60 or any(ch in time_format for ch in "\r\n\t"):
                raise ValueError("变量 {} 的时间格式只能写一行、且不超过 60 个字符".format(name))
            # 设备变量取设备上的哪个字段
            device_field = str(item.get("device_field") or "name").strip() or "name"
            if device_field not in nac.DEVICE_VALUE_KEYS:
                device_field = "name"
            options = item.get("options")
            if isinstance(options, str):
                options = [part.strip() for part in options.split(",") if part.strip()]
            # 自动填的变量（MAC / 时间 / 设备信息 / TFTP 服务器地址）不需要界面输值
            auto_filled = var_type in ("mac", "time", "device", "tftp_server")
            clean.append({
                "name": name,
                "label": str(item.get("label") or name),
                "type": var_type,
                "format": fmt,
                "time_format": time_format,
                "device_field": device_field,
                "options": options if isinstance(options, list) else [],
                "mac_var": bool(item.get("mac_var")) or var_type == "mac",
                "required": bool(item.get("required", True)) and not auto_filled,
            })
        content = str(payload.get("content") or "")
        declared = {item["name"] for item in clean}
        # Portal 行操作会在点按钮时按当前行填这几个变量，所以模板里用到它们不必再定义一遍
        portal_vars = {name for name, _label in nac.PORTAL_ACTION_VARS}
        portal_vars |= {"username", "name", "ip", "mac", "group", "device", "device_ip"}
        missing = sorted(set(nac.template_variables(content)) - declared - portal_vars)
        if missing:
            raise ValueError("模板里用到但没定义的变量：" + "、".join(missing))
        # 「保存输出结果」的目录/文件名也吃同一套 {变量}，校验一并做在这儿；
        # 只有勾上了才校验 —— 没勾时留着的路径不拦，方便以后改主意再启用
        save_output = bool(payload.get("save_output"))
        save_dir = str(payload.get("save_dir") or "").strip()
        save_name = str(payload.get("save_name") or "").strip()
        if save_output:
            nac_output.validate_templates(save_dir, save_name, declared)
        return {
            "name": str(payload.get("name") or "").strip(),
            "kind": payload.get("kind"),
            "content": content,
            "remark": payload.get("remark"),
            "variables": clean,
            "save_output": save_output,
            "save_dir": save_dir,
            "save_name": save_name,
        }

    @app.get("/api/nac/templates")
    @login_required
    def nac_templates():
        return jsonify({
            "ok": True,
            "items": _nac().list_templates(),
            "kinds": [{"value": key, "label": label}
                      for key, label in NAC_KIND_LABELS.items()],
            "var_types": list(NAC_VAR_TYPES),
            "mac_formats": [{"value": key, "label": nac.MAC_LABELS[key]}
                            for key in nac.MAC_FORMATS],
            "default_format": nac.DEFAULT_MAC_FORMAT,
            # 时间变量的格式候选（值就是 strftime 格式，标签带上示例好认）
            "time_formats": [{"value": key, "label": key + "  如 " + sample}
                             for key, sample in nac.TIME_FORMATS],
            "default_time_format": nac.DEFAULT_TIME_FORMAT,
            # 设备变量能取哪些设备字段
            "device_fields": [{"value": key, "label": label}
                              for key, label in nac.DEVICE_VALUE_FIELDS],
            # 相对输出目录最终落在哪：界面提示里要说清楚，省得用户猜
            "default_save_root": nac_output.default_root(_nac().db.path),
        })

    @app.post("/api/nac/templates/save")
    @login_required
    def nac_template_save():
        payload = request.get_json(silent=True) or {}
        store = _nac()
        try:
            fields = _nac_template_payload(payload)
            template_id = int(payload.get("id") or 0) or None
            # 名称唯一约束在库里，这里先给出人话提示
            for item in store.list_templates():
                if item["name"] == fields["name"] and int(item["id"]) != int(template_id or 0):
                    return jsonify({"ok": False,
                                    "error": f"已经有同名模板：{fields['name']}"}), 400
            saved = store.save_template(fields, template_id)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "id": saved, "items": store.list_templates()})

    @app.delete("/api/nac/templates/<int:template_id>")
    @login_required
    def nac_template_delete(template_id: int):
        store = _nac()
        if not store.delete_template(template_id):
            return jsonify({"ok": False,
                            "error": "内置模板不能删除，可以复制一份再改"}), 400
        return jsonify({"ok": True, "items": store.list_templates()})

    @app.get("/api/nac/templates/export")
    @login_required
    def nac_templates_export():
        items = [{"name": item["name"], "kind": item["kind"], "content": item["content"],
                  "variables": item["variables"], "remark": item["remark"],
                  "save_output": item["save_output"], "save_dir": item["save_dir"],
                  "save_name": item["save_name"]}
                 for item in _nac().list_templates()]
        text = json.dumps({"app": "NMpro", "type": "nac-templates", "version": 1,
                           "items": items}, ensure_ascii=False, indent=2)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        return Response(text, mimetype="application/json", headers={
            "Content-Disposition": f'attachment; filename="nac-templates-{stamp}.json"'})

    @app.post("/api/nac/templates/import")
    @login_required
    def nac_templates_import():
        payload = request.get_json(silent=True) or {}
        text = payload.get("text")
        if not text:
            return jsonify({"ok": False, "error": "没有拿到 JSON 内容"}), 400
        try:
            data = json.loads(text)
        except ValueError as exc:
            return jsonify({"ok": False, "error": f"JSON 解析失败：{exc}"}), 400
        raw_items = data.get("items") if isinstance(data, dict) else data
        if not isinstance(raw_items, list):
            return jsonify({"ok": False,
                            "error": 'JSON 结构不对，期望 {"items": [...]}'}), 400
        store = _nac()
        existing = {item["name"]: item for item in store.list_templates()}
        overwrite = bool(payload.get("overwrite"))
        added, updated, skipped = 0, 0, []
        for raw in raw_items:
            if not isinstance(raw, dict):
                continue
            try:
                fields = _nac_template_payload(raw)
            except ValueError as exc:
                skipped.append(f"{raw.get('name') or '未命名'}：{exc}")
                continue
            if not fields["name"]:
                skipped.append("有模板没写名字，已跳过")
                continue
            current = existing.get(fields["name"])
            if current and current["builtin"]:
                skipped.append(f"{fields['name']}：与内置模板重名")
                continue
            target = current["id"] if (current and overwrite) else None
            store.save_template(fields, target)
            if target:
                updated += 1
            else:
                added += 1
        return jsonify({"ok": True, "added": added, "updated": updated,
                        "skipped": skipped, "items": store.list_templates()})

    # --------------------------------------------------- 下发执行（MAC 认证）
    # 渲染与下发都在 nac_plan 里，预览、手工下发、定时任务共用同一份实现
    def _nac_build_plan(payload: dict) -> dict:
        """按模板渲染出命令清单（Web 层只负责把 TFTP 绑定地址递进去）。"""
        return nac_plan.build_plan(_nac(), service.monitor_store, payload,
                                   tftp_bind=str(service.tftp_settings().get("bind_ip") or ""))

    @app.post("/api/nac/preview")
    @login_required
    def nac_preview():
        payload = request.get_json(silent=True) or {}
        try:
            plan = _nac_build_plan(payload)
        except (nac.NacError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify(dict(ok=True, **nac_plan.plan_view(plan)))

    @app.post("/api/nac/execute")
    @login_required
    def nac_execute():
        """真正把命令写到设备上：逐台执行、逐台入库，最后一并汇报。"""
        payload = request.get_json(silent=True) or {}
        if not payload.get("confirm"):
            return jsonify({"ok": False, "error": "写设备配置前需要确认"}), 400
        try:
            plan = _nac_build_plan(payload)
        except (nac.NacError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        operator = (session.get("username") or session.get("user") or "admin")
        outcome = nac_plan.execute_plan(_nac(), plan, operator=operator)
        return jsonify({"ok": True, **outcome,
                        "mac": plan["mac"], "template_name": plan["template"]["name"],
                        "commands": plan["commands"]})

    # ------------------------------------------------------------ 定时任务
    def _nac_task_payload(payload: dict, current: dict | None = None) -> dict:
        """把界面交来的任务字段夹成"能落库、能调度"的一份。

        计划字段交给 nac_tasks.normalize_task（周期、时间、星期都在那儿校验），
        这里只管模板/设备这类要查库的东西。
        """
        try:
            data = nac_tasks.normalize_task(payload, current)
        except nac.NacError as exc:
            raise ValueError(str(exc)) from exc
        store = _nac()
        template = store.get_template(int(payload.get("template_id")
                                          or (current or {}).get("template_id") or 0))
        if not template:
            raise ValueError("请选择一个命令模板")
        device_ids = []
        for raw in payload.get("device_ids", (current or {}).get("device_ids") or []):
            try:
                device_ids.append(int(raw))
            except (TypeError, ValueError):
                continue
        device_ids = sorted(set(device_ids))
        if not device_ids:
            raise ValueError("请至少选择一台要下发的设备")
        missing = [item for item in device_ids
                   if not service.monitor_store.get_device(item, reveal=False)]
        if missing:
            # 设备被删了还留着定时任务，往后每轮都会白跑一趟再报错，不如现在就拦住
            raise ValueError("有 %d 台设备已经不在设备列表里了，请重新选择" % len(missing))
        raw_values = payload.get("values", (current or {}).get("var_values") or {})
        values = {}
        if isinstance(raw_values, dict):
            # 只留标量：手填变量的值都是字符串 / 数字，别把嵌套结构塞进库里
            values = {str(key): value for key, value in raw_values.items()
                      if isinstance(value, (str, int, float)) and str(value).strip() != ""}
        data.update({
            "template_id": int(template["id"]),
            "template_name": template["name"],
            "device_ids": device_ids,
            "var_values": values,
        })
        return data

    @app.get("/api/nac/tasks")
    @login_required
    def nac_tasks_list():
        items = [nac_tasks.task_view(item) for item in _nac().list_tasks()]
        return jsonify({"ok": True, "items": items,
                        "status": service.nac_task_status(),
                        "freqs": [{"value": key, "label": nac_tasks.FREQ_LABELS[key]}
                                  for key in nac_tasks.FREQS],
                        "weekdays": [{"value": index + 1, "label": label}
                                     for index, label in enumerate(nac_tasks.WEEKDAY_NAMES)]})

    @app.post("/api/nac/tasks")
    @login_required
    def nac_task_save():
        payload = request.get_json(silent=True) or {}
        store = _nac()
        task_id = int(payload.get("id") or 0)
        current = store.get_task(task_id) if task_id else None
        if task_id and not current:
            return jsonify({"ok": False, "error": "任务不存在"}), 404
        try:
            data = _nac_task_payload(payload, current)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        saved = store.save_task(data, task_id)
        # 计划一变，下次执行时间就得重算；停用的任务清成 0，启用时调度线程会重排
        task = store.get_task(saved)
        store.save_task_schedule(saved, nac_tasks.next_run_ts(task) if task.get("enabled")
                                 else 0)
        return jsonify({"ok": True, "id": saved,
                        "items": [nac_tasks.task_view(item)
                                  for item in store.list_tasks()]})

    @app.post("/api/nac/tasks/<int:task_id>/toggle")
    @login_required
    def nac_task_toggle(task_id: int):
        store = _nac()
        task = store.get_task(task_id)
        if not task:
            return jsonify({"ok": False, "error": "任务不存在"}), 404
        enabled = 0 if task.get("enabled") else 1
        if enabled and str(task.get("freq") or "") == "once" \
                and not nac_tasks.next_run_ts(task):
            # 一次性任务跑完就自动停用了，执行时刻也过去了；再启用也不会有下一次，
            # 与其亮着绿灯什么都不做，不如让用户去编辑里重新选个时间
            return jsonify({"ok": False,
                            "error": "这是一次性的任务，执行时刻已过；请编辑任务重新选一个时间"}), 400
        store.save_task({"enabled": enabled}, task_id)
        task = store.get_task(task_id)
        store.save_task_schedule(task_id, nac_tasks.next_run_ts(task) if enabled else 0)
        return jsonify({"ok": True,
                        "items": [nac_tasks.task_view(item)
                                  for item in store.list_tasks()]})

    @app.post("/api/nac/tasks/<int:task_id>/run")
    @login_required
    def nac_task_run(task_id: int):
        """立即执行一次（跟到点自动跑同一份逻辑），结果直接回给界面。

        调度线程没起来（比如服务刚启、监控没开）时也照样能手工跑：
        临时建一个执行器即可，反正渲染与下发都在 nac_plan 里。
        """
        store = _nac()
        task = store.get_task(task_id)
        if not task:
            return jsonify({"ok": False, "error": "任务不存在"}), 404
        operator = (session.get("username") or session.get("user") or "admin")
        runner = service.nac_tasks
        temp = None
        if runner is None:
            temp = nac_tasks.NacTaskRunner(store, service.monitor_store, service.config,
                                           logger=service._monitor_log)
            temp.pusher.start()
        try:
            result = (runner or temp).run_task(task, operator=operator + "（手工）")
        finally:
            if temp is not None:
                temp.pusher.stop()
        return jsonify({"ok": True, **result,
                        "items": [nac_tasks.task_view(item)
                                  for item in store.list_tasks()]})

    @app.delete("/api/nac/tasks/<int:task_id>")
    @login_required
    def nac_task_delete(task_id: int):
        store = _nac()
        if not store.delete_task(task_id):
            return jsonify({"ok": False, "error": "任务不存在"}), 404
        return jsonify({"ok": True,
                        "items": [nac_tasks.task_view(item)
                                  for item in store.list_tasks()]})

    # ------------------------------------------------------------ 信息通知
    def _notify_targets(kind: str) -> list:
        """「指定设备」的选择列表：只列启用中的设备，状态一并带上给界面显示。

        引用带命名空间（``net:3`` / ``server:2``）：两类设备的自增 id 会重复，
        光靠 id 分不清是哪一类。
        """
        ns = notify_tasks.KIND_NAMESPACES.get(norm_kind(kind), notify_tasks.NS_NET)
        source = (service.monitor_store.list_servers() if norm_kind(kind) == KIND_SERVER
                  else service.monitor_store.list_devices())
        items = []
        for item in source:
            if not item.get("enabled"):
                continue
            device_id = int(item.get("id") or 0)
            items.append({
                "id": device_id,
                "ns": ns,
                "ref": "%s:%d" % (ns, device_id),
                "name": item.get("name") or item.get("ip") or "",
                "ip": item.get("ip") or "",
                "group": item.get("group_path") or item.get("group_name") or "",
                "status": item.get("status") or "",
            })
        return items

    def _notify_metric_vars(ns: str) -> list:
        """某个命名空间下可用的指标变量（网络设备按设备上配过的变量名去重）。"""
        items = []
        if ns == notify_tasks.NS_SERVER:
            for key, label, unit in SERVER_METRICS:
                items.append({"value": "{server.%s}" % key,
                              "label": "服务器指标 · %s（%s）" % (label, unit)})
            return items
        seen = set()
        for device in service.monitor_store.list_devices():
            for metric in device.get("metrics") or []:
                name = str(metric.get("var_name") or metric.get("name") or "").strip()
                if not name or name in seen:
                    continue
                seen.add(name)
                unit = str(metric.get("unit") or "").strip()
                items.append({
                    "value": "{net.%s}" % name,
                    "label": "网络设备指标 · " + (metric.get("name") or name) +
                             ("（%s）" % unit if unit else ""),
                })
        items.sort(key=lambda entry: entry["label"])
        return items

    def _notify_variables() -> dict:
        """变量面板的数据：整条通用变量 + 两套命名空间（net. / server.）的变量。

        一条通知同时覆盖两类设备，所以两套变量都摆出来：汇总变量（``{net.total}``）
        和指标变量（``{server.cpu}``）都能直接插进模板。
        """
        panel = {
            "common": [{"value": "{%s}" % name, "label": label}
                       for name, label in notify_tasks.TPL_VARS],
            "line": [{"value": "{%s}" % name, "label": label}
                     for name, label in notify_tasks.LINE_VARS],
            "namespaces": [],
        }
        for ns in notify_tasks.NAMESPACES:
            label = notify_tasks.NS_LABELS[ns]
            panel["namespaces"].append({
                "ns": ns,
                "label": label,
                "sum": [{"value": "{%s.%s}" % (ns, name),
                         "label": "%s · %s" % (label, text)}
                        for name, text in notify_tasks.SUM_VARS],
                "metrics": _notify_metric_vars(ns),
            })
        return panel

    def _notify_task_payload(payload: dict, current: dict | None = None,
                             preview: bool = False) -> dict:
        """把界面交来的任务夹成"能落库、能调度"的一份。

        周期 / 时间 / 星期 / 范围都在 notify_tasks.normalize_task 里校验；预览时
        允许任务还没起名、还没选通道，这里补个占位省得挡住预览。
        """
        data = dict(payload or {})
        if preview:
            if not str(data.get("name") or "").strip():
                data["name"] = (current or {}).get("name") or "预览"
            if not notify_tasks.parse_channels(
                    data.get("channels", (current or {}).get("channels"))):
                data["channels"] = notify_tasks.CHANNELS[0]
        return notify_tasks.normalize_task(data, current)

    def _notify_payload_meta() -> dict:
        return {
            "scopes": [{"value": key, "label": notify_tasks.SCOPE_LABELS[key]}
                       for key in notify_tasks.SCOPES],
            "freqs": [{"value": key, "label": notify_tasks.FREQ_LABELS[key]}
                      for key in notify_tasks.FREQS],
            "weekdays": [{"value": index + 1, "label": label}
                         for index, label in enumerate(nac_tasks.WEEKDAY_NAMES)],
            "channels": [{"value": key, "label": notify_tasks.CHANNEL_LABELS[key]}
                         for key in notify_tasks.CHANNELS],
            # 变量命名空间：网络设备 / 服务器各一套，界面上给勾选区与变量分组用
            "namespaces": [{"value": ns, "label": notify_tasks.NS_LABELS[ns]}
                           for ns in notify_tasks.NAMESPACES],
            # 新建任务的模板初值：给一份能直接跑的样例，用户改成自己的就行
            "defaults": {
                "title_tpl": notify_tasks.DEFAULT_TITLE,
                "body_tpl": notify_tasks.DEFAULT_BODY,
                "line_tpl": notify_tasks.DEFAULT_LINE,
            },
        }

    def _notify_items(store) -> list:
        return [notify_tasks.task_view(item) for item in store.list_tasks()]

    # ------------------------------------------------ 信息通知：总览卡片图片
    # 推送时把勾选的卡片现画成 PNG。页面是 CSS/SVG 拼的，服务端这边用 Pillow
    # 重画一遍（见 card_image.py），所以定时任务不需要有人开着浏览器。
    NOTIFY_CARD_LABELS = {
        "sys": "系统运行状况", "kpi": "关键指标", "srv": "服务器监控",
        "dev": "网络设备监控", "audit": "URL 审计",
        "listener": "正在监听的日志实例", "alerts": "告警信息",
        "daily": "每日非法记录趋势",
    }
    NOTIFY_IMAGE_DIR = os.path.join(service.data_dir, "notify_images")
    NOTIFY_IMAGE_KEEP = 200

    def _notify_layout() -> dict:
        return normalize_home_layout(service.config.get("home", default={}) or {})

    def _notify_card_choices() -> list:
        """可选卡片清单：按总览上的位置排，总览里隐藏的卡片不给选。"""
        layout = _notify_layout()
        names = layout.get("names") or {}
        geom = layout.get("geom") or {}
        hidden = set(layout.get("hidden") or [])
        items = []
        for cid in HOME_CARD_IDS:
            if cid in hidden:
                continue
            items.append({
                "id": cid, "kind": "builtin",
                "title": names.get(cid) or NOTIFY_CARD_LABELS.get(cid, cid),
                "subtitle": "",
            })
        for card in layout.get("cards") or []:
            cid = card.get("id")
            if not cid or cid in hidden:
                continue
            items.append({
                "id": cid, "kind": "custom",
                "title": card.get("title") or ("%s 监控" % (card.get("deviceName") or "自定义")),
                "subtitle": "%s · 近 %d 小时" % (card.get("deviceName") or "设备",
                                                int(card.get("hours") or 24)),
            })

        def _pos(item):
            box = geom.get(item["id"]) or {}
            return (box.get("y", 9999), box.get("x", 9999))

        items.sort(key=_pos)
        return items

    def _notify_scaled_series(store, device_id: int, metric_id: int, rows: list,
                              fallback_unit: str) -> tuple:
        """网络设备的采样值先按单位配置换算成展示值，再拿去出图。

        曲线接口（``/api/monitor/devices/<id>/series``）下发的是换算后的值；
        出图要是不换算，B/s 的流量会被原样标成 MB/s，跟网页差 1048576 倍。
        """
        try:
            config = next((m for m in store.list_device_metrics(device_id)
                           if int(m.get("id") or 0) == int(metric_id)), None)
        except Exception:
            config = None
        if not config:
            return rows, fallback_unit
        unit = (config.get("unit") or "").strip() or fallback_unit
        factor = units.conversion_factor(config.get("unit_from"), unit)
        if not factor or factor == 1.0:
            return rows, unit
        return [dict(row, value=float(row["value"] or 0) * factor) for row in rows], unit

    def _notify_last_value(rows: list):
        """真实最新一条采样值（不是抽稀末点），坏行给 None。"""
        try:
            return float(rows[-1]["value"])
        except (IndexError, KeyError, TypeError, ValueError):
            return None

    def _notify_custom_card(card: dict) -> dict:
        """自定义卡片出图用的数据：每个指标的当前值 + 抽稀后的曲线。"""
        store = service.monitor_store
        hours = int(card.get("hours") or 24)
        end_ts = int(now_ts())
        start_ts = end_ts - hours * 3600
        is_server = card.get("kind") == "server"
        device_id = int(card.get("deviceId") or 0)
        metrics, series = [], []
        colors = ["#2563eb", "#7c3aed", "#0ea5e9", "#f59e0b", "#16a34a"]
        for index, metric in enumerate((card.get("metrics") or [])[:5]):
            rows: list = []
            unit = metric.get("unit") or ""
            name = metric.get("name") or metric.get("key") or "--"
            try:
                if is_server:
                    rows = store.server_series(device_id, metric["key"], start_ts, end_ts)
                else:
                    metric_id = int(metric.get("id") or 0)
                    rows, unit = _notify_scaled_series(
                        store, device_id, metric_id,
                        store.series(device_id, metric_id, start_ts, end_ts, None), unit)
            except Exception:
                rows = []
            points, plotted = [], []
            # 抽稀点数跟网页自定义卡片一致（180），曲线形状才对得上
            for row in thin_rows(rows, 180):
                try:
                    value = float(row["value"])
                except (KeyError, TypeError, ValueError):
                    continue
                points.append(value)
                plotted.append({"ts": int(row.get("ts") or 0), "value": round(value, 2)})
            # 当前值取真正最新的一条：抽稀只留等间隔点，末点会落后于「现在」
            latest = _notify_last_value(rows)
            if latest is None and points:
                latest = points[-1]
            metrics.append({"name": name, "value": latest, "unit": unit,
                            "points": points})
            # 出图要用带时间戳的曲线 + 颜色，跟网页自定义卡片一致（5 条封顶）
            series.append({"name": name, "unit": unit, "value": latest,
                           "color": colors[index % len(colors)], "points": plotted})
        return {
            "subtitle": "%s · 近 %d 小时" % (card.get("deviceName") or "设备", hours),
            "device": card.get("deviceName") or "",
            "hours": hours,
            "series": series,
            "metrics": metrics,
        }

    def _notify_card_payload() -> dict:
        """首页那一包数据 + 自定义卡片的曲线；走页面同一份缓存，推送不会另算一遍。"""
        payload = dict(page_cache_serve(
            ("home", 14, 5, today_start_ts()),
            lambda: home_summary_payload(14, 5), ttl=HOME_CACHE_TTL,
            empty=lambda: home_summary_payload(14, 5, fast=True)) or {})
        custom_map = {}
        for card in _notify_layout().get("cards") or []:
            try:
                custom_map[card["id"]] = _notify_custom_card(card)
            except Exception:
                custom_map[card["id"]] = {
                    "subtitle": card.get("deviceName") or "", "metrics": []}
        payload["custom_map"] = custom_map
        return payload

    def _notify_render_cards(card_ids) -> tuple[list, str]:
        if not card_image.available():
            return [], "服务器上没有 Pillow，暂时只能推送文字（装完依赖后重启服务）"
        titles = {item["id"]: item["title"] for item in _notify_card_choices()}
        payload = _notify_card_payload()
        stamp = time.strftime("%Y-%m-%d %H:%M")
        images = []
        for cid in card_ids:
            title = titles.get(cid) or NOTIFY_CARD_LABELS.get(cid) or cid
            png = card_image.render_card(cid, title, payload, stamp)
            if png:
                images.append({"id": cid, "title": title, "png": png})
        return images, ""

    def _notify_base_url() -> str:
        """给群消息里的图片链接用的本机地址（群客户端要在内网能打开）。

        直接复用启动器「内网访问」那个地址：HTTPS 开着就是 https + 证书端口，
        多处各算一套容易出现协议/端口对不上。
        """
        try:
            url = service.lan_web_url()
        except Exception:
            url = ""
        if url:
            return url.rstrip("/")
        # 只监听回环时内网本来也打不开，链接先给本机地址，本地预览仍可用
        return "http://127.0.0.1:%d" % int((service.config.get("web") or {}).get("port") or 8080)

    def _prune_notify_images() -> None:
        try:
            files = [os.path.join(NOTIFY_IMAGE_DIR, name)
                     for name in os.listdir(NOTIFY_IMAGE_DIR)]
        except OSError:
            return
        files.sort(key=lambda path: os.path.getmtime(path), reverse=True)
        for path in files[NOTIFY_IMAGE_KEEP:]:
            try:
                os.remove(path)
            except OSError:
                pass

    def build_notify_images(task: dict) -> list:
        """推送那一刻调用：把任务勾选的卡片画成 PNG，落盘并补上可访问地址。"""
        cards = notify_tasks.parse_cards(task.get("cards") or [])
        if not cards:
            return []
        images, error = _notify_render_cards(cards)
        if not images:
            service.monitor_log("通知卡片没画出来：%s" % (error or "没有可用数据"))
            return []
        os.makedirs(NOTIFY_IMAGE_DIR, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        base = _notify_base_url()
        for index, item in enumerate(images):
            safe = re.sub(r"[^A-Za-z0-9_-]", "", item["id"]) or "card"
            name = "cards-%s-%02d-%s.png" % (stamp, index, safe)
            try:
                with open(os.path.join(NOTIFY_IMAGE_DIR, name), "wb") as handle:
                    handle.write(item["png"])
            except OSError:
                continue
            item["url"] = "%s/notify/image/%s" % (base, name)
        _prune_notify_images()
        return images

    # 监控线程由 service 起停，Web 层只把"怎么出图"挂上去
    service.notify_image_provider = build_notify_images
    if service.notify_tasks is not None:
        service.notify_tasks.image_provider = build_notify_images

    @app.get("/api/monitor/notify-cards")
    @login_required
    def notify_cards():
        return jsonify({"ok": True, "items": _notify_card_choices(),
                        "images": card_image.available()})

    @app.post("/api/monitor/notify-cards/preview")
    @login_required
    def notify_cards_preview():
        """编辑任务时点「预览」：直接回 base64，前端塞进 <img> 就行。"""
        payload = request.get_json(silent=True) or {}
        cards = notify_tasks.parse_cards(payload.get("cards") or [])
        if not cards:
            return jsonify({"ok": False, "error": "先勾选至少一张卡片"}), 400
        images, error = _notify_render_cards(cards)
        if error:
            return jsonify({"ok": False, "error": error}), 400
        return jsonify({"ok": True, "items": [
            {"id": item["id"], "title": item["title"],
             "data": "data:image/png;base64," + base64.b64encode(item["png"]).decode("ascii")}
            for item in images]})

    @app.get("/notify/image/<name>")
    def notify_image(name: str):
        """群里的卡片图：文件名本身是时间戳+卡片 id，不需要登录即可查看。"""
        if not re.match(r"^cards-\d{8}-\d{6}-\d{2}-[A-Za-z0-9_-]{1,40}\.png$", name):
            return jsonify({"ok": False, "error": "not found"}), 404
        if not os.path.isfile(os.path.join(NOTIFY_IMAGE_DIR, name)):
            return jsonify({"ok": False, "error": "not found"}), 404
        return send_from_directory(NOTIFY_IMAGE_DIR, name, mimetype="image/png")

    @app.get("/api/monitor/notify-tasks")
    @login_required
    def notify_tasks_list():
        store = service.notify_store
        return jsonify({"ok": True,
                        "items": _notify_items(store),
                        "status": service.notify_task_status(),
                        "devices": _notify_targets(KIND_DEVICE),
                        "servers": _notify_targets(KIND_SERVER),
                        "variables": _notify_variables(),
                        **_notify_payload_meta()})

    @app.get("/api/monitor/notify-variables")
    @login_required
    def notify_variables():
        return jsonify({"ok": True, **_notify_variables()})

    @app.post("/api/monitor/notify-tasks/preview")
    @login_required
    def notify_task_preview():
        """只渲染不发送：编辑框右边的预览，跟真发出去的内容是同一份渲染结果。"""
        payload = request.get_json(silent=True) or {}
        store = service.notify_store
        task_id = int(payload.get("id") or 0)
        current = store.get_task(task_id) if task_id else None
        try:
            data = _notify_task_payload(payload, current, preview=True)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        try:
            message = notify_tasks.render_message(service.monitor_store, data)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"ok": False, "error": "渲染失败：%s" % exc}), 400
        return jsonify({"ok": True, **message})

    @app.post("/api/monitor/notify-tasks")
    @login_required
    def notify_task_save():
        payload = request.get_json(silent=True) or {}
        store = service.notify_store
        task_id = int(payload.get("id") or 0)
        current = store.get_task(task_id) if task_id else None
        if task_id and not current:
            return jsonify({"ok": False, "error": "任务不存在"}), 404
        try:
            data = _notify_task_payload(payload, current)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        saved = store.save_task(data, task_id)
        # 计划一变下次推送时间就得重算；停用的清成 0，重新启用时调度线程会排上
        task = store.get_task(saved)
        store.save_task_schedule(saved, notify_tasks.next_run_ts(task)
                                 if task.get("enabled") else 0)
        return jsonify({"ok": True, "id": saved, "items": _notify_items(store),
                        "status": service.notify_task_status()})

    @app.post("/api/monitor/notify-tasks/<int:task_id>/toggle")
    @login_required
    def notify_task_toggle(task_id: int):
        store = service.notify_store
        task = store.get_task(task_id)
        if not task:
            return jsonify({"ok": False, "error": "任务不存在"}), 404
        enabled = 0 if task.get("enabled") else 1
        store.save_task({"enabled": enabled}, task_id)
        task = store.get_task(task_id)
        store.save_task_schedule(task_id, notify_tasks.next_run_ts(task) if enabled else 0)
        return jsonify({"ok": True, "items": _notify_items(store),
                        "status": service.notify_task_status()})

    @app.post("/api/monitor/notify-tasks/<int:task_id>/run")
    @login_required
    def notify_task_run(task_id: int):
        """立即推送一次（跟到点自动推是同一份逻辑），结果直接回给界面。

        调度线程没起来时（比如监控没开）也照样能手工推：直接渲染发送即可。
        """
        store = service.notify_store
        task = store.get_task(task_id)
        if not task:
            return jsonify({"ok": False, "error": "任务不存在"}), 404
        runner = service.notify_tasks
        if runner is not None and runner.is_alive():
            result = runner.run_task(task)
        else:
            # store 是通知任务库（回写 last_*），monitor_store 只用来渲染数据
            result = notify_tasks.send_task(service.monitor_store, service.config, task,
                                            logger=service._monitor_log,
                                            image_provider=build_notify_images,
                                            task_store=store)
        return jsonify({"ok": True, **result, "items": _notify_items(store),
                        "status": service.notify_task_status()})

    @app.delete("/api/monitor/notify-tasks/<int:task_id>")
    @login_required
    def notify_task_delete(task_id: int):
        store = service.notify_store
        if not store.delete_task(task_id):
            return jsonify({"ok": False, "error": "任务不存在"}), 404
        return jsonify({"ok": True, "items": _notify_items(store),
                        "status": service.notify_task_status()})

    # ------------------------------------------------------------ 执行记录
    @app.get("/api/nac/records")
    @login_required
    def nac_records():
        data = _nac().list_records(page=request.args.get("page") or 1,
                                   page_size=request.args.get("page_size") or 20,
                                   keyword=request.args.get("q") or "",
                                   ok=request.args.get("ok") or "")
        for item in data["items"]:
            item["kind_label"] = NAC_KIND_LABELS.get(item.get("kind"),
                                                     item.get("kind") or "")
        return jsonify(dict(ok=True, **data))

    @app.get("/api/nac/records/export")
    @login_required
    def nac_records_export():
        data = _nac().list_records(page=1, page_size=200,
                                   keyword=request.args.get("q") or "",
                                   ok=request.args.get("ok") or "")
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["时间", "类型", "MAC", "设备", "设备地址", "模板",
                         "结果", "失败原因", "下发命令"])
        for item in data["items"]:
            writer.writerow([
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(item.get("ts") or 0))),
                NAC_KIND_LABELS.get(item.get("kind"), item.get("kind") or ""),
                item.get("mac") or "",
                item.get("device_name") or "",
                item.get("device_ip") or "",
                item.get("template_name") or "",
                "成功" if item.get("ok") else "失败",
                item.get("error") or "",
                item.get("save_path") or "",
                (item.get("commands") or "").replace("\n", " ; "),
            ])
        # 前面加 BOM，Excel 打开中文才不会乱码
        text = "\ufeff" + buffer.getvalue()
        stamp = time.strftime("%Y%m%d-%H%M%S")
        return Response(text, mimetype="text/csv; charset=utf-8", headers={
            "Content-Disposition": f'attachment; filename="nac-records-{stamp}.csv"'})

    @app.delete("/api/nac/records")
    @login_required
    def nac_records_clean():
        payload = request.get_json(silent=True) or {}
        try:
            days = int(payload.get("days") or request.args.get("days") or 90)
        except (TypeError, ValueError):
            days = 90
        removed = _nac().delete_records(days)
        return jsonify({"ok": True, "removed": removed, "days": days})

    # --------------------------------------------------------------- TFTP
    def _tftp_device_names() -> dict:
        """备份文件名上只有源 IP，拿出来对照设备名，页面才好认。"""
        names = {}
        for device in service.monitor_store.list_devices():
            ip = str(device.get("ip") or "")
            if ip:
                names[ip] = device.get("name") or ""
        return names

    def _tftp_decorate(items: list) -> None:
        names = _tftp_device_names()
        for item in items:
            item["device_name"] = names.get(str(item.get("ip") or ""), "")
            item["size_text"] = tftp_tool.human_size(item.get("size") or 0)
            item["time_text"] = format_ts(item.get("ts") or item.get("mtime") or 0)

    @app.get("/api/tftp/status")
    @login_required
    def tftp_status():
        return jsonify({"ok": True, **service.tftp_status()})

    @app.post("/api/tftp/start")
    @login_required
    def tftp_start():
        return jsonify({"ok": True, **service.start_tftp()})

    @app.post("/api/tftp/stop")
    @login_required
    def tftp_stop():
        return jsonify({"ok": True, **service.stop_tftp()})

    @app.post("/api/tftp/restart")
    @login_required
    def tftp_restart():
        return jsonify({"ok": True, **service.restart_tftp()})

    @app.post("/api/tftp/settings")
    @login_required
    def tftp_settings_save():
        payload = request.get_json(silent=True) or {}
        settings = service.tftp_settings()
        settings.update({key: value for key, value in payload.items() if key in settings})
        # 端口 / 块长这类值统一在这里夹到合法范围，坏值退回默认
        service.config.set("tftp", value=tftp_tool.normalize_settings(settings))
        service.config.save()
        # 端口之类的改动要重起监听才生效；没在跑就只存配置
        if service.tftp_running:
            service.restart_tftp()
        return jsonify({"ok": True, **service.tftp_status()})

    @app.get("/api/tftp/files")
    @login_required
    def tftp_files():
        root = service.tftp_root()
        items = tftp_tool.list_files(root)
        _tftp_decorate(items)
        return jsonify({
            "ok": True,
            "items": items,
            "total": sum(item.get("size") or 0 for item in items),
            "root": root,
            "local_ips": sysinfo.local_ipv4_list(),
        })

    @app.post("/api/tftp/files")
    @login_required
    def tftp_files_upload():
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            return jsonify({"ok": False, "error": "没有选到文件"}), 400
        try:
            info = tftp_tool.save_share(service.tftp_root(), upload.filename,
                                        upload.read(), service.tftp_settings()["max_size_mb"])
        except tftp_tool.TftpError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        info["size_text"] = tftp_tool.human_size(info["size"])
        return jsonify({"ok": True, "file": info})

    @app.get("/api/tftp/files/download")
    @login_required
    def tftp_files_download():
        root = service.tftp_root()
        try:
            path = tftp_tool.resolve_file(root, request.args.get("path") or "")
        except tftp_tool.TftpError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        relative = os.path.relpath(path, root).replace("\\", "/")
        return send_from_directory(root, relative, as_attachment=True)

    @app.delete("/api/tftp/files")
    @login_required
    def tftp_files_delete():
        payload = request.get_json(silent=True) or {}
        relative = payload.get("path") or request.args.get("path") or ""
        try:
            tftp_tool.delete_file(service.tftp_root(), relative)
        except tftp_tool.TftpError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        return jsonify({"ok": True})

    @app.get("/api/tftp/transfers")
    @login_required
    def tftp_transfers():
        # 服务停着/程序重启过也没关系：记录是落盘的，页面照样能翻历史
        items = service.tftp_transfers(200)
        _tftp_decorate(items)
        for item in items:
            item["op_text"] = "上传备份" if item.get("op") == "put" else "下发文件"
        return jsonify({"ok": True, "items": items})

    @app.get("/api/tftp/firewall")
    @login_required
    def tftp_firewall():
        """入站端口有没有放行；带 ?force=1 时立刻重查一遍（不用等缓存过期）。"""
        force = str(request.args.get("force") or "") in ("1", "true", "yes")
        return jsonify({"ok": True, "firewall": service.tftp_firewall(force=force)})

    @app.post("/api/tftp/firewall/open")
    @login_required
    def tftp_firewall_open():
        """一键放行：加一条入站规则。失败原因（多半是没有管理员权限）原样带回去。"""
        result = service.tftp_open_firewall()
        payload = {"ok": bool(result.get("ok")), "error": "" if result.get("ok")
                   else result.get("message", "放行失败")}
        return jsonify({**result, **payload, **service.tftp_status()})

    @app.post("/api/tftp/cleanup")
    @login_required
    def tftp_cleanup():
        payload = request.get_json(silent=True) or {}
        try:
            days = int(payload.get("days") or request.args.get("days")
                       or service.tftp_settings()["keep_days"])
        except (TypeError, ValueError):
            days = int(service.tftp_settings()["keep_days"])
        removed = tftp_tool.prune(service.tftp_root(), max(1, days))
        return jsonify({"ok": True, "removed": removed, "days": days})

    # ------------------------------------------------------------ 日志中心
    def _log_store():
        return service.log_store

    def _log_listener_or_404(listener_id: int) -> dict:
        listener = _log_store().get_listener(listener_id)
        if not listener:
            raise LookupError("监听实例不存在")
        return listener

    def _listener_payload(data: dict) -> dict:
        """把请求体整成实例字段；同端口能不能共用交给 _port_group_conflict 判定。"""
        payload = {}
        if "name" in data:
            payload["name"] = str(data.get("name") or "").strip() or "未命名实例"
        if "bind_ip" in data:
            payload["bind_ip"] = str(data.get("bind_ip") or "").strip() or "0.0.0.0"
        if "port" in data:
            try:
                port = int(data.get("port") or 0)
            except (TypeError, ValueError):
                raise ValueError("监听端口必须是数字")
            if not (1 <= port <= 65535):
                raise ValueError("监听端口要在 1 ~ 65535 之间")
            payload["port"] = port
        if "source_ips" in data:
            payload["source_ips"] = str(data.get("source_ips") or "").strip()
            bad = [item for item in as_list(payload["source_ips"]) if item and
                   not logcenter.parse_sources(item)]
            if bad:
                raise ValueError("来源 IP 填得不对：%s（支持 IP 或 10.0.0.0/24 网段）"
                                 % "、".join(bad))
        if "save_path" in data:
            payload["save_path"] = str(data.get("save_path") or "").strip()
        if "save_minutes" in data:
            try:
                payload["save_minutes"] = max(0, int(data.get("save_minutes") or 0))
            except (TypeError, ValueError):
                raise ValueError("定时保存周期必须是分钟数（0 = 不自动保存）")
        if "enabled" in data:
            payload["enabled"] = 1 if as_bool(data.get("enabled")) else 0
        if "remark" in data:
            payload["remark"] = str(data.get("remark") or "").strip()
        return payload

    def _conflict_with_url_audit(port: int) -> str:
        """同一台机器上，URL 审计的接收端口和日志中心的监听端口不能撞车。

        注意这条限制和日志中心内部「同端口共享」是两回事：URL 审计的接收是另一个
        socket（另一条线程），谈不上共用，所以同一个端口两边不能各来一个。
        """
        for item in service.syslog_listeners():
            if int(item.get("port") or 0) == int(port):
                return "端口 %d 已经被 URL 审计的日志接收占用" % int(port)
        return ""

    def _group_candidate(current: dict, payload: dict) -> dict:
        """把「改之前的值 + 这次提交的字段」拼成一条完整实例，供分组校验比对。"""
        merged = dict(current)
        merged.update(payload)
        merged["bind_ip"] = str(merged.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
        merged["port"] = int(merged.get("port") or 0)
        merged["source_ips"] = str(merged.get("source_ips") or "").strip()
        return merged

    def _port_group_conflict(candidate: dict, exclude_id: int = 0) -> str:
        """同端口分组校验：这条实例能不能和别的实例共用一个监听端口。

        系统上同一个 UDP 端口只能绑一个 socket，所以同端口的实例只能共用一个
        接收线程、按来源 IP 分流（规则见 logcenter.group_conflict）。
        """
        port = int(candidate.get("port") or 0)
        if not port:
            return ""
        others = [item for item in _log_store().list_listeners()
                  if int(item.get("port") or 0) == port
                  and int(item.get("id") or 0) != int(exclude_id)]
        return logcenter.group_conflict(candidate, others) if others else ""

    def _decorate_listener(listener: dict, stats: dict, status_map: dict) -> dict:
        item = dict(listener)
        item["enabled"] = bool(listener.get("enabled"))
        stat = stats.get(int(listener["id"])) or {}
        item["record_count"] = int(stat.get("cnt") or 0)
        item["last_ts"] = int(stat.get("last_ts") or 0)
        item["last_time_text"] = logcenter.format_ts(item["last_ts"]) if item["last_ts"] else ""
        item["default_save_subdir"] = logcenter.default_save_subdir(listener)
        item["resolve_save_dir"] = logcenter.resolve_save_dir(
            listener, service.log_center.settings()["save_root"]
            if service.log_center else "")
        run = status_map.get(int(listener["id"])) or {}
        item["running"] = bool(run.get("running"))
        item["listen_error"] = run.get("error") or ""
        item["received"] = int(run.get("received") or 0)
        item["filtered"] = int(run.get("filtered") or 0)
        return item

    def home_logcenter() -> dict:
        """总览页「正在监听的日志实例」卡片用的数据。

        把实例配置、监听状态、累计接收与最近一条日志时间拼在一起，一次给全，
        首页轮询不用再单独打日志中心接口。
        """
        center = service.log_center
        store = _log_store()
        try:
            listeners = store.list_listeners()
            stats = store.listener_stats()
        except Exception:
            listeners, stats = [], {}
        status_map = {int(item["id"]): item for item in center.statuses()} if center else {}
        items = []
        for listener in listeners:
            lid = int(listener.get("id") or 0)
            stat = stats.get(lid) or {}
            run = status_map.get(lid) or {}
            last_ts = int(stat.get("last_ts") or 0)
            items.append({
                "id": lid,
                "name": listener.get("name") or "",
                "bind_ip": listener.get("bind_ip") or "",
                "port": int(listener.get("port") or 0),
                "source_ips": listener.get("source_ips") or "",
                "enabled": bool(listener.get("enabled")),
                "running": bool(run.get("running")),
                "error": run.get("error") or "",
                "received": int(run.get("received") or 0),
                "record_count": int(stat.get("cnt") or 0),
                "last_ts": last_ts,
                "last_time": logcenter.format_ts(last_ts) if last_ts else "",
            })
        return {
            "running": service.log_center_running(),
            "enabled": sum(1 for item in items if item["enabled"]),
            "listening": sum(1 for item in items if item["running"]),
            "records": store.count_records() if hasattr(store, "count_records") else 0,
            "dropped": int(center.dropped) if center else 0,
            "items": items,
        }

    @app.get("/api/logcenter/overview")
    @login_required
    def logcenter_overview():
        store = _log_store()
        listeners = store.list_listeners()
        stats = store.listener_stats()
        status_map = {item["id"]: item for item in service.log_center.statuses()} \
            if service.log_center else {}
        settings = service.log_center.settings() if service.log_center else {}
        return jsonify({
            "ok": True,
            "columns": list(logcenter.COLUMNS),
            "severities": list(logcenter.SEVERITIES),
            "settings": settings,
            "total_records": store.count_records(),
            "running": service.log_center_running(),
            "dropped": int(service.log_center.dropped) if service.log_center else 0,
            "items": [_decorate_listener(item, stats, status_map) for item in listeners],
        })

    @app.get("/api/logcenter/firewall")
    @login_required
    def logcenter_firewall():
        """每个监听实例的入站端口有没有放行；带 ?force=1 时立刻重查一遍。

        安装包只放行 514/69/8080/8443，日志中心自己配的端口得单独放行，
        所以检测跟实例列表分开取：netsh 慢，但不会拖累列表渲染。
        """
        force = str(request.args.get("force") or "") in ("1", "true", "yes")
        return jsonify({"ok": True, "items": service.log_center_firewall(force=force)})

    @app.post("/api/logcenter/firewall/open")
    @login_required
    def logcenter_firewall_open():
        """一键放行：给这个实例的 UDP 端口加一条入站规则，失败原因原样带回去。"""
        payload = request.get_json(silent=True) or {}
        try:
            listener_id = int(payload.get("id") or 0)
        except (TypeError, ValueError):
            listener_id = 0
        if not listener_id:
            return jsonify({"ok": False, "error": "请指定监听实例"}), 400
        try:
            result = service.log_center_open_firewall(listener_id)
        except LookupError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        return jsonify({**result, "ok": bool(result.get("ok")),
                        "error": "" if result.get("ok")
                        else result.get("message", "放行失败")})

    @app.post("/api/logcenter/listeners")
    @login_required
    def logcenter_listener_add():
        data = request.get_json(silent=True) or {}
        try:
            payload = _listener_payload(data)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if not payload.get("port"):
            return jsonify({"ok": False, "error": "请填写监听端口"}), 400
        if not payload.get("name"):
            payload["name"] = "UDP %d" % payload.get("port", 0)
        conflict = _port_group_conflict(_group_candidate({}, payload))
        if conflict:
            return jsonify({"ok": False, "error": conflict}), 400
        conflict = _conflict_with_url_audit(payload["port"])
        if conflict:
            return jsonify({"ok": False, "error": conflict}), 400
        listener_id = _log_store().add_listener(payload)
        service.reload_log_center()
        service.monitor_log("日志中心：新增监听实例「%s」（UDP %s:%d）"
                            % (payload["name"], payload["bind_ip"], payload["port"]))
        return jsonify({"ok": True, "id": listener_id})

    @app.put("/api/logcenter/listeners/<int:listener_id>")
    @login_required
    def logcenter_listener_update(listener_id: int):
        data = request.get_json(silent=True) or {}
        try:
            listener = _log_listener_or_404(listener_id)
            payload = _listener_payload(data)
        except LookupError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if {"port", "bind_ip", "source_ips"} & set(payload):
            conflict = _port_group_conflict(_group_candidate(listener, payload), listener_id)
            if conflict:
                return jsonify({"ok": False, "error": conflict}), 400
        if payload.get("port"):
            conflict = _conflict_with_url_audit(payload["port"])
            if conflict:
                return jsonify({"ok": False, "error": conflict}), 400
        _log_store().update_listener(listener_id, payload)
        service.reload_log_center()
        return jsonify({"ok": True})

    @app.delete("/api/logcenter/listeners/<int:listener_id>")
    @login_required
    def logcenter_listener_delete(listener_id: int):
        try:
            listener = _log_listener_or_404(listener_id)
        except LookupError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        keep = as_bool((request.get_json(silent=True) or {}).get("keep_records")
                       or request.args.get("keep_records"))
        _log_store().delete_listener(listener_id, keep_records=keep)
        service.reload_log_center()
        service.monitor_log("日志中心：删除监听实例「%s」" % (listener.get("name") or listener_id))
        return jsonify({"ok": True})

    @app.post("/api/logcenter/listeners/<int:listener_id>/toggle")
    @login_required
    def logcenter_listener_toggle(listener_id: int):
        try:
            listener = _log_listener_or_404(listener_id)
        except LookupError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        enabled = 0 if listener.get("enabled") else 1
        _log_store().update_listener(listener_id, {"enabled": enabled})
        service.reload_log_center()
        return jsonify({"ok": True, "enabled": bool(enabled)})

    @app.get("/api/logcenter/listeners/<int:listener_id>/records")
    @login_required
    def logcenter_records(listener_id: int):
        """实时 / 历史日志。带 ``after_id`` 就是"接着往下看"的增量拉取。"""
        try:
            _log_listener_or_404(listener_id)
        except LookupError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        try:
            page = int(request.args.get("page") or 1)
            page_size = int(request.args.get("page_size") or 100)
            after_id = int(request.args.get("after_id") or 0)
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "分页参数不正确"}), 400
        keyword = request.args.get("keyword") or ""
        severity = (request.args.get("severity") or "").strip()
        src_ip = (request.args.get("src_ip") or "").strip()
        # 页面上的「级别」下拉给的是 0-7 的数字，库里存的是 emerg/err 这样的名字
        if severity.isdigit():
            number = int(severity)
            severity = logcenter.SEVERITIES[number] if 0 <= number < len(logcenter.SEVERITIES) else ""
        start = parse_ts(request.args.get("start"))
        end = parse_ts(request.args.get("end"), end_of_day=True)
        result = _log_store().query_records(
            listener_id, page=page, page_size=page_size, after_id=after_id,
            keyword=keyword, severity=severity, src_ip=src_ip,
            start_ts=int(start) if start else 0, end_ts=int(end) if end else 0,
            ascending=bool(after_id))
        result["ok"] = True
        return jsonify(result)

    @app.get("/api/logcenter/records/<int:record_id>/raw")
    @login_required
    def logcenter_record_raw(record_id: int):
        record = _log_store().get_record_raw(record_id)
        if not record:
            return jsonify({"ok": False, "error": "日志不存在"}), 404
        record["time_text"] = logcenter.format_ts(record.get("ts"))
        return jsonify({"ok": True, "record": record})

    @app.get("/api/logcenter/listeners/<int:listener_id>/sources")
    @login_required
    def logcenter_sources(listener_id: int):
        try:
            _log_listener_or_404(listener_id)
        except LookupError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        items = _log_store().records_by_source(listener_id, 30)
        for item in items:
            item["last_time_text"] = logcenter.format_ts(item.get("last_ts"))
        return jsonify({"ok": True, "items": items})

    @app.post("/api/logcenter/listeners/<int:listener_id>/save")
    @login_required
    def logcenter_save_now(listener_id: int):
        """立即保存：把"上次保存之后"的增量导一份，游标一起推进。"""
        if not service.log_center:
            return jsonify({"ok": False, "error": "日志中心未运行"}), 400
        try:
            _log_listener_or_404(listener_id)
            # 页面上点一下不能挂太久：先导一批（到点/到量就停），
            # 剩下的由后台定时任务接着导
            result = service.log_center.save_now(
                listener_id, max_seconds=logcenter.SAVE_MANUAL_SECONDS,
                max_rows=logcenter.SAVE_MANUAL_ROWS, lock_wait=8)
        except LookupError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except Exception as exc:
            return jsonify({"ok": False, "error": "保存失败：%s" % exc}), 500
        if result.get("count"):
            service.monitor_log("日志中心：实例 %d 已保存 %d 条日志到 %s"
                                % (listener_id, result["count"], result["file"]))
        payload = {"ok": True, **result}
        if result.get("pending"):
            payload["message"] = ("积压较多，本次先导出了 %d 条，剩下的后台继续"
                                  % int(result.get("count") or 0))
        return jsonify(payload)

    @app.post("/api/logcenter/listeners/<int:listener_id>/clear")
    @login_required
    def logcenter_clear(listener_id: int):
        try:
            _log_listener_or_404(listener_id)
        except LookupError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        removed = _log_store().clear_records(listener_id)
        return jsonify({"ok": True, "removed": removed})

    @app.put("/api/logcenter/settings")
    @login_required
    def logcenter_settings_update():
        if not service.log_center:
            return jsonify({"ok": False, "error": "日志中心未运行"}), 400
        data = request.get_json(silent=True) or {}
        try:
            days = int(data.get("retention_days",
                                service.log_center.settings()["retention_days"]) or 0)
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "保留天数必须是数字"}), 400
        root = data.get("save_root")
        settings = service.log_center.update_settings(
            save_root=None if root is None else str(root), retention_days=days)
        return jsonify({"ok": True, "settings": settings})

    @app.post("/api/logcenter/reload")
    @login_required
    def logcenter_reload():
        service.reload_log_center()
        return jsonify({"ok": True, "log_center": service.log_center_status()})

    @app.post("/api/logcenter/test")
    @login_required
    def logcenter_test():
        """手工塞一条测试日志：不用真的配一台设备就能验证接收链路。"""
        data = request.get_json(silent=True) or {}
        try:
            listener_id = int(data.get("id") or 0)
        except (TypeError, ValueError):
            listener_id = 0
        if not listener_id:
            return jsonify({"ok": False, "error": "请指定监听实例"}), 400
        if not service.log_center:
            return jsonify({"ok": False, "error": "日志中心未运行"}), 400
        text = str(data.get("text") or
                   "<134>1 %s %s %s - - - %s" % (
                       time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
                       "test-host", "logcenter", "这是一条测试日志"))
        service.log_center.inject(listener_id, str(data.get("src_ip") or "127.0.0.1"), text)
        return jsonify({"ok": True})

    @app.errorhandler(404)
    def not_found(_error):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "接口不存在"}), 404
        return send_from_directory(web_dir, "index.html")

    @app.errorhandler(Exception)
    def internal_error(error):
        # HTTP 异常（400/401/403/405…）交给各自的处理逻辑，别包成 500
        if isinstance(error, HTTPException):
            return error
        app.logger.exception("接口异常：%s", request.path)
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "服务内部错误：%s" % error}), 500
        return "服务内部错误", 500

    # 先把磁盘快照读回来（重启后首屏直接有上一次的结果），再起后台重算线程
    page_cache_start(service.data_dir)
    # 实例刚起来时缓存是空的，先在后台把总览和设备列表算一轮出来，别让第一个打开页面的人干等
    warm_page_cache()
    return app
