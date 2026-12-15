"""设备监控数据层：设备、指标模板、指标、采样点、告警规则与记录。

与 URL 审计共用一个 SQLite 文件（audit.db），但表完全独立。

SNMP 口令（community、认证口令、加密口令）在库里以**可逆**方式混淆保存 ——
采集时要还原成明文发给设备，所以不能做单向哈希；混淆只是为了避免直接翻开
数据库就看到明文。密钥来自 config 里的 ``monitor.secret``，只生成一次、不轮换。
"""

from __future__ import annotations

import base64
import hashlib
import sqlite3
import threading
import time

from . import heavy, units
from .database import Database, now_text, now_ts

ONLINE = "online"
OFFLINE = "offline"
UNKNOWN = "unknown"

RES_RAW = "raw"
RES_MIN1 = "min1"
RES_HOUR1 = "hour1"

# 采样点清理一次事务覆盖多长时间：现场 25 台设备 × 29 个指标、5 秒一个点，
# 半小时就有 26 万行。以前整轮清理（7 天积压几百万行）一次提交，SQLite 会把
# 这些删除涉及的页全写进 WAL —— 现场 WAL 冲到 25GB，库只有 10MB/s，
# checkpoint 永远追不上，页面上每个查询都要先过大日志，看起来就是"又没响应了"。
# 现在按时间窗分段、每段一个事务，段间 checkpoint，WAL 只涨几十 MB。
SAMPLE_CLEAN_WINDOW = 1800      # raw → min1：半小时一段（60 的整数倍）
SAMPLE_CLEAN_HOUR = 3600        # min1 → hour1：一小时一段（3600 的整数倍）
SAMPLE_CLEAN_SECONDS = 300.0    # 一轮最多占多久，剩下的交给下一轮定时清理

TYPES = ("Gauge32", "Counter32", "Integer", "TimeTicks", "OctetString")
LEVELS = ("严重", "警告", "提示")
LEVEL_WARNING = LEVELS[1]
# 级别为「提示」的规则只是通知，不算设备告警：设备不标记「告警中」、行不闪烁，
# 状态一律按真实采集结果展示（在线 / 离线）。
LEVEL_NOTICE = LEVELS[2]

# 指标：[名称, OID, 数据类型, 单位, 表达式变量名, 参与告警]
BUILTIN_TEMPLATES = {
    "H3C 通用": [
        ["CPU 利用率", "1.3.6.1.4.1.25506.2.6.1.1.1.1.6.1", "Gauge32", "%", "cpu", 1],
        ["内存利用率", "1.3.6.1.4.1.25506.2.6.1.1.1.1.8.1", "Gauge32", "%", "mem", 1],
    ],
    "华为通用": [
        ["CPU 利用率", "1.3.6.1.4.1.2011.6.122.5.1.1.1.8.0", "Gauge32", "%", "cpu", 1],
        ["内存利用率", "1.3.6.1.4.1.2011.6.122.5.1.1.1.9.0", "Gauge32", "%", "mem", 1],
        ["会话数占用率", "1.3.6.1.4.1.2011.6.122.15.1.1.6.0", "Gauge32", "%", "session", 0],
    ],
    "锐捷通用": [
        ["CPU 利用率", "1.3.6.1.4.1.4881.1.1.10.2.36.1.1.3.0", "Gauge32", "%", "cpu", 1],
        ["内存利用率", "1.3.6.1.4.1.4881.1.1.10.2.36.1.1.4.0", "Gauge32", "%", "mem", 1],
    ],
    "思科通用": [
        ["CPU 利用率（5 秒均值）", "1.3.6.1.4.1.9.2.1.56.0", "Gauge32", "%", "cpu", 1],
        ["内存利用率", "1.3.6.1.4.1.9.2.1.8.0", "Gauge32", "%", "mem_used", 1],
    ],
}

# 映射规则：[匹配方式, 匹配内容, 变量名]
BUILTIN_MAPPINGS = [
    ["按 OID", "1.3.6.1.4.1.25506.2.6.1.1.1.1.6", "cpu"],
    ["按 OID", "1.3.6.1.4.1.25506.2.6.1.1.1.1.8", "mem"],
    ["按名称", "CPU", "cpu"],
    ["按名称", "内存", "mem"],
    ["按名称", "会话", "session"],
]

# 告警规则、告警状态、告警记录都要区分对象类型，三类对象的自增 id 会重复，
# 所以统一带一个 device_kind 字段做隔离。
KIND_DEVICE = "device"    # 网络设备（SNMP / syslog）
KIND_SERVER = "server"    # 服务器（PING / SSH）
KIND_LOG = "log"          # 日志中心的监听实例（告警规则按日志字段判定）
KIND_CONN = "conn"        # 连通性探测项（SSH 登录网络设备跑 ping，按 ip1/ip2 判定）
KINDS = (KIND_DEVICE, KIND_SERVER, KIND_LOG, KIND_CONN)
KIND_NAMES = {KIND_DEVICE: "网络设备", KIND_SERVER: "服务器",
              KIND_LOG: "日志监听实例", KIND_CONN: "网络连通性"}


def norm_kind(kind) -> str:
    """把传入的对象类型收敛成 ``device`` / ``server`` / ``log`` / ``conn``；非法值按网络设备处理。"""
    value = str(kind or "").strip().lower()
    if value == KIND_SERVER:
        return KIND_SERVER
    if value == KIND_LOG:
        return KIND_LOG
    if value == KIND_CONN:
        return KIND_CONN
    return KIND_DEVICE


# 变量命名空间：告警消息模板与信息通知里，各类对象的变量各带一套前缀
# （{net.cpu} / {server.cpu}），这样同一个模板里两类变量可以一起写、靠前缀区分。
# 日志实例的字段直接用列名（{Host} / {Message}），不再套前缀。
NS_NET = "net"
NS_SERVER = "server"
NS_LOG = "log"
NS_CONN = "conn"
NAMESPACES = (NS_NET, NS_SERVER)
# 设备引用（"命名空间:id"）里允许出现的命名空间；日志实例引用形如 "log:3"，
# 连通性探测项的引用形如 "conn:11"（id 是探测项 id，不是探测设备的 id）
REF_NAMESPACES = (NS_NET, NS_SERVER, NS_LOG, NS_CONN)
NS_LABELS = {NS_NET: "网络设备", NS_SERVER: "服务器", NS_LOG: "日志监听实例",
             NS_CONN: "探测项"}
NS_KINDS = {NS_NET: KIND_DEVICE, NS_SERVER: KIND_SERVER, NS_LOG: KIND_LOG,
            NS_CONN: KIND_CONN}
KIND_NAMESPACES = {KIND_DEVICE: NS_NET, KIND_SERVER: NS_SERVER,
                   KIND_LOG: NS_LOG, KIND_CONN: NS_CONN}
# 渲染时"用不上的那一类"替换成空串，而不是把 {net.cpu} 原样发出去
BLANK_PREFIXES = tuple(ns + "." for ns in NAMESPACES)


def namespaced(values: dict, kind) -> dict:
    """把一台设备的指标变量加上命名空间前缀（``cpu`` → ``net.cpu``）。

    原样的无前缀变量一并保留：告警触发表达式里写的是 ``cpu > 80``，模板里的
    ``{cpu}`` 也还能用，老模板不必改。
    """
    ns = KIND_NAMESPACES.get(norm_kind(kind), NS_NET)
    out = dict(values or {})
    for key, value in (values or {}).items():
        out["%s.%s" % (ns, key)] = value
    return out


def status_flag(item: dict):
    """设备 / 服务器记录里的 ``status`` → ``1.0``（在线）/ ``0.0``（离线）。

    还没探到过的 ``unknown`` 返回 ``None``，调用方据此把它排除在变量表之外。
    """
    status = str((item or {}).get("status") or "").strip().lower()
    if status == ONLINE:
        return 1.0
    if status == OFFLINE:
        return 0.0
    return None


def ip_namespaced(store) -> dict:
    """按 IP 定位到某一台设备的变量：``net.<ip>.<变量>`` / ``server.<ip>.<变量>``。

    消息模板里写 ``{net.10.20.1.5.cpu}`` 取的就是"IP 为 10.20.1.5 那台网络设备
    的 CPU"，告警表达式里写 ``server.10.20.1.8.cpu > 90`` 也是同一个意思——跟
    当前告警 / 通知是哪台设备没关系，同一条规则里可以顺带引用别的设备。值来自
    最近一次采样（设备表里存的 ``last_value``），另外每台设备还有一个
    ``<前缀>.<ip>.online``（1 在线 / 0 离线，取设备表里的 ``status``）。

    取不到值（设备删了、指标还没采到、状态未知）的变量**不放进表里**：渲染时按
    命名空间前缀留白，表达式里当作"没有数据"跳过本轮，和 ``{net.cpu}`` 这种取不到
    值的表现一致，不会把 ``None`` 发出去。
    """
    values: dict = {}
    try:
        devices = store.list_devices()
    except Exception:  # 读设备表失败不该让整条消息发不出去
        devices = []
    for device in devices:
        ip = str(device.get("ip") or "").strip()
        if not ip:
            continue
        online = status_flag(device)
        if online is not None:
            values["%s.%s.online" % (NS_NET, ip)] = online
        for metric in device.get("metrics") or []:
            key = str(metric.get("var_name") or metric.get("name") or "").strip()
            value = metric.get("last_value")
            if key and value is not None:
                values["%s.%s.%s" % (NS_NET, ip, key)] = value
    try:
        servers = store.list_servers()
    except Exception:
        servers = []
    for server in servers:
        ip = str(server.get("ip") or "").strip()
        if not ip:
            continue
        online = status_flag(server)
        if online is not None:
            values["%s.%s.online" % (NS_SERVER, ip)] = online
        cached = server.get("values") or {}
        for key, _label, _unit in SERVER_METRICS:
            value = (cached.get(key) or {}).get("value")
            if value is not None:
                values["%s.%s.%s" % (NS_SERVER, ip, key)] = value
    return values


# ------------------------------------------------------- 设备引用（跨类型选设备）
# 告警规则与信息通知都不再分「网络设备 / 服务器」，同一条范围里可以混着选，
# 而两类设备的自增 id 会重复（net:3 与 server:3 是两台不同的机器），因此统一
# 用 "命名空间:id" 的引用形式记录，界面与库里都存这个。

def parse_ref(value, default_ns: str = NS_NET) -> str:
    """把界面 / 库里的一台设备统一成 ``net:3`` 这种引用。

    库里早期的数据是纯数字（那时规则 / 任务只针对一类设备），按 ``default_ns``
    （老数据原本的类型）还原；认不出来返回空串。
    """
    ns, device_id = "", value
    if isinstance(value, dict):
        ns, device_id = str(value.get("ns") or "").strip().lower(), value.get("id")
    else:
        text = str(value or "").strip()
        if ":" in text:
            ns, _, device_id = text.partition(":")
            ns = ns.strip().lower()
    if ns not in REF_NAMESPACES:
        ns = default_ns
    try:
        number = int(device_id)
    except (TypeError, ValueError):
        return ""
    return "%s:%d" % (ns, number) if number > 0 else ""


def split_ref(ref: str) -> tuple:
    """``net:3`` → ``("net", 3)``；认不出来就还给默认的 net。"""
    ns, _, tail = str(ref or "").partition(":")
    if ns not in REF_NAMESPACES:
        ns, tail = NS_NET, str(ref or "")
    try:
        number = int(tail)
    except (TypeError, ValueError):
        number = 0
    return ns, number


def split_refs(text, default_ns: str = NS_NET) -> list:
    """逗号分隔的设备引用串 → 去重后的 ``["net:3", "server:2"]``。"""
    out: list = []
    seen: set = set()
    for part in str(text or "").split(","):
        ref = parse_ref(part, default_ns)
        if ref and ref not in seen:
            seen.add(ref)
            out.append(ref)
    return out


def alert_rule_refs(rule: dict) -> set:
    """规则的「指定设备」清单 → ``{"net:3", "server:2"}``。

    老规则的 ``device_ids`` 是纯数字，按规则记录的类型（``device_kind``）还原，
    这样以前的「只对服务器生效」不会因为两类 id 撞号而误命中网络设备。
    """
    default_ns = KIND_NAMESPACES.get(norm_kind((rule or {}).get("device_kind")), NS_NET)
    return set(split_refs((rule or {}).get("device_ids"), default_ns))


# 模块内部的老写法，保持简短
_norm_kind = norm_kind

# 服务器固定的两个指标变量：CPU 利用率、内存利用率（都来自 SSH 脚本）
SERVER_METRICS = (
    ("cpu", "CPU 利用率", "%"),
    ("mem", "内存利用率", "%"),
)

# 服务器设备可编辑字段；密码与 SNMP 口令一样只做可逆混淆，采集时要还原成明文
SERVER_FIELDS = (
    "name", "ip", "group_id", "group_name", "ssh_port", "username", "password",
    "script_path", "enabled", "remark",
)
SERVER_SECRET_FIELDS = ("password",)


def disks_of(server: dict) -> list:
    """把 ``servers.disks``（JSON 文本）解析成磁盘列表，解析不了就返回空列表。

    采集脚本回报的每个盘是 ``{"name": "C:", "total": 字节, "used": 字节, "percent": 使用率}``。
    接口层统一给结构化列表，页面直接按行渲染，不必再关心库里存的是字符串。
    """
    import json as _json

    raw = (server or {}).get("disks")
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            data = _json.loads(raw)
        except ValueError:
            return []
        if isinstance(data, list):
            return [one for one in data if isinstance(one, dict)]
    return []

# 连通性探测的两级结构：
#   探测设备（conn_devs）= 要 SSH 登录进去跑 ping 的那台设备，一台设备一次 SSH 会话；
#   探测项（conn_items）  = 该设备下的一条 ping 命令，只有自定义的源地址 ip1 与目标地址 ip2。
# 探测周期、「连续失败多少次判不通」与「每条 ping 发几个包」都配在设备上
# （一台设备一轮探测共用一份周期 / 阈值 / 包数）。
CONN_DEV_FIELDS = (
    "device_id", "device_name", "device_ip", "vendor",
    "interval", "fail_times", "packet_count", "enabled", "remark",
)
# 每条 ping 发送的包数范围：1 个包时丢一个就 100% 丢包，包越多越能反映真实丢包率
CONN_PACKET_MIN = 1
CONN_PACKET_MAX = 20
CONN_PACKET_DEFAULT = 5


def clamp_packet_count(value) -> int:
    """把「每次探测发送的包数」收敛到 1~20；留空 / 填 0 / 非法值退回默认包数。"""
    try:
        count = int(value)
    except (TypeError, ValueError):
        return CONN_PACKET_DEFAULT
    if count <= 0:
        return CONN_PACKET_DEFAULT
    return max(CONN_PACKET_MIN, min(CONN_PACKET_MAX, count))
CONN_ITEM_FIELDS = ("src_ip", "dst_ip", "enabled", "remark")
# 探测项状态：ok（通）/ lost（连续失败已达阈值）/ error（这一轮命令没跑成，判定不了）
# / unknown（还没探过）
CONN_OK = "ok"
CONN_LOST = "lost"
CONN_ERROR = "error"
CONN_UNKNOWN = "unknown"

# alert_states 的主键含 device_kind，旧库要整表重建，因此把定义单独拎出来，
# 建表和迁移两处共用同一份 DDL。
ALERT_STATES_DDL = """
CREATE TABLE IF NOT EXISTS alert_states (
    device_kind  TEXT NOT NULL DEFAULT 'device',
    device_id    INTEGER NOT NULL,
    rule_id      INTEGER NOT NULL,
    since_ts     INTEGER NOT NULL DEFAULT 0,
    last_push_ts INTEGER NOT NULL DEFAULT 0,
    active       INTEGER NOT NULL DEFAULT 0,
    last_value   REAL,
    -- 告警闭环（飞书卡片按钮 / 网页端确认）：
    -- silence_until 静默截止时间；ack_ts / ack_by 表示本次故障已被认领，
    -- 两者都在「条件恢复正常」时清零，下一轮新故障重新开始推送。
    silence_until INTEGER NOT NULL DEFAULT 0,
    ack_ts        INTEGER NOT NULL DEFAULT 0,
    ack_by        TEXT NOT NULL DEFAULT '',
    -- 最近一次「已恢复」通知的发送时间：恢复通知本身也走静默期，
    -- 同一条规则两次恢复推送之间至少隔 silence_minutes，不随故障恢复清零。
    recover_ts    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_kind, device_id, rule_id)
);
"""

SCHEMA = """
-- 分组：网络设备与服务器各一套（kind 区分），每套最多两级（parent_id = 0 为一级分组）
CREATE TABLE IF NOT EXISTS item_groups (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL DEFAULT 'device',
    name       TEXT NOT NULL DEFAULT '',
    parent_id  INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    remark     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_groups_unique ON item_groups(kind, parent_id, name);
CREATE INDEX IF NOT EXISTS idx_groups_sort ON item_groups(kind, sort_order, id);

CREATE TABLE IF NOT EXISTS devices (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL DEFAULT '',
    ip           TEXT NOT NULL DEFAULT '',
    vendor       TEXT NOT NULL DEFAULT '',
    model        TEXT NOT NULL DEFAULT '',
    serial_no    TEXT NOT NULL DEFAULT '',
    snmp_version TEXT NOT NULL DEFAULT '2c',
    port         INTEGER NOT NULL DEFAULT 161,
    community    TEXT NOT NULL DEFAULT 'public',
    sec_level    TEXT NOT NULL DEFAULT 'noAuthNoPriv',
    username     TEXT NOT NULL DEFAULT '',
    auth_algo    TEXT NOT NULL DEFAULT '',
    auth_key     TEXT NOT NULL DEFAULT '',
    priv_algo    TEXT NOT NULL DEFAULT '',
    priv_key     TEXT NOT NULL DEFAULT '',
    timeout      REAL NOT NULL DEFAULT 2.0,
    retries      INTEGER NOT NULL DEFAULT 1,
    interval     INTEGER NOT NULL DEFAULT 0,
    enabled      INTEGER NOT NULL DEFAULT 1,
    status       TEXT NOT NULL DEFAULT 'unknown',
    fail_count   INTEGER NOT NULL DEFAULT 0,
    uptime       INTEGER NOT NULL DEFAULT 0,
    last_ok_ts   INTEGER NOT NULL DEFAULT 0,
    last_ts      INTEGER NOT NULL DEFAULT 0,
    last_error   TEXT NOT NULL DEFAULT '',
    template_id  INTEGER NOT NULL DEFAULT 0,
    remark       TEXT NOT NULL DEFAULT '',
    -- 设备分组：group_id 指向 item_groups.id（0 = 未分组），
    -- group_name 是分组名的冗余快照，便于列表 / 导出直接读，改名时由数据层一起同步
    group_id     INTEGER NOT NULL DEFAULT 0,
    group_name   TEXT NOT NULL DEFAULT '',
    -- 网络访问控制：SSH 登录凭据。远程连接与下发配置都用它，
    -- 与上面那组 SNMP 凭据同属一台设备，所以不再单独建一张设备表。
    ssh_enabled  INTEGER NOT NULL DEFAULT 0,
    ssh_port     INTEGER NOT NULL DEFAULT 22,
    ssh_user     TEXT NOT NULL DEFAULT '',
    ssh_pass     TEXT NOT NULL DEFAULT '',
    ssh_account_id INTEGER NOT NULL DEFAULT 0,
    ssh_status   TEXT NOT NULL DEFAULT '',
    ssh_last_ts  INTEGER NOT NULL DEFAULT 0,
    ssh_last_error TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip);

CREATE TABLE IF NOT EXISTS metric_templates (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    builtin     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tpl_name ON metric_templates(name);

CREATE TABLE IF NOT EXISTS template_metrics (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    template_id   INTEGER NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    oid           TEXT NOT NULL DEFAULT '',
    dtype         TEXT NOT NULL DEFAULT 'Gauge32',
    unit          TEXT NOT NULL DEFAULT '',
    unit_from     TEXT NOT NULL DEFAULT '',
    chart_style   TEXT NOT NULL DEFAULT '',
    var_name      TEXT NOT NULL DEFAULT '',
    agg           TEXT NOT NULL DEFAULT '',
    alert_enabled INTEGER NOT NULL DEFAULT 1,
    sort_order    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_tpl_metric_tpl ON template_metrics(template_id);

CREATE TABLE IF NOT EXISTS device_metrics (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     INTEGER NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    oid           TEXT NOT NULL DEFAULT '',
    dtype         TEXT NOT NULL DEFAULT 'Gauge32',
    unit          TEXT NOT NULL DEFAULT '',
    unit_from     TEXT NOT NULL DEFAULT '',
    chart_style   TEXT NOT NULL DEFAULT '',
    var_name      TEXT NOT NULL DEFAULT '',
    agg           TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL DEFAULT 'template',
    alert_enabled INTEGER NOT NULL DEFAULT 1,
    sort_order    INTEGER NOT NULL DEFAULT 0,
    last_value    REAL,
    last_ts       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dev_metric_dev ON device_metrics(device_id);

CREATE TABLE IF NOT EXISTS metric_samples (
    device_id  INTEGER NOT NULL,
    metric_id  INTEGER NOT NULL,
    res        TEXT NOT NULL DEFAULT 'raw',
    ts         INTEGER NOT NULL,
    value      REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_samples_uniq
    ON metric_samples(device_id, metric_id, res, ts);
CREATE INDEX IF NOT EXISTS idx_samples_scan ON metric_samples(res, ts);

CREATE TABLE IF NOT EXISTS var_mappings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    match_type TEXT NOT NULL DEFAULT '按 OID',
    pattern    TEXT NOT NULL DEFAULT '',
    var_name   TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS servers (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT '',
    -- 服务器分组与网络设备分组是两套独立的分组（item_groups.kind 区分）
    group_id      INTEGER NOT NULL DEFAULT 0,
    group_name    TEXT NOT NULL DEFAULT '',
    ssh_port      INTEGER NOT NULL DEFAULT 22,
    username      TEXT NOT NULL DEFAULT '',
    password      TEXT NOT NULL DEFAULT '',
    script_path   TEXT NOT NULL DEFAULT 'C:\\check.ps1',
    enabled       INTEGER NOT NULL DEFAULT 1,
    status        TEXT NOT NULL DEFAULT 'unknown',
    fail_count    INTEGER NOT NULL DEFAULT 0,
    last_ok_ts    INTEGER NOT NULL DEFAULT 0,
    last_ts       INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    script_ready  INTEGER NOT NULL DEFAULT 0,
    os_version    TEXT NOT NULL DEFAULT '',
    uptime_secs   INTEGER NOT NULL DEFAULT 0,
    boot_time     TEXT NOT NULL DEFAULT '',
    mem_total     REAL NOT NULL DEFAULT 0,
    mem_used      REAL NOT NULL DEFAULT 0,
    -- 各分区占用（JSON 文本）：[{"name":"C:","total":字节,"used":字节,"percent":使用率}]
    disks         TEXT NOT NULL DEFAULT '',
    remark        TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_servers_ip ON servers(ip);

-- 连通性探测：两级结构。conn_devs 是"要 SSH 登录进去跑 ping 的那台设备"
-- （一台设备一次 SSH 会话），conn_items 是它下面的探测项（源地址 ip1 → 目标
-- 地址 ip2），一条探测项就是一轮里的其中一条 ping 命令。
-- device_id 指向 devices.id；device_name / device_ip / vendor 是快照，
-- 设备被改名或删除后列表仍然显示得出来（读取时以 devices 表为准覆盖）。
CREATE TABLE IF NOT EXISTS conn_devs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id    INTEGER NOT NULL DEFAULT 0,
    device_name  TEXT NOT NULL DEFAULT '',
    device_ip    TEXT NOT NULL DEFAULT '',
    vendor       TEXT NOT NULL DEFAULT '',
    -- 一台设备一轮探测的间隔（秒）与判定为不通前允许的连续失败次数
    interval     INTEGER NOT NULL DEFAULT 30,
    fail_times   INTEGER NOT NULL DEFAULT 3,
    -- 每条 ping 命令发送几个包（ping -c N / ping ... repeat N）
    packet_count INTEGER NOT NULL DEFAULT 5,
    enabled      INTEGER NOT NULL DEFAULT 1,
    remark       TEXT NOT NULL DEFAULT '',
    -- 最近一次 SSH 会话是否建立成功（登录失败时整台设备本轮不做判定）
    ssh_ok       INTEGER NOT NULL DEFAULT 0,
    ssh_error    TEXT NOT NULL DEFAULT '',
    last_ts      INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_conn_devs_device ON conn_devs(device_id);

CREATE TABLE IF NOT EXISTS conn_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dev_id      INTEGER NOT NULL DEFAULT 0,
    src_ip      TEXT NOT NULL DEFAULT '',
    dst_ip      TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    remark      TEXT NOT NULL DEFAULT '',
    -- 最近一次判定结果：ok / lost / error / unknown；未达连续失败阈值时按 ok 看待
    -- error = 这一轮 ping 命令没跑成（源地址不在设备上、命令被拒），判定不了通不
    -- 通。以前这种情况直接跳过不写库，界面就一直挂着上一次的 ok（显示「连通」），
    -- 实际每轮都失败，跟「测试」看到的结果对不上。
    state       TEXT NOT NULL DEFAULT 'unknown',
    rtt         REAL NOT NULL DEFAULT -1,
    -- 连续失败（丢包）次数，ping 通一次就清零
    loss_count  INTEGER NOT NULL DEFAULT 0,
    -- 最近一次「判定不了」的原因（state = error 时给界面看）
    last_error  TEXT NOT NULL DEFAULT '',
    last_ts     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_conn_items_dev ON conn_items(dev_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_conn_items_path ON conn_items(dev_id, src_ip, dst_ip);

CREATE TABLE IF NOT EXISTS server_samples (
    server_id  INTEGER NOT NULL,
    metric_key TEXT NOT NULL DEFAULT '',
    res        TEXT NOT NULL DEFAULT 'raw',
    ts         INTEGER NOT NULL,
    value      REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_srv_samples_uniq
    ON server_samples(server_id, metric_key, res, ts);
CREATE INDEX IF NOT EXISTS idx_srv_samples_scan ON server_samples(res, ts);

CREATE TABLE IF NOT EXISTS alert_rules (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL DEFAULT '',
    level        TEXT NOT NULL DEFAULT '警告',
    -- 已废弃：规则现在两类设备通用，这一列只用来还原老规则的纯数字 device_ids
    device_kind  TEXT NOT NULL DEFAULT 'device',
    scope        TEXT NOT NULL DEFAULT 'all',
    -- 指定设备的引用清单，如 "net:3,server:2"（老数据是纯数字，按 device_kind 还原）
    device_ids   TEXT NOT NULL DEFAULT '',
    expr         TEXT NOT NULL DEFAULT '',
    duration_sec INTEGER NOT NULL DEFAULT 0,
    channels     TEXT NOT NULL DEFAULT 'dingtalk',
    content_tpl  TEXT NOT NULL DEFAULT '',
    recover_tpl  TEXT NOT NULL DEFAULT '',
    -- 恢复消息开关：0 = 只推告警、恢复正常时不再推恢复消息
    recover_enabled INTEGER NOT NULL DEFAULT 1,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS alert_records (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           INTEGER NOT NULL DEFAULT 0,
    device_kind  TEXT NOT NULL DEFAULT 'device',
    device_id    INTEGER NOT NULL DEFAULT 0,
    device_name  TEXT NOT NULL DEFAULT '',
    rule_id      INTEGER NOT NULL DEFAULT 0,
    rule_name    TEXT NOT NULL DEFAULT '',
    level        TEXT NOT NULL DEFAULT '警告',
    metric_name  TEXT NOT NULL DEFAULT '',
    metric_key   TEXT NOT NULL DEFAULT '',
    value        REAL,
    content      TEXT NOT NULL DEFAULT '',
    channel      TEXT NOT NULL DEFAULT '',
    pushed       INTEGER NOT NULL DEFAULT 0,
    push_error   TEXT NOT NULL DEFAULT '',
    recovered_ts INTEGER NOT NULL DEFAULT 0,
    -- 处理状态：ack_ts 为 0 表示还没人认领
    ack_ts       INTEGER NOT NULL DEFAULT 0,
    ack_by       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alert_ts ON alert_records(ts);
CREATE INDEX IF NOT EXISTS idx_alert_dev ON alert_records(device_id);
-- 「还没恢复」的记录通常只有几十条，做个部分索引，自愈收尾时不用全表扫
CREATE INDEX IF NOT EXISTS idx_alert_open ON alert_records(recovered_ts)
    WHERE recovered_ts = 0;
-- idx_alert_kind_dev 依赖 device_kind 列，旧库补列后才能建，见 _migrate()
""" + ALERT_STATES_DDL


def _keystream(secret: str, length: int) -> bytes:
    out = bytearray()
    counter = 0
    seed = secret.encode("utf-8")
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def obfuscate(value: str, secret: str) -> str:
    if not value:
        return ""
    raw = value.encode("utf-8")
    stream = _keystream(secret, len(raw))
    return "enc:" + base64.b64encode(
        bytes(a ^ b for a, b in zip(raw, stream))
    ).decode("ascii")


def deobfuscate(value: str, secret: str) -> str:
    if not value:
        return ""
    if not value.startswith("enc:"):
        return value  # 兼容手工写进库的明文
    try:
        raw = base64.b64decode(value[4:])
    except (ValueError, TypeError):
        return ""
    stream = _keystream(secret, len(raw))
    return bytes(a ^ b for a, b in zip(raw, stream)).decode("utf-8", "replace")


class MonitorStore:
    """设备监控的数据访问对象（复用 Database 的线程内连接）。"""

    # 温度指标已从本系统移除，这里保留变量名用于清理历史数据
    TEMP_VAR_NAME = "temp"

    DEVICE_FIELDS = (
        "name", "ip", "vendor", "model", "serial_no", "snmp_version", "port", "community",
        "sec_level", "username", "auth_algo", "auth_key", "priv_algo", "priv_key",
        "timeout", "retries", "interval", "enabled", "template_id", "remark",
        "group_id", "group_name",
        # 网络访问控制用的 SSH 凭据（与 SNMP 那组彼此独立）
        "ssh_enabled", "ssh_port", "ssh_user", "ssh_pass", "ssh_account_id",
    )
    # 这里的字段一律加密入库；读列表时只回 *_set 标志，回详情才解密
    SECRET_FIELDS = ("community", "auth_key", "priv_key", "ssh_pass")
    # 规则不再分「网络设备 / 服务器」，device_kind 已废弃：老库里的值只用来
    # 还原早期的纯数字 device_ids（见 alert_rule_refs），新规则不再写这一列。
    RULE_FIELDS = ("name", "level", "device_kind", "scope", "device_ids", "expr",
                   "duration_sec", "channels", "content_tpl", "recover_tpl",
                   "recover_enabled", "enabled")

    # 「采样点数」是一整张表的 COUNT，现场千万行时单次要好几秒，而它只是页面上的
    # 一个展示数字：缓存这么久，过期后由后台线程重新算。
    SAMPLE_STATS_TTL = 900.0

    def __init__(self, db: Database, secret: str = ""):
        self.db = db
        self.secret = secret or "monitor-fallback-secret"
        self._sample_stats_lock = threading.Lock()
        self._sample_stats_cache: tuple = (0.0, None)
        # 「谁在算采样点数」：单飞用，拿到锁的线程去扫表，其它线程立刻拿旧值走
        self._sample_stats_compute = threading.Lock()

    def connect(self) -> sqlite3.Connection:
        return self.db.connect()

    def init_schema(self) -> None:
        conn = self.connect()
        with conn:
            conn.executescript(SCHEMA)
            self._migrate(conn)
        self.seed_defaults()
        # 温度已从监控指标里移除：老库里残留的温度指标、采样点和变量映射一并清掉（幂等）
        self.purge_temperature()
        # 老数据没有记录「设备用了哪个模板」，这里按指标 OID 推断一次绑定关系
        self.bind_device_templates()

    @staticmethod
    def _migrate(conn: sqlite3.Connection) -> None:
        """给旧版本留下的数据库补上后来新增的列。"""
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(devices)")}
        if "serial_no" not in existing:
            conn.execute("ALTER TABLE devices ADD COLUMN serial_no TEXT NOT NULL DEFAULT ''")
        if "template_id" not in existing:
            conn.execute("ALTER TABLE devices ADD COLUMN template_id INTEGER NOT NULL DEFAULT 0")
        # 网络访问控制给设备表补的 SSH 凭据列（老库打开时补齐，值都是"未配置"）
        ssh_columns = (
            ("ssh_enabled", "INTEGER NOT NULL DEFAULT 0"),
            ("ssh_port", "INTEGER NOT NULL DEFAULT 22"),
            ("ssh_user", "TEXT NOT NULL DEFAULT ''"),
            ("ssh_pass", "TEXT NOT NULL DEFAULT ''"),
            ("ssh_account_id", "INTEGER NOT NULL DEFAULT 0"),
            ("ssh_status", "TEXT NOT NULL DEFAULT ''"),
            ("ssh_last_ts", "INTEGER NOT NULL DEFAULT 0"),
            ("ssh_last_error", "TEXT NOT NULL DEFAULT ''"),
        )
        for column, ddl in ssh_columns:
            if column not in existing:
                conn.execute(f"ALTER TABLE devices ADD COLUMN {column} {ddl}")
        if "group_name" not in existing:
            # 设备分组（后加的列）：老库里的设备一律视为「未分组」
            conn.execute("ALTER TABLE devices ADD COLUMN group_name TEXT NOT NULL DEFAULT ''")
        if "group_id" not in existing:
            # 分组从「自由文本」升级成正式的分组表引用，老的 group_name 下面会回填
            conn.execute("ALTER TABLE devices ADD COLUMN group_id INTEGER NOT NULL DEFAULT 0")

        servers = {row["name"] for row in conn.execute("PRAGMA table_info(servers)")}
        if servers and "os_version" not in servers:
            # 采集脚本回报的操作系统版本（Win32_OperatingSystem.Caption）
            conn.execute("ALTER TABLE servers ADD COLUMN os_version TEXT NOT NULL DEFAULT ''")
        if servers and "uptime_secs" not in servers:
            # 采集脚本回报的已运行时长（秒）
            conn.execute("ALTER TABLE servers ADD COLUMN uptime_secs INTEGER NOT NULL DEFAULT 0")
        if servers and "boot_time" not in servers:
            # 采集脚本回报的最近一次开机时间（原样保存脚本输出的文本）
            conn.execute("ALTER TABLE servers ADD COLUMN boot_time TEXT NOT NULL DEFAULT ''")
        if servers and "mem_total" not in servers:
            # 采集脚本回报的内存容量（GB）
            conn.execute("ALTER TABLE servers ADD COLUMN mem_total REAL NOT NULL DEFAULT 0")
        if servers and "mem_used" not in servers:
            # 采集脚本回报的已使用内存（GB）
            conn.execute("ALTER TABLE servers ADD COLUMN mem_used REAL NOT NULL DEFAULT 0")
        if servers and "disks" not in servers:
            # 采集脚本回报的各分区占用（JSON 文本）
            conn.execute("ALTER TABLE servers ADD COLUMN disks TEXT NOT NULL DEFAULT ''")
        if servers and "group_id" not in servers:
            # 服务器分组：与网络设备分组各自独立的一套
            conn.execute("ALTER TABLE servers ADD COLUMN group_id INTEGER NOT NULL DEFAULT 0")

        # 「每条 ping 发几个包」是后加的设备级参数：老库补列，默认与设备默认包数一致
        conn_devs = {row["name"] for row in conn.execute("PRAGMA table_info(conn_devs)")}
        if conn_devs and "packet_count" not in conn_devs:
            conn.execute(
                "ALTER TABLE conn_devs ADD COLUMN packet_count INTEGER NOT NULL DEFAULT %d"
                % CONN_PACKET_DEFAULT
            )

        conn_items = {row["name"] for row in conn.execute("PRAGMA table_info(conn_items)")}
        if conn_items and "last_error" not in conn_items:
            # 「命令没跑成」的原因：老库补列，历史行的 state 不动
            conn.execute("ALTER TABLE conn_items ADD COLUMN last_error TEXT NOT NULL DEFAULT ''")

        rules = {row["name"] for row in conn.execute("PRAGMA table_info(alert_rules)")}
        if "recover_tpl" not in rules:
            # 告警恢复后的消息模板：留空表示用内置默认文案
            conn.execute("ALTER TABLE alert_rules ADD COLUMN recover_tpl TEXT NOT NULL DEFAULT ''")
        if "device_kind" not in rules:
            # 规则管哪一类对象：device=网络设备，server=服务器，log=日志监听实例
            conn.execute(
                "ALTER TABLE alert_rules ADD COLUMN device_kind TEXT NOT NULL DEFAULT 'device'"
            )
        if rules and "recover_enabled" not in rules:
            # 恢复消息开关：老规则默认开启，行为与升级前一致
            conn.execute(
                "ALTER TABLE alert_rules ADD COLUMN recover_enabled INTEGER NOT NULL DEFAULT 1"
            )

        records = {row["name"] for row in conn.execute("PRAGMA table_info(alert_records)")}
        if records and "device_kind" not in records:
            conn.execute(
                "ALTER TABLE alert_records ADD COLUMN device_kind TEXT NOT NULL DEFAULT 'device'"
            )
        # 「处理人 / 确认时间」是后加的，旧库补列，老记录保持"未确认"
        if records and "ack_ts" not in records:
            conn.execute(
                "ALTER TABLE alert_records ADD COLUMN ack_ts INTEGER NOT NULL DEFAULT 0"
            )
        if records and "ack_by" not in records:
            conn.execute(
                "ALTER TABLE alert_records ADD COLUMN ack_by TEXT NOT NULL DEFAULT ''"
            )
        if records:
            # 这条索引列在旧库里还不存在，必须等上面的补列完成后再建
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alert_kind_dev "
                "ON alert_records(device_kind, device_id)"
            )

        states = {row["name"] for row in conn.execute("PRAGMA table_info(alert_states)")}
        if states and "device_kind" not in states:
            # 主键要加 device_kind（两类设备的 id 会撞车），SQLite 改不了主键，
            # 只能按新结构重建整张表；旧数据都算网络设备的，沿用 'device'
            conn.execute("ALTER TABLE alert_states RENAME TO alert_states_legacy")
            conn.execute(ALERT_STATES_DDL)
            conn.execute(
                "INSERT OR REPLACE INTO alert_states(device_kind, device_id, rule_id, "
                "since_ts, last_push_ts, active, last_value) "
                "SELECT 'device', device_id, rule_id, since_ts, last_push_ts, active, last_value "
                "FROM alert_states_legacy"
            )
            conn.execute("DROP TABLE alert_states_legacy")

        # 「静默 / 确认」是后加的列。重建过的表已经带上了，这里再读一次结构，
        # 只给真正缺列的旧库补，避免重复 ADD COLUMN 报错。
        states = {row["name"] for row in conn.execute("PRAGMA table_info(alert_states)")}
        if states and "silence_until" not in states:
            conn.execute(
                "ALTER TABLE alert_states ADD COLUMN silence_until INTEGER NOT NULL DEFAULT 0"
            )
        if states and "ack_ts" not in states:
            conn.execute(
                "ALTER TABLE alert_states ADD COLUMN ack_ts INTEGER NOT NULL DEFAULT 0"
            )
        if states and "ack_by" not in states:
            conn.execute(
                "ALTER TABLE alert_states ADD COLUMN ack_by TEXT NOT NULL DEFAULT ''"
            )
        # 「恢复通知冷却时间」也是后加的列：旧库补 0，表示还没有发过恢复通知，
        # 不影响下一轮真实恢复的推送
        if states and "recover_ts" not in states:
            conn.execute(
                "ALTER TABLE alert_states ADD COLUMN recover_ts INTEGER NOT NULL DEFAULT 0"
            )

        # 「采集单位 / 图例样式」是后加的列：unit 存展示单位，unit_from 存设备上报值
        # 的单位，chart_style 决定图例画折线还是按时间/纯数值显示。旧库补上空值即可，
        # 空值表示沿用老行为（不做换算、样式按数据类型自动判断）。
        for table in ("device_metrics", "template_metrics"):
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            if columns and "unit_from" not in columns:
                conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN unit_from TEXT NOT NULL DEFAULT ''"
                )
            if columns and "chart_style" not in columns:
                conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN chart_style TEXT NOT NULL DEFAULT ''"
                )
            # agg：采集方式。空 = 直接 GET 这一个 OID（当前值）；'avg' = 遍历该 OID
            # 子树取平均值（按 CPU 核 / 端口取均值）；'sum' = 子树求和（总量类指标）
            if columns and "agg" not in columns:
                conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN agg TEXT NOT NULL DEFAULT ''"
                )

        # 老库里分组只是一个自由文本字段，这里把它升级成正式的分组记录（幂等）
        MonitorStore._backfill_groups(conn)

    @staticmethod
    def _backfill_groups(conn: sqlite3.Connection) -> None:
        """把 devices / servers 里自由文本的 group_name 迁移成 item_groups 记录。

        只在设备还没挂到分组（group_id = 0）且 group_name 非空时处理，重复执行安全：
        同名分组会复用已有记录，不会产生重复行。
        """
        for table, kind in (("devices", KIND_DEVICE), ("servers", KIND_SERVER)):
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            if "group_id" not in columns or "group_name" not in columns:
                continue
            rows = conn.execute(
                f"SELECT DISTINCT TRIM(group_name) AS name FROM {table} "
                "WHERE TRIM(COALESCE(group_name, '')) <> '' AND COALESCE(group_id, 0) = 0"
            ).fetchall()
            for row in rows:
                name = str(row["name"] or "").strip()
                if not name:
                    continue
                found = conn.execute(
                    "SELECT id FROM item_groups WHERE kind = ? AND parent_id = 0 AND name = ?",
                    (kind, name),
                ).fetchone()
                group_id = int(found["id"]) if found else int(
                    conn.execute(
                        "INSERT INTO item_groups(kind, name, parent_id, sort_order, created_at) "
                        "VALUES (?, ?, 0, 0, ?)",
                        (kind, name, now_text()),
                    ).lastrowid
                )
                conn.execute(
                    f"UPDATE {table} SET group_id = ?, group_name = ? WHERE TRIM(group_name) = ?",
                    (group_id, name, name),
                )

    def bind_device_templates(self) -> int:
        """给没有模板来源的设备补上「设备 → 指标模板」的绑定。

        早期版本的设备记录里没有模板字段，这里用「指标 OID 集合完全一致」来推断：
        某台设备当前配置的指标 OID 与某个模板的指标 OID 集合相同时，就认为它用的是
        该模板。只处理 template_id 仍为 0 的设备，因此重复执行不会覆盖已有的绑定。
        返回本次新绑定的设备数量。
        """
        conn = self.connect()
        template_oids: dict = {}
        for row in conn.execute(
            "SELECT template_id, oid FROM template_metrics WHERE TRIM(oid) != ''"
        ).fetchall():
            template_oids.setdefault(int(row["template_id"]), set()).add(str(row["oid"]).strip())
        template_oids = {tid: oids for tid, oids in template_oids.items() if oids}
        if not template_oids:
            return 0

        bound = 0
        with conn:
            rows = conn.execute("SELECT id FROM devices WHERE template_id = 0").fetchall()
            for row in rows:
                device_id = int(row["id"])
                oids = {
                    str(item["oid"]).strip()
                    for item in conn.execute(
                        "SELECT oid FROM device_metrics "
                        "WHERE device_id = ? AND TRIM(oid) != ''",
                        (device_id,),
                    ).fetchall()
                }
                if not oids:
                    continue
                match = next(
                    (tid for tid, want in template_oids.items() if want == oids), None
                )
                if match is None:
                    continue
                conn.execute(
                    "UPDATE devices SET template_id = ? WHERE id = ?", (match, device_id)
                )
                bound += 1
        return bound

    def list_devices_by_template(self, template_id: int) -> list:
        """所有绑定了该模板的设备（不论启用与否）。"""
        return [
            self._device_row(row, reveal=False)
            for row in self.connect().execute(
                "SELECT * FROM devices WHERE template_id = ? ORDER BY id", (int(template_id),)
            ).fetchall()
        ]

    def purge_temperature(self) -> dict:
        """删除所有温度相关的配置与数据（模板指标、设备指标、采样点、变量映射）。

        温度不再是本系统采集的指标。清理是幂等的：每次打开数据库都会跑一遍，
        保证升级上来的老库、以及手工导入模板带进来的温度指标不会继续采集和告警。
        """
        conn = self.connect()
        removed = {"template_metrics": 0, "device_metrics": 0, "samples": 0, "mappings": 0}
        with conn:
            template_ids = [
                int(row["id"]) for row in conn.execute(
                    "SELECT id FROM template_metrics WHERE var_name = ? OR name LIKE '%温度%'",
                    (self.TEMP_VAR_NAME,),
                ).fetchall()
            ]
            if template_ids:
                conn.executemany("DELETE FROM template_metrics WHERE id = ?",
                                 [(item,) for item in template_ids])
                removed["template_metrics"] = len(template_ids)

            metric_ids = [
                int(row["id"]) for row in conn.execute(
                    "SELECT id FROM device_metrics WHERE var_name = ? OR name LIKE '%温度%'",
                    (self.TEMP_VAR_NAME,),
                ).fetchall()
            ]
            if metric_ids:
                marks = ",".join("?" for _ in metric_ids)
                removed["samples"] = conn.execute(
                    f"DELETE FROM metric_samples WHERE metric_id IN ({marks})", metric_ids
                ).rowcount or 0
                conn.executemany("DELETE FROM device_metrics WHERE id = ?",
                                 [(item,) for item in metric_ids])
                removed["device_metrics"] = len(metric_ids)

            removed["mappings"] = conn.execute(
                "DELETE FROM var_mappings WHERE var_name = ? OR pattern LIKE '%温度%'",
                (self.TEMP_VAR_NAME,),
            ).rowcount or 0
        if removed["samples"]:
            self._clear_sample_stats_cache()
        return removed

    def seed_defaults(self) -> None:
        """首次运行时写入内置指标模板与默认变量映射规则。"""
        conn = self.connect()
        if not conn.execute("SELECT COUNT(*) FROM metric_templates").fetchone()[0]:
            for name, rows in BUILTIN_TEMPLATES.items():
                with conn:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO metric_templates(name, description, builtin, created_at) "
                        "VALUES(?, ?, 1, ?)",
                        (name, "内置模板", now_text()),
                    )
                    template_id = cur.lastrowid
                if template_id:
                    self._write_template_metrics(conn, template_id, rows)
        if not conn.execute("SELECT COUNT(*) FROM var_mappings").fetchone()[0]:
            with conn:
                conn.executemany(
                    "INSERT INTO var_mappings(match_type, pattern, var_name, sort_order) "
                    "VALUES(?, ?, ?, ?)",
                    [(m[0], m[1], m[2], i) for i, m in enumerate(BUILTIN_MAPPINGS)],
                )

    # ------------------------------------------------------------ 分组
    # 网络设备与服务器各自一套分组（item_groups.kind 区分），每套最多两级：
    # parent_id = 0 是一级分组，否则挂在某个一级分组下面当二级分组。
    # 设备/服务器上的 group_id 是唯一依据，group_name 只是跟着同步的名字快照。

    GROUP_TABLES = {KIND_DEVICE: "devices", KIND_SERVER: "servers"}
    GROUP_NAME_MAX = 40

    @staticmethod
    def _group_rows(conn, kind: str) -> list:
        return [dict(row) for row in conn.execute(
            "SELECT id, kind, name, parent_id, sort_order, remark, created_at "
            "FROM item_groups WHERE kind = ? ORDER BY parent_id, sort_order, id",
            (norm_kind(kind),),
        ).fetchall()]

    def _group_map(self, kind: str) -> dict:
        """{分组 id: 分组行}；列表接口用它把分组路径补到每一行上。"""
        return {int(g["id"]): g for g in self._group_rows(self.connect(), kind)}

    @staticmethod
    def _group_total(node: dict) -> int:
        node["total"] = int(node["count"]) + sum(
            MonitorStore._group_total(child) for child in node["children"])
        return node["total"]

    def list_groups(self, kind: str = KIND_DEVICE) -> list:
        """两级分组树；每个节点带成员数 count（直接挂载）与 total（含子分组）。"""
        kind = norm_kind(kind)
        conn = self.connect()
        rows = self._group_rows(conn, kind)
        counts: dict = {}
        for row in conn.execute(
            f"SELECT group_id, COUNT(*) AS cnt FROM {self.GROUP_TABLES[kind]} "
            "WHERE COALESCE(group_id, 0) > 0 GROUP BY group_id"
        ).fetchall():
            counts[int(row["group_id"])] = int(row["cnt"])
        by_id: dict = {}
        for row in rows:
            row["id"] = int(row["id"])
            row["parent_id"] = int(row["parent_id"])
            row["count"] = counts.get(row["id"], 0)
            row["total"] = row["count"]
            row["children"] = []
            by_id[row["id"]] = row
        roots = []
        for row in rows:
            parent = by_id.get(row["parent_id"])
            if parent is None:
                row["parent_id"] = 0
                roots.append(row)
            else:
                parent["children"].append(row)
        for root in roots:
            self._group_total(root)
        return roots

    def list_group_options(self, kind: str = KIND_DEVICE) -> list:
        """扁平的分组清单（带 level / path），各页面的分组下拉直接照着渲染。"""
        out = []
        for root in self.list_groups(kind):
            out.append({"id": root["id"], "name": root["name"], "parent_id": 0,
                        "level": 1, "path": root["name"], "count": root["count"],
                        "total": root["total"], "sort_order": root["sort_order"]})
            for child in root["children"]:
                out.append({"id": child["id"], "name": child["name"],
                            "parent_id": root["id"], "level": 2,
                            "path": root["name"] + " / " + child["name"],
                            "count": child["count"], "total": child["total"],
                            "sort_order": child["sort_order"]})
        return out

    def get_group(self, group_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT id, kind, name, parent_id, sort_order, remark, created_at "
            "FROM item_groups WHERE id = ?", (int(group_id),)).fetchone()
        return dict(row) if row else None

    def _check_group_name(self, conn, kind: str, name: str, parent_id: int,
                          exclude_id: int = 0) -> str:
        name = str(name or "").strip()
        if not name:
            raise ValueError("分组名称不能为空")
        if len(name) > self.GROUP_NAME_MAX:
            raise ValueError(f"分组名称最多 {self.GROUP_NAME_MAX} 个字")
        if parent_id:
            parent = conn.execute(
                "SELECT id, kind, parent_id FROM item_groups WHERE id = ?",
                (int(parent_id),)).fetchone()
            if not parent or norm_kind(parent["kind"]) != kind:
                raise ValueError("上级分组不存在")
            if int(parent["parent_id"]):
                raise ValueError("分组最多两级，不能再挂到二级分组下面")
        clause = "kind = ? AND parent_id = ? AND name = ?"
        params: list = [kind, int(parent_id or 0), name]
        if exclude_id:
            clause += " AND id <> ?"
            params.append(int(exclude_id))
        if conn.execute("SELECT id FROM item_groups WHERE " + clause, params).fetchone():
            raise ValueError("同级下已经有同名分组：" + name)
        return name

    def add_group(self, kind: str, name: str, parent_id: int = 0, remark: str = "") -> int:
        kind = norm_kind(kind)
        parent_id = int(parent_id or 0)
        conn = self.connect()
        with conn:
            name = self._check_group_name(conn, kind, name, parent_id)
            order = int(conn.execute(
                "SELECT COALESCE(MAX(sort_order), 0) + 1 FROM item_groups "
                "WHERE kind = ? AND parent_id = ?", (kind, parent_id)).fetchone()[0])
            cur = conn.execute(
                "INSERT INTO item_groups(kind, name, parent_id, sort_order, remark, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (kind, name, parent_id, order, str(remark or "").strip(), now_text()),
            )
        return int(cur.lastrowid)

    def update_group(self, group_id: int, data: dict) -> bool:
        group = self.get_group(group_id)
        if not group:
            raise ValueError("分组不存在")
        kind = norm_kind(group["kind"])
        parent_id = int(data.get("parent_id", group["parent_id"]) or 0)
        if parent_id == int(group_id):
            raise ValueError("上级分组不能是它自己")
        conn = self.connect()
        with conn:
            name = self._check_group_name(conn, kind, str(data.get("name", group["name"])),
                                          parent_id, exclude_id=int(group_id))
            if parent_id:
                children = conn.execute(
                    "SELECT COUNT(*) FROM item_groups WHERE kind = ? AND parent_id = ?",
                    (kind, int(group_id))).fetchone()[0]
                if children:
                    raise ValueError("该分组下还有子分组，不能再挂到别的分组下面")
            values = {"name": name, "parent_id": parent_id}
            if data.get("sort_order") is not None:
                try:
                    values["sort_order"] = int(data["sort_order"])
                except (TypeError, ValueError):
                    pass
            if data.get("remark") is not None:
                values["remark"] = str(data["remark"]).strip()
            cur = conn.execute(
                "UPDATE item_groups SET " + ", ".join(key + " = ?" for key in values) +
                " WHERE id = ?", list(values.values()) + [int(group_id)])
            if name != str(group["name"]):
                # 改名要带动所有引用：设备/服务器上的名字快照一起更新
                conn.execute(
                    f"UPDATE {self.GROUP_TABLES[kind]} SET group_name = ? WHERE group_id = ?",
                    (name, int(group_id)))
        return cur.rowcount > 0

    def delete_group(self, group_id: int) -> dict:
        """删除分组（连子分组一起）：组内成员退回「未分组」，不会删掉设备本身。"""
        group = self.get_group(group_id)
        if not group:
            raise ValueError("分组不存在")
        kind = norm_kind(group["kind"])
        conn = self.connect()
        with conn:
            ids = [int(group_id)]
            for row in conn.execute(
                "SELECT id FROM item_groups WHERE kind = ? AND parent_id = ?",
                (kind, int(group_id))).fetchall():
                ids.append(int(row["id"]))
            marks = ",".join("?" for _ in ids)
            cur = conn.execute(
                f"UPDATE {self.GROUP_TABLES[kind]} SET group_id = 0, group_name = '' "
                f"WHERE group_id IN ({marks})", ids)
            conn.execute(f"DELETE FROM item_groups WHERE id IN ({marks})", ids)
        return {"groups": len(ids), "items": cur.rowcount}

    def set_group_members(self, group_id: int, ids: list, action: str = "add") -> int:
        """批量把成员挂到分组 / 从分组里移出（只改归属，不动设备本身）。"""
        value = int(group_id or 0)
        group = self.get_group(value) if value else None
        if action != "remove" and not group:
            raise ValueError("分组不存在")
        kind = norm_kind((group or {}).get("kind"))
        clean: list = []
        for one in ids or []:
            try:
                item_id = int(one)
            except (TypeError, ValueError):
                continue
            if item_id > 0 and item_id not in clean:
                clean.append(item_id)
        if not clean:
            return 0
        table = self.GROUP_TABLES[kind]
        marks = ",".join("?" for _ in clean)
        conn = self.connect()
        with conn:
            if action == "remove":
                cur = conn.execute(
                    f"UPDATE {table} SET group_id = 0, group_name = '' "
                    f"WHERE group_id = ? AND id IN ({marks})", [value] + clean)
            else:
                cur = conn.execute(
                    f"UPDATE {table} SET group_id = ?, group_name = ? WHERE id IN ({marks})",
                    [int(group["id"]), str(group["name"])] + clean)
        return cur.rowcount

    def _group_ref(self, kind: str, group_id) -> tuple:
        """把前端传来的分组 id 收敛成 (id, 名称)；不存在或类型对不上按「未分组」处理。"""
        try:
            value = int(group_id or 0)
        except (TypeError, ValueError):
            value = 0
        if value <= 0:
            return 0, ""
        row = self.connect().execute(
            "SELECT id, kind, name FROM item_groups WHERE id = ?", (value,)).fetchone()
        if not row or norm_kind(row["kind"]) != norm_kind(kind):
            return 0, ""
        return int(row["id"]), str(row["name"] or "")

    @staticmethod
    def _fill_group_path(item: dict, groups: dict) -> None:
        """给行数据补上分组路径（一级 / 二级）与排序键，列表和详情共用。"""
        group = groups.get(int(item.get("group_id") or 0))
        if not group:
            item["group_id"] = 0
            item["group_name"] = ""
            item["group_root"] = ""
            item["group_path"] = ""
            item["group_parent_id"] = 0
            item["group_root_sort"] = 0
            item["group_sort"] = 0
            return
        parent = groups.get(int(group["parent_id"])) if int(group["parent_id"]) else None
        item["group_id"] = int(group["id"])
        item["group_name"] = str(group["name"])
        item["group_parent_id"] = int(parent["id"]) if parent else 0
        item["group_root"] = str(parent["name"]) if parent else str(group["name"])
        item["group_root_sort"] = int((parent or group)["sort_order"])
        item["group_sort"] = int(group["sort_order"])
        item["group_path"] = (str(parent["name"]) + " / " + str(group["name"])
                              if parent else str(group["name"]))

    # ------------------------------------------------------------ 设备
    def _encrypt_fields(self, data: dict) -> dict:
        out = dict(data)
        for key in self.SECRET_FIELDS:
            if out.get(key):
                out[key] = obfuscate(str(out[key]), self.secret)
        return out

    def _device_row(self, row, reveal: bool) -> dict:
        item = dict(row)
        for key in self.SECRET_FIELDS:
            stored = item.get(key) or ""
            if reveal:
                item[key] = deobfuscate(stored, self.secret)
            else:
                item[key] = ""
                item[key + "_set"] = bool(stored)
        return item

    def list_devices(self, keyword: str = "", status: str = "") -> list:
        sql = "SELECT * FROM devices"
        clauses, params = [], []
        keyword = (keyword or "").strip()
        if keyword:
            clauses.append("(name LIKE ? OR ip LIKE ? OR vendor LIKE ? OR model LIKE ?)")
            params.extend(["%" + keyword + "%"] * 4)
        if status in (ONLINE, OFFLINE, UNKNOWN):
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id"
        devices = [self._device_row(row, False) for row in self.connect().execute(sql, params)]
        groups = self._group_map(KIND_DEVICE)
        for item in devices:
            self._fill_group_path(item, groups)
        if devices:
            grouped = self._metrics_by_device([d["id"] for d in devices])
            for item in devices:
                item["metrics"] = grouped.get(item["id"], [])
        return devices

    def _metrics_by_device(self, device_ids: list) -> dict:
        if not device_ids:
            return {}
        placeholders = ",".join("?" for _ in device_ids)
        rows = self.connect().execute(
            f"SELECT * FROM device_metrics WHERE device_id IN ({placeholders}) "
            "ORDER BY device_id, sort_order, id",
            device_ids,
        ).fetchall()
        grouped: dict = {}
        for row in rows:
            grouped.setdefault(row["device_id"], []).append(dict(row))
        return grouped

    def get_device(self, device_id: int, reveal: bool = True) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM devices WHERE id = ?", (int(device_id),)
        ).fetchone()
        if not row:
            return None
        item = self._device_row(row, reveal)
        self._fill_group_path(item, self._group_map(KIND_DEVICE))
        item["metrics"] = self.list_device_metrics(device_id)
        return item

    def count_devices(self) -> dict:
        conn = self.connect()
        counts = {ONLINE: 0, OFFLINE: 0, UNKNOWN: 0}
        for row in conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM devices GROUP BY status"
        ).fetchall():
            counts[row["status"] if row["status"] in counts else UNKNOWN] = row["cnt"]
        counts["total"] = sum(counts.values())
        counts["enabled"] = conn.execute(
            "SELECT COUNT(*) FROM devices WHERE enabled = 1"
        ).fetchone()[0]
        return counts

    def _device_address_taken(self, ip: str, port, exclude_id: int | None = None) -> bool:
        """同一地址 + 端口是否已被别的设备占用。"""
        sql = "SELECT id FROM devices WHERE ip = ? AND port = ?"
        params: list = [str(ip), int(port or 161)]
        if exclude_id:
            sql += " AND id != ?"
            params.append(int(exclude_id))
        return self.connect().execute(sql, params).fetchone() is not None

    def add_device(self, data: dict) -> int:
        values = {k: data[k] for k in self.DEVICE_FIELDS if data.get(k) is not None}
        if not str(values.get("name") or "").strip():
            raise ValueError("设备名称不能为空")
        if not str(values.get("ip") or "").strip():
            raise ValueError("设备地址不能为空")
        # 同一地址重复添加会导致重复采集、告警翻倍，这里直接拦掉
        if self._device_address_taken(values.get("ip"), values.get("port")):
            raise ValueError(f"设备地址 {values.get('ip')} 已存在")
        if "group_id" in values:
            values["group_id"], name = self._group_ref(KIND_DEVICE, values.get("group_id"))
            # 分组名跟着分组 id 走；没给分组时保留调用方传来的名字（老接口兼容）
            values["group_name"] = name if values["group_id"] else str(values.get("group_name") or "").strip()
        values = self._encrypt_fields(values)
        values["enabled"] = 1 if values.get("enabled", 1) else 0
        values["ssh_enabled"] = 1 if values.get("ssh_enabled") else 0
        values["created_at"] = now_text()
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"INSERT INTO devices ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def update_device(self, device_id: int, data: dict) -> bool:
        values = {}
        for key in self.DEVICE_FIELDS:
            if key not in data:
                continue
            # 空口令表示"保持原值"，避免编辑设备时把口令清空
            if key in self.SECRET_FIELDS and not data[key]:
                continue
            values[key] = data[key]
        if not values:
            return False
        if "ip" in values or "port" in values:
            current = self.connect().execute(
                "SELECT ip, port FROM devices WHERE id = ?", (int(device_id),)
            ).fetchone()
            if current:
                ip = values.get("ip", current["ip"])
                port = values.get("port", current["port"])
                if self._device_address_taken(ip, port, exclude_id=device_id):
                    raise ValueError(f"设备地址 {ip} 已被其它设备使用")
        if "group_id" in values:
            values["group_id"], name = self._group_ref(KIND_DEVICE, values.get("group_id"))
            values["group_name"] = name if values["group_id"] else str(values.get("group_name") or "").strip()
        values = self._encrypt_fields(values)
        if "enabled" in values:
            values["enabled"] = 1 if values["enabled"] else 0
        if "ssh_enabled" in values:
            values["ssh_enabled"] = 1 if values["ssh_enabled"] else 0
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"UPDATE devices SET {', '.join(k + ' = ?' for k in values)} WHERE id = ?",
                list(values.values()) + [int(device_id)],
            )
        return cur.rowcount > 0

    def delete_device(self, device_id: int) -> bool:
        device_id = int(device_id)
        # 连通性探测是挂在这台设备上的：设备没了，探测设备与探测项一并清掉
        self.drop_conn_of_device(device_id)
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM device_metrics WHERE device_id = ?", (device_id,))
            conn.execute("DELETE FROM metric_samples WHERE device_id = ?", (device_id,))
            # 两类设备的自增 id 会撞号，删状态必须带上类型，否则会误删服务器的告警
            conn.execute("DELETE FROM alert_states WHERE device_kind = ? AND device_id = ?",
                         (_norm_kind(KIND_DEVICE), device_id))
            cur = conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
        # 这台设备的采样点一起没了，条数缓存作废
        self._clear_sample_stats_cache()
        return cur.rowcount > 0

    def set_device_result(self, device_id: int, ok: bool, ts: int, error: str = "",
                          uptime: int | None = None, offline_rounds: int = 3) -> str:
        """记录一轮采集结果，返回更新后的在线状态。"""
        conn = self.connect()
        row = conn.execute(
            "SELECT status, fail_count FROM devices WHERE id = ?", (int(device_id),)
        ).fetchone()
        if not row:
            return UNKNOWN
        fail_count = int(row["fail_count"] or 0)
        status = row["status"] or UNKNOWN
        if ok:
            fail_count, status = 0, ONLINE
        else:
            fail_count += 1
            if fail_count >= max(1, int(offline_rounds)):
                status = OFFLINE

        fields = ["fail_count = ?", "status = ?", "last_ts = ?", "last_error = ?"]
        params = [fail_count, status, int(ts), (error or "")[:200]]
        if ok:
            fields.append("last_ok_ts = ?")
            params.append(int(ts))
            if uptime is not None:
                fields.append("uptime = ?")
                params.append(int(uptime))
        params.append(int(device_id))
        with conn:
            conn.execute(f"UPDATE devices SET {', '.join(fields)} WHERE id = ?", params)
        return status

    def reset_device_status(self) -> None:
        """服务重启后把状态清成"未知"，避免界面上显示过期的在线状态。"""
        conn = self.connect()
        with conn:
            conn.execute("UPDATE devices SET status = ?, fail_count = 0", (UNKNOWN,))

    # ------------------------------------------------------------ 指标
    def list_device_metrics(self, device_id: int) -> list:
        rows = self.connect().execute(
            "SELECT * FROM device_metrics WHERE device_id = ? ORDER BY sort_order, id",
            (int(device_id),),
        ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _norm_agg(value) -> str:
        """采集方式归一：'avg' 平均值 / 'sum' 和值，其它一律当空（直接取当前值）。"""
        text = str(value or "").strip().lower()
        return text if text in ("avg", "sum") else ""

    def add_device_metric(self, device_id: int, data: dict) -> int:
        conn = self.connect()
        order = conn.execute(
            "SELECT COALESCE(MAX(sort_order), -1) + 1 FROM device_metrics WHERE device_id = ?",
            (int(device_id),),
        ).fetchone()[0]
        with conn:
            cur = conn.execute(
                "INSERT INTO device_metrics(device_id, name, oid, dtype, unit, unit_from, "
                "chart_style, var_name, agg, source, alert_enabled, sort_order) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    int(device_id), (data.get("name") or "").strip(),
                    (data.get("oid") or "").strip(), data.get("dtype") or "Gauge32",
                    data.get("unit") or "", data.get("unit_from") or "",
                    data.get("chart_style") or "", (data.get("var_name") or "").strip(),
                    self._norm_agg(data.get("agg")),
                    data.get("source") or "custom",
                    1 if data.get("alert_enabled", 1) else 0,
                    int(data.get("sort_order", order)),
                ),
            )
        return int(cur.lastrowid)

    def update_device_metric(self, metric_id: int, data: dict) -> bool:
        allowed = ("name", "oid", "dtype", "unit", "unit_from", "chart_style",
                   "var_name", "agg", "source", "alert_enabled", "sort_order")
        values = {k: data[k] for k in allowed if data.get(k) is not None}
        if "alert_enabled" in values:
            values["alert_enabled"] = 1 if values["alert_enabled"] else 0
        if "agg" in values:
            values["agg"] = self._norm_agg(values["agg"])
        if not values:
            return False
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"UPDATE device_metrics SET {', '.join(k + ' = ?' for k in values)} WHERE id = ?",
                list(values.values()) + [int(metric_id)],
            )
        return cur.rowcount > 0

    def delete_device_metric(self, metric_id: int) -> bool:
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM metric_samples WHERE metric_id = ?", (int(metric_id),))
            cur = conn.execute("DELETE FROM device_metrics WHERE id = ?", (int(metric_id),))
        # 这个指标的采样点全删了，条数缓存作废
        self._clear_sample_stats_cache()
        return cur.rowcount > 0

    def replace_device_metrics(self, device_id: int, metrics: list) -> None:
        """用一批指标整体替换某设备的指标（应用模板时使用）。

        带 ``id`` 的按原指标更新（保留历史采样点），不带的则新增，未出现的删除。
        """
        device_id = int(device_id)
        conn = self.connect()
        keep = [int(m["id"]) for m in metrics if m.get("id")]
        with conn:
            if keep:
                marks = ",".join("?" for _ in keep)
                conn.execute(
                    f"DELETE FROM metric_samples WHERE device_id = ? AND metric_id NOT IN ({marks})",
                    [device_id] + keep,
                )
                conn.execute(
                    f"DELETE FROM device_metrics WHERE device_id = ? AND id NOT IN ({marks})",
                    [device_id] + keep,
                )
            else:
                conn.execute("DELETE FROM metric_samples WHERE device_id = ?", (device_id,))
                conn.execute("DELETE FROM device_metrics WHERE device_id = ?", (device_id,))

            for index, metric in enumerate(metrics):
                args = (
                    metric.get("name", ""), metric.get("oid", ""),
                    metric.get("dtype", "Gauge32"), metric.get("unit", ""),
                    metric.get("unit_from", ""), metric.get("chart_style", ""),
                    metric.get("var_name", ""), self._norm_agg(metric.get("agg")),
                    1 if metric.get("alert_enabled", 1) else 0,
                    index, metric.get("source", "template"),
                )
                if metric.get("id"):
                    conn.execute(
                        "UPDATE device_metrics SET name = ?, oid = ?, dtype = ?, unit = ?, "
                        "unit_from = ?, chart_style = ?, var_name = ?, agg = ?, "
                        "alert_enabled = ?, sort_order = ?, source = ? WHERE id = ?",
                        args + (int(metric["id"]),),
                    )
                else:
                    conn.execute(
                        "INSERT INTO device_metrics(device_id, name, oid, dtype, unit, "
                        "unit_from, chart_style, var_name, agg, alert_enabled, sort_order, source) "
                        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (device_id,) + args,
                    )
        # 换了指标就可能删掉采样点，条数缓存跟着作废
        self._clear_sample_stats_cache()

    # ------------------------------------------------------------ 模板
    @staticmethod
    def _template_metric_args(template_id: int, row, index: int) -> tuple:
        """把一个模板指标摊平成落库参数。

        新格式是 [名称, OID, 类型, 展示单位, 采集单位, 图例样式, 变量, 告警, 采集方式]；
        内置模板沿用的老 6 项数组（名称、OID、类型、单位、变量、告警）在这里补齐。
        采集方式留空表示直接 GET 该 OID（当前值），'avg' 遍历子树取平均，'sum' 求和。
        """
        item = list(row)
        if len(item) <= 6:
            old = item + [None] * (6 - len(item))
            item = [old[0], old[1], old[2], old[3], "", "", old[4], old[5]]
        style = item[5] if len(item) > 5 and item[5] in units.CHART_STYLES else ""
        agg = ""
        if len(item) > 8:
            text = str(item[8] or "").strip().lower()
            agg = text if text in ("avg", "sum") else ""
        return (
            int(template_id),
            item[0] if item else "",
            item[1] if len(item) > 1 else "",
            item[2] if len(item) > 2 else "Gauge32",
            item[3] if len(item) > 3 else "",
            item[4] if len(item) > 4 else "",
            style,
            item[6] if len(item) > 6 else "",
            agg,
            1 if (len(item) <= 7 or item[7]) else 0,
            index,
        )

    def _write_template_metrics(self, conn, template_id: int, rows: list) -> None:
        conn.execute("DELETE FROM template_metrics WHERE template_id = ?", (int(template_id),))
        conn.executemany(
            "INSERT INTO template_metrics(template_id, name, oid, dtype, unit, unit_from, "
            "chart_style, var_name, agg, alert_enabled, sort_order) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                MonitorStore._template_metric_args(template_id, row, index)
                for index, row in enumerate(rows)
            ],
        )

    def list_templates(self) -> list:
        conn = self.connect()
        templates = [
            dict(row) for row in conn.execute(
                "SELECT * FROM metric_templates ORDER BY builtin DESC, id"
            ).fetchall()
        ]
        if not templates:
            return templates
        marks = ",".join("?" for _ in templates)
        rows = conn.execute(
            f"SELECT * FROM template_metrics WHERE template_id IN ({marks}) "
            "ORDER BY template_id, sort_order, id",
            [t["id"] for t in templates],
        ).fetchall()
        grouped: dict = {}
        for row in rows:
            grouped.setdefault(row["template_id"], []).append(dict(row))
        # 统计每个模板被多少台设备使用（「一键应用到所有设备」按钮上要显示这个数字）
        counts = {
            int(row["template_id"]): int(row["total"])
            for row in conn.execute(
                "SELECT template_id, COUNT(*) AS total FROM devices "
                "WHERE template_id > 0 GROUP BY template_id"
            ).fetchall()
        }
        for item in templates:
            item["metrics"] = grouped.get(item["id"], [])
            item["device_count"] = counts.get(int(item["id"]), 0)
        return templates

    def get_template(self, template_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM metric_templates WHERE id = ?", (int(template_id),)
        ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["metrics"] = [
            dict(r) for r in self.connect().execute(
                "SELECT * FROM template_metrics WHERE template_id = ? ORDER BY sort_order, id",
                (int(template_id),),
            ).fetchall()
        ]
        return item

    def create_template(self, name: str, description: str = "") -> int:
        name = (name or "").strip()
        if not name:
            raise ValueError("模板名称不能为空")
        conn = self.connect()
        try:
            with conn:
                cur = conn.execute(
                    "INSERT INTO metric_templates(name, description, builtin, created_at) "
                    "VALUES(?, ?, 0, ?)",
                    (name, description or "", now_text()),
                )
        except sqlite3.IntegrityError:
            raise ValueError("模板名称已存在")
        return int(cur.lastrowid)

    def update_template(self, template_id: int, name: str | None = None,
                        description: str | None = None) -> bool:
        values = {}
        if name:
            values["name"] = name.strip()
        if description is not None:
            values["description"] = description
        if not values:
            return False
        conn = self.connect()
        try:
            with conn:
                cur = conn.execute(
                    f"UPDATE metric_templates SET {', '.join(k + ' = ?' for k in values)} WHERE id = ?",
                    list(values.values()) + [int(template_id)],
                )
        except sqlite3.IntegrityError:
            raise ValueError("模板名称已存在")
        return cur.rowcount > 0

    def delete_template(self, template_id: int) -> bool:
        template_id = int(template_id)
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM template_metrics WHERE template_id = ?", (template_id,))
            cur = conn.execute("DELETE FROM metric_templates WHERE id = ?", (template_id,))
        return cur.rowcount > 0

    def set_template_metrics(self, template_id: int, rows: list) -> None:
        conn = self.connect()
        with conn:
            self._write_template_metrics(conn, int(template_id), rows)

    # -------------------------------------------------------- 变量映射
    def list_var_mappings(self) -> list:
        rows = self.connect().execute(
            "SELECT * FROM var_mappings ORDER BY sort_order, id"
        ).fetchall()
        return [dict(row) for row in rows]

    def replace_var_mappings(self, rows: list) -> None:
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM var_mappings")
            conn.executemany(
                "INSERT INTO var_mappings(match_type, pattern, var_name, sort_order) "
                "VALUES(?, ?, ?, ?)",
                [
                    (
                        row.get("match_type") or "按 OID",
                        (row.get("pattern") or "").strip(),
                        (row.get("var_name") or "").strip(),
                        index,
                    )
                    for index, row in enumerate(rows or [])
                    if (row.get("pattern") or "").strip()
                ],
            )

    def suggest_var(self, name: str, oid: str) -> str:
        for mapping in self.list_var_mappings():
            haystack = oid if mapping["match_type"] == "按 OID" else name
            if mapping["pattern"] and mapping["pattern"] in (haystack or ""):
                return mapping["var_name"]
        return ""

    # ------------------------------------------------------------ 采样点
    def insert_samples(self, rows: list) -> int:
        """写入采样点并同步各指标的最新值。rows: [(device_id, metric_id, ts, value)]"""
        if not rows:
            return 0
        conn = self.connect()
        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO metric_samples(device_id, metric_id, res, ts, value) "
                "VALUES(?, ?, 'raw', ?, ?)",
                rows,
            )
            conn.executemany(
                "UPDATE device_metrics SET last_value = ?, last_ts = ? WHERE id = ?",
                [(row[3], row[2], row[1]) for row in rows],
            )
        return len(rows)

    def series(self, device_id: int, metric_id: int, start_ts: int, end_ts: int,
               res: str | None = None) -> list:
        """取一段曲线数据；原始点已被清理时自动回退到更粗的粒度。"""
        span = max(0, int(end_ts) - int(start_ts))
        if res not in (RES_RAW, RES_MIN1, RES_HOUR1):
            if span <= 2 * 3600:
                res = RES_RAW
            elif span <= 3 * 86400:
                res = RES_MIN1
            else:
                res = RES_HOUR1
        rows: list = []
        # 先按时间跨度选粒度，取不到再换其它粒度 —— 新设备刚上线时只有原始点，
        # 而长时间窗口默认选的是聚合点，必须能回退，否则曲线会空着。
        candidates = [res] + [item for item in (RES_RAW, RES_MIN1, RES_HOUR1) if item != res]
        for candidate in candidates:
            rows = self.connect().execute(
                "SELECT ts, value FROM metric_samples WHERE device_id = ? AND metric_id = ? "
                "AND res = ? AND ts BETWEEN ? AND ? ORDER BY ts",
                (int(device_id), int(metric_id), candidate, int(start_ts), int(end_ts)),
            ).fetchall()
            if rows:
                break
        return [{"ts": row["ts"], "value": row["value"]} for row in rows]

    def series_many(self, pairs: list, start_ts: int, end_ts: int,
                    res: str | None = None, bucket: int = 0) -> dict:
        """批量取曲线数据，返回 ``{(device_id, metric_id): [点]}``。

        列表页要按「设备 × 指标」画一堆迷你曲线，逐条调 :meth:`series` 会退化成
        N×M 次查询（每个组合还可能回退粒度再查一次）。这里整批合并，最多查 3 次。

        粒度回退规则与 :meth:`series` 一致：先按时间跨度选粒度，没有数据的组合再
        依次换其它粒度，某个组合在某一档查到数据就不再往下试。

        ``bucket`` 大于 1 时走 :meth:`_series_many_buckets`：把窗口切成这么宽的
        桶、每桶取一个均值点，适合只画几十个点的迷你曲线。
        """
        wanted = {(int(device_id), int(metric_id)) for device_id, metric_id in pairs}
        if not wanted:
            return {}
        span = max(0, int(end_ts) - int(start_ts))
        if res not in (RES_RAW, RES_MIN1, RES_HOUR1):
            if span <= 2 * 3600:
                res = RES_RAW
            elif span <= 3 * 86400:
                res = RES_MIN1
            else:
                res = RES_HOUR1
        candidates = [res] + [item for item in (RES_RAW, RES_MIN1, RES_HOUR1) if item != res]

        conn = self.connect()
        if int(bucket) > 1:
            return self._series_many_buckets(conn, wanted, candidates, start_ts, end_ts,
                                             int(bucket))

        device_ids = sorted({device_id for device_id, _ in wanted})
        metric_ids = sorted({metric_id for _, metric_id in wanted})
        d_marks = ",".join("?" for _ in device_ids)
        m_marks = ",".join("?" for _ in metric_ids)
        sql = (
            "SELECT device_id, metric_id, ts, value FROM metric_samples "
            "WHERE res = ? AND ts BETWEEN ? AND ? "
            f"AND device_id IN ({d_marks}) AND metric_id IN ({m_marks}) "
            "ORDER BY device_id, metric_id, ts"
        )
        series: dict = {}
        pending = set(wanted)
        for candidate in candidates:
            if not pending:
                break
            rows = conn.execute(sql, [candidate, int(start_ts), int(end_ts),
                                      *device_ids, *metric_ids]).fetchall()
            for row in rows:
                key = (row["device_id"], row["metric_id"])
                if key in pending:
                    series.setdefault(key, []).append({"ts": row["ts"], "value": row["value"]})
            # 已经有数据的组合就算定下来了，不再往下回退粒度
            pending -= set(series)
        return series

    def _series_many_buckets(self, conn, wanted: set, candidates: list, start_ts: int,
                             end_ts: int, bucket: int) -> dict:
        """按桶取点：**每个「设备 × 指标」各聚合一次**，桶里求均值。

        列表页要的是「24 小时画 24 个点」，而最近这段时间没有小时聚合点（聚合点是
        raw 超期后才生成的），只能落到 raw 上：现场 raw 有 3200 万行，24 小时窗口
        里约 128 万行，整段捞回 Python 再抽稀要 14 秒（实测
        ``/api/monitor/devices?spark=1``）。

        改成逐个组合起一条 ``GROUP BY``：顺着
        ``idx_samples_uniq(device_id, metric_id, res, ts)`` 只扫这个组合自己的索引
        区间，聚合在 SQL 里做完，回程只有「桶数」那么多行。实测比「整批 IN 再
        GROUP BY」还快一倍多，因为后者会退化成按 ``idx_samples_scan(res, ts)``
        整段扫描、再逐行套 IN 条件。桶点仍然是桶内均值，曲线形状与改前一致。
        """
        sql = (
            "SELECT (ts / ?) * ? AS bucket_ts, AVG(value) AS value FROM metric_samples "
            "WHERE device_id = ? AND metric_id = ? AND res = ? AND ts BETWEEN ? AND ? "
            "GROUP BY bucket_ts"
        )
        cur = conn.cursor()
        series: dict = {}
        # 这段要扫最近 24 小时的原始点（现场约 128 万行）：过一遍设备库的重查询闸门，
        # 别和采样点数统计一起压库；日志库那一路不必跟着排队（见 server/heavy.py）
        with heavy.heavy_query("monitor:spark", db="devices"):
            for device_id, metric_id in sorted(wanted):
                key = (int(device_id), int(metric_id))
                for candidate in candidates:
                    cur.execute(sql, (bucket, bucket, key[0], key[1], candidate,
                                      int(start_ts), int(end_ts)))
                    rows = cur.fetchall()
                    if rows:
                        series[key] = [{"ts": row["bucket_ts"], "value": row["value"]}
                                       for row in rows]
                        break
        return series

    def latest_samples(self, device_ids: list) -> dict:
        """每个设备每个变量的最新值，供列表页快速展示。"""
        if not device_ids:
            return {}
        marks = ",".join("?" for _ in device_ids)
        rows = self.connect().execute(
            f"SELECT device_id, var_name, name, unit, last_value, last_ts "
            f"FROM device_metrics WHERE device_id IN ({marks})",
            device_ids,
        ).fetchall()
        result: dict = {}
        for row in rows:
            result.setdefault(row["device_id"], {})[row["var_name"] or row["name"]] = {
                "value": row["last_value"], "unit": row["unit"], "ts": row["last_ts"],
            }
        return result

    # ------------------------------------------------------------ 告警规则
    def list_alert_rules(self, enabled_only: bool = False) -> list:
        sql = "SELECT * FROM alert_rules"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY id DESC"
        return [dict(row) for row in self.connect().execute(sql).fetchall()]

    def get_alert_rule(self, rule_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM alert_rules WHERE id = ?", (int(rule_id),)
        ).fetchone()
        return dict(row) if row else None

    def add_alert_rule(self, data: dict) -> int:
        values = {k: data[k] for k in self.RULE_FIELDS if data.get(k) is not None}
        if not str(values.get("name") or "").strip():
            raise ValueError("规则名称不能为空")
        if not str(values.get("expr") or "").strip():
            raise ValueError("触发条件不能为空")
        values.setdefault("level", LEVELS[1])
        values.setdefault("scope", "all")
        values.setdefault("channels", "dingtalk")
        values.setdefault("device_kind", KIND_DEVICE)
        values["device_kind"] = norm_kind(values.get("device_kind"))
        values["enabled"] = 1 if values.get("enabled", 1) else 0
        values["recover_enabled"] = 1 if values.get("recover_enabled", 1) else 0
        values["created_at"] = now_text()
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"INSERT INTO alert_rules ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def update_alert_rule(self, rule_id: int, data: dict) -> bool:
        values = {k: data[k] for k in self.RULE_FIELDS if data.get(k) is not None}
        if "expr" in values and not str(values["expr"]).strip():
            raise ValueError("触发条件不能为空")
        if "enabled" in values:
            values["enabled"] = 1 if values["enabled"] else 0
        if "recover_enabled" in values:
            values["recover_enabled"] = 1 if values["recover_enabled"] else 0
        if "device_kind" in values:
            values["device_kind"] = norm_kind(values["device_kind"])
        if not values:
            return False
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"UPDATE alert_rules SET {', '.join(k + ' = ?' for k in values)} WHERE id = ?",
                list(values.values()) + [int(rule_id)],
            )
        return cur.rowcount > 0

    def delete_alert_rule(self, rule_id: int) -> bool:
        rule_id = int(rule_id)
        # 状态行一删就再也没人为这条规则求值，挂在它上面的「进行中」记录永远等
        # 不到恢复分支，所以先就地收尾（把记录标为已恢复），再删状态行和规则本身
        self.close_alert_states(rule_id=rule_id)
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM alert_states WHERE rule_id = ?", (rule_id,))
            cur = conn.execute("DELETE FROM alert_rules WHERE id = ?", (rule_id,))
        return cur.rowcount > 0

    # ------------------------------------------------------------ 告警状态
    def get_alert_state(self, device_id: int, rule_id: int,
                        kind: str = KIND_DEVICE) -> dict:
        kind = _norm_kind(kind)
        row = self.connect().execute(
            "SELECT * FROM alert_states WHERE device_kind = ? AND device_id = ? AND rule_id = ?",
            (kind, int(device_id), int(rule_id)),
        ).fetchone()
        return dict(row) if row else {
            "device_kind": kind, "device_id": int(device_id), "rule_id": int(rule_id),
            "since_ts": 0, "last_push_ts": 0, "active": 0, "last_value": None,
            "silence_until": 0, "ack_ts": 0, "ack_by": "", "recover_ts": 0,
        }

    def save_alert_state(self, device_id: int, rule_id: int, since_ts: int,
                         last_push_ts: int, active: bool, last_value,
                         kind: str = KIND_DEVICE, silence_until: int = 0,
                         ack_ts: int = 0, ack_by: str = "",
                         recover_ts: int = 0) -> None:
        """写回告警状态。

        ``silence_until`` / ``ack_ts`` / ``ack_by`` / ``recover_ts`` 由调用方从
        :meth:`get_alert_state` 读出来再原样传回（页面和飞书卡片可能刚改过），
        不传就等于清零，因此「条件恢复正常」那一支只保留 ``recover_ts``
        ——它是恢复通知的冷却基准，不该随恢复清零。
        """
        kind = _norm_kind(kind)
        conn = self.connect()
        with conn:
            conn.execute(
                "INSERT INTO alert_states(device_kind, device_id, rule_id, since_ts, "
                "last_push_ts, active, last_value, silence_until, ack_ts, ack_by, "
                "recover_ts) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(device_kind, device_id, rule_id) DO UPDATE SET "
                "since_ts = excluded.since_ts, last_push_ts = excluded.last_push_ts, "
                "active = excluded.active, last_value = excluded.last_value, "
                "silence_until = excluded.silence_until, ack_ts = excluded.ack_ts, "
                "ack_by = excluded.ack_by, recover_ts = excluded.recover_ts",
                (kind, int(device_id), int(rule_id), int(since_ts), int(last_push_ts),
                 1 if active else 0, last_value, int(silence_until), int(ack_ts),
                 str(ack_by or "")[:64], int(recover_ts)),
            )

    def close_alert_states(self, ts: int = 0, rule_id: int = 0, device_id: int = 0,
                           kind: str = "") -> int:
        """结束匹配的告警状态：``active`` 清零，进行中的告警记录标为已恢复。

        规则被停用、设备被停用、判定依据被改掉之后，告警引擎再也不会为这些
        状态求值，"条件恢复"那条分支就走不到，``active`` 会一直停在 1，设备
        列表上就会永远显示「告警中」。这类状态必须就地收尾。

        不传任何过滤条件时收尾全部，返回收尾条数。
        """
        ts = int(ts or now_ts())
        clauses, params = ["active = 1"], []
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(int(rule_id))
        if device_id:
            clauses.append("device_id = ?")
            params.append(int(device_id))
        if kind:
            clauses.append("device_kind = ?")
            params.append(_norm_kind(kind))
        where = " AND ".join(clauses)
        conn = self.connect()
        with conn:
            rows = conn.execute(
                "SELECT device_kind, device_id, rule_id FROM alert_states WHERE " + where,
                params,
            ).fetchall()
            if not rows:
                return 0
            conn.execute(
                "UPDATE alert_states SET active = 0, since_ts = 0, last_push_ts = 0, "
                "last_value = NULL, silence_until = 0, ack_ts = 0, ack_by = '' "
                "WHERE " + where,
                params,
            )
            # 状态结束了，挂在它上面的「进行中」记录也不会再有别的机会被标记
            for row in rows:
                conn.execute(
                    "UPDATE alert_records SET recovered_ts = ? WHERE device_kind = ? "
                    "AND device_id = ? AND rule_id = ? AND recovered_ts = 0",
                    (ts, row["device_kind"], row["device_id"], row["rule_id"]),
                )
        return len(rows)

    def reconcile_alert_states(self) -> int:
        """自愈：清掉"再也判定不到"的活动告警状态。

        处理这几类确定不会再被求值的情况：规则已删除 / 规则已停用 / 设备已删除 /
        设备已停用 / 规则还在启用但适用范围里已经没有这台设备（见
        :meth:`_close_out_of_scope_states`）；正常在线告警一条都不碰。

        连通性探测的 ``device_id`` 是探测项 id，探测项被停用、或它所在的探测设备
        被停用，整条都不再探了，同样在这里收尾（删除时已经即时清过，见
        :meth:`delete_conn_item` / :meth:`delete_conn_dev`）。

        启动时跑一次，运行期由采集线程定期再核对（见 collector.RECONCILE_INTERVAL），
        返回收尾条数。
        """
        rows = self.connect().execute(
            "SELECT s.device_kind AS kind, s.device_id AS did, s.rule_id AS rid "
            "FROM alert_states s "
            "LEFT JOIN alert_rules r ON r.id = s.rule_id "
            "LEFT JOIN devices d ON s.device_kind = 'device' AND d.id = s.device_id "
            "LEFT JOIN servers v ON s.device_kind = 'server' AND v.id = s.device_id "
            "LEFT JOIN conn_items ci ON s.device_kind = 'conn' AND ci.id = s.device_id "
            "LEFT JOIN conn_devs cd ON s.device_kind = 'conn' AND cd.id = ci.dev_id "
            "WHERE s.active = 1 AND ("
            " r.id IS NULL OR r.enabled = 0 "
            " OR (s.device_kind = 'device' AND (d.id IS NULL OR d.enabled = 0)) "
            " OR (s.device_kind = 'server' AND (v.id IS NULL OR v.enabled = 0)) "
            " OR (s.device_kind = 'conn' AND (ci.id IS NULL OR ci.enabled = 0"
            "     OR cd.id IS NULL OR cd.enabled = 0)))"
        ).fetchall()
        closed = 0
        for row in rows:
            closed += self.close_alert_states(
                rule_id=row["rid"], device_id=row["did"], kind=row["kind"])
        # 规则 / 设备本身已经没了的上面清完了；适用范围缩小留下的残留得另查一遍；
        # 最后兜一遍连状态行都没有的「孤儿记录」（见 _close_orphan_records）
        return closed + self._close_out_of_scope_states() + self._close_orphan_records()

    def _close_out_of_scope_states(self) -> int:
        """收尾「规则还在启用，但适用范围已经不覆盖这台设备」的残留状态。

        适用范围改小之后，引擎每轮都会跳过这台设备（``AlertEngine.applies`` 判定
        不过），"条件恢复"那条分支再也走不到，``active`` 会一直停在 1，设备列表上
        就一直显示「告警中」。这里按引擎同一套口径收尾：``scope = 'device'`` 时用
        :func:`alert_rule_refs` 比对引用——带 ``net:`` / ``server:`` 命名空间，老规则
        存的纯数字按它原本的类型还原，所以不会把老的「只对服务器生效」误判成不覆盖。
        """
        rows = self.connect().execute(
            "SELECT s.device_kind AS kind, s.device_id AS did, s.rule_id AS rid, "
            "r.device_kind AS rule_kind, r.device_ids AS rule_refs "
            "FROM alert_states s JOIN alert_rules r ON r.id = s.rule_id "
            "WHERE s.active = 1 AND r.enabled = 1 AND r.scope = 'device'"
        ).fetchall()
        closed = 0
        for row in rows:
            rule = {"device_kind": row["rule_kind"], "device_ids": row["rule_refs"]}
            ref = parse_ref(row["did"], KIND_NAMESPACES[norm_kind(row["kind"])])
            if ref and ref in alert_rule_refs(rule):
                continue  # 规则确实还管这台设备，正常的活动告警不碰
            closed += self.close_alert_states(
                rule_id=row["rid"], device_id=row["did"], kind=row["kind"])
        return closed

    # 孤儿记录收尾的宽限期（秒）：引擎是「先写告警记录、再写状态行」两步走，
    # 两步之间被别的监控线程的核对赶上会误判，只收尾这个时间之前的记录
    ORPHAN_GRACE_SEC = 120

    def _close_orphan_records(self, ts: int = 0) -> int:
        """收尾「进行中、但已经没有活动状态行」的孤儿告警记录。

        :meth:`reconcile_alert_states` 是拿 ``alert_states`` 当入口的，状态行不在
        了就查不到那台设备的那条规则（删规则时会连状态行一起删，见
        :meth:`delete_alert_rule`），可告警记录会一直停在 ``recovered_ts = 0``，
        总览顶部的「正在进行的告警」横幅于是永远挂着这条早就没人再求值的告警。

        这里从记录侧兜一遍：没有 ``active = 1`` 的状态行为它背书的记录，都不算
        「进行中」，直接标成已恢复（口径与设备列表的「告警中」标记一致）。
        """
        ts = int(ts or now_ts())
        conn = self.connect()
        with conn:
            cur = conn.execute(
                "UPDATE alert_records SET recovered_ts = ? "
                "WHERE recovered_ts = 0 AND ts <= ? AND NOT EXISTS ("
                " SELECT 1 FROM alert_states s "
                " WHERE s.device_kind = alert_records.device_kind"
                "   AND s.device_id = alert_records.device_id"
                "   AND s.rule_id = alert_records.rule_id"
                "   AND s.active = 1)",
                (ts, ts - self.ORPHAN_GRACE_SEC),
            )
        return int(cur.rowcount)

    def active_alert_counts(self, kind: str = KIND_DEVICE) -> dict:
        """某一类设备当前处于"活动"状态的告警条数，供列表页标记告警中。

        级别为「提示」的规则不算告警：它的状态不参与这里的统计，因此设备不会
        被标成「告警中」，行也不闪烁，状态照常显示在线 / 离线。
        """
        rows = self.connect().execute(
            "SELECT s.device_id, COUNT(*) AS cnt FROM alert_states s "
            "LEFT JOIN alert_rules r ON r.id = s.rule_id "
            "WHERE s.active = 1 AND s.device_kind = ? AND COALESCE(r.level, '') <> ? "
            "GROUP BY s.device_id",
            (_norm_kind(kind), LEVEL_NOTICE),
        ).fetchall()
        return {row["device_id"]: row["cnt"] for row in rows}

    # ------------------------------------------------------------ 告警记录
    def add_alert_record(self, data: dict) -> int:
        values = {
            "ts": int(data.get("ts") or now_ts()),
            "device_kind": _norm_kind(data.get("device_kind")),
            "device_id": int(data.get("device_id") or 0),
            "device_name": data.get("device_name") or "",
            "rule_id": int(data.get("rule_id") or 0),
            "rule_name": data.get("rule_name") or "",
            "level": data.get("level") or LEVELS[1],
            "metric_name": data.get("metric_name") or "",
            "metric_key": data.get("metric_key") or "",
            "value": data.get("value"),
            "content": data.get("content") or "",
            "channel": data.get("channel") or "",
            "pushed": 1 if data.get("pushed") else 0,
            "push_error": (data.get("push_error") or "")[:300],
            "recovered_ts": int(data.get("recovered_ts") or 0),
        }
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"INSERT INTO alert_records ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def mark_recovered(self, device_id: int, rule_id: int, ts: int,
                       kind: str = KIND_DEVICE) -> bool:
        """条件恢复时，把该设备该规则最近一条活动告警标记为已恢复。

        返回是否真的找到了一条「还没恢复」的记录。调用方据此决定要不要补发
        「已恢复」通知：只有这次故障确实产生过告警记录，才有告警可恢复；
        短于持续时间的瞬时命中、被静默或认领压住的命中都没写记录，凭空发一条
        恢复消息只会让人困惑（现场 CPU 尖峰就是这个现象）。
        """
        conn = self.connect()
        with conn:
            cur = conn.execute(
                "UPDATE alert_records SET recovered_ts = ? WHERE id = ("
                "  SELECT id FROM alert_records WHERE device_kind = ? AND device_id = ? "
                "  AND rule_id = ? AND recovered_ts = 0 ORDER BY ts DESC LIMIT 1)",
                (int(ts), _norm_kind(kind), int(device_id), int(rule_id)),
            )
        return cur.rowcount > 0

    def update_alert_push(self, record_id: int, channel: str, pushed: bool,
                          error: str = "") -> None:
        """推送结束后回填结果，页面上的"已推送/推送失败"以此为准。"""
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE alert_records SET channel = ?, pushed = ?, push_error = ? WHERE id = ?",
                (channel or "", 1 if pushed else 0, (error or "")[:300], int(record_id)),
            )

    def get_alert_record(self, record_id: int) -> dict:
        """按 id 取一条告警记录，取不到返回空字典。"""
        if not int(record_id or 0):
            return {}
        row = self.connect().execute(
            "SELECT * FROM alert_records WHERE id = ?", (int(record_id),)
        ).fetchone()
        return dict(row) if row else {}

    def _alert_target(self, record_id: int) -> dict:
        """告警记录对应的「设备 + 规则」坐标，用来定位它那条告警状态。"""
        record = self.get_alert_record(record_id)
        if not record:
            return {}
        return {
            "record": record,
            "kind": _norm_kind(record.get("device_kind")),
            "device_id": int(record.get("device_id") or 0),
            "rule_id": int(record.get("rule_id") or 0),
        }

    def ack_alert(self, record_id: int, who: str = "", ts: int = 0) -> dict:
        """确认处理一条告警：记下处理人与时间，并停掉本次故障的重复推送。

        飞书卡片上的「确认处理」和网页端的「确认」都走这里。返回更新后的记录。
        """
        ts = int(ts or now_ts())
        who = str(who or "").strip()[:64]
        target = self._alert_target(record_id)
        if not target:
            return {}
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE alert_records SET ack_ts = ?, ack_by = ? WHERE id = ?",
                (ts, who, int(record_id)),
            )
            # 状态行理论上一定在（告警就是它触发的），这里仍用 upsert：
            # 万一被清过也不会把「静默」那一列顺手抹掉。
            conn.execute(
                "INSERT INTO alert_states(device_kind, device_id, rule_id, ack_ts, ack_by) "
                "VALUES(?, ?, ?, ?, ?) ON CONFLICT(device_kind, device_id, rule_id) "
                "DO UPDATE SET ack_ts = excluded.ack_ts, ack_by = excluded.ack_by",
                (target["kind"], target["device_id"], target["rule_id"], ts, who),
            )
        return self.get_alert_record(record_id)

    def ack_alerts(self, filters: dict, who: str = "", ts: int = 0,
                   unacked_only: bool = True) -> int:
        """按筛选条件批量确认告警，供告警记录页的「一键确认」使用。

        与 :meth:`ack_alert` 等价，只是把「一条」换成「一批」：命中的记录统一记上
        处理人和时间，涉及的故障状态行也一并标上，这些故障就不再重复推送了。
        默认只动还没确认过的记录，返回确认条数。
        """
        ts = int(ts or now_ts())
        who = str(who or "").strip()[:64]
        where, params = self._alert_filters(filters or {})
        clauses = [where[len(" WHERE "):]] if where else []
        if unacked_only:
            clauses.append("ack_ts = 0")
        extra = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = self.connect()
        with conn:
            rows = conn.execute(
                "SELECT DISTINCT device_kind, device_id, rule_id FROM alert_records" + extra,
                params,
            ).fetchall()
            cur = conn.execute(
                "UPDATE alert_records SET ack_ts = ?, ack_by = ?" + extra,
                [ts, who] + params,
            )
            # 状态行理论上一定在（告警就是它触发的），这里仍用 upsert：
            # 万一被清过也不会把「静默」那一列顺手抹掉。
            for row in rows:
                conn.execute(
                    "INSERT INTO alert_states(device_kind, device_id, rule_id, ack_ts, ack_by) "
                    "VALUES(?, ?, ?, ?, ?) ON CONFLICT(device_kind, device_id, rule_id) "
                    "DO UPDATE SET ack_ts = excluded.ack_ts, ack_by = excluded.ack_by",
                    (row["device_kind"], row["device_id"], row["rule_id"], ts, who),
                )
        return int(cur.rowcount)

    def silence_alert(self, record_id: int, seconds: int, ts: int = 0) -> dict:
        """静默一条告警：``seconds`` 秒内不再重复推送，但不标记为已处理。"""
        ts = int(ts or now_ts())
        target = self._alert_target(record_id)
        if not target:
            return {}
        until = ts + max(0, int(seconds or 0))
        conn = self.connect()
        with conn:
            conn.execute(
                "INSERT INTO alert_states(device_kind, device_id, rule_id, silence_until) "
                "VALUES(?, ?, ?, ?) ON CONFLICT(device_kind, device_id, rule_id) "
                "DO UPDATE SET silence_until = excluded.silence_until",
                (target["kind"], target["device_id"], target["rule_id"], until),
            )
        return self.get_alert_record(record_id)

    def alert_summary(self, since_ts: int = 0, kind: str = "") -> dict:
        """告警统计：按级别计数 + 最近若干条，供总览页与服务器概览页使用。

        ``kind`` 传 ``device`` / ``server`` 时只看该类型设备，留空表示两类都算。
        """
        conn = self.connect()
        clauses, params = [], []
        if since_ts:
            clauses.append("ts >= ?")
            params.append(int(since_ts))
        if kind:
            clauses.append("device_kind = ?")
            params.append(norm_kind(kind))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        levels = {level: 0 for level in LEVELS}
        for row in conn.execute(
            f"SELECT level, COUNT(*) AS cnt FROM alert_records{where} GROUP BY level", params
        ).fetchall():
            levels[row["level"] if row["level"] in levels else LEVELS[1]] = row["cnt"]
        recent = [
            dict(row) for row in conn.execute(
                f"SELECT * FROM alert_records{where} ORDER BY ts DESC, id DESC LIMIT 20", params
            ).fetchall()
        ]
        # 这段时间里已经恢复的条数：概览页的告警栏要在"进行中"旁边标出来
        joiner = " AND " if where else " WHERE "
        recovered = int(conn.execute(
            f"SELECT COUNT(*) FROM alert_records{where}{joiner}recovered_ts > 0", params
        ).fetchone()[0])
        # since_ts 回传给页面，翻页时用它做同一时间段过滤，避免前后端各算一次时间
        return {
            "levels": levels,
            "total": sum(levels.values()),
            "recovered": recovered,
            "since_ts": int(since_ts or 0),
            "recent": recent,
        }

    def ongoing_alerts(self, kind: str = "", limit: int = 20) -> dict:
        """当前「进行中且未确认」的告警（总览页顶部横幅用）。

        口径：``recovered_ts = 0``（还没恢复）且 ``ack_ts = 0``（还没点确认）。
        告警自行恢复或点过「确认」后，这里就查不到了，横幅随之消失。
        级别为「提示」的不算告警，和「告警中」统计保持一致。
        """
        clauses = ["recovered_ts = 0", "ack_ts = 0", "COALESCE(level, '') <> ?"]
        params: list = [LEVEL_NOTICE]
        if kind:
            clauses.append("device_kind = ?")
            params.append(norm_kind(kind))
        where = " WHERE " + " AND ".join(clauses)
        conn = self.connect()
        total = int(conn.execute(
            f"SELECT COUNT(*) FROM alert_records{where}", params).fetchone()[0])
        # 严重在前，同级按时间倒序，横幅上先看到最该处理的
        rows = conn.execute(
            f"SELECT * FROM alert_records{where} "
            "ORDER BY CASE level WHEN '严重' THEN 0 WHEN '警告' THEN 1 ELSE 2 END, "
            "ts DESC, id DESC LIMIT ?",
            params + [max(1, int(limit))],
        ).fetchall()
        return {"total": total, "items": [dict(row) for row in rows]}

    @staticmethod
    def _alert_filters(filters: dict) -> tuple[str, list]:
        clauses, params = [], []
        if filters.get("start_ts"):
            clauses.append("ts >= ?")
            params.append(int(filters["start_ts"]))
        if filters.get("end_ts"):
            clauses.append("ts <= ?")
            params.append(int(filters["end_ts"]))
        if filters.get("device_kind"):
            clauses.append("device_kind = ?")
            params.append(norm_kind(filters["device_kind"]))
        if filters.get("device_id"):
            # 两类设备的自增 id 会重复，指定设备时务必连同 device_kind 一起筛
            clauses.append("device_id = ?")
            params.append(int(filters["device_id"]))
        if filters.get("level"):
            clauses.append("level = ?")
            params.append(filters["level"])
        # 当前状态：active = 还没恢复（recovered_ts 为 0），recovered = 已经恢复
        status = str(filters.get("status") or "").strip()
        if status == "active":
            clauses.append("recovered_ts = 0")
        elif status == "recovered":
            clauses.append("recovered_ts > 0")
        keyword = (filters.get("keyword") or "").strip()
        if keyword:
            clauses.append("(device_name LIKE ? OR rule_name LIKE ? OR content LIKE ?)")
            params.extend(["%" + keyword + "%"] * 3)
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params

    def query_alert_records(self, filters: dict, page: int, page_size: int) -> dict:
        where, params = self._alert_filters(filters)
        conn = self.connect()
        total = conn.execute(
            f"SELECT COUNT(*) FROM alert_records{where}", params
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM alert_records{where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            params + [int(page_size), max(0, (int(page) - 1) * int(page_size))],
        ).fetchall()
        return {
            "total": total, "page": int(page), "page_size": int(page_size),
            "items": [dict(row) for row in rows],
        }

    def iter_alert_records(self, filters: dict):
        where, params = self._alert_filters(filters)
        return self.connect().execute(
            f"SELECT * FROM alert_records{where} ORDER BY ts DESC, id DESC", params
        )

    def count_alert_records_by_level(self, filters: dict) -> dict:
        """按当前筛选条件统计各级别告警条数。"""
        where, params = self._alert_filters(filters)
        rows = self.connect().execute(
            f"SELECT level, COUNT(*) AS cnt FROM alert_records{where} GROUP BY level", params
        ).fetchall()
        return {row["level"]: row["cnt"] for row in rows}

    def count_alert_records_by_state(self, filters: dict) -> dict:
        """统计「进行中 / 已恢复」各多少条。

        刻意忽略筛选条件里的 ``status`` —— 列表上按状态筛过之后，"进行中 N /
        已恢复 M" 两个数字还要能同时看到，否则一筛就只剩一半。
        """
        base = dict(filters or {})
        base.pop("status", None)
        where, params = self._alert_filters(base)
        conn = self.connect()
        counts = {}
        for key, clause in (("active", "recovered_ts = 0"), ("recovered", "recovered_ts > 0")):
            extra = (where + " AND ") if where else " WHERE "
            counts[key] = int(conn.execute(
                f"SELECT COUNT(*) FROM alert_records{extra}{clause}", params
            ).fetchone()[0])
        return counts

    def count_alert_records(self, since_ts: int = 0) -> int:
        if since_ts:
            return self.connect().execute(
                "SELECT COUNT(*) FROM alert_records WHERE ts >= ?", (int(since_ts),)
            ).fetchone()[0]
        return self.connect().execute("SELECT COUNT(*) FROM alert_records").fetchone()[0]

    def delete_alert_records(self, before_ts: int) -> int:
        conn = self.connect()
        with conn:
            cur = conn.execute(
                "DELETE FROM alert_records WHERE ts < ?", (int(before_ts),)
            )
        return cur.rowcount

    def delete_alert_records_by_ids(self, ids: list) -> int:
        """按主键批量删除告警记录（页面勾选删除）。"""
        keys = []
        for value in ids or []:
            try:
                keys.append(int(value))
            except (TypeError, ValueError):
                continue
        if not keys:
            return 0
        marks = ",".join("?" for _ in keys)
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"DELETE FROM alert_records WHERE id IN ({marks})", keys
            )
        return cur.rowcount

    # ------------------------------------------------------------ 服务器监控
    # 服务器是独立于网络设备的一份清单：网络设备走 SNMP / syslog，
    # 服务器走 PING（在线状态）+ SSH（CPU / 内存），两边互不影响。
    def _server_row(self, row, reveal: bool) -> dict:
        item = dict(row)
        stored_secret = bool(item.get("password"))
        for key in SERVER_SECRET_FIELDS:
            value = item.get(key) or ""
            item[key] = deobfuscate(value, self.secret) if reveal else ""
        item["password_set"] = stored_secret
        # disks 在库里是 JSON 文本，对外一律给结构化列表（取不到就是空列表）
        item["disks"] = disks_of(item)
        return item

    def _encrypt_server_fields(self, data: dict) -> dict:
        out = dict(data)
        for key in SERVER_SECRET_FIELDS:
            if out.get(key):
                out[key] = obfuscate(str(out[key]), self.secret)
        return out

    def list_servers(self, keyword: str = "", status: str = "") -> list:
        clauses, params = [], []
        keyword = str(keyword or "").strip()
        if keyword:
            clauses.append("(name LIKE ? OR ip LIKE ? OR group_name LIKE ? OR remark LIKE ?)")
            params.extend(["%" + keyword + "%"] * 4)
        if status in (ONLINE, OFFLINE, UNKNOWN):
            clauses.append("status = ?")
            params.append(status)
        sql = "SELECT * FROM servers"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id"
        servers = [self._server_row(row, False) for row in self.connect().execute(sql, params)]
        groups = self._group_map(KIND_SERVER)
        for item in servers:
            self._fill_group_path(item, groups)
        values = self.latest_server_samples([item["id"] for item in servers])
        for item in servers:
            item["values"] = values.get(item["id"], {})
        return servers

    def get_server(self, server_id: int, reveal: bool = True) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM servers WHERE id = ?", (int(server_id),)
        ).fetchone()
        if not row:
            return None
        item = self._server_row(row, reveal)
        self._fill_group_path(item, self._group_map(KIND_SERVER))
        item["values"] = self.latest_server_samples([int(server_id)]).get(int(server_id), {})
        return item

    def count_servers(self) -> dict:
        conn = self.connect()
        counts = {ONLINE: 0, OFFLINE: 0, UNKNOWN: 0}
        for row in conn.execute("SELECT status, COUNT(*) AS cnt FROM servers GROUP BY status"):
            counts[row["status"] if row["status"] in counts else UNKNOWN] += int(row["cnt"])
        counts["total"] = sum(counts.values())
        counts["enabled"] = int(
            conn.execute("SELECT COUNT(*) FROM servers WHERE enabled = 1").fetchone()[0]
        )
        return counts

    def _server_address_taken(self, ip: str, port, exclude_id: int = 0) -> bool:
        try:
            port = int(port or 22)
        except (TypeError, ValueError):
            port = 22
        row = self.connect().execute(
            "SELECT id FROM servers WHERE ip = ? AND ssh_port = ? AND id <> ?",
            (str(ip or "").strip(), port, int(exclude_id or 0)),
        ).fetchone()
        return row is not None

    def add_server(self, data: dict) -> int:
        values = {key: data[key] for key in SERVER_FIELDS if data.get(key) is not None}
        if not str(values.get("name") or "").strip():
            raise ValueError("服务器名称不能为空")
        if not str(values.get("ip") or "").strip():
            raise ValueError("服务器地址不能为空")
        if self._server_address_taken(values.get("ip"), values.get("ssh_port")):
            raise ValueError("该地址与端口的服务器已存在")
        if "group_id" in values:
            values["group_id"], name = self._group_ref(KIND_SERVER, values.get("group_id"))
            values["group_name"] = name if values["group_id"] else str(values.get("group_name") or "").strip()
        values = self._encrypt_server_fields(values)
        values["name"] = str(values.get("name") or "").strip()
        values["ip"] = str(values.get("ip") or "").strip()
        values["enabled"] = 1 if values.get("enabled", 1) else 0
        values.setdefault("ssh_port", 22)
        values.setdefault("script_path", "C:\\check.ps1")
        values["created_at"] = now_text()
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"INSERT INTO servers ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def update_server(self, server_id: int, data: dict) -> bool:
        server_id = int(server_id)
        current = self.connect().execute(
            "SELECT * FROM servers WHERE id = ?", (server_id,)
        ).fetchone()
        if not current:
            return False
        values = {}
        for key in SERVER_FIELDS:
            if key not in data or data[key] is None:
                continue
            # 空口令表示"保持原值"，避免编辑服务器时把已存的密码抹掉
            if key in SERVER_SECRET_FIELDS and not data[key]:
                continue
            values[key] = data[key]
        if not values:
            return False
        if self._server_address_taken(
            values.get("ip", current["ip"]),
            values.get("ssh_port", current["ssh_port"]),
            exclude_id=server_id,
        ):
            raise ValueError("该地址与端口的服务器已存在")
        if "group_id" in values:
            values["group_id"], name = self._group_ref(KIND_SERVER, values.get("group_id"))
            values["group_name"] = name if values["group_id"] else str(values.get("group_name") or "").strip()
        values = self._encrypt_server_fields(values)
        if "enabled" in values:
            values["enabled"] = 1 if values["enabled"] else 0
        conn = self.connect()
        with conn:
            conn.execute(
                f"UPDATE servers SET {', '.join(key + ' = ?' for key in values)} WHERE id = ?",
                list(values.values()) + [server_id],
            )
        return True

    def delete_server(self, server_id: int) -> bool:
        server_id = int(server_id)
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM servers WHERE id = ?", (server_id,))
            conn.execute("DELETE FROM server_samples WHERE server_id = ?", (server_id,))
            conn.execute(
                "DELETE FROM alert_states WHERE device_kind = ? AND device_id = ?",
                (KIND_SERVER, server_id),
            )
        return True

    def reset_server_status(self) -> None:
        conn = self.connect()
        with conn:
            conn.execute("UPDATE servers SET status = ?, fail_count = 0", (UNKNOWN,))

    def set_server_script_ready(self, server_id: int, ready: bool) -> None:
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE servers SET script_ready = ? WHERE id = ?",
                (1 if ready else 0, int(server_id)),
            )

    def set_server_os(self, server_id: int, os_version: str) -> None:
        """记录采集脚本回报的操作系统版本，设备列表直接读这一列。"""
        text = str(os_version or "").strip()[:120]
        if not text:
            return
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE servers SET os_version = ? WHERE id = ? AND os_version <> ?",
                (text, int(server_id), text),
            )

    def set_server_uptime(self, server_id: int, uptime_secs: int, boot_time: str = "") -> None:
        """记录采集脚本回报的已运行时长（秒）与开机时间，服务器列表直接读这两列。

        取不到时长（老脚本、调用失败）时保持原值不动，避免把上一次的结果清掉。
        """
        try:
            secs = int(uptime_secs or 0)
        except (TypeError, ValueError):
            secs = 0
        if secs <= 0:
            return
        text = str(boot_time or "").strip()[:60]
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE servers SET uptime_secs = ?, "
                "boot_time = CASE WHEN ? = '' THEN boot_time ELSE ? END WHERE id = ?",
                (secs, text, text, int(server_id)),
            )

    def set_server_mem(self, server_id: int, mem_total: float, mem_used: float = 0.0) -> None:
        """记录采集脚本回报的内存容量与已使用内存（GB），列表 / 详情直接读这两列。

        取不到容量（老脚本、调用失败）时保持原值不动，避免把上一次的结果清掉。
        """
        try:
            total = float(mem_total or 0)
        except (TypeError, ValueError):
            total = 0.0
        if total <= 0:
            return
        try:
            used = float(mem_used or 0)
        except (TypeError, ValueError):
            used = 0.0
        stmt = "UPDATE servers SET mem_total = ? WHERE id = ?"
        values = [total, int(server_id)]
        if used > 0:
            stmt = "UPDATE servers SET mem_total = ?, mem_used = ? WHERE id = ?"
            values = [total, used, int(server_id)]
        conn = self.connect()
        with conn:
            conn.execute(stmt, values)

    def set_server_disks(self, server_id: int, disks: list) -> None:
        """记录采集脚本回报的各分区占用（JSON 文本），列表 / 详情直接读这一列。

        取不到（老脚本、服务器上没有固定磁盘）时保持原值不动，避免把上一次的结果清掉。
        """
        import json as _json

        items = []
        for item in disks or []:
            name = str(item.get("name") or "").strip()[:8]
            if not name:
                continue
            try:
                total = int(item.get("total") or 0)
                used = int(item.get("used") or 0)
                percent = round(float(item.get("percent") or 0), 1)
            except (TypeError, ValueError):
                continue
            items.append({"name": name, "total": total, "used": used, "percent": percent})
        if not items:
            return
        text = _json.dumps(items, ensure_ascii=False)
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE servers SET disks = ? WHERE id = ? AND disks <> ?",
                (text, int(server_id), text),
            )

    def set_server_result(self, server_id: int, ok: bool, ts: int, error: str = "",
                          offline_rounds: int = 3) -> str:
        """记录一次在线探测结果并返回新状态。

        连续失败累计到 ``offline_rounds`` 次才判离线；只要有一次成功立即回到在线。
        """
        server_id = int(server_id)
        conn = self.connect()
        row = conn.execute(
            "SELECT status, fail_count FROM servers WHERE id = ?", (server_id,)
        ).fetchone()
        if not row:
            return UNKNOWN
        fail_count = int(row["fail_count"] or 0)
        status = row["status"] or UNKNOWN
        if ok:
            fail_count, status = 0, ONLINE
        else:
            fail_count += 1
            if fail_count >= max(1, int(offline_rounds or 1)):
                status = OFFLINE
        fields = ["fail_count = ?", "status = ?", "last_ts = ?", "last_error = ?"]
        params = [fail_count, status, int(ts), str(error or "")[:200]]
        if ok:
            fields.append("last_ok_ts = ?")
            params.append(int(ts))
        params.append(server_id)
        with conn:
            conn.execute(f"UPDATE servers SET {', '.join(fields)} WHERE id = ?", params)
        return status

    def set_server_error(self, server_id: int, error: str, ts: int = 0) -> None:
        """只记采集错误（SSH 失败、脚本报错等），不影响在线状态。"""
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE servers SET last_error = ?, last_ts = ? WHERE id = ?",
                (str(error or "")[:200], int(ts or now_ts()), int(server_id)),
            )

    def insert_server_samples(self, rows: list) -> None:
        """写入服务器采样点，rows 每项是 (server_id, metric_key, ts, value)。"""
        if not rows:
            return
        conn = self.connect()
        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO server_samples(server_id, metric_key, res, ts, value) "
                "VALUES(?, ?, ?, ?, ?)",
                [(int(row[0]), str(row[1]), RES_RAW, int(row[2]), float(row[3]))
                 for row in rows],
            )

    def latest_server_samples(self, server_ids: list) -> dict:
        """取每台服务器每个指标最新的一次采样值。

        列表页每次刷新都会问一次，所以先 GROUP BY 求 MAX(ts) 再回表取那一刻的值：
        两步都能顺着 ``idx_srv_samples_uniq(server_id, metric_key, res, ts)`` 走索引；
        原先的窗口函数需要把每台服务器的**全部历史采样**读出来排序，50 台服务器
        24 小时数据实测 348 ms，是服务器列表最大的一笔开销。
        """
        ids = [int(item) for item in (server_ids or [])]
        if not ids:
            return {}
        placeholders = ", ".join("?" for _ in ids)
        rows = self.connect().execute(
            "SELECT s.server_id, s.metric_key, s.value, s.ts FROM server_samples s "
            "JOIN ("
            "  SELECT server_id, metric_key, MAX(ts) AS ts FROM server_samples "
            f"  WHERE server_id IN ({placeholders}) GROUP BY server_id, metric_key"
            ") latest ON latest.server_id = s.server_id "
            "AND latest.metric_key = s.metric_key AND latest.ts = s.ts",
            ids,
        ).fetchall()
        result: dict = {}
        for row in rows:
            result.setdefault(row["server_id"], {})[row["metric_key"]] = {
                "value": row["value"], "ts": row["ts"],
            }
        return result

    def server_series(self, server_id: int, metric_key: str, start_ts: int,
                      end_ts: int, res: str = "") -> list:
        """取某台服务器某个指标的曲线点，取不到时依次回退到别的粒度。

        指定粒度优先，但它在当前时间窗内没有数据（比如原始点还没被聚合成
        分钟点，或分钟点已经过期被清掉）时继续回退其它粒度，否则页面上的
        曲线会一直是空的。
        """
        conn = self.connect()
        res = str(res or "").strip()
        order = [RES_RAW, RES_MIN1, RES_HOUR1]
        candidates = [res] + [item for item in order if item != res] if res in order else order
        for level in candidates:
            rows = conn.execute(
                "SELECT ts, value FROM server_samples WHERE server_id = ? AND metric_key = ? "
                "AND res = ? AND ts >= ? AND ts <= ? ORDER BY ts",
                (int(server_id), str(metric_key), level, int(start_ts), int(end_ts)),
            ).fetchall()
            if rows:
                return [{"ts": row["ts"], "value": row["value"]} for row in rows]
        return []

    def server_series_many(self, pairs: list, start_ts: int, end_ts: int,
                           res: str = "") -> dict:
        """批量取服务器曲线，返回 ``{(server_id, metric_key): [点]}``。

        与 :meth:`series_many` 同理：服务器列表页按「服务器 × 指标（CPU/内存）」
        画迷你曲线，一次批量取回来，最多查 3 次。粒度回退规则与
        :meth:`server_series` 一致。
        """
        wanted = {(int(server_id), str(key)) for server_id, key in pairs}
        if not wanted:
            return {}
        res = str(res or "").strip()
        order = [RES_RAW, RES_MIN1, RES_HOUR1]
        candidates = [res] + [item for item in order if item != res] if res in order else order

        server_ids = sorted({server_id for server_id, _ in wanted})
        keys = sorted({key for _, key in wanted})
        s_marks = ",".join("?" for _ in server_ids)
        k_marks = ",".join("?" for _ in keys)
        conn = self.connect()
        series: dict = {}
        pending = set(wanted)
        for candidate in candidates:
            if not pending:
                break
            rows = conn.execute(
                "SELECT server_id, metric_key, ts, value FROM server_samples "
                "WHERE res = ? AND ts >= ? AND ts <= ? "
                f"AND server_id IN ({s_marks}) AND metric_key IN ({k_marks}) "
                "ORDER BY server_id, metric_key, ts",
                [candidate, int(start_ts), int(end_ts), *server_ids, *keys],
            ).fetchall()
            for row in rows:
                key = (row["server_id"], row["metric_key"])
                if key in pending:
                    series.setdefault(key, []).append({"ts": row["ts"], "value": row["value"]})
            pending -= set(series)
        return series

    def cleanup_server_samples(self, raw_days: int, hour_days: int) -> int:
        """服务器采样的保留策略：raw 先聚合成分钟点，再聚合成小时点，最后删除。

        与 :meth:`cleanup_samples` 一样**按时间窗分批**：一次事务只覆盖半小时（raw）
        或一小时（min1），否则几天积压一条 DELETE 会把 WAL 顶到几十 GB。
        """
        now = now_ts()
        raw_cut = now - max(1, int(raw_days)) * 86400
        hour_cut = now - max(1, int(hour_days)) * 86400
        conn = self.connect()
        deadline = time.monotonic() + SAMPLE_CLEAN_SECONDS
        removed = 0
        count = 0
        for start, end in self._sample_windows(
                conn, "server_samples", RES_RAW, 60, raw_cut, SAMPLE_CLEAN_WINDOW):
            if time.monotonic() > deadline:
                break
            made, gone = self._rollup_sample_range(
                conn, "server_samples", ("server_id", "metric_key"),
                RES_RAW, RES_MIN1, 60, start, end)
            removed += gone
            count += 1
            if count % 5 == 0:
                self._wal_checkpoint(conn)
        for start, end in self._sample_windows(
                conn, "server_samples", RES_MIN1, 3600, hour_cut, SAMPLE_CLEAN_HOUR):
            if time.monotonic() > deadline:
                break
            made, gone = self._rollup_sample_range(
                conn, "server_samples", ("server_id", "metric_key"),
                RES_MIN1, RES_HOUR1, 3600, start, end)
            removed += gone
            count += 1
            if count % 5 == 0:
                self._wal_checkpoint(conn)
        if count:
            self._wal_checkpoint(conn)
        return removed

    # ---------------------------------------------------------- 连通性探测
    # 两级：探测设备（一台设备一次 SSH 会话）→ 多条探测项（ip1 → ip2）。
    # 设备改名 / 换 IP 后列表要跟着变，所以读取时用 devices 表覆盖快照字段；
    # 设备被删掉时快照还在，列表照旧显示，只是探测跑不起来（device_missing）。
    def _conn_device_map(self) -> dict:
        rows = self.connect().execute("SELECT id, name, ip, vendor FROM devices").fetchall()
        return {int(row["id"]): dict(row) for row in rows}

    def _conn_items_by_dev(self, enabled_only: bool = False) -> dict:
        sql = ("SELECT i.*, d.device_id AS dev_device_id, d.device_ip AS dev_device_ip, "
               "d.vendor AS dev_vendor, d.interval AS dev_interval, "
               "d.fail_times AS dev_fail_times, d.packet_count AS dev_packet_count, "
               "d.enabled AS dev_enabled, "
               "d.ssh_ok AS dev_ssh_ok, d.ssh_error AS dev_ssh_error "
               "FROM conn_items i JOIN conn_devs d ON d.id = i.dev_id")
        rows = self.connect().execute(sql + " ORDER BY i.dev_id, i.id").fetchall()
        devices = self._conn_device_map()
        out: dict = {}
        for row in rows:
            item = dict(row)
            dev_id = int(item["dev_id"])
            dev = devices.get(int(item.get("dev_device_id") or 0))
            item["device_id"] = int(item.get("dev_device_id") or 0)
            item["device_name"] = (dev or {}).get("name") or ""
            item["device_ip"] = (dev or {}).get("ip") or item.get("dev_device_ip") or ""
            item["vendor"] = (dev or {}).get("vendor") or item.get("dev_vendor") or ""
            item["interval"] = int(item.get("dev_interval") or 0)
            item["fail_times"] = int(item.get("dev_fail_times") or 1)
            # 每条 ping 发几个包：跟探测设备走，探测线程据此拼 -c N
            item["packet_count"] = int(item.get("dev_packet_count") or 0)
            item["dev_enabled"] = int(item.get("dev_enabled") or 0)
            item["dev_ssh_ok"] = int(item.get("dev_ssh_ok") or 0)
            item["dev_ssh_error"] = item.get("dev_ssh_error") or ""
            if enabled_only and not (item.get("enabled") and int(item.get("dev_enabled") or 0)):
                continue
            for key in ("dev_device_id", "dev_device_ip", "dev_vendor", "dev_interval",
                        "dev_fail_times", "dev_packet_count", "dev_enabled",
                        "dev_ssh_ok", "dev_ssh_error"):
                item.pop(key, None)
            out.setdefault(dev_id, []).append(item)
        return out

    def list_conn_devs(self) -> list:
        """探测设备清单，每台带自己下面的探测项（列表页一次拿全）。"""
        rows = self.connect().execute("SELECT * FROM conn_devs ORDER BY id").fetchall()
        items = self._conn_items_by_dev()
        devices = self._conn_device_map()
        out = []
        for row in rows:
            item = dict(row)
            dev_id = int(item["id"])
            dev = devices.get(int(item.get("device_id") or 0))
            item["device_missing"] = 0 if dev else 1
            if dev:
                item["device_name"] = dev.get("name") or item.get("device_name") or ""
                item["device_ip"] = dev.get("ip") or item.get("device_ip") or ""
                item["vendor"] = dev.get("vendor") or item.get("vendor") or ""
            item["items"] = items.get(dev_id, [])
            out.append(item)
        return out

    def get_conn_dev(self, dev_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM conn_devs WHERE id = ?", (int(dev_id),)
        ).fetchone()
        if not row:
            return None
        item = dict(row)
        dev = self._conn_device_map().get(int(item.get("device_id") or 0))
        item["device_missing"] = 0 if dev else 1
        if dev:
            item["device_name"] = dev.get("name") or item.get("device_name") or ""
            item["device_ip"] = dev.get("ip") or item.get("device_ip") or ""
            item["vendor"] = dev.get("vendor") or item.get("vendor") or ""
        item["items"] = self._conn_items_by_dev().get(int(dev_id), [])
        return item

    def get_conn_item(self, item_id: int) -> dict | None:
        for items in self._conn_items_by_dev().values():
            for item in items:
                if int(item["id"]) == int(item_id):
                    return item
        return None

    def list_conn_items(self, enabled_only: bool = True) -> list:
        """拍平所有探测项（带所属探测设备的信息）。

        告警规则的「适用对象 = 网络连通性」候选、以及探测线程的一轮任务都读它。
        """
        items: list = []
        for group in self._conn_items_by_dev(enabled_only).values():
            items.extend(group)
        return items

    def count_conn_monitor(self) -> dict:
        """探测设备 / 探测项的条数，只数不建对象。

        ``/api/status`` 是每个页面 5 秒一轮的公共接口，原先分别调
        ``list_conn_devs()`` 与 ``list_conn_items()``，同一批行被完整读了两遍、
        还各自建了一整套 dict。状态栏只关心「几台设备、几条探测项」，这里合并成
        一次读取 + 计数，结果与那两个 ``len()`` 完全一致。
        """
        devices = int(self.connect().execute(
            "SELECT COUNT(*) FROM conn_devs").fetchone()[0])
        groups = self._conn_items_by_dev(False)
        return {"devices": devices, "items": sum(len(group) for group in groups.values())}

    def _conn_dev_of_device(self, device_id: int, exclude_id: int = 0) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM conn_devs WHERE device_id = ? AND id <> ?",
            (int(device_id), int(exclude_id or 0)),
        ).fetchone()
        return dict(row) if row else None

    def add_conn_dev(self, data: dict) -> int:
        values = {key: data[key] for key in CONN_DEV_FIELDS if data.get(key) is not None}
        device_id = int(values.get("device_id") or 0)
        if not device_id:
            raise ValueError("请选择要登录的探测设备")
        device = self.get_device(device_id, reveal=False)
        if not device:
            raise ValueError("所选设备不存在，请先在网络设备里添加")
        if self._conn_dev_of_device(device_id):
            raise ValueError("这台设备已经在探测列表里了，直接在它下面加探测项")
        # 名称 / 地址 / 厂商存一份快照，设备改名或删除后列表仍然显示得出来
        values["device_id"] = device_id
        values["device_name"] = str(values.get("device_name") or device.get("name") or "").strip()
        values["device_ip"] = str(values.get("device_ip") or device.get("ip") or "").strip()
        values["vendor"] = str(values.get("vendor") or device.get("vendor") or "").strip()
        values["interval"] = max(5, int(values.get("interval") or 30))
        values["fail_times"] = max(1, int(values.get("fail_times") or 3))
        values["packet_count"] = clamp_packet_count(values.get("packet_count"))
        values["enabled"] = 1 if values.get("enabled", 1) else 0
        values["created_at"] = now_text()
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"INSERT INTO conn_devs ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def update_conn_dev(self, dev_id: int, data: dict) -> bool:
        dev_id = int(dev_id)
        current = self.connect().execute(
            "SELECT * FROM conn_devs WHERE id = ?", (dev_id,)
        ).fetchone()
        if not current:
            return False
        values = {}
        for key in CONN_DEV_FIELDS:
            if key == "device_id" or key not in data or data[key] is None:
                continue
            values[key] = data[key]
        if "interval" in values:
            values["interval"] = max(5, int(values["interval"] or 30))
        if "fail_times" in values:
            values["fail_times"] = max(1, int(values["fail_times"] or 3))
        if "packet_count" in values:
            values["packet_count"] = clamp_packet_count(values["packet_count"])
        if "enabled" in values:
            values["enabled"] = 1 if values["enabled"] else 0
        if not values:
            return False
        conn = self.connect()
        with conn:
            conn.execute(
                f"UPDATE conn_devs SET {', '.join(key + ' = ?' for key in values)} WHERE id = ?",
                list(values.values()) + [dev_id],
            )
        return True

    def delete_conn_dev(self, dev_id: int) -> bool:
        """删探测设备，连同它下面的探测项与这些探测项留下的告警状态一起清掉。"""
        dev_id = int(dev_id)
        conn = self.connect()
        item_ids = [int(row["id"]) for row in conn.execute(
            "SELECT id FROM conn_items WHERE dev_id = ?", (dev_id,)).fetchall()]
        with conn:
            conn.execute("DELETE FROM conn_items WHERE dev_id = ?", (dev_id,))
            for item_id in item_ids:
                # conn 的 device_id 是探测项 id，删探测项就得跟着清它的告警状态
                conn.execute(
                    "DELETE FROM alert_states WHERE device_kind = ? AND device_id = ?",
                    (KIND_CONN, item_id),
                )
            cur = conn.execute("DELETE FROM conn_devs WHERE id = ?", (dev_id,))
        return cur.rowcount > 0

    def _conn_item_taken(self, dev_id: int, src_ip: str, dst_ip: str,
                         exclude_id: int = 0) -> bool:
        row = self.connect().execute(
            "SELECT id FROM conn_items WHERE dev_id = ? AND src_ip = ? AND dst_ip = ? "
            "AND id <> ?",
            (int(dev_id), str(src_ip or "").strip(), str(dst_ip or "").strip(),
             int(exclude_id or 0)),
        ).fetchone()
        return row is not None

    def add_conn_item(self, dev_id: int, data: dict) -> int:
        dev_id = int(dev_id)
        if not self.connect().execute(
                "SELECT id FROM conn_devs WHERE id = ?", (dev_id,)).fetchone():
            raise ValueError("探测设备不存在")
        values = {key: data[key] for key in CONN_ITEM_FIELDS if data.get(key) is not None}
        src_ip = str(values.get("src_ip") or "").strip()
        dst_ip = str(values.get("dst_ip") or "").strip()
        if not src_ip:
            raise ValueError("源地址 ip1 不能为空")
        if not dst_ip:
            raise ValueError("目标地址 ip2 不能为空")
        if self._conn_item_taken(dev_id, src_ip, dst_ip):
            raise ValueError("这台设备下已经有 %s → %s 的探测项了" % (src_ip, dst_ip))
        values["dev_id"] = dev_id
        values["src_ip"] = src_ip
        values["dst_ip"] = dst_ip
        values["enabled"] = 1 if values.get("enabled", 1) else 0
        values["state"] = CONN_UNKNOWN
        values["created_at"] = now_text()
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"INSERT INTO conn_items ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def update_conn_item(self, dev_id: int, item_id: int, data: dict) -> bool:
        dev_id, item_id = int(dev_id), int(item_id)
        current = self.connect().execute(
            "SELECT * FROM conn_items WHERE id = ? AND dev_id = ?", (item_id, dev_id)
        ).fetchone()
        if not current:
            return False
        values = {}
        for key in CONN_ITEM_FIELDS:
            if key not in data or data[key] is None:
                continue
            values[key] = data[key]
        if "src_ip" in values:
            values["src_ip"] = str(values["src_ip"] or "").strip()
            if not values["src_ip"]:
                raise ValueError("源地址 ip1 不能为空")
        if "dst_ip" in values:
            values["dst_ip"] = str(values["dst_ip"] or "").strip()
            if not values["dst_ip"]:
                raise ValueError("目标地址 ip2 不能为空")
        if self._conn_item_taken(
            dev_id,
            values.get("src_ip", current["src_ip"]),
            values.get("dst_ip", current["dst_ip"]),
            exclude_id=item_id,
        ):
            raise ValueError("这台设备下已经有相同 ip1 → ip2 的探测项了")
        if "enabled" in values:
            values["enabled"] = 1 if values["enabled"] else 0
        if not values:
            return False
        conn = self.connect()
        with conn:
            conn.execute(
                f"UPDATE conn_items SET {', '.join(key + ' = ?' for key in values)} "
                "WHERE id = ?",
                list(values.values()) + [item_id],
            )
        return True

    def delete_conn_item(self, dev_id: int, item_id: int) -> bool:
        dev_id, item_id = int(dev_id), int(item_id)
        conn = self.connect()
        with conn:
            cur = conn.execute(
                "DELETE FROM conn_items WHERE id = ? AND dev_id = ?", (item_id, dev_id)
            )
            conn.execute(
                "DELETE FROM alert_states WHERE device_kind = ? AND device_id = ?",
                (KIND_CONN, item_id),
            )
        return cur.rowcount > 0

    def set_conn_dev_ssh(self, dev_id: int, ok: bool, ts: int, error: str = "") -> None:
        """记一次 SSH 会话的建立结果（登录不上时整台设备本轮不做判定）。"""
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE conn_devs SET ssh_ok = ?, ssh_error = ?, last_ts = ? WHERE id = ?",
                (1 if ok else 0, str(error or "")[:200], int(ts or now_ts()), int(dev_id)),
            )

    def set_conn_item_result(self, item_id: int, ok: bool, ts: int,
                             fail_times: int = 1, rtt: float = -1.0) -> str:
        """记一条探测项的 ping 结果，返回判定后的状态。

        连续失败累计到 ``fail_times`` 次才判「不通」（``lost``）；ping 通一次
        立刻清零回到 ``ok``。没到阈值的丢包仍然算 ``ok``，但 ``loss_count``
        如实记着丢了几次，列表上单独提示。
        """
        item_id = int(item_id)
        conn = self.connect()
        row = conn.execute(
            "SELECT state, loss_count FROM conn_items WHERE id = ?", (item_id,)
        ).fetchone()
        if not row:
            return CONN_UNKNOWN
        loss_count = int(row["loss_count"] or 0)
        if ok:
            loss_count, state = 0, CONN_OK
        else:
            loss_count += 1
            state = CONN_LOST if loss_count >= max(1, int(fail_times or 1)) else CONN_OK
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE conn_items SET state = ?, rtt = ?, loss_count = ?, last_error = '', "
                "last_ts = ? WHERE id = ?",
                (state, float(rtt if ok else -1.0), loss_count, int(ts or now_ts()), item_id),
            )
        return state

    def set_conn_item_error(self, item_id: int, error: str, ts: int) -> str:
        """记一条「这一轮判定不了」的探测项（ping 命令没跑成）。

        以前这种情况直接跳过：状态留着上一次的 ``ok``，界面上一直绿着「连通」，
        实际每轮都失败 —— 用户在「测试」里看到不通，列表却还是通的。现在把状态
        落成 ``error`` 并记下原因，界面显示「探测失败」，既不冒充通、也不误报成
        链路断（连续失败的计数保持不动，等真正拿到 ping 结果再算）。
        """
        item_id = int(item_id)
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE conn_items SET state = ?, rtt = -1, last_error = ?, last_ts = ? "
                "WHERE id = ?",
                (CONN_ERROR, str(error or "判定不了 ping 结果")[:200],
                 int(ts or now_ts()), item_id),
            )
        return CONN_ERROR

    def update_conn_item_rtt(self, item_id: int, rtt: float) -> None:
        """只刷新时延（用于阈值未到时仍想显示真实的往返时延）。"""
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE conn_items SET rtt = ? WHERE id = ? AND state <> ?",
                (float(rtt), int(item_id), CONN_LOST),
            )

    def reset_conn_results(self) -> None:
        """服务启动时把上一次运行留下的结果清成「还没探过」。"""
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE conn_items SET state = ?, rtt = -1, loss_count = 0, "
                "last_error = '', last_ts = 0",
                (CONN_UNKNOWN,),
            )
            conn.execute("UPDATE conn_devs SET ssh_ok = 0, ssh_error = ''")

    def conn_item_ids_of_device(self, device_id: int) -> list:
        """某个网络设备下所有探测项的 id（删除网络设备时用来清告警状态）。"""
        rows = self.connect().execute(
            "SELECT i.id FROM conn_items i JOIN conn_devs d ON d.id = i.dev_id "
            "WHERE d.device_id = ?",
            (int(device_id),),
        ).fetchall()
        return [int(row["id"]) for row in rows]

    def drop_conn_of_device(self, device_id: int) -> None:
        """网络设备被删除时，把它名下的探测设备与探测项、告警状态一并清掉。"""
        device_id = int(device_id)
        item_ids = self.conn_item_ids_of_device(device_id)
        conn = self.connect()
        with conn:
            conn.execute(
                "DELETE FROM conn_items WHERE dev_id IN "
                "(SELECT id FROM conn_devs WHERE device_id = ?)", (device_id,))
            for item_id in item_ids:
                conn.execute(
                    "DELETE FROM alert_states WHERE device_kind = ? AND device_id = ?",
                    (KIND_CONN, item_id),
                )
            conn.execute("DELETE FROM conn_devs WHERE device_id = ?", (device_id,))

    # ------------------------------------------------------------ 数据清理
    def cleanup_samples(self, raw_days: int, min_days: int, hour_days: int) -> dict:
        """两级降采样 + 过期删除。

        5 秒原始点超过 ``raw_days`` → 聚合成 1 分钟点后删除；
        1 分钟点超过 ``min_days``       → 聚合成 1 小时点后删除；
        1 小时点超过 ``hour_days``      → 直接删除。

        全部**按时间窗分批**（半小时 / 一小时一段），一段一个事务、段间 checkpoint：
        以前整轮清理一条事务删几百万行，WAL 会被顶到几十 GB，库写入只有 10MB/s，
        checkpoint 追不上，整站查询都要先过大日志，页面就"卡死"了。
        """
        now = now_ts()
        conn = self.connect()
        result = {"min1": 0, "hour1": 0, "dropped": 0, "partial": False}
        deadline = time.monotonic() + SAMPLE_CLEAN_SECONDS
        count = 0

        raw_cut = now - max(1, int(raw_days)) * 86400
        for start, end in self._sample_windows(
                conn, "metric_samples", RES_RAW, 60, raw_cut, SAMPLE_CLEAN_WINDOW):
            if time.monotonic() > deadline:
                result["partial"] = True
                break
            made, gone = self._rollup_sample_range(
                conn, "metric_samples", ("device_id", "metric_id"),
                RES_RAW, RES_MIN1, 60, start, end)
            result["min1"] += made
            result["dropped"] += gone
            count += 1
            if count % 5 == 0:
                self._wal_checkpoint(conn)

        min_cut = now - max(1, int(min_days)) * 86400
        for start, end in self._sample_windows(
                conn, "metric_samples", RES_MIN1, 3600, min_cut, SAMPLE_CLEAN_HOUR):
            if time.monotonic() > deadline:
                result["partial"] = True
                break
            made, gone = self._rollup_sample_range(
                conn, "metric_samples", ("device_id", "metric_id"),
                RES_MIN1, RES_HOUR1, 3600, start, end)
            result["hour1"] += made
            result["dropped"] += gone
            count += 1
            if count % 5 == 0:
                self._wal_checkpoint(conn)

        # 小时点过期：没得聚合，按天的窗口直接删
        hour_cut = now - max(1, int(hour_days)) * 86400
        for start, end in self._sample_windows(
                conn, "metric_samples", RES_HOUR1, 3600, hour_cut, 86400):
            if time.monotonic() > deadline:
                result["partial"] = True
                break
            result["dropped"] += self._drop_sample_range(
                conn, "metric_samples", RES_HOUR1, start, end)
            count += 1
            if count % 5 == 0:
                self._wal_checkpoint(conn)
        if count:
            self._wal_checkpoint(conn)
        # 动过表就把条数缓存作废，否则清理完页面上还显示清理前的数字；
        # 一轮什么也没删（保留期还没到）就不必让下一次请求白算一遍全表
        if result["dropped"] or result["min1"] or result["hour1"]:
            self._clear_sample_stats_cache()
        return result

    # -------------------------------------------------------- 分批清理的零件
    def _sample_windows(self, conn, table: str, res: str, unit: int,
                        cut: int, span: int):
        """把「最早点 → cut」按 ``unit`` 对齐切成 ``span`` 长的时间窗。

        窗口必须落在粒度边界上：聚合是按 ``(ts / unit) * unit`` 分组的，
        窗口切在分钟（小时）中间，同一格会被两次 AVG 覆盖，历史值就失真了。
        """
        row = conn.execute(
            "SELECT MIN(ts) FROM %s WHERE res = ?" % table, (res,)).fetchone()
        start = int(row[0] or 0) if row else 0
        unit = max(1, int(unit))
        cut = int(cut or 0)
        if start <= 0 or cut <= 0:
            return
        start -= start % unit
        cut -= cut % unit
        span = max(unit, int(span) - int(span) % unit)
        while start < cut:
            end = min(start + span, cut)
            yield start, end
            start = end

    def _rollup_sample_range(self, conn, table: str, keys: tuple, src_res: str,
                             dst_res: str, unit: int, start: int, end: int):
        """把 ``[start, end)`` 的 ``src_res`` 点按 ``unit`` 聚合进 ``dst_res`` 再删掉。

        聚合与删除同一个事务：窗口很小，出错一起回滚，下次重做不会丢点。
        """
        key_cols = ", ".join(keys)
        expr = "(ts / %d) * %d" % (int(unit), int(unit))
        sql = ("INSERT OR REPLACE INTO %s(%s, res, ts, value) "
               "SELECT %s, ?, %s, AVG(value) FROM %s "
               "WHERE res = ? AND ts >= ? AND ts < ? "
               "GROUP BY %s, %s" % (table, key_cols, key_cols, expr, table, key_cols, expr))
        with conn:
            cur = conn.execute(sql, (dst_res, src_res, int(start), int(end)))
            made = int(cur.rowcount or 0)
            gone = self._drop_sample_range(conn, table, src_res, start, end, commit=False)
        return made, gone

    def _drop_sample_range(self, conn, table: str, res: str, start: int, end: int,
                           commit: bool = True) -> int:
        sql = "DELETE FROM %s WHERE res = ? AND ts >= ? AND ts < ?" % table
        args = (res, int(start), int(end))
        if not commit:
            cur = conn.execute(sql, args)
            return int(cur.rowcount or 0)
        with conn:
            cur = conn.execute(sql, args)
        return int(cur.rowcount or 0)

    @staticmethod
    def _wal_checkpoint(conn) -> None:
        """段间把 WAL 合并回主库；被读者挡住也不算错，别影响清理本身。"""
        try:
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
        except sqlite3.Error:
            pass

    def _clear_sample_stats_cache(self) -> None:
        """采样点被删过：让条数缓存作废。

        值先留着（页面别突然显示 0），只把新鲜期提前结束 —— 下一次取数立刻返回旧值
        并让后台线程重算，算完页面自己就对上了。
        """
        with self._sample_stats_lock:
            _, cached = self._sample_stats_cache
            self._sample_stats_cache = (0.0, cached)

    def _compute_sample_stats(self, ttl: float) -> dict:
        # 千万行整表 GROUP BY：过设备库的重查询闸门。这里不传 on_timeout —— 请求线程等不到
        # 空位就照旧直接算（bypass），后台预热线程拿不到就跳过本轮、不动缓存（skip），
        # 页面继续用缓存里的旧数字。见 server/heavy.py
        with heavy.gate_for("devices").hold("monitor:sample_stats") as ok:
            if not ok:
                return {}
            rows = self.connect().execute(
                "SELECT res, COUNT(*) AS cnt FROM metric_samples GROUP BY res"
            ).fetchall()
            stats = {RES_RAW: 0, RES_MIN1: 0, RES_HOUR1: 0}
            for row in rows:
                stats[row["res"]] = row["cnt"]
            stats["total"] = sum(stats.values())
            if ttl > 0:
                with self._sample_stats_lock:
                    self._sample_stats_cache = (time.time() + ttl, dict(stats))
            return stats

    def _kick_sample_stats_refresh(self) -> None:
        """后台补一轮采样点数；同一时刻只留一个线程扫表（单飞）。"""
        if not self._sample_stats_compute.acquire(blocking=False):
            return

        def worker():
            # 后台补数：闸门排队时给请求线程让路（拿不到空位就跳过，下一轮再说）
            with heavy.background():
                try:
                    self._compute_sample_stats(self.SAMPLE_STATS_TTL)
                except Exception:
                    pass
                finally:
                    self._sample_stats_compute.release()

        try:
            threading.Thread(target=worker, daemon=True).start()
        except Exception:
            self._sample_stats_compute.release()

    def sample_stats(self, ttl: float | None = None) -> dict:
        """各粒度的采样点数（页面上的「采样点数」）。

        ``metric_samples`` 在现场已是千万行量级，``GROUP BY res`` 要扫完整张表
        （代码里写的「实测约 5 秒」，到现场已退化到一分钟以上）；而
        ``/api/status``、``/api/monitor/status``、首页都带着它，多页面并发轮询时
        **每个请求都各自扫一遍表** —— 库就是这么被占满的。

        所以这里按 ``ttl`` 秒缓存（``ttl <= 0`` 强制真算），并且：
        - 缓存过期由**后台线程**重算，请求一律先拿旧值返回，谁都不用等；
        - 同一时刻只允许一个线程扫表（单飞），并发请求不会各自再扫一遍；
        - 进程刚起来、还没有旧值时返回 ``pending``，界面显示「统计中…」，等启动
          预热或后台那轮算完自然填上。
        """
        ttl = self.SAMPLE_STATS_TTL if ttl is None else float(ttl)
        if ttl <= 0:
            return self._compute_sample_stats(ttl)
        now = time.time()
        with self._sample_stats_lock:
            expire_at, cached = self._sample_stats_cache
            if cached is not None and expire_at > now:
                return dict(cached)
        self._kick_sample_stats_refresh()
        with self._sample_stats_lock:
            _, cached = self._sample_stats_cache
        if cached is not None:
            return dict(cached)
        return {RES_RAW: 0, RES_MIN1: 0, RES_HOUR1: 0, "total": 0, "pending": True}
