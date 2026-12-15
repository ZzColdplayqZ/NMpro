"""信息通知：把网络设备与服务器的当前状态按变量渲染成消息，定时或手动推到钉钉、飞书。

三段式：
* **计划** —— 直接复用 :mod:`nac_tasks` 里那套（每天 / 每周 / 每月 / 间隔），算出来的
  "下次该推的时刻"存进任务表，重启不会把节奏打乱；
* **内容** —— 标题、正文、明细行三段模板，``{变量}`` 交给 :func:`expr.render` 替换。
  一条通知同时覆盖网络设备与服务器，变量按 ``net.`` / ``server.`` 两套命名空间
  分开（``{net.total}``、``{server.cpu}``），两类变量可以在同一份模板里一起写；
  明细行按设备逐行渲染，每行的指标也用同一套前缀；
* **通道** —— 复用「告警推送设置」里配好的钉钉 / 飞书，只保留最近一次推送结果。

跟告警的区别：这里只做"定期报平安 / 报状态"，不写告警记录，也不受告警总开关影响。
"""

from __future__ import annotations

import json
import threading
import time

from . import expr
from . import feishu_app
from . import webhook
from .database import Database, now_text, now_ts
from .monitor_store import (
    BLANK_PREFIXES,
    KIND_DEVICE,
    KIND_NAMES,
    KIND_NAMESPACES,
    KIND_SERVER,
    KINDS,
    NAMESPACES,
    NS_KINDS,
    NS_LABELS,
    NS_NET,
    NS_SERVER,
    OFFLINE,
    ONLINE,
    SERVER_METRICS,
    UNKNOWN,
    ip_namespaced,
    norm_kind,
    # 设备引用（net:3 / server:2）的解析放在 monitor_store 里，告警规则与信息
    # 通知共用同一套；这里再导出一次，模块外的老调用（notify_tasks.parse_ref）照旧
    parse_ref,
    split_ref,
)
from .nac_tasks import (
    CATCHUP_LIMIT,
    CHECK_SECONDS,
    MAX_INTERVAL,
    MIN_INTERVAL,
    describe,
    next_run_ts,
    parse_flag,
    parse_time_of_day,
    parse_weekdays,
)
from .nac_tasks import FREQ_LABELS as _NAC_FREQ_LABELS
from .nac_tasks import FREQS as _NAC_FREQS

# 信息通知只支持周期推送；「仅一次」是命令模板定时任务专有的（要额外存 once_ts），
# 这里过滤掉，免得界面上出现一个选了却存不进去的选项。
FREQS = tuple(item for item in _NAC_FREQS if item != "once")
FREQ_LABELS = {key: _NAC_FREQ_LABELS[key] for key in FREQS}

# 变量命名空间（NS_NET / NS_SERVER 等）定义在 monitor_store 里，告警消息模板
# 与信息通知共用同一套前缀。
# {kind} 现在是一条通知涵盖的设备类型（不再二选一），固定这么说
KIND_TEXT = "网络设备、服务器"

# 设备范围：全部设备 / 仅在线设备 / 指定设备
SCOPE_ALL = "all"
SCOPE_ONLINE = "online"
SCOPE_PICK = "pick"
SCOPES = (SCOPE_ALL, SCOPE_ONLINE, SCOPE_PICK)
SCOPE_LABELS = {SCOPE_ALL: "全部设备", SCOPE_ONLINE: "仅在线设备", SCOPE_PICK: "指定设备"}

STATUS_NAMES = {ONLINE: "在线", OFFLINE: "离线", UNKNOWN: "未知"}

# 推送通道就是告警那套，名字也沿用「告警推送设置」里的叫法
CHANNEL_LABELS = webhook.KIND_NAMES
CHANNELS = tuple(CHANNEL_LABELS)

# 飞书长连接模式下走应用卡片；纯文本用不到"严重"级别，这里给个中性级别，
# 免得状态通知被染成红色报警卡片、还顺带触发加急
NOTIFY_LEVEL = "通知"

DEFAULT_TITLE = "{kind}状态通知"
DEFAULT_BODY = (
    "【{time}】{kind}状态\n"
    "网络设备：共 {net.total} 台，在线 {net.online_count}，离线 {net.offline_count}，"
    "未知 {net.unknown_count}\n"
    "服务器：共 {server.total} 台，在线 {server.online_count}，离线 {server.offline_count}，"
    "未知 {server.unknown_count}\n"
    "进行中告警：网络设备 {net.alert_count} 条，服务器 {server.alert_count} 条\n"
    "{net.offline_list}"
    "{server.offline_list}"
    "{net.details}"
    "{server.details}"
)
DEFAULT_LINE = "{device}（{ip}）{status}　{metrics}"

# 两套命名空间通用的汇总变量：真正用的时候要加 net. / server. 前缀
SUM_VARS = (
    ("total", "范围内台数"),
    ("online_count", "在线台数"),
    ("offline_count", "离线台数"),
    ("unknown_count", "状态未知台数"),
    ("alert_count", "进行中告警条数"),
    ("device_list", "范围内设备名（、分隔）"),
    ("online_list", "在线设备名"),
    ("offline_list", "离线设备名（没有则为空）"),
    ("alert_list", "进行中告警一句话列表"),
    ("details", "明细（按下面的「明细行」逐台渲染）"),
)
# 整条通知通用的内置变量（不带前缀）
TPL_VARS = (
    ("time", "当前时间（自动）"),
    ("date", "当前日期（自动）"),
    ("task", "任务名称"),
    ("kind", "涵盖的设备类型（网络设备、服务器）"),
)
# 明细行里可用的行变量：每台设备各自渲染（指标变量带前缀，见 SUM_VARS 的说明）
LINE_VARS = (
    ("device", "设备名称"),
    ("ip", "设备地址"),
    ("group", "所属分组"),
    ("status", "在线状态"),
    ("uptime", "已运行时长"),
    ("metrics", "全部指标（名称 值 单位）"),
    ("remark", "备注"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS notify_tasks (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL DEFAULT '',
    kind             TEXT NOT NULL DEFAULT 'device',
    scope            TEXT NOT NULL DEFAULT 'all',
    device_ids       TEXT NOT NULL DEFAULT '[]',
    freq             TEXT NOT NULL DEFAULT 'daily',
    at_time          TEXT NOT NULL DEFAULT '08:30',
    weekdays         TEXT NOT NULL DEFAULT '',
    day              INTEGER NOT NULL DEFAULT 1,
    interval_minutes INTEGER NOT NULL DEFAULT 60,
    channels         TEXT NOT NULL DEFAULT '',
    title_tpl        TEXT NOT NULL DEFAULT '',
    body_tpl         TEXT NOT NULL DEFAULT '',
    line_tpl         TEXT NOT NULL DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1,
    remark           TEXT NOT NULL DEFAULT '',
    -- 附带推送的总览卡片 id（JSON 数组）：["kpi", "dev", "c-3"]
    cards            TEXT NOT NULL DEFAULT '[]',
    -- 只留最近一次推送结果：last_ok = 1 且 last_error 为空表示成功
    last_ts          INTEGER NOT NULL DEFAULT 0,
    last_ok          INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT NOT NULL DEFAULT '',
    next_ts          INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_notify_tasks_next ON notify_tasks(next_ts);
"""

# 页面可写的字段；last_* / next_ts 只由 save_task_result / save_task_schedule 维护
TASK_FIELDS = ("name", "kind", "scope", "device_ids", "freq", "at_time", "weekdays",
               "day", "interval_minutes", "channels", "title_tpl", "body_tpl",
               "line_tpl", "enabled", "remark", "cards")
TASK_JSON_FIELDS = ("device_ids", "cards")

# 一条通知最多带几张卡片图：再多群消息就刷屏了，也拖慢推送
MAX_CARDS = 8


# ------------------------------------------------------------------ 字段处理

def parse_channels(value) -> str:
    """通道串（"feishu,dingtalk"）过滤成合法通道，逗号分隔存库。"""
    items = []
    for chunk in str(value or "").replace("，", ",").split(","):
        key = chunk.strip().lower()
        if key in CHANNELS and key not in items:
            items.append(key)
    return ",".join(items)


def channel_list(task: dict) -> list:
    return [item for item in str(task.get("channels") or "").split(",") if item]


def parse_cards(value) -> list:
    """总览卡片 id：只认字母数字和 - _，去重、限张数，保持勾选顺序。"""
    if isinstance(value, str):
        text = value.strip()
        try:
            value = json.loads(text) if text.startswith("[") else text.replace("，", ",").split(",")
        except ValueError:
            value = text.replace("，", ",").split(",")
    items = []
    for chunk in value or []:
        key = str(chunk or "").strip()
        if not key or len(key) > 40:
            continue
        if not all(char.isalnum() or char in "-_" for char in key):
            continue
        if key not in items:
            items.append(key)
    return items[:MAX_CARDS]


def channel_text(task: dict) -> str:
    names = [CHANNEL_LABELS.get(item, item) for item in channel_list(task)]
    return "、".join(names) if names else "未选择"


def format_value(value, unit: str = "") -> str:
    """指标值统一成短文本：None 显示 --，浮点去掉多余小数。"""
    if value is None or value == "":
        return "--"
    if isinstance(value, float):
        text = "%g" % value
    else:
        text = str(value)
    if unit and text != "--":
        return text + unit
    return text


def uptime_text(secs) -> str:
    """秒数说成"12 天 3 小时"，取不到就说未知。"""
    try:
        total = int(secs or 0)
    except (TypeError, ValueError):
        total = 0
    if total <= 0:
        return "未知"
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return "%d 天 %d 小时" % (days, hours)
    if hours:
        return "%d 小时 %d 分钟" % (hours, minutes)
    return "%d 分钟" % minutes


def normalize_task(data: dict, current: dict | None = None) -> dict:
    """把界面交来的字段夹成合法任务；缺项沿用原值，再缺就用默认。"""
    base = dict(current or {})
    name = str(data.get("name", base.get("name") or "")).strip()
    if not name:
        raise ValueError("请填写任务名称")
    # kind 是早期"任务只针对一类设备"留下的字段：现在一条通知同时覆盖两类，
    # 它只在还原老的 device_ids（存的是纯数字）时还用得上。
    kind = str(data.get("kind", base.get("kind") or KIND_DEVICE)).strip().lower()
    if kind not in KINDS:
        kind = KIND_DEVICE
    scope = str(data.get("scope", base.get("scope") or SCOPE_ALL)).strip().lower()
    if scope not in SCOPES:
        raise ValueError("设备范围不认识：%s" % scope)

    default_ns = KIND_NAMESPACES.get(kind, NS_NET)
    ids = data.get("device_ids", base.get("device_ids") or [])
    if isinstance(ids, str):
        ids = [chunk for chunk in ids.replace("，", ",").split(",") if chunk.strip()]
    device_ids = []
    for item in ids or []:
        ref = parse_ref(item, default_ns)
        if ref and ref not in device_ids:
            device_ids.append(ref)
    if scope == SCOPE_PICK and not device_ids:
        raise ValueError("范围选了「指定设备」，请至少勾选一台设备")

    freq = str(data.get("freq", base.get("freq") or "daily")).strip() or "daily"
    if freq not in FREQS:
        raise ValueError("推送周期不认识：%s" % freq)
    weekdays = parse_weekdays(data.get("weekdays", base.get("weekdays")))
    if freq == "weekly" and not weekdays:
        raise ValueError("每周推送至少要选一个星期几")
    try:
        day = int(data.get("day", base.get("day") or 1))
    except (TypeError, ValueError):
        day = 1
    try:
        interval = int(data.get("interval_minutes", base.get("interval_minutes") or 60))
    except (TypeError, ValueError):
        interval = 60

    channels = parse_channels(data.get("channels", base.get("channels")))
    if not channels:
        raise ValueError("请至少选择一个推送通道（没配过的话先去「监控设置 → 告警推送」配好）")

    title_tpl = str(data.get("title_tpl", base.get("title_tpl") or "")).strip()[:200]
    body_tpl = str(data.get("body_tpl", base.get("body_tpl") or "")).strip()
    line_tpl = str(data.get("line_tpl", base.get("line_tpl") or "")).strip()
    return {
        "name": name[:60],
        "kind": kind,
        "scope": scope,
        "device_ids": device_ids,
        "freq": freq,
        "at_time": str(data.get("at_time", base.get("at_time") or "08:30")).strip()[:5]
                   or "08:30",
        "weekdays": ",".join(str(item) for item in weekdays),
        "day": max(1, min(31, day)),
        "interval_minutes": max(MIN_INTERVAL, min(MAX_INTERVAL, interval)),
        "channels": channels,
        "title_tpl": title_tpl or DEFAULT_TITLE,
        "body_tpl": body_tpl or DEFAULT_BODY,
        "line_tpl": line_tpl if line_tpl else DEFAULT_LINE,
        "enabled": parse_flag(data.get("enabled", base.get("enabled")), default=1),
        "remark": str(data.get("remark", base.get("remark") or "")).strip()[:200],
        "cards": parse_cards(data.get("cards", base.get("cards") or [])),
    }


# ------------------------------------------------------------------ 数据访问

class NotifyStore:
    """信息通知任务的数据访问对象；连接复用 Database 的线程内连接。"""

    def __init__(self, db: Database):
        self.db = db

    def connect(self):
        return self.db.connect()

    def init_schema(self) -> None:
        conn = self.connect()
        with conn:
            conn.executescript(SCHEMA)
        self._migrate(conn)

    @staticmethod
    def _migrate(conn) -> None:
        """给老库补后来加的列：cards（附带总览卡片图）是这一版才有的。"""
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(notify_tasks)")}
        if columns and "cards" not in columns:
            with conn:
                conn.execute(
                    "ALTER TABLE notify_tasks ADD COLUMN cards TEXT NOT NULL DEFAULT '[]'"
                )

    # ------------------------------------------------------------ 任务
    def list_tasks(self) -> list:
        rows = self.connect().execute("SELECT * FROM notify_tasks ORDER BY id").fetchall()
        return [self._task_row(row) for row in rows]

    def get_task(self, task_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM notify_tasks WHERE id = ?", (int(task_id or 0),)
        ).fetchone()
        return self._task_row(row) if row else None

    def count_tasks(self) -> dict:
        conn = self.connect()
        total = int(conn.execute("SELECT COUNT(*) FROM notify_tasks").fetchone()[0])
        enabled = int(conn.execute(
            "SELECT COUNT(*) FROM notify_tasks WHERE enabled = 1").fetchone()[0])
        return {"total": total, "enabled": enabled}

    @staticmethod
    def _task_row(row) -> dict:
        item = dict(row)
        for field in TASK_JSON_FIELDS:
            try:
                item[field] = json.loads(item.get(field) or "[]")
            except (ValueError, TypeError):
                item[field] = []
            if not isinstance(item[field], list):
                item[field] = []
        return item

    def save_task(self, data: dict, task_id: int | None = None) -> int:
        """新建 / 保存任务；计划字段先经 :func:`normalize_task` 夹好再进来。"""
        values = {k: data[k] for k in TASK_FIELDS if data.get(k) is not None}
        for field in TASK_JSON_FIELDS:
            if field in values:
                values[field] = json.dumps(values[field], ensure_ascii=False)
        conn = self.connect()
        if task_id:
            row = conn.execute("SELECT id FROM notify_tasks WHERE id = ?",
                               (int(task_id),)).fetchone()
            if row is None:
                raise ValueError("任务不存在")
            if values:
                with conn:
                    conn.execute(
                        f"UPDATE notify_tasks SET {', '.join(k + ' = ?' for k in values)} "
                        "WHERE id = ?",
                        list(values.values()) + [int(task_id)],
                    )
            return int(task_id)
        values["created_at"] = now_text()
        with conn:
            cur = conn.execute(
                f"INSERT INTO notify_tasks ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def delete_task(self, task_id: int) -> bool:
        conn = self.connect()
        with conn:
            cur = conn.execute("DELETE FROM notify_tasks WHERE id = ?", (int(task_id),))
        return cur.rowcount > 0

    def save_task_schedule(self, task_id: int, next_ts: int) -> None:
        """只挪下次推送时间：调度线程在开推前先占位，推得久也不会被重复触发。"""
        conn = self.connect()
        with conn:
            conn.execute("UPDATE notify_tasks SET next_ts = ? WHERE id = ?",
                         (int(next_ts or 0), int(task_id or 0)))

    def save_task_result(self, task_id: int, last_ts: int, ok: bool, error: str = "") -> None:
        """记下最近一次推送结果（下次推送时间由 save_task_schedule 单独推）。"""
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE notify_tasks SET last_ts = ?, last_ok = ?, last_error = ? WHERE id = ?",
                (int(last_ts or 0), 1 if ok else 0, str(error or "")[:500],
                 int(task_id or 0)),
            )


# ------------------------------------------------------------------ 变量与渲染

def _device_rows(store) -> list:
    """网络设备的变量行：指标来自 device_metrics 的最新值。"""
    rows = []
    for item in store.list_devices():
        if not item.get("enabled"):
            continue
        metrics = {}
        for metric in item.get("metrics") or []:
            key = str(metric.get("var_name") or metric.get("name") or "").strip()
            if not key:
                continue
            metrics[key] = {
                "label": metric.get("name") or key,
                "value": metric.get("last_value"),
                "unit": metric.get("unit") or "",
            }
        rows.append({
            "id": int(item.get("id") or 0),
            "device": item.get("name") or item.get("ip") or "",
            "ip": item.get("ip") or "",
            "group": item.get("group_path") or item.get("group_name") or "",
            "status": item.get("status") or UNKNOWN,
            "uptime": item.get("uptime") or 0,
            "remark": item.get("remark") or "",
            "metrics": metrics,
        })
    return rows


def _server_rows(store) -> list:
    """服务器的变量行：指标固定 CPU / 内存两个，值来自最近一次 SSH 采样。"""
    rows = []
    for item in store.list_servers():
        if not item.get("enabled"):
            continue
        values = item.get("values") or {}
        metrics = {}
        for key, label, unit in SERVER_METRICS:
            cell = values.get(key) or {}
            metrics[key] = {"label": label, "value": cell.get("value"), "unit": unit}
        rows.append({
            "id": int(item.get("id") or 0),
            "device": item.get("name") or item.get("ip") or "",
            "ip": item.get("ip") or "",
            "group": item.get("group_path") or item.get("group_name") or "",
            "status": item.get("status") or UNKNOWN,
            "uptime": item.get("uptime_secs") or 0,
            "remark": item.get("remark") or "",
            "metrics": metrics,
        })
    return rows


def scope_rows(store, task: dict) -> dict:
    """按任务范围取两类设备的变量行（含每台的变量值），渲染与预览共用。

    返回 ``{"net": [...], "server": [...]}``：一条通知同时覆盖网络设备与服务器，
    范围（全部 / 仅在线 / 指定）对两类一起生效。
    """
    rows = {NS_NET: _device_rows(store), NS_SERVER: _server_rows(store)}
    scope = str(task.get("scope") or SCOPE_ALL)
    if scope == SCOPE_ONLINE:
        return {ns: [row for row in items if row["status"] == ONLINE]
                for ns, items in rows.items()}
    if scope == SCOPE_PICK:
        wanted = {parse_ref(item) for item in (task.get("device_ids") or [])}
        return {ns: [row for row in items if "%s:%d" % (ns, row["id"]) in wanted]
                for ns, items in rows.items()}
    return rows


def _active_alerts(store, kind: str) -> list:
    """当前还没恢复的告警（只取这个类型的设备）。"""
    data = store.query_alert_records(
        {"device_kind": norm_kind(kind), "status": "active"}, 1, 20)
    return list(data.get("items") or [])


def _row_values(row: dict, ns: str, base: dict) -> dict:
    """一台设备的变量表：行字段 + 它的所有指标（指标带 ``net.`` / ``server.`` 前缀）。"""
    values = dict(base)
    values.update({
        "device": row["device"],
        "ip": row["ip"],
        "group": row["group"],
        "status": STATUS_NAMES.get(row["status"], row["status"]),
        "uptime": uptime_text(row["uptime"]),
        "remark": row["remark"],
    })
    brief = []
    for key, cell in row["metrics"].items():
        text = format_value(cell["value"], cell["unit"])
        values["%s.%s" % (ns, key)] = format_value(cell["value"])
        brief.append("%s %s" % (cell["label"], text))
    values["metrics"] = " / ".join(brief) if brief else "--"
    return values


def _namespace_values(store, ns: str, rows: list) -> dict:
    """一个命名空间的汇总变量：``{net.total}``、``{net.offline_list}`` …… 全套都带前缀。"""
    online = [row for row in rows if row["status"] == ONLINE]
    offline = [row for row in rows if row["status"] == OFFLINE]
    alerts = _active_alerts(store, NS_KINDS[ns])
    names = [row["device"] or row["ip"] or "--" for row in rows]
    return {
        ns + ".total": len(rows),
        ns + ".online_count": len(online),
        ns + ".offline_count": len(offline),
        ns + ".unknown_count": len(rows) - len(online) - len(offline),
        ns + ".alert_count": len(alerts),
        ns + ".device_list": "、".join(names) if names else "无",
        ns + ".online_list": "、".join(row["device"] or row["ip"] for row in online) or "无",
        ns + ".offline_list": ("离线：" + "、".join(row["device"] or row["ip"]
                                                  for row in offline) + "\n") if offline else "",
        ns + ".alert_list": "；".join(
            "%s %s" % (item.get("device_name") or "设备", item.get("content") or "告警")
            for item in alerts[:5]) or "无",
    }


def render_message(store, task: dict, now=None) -> dict:
    """渲染标题与正文；返回 ``{title, text, count, online, offline, alerts, ...}``。

    先把两套汇总变量算齐，再逐行渲染明细——明细行里既能用行变量（``{device}``）
    和本行指标（``{net.cpu}``），也能引用汇总变量；用不上的那一类变量留白。
    """
    task = dict(task or {})
    moment = time.time() if now is None else float(now)
    rows_by_ns = scope_rows(store, task)
    line_tpl = str(task.get("line_tpl") or "").strip()

    values = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(moment)),
        "date": time.strftime("%Y-%m-%d", time.localtime(moment)),
        "kind": KIND_TEXT,
        "task": task.get("name") or "",
    }
    for ns in NAMESPACES:
        values.update(_namespace_values(store, ns, rows_by_ns[ns]))
    # 按 IP 指定设备的变量（{net.10.20.1.5.cpu}）：标题 / 正文 / 明细行里都能用
    values.update(ip_namespaced(store))

    # 明细：每台设备把「明细行」模板渲染一遍，分别拼进 {net.details} 与 {server.details}
    for ns in NAMESPACES:
        rows = rows_by_ns[ns]
        details = ""
        if line_tpl and rows:
            lines = [expr.render(line_tpl, _row_values(row, ns, values),
                                 blank_prefixes=BLANK_PREFIXES) for row in rows]
            details = "\n".join(line for line in lines if line.strip())
            if details:
                details += "\n"
        values[ns + ".details"] = details

    title = expr.render(str(task.get("title_tpl") or DEFAULT_TITLE), values).strip()
    text = expr.render(str(task.get("body_tpl") or DEFAULT_BODY), values).strip()
    counts = {ns: len(rows_by_ns[ns]) for ns in NAMESPACES}
    online = sum(1 for ns in NAMESPACES for row in rows_by_ns[ns]
                 if row["status"] == ONLINE)
    offline = sum(1 for ns in NAMESPACES for row in rows_by_ns[ns]
                  if row["status"] == OFFLINE)
    alerts = sum(int(values[ns + ".alert_count"]) for ns in NAMESPACES)
    return {
        "title": title or (task.get("name") or "状态通知"),
        "text": text,
        "count": sum(counts.values()),
        "online": online,
        "offline": offline,
        "alerts": alerts,
        "net_count": counts[NS_NET],
        "server_count": counts[NS_SERVER],
    }


# ------------------------------------------------------------------ 推送

def _images_text(images: list) -> str:
    """群机器人只能发文字：把卡片图的地址附在消息末尾。"""
    lines = []
    for item in images or []:
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        lines.append("· %s %s" % (item.get("title") or "总览卡片", url))
    if not lines:
        return ""
    return "\n\n总览卡片图片：\n" + "\n".join(lines)


def _send_one(kind: str, title: str, text: str, settings: dict,
              images: list | None = None) -> tuple[bool, str]:
    """按一个通道发一条；返回 ``(是否成功, 错误或提示)``。

    跟告警一样：长连接模式下的飞书走自建应用卡片，其余情况发群机器人纯文本。
    卡片图片：飞书应用能真把图发进群；群机器人不支持上传图片，只能在文字后面
    附上图片地址（内网能打开）。
    """
    label = CHANNEL_LABELS.get(kind, kind)
    if kind == "feishu" and webhook.alert_mode(settings) == webhook.MODE_WS \
            and feishu_app.configured(settings):
        ok, error, notice = feishu_app.send(
            settings.get("feishu_app_id"), settings.get("feishu_app_secret"),
            settings.get("feishu_chat_id"), title, text, level=NOTIFY_LEVEL,
        )
        if not ok:
            return False, error
        notes = [notice] if notice else []
        if images:
            image_ok, image_error = feishu_app.send_images(
                settings.get("feishu_app_id"), settings.get("feishu_app_secret"),
                settings.get("feishu_chat_id"), images, title=title or "总览看板",
            )
            if not image_ok:
                notes.append("卡片图片没发出去：%s" % image_error)
        return True, "；".join(notes)
    url = str(settings.get(kind) or "").strip()
    if not url:
        return False, "未配置%s的 Webhook 地址（监控设置 → 告警推送）" % label
    body = text + _images_text(images or [])
    if images and not _images_text(images):
        body += "\n\n（已勾选总览卡片，但当前通道不支持图片）"
    return webhook.send(kind, url, title, body)


def send_task(store, config, task: dict, logger=None, image_provider=None,
              task_store=None) -> dict:
    """渲染并推送一次，顺手把"最近一次结果"写回任务表。

    ``store`` 是监控库（渲染要用设备/服务器数据），``task_store`` 是通知任务库
    （回写 last_*）——两者不是同一个库，别混用。

    ``image_provider(task)`` 由 Web 层注入，负责把勾选的卡片画成 PNG（并给出可
    访问的地址）；渲染失败或没装 Pillow 时返回空列表，消息退回纯文本。

    返回 ``{"ok", "error", "title", "text", "channels", "count"}``；渲染失败（比如
    指定设备被删光了）也算失败，但同样只记结果、不抛异常。
    """
    task = dict(task or {})
    settings = (config.get("monitor") or {}).get("webhook") or {}
    channels = channel_list(task)
    result = {"ok": False, "error": "", "title": "", "text": "", "channels": "",
              "count": 0, "ts": int(now_ts())}
    try:
        message = render_message(store, task)
    except Exception as exc:  # 渲染出错不能把调度线程带走
        result["error"] = "渲染消息失败：%s" % exc
    else:
        result.update(message)
        if not channels:
            result["error"] = "未配置通知方式"
        else:
            images = []
            if task.get("cards"):
                if not image_provider:
                    if logger:
                        logger("信息通知「%s」勾选了卡片，但没有出图能力（Web 层未就绪）"
                               % (task.get("name") or "--"))
                else:
                    try:
                        images = image_provider(task) or []
                    except Exception as exc:  # 出图失败不影响文字推送
                        if logger:
                            logger("信息通知「%s」生成卡片图片失败：%s"
                                   % (task.get("name") or "--", exc))
                    else:
                        # 勾了卡片却没图，必须留痕：否则界面上看着"发了但没图"
                        if not images and logger:
                            logger("信息通知「%s」勾选了卡片，但没有生成出图片"
                                   "（卡片无数据或渲染失败，编辑弹窗里点预览能看具体原因）"
                                   % (task.get("name") or "--"))
            names, errors, notices = [], [], []
            # 勾了卡片却没图：只有飞书自建应用才有图片这回事（群机器人只能附链接），
            # 所以只在这种通道下提示，别误报到钉钉/企微
            if task.get("cards") and not images and "feishu" in channels \
                    and webhook.alert_mode(settings) == webhook.MODE_WS:
                notices.append("勾了卡片但没有生成出图片（卡片没数据或渲染失败，"
                               "编辑弹窗里点预览能看具体原因）")
            for kind in channels:
                label = CHANNEL_LABELS.get(kind, kind)
                try:
                    ok, note = _send_one(kind, message["title"], message["text"],
                                         settings, images)
                except Exception as exc:  # 单个通道失败不影响其它通道
                    ok, note = False, str(exc)
                names.append(label)
                if ok:
                    if logger:
                        logger("信息通知「%s」已推送%s：%s%s" % (
                            task.get("name") or "--", label, message["title"],
                            ("（" + note + "）") if note else ""))
                    # 文字发出去了、图片没跟上：也算"部分失败"，得让界面看得见
                    if note:
                        notices.append("%s：%s" % (label, note))
                else:
                    errors.append("%s：%s" % (label, note))
            result["channels"] = "、".join(names)
            if notices:
                result["notice"] = "；".join(notices)
            if errors:
                result["error"] = "；".join(errors)
            else:
                result["ok"] = True
                if notices:
                    # ok 但带提示：写进 last_error 存起来，任务列表里能直接看到原因
                    result["error"] = "；".join(notices)
    if not result["ok"] and logger:
        logger("信息通知「%s」推送失败：%s" % (task.get("name") or "--", result["error"]))
    if task.get("id"):
        (task_store or store).save_task_result(
            task["id"], result["ts"], bool(result["ok"]), result["error"])
    return result


# ------------------------------------------------------------------ 调度

class NotifyRunner(threading.Thread):
    """定时推送线程：每 20 秒扫一遍到点的任务，到点就渲染并推送。"""

    def __init__(self, store: NotifyStore, monitor_store, config, logger=None):
        super().__init__(name="notify-runner", daemon=True)
        self.store = store
        self.monitor_store = monitor_store
        self.config = config
        self.logger = logger
        self._stop_event = threading.Event()
        self._guard = threading.Lock()
        self._locks: dict = {}
        self.last_tick = 0.0
        self.last_error = ""
        self.sent = 0
        self.failed = 0
        # 由 Web 层注入：把勾选的卡片画成 PNG（没有 Web 层时只能发文字）
        self.image_provider = None

    # ---------------------------------------------------------------- 生命周期
    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            begin = time.monotonic()
            try:
                self.tick(time.time())
                self.last_error = ""
            except Exception as exc:  # 调度线程绝不能因为一个任务挂掉
                self.last_error = str(exc)
                self._log("信息通知调度出错：%s" % exc)
            elapsed = time.monotonic() - begin
            self._stop_event.wait(max(1.0, CHECK_SECONDS - elapsed))

    def status(self) -> dict:
        return {"running": self.is_alive(), "last_tick": int(self.last_tick),
                "last_error": self.last_error, "sent": self.sent, "failed": self.failed,
                "tasks": self.store.count_tasks()}

    def _log(self, message: str) -> None:
        if self.logger:
            self.logger(message)

    def _lock_of(self, task_id) -> threading.Lock:
        """每个任务一把锁：定时到点和人工点「立即推送」撞上时只推一次。"""
        with self._guard:
            return self._locks.setdefault(int(task_id or 0), threading.Lock())

    # ------------------------------------------------------------------ 调度
    def tick(self, now: float | None = None) -> None:
        """扫一遍任务表，把到点的推掉；没排过下次时间的顺手排上。"""
        now = time.time() if now is None else float(now)
        self.last_tick = now
        for task in self.store.list_tasks():
            if not task.get("enabled"):
                continue
            due = int(task.get("next_ts") or 0)
            if not due:
                # 新存进来的任务（或老数据没有 next_ts）：先算好下次什么时候推
                self.store.save_task_schedule(task["id"], next_run_ts(task, now))
                continue
            if due > now:
                continue
            if now - due > CATCHUP_LIMIT:
                # 太久没推了（关机 / 宕机），补推没意义还容易扎堆，直接重排
                self._log("信息通知「%s」错过推送时间太久，跳过本次，重排下次"
                          % (task.get("name") or "--"))
                self.store.save_task_schedule(task["id"], next_run_ts(task, now))
                continue
            # 先把时间推进到下一次再推：推得久也不会被下一轮重复触发
            self.store.save_task_schedule(task["id"], next_run_ts(task, now))
            self.run_task(task)

    # ------------------------------------------------------------------ 执行
    def run_task(self, task: dict) -> dict:
        """推一次（定时和「立即推送」走同一条路）。"""
        task = dict(task or {})
        lock = self._lock_of(task.get("id"))
        if not lock.acquire(blocking=False):
            return {"ok": False, "error": "这个任务正在推送中，本次跳过",
                    "title": "", "text": "", "channels": "", "count": 0}
        try:
            result = send_task(self.monitor_store, self.config, task, logger=self.logger,
                               image_provider=self.image_provider,
                               task_store=self.store)
        finally:
            lock.release()
        if result.get("ok"):
            self.sent += 1
        else:
            self.failed += 1
        return result


# ------------------------------------------------------------------ 界面视图

def task_view(task: dict, now: float | None = None) -> dict:
    """给界面的任务视图：补上"计划怎么说""范围是什么""上次推得怎么样"。"""
    view = dict(task or {})
    kind = norm_kind(task.get("kind"))
    view["kind"] = kind
    view["kind_label"] = KIND_NAMES.get(kind, "网络设备")
    view["kinds_text"] = KIND_TEXT
    # 设备引用统一成 net:3 / server:2：两类设备的自增 id 会重复，必须带上类型
    refs = [parse_ref(item, KIND_NAMESPACES.get(kind, NS_NET))
            for item in (task.get("device_ids") or [])]
    view["device_ids"] = [ref for ref in refs if ref]
    scope = str(task.get("scope") or SCOPE_ALL)
    view["scope_label"] = SCOPE_LABELS.get(scope, SCOPE_ALL)
    view["scope_text"] = view["scope_label"]
    if scope == SCOPE_PICK:
        parts = []
        for ns in NAMESPACES:
            count = sum(1 for ref in view["device_ids"] if split_ref(ref)[0] == ns)
            if count:
                parts.append("%s %d 台" % (NS_LABELS[ns], count))
        view["scope_text"] = "%s（%s）" % (view["scope_label"], "、".join(parts) or "0 台")
    view["plan_text"] = describe(task)
    view["freq_label"] = FREQ_LABELS.get(str(task.get("freq") or ""), "每天")
    view["channel_text"] = channel_text(task)
    view["channels_list"] = channel_list(task)
    hour, minute = parse_time_of_day(task.get("at_time"))
    view["at_time"] = "%02d:%02d" % (hour, minute)
    view["next_text"] = ""
    if int(task.get("next_ts") or 0):
        view["next_text"] = time.strftime(
            "%Y-%m-%d %H:%M", time.localtime(int(task["next_ts"])))
    view["last_text"] = ""
    if int(task.get("last_ts") or 0):
        view["last_text"] = time.strftime(
            "%Y-%m-%d %H:%M", time.localtime(int(task["last_ts"])))
    view["last_ok"] = int(task.get("last_ok") or 0)
    view["last_error"] = str(task.get("last_error") or "")
    view["cards"] = parse_cards(task.get("cards") or [])
    view["cards_count"] = len(view["cards"])
    return view
