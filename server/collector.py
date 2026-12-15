"""设备采集器：多线程轮询 SNMP 设备、写入采样点、判定在线状态并触发告警。

结构：

* :class:`PushWorker` —— 单独一条线程负责发告警（钉钉 / 飞书），避免网络超时拖慢采集；
* :class:`Collector`  —— 主轮询循环，用线程池并发采集，轮与轮之间按间隔休眠；
* :func:`test_connection` —— 给"测试连接"按钮用的一次性自检。

采集器只读 SNMP（GET / GETNEXT / GETBULK），不会向设备写任何配置。
"""

from __future__ import annotations

import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import feishu_app
from . import feishu_ws
from . import webhook
from .monitor_store import LEVEL_WARNING, OFFLINE, ONLINE, UNKNOWN, now_ts
from .snmp import OID_SYS_UPTIME, SnmpClient, SnmpError

# 清理任务的间隔（秒）
CLEANUP_INTERVAL = 1800

# 告警状态自愈的间隔（秒）：规则 / 设备的启停、适用范围的调整都可能让某些活动
# 状态再也判定不到，光靠启动时清一次不够，运行期也定期核对
RECONCILE_INTERVAL = 60

# 「取平均」指标遍历子树时的实例上限：防止一张超大表把整轮采集拖死
AGG_WALK_MAX_ROWS = 2000


def build_client(device: dict, settings: dict) -> SnmpClient:
    """按设备记录和全局配置构造 SNMP 客户端。"""
    version = str(device.get("snmp_version") or "2c").lower()
    if version in ("v1", "1"):
        version = "1"
    elif version in ("v3", "3"):
        version = "3"
    else:
        version = "2c"
    return SnmpClient(
        host=device.get("ip") or "",
        port=int(device.get("port") or 161),
        version=version,
        community=device.get("community") or "public",
        username=device.get("username") or "",
        auth_algo=(device.get("auth_algo") or "md5").lower(),
        auth_password=device.get("auth_key") or "",
        priv_algo=(device.get("priv_algo") or "aes").lower(),
        priv_password=device.get("priv_key") or "",
        timeout=float(device.get("timeout") or settings.get("timeout") or 2.0),
        retries=int(device.get("retries") if device.get("retries") is not None
                    else settings.get("retries", 1)),
    )


def normalize_value(value, dtype: str):
    """把 SNMP 原始值整理成适合展示/计算的类型。"""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return bytes(value).hex()
        return text.split("\x00", 1)[0].strip()
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, int):
        # TimeTicks 单位是 1/100 秒，换算成秒更直观
        if str(dtype or "").lower() in ("timeticks", "time_ticks"):
            return value / 100.0
        return float(value)
    if isinstance(value, float):
        return value
    return value


def as_number(value):
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def agg_mode(metric: dict) -> str:
    """指标的子树处理方式：'' 当前值 / 'avg' 平均值 / 'sum' 和值。

    ``''`` 表示直接 GET 这一个 OID 拿当前值；``'avg'``、``'sum'`` 表示先遍历
    该 OID 子树，把所有实例（端口、CPU 核、磁盘分区……）的值求平均或求和。
    """
    text = str(metric.get("agg") or "").strip().lower()
    return text if text in ("avg", "sum") else ""


def is_subtree_metric(metric: dict) -> bool:
    """是否按子树采集：平均值、和值都得先把子树遍历一遍。"""
    return bool(agg_mode(metric))


def subtree_value(client, oid: str, dtype: str, mode: str = "avg",
                  max_rows: int = AGG_WALK_MAX_ROWS):
    """遍历 oid 子树，把能转成数字的实例值按 mode 求平均 / 求和；没有可用值返回 None。

    非数字实例（描述串、索引串之类）直接跳过，也不算进平均值的分母。
    """
    numbers = []
    for _name, value in client.walk(oid, max_rows):
        number = as_number(normalize_value(value, dtype))
        if number is not None:
            numbers.append(number)
    if not numbers:
        return None
    if str(mode or "").strip().lower() == "sum":
        return float(sum(numbers))
    return sum(numbers) / float(len(numbers))


def test_connection(**kwargs) -> dict:
    """连通性与凭据自检，返回设备标识信息。

    参数与 :class:`SnmpClient` 一致，另外接受 ``settings``（全局监控配置）。
    """
    settings = kwargs.pop("settings", None) or {}
    client = build_client(kwargs, settings)
    info = client.probe()
    return {
        "sys_descr": _text(info.get("1.3.6.1.2.1.1.1.0")),
        "sys_object_id": info.get("1.3.6.1.2.1.1.2.0") or "",
        "sys_name": _text(info.get("1.3.6.1.2.1.1.5.0")),
        "sys_location": _text(info.get("1.3.6.1.2.1.1.6.0")),
        "uptime": int((info.get("1.3.6.1.2.1.1.3.0") or 0) / 100),
    }


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace").split("\x00", 1)[0].strip()
    return str(value)


class PushWorker(threading.Thread):
    """告警推送线程：串行发送（钉钉/飞书 Webhook，或飞书自建应用的卡片+加急）。"""

    def __init__(self, store, config, logger=None):
        super().__init__(name="monitor-push", daemon=True)
        self.store = store
        self.config = config
        self.logger = logger
        self.tasks: queue.Queue = queue.Queue(maxsize=1000)
        # 停标志不能叫 _stop：那是 threading.Thread 的内部方法，覆盖掉会让 join() 崩溃
        self._stop_event = threading.Event()
        self.sent = 0
        self.failed = 0

    def submit(self, alert: dict) -> None:
        try:
            self.tasks.put_nowait(alert)
        except queue.Full:
            if self.logger:
                self.logger("告警推送队列已满，丢弃一条：%s" % alert.get("content"))

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                alert = self.tasks.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._push(alert)
            except Exception as exc:  # 推送线程绝不能因异常退出
                if self.logger:
                    self.logger("推送告警时出错：%s" % exc)

    def _push(self, alert: dict) -> None:
        settings = (self.config.get("monitor") or {}).get("webhook") or {}
        # 恢复通知：借用同一套通道，但标题换成「已恢复」，不关联告警记录
        recover = bool(alert.get("recover"))
        record_id = int(alert.get("id") or 0)
        level = alert.get("level") or LEVEL_WARNING
        if recover:
            title = "【已恢复】%s" % (alert.get("rule_name") or "设备告警")
        else:
            title = "【%s】%s" % (level, alert.get("rule_name") or "设备告警")
        text = alert.get("content") or ""
        channels = alert.get("channels") or []
        if not channels:
            if record_id:
                self.store.update_alert_push(record_id, "", False, "未配置通知方式")
            return
        # 告警功能开关关掉后不再往外发：记录照常入库，只把原因写在推送结果里
        if not webhook.alert_enabled(settings):
            if record_id:
                self.store.update_alert_push(record_id, "", False, "告警功能已关闭")
            if self.logger:
                self.logger("告警功能已关闭，跳过%s：%s"
                            % ("恢复通知" if recover else "告警", text))
            return

        names, errors = [], []
        # 告警方式：Webhook 模式一律发群机器人纯文本；长连接模式下发彩色卡片，
        # 长连接又开着时再给卡片挂上确认 / 静默按钮，点按结果由长连接回收
        mode = webhook.alert_mode(settings)
        for kind in channels:
            label = webhook.KIND_NAMES.get(kind, kind)
            notice = ""
            if (kind == "feishu" and mode == webhook.MODE_WS
                    and feishu_app.configured(settings)):
                ok, error, notice = feishu_app.send(
                    settings.get("feishu_app_id"), settings.get("feishu_app_secret"),
                    settings.get("feishu_chat_id"), title, text,
                    level=level, recover=recover,
                    urgent_ids=settings.get("feishu_urgent_ids"),
                    record_id=record_id if feishu_ws.configured(settings) else 0,
                )
            else:
                ok, error = webhook.send(kind, settings.get(kind) or "", title, text)
            names.append(label)
            if not ok:
                errors.append("%s：%s" % (label, error))
            elif self.logger:
                self.logger("已推送%s%s：%s%s" % (
                    label,
                    "恢复通知" if recover else "告警",
                    text,
                    ("（%s）" % notice) if notice else "",
                ))
        joined = "、".join(names)
        if errors:
            self.failed += 1
            if record_id:
                self.store.update_alert_push(record_id, joined, False, "；".join(errors))
        else:
            self.sent += 1
            if record_id:
                self.store.update_alert_push(record_id, joined, True, "")


class Collector(threading.Thread):
    """采集主循环。"""

    def __init__(self, store, config, engine, logger=None):
        super().__init__(name="monitor-collector", daemon=True)
        self.store = store
        self.config = config
        self.engine = engine
        self.logger = logger
        self.pusher = PushWorker(store, config, logger)
        self._stop_event = threading.Event()
        self._pool = None
        self._last_cleanup = 0.0
        self._last_reconcile = 0.0
        # 运行状态，供 /api/monitor/status 展示
        self.rounds = 0
        self.polls = 0
        self.oks = 0
        self.last_round_ts = 0
        self.last_error = ""
        self.started_at = 0
        self.last_cleanup_ts = 0

    # ------------------------------------------------------------ 生命周期
    def stop(self) -> None:
        self._stop_event.set()

    def settings(self) -> dict:
        return self.config.get("monitor") or {}

    @staticmethod
    def _sub_dtype(metrics: list, oid: str, mode: str) -> str:
        """同一个 OID 可能被多条指标引用（类型可能不同），取第一条同采集方式的类型。"""
        for metric in metrics:
            if metric.get("oid") == oid and agg_mode(metric) == mode:
                return str(metric.get("dtype") or "Gauge32")
        return "Gauge32"

    def interval(self) -> float:
        try:
            return max(1.0, float(self.settings().get("interval") or 5))
        except (TypeError, ValueError):
            return 5.0

    # ------------------------------------------------------------ 主循环
    def run(self) -> None:
        settings = self.settings()
        try:
            workers = max(1, int(settings.get("max_workers") or 8))
        except (TypeError, ValueError):
            workers = 8
        self.pusher.start()
        self._pool = ThreadPoolExecutor(max_workers=workers,
                                        thread_name_prefix="monitor-poll")
        self.started_at = now_ts()
        if self.logger:
            self.logger("设备采集器已启动，轮询间隔 %.0fs，并发 %d" % (self.interval(), workers))
        try:
            while not self._stop_event.is_set():
                begin = time.monotonic()
                try:
                    self.collect_round()
                except Exception as exc:  # 单轮异常不能让采集线程退出
                    self.last_error = str(exc)
                    if self.logger:
                        self.logger("采集轮询异常：%s" % exc)
                self._maybe_cleanup()
                self._maybe_reconcile()
                wait = self.interval() - (time.monotonic() - begin)
                self._stop_event.wait(max(0.2, wait))
        finally:
            if self._pool:
                self._pool.shutdown(wait=False)
            self.pusher.stop()
            if self.logger:
                self.logger("设备采集器已停止")

    def _maybe_cleanup(self) -> None:
        if time.monotonic() - self._last_cleanup < CLEANUP_INTERVAL:
            return
        self._last_cleanup = time.monotonic()
        if self._pool:
            self._pool.submit(self.run_cleanup)

    def _maybe_reconcile(self) -> None:
        """定期收尾「再也判定不到」的告警状态，免得设备列表一直显示「告警中」。

        规则 / 设备的启停、适用范围的调整都可能在运行期留下这类残留，光靠启动时
        清一次不够（见 :meth:`MonitorStore.reconcile_alert_states`）。
        """
        if time.monotonic() - self._last_reconcile < RECONCILE_INTERVAL:
            return
        self._last_reconcile = time.monotonic()
        try:
            closed = self.store.reconcile_alert_states()
        except Exception as exc:  # 自愈失败不该影响正常采集
            if self.logger:
                self.logger("核对告警状态失败：%s" % exc)
            return
        if closed and self.logger:
            self.logger("自愈：已结束 %d 条再也判定不到的告警状态" % closed)

    def run_cleanup(self) -> dict:
        settings = self.settings()
        try:
            result = self.store.cleanup_samples(
                int(settings.get("retention_raw_days") or 30),
                int(settings.get("retention_min_days") or 90),
                int(settings.get("retention_hour_days") or 730),
            )
            self.last_cleanup_ts = now_ts()
            if self.logger and result.get("dropped"):
                self.logger("采样点清理完成：聚合 1 分钟 %d 条、1 小时 %d 条，删除 %d 条"
                            % (result["min1"], result["hour1"], result["dropped"]))
            return result
        except Exception as exc:
            if self.logger:
                self.logger("采样点清理失败：%s" % exc)
            return {}

    # ------------------------------------------------------------ 一轮采集
    def collect_round(self) -> int:
        self.rounds += 1
        self.last_round_ts = now_ts()
        devices = [d for d in self.store.list_devices() if d.get("enabled")]
        if not devices:
            return 0
        if not self._pool:
            return 0
        futures = [self._pool.submit(self.poll_device, device["id"]) for device in devices]
        ok = 0
        for future in as_completed(futures):
            try:
                if future.result():
                    ok += 1
            except Exception as exc:
                self.last_error = str(exc)
        self.oks += ok
        return ok

    def poll_device(self, device_id: int) -> bool:
        """采集一台设备：取值 → 入库 → 更新状态 → 判定告警。"""
        device = self.store.get_device(device_id, reveal=True)
        if not device or not device.get("enabled"):
            return False
        settings = self.settings()
        ts = now_ts()
        self.polls += 1

        metrics = [m for m in device.get("metrics") or [] if (m.get("oid") or "").strip()]
        oids = []        # 直接 GET 的标量 OID（当前值）
        sub_specs = {}   # (oid, mode) -> dtype：平均值 / 和值，要遍历子树再算
        for metric in metrics:
            oid = metric["oid"]
            mode = agg_mode(metric)
            if mode:
                sub_specs.setdefault((oid, mode), metric.get("dtype") or "Gauge32")
            elif oid not in oids:
                oids.append(oid)
        # 子树根通常不是标量，别混进 GET 列表，否则一次 GET 失败就把整台设备判离线
        sub_oids = {oid for oid, _mode in sub_specs}
        oids = [oid for oid in oids if oid not in sub_oids]
        # 运行时长统一看 SNMP sysUpTime。模板里已经配了这个 OID 时不用重复请求，
        # 但读数照样要落到 devices.uptime 上，否则设备表那列永远是空的。
        uptime_oid = OID_SYS_UPTIME
        if uptime_oid not in oids and uptime_oid not in sub_oids:
            oids.append(uptime_oid)

        client = None
        try:
            client = build_client(device, settings)
            raw = client.get(oids) if oids else {}
        except (SnmpError, OSError, ValueError) as exc:
            self.last_error = str(exc)
            self._apply_result(device, None, {}, {}, ts, online=False, error=str(exc), uptime=None)
            return False

        # 子树遍历单独兜错：某个「平均值 / 和值」指标采不到，只让这一条是空值，
        # 不该把整台设备判成离线
        sub_raw = {}
        for (oid, mode), dtype in sub_specs.items():
            try:
                sub_raw[(oid, mode)] = subtree_value(client, oid, dtype, mode)
            except (SnmpError, OSError, ValueError) as exc:
                sub_raw[(oid, mode)] = None
                self.last_error = str(exc)

        rows, values, metric_map = [], {}, {}
        for metric in metrics:
            mode = agg_mode(metric)
            if mode:
                value = normalize_value(sub_raw.get((metric["oid"], mode)),
                                        metric.get("dtype"))
            else:
                value = normalize_value(raw.get(metric["oid"]), metric.get("dtype"))
            key = (metric.get("var_name") or "").strip() or (metric.get("name") or "").strip()
            if key:
                values[key] = value
                metric_map[key] = metric
            number = as_number(value)
            if number is not None:
                rows.append((device["id"], metric["id"], ts, number))

        uptime_sec = int(as_number(normalize_value(raw.get(uptime_oid), "TimeTicks")) or 0) or None
        self.store.insert_samples(rows)
        self._apply_result(device, None, values, metric_map, ts, online=True,
                           error="", uptime=uptime_sec)
        return True

    def _apply_result(self, device: dict, _client, values: dict, metric_map: dict,
                      ts: int, online: bool, error: str, uptime) -> None:
        """更新在线状态并跑一遍告警规则。"""
        settings = self.settings()
        try:
            offline_rounds = int(settings.get("offline_rounds") or 3)
        except (TypeError, ValueError):
            offline_rounds = 3
        status = self.store.set_device_result(
            device["id"], online, ts, error=error, uptime=uptime,
            offline_rounds=offline_rounds,
        )
        # 设备离线时仍然跑规则：像 online == 0 这类规则必须能触发
        alerts = self.engine.evaluate(device, values, online, ts, metric_map)
        for alert in alerts:
            alert["device_name"] = device.get("name") or device.get("ip") or ""
            self.pusher.submit(alert)
        if status != device.get("status") and self.logger:
            if status == ONLINE:
                # 首次采集成功不算"恢复"，只有从离线转在线才是
                label = "恢复在线" if device.get("status") == OFFLINE else "已上线"
            else:
                label = {OFFLINE: "已离线", UNKNOWN: "状态未知"}.get(status, status)
            self.logger("设备 %s（%s）%s" % (device.get("name") or "",
                                           device.get("ip") or "", label))

    # ------------------------------------------------------------ 状态
    def status(self) -> dict:
        running = self.is_alive() and not self._stop_event.is_set()
        return {
            "running": running,
            "interval": self.interval(),
            "rounds": self.rounds,
            "polls": self.polls,
            "oks": self.oks,
            "last_round_ts": self.last_round_ts,
            "last_error": self.last_error,
            "last_cleanup_ts": self.last_cleanup_ts,
            "started_at": self.started_at,
            "pushed": self.pusher.sent,
            "push_failed": self.pusher.failed,
            "queued": self.pusher.tasks.qsize(),
        }
