"""网络连通性探测：SSH 登录网络设备，在它上面跑 ip1 → ip2 的 ping。

两级结构（与界面一致）：

* **探测设备**（``conn_devs``）——要 SSH 登录进去的那台设备，一台设备一条
  SSH 会话；一轮里把它下面所有启用的探测项挨个 ping 一遍，避免每条探测项
  都重新登录一次设备。
* **探测项**（``conn_items``）——只有自定义的源地址 ip1 与目标地址 ip2。

判定规则（周期与阈值都配在**探测设备**上）：

* 每条探测项单独计数：**连续** ``fail_times`` 轮 ping 不通才判"不通"（告警），
  只要有一轮通就立刻清零、恢复正常；
* 单轮里 ping 命令自身发好几个包，只要不是**全部**丢失就算这一轮通，实时
  丢包率照样作为 ``loss_rate`` 变量交给规则判定；
* SSH 登录不上时整台设备本轮**不做判定**，否则会把"设备连不上"误报成
  "某条链路不通"。

命令行按厂商给（与界面上的命令预览一致）：

* H3C / 华为（Comware / VRP）：``ping -c <包数> -a <ip1> <ip2>``
* 思科 / 锐捷（IOS / RGOS）：``ping <ip2> source <ip1> repeat <包数>``

每条 ping 发几个包配在**探测设备**上（``conn_devs.packet_count``，界面叫「每次
探测发送的包数」）：1 个包时丢一个就是 100% 丢包、判定最灵敏；包数多一些则能
看得出"偶尔丢一个"，也才有的丢包率可算。

告警走告警中心同一套引擎（``kind = conn``）：模板里 ``{ip}`` 是探测项的
**源地址 ip1**、``{device}`` 是执行 ping 的那台设备、``{target}`` 是目标 ip2。
"""

from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import nac
from .database import now_ts
from .monitor_store import (
    CONN_LOST,
    KIND_CONN,
    clamp_packet_count,
)

# 一条 ping 的基础预算；实际等待时间按包数走 :func:`ping_timeout`
# （设备端每包约 1 秒，5 个包 ≈ 5 秒）
PING_TIMEOUT = 20.0
# 设备的调度节拍：每秒看一眼哪台设备到点了（设备自己配 interval）
TICK = 1.0
# 同时登录几台探测设备（一台设备一轮里有好几条 ping，别一次全挤上去）
DEFAULT_WORKERS = 4

_FAMILY_CISCO = "cisco"
_FAMILY_RUIJIE = "ruijie"

# 丢包率：H3C/华为 "0.0% packet loss"；思科/锐捷 "Success rate is 100 percent"
_LOSS_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%\s*packet\s*loss", re.I)
_RATE_RE = re.compile(r"success\s+rate\s+is\s+(\d+)\s*percent", re.I)
_AVG_RE = re.compile(
    r"round-trip\s+min/avg/max(?:\s*/\s*std-dev)?\s*=\s*"
    r"([\d.]+)\s*/\s*([\d.]+)\s*/\s*([\d.]+)", re.I)
_TIME_RE = re.compile(r"time\s*[=<]\s*([\d.]+)\s*ms", re.I)
# 命令没被设备认下来时的典型回显（这些不是"链路不通"，是"命令没跑成"）
_BAD_CMD_PATTERNS = (
    (r"%\s*Unrecognized command", "设备不认识这条 ping 命令"),
    (r"%\s*Invalid input", "设备不认这条 ping 命令的参数"),
    (r"%\s*Wrong parameter", "ping 参数有误"),
    (r"%\s*Incomplete command", "ping 命令不完整"),
    (r"not a local address", "源地址不是设备自己的地址"),
    (r"%\s*Invalid source", "源地址无效"),
    (r"Permission denied", "权限不足"),
)


def conn_family(vendor) -> str:
    """厂商归到哪套 ping 语法（与界面上的 connFamily 保持一致）。"""
    text = str(vendor or "").upper()
    if "CISCO" in text or "思科" in text:
        return _FAMILY_CISCO
    if "RUIJIE" in text or "锐捷" in text or "RGOS" in text:
        return _FAMILY_RUIJIE
    return "h3c"


def conn_ping_count(value, default: int = 0) -> int:
    """下发命令时用的包数：留空 / 填 0 表示不带包数参数，按设备默认走（返回 0）。"""
    if value is None or value == "":
        return max(0, int(default or 0))
    try:
        count = int(value)
    except (TypeError, ValueError):
        return max(0, int(default or 0))
    if count <= 0:
        return max(0, int(default or 0))
    return clamp_packet_count(count)


def conn_ping_command(vendor, src_ip: str, dst_ip: str, count=0) -> str:
    """实际下发到设备上的 ping 命令；``count`` 是每条命令发送的包数。

    ``count`` 为 0（或非法）时不带包数参数，按设备默认包数走。
    """
    src_ip, dst_ip = str(src_ip or "").strip(), str(dst_ip or "").strip()
    count = conn_ping_count(count)
    if conn_family(vendor) == "h3c":
        # H3C / 华为：ping -c 3 -a <源> <目标>
        lead = " -c %d" % count if count else ""
        return "ping%s -a %s %s" % (lead, src_ip, dst_ip)
    # 思科 / 锐捷：ping <目标> source <源> repeat 3
    tail = " repeat %d" % count if count else ""
    return "ping %s source %s%s" % (dst_ip, src_ip, tail)


def ping_timeout(count=0) -> float:
    """一条 ping 等多久：设备通常每包 1 秒，包多时给足预算，别把回显截断。"""
    count = conn_ping_count(count)
    return max(PING_TIMEOUT, count * 1.5 + 6.0)


def _probe_error(text: str) -> str:
    """从回显里挑一句能看懂的失败原因；挑不出来就退回最后一行。"""
    lines = [raw.replace("\x08", "").replace("\r", "").strip()
             for raw in (text or "").splitlines()]
    lines = [line for line in lines if line]
    for line in lines:
        for pattern, label in _BAD_CMD_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                return "%s：%s" % (label, line[:80])
    return (lines[-1][:120] if lines else "设备没有回显")


def parse_ping(text: str) -> dict:
    """解析一条 ping 的回显。

    返回 ``{"ok", "rtt", "loss_rate", "error"}``；``ok is None`` 表示这条
    回显判定不了（命令没跑成、输出被设备打断），此时不该动探测项的状态。
    """
    body = text or ""
    loss = None
    hit = _LOSS_RE.search(body)
    if hit:
        loss = float(hit.group(1))
    else:
        hit = _RATE_RE.search(body)
        if hit:
            loss = 100.0 - float(hit.group(1))
    rtt = -1.0
    times: list = []
    hit = _AVG_RE.search(body)
    if hit:
        rtt = float(hit.group(2))
    else:
        times = [float(item) for item in _TIME_RE.findall(body)]
        if times:
            rtt = sum(times) / len(times)
    if loss is None:
        if times:
            # 只抓到应答行、统计行被设备截断了：有应答就是通
            return {"ok": True, "rtt": rtt, "loss_rate": 0.0, "error": ""}
        return {"ok": None, "rtt": -1.0, "loss_rate": 0.0,
                "error": _probe_error(body)}
    ok = loss < 100.0
    return {"ok": ok, "rtt": rtt if ok else -1.0, "loss_rate": loss, "error": ""}


def probe_session(creds: dict, vendor: str, items: list, timeout: float = PING_TIMEOUT):
    """开一条 SSH 会话，把 ``items`` 挨个 ping 一遍。

    每条探测项的包数取 ``item["packet_count"]``（来自所属探测设备）；等待回显的
    时间按包数放大，避免包多时被当成"设备没回显"。

    返回 ``{"echo": [(item, command, 回显)], "error": ""}``；登录失败时抛
    :class:`nac.NacError`。
    """
    family = conn_family(vendor)
    session = nac.NacSession(creds, timeout=nac.SSH_TIMEOUT,
                             screen_length=(family == "h3c"))
    session.open()
    try:
        if family != "h3c":
            # 思科 / 锐捷关分页是 terminal length 0；老设备不认也无所谓
            try:
                session.run_once("terminal length 0", timeout=3.0)
            except Exception:
                pass
        echo = []
        for item in items:
            count = conn_ping_count(item.get("packet_count"))
            command = conn_ping_command(vendor, item.get("src_ip"), item.get("dst_ip"), count)
            try:
                # quiet 放大到 3.5 秒：ping 不通时设备每包要等 2 秒超时才吐一行
                # Request time out，按默认 1.5 秒静默会提前收工，只拿到标题行，
                # 统计行读不到就判定不了通不通（现场 #32 的「探测失败」就是这个）
                text = session.run_once(
                    command, timeout=max(timeout, ping_timeout(count)), quiet=3.5)
            except nac.NacError as exc:
                text = "%s" % exc
            echo.append((item, command, text))
        return {"echo": echo, "error": ""}
    finally:
        session.close()


class ConnMonitor(threading.Thread):
    """连通性探测的主循环：按设备各自的周期到点就跑一轮。"""

    def __init__(self, store, config, engine, logger=None, credentials=None):
        super().__init__(name="conn-monitor", daemon=True)
        self.store = store
        self.config = config
        self.engine = engine
        self.logger = logger
        # 解析 SSH 凭据（引用了账号库时要能取到明文）；不给就用设备上那份
        self.credentials = credentials
        from .collector import PushWorker

        self.pusher = PushWorker(store, config, logger)
        self._stop_event = threading.Event()
        self._pool = None
        self._next_run: dict = {}
        self.rounds = 0
        self.probes = 0
        self.probe_oks = 0
        self.probe_lost = 0
        self.ssh_failed = 0
        self.last_round_ts = 0
        self.last_error = ""
        self.started_at = 0

    # ------------------------------------------------------------ 参数
    def settings(self) -> dict:
        return self.config.get("monitor") or {}

    def workers(self) -> int:
        try:
            return max(1, int(self.settings().get("conn_workers") or DEFAULT_WORKERS))
        except (TypeError, ValueError):
            return DEFAULT_WORKERS

    # ------------------------------------------------------------ 生命周期
    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        self.pusher.start()
        self._pool = ThreadPoolExecutor(max_workers=self.workers(),
                                        thread_name_prefix="conn-probe")
        self.started_at = now_ts()
        if self.logger:
            self.logger("连通性探测已启动：SSH 登录探测设备后跑 ip1 → ip2 的 ping")
        try:
            while not self._stop_event.is_set():
                try:
                    self._dispatch()
                except Exception as exc:  # 单轮异常不能让线程退出
                    self.last_error = str(exc)
                    if self.logger:
                        self.logger("连通性探测调度异常：%s" % exc)
                self._stop_event.wait(TICK)
        finally:
            if self._pool:
                self._pool.shutdown(wait=False)
            self.pusher.stop()
            if self.logger:
                self.logger("连通性探测已停止")

    def _dispatch(self) -> None:
        """到点（或还没跑过）的探测设备各派一个任务去探。"""
        devices = [item for item in self.store.list_conn_devs() if item.get("enabled")]
        if not devices:
            return
        now = time.monotonic()
        pending = []
        for dev in devices:
            dev_id = int(dev["id"])
            due = self._next_run.get(dev_id)
            if due is None or now >= due:
                # 先排下一轮，任务跑多久都不会把后面的调度压住
                self._next_run[dev_id] = now + max(5, int(dev.get("interval") or 30))
                pending.append(dev_id)
        for dev_id in [key for key in self._next_run if key not in
                       {int(item["id"]) for item in devices}]:
            self._next_run.pop(dev_id, None)
        if not pending or not self._pool:
            return
        futures = [self._pool.submit(self.probe_device, dev_id) for dev_id in pending]
        for future in as_completed(futures):
            try:
                future.result()
            except Exception as exc:
                self.last_error = str(exc)

    # ------------------------------------------------------------ 一轮探测
    def probe_device(self, dev_id: int) -> int:
        """登录一台探测设备，把它下面启用的探测项挨个 ping 一遍。"""
        dev = self.store.get_conn_dev(dev_id)
        if not dev or not dev.get("enabled"):
            return 0
        items = [item for item in dev.get("items") or [] if item.get("enabled")]
        ts = now_ts()
        self.rounds += 1
        self.last_round_ts = ts
        if not items:
            return 0
        label = dev.get("device_name") or dev.get("device_ip") or ("#%d" % dev_id)
        if dev.get("device_missing"):
            self.store.set_conn_dev_ssh(dev_id, False, ts, "探测设备已不在网络设备列表里")
            return 0
        device = self.store.get_device(int(dev.get("device_id") or 0), reveal=True)
        if not device:
            self.store.set_conn_dev_ssh(dev_id, False, ts, "探测设备已不存在")
            return 0
        creds = (self.credentials(device) if self.credentials
                 else {"host": device.get("ip"), "port": device.get("ssh_port") or 22,
                       "username": device.get("ssh_user"), "password": device.get("ssh_pass")})
        if not str(creds.get("username") or "").strip():
            self.store.set_conn_dev_ssh(dev_id, False, ts, "这台设备还没配置 SSH 登录凭据")
            if self.logger:
                self.logger("探测设备 %s 没有 SSH 登录凭据，本轮跳过" % label)
            return 0
        try:
            packed = probe_session(creds, dev.get("vendor"), items)
        except Exception as exc:
            self.ssh_failed += 1
            message = str(exc)[:200]
            self.store.set_conn_dev_ssh(dev_id, False, ts, message)
            if self.logger:
                self.logger("探测设备 %s 登录失败，本轮不判定：%s" % (label, message))
            return 0
        self.store.set_conn_dev_ssh(dev_id, True, ts)
        done = 0
        for item, command, text in packed["echo"]:
            now = now_ts()
            result = parse_ping(text)
            if result["ok"] is None:
                # 命令没跑成（不认识参数、源地址不合法）：判定不了通不通。
                # 这里必须把状态落成 error：以前是直接 continue 不动状态，结果
                # 界面一直挂着上一次的 ok 显示「连通」，而每轮其实都没探到，
                # 跟「测试」看到的不通完全对不上。
                self.store.set_conn_item_error(item["id"], result["error"], now)
                if self.logger:
                    self.logger("探测 %s 上的 %s 没能判定：%s"
                                % (label, command, result["error"]))
                continue
            state = self.store.set_conn_item_result(
                item["id"], result["ok"], now,
                fail_times=int(dev.get("fail_times") or 3), rtt=result["rtt"],
            )
            self.probes += 1
            if state == CONN_LOST:
                self.probe_lost += 1
                if self.logger:
                    self.logger("探测不通：%s 上 %s → %s 连续 %d 轮丢包"
                                % (label, item.get("src_ip"), item.get("dst_ip"),
                                   int(item.get("loss_count") or 0) + 1))
            else:
                self.probe_oks += 1
            self._evaluate(item, dev, result, state, now)
            done += 1
        return done

    def _evaluate(self, item: dict, dev: dict, result: dict, state: str, ts: int) -> None:
        """按告警中心的规则判定这条探测项，命中的告警交给推送线程。"""
        ok = state != CONN_LOST
        values = {
            # state：这一轮判定下来通不通（1 通 / 0 不通，连续丢包没到阈值仍按通看待）
            "state": 1.0 if ok else 0.0,
            # loss：这一轮丢没丢包（0 通 / 1 全丢）；loss_rate：实时丢包率（%）
            "loss": 0.0 if result.get("ok") else 1.0,
            "loss_rate": float(result.get("loss_rate") or 0.0),
            "rtt": float(result.get("rtt") or -1.0),
            # 模板里 {ip} 取的是源地址 ip1，这里再给一份 {target} = 目标 ip2
            "target": item.get("dst_ip") or "",
        }
        entity = {
            "id": int(item["id"]),
            # {device} 是执行 ping 的那台设备；{ip} 由 device["ip"] 给出 = 源地址 ip1
            "name": dev.get("device_name") or dev.get("device_ip") or "",
            "ip": item.get("src_ip") or "",
            "dst_ip": item.get("dst_ip") or "",
            "device_name": dev.get("device_name") or "",
            "device_ip": dev.get("device_ip") or "",
        }
        metric_map = {
            "state": {"name": "连通状态", "unit": ""},
            "loss": {"name": "丢包", "unit": ""},
            "loss_rate": {"name": "丢包率", "unit": "%"},
            "rtt": {"name": "时延", "unit": "ms"},
        }
        try:
            alerts = self.engine.evaluate(entity, values, ok, ts, metric_map, KIND_CONN)
        except Exception as exc:
            if self.logger:
                self.logger("连通性告警判定失败：%s" % exc)
            return
        for alert in alerts:
            alert["device_name"] = "%s（%s → %s）" % (
                entity["name"], item.get("src_ip") or "", item.get("dst_ip") or "")
            self.pusher.submit(alert)

    # ------------------------------------------------------------ 状态
    def status(self) -> dict:
        return {
            "running": self.is_alive() and not self._stop_event.is_set(),
            "rounds": self.rounds,
            "probes": self.probes,
            "probe_oks": self.probe_oks,
            "probe_lost": self.probe_lost,
            "ssh_failed": self.ssh_failed,
            "last_round_ts": self.last_round_ts,
            "last_error": self.last_error,
            "started_at": self.started_at,
            "pushed": self.pusher.sent,
            "push_failed": self.pusher.failed,
            "queued": self.pusher.tasks.qsize(),
        }


def test_probe(store, dev: dict, items: list, credentials=None,
               timeout: float = PING_TIMEOUT) -> dict:
    """「立即测试」用：真登一次设备跑一遍，返回逐条命令与回显。

    不写探测结果、不动告警状态，只把设备回显原样带回去给界面看。
    """
    device = store.get_device(int(dev.get("device_id") or 0), reveal=True)
    if not device:
        raise nac.NacError("探测设备已不在网络设备列表里")
    creds = (credentials(device) if credentials
             else {"host": device.get("ip"), "port": device.get("ssh_port") or 22,
                   "username": device.get("ssh_user"), "password": device.get("ssh_pass")})
    if not str(creds.get("username") or "").strip():
        raise nac.NacError("这台设备还没配置 SSH 登录凭据")
    packed = probe_session(creds, dev.get("vendor"), items, timeout=timeout)
    out = []
    for item, command, text in packed["echo"]:
        result = parse_ping(text)
        state = ("不可达" if result["ok"] is False else
                 "可达" if result["ok"] else "未判定")
        out.append({
            "id": item.get("id"),
            "src_ip": item.get("src_ip") or "",
            "dst_ip": item.get("dst_ip") or "",
            "command": command,
            "state": state,
            "rtt": result["rtt"],
            "loss_rate": result["loss_rate"],
            "error": result["error"],
            "echo": (text or "").strip()[-2000:],
        })
    return {"results": out}
