"""宿主资源采样：CPU 使用率、内存占用、磁盘占用、网络吞吐量与系统运行时长。

只用标准库实现，不引入第三方依赖：
- Windows：kernel32 的 GetSystemTimes / GlobalMemoryStatusEx / GetTickCount64，
  iphlpapi 的 GetIfTable 取网卡累计字节
- Linux：/proc/stat、/proc/meminfo、/proc/uptime、/proc/net/dev
- 磁盘：shutil.disk_usage（系统盘 / 根分区）
- 其它系统：尽量返回能拿到的字段，拿不到的字段为 None

后台线程每 2 秒采样一次并缓存，``latest()`` 直接读缓存，不会阻塞接口；
同时把最近 ``HISTORY_MINUTES`` 分钟的 CPU / 内存采样留在内存里，
``latest()`` 带出的 ``history`` 是按分钟求均值的曲线点，供总览页画折线。
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import threading
import time
from collections import deque

SAMPLE_INTERVAL = 2.0
#: 同一处采集失败最多多久记一次日志，避免后台线程每 2 秒刷一条
ERROR_REPEAT_INTERVAL = 300.0
#: 资源曲线的保留时长（秒）与出图点数
HISTORY_SECONDS = 3600.0
HISTORY_MINUTES = 60
HISTORY_POINTS = 60

_lock = threading.Lock()
_history_cache: dict = {}  # history() 的聚合结果缓存，键是（采样时间戳, 分钟数, 点数）
_cache: dict = {}
#: (采样时间, CPU 使用率, 内存使用率)，CPU 首次无基线时为 None
_history: deque = deque(maxlen=int(HISTORY_SECONDS / SAMPLE_INTERVAL) + 30)
#: 上一轮的网卡累计字节，用于算吞吐速率；key 为网卡索引 / 名称
_prev_net: dict = {}
_prev_net_at: float = 0.0
_prev_net_speed: float = 0.0
_prev_times: tuple | None = None
_started = False
_start_lock = threading.Lock()
# 日志回调由服务层注入（``service._monitor_log``）；错误节流单独用一把锁，
# 不能复用 _start_lock —— 首次采样就是拿着它调 _sample() 的，会自锁
_logger = None
_error_lock = threading.Lock()
_error_at: dict = {}


def set_logger(logger) -> None:
    """注入日志回调；不注入时采集失败只按约定返回缺省值，不记录任何痕迹。"""
    global _logger
    _logger = logger


def _warn(site: str, exc: BaseException) -> None:
    """记录一处采集失败。同一处失败 ``ERROR_REPEAT_INTERVAL`` 内只报一次，防止刷屏。"""
    logger = _logger
    if not logger:
        return
    stamp = time.time()
    with _error_lock:
        if stamp - _error_at.get(site, 0.0) < ERROR_REPEAT_INTERVAL:
            return
        _error_at[site] = stamp
    logger("宿主资源采集失败（%s）：%s" % (site, exc))


# ---------------------------------------------------------------- 采集实现
def _cpu_times() -> tuple | None:
    """返回 (空闲累计, 总累计) 的原始计数，取不到时返回 None。"""
    if os.name == "nt":
        try:
            import ctypes

            class FileTime(ctypes.Structure):
                _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

            idle, kernel, user = FileTime(), FileTime(), FileTime()
            ok = ctypes.windll.kernel32.GetSystemTimes(
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            )
            if not ok:
                return None
            qword = lambda item: (item.high << 32) | item.low  # noqa: E731
            # 注意：kernel 已包含 idle，所以总时间 = kernel + user
            return qword(idle), qword(kernel) + qword(user)
        except Exception as exc:
            _warn("CPU 时间片", exc)
            return None

    try:
        with open("/proc/stat", "r", encoding="utf-8") as handle:
            fields = handle.readline().split()
        values = [int(item) for item in fields[1:]]
        idle = values[3] + (values[4] if len(values) > 4 else 0)  # idle + iowait
        return idle, sum(values)
    except Exception as exc:
        _warn("CPU 时间片", exc)
        return None


def _memory() -> tuple:
    """返回 (总内存, 已用内存)，单位字节；取不到时返回 (0, 0)。"""
    if os.name == "nt":
        try:
            import ctypes

            class MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = MemoryStatusEx()
            status.dwLength = ctypes.sizeof(MemoryStatusEx)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return 0, 0
            total = int(status.ullTotalPhys)
            return total, max(0, total - int(status.ullAvailPhys))
        except Exception as exc:
            _warn("内存信息", exc)
            return 0, 0

    try:
        info: dict = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as handle:
            for line in handle:
                key, _, rest = line.partition(":")
                info[key.strip()] = int(rest.strip().split()[0]) * 1024
        total = int(info.get("MemTotal", 0))
        available = int(info.get("MemAvailable", info.get("MemFree", 0)))
        return total, max(0, total - available)
    except Exception as exc:
        _warn("内存信息", exc)
        return 0, 0


def _uptime() -> int:
    """系统运行时长（秒），取不到时返回 0。"""
    if os.name == "nt":
        try:
            import ctypes

            return int(ctypes.windll.kernel32.GetTickCount64() / 1000)
        except Exception as exc:
            _warn("运行时长", exc)
            return 0

    try:
        with open("/proc/uptime", "r", encoding="utf-8") as handle:
            return int(float(handle.read().split()[0]))
    except Exception as exc:
        _warn("运行时长", exc)
        return 0


def _app_root() -> str:
    """NMpro 自己所在的盘：打包后是 exe 所在盘，源码运行是仓库所在盘。"""
    import sys as _sys

    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if getattr(_sys, "frozen", False):
        base = os.path.dirname(os.path.abspath(_sys.executable))
    if os.name == "nt":
        drive = os.path.splitdrive(os.path.abspath(base))[0]
        return (drive or "C:") + "\\"
    return "/"


def _disk_info(root: str) -> dict:
    """单个分区的占用情况，拿不到时各字段为 0 / None。"""
    try:
        usage = shutil.disk_usage(root)
    except Exception as exc:
        _warn("磁盘空间", exc)
        return {"root": root, "total": 0, "used": 0, "percent": None}
    total = int(usage.total)
    used = int(usage.used)
    return {
        "root": root,
        "total": total,
        "used": used,
        "percent": round(used * 100.0 / total, 1) if total else None,
    }


def _same_drive(left: str, right: str) -> bool:
    """两个路径是否落在同一个盘上（Windows 看盘符，其它系统看挂载点）。"""
    if os.name == "nt":
        return os.path.splitdrive(left)[0].upper() == os.path.splitdrive(right)[0].upper()
    return os.path.abspath(left) == os.path.abspath(right)


def _disks() -> list:
    """总览页要的两块盘：系统所在盘 + 软件所在盘。

    两块盘是同一个盘（现场常见：都装在 C 或都在 D）时**只留一条**，同时把
    ``system`` / ``app`` 两个身份都打上，页面据此合并成一个小仪表盘；不在同一个
    盘时给两条，页面分开展示成「系统磁盘使用率」「存储磁盘使用率」。
    """
    system_root = (os.environ.get("SystemDrive") or "C:") + "\\" if os.name == "nt" else "/"
    app_root = _app_root()
    items: list = []
    for root, tag in ((system_root, "system"), (app_root, "app")):
        for item in items:
            if _same_drive(item["root"], root):
                item[tag] = True
                break
        else:
            info = _disk_info(root)
            info["system"] = tag == "system"
            info["app"] = tag == "app"
            items.append(info)
    return items


def _disk() -> dict:
    """系统盘（Windows）或根分区（Linux）的占用情况（旧的单盘字段，保持兼容）。"""
    system = next((one for one in _disks() if one.get("system")), None)
    if not system:
        system = _disk_info("C:\\" if os.name == "nt" else "/")
    return {
        "disk_root": system["root"],
        "disk_total": system["total"],
        "disk_used": system["used"],
        "disk_percent": system["percent"],
    }


def _mib_if_row():
    """MIB_IFROW 的 ctypes 结构（GetIfEntry / GetIfTable 共用）。"""
    import ctypes

    class MibIfRow(ctypes.Structure):
        _fields_ = [
            ("wszName", ctypes.c_wchar * 256),
            ("dwIndex", ctypes.c_uint32),
            ("dwType", ctypes.c_uint32),
            ("dwMtu", ctypes.c_uint32),
            ("dwSpeed", ctypes.c_uint32),
            ("dwPhysAddrLen", ctypes.c_uint32),
            ("bPhysAddr", ctypes.c_byte * 8),
            ("dwAdminStatus", ctypes.c_uint32),
            ("dwOperStatus", ctypes.c_uint32),
            ("dwLastChange", ctypes.c_uint32),
            ("dwInOctets", ctypes.c_uint32),
            ("dwInUcastPkts", ctypes.c_uint32),
            ("dwInNUcastPkts", ctypes.c_uint32),
            ("dwInDiscards", ctypes.c_uint32),
            ("dwInErrors", ctypes.c_uint32),
            ("dwInUnknownProtos", ctypes.c_uint32),
            ("dwOutOctets", ctypes.c_uint32),
            ("dwOutUcastPkts", ctypes.c_uint32),
            ("dwOutNUcastPkts", ctypes.c_uint32),
            ("dwOutDiscards", ctypes.c_uint32),
            ("dwOutErrors", ctypes.c_uint32),
            ("dwOutQLen", ctypes.c_uint32),
            ("dwDescrLen", ctypes.c_uint32),
            ("bDescr", ctypes.c_byte * 256),
        ]

    return MibIfRow


def _row_label(row) -> str:
    """网卡描述（MIB_IFROW 的 bDescr 是 GBK 编码的字节串）。"""
    try:
        raw = bytes(row.bDescr)[: int(row.dwDescrLen)]
        return raw.decode("gbk", "ignore").strip("\x00 \t")
    except Exception:
        return ""


def _net_windows() -> tuple[dict, float, str] | None:
    """Windows：返回 ({网卡索引: (收字节, 发字节)}, 链路带宽 bit/s, 网卡名)。

    只看「默认出口网卡」（GetBestInterface 问路由表拿到接口索引，再用 GetIfEntry
    取这块网卡的计数）：Win10/11 的 GetIfTable 会把同一块无线网卡的流量在好几条
    虚拟别名上重复列一遍，逐条相加会成倍放大；只取出口网卡既准确又能顺带拿到
    链路带宽和网卡名。累计字节是 32 位，回绕由调用方按增量上限过滤。
    """
    try:
        import ctypes
        import socket

        MibIfRow = _mib_if_row()
        iphlpapi = ctypes.windll.iphlpapi

        index = ctypes.c_ulong(0)
        # 8.8.8.8 只是个「问路」的目标，不会真的发包
        if iphlpapi.GetBestInterface(socket.htonl(0x08080808), ctypes.byref(index)) != 0 or not index.value:
            return None

        row = MibIfRow()
        row.dwIndex = index.value
        if iphlpapi.GetIfEntry(ctypes.byref(row)) != 0:
            return None
        speed = float(row.dwSpeed) if 0 < row.dwSpeed < 4000000000 else 0.0
        counters = {int(row.dwIndex): (int(row.dwInOctets), int(row.dwOutOctets))}
        return counters, speed, _row_label(row)
    except Exception as exc:
        _warn("网络流量", exc)
        return None


def _net_linux() -> tuple[dict, float, str] | None:
    """/proc/net/dev 的累计字节 + /sys/class/net/<if>/speed 的链路带宽。"""
    try:
        counters: dict = {}
        speed = 0.0
        with open("/proc/net/dev", "r", encoding="utf-8") as handle:
            lines = handle.readlines()[2:]  # 前两行是表头
        for line in lines:
            name, _, rest = line.partition(":")
            name = name.strip()
            fields = rest.split()
            if not name or name == "lo" or len(fields) < 16:
                continue
            counters[name] = (int(fields[0]), int(fields[8]))
            try:
                with open("/sys/class/net/%s/speed" % name, "r", encoding="utf-8") as fh:
                    speed += float(fh.read().strip()) * 1000000.0  # Mbps → bit/s
            except Exception:
                pass  # 虚拟网卡没有 speed 文件，属正常情况
        return counters, speed, "全部网卡"
    except Exception as exc:
        _warn("网络流量", exc)
        return None


def _net_rates(now: float) -> dict:
    """两个采样点之间的平均收发速率（Byte/s）与链路占用率（%）。"""
    global _prev_net, _prev_net_at, _prev_net_speed

    current = _net_windows() if os.name == "nt" else _net_linux()
    empty = {
        "net_recv_bps": None,
        "net_send_bps": None,
        "net_link_bps": None,
        "net_percent": None,
        "net_name": "",
    }
    if not current:
        return empty

    counters, speed, label = current
    elapsed = now - _prev_net_at if _prev_net_at else 0.0
    # 一轮里最多只能跑满链路带宽，超了说明计数器回绕或网卡重置，这一轮不计
    limit = speed * elapsed / 8.0 if (speed > 0 and elapsed > 0) else None
    recv = send = 0
    for name, (rx, tx) in counters.items():
        previous = _prev_net.get(name)
        if not previous or elapsed <= 0:
            continue
        delta_rx = rx - previous[0]
        delta_tx = tx - previous[1]
        if delta_rx < 0:
            delta_rx += 1 << 32  # 32 位计数回绕
        if delta_tx < 0:
            delta_tx += 1 << 32
        if delta_rx <= 0 or (limit and delta_rx > limit):
            delta_rx = 0
        if delta_tx <= 0 or (limit and delta_tx > limit):
            delta_tx = 0
        recv += delta_rx
        send += delta_tx

    _prev_net = counters
    _prev_net_at = now
    _prev_net_speed = speed

    if elapsed <= 0:
        return {"net_recv_bps": None, "net_send_bps": None, "net_link_bps": speed or None,
                "net_percent": None, "net_name": label}

    recv_rate = recv / elapsed
    send_rate = send / elapsed
    # 链路占用率按「收 + 发」占带宽的比例，带宽未知时不给百分比，只显示速率
    percent = None
    if speed > 0:
        percent = round(min(100.0, (recv_rate + send_rate) * 8 * 100.0 / speed), 1)
    return {
        "net_recv_bps": round(recv_rate, 1),
        "net_send_bps": round(send_rate, 1),
        "net_link_bps": speed or None,
        "net_percent": percent,
        "net_name": label,
    }


def _usage_from(previous: tuple, current: tuple) -> float | None:
    idle_delta = current[0] - previous[0]
    total_delta = current[1] - previous[1]
    if total_delta <= 0:
        return None
    busy = 1 - (idle_delta / total_delta)
    return round(max(0.0, min(1.0, busy)) * 100, 1)


def _sample() -> None:
    """采集一次并写入缓存。"""
    global _prev_times

    now = time.time()
    times = _cpu_times()
    cpu = _usage_from(_prev_times, times) if (times and _prev_times) else None
    _prev_times = times

    total, used = _memory()
    mem_percent = round(used * 100.0 / total, 1) if total else None
    disks = _disks()
    disk = next((one for one in disks if one.get("system")), None) or _disk()
    net = _net_rates(now)
    data = {
        "cpu_percent": cpu,
        "cpu_count": os.cpu_count() or 0,
        "mem_total": total,
        "mem_used": used,
        "mem_percent": mem_percent,
        # 系统盘占用：总览页左下角的小仪表盘（旧的单盘字段，保持兼容）
        "disk_root": disk["root"],
        "disk_total": disk["total"],
        "disk_used": disk["used"],
        "disk_percent": disk["percent"],
        # 系统所在盘 + 软件所在盘：两块盘是同一个盘时只有一条记录，
        # 页面据此决定合并成一个小仪表盘还是分成「系统磁盘使用率」「存储磁盘使用率」
        "disks": disks,
        # 网络吞吐量：收发速率（Byte/s）、链路带宽（bit/s）与链路占用率
        "net_recv_bps": net["net_recv_bps"],
        "net_send_bps": net["net_send_bps"],
        "net_link_bps": net["net_link_bps"],
        "net_percent": net["net_percent"],
        "net_name": net["net_name"],
        "uptime": _uptime(),
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "sampled_at": int(now),
    }
    with _lock:
        _cache.clear()
        _cache.update(data)
        _history.append((now, cpu, mem_percent))


def history(minutes: int = HISTORY_MINUTES, points: int = HISTORY_POINTS) -> list[dict]:
    """最近 ``minutes`` 分钟的 CPU / 内存曲线，按 ``points`` 个等长区间求均值。

    采样是 2 秒一条，直接全量下发太重，所以在这里按分钟聚合；
    某个区间一条数据都没有（如刚启动）时该点的值为 None，前端断线处理。

    聚合结果只跟「最后一条采样」有关，而首页/启动器是按秒级轮询的，因此按采样
    时间戳缓存一份：采样没往前走就直接复用，省掉每次上千行的重算与临时对象。
    """
    with _lock:
        stamp = _cache.get("sampled_at")
        rows = list(_history)

    cached = _history_cache.get((stamp, minutes, points))
    if cached is not None:
        return [dict(item) for item in cached]

    now = time.time()
    span = max(60.0, float(minutes) * 60.0)
    start = now - span
    step = span / max(1, points)
    buckets = [{"cpu": [], "mem": []} for _ in range(points)]

    for ts, cpu, mem in rows:
        if ts < start:
            continue
        index = int((ts - start) / step)
        if index >= points:  # 刚好落在右边界上的那条并进最后一个区间
            index = points - 1
        if cpu is not None:
            buckets[index]["cpu"].append(cpu)
        if mem is not None:
            buckets[index]["mem"].append(mem)

    out = []
    for index, bucket in enumerate(buckets):
        out.append({
            "t": int(start + index * step),
            "cpu": round(sum(bucket["cpu"]) / len(bucket["cpu"]), 1) if bucket["cpu"] else None,
            "mem": round(sum(bucket["mem"]) / len(bucket["mem"]), 1) if bucket["mem"] else None,
        })

    with _lock:
        if len(_history_cache) > 6:  # 参数（分钟数/点数）会变，攒满了清一次
            _history_cache.clear()
        _history_cache[(stamp, minutes, points)] = out
    return [dict(item) for item in out]


def _loop() -> None:
    while True:
        try:
            _sample()
        except Exception as exc:
            # 采样线程一旦静默中断，页面上只会一直显示上一次的旧值，所以这里必须留痕
            _warn("后台采样", exc)
        time.sleep(SAMPLE_INTERVAL)


# ------------------------------------------------------------------ 对外
def latest() -> dict:
    """返回最近一次采样结果；首次调用会启动后台采样线程。"""
    global _started

    if not _started:
        with _start_lock:
            if not _started:
                _started = True
                _sample()  # 建立 CPU 基线
                threading.Thread(target=_loop, name="sysinfo", daemon=True).start()

    with _lock:
        data = dict(_cache)

    if data.get("cpu_percent") is None:
        # 首次调用还没有差值，短间隔补采一次，避免页面显示空值
        first = _cpu_times()
        if first:
            time.sleep(0.2)
            second = _cpu_times()
            if second:
                value = _usage_from(first, second)
                if value is not None:
                    data["cpu_percent"] = value

    # 最近一小时的 CPU / 内存曲线：采样线程每 2 秒往内存里塞一条，这里按分钟聚合下发
    data["history"] = history()
    data["history_minutes"] = HISTORY_MINUTES
    return data


def local_ipv4_list(include_loopback: bool = False) -> list[str]:
    """本机所有可用的 IPv4 地址，默认出口那个排在最前面。

    两个地方要用：TFTP 服务挑绑定地址、命令模板的 ``{tftp_server}`` 变量挑一个
    跟目标设备同网段的地址。本机常常是双网卡（内网 + 无线），只报一个地址不够。
    """
    found: list[str] = []

    def add(value) -> None:
        text = str(value or "").strip()
        if not text or text in found:
            return
        if not include_loopback and text.startswith("127."):
            return
        found.append(text)

    # 先探默认出口地址：UDP connect 不会真的发包，只是让系统替我们选出源地址
    for target in ("10.254.254.254", "192.168.254.254", "172.30.254.254", "8.8.8.8"):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.settimeout(0.2)
            probe.connect((target, 9))
            add(probe.getsockname()[0])
            break
        except OSError:
            continue
        finally:
            probe.close()

    # 再补齐网卡上的其它地址，多网段的都要留着
    for resolver in (lambda: [item[4][0] for item in socket.getaddrinfo(
                        socket.gethostname(), None, socket.AF_INET)],
                     lambda: socket.gethostbyname_ex(socket.gethostname())[2]):
        try:
            for address in resolver():
                add(address)
        except OSError:
            pass

    if not found:
        found.append("127.0.0.1")
    return found
