"""服务器监控：PING 判断在线，SSH 登录执行脚本取 CPU / 内存利用率。

与网络设备采集器（:mod:`server.collector`）保持同样的分工：

* 每 5 秒给每台启用的服务器发一个 ICMP 报文（走 iphlpapi 的 ``IcmpSendEcho``，单包单次），
  连续 3 次超时判定离线；
* 每 30 秒（默认 6 轮）通过 SSH 执行 ``check.ps1`` 取回 CPU / 内存 / 内存容量 / 已运行时长；脚本在
  第一次采集时自动上传（默认 ``C:\\check.ps1``，可在设备里改），脚本内容升级后会自动重下发；
* 采样点写进 ``server_samples``，曲线、聚合清理、图表样式都与网络设备一致；
* 取值交给 :class:`~server.alerts.AlertEngine` 按告警中心的规则判定并推送。

脚本是固定的只读检测，不会修改服务器上的任何配置。
"""

from __future__ import annotations

import ctypes
import os
import re
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from .monitor_store import KIND_SERVER, OFFLINE, ONLINE, SERVER_METRICS, UNKNOWN, now_ts

try:  # 打包环境里一定带 paramiko；源码环境缺失时给出可读的报错
    import paramiko
except ImportError:  # pragma: no cover
    paramiko = None

# 服务器上落地的检测脚本（PowerShell）：只读 CPU / 内存利用率 + 内存容量（GB）
# + 操作系统版本 + 已运行时长
# ``$os.Caption`` 就是 ``powershell -Command "(Get-CimInstance Win32_OperatingSystem).Caption"``
# 的取值，脚本里已经查过一次 Win32_OperatingSystem，直接复用即可，不必再起一个 powershell 进程。
# 内存容量与已使用内存都按 GB 输出（TotalVisibleMemorySize / FreePhysicalMemory 单位是 KB，
# 1 GB = 1024 * 1024 KB = 1048576 KB），页面上显示成「已使用 / 内存大小 GB」。
# 已运行时长等价于
#   powershell -Command "$os=Get-CimInstance Win32_OperatingSystem; $up=(Get-Date)-$os.LastBootUpTime;
#     'LastBootUpTime: ' + $os.LastBootUpTime; 'Uptime: {0}d {1}h {2}m' -f $up.Days,$up.Hours,$up.Minutes"
# 只是复用同一次 CIM 查询；额外多输出一行 UptimeSec（总秒数），页面上按天/时/分/秒显示。
CHECK_SCRIPT = """$os  = Get-CimInstance Win32_OperatingSystem
$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$mem = ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize * 100
$memTotalGB = $os.TotalVisibleMemorySize / 1048576
$memUsedGB  = ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1048576
$up  = (Get-Date) - $os.LastBootUpTime
Write-Output ("os: " + $os.Caption)
Write-Output ("CPU: {0:N2}%" -f $cpu)
Write-Output ("mem: {0:N2}%" -f $mem)
Write-Output ("MemTotalGB: {0:N2}" -f $memTotalGB)
Write-Output ("MemUsedGB: {0:N2}" -f $memUsedGB)
Write-Output ("LastBootUpTime: " + $os.LastBootUpTime)
Write-Output ("Uptime: {0}d {1}h {2}m" -f $up.Days, $up.Hours, $up.Minutes)
Write-Output ("UptimeSec: " + [int]$up.TotalSeconds)
# 所有本地固定磁盘（DriveType=3 就是「本地磁盘」，不含光驱 / U 盘 / 网络映射）：
# 每行一个盘，盘符|总字节|已用字节|使用率百分比，页面上每行显示一个盘。
foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")) {
  $used = [long]$d.Size - [long]$d.FreeSpace
  $pct  = if ([long]$d.Size -gt 0) { $used / [long]$d.Size * 100 } else { 0 }
  Write-Output ("Disk: {0}|{1}|{2}|{3:N2}" -f $d.DeviceID, [long]$d.Size, $used, $pct)
}
"""

# 执行脚本的命令行，%s 换成脚本在服务器上的绝对路径
CHECK_COMMAND = 'powershell -ExecutionPolicy Bypass -File "%s"'

DEFAULT_SCRIPT_PATH = "C:\\check.ps1"

# 默认节奏：5 秒探一次在线，每 6 轮（30 秒）取一次 CPU / 内存
PING_INTERVAL = 5.0
SSH_EVERY_ROUNDS = 6
PING_TIMEOUT_MS = 1000
SSH_TIMEOUT = 8.0
# 连上之后的单条命令超时。Windows 服务器上 check.ps1 要跑 3 次 CIM 查询，实测
# 8~10 秒（负载高时更久）；和连接超时共用一个值会稳定超时，而且抛出来的
# TimeoutError 文案是空串，页面只显示「连接失败：」。
SSH_RUN_TIMEOUT = 30.0
CLEANUP_INTERVAL = 1800

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_CPU_RE = re.compile(r"CPU\s*[:：]\s*([0-9]+(?:\.[0-9]+)?)", re.I)
_MEM_RE = re.compile(r"mem\s*[:：]\s*([0-9]+(?:\.[0-9]+)?)", re.I)
_OS_RE = re.compile(r"^os\s*[:：]\s*([^\r\n]+)", re.I | re.M)
_BOOT_RE = re.compile(r"^LastBootUpTime\s*[:：]\s*([^\r\n]+)", re.I | re.M)
_UPTIME_SEC_RE = re.compile(r"UptimeSec\s*[:：]\s*([0-9]+)", re.I)
_UPTIME_DHM_RE = re.compile(
    r"^Uptime\s*[:：]\s*(?:([0-9]+)\s*d)?\s*(?:([0-9]+)\s*h)?\s*(?:([0-9]+)\s*m)?",
    re.I | re.M,
)
# 内存容量与已使用内存（GB）：脚本里叫 MemTotalGB / MemUsedGB，注意别被上面的 _MEM_RE 抢走
_MEM_TOTAL_RE = re.compile(r"MemTotalGB\s*[:：]\s*([0-9]+(?:\.[0-9]+)?)", re.I)
_MEM_USED_RE = re.compile(r"MemUsedGB\s*[:：]\s*([0-9]+(?:\.[0-9]+)?)", re.I)
# 各分区占用：脚本每个盘输出一行 ``Disk: C:|总字节|已用字节|使用率%``
_DISK_RE = re.compile(
    r"^Disk\s*[:：]\s*([A-Za-z]:)\s*[|\uff5c]\s*([0-9]+)\s*[|\uff5c]\s*([0-9]+)"
    r"\s*[|\uff5c]\s*([0-9]+(?:\.[0-9]+)?)",
    re.I | re.M,
)


def parse_metrics(text: str) -> dict:
    """从脚本输出里抠出 CPU / 内存百分比，缺哪项就少哪项。"""
    result = {}
    cpu = _CPU_RE.search(text or "")
    mem = _MEM_RE.search(text or "")
    if cpu:
        result["cpu"] = float(cpu.group(1))
    if mem:
        result["mem"] = float(mem.group(1))
    return result


def parse_os_version(text: str) -> str:
    """取脚本回报的操作系统版本（Win32_OperatingSystem.Caption），取不到返回空串。"""
    match = _OS_RE.search(text or "")
    return match.group(1).strip() if match else ""


def parse_uptime(text: str) -> tuple:
    """取脚本回报的已运行时长，返回 ``(总秒数, 开机时间文本)``。

    优先用 UptimeSec 那一行（脚本直接算好的总秒数），老脚本只有
    ``Uptime: 3d 4h 5m`` 时按天/时/分折算；两者都没有则秒数为 0。
    """
    body = text or ""
    boot = _BOOT_RE.search(body)
    boot_text = boot.group(1).strip() if boot else ""
    match = _UPTIME_SEC_RE.search(body)
    if match:
        return int(match.group(1)), boot_text
    dhm = _UPTIME_DHM_RE.search(body)
    if dhm:
        days, hours, minutes = (int(part or 0) for part in dhm.groups())
        return days * 86400 + hours * 3600 + minutes * 60, boot_text
    return 0, boot_text


def parse_mem_size(text: str) -> tuple:
    """取脚本回报的内存容量与已使用内存（GB），返回 ``(总容量, 已使用)``。

    两项都取不到时返回 ``(0.0, 0.0)``；老脚本不输出这两行，页面按「未采集」处理。
    """
    body = text or ""
    total = _MEM_TOTAL_RE.search(body)
    used = _MEM_USED_RE.search(body)
    return (
        float(total.group(1)) if total else 0.0,
        float(used.group(1)) if used else 0.0,
    )


def parse_disks(text: str) -> list:
    """取脚本回报的各分区占用，返回 ``[{"name": "C:", "total": 字节, "used": 字节,
    "percent": 使用率}, ...]``。

    磁盘是按盘符大小排序（C: 在前）后返回，页面上每行显示一个盘；老脚本不输出
    ``Disk:`` 行、或者服务器上确实没有固定磁盘时返回空列表，页面按「未采集」处理。
    """
    items: list = []
    for match in _DISK_RE.finditer(text or ""):
        name = match.group(1).upper()
        total = int(match.group(2))
        used = int(match.group(3))
        percent = float(match.group(4))
        items.append({"name": name, "total": total, "used": used, "percent": percent})
    items.sort(key=lambda one: one["name"])
    return items


def script_is_current(text: str) -> bool:
    """判断远端脚本是不是当前版本：要回报操作系统版本、已运行时长、内存容量和磁盘。"""
    return (bool(parse_os_version(text)) and parse_uptime(text)[0] > 0
            and parse_mem_size(text)[0] > 0 and bool(parse_disks(text)))


# ------------------------------------------------------------ ICMP 探测
# 以前每次探测都 spawn 一个 ping.exe：Windows 创建进程要分配地址空间、加载映像，
# 再被杀毒实时扫描一遍，单次实测 60 ms 上下；服务器一多（每 5 秒 × 每台一个进程）
# 就成了常驻的 CPU 热点。IcmpSendEcho 由内核直接收发 ICMP，开销只剩一次系统调用，
# 而且不需要管理员权限（原始 socket 才需要）。
_ICMP_REPLY_SIZE = 64  # 64 位下 sizeof(ICMP_ECHO_REPLY) 约 40 字节，留足余量

# Status 字段的常见取值（winerror.h 里的 IP_* 系列）
_ICMP_ERRORS = {
    11002: "目标网络不可达",
    11003: "目标主机不可达",
    11004: "目标协议不可达",
    11005: "目标端口不可达",
    11010: "PING 超时",
    11013: "TTL 超时",
    11018: "目标地址非法",
}


class _IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class _ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", ctypes.c_ulong),
        ("Status", ctypes.c_ulong),
        ("RoundTripTime", ctypes.c_ulong),
        ("DataSize", ctypes.c_ushort),
        ("Reserved", ctypes.c_ushort),
        ("Data", ctypes.c_void_p),
        ("Options", _IP_OPTION_INFORMATION),
    ]


def _load_icmp():
    """加载 Windows 的 IP 助手库；非 Windows 或加载失败时返回 None。"""
    if os.name != "nt":
        return None
    try:
        dll = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
        dll.IcmpCreateFile.restype = ctypes.c_void_p
        dll.IcmpCreateFile.argtypes = []
        dll.IcmpCloseHandle.restype = ctypes.c_bool
        dll.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        dll.IcmpSendEcho.restype = ctypes.c_ulong
        dll.IcmpSendEcho.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ushort,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ]
    except (OSError, AttributeError):
        return None
    return dll


_ICMP = _load_icmp()
_ICMP_HANDLES = threading.local()
_INVALID_HANDLE = ctypes.c_void_p(-1).value


def _icmp_handle(dll):
    """取当前线程的 ICMP 句柄。

    探测线程池里的线程是长期存活的，每个线程开一次句柄就够用，
    省掉每轮 CreateFile / CloseHandle 的开销。
    """
    handle = getattr(_ICMP_HANDLES, "handle", None)
    if handle:
        return handle
    handle = dll.IcmpCreateFile()
    if not handle or handle == _INVALID_HANDLE:
        return None
    _ICMP_HANDLES.handle = handle
    return handle


def _icmp_target(host: str):
    """IPv4 字面量转成 IcmpSendEcho 要的 IPAddr（网络字节序的 32 位整数）。

    主机名、IPv6、带端口的写法都返回 None，交给系统 ``ping`` 去解析。
    """
    try:
        return struct.unpack("<L", socket.inet_aton(host))[0]
    except (OSError, struct.error):
        return None


def _icmp_ping(address: int, timeout_ms: int):
    """发一个 ICMP 报文，返回 ``(是否通, 错误说明)``；这条路走不通时返回 None。"""
    handle = _icmp_handle(_ICMP)
    if not handle:
        return None
    payload = b"nmpro-icmp-probe"
    request = ctypes.create_string_buffer(payload, len(payload))
    reply = ctypes.create_string_buffer(_ICMP_REPLY_SIZE + len(payload))
    try:
        got = _ICMP.IcmpSendEcho(
            handle, address, ctypes.cast(request, ctypes.c_void_p), len(payload),
            None, ctypes.cast(reply, ctypes.c_void_p), len(reply), max(1, int(timeout_ms)),
        )
    except OSError as exc:
        return False, "PING 命令不可用：%s" % exc
    except Exception:  # ctypes 调用本身出问题：当作这条路不可用，让调用方回退
        return None
    if got:
        return True, ""
    status = ctypes.cast(reply, ctypes.POINTER(_ICMP_ECHO_REPLY)).contents.Status
    if not status:
        status = ctypes.get_last_error()
    return False, _ICMP_ERRORS.get(status, "PING 失败（ICMP 状态 %d）" % status)


def _ping_command(host: str, timeout_ms: int) -> tuple:
    """回退路径：调用系统 ``ping`` 命令（主机名 / IPv6 / 没有 iphlpapi 时用）。"""
    command = ["ping", "-n", "1", "-w", str(int(timeout_ms)), host]
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=max(2.0, int(timeout_ms) / 1000.0 + 2.0),
            creationflags=_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return False, "PING 超时"
    except OSError as exc:
        return False, "PING 命令不可用：%s" % exc
    if proc.returncode == 0:
        return True, ""
    return False, "PING 超时"


def ping_host(ip: str, timeout_ms: int = PING_TIMEOUT_MS) -> tuple:
    """探测主机是否在线，返回 ``(是否通, 错误说明)``。

    优先走 iphlpapi 的 ``IcmpSendEcho``：不创建子进程，只有一次系统调用的开销。
    地址不是 IPv4 字面量、或当前系统没有这个接口时，退回系统 ``ping`` 命令。
    """
    host = str(ip or "").strip()
    if not host:
        return False, "未填写服务器地址"
    address = _icmp_target(host) if _ICMP is not None else None
    if address is not None:
        result = _icmp_ping(address, timeout_ms)
        if result is not None:
            return result
    return _ping_command(host, timeout_ms)


def _decode(raw: bytes) -> str:
    """Windows 上命令输出可能是 GBK，逐个编码试一遍。"""
    for encoding in ("utf-8", "gbk"):
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, AttributeError):
            continue
    return (raw or b"").decode("utf-8", "replace")


def ssh_error_text(exc: BaseException) -> str:
    """把 SSH 异常转成页面 / 库里看得懂的一句话。

    paramiko 在通道被对端关闭、读不到数据时是 ``raise EOFError()``（无参），``str()``
    为空串；超时类异常（``socket.timeout`` / ``TimeoutError``）同样如此。直接拼进
    ``"连接失败：%s"`` 会让页面只剩一个冒号，什么线索都拿不到，所以这里用类名兜底。
    """
    text = str(exc).strip().split("\n")[0][:200]
    if not text:
        if isinstance(exc, EOFError):
            text = "连接被服务器中断（SSH 通道没有返回数据）"
        elif isinstance(exc, (socket.timeout, TimeoutError)):
            text = "等待服务器响应超时（连接 %.0f 秒 / 命令 %.0f 秒）" % (
                SSH_TIMEOUT,
                SSH_RUN_TIMEOUT,
            )
        else:
            text = "未提供错误信息"
    return "%s（%s）" % (text, exc.__class__.__name__)


class SshSession:
    """一次 SSH 会话：下发脚本 + 执行命令，用完即关。"""

    def __init__(self, server: dict, timeout: float = SSH_TIMEOUT):
        self.server = server
        self.timeout = max(3.0, float(timeout or SSH_TIMEOUT))
        self.client = None

    def __enter__(self) -> "SshSession":
        if paramiko is None:
            raise RuntimeError("缺少 paramiko 库，无法使用 SSH 采集")
        host = str(self.server.get("ip") or "").strip()
        if not host:
            raise ValueError("未填写服务器地址")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=int(self.server.get("ssh_port") or 22),
                username=self.server.get("username") or "",
                password=self.server.get("password") or "",
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except Exception:
            client.close()
            raise
        self.client = client
        return self

    def __exit__(self, *exc_info) -> bool:
        if self.client is not None:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None
        return False

    def run(self, command: str) -> tuple:
        """执行一条命令，返回 ``(退出码, 标准输出, 标准错误)``。"""
        if self.client is None:
            raise RuntimeError("SSH 会话尚未建立")
        # 命令执行用更宽松的超时：连接 8 秒够了，但脚本本身可能要跑十来秒
        _stdin, stdout, stderr = self.client.exec_command(
            command, timeout=max(self.timeout, SSH_RUN_TIMEOUT)
        )
        out = _decode(stdout.read())
        err = _decode(stderr.read())
        try:
            code = int(stdout.channel.recv_exit_status())
        except Exception:
            code = -1
        return code, out, err

    def upload_script(self, path: str, content: str = CHECK_SCRIPT) -> str:
        """把检测脚本写到服务器上（UTF-8 带 BOM，PowerShell 才认中文）。"""
        target = (path or DEFAULT_SCRIPT_PATH).strip() or DEFAULT_SCRIPT_PATH
        parent = target.rsplit("\\", 1)[0] if "\\" in target else ""
        parent = parent.rstrip("\\")
        if parent:
            self.run('if not exist "%s" mkdir "%s"' % (parent, parent))
        sftp = self.client.open_sftp()
        try:
            with sftp.open(target, "wb") as handle:
                handle.write(b"\xef\xbb\xbf" + content.encode("utf-8"))
        finally:
            sftp.close()
        return target


def test_server(server: dict, deploy: bool = True) -> dict:
    """给「测试连接」按钮用：连上服务器、必要时下发脚本，再执行一次取回数据。"""
    script_path = (server.get("script_path") or DEFAULT_SCRIPT_PATH).strip() or DEFAULT_SCRIPT_PATH
    with SshSession(server) as session:
        if deploy:
            session.upload_script(script_path)
        code, out, err = session.run(CHECK_COMMAND % script_path)
    return {
        "script_path": script_path,
        "deployed": bool(deploy),
        "code": code,
        "output": (out or "").strip(),
        "error": (err or "").strip(),
        "values": parse_metrics(out),
        "os_version": parse_os_version(out),
        # 「测试连接」按钮上直接把各分区占用带回去，表单里就能看到具体数值
        "disks": parse_disks(out),
    }


class ServerMonitor(threading.Thread):
    """服务器监控主循环。"""

    def __init__(self, store, config, engine, logger=None):
        super().__init__(name="server-monitor", daemon=True)
        self.store = store
        self.config = config
        self.engine = engine
        self.logger = logger
        # 推送线程与网络设备那条互相独立，谁都不会堵住谁
        from .collector import PushWorker

        self.pusher = PushWorker(store, config, logger)
        self._stop_event = threading.Event()
        self._pool = None
        self._last_cleanup = 0.0
        # 运行状态，供 /api/servers/status 展示
        self.rounds = 0
        self.pings = 0
        self.ping_oks = 0
        self.ssh_oks = 0
        self.ssh_failed = 0
        self.oks = 0
        self.last_round_ts = 0
        self.last_error = ""
        self.started_at = 0
        self.last_cleanup_ts = 0

    # ------------------------------------------------------------ 参数
    def settings(self) -> dict:
        return self.config.get("monitor") or {}

    def interval(self) -> float:
        try:
            return max(2.0, float(self.settings().get("server_interval") or PING_INTERVAL))
        except (TypeError, ValueError):
            return PING_INTERVAL

    def ssh_every(self) -> int:
        """多少轮 PING 之后取一次 CPU / 内存（默认 6 轮 ≈ 30 秒）。"""
        try:
            return max(1, int(self.settings().get("server_ssh_rounds") or SSH_EVERY_ROUNDS))
        except (TypeError, ValueError):
            return SSH_EVERY_ROUNDS

    def offline_rounds(self) -> int:
        try:
            return max(1, int(self.settings().get("offline_rounds") or 3))
        except (TypeError, ValueError):
            return 3

    # ------------------------------------------------------------ 生命周期
    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        try:
            workers = max(1, int(self.settings().get("server_workers") or 16))
        except (TypeError, ValueError):
            workers = 16
        self.pusher.start()
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="server-poll")
        self.started_at = now_ts()
        if self.logger:
            self.logger("服务器监控已启动，PING 间隔 %.0fs，每 %d 轮取一次 CPU / 内存"
                        % (self.interval(), self.ssh_every()))
        try:
            while not self._stop_event.is_set():
                begin = time.monotonic()
                try:
                    self.collect_round()
                except Exception as exc:  # 单轮异常不能让线程退出
                    self.last_error = str(exc)
                    if self.logger:
                        self.logger("服务器监控轮询异常：%s" % exc)
                self._maybe_cleanup()
                self._stop_event.wait(max(0.2, self.interval() - (time.monotonic() - begin)))
        finally:
            if self._pool:
                self._pool.shutdown(wait=False)
            self.pusher.stop()
            if self.logger:
                self.logger("服务器监控已停止")

    def _maybe_cleanup(self) -> None:
        if time.monotonic() - self._last_cleanup < CLEANUP_INTERVAL:
            return
        self._last_cleanup = time.monotonic()
        if self._pool:
            self._pool.submit(self.run_cleanup)

    def run_cleanup(self) -> dict:
        settings = self.settings()
        try:
            removed = self.store.cleanup_server_samples(
                int(settings.get("retention_raw_days") or 30),
                int(settings.get("retention_hour_days") or 730),
            )
            self.last_cleanup_ts = now_ts()
            if self.logger and removed:
                self.logger("服务器采样清理完成：聚合后删除 %d 条原始点" % removed)
            return {"removed": removed}
        except Exception as exc:
            if self.logger:
                self.logger("服务器采样清理失败：%s" % exc)
            return {}

    # ------------------------------------------------------------ 一轮采集
    def collect_round(self) -> int:
        self.rounds += 1
        self.last_round_ts = now_ts()
        servers = [item for item in self.store.list_servers() if item.get("enabled")]
        if not servers or not self._pool:
            return 0
        # 第一轮就先取一次数据，页面不用干等半分钟
        gather = self.rounds == 1 or (self.rounds % self.ssh_every()) == 0
        futures = [self._pool.submit(self.poll_server, item["id"], gather) for item in servers]
        ok = 0
        for future in as_completed(futures):
            try:
                if future.result():
                    ok += 1
            except Exception as exc:
                self.last_error = str(exc)
        self.oks += ok
        return ok

    def poll_server(self, server_id: int, gather: bool = False) -> bool:
        """探测一台服务器：先 PING，通了再看本轮要不要取 CPU / 内存。"""
        server = self.store.get_server(server_id, reveal=True)
        if not server or not server.get("enabled"):
            return False
        ts = now_ts()
        self.pings += 1
        before = server.get("status") or UNKNOWN
        online, error = ping_host(server.get("ip") or "")
        status = self.store.set_server_result(
            server["id"], online, ts, error=error, offline_rounds=self.offline_rounds(),
        )
        if status != before and self.logger:
            label = {
                ONLINE: "恢复在线" if before == OFFLINE else "已上线",
                OFFLINE: "已离线",
                UNKNOWN: "状态未知",
            }.get(status, status)
            self.logger("服务器 %s（%s）%s"
                        % (server.get("name") or "", server.get("ip") or "", label))
        if not online:
            # 离线也要跑规则（online == 0 这类），但不拿旧指标值去比，避免误报
            self._evaluate(server, {}, False, ts)
            return False
        self.ping_oks += 1
        values = self.gather_metrics(server, ts) if gather else {}
        self._evaluate(server, values, True, ts)
        return True

    def gather_metrics(self, server: dict, ts: int) -> dict:
        """SSH 取一次 CPU / 内存并入库，失败时把原因记在设备上。"""
        script_path = (server.get("script_path") or DEFAULT_SCRIPT_PATH).strip() or DEFAULT_SCRIPT_PATH
        label = server.get("name") or server.get("ip") or ""
        try:
            with SshSession(server) as session:
                if not server.get("script_ready"):
                    session.upload_script(script_path)
                    self.store.set_server_script_ready(server["id"], True)
                    if self.logger:
                        self.logger("已向服务器 %s 下发检测脚本 %s" % (label, script_path))
                code, out, err = session.run(CHECK_COMMAND % script_path)
                if parse_metrics(out) and not script_is_current(out):
                    # 远端留的还是老脚本（不回报操作系统版本 / 运行时长 / 内存容量 / 磁盘），
                    # 重下一次再跑一遍；新脚本跑过一次后这个分支自然不再触发。
                    session.upload_script(script_path)
                    code, out, err = session.run(CHECK_COMMAND % script_path)
                    if self.logger:
                        self.logger("已更新服务器 %s 的检测脚本（补充版本、运行时长、内存容量与磁盘回报）" % label)
        except Exception as exc:
            self.ssh_failed += 1
            message = "SSH 采集失败：%s" % ssh_error_text(exc)
            self.store.set_server_error(server["id"], message, ts)
            if self.logger:
                self.logger("服务器 %s %s" % (label, message))
            return {}

        values = parse_metrics(out)
        # 操作系统版本不进曲线，但每次采集顺手刷新一次，设备列表要显示它
        self.store.set_server_os(server["id"], parse_os_version(out))
        # 运行时长同样不进曲线，列表里显示在 CPU 利用率之前
        uptime_secs, boot_time = parse_uptime(out)
        self.store.set_server_uptime(server["id"], uptime_secs, boot_time)
        # 内存容量与已使用内存也不进曲线：存在服务器表的两个列上，供列表 / 详情直接读取
        mem_total, mem_used = parse_mem_size(out)
        self.store.set_server_mem(server["id"], mem_total, mem_used)
        # 各分区占用同样不进曲线：整份列表按 JSON 存在 servers.disks 一列上，
        # 设备列表与总览页的「磁盘利用率」按行显示每个盘的利用率与已用 / 总容量
        self.store.set_server_disks(server["id"], parse_disks(out))
        if not values:
            self.ssh_failed += 1
            detail = "脚本没有输出" if int(code) == 0 else "脚本退出码 %s" % code
            tail = (err or out or "").strip().replace("\r", " ").replace("\n", " ")
            if tail:
                detail += "：" + tail[:120]
            self.store.set_server_error(server["id"], detail, ts)
            if self.logger:
                self.logger("服务器 %s %s" % (label, detail))
            return {}

        self.store.insert_server_samples(
            [(server["id"], key, ts, value) for key, value in values.items()]
        )
        self.store.set_server_error(server["id"], (err or "").strip()[:200], ts)
        self.ssh_oks += 1
        return values

    def _evaluate(self, server: dict, values: dict, online: bool, ts: int) -> None:
        """按告警中心的规则判定，命中的告警交给推送线程。"""
        metric_map = {key: {"name": name, "unit": unit} for key, name, unit in SERVER_METRICS}
        alerts = self.engine.evaluate(server, values, online, ts, metric_map, KIND_SERVER)
        for alert in alerts:
            alert["device_name"] = server.get("name") or server.get("ip") or ""
            self.pusher.submit(alert)

    # ------------------------------------------------------------ 状态
    def status(self) -> dict:
        return {
            "running": self.is_alive() and not self._stop_event.is_set(),
            "interval": self.interval(),
            "ssh_every": self.ssh_every(),
            "offline_rounds": self.offline_rounds(),
            "rounds": self.rounds,
            "pings": self.pings,
            "ping_oks": self.ping_oks,
            "ssh_oks": self.ssh_oks,
            "ssh_failed": self.ssh_failed,
            "oks": self.oks,
            "last_round_ts": self.last_round_ts,
            "last_error": self.last_error,
            "last_cleanup_ts": self.last_cleanup_ts,
            "started_at": self.started_at,
            "pushed": self.pusher.sent,
            "push_failed": self.pusher.failed,
            "queued": self.pusher.tasks.qsize(),
        }
