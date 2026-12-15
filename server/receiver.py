"""UDP syslog 接收线程：只负责收包并丢进队列，不做解析。

另外提供端口诊断能力：Windows 上 UDP 端口被占用时，bind 往往返回的不是
"地址已被占用"(10048) 而是 "拒绝访问"(10013)，直接提示"需要管理员权限"
会把人带偏，所以这里会主动查一下到底是谁占着端口、或者端口是否落在
系统的保留（排除）范围内。
"""

from __future__ import annotations

import os
import queue
import re
import socket
import subprocess
import threading

IS_WINDOWS = os.name == "nt"

_NETSTAT_RE = re.compile(r"^\s*UDP\s+(\S+):(\d+)\s+\S+\s+(\d+)\s*$")
_RANGE_RE = re.compile(r"^\s*(\d+)\s+(\d+)\s*$")


def _run_command(args: list[str], timeout: float = 10.0) -> str:
    """执行外部命令并返回输出（失败时返回空串）。"""
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    encoding = "mbcs" if IS_WINDOWS else "utf-8"
    output = completed.stdout or b""
    try:
        return output.decode(encoding, errors="replace")
    except (LookupError, AttributeError):
        return output.decode("utf-8", errors="replace")


def find_port_owner(port: int) -> list[tuple[int, str]]:
    """查出占用指定 UDP 端口的 (PID, 进程名) 列表。"""
    if not IS_WINDOWS:
        return []
    owners: list[tuple[int, str]] = []
    seen: set[int] = set()
    for line in _run_command(["netstat", "-ano", "-p", "udp"]).splitlines():
        match = _NETSTAT_RE.match(line)
        if not match or int(match.group(2)) != port:
            continue
        pid = int(match.group(3))
        if pid in seen or pid == 0:
            continue
        seen.add(pid)
        owners.append((pid, process_name(pid)))
    return owners


def process_name(pid: int) -> str:
    output = _run_command(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"])
    match = re.search(r'"([^"]+)"', output)
    return match.group(1) if match else f"PID {pid}"


def port_in_excluded_range(port: int, protocol: str = "udp") -> bool:
    """端口是否落在 Windows 的保留（排除）端口范围内。Hyper-V/WSL/Docker 常见。"""
    if not IS_WINDOWS:
        return False
    output = _run_command(
        ["netsh", "int", "ipv4", "show", "excludedportrange", f"protocol={protocol}"]
    )
    for line in output.splitlines():
        match = _RANGE_RE.match(line)
        if not match:
            continue
        start, end = int(match.group(1)), int(match.group(2))
        if start <= port <= end:
            return True
    return False


def diagnose_udp_port(port: int) -> list[str]:
    """针对绑定失败给出可能的原因清单。"""
    hints: list[str] = []

    owners = find_port_owner(port)
    if owners:
        detail = "、".join(f"{name}（PID {pid}）" for pid, name in owners)
        hints.append(f"端口 {port} 已经被占用：{detail}")
        if any(name.lower().startswith("nmpro") for _pid, name in owners):
            hints.append(
                "占用者就是本程序自己 —— 说明已经有一个实例在运行了"
                "（常见于：安装时勾选了“立即启动”，或者装成了开机自启在后台跑，"
                "之后又手动点了一次）。请先结束已有实例，再启动这一个。"
            )
        else:
            hints.append("请先关闭占用该端口的程序，或把接收端口换成一个没被占用的端口。")

    if port_in_excluded_range(port, "udp"):
        hints.append(
            f"端口 {port} 落在 Windows 的保留（排除）端口范围里，"
            "通常由 Hyper-V / WSL / Docker 预留。"
            "可以在管理员 PowerShell 里执行 "
            "netsh int ipv4 show excludedportrange protocol=udp 查看范围。"
        )

    if not hints:
        if port < 1024:
            hints.append(
                f"端口 {port} 属于特权端口（小于 1024），需要以管理员身份运行。"
            )
        else:
            hints.append(f"未能确定端口 {port} 被谁占用，请检查安全软件或防火墙是否拦截了绑定。")

    hints.append(
        f"最简单的办法：把接收端口改成 1514（或其它大于 1024 的空闲端口），"
        f"并把防火墙 syslog 的目标端口同步改成 {1514}。"
    )
    return hints


class SyslogReceiver(threading.Thread):
    """监听 UDP 端口接收 syslog 报文，收到的原始文本放入 out_queue。"""

    def __init__(self, bind_ip: str, port: int, out_queue: "queue.Queue", max_queue: int = 200_000):
        super().__init__(daemon=True, name="syslog-receiver")
        self.bind_ip = bind_ip or "0.0.0.0"
        self.port = int(port)
        self.out_queue = out_queue
        self.max_queue = max_queue
        self._stop_event = threading.Event()
        self.sock: socket.socket | None = None
        self.error: str | None = None
        self.dropped = 0
        self.ready = threading.Event()

    @property
    def running(self) -> bool:
        return self.is_alive() and not self._stop_event.is_set() and self.error is None

    def run(self) -> None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # 注意：Windows 上不要设 SO_REUSEADDR。端口被别的进程占用时，
            # 设了它 bind 会返回 10013（拒绝访问）而不是 10048（已被占用），
            # 错误信息会变得很难排查。UDP 也不存在 TIME_WAIT，无需复用地址。
            if not IS_WINDOWS:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # 尽量放大接收缓冲区，降低高流量下的丢包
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

        self.ready.set()
        while not self._stop_event.is_set():
            try:
                data, address = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                self.out_queue.put_nowait((text, address[0]))
            except queue.Full:
                self.dropped += 1

    def _friendly_error(self, exc: OSError) -> str:
        errno = getattr(exc, "winerror", None) or exc.errno
        message = str(exc)
        lowered = message.lower()

        if errno in (10048, 48) or "in use" in lowered:
            headline = f"端口 {self.port} 已被其它程序占用。"
            return self._compose(headline)
        if errno in (10013, 13) or "permission" in lowered or "access" in lowered:
            headline = f"无法绑定端口 {self.port}（系统返回“拒绝访问”）。"
            return self._compose(headline)
        if errno in (10049, 99):
            return f"监听地址 {self.bind_ip} 在本机不存在，请检查配置。"
        return f"启动监听失败：{message}"

    def _compose(self, headline: str) -> str:
        lines = [headline, "排查结果："]
        for hint in diagnose_udp_port(self.port):
            lines.append("· " + hint)
        return "\n".join(lines)

    def stop(self) -> None:
        self._stop_event.set()
        sock = self.sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        self.sock = None


def normalize_listeners(config_value, fallback: dict | None = None) -> list:
    """把配置里的接收端口列表规整成 ``[{'bind_ip':..,'port':..,'enabled':..}]``。

    兼容老配置：只有 ``syslog.bind_ip`` / ``syslog.port`` 一个端口时，也当成
    "一条记录"返回，升级上来的机器不用手工改配置文件。
    """
    items = []
    if isinstance(config_value, list):
        for raw in config_value:
            if not isinstance(raw, dict):
                continue
            try:
                port = int(raw.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if not port:
                continue
            items.append({
                "bind_ip": str(raw.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0",
                "port": port,
                "enabled": bool(raw.get("enabled", True)),
            })
    if not items and fallback:
        try:
            port = int(fallback.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if port:
            items.append({
                "bind_ip": str(fallback.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0",
                "port": port,
                "enabled": True,
            })
    return items


class SyslogReceivers:
    """URL 审计的日志接收端：一组（可多个）UDP 监听端口。

    多个端口共用同一个报文队列、同一条解析流水线，所以"多端口"只是多开几条
    收包线程，后面的处理逻辑完全不用分叉。
    """

    def __init__(self, listeners: list, out_queue: "queue.Queue",
                 max_queue: int = 200_000):
        self.listeners = normalize_listeners(listeners)
        # 只有勾了「启用」的端口才去绑 socket：取消勾选就真的不再收，
        # 而不是留在配置里照样监听。
        self.receivers = [
            SyslogReceiver(item["bind_ip"], item["port"], out_queue, max_queue)
            for item in self.listeners
            if item.get("enabled", True)
        ]

    def start(self) -> None:
        for receiver in self.receivers:
            receiver.start()
        for receiver in self.receivers:
            receiver.ready.wait(timeout=3)

    @property
    def running(self) -> bool:
        return any(receiver.running for receiver in self.receivers)

    @property
    def dropped(self) -> int:
        return sum(receiver.dropped for receiver in self.receivers)

    @property
    def error(self) -> str | None:
        """任一端口报错就返回它的原因（页面上直接显示），全部正常返回 None。"""
        for receiver in self.receivers:
            if receiver.error:
                return receiver.error
        return None

    @property
    def bind_ip(self) -> str:
        return self.receivers[0].bind_ip if self.receivers else "0.0.0.0"

    @property
    def port(self) -> int:
        return self.receivers[0].port if self.receivers else 0

    def status(self) -> list:
        return [
            {
                "bind_ip": receiver.bind_ip,
                "port": receiver.port,
                "running": receiver.running,
                "error": receiver.error or "",
                "dropped": receiver.dropped,
            }
            for receiver in self.receivers
        ]

    def stop(self) -> None:
        for receiver in self.receivers:
            receiver.stop()
