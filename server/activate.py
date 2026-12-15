"""重复启动时的「接入已有实例」：先把已有窗口唤到眼前，其次打开网页端。

第二个实例本来只会弹一句「已经在运行」就退（见 :mod:`server.single_instance`），
但用户双击图标的真实意图是「看看现在跑得怎么样」。所以这里替他走完：

1. 已有实例带界面、且和自己在**同一个会话** → 让那个窗口跳到前台；
2. 带界面但在别的会话（SYSTEM 拉起的、别人远程桌面的），或者压根是 headless
   在跑 → 打开它的网页端（网页端功能比启动器还全）；
3. 以上都不通（网页端也没起来）→ 才退回原来的提示框。

**为什么唤窗口要绕回环 TCP**：Win32 的窗口属于创建它的那个会话的桌面，会话 0
里的进程和桌面上的进程连窗口消息都互相看不见，``FindWindow`` 消息跨不过去。
``127.0.0.1`` 的 socket 不受这条限制（会话隔离针对的是窗口站/桌面与 UI 对象），
所以激活通道和网页端走的都是网络。端口让系统随机分配、再配一个随机口令，只有
能读到数据目录里那个状态文件的本机进程才唤得动窗口。
"""

from __future__ import annotations

import json
import os
import queue
import secrets
import socket
import threading
import webbrowser
from urllib.parse import urlsplit

from .single_instance import notify_already_running

STATE_FILE_NAME = "nmpro.gui"      # 数据目录下：GUI 实例的激活端口 + 口令
CONFIG_FILE_NAME = "config.json"   # 数据目录下的配置，用来找网页端口
ACCEPT_TIMEOUT = 0.5               # accept 的超时，用来定期回头看要不要收摊


def session_id(pid: int | None = None) -> int:
    """进程所在的 Windows 会话号（拿不到返回 -1）。"""
    if os.name != "nt":
        return -1
    try:
        import ctypes

        value = ctypes.c_ulong(0)
        ok = ctypes.windll.kernel32.ProcessIdToSessionId(
            int(pid if pid is not None else os.getpid()), ctypes.byref(value))
        return int(value.value) if ok else -1
    except Exception:
        return -1


def _state_path(data_dir: str) -> str:
    return os.path.join(os.path.abspath(data_dir), STATE_FILE_NAME)


def read_state(data_dir: str):
    """读已有 GUI 实例留下的 ``(端口, 口令)``；读不到或格式不对都当没有。"""
    try:
        with open(_state_path(data_dir), "r", encoding="ascii") as fp:
            parts = fp.read(128).split()
        if len(parts) >= 2:
            return int(parts[0]), parts[1]
    except (OSError, ValueError):
        pass
    return None


def _reply_session(reply: str) -> int:
    """从 ``ok <会话号>`` 里取会话号；不是那个格式就返回 -1。"""
    parts = reply.split()
    if len(parts) >= 2 and parts[0] == "ok":
        try:
            return int(parts[1])
        except ValueError:
            pass
    return -1


class ActivateServer:
    """带界面的实例上的回环监听：收到 ``show`` 就通知主线程把窗口唤出来。

    线程在这里只把请求丢进队列 —— Tk 的东西一律留给你在 ``pump()`` 里做，
    那个方法由主线程的定时器调用。
    """

    def __init__(self, data_dir: str):
        self.data_dir = os.path.abspath(data_dir)
        self.path = _state_path(self.data_dir)
        self.port = 0
        self.token = ""
        self._requests: queue.Queue = queue.Queue()
        self._sock = None
        self._thread = None
        self._closing = threading.Event()

    def start(self) -> bool:
        """开监听并把自己的端口写进数据目录。开不起来返回 False（功能降级）。"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))     # 只服务本机，端口交给系统挑
            sock.listen(4)
            sock.settimeout(ACCEPT_TIMEOUT)
        except OSError:
            return False
        self._sock = sock
        self.port = int(sock.getsockname()[1])
        self.token = secrets.token_hex(16)
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="launcher-activate")
        self._thread.start()
        return self._write_state()

    def stop(self) -> None:
        self._closing.set()
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        try:
            os.remove(self.path)
        except OSError:
            pass

    def pump(self) -> bool:
        """主线程调用：这期间有别的进程来敲门就返回 True（只报一次）。"""
        fired = False
        while True:
            try:
                self._requests.get_nowait()
            except queue.Empty:
                return fired
            fired = True

    # ------------------------------------------------------------ 内部
    def _write_state(self) -> bool:
        try:
            with open(self.path, "w", encoding="ascii") as fp:
                fp.write("%d %s\n" % (self.port, self.token))
        except OSError:
            return False
        return True

    def _check(self, payload: bytes) -> bool:
        parts = payload.decode("ascii", "ignore").strip().split()
        return (len(parts) >= 2 and parts[0] == "show"
                and secrets.compare_digest(parts[1], self.token))

    def _serve(self) -> None:
        while not self._closing.is_set():
            sock = self._sock
            if sock is None:
                return
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                conn.settimeout(2.0)
                ok = self._check(conn.recv(128))
                if ok:
                    self._requests.put(True)
                    conn.sendall(("ok %d\n" % session_id()).encode("ascii"))
                else:
                    conn.sendall(b"no\n")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass


def try_activate(data_dir: str, timeout: float = 1.5) -> str:
    """敲一下已经跑着的 GUI 实例，让它把窗口唤出来。

    返回 ``"activated"``（唤出来了，跟我同一个会话，你看得到）、
    ``"other_session"``（唤了，但它在别的会话，你根本看不到）、
    ``"none"``（没有带界面的实例，或者它已经退出了）。
    """
    if os.name != "nt":
        return "none"
    info = read_state(data_dir)
    if info is None:
        return "none"
    mine = session_id()
    if mine < 0:
        return "none"        # 自己的会话号都拿不到，别猜
    port, token = info
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(("show %s\n" % token).encode("ascii"))
            reply = sock.recv(64).decode("ascii", "ignore").strip()
    except OSError:
        return "none"
    if not reply.startswith("ok"):
        return "none"
    return "activated" if _reply_session(reply) == mine else "other_session"


# ------------------------------------------------------------------ 网页端
def _read_config(data_dir: str) -> dict:
    try:
        with open(os.path.join(os.path.abspath(data_dir), CONFIG_FILE_NAME),
                  "r", encoding="utf-8") as fp:
            return json.load(fp) or {}
    except (OSError, ValueError):
        return {}


def _as_port(value, default: int) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return default
    return port if 0 < port < 65536 else default


def web_url(data_dir: str) -> str:
    """本机访问那份实例网页端的首选地址，口径与 ``ServiceManager.local_web_url`` 一致。"""
    cfg = _read_config(data_dir)
    web = cfg.get("web") or {}
    https_conf = web.get("https") or {}
    if https_conf.get("enabled"):
        return "https://127.0.0.1:%d/" % _as_port(https_conf.get("port"), 8443)
    return "http://127.0.0.1:%d/" % _as_port(web.get("port"), 8080)


def _candidate_urls(data_dir: str) -> list:
    """按「更可能是当前在听的那个」排序：开了 HTTPS 就先试它，再试明文端口
    （明文端口在开了 HTTPS 时做跳转，照样能落到网页端）。"""
    cfg = _read_config(data_dir)
    web = cfg.get("web") or {}
    https_conf = web.get("https") or {}
    urls = [web_url(data_dir)]
    if https_conf.get("enabled"):
        urls.append("http://127.0.0.1:%d/" % _as_port(web.get("port"), 8080))
    return urls


def _port_open(url: str) -> bool:
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


def open_web(data_dir: str) -> bool:
    """用浏览器打开已有实例的网页端。

    先在环回端口上探一下再开：网页端没起来（端口没监听）时直接开浏览器只会
    弹个「无法访问」，还不如让调用方退回那句文字提示。
    """
    for url in _candidate_urls(data_dir):
        if not _port_open(url):
            continue
        try:
            if hasattr(os, "startfile"):
                os.startfile(url)      # Windows 上最省事的一种开法
            else:
                return bool(webbrowser.open(url))
        except OSError:
            return False
        return True
    return False


# ------------------------------------------------------------------ 入口
def handle_already_running(guard, headless: bool = False) -> None:
    """第二个实例的统一收尾：能带你过去就带你过去，带不过去才弹框。"""
    if not headless:
        state = try_activate(guard.data_dir)
        if state == "activated":
            return                      # 窗口已经在眼前了，不用再多说
        # other_session：界面实例在别的会话，窗口唤不到你眼前；
        # none：压根没有带界面的实例在跑 —— 两种都改走网页端
        if open_web(guard.data_dir):
            return
    notify_already_running(guard, headless=headless)
