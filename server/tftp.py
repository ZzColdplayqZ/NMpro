"""TFTP 服务端：给交换机 / 路由器做配置文件的上传（备份）与下载（下发）。

只实现设备真正会用到的两个操作 —— RRQ（读）和 WRQ（写），不做 netascii
转换、不做多播、不做选项扩展。几个刻意为之的地方：

* 每个请求单独起一条线程、单独占一个临时端口（TFTP 协议就是这么定的：
  数据要从新端口发给客户端），但并发数有上限，超了直接回 ERROR 让设备
  稍后重试，避免被刷爆；
* 只协商 blksize / timeout / tsize 三个选项，且都做范围限制；
* 文件名一律当"不可信输入"看待：只收白名单字符，禁掉路径分隔符和 ``..``，
  拼出来的真实路径还要再验一次确实落在根目录里；
* 设备上传的备份按「源 IP + 时间戳」归档到 ``backup/``，内容没变就不重复存
  （配置很少变，否则一年下来能堆上万份一模一样的文件）；
* ``share/`` 是管理员放文件的地方，设备 ``tftp get`` 只从这里取；
* 设备传来的文件名先「清洗」再用：冒号、空格、中文等白名单外的字符换成短横线。
  现场很常见的命名是 ``12F-FW1_10.21.0.1_2026-09-27-00:51:47.cfg``，直接拒掉的话
  设备只会干等到超时，还没法解释；
* 所有「没进门就被拒」的错误（未开放读写、文件不存在、超限）都从监听端口 69
  回 ERROR：TFTP 规定报错要来自对端认识的端口，从临时端口回的报错设备多半当
  杂包丢掉，表现出来就是超时；
* 传输记录除了留在内存里，还会按行追加到 ``<数据目录>/logs/tftp.jsonl``，
  重启后页面照样能看到历史（以前重启就清空，现场完全查不到）。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import struct
import threading
import time

# ---------------------------------------------------------------- 协议常量
OP_RRQ = 1
OP_WRQ = 2
OP_DATA = 3
OP_ACK = 4
OP_ERROR = 5
OP_OACK = 6

ERR_NOT_DEFINED = 0
ERR_NOT_FOUND = 1
ERR_ACCESS = 2
ERR_ILLEGAL = 4

DEFAULT_PORT = 69
# RFC 1350 规定的块长；没协商 blksize 时必须用它，不能用我们自己的偏好值，
# 否则设备按 512 发、我们按更大的块收，末块判断会错。
RFC_BLOCK = 512
MIN_BLOCK = 8
MAX_BLOCK = 65464
DEFAULT_MAX_BLOCK = 1024
MIN_TIMEOUT = 1.0
MAX_TIMEOUT = 20.0
DEFAULT_TIMEOUT = 5.0
MAX_RETRIES = 5
MAX_CLIENTS = 8
DEFAULT_MAX_MB = 200
DEFAULT_KEEP_DAYS = 180
DALLY_TIMEOUT = 1.0

SHARE_DIR = "share"
BACKUP_DIR = "backup"
PART_SUFFIX = ".part"
RECENT_LIMIT = 300
PRUNE_INTERVAL = 3600.0
LOG_DIR_NAME = "logs"
LOG_FILE_NAME = "tftp.jsonl"
LOG_MAX_BYTES = 2 * 1024 * 1024
NAME_LIMIT = 96

# 文件名白名单：首字符不能是点（顺带堵掉 ".."），不含路径分隔符
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,95}$")
# 清洗时会被换掉的字符：路径分隔符、Windows 保留字符、空白和一切非 ASCII
_ILLEGAL_RE = re.compile(r"[^A-Za-z0-9._\-]+")

DEFAULT_SETTINGS = {
    "enabled": False,
    "bind_ip": "0.0.0.0",
    "port": DEFAULT_PORT,
    "allow_read": True,
    "allow_write": True,
    # 块长是设备提出来跟我们协商的，这个值是"我们最多认到多少"
    "max_block": DEFAULT_MAX_BLOCK,
    "timeout": DEFAULT_TIMEOUT,
    "max_size_mb": DEFAULT_MAX_MB,
    "keep_days": DEFAULT_KEEP_DAYS,
}


class TftpError(Exception):
    """传输过程中的可预期错误，会被记进传输记录里给页面看。"""


# ------------------------------------------------------------------ 工具
def _clamp(value, low, high, default):
    try:
        number = type(default)(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def normalize_settings(payload: dict | None, base: dict | None = None) -> dict:
    """把页面 / 配置文件里传来的参数夹到合法范围，坏值一律退回默认。"""
    data = dict(base or DEFAULT_SETTINGS)
    for key, value in (payload or {}).items():
        if key in data:
            data[key] = value

    data["enabled"] = bool(data.get("enabled"))
    data["allow_read"] = bool(data.get("allow_read", True))
    data["allow_write"] = bool(data.get("allow_write", True))
    data["bind_ip"] = str(data.get("bind_ip") or "0.0.0.0").strip() or "0.0.0.0"
    data["port"] = _clamp(data.get("port"), 1, 65535, DEFAULT_PORT)
    data["max_block"] = _clamp(data.get("max_block"), RFC_BLOCK, MAX_BLOCK, DEFAULT_MAX_BLOCK)
    data["timeout"] = round(_clamp(data.get("timeout"), MIN_TIMEOUT, MAX_TIMEOUT, DEFAULT_TIMEOUT), 1)
    data["max_size_mb"] = _clamp(data.get("max_size_mb"), 1, 4096, DEFAULT_MAX_MB)
    data["keep_days"] = _clamp(data.get("keep_days"), 1, 3650, DEFAULT_KEEP_DAYS)
    return data


def safe_path(root: str, *parts: str) -> str:
    """拼一个肯定落在 root 里的路径，越界就抛错。"""
    root_abs = os.path.abspath(root)
    path = os.path.abspath(os.path.join(root_abs, *parts))
    if path != root_abs and not path.startswith(root_abs + os.sep):
        raise TftpError("文件名不合法")
    return path


def valid_name(name: str) -> bool:
    return bool(_NAME_RE.match(name or ""))


def sanitize_name(name: str, fallback: str = "upload.cfg") -> str:
    """把设备传来的文件名洗成白名单里认的样子，而不是一拒了之。

    冒号（时间戳命名里极常见）、空格、中文、路径分隔符统统换成短横线，首字符
    不能是点，整体长度压到 96 以内；洗完拿不到有效字符时用 fallback 兜底。
    """
    text = (name or "").strip().replace("\\", "/").split("/")[-1]
    text = _ILLEGAL_RE.sub("-", text).strip(".-_")
    text = text[:NAME_LIMIT]
    if not valid_name(text):
        return fallback
    return text


# ------------------------------------------------- 传输记录落盘（可离线查看）
def records_log_path(root: str, log_dir: str | None = None) -> str:
    """记录文件位置，默认放在数据目录平级的 ``logs\\tftp.jsonl``。"""
    base = log_dir or os.path.join(os.path.dirname(os.path.abspath(root)), LOG_DIR_NAME)
    return os.path.join(base, LOG_FILE_NAME)


def read_records(path: str, limit: int = RECENT_LIMIT) -> list:
    """读回落盘的传输记录（最新的在前）；文件不存在或坏了都返回空列表。"""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()[-max(1, int(limit)):]
    except (OSError, UnicodeDecodeError):
        return []
    items = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("ts"):
            items.append(item)
    items.reverse()
    return items


def append_record(path: str, record: dict, keep: int = RECENT_LIMIT) -> None:
    """追加一条记录；文件超过上限时改写成最近 keep 条（best-effort，出错不打断传输）。"""
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        line = json.dumps(record, ensure_ascii=False)
        try:
            oversized = os.path.getsize(path) > LOG_MAX_BYTES
        except OSError:
            oversized = False
        if oversized:
            kept = read_records(path, keep)
            kept.reverse()
            with open(path, "w", encoding="utf-8") as handle:
                for item in kept:
                    handle.write(json.dumps(item, ensure_ascii=False) + "\n")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except (OSError, TypeError, ValueError):
        return


def _digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").strip("\x00")


def _pack(opcode: int, block: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HH", opcode, block) + payload


def pack_error(code: int, message: str) -> bytes:
    return struct.pack("!HH", OP_ERROR, code) + message.encode("utf-8") + b"\x00"


def pack_oack(options: dict) -> bytes:
    body = b""
    for key, value in options.items():
        body += key.encode("ascii") + b"\x00" + str(value).encode("ascii") + b"\x00"
    return struct.pack("!H", OP_OACK) + body


def _recv_packet(sock: socket.socket, addr: tuple) -> bytes | None:
    """收一个来自同一台主机的包；超时或异常都返回 None 交给上层重发。"""
    try:
        data, peer = sock.recvfrom(65535)
    except (socket.timeout, TimeoutError):
        return None
    except OSError:
        return None
    if len(data) < 4 or peer[0] != addr[0]:
        return None
    return data


def tftp_port_error(port: int = DEFAULT_PORT) -> str:
    """端口占不上时给一句人话，UDP 69 在 Windows 上要先放行防火墙。"""
    return ("无法监听 UDP %d：端口可能已被别的 TFTP 程序占用，"
            "或者防火墙没放行（安装包会放行 UDP %d）" % (port, port))


# ------------------------------------------------- 文件管理（不依赖服务在跑）
# 这几个做成模块级函数：服务停着的时候也要能看备份、下载、删除。
def list_files(root: str) -> list[dict]:
    items: list[dict] = []
    for kind, base in (("share", os.path.join(root, SHARE_DIR)),
                       ("backup", os.path.join(root, BACKUP_DIR))):
        for dirpath, _dirs, names in os.walk(base):
            for name in names:
                if name.endswith(PART_SUFFIX):
                    continue
                full = os.path.join(dirpath, name)
                try:
                    stat = os.stat(full)
                except OSError:
                    continue
                relative = os.path.relpath(full, root).replace("\\", "/")
                parts = relative.split("/")
                items.append({
                    "name": name,
                    "path": relative,
                    "kind": kind,
                    # backup/<ip>/<file>，中间那层就是传文件上来的设备地址
                    "ip": parts[1] if kind == "backup" and len(parts) > 2 else "",
                    "size": stat.st_size,
                    "mtime": int(stat.st_mtime),
                })
    items.sort(key=lambda item: item["mtime"], reverse=True)
    return items


def resolve_file(root: str, relative: str) -> str:
    """把页面上传来的相对路径解析成绝对路径，越界直接抛错。"""
    relative = (relative or "").strip().replace("\\", "/").lstrip("/")
    if not relative:
        raise TftpError("缺少文件路径")
    path = safe_path(root, *relative.split("/"))
    if not os.path.isfile(path):
        raise TftpError("文件不存在：%s" % relative)
    return path


def save_share(root: str, filename: str, data: bytes, max_size_mb: int = DEFAULT_MAX_MB) -> dict:
    """页面往 share/ 上传，之后设备就能 tftp get 到它。"""
    # 有的浏览器会把本地路径一起传上来，只取最后一段，顺带堵掉 ../ 这类东西
    name = (filename or "").strip().replace("\\", "/").split("/")[-1]
    if not valid_name(name):
        raise TftpError("文件名不合法，只允许字母、数字、点、下划线和短横线")
    if len(data) > int(max_size_mb) * 1024 * 1024:
        raise TftpError("文件超过 %d MB 上限" % max_size_mb)
    os.makedirs(os.path.join(root, SHARE_DIR), exist_ok=True)
    path = safe_path(root, SHARE_DIR, name)
    with open(path, "wb") as handle:
        handle.write(data)
    return {"name": name, "path": os.path.relpath(path, root).replace("\\", "/"),
            "size": len(data)}


def delete_file(root: str, relative: str) -> None:
    os.remove(resolve_file(root, relative))


def prune(root: str, keep_days: int) -> int:
    """按保留天数清理备份目录。"""
    deadline = time.time() - int(keep_days) * 86400
    removed = 0
    for dirpath, _dirs, names in os.walk(os.path.join(root, BACKUP_DIR)):
        for name in names:
            full = os.path.join(dirpath, name)
            try:
                if os.stat(full).st_mtime < deadline:
                    os.remove(full)
                    removed += 1
            except OSError:
                continue
    return removed


# ------------------------------------------------------------------ 服务
class TftpServer(threading.Thread):
    """监听端口 69，每个请求开一条线程处理。"""

    def __init__(self, root: str, settings: dict | None = None, logger=None,
                 log_dir: str | None = None):
        super().__init__(daemon=True, name="tftp-server")
        self.root = os.path.abspath(root)
        self.settings = normalize_settings(settings)
        self.logger = logger
        self.ready = threading.Event()
        self.error: str | None = None
        self.started_at = 0.0
        # 传输记录落盘：服务停了、程序重启了，页面上还能看到历史
        self.log_path = records_log_path(self.root, log_dir)

        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()
        self._clients = 0
        self._records: list[dict] = read_records(self.log_path)
        self._prune_at = 0.0

        self.received = 0
        self.sent = 0
        self.failed = 0
        self.last_transfer_ts = 0.0

    # ---------------------------------------------------------- 生命周期
    def run(self) -> None:
        try:
            self._prepare_dirs()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if os.name != "nt":
                # Windows 上 UDP 复用会让多个程序同时绑上 69，行为很乱，不做
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.settings["bind_ip"], self.settings["port"]))
            sock.settimeout(0.5)
            self._sock = sock
        except OSError as exc:
            self.error = tftp_port_error(self.settings["port"]) if exc.errno in (48, 98, 10048) \
                else "无法监听 UDP %d：%s" % (self.settings["port"], exc)
            self.ready.set()
            return

        self.started_at = time.time()
        self.ready.set()
        self._log("TFTP 服务已启动：%s:%d，目录 %s" % (
            self.settings["bind_ip"], self.settings["port"], self.root))

        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                break
            try:
                self._dispatch(data, addr)
            except Exception as exc:  # 单包出错不能拖垮监听循环
                self._log("TFTP 请求处理异常：%s" % (exc,))

        self._close_sock()
        self._log("TFTP 服务已停止")

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        self._close_sock()
        if self.is_alive():
            self.join(timeout)

    def _close_sock(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _prepare_dirs(self) -> None:
        for name in (SHARE_DIR, BACKUP_DIR):
            os.makedirs(os.path.join(self.root, name), exist_ok=True)
        # 上次进程被强杀留下的半截文件，启动时清掉
        for dirpath, _dirs, names in os.walk(self.root):
            for name in names:
                if name.endswith(PART_SUFFIX):
                    try:
                        os.remove(os.path.join(dirpath, name))
                    except OSError:
                        pass

    # ------------------------------------------------------------ 状态
    def status(self) -> dict:
        files = self.list_files()
        return {
            "running": self.is_alive() and not self._stop_event.is_set(),
            "error": self.error or "",
            "settings": dict(self.settings),
            "root": self.root,
            "started_at": int(self.started_at or 0),
            "clients": self._clients,
            "received": self.received,
            "sent": self.sent,
            "failed": self.failed,
            "last_transfer_ts": int(self.last_transfer_ts or 0),
            "file_count": len(files),
            "total_size": sum(item["size"] for item in files),
            "log_path": self.log_path,
        }

    def transfers(self, limit: int = 100) -> list[dict]:
        return self._records[:max(0, limit)]

    # -------------------------------------------------------- 文件管理
    def list_files(self) -> list[dict]:
        return list_files(self.root)

    def resolve(self, relative: str) -> str:
        return resolve_file(self.root, relative)

    def save_share(self, filename: str, data: bytes) -> dict:
        return save_share(self.root, filename, data, self.settings["max_size_mb"])

    def delete_file(self, relative: str) -> None:
        delete_file(self.root, relative)

    def prune(self, force: bool = False) -> int:
        """按保留天数清理备份目录，一小时内最多真跑一次。"""
        now = time.time()
        with self._lock:
            if not force and now - self._prune_at < PRUNE_INTERVAL:
                return 0
            self._prune_at = now

        keep_days = int(self.settings["keep_days"])
        removed = prune(self.root, keep_days)
        if removed:
            self._log("已清理 %d 份超过 %d 天的 TFTP 备份" % (removed, keep_days))
        return removed

    # ---------------------------------------------------------- 收包
    def _dispatch(self, data: bytes, addr: tuple) -> None:
        opcode = struct.unpack("!H", data[:2])[0]

        # DATA / ACK 跑到 69 端口来的一律忽略：它们该发到临时端口去
        if opcode not in (OP_RRQ, OP_WRQ):
            return

        fields = [item for item in (part.decode("utf-8", "replace")
                                   for part in data[2:].split(b"\x00"))]
        if fields and fields[-1] == "":
            fields.pop()
        if len(fields) < 2:
            return
        filename, mode = fields[0], fields[1].strip().lower()
        options: dict = {}
        for index in range(2, len(fields) - 1, 2):
            options[fields[index].strip().lower()] = fields[index + 1]

        if mode not in ("octet", "netascii", "mail"):
            self._send_to(addr, pack_error(ERR_ILLEGAL, "不支持的传输模式：%s" % mode))
            self._reject(addr, opcode, filename, "不支持的传输模式：%s" % mode)
            return

        # 设备传来的名字先洗一遍再用：带冒号的时间戳命名在设备上很常见，
        # 直接拒掉的话设备只会干等到超时，还没法解释。
        name = sanitize_name(filename)

        # 这几类「没进门就被拒」的错误一律从监听端口（69）回：设备只认从 69 发来的
        # ERROR，从临时端口回的报错会被当成杂包丢掉，表现出来就是超时。
        rejected = self._precheck(opcode, name)
        if rejected is not None:
            code, message = rejected
            self._send_to(addr, pack_error(code, message))
            self._reject(addr, opcode, filename, message)
            return

        with self._lock:
            if self._clients >= MAX_CLIENTS:
                busy = True
            else:
                self._clients += 1
                busy = False
        if busy:
            self._send_to(addr, pack_error(ERR_NOT_DEFINED, "服务器忙，请稍后重试"))
            self._reject(addr, opcode, filename, "服务器忙，请稍后重试")
            self._warn("TFTP 并发已满（%d），已拒绝 %s 的请求" % (MAX_CLIENTS, addr[0]))
            return

        threading.Thread(target=self._serve_safe,
                         args=(addr, opcode, name, options, filename),
                         daemon=True, name="tftp-xfer").start()

    def _precheck(self, opcode: int, filename: str) -> tuple | None:
        """开门前就能判定的问题：返回 (错误码, 说明)，都正常返回 None。"""
        if opcode == OP_WRQ and not self.settings["allow_write"]:
            return ERR_ACCESS, "本服务器未开放上传功能"
        if opcode == OP_RRQ and not self.settings["allow_read"]:
            return ERR_ACCESS, "本服务器未开放下载功能"
        if not valid_name(filename):
            return ERR_ACCESS, "文件名不合法"
        if opcode != OP_RRQ:
            return None
        try:
            path = safe_path(self.root, SHARE_DIR, filename)
        except TftpError as exc:
            return ERR_ACCESS, str(exc)
        if not os.path.isfile(path):
            return ERR_NOT_FOUND, "文件不存在"
        limit = int(self.settings["max_size_mb"]) * 1024 * 1024
        try:
            if os.path.getsize(path) > limit:
                return ERR_ACCESS, "文件超过大小上限"
        except OSError:
            return ERR_NOT_FOUND, "文件不存在"
        return None

    def _reject(self, addr: tuple, opcode: int, filename: str, message: str) -> None:
        """被拒的请求也记一条：现场最误导人的就是「服务在跑，却一条记录都没有」。"""
        record = {
            "ts": time.time(),
            "ip": addr[0],
            "op": "put" if opcode == OP_WRQ else "get",
            "file": filename,
            "size": 0,
            "path": "",
            "ok": False,
            "error": message,
            "note": "已在监听端口拒绝，设备会立刻收到报错",
            "cost_ms": 0,
        }
        with self._lock:
            self._records.insert(0, record)
            del self._records[RECENT_LIMIT:]
        self.failed += 1
        append_record(self.log_path, record)
        self._log("TFTP 已拒绝 %s 的请求：%s（%s）" % (
            addr[0], filename or "（空文件名）", message))

    def _send_to(self, addr: tuple, payload: bytes) -> None:
        sock = self._sock
        if sock is None:
            return
        try:
            sock.sendto(payload, addr)
        except OSError:
            pass

    # ------------------------------------------------------ 单次传输
    def _serve_safe(self, addr: tuple, opcode: int, filename: str, options: dict,
                    original: str | None = None) -> None:
        # 记录里留设备原始文件名（现场对照设备日志用），实际读写用清洗后的名字
        shown = original if original else filename
        record = {
            "ts": time.time(),
            "ip": addr[0],
            "op": "put" if opcode == OP_WRQ else "get",
            "file": shown,
            "size": 0,
            "path": "",
            "ok": False,
            "error": "",
            "note": "" if sanitize_name(shown) == filename else
                    "设备文件名已清洗为 %s" % filename,
            "cost_ms": 0,
        }
        begin = time.monotonic()
        try:
            self._serve(addr, opcode, filename, options, record)
            record["ok"] = True
        except TftpError as exc:
            record["error"] = str(exc)
        except Exception as exc:
            record["error"] = "传输失败：%s" % (exc or exc.__class__.__name__)
        finally:
            record["cost_ms"] = int((time.monotonic() - begin) * 1000)
            with self._lock:
                self._clients = max(0, self._clients - 1)
                self._records.insert(0, record)
                del self._records[RECENT_LIMIT:]
            if record["ok"]:
                if opcode == OP_WRQ:
                    self.received += 1
                else:
                    self.sent += 1
                self.last_transfer_ts = record["ts"]
            else:
                self.failed += 1
            append_record(self.log_path, record)
            self._write_log(record, opcode)
            if record["ok"] and opcode == OP_WRQ:
                self.prune()

    def _write_log(self, record: dict, opcode: int) -> None:
        where = "上传 %s" % record["file"] if opcode == OP_WRQ else "下载 %s" % record["file"]
        if record["ok"]:
            self._log("TFTP %s：%s -> %s（%s，%s）" % (
                "已接收" if opcode == OP_WRQ else "已发送",
                record["ip"], record["path"] or where,
                human_size(record["size"]), record["note"] or "%dms" % record["cost_ms"]))
        else:
            self._log("TFTP %s 失败：%s %s（%s）" % (
                "接收" if opcode == OP_WRQ else "发送", record["ip"], where, record["error"]))

    def _serve(self, addr: tuple, opcode: int, filename: str, options: dict,
               record: dict) -> None:
        # 每个传输用独立端口：TFTP 要求数据从新端口发回，设备才认
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bind_ip = self.settings["bind_ip"]
        sock.settimeout(float(self.settings["timeout"]))
        try:
            sock.bind((bind_ip if bind_ip != "0.0.0.0" else "", 0))

            if opcode == OP_WRQ:
                self._receive(sock, addr, filename, options, record)
            else:
                self._send(sock, addr, filename, options, record)
        finally:
            sock.close()

    # ---------------------------------------------------- 协商选项
    def _negotiate(self, sock, addr, opcode, options, path, record) -> tuple:
        # 没协商 blksize 就得守着 RFC 1350 的 512，设备端也是这么算的
        block_size = RFC_BLOCK
        timeout = float(self.settings["timeout"])
        oack: dict = {}

        if "blksize" in options:
            try:
                want = int(str(options["blksize"]).strip())
            except (TypeError, ValueError):
                want = RFC_BLOCK
            if want < MIN_BLOCK:
                want = RFC_BLOCK
            # 设备要多大可以，但不能超过我们设的上限
            block_size = min(want, int(self.settings["max_block"]), MAX_BLOCK)
            oack["blksize"] = str(block_size)

        if "timeout" in options:
            try:
                want = float(str(options["timeout"]).strip())
            except (TypeError, ValueError):
                want = timeout
            timeout = min(MAX_TIMEOUT, max(MIN_TIMEOUT, want))
            oack["timeout"] = ("%g" % timeout)

        if "tsize" in options:
            if opcode == OP_RRQ:
                try:
                    oack["tsize"] = str(os.path.getsize(path))
                except OSError:
                    oack["tsize"] = "0"
            else:
                try:
                    oack["tsize"] = str(max(0, int(str(options["tsize"]).strip())))
                except (TypeError, ValueError):
                    oack["tsize"] = "0"

        # 有选项就回 OACK（客户端会用 ACK 0 应答），没有就按老规矩直接进数据块
        return block_size, timeout, oack

    # ------------------------------------------------------ 发送（RRQ）
    def _send(self, sock, addr, filename, options, record) -> None:
        if not self.settings["allow_read"]:
            self._abort(sock, addr, ERR_ACCESS, "本服务器未开放下载功能")
            raise TftpError("未开放下载功能")

        if not valid_name(filename):
            self._abort(sock, addr, ERR_ACCESS, "文件名不合法")
            raise TftpError("文件名不合法：%s" % (filename or "（空）"))

        path = safe_path(self.root, SHARE_DIR, filename)
        if not os.path.isfile(path):
            self._abort(sock, addr, ERR_NOT_FOUND, "文件不存在")
            raise TftpError("设备要的文件不在 share 目录里：%s" % filename)

        size = os.path.getsize(path)
        limit = int(self.settings["max_size_mb"]) * 1024 * 1024
        if size > limit:
            self._abort(sock, addr, ERR_ACCESS, "文件超过大小上限")
            raise TftpError("文件 %s 超过 %d MB 上限" % (filename, self.settings["max_size_mb"]))

        block_size, timeout, oack = self._negotiate(sock, addr, OP_RRQ, options, path, record)
        sock.settimeout(timeout)
        record["size"] = size
        record["path"] = "%s/%s" % (SHARE_DIR, filename)

        with open(path, "rb") as handle:
            block = 1
            if oack:
                # 有选项协商时先用 OACK 握手，客户端会用 ACK 0 应答
                if self._request(sock, addr, pack_oack(oack), OP_ACK, 0) is None:
                    raise TftpError("等待 ACK 0 超时")
            while True:
                chunk = handle.read(block_size)
                if self._request(sock, addr, _pack(OP_DATA, block, chunk),
                                 OP_ACK, block) is None:
                    raise TftpError("等待 ACK %d 超时" % block)
                # 不足一个整块就说明这是最后一块，发完即结束
                if len(chunk) < block_size:
                    return
                block = (block + 1) & 0xFFFF

    # ------------------------------------------------------ 接收（WRQ）
    def _receive(self, sock, addr, filename, options, record) -> None:
        if not self.settings["allow_write"]:
            self._abort(sock, addr, ERR_ACCESS, "本服务器未开放上传功能")
            raise TftpError("未开放上传功能")

        if not valid_name(filename):
            self._abort(sock, addr, ERR_ACCESS, "文件名不合法")
            raise TftpError("文件名不合法：%s" % (filename or "（空）"))

        block_size, timeout, oack = self._negotiate(sock, addr, OP_WRQ, options, None, record)
        sock.settimeout(timeout)

        dest, relative = self._archive_target(addr[0], filename)
        record["path"] = relative
        temp = dest + PART_SUFFIX
        limit = int(self.settings["max_size_mb"]) * 1024 * 1024

        block = 1
        pending = pack_oack(oack) if oack else _pack(OP_ACK, 0)
        size = 0
        try:
            with open(temp, "wb") as handle:
                while True:
                    packet = self._request(sock, addr, pending, OP_DATA, block)
                    if packet is None:
                        raise TftpError("等待第 %d 块数据超时" % block)
                    chunk = packet[4:]
                    size += len(chunk)
                    if size > limit:
                        raise TftpError("文件超过 %d MB 上限" % self.settings["max_size_mb"])
                    handle.write(chunk)
                    record["size"] = size
                    pending = _pack(OP_ACK, block)
                    if len(chunk) < block_size:
                        break
                    block = (block + 1) & 0xFFFF

            if self._same_as_latest(dest, temp):
                # 配置基本不变，一天一份一模一样的文件没意义
                os.remove(temp)
                record["note"] = "内容与上一份相同，未重复归档"
                record["path"] = relative.rsplit("/", 1)[0] + "/" + os.path.basename(
                    self._latest_name(dest) or os.path.basename(dest))
                return

            os.replace(temp, dest)
        except Exception:
            try:
                if os.path.exists(temp):
                    os.remove(temp)
            except OSError:
                pass
            raise
        finally:
            # 末块要 ACK 出去，客户端的 tftp 命令才会返回成功
            self._dally(sock, addr, _pack(OP_ACK, block))

    def _archive_target(self, ip: str, filename: str) -> tuple:
        safe_ip = re.sub(r"[^0-9A-Za-z.\-]", "_", ip or "unknown")
        directory = safe_path(self.root, BACKUP_DIR, safe_ip)
        os.makedirs(directory, exist_ok=True)
        stem, ext = os.path.splitext(filename)
        dest = os.path.join(directory, "%s_%s%s" % (stem, time.strftime("%Y%m%d-%H%M%S"), ext))
        return dest, os.path.relpath(dest, self.root).replace("\\", "/")

    def _latest_name(self, dest: str) -> str | None:
        """同一台设备、同一个文件名里，时间戳最新的那一份。"""
        directory, name = os.path.split(dest)
        stem, ext = os.path.splitext(name)
        base = stem.rsplit("_", 1)[0]
        try:
            names = [item for item in os.listdir(directory)
                     if item.startswith(base + "_") and item.endswith(ext)]
        except OSError:
            return None
        if not names:
            return None
        names.sort(reverse=True)
        return names[0]

    def _same_as_latest(self, dest: str, temp: str) -> bool:
        latest = self._latest_name(dest)
        if not latest:
            return False
        try:
            return _digest(os.path.join(os.path.dirname(dest), latest)) == _digest(temp)
        except OSError:
            return False

    # ---------------------------------------------------- 收发基础动作
    def _request(self, sock, addr, payload: bytes, want_opcode: int,
                 want_block: int) -> bytes | None:
        """发一个包并等期望的回包，超时就重发；返回收到的包，彻底失败返回 None。

        ACK 和 DATA 都走这里：收到重复的旧包不算失败，接着等同一个发包周期。
        """
        for _ in range(MAX_RETRIES):
            try:
                sock.sendto(payload, addr)
            except OSError:
                return None
            while True:
                data = _recv_packet(sock, addr)
                if data is None:
                    break  # 超时，重发
                opcode = struct.unpack("!H", data[:2])[0]
                if opcode == OP_ERROR:
                    raise TftpError("对端中止：%s" % (_text(data[4:]) or "未说明原因"))
                if opcode == want_opcode and struct.unpack("!H", data[2:4])[0] == want_block:
                    return data
                # 其它包（重复的旧 DATA / ACK）忽略，继续等
        return None

    def _dally(self, sock, addr, payload: bytes) -> None:
        """末块只发 ACK、不再等回包；客户端重发末块说明 ACK 丢了，那就再 ACK 一次。"""
        old = sock.gettimeout()
        sock.settimeout(DALLY_TIMEOUT)
        try:
            for _ in range(MAX_RETRIES):
                try:
                    sock.sendto(payload, addr)
                except OSError:
                    return
                data = _recv_packet(sock, addr)
                if data is None:
                    return
                if struct.unpack("!H", data[:2])[0] != OP_DATA:
                    return
        finally:
            try:
                sock.settimeout(old)
            except OSError:
                pass

    def _abort(self, sock, addr, code: int, message: str) -> None:
        try:
            sock.sendto(pack_error(code, message), addr)
        except OSError:
            pass

    # ---------------------------------------------------------- 日志
    def _log(self, message: str) -> None:
        if self.logger:
            try:
                self.logger(message)
            except Exception:
                pass

    def _warn(self, message: str) -> None:
        self._log(message)


def human_size(size: int) -> str:
    value = float(size or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return "%.0f %s" % (value, unit) if unit == "B" else "%.1f %s" % (value, unit)
        value /= 1024
    return "%.1f GB" % value
