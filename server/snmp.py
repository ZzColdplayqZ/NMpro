"""极简 SNMP 客户端（v1 / v2c / v3），纯 Python 实现，零第三方依赖。

设备监控只需要「读」这一件事：按 OID 批量取值。因此这里只实现
GetRequest / GetNextRequest / GetBulkRequest 三种操作，不做 Trap、不做 Set。

SNMPv3 的 USM 支持三档安全级别：
  * noAuthNoPriv —— 只带用户名
  * authNoPriv   —— MD5 / SHA 认证
  * authPriv     —— 认证 + AES-128-CFB / DES-CBC 加密

对外只暴露 :func:`SnmpClient` 一个类，用法见文件末尾的说明。
"""

from __future__ import annotations

import random
import socket
import threading
import time

from .snmp_crypto import auth_digest, auth_key, priv_key, aes_cfb128
from .snmp_des import des_cbc_encrypt, des_cbc_decrypt

__all__ = ["SnmpError", "SnmpTimeout", "SnmpClient", "parse_oid", "format_oid"]

# ---------------------------------------------------------------------------
# ASN.1 / SNMP 常量
# ---------------------------------------------------------------------------

TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_IPADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46
TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_SET = 0xA3
PDU_TRAP_V1 = 0xA4
PDU_GETBULK = 0xA5
PDU_INFORM = 0xA6
PDU_TRAP_V2 = 0xA7
PDU_REPORT = 0xA8

# 取值失败时这些标签说明该 OID 在当前设备上不存在
MISSING_TAGS = (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW)

# 超出这些标签之外的返回值统一按不可解析处理
VALUE_TAGS = (
    TAG_INTEGER, TAG_OCTET_STRING, TAG_NULL, TAG_OID, TAG_IPADDRESS,
    TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_OPAQUE, TAG_COUNTER64,
)

# 标签 -> 展示用的类型名（MIB 查询页要告诉现场这条 OID 是什么类型）
TYPE_NAMES = {
    TAG_INTEGER: "Integer",
    TAG_OCTET_STRING: "OctetString",
    TAG_NULL: "Null",
    TAG_OID: "OID",
    TAG_IPADDRESS: "IpAddress",
    TAG_COUNTER32: "Counter32",
    TAG_GAUGE32: "Gauge32",
    TAG_TIMETICKS: "TimeTicks",
    TAG_OPAQUE: "Opaque",
    TAG_COUNTER64: "Counter64",
    TAG_NO_SUCH_OBJECT: "NoSuchObject",
    TAG_NO_SUCH_INSTANCE: "NoSuchInstance",
    TAG_END_OF_MIB_VIEW: "EndOfMibView",
}


def type_name(tag: int) -> str:
    """标签对应的类型名，未知标签按十六进制回显。"""
    return TYPE_NAMES.get(tag) or ("Tag 0x%02X" % tag)


class SnmpError(Exception):
    """SNMP 协议层错误（报文异常、设备返回错误状态等）。"""


class SnmpTimeout(SnmpError):
    """设备无响应。"""


# ---------------------------------------------------------------------------
# BER 基础编解码
# ---------------------------------------------------------------------------

def _enc_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _enc_length(len(payload)) + payload


def enc_int(value: int) -> bytes:
    """有符号 INTEGER。"""
    length = 1
    while not (-(1 << (8 * length - 1)) <= value < (1 << (8 * length - 1))):
        length += 1
    return tlv(TAG_INTEGER, value.to_bytes(length, "big", signed=True))


def enc_uint(value: int) -> bytes:
    """无符号整数（Counter32 / Gauge32 / TimeTicks 都用 INTEGER 编码）。"""
    if value < 0:
        raise SnmpError("无符号整数不能为负数：%s" % value)
    body = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b"\x00"
    if body[0] & 0x80:            # 最高位为 1 时要补一个 0 字节，避免被当成负数
        body = b"\x00" + body
    return tlv(TAG_INTEGER, body)


def enc_bytes(value: bytes) -> bytes:
    return tlv(TAG_OCTET_STRING, value)


def enc_null() -> bytes:
    return tlv(TAG_NULL, b"")


def enc_oid(oid) -> bytes:
    """把 "1.3.6.1.2.1" 这样的字符串编码成 BER OID。"""
    return tlv(TAG_OID, _oid_body(parse_oid(oid)))


def _oid_body(parts) -> bytes:
    if len(parts) < 2:
        raise SnmpError("OID 至少需要两段：%s" % ".".join(str(p) for p in parts))
    if not 0 <= parts[0] <= 2 or not 0 <= parts[1] <= 39:
        raise SnmpError("OID 前两段不合法：%s.%s" % (parts[0], parts[1]))
    body = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        if part < 0:
            raise SnmpError("OID 段不能为负数：%s" % part)
        chunk = bytearray([part & 0x7F])
        part >>= 7
        while part:
            chunk.insert(0, (part & 0x7F) | 0x80)
            part >>= 7
        body += chunk
    return bytes(body)


def parse_oid(oid) -> "list[int]":
    """把 OID 归一化成整数列表。"""
    if isinstance(oid, (list, tuple)):
        return [int(p) for p in oid]
    text = str(oid).strip()
    if text.startswith("."):
        text = text[1:]
    if not text:
        raise SnmpError("OID 不能为空")
    try:
        return [int(p) for p in text.split(".")]
    except ValueError:
        raise SnmpError("OID 格式不正确：%s" % oid)


def format_oid(parts) -> str:
    return ".".join(str(p) for p in parts)


def _read_tlv(data: bytes, pos: int):
    """读出一个 TLV，返回 (tag, payload, 下一个位置)。"""
    if pos + 2 > len(data):
        raise SnmpError("报文被截断")
    tag = data[pos]
    first = data[pos + 1]
    pos += 2
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or pos + count > len(data):
            raise SnmpError("报文长度字段不合法")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    else:
        length = first
    end = pos + length
    if end > len(data):
        raise SnmpError("报文长度超出实际数据")
    return tag, data[pos:end], end


def _dec_oid(body: bytes) -> str:
    if not body:
        raise SnmpError("空 OID")
    first = body[0]
    parts = [first // 40, first % 40]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return format_oid(parts)


def decode_value(tag: int, body: bytes):
    """把 VarBind 的值部分解析成 Python 原生类型。

    取值失败（noSuchObject 等）返回 None，由调用方决定怎么展示。
    """
    if tag in MISSING_TAGS:
        return None
    if tag == TAG_INTEGER:
        return int.from_bytes(body, "big", signed=True) if body else 0
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS):
        return int.from_bytes(body, "big") if body else 0
    if tag == TAG_COUNTER64:
        return int.from_bytes(body, "big") if body else 0
    if tag == TAG_OCTET_STRING:
        return body
    if tag == TAG_OID:
        return _dec_oid(body)
    if tag == TAG_IPADDRESS:
        return ".".join(str(b) for b in body) if len(body) == 4 else body.hex()
    if tag == TAG_NULL:
        return None
    if tag == TAG_OPAQUE:
        return body
    return body


class _Cursor:
    """顺序读取一段 BER 数据的游标。"""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def tlv(self):
        tag, payload, self.pos = _read_tlv(self.data, self.pos)
        return tag, payload

    def expect(self, want: int) -> bytes:
        tag, payload = self.tlv()
        if tag != want:
            raise SnmpError("期望标签 0x%02X，实际 0x%02X" % (want, tag))
        return payload

    def eof(self) -> bool:
        return self.pos >= len(self.data)


# ---------------------------------------------------------------------------
# PDU 编解码
# ---------------------------------------------------------------------------

def _enc_varbinds(pairs) -> bytes:
    """pairs 为 (oid, 已编码好的值 TLV) 序列。"""
    body = b"".join(tlv(TAG_SEQUENCE, enc_oid(oid) + value) for oid, value in pairs)
    return tlv(TAG_SEQUENCE, body)


def _enc_pdu(pdu_tag: int, request_id: int, error_status: int,
             error_index: int, varbinds: bytes) -> bytes:
    return tlv(pdu_tag, enc_int(request_id) + enc_int(error_status) +
               enc_int(error_index) + varbinds)


def _parse_pdu(body: bytes):
    """返回 (pdu 内层标签, request_id, error_status, error_index, [(oid, value_tag, value_body)])。

    GetBulk 响应里 error_status / error_index 恒为 0，只有取值请求才需要看。
    """
    cur = _Cursor(body)
    request_id = int.from_bytes(cur.expect(TAG_INTEGER), "big", signed=True)
    error_status = int.from_bytes(cur.expect(TAG_INTEGER), "big", signed=True)
    error_index = int.from_bytes(cur.expect(TAG_INTEGER), "big", signed=True)
    binds = []
    vbs = _Cursor(cur.expect(TAG_SEQUENCE))
    while not vbs.eof():
        item = _Cursor(vbs.expect(TAG_SEQUENCE))
        name = _dec_oid(item.expect(TAG_OID))
        value_tag, value_body = item.tlv()
        binds.append((name, value_tag, value_body))
    return request_id, error_status, error_index, binds


# ---------------------------------------------------------------------------
# v1 / v2c 报文
# ---------------------------------------------------------------------------

_VERSION_V1 = 0
_VERSION_V2C = 1
_VERSION_V3 = 3


def _enc_community_msg(version: int, community: bytes, pdu: bytes) -> bytes:
    return tlv(TAG_SEQUENCE, enc_int(version) + enc_bytes(community) + pdu)


def _parse_community_msg(data: bytes):
    root = _Cursor(_Cursor(data).expect(TAG_SEQUENCE))
    version = int.from_bytes(root.expect(TAG_INTEGER), "big", signed=True)
    community = root.expect(TAG_OCTET_STRING)
    pdu_tag, pdu_body = root.tlv()
    return version, community, pdu_tag, pdu_body


# ---------------------------------------------------------------------------
# v3 / USM 报文
# ---------------------------------------------------------------------------

MSGF_AUTH = 0x01
MSGF_PRIV = 0x02
MSGF_REPORTABLE = 0x04

_AUTH_PARAM_LEN = 12
_MAX_MSG_SIZE = 65507


def _build_v3(engine_id: bytes, boots: int, engine_time: int, user: bytes,
              scoped: bytes, msg_id: int, auth: bool, priv: bool,
              priv_key_bytes: bytes, priv_algo: str, salt: bytes,
              reportable: bool):
    """组装一条 v3 请求报文，返回 (报文, auth 字段在报文中的偏移)。"""
    if priv and not auth:
        raise SnmpError("SNMPv3 加密必须同时启用认证")

    priv_params = b""
    if priv:
        stamp = boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big")
        if priv_algo == "aes":
            # RFC 3826：IV = boots || time || salt
            scoped = aes_cfb128(priv_key_bytes[:16], stamp + salt, scoped)
        elif priv_algo == "des":
            # RFC 3414：IV = boots || time，salt 前置到明文里
            block = salt + scoped
            if len(block) % 8:                       # DES 要求 8 字节对齐，补零即可
                block += b"\x00" * (8 - len(block) % 8)
            scoped = des_cbc_encrypt(priv_key_bytes[:8], stamp, block)
        else:
            raise SnmpError("不支持的加密算法：%s" % priv_algo)
        priv_params = salt

    flags = 0
    if auth:
        flags |= MSGF_AUTH
    if priv:
        flags |= MSGF_PRIV
    if reportable:
        flags |= MSGF_REPORTABLE

    usm_prefix = (enc_bytes(engine_id) + enc_int(boots) + enc_int(engine_time) +
                  enc_bytes(user))
    usm_auth = b"\x00" * _AUTH_PARAM_LEN if auth else b""
    usm_body = usm_prefix + enc_bytes(usm_auth) + enc_bytes(priv_params)
    usm = tlv(TAG_SEQUENCE, usm_body)
    header = tlv(TAG_SEQUENCE, enc_int(msg_id) + enc_int(_MAX_MSG_SIZE) +
                 enc_bytes(bytes([flags])) + enc_int(3))
    usm_field = enc_bytes(usm)
    scoped_data = tlv(TAG_OCTET_STRING, scoped) if priv else scoped

    body = enc_int(_VERSION_V3) + header + usm_field + scoped_data
    msg = tlv(TAG_SEQUENCE, body)

    if not auth:
        return msg, None

    # 逐层算出 auth 字段内容的绝对偏移：
    # 报文外层 -> 版本 -> 头部数据 -> usm 的 OCTET STRING -> usm 的 SEQUENCE -> 前缀
    body_start = 1 + len(_enc_length(len(body)))
    usm_seq_start = body_start + 3 + len(header) + (len(usm_field) - len(usm))
    usm_body_start = usm_seq_start + 1 + len(_enc_length(len(usm_body)))
    return msg, (usm_body_start + len(usm_prefix) + 1 +
                 len(_enc_length(len(usm_auth))))


def _parse_v3(data: bytes):
    """解析一条 v3 报文，返回 dict。"""
    outer = _Cursor(data)
    outer_body = outer.expect(TAG_SEQUENCE)
    base = outer.pos - len(outer_body)          # 外层 SEQUENCE 内容在报文中的绝对起点
    root = _Cursor(outer_body)
    version = int.from_bytes(root.expect(TAG_INTEGER), "big", signed=True)
    if version != _VERSION_V3:
        raise SnmpError("不是 SNMPv3 报文（version=%s）" % version)

    hdr = _Cursor(root.expect(TAG_SEQUENCE))
    msg_id = int.from_bytes(hdr.expect(TAG_INTEGER), "big", signed=True)
    hdr.expect(TAG_INTEGER)                       # msgMaxSize
    flags = hdr.expect(TAG_OCTET_STRING)
    hdr.expect(TAG_INTEGER)                       # msgSecurityModel
    flags = flags[0] if flags else 0

    usm_raw = root.expect(TAG_OCTET_STRING)
    # usm 的 SEQUENCE 内容在整个报文中的起点（跳过 OCTET STRING 与 SEQUENCE 的标签+长度）
    usm_start = base + root.pos - len(usm_raw) + 1 + len(_enc_length(len(usm_raw)))
    usm = _Cursor(_Cursor(usm_raw).expect(TAG_SEQUENCE))
    engine_id = usm.expect(TAG_OCTET_STRING)
    boots = int.from_bytes(usm.expect(TAG_INTEGER), "big", signed=True)
    engine_time = int.from_bytes(usm.expect(TAG_INTEGER), "big", signed=True)
    user = usm.expect(TAG_OCTET_STRING)
    auth_params = usm.expect(TAG_OCTET_STRING)
    auth_offset = usm_start + usm.pos - len(auth_params)
    priv_params = usm.expect(TAG_OCTET_STRING)

    scoped_tag, scoped_body = root.tlv()
    return {
        "msg_id": msg_id, "flags": flags, "engine_id": engine_id,
        "boots": boots, "engine_time": engine_time, "user": user,
        "auth_params": auth_params, "auth_offset": auth_offset,
        "priv_params": priv_params, "scoped_tag": scoped_tag,
        "scoped_body": scoped_body, "raw": data,
    }


# usmStats 报告 OID -> 排障提示（设备返回 Report 时基本就是这些原因）
_REPORT_HINTS = {
    "1.3.6.1.6.3.15.1.1.1.0": "设备不支持该安全级别（检查是否该用 authPriv / authNoPriv）",
    "1.3.6.1.6.3.15.1.1.2.0": "消息不在时间窗口内（设备刚重启或时钟不同步）",
    "1.3.6.1.6.3.15.1.1.3.0": "设备上没有该用户名（检查 v3 用户名）",
    "1.3.6.1.6.3.15.1.1.4.0": "设备未找到该引擎 ID（引擎发现失败）",
    "1.3.6.1.6.3.15.1.1.5.0": "认证口令错误（检查认证算法与口令）",
    "1.3.6.1.6.3.15.1.1.6.0": "解密失败（检查加密算法与口令，或设备不支持该算法）",
}


def _report_error(oid) -> SnmpError:
    hint = _REPORT_HINTS.get(format_oid(parse_oid(oid)) if not isinstance(oid, str) else oid)
    if hint is None:
        hint = "设备返回 Report：%s" % oid
    return SnmpError(hint)


TIME_WINDOW_OID = "1.3.6.1.6.3.15.1.1.2.0"

_STATUS_TEXT = {
    0: "成功",
    1: "响应报文过大（tooBig），请减少单次取值数量",
    2: "设备没有该 OID（noSuchName），可能不支持此 MIB",
    3: "值设置不合法（badValue）",
    4: "只读（readOnly）",
    5: "设备返回通用错误（genErr）",
}


def _err_text(status: int, index: int = 0) -> str:
    text = _STATUS_TEXT.get(status, "设备返回错误状态 %s" % status)
    if index:
        text += "（第 %s 个绑定）" % index
    return text


# ---------------------------------------------------------------------------
# SNMPv3 引擎发现缓存
#
# v3 的每条报文都要带权威引擎的 engineID / 启动次数 / 运行秒数，为此先发一条
# 匿名探测报文把这三样拿回来，按 (地址, 端口, 用户名) 缓存，后续报文用本地
# 单调时钟推算 engineTime。
# ---------------------------------------------------------------------------

_ENGINE_CACHE: "dict[tuple, dict]" = {}
_ENGINE_LOCK = threading.Lock()


def clear_engine_cache(host=None, port=None, username=None):
    """清空（或定向失效）引擎缓存，改完设备凭据后调用。"""
    with _ENGINE_LOCK:
        if host is None:
            _ENGINE_CACHE.clear()
            return
        for key in [k for k in _ENGINE_CACHE if k[0] == host and (port is None or k[1] == port)
                    and (username is None or k[2] == username)]:
            _ENGINE_CACHE.pop(key, None)


class SnmpClient:
    """一次采集任务复用一个实例。

    典型用法::

        cli = SnmpClient("10.0.0.1", community="public")
        values = cli.get(["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"])

    :meth:`get` 返回 ``{OID 字符串: 值}``；设备没有的 OID 值为 ``None``。
    异常统一抛 :class:`SnmpError` / :class:`SnmpTimeout`。
    """

    def __init__(self, host, port=161, version="2c", community="public",
                 username="", auth_algo="md5", auth_password="",
                 priv_algo="aes", priv_password="", timeout=3.0, retries=1,
                 context_name="", max_repetitions=25):
        self.host = host
        self.port = int(port or 161)
        self.version = str(version or "2c").lower()
        if self.version in ("v1", "1"):
            self.version = "1"
        elif self.version in ("v2", "v2c", "2", "2c"):
            self.version = "2c"
        elif self.version in ("v3", "3"):
            self.version = "3"
        else:
            raise SnmpError("不支持的 SNMP 版本：%s" % version)

        self.community = _as_bytes(community)
        self.username = _as_bytes(username)
        self.auth_algo = (auth_algo or "md5").lower()
        self.auth_password = auth_password or ""
        self.priv_algo = (priv_algo or "aes").lower()
        self.priv_password = priv_password or ""
        self.context_name = _as_bytes(context_name)
        self.timeout = float(timeout or 3.0)
        self.retries = max(0, int(retries))
        self.max_repetitions = max(1, int(max_repetitions or 25))

        self._salt = random.getrandbits(63)
        self._msg_id = random.randint(1, 0x3FFFFFFF)

        self._priv_enabled = self.version == "3" and bool(self.priv_password)
        self._auth_enabled = self.version == "3" and (bool(self.auth_password) or self._priv_enabled)
        if self.version == "3":
            if not self.username:
                raise SnmpError("SNMPv3 必须填写用户名")
            if self._priv_enabled and not self.auth_password:
                raise SnmpError("SNMPv3 启用加密时必须同时填写认证口令")
            if self.auth_algo not in ("md5", "sha"):
                raise SnmpError("不支持的认证算法：%s" % auth_algo)
            if self.priv_algo not in ("aes", "des"):
                raise SnmpError("不支持的加密算法：%s" % priv_algo)

    # ------------------------------------------------------------------
    # 底层收发
    # ------------------------------------------------------------------

    def _next_msg_id(self) -> int:
        self._msg_id = (self._msg_id + 1) & 0x3FFFFFFF or 1
        return self._msg_id

    def _next_salt(self) -> bytes:
        self._salt = (self._salt + 1) & 0xFFFFFFFFFFFFFFFF
        return self._salt.to_bytes(8, "big")

    def _send_raw(self, payload: bytes) -> bytes:
        last = None
        for _ in range(self.retries + 1):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            try:
                sock.sendto(payload, (self.host, self.port))
                return sock.recvfrom(65535)[0]
            except socket.timeout:
                last = SnmpTimeout("设备 %s:%s 无响应（超时 %.1fs）"
                                   % (self.host, self.port, self.timeout))
            except (ConnectionResetError, ConnectionRefusedError) as exc:
                # Windows 上向未监听端口发 UDP 会因 ICMP 端口不可达收到 WSAECONNRESET。
                # 对监控来说这等同于「设备不通」，统一按超时处理，便于上层判离线。
                last = SnmpTimeout("设备 %s:%s 不可达（%s）" % (self.host, self.port, exc))
            except OSError as exc:
                last = SnmpError("访问 %s:%s 失败：%s" % (self.host, self.port, exc))
                break
            finally:
                sock.close()
        raise last

    # ------------------------------------------------------------------
    # v1 / v2c
    # ------------------------------------------------------------------

    def _exchange_v12(self, pdu_tag: int, varbinds: bytes,
                      error_status: int = 0, error_index: int = 0):
        version = _VERSION_V2C if self.version == "2c" else _VERSION_V1
        request_id = random.randint(1, 0x7FFFFFFF)
        pdu = _enc_pdu(pdu_tag, request_id, error_status, error_index, varbinds)
        reply = self._send_raw(_enc_community_msg(version, self.community, pdu))
        try:
            _ver, _comm, resp_tag, resp_body = _parse_community_msg(reply)
        except SnmpError as exc:
            raise SnmpError("设备 %s 返回的报文无法解析：%s" % (self.host, exc))
        if resp_tag != PDU_RESPONSE:
            raise SnmpError("设备 %s 返回了非响应 PDU（0x%02X）" % (self.host, resp_tag))
        rid, err_status, err_index, binds = _parse_pdu(resp_body)
        if rid != request_id:
            raise SnmpError("设备 %s 响应的请求号不匹配" % self.host)
        if pdu_tag != PDU_GETBULK and err_status:
            raise SnmpError(_err_text(err_status, err_index))
        return binds

    # ------------------------------------------------------------------
    # v3 / USM
    # ------------------------------------------------------------------

    def _discover(self) -> dict:
        """匿名探测报文：设备会用 Report 把权威引擎信息回给我们。"""
        pdu = _enc_pdu(PDU_GET, random.randint(1, 0x7FFFFFFF), 0, 0, _enc_varbinds([]))
        scoped = tlv(TAG_SEQUENCE, enc_bytes(b"") + enc_bytes(b"") + pdu)
        probe, _ = _build_v3(b"", 0, 0, b"", scoped, self._next_msg_id(),
                             False, False, b"", self.priv_algo, b"", True)
        info = _parse_v3(self._send_raw(probe))
        if not info["engine_id"]:
            raise SnmpError("设备 %s 未返回引擎 ID，无法进行 SNMPv3 通信" % self.host)
        return info

    def _ensure_engine(self, force: bool = False) -> dict:
        key = (self.host, self.port, self.username)
        if not force:
            with _ENGINE_LOCK:
                entry = _ENGINE_CACHE.get(key)
            if entry is not None:
                return entry
        info = self._discover()
        entry = {"engine_id": info["engine_id"], "boots": info["boots"],
                 "time": info["engine_time"], "synced": time.monotonic()}
        with _ENGINE_LOCK:
            _ENGINE_CACHE[key] = entry
        return entry

    def _exchange_v3(self, pdu_tag: int, varbinds: bytes, error_status: int = 0,
                     error_index: int = 0, allow_retry: bool = True):
        entry = self._ensure_engine()
        engine_id = entry["engine_id"]
        engine_time = entry["time"] + int(time.monotonic() - entry["synced"])

        auth_bytes = auth_key(self.auth_password, engine_id, self.auth_algo) if self._auth_enabled else b""
        priv_bytes = priv_key(self.priv_password, engine_id, self.auth_algo) if self._priv_enabled else b""

        request_id = random.randint(1, 0x7FFFFFFF)
        pdu = _enc_pdu(pdu_tag, request_id, error_status, error_index, varbinds)
        scoped = tlv(TAG_SEQUENCE, enc_bytes(engine_id) + enc_bytes(self.context_name) + pdu)
        msg, auth_offset = _build_v3(engine_id, entry["boots"], engine_time, self.username,
                                     scoped, self._next_msg_id(), self._auth_enabled,
                                     self._priv_enabled, priv_bytes, self.priv_algo,
                                     self._next_salt(), True)
        if auth_offset is not None:
            digest = auth_digest(auth_bytes, msg, self.auth_algo)
            msg = msg[:auth_offset] + digest + msg[auth_offset + len(digest):]

        try:
            info = _parse_v3(self._send_raw(msg))
        except SnmpError as exc:
            raise SnmpError("设备 %s 返回的 v3 报文无法解析：%s" % (self.host, exc))

        if self._auth_enabled and info["auth_params"]:
            # 校验响应时要把报文里的认证字段先清零再算 HMAC
            start, size = info["auth_offset"], len(info["auth_params"])
            raw = info["raw"]
            stripped = raw[:start] + b"\x00" * size + raw[start + size:]
            if auth_digest(auth_bytes, stripped, self.auth_algo) != info["auth_params"]:
                raise SnmpError("设备 %s 响应的认证校验失败（请检查认证算法与口令）" % self.host)

        payload = info["scoped_body"]
        if info["flags"] & MSGF_PRIV:
            stamp = info["boots"].to_bytes(4, "big") + info["engine_time"].to_bytes(4, "big")
            if self.priv_algo == "aes":
                payload = aes_cfb128(priv_bytes[:16], stamp + info["priv_params"], payload, decrypt=True)
            elif self.priv_algo == "des":
                # 解密后前 8 字节是 salt，尾部可能补过 0，BER 解析会自动忽略
                payload = des_cbc_decrypt(priv_bytes[:8], stamp, payload)[8:]
            else:
                raise SnmpError("不支持的加密算法：%s" % self.priv_algo)
        else:
            # 明文 scopedPDU：把外层 SEQUENCE 的标签与长度补回来，方便统一解析
            payload = tlv(info["scoped_tag"], payload)

        try:
            cur = _Cursor(_Cursor(payload).expect(TAG_SEQUENCE))
            cur.expect(TAG_OCTET_STRING)        # contextEngineID
            cur.expect(TAG_OCTET_STRING)        # contextName
            resp_tag, resp_body = cur.tlv()
        except SnmpError as exc:
            raise SnmpError("设备 %s 返回的数据无法解析：%s（若已启用加密，请核对加密算法与口令）"
                            % (self.host, exc))

        if resp_tag == PDU_TRAP_V2:
            raise SnmpError("设备 %s 返回了 Trap 报文，地址或端口可能配错了" % self.host)

        if resp_tag == PDU_REPORT:
            _rid, _st, _ix, binds = _parse_pdu(resp_body)
            oid = binds[0][0] if binds else ""
            if oid == TIME_WINDOW_OID and allow_retry:
                # 时间窗口不同步：重新发现一次引擎信息再重试
                clear_engine_cache(self.host, self.port, self.username)
                self._ensure_engine(force=True)
                return self._exchange_v3(pdu_tag, varbinds, error_status,
                                         error_index, allow_retry=False)
            raise _report_error(oid)

        if resp_tag != PDU_RESPONSE:
            raise SnmpError("设备 %s 返回了非响应 PDU（0x%02X）" % (self.host, resp_tag))
        rid, err_status, err_index, binds = _parse_pdu(resp_body)
        if rid != request_id:
            raise SnmpError("设备 %s 响应的请求号不匹配" % self.host)
        if pdu_tag != PDU_GETBULK and err_status:
            raise SnmpError(_err_text(err_status, err_index))
        return binds

    # ------------------------------------------------------------------
    # 对外接口
    # ------------------------------------------------------------------

    def _exchange(self, pdu_tag: int, varbinds: bytes, error_status: int = 0,
                  error_index: int = 0):
        if self.version == "3":
            return self._exchange_v3(pdu_tag, varbinds, error_status, error_index)
        return self._exchange_v12(pdu_tag, varbinds, error_status, error_index)

    def get(self, oids) -> dict:
        """批量取值，返回 ``{oid: value}``；设备没有的 OID 值为 None。"""
        wanted = [format_oid(parse_oid(o)) for o in oids]
        if not wanted:
            return {}
        binds = self._exchange(PDU_GET, _enc_varbinds([(o, enc_null()) for o in wanted]))
        got = {name: decode_value(tag, body) for name, tag, body in binds}
        return {oid: got.get(oid) for oid in wanted}

    def get_next(self, oids):
        """GetNext，返回 ``[(oid, value)]``。"""
        binds = self._exchange(PDU_GETNEXT,
                               _enc_varbinds([(format_oid(parse_oid(o)), enc_null()) for o in oids]))
        return [(name, decode_value(tag, body)) for name, tag, body in binds]

    def get_bulk(self, oids, max_repetitions: int = None):
        """GetBulk，返回 ``[(oid, value)]``。v1 自动退化为 GetNext。"""
        if self.version == "1":
            return self.get_next(oids)
        reps = int(max_repetitions or self.max_repetitions)
        binds = self._exchange(PDU_GETBULK,
                               _enc_varbinds([(format_oid(parse_oid(o)), enc_null()) for o in oids]),
                               error_status=0, error_index=reps)
        return [(name, decode_value(tag, body)) for name, tag, body in binds]

    def _walk_binds(self, base_oid, max_rows: int = 2000):
        """遍历 base_oid 子树，返回未解码的 ``[(oid, tag, body)]``。"""
        prefix = format_oid(parse_oid(base_oid))
        rows = []
        seen = set()
        current = prefix
        while len(rows) < max_rows:
            if self.version == "1":
                binds = self._exchange(PDU_GETNEXT,
                                       _enc_varbinds([(current, enc_null())]))
            else:
                binds = self._exchange(PDU_GETBULK,
                                       _enc_varbinds([(current, enc_null())]),
                                       error_status=0, error_index=int(self.max_repetitions))
            progressed = False
            for name, tag, body in binds:
                if not name.startswith(prefix + "."):
                    return rows                      # 走出子树，遍历结束
                if tag in MISSING_TAGS or name in seen:
                    return rows
                seen.add(name)
                rows.append((name, tag, body))
                current = name
                progressed = True
                if len(rows) >= max_rows:
                    break
            if not progressed:
                return rows
        return rows

    def walk(self, base_oid, max_rows: int = 2000):
        """按字典序遍历 base_oid 子树，返回 ``[(oid, value)]``（已按字典序）。"""
        return [(name, decode_value(tag, body))
                for name, tag, body in self._walk_binds(base_oid, max_rows)]

    def walk_typed(self, base_oid, max_rows: int = 2000):
        """遍历 base_oid 子树，返回 ``[(oid, value, 类型名)]``，供 MIB 查询页展示。"""
        return [(name, decode_value(tag, body), type_name(tag))
                for name, tag, body in self._walk_binds(base_oid, max_rows)]

    def probe(self) -> dict:
        """连通性与凭据自检，返回设备的基本标识信息。"""
        return self.get((OID_SYS_DESCR, OID_SYS_OBJECT_ID, OID_SYS_UPTIME,
                         OID_SYS_NAME, OID_SYS_LOCATION))


def _as_bytes(value) -> bytes:
    if value is None:
        return b""
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"

# ENTITY-MIB（设备实体表）：各品牌通用，用来识别厂商 / 型号 / 序列号
OID_ENT_PHYS_SERIAL_NUM = "1.3.6.1.2.1.47.1.1.1.1.11"
OID_ENT_PHYS_MFG_NAME = "1.3.6.1.2.1.47.1.1.1.1.12"
OID_ENT_PHYS_MODEL_NAME = "1.3.6.1.2.1.47.1.1.1.1.13"

