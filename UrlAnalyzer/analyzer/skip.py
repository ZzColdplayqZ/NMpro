"""跳过过滤名单：命中的设备（IP / MAC / 网段）或用户不做判定、不进导出结果。

优先级高于黑白名单：先看跳过名单，命中就整条忽略，连统计里的违规都不算。
用户名按名称完全匹配、不区分大小写；MAC 忽略分隔符写法（: 与 - 等价）。
"""

from __future__ import annotations

import ipaddress
import re

from .parser import Record

IP = "ip"
MAC = "mac"
CIDR = "cidr"
USER = "user"

SKIP_TYPES = (IP, MAC, CIDR, USER)
SKIP_TYPE_LABELS = {IP: "单个 IP", MAC: "单个 MAC", CIDR: "IP 网段", USER: "用户名"}

_MAC_RE = re.compile(r"[0-9a-f]{2}(?:-[0-9a-f]{2}){5}")
_SPLIT_RE = re.compile(r"[\s,;，；、]+")
_SPLIT_USER_RE = re.compile(r"[\r\n,;，；、]+")

# 批量导入时表格里可能写的类型写法
_TYPE_ALIASES = {
    "ip": IP, "ip地址": IP, "单个ip": IP,
    "mac": MAC, "mac地址": MAC, "单个mac": MAC,
    "网段": CIDR, "ip网段": CIDR, "cidr": CIDR, "子网": CIDR,
    "用户": USER, "用户名": USER, "user": USER, "username": USER,
}


class SkipError(ValueError):
    """内容格式不合法（例如 10.20.1.999）。"""


def normalize_mac(text: str) -> str:
    """把 MAC 统一成 ``aa-bb-cc-dd-ee-ff``；不合法返回空串。"""
    mac = (text or "").strip().lower().replace(":", "-").replace(".", "-")
    return mac if _MAC_RE.fullmatch(mac) else ""


def normalize(kind: str, value: str) -> str:
    """把一条内容归一化；不合法时抛 :class:`SkipError`。"""
    text = (value or "").strip()
    if not text:
        raise SkipError("内容不能为空")
    if kind == IP:
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            raise SkipError(f"「{text}」不是有效的 IP 地址") from None
    if kind == CIDR:
        source = text if "/" in text else text + "/32"
        try:
            return str(ipaddress.ip_network(source, strict=False))
        except ValueError:
            raise SkipError(f"「{text}」不是有效的网段，例如 10.20.109.0/24") from None
    if kind == MAC:
        mac = normalize_mac(text)
        if not mac:
            raise SkipError(f"「{text}」不是有效的 MAC 地址，例如 bc-22-47-7e-65-cf")
        return mac
    if kind == USER:
        return text.lower()
    raise SkipError(f"未知的名单类型：{kind}")


def type_from_label(text: str) -> str | None:
    """识别表格里的类型写法（单个 IP / 网段 / 用户名(UserName) …），认不出返回 None。"""
    key = str(text or "").strip().lower().replace(" ", "").replace("_", "")
    key = re.sub(r"[（(].*?[)）]", "", key)
    return _TYPE_ALIASES.get(key)


def parse_values(kind: str, text: str) -> tuple[list[str], list[str]]:
    """把一次粘贴的多个内容拆开并归一化，返回 (合法值, 错误提示)。"""
    pattern = _SPLIT_USER_RE if kind == USER else _SPLIT_RE
    values: list[str] = []
    errors: list[str] = []
    for token in pattern.split(text or ""):
        token = token.strip()
        if not token:
            continue
        try:
            value = normalize(kind, token)
        except SkipError as exc:
            errors.append(str(exc))
            continue
        if value not in values:
            values.append(value)
    return values, errors


def _enabled(entry: dict) -> bool:
    value = entry.get("enabled", True)
    return value not in (False, 0, "0", "false", "False", "no", "off")


class SkipList:
    """按配置的跳过名单快速判断一条记录是否被忽略。"""

    def __init__(self, entries: list[dict] | None = None) -> None:
        self.ips: set[str] = set()
        self.macs: set[str] = set()
        self.users: set[str] = set()
        self.networks: list[ipaddress._BaseNetwork] = []
        self.total = 0
        for item in entries or []:
            if not isinstance(item, dict) or not _enabled(item):
                continue
            kind = str(item.get("type", "")).strip().lower()
            if kind not in SKIP_TYPES:
                continue
            try:
                value = normalize(kind, str(item.get("value", "")))
            except SkipError:
                continue
            self.total += 1
            if kind == IP:
                self.ips.add(value)
            elif kind == MAC:
                self.macs.add(value)
            elif kind == USER:
                self.users.add(value)
            else:
                self.networks.append(ipaddress.ip_network(value, strict=False))

    def __len__(self) -> int:
        return self.total

    def match(self, record: Record) -> str:
        """命中返回类型（``ip`` / ``mac`` / ``cidr`` / ``user``），否则空串。"""
        if self.ips or self.networks:
            address = self._address(record.src_ip)
            if record.src_ip.strip() and record.src_ip.strip() in self.ips:
                return IP
            if address is not None:
                for network in self.networks:
                    if address.version == network.version and address in network:
                        return CIDR
        if self.macs:
            mac = normalize_mac(record.src_mac)
            if mac and mac in self.macs:
                return MAC
        if self.users:
            user = record.user_name.strip().lower()
            if user and user in self.users:
                return USER
        return ""

    @staticmethod
    def _address(text: str):
        try:
            return ipaddress.ip_address((text or "").strip())
        except ValueError:
            return None
