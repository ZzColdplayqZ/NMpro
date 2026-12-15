"""H3C 防火墙 URL 过滤日志（UFLT）解析。

原始报文示例（单行）::

    <190> Nov 18 14:57:46 2026 FW2-21F %%10 VsysId:1 UFLT/6/UFLT_MATCH_IPV4_LOG: \
    Protocol(1001)=TCP;Application(1002)=https;UserName(1113)=zhanglei; \
    SrcMacAddr(1021)=bc-22-47-7e-65-cf;SrcIPAddr(1003)=10.20.100.71;...; \
    URL(1093)=api.raysync.cloud;VistTime(1114)=1794985066;Action(1053)=Drop;

解析只做取字段与归一化，判定交给 matcher。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

# <190>
PRI_RE = re.compile(r"^\s*<\d{1,3}>")

# Nov 18 14:57:46 2026  /  Nov 18 14:57:46
H3C_TS_RE = re.compile(
    r"^\s*([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\s+(\d{4}))?"
)

# 2026-11-18T14:57:46.123+08:00
ISO_TS_RE = re.compile(
    r"^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)

# Name(1093)=value;
KV_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]*)\s*\((\d+)\)\s*=\s*([^;]*)")

# 编号 -> 内部字段名
FIELD_MAP = {
    "1001": "protocol",
    "1002": "application",
    "1003": "src_ip",
    "1004": "src_port",
    "1005": "nat_src_ip",
    "1006": "nat_src_port",
    "1007": "dst_ip",
    "1008": "dst_port",
    "1010": "nat_dst_port",
    "1021": "src_mac",
    "1025": "src_zone",
    "1035": "dst_zone",
    "1053": "action",
    "1079": "policy_name",
    "1093": "url",
    "1094": "url_category",
    "1110": "client",
    "1113": "user_name",
    "1114": "visit_time",
    "1128": "url_parent_category",
}

# 字段名兜底（编号变动时仍能取到值）
NAME_MAP = {
    "Protocol": "protocol",
    "Application": "application",
    "UserName": "user_name",
    "SrcMacAddr": "src_mac",
    "SrcIPAddr": "src_ip",
    "SrcPort": "src_port",
    "NATSrcIPAddr": "nat_src_ip",
    "NATSrcPort": "nat_src_port",
    "DstIPAddr": "dst_ip",
    "DstPort": "dst_port",
    "NATDstIPAddr": "nat_dst_ip",
    "NATDstPort": "nat_dst_port",
    "SrcZoneName": "src_zone",
    "DstZoneName": "dst_zone",
    "PolicyName": "policy_name",
    "URLParentCategory": "url_parent_category",
    "URLCategory": "url_category",
    "URL": "url",
    "VistTime": "visit_time",
    "VisitTime": "visit_time",
    "Client": "client",
    "Action": "action",
}

# 不可能是域名的占位值
EMPTY_VALUES = {"", "-", "--", "unknown", "n/a", "none", "null"}

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass(slots=True)
class Record:
    """一条已解析的 URL 访问日志。"""

    user_name: str
    src_mac: str
    src_ip: str
    url_raw: str
    host: str
    url_norm: str
    visit_ts: int | None
    header_time: datetime | None
    action: str
    url_category: str
    policy_name: str
    source: str
    line_no: int

    @property
    def sort_time(self) -> float:
        if self.visit_ts:
            return float(self.visit_ts)
        if self.header_time:
            return self.header_time.timestamp()
        return 0.0

    def time_text(self) -> str:
        if self.visit_ts:
            try:
                return datetime.fromtimestamp(self.visit_ts).strftime("%Y-%m-%d %H:%M:%S")
            except (OverflowError, OSError, ValueError):
                pass
        if self.header_time:
            return self.header_time.strftime("%Y-%m-%d %H:%M:%S")
        return ""


def split_url(value: str) -> tuple[str, str]:
    """拆出 (小写主机名, 去掉查询串/锚点后的展示地址)。

    报文里的 URL 通常只有域名（如 api.raysync.cloud），也可能带路径。
    """
    text = (value or "").strip().strip('"').strip("'").strip()
    if text.lower() in EMPTY_VALUES:
        return "", ""
    raw = text if "://" in text else "http://" + text.lstrip("/")
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return "", text
    if not host:
        return "", text
    path = parts.path or ""
    if path in ("", "/"):
        path = ""
    return host, host + path


def _parse_header_time(line: str) -> datetime | None:
    """取 syslog 头里的设备时间；H3C 会把年份写在时分秒后面。"""
    body = PRI_RE.sub("", line)
    m = H3C_TS_RE.match(body)
    if m:
        mon, day, hh, mm, ss, year = m.groups()
        month = _MONTHS.get(mon)
        if not month:
            return None
        now = datetime.now()
        try:
            return datetime(
                int(year) if year else now.year,
                month, int(day), int(hh), int(mm), int(ss),
            )
        except ValueError:
            return None
    m = ISO_TS_RE.match(body)
    if m:
        text = m.group(1).replace(" ", "T", 1)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(text)
        except ValueError:
            return None
    return None


def _to_int(value: str) -> int | None:
    value = (value or "").strip()
    if not value.isdigit():
        return None
    number = int(value)
    if 946684800 <= number <= 4102444800:  # 2000-01-01 ~ 2100-01-01
        return number
    return None


def parse_line(line: str, source: str = "", line_no: int = 0) -> Record | None:
    """解析一行报文；不是 UFLT 日志或没有 URL 时返回 None。"""
    if not line or "UFLT/" not in line:
        return None

    fields: dict[str, str] = {}
    for name, code, value in KV_RE.findall(line):
        key = FIELD_MAP.get(code) or NAME_MAP.get(name)
        if key and key not in fields:
            fields[key] = value.strip()

    url_raw = fields.get("url", "")
    host, url_norm = split_url(url_raw)
    if not host:
        return None

    return Record(
        user_name=fields.get("user_name", "").strip(),
        src_mac=fields.get("src_mac", "").strip(),
        src_ip=fields.get("src_ip", "").strip(),
        url_raw=url_raw,
        host=host,
        url_norm=url_norm,
        visit_ts=_to_int(fields.get("visit_time", "")),
        header_time=_parse_header_time(line),
        action=fields.get("action", "").strip(),
        url_category=fields.get("url_category", "").strip(),
        policy_name=fields.get("policy_name", "").strip(),
        source=source,
        line_no=line_no,
    )
