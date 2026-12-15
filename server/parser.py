"""H3C 防火墙 URL 过滤日志（syslog）解析。

原始报文示例（单行）：

    <190>Sep 11 14:48:38 2026 FW2-21F %%10 VsysId:1 UFLT/6/UFLT_NOT_MATCH_IPV4_LOG: \
    Protocol(1001)=TCP;Application(1002)=https;UserName(1113)=10.20.100.193; \
    SrcMacAddr(1021)=bc-22-47-7e-65-cf;SrcIPAddr(1003)=10.20.100.193;SrcPort(1004)=64440; \
    ...;URL(1093)=feilian.dcarlife.com;VistTime(1114)=1789109517;Action(1053)=Permit;

解析目标：
1. 拆出 syslog 头（优先级、时间、主机名）；
2. 从正文里按 ``字段名(编号)=值;`` 取键值对；
3. 归一化 MAC 与域名，得到可直接判定的记录。
"""

from __future__ import annotations

import ipaddress
import re
import time
from urllib.parse import urlparse

# 优先级字段：<190>
PRI_RE = re.compile(r"^<(\d{1,3})>")

# RFC3164 时间戳：Sep 11 14:48:38
RFC3164_TS_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+"
)

# RFC5424 / ISO 时间戳：2026-09-11T14:48:38.123+08:00
ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
)

# 键值对：Name(1001)=TCP;
KV_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]*)\s*\((\d+)\)\s*=\s*([^;]*)")

# H3C 日志标识：模块/级别/助记符，例如 VRRP4/6/VRRP_CONFIG_ERROR: 或 UFLT/6/UFLT_MATCH_IPV4_LOG:
LOG_ID_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]*)/(\d{1,2})/([A-Za-z][A-Za-z0-9_]*):")

# 编号 -> 内部字段名
FIELD_MAP: dict[str, str] = {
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

# 字段名 -> 内部字段名（当编号变化时的兜底）
NAME_MAP: dict[str, str] = {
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
_EMPTY_VALUES = {"", "-", "--", "unknown", "n/a", "none"}

_MAC_CLEAN_RE = re.compile(r"[^0-9a-fA-F]")


def normalize_mac(value: str) -> str:
    """把 MAC 统一成小写冒号分隔格式，例如 bc:22:47:7e:65:cf。"""
    if not value:
        return ""
    raw = value.strip()
    hex_only = _MAC_CLEAN_RE.sub("", raw)
    if len(hex_only) == 12:
        hex_only = hex_only.lower()
        return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))
    return raw.lower()


def extract_domain(url: str) -> str:
    """从 URL 或裸域名中抽出主机名（小写）。"""
    if not url:
        return ""
    value = url.strip().strip('"')
    if value.lower() in _EMPTY_VALUES:
        return ""
    candidate = value if "://" in value else "http://" + value
    try:
        host = urlparse(candidate).hostname or ""
    except ValueError:
        return ""
    host = host.strip().lower().rstrip(".")
    if not host or host in _EMPTY_VALUES:
        return ""
    # 过滤掉纯 IP 之外的非法字符
    if re.fullmatch(r"[a-z0-9._\-\[\]:]+", host) is None:
        return ""
    return host


def parse_syslog_header(raw: str) -> dict:
    """拆出 syslog 头信息，返回 message 为剩余正文。"""
    text = raw.strip()
    info: dict = {
        "priority": None,
        "facility": None,
        "severity": None,
        "timestamp": None,
        "host": None,
        "message": text,
    }

    match = PRI_RE.match(text)
    if match:
        priority = int(match.group(1))
        info["priority"] = priority
        info["facility"] = priority // 8
        info["severity"] = priority % 8
        text = text[match.end() :]

    match = ISO_TS_RE.match(text)
    if match:
        info["timestamp"] = match.group(1)
        text = text[match.end() :]
    else:
        match = RFC3164_TS_RE.match(text)
        if match:
            info["timestamp"] = (
                f"{match.group(1)} {match.group(2)} "
                f"{match.group(3)}:{match.group(4)}:{match.group(5)}"
            )
            text = text[match.end() :]

    # 主机名是紧随其后的第一个 token
    if info["timestamp"]:
        tokens = text.split(" ", 1)

        # H3C 常见写法：Sep 11 17:02:54 2026 FW2 %%10...
        # 时间戳后面那个 4 位数字是年份，不是主机名，必须跳过，
        # 否则会把两台防火墙都记成 "2026"，没法区分来源。
        if len(tokens) == 2 and re.fullmatch(r"\d{4}", tokens[0]):
            info["timestamp"] = f"{info['timestamp']} {tokens[0]}"
            text = tokens[1]
            tokens = text.split(" ", 1)

        if len(tokens) == 2 and tokens[0] and "%" not in tokens[0] and "=" not in tokens[0]:
            info["host"] = tokens[0]
            text = tokens[1]

    info["message"] = text.strip()
    return info


def parse_key_values(message: str) -> tuple[dict, dict]:
    """解析 ``名称(编号)=值;`` 键值对，返回 (按名称, 按编号)。"""
    by_name: dict = {}
    by_number: dict = {}
    for match in KV_RE.finditer(message or ""):
        name, number, value = match.group(1), match.group(2), match.group(3).strip()
        by_name[name] = value
        by_number[number] = value
    return by_name, by_number


def _parse_visit_time(value, fallback: float) -> int:
    if value:
        try:
            ts = int(float(value))
            # 合理范围：2001-01-01 ~ 2100 年
            if 978307200 < ts < 4102444800:
                return ts
        except (TypeError, ValueError):
            pass
    return int(fallback)


def build_record(raw: str, now: float | None = None) -> dict:
    """把一条原始 syslog 文本解析成记录字典。"""
    received_at = time.time() if now is None else now
    header = parse_syslog_header(raw)
    by_name, by_number = parse_key_values(header["message"])

    record: dict = {}
    for number, key in FIELD_MAP.items():
        if number in by_number:
            record[key] = by_number[number]
    for name, key in NAME_MAP.items():
        if not record.get(key) and by_name.get(name):
            record[key] = by_name[name]

    record["src_mac"] = normalize_mac(record.get("src_mac", ""))
    record["url"] = (record.get("url") or "").strip()
    record["domain"] = extract_domain(record["url"])
    record["visit_ts"] = _parse_visit_time(record.get("visit_time"), received_at)
    record["received_ts"] = int(received_at)
    record["syslog_host"] = header.get("host") or ""
    record["raw"] = raw
    return record


# 由两段组成的公共后缀（顶级域 + 类别/地区），遇到这些要再多取一段才是真正的“二级域名”
MULTI_PART_SUFFIXES = {
    # 中国
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "bj.cn", "sh.cn", "tj.cn", "cq.cn", "he.cn", "sx.cn", "nm.cn", "ln.cn",
    "jl.cn", "hl.cn", "js.cn", "zj.cn", "ah.cn", "fj.cn", "jx.cn", "sd.cn",
    "ha.cn", "hb.cn", "hn.cn", "gd.cn", "gx.cn", "hi.cn", "sc.cn", "gz.cn",
    "yn.cn", "xz.cn", "sn.cn", "gs.cn", "qh.cn", "nx.cn", "xj.cn", "tw.cn",
    "hk.cn", "mo.cn",
    # 港澳台
    "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk", "idv.hk",
    "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "idv.tw", "club.tw",
    # 日本 / 韩国
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ad.jp", "ed.jp", "gr.jp", "lg.jp",
    "co.kr", "or.kr", "ne.kr", "re.kr", "pe.kr", "go.kr", "mil.kr",
    # 英国
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "ac.uk", "gov.uk", "nhs.uk", "police.uk", "mod.uk",
    # 澳洲 / 新西兰
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "geek.nz", "gen.nz",
    "kiwi.nz", "maori.nz", "school.nz", "health.nz",
    # 东南亚 / 南亚
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg", "per.sg",
    "com.my", "net.my", "org.my", "edu.my", "gov.my",
    "com.ph", "net.ph", "org.ph", "edu.ph", "gov.ph",
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
    "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "nic.in",
    "ac.in", "edu.in", "res.in", "gov.in", "mil.in",
    "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk",
    # 其它常见
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.mx", "com.ar", "com.tr", "com.sa", "com.eg", "com.ua", "com.ru",
    "co.za", "co.il", "co.th", "co.id", "or.id", "ac.id", "go.id", "web.id",
    "com.es", "com.fr", "com.de", "com.it", "com.nl", "com.pl",
}

_IPV4_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def registrable_domain(host: str) -> str:
    """取“二级域名”（可注册域名），用于把同一站点的不同主机名合并在一起。

    p3-webcast.douyinpic.com -> douyinpic.com
    live.douyin.com          -> douyin.com
    www.google.com.cn        -> google.com.cn
    """
    value = (host or "").strip().lower().rstrip(".")
    if not value:
        return ""
    # 直接访问 IP 的情况原样返回，否则会被当成域名截成 "106.158"
    if _IPV4_RE.fullmatch(value):
        return value
    parts = value.split(".")
    if len(parts) <= 2:
        return value
    suffix = ".".join(parts[-2:])
    if suffix in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return suffix


def is_ip_host(host: str) -> bool:
    """是不是直接以 IP 访问的（没有域名），IPv4 / IPv6 都算。"""
    value = (host or "").strip().strip("[]").rstrip(".")
    if not value:
        return False
    if _IPV4_RE.fullmatch(value):
        return True
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def extract_log_id(message: str) -> tuple[str, str, str]:
    """从 H3C 日志正文里取出 (模块, 级别, 助记符)。

    例如 VRRP4/6/VRRP_CONFIG_ERROR: -> ("VRRP4", "6", "VRRP_CONFIG_ERROR")；
    取不到时返回三个空串。用于区分“URL 过滤日志”和“防火墙发来的其它日志”。
    """
    match = LOG_ID_RE.search(message or "")
    if not match:
        return "", "", ""
    return match.group(1), match.group(2), match.group(3)


def format_ts(ts) -> str:
    """Unix 时间戳 -> 本地时间字符串。"""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(ts)))
    except (TypeError, ValueError, OSError):
        return ""
