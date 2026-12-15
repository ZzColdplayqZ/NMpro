# -*- coding: utf-8 -*-
"""IP / CIDR / 起止网段的匹配引擎。

规则只认 IPv4。三种匹配方式，优先级从高到低：

1. 单个 IP     —— 精确命中，最高优先级；
2. CIDR 网段   —— 掩码越长越优先（/32 > /24 > /16）；
3. 起止网段    —— 跨度越小越优先。

同级之间按规则 id 升序（先建的先用）。
本模块只用标准库 ipaddress，方便打包。
"""
import ipaddress

MATCH_IP = "ip"
MATCH_CIDR = "cidr"
MATCH_RANGE = "range"
MATCH_TYPES = (MATCH_IP, MATCH_CIDR, MATCH_RANGE)

KIND_URL = "url"        # 打开外部网址
KIND_NOTICE = "notice"  # 显示内置提示页
KINDS = (KIND_URL, KIND_NOTICE)


# --------------------------------------------------------------------------
# 地址工具
# --------------------------------------------------------------------------
def clean_source_ip(raw):
    """把来源地址（可能是 ::ffff:10.20.1.5 这种 IPv4 映射地址）归一成 IPv4 字符串。

    解析不出来时返回 None。
    """
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    # IPv6 里的 IPv4 映射地址
    if text.lower().startswith("::ffff:"):
        text = text[7:]
    # 去掉可能的端口
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if not isinstance(addr, ipaddress.IPv4Address):
        return None
    return str(addr)


def _to_v4(text):
    try:
        addr = ipaddress.ip_address(str(text).strip())
    except (ValueError, AttributeError):
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if not isinstance(addr, ipaddress.IPv4Address):
        return None
    return addr


def _to_int(text):
    addr = _to_v4(text)
    return int(addr) if addr else None


# --------------------------------------------------------------------------
# 规则校验 / 规范化
# --------------------------------------------------------------------------
def normalize_rule(match_type, addr="", start_ip="", end_ip=""):
    """校验并规范化一条规则的匹配条件。

    返回 (fields, error)：fields 是含 addr / mask / start_ip / end_ip 的字典。
    """
    match_type = (match_type or "").strip().lower()
    if match_type not in MATCH_TYPES:
        return None, "匹配方式只能是 ip / cidr / range"

    fields = {"match_type": match_type, "addr": "", "mask": 32,
              "start_ip": "", "end_ip": ""}

    if match_type == MATCH_IP:
        addr_obj = _to_v4(addr)
        if addr_obj is None:
            return None, "单个 IP 格式不对，例如 10.20.1.5"
        fields["addr"] = str(addr_obj)
        fields["mask"] = 32
        return fields, None

    if match_type == MATCH_CIDR:
        text = (addr or "").strip()
        if "/" not in text:
            return None, "网段要带掩码，例如 10.20.1.0/24"
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return None, "网段格式不对，例如 10.20.1.0/24"
        if not isinstance(net, ipaddress.IPv4Network):
            return None, "只支持 IPv4 网段"
        fields["addr"] = str(net.network_address)
        fields["mask"] = int(net.prefixlen)
        return fields, None

    # range
    start_obj = _to_v4(start_ip)
    end_obj = _to_v4(end_ip)
    if start_obj is None or end_obj is None:
        return None, "起始 / 结束 IP 都要填，例如 10.20.1.10 和 10.20.1.50"
    if int(start_obj) > int(end_obj):
        start_obj, end_obj = end_obj, start_obj
    fields["start_ip"] = str(start_obj)
    fields["end_ip"] = str(end_obj)
    fields["addr"] = "%s-%s" % (fields["start_ip"], fields["end_ip"])
    return fields, None


def rule_summary(rule):
    """给界面用的匹配条件文本。"""
    mt = rule.get("match_type")
    if mt == MATCH_IP:
        return rule.get("addr") or ""
    if mt == MATCH_CIDR:
        return "%s/%s" % (rule.get("addr") or "", rule.get("mask", 32))
    if mt == MATCH_RANGE:
        return "%s - %s" % (rule.get("start_ip") or "", rule.get("end_ip") or "")
    return ""


# --------------------------------------------------------------------------
# 匹配
# --------------------------------------------------------------------------
def sort_key(rule):
    """规则的生效顺序：单 IP > 长掩码网段 > 小跨度段，同级按 id。"""
    mt = rule.get("match_type")
    rid = int(rule.get("id") or 0)
    if mt == MATCH_IP:
        return (0, 0, rid)
    if mt == MATCH_CIDR:
        return (1, -int(rule.get("mask") or 0), rid)
    start, end = _to_int(rule.get("start_ip")), _to_int(rule.get("end_ip"))
    span = (end - start) if (start is not None and end is not None) else 1 << 32
    return (2, span, rid)


def _hit(ip_obj, ip_int, rule):
    mt = rule.get("match_type")
    if mt == MATCH_IP:
        return ip_int == _to_int(rule.get("addr"))
    if mt == MATCH_CIDR:
        try:
            net = ipaddress.ip_network("%s/%s" % (rule.get("addr"), rule.get("mask", 32)),
                                       strict=False)
        except ValueError:
            return False
        return ip_obj in net
    if mt == MATCH_RANGE:
        start, end = _to_int(rule.get("start_ip")), _to_int(rule.get("end_ip"))
        if start is None or end is None:
            return False
        return start <= ip_int <= end
    return False


def match_rule(ip_text, rules):
    """按优先级挑出第一条命中的规则；没有命中返回 None。

    rules 是数据库里读出来的规则字典列表（应只传启用中的）。
    """
    ip_obj = _to_v4(ip_text)
    if ip_obj is None:
        return None
    ip_int = int(ip_obj)
    for rule in sorted(rules, key=sort_key):
        if not int(rule.get("enabled", 1)):
            continue
        if _hit(ip_obj, ip_int, rule):
            return rule
    return None
