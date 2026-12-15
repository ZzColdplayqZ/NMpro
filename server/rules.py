"""过滤规则引擎。

规则要点：
* 只匹配域名，支持 ``*`` 通配（如 ``*feilian*`` 命中 ``feilian.dcarlife.com``），不区分大小写；
* 规则有两种匹配方式（``match_type``）：
  - ``contains``：老语义，通配符包含匹配，输入 ``douyin.com`` 自动补成 ``*douyin.com*``；
  - ``root``：根域名匹配，``example.com`` 只命中它自己和它的子域，
    不会误命中 ``notexample.com`` —— 域名分析页的「批量加白」走这种；
* 黑名单 / 白名单二选一模式；
* 跳过名单（IP / MAC / 网段）优先级最高，命中后完全不判定、不记录。
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time

from .parser import normalize_mac, registrable_domain

#: 跳过名单里「姓名 + 域名」组合条的 value 分隔符（姓名里不允许出现）
PAIR_SEP = "|"

#: 规则匹配方式：包含匹配（历史默认）/ 根域名匹配
MATCH_CONTAINS = "contains"
MATCH_ROOT = "root"
MATCH_TYPES = (MATCH_CONTAINS, MATCH_ROOT)


def normalize_pattern(pattern: str) -> str:
    """统一规则写法：不含通配符的域名，自动在前后补 ``*``，变成“包含匹配”。

    例如输入 ``douyin.com`` 会变成 ``*douyin.com*``，从而命中
    ``www.douyin.com``、``p3-webcast.douyinpic.com`` 这类域名。

    已经写过 ``*`` 的规则原样保留，不会重复添加，所以这个函数可以反复调用。
    """
    text = (pattern or "").strip().lower()
    if not text:
        return ""
    if "*" in text:
        return text
    return f"*{text}*"


def root_pattern(value: str) -> str:
    """把用户输入整理成根域名规则：``*.Example.com/x`` → ``example.com``。

    允许直接粘完整 URL、带端口、带前导通配符；整理后仍不像域名的原样返回，
    由 ``compile_rule`` 那边兜底。
    """
    text = (value or "").strip().lower()
    if not text:
        return ""
    text = text.split("://", 1)[-1].split("/", 1)[0]
    text = text.replace("*", "").lstrip(".")
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.count(":") == 1:  # 去掉 host:port，IPv6 不动
        text = text.split(":", 1)[0]
    return registrable_domain(text) or text


def root_to_regex(root: str) -> re.Pattern:
    """根域名匹配：``example.com`` 命中 ``example.com`` 与 ``a.b.example.com``。"""
    return re.compile(r"(?:^|\.)" + re.escape(root) + r"$")


def wildcard_to_regex(pattern: str) -> re.Pattern:
    """把通配符表达式编译成正则，``*`` 表示任意长度字符。"""
    text = normalize_pattern(pattern)
    if text in ("", "*", "*.*"):
        return re.compile(r"^.*$")
    escaped = re.escape(text).replace(r"\*", ".*")
    return re.compile("^" + escaped + "$")


def normalize_match_type(value: str | None) -> str:
    text = (value or "").strip().lower()
    return text if text in MATCH_TYPES else MATCH_CONTAINS


def compile_rule(pattern: str, match_type: str = MATCH_CONTAINS):
    try:
        if normalize_match_type(match_type) == MATCH_ROOT:
            root = root_pattern(pattern)
            return root_to_regex(root) if root else None
        return wildcard_to_regex(pattern)
    except re.error:
        return None


class RuleEngine:
    """内存中的规则镜像，通过 reload() 与数据库同步。"""

    def __init__(self, db, config):
        self.db = db
        self.config = config
        self._lock = threading.RLock()
        self.black: list = []
        self.white: list = []
        self.skip_ips: set = set()
        self.skip_macs: set = set()
        self.skip_nets: list = []
        # 按用户（UserName）跳过：存小写，比较时也转小写
        self.skip_users: set = set()
        # 「姓名 + 域名」组合条：(姓名小写, 域名小写, 到期时间戳 0=永久)
        self.skip_pairs: list = []
        # UserName → 姓名 的对照（来自 Portal，带 60 秒缓存，避免每条日志都查一次）
        self._names_cache = ({}, 0.0)
        self.invalid_patterns: list = []
        self.reload()

    # ------------------------------------------------------------ 载入
    def reload(self) -> None:
        rules = self.db.list_rules(enabled_only=True)
        skip_entries = self.db.list_skip_entries(enabled_only=True)

        black, white, invalid = [], [], []
        for rule in rules:
            match_type = normalize_match_type(rule.get("match_type"))
            regex = compile_rule(rule["pattern"], match_type)
            if regex is None:
                invalid.append(rule["pattern"])
                continue
            item = {
                "id": rule["id"],
                "pattern": rule["pattern"],
                "match_type": match_type,
                "regex": regex,
                "remark": rule.get("remark", ""),
            }
            (black if rule["list_type"] == "black" else white).append(item)

        skip_ips, skip_macs, skip_nets, skip_users = set(), set(), [], set()
        skip_pairs = []
        now = int(time.time())
        for entry in skip_entries:
            value = (entry["value"] or "").strip()
            if not value:
                continue
            expires_at = int(entry.get("expires_at") or 0)
            if expires_at and expires_at <= now:
                # 已过期的条目直接不进内存，省得每次判定再比一次
                continue
            if entry["entry_type"] == "ip":
                skip_ips.add(value)
            elif entry["entry_type"] == "mac":
                skip_macs.add(normalize_mac(value))
            elif entry["entry_type"] == "cidr":
                try:
                    skip_nets.append(ipaddress.ip_network(value, strict=False))
                except ValueError:
                    invalid.append(value)
            elif entry["entry_type"] == "user":
                skip_users.add(value.lower())
            elif entry["entry_type"] == "user_domain":
                user, _, domain = value.partition(PAIR_SEP)
                user = user.strip().lower()
                domain = domain.strip().lower().lstrip(".")
                if user and domain:
                    skip_pairs.append((user, domain, expires_at))

        with self._lock:
            self.black = black
            self.white = white
            self.skip_ips = skip_ips
            self.skip_macs = skip_macs
            self.skip_nets = skip_nets
            self.skip_users = skip_users
            self.skip_pairs = skip_pairs
            self._names_cache = ({}, 0.0)
            self.invalid_patterns = invalid

    # ------------------------------------------------------------ 判定
    @property
    def mode(self) -> str:
        return self.config.mode

    @property
    def counts(self) -> dict:
        with self._lock:
            return {
                "black": len(self.black),
                "white": len(self.white),
                "skip_ip": len(self.skip_ips),
                "skip_mac": len(self.skip_macs),
                "skip_cidr": len(self.skip_nets),
                "skip_user": len(self.skip_users),
                "skip_pair": len(self.skip_pairs),
            }

    @property
    def whitelist_empty_warning(self) -> bool:
        """白名单模式下白名单为空：此时所有访问都会被判定为非法。"""
        if self.mode != "whitelist":
            return False
        with self._lock:
            return len(self.white) == 0

    def _names(self) -> dict:
        """UserName → 姓名 的对照，带 60 秒缓存（Portal 那边可能随时改）。"""
        now = time.time()
        cached, stamp = self._names_cache
        if cached and now - stamp < 60:
            return cached
        provider = getattr(self.db, "_names", None)
        names = {}
        if provider is not None:
            try:
                names = provider() or {}
            except Exception:
                names = {}
        self._names_cache = (names, now)
        return names

    def should_skip(self, src_ip: str, src_mac: str, user_name: str = "",
                    domain: str = "") -> bool:
        with self._lock:
            if src_ip and src_ip in self.skip_ips:
                return True
            if src_mac and src_mac in self.skip_macs:
                return True
            if user_name and user_name.lower() in self.skip_users:
                return True
            pairs = list(self.skip_pairs)
            if src_ip:
                try:
                    address = ipaddress.ip_address(src_ip)
                except ValueError:
                    address = None
                if address is not None:
                    for network in self.skip_nets:
                        if address in network:
                            return True

        # 「姓名 + 域名」组合：日志里 UserName 可能是 IP/账号，也可能能映射到姓名，
        # 两边任一命中即可，域名按「自己或子域」匹配
        if not pairs or not user_name or not domain:
            return False
        user_key = user_name.strip().lower()
        display = str(self._names().get(user_key) or "").strip().lower()
        now = int(time.time())
        for pair_user, pair_domain, expires_at in pairs:
            if expires_at and expires_at <= now:
                continue
            if user_key != pair_user and display != pair_user:
                continue
            if _domain_hit(domain, pair_domain):
                return True
        return False

    def evaluate(self, domain: str) -> tuple[bool, str, str]:
        """返回 (是否非法, 命中的规则, 判定模式)。"""
        if not domain:
            return False, "", ""
        mode = self.mode
        with self._lock:
            # 必须用 search 而不是 match：root 规则的正则是 ``(?:^|\.)example\.com$``，
            # 子域 a.b.example.com 并不在字符串开头，match 只从位置 0 比对会全部漏掉，
            # 结果就是「根域名加白」只对根域名本身生效、子域照样记非法（域名分析页却按
            # service.domain_is_white 的 search 口径显示成已加白，两边对不上）。
            if mode == "blacklist":
                for rule in self.black:
                    if rule["regex"].search(domain):
                        return True, rule["pattern"], "blacklist"
                return False, "", "blacklist"
            for rule in self.white:
                if rule["regex"].search(domain):
                    return False, rule["pattern"], "whitelist"
            return True, "", "whitelist"


def _domain_hit(domain: str, wanted: str) -> bool:
    """域名命中：完全相同，或访问的是它的子域（忽略 ``www.`` 前缀）。"""
    def clean(value: str) -> str:
        value = (value or "").strip().lower().rstrip(".")
        return value[4:] if value.startswith("www.") else value

    target, pattern = clean(domain), clean(wanted)
    if not target or not pattern:
        return False
    return target == pattern or target.endswith("." + pattern)


def validate_skip_value(entry_type: str, value: str) -> tuple[bool, str]:
    """校验跳过名单条目，返回 (是否合法, 错误信息)。"""
    value = (value or "").strip()
    if not value:
        return False, "内容不能为空"
    if entry_type == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False, f"不是合法的 IP 地址：{value}"
        return True, ""
    if entry_type == "cidr":
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False, f"不是合法的网段：{value}"
        return True, ""
    if entry_type == "mac":
        if len(normalize_mac(value).replace(":", "")) != 12:
            return False, f"不是合法的 MAC 地址：{value}"
        return True, ""
    if entry_type == "user":
        # 用户名来自防火墙日志，格式不可控：只约束长度，不允许换行/空白开头结尾
        if len(value) > 128:
            return False, "用户名过长（最多 128 个字符）"
        if any(ch in value for ch in "\r\n\t"):
            return False, "用户名里不能包含换行或制表符"
        return True, ""
    if entry_type == "user_domain":
        user, sep, domain = value.partition(PAIR_SEP)
        user, domain = user.strip(), domain.strip()
        if not sep or not user or not domain:
            return False, "格式应为「姓名|域名」"
        if len(user) > 128:
            return False, "姓名过长（最多 128 个字符）"
        if any(ch in user for ch in "\r\n\t" + PAIR_SEP):
            return False, "姓名里不能包含换行、制表符或竖线"
        if len(domain) > 253 or any(ch in domain for ch in " \t\r\n/\\" + PAIR_SEP):
            return False, f"域名不合法：{domain}"
        if "." not in domain:
            return False, f"域名不合法：{domain}"
        return True, ""
    return False, f"未知的条目类型：{entry_type}"
