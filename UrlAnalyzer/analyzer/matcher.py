"""域名黑白名单匹配。

两种判定模式：

- **黑名单模式**：白名单命中 → 放行；黑名单命中 → 违规；都不命中 → 忽略。
- **白名单模式**：白名单命中 → 放行；其余全部 → 违规（黑名单不参与）。
"""

from __future__ import annotations

import fnmatch
import re
from urllib.parse import urlsplit

WHITE = "white"
BLACK = "black"

MODE_BLACK = "black"
MODE_WHITE = "white"
MODE_TITLES = {MODE_BLACK: "黑名单模式", MODE_WHITE: "白名单模式"}

_SPLIT_RE = re.compile(r"[\s,;，；、]+")


def clean_pattern(pattern: str) -> str:
    """容忍从浏览器/表格里粘进来的写法：协议、路径、端口、前后空格。"""
    text = (pattern or "").strip().lower()
    if not text or text.startswith("#"):
        return ""
    if "://" in text:
        try:
            text = (urlsplit(text).hostname or "").lower()
        except ValueError:
            text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split(":", 1)[0]
    text = text.strip("[]").strip().rstrip(".")
    return text


def parse_patterns(text: str) -> list[str]:
    """把一次粘贴的一堆内容拆成规则：换行、逗号、分号、空格都算分隔。"""
    patterns: list[str] = []
    for token in _SPLIT_RE.split(text or ""):
        pattern = clean_pattern(token)
        if pattern and pattern not in patterns:
            patterns.append(pattern)
    return patterns


def match_host(host: str, pattern: str) -> bool:
    """单条规则匹配。

    - ``api.raysync.cloud``  精确域名
    - ``*.raysync.cloud``    任意子域
    - ``.raysync.cloud``     等同 ``*.raysync.cloud``（含主域写法时请写两条）
    - 含 ``*`` / ``?`` 的其它写法按通配符处理
    """
    if not host or not pattern:
        return False
    if pattern.startswith("."):
        return host == pattern[1:] or host.endswith(pattern)
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatchcase(host, pattern)
    return host == pattern


class RuleSet:
    """按配置的模式判定一个域名。"""

    def __init__(self, whitelist: list[str] | None = None,
                 blacklist: list[str] | None = None,
                 mode: str = MODE_BLACK) -> None:
        self.mode = mode if mode in (MODE_BLACK, MODE_WHITE) else MODE_BLACK
        self.whitelist = self._prepare(whitelist or [])
        self.blacklist = self._prepare(blacklist or [])

    @staticmethod
    def _prepare(items: list[str]) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for item in items:
            pattern = clean_pattern(item)
            if pattern and pattern not in seen:
                seen.add(pattern)
                result.append(pattern)
        return result

    def _hit(self, host: str, patterns: list[str]) -> str:
        for pattern in patterns:
            if match_host(host, pattern):
                return pattern
        return ""

    def classify(self, host: str) -> tuple[str, str]:
        """返回 (判定, 命中的规则)；判定为 ``white`` / ``black`` / ``""``。"""
        if not host:
            return "", ""
        pattern = self._hit(host, self.whitelist)
        if pattern:
            return WHITE, pattern
        if self.mode == MODE_WHITE:
            # 白名单模式：不在白名单里的全部算违规
            return BLACK, ""
        pattern = self._hit(host, self.blacklist)
        if pattern:
            return BLACK, pattern
        return "", ""
