"""Windows 防火墙：入站端口放行自检 + 一键放行。

现场最容易踩的坑是「服务在跑、规则却没有」：安装包会放行 UDP 69，但把新版本
文件直接拷进老安装目录的机器永远拿不到这条规则。设备那侧的表现是 tftp 命令
一直超时，而服务端连一条请求记录都没有（包在防火墙就被丢了），只能靠
``netstat`` 一层层往下猜。这里把「有没有放行」和「放行它」都做成可调用的，
网页端一眼能看到、一次点击能修好。

检测分三步：
  1. 按规则名查（我们自己建的规则名固定，跟系统语言无关，最可靠）；
  2. 按内容扫一遍入站规则，找协议 UDP、本地端口就是目标端口的放行规则
     （管理员自己在别处加过的也能认出来）；
  3. 再认一下「程序级放行」：程序第一次收包时系统弹窗被点了允许，防火墙里就会
     多出一条放行整个程序的规则（python.exe / NMpro.exe），这种机器上
     端口没有规则也一样能收到包，认出来才不会误报成「未放行」。

netsh 的输出跟着系统语言走（中文系统是「规则名称/本地端口」，英文系统是
"Rule Name/LocalPort"），所以字段名按中英两套前缀匹配；两步都读不出结果时
返回「检测失败」，页面上只提示、不报警，避免误报把人带偏。

一条规则只放行一个端口，所以规则名里带上业务（``kind``：TFTP / 日志中心）。
日志中心的监听端口是现场自己配的（1514、2514 这些），安装包不可能预先放行，
换端口、换机器之后必踩这一层，页面上照 ``cmd`` 敲一条就能修好。
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

RULE_PREFIX = "网络综合管理系统"
# 规则名里的业务标记：TFTP 和日志中心放行的是不同端口，规则名分开写，
# 排查时一眼能看出这条规则是谁建的（TFTP 那条跟安装包里的命名保持一致）。
KIND_TFTP = "TFTP"
KIND_LOG = "日志中心"
CHECK_TTL = 30.0  # 同一端口的检测结果缓存时长（秒），避免每次轮询都跑 netsh
NETSH_TIMEOUT = 15

# netsh 的中英文输出里，字段名分别是这两套
_KEYS = {
    "rule": ("规则名称", "rulename"),
    "enabled": ("已启用", "enabled"),
    "protocol": ("协议", "protocol"),
    "port": ("本地端口", "localport"),
    "action": ("操作", "action"),
}

_cache_lock = threading.Lock()
_cache: dict = {}  # (port, protocol, kind) -> (时间戳, 结果)

# 「全部入站规则」的文本缓存：只有 verbose 输出才带「程序」字段，而一次查询能供所有
# 端口复用，所以一个页面上好几个监听实例一起检测时只跑一次 netsh
_scan_lock = threading.Lock()
_scan_cache: dict = {"at": 0.0, "text": ""}


def rule_name(port: int, protocol: str = "UDP", kind: str = KIND_TFTP) -> str:
    """本程序创建的规则名（默认是 TFTP 那条，跟安装包里的命名一致）。

    ``kind`` 区分是哪个业务在放行：安装包建的是 ``网络综合管理系统-TFTP-69-UDP``，
    日志中心的监听端口则是 ``网络综合管理系统-日志中心-2514-UDP``。
    """
    return "%s-%s-%d-%s" % (RULE_PREFIX, kind, int(port), str(protocol).upper())


def manual_command(port: int, protocol: str = "UDP", kind: str = KIND_TFTP) -> str:
    """手工放行时要敲的那条命令（跟「一键放行」建的是同一条规则）。

    端口从实际配置带进来，不写死 69：页面上把监听端口改成 1069 之后，
    提示里给的命令也是 1069，管理员照着敲一条就能对上。
    """
    protocol = str(protocol).upper()
    return ('netsh advfirewall firewall add rule name="%s" dir=in action=allow '
            'protocol=%s localport=%d'
            % (rule_name(port, protocol, kind), protocol, int(port)))


def supported() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    """当前进程有没有管理员权限 —— 放行防火墙需要它。"""
    if not supported():
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def own_programs() -> set:
    """本程序自己的可执行文件（规范化后的路径）。

    用来认「程序级放行」是不是放给我们的：源码方式跑是 python.exe，打包后是
    NMpro.exe，这两种都可能被系统的「是否允许访问」弹窗自动放行过。
    """
    exe = getattr(sys, "executable", "") or ""
    if not exe:
        return set()
    return {os.path.normcase(os.path.normpath(exe))}


def _decode(raw: bytes) -> str:
    # netsh 走控制台代码页（中文系统是 936），"oem" 就是跟着它走
    for codec in ("oem", "mbcs", "utf-8"):
        try:
            return raw.decode(codec)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", "replace")


def _run(args: list) -> tuple:
    """跑一条 netsh，返回 (退出码, 输出文本)；跑不起来返回 (-1, 原因)。"""
    if not supported():
        return -1, "当前系统不是 Windows，跳过防火墙检测"
    creation = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            ["netsh"] + list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            timeout=NETSH_TIMEOUT,
            creationflags=creation,
        )
    except FileNotFoundError:
        return -1, "找不到 netsh，无法检测防火墙"
    except subprocess.TimeoutExpired:
        return -1, "netsh 执行超时（%d 秒）" % NETSH_TIMEOUT
    except OSError as exc:
        return -1, "netsh 执行失败：%s" % (exc,)
    return completed.returncode, _decode(completed.stdout or b"")


def inbound_dump() -> tuple:
    """全部入站规则，返回 (退出码, 文本)。

    要 verbose：只有它带「程序」字段，没有这个字段就认不出程序级放行。
    结果缓存在 ``_scan_cache`` 里，一个页面上多个监听实例一起检测时只跑一次 netsh。
    """
    with _scan_lock:
        if _scan_cache["text"] and time.time() - _scan_cache["at"] < CHECK_TTL:
            return 0, _scan_cache["text"]
        code, out = _run(["advfirewall", "firewall", "show", "rule",
                          "name=all", "dir=in", "verbose"])
        if code == 0:
            _scan_cache["text"] = out
            _scan_cache["at"] = time.time()
        return code, out


# ------------------------------------------------------------------ 输出解析
def _field(line: str) -> tuple:
    """把 "本地端口:  69" 拆成 ("本地端口", "69")；中英文冒号和空格都认。

    英文系统上字段名带空格（"Rule Name: ..."），统一把空格去掉再比对。
    """
    text = line.replace("：", ":")
    if ":" not in text:
        return "", ""
    key, value = text.split(":", 1)
    return key.strip().lower().replace(" ", ""), value.strip()


def _blocks(text: str) -> list:
    """按空行把 netsh 的输出切成一条条规则。"""
    blocks, current = [], []
    for line in (text or "").splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = []
            continue
        if set(line.strip()) <= {"-"}:
            continue
        current.append(line)
    if current:
        blocks.append(current)
    return blocks


def _yes(value: str) -> bool:
    return (value or "").strip().lower() in ("是", "yes", "true", "1")


def _allow(value: str) -> bool:
    text = (value or "").strip().lower()
    return text.startswith("允许") or text.startswith("allow")


def _port_hit(value: str, port: int) -> bool:
    """本地端口字段里有没有这个端口；"Any/任何"这种笼统值不算命中。"""
    numbers = [item.strip() for item in (value or "").replace("，", ",").split(",")]
    for item in numbers:
        if item.isdigit() and int(item) == int(port):
            return True
    return False


def scan_rules(text: str, port: int, protocol: str = "UDP") -> str:
    """在入站规则里找放行 UDP + 该端口的规则；返回命中的规则名，没有返回空串。"""
    want = str(protocol).upper()
    for block in _blocks(text):
        info: dict = {}
        for line in block:
            key, value = _field(line)
            if not key:
                continue
            for name, prefixes in _KEYS.items():
                if any(key.startswith(prefix) for prefix in prefixes):
                    info[name] = value
                    break
        # 协议是 Any 的规则没有本地端口行，那种规则不一定是真的放行，跳过
        proto = (info.get("protocol") or "").strip().upper()
        if proto != want and proto != ("17" if want == "UDP" else "6"):
            continue
        if not _port_hit(info.get("port", ""), port):
            continue
        if not _yes(info.get("enabled", "yes")):
            continue
        if not _allow(info.get("action", "allow")):
            continue
        return info.get("rule") or "（规则名未识别）"
    return ""


def scan_program_rules(text: str, port: int, protocol: str = "UDP") -> str:
    """找「把本程序整个放行」的入站规则，返回规则名；没有返回空串。

    现场常见：程序第一次收到包时系统弹「是否允许访问」，管理员点了允许，防火墙里就
    多出一条程序级规则——它放行的是该程序的所有端口，比逐端口放行还宽。这种机器上
    「端口没有规则」并不代表包会被丢，认出来才不会误报成「未放行」把人带偏。
    """
    own = own_programs()
    if not own:
        return ""
    want = str(protocol).upper()
    for block in _blocks(text):
        info: dict = {}
        for line in block:
            key, value = _field(line)
            if not key:
                continue
            if key.startswith("程序") or key.startswith("program"):
                info["program"] = value
                continue
            for name, prefixes in _KEYS.items():
                if any(key.startswith(prefix) for prefix in prefixes):
                    info[name] = value
                    break
        program = (info.get("program") or "").strip().strip('"')
        if not program or program.lower() in ("any", "任何"):
            continue
        if os.path.normcase(os.path.normpath(program)) not in own:
            continue
        # 协议 Any 的规则没有本地端口行，等于全端口；写死协议的规则要协议对得上
        proto = (info.get("protocol") or "").strip().upper()
        if proto and proto not in ("ANY", "任何", "256", want):
            continue
        local = (info.get("port") or "").strip()
        if local and local.lower() not in ("any", "任何") and not _port_hit(local, port):
            continue
        if not _yes(info.get("enabled", "yes")):
            continue
        if not _allow(info.get("action", "allow")):
            continue
        return info.get("rule") or "（规则名未识别）"
    return ""


# ------------------------------------------------------------------ 对外接口
def check(port: int, protocol: str = "UDP", ttl: float = CHECK_TTL,
          force: bool = False, kind: str = KIND_TFTP) -> dict:
    """检测端口放行情况。

    返回 {supported, allowed, reason, detail, rule, kind, scope, port, protocol, cmd, admin}：
    ``allowed`` 为 True/False 是明确结论，None 表示这次没检测出来；
    ``cmd`` 是手工放行该端口要敲的命令，页面在「未放行 / 未检测」时直接给用户复制；
    ``scope`` 说明命中的是哪种放行（``port`` 逐端口规则 / ``program`` 程序级规则）。

    ``kind`` 只影响「按规则名查」那一步（TFTP / 日志中心各建各的规则），
    「按内容扫一遍」两步共用，管理员用别的名字建的规则照样认得出来。
    """
    port = int(port)
    protocol = str(protocol).upper()
    kind = str(kind or KIND_TFTP)
    result = {
        "supported": supported(),
        "allowed": None,
        "reason": "",
        "detail": "",
        "rule": rule_name(port, protocol, kind),
        "kind": kind,
        "scope": "",
        "port": port,
        "protocol": protocol,
        "cmd": manual_command(port, protocol, kind),
        "admin": is_admin(),
        "checked_at": int(time.time()),
    }
    if not result["supported"]:
        result["reason"] = "非 Windows 系统，无需检测防火墙"
        return result

    key = (port, protocol, kind)
    if not force:
        with _cache_lock:
            hit = _cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            cached = dict(hit[1])
            cached["cached"] = True
            return cached

    name = result["rule"]
    code, out = _run(["advfirewall", "firewall", "show", "rule",
                      "name=%s" % name, "dir=in", "verbose"])
    if code == 0:
        # 我们自己建的规则在，再看它是不是「已启用 + 允许」
        for block in _blocks(out):
            info: dict = {}
            for line in block:
                fkey, value = _field(line)
                for field, prefixes in _KEYS.items():
                    if fkey and any(fkey.startswith(prefix) for prefix in prefixes):
                        info[field] = value
            if not info:
                continue
            if _yes(info.get("enabled", "yes")) and _allow(info.get("action", "allow")):
                result["allowed"] = True
                result["scope"] = "port"
                result["reason"] = "已放行：入站规则「%s」" % name
                break
        if result["allowed"] is None:
            result["allowed"] = False
            result["reason"] = "入站规则「%s」存在，但没有启用或不是「允许」" % name

    # 按名字没查到（退出码 1）或者查询本身失败，都再按内容扫一遍：
    # 管理员在别处加过的规则、或者换了名字建的规则，也能认出来。
    if result["allowed"] is None:
        code2, out2 = inbound_dump()
        if code2 == 0:
            hitname = scan_rules(out2, port, protocol)
            # 端口规则没命中时再看程序级放行：程序被整个放行了，这个端口当然也通
            program = "" if hitname else scan_program_rules(out2, port, protocol)
            if hitname:
                result["allowed"] = True
                result["scope"] = "port"
                result["reason"] = "已放行：入站规则「%s」" % hitname
            elif program:
                result["allowed"] = True
                result["scope"] = "program"
                result["reason"] = ("已放行：入站规则「%s」把本程序整个放行了，所有端口都通"
                                    % program)
            else:
                result["allowed"] = False
                result["reason"] = ("没有放行入站 %s %d 的规则，设备连过来会在防火墙这一层被丢掉"
                                    % (protocol, port))
        else:
            result["allowed"] = None
            result["reason"] = "读取入站规则失败，未能检测防火墙"
            result["detail"] = (out2 or out).strip()[:400]

    if result["allowed"] is False:
        result["detail"] = ("点「一键放行」会自动加上入站规则（需要管理员权限）；"
                            "没有管理员权限时，把页面给出的命令复制到管理员 PowerShell 里执行同样有效。"
                            "若系统提示「LocalFirewallRules N/A（仅 GPO 存储）」，"
                            "说明本机规则由域策略接管，需要让域管理员在 GPO 里放行 UDP %d。" % port)

    with _cache_lock:
        _cache[key] = (time.time(), dict(result))
    return result


def open_port(port: int, protocol: str = "UDP", kind: str = KIND_TFTP) -> dict:
    """加上入站放行规则；同名规则先删后加，重复点也不会堆出一堆规则。

    失败时把「手工放行命令」一并返回（``cmd`` 字段 + 写进 ``message``），
    没有管理员权限的现场照着这条命令在管理员 PowerShell 里敲一遍就能修好。
    """
    port = int(port)
    protocol = str(protocol).upper()
    kind = str(kind or KIND_TFTP)
    name = rule_name(port, protocol, kind)
    cmd = manual_command(port, protocol, kind)
    if not supported():
        return {"ok": False, "rule": name, "cmd": cmd,
                "error": "非 Windows 系统，无法自动放行，请手工放行 %d/%s" % (port, protocol)}

    outputs = []
    _run(["advfirewall", "firewall", "delete", "rule", "name=%s" % name])
    code, out = _run(["advfirewall", "firewall", "add", "rule",
                      "name=%s" % name, "dir=in", "action=allow",
                      "protocol=%s" % protocol, "localport=%d" % port])
    outputs.append(out.strip())
    invalidate()
    if code == 0:
        note = "已放行入站 %s %d（规则名「%s」）" % (protocol, port, name)
    elif not is_admin():
        note = ("放行失败：需要管理员权限运行本程序。"
                "也可以用管理员 PowerShell 手工放行：%s" % cmd)
    else:
        note = ("放行失败（退出码 %d）：%s。"
                "也可以用管理员 PowerShell 手工放行：%s" % (code, out.strip()[:200], cmd))
    return {"ok": code == 0, "rule": name, "cmd": cmd, "message": note,
            "output": "\n".join(item for item in outputs if item)[:800],
            "check": check(port, protocol, force=True, kind=kind)}


def invalidate(port: int | None = None) -> None:
    """清掉检测缓存；改了端口 / 刚放过行之后调用。"""
    with _cache_lock:
        if port is None:
            _cache.clear()
        else:
            for key in [item for item in _cache if item[0] == int(port)]:
                _cache.pop(key, None)
    # 规则全量文本也一起丢：刚加完规则，别让旧文本把它盖过去
    with _scan_lock:
        _scan_cache["text"] = ""
        _scan_cache["at"] = 0.0
