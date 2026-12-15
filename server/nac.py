"""网络访问控制（NAC）的 SSH 引擎。

三件事：
1. MAC 地址的归一化与格式化（界面/记录统一一种写法，下发时按模板要求转换）；
2. 命令模板的变量渲染与危险命令提示；
3. 对交换机的 SSH 会话 —— 轮询式命令控制台就是在这里维持的那条长连接。

注意：H3C 的 SSH 服务端不保证支持 exec 通道（`ssh host command`），
所以这里一律用 `invoke_shell()` 开交互式会话，跟手工登录完全一致。
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
import uuid

from .sysinfo import local_ipv4_list

try:
    import paramiko
except ImportError:  # 缺库时给出人话提示，而不是在 import 期直接崩
    paramiko = None

SSH_TIMEOUT = 10.0
# 控制台闲置多久自动踢掉（秒），避免设备上堆一串没人管的会话
SESSION_IDLE = 1800.0
# 单个会话最多保留多少字符的输出（超出丢最老的），防止刷屏把内存顶满。
# 不能设小：`display portal user all` 是整段回显，现场 940 个在线用户就有 41 万字符，
# 一旦超限丢块，run_once 的字符偏移（before）跟着错位，解析出来的用户数会莫名少一大截
# （表现为页面上大批在线用户显示"不在线"，设备上查却在线）。
BUFFER_LIMIT = 8_000_000
# 判"命令执行完了"的两个口径：出现提示符，或输出安静了这么久
PROMPT_RE = re.compile(r"[<\[][^<>\[\]\r\n]{0,40}[>\]]\s*$")

# 界面上统一用 hy-uc（AA-BB-CC-DD-EE-FF），设备端需要别的写法就用模板变量指定
DEFAULT_MAC_FORMAT = "hy-uc"
MAC_FORMATS = (
    "hy-uc", "hy-lc", "hy4-uc", "hy4-lc",
    "colon-uc", "colon-lc", "dot-uc", "dot-lc", "plain-uc", "plain-lc",
)
MAC_LABELS = {
    "hy-uc": "AA-BB-CC-DD-EE-FF", "hy-lc": "aa-bb-cc-dd-ee-ff",
    # 四位一组连字符：H3C 回显（如 Silent MAC users）和 mac-authentication
    # username format x-x-x 都是这个写法
    "hy4-uc": "AABB-CCDD-EEFF", "hy4-lc": "aabb-ccdd-eeff",
    "colon-uc": "AA:BB:CC:DD:EE:FF", "colon-lc": "aa:bb:cc:dd:ee:ff",
    "dot-uc": "AABB.CCDD.EEFF", "dot-lc": "aabb.ccdd.eeff",
    "plain-uc": "AABBCCDDEEFF", "plain-lc": "aabbccddeeff",
}

# 危险命令：只提示、不拦截（保存模板时高亮，执行前二次确认）
DANGEROUS_PATTERNS = (
    (r"^\s*(reboot|reset|reload|shutdown)\b", "设备重启/复位"),
    (r"^\s*(delete|remove|format|fdisk)\b", "删除文件或格式化"),
    (r"^\s*(undo|no)\s+", "撤销既有配置"),
    (r"^\s*(kill|free\s+user|clear)\b", "清理会话或统计"),
    (r"^\s*save\b", "保存配置（会写启动配置）"),
    (r"^\s*startup\s+", "修改启动配置"),
)

# 设备回显里的失败特征：H3C 用 `% ...` 报错，另外兜住 `Error:` 这种写法。
# 只用来"把失败的行标出来"，不改变执行流程（单条失败仍继续执行后面的）。
ERROR_PATTERNS = (
    (r"%\s*Unrecognized command", "无法识别的命令"),
    (r"%\s*Incomplete command", "命令不完整"),
    (r"%\s*Ambiguous command", "命令有歧义"),
    (r"%\s*Wrong parameter", "参数错误"),
    (r"%\s*Too many parameters", "参数过多"),
    (r"%\s*Permission denied", "权限不足"),
    (r"already exists", "对象已经存在"),
    (r"^\s*Error:", "设备报错"),
)


class NacError(RuntimeError):
    """面向界面的错误：message 直接可以展示给用户。"""


# --------------------------------------------------------------- MAC 处理
_HEX_RE = re.compile(r"[0-9a-fA-F]")


def normalize_mac(value: str) -> str:
    """把各种写法归一成 `AA-BB-CC-DD-EE-FF`；不是合法 MAC 就抛错。"""
    hexs = "".join(_HEX_RE.findall(value or ""))
    if len(hexs) != 12:
        raise ValueError(f"MAC 地址格式不正确：{value!r}")
    hexs = hexs.upper()
    return "-".join(hexs[i:i + 2] for i in range(0, 12, 2))


def format_mac(mac: str, fmt: str = DEFAULT_MAC_FORMAT) -> str:
    """把已归一的 MAC 转成指定格式（大小写 / 分隔符）。"""
    hexs = "".join(_HEX_RE.findall(mac or "")).upper()
    if len(hexs) != 12:
        raise ValueError(f"MAC 地址格式不正确：{mac!r}")
    fmt = fmt if fmt in MAC_FORMATS else DEFAULT_MAC_FORMAT
    parts = [hexs[i:i + 2] for i in range(0, 12, 2)]
    if fmt.startswith("hy4"):
        # 四位一组，得分在 hy 前面判：hy4-uc 也以 "hy" 开头
        text = "-".join(hexs[i:i + 4] for i in range(0, 12, 4))
    elif fmt.startswith("hy"):
        text = "-".join(parts)
    elif fmt.startswith("colon"):
        text = ":".join(parts)
    elif fmt.startswith("dot"):
        text = "".join(parts)[0:4] + "." + "".join(parts)[4:8] + "." + "".join(parts)[8:12]
    else:
        text = "".join(parts)
    return text if fmt.endswith("uc") else text.lower()


# --------------------------------------------------------------- 模板渲染
# 变量名允许中文：Portal 行操作用的是 {用户名} {IP} {MAC} {用户组} 这一套，
# 现场看着命令就知道要填什么。老模板里的纯 ASCII 变量名照样匹配。
VAR_RE = re.compile(r"\{([^\W\d]\w*)\}")

# Portal 行操作能用的变量（点按钮时按当前行取值渲染）
PORTAL_ACTION_VARS = (
    ("用户名", "当前行的用户名"),
    ("姓名", "「用户名映射」里的中文姓名"),
    ("IP", "当前行选中的 IP"),
    ("MAC", "当前行选中的 MAC"),
    ("用户组", "该 Portal 服务器的用户组"),
    ("设备", "Portal 服务器对应的设备名"),
    ("设备IP", "该设备的 IP 地址"),
)


def template_variables(content: str) -> list:
    """从模板内容里抽出用到的变量名（保序去重）。"""
    seen, out = set(), []
    for name in VAR_RE.findall(content or ""):
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def render_template(content: str, values: dict) -> str:
    """把 `{变量}` 换成实际值；有变量没给值就报错，不静默下发半截命令。"""
    missing = []

    def _sub(match):
        name = match.group(1)
        if name in values and values[name] is not None and str(values[name]) != "":
            return str(values[name])
        missing.append(name)
        return match.group(0)

    text = VAR_RE.sub(_sub, content or "")
    if missing:
        raise ValueError("模板变量没有赋值：" + "、".join(sorted(set(missing))))
    return text


# ------------------------------------------------------- 变量的自动取值
# 除了 MAC，变量还可以声明成"当前时间"和"目标设备的信息"：这两类下发前自动填，
# 时间取的是执行那一刻的系统时间；设备信息取的是目标设备自己的字段值 ——
# 所以同一个模板发给多台设备时，命令里的设备名 / 设备地址会各自不同。
DEFAULT_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
# 界面上挑时间格式用的候选（也允许自己写 strftime 格式）
TIME_FORMATS = (
    ("%Y-%m-%d %H:%M:%S", "2026-09-26 21:35:10"),
    ("%Y-%m-%d %H:%M", "2026-09-26 21:35"),
    ("%Y-%m-%d", "2026-09-26"),
    ("%Y%m%d", "20260926"),
    ("%Y%m%d%H%M%S", "20260926213510"),
    ("%Y/%m/%d %H:%M:%S", "2026/09/26 21:35:10"),
    ("%m-%d %H:%M:%S", "09-26 21:35:10"),
    ("%H:%M:%S", "21:35:10"),
)

# 可以当变量用的设备字段（取的是监测库里这台设备的资料）
DEVICE_VALUE_FIELDS = (
    ("name", "设备名称"),
    ("ip", "设备地址（IP）"),
    ("vendor", "设备厂商"),
    ("model", "设备型号"),
    ("serial_no", "设备序列号"),
    ("group_name", "设备分组"),
    ("remark", "设备备注"),
)
DEVICE_VALUE_KEYS = tuple(key for key, _label in DEVICE_VALUE_FIELDS)
DEVICE_VALUE_LABELS = dict(DEVICE_VALUE_FIELDS)


def format_time(fmt: str, now: float | None = None) -> str:
    """按 strftime 格式取当前时间；格式写坏了退回默认格式，别把下发打断。"""
    stamp = time.localtime(now) if now else time.localtime()
    try:
        return time.strftime(str(fmt or "").strip() or DEFAULT_TIME_FORMAT, stamp)
    except ValueError:
        return time.strftime(DEFAULT_TIME_FORMAT, stamp)


def device_value(device: dict, field: str) -> str:
    """取设备上的某个字段；没有就返回空串（交给 render_template 去报缺值）。"""
    if not isinstance(device, dict):
        return ""
    return str(device.get(field) or "").strip()


def same_network_rank(left: str, right: str) -> int:
    """两个地址的同网段程度：/24 命中算 3，/16 算 2，/8 算 1，不沾边或不是 IPv4 算 0。

    设备资料里只有 IP、没有掩码，所以这里按"前缀像不像"来排优先级：同一个 /24
    最可信，其次 /16、/8 —— 本机常见的双网卡（内网 10.20.x + 无线 10.21.x）正好
    靠这个区分谁是设备够得着的那张网卡。
    """
    try:
        one = ipaddress.ip_address(str(left or "").strip())
        other = ipaddress.ip_address(str(right or "").strip())
    except ValueError:
        return 0
    if one.version != 4 or other.version != 4:
        return 0
    for bits, score in ((24, 3), (16, 2), (8, 1)):
        shift = 32 - bits
        if (int(one) >> shift) == (int(other) >> shift):
            return score
    return 0


def tftp_server_value(device_ip: str = "", bind_ip: str = "",
                      local_ips: list | None = None) -> str:
    """给目标设备挑一个够得着的本机地址，当 TFTP 服务器地址用。

    挑法：TFTP 服务若把绑定地址写死成某块网卡，那就是唯一答案；否则在本机地址
    里找跟设备同网段的那个（先 /24，再 /16、/8），都不沾边就退回默认出口地址 ——
    报一个地址总比留空让模板报"变量没有赋值"强，真连不上看 TFTP 的传输记录就行。
    """
    bound = str(bind_ip or "").strip()
    if bound and bound not in ("0.0.0.0", "::"):
        return bound
    addresses = [str(item).strip() for item in
                 (local_ipv4_list() if local_ips is None else local_ips)
                 if str(item).strip()]
    if not addresses:
        return ""
    target = str(device_ip or "").strip()
    if target:
        best, score = "", 0
        for address in addresses:
            hit = same_network_rank(address, target)
            if hit > score:
                best, score = address, hit
        if best:
            return best
    return addresses[0]


def auto_values(variables: list, mac: str = "", device: dict | None = None,
                now: float | None = None, tftp_bind: str = "",
                local_ips: list | None = None) -> dict:
    """按变量声明自动填值：MAC 类 / 当前时间 / 设备信息 / TFTP 服务器地址。

    其余（文本 / 整数 / 枚举）留给界面手填。
    """
    values = {}
    normalized = normalize_mac(mac) if mac else ""
    for item in variables or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        var_type = str(item.get("type") or "")
        if var_type == "mac" or item.get("mac_var"):
            # 没给 MAC（比如直接下发场景）就留空，让 render_template 统一报缺值
            if normalized:
                values[name] = format_mac(normalized,
                                          str(item.get("format") or DEFAULT_MAC_FORMAT))
        elif var_type == "time":
            values[name] = format_time(str(item.get("time_format") or DEFAULT_TIME_FORMAT),
                                       now)
        elif var_type == "device":
            values[name] = device_value(device or {},
                                        str(item.get("device_field") or "name"))
        elif var_type == "tftp_server":
            # 取的是"目标设备够得着的那块本机网卡地址"，所以同一个模板发给不同
            # 网段的设备时，这个值会各自不同（在 _nac_build_plan 里逐台渲染）。
            values[name] = tftp_server_value(device_value(device or {}, "ip"),
                                             bind_ip=tftp_bind, local_ips=local_ips)
    return values


def command_warnings(command: str) -> list:
    """返回这条命令命中的危险模式说明（可能为空）。"""
    text = (command or "").strip()
    hits = []
    for pattern, label in DANGEROUS_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            hits.append(label)
    return hits


def split_commands(content: str) -> list:
    """模板内容拆成一条条命令：忽略空行与 `#` 注释。"""
    lines = []
    for raw in (content or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


# --------------------------------------------------------------- SSH 连接
def _legacy_transport_hack() -> int:
    """把 ssh-rsa 之类"老算法"加回 paramiko 的候选列表。

    H3C 交换机的 SSH 服务端通常只提供 ssh-rsa 主机密钥和 group14-sha1 之类的
    老算法；paramiko 新版本把它们从首选列表里拿掉了，这里按需补回去。
    只在第一次握手失败后调用，正常设备不受影响。

    返回真正补进去的算法个数。返回 0 说明这个 paramiko 已经把老算法删干净了
    （4.0 起连 `ssh-rsa` 的实现都没了），再重试一次结果完全相同。
    """
    from paramiko.transport import Transport

    added = 0
    for attr, extra, table_name in (
        ("_preferred_kex", ("diffie-hellman-group-exchange-sha1",
                            "diffie-hellman-group14-sha1",
                            "diffie-hellman-group1-sha1"), "_kex_info"),
        ("_preferred_keys", ("ssh-rsa", "ssh-dss"), "_key_info"),
        ("_preferred_ciphers", ("aes128-cbc", "3des-cbc"), "_cipher_info"),
        ("_preferred_macs", ("hmac-sha1", "hmac-md5"), "_mac_info"),
    ):
        table = getattr(Transport, table_name, None) or {}
        current = list(getattr(Transport, attr, ()) or ())
        for name in extra:
            # 只补这个版本真正实现了的算法：名字不在实现表里，加进去会让协商直接报错
            if name in current or name not in table:
                continue
            current.append(name)
            added += 1
        setattr(Transport, attr, tuple(current))
    return added


def _advice(exc) -> str:
    """paramiko 装得过新时，把"连不上老设备"翻译成一句能照做的中文建议。

    只对"老算法被移除"这一类失败追加建议，其它错误原样返回，免得乱指挥。
    """
    low = str(exc or "").lower()
    if not any(key in low for key in ("host key", "kex algorithm")):
        return ""
    table = getattr(getattr(paramiko, "Transport", None), "_key_info", None) or {}
    if "ssh-rsa" in table:
        return ""  # 这个版本还认 ssh-rsa，连不上是别的原因
    version = getattr(paramiko, "__version__", "未知")
    return ("。当前环境的 paramiko " + str(version) +
            " 已移除 ssh-rsa / SHA-1 算法（H3C 等交换机只提供这些），"
            "请执行 py -3 -m pip install \"paramiko>=3.0.0,<4.0.0\" 后重启程序")


def _connect(creds: dict, timeout: float = SSH_TIMEOUT):
    if paramiko is None:
        raise NacError("缺少 paramiko 库，无法使用 SSH 功能（请安装 requirements.txt）")
    host = (creds.get("host") or "").strip()
    if not host:
        raise NacError("设备地址为空")
    if not (creds.get("username") or "").strip():
        raise NacError("没有可用的 SSH 登录用户名，请先在设备列表里配置凭据")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs = dict(
        hostname=host,
        port=int(creds.get("port") or 22),
        username=creds.get("username") or "",
        password=creds.get("password") or "",
        timeout=timeout,
        banner_timeout=timeout,
        auth_timeout=timeout,
        look_for_keys=False,
        allow_agent=False,
    )
    try:
        client.connect(**kwargs)
        return client
    except Exception as exc:  # 老设备/老算法：补一次再试
        first = exc
    try:
        added = _legacy_transport_hack()
    except ImportError:
        added = 0
    if not added:
        # 这个 paramiko 已经补不进任何老算法了，重试结果必然一样：直接报错，省一次超时
        client.close()
        raise NacError(f"SSH 连接失败：{_brief(first)}{_advice(first)}") from first
    try:
        client.connect(**kwargs)
        return client
    except Exception as exc:
        client.close()
        raise NacError(f"SSH 连接失败：{_brief(exc or first)}{_advice(exc or first)}") from exc


def _brief(exc) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    return text.split("\n")[0][:300]


def guess_model(text: str) -> str:
    """从 `display version` 回显里猜型号，取不到就给空串。

    H3C 的惯例是「<型号> uptime is ...」这一行，先认它；其次「<型号> with N Processor」；
    再不行退到带 H3C/Comware 的版本行。登录横幅里的版权行也带 H3C，得先跳过 ——
    不然"型号"那一栏会显示成一串版权声明。
    """
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]

    def banner(line: str) -> bool:
        return line.startswith("*") or "Copyright" in line

    for line in lines:
        if banner(line):
            continue
        hit = re.match(r"^(?P<model>[^,]+?)\s+uptime is\b", line)
        if hit:
            return hit.group("model").strip()[:80]
    for line in lines:
        if banner(line):
            continue
        hit = re.match(r"^(?P<model>\S+)\s+with\s+\d+\s+Processor", line)
        if hit:
            return hit.group("model")[:80]
    for line in lines:
        if banner(line):
            continue
        if re.search(r"(H3C|Comware|Software)", line, re.IGNORECASE):
            return line[:80]
    return ""


def test_connection(creds: dict, timeout: float = SSH_TIMEOUT) -> dict:
    """开一条会话跑 `display version`，用来验证凭据与连通性。"""
    session = NacSession(creds, timeout=timeout)
    session.open()
    try:
        text = session.run_once("display version", timeout=8.0)
    finally:
        session.close()
    return {"output": text.strip()[-4000:], "model": guess_model(text)}


def detect_errors(text: str) -> list:
    """从设备回显里挑出失败行，返回 [{"label", "line"}]。"""
    hits = []
    for raw in (text or "").splitlines():
        # 回显里常带退格/回车残留，先清掉再比对
        line = raw.replace("\x08", "").replace("\r", "").strip()
        if not line:
            continue
        for pattern, label in ERROR_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                hits.append({"label": label, "line": line[:200]})
                break
    return hits


# ------------------------------------------------- 只读查询命令（固定命令）
# 「获取静默 MAC 地址」只用这一条固定只读命令，由后端写死、界面不能改：
# 免得哪次手滑把配置类命令当查询跑。
# `display mac-authentication` 的回显里有一段「Silent MAC users:」，是设备自己
# 统计的"还没通过认证（静默）"的终端，MAC / VLAN / 接入端口 / 端口索引都给了。
# 早先的做法是拿 MAC 表减掉在线认证用户，会把上联口学到的骨干 MAC 也算成静默
# 终端，所以改成直接读设备这一段。
SILENT_MAC_COMMANDS = ("display mac-authentication",)

# 「Silent MAC users:」段名、该段的列标题、以及一行数据
_SILENT_HEADER_RE = re.compile(r"^\s*Silent MAC users\s*[:：]\s*$")
_SILENT_COLUMN_RE = re.compile(r"^\s*MAC address\s+VLAN ID\s+From port", re.I)
_SILENT_ROW_RE = re.compile(
    r"^\s*(?P<mac>"
    r"(?:[0-9A-Fa-f]{4}[.:-]){2}[0-9A-Fa-f]{4}"
    r"|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
    r")"
    r"(?:\s+(?P<vlan>\d+))?"
    r"(?:\s+(?P<port>[A-Za-z][\w/.:-]*))?"
    r"(?:\s+(?P<index>\d+))?"
    r"(?:\s+\S+)*\s*$")
# 设备自报的在线认证用户数：`Online MAC-auth wired users : 15`
_ONLINE_COUNT_RE = re.compile(r"Online MAC-auth\s+\S*\s*users\s*[:：]\s*(\d+)", re.I)
# 回显最多留这么多字符给界面看（这段回显可能很长，够定位就够了）
RAW_LIMIT = 40000


def extract_silent_users(text: str) -> list:
    """读 `display mac-authentication` 里「Silent MAC users:」那一段。

    返回 `[{"mac": "6C-1F-F7-21-74-3D", "vlan": "103", "port": "GE1/0/2", "index": "2"}]`。
    没有静默终端时设备不打这一段，返回空列表；看到认不出来的行就收工，
    免得把后面每个端口的「MAC address / Auth state」表混进来。
    注意别把空行当段落结束：SSH 抓回来的回显每行之间都夹着一个空行。
    """
    rows, inside, seen = [], False, set()
    for line in (text or "").splitlines():
        if not inside:
            if _SILENT_HEADER_RE.match(line):
                inside = True
            continue
        if not line.strip():
            continue                   # 回显里每行后面都有个空行，跳过
        if _SILENT_COLUMN_RE.match(line):
            continue                   # 列标题行
        hit = _SILENT_ROW_RE.match(line)
        if not hit:
            break                      # 换段了（如 GigabitEthernet1/0/1 is link-up）
        try:
            mac = normalize_mac(hit.group("mac"))
        except ValueError:
            break
        if mac in seen:
            continue
        seen.add(mac)
        rows.append({"mac": mac, "vlan": hit.group("vlan") or "",
                     "port": hit.group("port") or "", "index": hit.group("index") or ""})
    return rows


def extract_online_count(text: str) -> int:
    """读设备自报的在线认证用户数（读不到就给 0，只当参考值用）。"""
    hit = _ONLINE_COUNT_RE.search(text or "")
    return int(hit.group(1)) if hit else 0


def read_silent_macs(creds: dict, timeout: float = SSH_TIMEOUT) -> dict:
    """跑固定只读命令，读出这台设备上"静默"（还没通过认证）的终端 MAC。

    读的是设备自己那段「Silent MAC users:」，命令不支持或这段为空时都在 notes
    里说明，界面照常给出结论，不会因为读不到就整个按钮失灵。
    """
    session = NacSession(creds, timeout=timeout)
    session.open()
    outputs, full = [], []
    try:
        # 先让登录横幅 / screen-length disable 的回显落地，免得混进第一条命令的输出
        session.wait_quiet(quiet=0.8, timeout=8.0)
        for command in SILENT_MAC_COMMANDS:
            # run_once 会等提示符回来：这段回显比命令回显晚 1 秒多才吐出来，
            # 按"安静 0.6 秒"判定会读空
            text = session.run_once(command, timeout=25.0)
            full.append(text)
            outputs.append({"command": command, "output": text.strip()[:RAW_LIMIT]})
    except NacError:
        raise
    except Exception as exc:  # noqa: BLE001 - 设备侧异常五花八门，统一转成人话
        raise NacError(f"读取静默 MAC 失败：{_brief(exc)}") from exc
    finally:
        session.close()

    # 解析用完整回显（只给界面看的那份会被 RAW_LIMIT 截断）
    raw = full[0] if full else ""
    users = extract_silent_users(raw)
    online_count = extract_online_count(raw)
    notes = []
    if any(hit["label"] in ("无法识别的命令", "命令不完整", "命令有歧义")
           for hit in detect_errors(raw)):
        notes.append("设备不认「" + SILENT_MAC_COMMANDS[0] + "」，没能读到静默终端")
    elif not users:
        notes.append("这段回显里没有「Silent MAC users」，说明当前没有静默终端")
    return {"items": [row["mac"] for row in users], "users": users,
            "silent_count": len(users), "online_count": online_count,
            "commands": list(SILENT_MAC_COMMANDS), "notes": notes,
            "outputs": outputs}


# ----------------------------------------------------- Portal 认证（只读查询）
# 两条固定只读命令，后端写死、界面不能改：
#   1) system-view → user-group <组名> → display this：组里登记的全部用户名
#   2) display portal user all：设备上当前在线的 portal 用户，带 MAC / IP
# 注意 `user-group` 是 system-view 下的子视图，读完必须 quit 回退，否则后面
# 那条 `display portal user all` 会在用户组视图里执行、直接报错。
PORTAL_GROUP_CMDS = ("system-view", "user-group {group}", "display this", "quit")
# 末尾不再发 quit：在用户视图里 quit 就是退出登录、通道会直接关掉，
# 读完 close() 自己断开就够了
PORTAL_ONLINE_CMDS = ("display portal user all",)

# 用户组配置里的成员行：`identity-member user aiqianyan`
_PORTAL_MEMBER_RE = re.compile(r"^\s*identity-member\s+user\s+(\S+)\s*$", re.I)
# 在线用户块：`Username: zhouzijian` 与 `State: Online`
_PORTAL_USER_RE = re.compile(r"^\s*Username\s*[:：]\s*(\S+)\s*$", re.I)
_PORTAL_STATE_RE = re.compile(r"^\s*State\s*[:：]\s*(\S+)", re.I)
# 会话表的列标题（`MAC  IP  VLAN  Interface`），标题之后才是数据行
_PORTAL_COLUMN_RE = re.compile(r"^\s*MAC\s+IP\s+VLAN\s+Interface\s*$", re.I)
# 会话数据行：`70d8-2397-b035  10.20.207.12  --  Route-Aggregation10`
# MAC 兼容 4-4-4 与 6 段两种写法，IP 只认 IPv4（portal 用户都是 v4）
_PORTAL_SESSION_RE = re.compile(
    r"^\s*(?P<mac>(?:[0-9A-Fa-f]{4}[-:.]){2}[0-9A-Fa-f]{4}"
    r"|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})"
    r"\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b"
)
# 设备自报的在线用户总数：`Total portal users: 12`（只当参考值）
_PORTAL_TOTAL_RE = re.compile(r"Total portal users\s*[:：]\s*(\d+)", re.I)


def _portal_online_complete(text: str) -> bool:
    """`display portal user all` 的回显是否已经吐全。

    现场 940 个在线用户时设备回显 41 万字符，是分批吐的，两批之间可能安静 2 秒以上：
    只靠「安静 1.5 秒」判定收工会把后面几百个用户（以及排在后面的 zhangshihao 这类）
    整段丢掉，页面上就显示"不在线"。所以拿设备自报的 `Total portal users: N`
    当靶子，读到 N 个 `Username:` 段才算完。
    """
    text = text or ""
    hit = _PORTAL_TOTAL_RE.search(text)
    if not hit:
        return False
    try:
        expect = int(hit.group(1))
    except (TypeError, ValueError):
        return False
    return expect > 0 and text.count("Username:") >= expect


def extract_group_users(text: str) -> list:
    """从 `user-group X` 的 `display this` 里读出所有用户名（去重、保留原顺序）。

    回显里第一条是提示符 + 命令本身（如 `[FW2-21F-ugroup-system]dis this`），
    真正的成员只有 `identity-member user <名字>` 这一种行，别的都跳过。
    """
    names, seen = [], set()
    for line in (text or "").splitlines():
        hit = _PORTAL_MEMBER_RE.match(line)
        if not hit:
            continue
        name = hit.group(1).strip()
        if not name or name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def extract_online_users(text: str) -> list:
    """读 `display portal user all`，返回每个在线用户的 MAC / IP 会话。

    一个用户一段：`Username:` 开头、`State: Online`，中间可有一段会话表
    （列标题 `MAC IP VLAN Interface` 之后是 `70d8-2397-b035 10.20.207.12 ...`）。
    同一个用户可能有多条会话，逐行收进来；遇到 `Authorization information:` 之类
    的收尾文字就退出表内状态，免得把后面的统计行当成会话。
    """
    users, current, in_table = [], None, False
    for line in (text or "").splitlines():
        hit = _PORTAL_USER_RE.match(line)
        if hit:
            current = {"username": hit.group(1).strip(), "state": "", "sessions": []}
            users.append(current)
            in_table = False
            continue
        if current is None:
            continue
        if _PORTAL_COLUMN_RE.match(line):
            in_table = True
            continue
        hit = _PORTAL_STATE_RE.match(line)
        if hit:
            current["state"] = hit.group(1).strip().lower()
            continue
        if in_table:
            # 设备回显常常是「一行内容 + 一行空白」（\r\r\n 这类），空行不能当作会话表结束：
            # 列标题后面紧跟的空行会把表关掉，一行会话也收不到 —— 现场 fw1 就是这样
            # 只同步到用户名、IP / MAC 全空
            if not line.strip():
                continue
            ses = _PORTAL_SESSION_RE.match(line)
            if ses:
                current["sessions"].append({"ip": ses.group("ip"),
                                            "mac": ses.group("mac")})
            else:
                in_table = False
    for item in users:
        item["online"] = item["state"] == "online"
    return users


def merge_portal_users(group_users: list, online_users: list) -> list:
    """把「组里全部用户」和「当前在线用户」按用户名合并成一张表。

    返回 ``[{"username", "in_group", "online", "sessions": [{"ip", "mac"}]}]``：
    组里登记、当前不在线的用户 sessions 为空；在线但不在这个组里的用户也列出来
    （它确实是从这台设备上线的），用 in_group 区分，界面上标一下就行。
    """
    order, merged = [], {}

    def ensure(name: str) -> dict:
        if name not in merged:
            merged[name] = {"username": name, "in_group": False, "online": False,
                            "sessions": []}
            order.append(name)
        return merged[name]

    for name in group_users:
        ensure(name)["in_group"] = True
    for item in online_users:
        entry = ensure(item["username"])
        entry["online"] = entry["online"] or bool(item.get("online"))
        for ses in item.get("sessions") or []:
            pair = {"ip": ses.get("ip") or "", "mac": ses.get("mac") or ""}
            if pair not in entry["sessions"]:
                entry["sessions"].append(pair)
    return [merged[name] for name in order]


def sort_portal_rows(rows: list) -> list:
    """在线的排前面，其余按用户名排序 —— 组里常常几百个用户，打开先看在线的。"""
    return sorted(rows, key=lambda item: (0 if item.get("online") else 1,
                                          str(item.get("username") or "").lower()))


def read_portal_data(creds: dict, user_group: str = "system",
                     timeout: float = SSH_TIMEOUT) -> dict:
    """读一个用户组的全部用户 + 设备上在线的 portal 用户，并合并成一张表。

    返回 ``{"rows", "group_users", "online_users", "total", "online", "raw",
    "commands", "outputs", "notes", "device_total"}``；rows 已按用户名合并，
    一个用户名一条，sessions 里是它对应的 IP / MAC 组合。
    """
    group = str(user_group or "system").strip() or "system"
    commands = [item.format(group=group)
                for item in PORTAL_GROUP_CMDS + PORTAL_ONLINE_CMDS]
    session = NacSession(creds, timeout=timeout)
    session.open()
    outputs, chunks = [], []
    try:
        # 先让登录横幅 / screen-length disable 的回显落地，免得混进第一条命令的输出
        session.wait_quiet(quiet=0.8, timeout=8.0)
        for index, command in enumerate(commands):
            # 用户组人多时 `display this` 回显很长，给足 25 秒
            last = index == len(commands) - 1
            if last:
                # `display portal user all` 是大回显（现场 940 人 ≈ 41 万字符），
                # 必须按设备自报总数校验读全，否则尾部/首部用户会被截掉
                text = session.run_until(command, done=_portal_online_complete,
                                         timeout=45.0, quiet=5.0)
            else:
                text = session.run_once(command, timeout=25.0)
            chunks.append(text)
            outputs.append({"command": command, "output": text.strip()[:RAW_LIMIT]})
    except NacError:
        raise
    except Exception as exc:  # noqa: BLE001 - 设备侧异常五花八门，统一转成人话
        raise NacError(f"读取 portal 用户失败：{_brief(exc)}") from exc
    finally:
        session.close()

    raw = "\n".join(chunks)
    # 按下标取两段回显：第 3 条是组配置，第 5 条是在线用户；取不到就退回整体解析
    group_raw = chunks[2] if len(chunks) > 2 else raw
    online_raw = chunks[4] if len(chunks) > 4 else raw
    group_users = extract_group_users(group_raw)
    online_users = extract_online_users(online_raw)
    rows = sort_portal_rows(merge_portal_users(group_users, online_users))
    hit = _PORTAL_TOTAL_RE.search(online_raw)
    notes = []
    for err in detect_errors(raw):
        if err["label"] in ("无法识别的命令", "命令不完整", "命令有歧义"):
            notes.append("设备不认命令：%s（%s）" % (err["line"], err["label"]))
    if not group_users and not online_users:
        notes.append("没读到任何用户：确认设备上有「%s」用户组、且 SSH 回显正常" % group)
    return {"rows": rows, "group_users": group_users, "online_users": online_users,
            "total": len(rows), "online": sum(1 for item in rows if item["online"]),
            "device_total": int(hit.group(1)) if hit else 0,
            "raw": raw[:RAW_LIMIT * 2], "commands": commands,
            "outputs": outputs, "notes": notes}


def execute_commands(creds: dict, commands: list, timeout: float = SSH_TIMEOUT) -> dict:
    """把一串命令逐条下发到设备，执行完就断开（不占用会话池）。

    逐条发、逐条等提示符：`system-view` 切视图时如果一口气灌一整批命令，
    后面的行容易在视图还没切好的时候被设备吃掉。
    单条失败不中断（按约定"继续执行、最后汇总"），失败行在这里挑出来给界面标红。
    """
    commands = [str(item) for item in (commands or []) if str(item).strip()]
    if not commands:
        raise NacError("模板里没有可执行的命令")
    session = NacSession(creds, timeout=timeout)
    session.open()
    outputs, errors = [], []
    try:
        for command in commands:
            # run_once 会等提示符回来：设备的报错行比回显晚，按"安静"判定会漏掉
            # `% Unrecognized command` 之类，界面就会误报成功
            chunk = session.run_once(command, timeout=20.0)
            outputs.append(chunk)
            for hit in detect_errors(chunk):
                errors.append({"command": command, "label": hit["label"], "line": hit["line"]})
    except NacError:
        raise
    except Exception as exc:  # noqa: BLE001 - 设备侧异常五花八门，统一转成人话
        raise NacError(f"下发命令失败：{_brief(exc)}") from exc
    finally:
        session.close()
    return {"ok": not errors, "output": "".join(outputs).strip(),
            "errors": errors, "commands": commands}


# ------------------------------------------------ Portal 用户创建（配置类）
# 「添加用户/修改密码」按钮下发的就是现场手敲的这一串：建 network 类本地用户、开
# lan-access / portal 两种服务类型、再挂进用户组。
# 用户已经存在时只改密码（password simple），不动它原来的服务类型和用户组，
# 免得"改个密码"顺手把别人的配置覆盖了。
# 三个字段都是界面传进来的，只允许"一个词"：带空格 / 换行就会被设备当成
# 另一条命令，所以在拼命令之前先拒掉。
def _one_token(label: str, value: str, limit: int = 64) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{label}不能为空")
    if len(text) > limit:
        raise ValueError(f"{label}最多 {limit} 个字符")
    if any(ch.isspace() or ch in "\x00\x7f" for ch in text):
        raise ValueError(f"{label}不能包含空格或换行")
    return text


_PORTAL_USER_TOTAL_RE = re.compile(r"Total\s+(\d+)\s+user", re.I)


def portal_user_commands(username: str, password: str, group: str = "system",
                         exists: bool = False) -> list:
    """要下发的命令：exists=True 只改密码，否则新建用户（顺序与现场一致）。"""
    user = _one_token("用户名", username)
    pwd = _one_token("密码", password)
    if exists:
        return [
            "system-view",
            f"local-user {user} class network",
            f"password simple {pwd}",
            "quit",
        ]
    grp = _one_token("用户组", group or "system")
    return [
        "system-view",
        f"local-user {user} class network",
        f"password simple {pwd}",
        "service-type lan-access",
        "service-type portal",
        "quit",
        f"user-group {grp}",
        f"identity-member user {user}",
        "quit",
    ]


def portal_user_exists(creds: dict, username: str,
                       timeout: float = SSH_TIMEOUT):
    """设备上有没有这个本地用户：True / False；查不出来返回 None。

    用 `display local-user username x` 只读判断：老版本不认 username 关键字时
    回 "Unrecognized command"，这里返回 None，调用方按"新建"处理（保持老行为）。
    """
    user = _one_token("用户名", username)
    try:
        result = execute_commands(creds, [f"display local-user username {user}"],
                                  timeout=timeout)
    except Exception:  # noqa: BLE001 - 判断失败不该挡住后面的下发
        return None
    text = str(result.get("output") or "")
    low = text.lower()
    if "does not exist" in low or "no matching" in low:
        return False
    hit = _PORTAL_USER_TOTAL_RE.search(text)
    if hit:
        return int(hit.group(1)) > 0
    return None


def create_portal_user(creds: dict, username: str, password: str,
                       group: str = "system", timeout: float = SSH_TIMEOUT) -> dict:
    """建 Portal 认证用户；设备上已有同名用户时只改密码。"""
    exists = portal_user_exists(creds, username, timeout=timeout)
    commands = portal_user_commands(username, password, group, exists=bool(exists))
    result = execute_commands(creds, commands, timeout=timeout)
    result["username"] = str(username or "").strip()
    result["group"] = str(group or "system").strip() or "system"
    result["existed"] = bool(exists)      # 查不出来时按"新建"走
    return result


class NacSession:
    """一条交互式 SSH 会话：后台线程持续读，调用方按游标取增量输出。"""

    def __init__(self, creds: dict, timeout: float = SSH_TIMEOUT, screen_length: bool = True):
        self.creds = creds
        self.timeout = timeout
        self.screen_length = screen_length
        self.client = None
        self.channel = None
        self.alive = False
        self.error = ""
        self.created = time.time()
        self.touched = time.time()
        self._lock = threading.Lock()
        self._chunks: list = []
        self._buf_len = 0
        self._reader = None
        self._stop = threading.Event()

    # ------------------------------------------------------------ 生命周期
    def open(self) -> "NacSession":
        self.client = _connect(self.creds, self.timeout)
        self.channel = self.client.invoke_shell(width=200, height=1000)
        self.channel.settimeout(0.0)
        self.alive = True
        self._reader = threading.Thread(target=self._read_loop, name="nac-session-read",
                                        daemon=True)
        self._reader.start()
        if self.screen_length:
            # 关掉分页，否则输出会卡在 ---- More ---- 上，看起来像"命令没反应"。
            # 只影响本会话的终端参数，退出登录即恢复，不写设备配置。
            self.send("screen-length disable")
            self.wait_quiet(0.8, timeout=3.0)
        return self

    def close(self) -> None:
        self.alive = False
        self._stop.set()
        for handle in (self.channel, self.client):
            try:
                if handle is not None:
                    handle.close()
            except Exception:
                pass
        self.channel = None
        self.client = None

    def _read_loop(self) -> None:
        while not self._stop.is_set():
            try:
                if self.channel is None:
                    break
                if self.channel.recv_ready():
                    data = self.channel.recv(65535)
                    if not data:
                        break
                    self._append(data.decode("utf-8", "replace"))
                elif self.channel.exit_status_ready() and not self.channel.recv_ready():
                    # H3C 一般不主动关会话，这里只做兜底判断
                    time.sleep(0.2)
                else:
                    time.sleep(0.05)
            except Exception as exc:
                self.error = _brief(exc)
                break
        self.alive = False

    def _append(self, text: str) -> None:
        with self._lock:
            self._chunks.append(text)
            self._buf_len += len(text)
            while self._buf_len > BUFFER_LIMIT and len(self._chunks) > 1:
                self._buf_len -= len(self._chunks.pop(0))

    # ------------------------------------------------------------ 读取输出
    def read(self, cursor: int = 0) -> tuple:
        """取游标之后的输出，返回 `(新游标, 文本)`。"""
        with self._lock:
            cursor = max(0, int(cursor or 0))
            if cursor >= len(self._chunks):
                # 游标越界（会话被回收过）时返回全部，前端至少能看到最近内容
                if cursor > len(self._chunks):
                    cursor = 0
                else:
                    return len(self._chunks), ""
            text = "".join(self._chunks[cursor:])
            return len(self._chunks), text

    def text(self) -> str:
        with self._lock:
            return "".join(self._chunks)

    def wait_quiet(self, quiet: float = 0.6, timeout: float = 8.0) -> str:
        """等到"输出安静下来"或出现提示符；返回本次新读到的输出。"""
        start = time.time()
        last_len = -1
        last_change = time.time()
        while time.time() - start < timeout:
            current = self.text()
            if len(current) != last_len:
                last_len = len(current)
                last_change = time.time()
            elif time.time() - last_change >= quiet:
                return current
            if PROMPT_RE.search(current[-200:]) and time.time() - last_change >= 0.25:
                return current
            if not self.alive:
                break
            time.sleep(0.1)
        return self.text()

    # ------------------------------------------------------------ 发送命令
    def send(self, text: str) -> None:
        if not self.channel:
            raise NacError("SSH 会话已断开")
        self.touched = time.time()
        payload = text if text.endswith("\n") else text + "\n"
        try:
            # H3C 期望 CRLF 或 LF 都行，用 \r 更接近真实终端
            self.channel.send(payload.replace("\n", "\r"))
        except Exception as exc:
            raise NacError(f"下发命令失败：{_brief(exc)}") from exc

    def run_once(self, command: str, timeout: float = 8.0,
                 quiet: float = 1.5) -> str:
        """发一条命令，等它真的跑完，把这次输出整段返回（含回显）。

        ``quiet`` 是「输出安静多久算跑完」的兜底口径，默认 1.5 秒。ping 这类
        命令要放大：目标不通时设备每包要等 2 秒超时才打一行 Request time out，
        1.5 秒的静默阈值会在第一个超时行出现之前就收工，只剩标题行 —— 统计行
        读不到，判定不了通不通（现场 #32 就是这样）。
        """
        before = len(self.text())
        self.send(command)
        self.wait_prompt(since=before, timeout=timeout, quiet=quiet)
        return self.text()[before:]

    def wait_prompt(self, since: int = 0, timeout: float = 20.0,
                    quiet: float = 1.5) -> str:
        """等一条命令真的跑完：提示符重新回到输出末尾。

        不能只按 wait_quiet 的"安静 0.6 秒"收工 —— 设备是先回显命令、隔 1 秒
        多才吐 MAC 表 / 报错行，按安静判定会提前返回，把这一条的结果算到下一条
        头上（下发时更糟：`% Unrecognized command` 被漏掉，界面误报成功）。
        提示符兜不住时才退化成"安静 quiet 秒"（分页 ---- More ----、交互式提问）。
        """
        start = time.time()
        # 发送后先留一小段时间：登录横幅的尾巴也是一句提示符，别把它当成本条命令跑完了
        grace = start + 0.2
        last_len = -1
        last_change = time.time()
        while time.time() - start < timeout:
            current = self.text()
            if len(current) != last_len:
                last_len = len(current)
                last_change = time.time()
            elif time.time() - last_change >= quiet:
                return current
            if (time.time() >= grace and len(current) > since
                    and PROMPT_RE.search(current[-200:])):
                return current
            if not self.alive:
                break
            time.sleep(0.1)
        return self.text()

    def run_until(self, command: str, done=None, timeout: float = 45.0,
                  quiet: float = 5.0) -> str:
        """发一条命令，读到 done(text) 成立或超时才收工。

        `run_once` 在设备分批吐大回显（两批之间静默 1~3 秒）时会提前返回，
        只拿到前面一部分。凡是"设备自己报了总数、能据此校验读全没读全"的命令
        （比如 `display portal user all` 的 `Total portal users: N`）都走这里。
        """
        before = len(self.text())
        self.send(command)
        start = time.time()
        last_len, last_change = -1, time.time()
        while time.time() - start < timeout:
            current = self.text()
            if len(current) != last_len:
                last_len, last_change = len(current), time.time()
            body = current[before:]
            if done is not None and done(body):
                time.sleep(0.3)  # 收个尾，别把最后的会话行切掉
                return self.text()[before:]
            if time.time() - last_change >= quiet:
                return body
            if not self.alive:
                break
            time.sleep(0.1)
        return self.text()[before:]

    def run_commands(self, commands: list, per_line: float = 0.35,
                     timeout: float = 20.0) -> str:
        """逐条下发命令，返回完整输出（含回显）。"""
        before = len(self.text())
        joined = "\n".join(commands)
        self.send(joined)
        # 逐行发的时候设备需要时间切视图，按行数给足等待时间
        budget = min(60.0, max(timeout, 1.2 * len(commands) + 2.0))
        self.wait_quiet(quiet=max(0.5, per_line), timeout=budget)
        return self.text()[before:]


class SessionManager:
    """会话池：浏览器只拿到一个 sid，真正的连接留在这里。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._items: dict = {}

    def open(self, device: dict, creds: dict) -> dict:
        self.close_idle()
        session = NacSession(creds)
        session.open()
        sid = uuid.uuid4().hex[:16]
        info = {
            "sid": sid,
            "device_id": int(device.get("id") or 0),
            "device_name": device.get("name") or device.get("ip") or "",
            "ip": creds.get("host") or "",
            "username": creds.get("username") or "",
            "created": time.time(),
        }
        with self._lock:
            self._items[sid] = (session, info)
        return info

    def get(self, sid: str):
        with self._lock:
            return self._items.get(str(sid or ""))

    def read(self, sid: str, cursor: int = 0) -> dict:
        item = self.get(sid)
        if not item:
            raise NacError("会话不存在或已断开，请重新连接")
        session, info = item
        cursor, text = session.read(cursor)
        return {"sid": info["sid"], "cursor": cursor, "text": text,
                "alive": bool(session.alive), "error": session.error,
                "device_id": info["device_id"], "device_name": info["device_name"]}

    def write(self, sid: str, text: str) -> dict:
        item = self.get(sid)
        if not item:
            raise NacError("会话不存在或已断开，请重新连接")
        session, info = item
        if not session.alive:
            raise NacError("会话已断开" + (f"：{session.error}" if session.error else ""))
        session.send(text)
        return {"sid": info["sid"], "alive": True}

    def close(self, sid: str) -> bool:
        with self._lock:
            item = self._items.pop(str(sid or ""), None)
        if not item:
            return False
        item[0].close()
        return True

    def close_idle(self) -> int:
        cut = time.time() - SESSION_IDLE
        with self._lock:
            expired = [sid for sid, (session, _info) in self._items.items()
                       if session.touched < cut or not session.alive]
            items = [self._items.pop(sid) for sid in expired]
        for session, _info in items:
            session.close()
        return len(items)

    def list(self) -> list:
        with self._lock:
            return [dict(info, alive=session.alive, idle=int(time.time() - session.touched))
                    for session, info in self._items.values()]

    def close_all(self) -> None:
        with self._lock:
            items = list(self._items.values())
            self._items.clear()
        for session, _info in items:
            session.close()


# 整个进程共用一份会话池（Web 后端是单进程多线程）
SESSIONS = SessionManager()
