"""指标单位的计量分组与换算。

设备指标可以分别指定「采集单位」（设备上报值的单位）与「展示单位」：采集回来
的原始值先按两者之间的进制换算，再在图例、列表与曲线里渲染，页面上显示的一律
是换算后的数值与展示单位。

单位按量纲分组，只有同组的两个单位才做线性换算（如 bps -> Mbps 是除以 10^6）。
**比特与字节属于同一个量纲**（1 B/s = 8 bps、1 B = 8 b），所以采集单位是 Mbps 时，
展示单位也能选 MB/s（100 Mbps 显示成 11.9 MB/s）；小写 b 是比特、大写 B 是字节，
解析时大小写敏感，`Kb` 与 `KB` 是两个不同的单位。
老数据库里的单位字段是自由文本（如 %、℃、MB），认不出来时按「不换算」处理，
历史数据因此不受影响；跨量纲的两组（例如 bps 与 s）同样按原值展示。
"""

# (组键, 组名, ((单位, 相对本组基准的倍数), ...))
UNIT_GROUPS = (
    ("number", "纯数值", (("", 1), ("个", 1), ("次", 1), ("条", 1))),
    ("percent", "百分比", (("%", 1),)),
    ("time", "时间", (("ms", 0.001), ("s", 1), ("min", 60),
                     ("hour", 3600), ("day", 86400))),
    # 速率：比特与字节是同一个量纲（1 B/s = 8 bps），合成一组之后「展示单位」
    # 下拉里既能选 Mbps 也能选 MB/s，换算按 8 倍走
    ("rate", "速率（比特 / 字节）", (
        ("bps", 1), ("Kbps", 1e3), ("Mbps", 1e6), ("Gbps", 1e9), ("Tbps", 1e12),
        ("B/s", 8), ("KB/s", 8 * 1024), ("MB/s", 8 * 1024 ** 2),
        ("GB/s", 8 * 1024 ** 3),
    )),
    # 数据量：同理把 bit 系列并进来（1 B = 8 b）；小写 b 是比特、大写 B 是字节
    ("byte", "数据量（Byte / bit）", (
        ("B", 8), ("KB", 8 * 1024), ("MB", 8 * 1024 ** 2), ("GB", 8 * 1024 ** 3),
        ("TB", 8 * 1024 ** 4),
        ("b", 1), ("Kb", 1024), ("Mb", 1024 ** 2), ("Gb", 1024 ** 3),
        ("Tb", 1024 ** 4),
    )),
    ("packet", "包速率", (("pps", 1), ("Kpps", 1e3), ("Mpps", 1e6))),
    ("freq", "频率", (("Hz", 1), ("KHz", 1e3), ("MHz", 1e6), ("GHz", 1e9))),
    ("voltage", "电压", (("mV", 0.001), ("V", 1), ("kV", 1000))),
    ("current", "电流", (("mA", 0.001), ("A", 1))),
    ("power", "功率", (("W", 1), ("kW", 1000))),
    ("temp", "温度", (("℃", 1),)),
    ("signal", "信号", (("dBm", 1),)),
)

# 图例样式：折线 / 时间（按「天-时-分-秒」显示）/ 纯数值
CHART_STYLES = ("line", "time", "value")

# 常见写法 -> 单位表里的标准名（老库里的自由文本、页面手输都走这里）
_ALIASES = {
    "sec": "s", "secs": "s", "second": "s", "seconds": "s", "秒": "s",
    "minute": "min", "minutes": "min", "分钟": "min",
    "h": "hour", "hr": "hour", "hours": "hour", "小时": "hour",
    "毫秒": "ms",
    "kbps": "Kbps", "mbps": "Mbps", "gbps": "Gbps", "tbps": "Tbps",
    "kb": "KB", "mb": "MB", "gb": "GB", "tb": "TB",
    "kbyte": "KB", "mbyte": "MB", "gbyte": "GB", "tbyte": "TB",
    "kb/s": "KB/s", "mb/s": "MB/s", "gb/s": "GB/s",
    # 速率的另一族写法：大写 B 是字节、小写 b 是比特，两种都要认
    "b/s": "bps", "Kb/s": "Kbps", "Mb/s": "Mbps", "Gb/s": "Gbps", "Tb/s": "Tbps",
    "Bps": "B/s", "KBps": "KB/s", "MBps": "MB/s", "GBps": "GB/s",
    "count": "", "cnt": "",
    "度": "℃",
    "hz": "Hz", "khz": "KHz", "mhz": "MHz", "ghz": "GHz",
}

_UNIT_INDEX = {}
_LOWER_INDEX = {}
for _group, _label, _units in UNIT_GROUPS:
    for _unit, _factor in _units:
        _UNIT_INDEX[_unit] = (_group, _factor)
        _LOWER_INDEX.setdefault(_unit.lower(), _unit)


def normalize(unit) -> str:
    """把单位写法归一到单位表里的标准名；认不出来时原样返回。

    别名要先于「全小写索引」查：`Bps` 与 `bps`、`Mb/s` 与 `mb/s` 只差大小写，
    但它们一个是字节速率、一个是比特速率，走全小写索引就分不出来了。
    """
    text = str(unit or "").strip()
    if text in _UNIT_INDEX:
        return text
    if text in _ALIASES:
        return _ALIASES[text]
    low = text.lower()
    if low in _ALIASES:
        return _ALIASES[low]
    return _LOWER_INDEX.get(low, text)


def unit_group(unit) -> str:
    """单位所属量纲；认不出来时返回空串。"""
    hit = _UNIT_INDEX.get(normalize(unit))
    return hit[0] if hit else ""


def conversion_factor(from_unit, to_unit):
    """展示值 = 原始值 × 返回值。

    返回 1.0 表示不需要换算（两边一致，或单位认不出来）；返回 None 表示两个单位
    跨量纲、换不了，调用方应保持原值。
    """
    src = normalize(from_unit)
    dst = normalize(to_unit)
    if not src or not dst or src == dst:
        return 1.0
    left = _UNIT_INDEX.get(src)
    right = _UNIT_INDEX.get(dst)
    if not left or not right:
        return 1.0
    if left[0] != right[0]:
        return None
    return left[1] / right[1]


def convert(value, from_unit, to_unit):
    """按单位换算一个数值；换不了（跨量纲）时原样返回。"""
    if value is None or value == "":
        return value
    try:
        number = float(value)
    except (TypeError, ValueError):
        return value
    factor = conversion_factor(from_unit, to_unit)
    if factor is None or factor == 1.0:
        return value
    return number * factor


def groups_payload() -> list:
    """给页面下拉用的单位清单（按量纲分组）。"""
    return [
        {
            "key": key,
            "label": label,
            "units": [{"value": unit, "label": unit or "无单位"} for unit, _ in units],
        }
        for key, label, units in UNIT_GROUPS
    ]
