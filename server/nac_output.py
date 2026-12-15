"""命令模板「保存输出结果」的落盘实现。

模板里可以勾上「保存输出结果」，再填输出目录与文件名；目录和文件名都支持模板
变量（`{变量}`），取值跟命令渲染用的是同一份 —— 自动变量按设备填、手填变量取
执行时输入的值。所以同一个模板发给多台设备时可以一台一个文件。

路径规则：
  * 相对路径 → 落在程序数据目录下的 `nac_output\`（和安装版 `data\` 同盘，好找）
  * 绝对路径 → 照填照用（`D:\配置备份\...`、`\\server\share\...` 都认）
  * 目录里可以再套子目录；文件名只取最后一段，变量值里混进分隔符也不会意外多出一层
  * Windows 非法字符、控制字符、首尾空格与点一律清掉；`..` 这种层级直接拒掉
"""
from __future__ import annotations

import os
import re

from . import nac

# 相对路径的落脚点：<数据目录>\nac_output
DEFAULT_DIR_NAME = "nac_output"
# 文件名没写扩展名时补这个
DEFAULT_EXT = ".txt"
# Windows 文件名里不能出现的字符（含控制字符）
_BAD_CHARS_RE = re.compile(r'[\\/:*?"<>|\x00-\x1f]+')
# 单段目录名/文件名、整条路径的长度上限（Windows 传统 260 上限留出余量）
SEGMENT_LIMIT = 120
PATH_LIMIT = 240
# 目录/文件名模板本身的长度上限（接口层也拦一道）
TEMPLATE_LIMIT = 300


class OutputError(Exception):
    """路径算不出来或写不进去，消息直接给用户看。"""


def default_root(db_path: str) -> str:
    """相对路径的根：数据库所在的数据目录下的 `nac_output`。"""
    base = os.path.dirname(os.path.abspath(str(db_path or ".")))
    return os.path.join(base, DEFAULT_DIR_NAME)


def fallback_name(device_name: str = "", device_ip: str = "") -> str:
    """文件名留空时用 `设备名_IP.txt`，取不到就退到 `device.txt`。"""
    name = _clean_segment(device_name)
    ip = _clean_segment(device_ip)
    if name and ip:
        return f"{name}_{ip}{DEFAULT_EXT}"
    if name:
        return f"{name}{DEFAULT_EXT}"
    if ip:
        return f"{ip}{DEFAULT_EXT}"
    return "device" + DEFAULT_EXT


def validate_templates(save_dir: str = "", save_name: str = "",
                       declared_names=None) -> None:
    """保存模板前先挑毛病：变量没定义、目录里写死 `..`、太长，都当场报错。"""
    declared = set(declared_names or ())
    for label, text in (("输出目录", save_dir), ("输出文件名", save_name)):
        value = str(text or "").strip()
        if not value:
            continue
        if len(value) > TEMPLATE_LIMIT:
            raise ValueError(f"{label}太长了（最多 {TEMPLATE_LIMIT} 个字符）")
        missing = sorted({name for name in nac.template_variables(value)
                          if name not in declared})
        if missing:
            raise ValueError(f"{label}里用到没定义的变量：" + "、".join(missing))
        if label == "输出目录":
            for seg in value.replace("\\", "/").split("/"):
                if seg.strip() in (".", ".."):
                    raise ValueError("输出目录里不能写 . 或 .. 这样的层级")


def build_path(values: dict, save_dir: str = "", save_name: str = "",
               root: str = "", fallback: str = "") -> str:
    """渲染出这台设备的输出文件绝对路径；变量缺值或不合法就抛 OutputError。"""
    dir_text = _render(save_dir, values, "输出目录")
    name_text = _render(save_name, values, "输出文件名")

    # 文件名只认最后一段：变量值里带 `\` 或 `/` 时不会悄悄多出一层目录
    tail = name_text.replace("\\", "/").split("/")[-1] if name_text else ""
    name = _clean_segment(tail) or _clean_segment(fallback) or fallback_name()
    if "." not in name:
        name = name + DEFAULT_EXT

    cleaned_dir = _clean_dir(dir_text) if dir_text.strip() else ""
    if cleaned_dir and os.path.isabs(cleaned_dir):
        path = os.path.join(cleaned_dir, name)
    elif cleaned_dir:
        path = os.path.join(os.path.abspath(root or "."), cleaned_dir, name)
    else:
        path = os.path.join(os.path.abspath(root or "."), name)
    if len(path) > PATH_LIMIT:
        raise OutputError(f"输出路径太长（超过 {PATH_LIMIT} 个字符）：{path}")
    return path


def allocate_path(path: str, used: set) -> str:
    """同一批下发里两台设备算到同一个文件时，后面的补 `-2`、`-3`，别互相覆盖。"""
    if path not in used:
        used.add(path)
        return path
    stem, ext = os.path.splitext(path)
    index = 2
    while f"{stem}-{index}{ext}" in used:
        index += 1
    result = f"{stem}-{index}{ext}"
    used.add(result)
    return result


def write_output(path: str, text: str) -> str:
    """把设备回显写进文件（同名直接覆盖），换行按本机风格，UTF-8 不带 BOM。"""
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    body = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    with open(path, "w", encoding="utf-8", newline=os.linesep) as handle:
        handle.write(body)
    return path


def _render(text: str, values: dict, label: str) -> str:
    """用模板变量渲染目录/文件名；缺值就翻译成一句能看懂的话。"""
    value = str(text or "").strip()
    if not value:
        return ""
    try:
        return nac.render_template(value, values or {})
    except ValueError as exc:
        raise OutputError(f"{exc}（{label}）") from exc


def _clean_dir(text: str) -> str:
    """逐段清洗目录；盘符/UNC 前缀原样保留。"""
    drive, rest = os.path.splitdrive(str(text or ""))
    segments = []
    for seg in rest.replace("\\", "/").split("/"):
        seg = seg.strip()
        if not seg:
            continue
        if seg in (".", ".."):
            raise OutputError("输出目录里不能出现 . 或 .. 这样的层级")
        cleaned = _clean_segment(seg)
        if cleaned:
            segments.append(cleaned)
    if not segments:
        return drive
    if drive:
        # "D:" 单独 join 出来会变成「D 盘当前目录」这种相对路径，得补上分隔符
        anchor = drive + os.sep if drive.endswith(":") else drive
        return os.path.join(anchor, *segments)
    return os.path.join(*segments)


def _clean_segment(text: str) -> str:
    """清掉一段里的非法字符与首尾空格/点（`..`、`a.` 这类在 Windows 上不合法）。"""
    seg = _BAD_CHARS_RE.sub("-", str(text or ""))
    seg = seg.strip().strip(".").strip()
    return seg[:SEGMENT_LIMIT]
