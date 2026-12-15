"""读「用户名 → 姓名」对照表：xlsx / csv / txt 都能吃，不依赖第三方库。

xlsx 本质是一个 zip，里面几张 XML 表；这里只取第一个工作表的文本单元格
（共享字符串 + 内联字符串 + 普通值），够用于「姓名 / 拼音」这种两列对照表。
第一行有人认得出来的表头（姓名、用户名、拼音、name…）就按表头找列，
没有表头就按「一列是拼音、一列是中文」猜。
"""

from __future__ import annotations

import csv
import io
import re
import zipfile
from xml.etree import ElementTree as ET

_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"

# 表头里出现这些词就认为是「用户名」那一列（拼音表里叫「拼音」）
_USER_KEYS = ("用户名", "拼音", "账号", "帐号", "登录名", "登录账号", "工号",
              "username", "user", "login", "account", "pinyin")
# 表头里出现这些词就认为是「姓名」那一列
_NAME_KEYS = ("姓名", "名字", "中文名", "真实姓名", "员工姓名", "name", "realname",
              "real_name", "fullname")

_CJK = re.compile(r"[\u4e00-\u9fff]")
_USERNAME = re.compile(r"[A-Za-z][A-Za-z0-9._\-]{1,63}")
_NOT_DATA = re.compile(r"^(总计|合计|小计|备注|说明|total)$", re.I)


def _col_index(ref: str) -> int:
    """单元格坐标（B12）→ 列序号（1）。"""
    letters = re.match(r"[A-Z]+", ref or "")
    if not letters:
        return 0
    value = 0
    for ch in letters.group(0):
        value = value * 26 + (ord(ch) - 64)
    return value - 1


def _sheet_order(name: str):
    """sheet1.xml 排在 sheet10.xml 前面，按数字排而不是按字典序。"""
    match = re.search(r"sheet(\d+)\.xml$", name)
    return (int(match.group(1)) if match else 10 ** 6, name)


def _xlsx_rows(data: bytes) -> list:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("这个文件不是 xlsx：老版 .xls 请在 Excel 里另存为 .xlsx 再导入")
    names = archive.namelist()
    shared = []
    if "xl/sharedStrings.xml" in names:
        root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
        for item in root.findall(_NS + "si"):
            shared.append("".join(node.text or "" for node in item.iter(_NS + "t")))
    sheets = sorted((name for name in names
                     if name.startswith("xl/worksheets/") and name.endswith(".xml")),
                    key=_sheet_order)
    if not sheets:
        raise ValueError("xlsx 里没找到工作表")
    root = ET.fromstring(archive.read(sheets[0]))
    rows = []
    for row in root.iter(_NS + "row"):
        cells = {}
        for cell in row.findall(_NS + "c"):
            kind = cell.get("t")
            value = cell.find(_NS + "v")
            if kind == "s" and value is not None and (value.text or "").strip():
                try:
                    text = shared[int(value.text)]
                except (ValueError, IndexError):
                    text = ""
            elif kind == "inlineStr":
                text = "".join(node.text or "" for node in cell.iter(_NS + "t"))
            else:
                text = value.text if value is not None else ""
            cells[_col_index(cell.get("r") or "")] = str(text or "").strip()
        if cells:
            rows.append([cells.get(index, "") for index in range(max(cells) + 1)])
    return rows


def _text_rows(data: bytes) -> list:
    text = None
    for encoding in ("utf-8-sig", "gbk", "utf-16"):
        try:
            text = data.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise ValueError("文件编码认不出来，请另存为 UTF-8 的 CSV 再试")
    sample = text[:4000]
    delimiter = "\t" if sample.count("\t") > sample.count(",") else ","
    rows = []
    for line in csv.reader(io.StringIO(text), delimiter=delimiter):
        cells = [str(cell).strip() for cell in line]
        if any(cells):
            rows.append(cells)
    return rows


def _header_columns(rows: list):
    """在前几行里找「用户名」「姓名」两列表头，返回 (数据起始行, 用户名列, 姓名列)。"""
    for index, row in enumerate(rows[:8]):
        user = name = -1
        for pos, cell in enumerate(row):
            low = cell.strip().lower()
            if not low:
                continue
            if name < 0 and any(key in low for key in _NAME_KEYS):
                name = pos
            elif user < 0 and any(key in low for key in _USER_KEYS):
                user = pos
        if user >= 0 and name >= 0 and user != name:
            return index + 1, user, name
    return 0, -1, -1


def _guess_columns(rows: list):
    """没有表头时：同一行里一列是拼音、一列是中文，就当作用户名列和姓名列。"""
    for index, row in enumerate(rows[:8]):
        users = [pos for pos, cell in enumerate(row) if _USERNAME.fullmatch(cell.strip())]
        names = [pos for pos, cell in enumerate(row) if _CJK.search(cell)]
        if users and names and users[0] != names[0]:
            return index, users[0], names[0]
    return 0, -1, -1


def read_name_pairs(data: bytes, filename: str = "") -> dict:
    """读对照表 → {"pairs": [(用户名, 姓名)], "skipped": n, "columns": {...}, "rows": n}"""
    suffix = (filename or "").lower().rsplit(".", 1)[-1]
    if suffix == "xls":
        raise ValueError("老版 .xls 读不了，请在 Excel 里另存为 .xlsx 再导入")
    rows = _xlsx_rows(data) if (suffix in ("xlsx", "xlsm", "xltx") or data[:2] == b"PK") \
        else _text_rows(data)
    if not rows:
        raise ValueError("表格里没有内容")

    start, user_col, name_col = _header_columns(rows)
    header = rows[start - 1] if start else []
    if user_col < 0 or name_col < 0:
        start, user_col, name_col = _guess_columns(rows)
        header = []
    if user_col < 0 or name_col < 0:
        raise ValueError("表里没找到「用户名」和「姓名」两列：表头写「用户名」「姓名」，"
                         "或者按「姓名 / 拼音」两列排好")

    pairs = {}
    skipped = 0
    for row in rows[start:]:
        user = row[user_col].strip() if user_col < len(row) else ""
        name = row[name_col].strip() if name_col < len(row) else ""
        if not user or not name or _NOT_DATA.match(user) or _NOT_DATA.match(name):
            skipped += 1
            continue
        if user == name:
            skipped += 1
            continue
        pairs[user] = name
    return {
        "pairs": list(pairs.items()),
        "skipped": skipped,
        "rows": len(rows),
        "columns": {
            "username": header[user_col].strip() if header and user_col < len(header) else "",
            "name": header[name_col].strip() if header and name_col < len(header) else "",
        },
    }
