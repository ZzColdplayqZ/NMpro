"""把 CSV / Excel(.xlsx) 表格读成 list[list[str]]，供名单和姓名映射导入使用。

不引入 openpyxl：xlsx 本质是 zip + XML，这里只用标准库解析第一张表。
"""

from __future__ import annotations

import csv
import io
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
ZIP_MAGIC = b"PK\x03\x04"
OLE_MAGIC = b"\xd0\xcf\x11\xe0"


class TableError(Exception):
    """文件不是可读的表格：旧版 .xls、压缩包、二进制内容或损坏的 xlsx。"""


def detect_encoding(path: Path) -> str:
    with Path(path).open("rb") as fh:
        head = fh.read(8192)
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    try:
        head.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        return "gb18030"


def _is_xlsx(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as archive:
            return "xl/workbook.xml" in archive.namelist()
    except (zipfile.BadZipFile, OSError):
        return False


def read_text(path: Path) -> str:
    """按编码读纯文本；遇到 Excel / 压缩包 / 二进制时抛出可读的提示。"""
    path = Path(path)
    data = path.read_bytes()
    head = data[:8192]
    if head.startswith(ZIP_MAGIC):
        raise TableError(
            "这是 Excel 工作簿，不是文本 CSV。\n"
            "直接选 .xlsx 即可导入，或在 Excel 里另存为「CSV UTF-8（逗号分隔）」。"
        )
    if head.startswith(OLE_MAGIC):
        raise TableError(
            "这是旧版 Excel(.xls)，请在 Excel 里另存为 .xlsx 或「CSV UTF-8」后再导入。"
        )
    if b"\x00" in head:
        raise TableError("文件内容不是文本，无法按 CSV 解析。")
    return data.decode(detect_encoding(path), errors="replace")


def read_rows(path: Path) -> list[list[str]]:
    """读成二维字符串表：支持 .csv/.txt（UTF-8、GBK、UTF-16）与 .xlsx。"""
    path = Path(path)
    data = path.read_bytes()
    if data.startswith(ZIP_MAGIC):
        if _is_xlsx(path):
            return _read_xlsx(path)
        raise TableError("这是压缩包，不是表格文件。")
    if data.startswith(OLE_MAGIC):
        raise TableError(
            "这是旧版 Excel(.xls)，请在 Excel 里另存为 .xlsx 或「CSV UTF-8」后再导入。"
        )
    return _parse_delimited(read_text(path))


def _parse_delimited(text: str) -> list[list[str]]:
    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if "," not in text and "，" in text:
        text = text.replace("，", ",")
    sample = "\n".join([line for line in text.split("\n") if line.strip()][:20])
    delimiter = ","
    if sample:
        try:
            delimiter = csv.Sniffer().sniff(sample, delimiters=",;\t").delimiter
        except csv.Error:
            delimiter = "\t" if "\t" in sample else ","
    rows: list[list[str]] = []
    for row in csv.reader(io.StringIO(text), delimiter=delimiter):
        cells = [cell.strip() for cell in row]
        if any(cells):
            rows.append(cells)
    return rows


def _read_xlsx(path: Path) -> list[list[str]]:
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            shared: list[str] = []
            if "xl/sharedStrings.xml" in names:
                root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
                for item in root.findall(f"{NS}si"):
                    shared.append(
                        "".join(node.text or "" for node in item.iter(f"{NS}t"))
                    )
            sheet = _first_sheet(names)
            root = ET.fromstring(archive.read(sheet))
    except (zipfile.BadZipFile, KeyError, ET.ParseError) as exc:
        raise TableError(f"Excel 文件读取失败：{exc}") from exc

    rows: list[list[str]] = []
    for row in root.iter(f"{NS}row"):
        cells: dict[int, str] = {}
        for position, cell in enumerate(row.findall(f"{NS}c")):
            reference = cell.get("r") or ""
            column = _column_index(reference) if reference else position
            cells[column] = _cell_text(cell, shared)
        if cells:
            width = max(cells) + 1
            rows.append([cells.get(index, "").strip() for index in range(width)])
    return rows


def _first_sheet(names: set[str]) -> str:
    for candidate in ("xl/worksheets/sheet1.xml",):
        if candidate in names:
            return candidate
    sheets = sorted(
        name for name in names
        if name.startswith("xl/worksheets/") and name.endswith(".xml")
    )
    if not sheets:
        raise KeyError("xl/worksheets/*.xml")
    return sheets[0]


def _column_index(reference: str) -> int:
    index = 0
    for char in reference:
        if char.isalpha():
            index = index * 26 + (ord(char.upper()) - 64)
        else:
            break
    return max(index - 1, 0)


def _cell_text(cell: ET.Element, shared: list[str]) -> str:
    kind = cell.get("t")
    if kind == "inlineStr":
        node = cell.find(f"{NS}is")
        return "".join(n.text or "" for n in node.iter(f"{NS}t")) if node is not None else ""
    value = cell.find(f"{NS}v")
    text = value.text if value is not None and value.text is not None else ""
    if kind == "s":
        try:
            return shared[int(text)]
        except (ValueError, IndexError):
            return ""
    if kind == "b":
        return "TRUE" if text == "1" else "FALSE"
    return text
