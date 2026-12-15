"""核心逻辑自测：python selftest.py"""

from __future__ import annotations

import html
import tempfile
import zipfile
from pathlib import Path

from analyzer.matcher import MODE_WHITE, RuleSet, clean_pattern, parse_patterns
from analyzer.report import build_rows, dedupe, export_csv, scan_files
from analyzer.skip import (
    CIDR,
    IP,
    MAC,
    USER,
    SkipError,
    SkipList,
    normalize,
    parse_values,
    type_from_label,
)
from analyzer.tables import TableError, read_rows

HERE = Path(__file__).resolve().parent
SAMPLE = HERE / "sample" / "sample.log"


def _write_xlsx(path: Path, rows: list[list[str]]) -> None:
    """写一个最小可用的 xlsx，模拟用户从 Excel 直接存出来的表。"""
    shared: list[str] = []
    index: dict[str, int] = {}
    body: list[str] = []
    for line_no, row in enumerate(rows, start=1):
        cells: list[str] = []
        for column, value in enumerate(row):
            if value not in index:
                index[value] = len(shared)
                shared.append(value)
            cells.append(f'<c r="{chr(65 + column)}{line_no}" t="s"><v>{index[value]}</v></c>')
        body.append(f'<row r="{line_no}">{"".join(cells)}</row>')

    shared_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{html.escape(value)}</t></si>" for value in shared)
        + "</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(body)}</sheetData></worksheet>"
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", '<?xml version="1.0"?><workbook/>')
        archive.writestr("xl/sharedStrings.xml", shared_xml)
        archive.writestr("xl/worksheets/sheet1.xml", sheet_xml)

BLACK = ["api.raysync.cloud", "*.raysync.cloud", "evil.example.com", "https://bad.test/x?a=1"]
WHITE = ["*.qq.com"]

NAMES = {"zhangsan": "张三", "lisi": "李四"}


def main() -> None:
    assert clean_pattern(" https://api.raysync.cloud:443/x?y=1 ") == "api.raysync.cloud"
    assert clean_pattern(".example.com") == ".example.com"
    assert clean_pattern("*.qq.com") == "*.qq.com"
    assert clean_pattern("bad.test") == "bad.test"

    rules = RuleSet(WHITE, BLACK)
    assert rules.classify("www.qq.com")[0] == "white"
    assert rules.classify("api.raysync.cloud")[0] == "black"
    assert rules.classify("sub.raysync.cloud")[0] == "black"
    assert rules.classify("intranet.example.com")[0] == ""
    assert rules.classify("other.test")[0] == ""
    dot_rule = RuleSet([".example.com"], [])
    assert dot_rule.classify("example.com")[0] == "white"
    assert dot_rule.classify("a.example.com")[0] == "white"

    # 一次粘贴多条：换行、逗号、分号都算分隔，重复项只留一个
    pasted = "api.raysync.cloud\nhttps://b.example.com/x?y=1, c.test; c.test\n  "
    assert parse_patterns(pasted) == ["api.raysync.cloud", "b.example.com", "c.test"]
    assert parse_patterns("") == []

    # 白名单模式：只有白名单放行，其余全部违规
    white_mode = RuleSet(WHITE, BLACK, mode=MODE_WHITE)
    assert white_mode.classify("www.qq.com")[0] == "white"
    assert white_mode.classify("api.raysync.cloud")[0] == "black"
    assert white_mode.classify("other.test")[0] == "black"
    assert white_mode.classify("")[0] == ""

    hits, stats = scan_files([SAMPLE], rules)
    print(stats.summary())
    assert stats.lines == 7, stats.lines
    assert stats.skipped == 1, stats.skipped          # 非 UFLT 行
    assert stats.white == 1, stats.white              # www.qq.com
    assert stats.black == 4, stats.black              # 3 条 + 子域 1 条
    assert stats.outside == 1, stats.outside          # intranet.example.com

    # 同一批日志换白名单模式：只剩 www.qq.com 放行，其余 5 条全违规
    w_hits, w_stats = scan_files([SAMPLE], white_mode)
    print(w_stats.summary())
    assert w_stats.white == 1, w_stats.white
    assert w_stats.black == 5, w_stats.black
    assert w_stats.outside == 0, w_stats.outside
    w_records, _ = dedupe(w_hits)
    assert len(w_records) == 4, [r.url_norm for r in w_records]

    # 跳过名单：内容归一化
    assert normalize(IP, " 10.20.100.120 ") == "10.20.100.120"
    assert normalize(MAC, "BC:22:47:7E:65:CF") == "bc-22-47-7e-65-cf"
    assert normalize(CIDR, "10.20.100.71/24") == "10.20.100.0/24"
    assert normalize(USER, " ZhangSan ") == "zhangsan"
    for bad_kind, bad in ((IP, "10.20.1.999"), (MAC, "aa-bb"), (CIDR, "10.20.1.0/33")):
        try:
            normalize(bad_kind, bad)
        except SkipError:
            pass
        else:
            raise AssertionError(f"{bad} 应该被判为格式不对")
    values, errors = parse_values(IP, "10.20.100.71\n10.20.1.999,10.20.100.71")
    assert values == ["10.20.100.71"] and len(errors) == 1, (values, errors)
    assert type_from_label("单个 MAC") == MAC
    assert type_from_label("用户名 (UserName)") == USER
    assert type_from_label("IP 网段") == CIDR

    # 跳过名单：命中即不判定，优先级高于黑白名单
    skip_user = SkipList([{"type": USER, "value": "LiSi", "note": "测试"}])
    s_hits, s_stats = scan_files([SAMPLE], rules, skip=skip_user)
    print(s_stats.summary())
    assert s_stats.bypass == 2, s_stats.bypass          # lisi 的 www.qq.com + evil.example.com
    assert s_stats.black == 3, s_stats.black            # 原本 4 条，lisi 那条被忽略
    assert s_stats.white == 0, s_stats.white            # lisi 的白名单记录也一起被跳过
    assert len(s_hits) == 3, [r.url_norm for r in s_hits]

    skip_net = SkipList([{"type": CIDR, "value": "10.20.100.0/24"}])
    _, n_stats = scan_files([SAMPLE], rules, skip=skip_net)
    assert (n_stats.bypass, n_stats.black, n_stats.white, n_stats.outside) == (6, 0, 0, 0), n_stats

    skip_mac = SkipList([{"type": MAC, "value": "AA:BB:CC:DD:EE:FF"}])
    _, m_stats = scan_files([SAMPLE], rules, skip=skip_mac)
    assert m_stats.bypass == 1 and m_stats.black == 3, m_stats

    skip_off = SkipList([{"type": USER, "value": "lisi", "enabled": False}])
    _, o_stats = scan_files([SAMPLE], rules, skip=skip_off)
    assert o_stats.bypass == 0 and o_stats.black == 4, o_stats

    records, removed = dedupe(hits)
    assert len(records) == 3, [r.url_norm for r in records]
    assert removed == 1
    earliest = [r for r in records if r.url_norm == "api.raysync.cloud"][0]
    assert earliest.visit_ts == 1794985000, earliest.visit_ts
    assert earliest.src_mac == "aa-bb-cc-dd-ee-ff"

    rows = build_rows(records, NAMES)
    assert rows[0][0] == "张三", rows[0]
    assert rows[0][3] == "aa-bb-cc-dd-ee-ff"
    assert any(r[5] == "evil.example.com/download/setup.exe" for r in rows), rows
    assert any(r[0] == "10.20.100.120" for r in rows) is False

    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out.csv"
        export_csv(out, rows)
        text = out.read_text(encoding="utf-8-sig")
        print(text)
        assert text.splitlines()[0] == "姓名,用户名,时间,MAC地址,IP地址,URL地址"
        assert "张三,zhangsan," in text

    # 姓名映射导入：xlsx（哪怕后缀被改成 .csv）、GBK CSV、制表符文本都要能读
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        renamed = base / "姓名拼音对照表.csv"      # 实际是 xlsx，后缀被改过
        _write_xlsx(renamed, [["用户名", "姓名"], ["wangjianqi", "王建奇"], ["minyuan", "闵源"]])
        table = read_rows(renamed)
        assert table[0] == ["用户名", "姓名"], table[0]
        assert table[1] == ["wangjianqi", "王建奇"], table[1]
        assert len(table) == 3, table

        gbk = base / "names_gbk.csv"
        gbk.write_bytes("用户名,姓名\nzhangsan,张三\n".encode("gbk"))
        assert read_rows(gbk) == [["用户名", "姓名"], ["zhangsan", "张三"]]

        tsv = base / "names_tab.txt"
        tsv.write_text("zhangsan\t张三\nlisi\t李四\n", encoding="utf-8-sig")
        assert read_rows(tsv) == [["zhangsan", "张三"], ["lisi", "李四"]]

        old_xls = base / "old.xls"
        old_xls.write_bytes(b"\xd0\xcf\x11\xe0" + b"\x00" * 32)
        try:
            read_rows(old_xls)
        except TableError:
            pass
        else:
            raise AssertionError("旧版 .xls 应该提示另存为 xlsx/CSV")

    print(f"OK：{stats.summary()}")


if __name__ == "__main__":
    main()
