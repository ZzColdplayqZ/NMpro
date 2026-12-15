# -*- coding: utf-8 -*-
"""每日 URL 分析日志：把 data\\illegal 下的归档 CSV 汇总成 PDF。

口径：
* 当日接收日志 = 归档 CSV「访问次数」列合计（当日被判定为非法的 URL 访问次数）；
* 当日非法记录 = 归档 CSV 行数（同一用户同一 URL 只留一行，已去重）；
* 域名标签 / 域名信息 = 域名库里该根域名的 tags 与 ai_note（PDF 里不展示高/中/低风险）；
* 趋势 = 以报告日为终点的最近 14 天，逐日统计非法记录条数。

PDF 按天缓存到 data\\reports\\url_report_YYYY-MM-DD.pdf，调用方可强制重生成。
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import time
from collections import OrderedDict
from datetime import date, timedelta

from .parser import is_ip_host, registrable_domain

TREND_DAYS = 14
TOP_DOMAINS = 10
# 每个域名下只列访问次数最多的前 10 个人（第四节），再多就折成一行「其余 N 人」
VISITOR_TOP = 10
MAX_TAGS = 4
LEVELS = ("high", "mid", "low")

REPORT_DIR = "reports"
REPORT_NAME = "url_report_%s.pdf"

# PDF 版式版本：改排版/字段后加一，已生成的旧 PDF 会按过期重做
RENDER_VERSION = 2

# 扫描结果缓存：容量满时淘汰最久没用的，别整个清空（一清空就要重扫几十万行）
_SCAN_CACHE: "OrderedDict" = OrderedDict()

# 扫描结果的结构版本：改了汇总/明细字段就加一，别让进程里旧结构的结果被复用
SCAN_VERSION = 3


def report_dir(data_dir: str) -> str:
    path = os.path.join(data_dir, REPORT_DIR)
    os.makedirs(path, exist_ok=True)
    return path


def report_path(data_dir: str, day: str) -> str:
    return os.path.join(report_dir(data_dir), REPORT_NAME % day)


def csv_path(csv_dir: str, day: str) -> str:
    return os.path.join(csv_dir, "illegal_url_%s.csv" % day)


# ---------------------------------------------------------------- 风险表
def _risk_map(db) -> tuple:
    """返回 ``{根域名: {...}}`` 和域名库版本号（用于缓存失效）。

    等级按「人工优先、AI 兜底」：人工没定级的域名，用 AI 建议参与风险统计，
    和域名库列表、筛选的口径保持一致（等级只用于统计，PDF 里不再显示）。
    另外带上域名库里的标签与一句话说明（域名信息），第四节每个域名下要把它们印出来。

    版本号是 ``(有等级的域名数, 最近一次定级时间, 标签+说明的指纹)``：人工改标签
    或 AI 重新分析时 risk_ts / ai_ts 不一定变，所以标签和说明单独进指纹。
    """
    mapping = {}
    max_ts = 0
    counted = 0
    bits = []
    try:
        rows = db.connect().execute(
            "SELECT root_domain, risk_level, ai_level, tags, risk_ts, ai_ts, ai_note "
            "FROM domain_catalog"
        ).fetchall()
    except Exception:
        rows = []
    for row in rows:
        root = str(row[0] or "").strip().lower()
        manual = str(row[1] or "").strip().lower()
        auto = str(row[2] or "").strip().lower()
        level = manual if manual in LEVELS else (auto if auto in LEVELS else "")
        try:
            parsed = json.loads(row[3] or "[]")
            tags = [str(tag) for tag in parsed if str(tag).strip()] if isinstance(parsed, list) else []
        except (ValueError, TypeError):
            tags = []
        note = str(row[6] or "").strip()
        mapping[root] = {
            "level": level,
            "manual": manual if manual in LEVELS else "",
            "ai_level": auto if auto in LEVELS else "",
            "tags": tags,
            "note": note,
        }
        if level:
            counted += 1
            max_ts = max(max_ts, int(row[4] or 0), int(row[5] or 0))
        bits.append("%s|%s|%s|%s" % (root, level, "、".join(tags), note))
    # 标签/说明也进版本号：人工改标签时 risk_ts 不变，不加这一项 PDF 会一直用旧的
    tag_hash = hashlib.md5("\n".join(sorted(bits)).encode("utf-8")).hexdigest()[:12]
    return mapping, (counted, max_ts, tag_hash)


def white_signature(db) -> str:
    """启用中的白名单规则指纹：白名单一变，缓存的 PDF 就要重生成。"""
    try:
        rules = db.list_rules(list_type="white", enabled_only=True)
    except Exception:  # noqa: BLE001 - 规则表读不到就当作没有白名单
        return ""
    parts = sorted("%s|%s" % (rule.get("match_type") or "", rule.get("pattern") or "")
                   for rule in rules)
    if not parts:
        return ""
    return hashlib.md5("\n".join(parts).encode("utf-8")).hexdigest()


def _white_probe(is_white):
    """白名单判断按根域名缓存：一份归档几十万行，别每行都跑一遍正则。"""
    if not callable(is_white):
        return lambda root: False
    cache = {}

    def check(root: str) -> bool:
        value = cache.get(root)
        if value is None:
            value = bool(is_white(root))
            cache[root] = value
        return value

    return check


def _root_of(row: dict) -> str:
    host = str(row.get("域名") or "").strip()
    if not host:
        url = str(row.get("URL") or "").strip()
        host = url.split("://", 1)[-1].split("/", 1)[0]
        if host.count(":") == 1:
            host = host.split(":", 1)[0]
    return (registrable_domain(host) or host).lower()


def _row_count(row: dict) -> int:
    try:
        value = int(str(row.get("访问次数") or "1").replace(",", ""))
    except (TypeError, ValueError):
        value = 1
    return max(1, value)


def _empty_scan() -> dict:
    return {
        "summary": {
            "received": 0, "records": 0, "roots": set(),
            "levels": {level: {"domains": set(), "records": 0, "events": 0} for level in LEVELS},
            "ungraded_roots": set(),
        },
        "domains": {},
    }


def _scan_day(path: str, risks: dict, signature: tuple, with_details: bool = False,
              white=None, white_sig: str = "") -> dict:
    """逐行扫描一天归档，汇总风险计数（可选访客明细），结果按文件 mtime 缓存。

    纯 IP 访问和白名单域名整行跳过，既不进总数也不进明细。
    """
    try:
        mtime = os.stat(path).st_mtime_ns
    except OSError:
        return _empty_scan()
    key = (os.path.abspath(path), mtime, signature, with_details, white_sig,
           white is not None, SCAN_VERSION)
    cached = _SCAN_CACHE.get(key)
    if cached is not None:
        _SCAN_CACHE.move_to_end(key)
        return cached

    summary = _empty_scan()["summary"]
    domains: dict = {}
    try:
        handle = open(path, "r", newline="", encoding="utf-8-sig")
    except OSError:
        return _empty_scan()

    with handle:
        for row in csv.DictReader(handle):
            root = _root_of(row) or "(未知)"
            if is_ip_host(root) or (white is not None and white(root)):
                continue
            count = _row_count(row)
            summary["received"] += count
            summary["records"] += 1
            summary["roots"].add(root)
            risk = risks.get(root) or {}
            level = risk.get("level") or ""
            if level in LEVELS:
                item = summary["levels"][level]
                item["records"] += 1
                item["events"] += count
                item["domains"].add(root)
            else:
                summary["ungraded_roots"].add(root)
            if not with_details:
                continue

            domain = domains.setdefault(root, {
                "root": root, "records": 0, "events": 0, "level": level,
                "manual": risk.get("manual") or "",
                "ai_level": risk.get("ai_level") or "",
                "tags": (risk.get("tags") or [])[:MAX_TAGS],
                "note": risk.get("note") or "",
                "visitors": {},
            })
            domain["records"] += 1
            domain["events"] += count
            name = (row.get("姓名") or "").strip()
            account = (row.get("用户") or "").strip()
            ip = (row.get("源IP") or "").strip()
            label = name or account or ip or "(未知)"
            visitor = domain["visitors"].setdefault(label, {
                "name": label, "account": account, "ip": ip,
                "records": 0, "events": 0, "first": "",
            })
            visitor["records"] += 1
            visitor["events"] += count
            stamp = (row.get("访问时间") or "").strip()
            if stamp and (not visitor["first"] or stamp < visitor["first"]):
                visitor["first"] = stamp

    result = {"summary": summary, "domains": domains}
    _SCAN_CACHE[key] = result
    while len(_SCAN_CACHE) > 64:
        _SCAN_CACHE.popitem(last=False)
    return result


def _public_summary(summary: dict) -> dict:
    data = {
        "received": summary["received"],
        "records": summary["records"],
        "domains": len(summary["roots"]),
        "ungraded_domains": len(summary["ungraded_roots"]),
    }
    for level in LEVELS:
        item = summary["levels"][level]
        data[level] = {
            "domains": len(item["domains"]),
            "records": item["records"],
            "events": item["events"],
        }
    return data


def _merge_scan(target: dict, source: dict) -> None:
    """把一天的扫描结果并进区间汇总（summary 计数 + 域名/访问人明细）。"""
    src, dst = source["summary"], target["summary"]
    dst["received"] += src["received"]
    dst["records"] += src["records"]
    dst["roots"].update(src["roots"])
    dst["ungraded_roots"].update(src["ungraded_roots"])
    for level in LEVELS:
        item, add = dst["levels"][level], src["levels"][level]
        item["records"] += add["records"]
        item["events"] += add["events"]
        item["domains"].update(add["domains"])
    for root, domain in source["domains"].items():
        item = target["domains"].setdefault(root, {
            "root": root, "records": 0, "events": 0, "level": domain.get("level") or "",
            "manual": domain.get("manual") or "", "ai_level": domain.get("ai_level") or "",
            "tags": domain.get("tags") or [], "note": domain.get("note") or "",
            "visitors": {},
        })
        item["records"] += domain["records"]
        item["events"] += domain["events"]
        for name, visitor in domain["visitors"].items():
            got = item["visitors"].setdefault(name, dict(visitor))
            if got is not visitor:
                got["records"] += visitor["records"]
                got["events"] += visitor["events"]
                first = visitor.get("first") or ""
                if first and (not got.get("first") or first < got["first"]):
                    got["first"] = first


def build_range_report(db, csv_root: str, start: str, end: str,
                       is_white=None, max_days: int = 31) -> dict:
    """汇总 ['start', 'end']（含首尾）内每天的归档 CSV，返回 PDF 渲染数据。

    区间内逐日出趋势，域名与访问人跨天合并去重（同一用户同一域名跨天累计次数，
    首次访问取最早）。缺失归档的日期按 0 处理，不报错。
    """
    first = date.fromisoformat(start)
    last = date.fromisoformat(end)
    if last < first:
        raise ValueError("结束日期不能早于开始日期")
    span = (last - first).days + 1
    if span > max_days:
        raise ValueError("时间范围最多 %d 天" % max_days)

    risks, signature = _risk_map(db)
    white = _white_probe(is_white)
    white_sig = white_signature(db) if callable(is_white) else ""
    merged = _empty_scan()
    trend = []
    found = 0
    for offset in range(span):
        day = (first + timedelta(days=offset)).isoformat()
        source = csv_path(csv_root, day)
        scan = _scan_day(source, risks, signature,
                         with_details=True, white=white, white_sig=white_sig)
        if os.path.isfile(source):
            found += 1
        _merge_scan(merged, scan)
        data = scan["summary"]
        trend.append({
            "day": day,
            "records": data["records"],
            "high": data["levels"]["high"]["records"],
            "mid": data["levels"]["mid"]["records"],
            "low": data["levels"]["low"]["records"],
        })
    if not found:
        raise FileNotFoundError("所选时间段内没有归档文件")

    ranked = []
    for item in sorted(merged["domains"].values(),
                       key=lambda row: (-row["events"], -row["records"], row["root"])):
        visitors = sorted(item["visitors"].values(),
                          key=lambda row: (-row["events"], -row["records"], row["name"]))
        domain = dict(item)
        domain["visitor_total"] = len(visitors)
        domain["visitor_events"] = sum(row["events"] for row in visitors)
        domain["visitors"] = visitors[:VISITOR_TOP]
        ranked.append(domain)

    return {
        "day": "%s ~ %s" % (start, end),
        "generated": int(time.time()),
        "summary": _public_summary(merged["summary"]),
        "trend": trend,
        "top_domains": ranked[:TOP_DOMAINS],
        "source": csv_root,
        "range": True,
        "days": span,
        "days_with_data": found,
    }


def build_report(db, csv_root: str, day: str, trend_days: int = TREND_DAYS,
                 is_white=None) -> dict:
    """汇总报告日及前 ``trend_days - 1`` 天，返回 PDF 渲染所需数据。"""
    risks, signature = _risk_map(db)
    white = _white_probe(is_white)
    # 没传白名单判断时用空签名，避免和「带白名单」的扫描结果混用缓存
    white_sig = white_signature(db) if callable(is_white) else ""
    today = _scan_day(csv_path(csv_root, day), risks, signature, with_details=True,
                      white=white, white_sig=white_sig)
    # PDF 第三、四节只看访问次数最多的前 10 个域名（含未定级），
    # 每个域名下的访问人也先按次数排好，渲染时不再排序。
    # 注意：_scan_day 的结果是缓存对象，这里必须复制一份再改，
    # 否则同一份扫描结果第二次进来时 visitors 已经是 list 了。
    ranked = []
    for item in sorted(today["domains"].values(),
                       key=lambda row: (-row["events"], -row["records"], row["root"])):
        visitors = sorted(item["visitors"].values(),
                          key=lambda row: (-row["events"], -row["records"], row["name"]))
        domain = dict(item)
        # 只印访问次数最多的前 10 个人，多出来的人数拿去渲染「其余 N 人」
        domain["visitor_total"] = len(visitors)
        domain["visitor_events"] = sum(row["events"] for row in visitors)
        domain["visitors"] = visitors[:VISITOR_TOP]
        ranked.append(domain)
    top_domains = ranked[:TOP_DOMAINS]
    trend = []
    base_day = date.fromisoformat(day)
    for offset in range(trend_days - 1, -1, -1):
        current = (base_day - timedelta(days=offset)).isoformat()
        scan = today if current == day else _scan_day(
            csv_path(csv_root, current), risks, signature, with_details=False,
            white=white, white_sig=white_sig)
        data = scan["summary"]
        trend.append({
            "day": current,
            "records": data["records"],
            "high": data["levels"]["high"]["records"],
            "mid": data["levels"]["mid"]["records"],
            "low": data["levels"]["low"]["records"],
        })

    return {
        "day": day,
        "generated": int(time.time()),
        "summary": _public_summary(today["summary"]),
        "trend": trend,
        "top_domains": top_domains,
        "source": csv_path(csv_root, day),
    }


# ---------------------------------------------------------------- PDF 基础
_CN = "NMProCN"
_CN_BOLD = "NMProCN-Bold"


def _register_fonts() -> bool:
    try:
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
    except ImportError:
        return False
    if _CN in pdfmetrics.getRegisteredFontNames():
        return True
    candidates = [
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyhbd.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    ]
    found = next((path for path in candidates if os.path.isfile(path)), "")
    if not found:
        return False
    try:
        pdfmetrics.registerFont(TTFont(_CN, found))
        pdfmetrics.registerFont(TTFont(_CN_BOLD, found))
        pdfmetrics.registerFontFamily(_CN, normal=_CN, bold=_CN_BOLD,
                                      italic=_CN, boldItalic=_CN_BOLD)
    except Exception:
        return False
    return True


def _nice_step(max_value: int) -> int:
    if max_value <= 5:
        return 1
    raw = max_value / 5.0
    magnitude = 10 ** math.floor(math.log10(raw))
    for factor in (1, 2, 5, 10):
        if raw <= factor * magnitude:
            return max(1, int(factor * magnitude))
    return max(1, int(10 * magnitude))


def _trend_drawing(report: dict, width: float, font_name: str):
    """最近 14 天非法记录条数的折线图。"""
    from reportlab.lib import colors
    from reportlab.graphics.shapes import Drawing
    from reportlab.graphics.charts.lineplots import LinePlot
    from reportlab.graphics.widgets.markers import makeMarker

    trend = report["trend"]
    labels = [item["day"][5:] for item in trend]
    color = colors.HexColor("#2563eb")
    max_value = max([item["records"] for item in trend] + [0])
    step = _nice_step(max_value)
    y_max = max(step, int(math.ceil(max_value / step) * step))

    drawing = Drawing(width, 174)
    plot = LinePlot()
    plot.x = 38
    plot.y = 20
    plot.width = width - 62
    plot.height = 130
    plot.data = [[(index, item["records"]) for index, item in enumerate(trend)]]
    plot.joinedLines = 1
    line = plot.lines[0]
    line.strokeColor = color
    line.strokeWidth = 2.0
    line.symbol = makeMarker("FilledCircle", size=3.0)
    line.symbol.fillColor = color
    line.symbol.strokeColor = color

    plot.xValueAxis.valueMin = 0
    plot.xValueAxis.valueMax = max(1, len(trend) - 1)
    plot.xValueAxis.valueStep = 1
    plot.xValueAxis.labelTextFormat = (
        lambda value: labels[int(value)] if 0 <= int(value) < len(labels) else "")
    plot.xValueAxis.labels.fontName = font_name
    plot.xValueAxis.labels.fontSize = 6.2
    plot.xValueAxis.labels.fillColor = colors.HexColor("#64748b")
    plot.xValueAxis.strokeColor = colors.HexColor("#cbd5e1")
    plot.xValueAxis.visibleTicks = 1

    plot.yValueAxis.valueMin = 0
    plot.yValueAxis.valueMax = y_max
    plot.yValueAxis.valueStep = step
    plot.yValueAxis.labelTextFormat = lambda value: "{:,}".format(int(value))
    plot.yValueAxis.labels.fontName = font_name
    plot.yValueAxis.labels.fontSize = 6.4
    plot.yValueAxis.labels.fillColor = colors.HexColor("#64748b")
    plot.yValueAxis.strokeColor = colors.HexColor("#cbd5e1")
    plot.yValueAxis.visibleGrid = 1
    plot.yValueAxis.gridStrokeColor = colors.HexColor("#eef2f7")
    plot.yValueAxis.gridStrokeDashArray = [2, 2]
    plot.yValueAxis.visibleTicks = 1
    plot.yValueAxis.forceZero = 1
    drawing.add(plot)
    return drawing


def _top_domains_drawing(report: dict, width: float):
    """前 10 个非法访问域名：横向条形图，长度按当日访问次数。"""
    from reportlab.lib import colors
    from reportlab.graphics.shapes import Drawing, Rect, String
    from reportlab.pdfbase import pdfmetrics

    domains = report.get("top_domains") or []
    row_h = 16.6
    top_pad = 4.0
    bottom_pad = 8.0
    height = top_pad + bottom_pad + row_h * max(1, len(domains))
    drawing = Drawing(width, height)
    if not domains:
        drawing.add(String(width / 2, height / 2, "当日没有非法域名记录",
                           fontName=_CN, fontSize=9,
                           fillColor=colors.HexColor("#94a3b8"), textAnchor="middle"))
        return drawing

    label_w = width * 0.30
    value_w = 42.0
    bar_x = label_w + 10
    bar_max = max(40.0, width - bar_x - value_w - 8)
    max_events = max(item["events"] for item in domains) or 1
    color = colors.HexColor("#2563eb")
    for index, item in enumerate(domains):
        y = height - top_pad - (index + 1) * row_h
        drawing.add(Rect(bar_x, y + 3.4, bar_max, row_h - 6.8,
                         fillColor=colors.HexColor("#f1f5f9"), strokeColor=None))
        bar_w = max(3.0, bar_max * item["events"] / max_events)
        drawing.add(Rect(bar_x, y + 3.4, bar_w, row_h - 6.8,
                         fillColor=color, strokeColor=None, rx=1.6, ry=1.6))
        label = str(item["root"])
        while label and pdfmetrics.stringWidth(label, _CN, 7.4) > label_w - 8:
            label = label[:-1]
        if label != item["root"]:
            label = (label[:-1] if len(label) > 1 else label) + "…"
        drawing.add(String(label_w, y + 6.6, label, fontName=_CN, fontSize=7.4,
                           fillColor=colors.HexColor("#334155"), textAnchor="end"))
        drawing.add(String(bar_x + bar_max + 7, y + 6.6,
                           "{:,}".format(int(item["events"])), fontName=_CN,
                           fontSize=7.2, fillColor=colors.HexColor("#475569")))
    return drawing


# ---------------------------------------------------------------- PDF 渲染
def render_pdf(report: dict, target: str) -> str:
    is_range = bool(report.get("range"))
    if not _register_fonts():
        raise RuntimeError("生成 PDF 失败：找不到中文字体（simhei.ttf / msyh.ttc）")
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT, TA_RIGHT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame,
                                    KeepTogether, PageTemplate, Paragraph, Spacer,
                                    Table, TableStyle)

    NAVY = colors.HexColor("#0f172a")
    MUTED = colors.HexColor("#64748b")
    LIGHT = colors.HexColor("#94a3b8")
    BORDER = colors.HexColor("#e2e8f0")
    BG = colors.HexColor("#f8fafc")
    BLUE = colors.HexColor("#2563eb")
    width = A4[0] - 32 * mm
    margin_x = 16 * mm

    def style(name, size=9, leading=None, color=NAVY, bold=False, align=TA_LEFT):
        return ParagraphStyle(
            name, fontName=_CN_BOLD if bold else _CN, fontSize=size,
            leading=leading or size * 1.5, textColor=color, alignment=align,
            wordWrap="CJK",
        )

    S_H1 = style("h1", 19, 24, colors.white, True)
    S_H1_SUB = style("h1sub", 7.6, 11, colors.HexColor("#cbd5e1"), False, TA_RIGHT)
    S_H1_SUB2 = style("h1sub2", 7.6, 12, colors.HexColor("#94a3b8"))
    S_H1_DATE = style("h1date", 11, 15, colors.white, True, TA_RIGHT)
    S_H2 = style("h2", 12.5, 18, NAVY, True)
    S_CELL_SMALL = style("cellsm", 7.4, 10.5, MUTED)
    S_CARD = style("card", 8, 12)
    # 二级（访问人）一行四格：姓名 · IP · 首次访问 · 次数，字号压小让明细更紧凑
    S_VISITOR = style("visitor", 7.2, 9.0)
    S_VISITOR_NUM = style("visitorNum", 7.2, 9.0, NAVY, True, TA_RIGHT)
    S_TH_SMALL = style("thsm", 7.3, 10, colors.HexColor("#64748b"), True)
    S_TH_SMALL_RIGHT = style("thsmr", 7.3, 10, colors.HexColor("#64748b"), True, TA_RIGHT)

    def num(value) -> str:
        try:
            return "{:,}".format(int(value or 0))
        except (TypeError, ValueError):
            return "0"

    def short_time(value: str) -> str:
        value = (value or "").strip()
        return value[5:16] if len(value) >= 16 else (value or "—")

    def header() -> Table:
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(report["generated"]))
        left = [
            Paragraph("URL 分析日志", S_H1),
            Paragraph("非法访问域名与访问人员分析", S_H1_SUB2),
        ]
        right = [
            Paragraph("<font size='7.2' color='#94a3b8'>数据日期</font>　%s"
                      % report["day"], S_H1_DATE),
            Paragraph("生成于 %s" % stamp, S_H1_SUB),
        ]
        table = Table([[left, right]], colWidths=[width * 0.55, width * 0.45])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), NAVY),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (0, 0), 15),
            ("RIGHTPADDING", (-1, 0), (-1, 0), 15),
            ("TOPPADDING", (0, 0), (-1, -1), 13),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 13),
            ("LINEBELOW", (0, 0), (-1, -1), 2.4, BLUE),
        ]))
        return table

    def summary_table() -> Table:
        summary = report["summary"]
        cards = [
            (("区间接收日志" if is_range else "当日接收日志"),
             num(summary["received"]), "归档访问次数合计", NAVY),
            (("区间非法记录" if is_range else "当日非法记录"),
             num(summary["records"]), "去重后的归档行数", NAVY),
            ("涉及根域名", num(summary["domains"]), "去重后的一级域名", NAVY),
        ]
        cells = []
        for label, value, sub, color in cards:
            hex_color = color.hexval().replace("0x", "#")
            cells.append(Paragraph(
                "<font size='7.2' color='#64748b'>%s</font><br/>"
                "<font size='17' color='%s'><b>%s</b></font><br/>"
                "<font size='6.6' color='#94a3b8'>%s</font>" %
                (label, hex_color, value, sub), S_CARD))
        table = Table([cells], colWidths=[width / 3.0] * 3)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), BG),
            ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 3, colors.white),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 11),
        ]))
        return table

    # 第四节：一张大表（列头 + 每个域名一个跨列表题行 + 访问人行），
    # 列头设成 repeatRows，跨页时自动重复，不用每块都印一遍
    detail_cols = [width * 0.30, width * 0.30, width * 0.24, width * 0.16]

    def domain_head(rank: int, domain: dict) -> str:
        """域名标题行：序号 + 域名 + 次数/记录/访问人（不显示风险等级）。"""
        return (
            "<font size='6.9' color='#94a3b8'>%02d</font>　　<b>%s</b>　　"
            "<font size='6.6' color='#64748b'>共 %s 次 · %s 条记录 · %s 位访问人</font>" % (
                rank, escape(domain["root"]),
                num(domain["events"]), num(domain["records"]),
                num(domain.get("visitor_total") or len(domain["visitors"]))))

    def domain_meta(domain: dict) -> str:
        """域名标题下面那行：域名标签 + 域名信息（AI 一句话说明）。"""
        tags = [str(tag).strip() for tag in (domain.get("tags") or []) if str(tag).strip()]
        tag_text = "、".join("<font color='#334155'>%s</font>" % escape(tag) for tag in tags) \
            if tags else "<font color='#94a3b8'>—</font>"
        note = str(domain.get("note") or "").strip()
        if len(note) > 90:
            note = note[:88] + "…"
        note_text = escape(note) if note else "<font color='#94a3b8'>—</font>"
        return (
            "<font size='6.3' color='#94a3b8'>域名标签</font>　%s　　"
            "<font size='6.3' color='#94a3b8'>域名信息</font>　"
            "<font color='#475569'>%s</font>" % (tag_text, note_text))

    def domain_block(rank: int, domain: dict) -> Table:
        """一个域名一块：列头 + 域名标题行 + 域名标签/域名信息行 + 前 10 位访问人。

        一个域名一张小表（而不是整节一张大表），配合 KeepTogether 让「域名 + 标签」
        不会一个在页底、一个在下一页；块内跨页时列头靠 repeatRows 自动重复。
        """
        rows = [[Paragraph("姓名", S_TH_SMALL), Paragraph("IP", S_TH_SMALL),
                 Paragraph("首次访问", S_TH_SMALL), Paragraph("次数", S_TH_SMALL_RIGHT)]]
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ("LINEBELOW", (0, 0), (-1, 0), 0.5, BORDER),
            ("TOPPADDING", (0, 0), (-1, 0), 3),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 3),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ]
        head_at = len(rows)
        rows.append([Paragraph(domain_head(rank, domain), S_VISITOR), "", "", ""])
        meta_at = len(rows)
        rows.append([Paragraph(domain_meta(domain), S_CELL_SMALL), "", "", ""])
        style += [
            ("SPAN", (0, head_at), (-1, head_at)),
            ("SPAN", (0, meta_at), (-1, meta_at)),
            ("BACKGROUND", (0, head_at), (-1, meta_at),
             colors.HexColor("#f8fafc")),
            ("TOPPADDING", (0, head_at), (-1, head_at), 4.0),
            ("BOTTOMPADDING", (0, head_at), (-1, head_at), 0.6),
            ("TOPPADDING", (0, meta_at), (-1, meta_at), 0.6),
            ("BOTTOMPADDING", (0, meta_at), (-1, meta_at), 2.6),
            ("LINEBELOW", (0, meta_at), (-1, meta_at), 0.4,
             colors.HexColor("#e2e8f0")),
        ]
        visitors = domain["visitors"]
        for visitor in visitors:
            at = len(rows)
            rows.append([
                Paragraph(escape(visitor["name"]), S_VISITOR),
                Paragraph(escape(visitor["ip"] or "—"), S_VISITOR),
                Paragraph(short_time(visitor["first"]), S_VISITOR),
                Paragraph("%s 次" % num(visitor["events"]), S_VISITOR_NUM),
            ])
            style += [
                ("TOPPADDING", (0, at), (-1, at), 1.4),
                ("BOTTOMPADDING", (0, at), (-1, at), 1.4),
                ("LINEBELOW", (0, at), (-1, at), 0.3,
                 colors.HexColor("#eef2f7")),
            ]
        total = int(domain.get("visitor_total") or len(visitors))
        if total > len(visitors):
            rest_events = int(domain.get("visitor_events") or 0) - sum(
                item["events"] for item in visitors)
            at = len(rows)
            rows.append([Paragraph(
                "<font size='6.5' color='#94a3b8'>其余 %s 位访问人未列出"
                "（合计 %s 次），只显示访问次数最多的前 %d 人</font>" % (
                    num(total - len(visitors)), num(max(0, rest_events)),
                    VISITOR_TOP), S_VISITOR), "", "", ""])
            style += [
                ("SPAN", (0, at), (-1, at)),
                ("TOPPADDING", (0, at), (-1, at), 1.2),
                ("BOTTOMPADDING", (0, at), (-1, at), 2.0),
                ("LINEBELOW", (0, at), (-1, at), 0.3,
                 colors.HexColor("#eef2f7")),
            ]
        table = Table(rows, colWidths=detail_cols, repeatRows=1)
        table.setStyle(TableStyle(style))
        return table

    def page_furniture(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(margin_x, 14 * mm, A4[0] - margin_x, 14 * mm)
        canvas.setFont(_CN, 7)
        canvas.setFillColor(LIGHT)
        canvas.drawString(margin_x, 10.5 * mm,
                          "NMpro · URL 分析日志 · 数据来源：%s归档 CSV"
                          % ("时间段" if is_range else "当日"))
        canvas.drawRightString(A4[0] - margin_x, 10.5 * mm, "第 %d 页" % doc.page)
        if doc.page > 1:
            canvas.setFont(_CN, 7)
            canvas.setFillColor(MUTED)
            canvas.drawString(margin_x, A4[1] - 10 * mm,
                              "URL 分析日志 · %s · 续" % report["day"])
            canvas.drawRightString(A4[0] - margin_x, A4[1] - 10 * mm,
                                   "TOP 10 域名访问人明细")
        canvas.restoreState()

    doc = BaseDocTemplate(
        target, pagesize=A4, leftMargin=margin_x, rightMargin=margin_x,
        topMargin=15 * mm, bottomMargin=18 * mm,
        title="URL 分析日志 %s" % report["day"], author="NMpro",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates([PageTemplate(id="main", frames=[frame], onPageEnd=page_furniture)])

    story = [header(), Spacer(1, 13)]

    story.append(Paragraph("<font color='#2563eb'>■</font> 一、%s概览"
                           % ("区间" if is_range else "当日"), S_H2))
    story.append(Spacer(1, 5))
    story.append(summary_table())
    story.append(Spacer(1, 4))
    if is_range:
        story.append(Paragraph(
            "接收日志为区间内各归档 CSV 访问次数合计；非法记录为各天按「同一用户 + 同一 URL」"
            "去重后的归档行数之和（同一 URL 跨天出现按两天分别计）；涉及域名按一级域名归并。"
            "区间共 %d 天，其中 %d 天有归档数据。" % (report["days"], report["days_with_data"]),
            S_CELL_SMALL))
    else:
        story.append(Paragraph(
            "接收日志按归档 CSV 的访问次数合计；处理后按「同一用户 + 同一 URL」去重得到非法记录；"
            "涉及域名按一级域名归并。", S_CELL_SMALL))

    story.append(Spacer(1, 15))
    story.append(Paragraph("<font color='#2563eb'>■</font> 二、每日非法记录趋势", S_H2))
    story.append(Paragraph(
        ("所选区间内按天统计归档 CSV 的记录条数" if is_range else "近 14 天，按天统计归档 CSV 的记录条数")
        + "；缺失归档的日期按 0 处理。", S_CELL_SMALL))
    story.append(Spacer(1, 1))
    story.append(_trend_drawing(report, width, _CN))

    story.append(Spacer(1, 15))
    story.append(Paragraph("<font color='#2563eb'>■</font> 三、非法访问域名 TOP 10", S_H2))
    story.append(Paragraph("条形长度按%s访问次数。" % ("区间" if is_range else "当日"),
                           S_CELL_SMALL))
    story.append(Spacer(1, 3))
    story.append(_top_domains_drawing(report, width))

    story.append(Spacer(1, 12))
    top_domains = report.get("top_domains") or []
    story.append(CondPageBreak(150))
    story.append(Paragraph("<font color='#2563eb'>■</font> 四、TOP 10 域名访问人明细　"
                           "<font size='8.5' color='#64748b'>每个域名带域名标签与域名信息，"
                           "访问人只列前 %d 人</font>" % VISITOR_TOP,
                           S_H2))
    story.append(Paragraph(
        "域名标签与域名信息取自「域名分析」里对该域名的分析结果（人工改过的标签优先）；"
        "访问人按访问次数排序，超过 %d 人的另起一行注明其余人数。" % VISITOR_TOP,
        S_CELL_SMALL))
    story.append(Spacer(1, 5))
    if top_domains:
        for rank, domain in enumerate(top_domains, 1):
            story.append(KeepTogether(domain_block(rank, domain)))
            story.append(Spacer(1, 4))
    else:
        story.append(Paragraph("%s没有可统计的非法域名记录。"
                               % ("区间内" if is_range else "当日"), S_CELL_SMALL))

    doc.build(story)
    return target


def _meta_path(data_dir: str, day: str) -> str:
    return report_path(data_dir, day) + ".meta.json"


def _signature_text(signature: tuple) -> str:
    # 带上版式版本：只改 PDF 排版、数据没变时也要让旧 PDF 失效重做
    text = "v%d:%d:%d" % (RENDER_VERSION, int(signature[0] or 0), int(signature[1] or 0))
    if len(signature) > 2 and signature[2]:
        text += ":" + str(signature[2])
    return text


def _read_meta(data_dir: str, day: str) -> dict:
    try:
        with open(_meta_path(data_dir, day), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_meta(data_dir: str, day: str, signature: tuple, white_sig: str) -> None:
    """记下这份 PDF 是按哪一版风险数据和白名单生成的，供下次判过期。"""
    try:
        with open(_meta_path(data_dir, day), "w", encoding="utf-8") as handle:
            json.dump({"risk": _signature_text(signature), "white": white_sig or ""}, handle)
    except OSError:
        pass


def report_fresh(db, data_dir: str, csv_root: str, day: str) -> bool:
    """当天 PDF 是否已存在且不比归档 CSV / 风险库 / 白名单旧（批量生成时用来跳过）。"""
    source = csv_path(csv_root, day)
    target = report_path(data_dir, day)
    try:
        src_mtime = os.stat(source).st_mtime
        pdf_mtime = os.stat(target).st_mtime
    except OSError:
        return False
    if pdf_mtime < src_mtime:
        return False
    _, signature = _risk_map(db)
    white_sig = white_signature(db)
    meta = _read_meta(data_dir, day)
    if meta:
        return (meta.get("risk") == _signature_text(signature)
                and str(meta.get("white") or "") == white_sig)
    # 老版本生成的 PDF 没有 meta：没有白名单时按 mtime 判断，
    # 有白名单则重生成一次，保证新加白的域名从旧报告里消失
    return not white_sig and pdf_mtime >= signature[1]


def ensure_pdf(db, data_dir: str, csv_root: str, day: str, force: bool = False,
               is_white=None) -> str:
    """返回当天 PDF 路径；没有或过期就先重新生成。"""
    target = report_path(data_dir, day)
    source = csv_path(csv_root, day)
    if not os.path.isfile(source):
        raise FileNotFoundError(source)
    if not force and report_fresh(db, data_dir, csv_root, day):
        return target

    report = build_report(db, csv_root, day, is_white=is_white)
    _, signature = _risk_map(db)
    white_sig = white_signature(db)
    tmp = target + ".tmp"
    try:
        render_pdf(report, tmp)
        os.replace(tmp, target)
    finally:
        if os.path.isfile(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    _write_meta(data_dir, day, signature, white_sig)
    return target
