"""把总览页的卡片按网页样式画成 PNG（信息通知附带图片用）。

页面是 HTML + CSS + SVG 拼的，服务端不能开浏览器，所以这里照 style.css 的
尺寸/配色用 Pillow 重画一遍，让推送出去的图和总览里看到的一致：

* 卡片：白底、1px #e3e8f0 边框、10px 圆角、16/18 内边距；
* 标题 14px 600；小结（.hm-sum）7/10/8 内边距 + 18px 粗数值；
* 指标块（.hm-mini）左侧 3px 渐变色条 + 20px 粗数值 + 11px 脚注；
* 表格（.table.compact）表头 #f8fafc、12.5px、行高 38、首末列 12px；
* 仪表（.hg-ring）84px 圆环、7px 线宽、15px 中心值；
* 曲线沿用 .hm-chart 的网格、坐标轴与蓝色折线。

统一按 3 倍超采样画，最后缩回 640px 宽。
"""
from __future__ import annotations

import io
import math
import time

try:  # 没装 Pillow 时整模块不可用，调用方退回纯文字
    from PIL import Image, ImageDraw, ImageFont
except Exception:  # pragma: no cover
    Image = None
    ImageDraw = None
    ImageFont = None


WIDTH = 640
SCALE = 3
PAD = 18
PAD_TOP = 16
RADIUS = 10

TEXT = "#1f2937"
MUTED = "#6b7280"
FAINT = "#94a3b8"
BORDER = "#e3e8f0"
HEAD_BG = "#f8fafc"
ROW_LINE = "#f1f5f9"
SOFT_BG = "#fbfcff"
GRID = "#eef3fa"
TRACK = "#e9eef7"
BLUE = "#2563eb"
VIOLET = "#7c3aed"
GREEN = "#16a34a"
AMBER = "#d97706"
RED = "#dc2626"
SLATE = "#64748b"

TONES = {
    "blue": ("#60a5fa", BLUE),
    "green": ("#4ade80", GREEN),
    "amber": ("#fbbf24", AMBER),
    "red": ("#f87171", RED),
    "violet": ("#a78bfa", VIOLET),
    "slate": ("#cbd5e1", SLATE),
}
TONE_TEXT = {"ok": GREEN, "warn": AMBER, "danger": RED, "muted": SLATE}
SERIES_COLORS = [BLUE, VIOLET, "#0ea5e9", "#f59e0b", GREEN]
LEVEL_BADGES = {"严重": ("#fee2e2", "#991b1b"),
                "警告": ("#fef3c7", "#92400e"),
                "提示": ("#e0e7ff", "#3730a3")}

_FONT_FILES = [
    ("C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/msyhbd.ttc"),
    ("C:/Windows/Fonts/msyh.ttf", "C:/Windows/Fonts/msyhbd.ttf"),
    ("C:/Windows/Fonts/simhei.ttf", "C:/Windows/Fonts/simhei.ttf"),
    ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
     "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"),
]
_FONT_CACHE: dict = {}


def available() -> bool:
    return Image is not None


# ------------------------------------------------------------------ 格式化
def _num(value, digits=0):
    try:
        val = float(value)
    except (TypeError, ValueError):
        return "--"
    if digits <= 0:
        return "{:,}".format(int(round(val)))
    return "{:,.{d}f}".format(val, d=digits)


def _pct(value):
    try:
        return "%d%%" % int(round(float(value)))
    except (TypeError, ValueError):
        return "--"


def _metric(value, unit=""):
    """自定义卡片上的指标值：跟网页 Monitor.util.fmtMetric 一致，
    整数不补 .0，小于 10 的留两位，其余一位。"""
    try:
        val = float(value)
    except (TypeError, ValueError):
        return "--"
    if abs(val - round(val)) < 1e-9:
        text = "{:,}".format(int(round(val)))
    elif abs(val) < 10:
        text = "{:,.2f}".format(val)
    else:
        text = "{:,.1f}".format(val)
    # 网页图例是「16.3 MB/s」这种带空格的写法，出图跟着来
    return (text + " " + unit) if unit else text


def _bytes(value):
    """容量：跟网页 fmtBytes 同一套口径（GB 以上，10GB 以下留两位）。"""
    try:
        val = float(value)
    except (TypeError, ValueError):
        return "--"
    if val <= 0:  # 取不到时 sysinfo 给 0，画成「0 B」会让人以为真的没内存
        return "--"
    gb = val / 1073741824.0
    if gb >= 1024:
        return "%.1f TB" % (gb / 1024.0)
    if gb >= 10:
        return "%.1f GB" % gb
    if gb >= 1:
        return "%.2f GB" % gb
    return "%d MB" % int(round(val / 1048576.0))


def _disk_foot(used, total, root=""):
    """磁盘副标题：已用 / 共（跟网页一致），取不到容量时退回根路径。"""
    if used and total:
        return "%s / %s" % (_bytes(used), _bytes(total))
    return str(root or "").strip()


def _rate(value):
    try:
        val = float(value)
    except (TypeError, ValueError):
        return "--"
    if val < 1024:
        return "%d B/s" % int(round(val))
    if val < 1024 * 1024:
        return "%.0f KB/s" % (val / 1024.0)
    return "%.1f MB/s" % (val / 1048576.0)


def _duration(seconds):
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return "--"
    if total <= 0:
        return "--"
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return "%d 天 %d 小时" % (days, hours)
    if hours:
        return "%d 小时 %d 分" % (hours, minutes)
    return "%d 分" % max(minutes, 1)


def _duration_cell(seconds):
    """表格里的运行时长：网页那张表窄，只到「天 + 时」就够看了。"""
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return "--"
    if total <= 0:
        return "--"
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return "%d 天 %d 时" % (days, hours)
    if hours:
        return "%d 时 %d 分" % (hours, minutes)
    return "%d 分" % max(minutes, 1)


def _clock(ts=None):
    return time.strftime("%H:%M:%S", time.localtime(ts))


def _date_cn(ts=None):
    t = time.localtime(ts)
    return "%d年%d月%d日 星期%s" % (t.tm_year, t.tm_mon, t.tm_mday,
                                   "一二三四五六日"[t.tm_wday])


def _stamp(ts, with_date=True):
    if not ts:
        return "--"
    try:
        return time.strftime("%m-%d %H:%M:%S" if with_date else "%H:%M:%S",
                             time.localtime(int(float(ts))))
    except (TypeError, ValueError, OSError):
        return "--"


def _dig(mapping, *keys, default=None):
    node = mapping
    for key in keys:
        if not isinstance(node, dict):
            return default
        node = node.get(key)
    return default if node is None else node


def _text_of(value, default="--"):
    if isinstance(value, dict):
        for key in ("text", "label", "name"):
            if value.get(key):
                return str(value[key])
        return default
    if value in (None, ""):
        return default
    return str(value)


class Sheet:
    """先在一块透明画布上排版，最后贴到卡片底（白底/渐变 + 圆角 + 边框）。"""

    def __init__(self, width=WIDTH):
        self.w = width
        self.h = 1700
        self.img = Image.new("RGBA", (width * SCALE, self.h * SCALE), (0, 0, 0, 0))
        self.d = ImageDraw.Draw(self.img)
        self.used = 0.0

    def font(self, size, bold=False):
        key = (round(size, 1), bold)
        cached = _FONT_CACHE.get(key)
        if cached is not None:
            return cached
        font = ImageFont.load_default()
        for regular, heavy in _FONT_FILES:
            path = heavy if bold else regular
            try:
                font = ImageFont.truetype(path, int(round(size * SCALE)))
                break
            except Exception:
                continue
        _FONT_CACHE[key] = font
        return font

    def measure(self, text, size, bold=False):
        return self.font(size, bold).getlength(str(text)) / float(SCALE)

    def text(self, x, y_top, s, size=12.5, bold=False, color=TEXT, align="left"):
        if s is None or s == "":
            return 0.0
        s = str(s)
        anchor = {"left": "ls", "right": "rs", "center": "ms"}[align]
        self.d.text((x * SCALE, (y_top + size * 1.18) * SCALE), s,
                    font=self.font(size, bold), fill=color, anchor=anchor)
        self.used = max(self.used, y_top + size * 1.6)
        return self.measure(s, size, bold)

    def rrect(self, x, y, w, h, radius=9, fill=None, outline=None, width=1):
        self.d.rounded_rectangle(
            [x * SCALE, y * SCALE, (x + w) * SCALE, (y + h) * SCALE],
            radius=radius * SCALE, fill=fill, outline=outline,
            width=int(max(1, width * SCALE)))
        self.used = max(self.used, y + h)

    def hline(self, x1, x2, y, color=GRID, width=1, dash=None):
        px = int(max(1, width * SCALE))
        if not dash:
            self.d.line([x1 * SCALE, y * SCALE, x2 * SCALE, y * SCALE],
                        fill=color, width=px)
            return
        gap, run = dash
        pos = x1
        while pos < x2:
            end = min(pos + run, x2)
            self.d.line([pos * SCALE, y * SCALE, end * SCALE, y * SCALE],
                        fill=color, width=px)
            pos = end + gap

    def pill(self, x, y, text, size=11.5, fg="#3730a3", bg="#e0e7ff"):
        text = str(text)
        width = self.measure(text, size, True) + 16
        height = size * 1.6
        self.rrect(x, y, width, height, radius=9, fill=bg)
        self.text(x + width / 2.0, y, text, size, True, fg, "center")
        return width

    def line(self, points, color=BLUE, width=2.2):
        if len(points) < 2:
            return
        self.d.line([(px * SCALE, py * SCALE) for px, py in points],
                    fill=color, width=int(max(1, width * SCALE)), joint="curve")

    def polygon(self, points, fill):
        if len(points) < 3:
            return
        self.d.polygon([(px * SCALE, py * SCALE) for px, py in points], fill=fill)

    def circle(self, cx, cy, r, fill=None, outline=None, width=1.5):
        self.d.ellipse([(cx - r) * SCALE, (cy - r) * SCALE,
                        (cx + r) * SCALE, (cy + r) * SCALE],
                       fill=fill, outline=outline,
                       width=int(max(1, width * SCALE)))

    def ring(self, cx, cy, r, percent, color, width=8.2):
        box = [(cx - r) * SCALE, (cy - r) * SCALE, (cx + r) * SCALE, (cy + r) * SCALE]
        self.d.ellipse(box, outline=TRACK, width=int(width * SCALE))
        value = max(0.0, min(100.0, float(percent or 0)))
        if value > 0:
            self.d.arc(box, start=-90, end=-90 + 360 * value / 100.0,
                       fill=color, width=int(width * SCALE))

    def spark(self, x, y, w, h, values, color=BLUE, width=1.8):
        nums = []
        for val in values or []:
            try:
                nums.append(float(val))
            except (TypeError, ValueError):
                continue
        if len(nums) < 2 or w <= 4:
            return
        low, high = min(nums), max(nums)
        span = (high - low) or 1.0
        step = w / float(len(nums) - 1)
        points = [(x + idx * step, y + h - (val - low) / span * (h - 2) - 1)
                  for idx, val in enumerate(nums)]
        self.line(points, color=color, width=width)

    def wrap(self, hero=False):
        height = int(math.ceil(max(self.used, 40) + PAD_TOP))
        size = (self.w * SCALE, height * SCALE)
        base = Image.new("RGBA", size, (0, 0, 0, 0))
        mask = Image.new("L", size, 0)
        ImageDraw.Draw(mask).rounded_rectangle(
            [0, 0, size[0] - 1, size[1] - 1], radius=RADIUS * SCALE, fill=255)

        shadow = Image.new("L", size, 0)
        ImageDraw.Draw(shadow).rounded_rectangle(
            [1 * SCALE, 3 * SCALE, size[0] - 1 * SCALE, size[1] - 1 * SCALE],
            radius=RADIUS * SCALE, fill=26)
        shade = Image.new("RGBA", size, (15, 23, 42, 0))
        shade.putalpha(shadow)
        base.alpha_composite(shade)

        if hero:
            fill_layer = Image.new("RGBA", size, "#ffffff")
            draw = ImageDraw.Draw(fill_layer)
            top, bottom = (247, 250, 255), (251, 253, 255)
            for row in range(size[1]):
                ratio = row / float(max(1, size[1] - 1))
                color = tuple(int(top[i] + (bottom[i] - top[i]) * ratio) for i in range(3))
                draw.line([(0, row), (size[0], row)], fill=color + (255,))
            base.paste(fill_layer, (0, 0), mask)
            glow = Image.new("RGBA", size, (0, 0, 0, 0))
            gd = ImageDraw.Draw(glow)
            gx, gy, gr = size[0] - 41 * SCALE, 33 * SCALE, 95 * SCALE
            gd.ellipse([gx - gr, gy - gr, gx + gr, gy + gr], fill=(37, 99, 235, 22))
            base.alpha_composite(Image.composite(
                glow, Image.new("RGBA", size, (0, 0, 0, 0)), mask))
        else:
            base.paste(Image.new("RGBA", size, "#ffffff"), (0, 0), mask)

        base.alpha_composite(self.img.crop((0, 0, size[0], size[1])))
        ImageDraw.Draw(base).rounded_rectangle(
            [0, 0, size[0] - 1, size[1] - 1], radius=RADIUS * SCALE,
            outline=BORDER, width=SCALE)
        out = io.BytesIO()
        base.resize((self.w, height), Image.LANCZOS).save(out, "PNG", optimize=True)
        return out.getvalue()


# ------------------------------------------------------------------ 公共块
def _head(sh, title, y, meta=None, badge=None):
    """标题行（.card-title + 右侧灰字/徽标），返回内容起始 y。

    总览卡片的标题前有一条 3px 的蓝紫渐变竖线（style.css 里的 .card-title::before），
    出图也照着画，否则一眼就能看出图跟网页不是一套。
    """
    sh.rrect(PAD, y + 1, 3, 12, 2, BLUE)
    sh.rrect(PAD, y + 1, 3, 6, 2, "#60a5fa")
    title_x = PAD + 11
    limit = WIDTH - PAD - title_x - (sh.measure(badge[0], 11.5, True) + 24 if badge else 0)
    sh.text(title_x, y, _fit(sh, title, 14, True, limit), 14, True, TEXT)
    if badge:
        text, bg, fg = badge
        width = sh.measure(text, 11.5, True) + 16
        sh.pill(WIDTH - PAD - width, y + 1, text, 11.5, fg, bg)
    elif meta:
        sh.text(WIDTH - PAD, y, meta, 11.5, False, MUTED, "right")
    return y + 22 + 10


def _sums(sh, y, items):
    """顶部小结（.hm-sums / .hm-sum）。items: (label, value, unit, tone)"""
    gap = 8
    cols = len(items) or 1
    width = (WIDTH - PAD * 2 - gap * (cols - 1)) / float(cols)
    height = 56
    for idx, (label, value, unit, tone) in enumerate(items):
        x = PAD + idx * (width + gap)
        sh.rrect(x, y, width, height, 9, SOFT_BG, BORDER)
        sh.text(x + 10, y + 7, label, 11.5, False, MUTED)
        sh.text(x + 10, y + 25, value, 18, True, TONE_TEXT.get(tone or "", TEXT))
        if unit:
            used = sh.measure(value, 18, True)
            sh.text(x + 12 + used, y + 31, unit, 11.5, True, MUTED)
    return y + height + 12


def _minis(sh, y, items, cols=2):
    """指标块（.hm-minis / .hm-mini）。items: (label, value, unit, foot, tone, danger)"""
    gap = 8
    width = (WIDTH - PAD * 2 - gap * (cols - 1)) / float(cols)
    height = 78
    for idx, item in enumerate(items):
        label, value, unit, foot, tone, danger = (list(item) + [None] * 6)[:6]
        row, col = divmod(idx, cols)
        x = PAD + col * (width + gap)
        y0 = y + row * (height + gap)
        sh.rrect(x, y0, width, height, 9, SOFT_BG, BORDER)
        sh.rrect(x, y0 + 1, 3, height - 2, 2, TONES.get(tone or "blue", TONES["blue"])[1])
        color = RED if danger else TEXT
        sh.text(x + 12, y0 + 8, _fit(sh, label, 11.5, False, width - 24), 11.5,
                False, MUTED)
        sh.text(x + 12, y0 + 26, value, 20, True, color)
        if unit:
            used = sh.measure(value, 20, True)
            sh.text(x + 14 + used, y0 + 32, unit, 11, True, MUTED)
        if foot:
            sh.text(x + 12, y0 + 54, _fit(sh, foot, 11, False, width - 24), 11,
                    False, FAINT)
    rows = int(math.ceil(len(items) / float(cols)))
    return y + rows * height + (rows - 1) * gap + 12


def _cell(sh, x, y, w, h, cell):
    """画一个表格单元格；cell 可以是字符串或 (类型, ...) 元组。"""
    if cell is None:
        return
    if isinstance(cell, str):
        sh.text(x, y + (h - 20) / 2.0, _fit(sh, cell, 12.5, False, w), 12.5,
                False, TEXT)
        return
    kind = cell[0]
    if kind == "mono":
        sh.text(x, y + (h - 20) / 2.0, _fit(sh, cell[1], 12, False, w), 12,
                False, "#475569")
    elif kind == "muted":
        sh.text(x, y + (h - 20) / 2.0, _fit(sh, cell[1], 12.5, False, w), 12.5,
                False, MUTED)
    elif kind == "strong":
        sh.text(x, y + (h - 20) / 2.0, _fit(sh, cell[1], 12.5, True, w), 12.5,
                True, TEXT)
    elif kind == "badge":
        text, bg, fg = cell[1], cell[2], cell[3]
        sh.pill(x, y + (h - 18.4) / 2.0, text, 11.5, fg, bg)
    elif kind == "sub":
        sh.text(x, y + 5, _fit(sh, cell[1], 12.5, False, w), 12.5, False, TEXT)
        if cell[2]:
            sh.text(x, y + 21, _fit(sh, cell[2], 11, False, w), 11, False, FAINT)
    elif kind == "spark":
        values, color, label = cell[1], cell[2], str(cell[3])
        # 数值靠右、曲线占左边剩下的地方：先量出数值要多少，剩下的最小留 12px 画线
        label = _fit(sh, label, 12, False, max(20, w - 24))
        label_w = sh.measure(label, 12)
        sh.spark(x, y + 13, max(10, w - label_w - 8), 12, values, color, 1.6)
        sh.text(x + w - label_w, y + (h - 20) / 2.0, label, 12, False, TEXT)
    elif kind == "right":
        sh.text(x + w, y + (h - 20) / 2.0, _fit(sh, cell[1], 12.5, False, w), 12.5,
                False, TONE_TEXT.get(cell[2] or "", TEXT), "right")


def _table(sh, y, cols, rows, empty="暂无数据"):
    """表格（.table.compact）。cols: (标题, 权重[, 对齐])；rows: 二维 cell 列表。

    .table.compact 的单元格是 6px 8px 内边距，所以左右各留 10px、列间再留 10px，
    权重乘出来的就是这一列真正能写字/画曲线的宽度。
    """
    total_w = WIDTH - PAD * 2
    edge, gap = 10, 10
    weights = [max(0.4, float(col[1])) for col in cols]
    unit = (total_w - edge * 2 - gap * (len(cols) - 1)) / sum(weights)
    widths = [weight * unit for weight in weights]
    starts = []
    cursor = PAD + edge
    for width in widths:
        starts.append(cursor)
        cursor += width + gap
    header_h, row_h = 30, 38
    body_h = row_h * len(rows) if rows else 40
    sh.rrect(PAD, y, total_w, header_h + body_h, 9, "#ffffff", BORDER)
    sh.rrect(PAD, y, total_w, header_h, 9, HEAD_BG)
    sh.d.rectangle([PAD * SCALE, (y + header_h / 2.0) * SCALE,
                    (PAD + total_w) * SCALE, (y + header_h) * SCALE], fill=HEAD_BG)
    sh.hline(PAD, PAD + total_w, y + header_h, BORDER)

    for idx, col in enumerate(cols):
        align = col[2] if len(col) > 2 else "left"
        label = _fit(sh, col[0], 12.5, True, widths[idx])
        if align == "right":
            sh.text(starts[idx] + widths[idx], y + 5, label, 12.5, True,
                    "#475569", "right")
        else:
            sh.text(starts[idx], y + 5, label, 12.5, True, "#475569")

    if not rows:
        sh.text(WIDTH / 2.0, y + header_h + 10, empty, 12, False, FAINT, "center")
        return y + header_h + body_h + 12

    for rindex, row in enumerate(rows):
        ry = y + header_h + rindex * row_h
        for cindex, cell in enumerate(row):
            if cindex >= len(cols):
                break
            align = cols[cindex][2] if len(cols[cindex]) > 2 else "left"
            width = widths[cindex]
            if align == "right" and isinstance(cell, str):
                sh.text(starts[cindex] + width, ry + (row_h - 20) / 2.0,
                        _fit(sh, cell, 12.5, False, width), 12.5, False, TEXT, "right")
            else:
                _cell(sh, starts[cindex], ry, width, row_h, cell)
        if rindex < len(rows) - 1:
            sh.hline(PAD + 1, PAD + total_w - 1, ry + row_h, ROW_LINE)
    return y + header_h + body_h + 12


def _tint(color, ratio=0.88):
    color = color.lstrip("#")
    r, g, b = (int(color[i:i + 2], 16) for i in (0, 2, 4))
    return (int(r + (255 - r) * ratio), int(g + (255 - g) * ratio),
            int(b + (255 - b) * ratio))


def _hex(color):
    color = color.lstrip("#")
    return tuple(int(color[i:i + 2], 16) for i in (0, 2, 4))


def _nice_max(value):
    value = max(1.0, float(value or 0))
    for step in (1, 2, 5, 10, 20, 25, 50, 100, 200, 500, 1000, 2000, 5000,
                 10000, 20000, 50000, 100000):
        if value <= step:
            return float(step)
    return round(value, -int(math.floor(math.log10(value))))


def _chart(sh, x, y, w, h, series, ymax=None, axis_labels=None,
           fill_first=True, dots=True, y_labels=True):
    """折线图（.hm-chart）。series: [(values, color)]，values 为数值列表。"""
    y_width = 30 if y_labels else 0
    plot_x, plot_w = x + y_width, w - y_width
    peaks = [max([float(v) for v in values if v is not None] or [0])
             for values, _ in series]
    limit = float(ymax or 0) or _nice_max(max(peaks or [1]) * 1.15)
    for step in range(5):
        gy = y + h - h * step / 4.0
        sh.hline(plot_x, plot_x + plot_w, gy, GRID)
        if y_labels:
            sh.text(x, gy - 7, _num(limit * step / 4.0), 10, False, FAINT)
    if axis_labels:
        sh.text(plot_x, y + h + 5, axis_labels[0], 10.5, False, FAINT)
        if len(axis_labels) > 2:
            sh.text(plot_x + plot_w / 2.0, y + h + 5, axis_labels[1], 10.5,
                    False, FAINT, "center")
        sh.text(plot_x + plot_w, y + h + 5, axis_labels[-1], 10.5, False, FAINT, "right")

    for index, (values, color) in enumerate(series):
        nums = [float(v) for v in values]
        if len(nums) < 2:
            continue
        step_x = plot_w / float(len(nums) - 1)
        points = [(plot_x + i * step_x,
                   y + h - max(0.0, min(1.0, nums[i] / limit)) * h)
                  for i in range(len(nums))]
        if index == 0 and fill_first:
            sh.polygon(points + [(points[-1][0], y + h), (points[0][0], y + h)],
                       _tint(color))
        sh.line(points, color, 2.2)
        if dots:
            top = max(nums)
            for i, point in enumerate(points):
                if nums[i] >= top - 1e-9:
                    sh.circle(point[0], point[1], 2.8, _hex(color))
                else:
                    sh.circle(point[0], point[1], 2.6, "#ffffff", _hex(color), 1.5)


# ------------------------------------------------------------------ 小部件
def _fit(sh, text, size, bold, max_width):
    """超宽就截断加省略号；表格 / 小结里的字不能压到隔壁列。"""
    text = str(text)
    if max_width <= 6:
        return ""
    if sh.measure(text, size, bold) <= max_width:
        return text
    tail = "…"
    while text and sh.measure(text + tail, size, bold) > max_width:
        text = text[:-1]
    return (text + tail) if text else tail


def _spark_series(node):
    """spark 可能是 [..]，也可能是 {"points": [...]}/{"values": [...]}。"""
    if isinstance(node, dict):
        for key in ("points", "values", "data"):
            values = node.get(key)
            if isinstance(values, list):
                return values
        return []
    return node if isinstance(node, list) else []


def _spark_last(node, fallback=None):
    for value in reversed(_spark_series(node)):
        if value is not None:
            return value
    return fallback


def _status_badge(status, alerts=0):
    if status == "online":
        return ("在线", "#dcfce7", "#166534")
    if status == "offline":
        return ("离线", "#fee2e2", "#991b1b")
    if alerts:
        return ("告警", "#fef3c7", "#92400e")
    return ("未知", "#f1f5f9", "#475569")


def _gauge_block(sh, y, items):
    """四个小仪表（.hm-gauges / .hm-gauge / .hg-ring）。items: (label, percent, center, foot)"""
    y += 10
    cols = len(items) or 1
    width = (WIDTH - PAD * 2) / float(cols)
    for idx, (label, percent, center, foot) in enumerate(items):
        cx = PAD + width * (idx + 0.5)
        cy = y + 42
        sh.ring(cx, cy, 32, percent, BLUE if (percent or 0) < 85 else RED, 8.2)
        sh.text(cx, cy - 8, center, 15, True, TEXT, "center")
        sh.text(cx, y + 84, label, 11.5, False, MUTED, "center")
        if foot:
            sh.text(cx, y + 102, foot, 10.5, False, FAINT, "center")
    return y + 122


def _legend(sh, x, y, items):
    """小圆点图例：items: (label, color)"""
    for label, color in items:
        sh.circle(x + 3, y + 7, 3, _hex(color))
        sh.text(x + 10, y, label, 11, False, MUTED)
        x += sh.measure(label, 11) + 22
    return x


# ------------------------------------------------------------------ 卡片
def _card_system(sh, title, payload, stamp):
    data = payload.get("system") or {}
    y = _head(sh, title, PAD_TOP)
    left_w, gap = 232, 18
    rx = PAD + left_w + gap
    rw = WIDTH - PAD - rx

    sh.text(PAD, y, _clock(), 32, True, TEXT)
    sh.text(PAD, y + 40, _date_cn(), 12.5, False, MUTED)
    host = "%s · %s 核" % (data.get("hostname") or "本机",
                           _num(data.get("cpu_count") or 0, 0))
    uptime = "已运行 %s" % _duration(data.get("uptime"))
    if sh.measure(host + " · " + uptime, 12) <= left_w:
        sh.text(PAD, y + 60, host + " · " + uptime, 12, False, FAINT)
    else:  # 主机名长的时候网页会折成两行，出图也折
        sh.text(PAD, y + 58, _fit(sh, host, 12, False, left_w), 12, False, FAINT)
        sh.text(PAD, y + 73, uptime, 12, False, FAINT)

    notify = payload.get("notify") or {}
    enabled = bool(notify.get("enabled"))
    mode = notify.get("mode") or ""
    ws = notify.get("ws") or {}
    if not enabled:
        note, note_color = "推送已关闭", FAINT
    elif mode == "ws" and ws and not ws.get("connected"):
        note, note_color = "长连接未连接", AMBER
    else:
        note, note_color = notify.get("mode_text") or "已开启", GREEN
    sh.hline(PAD, PAD + left_w, y + 92, BORDER, 1, (4, 3))
    sh.text(PAD, y + 98, "告警方式", 11, False, FAINT)
    sh.circle(PAD + 60, y + 105, 3, _hex(note_color))
    sh.text(PAD + 68, y + 97,
            _fit(sh, note, 12, False, left_w - 68), 12, False, TEXT)

    sh.text(rx, y - 1, "CPU / 内存 · 近 1 小时", 11, False, MUTED)
    _legend(sh, rx + rw - 108, y - 1, [("CPU", BLUE), ("内存", VIOLET)])
    history = [row for row in (data.get("history") or [])
               if row.get("cpu") is not None or row.get("mem") is not None]
    cpu_vals = [row.get("cpu") if row.get("cpu") is not None else 0 for row in history]
    mem_vals = [row.get("mem") if row.get("mem") is not None else 0 for row in history]
    axes = ("-60 分", "-30 分", "现在")
    if len(history) >= 2:
        _chart(sh, rx, y + 22, rw, 118, [(cpu_vals, BLUE), (mem_vals, VIOLET)],
               ymax=100, axis_labels=axes, fill_first=True, dots=False)
    else:
        sh.rrect(rx, y + 22, rw, 118, 9, "#fbfdff", BORDER)
        sh.text(rx + rw / 2.0, y + 70, "正在采集曲线数据…", 11.5, False, FAINT, "center")

    bottom = y + 22 + 118 + 22
    sh.hline(PAD, WIDTH - PAD, bottom, BORDER, 1, (4, 3))

    mem_total = float(data.get("mem_total") or 0)
    mem_used = float(data.get("mem_used") or 0)
    disks = data.get("disks") or []
    system_disk = next((d for d in disks if d.get("system")), disks[0] if disks else {})
    extra_disk = next((d for d in disks if d is not system_disk), {})
    if extra_disk:
        disk_items = [
            ("系统磁盘", system_disk.get("percent"), _pct(system_disk.get("percent")),
             _disk_foot(system_disk.get("used"), system_disk.get("total"),
                        system_disk.get("root"))),
            ("存储磁盘", extra_disk.get("percent"), _pct(extra_disk.get("percent")),
             _disk_foot(extra_disk.get("used"), extra_disk.get("total"),
                        extra_disk.get("root"))),
        ]
    else:
        disk_items = [("磁盘使用率", data.get("disk_percent"),
                       _pct(data.get("disk_percent")),
                       _disk_foot(data.get("disk_used"), data.get("disk_total"),
                                  data.get("disk_root")))]
    net_percent = data.get("net_percent")
    recv_bps = data.get("net_recv_bps")
    send_bps = data.get("net_send_bps")
    # 收发速率都取不到（刚启动、还没等到第二次采样）时算「没有数据」：
    # 别把 None 当 0 画成 "0 B/s"，那看着像真没流量；环里也只有占用率没有速率。
    net_total = None if recv_bps is None and send_bps is None \
        else (recv_bps or 0) + (send_bps or 0)
    net_center = _rate(net_total) if net_total is not None else "--"
    net_foot = "等待采样…" if net_total is None else "↑ %s · ↓ %s" % (
        _rate(recv_bps), _rate(send_bps))
    items = [
        ("CPU 利用率", data.get("cpu_percent"), _pct(data.get("cpu_percent")),
         "采样 %s" % _clock(data.get("sampled_at"))),
        # sysinfo 的 mem_used / mem_total 本来就是字节，直接交给 _bytes 换算；
        # 这里千万不能再乘 1024**3，否则 15.6 GB 会被显示成 15.6 TB。
        ("内存利用率", data.get("mem_percent"), _pct(data.get("mem_percent")),
         "已用 %s / 共 %s" % (_bytes(mem_used), _bytes(mem_total))),
    ] + [(item[0], item[1], item[2], item[3] or "") for item in disk_items[:2]] + [
        ("网络吞吐量", net_percent, net_center, net_foot),
    ]
    if len(items) == 5:  # 只有一块盘时合成 4 个
        items = [items[0], items[1], items[2], items[4]]
    _gauge_block(sh, bottom + 6, items[:4])
    return sh.wrap(hero=True)


def _card_kpi(sh, title, payload, stamp):
    monitor = payload.get("monitor") or {}
    servers = payload.get("servers") or {}
    audit = payload.get("audit") or {}
    logs = payload.get("logcenter") or {}
    alerts = payload.get("alerts") or {}
    counts = monitor.get("counts") or {}
    scounts = servers.get("counts") or {}
    alert_total = int(alerts.get("total") or 0)
    illegal = int(audit.get("illegal_today") or 0)
    y = _head(sh, title, PAD_TOP)
    items = [
        ("在线设备", _num(counts.get("online")), "台",
         "网络设备 %s · 服务器 %s" % (_num(counts.get("online")),
                                     _num(scounts.get("online"))), "green", False),
        ("离线设备", _num(counts.get("offline")), "台",
         "网络设备 %s · 服务器 %s" % (_num(counts.get("offline")),
                                     _num(scounts.get("offline"))), "slate", False),
        ("告警中", _num(int(monitor.get("alert_devices") or 0) +
                        int(servers.get("alert_servers") or 0)), "台",
         "网络设备 %s · 服务器 %s" % (_num(monitor.get("alert_devices")),
                                     _num(servers.get("alert_servers"))), "amber",
         int(monitor.get("alert_devices") or 0) > 0),
        ("当日非法记录", _num(illegal), "条",
         "库中累计 %s 条" % _num(audit.get("illegal_stored")), "red", illegal > 0),
        ("正在监听日志实例", _num(logs.get("listening")), "个",
         "共配置 %s 个" % _num(len(logs.get("items") or [])), "blue", False),
        ("当日告警数", _num(payload.get("alerts_today")), "条",
         "近 24 小时 %s 条" % _num(alert_total), "violet",
         int(payload.get("alerts_today") or 0) > 0),
    ]
    _minis(sh, y, items, 2)
    return sh.wrap()


def _disk_cell(disks, width=None, sh=None):
    """磁盘列：网页是每个盘一行「C: 62.3%」，出图压成一行「C 62% · D 74%」。

    名字太长放不下时逐级退让：先去掉第二个盘的名字，再只留百分比。
    """
    entries = []
    for disk in (disks or [])[:2]:
        name = str(disk.get("name") or disk.get("root") or "").strip().rstrip("\\/")
        if name in ("/", "\\"):
            name = ""
        name = name.lstrip("/")
        if len(name) > 6:
            name = name[:5] + "…"
        entries.append((name, _pct(disk.get("percent"))))
    if not entries:
        return ("muted", "--")
    variants = [
        " · ".join(("%s %s" % pair).strip() for pair in entries),
        " · ".join([("%s %s" % entries[0]).strip()] + [pair[1] for pair in entries[1:]]),
        " · ".join(pair[1] for pair in entries),
    ]
    text = variants[-1]
    for candidate in variants:
        if width is None or sh is None or sh.measure(candidate, 12.5) <= width:
            text = candidate
            break
    return ("muted", text)


def _servers_card(sh, title, payload, stamp):
    servers = payload.get("servers") or {}
    alerts = servers.get("alerts") or {}
    counts = servers.get("counts") or {}
    y = _head(sh, title, PAD_TOP,
              meta="近 24 小时 %s 条告警" % _num(alerts.get("total")))
    y = _sums(sh, y, [
        ("在线服务器", _num(counts.get("online")), "台", "ok"),
        ("离线服务器", _num(counts.get("offline")), "台", "muted"),
        ("告警中", _num(servers.get("alert_servers")), "台", "warn"),
    ])
    rows = []
    for item in (servers.get("items") or [])[:8]:
        sub = " · ".join([part for part in (item.get("group_name"),
                                            item.get("remark")) if part])
        spark = item.get("spark") or {}
        cpu_spark = _spark_series(spark.get("cpu"))
        mem_spark = _spark_series(spark.get("mem"))
        mem_total = float(item.get("mem_total") or 0)
        rows.append([
            ("sub", item.get("name") or item.get("ip") or "--", sub),
            ("mono", item.get("ip") or "--"),
            ("spark", cpu_spark, BLUE,
             _pct(item.get("cpu", _spark_last(cpu_spark)))),
            ("spark", mem_spark, VIOLET,
             "%s%s" % (_pct(item.get("mem", _spark_last(mem_spark))),
                       (" / %.0fGB" % mem_total) if mem_total else "")),
            _disk_cell(item.get("disks"), 104, sh),
            ("badge",) + _status_badge(item.get("status"), item.get("active_alerts")),
        ])
    cols = [("服务器名称", 126), ("IP 地址", 90), ("CPU 利用率", 72),
            ("内存利用率", 94), ("磁盘利用率", 106), ("状态", 46)]
    _table(sh, y, cols, rows, empty="还没有添加服务器")
    return sh.wrap()


def _devices_card(sh, title, payload, stamp):
    monitor = payload.get("monitor") or {}
    alerts = monitor.get("alerts") or {}
    counts = monitor.get("counts") or {}
    y = _head(sh, title, PAD_TOP,
              meta="近 24 小时 %s 条告警" % _num(alerts.get("total")))
    y = _sums(sh, y, [
        ("在线设备", _num(counts.get("online")), "台", "ok"),
        ("离线设备", _num(counts.get("offline")), "台", "muted"),
        ("告警中", _num(monitor.get("alert_devices")), "台", "warn"),
    ])
    rows = []
    for item in (monitor.get("devices") or [])[:8]:
        spark = item.get("spark") or {}
        cpu_spark = _spark_series(spark.get("cpu"))
        mem_spark = _spark_series(spark.get("mem"))
        rows.append([
            ("sub", item.get("name") or item.get("ip") or "--", item.get("location") or ""),
            ("mono", item.get("ip") or "--"),
            ("mono", _duration_cell(item.get("uptime"))),
            ("spark", cpu_spark, BLUE, _pct(_spark_last(cpu_spark))),
            ("spark", mem_spark, VIOLET, _pct(_spark_last(mem_spark))),
            ("badge",) + _status_badge(item.get("status"), item.get("active_alerts")),
        ])
    cols = [("设备名称", 166), ("IP 地址", 98), ("运行时长", 86),
            ("CPU 利用率", 72), ("内存利用率", 66), ("状态", 46)]
    _table(sh, y, cols, rows, empty="还没有添加网络设备")
    return sh.wrap()


def _audit_card(sh, title, payload, stamp):
    audit = payload.get("audit") or {}
    mode = audit.get("mode") or ""
    badge = None
    if mode == "whitelist":
        badge = ("白名单模式", "#f1f5f9", "#334155")
    elif mode == "blacklist":
        badge = ("黑名单模式", "#0f172a", "#f8fafc")
    y = _head(sh, title, PAD_TOP, badge=badge)
    illegal = int(audit.get("illegal_today") or 0)
    y = _sums(sh, y, [
        ("当日接收日志", _num(audit.get("received_today")), "条", ""),
        ("当日非法记录", _num(illegal), "条", "danger" if illegal else ""),
    ])
    sh.text(PAD, y - 2, "今日非法访问最多的源 IP", 11.5, False, MUTED)
    y += 18
    rows = []
    for item in (audit.get("top_ips") or [])[:7]:
        count = int(item.get("count") or 0)
        rows.append([
            ("mono", item.get("ip") or "--"),
            ("right", _num(count), "danger" if count else ""),
            ("muted", _stamp(item.get("last_ts") or item.get("last_time"))),
        ])
    cols = [("源 IP", 2.4), ("非法次数", 1.0, "right"), ("最近访问", 1.4)]
    _table(sh, y, cols, rows, empty="今天还没有非法访问")
    return sh.wrap()


def _listener_card(sh, title, payload, stamp):
    logs = payload.get("logcenter") or {}
    items = logs.get("items") or []
    listening = int(logs.get("listening") or 0)
    if not items:
        badge = ("未配置实例", "#f1f5f9", "#64748b")
    elif listening > 0:
        badge = ("运行中", "#dcfce7", "#166534")
    else:
        badge = ("未监听", "#f1f5f9", "#475569")
    y = _head(sh, title, PAD_TOP, badge=badge)
    y = _sums(sh, y, [
        ("监听中", _num(logs.get("listening")), "个", "ok"),
        ("未监听 / 已停用", _num(max(0, len(items) - int(logs.get("listening") or 0))),
         "个", "muted"),
        ("日志明细", _num(logs.get("records")), "条", ""),
    ])
    rows = []
    for item in items[:7]:
        state = ("监听中", "#dcfce7", "#166534") if item.get("running") else \
            (("已停用", "#f1f5f9", "#475569") if not item.get("enabled")
             else ("未监听", "#fef3c7", "#92400e"))
        rows.append([
            (item.get("name") or "--"),
            ("mono", "%s:%s" % (item.get("bind_ip") or "0.0.0.0",
                                item.get("port") or 0)),
            ("right", _num(item.get("received")), ""),
            ("right", _num(item.get("record_count")), ""),
            ("muted", item.get("last_time") or "--"),
            ("badge",) + state,
        ])
    cols = [("实例名称", 152), ("监听地址", 98), ("已接收", 52, "right"),
            ("明细", 52, "right"), ("最近日志", 128), ("状态", 52)]
    _table(sh, y, cols, rows, empty="还没有配置日志实例")
    return sh.wrap()


def _alerts_card(sh, title, payload, stamp):
    alerts = payload.get("alerts") or {}
    y = _head(sh, title, PAD_TOP,
              meta="近 24 小时 %s 条" % _num(alerts.get("total")))
    rows = []
    for record in (alerts.get("recent") or [])[:7]:
        level = record.get("level") or "警告"
        bg, fg = LEVEL_BADGES.get(level, ("#f1f5f9", "#475569"))
        kind = record.get("device_kind") or ""
        status = ("已恢复", "#dcfce7", "#166534") if record.get("recovered_ts") else \
            (("已确认", "#f1f5f9", "#475569") if record.get("ack_ts")
             else ("进行中", "#fef3c7", "#92400e"))
        rows.append([
            ("badge", level, bg, fg),
            ("muted", "服务器" if kind == "server" else "网络设备"),
            ("strong", record.get("device_name") or record.get("device") or "--"),
            ("muted", record.get("content") or record.get("rule_name") or
             record.get("message") or "--"),
            ("badge",) + status,
            ("muted", _stamp(record.get("ts"))),
        ])
    cols = [("级别", 48), ("类型", 62), ("名称", 92), ("告警内容", 176),
            ("状态", 52), ("时间", 104)]
    _table(sh, y, cols, rows, empty="近 24 小时没有告警")
    return sh.wrap()


def _daily_card(sh, title, payload, stamp):
    daily = payload.get("daily") or []
    values = [int(row.get("count") or 0) for row in daily]
    total = sum(values)
    avg = total / float(len(values)) if values else 0
    y = _head(sh, title, PAD_TOP,
              meta="近 %d 天 · 日均 %s 条" % (len(values), _num(avg, 1)))
    dates = [str(row.get("date") or "")[5:] for row in daily]
    axes = (dates[0], dates[len(dates) // 2], "今天") if dates else ("", "", "")
    if len(values) >= 2:
        _chart(sh, PAD, y + 6, WIDTH - PAD * 2, 170, [(values, BLUE)], ymax=None,
               axis_labels=axes, fill_first=True, dots=True)
    else:
        sh.text(WIDTH / 2.0, y + 60, "还没有数据", 12, False, FAINT, "center")
    return sh.wrap()


def _custom_card(sh, title, card, stamp):
    card = card or {}
    hours = int(card.get("hours") or 24)
    series = card.get("series")
    if not series:
        series = []
        for index, item in enumerate(card.get("metrics") or []):
            points = item.get("points") or []
            series.append({
                "name": item.get("name") or "指标",
                "unit": item.get("unit") or "",
                "color": item.get("color") or SERIES_COLORS[index % len(SERIES_COLORS)],
                "points": [{"value": value} for value in points],
                "value": item.get("value"),
            })
    y = _head(sh, title, PAD_TOP, badge=("近 %d 小时" % hours, "#e0e7ff", "#3730a3"))
    for index, item in enumerate(series[:5]):
        color = item.get("color") or SERIES_COLORS[index % len(SERIES_COLORS)]
        x = PAD
        pos = index
        step = (WIDTH - PAD * 2) / float(max(1, min(len(series), 5)))
        x = PAD + pos * step
        sh.circle(x + 3, y + 8, 3, _hex(color))
        sh.text(x + 10, y, _fit(sh, item.get("name") or "指标", 11, False, step - 16),
                11, False, MUTED)
        value = item.get("value")
        shown = _metric(value, item.get("unit") or "") if value is not None else "--"
        sh.text(x + 10, y + 14, _fit(sh, shown, 12.5, True, step - 16), 12.5, True, TEXT)
    y += 36

    sets = []
    axis = None
    for index, item in enumerate(series[:5]):
        color = item.get("color") or SERIES_COLORS[index % len(SERIES_COLORS)]
        points = item.get("points") or []
        nums = []
        stamps = []
        for point in points:
            if isinstance(point, dict):
                try:
                    nums.append(float(point.get("value")))
                except (TypeError, ValueError):
                    nums.append(0.0)
                stamps.append(point.get("ts") or 0)
            else:
                try:
                    nums.append(float(point))
                except (TypeError, ValueError):
                    nums.append(0.0)
        if len(nums) >= 2:
            sets.append((nums, color))
            if axis is None and stamps:
                valid = [s for s in stamps if s]
                if valid:
                    axis = (_stamp(valid[0], False)[:5],
                            _stamp(valid[len(valid) // 2], False)[:5], "现在")
    if sets:
        _chart(sh, PAD, y, WIDTH - PAD * 2, 170, sets, ymax=None,
               axis_labels=axis or ("", "", "现在"), fill_first=False, dots=True)
    else:
        sh.text(WIDTH / 2.0, y + 60, "这个卡片还没有采集到数据", 12, False, FAINT, "center")
    return sh.wrap()


_BUILDERS = {
    "sys": _card_system,
    "kpi": _card_kpi,
    "srv": _servers_card,
    "dev": _devices_card,
    "audit": _audit_card,
    "listener": _listener_card,
    "alerts": _alerts_card,
    "daily": _daily_card,
}


def render_card(card_id, title, payload, stamp=None):
    """渲染一张卡片，返回 PNG 字节；Pillow 缺失或渲染出错时返回 None。"""
    if Image is None:
        return None
    payload = payload or {}
    try:
        if card_id in _BUILDERS:
            painter = _BUILDERS[card_id]
            return painter(Sheet(), title or card_id, payload, stamp)
        custom = (payload.get("custom_map") or {}).get(card_id) or {}
        return _custom_card(Sheet(), title or "自定义卡片", custom, stamp)
    except Exception:
        return None
