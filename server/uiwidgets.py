"""启动器界面用的一组自绘控件（纯 tkinter，不引入任何第三方依赖）。

ttk 的原生控件做不出圆角卡片、胶囊开关这类样式，而项目里不想为界面增加
打包负担（每个第三方库都会跟着进 exe），所以这里统一用 Canvas 手绘：
圆角卡片 :class:`Card`、圆角按钮 :class:`Button`、开关 :class:`Switch`、
状态徽章 :class:`Badge`、彩色圆点 :class:`Dot`、蓝色链接 :class:`Link`。

尺寸/间距按像素给，配色集中在下面一组常量里，改主题只动这里。
"""

from __future__ import annotations

import math
import tkinter as tk

# ------------------------------------------------------------------ 配色
PAGE_BG = "#eef2f7"          # 页面底色
CARD_BG = "#ffffff"          # 卡片底色
BORDER = "#e2e8f0"           # 卡片描边
TEXT = "#0f172a"             # 主文字
MUTED = "#64748b"            # 次要文字
BLUE = "#2563eb"             # 链接 / 强调
BLUE_DARK = "#1d4ed8"
GREEN = "#22c55e"            # 主按钮（运行中）
GREEN_DARK = "#16a34a"
GREEN_SOFT = "#dcfce7"
RED = "#dc2626"              # 停止 / 未运行
RED_DARK = "#b91c1c"
RED_SOFT = "#fee2e2"
WARN_BG = "#fffbeb"          # 默认账号提示条
WARN_BORDER = "#fde68a"
WARN_TEXT = "#b45309"
FIELD_BORDER = "#cbd5e1"
LOG_BG = "#1e293b"           # 运行日志面板
LOG_TEXT = "#e2e8f0"
LOG_TIME = "#7dd3fc"
DISABLED_BG = "#f1f5f9"
DISABLED_FG = "#cbd5e1"

FAMILY = "Microsoft YaHei UI"

F_TITLE = (FAMILY, 15, "bold")
F_SUB = (FAMILY, 9)
F_STATUS = (FAMILY, 15, "bold")
F_BODY = (FAMILY, 10)
F_BODY_BOLD = (FAMILY, 10, "bold")
F_SMALL = (FAMILY, 8)
F_SMALL_BOLD = (FAMILY, 8, "bold")
F_BUTTON = (FAMILY, 10, "bold")
F_MONO = ("Consolas", 9)


# ------------------------------------------------------------------ 基础绘制
def rounded_points(x1: float, y1: float, x2: float, y2: float, radius: float,
                   steps: int = 8) -> list[float]:
    """圆角矩形的轮廓点（顺时针，从右上角开始），交给 create_polygon 用。"""
    r = max(0.0, min(radius, (x2 - x1) / 2, (y2 - y1) / 2))
    if r <= 0:
        return [x1, y1, x2, y1, x2, y2, x1, y2]
    points: list[float] = []
    corners = (
        (x2 - r, y1 + r, -90.0, 0.0),    # 右上
        (x2 - r, y2 - r, 0.0, 90.0),     # 右下
        (x1 + r, y2 - r, 90.0, 180.0),   # 左下
        (x1 + r, y1 + r, 180.0, 270.0),  # 左上
    )
    for cx, cy, start, end in corners:
        for index in range(steps + 1):
            angle = math.radians(start + (end - start) * index / steps)
            points.extend((cx + r * math.cos(angle), cy + r * math.sin(angle)))
    return points


def _recolor(widget, bg: str) -> None:
    """递归把容器里的普通控件（Frame/Label/Canvas）底色统一换掉。"""
    try:
        widget.configure(bg=bg)
    except tk.TclError:
        pass
    for child in widget.winfo_children():
        _recolor(child, bg)


def page_bg_of(master) -> str:
    """取父容器的底色，自绘控件的空隙才不会突兀。"""
    try:
        return master.cget("bg")
    except tk.TclError:
        return PAGE_BG


class Card(tk.Canvas):
    """圆角卡片：白底 + 1px 描边，可选左侧竖向色条（状态卡那根红/绿线）。

    内容放进 ``card.body``（一个普通 Frame），卡片高度由 ``fit()`` 按内容算。
    ``body`` 的宽度会跟随卡片宽度，所以内部用 pack(fill="x") 即可。
    """

    def __init__(self, master, *, padx: int = 18, pady: int = 14, radius: int = 10,
                 bg: str = CARD_BG, border: str = BORDER, accent: str = "",
                 pad_top: int | None = None, pad_bottom: int | None = None):
        super().__init__(master, highlightthickness=0, bd=0, height=20, bg=page_bg_of(master))
        self._radius = radius
        self._bg = bg
        self._border = border
        self._accent = accent
        self._padx = padx
        self._pad_top = pady if pad_top is None else pad_top
        self._pad_bottom = pady if pad_bottom is None else pad_bottom
        self.body = tk.Frame(self, bg=bg)
        self._window = self.create_window(padx, self._pad_top, anchor="nw", window=self.body)
        self._drawn: tuple[int, int] | None = None
        self.bind("<Configure>", self._redraw)

    # -------------------------------------------------------------- 绘制
    def set_accent(self, color: str) -> None:
        """换左侧色条的颜色（运行中 / 已停止）。"""
        if color != self._accent:
            self._accent = color
            self._drawn = None
            self._redraw()

    def _redraw(self, _event=None) -> None:
        width = self.winfo_width()
        height = self.winfo_height()
        if (width, height) == self._drawn or width <= 1:
            return
        self._drawn = (width, height)
        self.delete("skin")
        self.create_polygon(
            rounded_points(0.5, 0.5, width - 0.5, height - 0.5, self._radius),
            fill=self._bg, outline=self._border, width=1, tags="skin",
        )
        if self._accent:
            self.create_polygon(
                rounded_points(1.0, 2.0, 6.0, height - 2.0, 2.5),
                fill=self._accent, outline="", tags="skin",
            )
        self.tag_lower("skin")
        self.itemconfigure(self._window, width=max(10, width - self._padx * 2))

    def set_colors(self, bg: str, border: str = "") -> None:
        """换卡片底色/描边，并把已放进 body 的子控件一起改（默认口令提示条要用）。"""
        border = border or bg
        if (bg, border) == (self._bg, self._border):
            return
        self._bg, self._border = bg, border
        _recolor(self.body, bg)
        self._drawn = None
        self._redraw()

    def fit(self) -> None:
        """按内容高度收紧卡片（整窗布局完成后调用一次）。"""
        self.body.update_idletasks()
        self.configure(height=self.body.winfo_reqheight() + self._pad_top + self._pad_bottom)
        self._drawn = None
        self._redraw()


class Button(tk.Canvas):
    """圆角按钮。``kind`` 取 primary（绿实心）/ secondary（白底描边）/ link（无底蓝字）。"""

    def __init__(self, master, text: str, command=None, *, kind: str = "primary",
                 width: int | None = None, height: int = 36, radius: int = 7,
                 page_bg: str | None = None, font=None):
        font = font or (F_BUTTON if kind != "link" else F_BODY_BOLD)
        inner_w = width
        if inner_w is None:
            import tkinter.font as tkfont
            inner_w = tkfont.Font(font=font).measure(text) + (0 if kind == "link" else 30)
        super().__init__(master, highlightthickness=0, bd=0, width=inner_w, height=height,
                         bg=page_bg or page_bg_of(master), cursor="hand2")
        self._kind = kind
        self._radius = radius
        self._text = text
        self._command = command
        self._enabled = True
        self._hover = False
        self._pressed = False
        self._font = font
        self.bind("<Configure>", lambda _e: self._redraw())
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<Button-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)
        self._redraw()

    # -------------------------------------------------------------- 外观
    def _colors(self) -> tuple[str, str, str]:
        """返回 (底色, 描边, 文字色)。"""
        if not self._enabled:
            if self._kind == "link":
                return "", "", DISABLED_FG
            return DISABLED_BG, BORDER, "#94a3b8"
        if self._kind == "primary":
            fill = GREEN_DARK if (self._hover or self._pressed) else GREEN
            return fill, fill, "#ffffff"
        if self._kind == "danger":
            fill = RED_DARK if (self._hover or self._pressed) else RED
            return fill, fill, "#ffffff"
        if self._kind == "link":
            return "", "", BLUE_DARK if self._hover else BLUE
        fill = "#f8fafc" if self._hover else "#ffffff"
        return fill, FIELD_BORDER, TEXT

    def _redraw(self) -> None:
        self.delete("all")
        width = self.winfo_width() or int(self.cget("width"))
        height = self.winfo_height() or int(self.cget("height"))
        fill, border, fg = self._colors()
        offset = 1 if (self._pressed and self._enabled and self._kind != "link") else 0
        if fill:
            self.create_polygon(
                rounded_points(0.5, 0.5 + offset, width - 0.5, height - 0.5 + offset, self._radius),
                fill=fill, outline=border or fill, width=1,
            )
        elif self._enabled and self._hover:
            # 链接的悬停底：淡淡的圆角块
            self.create_polygon(
                rounded_points(0.5, 0.5, width - 0.5, height - 0.5, self._radius),
                fill="#eff6ff", outline="",
            )
        self.create_text(width / 2, (height - 1) / 2 + offset, text=self._text,
                         fill=fg, font=self._font)

    # -------------------------------------------------------------- 交互
    def _on_enter(self, _event=None) -> None:
        self._hover = True
        self._redraw()

    def _on_leave(self, _event=None) -> None:
        self._hover = False
        self._pressed = False
        self._redraw()

    def _on_press(self, _event=None) -> None:
        if self._enabled:
            self._pressed = True
            self._redraw()

    def _on_release(self, _event=None) -> None:
        if not self._enabled:
            return
        was = self._pressed
        self._pressed = False
        self._redraw()
        if was and self._command is not None:
            self._command()

    # -------------------------------------------------------------- 接口
    def set_text(self, text: str) -> None:
        if text != self._text:
            self._text = text
            self._redraw()

    def set_enabled(self, enabled: bool) -> None:
        enabled = bool(enabled)
        if enabled == self._enabled:
            return
        self._enabled = enabled
        self.configure(cursor="hand2" if enabled else "arrow")
        self._redraw()

    def set_kind(self, kind: str) -> None:
        if kind != self._kind:
            self._kind = kind
            self._redraw()


class Switch(tk.Canvas):
    """胶囊开关（开机自启 / 最小化到托盘那种）。"""

    WIDTH = 40
    HEIGHT = 22

    def __init__(self, master, value: bool = False, command=None, *, page_bg: str | None = None):
        super().__init__(master, highlightthickness=0, bd=0, width=self.WIDTH,
                         height=self.HEIGHT, bg=page_bg or page_bg_of(master), cursor="hand2")
        self._value = bool(value)
        self._command = command
        self._enabled = True
        self.bind("<Button-1>", self._on_click)
        self._redraw()

    @property
    def value(self) -> bool:
        return self._value

    def _redraw(self) -> None:
        self.delete("all")
        track = GREEN if (self._value and self._enabled) else ("#e2e8f0" if not self._enabled else "#cbd5e1")
        self.create_polygon(
            rounded_points(0.5, 0.5, self.WIDTH - 0.5, self.HEIGHT - 0.5, self.HEIGHT / 2),
            fill=track, outline="",
        )
        knob_r = self.HEIGHT / 2 - 3
        cx = self.WIDTH - self.HEIGHT / 2 if self._value else self.HEIGHT / 2
        self.create_oval(cx - knob_r, self.HEIGHT / 2 - knob_r,
                         cx + knob_r, self.HEIGHT / 2 + knob_r, fill="#ffffff", outline="")

    def _on_click(self, _event=None) -> None:
        if not self._enabled:
            return
        self._value = not self._value
        self._redraw()
        if self._command is not None:
            self._command(self._value)

    def set_value(self, value: bool) -> None:
        value = bool(value)
        if value != self._value:
            self._value = value
            self._redraw()

    def set_enabled(self, enabled: bool) -> None:
        enabled = bool(enabled)
        if enabled != self._enabled:
            self._enabled = enabled
            self.configure(cursor="hand2" if enabled else "arrow")
            self._redraw()


class Badge(tk.Canvas):
    """小圆角标签（未运行 / 运行中）。"""

    def __init__(self, master, text: str = "", *, bg: str = RED_SOFT, fg: str = RED,
                 page_bg: str | None = None, font=None):
        import tkinter.font as tkfont
        font = font or F_SMALL_BOLD
        size = tkfont.Font(font=font).measure(text)
        super().__init__(master, highlightthickness=0, bd=0, width=size + 18, height=22,
                         bg=page_bg or page_bg_of(master))
        self._text = text
        self._fg = fg
        self._bg = bg
        self._font = font
        self.bind("<Configure>", lambda _e: self._redraw())
        self._redraw()

    def _measure(self, text: str) -> int:
        import tkinter.font as tkfont
        return tkfont.Font(font=self._font).measure(text)

    def set(self, text: str, bg: str, fg: str) -> None:
        self._text, self._bg, self._fg = text, bg, fg
        self.configure(width=self._measure(text) + 18)
        self._redraw()

    def _redraw(self) -> None:
        self.delete("all")
        width = self.winfo_width() or int(self.cget("width"))
        height = self.winfo_height() or int(self.cget("height"))
        self.create_polygon(rounded_points(0.5, 0.5, width - 0.5, height - 0.5, 5),
                            fill=self._bg, outline="")
        self.create_text(width / 2, height / 2, text=self._text, fill=self._fg, font=self._font)


class Dot(tk.Canvas):
    """状态小圆点（已停止时红、运行中时绿）。"""

    def __init__(self, master, color: str = RED, size: int = 12, *, page_bg: str | None = None):
        super().__init__(master, highlightthickness=0, bd=0, width=size, height=size,
                         bg=page_bg or page_bg_of(master))
        self._color = color
        self._size = size
        self._redraw()

    def set_color(self, color: str) -> None:
        if color != self._color:
            self._color = color
            self._redraw()

    def _redraw(self) -> None:
        self.delete("all")
        self.create_oval(0, 0, self._size - 1, self._size - 1, fill=self._color, outline="")


class Link(tk.Label):
    """蓝色可点文字（复制按钮那种）。"""

    def __init__(self, master, text: str, command=None, *, font=None, bg: str | None = None):
        super().__init__(master, text=text, fg=BLUE, bg=bg or page_bg_of(master),
                         font=font or F_SMALL, cursor="hand2")
        self._command = command
        self._default = text
        self.bind("<Button-1>", self._on_click)

    def _on_click(self, _event=None) -> None:
        if self._command is not None:
            self._command()

    def set_command(self, command) -> None:
        """事后挂回调：需要把控件自己传进闭包时用（不用 configure，Label 没这选项）。"""
        self._command = command

    def flash(self, text: str, delay_ms: int = 1200) -> None:
        """点完短暂换个文案（已复制），再自动还原。"""
        self.configure(text=text)
        self.after(delay_ms, lambda: self.configure(text=self._default))


def copy_to_clipboard(widget, text: str) -> bool:
    """把文本塞进剪贴板；Tk 的剪贴板要求窗口还活着，失败就返回 False。"""
    try:
        widget.clipboard_clear()
        widget.clipboard_append(text)
        widget.update_idletasks()
        return True
    except tk.TclError:
        return False
