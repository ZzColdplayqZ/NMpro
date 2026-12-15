"""网络综合管理系统 · 桌面启动器（tkinter）。

主界面只放运维每天要看的东西：服务开关、访问地址、监听端口、三个自启/托盘开关、
运行日志。老的详细配置（监听地址 / HTTPS / 数据目录 / 账号密码 / 运行状态计数）
收进「高级设置」窗口（见 :mod:`server.gui_windows`），从标题栏右边那一栏进。

服务端常驻的机器上可以「以最小化托盘运行」：``--tray`` 或在界面上勾选
「启动后直接最小化到托盘」，程序启动后不进任务栏，只在托盘留一个图标，
菜单里能启停服务、打开网页端；托盘用不了时自动退回普通启动。

界面上的圆角卡片、开关都是自绘的，见 :mod:`server.uiwidgets`；托盘图标走
:mod:`server.tray`（ctypes 调 Win32，不额外依赖 pystray / Pillow）。
"""

from __future__ import annotations

import os
import sys
import threading
import time
import tkinter as tk
import webbrowser
from collections import deque
from tkinter import messagebox, ttk

from . import __version__, activate, autostart, tray
from . import uiwidgets as ui

POLL_INTERVAL_MS = 1000           # 窗口在屏幕上时多久刷一次
POLL_INTERVAL_HIDDEN_MS = 5000    # 收进托盘/最小化后没人看，降到 5 秒
TRAY_PUMP_MS = 250                # 托盘消息泵的间隔（右键菜单响应的上限就是它）
ACTIVATE_POLL_MS = 300            # 重复启动接入的间隔（双击图标后窗口跳出来的延迟）
WINDOW_WIDTH = 660
WINDOW_MIN_WIDTH = 620
LOG_KEEP = 400            # 启动器运行日志最多留多少行
LOG_VISIBLE_LINES = 7     # 运行日志面板可见行数

APP_TITLE = "网络综合管理系统"
APP_SUBTITLE = "本地服务启动器 · 日志接收 + 网页端"

STATE_STOPPED = "stopped"
STATE_PARTIAL = "partial"
STATE_RUNNING = "running"


def app_icon_path(base_dir: str = "") -> str:
    """找 app.ico：源码跑在程序目录下，打包后在 _internal 里。"""
    roots = [base_dir, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))]
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        roots.append(meipass)
    for root in roots:
        if not root:
            continue
        for sub in ("assets", os.path.join("_internal", "assets")):
            path = os.path.join(root, sub, "app.ico")
            if os.path.isfile(path):
                return path
    return ""


def enable_dpi_awareness() -> None:
    """声明本进程 DPI 感知，必须在创建窗口之前调用。

    不声明的话，Windows 会把整个窗口当位图拉伸到 150% / 200%，字和线条一律发虚；
    声明之后窗口按物理像素渲染，字号再由 tk 的 scaling 按实际 DPI 折算。
    """
    try:
        import ctypes
    except ImportError:
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # 系统级 DPI 感知（Win8.1+）
    except (AttributeError, OSError):
        try:
            ctypes.windll.user32.SetProcessDPIAware()  # 更早的系统上的退路
        except (AttributeError, OSError):
            pass


def screen_scale(root) -> float:
    """屏幕相对 96 DPI 的缩放倍数（125% 缩放时返回 1.25）。"""
    try:
        return max(1.0, round(float(root.winfo_fpixels("1i")) / 96.0, 2))
    except Exception:
        return 1.0


def draw_app_icon(canvas: tk.Canvas, size: int = 44) -> None:
    """标题旁的应用图标：与 web 端 logo 同一套图形（蓝底圆角 + 星型拓扑）。"""
    canvas.delete("all")
    canvas.create_polygon(
        ui.rounded_points(0.5, 0.5, size - 0.5, size - 0.5, int(round(size * 5.5 / 24.0))),
        fill=ui.BLUE, outline="")

    # 坐标与 web/index.html 里内联的那份 SVG 同源：24x24 视口，按 size 等比放大
    scale = size / 24.0
    stroke = max(1, int(round(1.5 * scale)))
    links = (
        ((12.0, 9.4), (12.0, 6.1)),
        ((10.0, 13.6), (5.9, 17.0)),
        ((14.0, 13.6), (18.1, 17.0)),
    )
    for (x1, y1), (x2, y2) in links:
        canvas.create_line(x1 * scale, y1 * scale, x2 * scale, y2 * scale,
                           fill="#ffffff", width=stroke)

    # 三台外围设备：白色描边空心节点
    for cx, cy in ((12.0, 4.2), (4.7, 17.9), (19.3, 17.9)):
        radius = 1.8 * scale
        canvas.create_oval(cx * scale - radius, cy * scale - radius,
                           cx * scale + radius, cy * scale + radius,
                           outline="#ffffff", width=stroke, fill="")

    # 中心平台：实心节点
    radius = 2.4 * scale
    canvas.create_oval(12.0 * scale - radius, 12.0 * scale - radius,
                       12.0 * scale + radius, 12.0 * scale + radius,
                       fill="#ffffff", outline="")


def format_count(value) -> str:
    try:
        return "{:,}".format(int(value or 0))
    except (TypeError, ValueError):
        return str(value)


class ServerGUI:
    """启动器主窗口。

    ``start_minimized=True``（命令行 ``--tray``）时主界面不弹出来，服务照常启动，
    程序以托盘图标常驻；托盘右键菜单里可以直接启停服务、打开网页端。
    """

    def __init__(self, service, start_minimized: bool = False):
        self.service = service
        self._start_minimized = bool(start_minimized)
        enable_dpi_awareness()  # 必须在建窗口之前
        self.root = tk.Tk()
        self.root.title(APP_TITLE)
        self.root.configure(bg=ui.PAGE_BG)

        # 高分屏：窗口按物理像素渲染，字号交给 tk 的 scaling 按实际 DPI 折算
        self.scale = screen_scale(self.root)
        if self.scale != 1.0:
            try:
                self.root.tk.call("tk", "scaling", self.root.winfo_fpixels("1i") / 72.0)
            except tk.TclError:
                pass
        self._avail_w, self._avail_h = self._screen_area()
        self.root.minsize(self._px(WINDOW_MIN_WIDTH), self._px(640))

        self._icon = app_icon_path(service.base_dir)
        if self._icon:
            try:
                self.root.iconbitmap(default=self._icon)
            except tk.TclError:
                pass

        self._log_lines: deque = deque(maxlen=LOG_KEEP)
        self._log_dirty = True
        # 日志面板按「末尾追加 + 顶部裁掉过期行」维护，不再每来一行就整块重排
        self._log_total = 0          # 累计产生过多少行
        self._log_widget_first = 0   # 面板第一行对应的累计序号
        self._log_widget_last = 0    # 面板下一行该放第几号
        self._problem_shown = ""
        self._problem_packed = False
        self._last_pair = None
        self._advanced = None
        self._logs = None
        self._tray = None
        self._tray_job = None
        self._activate = None
        self._activate_job = None
        self._quit = False
        self._refresh_job = None
        self._cards: list = []
        self._fit_job = None
        self._last_width = 0

        # 上一次画到界面上的值：轮询每秒跑一次，只有真变了才去动控件，
        # 否则每写一次 Tk 变量就会引起一整轮控件重排重画
        self._ui_state = ""
        self._ui_hint = None
        self._ui_cred = None
        self._ui_ports = None

        # 启停服务这类耗时动作丢到后台线程做，主线程只负责把按钮点灰，
        # 线程跑完置个标记，由 1 秒一次的轮询收尾（Tk 不能在别的线程里改界面）
        self._busy = ""
        self._busy_done = False
        self._busy_error = ""

        # 状态轮询也走后台线程：读状态要碰数据库，万一库被占住（比如误开了
        # 第二个实例抢写锁），同步读就会把主线程钉住，窗口直接拖不动。
        self._status_busy = False
        self._status_result = None  # 后台线程写、主线程取走

        # 口令有没有改过：PBKDF2 一次几十毫秒，不能每秒算，改过密码后再重算
        self._pwd_is_default = service.uses_default_password()
        self._pwd_check_due = False

        self._build_vars()
        self._build_header()
        self._build_status_card()
        self._build_credentials()
        self._build_access_card()
        self._build_port_card()
        self._build_log_card()

        self._log("启动器已就绪")
        self._log("版本 %s · 数据保存在 %s" % (__version__, service.data_dir))
        if self._pwd_is_default:
            self._log("默认账号 admin / admin123，登录后请立刻修改", "warn")

        self.root.bind("<Configure>", self._on_root_configure)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._fit_cards()
        self._size_to_content()
        self._sync_tray()
        self._start_activate()
        self._refresh()
        self._apply_startup_mode()

    # ------------------------------------------------------------ 控件装配
    def _build_vars(self) -> None:
        launcher = self.service.config.get("launcher", default={}) or {}
        self.var_tray = tk.BooleanVar(value=bool(launcher.get("minimize_to_tray", True)))
        self.var_start_min = tk.BooleanVar(value=bool(launcher.get("start_minimized", False)))
        self.var_autostart = tk.BooleanVar(value=autostart.is_enabled(self.service.base_dir))
        self.var_state = tk.StringVar(value="已停止")
        self.var_hint = tk.StringVar(value="正在读取运行状态…")
        self.var_local_url = tk.StringVar(value="—")
        self.var_lan_url = tk.StringVar(value="—")
        self.var_lan_note = tk.StringVar(value="")
        self.var_ports = tk.StringVar(value="—")

    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=ui.PAGE_BG)
        header.pack(fill="x", padx=16, pady=(14, 6))
        icon = tk.Canvas(header, width=44, height=44, highlightthickness=0, bd=0, bg=ui.PAGE_BG)
        icon.pack(side="left")
        draw_app_icon(icon)
        titles = tk.Frame(header, bg=ui.PAGE_BG)
        titles.pack(side="left", padx=12)
        tk.Label(titles, text=APP_TITLE, font=ui.F_TITLE, fg=ui.TEXT,
                 bg=ui.PAGE_BG).pack(anchor="w")
        tk.Label(titles, text=APP_SUBTITLE, font=ui.F_SUB, fg=ui.MUTED,
                 bg=ui.PAGE_BG).pack(anchor="w")
        ui.Button(header, "高级设置", self._open_advanced, kind="secondary", height=32,
                  page_bg=ui.PAGE_BG, font=ui.F_SMALL_BOLD).pack(side="right")

    def _build_status_card(self) -> None:
        card = ui.Card(self.root, accent=ui.RED, padx=20, pady=16)
        card.pack(fill="x", padx=16, pady=(4, 8))
        self._cards.append(card)
        self.card_status = card
        body = card.body

        top = tk.Frame(body, bg=ui.CARD_BG)
        top.pack(fill="x")
        self.dot_state = ui.Dot(top, ui.RED, 12, page_bg=ui.CARD_BG)
        self.dot_state.pack(side="left", pady=(7, 0))
        self.label_state = tk.Label(top, textvariable=self.var_state, font=ui.F_STATUS,
                                    fg=ui.RED, bg=ui.CARD_BG)
        self.label_state.pack(side="left", padx=8)
        self.badge_state = ui.Badge(top, "未运行", page_bg=ui.CARD_BG)
        self.badge_state.pack(side="left", pady=(4, 0))
        tk.Label(top, text="v" + __version__, font=ui.F_SMALL, fg=ui.MUTED,
                 bg=ui.CARD_BG).pack(side="right", pady=(4, 0))

        self.label_hint = tk.Label(body, textvariable=self.var_hint, font=ui.F_BODY,
                                   fg=ui.MUTED, bg=ui.CARD_BG, anchor="w", justify="left")
        self.label_hint.pack(fill="x", pady=(8, 14))

        self.btn_main = ui.Button(body, "启动服务", self._on_toggle_service, kind="primary",
                                  height=42, radius=8, page_bg=ui.CARD_BG)
        self.btn_main.pack(fill="x")

        actions = tk.Frame(body, bg=ui.CARD_BG)
        actions.pack(fill="x", pady=(10, 0))
        self.btn_web = ui.Button(actions, "打开网页端", self._on_open_web, kind="secondary",
                                 height=34, page_bg=ui.CARD_BG)
        self.btn_web.pack(side="left", fill="x", expand=True)
        self.btn_refresh = ui.Button(actions, "刷新状态", self._on_manual_refresh,
                                     kind="secondary", height=34, page_bg=ui.CARD_BG)
        self.btn_refresh.pack(side="left", fill="x", expand=True, padx=(10, 0))

        self.label_problem = tk.Label(body, text="", font=ui.F_SMALL, fg=ui.RED,
                                      bg=ui.CARD_BG, anchor="w", justify="left")

    def _build_credentials(self) -> None:
        card = ui.Card(self.root, padx=16, pady=10, bg=ui.WARN_BG, border=ui.WARN_BORDER)
        card.pack(fill="x", padx=16, pady=4)
        self._cards.append(card)
        self.card_cred = card

        left = tk.Frame(card.body, bg=ui.WARN_BG)
        left.pack(side="left")
        self.label_cred_title = tk.Label(left, text="默认登录", font=ui.F_SMALL,
                                         fg=ui.WARN_TEXT, bg=ui.WARN_BG)
        self.label_cred_title.pack(anchor="w")
        self.label_cred_value = tk.Label(left, text="", font=ui.F_BODY_BOLD,
                                         fg=ui.TEXT, bg=ui.WARN_BG)
        self.label_cred_value.pack(anchor="w", pady=(2, 0))
        self.label_cred_note = tk.Label(card.body, text="", font=ui.F_SMALL_BOLD,
                                        fg=ui.WARN_TEXT, bg=ui.WARN_BG)
        self.label_cred_note.pack(side="right")

    def _build_access_card(self) -> None:
        card = ui.Card(self.root, padx=18, pady=12)
        card.pack(fill="x", padx=16, pady=4)
        self._cards.append(card)
        body = card.body
        tk.Label(body, text="访问地址", font=ui.F_BODY_BOLD, fg=ui.TEXT,
                 bg=ui.CARD_BG).pack(anchor="w", pady=(0, 6))

        for name, var, getter in (
            ("本机", self.var_local_url, lambda: self.service.local_web_url()),
            ("内网", self.var_lan_url, lambda: self.service.lan_web_url()),
        ):
            row = tk.Frame(body, bg=ui.CARD_BG)
            row.pack(fill="x", pady=2)
            tk.Label(row, text=name, font=ui.F_BODY, fg=ui.MUTED, bg=ui.CARD_BG,
                     width=4, anchor="w").pack(side="left")
            tk.Label(row, textvariable=var, font=ui.F_BODY_BOLD, fg=ui.TEXT,
                     bg=ui.CARD_BG, anchor="w").pack(side="left", padx=(6, 0))
            link = ui.Link(row, "复制", None, bg=ui.CARD_BG)
            link.pack(side="right")
            link.set_command(lambda link=link, get=getter: self._copy(link, get()))

        self.label_lan_note = tk.Label(body, textvariable=self.var_lan_note, font=ui.F_SMALL,
                                       fg=ui.MUTED, bg=ui.CARD_BG, anchor="w", justify="left")
        self.label_lan_note.pack(fill="x", pady=(4, 0))

    def _build_port_card(self) -> None:
        card = ui.Card(self.root, padx=18, pady=12)
        card.pack(fill="x", padx=16, pady=4)
        self._cards.append(card)
        body = card.body

        row = tk.Frame(body, bg=ui.CARD_BG)
        row.pack(fill="x")
        tk.Label(row, text="监听端口", font=ui.F_BODY_BOLD, fg=ui.TEXT,
                 bg=ui.CARD_BG).pack(side="left")
        tk.Label(row, textvariable=self.var_ports, font=ui.F_BODY, fg=ui.MUTED,
                 bg=ui.CARD_BG).pack(side="left", padx=8)
        ui.Button(row, "修改", self._open_advanced, kind="link", height=24,
                  page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="right")

        tk.Frame(body, bg=ui.BORDER, height=1).pack(fill="x", pady=10)
        self.switch_autostart = self._toggle_row(
            body, "开机登录后打开启动器", self.var_autostart, self._on_toggle_autostart)
        self.switch_tray = self._toggle_row(
            body, "关闭窗口时最小化到托盘", self.var_tray, self._on_toggle_tray)
        self.switch_start_min = self._toggle_row(
            body, "启动后直接最小化到托盘", self.var_start_min, self._on_toggle_start_minimized)
        self.label_toggle_note = tk.Label(body, text="", font=ui.F_SMALL, fg=ui.MUTED,
                                          bg=ui.CARD_BG, anchor="w", justify="left")
        self.label_toggle_note.pack(fill="x", pady=(8, 0))

    def _toggle_row(self, parent, text: str, var: tk.BooleanVar, command):
        row = tk.Frame(parent, bg=ui.CARD_BG)
        row.pack(fill="x", pady=3)
        tk.Label(row, text=text, font=ui.F_BODY, fg=ui.TEXT, bg=ui.CARD_BG).pack(side="left")
        switch = ui.Switch(row, value=bool(var.get()), command=command, page_bg=ui.CARD_BG)
        switch.pack(side="right")
        return switch

    def _build_log_card(self) -> None:
        card = ui.Card(self.root, padx=0, pady=0, radius=10)
        card.pack(fill="x", padx=16, pady=(4, 16))
        self._cards.append(card)
        body = card.body

        head = tk.Frame(body, bg=ui.CARD_BG)
        head.pack(fill="x", padx=16, pady=(12, 8))
        tk.Label(head, text="运行日志", font=ui.F_BODY_BOLD, fg=ui.TEXT,
                 bg=ui.CARD_BG).pack(side="left")
        ui.Button(head, "查看详细日志", self._open_logs, kind="link", height=24,
                  page_bg=ui.CARD_BG, font=ui.F_SMALL).pack(side="right")
        ui.Button(head, "清空", self._clear_log, kind="link", height=24,
                  page_bg=ui.CARD_BG, font=ui.F_SMALL).pack(side="right", padx=(0, 8))

        panel = ui.Card(body, padx=10, pady=8, radius=8, bg=ui.LOG_BG, border=ui.LOG_BG)
        panel.pack(fill="x", padx=10, pady=(0, 10))
        self._cards.append(panel)

        holder = tk.Frame(panel.body, bg=ui.LOG_BG)
        holder.pack(fill="both", expand=True)
        self.text_log = tk.Text(holder, height=LOG_VISIBLE_LINES, wrap="none", bd=0,
                                highlightthickness=0, bg=ui.LOG_BG, fg=ui.LOG_TEXT,
                                font=ui.F_MONO, insertbackground=ui.LOG_TEXT,
                                selectbackground="#334155", padx=6, pady=4)
        self.text_log.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(holder, orient="vertical", command=self.text_log.yview)
        scroll.pack(side="right", fill="y")
        self.text_log.configure(yscrollcommand=scroll.set, state="disabled")
        self.text_log.tag_configure("time", foreground=ui.LOG_TIME)
        self.text_log.tag_configure("info", foreground=ui.LOG_TEXT)
        self.text_log.tag_configure("ok", foreground="#86efac")
        self.text_log.tag_configure("warn", foreground="#fcd34d")
        self.text_log.tag_configure("error", foreground="#fca5a5")

    # ------------------------------------------------------------ 运行日志
    def _log(self, message: str, kind: str = "info") -> None:
        self._log_lines.append((time.strftime("%H:%M:%S"), kind, message))
        self._log_total += 1
        self._log_dirty = True
        if getattr(self, "text_log", None) is not None and self.root.winfo_exists():
            self.root.after(0, self._render_log)

    def _render_log(self) -> None:
        """只补新行、只裁过期行。

        以前每来一条日志就把 400 行整块删掉重插，日志密一点（比如开局那十几条）
        光重绘就够跑满一个核；现在按累计序号做增量，成本只和新增行数有关。
        """
        if not self._log_dirty or not self._window_visible():
            return  # 收在托盘里没人看，先攒着，窗口出来时一次性补齐
        self._log_dirty = False
        widget = self.text_log
        kept_from = self._log_total - len(self._log_lines)  # 环形缓冲已挤掉的累计行数
        if kept_from > self._log_widget_first:
            widget.configure(state="normal")
            widget.delete("1.0", "1.0 + %d lines" % (kept_from - self._log_widget_first))
            self._log_widget_first = kept_from
        start = max(kept_from, self._log_widget_last)
        if start < self._log_total:
            widget.configure(state="normal")
            for stamp, kind, message in list(self._log_lines)[start - kept_from:]:
                widget.insert("end", "[%s] " % stamp, "time")
                widget.insert("end", "%s\n" % message, kind)
            self._log_widget_last = self._log_total
            widget.see("end")
            widget.configure(state="disabled")

    def _clear_log(self) -> None:
        self._log_lines.clear()
        self._log_total = 0
        self._log_widget_first = 0
        self._log_widget_last = 0
        self.text_log.configure(state="normal")
        self.text_log.delete("1.0", "end")
        self.text_log.configure(state="disabled")
        self._log("运行日志已清空")

    def _copy(self, link, text: str) -> None:
        if not text or text == "—":
            return
        if ui.copy_to_clipboard(self.root, text):
            link.flash("已复制")

    # ------------------------------------------------------------ 自适应
    def _on_root_configure(self, event) -> None:
        if event.widget is not self.root or event.width == self._last_width:
            return
        self._last_width = event.width
        if not self._window_visible():
            # 收进托盘/最小化时 Tk 会报一个 1px 的假尺寸，跟着排版纯属白干；
            # 窗口重新出来时 width 会和 _last_width 不同，自然会再排一次
            return
        if self._fit_job:
            self.root.after_cancel(self._fit_job)
        self._fit_job = self.root.after(60, self._fit_cards)

    def _fit_cards(self) -> None:
        """卡片高度按内容收紧；嵌套卡片要跑几轮才收敛（外层依赖内层的高度）。"""
        self._fit_job = None
        for _ in range(3):
            self.root.update_idletasks()
            for card in self._cards:
                card.fit()

    def _px(self, value: float) -> int:
        """把按 96 DPI 设计出来的尺寸换算成当前屏幕的物理像素。"""
        return int(round(value * self.scale))

    def _screen_area(self) -> tuple:
        """屏幕可用区域。

        要扣掉任务栏、标题栏和窗口边框：winfo_screenheight 给的是整块屏幕的高度，
        而 geometry 指定的是客户区 —— 不扣干净的话窗口整个会顶到任务栏下面去。
        """
        try:
            return (int(self.root.winfo_screenwidth()),
                    int(self.root.winfo_screenheight()) - 120)
        except Exception:
            return (1280, 800)

    def _size_to_content(self) -> None:
        self.root.update_idletasks()
        # 高度按内容收紧，再夹进屏幕可用区域：远程桌面、1366x768 这类小屏也不会顶出去
        width = min(self._px(WINDOW_WIDTH), self._avail_w)
        height = min(
            max(self._px(660), min(self.root.winfo_reqheight(), self._px(900))),
            self._avail_h,
        )
        self.root.geometry("%dx%d+%d+%d" % (
            width, height,
            max(0, (self._avail_w - width) // 2),
            max(0, (self._avail_h - height) // 3),
        ))

    # ------------------------------------------------------------ 状态刷新
    def _window_visible(self) -> bool:
        """窗口是不是给人看的。

        收进托盘（withdrawn）、最小化（iconic）时算没在看；Windows 上最大化是
        "zoomed"，跟 "normal" 一样要照常刷新。
        """
        try:
            return self.root.state() in ("normal", "zoomed")
        except tk.TclError:
            return False

    @staticmethod
    def _set_var(var: tk.Variable, value) -> bool:
        """只在值真的变了时才写 Tk 变量。

        写一次变量就会触发它的 trace、让绑定它的控件重排重画，哪怕写进去的是
        一模一样的字符串。启动器每秒刷一次状态，这里挡住绝大多数无谓的重绘。
        """
        try:
            if var.get() == value:
                return False
        except tk.TclError:
            pass
        var.set(value)
        return True

    def _refresh(self) -> None:
        """一轮状态刷新：只排下一轮，采集丢给后台线程。

        采集**不能**在这里同步做。读状态要碰数据库，只要库那边慢（比如又开了个
        实例抢写锁、或者监控表长大了），这里就会一直等 —— 而这里是 Tk 主线程，
        主线程一堵，窗口就拖不动、按钮也不响应。放后台线程后最坏情况只是界面
        数字停在上一轮，不至于卡死。
        """
        self._refresh_job = None
        if self._quit:
            return
        self._finish_task()
        # 后台线程采到的结果在这一轮套用：Tk 只能在主线程里改界面，
        # 所以线程只管把结果放好，套用一律留在这里做（跟启停服务那套一样）。
        result, self._status_result = self._status_result, None
        if result is not None:
            self._status_busy = False
            self._apply_status(*result)
        if not self._status_busy:
            self._status_busy = True
            threading.Thread(target=self._collect_status, daemon=True,
                             name="launcher-status").start()
        self._schedule_refresh(self._window_visible())

    def _collect_status(self) -> None:
        """后台线程：读一次状态，结果留给下一轮 _refresh 在主线程套用。"""
        try:
            self._status_result = (self.service.launcher_status(), None)
        except Exception as exc:  # 状态读不出来也不能让界面死掉
            self._status_result = (None, exc)

    def _apply_status(self, status, error) -> None:
        """主线程：套用后台线程采集到的状态。"""
        if self._quit:
            return
        visible = self._window_visible()
        if error is not None:
            if visible:
                self._log("读取运行状态失败：%s" % error, "error")
                self._render_log()
            return

        # 服务起停这类要写进日志的事，藏着也要记；界面本身则一律不动
        self._log_state_changes(status)
        if visible:
            self._apply_state(status)
            self._apply_urls(status)
            self._apply_credentials(status)
            self._apply_ports(status)
            self._render_log()

    def _schedule_refresh(self, visible: bool) -> None:
        interval = POLL_INTERVAL_MS if visible else POLL_INTERVAL_HIDDEN_MS
        self._refresh_job = self.root.after(interval, self._refresh)

    def _refresh_now(self) -> None:
        """手动刷新：先把排着的轮询撤掉，免得越点越快。"""
        if self._refresh_job is not None:
            try:
                self.root.after_cancel(self._refresh_job)
            except tk.TclError:
                pass
            self._refresh_job = None
        self._refresh()

    def _apply_state(self, status: dict) -> None:
        receiver = bool(status["receiver_running"])
        web = bool(status["web_running"])
        # 端口在监听、处理线程却停了：日志照样在丢，不能算「运行中」。
        # 2026-10-22 现场就是这种状态被显示成正常运行，3.5 小时没人发现。
        worker_down = receiver and not status.get("worker_running", True)
        if receiver and web and not worker_down:
            state = STATE_RUNNING
        elif receiver or web:
            state = STATE_PARTIAL
        else:
            state = STATE_STOPPED

        if state != self._ui_state:
            self._ui_state = state
            if state == STATE_RUNNING:
                self.var_state.set("运行中")
                self.dot_state.set_color(ui.GREEN)
                self.label_state.configure(fg=ui.GREEN_DARK)
                self.badge_state.set("运行中", ui.GREEN_SOFT, ui.GREEN_DARK)
                self.card_status.set_accent(ui.GREEN)
                self.btn_main.set_text("停止服务")
                self.btn_main.set_kind("danger")
            elif state == STATE_PARTIAL:
                self.var_state.set("部分运行")
                self.dot_state.set_color(ui.WARN_TEXT)
                self.label_state.configure(fg=ui.WARN_TEXT)
                self.badge_state.set("部分运行", ui.WARN_BG, ui.WARN_TEXT)
                self.card_status.set_accent(ui.WARN_TEXT)
                self.btn_main.set_text("停止服务")
                self.btn_main.set_kind("danger")
            else:
                self.var_state.set("已停止")
                self.dot_state.set_color(ui.RED)
                self.label_state.configure(fg=ui.RED)
                self.badge_state.set("未运行", ui.RED_SOFT, ui.RED)
                self.card_status.set_accent(ui.RED)
                self.btn_main.set_text("启动服务")
                self.btn_main.set_kind("primary")

        counters = status["counters"]
        hints: list = []
        if state == STATE_RUNNING:
            hints.append("运行中 · 已接收 %s 条 · 已存非法 %s 条"
                         % (format_count(counters["received"]),
                            format_count(status["illegal_stored"])))
        elif state == STATE_PARTIAL:
            if not receiver:
                hints.append("日志接收没在跑：防火墙发过来的日志现在收不到")
            elif worker_down:
                hints.append("日志处理线程已停止：端口在收包但日志正在丢弃")
            if not web:
                hints.append("网页端没在跑：本机也打不开网页界面")
        else:
            hints.append("服务未运行，点下面的按钮启动本地日志接收与网页端")

        warn = False
        if status["whitelist_empty_warning"]:
            hints.append("白名单为空，所有访问都会被判为非法")
            warn = True
        if worker_down:
            warn = True
        if status.get("worker_restarts"):
            hints.append("处理线程已自动拉起 %d 次" % status["worker_restarts"])
            warn = True
        if status["receiver_dropped"]:
            hints.append("队列溢出已丢弃 %s 条" % format_count(status["receiver_dropped"]))
            warn = True
        # 提示串往往一秒一秒都没变，变了才写（写一次就要重排换行、重画整条）
        hint = ("　".join(hints), warn)
        if hint != self._ui_hint:
            self._ui_hint = hint
            self.var_hint.set(hint[0])
            self.label_hint.configure(fg=ui.WARN_TEXT if warn else ui.MUTED)

        problem = ""
        if worker_down:
            problem = "日志处理线程已停止，端口仍在收包，日志正在被丢弃（已尝试自动拉起）"
        elif status["receiver_error"] and not receiver:
            problem = "日志接收启动失败：" + status["receiver_error"].splitlines()[0]
        elif status["web_error"] and not web:
            problem = "网页服务启动失败：" + status["web_error"].splitlines()[0]
        elif status["web_https_error"]:
            problem = "HTTPS 未生效（已退回明文）：" + status["web_https_error"].splitlines()[0]
        if problem != self._problem_shown:
            if problem:
                self.label_problem.configure(text=problem)
                if not self._problem_packed:
                    self.label_problem.pack(fill="x", pady=(10, 0))
                    self._problem_packed = True
            elif self._problem_packed:
                self.label_problem.pack_forget()
                self._problem_packed = False
        if problem != self._problem_shown:
            self._problem_shown = problem
            if problem:
                self._log(problem, "warn" if "HTTPS" in problem else "error")
        self.btn_web.set_enabled(web)

    def _apply_urls(self, status: dict) -> None:
        self._set_var(self.var_local_url, self.service.local_web_url())
        lan = self.service.lan_web_url()
        if lan:
            self._set_var(self.var_lan_url, lan)
            self._set_var(self.var_lan_note,
                          "内网其它电脑用这个地址打开网页端（前提是防火墙放行该端口）。")
        else:
            self._set_var(self.var_lan_url, "仅本机可访问")
            self._set_var(self.var_lan_note,
                          "监听地址被限制在 127.0.0.1，内网访问不到；"
                          "在「高级设置 - 服务配置」里把监听地址改成 0.0.0.0 即可。")

    def _apply_credentials(self, status: dict) -> None:
        if self._pwd_check_due:
            self._pwd_is_default = self.service.uses_default_password()
            self._pwd_check_due = False
        user = self.service.admin_username()
        if self._pwd_is_default:
            cred = ("默认登录", "账号 %s　密码 admin123" % user, "登录后请立刻修改", True)
        else:
            cred = ("登录账号", "账号 %s　密码已修改" % user,
                    "忘记密码可在「高级设置」里恢复出厂口令", False)
        if cred != self._ui_cred:  # 账号没动过就别每秒重排一次
            self._ui_cred = cred
            title, value, note, is_default = cred
            self.label_cred_title.configure(text=title, fg=ui.WARN_TEXT if is_default else ui.MUTED)
            self.label_cred_value.configure(text=value)
            self.label_cred_note.configure(text=note, fg=ui.WARN_TEXT if is_default else ui.MUTED)
            if is_default:
                self.card_cred.set_colors(ui.WARN_BG, ui.WARN_BORDER)
            else:
                self.card_cred.set_colors("#f8fafc", ui.BORDER)

    def _apply_ports(self, status: dict) -> None:
        https_active = status["web"]["https"]["active"]
        web_port = status["web"]["https"]["port"] if https_active else status["web"]["port"]
        ports = ("%s %d · 日志接收 %d（UDP）"
                 % ("HTTPS" if https_active else "网页", web_port, status["syslog"]["port"]))
        if ports != self._ui_ports:
            self._ui_ports = ports
            self.var_ports.set(ports)

    def _log_state_changes(self, status: dict) -> None:
        """只在真的变了的时候写日志，免得每秒刷屏。"""
        now = (bool(status["receiver_running"]), bool(status["web_running"]))
        previous = self._last_pair
        self._last_pair = now
        if previous is None or now == previous:
            return
        if now[0] and not previous[0]:
            self._log("日志接收已启动：UDP %s:%s"
                      % (status["syslog"]["bind_ip"], status["syslog"]["port"]), "ok")
        elif previous[0] and not now[0]:
            self._log("日志接收已停止", "warn")
        if now[1] and not previous[1]:
            self._log("网页服务已启动：%s" % self.service.local_web_url(), "ok")
        elif previous[1] and not now[1]:
            self._log("网页服务已停止", "warn")

    # ------------------------------------------------------------ 服务控制
    def _on_toggle_service(self) -> None:
        if self._busy:
            return
        if self.service.receiver_running or self.service.web_running:
            self._run_task("停止服务", self.service.stop_services)
        else:
            self._run_task("启动服务", self.service.start_services)

    def _run_task(self, label: str, func) -> None:
        """把启动 / 停止这类要等几秒的动作丢后台，界面只负责把按钮点灰。"""
        self._busy, self._busy_done, self._busy_error = label, False, ""
        self.btn_main.set_enabled(False)
        self.btn_refresh.set_enabled(False)
        self._log("正在%s…" % label)

        def worker():
            try:
                func()
            except Exception as exc:  # 端口被占之类的原因要带回界面
                self._busy_error = str(exc) or exc.__class__.__name__
            finally:
                self._busy_done = True

        threading.Thread(target=worker, daemon=True, name="launcher-task").start()

    def _finish_task(self) -> None:
        if not self._busy or not self._busy_done:
            return
        label, error = self._busy, self._busy_error
        self._busy, self._busy_done, self._busy_error = "", False, ""
        self.btn_main.set_enabled(True)
        self.btn_refresh.set_enabled(True)
        if error:
            self._log("%s失败：%s" % (label, error), "error")
        else:
            self._log("%s完成" % label, "ok")

    def _on_open_web(self) -> None:
        if not self.service.web_running:
            self._log("网页服务没在跑，先点上面的按钮启动服务", "warn")
            return
        url = self.service.local_web_url()
        try:
            webbrowser.open(url)
        except Exception as exc:
            self._log("调用默认浏览器失败：%s" % exc, "error")
            return
        self._log("已用默认浏览器打开 %s" % url)

    def _on_manual_refresh(self) -> None:
        self._log("已手动刷新运行状态")
        self._refresh_now()

    # ------------------------------------------------------------ 弹出窗口
    def _open_advanced(self) -> None:
        from .gui_windows import AdvancedWindow

        if self._advanced is not None and self._advanced.winfo_exists():
            self._advanced.focus_window()
            return
        self._advanced = AdvancedWindow(self)

    def _open_logs(self) -> None:
        from .gui_windows import LogsWindow

        if self._logs is not None and self._logs.winfo_exists():
            self._logs.focus_window()
            return
        self._logs = LogsWindow(self)

    # ------------------------------------------------------------ 两个开关
    def _on_toggle_autostart(self, value: bool) -> None:
        value = bool(value)
        ok, error = autostart.set_enabled(value, self.service.base_dir)
        if not ok:
            self.switch_autostart.set_value(not value)
            self.var_autostart.set(not value)
            self._log("设置开机自启失败：%s" % error, "error")
            messagebox.showerror(APP_TITLE, "设置开机自启失败：\n%s" % error, parent=self.root)
            return
        self.var_autostart.set(value)
        if value:
            self._log("已开启开机自启", "ok")
            self.label_toggle_note.configure(text="登录 Windows 后会自动打开启动器，"
                                                  "不需要再手动点图标。")
        else:
            self._log("已关闭开机自启", "warn")
            self.label_toggle_note.configure(text="登录 Windows 后不会再自动打开启动器。")

    def _on_toggle_tray(self, value: bool) -> None:
        value = bool(value)
        self.var_tray.set(value)
        self._save_launcher_conf(minimize_to_tray=value)
        self._sync_tray()
        self._log("关闭窗口时会最小化到托盘" if value else "关闭窗口时直接退出程序",
                  "ok" if value else "warn")

    def _on_toggle_start_minimized(self, value: bool) -> None:
        value = bool(value)
        self.var_start_min.set(value)
        self._save_launcher_conf(start_minimized=value)
        self._update_toggle_note()
        self._log("下次启动直接收进托盘（服务照常运行，不弹主界面）" if value
                  else "下次启动会正常显示主界面", "ok" if value else "warn")

    def _save_launcher_conf(self, **values) -> bool:
        """把启动器偏好写进配置；写不进去也只记一笔日志，不让界面卡住。"""
        conf = dict(self.service.config.get("launcher", default={}) or {})
        conf.update(values)
        self.service.config.set("launcher", value=conf)
        try:
            self.service.config.save()
            return True
        except OSError as exc:
            self._log("保存启动器设置失败：%s" % exc, "error")
            return False

    # ------------------------------------------------------------ 托盘
    def _tray_menu(self) -> list:
        """右键菜单现取一次：服务状态变了，「启动 / 停止服务」的文案要跟着变。"""
        running = bool(self.service.receiver_running or self.service.web_running)
        return [
            (1, "显示主界面"),
            None,
            (2, "打开网页端"),
            (3, "停止服务" if running else "启动服务"),
            None,
            (9, "退出程序"),
        ]

    def _sync_tray(self) -> None:
        """按开关创建 / 收起托盘图标；系统不支持时降级成普通最小化。"""
        self._stop_tray()
        if not self.var_tray.get():
            self._update_toggle_note()
            return
        if not tray.available():
            self._update_toggle_note()
            return

        icon = tray.TrayIcon(
            APP_TITLE, self._icon,
            self._tray_menu,
            on_activate=self._show_window, on_command=self._on_tray_command,
            dispatch=self.root.after,
        )
        if not icon.show():
            self._log("托盘图标创建失败：%s" % (icon.last_error or "未知原因"), "warn")
            icon.destroy()
            self._update_toggle_note()
            return
        self._tray = icon
        self._update_toggle_note()
        self._tray_job = self.root.after(120, self._pump_tray)

    def _update_toggle_note(self) -> None:
        """托盘那三个开关下面的一行说明，按当前组合写清楚关窗口会发生什么。"""
        if not self.var_tray.get():
            text = "关闭窗口时直接退出程序（服务会一起停）。"
        elif self._tray is None:
            text = "当前系统不支持托盘图标，关闭窗口时直接退出。"
        elif self.var_start_min.get():
            text = "启动时直接进托盘、不弹主界面，关闭窗口也留在托盘；" \
                   "双击托盘图标可以打开界面。"
        else:
            text = "关闭窗口后程序留在托盘，双击托盘图标可以重新打开。"
        self.label_toggle_note.configure(text=text)

    def _pump_tray(self) -> None:
        """托盘的消息得自己泵：Tk 的 mainloop 不管 Win32 那个隐藏窗口。"""
        self._tray_job = None
        if self._tray is None or self._quit:
            return
        self._tray.pump()
        # 泵得越勤越费电，250ms 足够让右键菜单点着就出来
        self._tray_job = self.root.after(TRAY_PUMP_MS, self._pump_tray)

    def _stop_tray(self) -> None:
        if self._tray_job is not None:
            try:
                self.root.after_cancel(self._tray_job)
            except tk.TclError:
                pass
            self._tray_job = None
        if self._tray is not None:
            self._tray.destroy()
            self._tray = None

    # -------------------------------------------------------- 重复启动接入
    def _start_activate(self) -> None:
        """开个回环监听，好让后来双击图标的人直接被带到这个窗口前。

        只有带界面的启动器才开：headless 那份没有窗口可唤，重复启动它会被引导
        去网页端（见 :mod:`server.activate`），用不着这条通道。
        """
        server = activate.ActivateServer(self.service.data_dir)
        if not server.start():
            return
        self._activate = server
        self._activate_job = self.root.after(ACTIVATE_POLL_MS, self._pump_activate)

    def _pump_activate(self) -> None:
        self._activate_job = None
        if self._quit or self._activate is None:
            return
        if self._activate.pump():
            self._log("检测到重复启动，已把主界面唤到前台")
            self._show_window()
        self._activate_job = self.root.after(ACTIVATE_POLL_MS, self._pump_activate)

    def _stop_activate(self) -> None:
        if self._activate_job is not None:
            try:
                self.root.after_cancel(self._activate_job)
            except tk.TclError:
                pass
            self._activate_job = None
        if self._activate is not None:
            self._activate.stop()
            self._activate = None

    def _on_tray_command(self, command: int) -> None:
        if command == 1:
            self._show_window()
        elif command == 2:
            self._on_open_web()
        elif command == 3:
            self._on_toggle_service()
        elif command == 9:
            self._quit_app()

    def _apply_startup_mode(self) -> None:
        """``--tray`` 或配置里勾了「启动后直接最小化到托盘」：不弹主界面，直接常驻托盘。

        托盘用不了就退回普通启动 —— 否则用户既看不到窗口也没有托盘图标，
        等于服务悄悄跑起来了。
        """
        if not (self._start_minimized or self.var_start_min.get()):
            return
        if not tray.available():
            self._log("当前系统不支持托盘图标，改为显示主界面", "warn")
            return
        if self._tray is None and not self.var_tray.get():
            # 要求以托盘方式启动、但「关闭窗口时最小化到托盘」是关的：
            # 顺手把托盘开关打开，不然窗口一关程序就没了
            self.var_tray.set(True)
            self.switch_tray.set_value(True)
            if self._save_launcher_conf(minimize_to_tray=True):
                self._log("已自动开启「关闭窗口时最小化到托盘」", "warn")
            self._sync_tray()
        if self._tray is None:
            self._log("托盘图标创建失败，改为显示主界面", "warn")
            return
        self.root.withdraw()
        self._log("已以最小化托盘方式启动，双击托盘图标可以打开主界面", "ok")

    def _show_window(self) -> None:
        self.root.deiconify()
        self.root.lift()
        try:
            self.root.focus_force()
        except tk.TclError:
            pass
        # 藏起来的那段时间界面是停刷的，出来立刻补一帧，别让人看到旧数据
        self._refresh_now()
        if self._fit_job:
            self.root.after_cancel(self._fit_job)
        self._fit_job = self.root.after(60, self._fit_cards)

    # ------------------------------------------------------------ 关闭
    def _on_close(self) -> None:
        if self._tray is not None and self.var_tray.get():
            # 弹出窗口跟着一起收起来，不然主界面没了它们还杵在桌面上
            for window in (self._advanced, self._logs):
                if window is not None and window.winfo_exists():
                    window.withdraw()
            self.root.withdraw()
            self._log("已最小化到托盘，右键托盘图标选「退出程序」才会真正结束")
            return
        self._quit_app()

    def _quit_app(self) -> None:
        if self._quit:
            return
        self._quit = True
        for job in (self._refresh_job, self._fit_job, self._activate_job):
            if job is not None:
                try:
                    self.root.after_cancel(job)
                except tk.TclError:
                    pass
        self._refresh_job = None
        self._fit_job = None
        self._activate_job = None
        self._stop_tray()
        self._stop_activate()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()
