"""URL 分析工具：导入防火墙 URL 日志，按黑白名单剔除违规域名并导出 CSV。"""

from __future__ import annotations

import ctypes
import queue
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from analyzer import __version__
from analyzer.matcher import MODE_BLACK, MODE_TITLES, MODE_WHITE, RuleSet, parse_patterns
from analyzer.report import (
    HEADERS,
    Stats,
    build_rows,
    collect_files,
    dedupe,
    export_csv,
    scan_files,
)
from analyzer.skip import (
    IP,
    SKIP_TYPE_LABELS,
    SKIP_TYPES,
    SkipList,
    parse_values,
    type_from_label,
)
from analyzer.store import load_config, save_config
from analyzer.tables import TableError, read_rows

USER_HEADERS = {"用户名", "username", "user", "账号", "userid", "工号"}
NAME_HEADERS = {"姓名", "name", "真实姓名"}

APP_TITLE = "URL分析工具"
UI_FONT = ("Microsoft YaHei UI", 10)
UI_FONT_BOLD = ("Microsoft YaHei UI", 10, "bold")
BG = "#eef2f7"
CARD = "#ffffff"
BORDER = "#dbe3ee"
MUTED = "#6b7686"
ACCENT = "#1f6feb"
HEAD_BG = "#123c6d"
PREVIEW_LIMIT = 2000


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_TITLE} {__version__}")
        self.configure(bg=BG)
        self._fit_screen()

        self.config_data = load_config()
        self._files: list[Path] = []
        self._rows: list[list[str]] = []
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None

        self._init_style()
        self._build_ui()
        self._refresh_rules()
        self._refresh_skip()
        self._refresh_names()
        self.after(120, self._drain_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------- 基础外观 ----------

    def _fit_screen(self) -> None:
        """按屏幕大小取窗口尺寸，避免小屏/远程桌面下底部被挤掉。"""
        self.update_idletasks()
        screen_w, screen_h = self.winfo_screenwidth(), self.winfo_screenheight()
        width = min(1180, max(920, screen_w - 100))
        height = min(760, max(600, screen_h - 110))
        self.minsize(min(960, screen_w - 60), min(620, screen_h - 90))
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 2 - 10)
        self.geometry(f"{width}x{height}+{x}+{y}")

    def _init_style(self) -> None:
        self.option_add("*Font", UI_FONT)
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground="#243447", font=UI_FONT)
        style.configure("TCheckbutton", background=CARD, foreground="#243447", font=UI_FONT)
        style.configure("Card.TRadiobutton", background=CARD, foreground="#243447", font=UI_FONT)
        style.map("Card.TRadiobutton", background=[("active", CARD)])
        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 4, 0, 0))
        style.configure(
            "TNotebook.Tab", padding=(18, 9), font=UI_FONT,
            background="#dde5f0", foreground="#41505f",
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", CARD)],
            foreground=[("selected", ACCENT)],
        )
        style.configure("TButton", padding=(12, 6), font=UI_FONT)
        style.configure(
            "Primary.TButton", padding=(18, 8), font=UI_FONT_BOLD,
            background=ACCENT, foreground="#ffffff", borderwidth=0,
        )
        style.map(
            "Primary.TButton",
            background=[("active", "#1a5fd0"), ("disabled", "#a9c4ee")],
            foreground=[("disabled", "#f2f6fd")],
        )
        style.configure("TProgressbar", troughcolor="#e6ecf5", background=ACCENT, borderwidth=0)
        style.configure(
            "Treeview", background=CARD, fieldbackground=CARD, rowheight=27,
            font=UI_FONT, borderwidth=0,
        )
        style.configure(
            "Treeview.Heading", font=UI_FONT_BOLD, background="#e8eef8",
            foreground="#33455c", padding=(6, 6), borderwidth=0,
        )
        style.map(
            "Treeview",
            background=[("selected", "#d3e3ff")],
            foreground=[("selected", "#123456")],
        )

    def _build_ui(self) -> None:
        header = tk.Frame(self, bg=HEAD_BG, height=78)
        header.pack(fill="x")
        header.pack_propagate(False)
        left = tk.Frame(header, bg=HEAD_BG)
        left.pack(side="left", padx=20, pady=12)
        tk.Label(
            left, text=APP_TITLE, bg=HEAD_BG, fg="#ffffff",
            font=("Microsoft YaHei UI", 18, "bold"),
        ).pack(anchor="w")
        tk.Label(
            left, text="导入 URL 访问日志 · 按黑白名单剔除违规域名 · 导出 CSV",
            bg=HEAD_BG, fg="#b9cde8", font=("Microsoft YaHei UI", 9),
        ).pack(anchor="w", pady=(2, 0))
        tk.Label(
            header, text=f"v{__version__}", bg=HEAD_BG, fg="#8fb0d6",
            font=("Microsoft YaHei UI", 9),
        ).pack(side="right", padx=20)

        footer = tk.Frame(self, bg=BG)
        footer.pack(side="bottom", fill="x", padx=16, pady=(0, 12))
        self.status_var = tk.StringVar(
            value="就绪：先在「黑白名单」里配置违规域名，再选择日志文件开始分析"
        )
        tk.Label(
            footer, textvariable=self.status_var, bg=BG, fg=MUTED,
            font=UI_FONT, anchor="w",
        ).pack(side="left", fill="x", expand=True)
        self.export_btn = ttk.Button(
            footer, text="导出 CSV", style="Primary.TButton",
            command=self._export, state="disabled",
        )
        self.export_btn.pack(side="right")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(12, 6))
        self._build_analysis_tab()
        self._build_rules_tab()
        self._build_skip_tab()
        self._build_names_tab()

    @staticmethod
    def _card(parent) -> tk.Frame:
        return tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)

    # ---------- 分析页 ----------

    def _build_analysis_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="  日志分析  ")

        bar = self._card(tab)
        bar.pack(fill="x", pady=(0, 10))
        inner = tk.Frame(bar, bg=CARD)
        inner.pack(fill="x", padx=10, pady=9)

        ttk.Button(inner, text="选择日志文件", command=self._choose_files).pack(side="left")
        ttk.Button(inner, text="添加文件夹", command=self._choose_folder).pack(side="left", padx=(8, 0))
        ttk.Button(inner, text="清空", command=self._clear_files).pack(side="left", padx=(8, 0))
        tk.Frame(inner, bg=BORDER, width=1, height=22).pack(side="left", padx=12)

        self.dedup_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            inner, text="去重（同一人 + 同一 URL 只保留最早一条）",
            variable=self.dedup_var,
        ).pack(side="left")

        self.cancel_btn = ttk.Button(inner, text="取消", command=self._cancel, state="disabled")
        self.cancel_btn.pack(side="right")
        self.start_btn = ttk.Button(inner, text="开始分析", style="Primary.TButton", command=self._start)
        self.start_btn.pack(side="right", padx=(0, 8))

        info = self._card(tab)
        info.pack(fill="x", pady=(0, 10))
        info_inner = tk.Frame(info, bg=CARD)
        info_inner.pack(fill="x", padx=12, pady=8)
        self.files_var = tk.StringVar(value="尚未选择文件")
        tk.Label(
            info_inner, textvariable=self.files_var, bg=CARD, fg="#33455c",
            font=UI_FONT, anchor="w",
        ).pack(side="left")
        self.progress = ttk.Progressbar(info_inner, length=300, maximum=100)
        self.progress.pack(side="right")

        table_card = self._card(tab)
        table_card.pack(fill="both", expand=True)
        holder = tk.Frame(table_card, bg=CARD)
        holder.pack(fill="both", expand=True, padx=6, pady=6)

        self.tree = ttk.Treeview(holder, columns=HEADERS, show="headings", height=14)
        widths = [110, 120, 155, 140, 120, 360]
        for col, width in zip(HEADERS, widths):
            self.tree.heading(col, text=col, anchor="w")
            self.tree.column(col, width=width, anchor="w", stretch=(col == "URL地址"))
        self.tree.tag_configure("odd", background="#f7f9fc")
        ybar = ttk.Scrollbar(holder, orient="vertical", command=self.tree.yview)
        xbar = ttk.Scrollbar(holder, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        holder.grid_rowconfigure(0, weight=1)
        holder.grid_columnconfigure(0, weight=1)

        self.summary_var = tk.StringVar(value="")
        tk.Label(
            tab, textvariable=self.summary_var, bg=BG, fg=MUTED, font=UI_FONT,
            justify="left", anchor="w", wraplength=1080,
        ).pack(fill="x", pady=(8, 0))

    # ---------- 名单页 ----------

    def _build_rules_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="  黑白名单  ")

        mode_box = self._card(tab)
        mode_box.pack(fill="x", pady=(0, 10))
        mode_row = tk.Frame(mode_box, bg=CARD)
        mode_row.pack(fill="x", padx=12, pady=(9, 4))
        tk.Label(mode_row, text="判定模式", bg=CARD, fg="#243447",
                 font=UI_FONT_BOLD).pack(side="left")
        self.mode_var = tk.StringVar(value=self.config_data.get("mode", MODE_BLACK))
        ttk.Radiobutton(
            mode_row, text="黑名单模式", value=MODE_BLACK,
            variable=self.mode_var, style="Card.TRadiobutton",
            command=self._on_mode_change,
        ).pack(side="left", padx=(14, 0))
        ttk.Radiobutton(
            mode_row, text="白名单模式", value=MODE_WHITE,
            variable=self.mode_var, style="Card.TRadiobutton",
            command=self._on_mode_change,
        ).pack(side="left", padx=(10, 0))
        self.mode_hint = tk.Label(
            mode_box, text="", bg=CARD, fg=MUTED,
            font=("Microsoft YaHei UI", 9), anchor="w", justify="left",
        )
        self.mode_hint.pack(fill="x", padx=12, pady=(0, 9))
        self._update_mode_hint()

        # 说明先占住底部：窗口变矮时压缩名单列表，不会把输入框和按钮挤掉
        help_box = self._card(tab)
        help_box.pack(side="bottom", fill="x", pady=(8, 0))
        tk.Label(
            help_box,
            text=(
                "匹配规则：只比对域名。api.raysync.cloud 精确匹配；"
                "*.raysync.cloud 匹配任意子域（.raysync.cloud 同）；"
                "可带 * ? 通配符，多行粘贴自动拆分，改动即时保存。"
            ),
            bg=CARD, fg=MUTED, font=("Microsoft YaHei UI", 9),
            justify="left", anchor="w", wraplength=1080, padx=12, pady=8,
        ).pack(fill="x")

        wrap = tk.Frame(tab, bg=BG)
        wrap.pack(fill="both", expand=True)
        wrap.grid_columnconfigure(0, weight=1, uniform="rules")
        wrap.grid_columnconfigure(1, weight=1, uniform="rules")
        wrap.grid_rowconfigure(0, weight=1)

        self.black_panel = self._rule_panel(
            wrap, 0, "black", "黑名单（命中即违规）", "#c0392b",
            "每行一条，可一次粘贴多条；例如 api.raysync.cloud、*.raysync.cloud",
        )
        self.white_panel = self._rule_panel(
            wrap, 1, "white", "白名单（命中即放行）", "#1e8449",
            "每行一条，可一次粘贴多条；例如 *.qq.com、.example.com",
        )

    def _rule_panel(self, parent, column: int, kind: str, title: str,
                    accent: str, hint: str) -> dict:
        card = self._card(parent)
        card.grid(row=0, column=column, sticky="nsew",
                  padx=(0, 6) if column == 0 else (6, 0))

        head = tk.Frame(card, bg=CARD)
        head.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(head, text="●", bg=CARD, fg=accent,
                 font=("Microsoft YaHei UI", 11)).pack(side="left")
        tk.Label(head, text=title, bg=CARD, fg="#243447",
                 font=UI_FONT_BOLD).pack(side="left", padx=(6, 0))
        count = tk.Label(head, text="0 条", bg=CARD, fg=MUTED,
                         font=("Microsoft YaHei UI", 9))
        count.pack(side="right")

        tk.Label(card, text=hint, bg=CARD, fg=MUTED,
                 font=("Microsoft YaHei UI", 9)).pack(fill="x", padx=12, pady=(0, 6))

        # 先占住底部：窗口变矮时只压缩列表，输入框和按钮始终完整
        buttons = tk.Frame(card, bg=CARD)
        buttons.pack(side="bottom", fill="x", padx=12, pady=(6, 10))
        ttk.Button(buttons, text="删除选中",
                   command=lambda: self._remove_rule(kind)).pack(side="left")
        ttk.Button(buttons, text="从文件导入",
                   command=lambda: self._import_rules(kind)).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="清空",
                   command=lambda: self._clear_rules(kind)).pack(side="left", padx=(8, 0))

        row = tk.Frame(card, bg=CARD)
        row.pack(side="bottom", fill="x", padx=12, pady=(6, 0))
        # width=1 让 Text 只申请最小宽度，剩下的横向空间由 expand 撑满，
        # 否则 Text 默认 80 字符宽会把「添加」按钮挤出可视区
        text = tk.Text(
            row, height=3, width=1, font=UI_FONT, bg="#fbfcfe", fg="#243447",
            relief="flat", highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=ACCENT, wrap="char", undo=True,
        )
        add_btn = ttk.Button(row, text="添加", command=lambda: self._add_rule(kind))
        add_btn.pack(side="right", padx=(8, 0), anchor="n")
        text.pack(side="left", fill="both", expand=True)

        def submit(_event=None):
            self._add_rule(kind)
            return "break"

        text.bind("<Control-Return>", submit)

        body = tk.Frame(card, bg=CARD)
        body.pack(fill="both", expand=True, padx=12)
        listbox = tk.Listbox(
            body, font=UI_FONT, bg="#fbfcfe", fg="#243447",
            selectbackground="#d3e3ff", selectforeground="#123456",
            relief="flat", highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=ACCENT, activestyle="none", exportselection=False,
        )
        scroll = ttk.Scrollbar(body, orient="vertical", command=listbox.yview)
        listbox.configure(yscrollcommand=scroll.set)
        listbox.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        return {
            "kind": kind, "card": card, "body": body, "buttons": buttons,
            "row": row, "listbox": listbox, "text": text, "count": count,
        }

    # ---------- 跳过名单页 ----------

    def _build_skip_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="  跳过名单  ")

        # 先占住底部：窗口变矮时压缩表格，不会把按钮挤到可视区外
        buttons = tk.Frame(tab, bg=BG)
        buttons.pack(side="bottom", fill="x", pady=(8, 0))
        ttk.Button(buttons, text="启用 / 停用选中",
                   command=self._toggle_skip).pack(side="left")
        ttk.Button(buttons, text="删除选中",
                   command=self._remove_skip).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="批量导入",
                   command=self._import_skip).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="清空",
                   command=self._clear_skip).pack(side="left", padx=(8, 0))
        self.skip_count = tk.Label(buttons, text="0 条", bg=BG, fg=MUTED, font=UI_FONT)
        self.skip_count.pack(side="right")

        hint = self._card(tab)
        hint.pack(side="bottom", fill="x", pady=(8, 0))
        tk.Label(
            hint,
            text=(
                "名单里的设备（IP / MAC / 网段）或用户（UserName）完全不做判定、不产生记录，"
                "优先级高于黑白名单。用户按名称完全匹配、不区分大小写；MAC 的 : 与 - 等价。"
            ),
            bg=CARD, fg=MUTED, font=("Microsoft YaHei UI", 9),
            justify="left", anchor="w", wraplength=1080, padx=12, pady=8,
        ).pack(fill="x")

        form = self._card(tab)
        form.pack(fill="x", pady=(0, 10))
        inner = tk.Frame(form, bg=CARD)
        inner.pack(fill="x", padx=12, pady=10)

        tk.Label(inner, text="类型", bg=CARD, fg=MUTED,
                 font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.skip_type = tk.StringVar(value=SKIP_TYPE_LABELS[IP])
        ttk.Combobox(
            inner, textvariable=self.skip_type, state="readonly", width=10,
            font=UI_FONT, values=[SKIP_TYPE_LABELS[kind] for kind in SKIP_TYPES],
        ).pack(side="left", padx=(6, 14))

        tk.Label(inner, text="内容", bg=CARD, fg=MUTED,
                 font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.skip_value = tk.StringVar()
        value_entry = ttk.Entry(inner, textvariable=self.skip_value, font=UI_FONT)
        value_entry.pack(side="left", fill="x", expand=True, padx=(6, 14))
        value_entry.bind("<Return>", lambda _event: self._add_skip())

        tk.Label(inner, text="备注", bg=CARD, fg=MUTED,
                 font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.skip_note = tk.StringVar()
        ttk.Entry(inner, textvariable=self.skip_note, font=UI_FONT, width=18).pack(
            side="left", padx=(6, 14),
        )
        ttk.Button(inner, text="添加", style="Primary.TButton",
                   command=self._add_skip).pack(side="left")

        card = self._card(tab)
        card.pack(fill="both", expand=True)
        holder = tk.Frame(card, bg=CARD)
        holder.pack(fill="both", expand=True, padx=6, pady=6)

        self.skip_tree = ttk.Treeview(
            holder, columns=("type", "value", "note", "state"),
            show="headings", height=12,
        )
        for column, title, width in (
            ("type", "类型", 110), ("value", "内容", 240),
            ("note", "备注", 260), ("state", "状态", 90),
        ):
            self.skip_tree.heading(column, text=title, anchor="w")
            self.skip_tree.column(column, width=width, anchor="w",
                                  stretch=(column == "note"))
        self.skip_tree.tag_configure("odd", background="#f7f9fc")
        self.skip_tree.tag_configure("off", foreground="#98a2b3")
        ybar = ttk.Scrollbar(holder, orient="vertical", command=self.skip_tree.yview)
        self.skip_tree.configure(yscrollcommand=ybar.set)
        self.skip_tree.pack(side="left", fill="both", expand=True)
        ybar.pack(side="right", fill="y")
        self.skip_tree.bind("<Double-1>", lambda _event: self._toggle_skip())
        self.skip_tree.bind("<Delete>", lambda _event: self._remove_skip())

    # ---------- 姓名页 ----------

    def _build_names_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="  姓名映射  ")

        wrap = tk.Frame(tab, bg=BG)
        wrap.pack(fill="both", expand=True)
        wrap.grid_columnconfigure(0, weight=1)
        wrap.grid_rowconfigure(0, weight=1)

        card = self._card(wrap)
        card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        holder = tk.Frame(card, bg=CARD)
        holder.pack(fill="both", expand=True, padx=8, pady=8)

        self.name_tree = ttk.Treeview(holder, columns=("user", "name"), show="headings")
        self.name_tree.heading("user", text="用户名（报文 UserName）", anchor="w")
        self.name_tree.heading("name", text="姓名（导出显示）", anchor="w")
        self.name_tree.column("user", width=220, anchor="w")
        self.name_tree.column("name", width=220, anchor="w")
        self.name_tree.tag_configure("odd", background="#f7f9fc")
        ybar = ttk.Scrollbar(holder, orient="vertical", command=self.name_tree.yview)
        self.name_tree.configure(yscrollcommand=ybar.set)
        self.name_tree.pack(side="left", fill="both", expand=True)
        ybar.pack(side="right", fill="y")
        self.name_tree.bind("<<TreeviewSelect>>", self._on_name_select)

        form = self._card(wrap)
        form.grid(row=0, column=1, sticky="ns")
        pad = tk.Frame(form, bg=CARD)
        pad.pack(fill="both", expand=True, padx=14, pady=12)

        tk.Label(pad, text="新增 / 修改映射", bg=CARD, fg="#243447",
                 font=UI_FONT_BOLD).pack(anchor="w")
        tk.Label(pad, text="用户名", bg=CARD, fg=MUTED,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w", pady=(10, 2))
        self.uid_var = tk.StringVar()
        ttk.Entry(pad, textvariable=self.uid_var, font=UI_FONT, width=26).pack(fill="x")
        tk.Label(pad, text="姓名", bg=CARD, fg=MUTED,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w", pady=(8, 2))
        self.uname_var = tk.StringVar()
        ttk.Entry(pad, textvariable=self.uname_var, font=UI_FONT, width=26).pack(fill="x")

        ttk.Button(pad, text="保存映射", style="Primary.TButton",
                   command=self._save_name).pack(fill="x", pady=(12, 6))
        ttk.Button(pad, text="删除选中", command=self._remove_name).pack(fill="x")
        ttk.Button(pad, text="从 CSV / Excel 导入",
                   command=self._import_names).pack(fill="x", pady=(6, 0))

        tk.Label(
            pad,
            text=(
                "前两列是用户名、姓名，可带表头；\n"
                "支持 .xlsx 和 UTF-8 / GBK 的 CSV。\n"
                "未配置的用户名，导出时姓名列\n填用户名本身。"
            ),
            bg=CARD, fg=MUTED, font=("Microsoft YaHei UI", 9), justify="left",
        ).pack(anchor="w", pady=(12, 0))

    # ---------- 判定模式 ----------

    def _on_mode_change(self) -> None:
        self.config_data["mode"] = self.mode_var.get()
        self._save()
        self._update_mode_hint()
        title = MODE_TITLES.get(self.mode_var.get(), MODE_TITLES[MODE_BLACK])
        if self._rows:
            self.status_var.set(f"已切换为{title}，结果需要重新分析才会更新")
        else:
            self.status_var.set(f"已切换为{title}")

    def _update_mode_hint(self) -> None:
        if self.mode_var.get() == MODE_WHITE:
            text = (
                "白名单模式：只有白名单里的域名放行，其他所有 URL 都判为违规；"
                "黑名单此时不参与判定。"
            )
        else:
            text = (
                "黑名单模式：只有黑名单里的域名判为违规；白名单命中会优先放行，"
                "两边都不命中的忽略。"
            )
        self.mode_hint.configure(text=text)

    # ---------- 配置刷新 ----------

    def _refresh_rules(self) -> None:
        for panel in (self.black_panel, self.white_panel):
            listbox = panel["listbox"]
            listbox.delete(0, "end")
            for item in self.config_data[f"{panel['kind']}list"]:
                listbox.insert("end", item)
            panel["count"].configure(text=f"{listbox.size()} 条")

    def _refresh_names(self) -> None:
        self.name_tree.delete(*self.name_tree.get_children())
        for index, (user, name) in enumerate(sorted(self.config_data["names"].items())):
            self.name_tree.insert(
                "", "end", values=(user, name), tags=("odd",) if index % 2 else (),
            )

    def _save(self) -> None:
        try:
            save_config(self.config_data)
        except OSError as exc:
            messagebox.showerror("保存失败", f"配置无法写入：{exc}")

    # ---------- 名单操作 ----------

    def _add_rule(self, kind: str) -> None:
        panel = self.black_panel if kind == "black" else self.white_panel
        text_widget = panel["text"]
        patterns = parse_patterns(text_widget.get("1.0", "end"))
        if not patterns:
            messagebox.showinfo(
                "提示", "请输入域名，多条可以换行、逗号或分号分隔，例如：\n"
                        "api.raysync.cloud\n*.qq.com",
            )
            return
        items = self.config_data[f"{kind}list"]
        added = 0
        skipped = 0
        for pattern in patterns:
            if pattern in items:
                skipped += 1
            else:
                items.append(pattern)
                added += 1
        text_widget.delete("1.0", "end")
        label = "黑" if kind == "black" else "白"
        if added:
            self._save()
            self._refresh_rules()
            message = f"{label}名单新增 {added} 条"
            if skipped:
                message += f"，{skipped} 条已存在"
            self.status_var.set(message)
        else:
            self.status_var.set(f"这 {skipped} 条域名都已在{label}名单里")

    def _remove_rule(self, kind: str) -> None:
        panel = self.black_panel if kind == "black" else self.white_panel
        selection = list(panel["listbox"].curselection())
        if not selection:
            return
        items = self.config_data[f"{kind}list"]
        for index in reversed(selection):
            if 0 <= index < len(items):
                items.pop(index)
        self._save()
        self._refresh_rules()

    def _clear_rules(self, kind: str) -> None:
        if not self.config_data[f"{kind}list"]:
            return
        if not messagebox.askyesno("确认", "清空该名单？"):
            return
        self.config_data[f"{kind}list"] = []
        self._save()
        self._refresh_rules()

    def _import_rules(self, kind: str) -> None:
        path = filedialog.askopenfilename(
            title="选择域名列表（每行一条）",
            filetypes=[
                ("Excel / CSV / 文本", "*.xlsx *.csv *.txt *.log"),
                ("所有文件", "*.*"),
            ],
        )
        if not path:
            return
        try:
            rows = read_rows(Path(path))
        except (TableError, OSError) as exc:
            messagebox.showerror("读取失败", str(exc))
            return
        text = "\n".join(",".join(row) for row in rows)
        items = self.config_data[f"{kind}list"]
        added = 0
        for pattern in parse_patterns(text):
            if pattern not in items:
                items.append(pattern)
                added += 1
        self._save()
        self._refresh_rules()
        self.status_var.set(f"从文件导入 {added} 条到{'黑' if kind == 'black' else '白'}名单")

    # ---------- 跳过名单操作 ----------

    @staticmethod
    def _skip_kind_of(label: str) -> str:
        for kind, text in SKIP_TYPE_LABELS.items():
            if text == label:
                return kind
        return IP

    def _refresh_skip(self) -> None:
        entries = self.config_data["skip"]
        self.skip_tree.delete(*self.skip_tree.get_children())
        for index, entry in enumerate(entries):
            enabled = entry.get("enabled", True)
            tags: list[str] = [] if enabled else ["off"]
            if index % 2:
                tags.append("odd")
            self.skip_tree.insert(
                "", "end", iid=str(index),
                values=(
                    SKIP_TYPE_LABELS.get(entry.get("type", ""), entry.get("type", "")),
                    entry.get("value", ""),
                    entry.get("note", "") or "-",
                    "启用" if enabled else "停用",
                ),
                tags=tuple(tags),
            )
        active = sum(1 for entry in entries if entry.get("enabled", True))
        self.skip_count.configure(
            text=f"{len(entries)} 条（启用 {active}）" if entries else "0 条"
        )

    def _add_skip(self) -> None:
        kind = self._skip_kind_of(self.skip_type.get())
        label = SKIP_TYPE_LABELS[kind]
        values, errors = parse_values(kind, self.skip_value.get())
        if errors:
            messagebox.showerror("内容格式不对", "\n".join(errors[:5]))
            return
        if not values:
            messagebox.showinfo(
                "提示",
                f"请输入{label}，多条可以换行、逗号或分号分隔。\n"
                "例如 10.20.100.71、10.20.109.0/24、bc-22-47-7e-65-cf、zhangsan",
            )
            return
        note = self.skip_note.get().strip()
        entries = self.config_data["skip"]
        added = 0
        for value in values:
            if any(e.get("type") == kind and e.get("value") == value for e in entries):
                continue
            entries.append({"type": kind, "value": value, "note": note, "enabled": True})
            added += 1
        self.skip_value.set("")
        self.skip_note.set("")
        if added:
            self._save()
        self._refresh_skip()
        if added:
            self.status_var.set(f"跳过名单新增 {added} 条，共 {len(entries)} 条")
        else:
            self.status_var.set("这些内容已在跳过名单里")

    def _toggle_skip(self) -> None:
        selection = self.skip_tree.selection()
        if not selection:
            messagebox.showinfo("提示", "先在列表里选中要启用 / 停用的条目")
            return
        entries = self.config_data["skip"]
        for item in selection:
            index = int(item)
            if 0 <= index < len(entries):
                entries[index]["enabled"] = not entries[index].get("enabled", True)
        self._save()
        self._refresh_skip()
        self.status_var.set(f"已切换 {len(selection)} 条的启用状态")

    def _remove_skip(self) -> None:
        selection = self.skip_tree.selection()
        if not selection:
            messagebox.showinfo("提示", "先在列表里选中要删除的条目")
            return
        entries = self.config_data["skip"]
        for index in sorted((int(item) for item in selection), reverse=True):
            if 0 <= index < len(entries):
                entries.pop(index)
        self._save()
        self._refresh_skip()
        self.status_var.set(f"已删除 {len(selection)} 条，剩余 {len(entries)} 条")

    def _clear_skip(self) -> None:
        if not self.config_data["skip"]:
            return
        if not messagebox.askyesno("确认", "清空整个跳过名单？"):
            return
        self.config_data["skip"] = []
        self._save()
        self._refresh_skip()
        self.status_var.set("已清空跳过名单")

    def _import_skip(self) -> None:
        path = filedialog.askopenfilename(
            title="导入跳过名单（CSV / Excel，可含 类型、内容、备注 三列）",
            filetypes=[
                ("Excel / CSV / 文本", "*.xlsx *.csv *.txt"),
                ("所有文件", "*.*"),
            ],
        )
        if not path:
            return
        try:
            rows = read_rows(Path(path))
        except (TableError, OSError) as exc:
            messagebox.showerror("读取失败", str(exc))
            return
        if not rows:
            messagebox.showwarning("没有数据", "文件里没有读到内容。")
            return

        value_col, note_col, type_col = 0, 1, None
        head = [cell.strip().lower() for cell in rows[0]]
        if any(cell in ("类型", "type", "类别", "内容", "地址", "value") for cell in head):
            for index, cell in enumerate(head):
                if cell in ("类型", "type", "类别"):
                    type_col = index
                elif cell in ("内容", "地址", "值", "value"):
                    value_col = index
                elif cell in ("备注", "说明", "note", "remark"):
                    note_col = index
            rows = rows[1:]

        default_kind = self._skip_kind_of(self.skip_type.get())
        entries = self.config_data["skip"]
        added = 0
        duplicate = 0
        invalid: list[str] = []
        for row in rows:
            if len(row) <= value_col:
                continue
            raw_text = row[value_col].strip()
            if not raw_text:
                continue
            kind = default_kind
            if type_col is not None and len(row) > type_col:
                kind = type_from_label(row[type_col]) or default_kind
            note = row[note_col].strip() if note_col is not None and len(row) > note_col else ""
            values, errors = parse_values(kind, raw_text)
            invalid.extend(errors)
            for value in values:
                if any(e.get("type") == kind and e.get("value") == value for e in entries):
                    duplicate += 1
                    continue
                entries.append({
                    "type": kind, "value": value, "note": note, "enabled": True,
                })
                added += 1

        if added:
            self._save()
        self._refresh_skip()
        message = f"新增 {added} 条"
        if duplicate:
            message += f"，{duplicate} 条已存在"
        if invalid:
            message += f"，{len(invalid)} 条格式不对"
        messagebox.showinfo("导入完成", message)
        if invalid:
            messagebox.showwarning("这些内容没导入", "\n".join(invalid[:5]))
        self.status_var.set(f"跳过名单导入：{message}")

    # ---------- 姓名映射操作 ----------

    def _on_name_select(self, _event=None) -> None:
        selection = self.name_tree.selection()
        if not selection:
            return
        user, name = self.name_tree.item(selection[0], "values")
        self.uid_var.set(user)
        self.uname_var.set(name)

    def _save_name(self) -> None:
        user = self.uid_var.get().strip().lower()
        name = self.uname_var.get().strip()
        if not user or not name:
            messagebox.showinfo("提示", "用户名和姓名都要填")
            return
        self.config_data["names"][user] = name
        self._save()
        self._refresh_names()
        self.status_var.set(f"已保存映射：{user} → {name}")

    def _remove_name(self) -> None:
        selection = self.name_tree.selection()
        if not selection:
            return
        for item in selection:
            user = str(self.name_tree.item(item, "values")[0]).strip().lower()
            self.config_data["names"].pop(user, None)
        self._save()
        self._refresh_names()
        self.uid_var.set("")
        self.uname_var.set("")

    def _import_names(self) -> None:
        path = filedialog.askopenfilename(
            title="选择姓名映射表（两列：用户名,姓名；CSV 或 Excel 都可以）",
            filetypes=[
                ("Excel / CSV / 文本", "*.xlsx *.csv *.txt"),
                ("所有文件", "*.*"),
            ],
        )
        if not path:
            return
        try:
            rows = read_rows(Path(path))
        except (TableError, OSError) as exc:
            messagebox.showerror("读取失败", str(exc))
            return
        rows = [row for row in rows if len(row) >= 2 and row[0].strip() and row[1].strip()]
        if rows:
            head = [cell.strip().lower() for cell in rows[0][:2]]
            if head[0] in USER_HEADERS and head[1] in NAME_HEADERS:
                rows = rows[1:]
            elif head[0] in NAME_HEADERS and head[1] in USER_HEADERS:
                rows = [[row[1], row[0], *row[2:]] for row in rows[1:]]
        added = 0
        for user, name in ((row[0].strip().lower(), row[1].strip()) for row in rows):
            if user and name:
                self.config_data["names"][user] = name
                added += 1
        self._save()
        self._refresh_names()
        if not added:
            messagebox.showwarning(
                "没有可导入的数据",
                "没读到「用户名,姓名」两列。\n"
                "请确认表格前两列是用户名和姓名，可带「用户名,姓名」表头。",
            )
            return
        messagebox.showinfo("导入完成", f"已导入 / 更新 {added} 条姓名映射")

    # ---------- 选择文件 ----------

    def _choose_files(self) -> None:
        paths = filedialog.askopenfilenames(
            title="选择原始日志文件",
            filetypes=[("日志文件", "*.log *.txt *.csv *.bak"), ("所有文件", "*.*")],
        )
        if paths:
            self._add_files([Path(p) for p in paths])

    def _choose_folder(self) -> None:
        folder = filedialog.askdirectory(title="选择日志所在文件夹")
        if not folder:
            return
        found = collect_files(Path(folder))
        if not found:
            messagebox.showinfo("提示", "该文件夹下没有 .log / .txt / .csv 文件")
            return
        self._add_files(found)

    def _add_files(self, paths: list[Path]) -> None:
        known = {str(p.resolve()) for p in self._files}
        for path in paths:
            key = str(path.resolve())
            if key not in known:
                known.add(key)
                self._files.append(path)
        self._update_files_label()

    def _update_files_label(self) -> None:
        if not self._files:
            self.files_var.set("尚未选择文件")
            return
        total = 0
        for path in self._files:
            try:
                total += path.stat().st_size
            except OSError:
                pass
        self.files_var.set(
            f"已选 {len(self._files)} 个文件，共 {total / 1024 / 1024:.1f} MB"
        )

    def _clear_files(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            messagebox.showinfo("提示", "请先等待分析结束或点取消")
            return
        self._files.clear()
        self._rows = []
        self.tree.delete(*self.tree.get_children())
        self.summary_var.set("")
        self.progress.configure(value=0)
        self.export_btn.configure(state="disabled")
        self._update_files_label()
        self.status_var.set("已清空文件与结果")

    # ---------- 分析流程 ----------

    def _start(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            return
        if not self._files:
            messagebox.showinfo("提示", "请先选择要分析的日志文件或文件夹")
            return
        mode = self.mode_var.get()
        if mode == MODE_WHITE:
            if not self.config_data["whitelist"] and not messagebox.askyesno(
                "白名单为空",
                "当前是白名单模式且白名单为空，所有 URL 都会被判为违规。继续吗？",
            ):
                return
        elif not self.config_data["blacklist"]:
            messagebox.showwarning("黑名单为空", "请先在「黑白名单」里添加要判定的违规域名。")
            return

        rules = RuleSet(
            self.config_data["whitelist"], self.config_data["blacklist"], mode,
        )
        skip = SkipList(self.config_data["skip"])
        self.tree.delete(*self.tree.get_children())
        self.summary_var.set("")
        self._rows = []
        self.export_btn.configure(state="disabled")
        self.progress.configure(value=0)
        title = MODE_TITLES.get(mode, MODE_TITLES[MODE_BLACK])
        self.status_var.set(f"正在分析…（{title}）")
        self.start_btn.configure(state="disabled")
        self.cancel_btn.configure(state="normal")
        self._stop.clear()
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        self._worker = threading.Thread(
            target=self._run_scan, args=(list(self._files), rules, skip), daemon=True,
        )
        self._worker.start()

    def _run_scan(self, paths: list[Path], rules: RuleSet, skip: SkipList) -> None:
        try:
            hits, stats = scan_files(
                paths, rules, skip=skip,
                progress=lambda done, total, st: self._queue.put(("progress", done, total, st)),
                stop=self._stop,
            )
            self._queue.put(("done", hits, stats))
        except Exception as exc:  # 兜底，避免线程静默死掉
            self._queue.put(("error", str(exc)))

    def _cancel(self) -> None:
        self._stop.set()
        self.status_var.set("正在停止…")
        self.cancel_btn.configure(state="disabled")

    def _drain_queue(self) -> None:
        try:
            while True:
                message = self._queue.get_nowait()
                kind = message[0]
                if kind == "progress":
                    self._on_progress(*message[1:])
                elif kind == "done":
                    self._finish(*message[1:])
                elif kind == "error":
                    self._restore_buttons()
                    messagebox.showerror("分析失败", message[1])
                    self.status_var.set("分析失败")
        except queue.Empty:
            pass
        self.after(120, self._drain_queue)

    def _on_progress(self, done: int, total: int, stats: Stats) -> None:
        percent = min(100.0, done * 100.0 / max(1, total))
        self.progress.configure(value=percent)
        self.status_var.set(
            f"分析中 {percent:.0f}% ｜ 已读 {stats.lines:,} 行 ｜ 违规 {stats.black:,} 条"
        )

    def _restore_buttons(self) -> None:
        self.start_btn.configure(state="normal")
        self.cancel_btn.configure(state="disabled")

    def _finish(self, hits: list, stats: Stats) -> None:
        removed = 0
        if self.dedup_var.get():
            records, removed = dedupe(hits)
        else:
            records = sorted(hits, key=lambda r: (r.sort_time, r.user_name, r.url_norm))
        self._rows = build_rows(records, self.config_data["names"])
        self._fill_preview(self._rows)
        self.progress.configure(value=100 if not stats.cancelled else self.progress["value"])

        text = stats.summary()
        if self.dedup_var.get():
            text += f" ｜ 去重合并 {removed} 条"
        text += f" ｜ 待导出 {len(self._rows)} 条"
        if stats.cancelled:
            text += "（已取消，仅统计已读取部分）"
        self.summary_var.set(text)

        self._restore_buttons()
        if self._rows:
            self.export_btn.configure(state="normal")
            self.status_var.set(f"分析完成，共 {len(self._rows)} 条待导出")
        else:
            self.status_var.set("分析完成，没有违规记录")

    def _fill_preview(self, rows: list[list[str]]) -> None:
        self.tree.delete(*self.tree.get_children())
        for index, row in enumerate(rows[:PREVIEW_LIMIT]):
            self.tree.insert("", "end", values=row, tags=("odd",) if index % 2 else ())
        if len(rows) > PREVIEW_LIMIT:
            self.summary_var.set(
                self.summary_var.get() + f" ｜ 表格只预览前 {PREVIEW_LIMIT} 条"
            )

    # ---------- 导出 ----------

    def _export(self) -> None:
        if not self._rows:
            messagebox.showinfo("提示", "还没有可导出的记录")
            return
        default = f"违规URL_{datetime.now():%Y%m%d_%H%M%S}.csv"
        path = filedialog.asksaveasfilename(
            title="导出 CSV",
            defaultextension=".csv",
            initialfile=default,
            filetypes=[("CSV 文件", "*.csv")],
        )
        if not path:
            return
        try:
            export_csv(Path(path), self._rows)
        except OSError as exc:
            messagebox.showerror("导出失败", f"写入文件失败：{exc}")
            return
        messagebox.showinfo("导出完成", f"已导出 {len(self._rows)} 条记录到：\n{path}")
        self.status_var.set(f"已导出 {len(self._rows)} 条 → {path}")

    def _on_close(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            if not messagebox.askyesno("退出", "分析仍在进行，确定退出？"):
                return
            self._stop.set()
        self.destroy()


def main() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    App().mainloop()


if __name__ == "__main__":
    main()
