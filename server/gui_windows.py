"""启动器点出来的两个窗口：高级设置、运行日志。

主界面（:mod:`server.gui`）只放每天都要看的那几件事，详细配置（监听地址 /
HTTPS / 数据目录 / 账号密码 / 运行计数）和完整日志放到这里，免得主界面越堆越长。

两个窗口都是「需要时才创建」，构造时接收启动器对象（拿 service 和主窗口），
自己不反过来 import :mod:`server.gui`，避免循环引用。
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import certtool
from . import uiwidgets as ui

STATS_REFRESH_MS = 2000
LOG_REFRESH_MS = 1000


def open_path(path: str) -> bool:
    """用系统默认程序打开文件夹 / 文件；打不开返回 False。"""
    if not path or not os.path.exists(path):
        return False
    try:
        startfile = getattr(os, "startfile", None)
        if startfile is not None:  # Windows
            startfile(path)
            return True
        opener = "open" if sys.platform == "darwin" else "xdg-open"
        subprocess.Popen([opener, path])
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _label(parent, text=None, *, textvariable=None, font=None, fg=None, bg=None,
           width=None, anchor="w", justify="left", wraplength=0):
    return tk.Label(parent, text=text, textvariable=textvariable, font=font or ui.F_BODY,
                    fg=fg or ui.TEXT, bg=bg or ui.CARD_BG, width=width, anchor=anchor,
                    justify=justify, wraplength=wraplength)


def _entry(parent, var, *, width=20, font=None, show=None):
    """普通输入框：白底 + 一圈浅灰描边，聚焦时描边变蓝。"""
    return tk.Entry(parent, textvariable=var, width=width, bd=0, relief="flat",
                    font=font or ui.F_BODY, bg="#ffffff", fg=ui.TEXT,
                    insertbackground=ui.TEXT, highlightthickness=1,
                    highlightbackground=ui.FIELD_BORDER, highlightcolor=ui.BLUE,
                    disabledbackground=ui.DISABLED_BG, disabledforeground=ui.DISABLED_FG,
                    show=show)


def _card_title(body, text: str, note: str = ""):
    head = tk.Frame(body, bg=ui.CARD_BG)
    head.pack(fill="x")
    _label(head, text, font=ui.F_BODY_BOLD).pack(side="left")
    if note:
        _label(head, note, font=ui.F_SMALL, fg=ui.MUTED).pack(side="left", padx=8)
    return head


def _divider(body):
    tk.Frame(body, bg=ui.BORDER, height=1).pack(fill="x", pady=10)


class AdvancedWindow(tk.Toplevel):
    """详细配置：网页端 / 日志接收端口 / HTTPS / 数据目录 / 账号密码 / 运行计数。"""

    def __init__(self, launcher):
        super().__init__(launcher.root)
        self.launcher = launcher
        self.service = launcher.service
        self._cards: list = []
        self._listener_rows: list = []
        self._job = None
        self._busy = False

        self.title("高级设置")
        self.configure(bg=ui.PAGE_BG)
        self.minsize(660, 600)
        self.transient(launcher.root)
        self.protocol("WM_DELETE_WINDOW", self.close)

        self._build_vars()
        holder = self._build_scroll_area()
        self._build_web_card(holder)
        self._build_syslog_card(holder)
        self._build_data_card(holder)
        self._build_account_card(holder)
        self._build_stats_card(holder)
        self._build_footer()
        self.refresh()
        self._fit()
        self._update_stats()
        self._poll()

    # ------------------------------------------------------------ 变量
    def _build_vars(self) -> None:
        web = dict(self.service.config.get("web", default={}) or {})
        https = dict(web.get("https") or {})
        self.var_bind = tk.StringVar(value=str(web.get("bind_ip") or "0.0.0.0"))
        self.var_web_port = tk.StringVar(value=str(web.get("port") or 8080))
        self.var_https = tk.BooleanVar(value=bool(https.get("enabled")))
        self.var_https_port = tk.StringVar(value=str(https.get("port") or 8443))
        self.var_cert = tk.StringVar(value=str(https.get("cert") or ""))
        self.var_key = tk.StringVar(value=str(https.get("key") or ""))

        self.var_data_dir = tk.StringVar(value=self.service.data_dir)
        self.var_new_dir = tk.StringVar(value="")
        self.var_migrate = tk.BooleanVar(value=True)
        self.var_data_note = tk.StringVar(value="")

        self.var_user = tk.StringVar(value=self.service.admin_username())
        self.var_pwd = tk.StringVar(value="")
        self.var_pwd2 = tk.StringVar(value="")

        self.var_stats = tk.StringVar(value="正在读取运行状态…")
        self.var_status = tk.StringVar(value="")

    # ------------------------------------------------------------ 骨架
    def _build_scroll_area(self) -> tk.Frame:
        header = tk.Frame(self, bg=ui.PAGE_BG)
        header.pack(fill="x", padx=16, pady=(12, 4))
        _label(header, "高级设置", font=ui.F_TITLE, bg=ui.PAGE_BG).pack(side="left")
        _label(header, "改完点底部「保存并重启服务」即时生效", font=ui.F_SMALL,
               fg=ui.MUTED, bg=ui.PAGE_BG).pack(side="left", padx=10, pady=(6, 0))

        outer = tk.Frame(self, bg=ui.PAGE_BG)
        outer.pack(fill="both", expand=True, padx=16, pady=(0, 6))
        canvas = tk.Canvas(outer, bg=ui.PAGE_BG, highlightthickness=0, bd=0)
        scroll = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        holder = tk.Frame(canvas, bg=ui.PAGE_BG)
        window = canvas.create_window(0, 0, anchor="nw", window=holder)
        holder.bind("<Configure>",
                    lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window, width=e.width))
        # 绑在窗口上而不是画布上：鼠标停在输入框上时也能滚
        self.bind("<MouseWheel>",
                  lambda e: canvas.yview_scroll(-1 if e.delta > 0 else 1, "units"))
        return holder

    def _card(self, parent, **kwargs) -> ui.Card:
        card = ui.Card(parent, **kwargs)
        card.pack(fill="x", pady=(0, 10))
        self._cards.append(card)
        return card

    # ------------------------------------------------------------ 网页端
    def _build_web_card(self, parent) -> None:
        card = self._card(parent, padx=18, pady=14)
        body = card.body
        _card_title(body, "网页端", "内网其它电脑打开网页界面用的地址与端口")

        row = tk.Frame(body, bg=ui.CARD_BG)
        row.pack(fill="x", pady=(10, 0))
        _label(row, "监听地址", width=9, fg=ui.MUTED).pack(side="left")
        addresses = ["0.0.0.0", "127.0.0.1"]
        for address in self._local_addresses():
            if address not in addresses:
                addresses.append(address)
        ttk.Combobox(row, textvariable=self.var_bind, values=addresses, width=17,
                     font=ui.F_BODY).pack(side="left")
        _label(row, "0.0.0.0 = 所有网卡都能访问，127.0.0.1 = 只有本机能访问",
               font=ui.F_SMALL, fg=ui.MUTED).pack(side="left", padx=8)

        row = tk.Frame(body, bg=ui.CARD_BG)
        row.pack(fill="x", pady=(8, 0))
        _label(row, "端口", width=9, fg=ui.MUTED).pack(side="left")
        _entry(row, self.var_web_port, width=8).pack(side="left")
        _label(row, "默认 8080", font=ui.F_SMALL, fg=ui.MUTED).pack(side="left", padx=8)

        _divider(body)

        row = tk.Frame(body, bg=ui.CARD_BG)
        row.pack(fill="x")
        _label(row, "HTTPS", font=ui.F_BODY).pack(side="left")
        ui.Switch(row, value=bool(self.var_https.get()), command=self._on_toggle_https,
                  page_bg=ui.CARD_BG).pack(side="left", padx=10)
        _label(row, "开启后明文端口只负责跳转", font=ui.F_SMALL, fg=ui.MUTED).pack(side="left")

        self.https_box = tk.Frame(body, bg=ui.CARD_BG)
        row = tk.Frame(self.https_box, bg=ui.CARD_BG)
        row.pack(fill="x")
        _label(row, "HTTPS 端口", width=9, fg=ui.MUTED).pack(side="left")
        _entry(row, self.var_https_port, width=8).pack(side="left")
        _label(row, "默认 8443", font=ui.F_SMALL, fg=ui.MUTED).pack(side="left", padx=8)

        for name, var, picker in (("证书", self.var_cert, self._pick_cert),
                                  ("私钥", self.var_key, self._pick_key)):
            row = tk.Frame(self.https_box, bg=ui.CARD_BG)
            row.pack(fill="x", pady=(8, 0))
            _label(row, name, width=9, fg=ui.MUTED).pack(side="left")
            _entry(row, var, width=32).pack(side="left", fill="x", expand=True)
            ui.Button(row, "选择", picker, kind="secondary", height=26,
                      page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="left", padx=6)

        row = tk.Frame(self.https_box, bg=ui.CARD_BG)
        row.pack(fill="x", pady=(8, 0))
        ui.Button(row, "生成自签证书", self._make_cert, kind="secondary", height=28,
                  page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="left")
        _label(row, "都留空就用程序目录下 certs\\server.crt 与 .key", font=ui.F_SMALL,
               fg=ui.MUTED).pack(side="left", padx=8)
        self._toggle_https_box()

    def _on_toggle_https(self, value: bool) -> None:
        self.var_https.set(bool(value))
        self._toggle_https_box()
        self._fit()

    def _toggle_https_box(self) -> None:
        if self.var_https.get():
            self.https_box.pack(fill="x", pady=(8, 0))
        else:
            self.https_box.pack_forget()

    def _local_addresses(self) -> list:
        try:
            from . import sysinfo
            return list(sysinfo.local_ipv4_list())
        except Exception:
            return []

    def _pick_cert(self) -> None:
        path = filedialog.askopenfilename(
            parent=self, title="选择证书文件",
            filetypes=[("证书", "*.crt *.pem *.cer"), ("所有文件", "*.*")])
        if path:
            self.var_cert.set(path)

    def _pick_key(self) -> None:
        path = filedialog.askopenfilename(
            parent=self, title="选择私钥文件",
            filetypes=[("私钥", "*.key *.pem"), ("所有文件", "*.*")])
        if path:
            self.var_key.set(path)

    def _make_cert(self) -> None:
        conf = self.service.web_https_conf()
        try:
            info = certtool.generate_self_signed(conf["cert_path"], conf["key_path"],
                                                 force=True)
        except certtool.CertToolError as exc:
            messagebox.showerror("生成证书失败", str(exc), parent=self)
            return
        except Exception as exc:  # 路径不可写之类
            messagebox.showerror("生成证书失败", str(exc), parent=self)
            return
        if not self.var_cert.get().strip():
            self.var_cert.set(certtool.to_config_path(self.service.base_dir,
                                                      conf["cert_path"]))
        if not self.var_key.get().strip():
            self.var_key.set(certtool.to_config_path(self.service.base_dir,
                                                     conf["key_path"]))
        reason = info.get("reason") or ("已复用现有证书" if info.get("reused")
                                        else "已生成新的自签证书")
        days = info.get("days") or info.get("days_left") or "?"
        self._set_status("%s（有效期 %s 天），记得点保存生效。" % (reason, days))
        self.launcher._log("HTTPS 证书：%s（%s）" % (conf["cert_path"], reason), "ok")

    # ------------------------------------------------------------ 日志接收端口
    def _build_syslog_card(self, parent) -> None:
        card = self._card(parent, padx=18, pady=14)
        body = card.body
        head = _card_title(body, "日志接收端口（UDP）",
                           "防火墙 / 交换机把日志发过来的端口，可以挂多个")
        ui.Button(head, "添加端口", self._on_add_listener, kind="link", height=22,
                  page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="right")
        self.listener_box = tk.Frame(body, bg=ui.CARD_BG)
        self.listener_box.pack(fill="x", pady=(8, 0))
        _label(body, "改了端口后，设备那边的日志服务器地址也要跟着改。",
               font=ui.F_SMALL, fg=ui.MUTED).pack(anchor="w", pady=(8, 0))

    def _on_add_listener(self) -> None:
        self._add_listener_row("0.0.0.0", "")
        self._fit()

    def _add_listener_row(self, bind_ip, port) -> None:
        row = tk.Frame(self.listener_box, bg=ui.CARD_BG)
        row.pack(fill="x", pady=2)
        bind_var = tk.StringVar(value=str(bind_ip or "0.0.0.0"))
        port_var = tk.StringVar(value="" if port in (None, "") else str(port))
        _entry(row, bind_var, width=13).pack(side="left")
        _label(row, ":", width=1, fg=ui.MUTED).pack(side="left", padx=2)
        _entry(row, port_var, width=7).pack(side="left")
        _label(row, "UDP", font=ui.F_SMALL, fg=ui.MUTED).pack(side="left", padx=6)
        item = {"bind": bind_var, "port": port_var, "frame": row}
        ui.Link(row, "删除", lambda item=item: self._remove_listener_row(item),
                bg=ui.CARD_BG).pack(side="right")
        self._listener_rows.append(item)

    def _remove_listener_row(self, item) -> None:
        if len(self._listener_rows) <= 1:
            messagebox.showinfo("至少保留一个", "URL 审计至少要有一个日志接收端口。",
                                parent=self)
            return
        item["frame"].destroy()
        self._listener_rows.remove(item)
        self._fit()

    # ------------------------------------------------------------ 数据目录
    def _build_data_card(self, parent) -> None:
        card = self._card(parent, padx=18, pady=14)
        body = card.body
        _card_title(body, "数据目录", "数据库、配置、证书、日志都放在这个目录下")

        row = tk.Frame(body, bg=ui.CARD_BG)
        row.pack(fill="x", pady=(10, 0))
        _label(row, "当前目录", width=9, fg=ui.MUTED).pack(side="left")
        _label(row, textvariable=self.var_data_dir, font=ui.F_BODY_BOLD,
               wraplength=400).pack(side="left", fill="x", expand=True)
        ui.Button(row, "打开", self._open_data_dir, kind="secondary", height=26,
                  page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="right")

        row = tk.Frame(body, bg=ui.CARD_BG)
        row.pack(fill="x", pady=(10, 0))
        _label(row, "新目录", width=9, fg=ui.MUTED).pack(side="left")
        _entry(row, self.var_new_dir, width=30).pack(side="left", fill="x", expand=True)
        ui.Button(row, "浏览", self._pick_data_dir, kind="secondary", height=26,
                  page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="left", padx=6)

        row = tk.Frame(body, bg=ui.CARD_BG)
        row.pack(fill="x", pady=(10, 0))
        tk.Checkbutton(row, text="把现有数据一起搬过去（不勾 = 在新目录重新开始）",
                       variable=self.var_migrate, bg=ui.CARD_BG, fg=ui.TEXT,
                       activebackground=ui.CARD_BG, activeforeground=ui.TEXT,
                       selectcolor="#ffffff", font=ui.F_BODY, bd=0,
                       highlightthickness=0).pack(side="left")
        ui.Button(row, "切换目录", self._change_data_dir, kind="secondary", height=28,
                  page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="right")

        _label(body, textvariable=self.var_data_note, font=ui.F_SMALL, fg=ui.MUTED,
               wraplength=560).pack(anchor="w", pady=(8, 0))

    # ------------------------------------------------------------ 登录账号
    def _build_account_card(self, parent) -> None:
        card = self._card(parent, padx=18, pady=14)
        body = card.body
        _card_title(body, "网页端登录账号", "忘了密码就在这台机器上改，不用翻配置文件")

        for name, var, show in (("账号", self.var_user, None),
                                ("新密码", self.var_pwd, "*"),
                                ("确认密码", self.var_pwd2, "*")):
            row = tk.Frame(body, bg=ui.CARD_BG)
            row.pack(fill="x", pady=(8, 0))
            _label(row, name, width=9, fg=ui.MUTED).pack(side="left")
            _entry(row, var, width=24, show=show).pack(side="left")

        row = tk.Frame(body, bg=ui.CARD_BG)
        row.pack(fill="x", pady=(12, 0))
        ui.Button(row, "保存账号密码", self._save_credentials, kind="secondary",
                  height=30, page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="left")
        ui.Button(row, "恢复出厂口令", self._reset_credentials, kind="secondary",
                  height=30, page_bg=ui.CARD_BG, font=ui.F_SMALL_BOLD).pack(side="left", padx=8)
        _label(row, "出厂口令 admin / admin123", font=ui.F_SMALL,
               fg=ui.MUTED).pack(side="left")

    # ------------------------------------------------------------ 运行计数
    def _build_stats_card(self, parent) -> None:
        card = self._card(parent, padx=18, pady=14, radius=10,
                          bg=ui.LOG_BG, border=ui.LOG_BG)
        body = card.body
        _label(body, "运行计数", font=ui.F_BODY_BOLD, fg="#ffffff",
               bg=ui.LOG_BG).pack(anchor="w")
        tk.Label(body, textvariable=self.var_stats, font=ui.F_MONO, fg=ui.LOG_TEXT,
                 bg=ui.LOG_BG, justify="left", anchor="w").pack(fill="x", pady=(8, 0))

    # ------------------------------------------------------------ 底部操作
    def _build_footer(self) -> None:
        footer = tk.Frame(self, bg=ui.PAGE_BG)
        footer.pack(fill="x", padx=16, pady=(0, 14))
        tk.Label(footer, textvariable=self.var_status, font=ui.F_SMALL, fg=ui.MUTED,
                 bg=ui.PAGE_BG, anchor="w", justify="left",
                 wraplength=300).pack(side="left")
        ui.Button(footer, "保存并重启服务", self._save, kind="primary", height=34,
                  page_bg=ui.PAGE_BG, font=ui.F_SMALL_BOLD).pack(side="right")
        ui.Button(footer, "重新读取", self._on_reload, kind="secondary", height=34,
                  page_bg=ui.PAGE_BG, font=ui.F_SMALL_BOLD).pack(side="right", padx=8)
        ui.Button(footer, "关闭", self.close, kind="secondary", height=34,
                  page_bg=ui.PAGE_BG, font=ui.F_SMALL_BOLD).pack(side="right")

    def _on_reload(self) -> None:
        self.refresh()
        self._update_stats()
        self._set_status("已重新读取配置。")

    def _set_status(self, text: str) -> None:
        self.var_status.set(text)

    def _fit(self) -> None:
        """卡片高度按内容收紧；嵌套卡片要跑几轮才收敛。"""
        for _ in range(3):
            self.update_idletasks()
            for card in self._cards:
                card.fit()

    def refresh(self) -> None:
        """把配置重新读进界面（打开时、保存后、切换目录后各读一次）。"""
        web = dict(self.service.config.get("web", default={}) or {})
        https = dict(web.get("https") or {})
        self.var_bind.set(str(web.get("bind_ip") or "0.0.0.0"))
        self.var_web_port.set(str(web.get("port") or 8080))
        self.var_https.set(bool(https.get("enabled")))
        self.var_https_port.set(str(https.get("port") or 8443))
        self.var_cert.set(str(https.get("cert") or ""))
        self.var_key.set(str(https.get("key") or ""))
        self._toggle_https_box()

        for item in list(self._listener_rows):
            item["frame"].destroy()
        self._listener_rows = []
        for item in self.service.syslog_listeners():
            self._add_listener_row(item.get("bind_ip"), item.get("port"))
        if not self._listener_rows:
            self._add_listener_row("0.0.0.0", 514)

        self.var_data_dir.set(self.service.data_dir)
        self.var_new_dir.set("")
        self.var_user.set(self.service.admin_username())
        self.var_pwd.set("")
        self.var_pwd2.set("")
        self._fit()

    def _update_stats(self) -> None:
        try:
            # 这个窗口是定期重刷的，走启动器那套轻量状态：全量 status() 里的
            # 监控/日志中心统计要扫大表，放在主线程上会让窗口操作发顿。
            status = self.service.launcher_status()
        except Exception as exc:
            self.var_stats.set("读取运行状态失败：%s" % exc)
            return
        counters = status["counters"]
        # 端口在监听、处理线程却停了也是故障：日志照样在丢
        worker_down = status["receiver_running"] and not status.get("worker_running", True)
        if status["receiver_running"] and status["web_running"] and not worker_down:
            run = "运行中"
        elif status["receiver_running"] or status["web_running"]:
            run = "部分运行"
        else:
            run = "已停止"
        lines = [
            "服务状态：%s" % run,
            "已运行　：%s" % _uptime(status.get("started_at") or 0),
            "判定模式：%s" % ("白名单" if status.get("mode") == "whitelist" else "黑名单"),
            "累计接收：%s 条（当日 %s 条）" % (_fmt(counters["received"]),
                                                _fmt(counters["received_today"])),
            "判定结果：非法 %s · 合法 %s · 跳过 %s · 无域名 %s"
            % (_fmt(counters["illegal"]), _fmt(counters["legal"]),
               _fmt(counters["skipped"]), _fmt(counters["no_domain"])),
            "非法入库：%s 条" % _fmt(status["illegal_stored"]),
        ]
        if worker_down:
            lines.append("处理线程：已停止（端口仍在收包，日志正在丢弃）")
        elif status.get("worker_stalled"):
            lines.append("处理线程：已 %d 秒无响应，队列积压 %d 条"
                         % (round(status.get("worker_stall_seconds") or 0),
                            status.get("worker_queue") or 0))
        elif status.get("worker_restarts"):
            lines.append("处理线程：已自动拉起 %d 次" % status["worker_restarts"])
        self.var_stats.set("\n".join(lines))

    def _poll(self) -> None:
        self._job = None
        if not self.winfo_exists():
            return
        self._update_stats()
        self._job = self.after(STATS_REFRESH_MS, self._poll)

    # ------------------------------------------------------------ 保存生效
    def _collect_listeners(self) -> tuple[list, str]:
        """读端口行并校验；返回 (列表, 错误文案)。"""
        listeners: list = []
        seen: set = set()
        for item in self._listener_rows:
            bind_ip = item["bind"].get().strip() or "0.0.0.0"
            text = item["port"].get().strip()
            try:
                port = int(text)
            except (TypeError, ValueError):
                return [], "接收端口「%s」不是数字。" % text
            if not 1 <= port <= 65535:
                return [], "接收端口 %d 超出 1-65535 范围。" % port
            if port in seen:
                return [], "接收端口 %d 重复了。" % port
            taken = self.service.log_store.find_listener_by_port(port) \
                if self.service.log_store else {}
            if taken:
                return [], "端口 %d 已经被日志中心的实例「%s」占用。" % (
                    port, taken.get("name") or taken.get("id"))
            seen.add(port)
            listeners.append({"bind_ip": bind_ip, "port": port, "enabled": True})
        if not listeners:
            return [], "至少要保留一个日志接收端口。"
        return listeners, ""

    def _save(self) -> None:
        if self._busy:
            return
        listeners, error = self._collect_listeners()
        if error:
            messagebox.showerror("保存失败", error, parent=self)
            return

        try:
            web_port = int(self.var_web_port.get().strip())
            https_port = int(self.var_https_port.get().strip() or 8443)
        except ValueError:
            messagebox.showerror("保存失败", "端口必须是数字。", parent=self)
            return
        if not 1 <= web_port <= 65535:
            messagebox.showerror("保存失败", "网页端端口超出 1-65535 范围。", parent=self)
            return
        if not 1 <= https_port <= 65535:
            messagebox.showerror("保存失败", "HTTPS 端口超出 1-65535 范围。", parent=self)
            return
        https_enabled = bool(self.var_https.get())
        if https_enabled and https_port == web_port:
            messagebox.showerror("保存失败", "HTTPS 端口不能和网页端端口相同。", parent=self)
            return

        config = self.service.config
        old_listeners = self.service.syslog_listeners()
        syslog = dict(config.get("syslog", default={}) or {})
        syslog["listeners"] = listeners
        syslog["bind_ip"] = listeners[0]["bind_ip"]
        syslog["port"] = listeners[0]["port"]
        config.set("syslog", value=syslog)

        bind_ip = self.var_bind.get().strip() or "0.0.0.0"
        web = dict(config.get("web", default={}) or {})
        https = dict(web.get("https") or {})
        https.update({"enabled": https_enabled, "port": https_port,
                      "cert": self.var_cert.get().strip(),
                      "key": self.var_key.get().strip()})
        changed_web = (str(web.get("bind_ip") or "") != bind_ip
                       or int(web.get("port") or 0) != web_port
                       or dict(web.get("https") or {}) != https)
        new_web = dict(web)  # 保留 web 段里其它我们不认识的键
        new_web.update({"bind_ip": bind_ip, "port": web_port, "https": https})
        config.set("web", value=new_web)
        try:
            config.save()
        except OSError as exc:
            messagebox.showerror("保存失败", "写入配置文件失败：%s" % exc, parent=self)
            return

        changed_receiver = _listeners_key(old_listeners) != _listeners_key(listeners)
        if changed_receiver or changed_web:
            self._restart(changed_receiver, changed_web)
        else:
            self._set_status("配置没有变化。")

    def _restart(self, receiver: bool, web: bool) -> None:
        """按新配置重启接收 / 网页服务；重启期间窗口先禁用一下。"""
        self._busy = True
        self.configure(cursor="watch")
        self.update_idletasks()
        messages: list = []
        try:
            if receiver:
                self.service.restart_receiver()
                if self.service.receiver_error:
                    messages.append("日志接收重启失败：%s" % self.service.receiver_error)
                else:
                    messages.append("日志接收已按新端口重启")
            if web:
                self.service.restart_web()
                if self.service.web_error:
                    messages.append("网页服务重启失败：%s" % self.service.web_error)
                else:
                    messages.append("网页服务已按新配置重启")
        except Exception as exc:
            messages.append("重启服务失败：%s" % exc)
        finally:
            self._busy = False
            self.configure(cursor="")

        text = "；".join(messages) or "配置已保存"
        self._set_status(text + "。")
        self.launcher._log(text, "warn" if "失败" in text else "ok")
        self.refresh()
        self._update_stats()
        self.launcher._refresh_now()

    # ------------------------------------------------------------ 数据目录
    def _open_data_dir(self) -> None:
        if not open_path(self.service.data_dir):
            messagebox.showwarning("打不开目录",
                                   "没能打开：\n%s" % self.service.data_dir, parent=self)

    def _pick_data_dir(self) -> None:
        path = filedialog.askdirectory(parent=self, title="选择数据保存位置")
        if path:
            self.var_new_dir.set(os.path.normpath(path))

    def _change_data_dir(self) -> None:
        target = self.var_new_dir.get().strip()
        if not target:
            messagebox.showinfo("先选目录", "先在「浏览」里挑一个新的保存位置。", parent=self)
            return
        migrate = bool(self.var_migrate.get())
        tip = "现有数据会一起搬过去。" if migrate else "新目录从空库开始，现有数据留在原处。"
        if not messagebox.askyesno("确认切换数据目录",
                                   "切换到：\n%s\n\n%s" % (target, tip), parent=self):
            return

        self._busy = True
        self.configure(cursor="watch")
        self.update_idletasks()
        try:
            result = self.service.change_data_dir(target, migrate=migrate)
        finally:
            self._busy = False
            self.configure(cursor="")

        if not result.get("ok"):
            messagebox.showerror("切换失败", result.get("error") or "未知错误", parent=self)
            return
        if result.get("adopted"):
            note = "已接管新目录里已有的数据库，原来那份留在原处。"
        elif result.get("migrated"):
            note = "已迁移文件：" + "、".join(result["migrated"])
        else:
            note = "已在新目录从空库开始。"
        if result.get("leftovers"):
            note += " 原目录里这些文件没删掉：" + "、".join(result["leftovers"])
        self.refresh()
        self.var_data_note.set(note)
        self._set_status("数据目录已切换到 %s。" % result.get("data_dir"))
        self.launcher._log("数据目录已切换到 %s（%s）" % (result.get("data_dir"), note), "ok")
        self.launcher._refresh_now()

    # ------------------------------------------------------------ 登录账号
    def _save_credentials(self) -> None:
        user = self.var_user.get().strip()
        password = self.var_pwd.get()
        confirm = self.var_pwd2.get()
        if not user:
            messagebox.showerror("修改失败", "账号不能为空。", parent=self)
            return
        if not password:
            messagebox.showerror("修改失败", "密码不能为空。", parent=self)
            return
        if password != confirm:
            messagebox.showerror("修改失败", "两次输入的密码不一致。", parent=self)
            return
        if len(password) < 6:
            messagebox.showerror("修改失败", "密码至少 6 位。", parent=self)
            return

        result = self.service.change_admin_credentials(user, password)
        if not result.get("ok"):
            messagebox.showerror("修改失败", result.get("error") or "未知错误", parent=self)
            return
        self.launcher._pwd_check_due = True
        self.refresh()
        self._set_status("登录账号已改为 %s，已登录的网页端会立刻掉线。" % user)
        self.launcher._log("网页端登录账号已修改为 %s" % user, "ok")

    def _reset_credentials(self) -> None:
        if not messagebox.askyesno("恢复出厂口令",
                                   "把登录账号改回 admin / admin123？\n"
                                   "已登录的网页端会立刻掉线。", parent=self):
            return
        result = self.service.reset_admin_credentials()
        if not result.get("ok"):
            messagebox.showerror("恢复失败", result.get("error") or "未知错误", parent=self)
            return
        self.launcher._pwd_check_due = True
        self.refresh()
        self._set_status("已恢复出厂口令：admin / admin123。")
        self.launcher._log("已把网页端登录口令恢复为出厂默认", "warn")

    # ------------------------------------------------------------ 关闭
    def focus_window(self) -> None:
        self.deiconify()
        self.lift()
        try:
            self.focus_force()
        except tk.TclError:
            pass

    def close(self) -> None:
        if self._job is not None:
            try:
                self.after_cancel(self._job)
            except tk.TclError:
                pass
            self._job = None
        if getattr(self.launcher, "_advanced", None) is self:
            self.launcher._advanced = None
        self.destroy()


# ------------------------------------------------------------------ 小工具
def _fmt(value) -> str:
    try:
        return "{:,}".format(int(value or 0))
    except (TypeError, ValueError):
        return str(value)


def _uptime(started_at) -> str:
    try:
        started = float(started_at or 0)
    except (TypeError, ValueError):
        started = 0.0
    if started <= 0:
        return "—"
    seconds = max(0, int(time.time() - started))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return "%d 天 %d 小时 %d 分" % (days, hours, minutes)
    if hours:
        return "%d 小时 %d 分" % (hours, minutes)
    return "%d 分 %d 秒" % (minutes, secs)


def _listeners_key(items) -> list:
    """比较配置有没有真的变（顺序也算）。"""
    return [(str(item.get("bind_ip") or ""), int(item.get("port") or 0))
            for item in (items or [])]


class LogsWindow(tk.Toplevel):
    """完整的运行日志（主界面上只留最后几行）。"""

    def __init__(self, launcher):
        super().__init__(launcher.root)
        self.launcher = launcher
        self.service = launcher.service
        self._job = None
        self._count = -1
        self._text_lines = 0

        self.title("运行日志")
        self.configure(bg=ui.PAGE_BG)
        # 跟随主窗口的屏幕缩放，高分屏上不至于挤成一小块
        scale = getattr(launcher, "scale", 1.0)
        self.geometry("%dx%d" % (int(820 * scale), int(560 * scale)))
        self.minsize(int(640 * scale), int(400 * scale))
        self.transient(launcher.root)
        self.protocol("WM_DELETE_WINDOW", self.close)

        header = tk.Frame(self, bg=ui.PAGE_BG)
        header.pack(fill="x", padx=16, pady=(12, 6))
        _label(header, "运行日志", font=ui.F_TITLE, bg=ui.PAGE_BG).pack(side="left")
        _label(header, "启动器与服务的运行记录", font=ui.F_SMALL, fg=ui.MUTED,
               bg=ui.PAGE_BG).pack(side="left", padx=10, pady=(6, 0))

        card = ui.Card(self, padx=12, pady=10, radius=10, bg=ui.LOG_BG, border=ui.LOG_BG)
        card.pack(fill="both", expand=True, padx=16, pady=(0, 8))
        self._card = card
        holder = tk.Frame(card.body, bg=ui.LOG_BG)
        holder.pack(fill="both", expand=True)
        self.text = tk.Text(holder, wrap="none", bd=0, highlightthickness=0,
                            bg=ui.LOG_BG, fg=ui.LOG_TEXT, font=ui.F_MONO,
                            insertbackground=ui.LOG_TEXT, selectbackground="#334155",
                            padx=8, pady=6, state="disabled")
        self.text.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(holder, orient="vertical", command=self.text.yview)
        scroll.pack(side="right", fill="y")
        self.text.configure(yscrollcommand=scroll.set)
        self.text.tag_configure("time", foreground=ui.LOG_TIME)
        self.text.tag_configure("info", foreground=ui.LOG_TEXT)
        self.text.tag_configure("ok", foreground="#86efac")
        self.text.tag_configure("warn", foreground="#fcd34d")
        self.text.tag_configure("error", foreground="#fca5a5")

        footer = tk.Frame(self, bg=ui.PAGE_BG)
        footer.pack(fill="x", padx=16, pady=(0, 14))
        self.var_note = tk.StringVar(value="")
        tk.Label(footer, textvariable=self.var_note, font=ui.F_SMALL, fg=ui.MUTED,
                 bg=ui.PAGE_BG, anchor="w", justify="left",
                 wraplength=340).pack(side="left")
        ui.Button(footer, "关闭", self.close, kind="secondary", height=32,
                  page_bg=ui.PAGE_BG, font=ui.F_SMALL_BOLD).pack(side="right")
        ui.Button(footer, "打开日志目录", self._open_dir, kind="secondary", height=32,
                  page_bg=ui.PAGE_BG, font=ui.F_SMALL_BOLD).pack(side="right", padx=8)
        ui.Button(footer, "复制全部", self._copy_all, kind="secondary", height=32,
                  page_bg=ui.PAGE_BG, font=ui.F_SMALL_BOLD).pack(side="right")
        ui.Button(footer, "清空", self._clear, kind="secondary", height=32,
                  page_bg=ui.PAGE_BG, font=ui.F_SMALL_BOLD).pack(side="right", padx=8)

        self.bind("<Configure>", self._on_resize)
        self._render()
        self._poll()

    def _on_resize(self, event) -> None:
        """日志面板跟着窗口长高：Text 的行数按可用高度算。"""
        if event.widget is not self or event.height < 200:
            return
        lines = max(6, int((event.height - 150) / 16))
        if lines != self._text_lines:
            self._text_lines = lines
            self.text.configure(height=lines)

    # ------------------------------------------------------------ 内容
    def _log_dir(self) -> str:
        """服务端自己写的日志目录；没建出来就退回到数据目录。"""
        path = os.path.join(self.service.data_dir, "logs")
        return path if os.path.isdir(path) else self.service.data_dir

    def _render(self) -> None:
        lines = list(self.launcher._log_lines)
        # 用累计行数当版本号：环形缓冲满了以后 len 就不再变，拿它做比较会漏掉新日志
        self._count = self.launcher._log_total
        widget = self.text
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        for stamp, kind, message in lines:
            widget.insert("end", "[%s] " % stamp, "time")
            widget.insert("end", "%s\n" % message, kind)
        widget.see("end")
        widget.configure(state="disabled")
        self.var_note.set("共 %d 行；日志文件目录：\n%s" % (len(lines), self._log_dir()))

    def _poll(self) -> None:
        self._job = None
        if not self.winfo_exists():
            return
        if self.launcher._log_total != self._count:
            self._render()
        self._job = self.after(LOG_REFRESH_MS, self._poll)

    # ------------------------------------------------------------ 按钮
    def _open_dir(self) -> None:
        if not open_path(self._log_dir()):
            messagebox.showwarning("打不开目录", "没能打开：\n%s" % self._log_dir(),
                                   parent=self)

    def _copy_all(self) -> None:
        text = self.text.get("1.0", "end").strip()
        if not text:
            return
        if ui.copy_to_clipboard(self, text):
            self.var_note.set("日志已复制到剪贴板。")
        else:
            self.var_note.set("复制失败，可以手动选中后按 Ctrl+C。")

    def _clear(self) -> None:
        if not messagebox.askyesno("清空日志", "清空界面上显示的全部运行日志？", parent=self):
            return
        self.launcher._clear_log()
        self._render()

    def focus_window(self) -> None:
        self.deiconify()
        self.lift()
        try:
            self.focus_force()
        except tk.TclError:
            pass

    def close(self) -> None:
        if self._job is not None:
            try:
                self.after_cancel(self._job)
            except tk.TclError:
                pass
            self._job = None
        if getattr(self.launcher, "_logs", None) is self:
            self.launcher._logs = None
        self.destroy()

