# -*- coding: utf-8 -*-
"""70NAC 客户端。

做的事只有三件：
1. 启动时向服务端问「我这个 IP 该打开哪个页面」；
2. 用 WebView2 窗口把那个页面显示出来，窗口里只留一个「刷新」按钮；
3. 点刷新 / 按 F5 时重新问一次（IP 变了、规则改了都能跟上）。

客户端不上报 IP：服务端按 TCP 来源地址自己判断。
"""
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from html import escape

APP_TITLE = "70NAC"
VERSION = "1.0.0"
CONFIG_NAME = "client.json"
DEFAULT_CONFIG = {
    "server": "",       # 例如 http://10.20.1.5:7080
    "title": APP_TITLE,
    "width": 1280,
    "height": 820,
    "timeout": 6,       # 请求服务端的超时（秒）
}

_guard_cache = {"text": None}


# --------------------------------------------------------------------------
# 路径与配置
# --------------------------------------------------------------------------
def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def config_path():
    return os.path.join(app_dir(), CONFIG_NAME)


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    path = config_path()
    if os.path.exists(path):
        try:
            # utf-8-sig：记事本另存成「UTF-8 带 BOM」也能读，不然会当没配置、再弹一次填地址
            with open(path, "r", encoding="utf-8-sig") as fh:
                data = json.load(fh) or {}
            for key, value in data.items():
                cfg[key] = value
        except (OSError, ValueError):
            pass
    return cfg


def save_config(cfg):
    path = config_path()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def log_line(message):
    """客户端日志，现场排查用（超过 512KB 自动转存一份 .old）。"""
    path = os.path.join(app_dir(), "client.log")
    try:
        if os.path.exists(path) and os.path.getsize(path) > 512 * 1024:
            os.replace(path, path + ".old")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("%s  %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), message))
    except OSError:
        pass


def storage_dir():
    """WebView2 的缓存目录。

    优先放程序目录（便携副本用），不可写时退回 %LOCALAPPDATA%。必须固定下来：
    pywebview 在「私密模式」下退出时会删掉缓存目录，多个客户端同时起会互相删，
    表现为页面加载不出来、注入卡死。
    """
    local = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    for path in (os.path.join(app_dir(), "webview_data"),
                 os.path.join(local, "70NAC", "webview")):
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, ".probe")
            with open(probe, "w", encoding="utf-8") as fh:
                fh.write("ok")
            os.remove(probe)
            return path
        except OSError:
            continue
    return None


def guard_script():
    """注入用的守卫脚本（带缓存）。"""
    if _guard_cache["text"] is not None:
        return _guard_cache["text"]
    roots = [app_dir(), os.path.dirname(os.path.abspath(__file__)),
             getattr(sys, "_MEIPASS", "")]
    for root in roots:
        if not root:
            continue
        path = os.path.join(root, "guard.js")
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as fh:
                _guard_cache["text"] = fh.read()
            return _guard_cache["text"]
    _guard_cache["text"] = ""
    return ""


# --------------------------------------------------------------------------
# 界面小工具（tkinter）
# --------------------------------------------------------------------------
def fatal(message):
    """起不来时弹个框说明原因（双击运行时看不到控制台）。"""
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        messagebox.showerror(APP_TITLE, message)
        root.destroy()
    except Exception:  # noqa: BLE001 - 连弹框都不行就直接打印
        print(message)
    sys.exit(2)


def normalize_server(text):
    text = (text or "").strip().rstrip("/")
    if not text:
        return None
    if "://" not in text:
        text = "http://" + text
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return text


def ask_server(default="", title="70NAC 服务端地址"):
    """让用户填服务端地址：点右上角「服务器」按钮时调用。"""
    import tkinter as tk

    result = {"value": None}
    root = tk.Tk()
    root.title(title)
    root.attributes("-topmost", True)
    root.resizable(False, False)

    width, height = 470, 200
    screen_w = root.winfo_screenwidth()
    screen_h = root.winfo_screenheight()
    root.geometry("%dx%d+%d+%d" % (width, height,
                                   (screen_w - width) // 2, (screen_h - height) // 3))
    root.configure(bg="#f4f6fb")

    tk.Label(root, text="请填写 70NAC 服务端地址", bg="#f4f6fb", fg="#16213a",
             font=("Microsoft YaHei", 12, "bold")).pack(anchor="w", padx=26, pady=(26, 4))

    entry = tk.Entry(root, font=("Consolas", 11), relief="solid", bd=1)
    entry.insert(0, default or "http://")
    entry.pack(fill="x", padx=26, pady=(18, 4), ipady=5)
    entry.focus_set()
    entry.icursor("end")

    hint = tk.Label(root, text="", bg="#f4f6fb", fg="#e0453d", font=("Microsoft YaHei", 9))
    hint.pack(anchor="w", padx=26)

    def submit(event=None):
        value = normalize_server(entry.get())
        if not value:
            hint.config(text="地址填得不对，示例：http://10.20.1.5:7080")
            return
        result["value"] = value
        root.destroy()

    def cancel():
        result["value"] = None
        root.destroy()

    buttons = tk.Frame(root, bg="#f4f6fb")
    buttons.pack(fill="x", padx=26, pady=(18, 0))
    tk.Button(buttons, text="取消", command=cancel, font=("Microsoft YaHei", 10),
              width=9, relief="solid", bd=1).pack(side="right")
    tk.Button(buttons, text="确定", command=submit, font=("Microsoft YaHei", 10),
              width=9, relief="solid", bd=1, bg="#2563eb", fg="#fff").pack(side="right", padx=(0, 8))

    root.bind("<Return>", submit)
    root.bind("<Escape>", lambda event: cancel())
    root.mainloop()
    return result["value"]


# --------------------------------------------------------------------------
# 本地页面（连不上服务端 / 默认策略是「不打开」时用）
# --------------------------------------------------------------------------
def local_page(title, lines, tone="#c8811a"):
    items = "".join("<p>%s</p>" % escape(line) for line in lines)
    return """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8" /><title>%(title)s</title>
<style>
  html,body{height:100%%;margin:0}
  body{display:flex;align-items:center;justify-content:center;background:#f4f6fb;
       font-family:"Microsoft YaHei","Segoe UI",sans-serif;color:#1f2937;padding:32px}
  .card{max-width:560px;background:#fff;border-radius:14px;padding:40px 44px;text-align:center;
        box-shadow:0 10px 30px rgba(23,43,99,.10)}
  h1{font-size:19px;margin:0 0 14px}
  p{font-size:14px;line-height:1.9;color:#4b5563;margin:0 0 6px;word-break:break-all}
  .mark{width:56px;height:56px;border-radius:50%%;margin:0 auto 18px;background:#fdf4e6;
        display:flex;align-items:center;justify-content:center;font-size:26px;color:%(tone)s}
</style></head>
<body><div class="card">
  <div class="mark">!</div>
  <h1>%(title)s</h1>
  %(items)s
</div></body></html>
""" % {"title": title, "items": items, "tone": tone}


# --------------------------------------------------------------------------
# 暴露给页面的接口
# --------------------------------------------------------------------------
class ClientApi:
    """只暴露「刷新」和「改服务端地址」两个方法。

    注意：pywebview 会递归遍历 js_api 对象的公开属性找可调用对象，窗口对象
    （Window）之间有循环引用，直接把它当 js_api 传进去会让注入过程卡死几分钟
    甚至彻底不动。所以这里包一层，私有属性用下划线开头（会被跳过）。
    """

    def __init__(self, app):
        self._app = app

    def refresh(self):
        return self._app.refresh()

    def change_server(self):
        return self._app.change_server()


# --------------------------------------------------------------------------
# 客户端
# --------------------------------------------------------------------------
class ClientApp:
    def __init__(self, cfg):
        self.cfg = cfg
        self.server = cfg["server"].rstrip("/")
        self.timeout = int(cfg.get("timeout") or 6)
        self.window = None
        self.last = {"source_ip": "", "mode": ""}
        self._lock = threading.Lock()
        self._guard_quiet = False   # 本地页拿不到注入返回值时的日志静默开关

    # ---------------------------------------------------------------- 解析
    def resolve(self):
        url = self.server + "/api/resolve"
        req = urllib.request.Request(url, headers={"User-Agent": "70NAC-Client/%s" % VERSION})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def remember(self, mode, info=None):
        """记下本次解析结果，供工具条文字与日志使用。"""
        info = info or {}
        self.last = {
            "source_ip": info.get("source_ip", ""),
            "mode": mode,
            "url": info.get("url") or "",
            "rule_text": info.get("rule_text") or "",
        }

    def initial_content(self):
        """返回 (url, html)：二选一。"""
        if not self.server:
            self.remember("unset")
            log_line("还没设置服务端地址，显示本地提示页")
            return None, local_page(
                "还没有设置服务端地址",
                ["这台客户端还没填 70NAC 服务端的访问地址。",
                 "点右上角「服务器」按钮填写，例如 http://10.20.1.5:7080。"],
                "#c8811a")
        try:
            info = self.resolve()
        except urllib.error.HTTPError as exc:
            self.remember("error")
            detail = ""
            try:
                detail = json.loads(exc.read().decode("utf-8")).get("error", "")
            except Exception:  # noqa: BLE001
                detail = ""
            return None, local_page(
                "服务端拒绝了这次请求",
                ["HTTP %s %s" % (exc.code, detail or ""), "服务端：%s" % self.server],
                "#e0453d")
        except Exception as exc:  # noqa: BLE001 - 网络问题统一处理
            self.remember("error")
            log_line("连不上服务端 %s：%s" % (self.server, exc))
            return None, local_page(
                "连不上服务端",
                ["%s" % exc, "服务端：%s" % self.server, "请确认服务端已启动、地址填对了，再点右上角「刷新」重试。"],
                "#e0453d")

        mode = info.get("mode")
        self.remember(mode or "", info)
        log_line("解析结果 => 模式=%s 来源IP=%s 规则=%s 网址=%s"
                 % (mode, info.get("source_ip"), info.get("rule_text"), info.get("url") or "-"))
        if mode == "url" and info.get("url"):
            return info["url"], None
        if mode == "notice":
            return self.server + "/notice", None
        return None, local_page(
            "本机没有可显示的页面",
            ["来源 IP：%s" % info.get("source_ip", "未知"),
             "服务端的默认策略是「不打开任何页面」，如需开通请联系管理员。"],
            "#c8811a")

    # ---------------------------------------------------------------- 改地址
    def change_server(self, *_args):
        """js_api：右上角「服务器」按钮，弹窗改地址，改完立刻重新解析。"""
        threading.Thread(target=self._do_change_server, daemon=True).start()
        return {"ok": True}

    def _do_change_server(self):
        new = ask_server(self.server)
        if not new:
            log_line("改地址：已取消，仍用 %s" % self.server)
            return
        new = new.rstrip("/")
        if new == self.server:
            log_line("改地址：还是 %s，只做一次刷新" % new)
        else:
            self.server = new
            self.cfg["server"] = new
            try:
                save_config(self.cfg)
                log_line("服务端地址已改为 %s（写入 %s）" % (new, CONFIG_NAME))
            except OSError as exc:
                log_line("写 %s 失败（%s），本次运行仍用 %s" % (CONFIG_NAME, exc, new))
        self._do_refresh()

    # ---------------------------------------------------------------- 刷新
    def refresh(self, *_args):
        """js_api：页面里的刷新按钮和 F5 都走这里。"""
        threading.Thread(target=self._do_refresh, daemon=True).start()
        return {"ok": True}

    def _do_refresh(self):
        if not self._lock.acquire(blocking=False):
            log_line("刷新请求被忽略（上一次刷新还没走完）")
            return
        try:
            url, html = self.initial_content()
            if self.window is None:
                return
            if html is None:
                log_line("刷新：换页 => %s" % url)
                self.navigate(url)
            else:
                log_line("刷新：本地提示页")
                self.load_html(html)
            # 换页后是全新的 document，守卫要重新注入一次（不依赖 loaded 事件，见 README）
            threading.Timer(1.5, self.inject_guard).start()
        except Exception as exc:  # noqa: BLE001 - 刷新失败不能把客户端搞崩
            log_line("刷新失败：%s" % exc)
        finally:
            self._lock.release()

    def navigate(self, url):
        """让页面自己跳转，而不是用 window.load_url。

        load_url 会先清掉 pywebview 的「就绪 / 已加载」事件再导航；如果目标地址和
        当前地址一模一样（规则没改、IP 没变时就是这样），WebView2 不会真的导航，
        事件也就永远回不来——之后所有 evaluate_js 都会卡满 20 秒超时，表现为
        「点了刷新没反应，守卫也补不进去」。
        """
        try:
            self.window.evaluate_js("location.replace(%s)" % json.dumps(url))
        except Exception as exc:  # noqa: BLE001 - 退回 pywebview 自己的导航
            log_line("页面内跳转失败（%s），改用 load_url" % exc)
            self.window.load_url(url)

    def load_html(self, html):
        try:
            self.window.load_html(html)
        except AttributeError:  # 老版本 pywebview 没有 load_html
            self.window.load_url("data:text/html;charset=utf-8," + urllib.parse.quote(html))

    # ---------------------------------------------------------------- 注入
    def inject_guard(self, *_args):
        script = guard_script()
        if not script:
            log_line("没找到 guard.js，跳过注入")
            return
        boot = {"server": self.server,
                "source_ip": self.last.get("source_ip", ""),
                "mode": self.last.get("mode", ""),
                "url": self.last.get("url", ""),
                "rule_text": self.last.get("rule_text", ""),
                "version": VERSION}
        head = "window.__NAC_BOOT__ = %s;\n" % json.dumps(boot)
        js = head + script
        try:
            result = self.window.evaluate_js(
                js + "\nJSON.stringify(window.__NAC_STATUS__ ? window.__NAC_STATUS__() : {guard:false})")
        except Exception as exc:  # noqa: BLE001 - 注入失败不打断显示
            # evaluate_js 要等 pywebview 的就绪事件，超时了就换成不带门槛的 run_js
            log_line("evaluate_js 注入失败（%s），改用 run_js" % exc)
            self._inject_by_run_js(js)
            return

        if result:
            if self._guard_quiet:
                self._guard_quiet = False
                log_line("守卫注入恢复正常")
            log_line("守卫已注入 => %s" % result)
        else:
            # 本地页（load_html 的 about:blank）上 evaluate_js 常常拿不到返回值，
            # 这不代表注入失败；但也不能每轮都记一条，否则 client.log 会被刷爆。
            self._inject_by_run_js(js)
            if not self._guard_quiet:
                self._guard_quiet = True
                log_line("这页拿不到注入返回值（本地页常见），改用 run_js 注入，之后静默")

    def _inject_by_run_js(self, js):
        """run_js 通道注入：成功不记日志，失败才记，避免巡检刷屏。"""
        try:
            self.window.run_js(js)
            return True
        except Exception as exc:  # noqa: BLE001
            log_line("守卫注入失败：%s" % exc)
            return False

    # ---------------------------------------------------------------- 启动
    def run(self):
        import webview

        url, html = self.initial_content()
        log_line("客户端启动 v%s，服务端 %s，窗口 %sx%s"
                 % (VERSION, self.server, self.cfg.get("width"), self.cfg.get("height")))

        # 内网设备（交换机 Web 界面、门户等）基本都用自签名证书，WebView2 默认硬拒，
        # 页面会变成 chrome-error://chromewebdata/。这里放行，否则规则命中了也打不开。
        webview.settings["IGNORE_SSL_ERRORS"] = True
        # 页面里冒出来的新窗口一律不开系统浏览器，保持「只有刷新」这一条出口。
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = False

        kwargs = {
            "title": self.cfg.get("title") or APP_TITLE,
            "width": int(self.cfg.get("width") or 1280),
            "height": int(self.cfg.get("height") or 820),
            "min_size": (720, 480),
            "js_api": ClientApi(self),
            "text_select": True,
        }
        if html is None:
            kwargs["url"] = url
        else:
            kwargs["html"] = html
        self.window = webview.create_window(**kwargs)
        self.window.events.loaded += self.inject_guard
        start_kwargs = {"private_mode": False}   # 缓存落盘：起得快，且退出不会删目录
        cache = storage_dir()
        if cache:
            start_kwargs["storage_path"] = cache
        webview.start(self._watch, **start_kwargs)
        return 0

    def _watch(self):
        """兜底巡检：loaded 事件偶尔回不来（页面自跳转 / 桥接超时），
        这里定期看一眼页面里有没有守卫对象，没有就补注入一次。
        本地页（load_html）上 evaluate_js 可能一直探不到状态，所以连补 3 次后
        放慢到 30 秒一轮，避免空转把 client.log 刷满。"""
        log_line("兜底巡检线程已启动")
        time.sleep(2)
        misses = 0
        while True:
            try:
                state = self.window.evaluate_js(
                    "JSON.stringify(window.__NAC_STATUS__ ? window.__NAC_STATUS__() : null)")
            except Exception:  # noqa: BLE001 - 窗口正在关闭等
                state = None
            if state in (None, "", "null"):
                if misses == 0:
                    log_line("探不到页面状态，改由兜底巡检补注入守卫")
                if misses < 3:
                    self.inject_guard()
                misses += 1
            else:
                if misses:
                    log_line("守卫状态已恢复：%s" % state)
                misses = 0
            time.sleep(2 if misses < 3 else 30)


# --------------------------------------------------------------------------
def main():
    try:
        import webview  # noqa: F401
    except ImportError:
        fatal("缺少依赖 pywebview。\n\n请在程序目录执行：\n    py -3 -m pip install -r requirements.txt")

    from webview2_check import runtime_version
    if runtime_version() is None:
        fatal("这台电脑没有安装 WebView2 运行时，客户端无法显示页面。\n\n"
              "请安装微软官方的 WebView2 Runtime（一般 Win10 1803 之后的系统自带）：\n"
              "https://developer.microsoft.com/microsoft-edge/webview2/")

    cfg = load_config()
    # 不再一上来就弹窗挡路：没填地址也照常开窗口，由主界面提示去右上角「服务器」里设置
    cfg["server"] = normalize_server(cfg.get("server", "")) or cfg.get("server", "")
    return ClientApp(cfg).run()


if __name__ == "__main__":
    sys.exit(main())
