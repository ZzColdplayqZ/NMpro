"""服务管理器：把接收线程、处理线程、Web 服务、统计状态串起来，供 GUI 与 Web 共用。"""

from __future__ import annotations

import collections
import os
import queue
import shutil
import threading
import time

from werkzeug.serving import make_server

from . import ai_client
from . import certtool
from . import feishu_app
from . import feishu_cmd
from . import feishu_ws
from . import firewall
from . import heavy
from . import nac
from . import split_db
from . import sysinfo
from . import url_report
from . import webhook
from .alerts import AlertEngine
from .collector import Collector, PushWorker
from .config import DEFAULT_PASSWORD, DEFAULT_USERNAME, Config
from .database import Database
from .logcenter import LogCenter, LogCenterStore
from .monitor_store import MonitorStore
from .nac_portal import SYNC_INTERVAL, PortalSyncer
from .nac_store import NacStore
from .nac_tasks import NacTaskRunner
from .notify_tasks import NotifyRunner, NotifyStore
from .parser import build_record, extract_log_id, format_ts
from .receiver import SyslogReceivers, normalize_listeners
from .rules import RuleEngine
from .sshmon import ServerMonitor
from .sshconn import ConnMonitor
from .tftp import TftpServer, normalize_settings, read_records, records_log_path

RECENT_LOG_SIZE = 200
MONITOR_LOG_SIZE = 300  # 采集器运行日志保留条数
PERSIST_INTERVAL = 5.0  # 累计计数落库间隔（秒）
NAC_SWEEP_INTERVAL = 60.0  # 闲置 SSH 控制台会话的回收间隔（秒）
# 处理线程心跳：队列还有积压、心跳又停了这么久，就认定它卡住（多半在等数据库锁）。
# 30 秒的依据是 database.connect() 的 busy_timeout=15000 —— 正常等锁最多 15 秒两轮。
WORKER_STALL_SECONDS = 30.0


def today_text() -> str:
    return time.strftime("%Y-%m-%d")


def today_stamp() -> int:
    return int(time.strftime("%Y%m%d"))


def today_start_ts() -> int:
    """今天 0 点的时间戳（本地时区）。"""
    now = time.localtime()
    return int(time.mktime((now.tm_year, now.tm_mon, now.tm_mday, 0, 0, 0, 0, 0, -1)))


# 需要同时维护“累计”和“当日”两个口径的计数项
DAILY_KEYS = ("received", "legal", "skipped", "other", "no_domain")


class Stats:
    """线程安全的运行统计（累计 + 当日两套口径）。"""

    def __init__(self):
        self.lock = threading.RLock()
        self.received = 0
        self.skipped = 0
        self.other = 0       # 非 URL 过滤日志（防火墙发来的其它模块日志）
        self.no_domain = 0   # 有 URL 字段但取不到域名
        self.legal = 0
        self.illegal = 0
        self.started_at = time.time()
        self.seq = 0
        self.recent: collections.deque = collections.deque(maxlen=RECENT_LOG_SIZE)
        self.day = today_text()
        self.today = {key: 0 for key in DAILY_KEYS}

    def snapshot(self) -> dict:
        with self.lock:
            return self.counters() | {
                "started_at": self.started_at,
                "recent": list(self.recent)[::-1],
            }

    def counters(self) -> dict:
        """只有计数值，给高频轮询用（不带最近日志）。调用方无需持锁。"""
        with self.lock:
            return {
                "received": self.received,
                "skipped": self.skipped,
                "other": self.other,
                "no_domain": self.no_domain,
                "legal": self.legal,
                "illegal": self.illegal,
                "day": self.day,
                "today": dict(self.today),
            }

    def roll_day(self) -> bool:
        """跨天时把所有“当日”计数归零。调用方需已持有 self.lock。"""
        today = today_text()
        if today != self.day:
            self.day = today
            for key in DAILY_KEYS:
                self.today[key] = 0
            return True
        return False

    def count(self, key: str, amount: int = 1) -> None:
        """累加某个计数（累计 + 当日），内部自动加锁并处理跨天。"""
        with self.lock:
            self.roll_day()
            setattr(self, key, getattr(self, key) + amount)
            if key in self.today:
                self.today[key] += amount

    def add_recent(self, entry: dict) -> None:
        with self.lock:
            self.seq += 1
            entry["seq"] = self.seq
            self.recent.append(entry)


def _bind_error_text(exc: BaseException) -> str:
    """把监听失败翻译成一句人话。

    werkzeug 3.x 在端口被占用时走的是 ``print`` + ``sys.exit(1)``，压根不抛
    ``OSError``，所以这里接到的可能是 SystemExit，那时它没有任何有用信息。
    """
    if isinstance(exc, SystemExit):
        return "端口可能已被其它程序占用"
    return str(exc) or "端口可能已被其它程序占用"


class _WerkzeugServer(threading.Thread):
    """在后台线程里跑 werkzeug，支持优雅停止。"""

    def __init__(self, host: str, port: int, app, name: str, ssl_context=None):
        super().__init__(daemon=True, name=name)
        self.host = host or "0.0.0.0"
        self.port = int(port)
        kwargs = {"threaded": True}
        if ssl_context is not None:
            kwargs["ssl_context"] = ssl_context
        self._server = make_server(self.host, self.port, app, **kwargs)

    def run(self) -> None:
        self._server.serve_forever()

    def stop(self) -> None:
        try:
            self._server.shutdown()
        except Exception:
            pass
        # 真正释放监听套接字，否则换端口/重启时可能提示“端口被占用”
        try:
            self._server.server_close()
        except Exception:
            pass


class WebServer(_WerkzeugServer):
    """网页端主服务；传了 ssl_context 就是 HTTPS。"""

    def __init__(self, app, host: str, port: int, ssl_context=None):
        super().__init__(host, port, app, "web-server", ssl_context)


class RedirectServer(_WerkzeugServer):
    """明文端口上的“只做跳转”服务：把所有请求 302 到 HTTPS 端口。

    开启 HTTPS 后仍然占着原来的明文端口，是为了让浏览器里存的老书签、
    手机上的老二维码不至于直接打不开 —— 它们会被自动带到 https 地址上。
    """

    def __init__(self, host: str, port: int, https_port: int):
        self.https_port = int(https_port)
        super().__init__(host, port, self._redirect, "web-redirect")

    def _redirect(self, environ, start_response):
        host = (environ.get("HTTP_HOST") or "").strip() or "127.0.0.1"
        if host.startswith("["):  # IPv6 字面量要连着方括号一起留下
            host = host.split("]")[0] + "]"
        else:
            host = host.split(":")[0]
        if self.https_port != 443:
            host = "%s:%d" % (host, self.https_port)

        target = environ.get("RAW_URI") or environ.get("REQUEST_URI") or "/"
        location = "https://%s%s" % (host, target)

        body = (
            "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"UTF-8\">"
            "<title>正在跳转</title></head><body>"
            "<p>网页端已启用 HTTPS，正在跳转：<a href=\"%s\">%s</a></p>"
            "</body></html>" % (location, location)
        ).encode("utf-8")

        start_response("302 Found", [
            ("Location", location),
            ("Content-Type", "text/html; charset=utf-8"),
            ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"),
        ])
        return [b"" if environ.get("REQUEST_METHOD") == "HEAD" else body]


DATA_DIR_MARKER = "data_dir.txt"


def read_data_dir_marker(base_dir: str) -> str:
    """读取程序目录下 data_dir.txt 里配置的数据目录（未配置返回空串）。"""
    marker = os.path.join(base_dir, DATA_DIR_MARKER)
    if not os.path.isfile(marker):
        return ""
    try:
        with open(marker, "r", encoding="utf-8") as fp:
            return os.path.expandvars(fp.read().strip())
    except OSError:
        return ""


def write_data_dir_marker(base_dir: str, data_dir: str) -> None:
    """把数据目录写入程序目录下的 data_dir.txt，下次启动继续使用。"""
    marker = os.path.join(base_dir, DATA_DIR_MARKER)
    with open(marker, "w", encoding="utf-8") as fp:
        fp.write(data_dir)
    # 让 marker 文件本身尽量可读
    try:
        os.chmod(marker, 0o644)
    except OSError:
        pass


def remove_with_retry(path: str, attempts: int = 20, delay: float = 0.15) -> bool:
    """删除文件，失败时重试（Windows 上刚关闭的 SQLite 文件句柄可能还没释放）。"""
    for _ in range(attempts):
        try:
            os.remove(path)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            time.sleep(delay)
    return False


def is_dir_writable(path: str) -> bool:
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".write_probe")
        with open(probe, "w", encoding="utf-8") as fp:
            fp.write("ok")
        os.remove(probe)
        return True
    except OSError:
        return False


def resolve_data_dir(base_dir: str) -> str:
    """决定数据目录。

    1. 如果程序目录下有 ``data_dir.txt``，按里面的路径来（安装程序会写入安装目录下的
       ``data``，也可以在图形界面的「非法记录保存位置」里改成别的目录）；
    2. 否则用程序目录下的 ``data``（安装目录下，便携模式同样是这里）；
    3. 如果程序目录不可写（如装在没有写权限的位置），退回 ProgramData。
    """
    configured = read_data_dir_marker(base_dir)
    if configured:
        try:
            os.makedirs(configured, exist_ok=True)
            return configured
        except OSError:
            pass

    candidate = os.path.join(base_dir, "data")
    if is_dir_writable(candidate):
        return candidate

    program_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    fallback = os.path.join(program_data, "NMpro", "data")
    os.makedirs(fallback, exist_ok=True)
    return fallback


class ServiceManager:
    """整个服务端的门面对象。"""

    def __init__(self, base_dir: str, data_dir: str | None = None):
        self.base_dir = os.path.abspath(base_dir)
        # 命令行显式指定的数据目录优先级最高
        self.data_dir_from_cli = bool(data_dir)
        self.data_dir = os.path.abspath(data_dir) if data_dir else resolve_data_dir(self.base_dir)
        os.makedirs(self.data_dir, exist_ok=True)

        self.queue: "queue.Queue" = queue.Queue(maxsize=200_000)
        # URL 审计的日志接收：一组（可多个）UDP 监听端口，共用一个报文队列
        self.receiver: SyslogReceivers | None = None
        self.web: WebServer | None = None
        # 启用 HTTPS 时，明文端口上另起一个只做 302 跳转的服务
        self.web_redirect: RedirectServer | None = None
        self.web_error: str | None = None
        # 证书有问题时只记在这里，网页端会自动退回明文，不至于打不开
        self.web_https_error: str | None = None
        self._web_https_effective = False
        self.receiver_error: str | None = None

        self._worker_thread: threading.Thread | None = None
        self._worker_stop = threading.Event()

        # 域名库同步：明细只保留当天，而「收到过的域名」要长期累计，所以由一条
        # 轻量线程每分钟把当天内存库的域名增量并进 audit.db 的 domain_catalog
        self._domain_sync_thread: threading.Thread | None = None
        self._domain_sync_stop = threading.Event()
        # 增量同步游标：只聚合新写入的明细 id，别每分钟全表 GROUP BY；
        # 换天（DayStore 实例变了）时归零，用当天全量 + 水位重新对齐
        self._domain_cursor = 0
        self._domain_cursor_store = None
        # 每天自动分析未分析域名：记录已跑过的日期，避免重复刷模型
        self._auto_ai_lock = threading.Lock()
        self._auto_ai_day = ""
        self._auto_ai_running = False
        self._auto_ai_last: dict = {}
        # 处理线程的心跳与异常记录。心跳每轮循环刷新一次，页面靠它区分
        # 「真的没有流量」和「线程卡死/已经退出」——这两种情况端口都在监听，
        # 只看 receiver_running 分不出来（2026-10-22 现场就是这样静默丢了 3.5 小时日志）。
        self._worker_last_tick = 0.0
        self._worker_restarts = 0
        self._worker_errors = 0
        self._worker_last_error = ""
        self._worker_last_error_ts = 0.0
        self._worker_alert_ts = 0.0
        self._lock = threading.RLock()
        self._web_app = None

        # 设备监控：网络设备采集器 + 服务器监控 + 连通性探测三条线程，
        # 共用一个运行日志环形缓冲
        self.collector: Collector | None = None
        self.server_monitor: ServerMonitor | None = None
        self.conn_monitor: ConnMonitor | None = None
        # 飞书长连接：收告警卡片的按钮回调 + 群里的远程执行请求，随监控一起启停
        self.feishu_ws: feishu_ws.FeishuLongConn | None = None
        # 远程执行的业务侧（白名单 / 二次确认 / 后台下发）；依赖 nac_store 与
        # monitor_store，所以等它们建好之后在 _start_feishu_ws 里懒创建
        self.feishu_cmd: feishu_cmd.CommandCenter | None = None
        self.monitor_logs: collections.deque = collections.deque(maxlen=MONITOR_LOG_SIZE)
        self._monitor_lock = threading.Lock()

        # TFTP 服务：给交换机备份 / 下发配置文件，起不起由配置里的 enabled 决定
        self.tftp: TftpServer | None = None
        self.tftp_error: str | None = None

        # 命令模板的定时任务：到点自动下发（模板表为空时它只是白跑一圈扫描）
        self.nac_tasks: NacTaskRunner | None = None
        # Portal 认证数据的小时同步：用户组全部用户 + 设备上的在线用户
        self.nac_portal: PortalSyncer | None = None

        # 信息通知的定时推送：到点把设备状态渲染成消息发出去（跟监控一起启停）
        self.notify_tasks: NotifyRunner | None = None
        # Web 层注册时挂上「把卡片画成 PNG」的函数；调度线程启动时要把它转交给
        # NotifyRunner——create_app 早于 _start_notify_tasks，那会儿 runner 还不存在，
        # 光靠 Web 层赋值会让定时推送永远没有出图能力（手动推送却是好的）。
        self.notify_image_provider = None

        self._init_storage()

    # --------------------------------------------------- 管理员账号
    def change_admin_credentials(self, username: str, password: str) -> dict:
        """直接修改网页端登录账号与密码，不需要校验原密码。

        这是给“忘了密码、但能碰到服务器”的场景准备的后门，
        只能在服务端图形界面上调用。
        """
        username = (username or "").strip()
        if not username:
            return {"ok": False, "error": "账号不能为空。"}
        if not password:
            return {"ok": False, "error": "密码不能为空。"}

        try:
            self.config.set_password(password, username)
            # 顺手换掉会话签名密钥，让已经登录的网页端立刻掉线
            self.config.rotate_secret_key()
        except OSError as exc:
            return {"ok": False, "error": f"写入配置文件失败：{exc}"}

        app = self._web_app
        if app is not None:
            try:
                app.secret_key = self.config.secret_key
            except Exception:  # 极端情况下也不该影响改密码本身
                pass
        return {"ok": True, "username": username}

    def admin_username(self) -> str:
        """网页端当前登录账号名（启动器「默认登录」那一栏要显示）。"""
        return str(self.config.get("auth", "username", default=DEFAULT_USERNAME)
                   or DEFAULT_USERNAME)

    def uses_default_password(self) -> bool:
        """网页端口令还是出厂的那一个吗 —— 是的话界面提示「登录后请立刻修改」。"""
        return self.config.check_credentials(DEFAULT_USERNAME, DEFAULT_PASSWORD)

    def reset_admin_credentials(self) -> dict:
        """把网页端账号口令恢复成出厂默认（admin / admin123）。

        给启动器上的「重置密码」按钮用：忘了密码又不想翻配置文件时，
        在服务器本机点一下就能恢复，改完已登录的网页端会立刻掉线。
        """
        return self.change_admin_credentials(DEFAULT_USERNAME, DEFAULT_PASSWORD)

    # ------------------------------------------------------- 存储初始化
    def _init_storage(self) -> None:
        """（重新）打开数据目录下的配置与数据库。切换数据目录时会再次调用。"""
        self.config = Config(os.path.join(self.data_dir, "config.json"))
        # 全局重查询闸门按配置调一下（见 server/heavy.py）：现场几路整表统计同时开跑
        # 把网页拖死过一次，所以默认串起来跑；库特别大、核也多的时候可以试 concurrency=2，
        # 万一排队反而更慢就把 enabled 关掉退回旧行为。
        heavy.configure(
            enabled=bool(self.config.get("heavy_query", "enabled", default=True)),
            concurrency=int(self.config.get("heavy_query", "concurrency", default=1) or 1),
            wait=float(self.config.get("heavy_query", "wait_seconds", default=120) or 0),
        )
        heavy.set_logger(self.monitor_log)
        # 5.25 起分成两个库：audit.db 只放日志（非法记录、日志明细、黑白名单、计数），
        # devices.db 放设备监控的那一堆表。日志的整表统计再慢，也不会把设备页面拖住。
        db_path = os.path.join(self.data_dir, "audit.db")
        dev_path = os.path.join(self.data_dir, "devices.db")
        self.db = Database(db_path)
        self.db.init_schema()
        # 进度条的耗时基准（重启后仍有估算分母）
        heavy.attach_progress(os.path.join(self.data_dir, "progress_stats.json"))

        # 老库升级：把设备表原样搬进 devices.db。原表保留不动，迁坏了删掉新库就能退回。
        # 迁移只在 devices.db 不存在时做一次；失败则本轮继续用单库，服务照常起来。
        try:
            self.db.checkpoint()
        except Exception:
            pass
        split = split_db.migrate_if_needed(db_path, dev_path,
                                           self.config.monitor_secret, self._monitor_log)
        if split.get("ok") and os.path.isfile(dev_path):
            self.device_db = Database(dev_path)
        else:
            self.device_db = self.db
            if split.get("error"):
                self._monitor_log("设备库拆分失败，本轮继续使用单库（下次启动会重试）：%s"
                                  % split.get("error"))

        self.engine = RuleEngine(self.db, self.config)
        self.stats = Stats()

        # 设备监控的数据层与告警引擎；采集器线程由 _start_monitor 负责拉起
        self.monitor_store = MonitorStore(self.device_db, self.config.monitor_secret)
        self.monitor_store.init_schema()

        # 网络访问控制（NAC）：SSH 账号库、命令模板、执行记录。
        # 设备仍用 monitor_store 的 devices 表，这里只加"跟监控无关"的三张表。
        self.nac_store = NacStore(self.device_db, self.config.monitor_secret)
        self.nac_store.init_schema()

        # 信息通知（把设备状态按变量定时推到钉钉 / 飞书）的任务表
        self.notify_store = NotifyStore(self.device_db)
        self.notify_store.init_schema()

        # 日志中心：与 URL 审计完全独立的一套 syslog 接收（监听实例存 log_listeners 表）。
        # 收到的明细落 log_records，再由告警引擎按「日志实例」规则判定。
        self.log_store = LogCenterStore(self.db)
        self.log_store.init_schema()
        self.log_center = LogCenter(self.log_store, self.config, self.data_dir,
                                    logger=self._monitor_log)
        self.log_center.on_records = self._evaluate_log_alerts

        self.alert_engine = AlertEngine(self.monitor_store, self.config, logger=self._monitor_log)
        # 日志告警自己的推送线程：日志中心不依赖设备监控的启停（监控关了照样收日志），
        # 所以不能借用采集器里那个 pusher
        self.log_pusher: PushWorker | None = None
        # 上次运行留下的活动告警里，规则/设备已被删掉或停用、或者规则的适用范围
        # 已经不含这台设备的那些再也不会有分支回来清它，启动时统一收尾一次，
        # 免得设备列表一直显示「告警中」；运行期由采集线程定期再核对（见
        # collector.RECONCILE_INTERVAL）
        try:
            closed = self.monitor_store.reconcile_alert_states()
        except Exception as exc:
            self._monitor_log("启动自愈告警状态失败：%s" % exc)
        else:
            if closed:
                self._monitor_log("启动自愈：已结束 %d 条遗留的告警状态" % closed)
        # 宿主资源（CPU / 内存）的采样线程在 sysinfo 里，把同一条日志接过去，
        # 采样失败时能在这个面板里看到原因，而不是页面一直显示旧值
        sysinfo.set_logger(self._monitor_log)

        counters = self.db.get_counters()
        self.stats.received = int(counters.get("received", 0))
        self.stats.skipped = int(counters.get("skipped", 0))
        self.stats.other = int(counters.get("other", 0))
        self.stats.no_domain = int(counters.get("no_domain", 0))
        self.stats.legal = int(counters.get("legal", 0))

        # 当日计数：只有库里记的日期就是今天才恢复，否则全部从 0 开始
        self.stats.day = today_text()
        stored_stamp = int(counters.get("daily_date", 0) or 0)
        same_day = stored_stamp == today_stamp()
        for key in DAILY_KEYS:
            self.stats.today[key] = int(counters.get("daily_" + key, 0) or 0) if same_day else 0

        self._persisted = {
            "received": self.stats.received,
            "skipped": self.stats.skipped,
            "other": self.stats.other,
            "no_domain": self.stats.no_domain,
            "legal": self.stats.legal,
            "daily_date": stored_stamp if same_day else 0,
        }
        for key in DAILY_KEYS:
            self._persisted["daily_" + key] = self.stats.today[key]

    # ------------------------------------------------------- 切换数据目录
    def change_data_dir(self, new_dir: str, migrate: bool = True) -> dict:
        """更换非法记录的保存位置。

        分三种情况：

        1. 新位置已经有 ``audit.db``：直接接管这份数据库，把它当成当前数据源，
           读取里面的记录并继续往里写；不做迁移，也不覆盖该文件，原位置的数据留在原处；
        2. 新位置没有数据库、migrate=True：把现有数据库和配置迁移过去；
        3. 新位置没有数据库、migrate=False：在新位置重新开始（空库）。
        """
        target = os.path.abspath(os.path.expandvars((new_dir or "").strip()))
        if not target:
            return {"ok": False, "error": "请填写新的保存位置"}
        if os.path.normcase(target) == os.path.normcase(self.data_dir):
            return {"ok": False, "error": "新位置与当前位置相同，无需修改"}
        if os.path.isfile(target):
            return {"ok": False, "error": "指定的路径是一个文件，请选择一个文件夹"}
        if not is_dir_writable(target):
            return {"ok": False, "error": f"新位置不可写：{target}\n请检查路径是否存在、是否有写权限。"}

        # 目标位置已经有数据库：接管它，读出已有数据并在此基础上续写
        target_db = os.path.join(target, "audit.db")
        adopt_existing = os.path.isfile(target_db)

        old_dir = self.data_dir
        migrated: list = []
        leftovers: list = []

        # 停服务 -> 合并 WAL -> 迁移文件 -> 重新初始化
        self.stop()
        for handle in (getattr(self, "device_db", None), self.db):
            if handle is None:
                continue
            try:
                handle.checkpoint()
            except Exception:
                pass
            try:
                handle.close()
            except Exception:
                pass

        try:
            if adopt_existing:
                # 已有数据库不做任何移动/覆盖；只在目标目录缺少 config.json 时把当前配置
                # 复制过去（登录密码、设备监控的混淆密钥都在里面），目标已有配置则以它为准。
                target_config = os.path.join(target, "config.json")
                if not os.path.isfile(target_config):
                    source = os.path.join(old_dir, "config.json")
                    if os.path.isfile(source):
                        try:
                            shutil.copy2(source, target_config)
                            migrated.append("config.json")
                        except OSError:
                            pass
            elif migrate:
                for name in ("audit.db", "devices.db", "config.json"):
                    source = os.path.join(old_dir, name)
                    if not os.path.isfile(source):
                        continue
                    destination = os.path.join(target, name)
                    shutil.copy2(source, destination)
                    migrated.append(name)
                # 确认复制成功后再删除原文件，避免中途失败丢数据
                for name in migrated:
                    if not remove_with_retry(os.path.join(old_dir, name)):
                        leftovers.append(name)
                for suffix in ("-wal", "-shm"):
                    for base in ("audit.db", "devices.db"):
                        remove_with_retry(os.path.join(old_dir, base + suffix), attempts=5)

            self.data_dir = target
            if not self.data_dir_from_cli:
                try:
                    write_data_dir_marker(self.base_dir, target)
                except OSError as exc:
                    self._init_storage()
                    self.start()
                    return {
                        "ok": False,
                        "error": f"数据已迁移到新位置，但写入配置文件 data_dir.txt 失败：{exc}\n"
                        "请以管理员身份运行，或手动在程序目录下创建 data_dir.txt。",
                        "data_dir": target,
                    }
            self._init_storage()
        except Exception as exc:
            # 回滚：继续使用原目录
            self.data_dir = old_dir
            self._init_storage()
            self.start()
            return {"ok": False, "error": f"切换保存位置失败：{exc}"}

        self.start()
        return {
            "ok": True,
            "data_dir": target,
            "old_dir": old_dir,
            "migrated": migrated,
            "leftovers": leftovers,
            "adopted": adopt_existing,
        }

    # ------------------------------------------------------------ 生命周期
    @property
    def receiver_running(self) -> bool:
        return bool(self.receiver and self.receiver.running)

    @property
    def worker_running(self) -> bool:
        """URL 日志处理线程是否还活着。

        注意「活着」不等于「在干活」：卡在等数据库锁时线程仍在，靠
        :attr:`worker_stall_seconds` 判断。这两个指标必须和 receiver_running
        一起看 —— 端口在收、线程却停了，日志就是在被静默丢弃。
        """
        thread = self._worker_thread
        return bool(thread and thread.is_alive())

    @property
    def worker_stall_seconds(self) -> float:
        """心跳距今多少秒。没有在收包、或线程压根没启动时返回 0。"""
        if not self.receiver_running or not self._worker_last_tick:
            return 0.0
        return max(0.0, time.time() - self._worker_last_tick)

    @property
    def worker_stalled(self) -> bool:
        """卡住：心跳停了超过阈值，而队列里还有积压。"""
        return (self.receiver_running and self.worker_running
                and self.worker_stall_seconds >= WORKER_STALL_SECONDS
                and self.queue.qsize() > 0)

    @property
    def web_running(self) -> bool:
        return bool(self.web and self.web.is_alive())

    @property
    def web_https_active(self) -> bool:
        """HTTPS 是否真的在跑：配置开了、证书也加载成功。

        证书有问题、端口被占用时会自动退回明文，这里就是 False —— 界面据此显示
        真实状态，免得配置上写着 HTTPS、实际却在明文上裸奔。

        注意这里不看 ``self.web``：判断必须能在 ``create_app`` 阶段就给出答案，
        那时服务线程还没建好。
        """
        return bool(self._web_https_effective)

    def web_https_conf(self) -> dict:
        """web.https 配置（含解析好的证书路径），供界面与接口展示。"""
        conf = dict(self.config.get("web", "https", default={}) or {})
        cert_path, key_path = certtool.cert_paths(
            self.base_dir, conf.get("cert", ""), conf.get("key", "")
        )
        conf["cert_path"] = cert_path
        conf["key_path"] = key_path
        return conf

    @property
    def monitor_running(self) -> bool:
        return bool(self.collector and self.collector.is_alive())

    @property
    def server_monitor_running(self) -> bool:
        return bool(self.server_monitor and self.server_monitor.is_alive())

    @property
    def conn_monitor_running(self) -> bool:
        return bool(self.conn_monitor and self.conn_monitor.is_alive())

    def start(self) -> None:
        with self._lock:
            self._start_receiver()
            self._start_web()
            self._start_monitor()
            self._start_tftp()
            self._start_nac_tasks()
            self._start_nac_portal()
            self._start_log_center()
            # 归档 CSV 前先分析未打标域名，生成的日志里就带 AI 定级
            self.db.set_before_archive(self._before_daily_archive)
            # 归档 CSV 后自动生成当天的 URL 分析日志 PDF（无需手点）
            self.db.set_after_archive(self._after_daily_archive)
            self._start_domain_sync()
        self.engine.reload()

    def start_services(self) -> None:
        """GUI 上“开始”按钮：接收 + Web + 设备监控都拉起。"""
        with self._lock:
            self._start_receiver()
            self._start_web()
            self._start_monitor()
            self._start_tftp()
            self._start_nac_tasks()
            self._start_nac_portal()
            self._start_log_center()
            # 归档 CSV 前先分析未打标域名，生成的日志里就带 AI 定级
            self.db.set_before_archive(self._before_daily_archive)
            # 归档 CSV 后自动生成当天的 URL 分析日志 PDF（无需手点）
            self.db.set_after_archive(self._after_daily_archive)
            self._start_domain_sync()

    # ------------------------------------------------------- 域名库 / AI 分析
    def _start_domain_sync(self) -> None:
        if self._domain_sync_thread and self._domain_sync_thread.is_alive():
            return
        self._domain_sync_stop.clear()
        self._domain_sync_thread = threading.Thread(
            target=self._domain_sync_loop, name="domain-sync", daemon=True)
        self._domain_sync_thread.start()

    def _domain_sync_loop(self) -> None:
        """每分钟把当天明细里的域名增量并入域名库（跨天前最后一次也靠它）。"""
        while not self._domain_sync_stop.wait(60):
            try:
                # 换天后游标归零，走一次全量 + 水位对齐
                store = self.db.current_day()
                if store is not self._domain_cursor_store:
                    self._domain_cursor = 0
                    self._domain_cursor_store = store
                result = self.db.sync_domains(
                    white_check=self.domain_is_white, store=store,
                    cursor=self._domain_cursor)
                cursor = int(result.get("cursor") or 0)
                if cursor:
                    self._domain_cursor = cursor
            except Exception as exc:  # noqa: BLE001 - 域名库存不上不能影响收日志
                self._monitor_log("域名库同步失败：%s" % (exc,))
            # 补跑：停机跨天时归档钩子可能没赶上，这里兜住
            self._auto_analyze_pending("定时")

    # 每天自动分析的上限：再多就得跑几个钟头，收益也有限
    DAILY_AUTO_LIMIT = 500

    def _auto_analyze_pending(self, reason: str) -> None:
        """每天跑一次：把域名库里还没分析过的域名交给 AI，结果供定级与报告使用。

        触发点有两个——每天归档 CSV 之前（先分析再出日志）、以及域名同步线程
        （覆盖停机跨天的情况）。同一天只跑一次。

        分析放到独立线程：500 个域名要跑 2-6 分钟，不能卡住每分钟一次的域名
        同步，也不能拖慢跨天归档。失败时当天不再重试，页面上能看到上次结果，
        需要重跑时点「分析所有域名」即可。
        """
        settings = self.ai_settings()
        if not settings.get("enabled"):
            return
        if not bool(settings.get("auto_daily", True)):
            return
        if not str(settings.get("api_key") or "").strip():
            return
        today = time.strftime("%Y-%m-%d")
        with self._auto_ai_lock:
            if self._auto_ai_day == today or self._auto_ai_running:
                return
            self._auto_ai_day = today
            self._auto_ai_running = True
        threading.Thread(target=self._auto_analyze_worker, args=(reason,),
                         daemon=True, name="domain-auto-ai").start()

    def _auto_analyze_worker(self, reason: str) -> None:
        try:
            roots = self.db.pending_ai_domains(
                self.DAILY_AUTO_LIMIT, is_white=self.domain_is_white)
            if not roots:
                self._auto_ai_last = {"day": time.strftime("%Y-%m-%d"),
                                     "reason": reason, "total": 0, "analyzed": 0,
                                     "failed": 0, "error": "", "ts": int(time.time())}
                return
            result = self.analyze_domains(roots)
            detail = ""
            if result.get("error"):
                detail = "，" + str(result["error"])
            self._auto_ai_last = {
                "day": time.strftime("%Y-%m-%d"), "reason": reason,
                "total": len(roots), "analyzed": int(result.get("analyzed") or 0),
                "failed": int(result.get("failed") or 0),
                "error": str(result.get("error") or ""),
                "ts": int(time.time()),
            }
            self._monitor_log("每日 AI 分析（%s）：未分析 %d 个，成功 %d，失败 %d%s" % (
                reason, len(roots), result.get("analyzed", 0),
                result.get("failed", 0), detail))
        except Exception as exc:  # noqa: BLE001 - 自动任务失败不能影响收日志与归档
            self._auto_ai_last = {"day": time.strftime("%Y-%m-%d"), "reason": reason,
                                 "total": 0, "analyzed": 0, "failed": 0,
                                 "error": str(exc), "ts": int(time.time())}
            self._monitor_log("每日 AI 分析失败（%s）：%s" % (reason, exc))
        finally:
            with self._auto_ai_lock:
                self._auto_ai_running = False

    def auto_analyze_status(self) -> dict:
        """给域名页显示「今天自动分析跑到哪一步了」。"""
        with self._auto_ai_lock:
            running = self._auto_ai_running
            day = self._auto_ai_day
            last = dict(self._auto_ai_last)
        return {"day": day, "running": running, "last": last}

    def _before_daily_archive(self, day: str) -> None:
        """跨天归档 CSV 之前：先把没分析过的域名跑一遍 AI，日志就带上了 AI 定级。"""
        try:
            self.db.sync_domains(white_check=self.domain_is_white)
        except Exception:  # noqa: BLE001 - 同步失败不影响后面归档
            pass
        self._auto_analyze_pending("归档前 %s" % (day,))

    def _after_daily_archive(self, day: str) -> None:
        """跨天归档 CSV 成功后：自动生成当天的 URL 分析日志 PDF。"""
        try:
            url_report.ensure_pdf(self.db, self.db.data_dir,
                                  self.db.csv_dir(), day,
                                  is_white=self.domain_is_white)
        except Exception as exc:  # noqa: BLE001 - 报告生成失败不影响归档完成
            self._monitor_log("URL 分析日志自动生成失败（%s）：%s" % (day, exc))

    def domain_is_white(self, root: str) -> bool:
        """这个根域名是否已被白名单覆盖（用引擎里同一套正则，口径一致）。"""
        host = str(root or "").strip().lower()
        if not host:
            return False
        for item in getattr(self.engine, "white", []):
            try:
                if item["regex"].search(host):
                    return True
            except Exception:  # noqa: BLE001 - 单条规则异常跳过
                continue
        return False

    def ai_settings(self) -> dict:
        data = self.config.get("ai", default={}) or {}
        return dict(data) if isinstance(data, dict) else {}

    def save_ai_settings(self, payload: dict) -> dict:
        """保存 AI 配置。api_key 没传就不动（前端只回显打码值），``clear_key`` 才清空。"""
        current = self.ai_settings()
        payload = payload or {}
        api_key = current.get("api_key") or ""
        if "api_key" in payload and str(payload.get("api_key") or "").strip():
            api_key = str(payload["api_key"]).strip()
        if payload.get("clear_key"):
            api_key = ""
        try:
            timeout = int(payload.get("timeout") or current.get("timeout") or 60)
        except (TypeError, ValueError):
            timeout = 60
        try:
            batch_size = int(payload.get("batch_size") or current.get("batch_size") or 20)
        except (TypeError, ValueError):
            batch_size = 20
        saved = {
            "enabled": bool(payload.get("enabled", current.get("enabled"))),
            "base_url": str(payload.get("base_url", current.get("base_url")) or "").strip(),
            "model": str(payload.get("model", current.get("model")) or "").strip(),
            "api_key": api_key,
            "timeout": max(10, min(180, timeout)),
            # 和实际执行上限保持一致，别让界面显示 50、跑起来只有 20
            "batch_size": max(5, min(20, batch_size)),
            "auto_daily": bool(payload.get("auto_daily", current.get("auto_daily", True))),
        }
        self.config.set("ai", value=saved)
        self.config.save()
        return saved

    def analyze_domains(self, roots: list) -> dict:
        """对给定的根域名跑一次 AI 分析（一批最多 batch_size 个），结果写域名库。

        标签直接生效，风险等级只写进 ``ai_level`` 作为建议，要人工确认才进 ``risk_level``。
        """
        settings = self.ai_settings()
        if not str(settings.get("api_key") or "").strip():
            return {"ok": False, "error": "还没配置 AI 的 API Key（系统管理 → AI 域名分析）"}
        wanted = []
        for root in roots or []:
            text = str(root).strip().lower()
            if text and text not in wanted:
                wanted.append(text)
        rows = self.db.get_domains(wanted)
        known = {row["root_domain"]: row for row in rows}
        missing = [root for root in wanted if root not in known]
        if not rows:
            return {"ok": False, "error": "域名库里没有这些域名：%s"
                    % "、".join(missing[:5] or wanted[:5])}
        try:
            batch_size = int(settings.get("batch_size") or 20)
        except (TypeError, ValueError):
            batch_size = 20
        # 请求里已关掉模型思考（ai_client._post），20 个一批实测 600 tokens 内返回，
        # 所以按配置走，但上限收到 20：再多单次响应就明显变慢，失败影响面也大。
        batch_size = max(5, min(20, batch_size))
        model = str(settings.get("model") or "")
        analyzed, errors, items, failed = 0, [], [], 0

        def run(chunk, depth=0):
            """跑一批；整批没拿到结果就拆半重试，别让一批静默丢掉。"""
            nonlocal analyzed, failed
            chunk_roots = [row["root_domain"] for row in chunk]
            result, error = ai_client.analyze(settings, chunk_roots)
            if error:
                errors.append(error)
                failed += len(chunk)
                return
            if not result and len(chunk) > 1 and depth < 3:
                mid = len(chunk) // 2
                run(chunk[:mid], depth + 1)
                run(chunk[mid:], depth + 1)
                return
            if not result:
                errors.append("模型没有给出 %s 的分析结果" % chunk_roots[0])
                failed += 1
                self.db.mark_ai_fail(chunk_roots)
                return
            returned = set()
            for item in result:
                row = known.get(item["domain"])
                if not row:
                    continue
                returned.add(item["domain"])
                self.db.save_domain_ai(
                    item["domain"], item["tags"], item["level"], item["note"], model)
                row.update({
                    "tags": item["tags"],
                    "ai_level": item["level"],
                    "ai_note": item["note"],
                    "ai_model": model,
                    "ai_ts": int(time.time()),
                })
                items.append(row)
                analyzed += 1
            # 模型漏答的域名：记一次失败，累计 3 次后不再自动送，免得反复占名额
            missed = [root for root in chunk_roots if root not in returned]
            if missed:
                failed += len(missed)
                self.db.mark_ai_fail(missed)
                errors.append("模型漏掉了 %d 个域名" % len(missed))

        for start in range(0, len(rows), batch_size):
            run(rows[start:start + batch_size])
        return {
            "ok": analyzed > 0 or not errors,
            "analyzed": analyzed,
            "failed": failed,
            "skipped": len(missing),
            "items": items,
            "error": errors[0] if errors and not analyzed else "",
            "errors": errors[:3],
        }

    def _start_receiver(self) -> None:
        if self.receiver_running:
            return
        self.receiver_error = None
        self.receiver = SyslogReceivers(self.syslog_listeners(), self.queue)
        self.receiver.start()
        if self.receiver.error:
            self.receiver_error = self.receiver.error
        self._start_worker()

    def syslog_listeners(self) -> list:
        """URL 审计的日志接收端口（可多个）。

        以 ``syslog.listeners`` 为准；老配置里只有 ``bind_ip`` / ``port`` 时按那一条
        记录兜底，这样从旧版本升级上来的机器不改配置也能继续收。
        """
        return normalize_listeners(
            self.config.get("syslog", "listeners", default=[]),
            {"bind_ip": self.config.get("syslog", "bind_ip", default="0.0.0.0"),
             "port": self.config.get("syslog", "port", default=514)},
        )

    def syslog_listener_status(self) -> list:
        """配置里的接收端口 + 各自的运行情况，给「URL 概览 - 运行状态」用。

        必须带上 ``enabled``：界面靠它决定勾选框的状态，靠 ``running`` 显示在不在收。
        ``SyslogReceivers.status()`` 里只有真的绑上 socket 的那几个端口，
        未启用的端口在那边查不到，所以要按配置列表合并回来。
        """
        runtime = {(item["bind_ip"], item["port"]): item
                   for item in (self.receiver.status() if self.receiver else [])}
        result = []
        for item in self.syslog_listeners():
            run = runtime.get((item["bind_ip"], item["port"])) or {}
            result.append({
                "bind_ip": item["bind_ip"],
                "port": item["port"],
                "enabled": bool(item.get("enabled", True)),
                "running": bool(run.get("running")),
                "error": run.get("error", ""),
                "dropped": run.get("dropped", 0),
            })
        return result

    def _start_worker(self) -> None:
        if self._worker_thread and self._worker_thread.is_alive():
            return
        self._worker_stop.clear()
        # 先把心跳打上，否则新线程真正跑起来之前 status 会把刚拉起的线程当成卡死
        self._worker_last_tick = time.time()
        self._worker_thread = threading.Thread(
            target=self._worker_loop, name="log-processor", daemon=True
        )
        self._worker_thread.start()

    def _ensure_worker_alive(self) -> None:
        """接收端口在收、处理线程却没了时自动拉起来。

        以前线程因为一次写库异常退出后没有任何人知道：端口还在监听，
        接收线程继续往队列塞包，几分钟后队列满就开始丢，页面上只是
        「实时日志」变空，看起来像防火墙不发日志了。状态轮询顺手检查一次，
        代价是一次 ``is_alive()``。
        """
        if not self.receiver_running:
            return
        thread = self._worker_thread
        if thread is not None and thread.is_alive():
            return
        with self._lock:
            # 拿到锁后重新确认：这期间可能已经被别的请求拉起，或服务正在停
            if not self.receiver_running:
                return
            thread = self._worker_thread
            if thread is not None and thread.is_alive():
                return
            self._worker_restarts += 1
            self._monitor_log(
                "URL 审计处理线程已停止，已自动重新拉起（第 %d 次）" % self._worker_restarts)
            self._start_worker()

    def _start_web(self) -> None:
        if self.web_running:
            return
        from .web_api import create_app

        host = self.config.get("web", "bind_ip", default="0.0.0.0")
        port = int(self.config.get("web", "port", default=8080))
        https_conf = self.config.get("web", "https", default={}) or {}
        want_https = bool(https_conf.get("enabled"))
        https_port = int(https_conf.get("port") or 8443)
        self.web_error = None
        self.web_https_error = None

        ssl_context = None
        if want_https:
            cert_path, key_path = certtool.cert_paths(
                self.base_dir, https_conf.get("cert", ""), https_conf.get("key", "")
            )
            try:
                ssl_context = certtool.load_server_context(cert_path, key_path)
            except certtool.CertToolError as exc:
                # 证书不可用不能让整个网页端跟着挂掉：记下原因，退回明文继续提供访问
                self.web_https_error = str(exc)

        # create_app 里要据此决定会话 Cookie 加不加 Secure，所以先定下来
        self._web_https_effective = ssl_context is not None
        app = create_app(self)
        self._web_app = app

        started = False
        if ssl_context is not None:
            try:
                self.web = WebServer(app, host, https_port, ssl_context=ssl_context)
                self.web.start()
                started = True
            except (OSError, SystemExit) as exc:
                # HTTPS 端口起不来（多半被别的服务占了）：退回明文端口，网页端不能因此打不开
                self.web = None
                self._web_https_effective = False
                self.web_https_error = (
                    f"HTTPS 端口 {https_port} 启动失败（{_bind_error_text(exc)}），已改用明文端口 {port}"
                )
            if started:
                try:
                    self.web_redirect = RedirectServer(host, port, https_port)
                    self.web_redirect.start()
                except (OSError, SystemExit) as exc:
                    # https 已经在跑，别把整个网页服务说成启动失败，只在状态里提示
                    self.web_redirect = None
                    self.web_https_error = (
                        f"明文端口 {port} 的跳转服务没起来（{_bind_error_text(exc)}），老地址不会被自动跳转"
                    )

        if not started:
            try:
                self.web = WebServer(app, host, port)
                self.web.start()
            except (OSError, SystemExit) as exc:
                self.web = None
                self.web_redirect = None
                self._web_app = None
                self._web_https_effective = False
                self.web_error = f"Web 服务启动失败（端口 {port}）：{_bind_error_text(exc)}"

        # 会话 Cookie 的 Secure 标志以最终是否真的跑在 HTTPS 上为准：
        # 加早了会在退回明文时导致登录不上，加晚了会让首个响应漏掉 Secure。
        app.config["SESSION_COOKIE_SECURE"] = self.web_https_active

    # ---------------------------------------------------------- 设备监控
    def _monitor_log(self, message: str) -> None:
        """采集器/告警引擎的运行日志：只进内存环形缓冲，不写文件。"""
        entry = {"time": format_ts(time.time()), "text": str(message)}
        with self._monitor_lock:
            self.monitor_logs.append(entry)

    def monitor_log(self, message: str) -> None:
        """Web 接口记一条监控日志，跟采集器共用同一个面板。"""
        self._monitor_log(message)

    # ------------------------------------------------------- 日志中心
    def _evaluate_log_alerts(self, listener: dict, records: list) -> None:
        """日志落库后的回调：拿刚收到的这批日志跑一遍日志告警规则。

        由日志中心的落库线程调用，所以这里只做判定 + 推送，不再回写日志表。
        ``evaluate_log`` 只负责把命中写进 alert_records 并返回待推送内容，
        真正外发（钉钉 / 飞书）得交给推送线程 —— 跟设备告警走同一条路。
        """
        if not records or self.alert_engine is None:
            return
        try:
            notices = self.alert_engine.evaluate_log(listener, records) or []
        except Exception as exc:
            self._monitor_log("日志告警判定失败：%s" % exc)
            return
        pusher = self.log_pusher
        for notice in notices:
            if not notice:
                continue
            # device_name 在日志侧是「监听实例名」，页面和消息里都按设备名展示
            notice["device_name"] = notice.get("device_name") or listener.get("name") or ""
            if pusher is not None and pusher.is_alive():
                pusher.submit(notice)
            else:
                self._monitor_log("日志告警推送线程没在跑，跳过：%s"
                                  % (notice.get("content") or ""))

    def reload_log_center(self) -> None:
        """配置/实例变了之后重新拉起日志中心的接收线程。"""
        if self.log_center is not None:
            self.log_center.reload()

    def _start_log_center(self) -> None:
        """把日志中心的接收 / 落库 / 定时保存线程拉起来（没有实例时也起调度线程）。

        日志中心和 URL 审计是两套互不影响的接收，所以它的启停只看服务本身，
        跟 syslog 的端口配置无关。
        """
        center = self.log_center
        if center is None or center.running:
            return
        # 推送线程跟日志中心一起起：它只服务日志告警，跟设备监控开关无关
        self._start_log_pusher()
        center.start()
        for item in center.statuses():
            if item.get("running"):
                self._monitor_log("日志中心：实例「%s」已监听 UDP %s:%d"
                                  % (item.get("name") or item["id"],
                                     item["bind_ip"], item["port"]))

    def _start_log_pusher(self) -> None:
        """拉起日志告警的推送线程（重复调用无副作用）。"""
        pusher = self.log_pusher
        if pusher is not None and pusher.is_alive():
            return
        pusher = PushWorker(self.monitor_store, self.config, logger=self._monitor_log)
        pusher.start()
        self.log_pusher = pusher

    def _stop_log_center(self) -> None:
        # 只停线程、不丢对象：restart() 走 stop() → start() 时还能原地拉起来
        center = self.log_center
        if center is not None:
            try:
                center.stop()
            except Exception:
                pass
        pusher = self.log_pusher
        if pusher is not None:
            try:
                pusher.stop()
                if pusher.is_alive():
                    pusher.join(timeout=3)
            except Exception:
                pass
            self.log_pusher = None

    def log_center_running(self) -> bool:
        center = self.log_center
        return bool(center and any(item.get("running") for item in center.statuses()))

    def log_center_status(self, ttl: float | None = None) -> dict:
        """日志中心的运行概览：调度线程在不在、实例监听情况、收了多少条。

        「收了多少条」是 ``log_records`` 整表 COUNT，走日志中心的缓存（默认
        :attr:`~logcenter.LogCenter.COUNT_TTL` 秒）；``ttl=0`` 强制真算，给清空 /
        清理完要立刻看到新数字、以及启动预热用。
        """
        center = self.log_center
        if center is None:
            return {"running": False, "instances": [], "records": 0, "dropped": 0}
        items = center.statuses()
        return {
            "running": any(item.get("running") for item in items),
            "instances": items,
            "records": self.log_store.count_records(ttl=ttl),
            "dropped": int(center.dropped),
            "settings": center.settings(),
        }

    def log_center_firewall(self, force: bool = False) -> list:
        """每个监听实例的入站放行自检：同一个端口只查一次，netsh 不重复跑。

        安装包只放行 514/69/8080/8443，日志中心自己配的端口（1514、2514……）
        一条规则都没有，所以「实例在监听中、却一条日志都没收到」时先看这里。
        """
        states: dict = {}
        items = []
        for listener in self.log_store.list_listeners():
            try:
                port = int(listener.get("port") or 0)
            except (TypeError, ValueError):
                continue
            if port <= 0:
                continue
            if port not in states:
                states[port] = firewall.check(port, kind=firewall.KIND_LOG, force=force)
            items.append(dict(states[port], id=int(listener.get("id") or 0)))
        return items

    def log_center_open_firewall(self, listener_id: int) -> dict:
        """网页上点「一键放行」：给这个实例的 UDP 端口加一条入站规则。"""
        listener = self.log_store.get_listener(int(listener_id))
        if not listener:
            raise LookupError("监听实例不存在")
        result = firewall.open_port(int(listener["port"]), kind=firewall.KIND_LOG)
        self.monitor_log("日志中心防火墙：实例「%s」%s"
                         % (listener.get("name") or listener_id, result.get("message", "")))
        return result

    def monitor_logs_list(self, limit: int = 200) -> list:
        """最近的监控日志，最新的在前。"""
        with self._monitor_lock:
            return list(self.monitor_logs)[-limit:][::-1]

    def monitor_enabled(self) -> bool:
        return bool(self.config.get("monitor", "enabled", default=True))

    def monitor_interval(self) -> float:
        try:
            return max(1.0, float(self.config.get("monitor", "interval", default=5) or 5))
        except (TypeError, ValueError):
            return 5.0

    def _start_monitor(self) -> None:
        """拉起网络设备采集器和服务器监控（含告警引擎与推送线程）。"""
        # 长连接先起：它只服务于告警卡片的按钮回调，跟监控开关无关
        self._start_feishu_ws()
        if self.monitor_running:
            return
        if not self.monitor_enabled():
            return
        # 启动时先把设备状态清成"未知"，免得界面上显示的是上一次运行的过期状态
        self.monitor_store.reset_device_status()
        self.collector = Collector(
            self.monitor_store, self.config, self.alert_engine, logger=self._monitor_log
        )
        self.collector.start()
        # 服务器监控是另一条线程：PING 探在线 + SSH 取 CPU / 内存
        self.monitor_store.reset_server_status()
        self.server_monitor = ServerMonitor(
            self.monitor_store, self.config, self.alert_engine, logger=self._monitor_log
        )
        self.server_monitor.start()
        # 连通性探测：SSH 登录探测设备，跑 ip1 → ip2 的 ping。第三类目标，
        # 单独一条线程按设备各自的周期调度（一条设备一轮里跑多条 ping）
        self.monitor_store.reset_conn_results()
        self.conn_monitor = ConnMonitor(
            self.monitor_store, self.config, self.alert_engine,
            logger=self._monitor_log,
            credentials=self.nac_store.device_ssh_credentials,
        )
        self.conn_monitor.start()
        # 信息通知的推送线程跟着监控一起启停：监控停了设备状态不再刷新，
        # 这时候还按时往外推"状态"只会推过期数据
        self._start_notify_tasks()

    def _stop_monitor(self) -> None:
        self._stop_notify_tasks()
        self._stop_feishu_ws()
        collector = self.collector
        if collector is not None:
            collector.stop()
            if collector.is_alive():
                collector.join(timeout=5)
            self.collector = None
        monitor = self.server_monitor
        if monitor is not None:
            monitor.stop()
            if monitor.is_alive():
                monitor.join(timeout=5)
            self.server_monitor = None
        conn_monitor = self.conn_monitor
        if conn_monitor is not None:
            conn_monitor.stop()
            if conn_monitor.is_alive():
                conn_monitor.join(timeout=5)
            self.conn_monitor = None

    # ------------------------------------------------- 飞书长连接（告警闭环）
    def _webhook_settings(self) -> dict:
        """监控设置里的通知渠道配置。"""
        return (self.config.get("monitor") or {}).get("webhook") or {}

    def _feishu_log(self, message: str) -> None:
        """飞书相关日志：页面面板 + 落盘。

        群里 @机器人 没反应这类问题只能靠文件日志定性：分清是飞书压根没推，
        还是推过来了被入口词 / 白名单 / 卡片发送挡掉。
        """
        self._monitor_log(message)
        conn = getattr(self, "feishu_ws", None)
        if conn is not None:
            conn.write_log_file(message)

    def _start_feishu_ws(self) -> None:
        """按监控设置拉起飞书长连接；开关没开或缺配置时什么都不做。"""
        settings = self._webhook_settings()
        if not feishu_ws.configured(settings):
            self._stop_feishu_ws()
            return
        app_id = str(settings.get("feishu_app_id") or "").strip()
        app_secret = str(settings.get("feishu_app_secret") or "").strip()
        current = self.feishu_ws
        if current is not None and current.status()["running"]:
            if current.app_id == app_id and current.app_secret == app_secret:
                return  # 应用没换，沿用现有连接
            self._stop_feishu_ws()
        if self.feishu_cmd is None:
            self.feishu_cmd = feishu_cmd.CommandCenter(
                self.nac_store, self.monitor_store, self._webhook_settings,
                logger=self._feishu_log,
                tftp_bind=lambda: str(self.tftp_settings().get("bind_ip") or ""),
            )
        conn = feishu_ws.FeishuLongConn(
            app_id, app_secret, self._feishu_action, logger=self._monitor_log,
            on_command=self.feishu_cmd.handle_action,
            on_message=self.feishu_cmd.handle_message,
            log_dir=os.path.join(self.data_dir, "logs"),
        )
        if conn.start():
            self.feishu_ws = conn
            self._monitor_log(
                "飞书长连接已开启，支持「确认处理 / 静默 1 小时 / 查看详情」"
                "和群里 @机器人 远程执行命令")
        else:
            self.feishu_ws = None

    def _stop_feishu_ws(self) -> None:
        conn = self.feishu_ws
        if conn is None:
            return
        self.feishu_ws = None
        conn.stop()

    def feishu_ws_status(self) -> dict:
        """长连接的可用性 / 开关 / 运行状态，给监控设置页展示。"""
        ok, error = feishu_ws.available()
        conn = self.feishu_ws
        if conn is not None:
            data = conn.status()
        else:
            data = {"running": False, "connected": False, "started_at": 0, "events": 0,
                    "actions": 0, "reconnects": 0, "last_event_ts": 0, "last_error": ""}
        data["available"] = ok
        data["enabled"] = feishu_ws.configured(self._webhook_settings())
        if not ok:
            data["note"] = error
        elif not data["enabled"]:
            data["note"] = "未启用：告警方式选「长连接模式」并填齐自建应用后自动连接"
        elif not data["running"]:
            data["note"] = "已启用但未连接，开启监控后自动重连"
        else:
            data["note"] = ""
        return data

    def alert_notify_status(self) -> dict:
        """总览页展示用：当前告警方式 +（长连接模式下）连接状态。"""
        settings = self._webhook_settings()
        mode = webhook.alert_mode(settings)
        data = {
            "enabled": webhook.alert_enabled(settings),
            "mode": mode,
            "mode_text": webhook.alert_mode_text(settings),
            "mode_desc": webhook.MODE_DESCS.get(mode, ""),
            "ws": None,
        }
        if mode == webhook.MODE_WS:
            ws = self.feishu_ws_status()
            data["ws"] = {
                "available": bool(ws.get("available")),
                "enabled": bool(ws.get("enabled")),
                "running": bool(ws.get("running")),
                "connected": bool(ws.get("connected")),
                "note": ws.get("note") or ws.get("last_error") or "",
            }
        return data

    def _feishu_nick(self, ids: dict | None, operator: str, chat_id: str = "") -> str:
        """点按钮的人叫什么：优先飞书昵称，取不到就退回 open_id / user_id。

        后台告警记录、卡片上的「确认人」都用这个值，所以别写成「飞书用户 ou_xxx」。
        """
        ids = ids or {}
        open_id = str(ids.get("open_id") or "").strip()
        settings = self._webhook_settings()
        name = ""
        if open_id:
            token, _ = feishu_app.get_token(
                settings.get("feishu_app_id"), settings.get("feishu_app_secret"))
            if token:
                name = feishu_app.user_name(
                    token, open_id, chat_id or str(settings.get("feishu_chat_id") or ""))
        return name or str(operator or "").strip() or "飞书用户"

    def _feishu_action(self, act: str, record_id: int, operator: str,
                       minutes: int, ids: dict | None = None,
                       chat_id: str = "") -> dict:
        """飞书告警卡片上的按钮被点后，由长连接回调到这里。

        返回 ``{"ok", "message", "card"}``：``message`` 作为卡片 toast，
        ``card`` 非空时替换原卡片（确认处理后就换成带上确认人的绿卡）。
        """
        if not record_id:
            return {"ok": False, "message": "这条告警缺少记录号，无法处理"}
        record = self.monitor_store.get_alert_record(record_id)
        if not record:
            return {"ok": False, "message": "告警记录 %s 已不存在" % record_id}
        if act == feishu_ws.ACTION_ACK:
            done = str(record.get("ack_by") or "").strip()
            if done:
                # 同一条告警可能推给了好几个群、也可能被重复点：先确认的人算数
                return {"ok": True, "message": "已由 %s 确认" % done,
                        "card": feishu_app.acked_card(record)}
            who = self._feishu_nick(ids, operator, chat_id)
            updated = self.monitor_store.ack_alert(record_id, who) or record
            self._monitor_log("飞书确认告警 #%s（%s）：%s"
                              % (record_id, who, record.get("content") or ""))
            return {"ok": True, "message": "已确认处理：%s" % who,
                    "card": feishu_app.acked_card(updated)}
        who = ("飞书用户 %s" % operator) if operator else "飞书用户"
        if act == feishu_ws.ACTION_SILENCE:
            minutes = max(1, int(minutes or feishu_ws.SILENCE_MINUTES))
            self.monitor_store.silence_alert(record_id, minutes * 60)
            self._monitor_log("飞书静默告警 #%s %d 分钟（%s）" % (record_id, minutes, who))
            return {"ok": True, "message": "已静默 %d 分钟" % minutes}
        if act == feishu_ws.ACTION_DETAIL:
            return {"ok": True, "message": "详情如下",
                    "card": feishu_app.detail_card(self.monitor_store.get_alert_record(record_id))}
        return {"ok": False, "message": "不支持的按钮动作：%s" % (act or "空")}

    def start_monitor(self) -> dict:
        """网页/GUI 上手动开启设备监控。"""
        with self._lock:
            self._start_monitor()
        return {"ok": True, "running": self.monitor_running}

    def stop_monitor(self) -> dict:
        with self._lock:
            self._stop_monitor()
        return {"ok": True, "running": self.monitor_running}

    def restart_monitor(self) -> dict:
        with self._lock:
            self._stop_monitor()
            self._start_monitor()
        return {"ok": True, "running": self.monitor_running}

    def restart_feishu_ws(self) -> dict:
        """飞书应用配置改了：只重连长连接，不动采集器。"""
        with self._lock:
            self._stop_feishu_ws()
            self._start_feishu_ws()
            return self.feishu_ws_status()

    def monitor_status(self) -> dict:
        """监控的实时状态，给网页端轮询用。"""
        collector = self.collector
        if collector is not None:
            data = dict(collector.status())
        else:
            data = {
                "rounds": 0,
                "polls": 0,
                "oks": 0,
                "last_round_ts": 0,
                "last_error": "",
                "last_cleanup_ts": 0,
                "started_at": 0,
                "pushed": 0,
                "push_failed": 0,
                "queued": 0,
            }
        data["running"] = self.monitor_running
        data["enabled"] = self.monitor_enabled()
        data["interval"] = self.monitor_interval()
        data["devices"] = self.monitor_store.count_devices()
        data["servers"] = self.monitor_store.count_servers()
        monitor = self.server_monitor
        if monitor is not None:
            data["server_monitor"] = dict(monitor.status())
        else:
            data["server_monitor"] = {
                "rounds": 0, "pings": 0, "ping_oks": 0, "ssh_oks": 0, "ssh_failed": 0,
                "oks": 0, "last_round_ts": 0, "last_error": "", "started_at": 0,
                "pushed": 0, "push_failed": 0, "queued": 0, "last_cleanup_ts": 0,
                "interval": self.monitor_interval(), "ssh_every": 6, "offline_rounds": 3,
            }
        data["server_monitor"]["running"] = self.server_monitor_running
        conn_monitor = self.conn_monitor
        if conn_monitor is not None:
            data["conn_monitor"] = dict(conn_monitor.status())
        else:
            data["conn_monitor"] = {
                "rounds": 0, "probes": 0, "probe_oks": 0, "probe_lost": 0,
                "ssh_failed": 0, "last_round_ts": 0, "last_error": "", "started_at": 0,
                "pushed": 0, "push_failed": 0, "queued": 0,
            }
        data["conn_monitor"]["running"] = self.conn_monitor_running
        # 只数条数：别为状态栏去建两遍完整清单（每个页面 5 秒轮一次）
        conn_counts = self.monitor_store.count_conn_monitor()
        data["conn_monitor"]["devices"] = conn_counts["devices"]
        data["conn_monitor"]["items"] = conn_counts["items"]
        data["feishu_ws"] = self.feishu_ws_status()
        data["alerts"] = self.monitor_store.alert_summary(today_start_ts())
        data["samples"] = self.monitor_store.sample_stats()
        return data

    def stop(self, stop_web: bool = True) -> None:
        with self._lock:
            self._domain_sync_stop.set()
            # 采集器必须先停：它会持续写库，不能和后面的 db.close() 抢
            self._stop_monitor()
            self._stop_nac_tasks()
            self._stop_nac_portal()
            self._stop_tftp()
            self._stop_log_center()
            # 网络访问控制的 SSH 会话也要收干净，别把连接留在交换机上
            nac.SESSIONS.close_all()
            if self.receiver:
                self.receiver.stop()
                self.receiver = None
            self._worker_stop.set()
            worker = self._worker_thread
            if worker and worker.is_alive():
                worker.join(timeout=5)
            self._worker_thread = None
            if stop_web:
                for server in (self.web, self.web_redirect):
                    if server:
                        server.stop()
                self.web = None
                self.web_redirect = None
                self._web_https_effective = False
            self._persist_counters(force=True)

    def stop_services(self) -> None:
        self.stop(stop_web=True)

    def restart(self) -> None:
        self.stop()
        self.start()

    def shutdown(self) -> None:
        self.stop()
        self.db.close()
        device_db = getattr(self, "device_db", None)
        if device_db is not None and device_db is not self.db:
            device_db.close()

    def restart_web(self) -> None:
        with self._lock:
            for server in (self.web, self.web_redirect):
                if server:
                    server.stop()
            self.web = None
            self.web_redirect = None
            self._web_https_effective = False
        self._start_web()

    def restart_receiver(self) -> None:
        with self._lock:
            if self.receiver:
                self.receiver.stop()
                self.receiver = None
        self._start_receiver()

    # ---------------------------------------------------------------- TFTP
    @property
    def tftp_running(self) -> bool:
        return bool(self.tftp and self.tftp.is_alive() and not self.tftp.error)

    def tftp_root(self) -> str:
        """数据目录下的 tftp/：share 放给设备下载的文件，backup 存设备传上来的备份。"""
        return os.path.join(self.data_dir, "tftp")

    def tftp_settings(self) -> dict:
        return normalize_settings(self.config.get("tftp", default={}) or {})

    def tftp_log_path(self) -> str:
        """传输记录文件：服务停着、程序重启过，页面照样能翻历史。"""
        return records_log_path(self.tftp_root(), os.path.join(self.data_dir, "logs"))

    def _start_tftp(self) -> None:
        settings = self.tftp_settings()
        if not settings.get("enabled") or self.tftp_running:
            return
        self._stop_tftp()
        self.tftp_error = None
        server = TftpServer(self.tftp_root(), settings, logger=self._monitor_log,
                            log_dir=os.path.join(self.data_dir, "logs"))
        server.start()
        server.ready.wait(timeout=3)
        self.tftp = server
        if server.error:
            # 端口被占 / 防火墙没放行都算常见事，页面直接显示原因
            self.tftp_error = server.error
            self._monitor_log("TFTP 服务启动失败：%s" % server.error)
        else:
            self._monitor_log("TFTP 服务已启动，监听 UDP %d" % settings["port"])
        self._warn_firewall(settings["port"])

    def _warn_firewall(self, port: int) -> None:
        """监听起来了也要提醒一句：防火墙没放行的话，设备连过来照样超时。"""
        state = firewall.check(port, force=True)
        if state.get("allowed") is False:
            self._monitor_log("⚠ %s；可在 TFTP 页点「一键放行」修好（需要管理员权限）"
                              % state.get("reason", "防火墙未放行 TFTP 端口"))
        elif state.get("allowed") is None and state.get("reason"):
            self._monitor_log("防火墙状态未知：%s" % state["reason"])

    def tftp_transfers(self, limit: int = 100) -> list:
        """传输记录：服务在跑就用内存里的，没跑就读落盘文件。"""
        if self.tftp is not None:
            return self.tftp.transfers(limit)
        return read_records(self.tftp_log_path(), limit)

    def tftp_firewall(self, force: bool = False) -> dict:
        return firewall.check(self.tftp_settings()["port"], force=force)

    def tftp_open_firewall(self) -> dict:
        """网页上点「一键放行」：加一条入站放行规则，失败就把原因原样带回去。"""
        result = firewall.open_port(self.tftp_settings()["port"])
        self._monitor_log("TFTP 防火墙：%s" % result.get("message", ""))
        return result

    def _stop_tftp(self) -> None:
        server, self.tftp = self.tftp, None
        if server is not None:
            try:
                server.stop()
            except Exception:
                pass

    def start_tftp(self) -> dict:
        """网页上点“启动”：顺手把配置里的开关也打开，重启后自动拉起。"""
        with self._lock:
            self.config.set("tftp", "enabled", value=True)
            self.config.save()
            self._start_tftp()
        return self.tftp_status()

    def stop_tftp(self) -> dict:
        with self._lock:
            self.config.set("tftp", "enabled", value=False)
            self.config.save()
            self._stop_tftp()
        return self.tftp_status()

    def restart_tftp(self) -> dict:
        """改了端口 / 开关后重启监听，不动配置本身。"""
        with self._lock:
            self._stop_tftp()
            self._start_tftp()
        return self.tftp_status()

    def tftp_status(self) -> dict:
        settings = self.tftp_settings()
        data = {
            "enabled": bool(settings.get("enabled")),
            "running": self.tftp_running,
            "error": self.tftp_error or "",
            "settings": settings,
            "root": self.tftp_root(),
            # 设备那侧该填哪个地址：本机可能双网卡，列出来让管理员挑
            "local_ips": sysinfo.local_ipv4_list(),
            "started_at": 0, "clients": 0, "received": 0, "sent": 0, "failed": 0,
            "last_transfer_ts": 0, "file_count": 0, "total_size": 0,
            "log_path": self.tftp_log_path(),
            # 入站端口有没有放行：现场最常见的就是「服务在跑、规则没有」
            "firewall": self.tftp_firewall(),
        }
        if self.tftp is not None:
            data.update(self.tftp.status())
        return data

    # -------------------------------------------------------- 命令模板定时任务
    @property
    def nac_tasks_running(self) -> bool:
        return bool(self.nac_tasks and self.nac_tasks.is_alive())

    def _start_nac_tasks(self) -> None:
        """拉起定时任务调度线程；它跟着服务一起启停，本身没有开关。"""
        if self.nac_tasks_running:
            return
        self.nac_tasks = NacTaskRunner(self.nac_store, self.monitor_store,
                                       self.config, logger=self._monitor_log)
        self.nac_tasks.start()

    def _stop_nac_tasks(self) -> None:
        runner, self.nac_tasks = self.nac_tasks, None
        if runner is not None:
            runner.stop()
            if runner.is_alive():
                runner.join(timeout=5)

    # -------------------------------------------------------- Portal 认证同步
    @property
    def nac_portal_running(self) -> bool:
        return bool(self.nac_portal and self.nac_portal.is_alive())

    def _start_nac_portal(self) -> None:
        """拉起 Portal 数据的小时同步线程；没有 portal 服务器时它只是空转。"""
        if self.nac_portal_running:
            return
        self.nac_portal = PortalSyncer(self.nac_store, self.monitor_store,
                                       logger=self._monitor_log)
        self.nac_portal.start()

    def _stop_nac_portal(self) -> None:
        runner, self.nac_portal = self.nac_portal, None
        if runner is not None:
            runner.stop()
            if runner.is_alive():
                # 正卡在 SSH 里读数据时会慢一点，给足收尾时间
                runner.join(timeout=10)

    def nac_portal_status(self) -> dict:
        data = {"running": self.nac_portal_running, "last_tick": 0,
                "last_error": "", "interval": SYNC_INTERVAL}
        if self.nac_portal is not None:
            data.update(self.nac_portal.status())
        return data

    def portal_sync(self, portal_id: int = 0) -> dict:
        """手点「立即同步」：复用常驻线程（共用那把锁），线程没起来就临时跑一次。"""
        runner = self.nac_portal or PortalSyncer(self.nac_store, self.monitor_store,
                                                 logger=self._monitor_log)
        if portal_id:
            return runner.sync_portal(int(portal_id))
        return {"items": runner.sync_all()}

    def nac_task_status(self) -> dict:
        """调度器状态 + 任务条数，给「命令模板 → 定时执行」页显示。"""
        tasks = self.nac_store.list_tasks()
        data = {
            "running": self.nac_tasks_running,
            "enabled_count": sum(1 for item in tasks if item.get("enabled")),
            "count": len(tasks),
            "last_tick": 0,
            "last_error": "",
        }
        if self.nac_tasks is not None:
            data.update(self.nac_tasks.status())
        return data

    # ------------------------------------------------------------ 信息通知
    @property
    def notify_tasks_running(self) -> bool:
        return bool(self.notify_tasks and self.notify_tasks.is_alive())

    def _start_notify_tasks(self) -> None:
        """拉信息通知的推送线程；它跟着监控一起启停，本身没有开关。"""
        if self.notify_tasks_running:
            return
        self.notify_tasks = NotifyRunner(self.notify_store, self.monitor_store,
                                        self.config, logger=self._monitor_log)
        # 出图函数是 Web 层在 create_app 里挂到 service 上的，那时 runner 还没建，
        # 所以必须在这里补一次，否则定时推送只会发文字（勾了卡片也不出图）。
        self.notify_tasks.image_provider = getattr(self, "notify_image_provider", None)
        self.notify_tasks.start()

    def _stop_notify_tasks(self) -> None:
        runner, self.notify_tasks = self.notify_tasks, None
        if runner is not None:
            runner.stop()
            if runner.is_alive():
                runner.join(timeout=5)

    def notify_task_status(self) -> dict:
        """推送线程状态 + 任务条数，给「信息通知」页显示。"""
        data = {
            "running": self.notify_tasks_running,
            "last_tick": 0,
            "last_error": "",
            "sent": 0,
            "failed": 0,
        }
        if self.notify_tasks is not None:
            data.update(self.notify_tasks.status())
        return data

    # ------------------------------------------------------------ 处理循环
    def _worker_loop(self) -> None:
        pending_rows: list = []
        buffer: dict = {"illegal": 0}
        last_persist = time.time()
        last_nac_sweep = time.time()

        database = self.db
        try:
            while not self._worker_stop.is_set() or not self.queue.empty():
                # 心跳：每轮都刷新，包括队列空转那 0.3 秒。
                # 外部只看这一个数就知道线程是在跑还是卡在某个调用里。
                self._worker_last_tick = time.time()
                try:
                    try:
                        item = self.queue.get(timeout=0.3)
                    except queue.Empty:
                        item = None

                    if item is not None:
                        try:
                            self._handle_message(item[0], item[1], pending_rows, buffer)
                        except Exception as exc:  # 单条异常不能影响整体
                            self.stats.add_recent(
                                {
                                    "time": format_ts(time.time()),
                                    "src_ip": "-",
                                    "src_mac": "-",
                                    "domain": "-",
                                    "result": "处理异常",
                                    "detail": str(exc),
                                }
                            )

                    now = time.time()
                    if pending_rows and (len(pending_rows) >= 200 or now - last_persist >= 2.0):
                        # 先把这一批取走再写：写失败只需丢掉这一批，
                        # 后面的报文还能继续进 pending_rows
                        rows, pending_rows = pending_rows, []
                        try:
                            self._write_rows(database, rows)
                        except Exception as exc:
                            # 现场最常见的是 database is locked（busy_timeout 15 秒）。
                            # 以前这里没有保护，异常会直接冲出 while 把线程带走：
                            # 接收线程还在收包、队列几分钟就满，之后全部静默丢弃，
                            # 页面表现为「端口在监听但一条日志也没有」（2026-10-22）。
                            self._note_worker_error(exc, rows=len(rows))
                    if now - last_persist >= PERSIST_INTERVAL:
                        self._persist_counters()
                        last_persist = now
                    if now - last_nac_sweep >= NAC_SWEEP_INTERVAL:
                        # 会话池原先只在"新开一个 SSH 控制台"时顺带回收过期会话，
                        # 没人再操作时闲置会话会一直挂在交换机上，所以这里定时扫一遍
                        closed = nac.SESSIONS.close_idle()
                        if closed:
                            self._monitor_log("已回收 %d 个闲置的 SSH 控制台会话" % closed)
                        last_nac_sweep = now
                except Exception as exc:
                    # 兜底：循环体里任何意料之外的异常都不许结束这条线程。
                    # 线程一没，没人会知道日志已经断了。
                    self._note_worker_error(exc)
                    time.sleep(0.5)

            if pending_rows:
                try:
                    self._write_rows(database, pending_rows)
                except Exception as exc:
                    self._note_worker_error(exc, rows=len(pending_rows))
            self._persist_counters(force=True)
        finally:
            # 关闭本线程持有的数据库连接，否则 Windows 上文件句柄不释放，
            # 切换数据目录时旧库文件删不掉
            database.close()

    @staticmethod
    def _is_lock_error(exc: Exception) -> bool:
        text = str(exc).lower()
        return "locked" in text or "busy" in text

    def _write_rows(self, database, rows: list, attempts: int = 3) -> None:
        """写一批日志，遇到锁冲突先等再试，别一撞上就整批丢掉。

        后台回填汇总表、清理旧数据的时候会长时间占着写锁（WAL 只允许一个写者），
        而 busy_timeout 是 15 秒 —— 以前等满 15 秒就抛 database is locked，这一批
        200 条直接丢；现场一天要重试几十次，累计下来就是「数字比真扫少一点」。
        重试三次最多多等 1.2 秒，队列本身能缓冲几千条，没必要为这点延迟丢数据。
        """
        if not rows:
            return
        for attempt in range(max(1, attempts)):
            try:
                database.insert_records(rows)
                return
            except Exception as exc:
                # 只有锁冲突值得等；语法/约束之类的错误重试多少次都一样
                if not self._is_lock_error(exc) or attempt >= attempts - 1:
                    raise
                time.sleep(0.4 * (attempt + 1))

    def _note_worker_error(self, exc: Exception, rows: int = 0) -> None:
        """记一次处理线程异常：计数、实时日志里留痕、运行日志里限流提示。

        这里自己吞掉所有异常 —— 它本身是在异常路径上被调用的，
        再抛一次就真把线程带走了。
        """
        now = time.time()
        message = str(exc) or exc.__class__.__name__
        self._worker_errors += 1
        self._worker_last_error = message
        self._worker_last_error_ts = now
        detail = ("写库失败，丢弃 %d 条：%s" % (rows, message)) if rows \
            else ("处理异常：%s" % message)
        try:
            self.stats.add_recent({
                "time": format_ts(now),
                "src_ip": "-",
                "src_mac": "-",
                "domain": "-",
                "result": "处理异常",
                "detail": detail,
            })
        except Exception:
            pass
        # 锁冲突会连续触发，运行日志按 10 秒限流，别把缓冲刷满
        if now - self._worker_alert_ts >= 10.0:
            self._worker_alert_ts = now
            try:
                self._monitor_log("URL 审计处理线程：" + detail)
            except Exception:
                pass

    def _handle_message(self, raw: str, sender_ip: str, pending_rows: list, buffer: dict) -> None:
        record = build_record(raw)
        self.stats.count("received")

        entry = {
            "time": format_ts(record["received_ts"]),
            "visit_time": format_ts(record["visit_ts"]),
            "user_name": record.get("user_name", "") or "-",
            "src_ip": record.get("src_ip", "") or "-",
            "src_mac": record.get("src_mac", "") or "-",
            "domain": record.get("domain", "") or "-",
            "result": "",
            "detail": "",
            "sender": sender_ip,
            "firewall": record.get("syslog_host") or sender_ip,
            "raw": raw,
            "fields": {
                "application": record.get("application", ""),
                "protocol": record.get("protocol", ""),
                "action": record.get("action", ""),
                "url": record.get("url", ""),
                "url_category": record.get("url_category", ""),
                "policy_name": record.get("policy_name", ""),
                "user_name": record.get("user_name", ""),
                "dst_ip": record.get("dst_ip", ""),
                "dst_port": record.get("dst_port", ""),
                "syslog_host": record.get("syslog_host", ""),
            },
        }

        # 没有 URL 字段：这不是 URL 过滤日志，而是防火墙把别的模块日志也发过来了
        if not record.get("url"):
            module, _severity, mnemonic = extract_log_id(raw)
            self.stats.count("other")
            entry["result"] = "忽略"
            origin = f"{module} / {mnemonic}" if module else "未识别的模块"
            entry["detail"] = f"非 URL 过滤日志（{origin}）"
            self.stats.add_recent(entry)
            return

        # 有 URL 字段却拿不到域名，才是真正需要关注的异常
        if not record.get("domain"):
            self.stats.count("no_domain")
            entry["result"] = "忽略"
            entry["detail"] = f"URL 字段的内容是 {record['url']!r}，取不到域名"
            self.stats.add_recent(entry)
            return

        if self.engine.should_skip(
            record.get("src_ip", ""), record.get("src_mac", ""),
            record.get("user_name", ""), record.get("domain", ""),
        ):
            self.stats.count("skipped")
            entry["result"] = "已跳过"
            entry["detail"] = "命中跳过名单"
            self.stats.add_recent(entry)
            return

        illegal, matched_rule, mode = self.engine.evaluate(record["domain"])
        if illegal:
            pending_rows.append(self.db.row_from_record(record, matched_rule, mode, sender_ip))
            self.stats.count("illegal")
            entry["result"] = "非法"
            entry["detail"] = f"命中规则：{matched_rule}" if matched_rule else "不在白名单中"
        else:
            self.stats.count("legal")
            entry["result"] = "合法"
            entry["detail"] = f"命中规则：{matched_rule}" if matched_rule else ""
        self.stats.add_recent(entry)

    def _persist_counters(self, force: bool = False) -> None:
        stats = self.stats.counters()
        current = {
            "received": stats["received"],
            "skipped": stats["skipped"],
            "other": stats["other"],
            "no_domain": stats["no_domain"],
            "legal": stats["legal"],
            "daily_date": today_stamp(),
        }
        for key in DAILY_KEYS:
            current["daily_" + key] = stats["today"][key]

        delta = {k: v for k, v in current.items() if force or v != self._persisted.get(k)}
        if delta:
            try:
                self.db.set_counters(current)
                self._persisted = current
            except Exception as exc:
                # 计数落库失败只是丢几个统计数字，绝不能连累处理线程退出；
                # 下一轮 delta 还在，会自动重试。
                self._worker_errors += 1
                self._worker_last_error = str(exc) or exc.__class__.__name__
                self._worker_last_error_ts = time.time()

    # -------------------------------------------------------------- 状态
    def status(self) -> dict:
        # 网页/GUI 都稳定在轮询这里，顺手做一次心跳检查：处理线程万一没了
        # 就立刻拉起来，不用等人工从「实时日志变空」里发现问题。
        self._ensure_worker_alive()
        counters = self.stats.counters()
        today = counters["today"]
        listeners = self.syslog_listeners()
        # 端口可能有多个，但老字段（bind_ip / port）还有很多地方在用，
        # 统一按"第一条"回填，保证升级过程中界面不会突然空掉。
        bind_ip = listeners[0]["bind_ip"] if listeners else "0.0.0.0"
        port = listeners[0]["port"] if listeners else 0
        web_host = self.config.get("web", "bind_ip", default="0.0.0.0")
        web_port = int(self.config.get("web", "port", default=8080))
        https_conf = self.web_https_conf()
        https_active = self.web_https_active
        return {
            "base_dir": self.base_dir,
            "data_dir": self.data_dir,
            "data_dir_from_cli": self.data_dir_from_cli,
            "receiver_running": self.receiver_running,
            "receiver_error": self.receiver_error,
            "receiver_dropped": self.receiver.dropped if self.receiver else 0,
            # 处理线程心跳。receiver_running 为真、worker_running 为假（或
            # worker_stalled 为真）意味着端口在收包但没人处理，日志正在丢。
            "worker_running": self.worker_running,
            "worker_stalled": self.worker_stalled,
            "worker_stall_seconds": round(self.worker_stall_seconds, 1),
            "worker_queue": self.queue.qsize(),
            "worker_errors": self._worker_errors,
            "worker_restarts": self._worker_restarts,
            "worker_last_error": self._worker_last_error,
            # 异常发生的时间戳：页面只在这条异常「新鲜」时才提示，
            # 不然一次锁等待超时会在告警条上挂一整天
            "worker_last_error_at": self._worker_last_error_ts,
            "syslog": {
                "bind_ip": bind_ip,
                "port": port,
                # 日志接收端口列表（URL 概览 - 运行状态里增删改）
                "listeners": self.syslog_listener_status(),
            },
            "log_center": self.log_center_status(),
            "web_running": self.web_running,
            "web_error": self.web_error,
            "web_https_error": self.web_https_error,
            "web": {
                "bind_ip": web_host,
                "port": web_port,
                "url": self.local_web_url(),
                "https": {
                    "enabled": bool(https_conf.get("enabled")),
                    # 配置开了不等于在跑：证书有问题时会退回明文
                    "active": https_active,
                    "port": int(https_conf.get("port") or 8443),
                    "cert": https_conf.get("cert", ""),
                    "key": https_conf.get("key", ""),
                    "cert_path": https_conf.get("cert_path", ""),
                    "redirect": bool(self.web_redirect and self.web_redirect.is_alive()),
                },
            },
            "mode": self.config.mode,
            "rule_counts": self.engine.counts,
            "whitelist_empty_warning": self.engine.whitelist_empty_warning,
            # illegal_stored = 历史累计（rollup_day 求和，O(1)）；illegal_today 走内存库
            "illegal_stored": self.db.count_illegal(ttl=300.0, slow=True),
            "illegal_today": self.db.count_illegal_since(today_start_ts()),
            # 当日内存库 / 冷备的健康状态，出错时页面能看到而不是干等
            "day_store": self.db.day_status(),
            # WAL 大小与 checkpoint 状态：涨到几 GB 就是"页面整体变慢"的前兆
            "db": {"wal": self.db.wal_status()},
            # 汇总表记账水位（illegal_total / illegal_wm / illegal_seed / …），
            # 排查「回填又从头来」时看这里
            "rollup": self.db.rollup.meta(),
            "counters": {
                # 累计值
                "received": counters["received"],
                "illegal": counters["illegal"],
                "legal": counters["legal"],
                "skipped": counters["skipped"],
                "other": counters["other"],
                "no_domain": counters["no_domain"],
                # 当日值
                "day": counters["day"],
                "received_today": today["received"],
                "legal_today": today["legal"],
                "skipped_today": today["skipped"],
                "other_today": today["other"],
                "no_domain_today": today["no_domain"],
            },
            "started_at": self.stats.started_at,
            "monitor_running": self.monitor_running,
            "monitor": self.monitor_status(),
        }

    def launcher_status(self) -> dict:
        """启动器（桌面界面）每秒轮询用的精简状态。

        和 :meth:`status` 的关键区别是**不碰会越长越大的那几张表**：
        ``status`` 里的 ``monitor_status()``（对 ``metric_samples`` 做
        ``GROUP BY res`` 全表 COUNT、还要捞设备/服务器/探测清单）和
        ``log_center_status()``（数 ``log_records``）都是全表级的统计。

        启动器是一秒一次 —— 表一大，这一秒就全花在等数据库上，而轮询跑在 Tk
        主线程里，表现出来就是「拖动窗口卡住、点按钮没反应」。网页端同样在轮询
        （原来是 5 秒一次、每个标签页一路），实测就是这样把库占满的；那边现在
        靠缓存 + 单飞把这几处全表统计挡在请求路径外（见 ``sample_stats``、
        ``log_center.count_records``、``count_illegal(slow=True)``），不再靠
        「网页轮询得慢」这个假设。

        这里只取内存里的计数、配置和带缓存的统计，耗时基本是常数。
        """
        # 启动器一秒一次，正好当心跳检查的探针：线程没了就在这里拉起来
        self._ensure_worker_alive()
        counters = self.stats.counters()
        today = counters["today"]
        listeners = self.syslog_listeners()
        # 端口可能有多个，老字段（bind_ip / port）统一按"第一条"回填，
        # 跟 status() 保持一致，免得界面显示的端口和网页端对不上。
        bind_ip = listeners[0]["bind_ip"] if listeners else "0.0.0.0"
        port = listeners[0]["port"] if listeners else 0
        web_host = self.config.get("web", "bind_ip", default="0.0.0.0")
        web_port = int(self.config.get("web", "port", default=8080))
        https_conf = self.web_https_conf()
        return {
            "base_dir": self.base_dir,
            "data_dir": self.data_dir,
            "data_dir_from_cli": self.data_dir_from_cli,
            "receiver_running": self.receiver_running,
            "receiver_error": self.receiver_error,
            "receiver_dropped": self.receiver.dropped if self.receiver else 0,
            "worker_running": self.worker_running,
            "worker_stalled": self.worker_stalled,
            "worker_stall_seconds": round(self.worker_stall_seconds, 1),
            "worker_queue": self.queue.qsize(),
            "worker_errors": self._worker_errors,
            "worker_restarts": self._worker_restarts,
            "worker_last_error": self._worker_last_error,
            # 异常发生的时间戳：页面只在这条异常「新鲜」时才提示，
            # 不然一次锁等待超时会在告警条上挂一整天
            "worker_last_error_at": self._worker_last_error_ts,
            "syslog": {"bind_ip": bind_ip, "port": port},
            "web_running": self.web_running,
            "web_error": self.web_error,
            "web_https_error": self.web_https_error,
            "web": {
                "bind_ip": web_host,
                "port": web_port,
                "url": self.local_web_url(),
                "https": {
                    "enabled": bool(https_conf.get("enabled")),
                    # 配置开了不等于在跑：证书有问题时会退回明文
                    "active": self.web_https_active,
                    "port": int(https_conf.get("port") or 8443),
                    "redirect": bool(self.web_redirect and self.web_redirect.is_alive()),
                },
            },
            "mode": self.config.mode,
            "rule_counts": self.engine.counts,
            "whitelist_empty_warning": self.engine.whitelist_empty_warning,
            # 只给界面提示用：走 slow 缓存（写入不清它），几分钟对齐一次，省掉每秒
            # 一次的全表 COUNT。要更实时的数字，状态栏旁边就是内存计数器。
            "illegal_stored": self.db.count_illegal(ttl=300.0, slow=True),
            "counters": {
                "received": counters["received"],
                "illegal": counters["illegal"],
                "legal": counters["legal"],
                "skipped": counters["skipped"],
                "other": counters["other"],
                "no_domain": counters["no_domain"],
                "day": counters["day"],
                "received_today": today["received"],
                "legal_today": today["legal"],
                "skipped_today": today["skipped"],
                "other_today": today["other"],
                "no_domain_today": today["no_domain"],
            },
            "started_at": self.stats.started_at,
            "monitor_running": self.monitor_running,
        }

    def recent_logs(self, limit: int = 100) -> list:
        # 「实时日志」页只轮询这个接口，也在这里顺手自愈，
        # 否则用户盯着日志页时反而察觉不到线程已经没了
        self._ensure_worker_alive()
        snapshot = self.stats.snapshot()
        return snapshot["recent"][:limit]

    def local_web_url(self) -> str:
        """本机访问网页端用的地址（GUI 状态栏、「打开网页」按钮都看它）。"""
        if self.web_https_active:
            port = int(self.config.get("web", "https", "port", default=8443) or 8443)
            return f"https://127.0.0.1:{port}/"
        port = int(self.config.get("web", "port", default=8080))
        return f"http://127.0.0.1:{port}/"

    def lan_web_url(self) -> str:
        """内网其它电脑访问网页端用的地址，给启动器「内网访问」那一栏用。

        监听地址写死成某块网卡时就用它；监听 0.0.0.0 时挑默认出口那块网卡的地址
        （双网卡时 ``sysinfo.local_ipv4_list`` 已经把内网那个排在前面）。监听地址被
        限制在 127.0.0.1 时返回空串 —— 这种配置下内网本来就连不通，界面据此提示。
        """
        host = str(self.config.get("web", "bind_ip", default="0.0.0.0") or "").strip()
        port = int(self.config.get("web", "port", default=8080))
        scheme = "http"
        if self.web_https_active:
            scheme = "https"
            port = int(self.config.get("web", "https", "port", default=8443) or 8443)
        if host and host not in ("0.0.0.0", "::", "::0"):
            if host.startswith("127.") or host.lower() == "localhost":
                return ""
            return f"{scheme}://{host}:{port}/"
        for address in sysinfo.local_ipv4_list():
            return f"{scheme}://{address}:{port}/"
        return ""
