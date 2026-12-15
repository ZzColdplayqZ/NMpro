"""配置管理：读写 data/config.json，负责账号密码的哈希与校验。"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading

PBKDF2_ITERATIONS = 200_000
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "admin123"

DEFAULT_CONFIG = {
    "syslog": {
        "bind_ip": "0.0.0.0",
        "port": 514,
        # 日志接收端口可以配多个，在「URL 审计 - URL 概览 - 运行状态」里增删改。
        # 老配置只有 bind_ip / port 时，按这一条记录自动补上（见 receiver.normalize_listeners）。
        "listeners": [],
    },
    "web": {
        "bind_ip": "0.0.0.0",
        "port": 8080,
        # 网页端 HTTPS。开启后 port 那个端口只负责把请求 302 跳到 https，
        # 真正的服务跑在 https.port 上；证书缺失时自动退回明文，不会把网页端锁死。
        "https": {
            "enabled": False,
            "port": 8443,
            "cert": "",  # 留空 = 程序目录下 certs/server.crt
            "key": "",   # 留空 = 程序目录下 certs/server.key
        },
    },
    "mode": "blacklist",  # blacklist = 黑名单模式；whitelist = 白名单模式
    "auth": {
        "username": DEFAULT_USERNAME,
        "salt": "",
        "hash": "",
        "iterations": PBKDF2_ITERATIONS,
    },
    "secret_key": "",
    "autostart_services": True,
    # 注：URL 审计的非法明细改为「内存库 + 当日冷备」，每天 0 点自动归档成 CSV，
    # 主库不再保留历史明细，原来的 audit.retention_days 自动清理策略随之取消。
    # 全局重查询闸门：整表统计（概览、筛选下拉、采样点数、日志条数…）统一排队，
    # 避免几路统计同时抢同一个 SQLite 把页面拖死（见 server/heavy.py）
    "heavy_query": {
        "enabled": True,      # 关掉即退回旧行为（各处统计各跑各的，不再排队）
        "concurrency": 1,     # 同时允许几路重查询在跑；库大且核多时可以试 2
        "wait_seconds": 120,  # 前台请求等空位的最长时间，等不到就直接算（不再干等）
    },
    # 域名分析的 AI（OpenAI 兼容接口：DeepSeek / 通义 / Kimi / 自建 vLLM 都能填）
    "ai": {
        "enabled": False,
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "api_key": "",
        "timeout": 60,
        "batch_size": 20,    # 一次请求塞几个域名，太多容易超时也别太贵
        "auto_daily": True,  # 每天归档 URL 分析日志前，自动分析一次没分析过的域名
    },
    "monitor": {
        "enabled": True,            # 是否随服务一起启动设备监控
        "interval": 5,              # 采集轮询间隔（秒）
        "timeout": 2.0,             # 单次 SNMP 请求超时（秒）
        "retries": 1,               # 超时重试次数
        "offline_rounds": 3,        # 连续失败多少轮判定为离线
        "silence_minutes": 10,      # 同一设备同一规则的最短推送间隔（防轰炸）
        "retention_raw_days": 7,    # 5 秒原始点保留天数（现场按 30 天存到了亿级，
        "retention_min_days": 30,   # 1 分钟聚合点保留天数   全表统计要一分多钟才出结果，
        "retention_hour_days": 365, # 1 小时聚合点保留天数   曲线看分钟/小时点足够）
        "max_workers": 8,           # 采集并发线程数
        "server_interval": 5.0,     # 服务器监控：PING 探测间隔（秒）
        "server_ssh_rounds": 6,     # 服务器监控：每多少轮 PING 取一次 CPU / 内存（6 轮 ≈ 30 秒）
        "server_workers": 16,       # 服务器监控：并发探测线程数
        "secret": "",               # SNMP 口令 / 服务器口令混淆密钥（只生成一次，不轮换）
        # 钉钉 / 飞书自定义机器人的 Webhook 地址（发纯文本）
        # feishu_app_* 是「飞书自建应用机器人」的可选配置：填齐 app_id / app_secret /
        # chat_id 后，飞书通道改发彩色卡片，并给「严重」级别触发官方应用内加急。
        "webhook": {
            # 告警功能开关：关掉后所有告警 / 恢复都不往外推送（记录照常生成）
            "alert_enabled": True,
            # 告警方式二选一：webhook = 群机器人纯文本；ws = 自建应用卡片 + 长连接
            "alert_mode": "webhook",
            "dingtalk": "",
            "feishu": "",
            "feishu_app_id": "",
            "feishu_app_secret": "",
            "feishu_chat_id": "",
            "feishu_urgent_ids": "",
            # 用长连接（WebSocket）收告警卡片的按钮回调，免公网回调地址；
            # 由「告警方式」派生：选长连接模式时自动打开
            "feishu_ws_enabled": False,
            # 远程执行：允许在群里 @机器人 执行「命令模板」里的模板。
            # 默认关闭；users 是允许执行的飞书用户 id（open_id / user_id / union_id
            # 任一即可），留空表示谁都不许——群里的卡片谁都能点，一步都不能松。
            "feishu_cmd_enabled": False,
            "feishu_cmd_users": "",
        },
    },
    # 桌面启动器自己的偏好（服务端行为不受影响）
    "launcher": {
        # 关闭窗口时最小化到托盘而不是退出；托盘不可用时自动降级成直接退出
        "minimize_to_tray": True,
        # 启动时就直接进托盘、不弹主界面（服务照常拉起）；
        # 等价于命令行加 --tray，适合开机自启后常驻后台的服务器
        "start_minimized": False,
    },
    # 总览页的卡片布局：拖动 / 缩放后的位置、改过的名字、显隐、自定义卡片。
    # 存在服务端，换台电脑登录网页看到的也是同一套（base_w 是保存时的板宽，
    # 别的电脑屏幕不一样时按比例换算）。
    "home": {
        "geom": {},
        "names": {},
        "hidden": [],
        "cards": [],
        "base_w": 0,
        "updated_at": 0,
    },
    # 日志中心：按监听地址 / 端口 / 来源 IP 建立独立的 syslog 监听实例
    # （与 URL 审计那条接收链路互不影响，实例本身存在数据库的 log_listeners 表）
    "logcenter": {
        "save_root": "",         # 定时保存的根目录；留空 = 数据目录下 logs/syslog
        "retention_days": 30,    # 日志明细保留天数；0 = 不自动清理
    },
    # TFTP 服务：给交换机 / 路由器备份、下发配置文件用
    "tftp": {
        # 关掉时端口不监听；设备那侧的 tftp 命令会超时，不会影响其它功能
        "enabled": False,
        "bind_ip": "0.0.0.0",
        "port": 69,
        "allow_read": True,      # 允许设备 tftp get（只从 share 目录取）
        "allow_write": True,     # 允许设备 tftp put（备份进 backup 目录）
        # 块长上限：设备提出协商时最多认到这么大，没协商就按 RFC 的 512 走
        "max_block": 1024,
        "timeout": 5.0,          # 等回包的秒数，超时就重发
        "max_size_mb": 200,      # 单个文件大小上限
        "keep_days": 180,        # 备份保留天数，超期自动清理
    },
}


def hash_password(password: str, salt_hex: str | None = None) -> dict:
    """把明文密码转成可安全存储的结构。"""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return {
        "salt": salt.hex(),
        "hash": digest.hex(),
        "iterations": PBKDF2_ITERATIONS,
    }


def verify_password(password: str, auth: dict) -> bool:
    """校验明文密码是否匹配已存储的密码结构。"""
    if not auth or not auth.get("hash") or not auth.get("salt"):
        return False
    try:
        salt = bytes.fromhex(auth["salt"])
        iterations = int(auth.get("iterations") or PBKDF2_ITERATIONS)
    except (ValueError, TypeError):
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return secrets.compare_digest(digest.hex(), auth["hash"])


def _deep_merge(base: dict, override: dict) -> dict:
    result = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


class Config:
    """线程安全的配置对象。"""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self._data: dict = {}
        self.load()

    # ---------------------------------------------------------------- 读写
    def load(self) -> None:
        with self._lock:
            raw = {}
            if os.path.exists(self.path):
                try:
                    with open(self.path, "r", encoding="utf-8") as fp:
                        raw = json.load(fp) or {}
                except (OSError, json.JSONDecodeError):
                    raw = {}
            self._data = _deep_merge(DEFAULT_CONFIG, raw)

            changed = False
            # 老配置没有「告警方式」：勾过长连接、或配过自建应用的按长连接模式补齐，
            # 保证升级上来的机器推送行为不变（补一次后配置文件里就有这个键了）
            raw_webhook = (raw.get("monitor") or {}).get("webhook")
            if isinstance(raw_webhook, dict) and "alert_mode" not in raw_webhook:
                webhook = self._data["monitor"]["webhook"]
                webhook["alert_mode"] = (
                    "ws" if (webhook.get("feishu_ws_enabled")
                             or str(webhook.get("feishu_app_id") or "").strip())
                    else "webhook"
                )
                changed = True
            if not self._data.get("secret_key"):
                self._data["secret_key"] = secrets.token_hex(32)
                changed = True
            if not self._data["auth"].get("hash"):
                # 首次运行：写入默认账号密码
                self._data["auth"].update(hash_password(DEFAULT_PASSWORD))
                self._data["auth"]["username"] = DEFAULT_USERNAME
                changed = True
            if changed:
                self._save_locked()

    def _save_locked(self) -> None:
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fp:
            json.dump(self._data, fp, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    def save(self) -> None:
        with self._lock:
            self._save_locked()

    # ---------------------------------------------------------------- 取值
    def get(self, *keys, default=None):
        with self._lock:
            node = self._data
            for key in keys:
                if not isinstance(node, dict) or key not in node:
                    return default
                node = node[key]
            return node

    def set(self, *keys, value) -> None:
        if not keys:
            raise ValueError("至少要提供一个键")
        with self._lock:
            node = self._data
            for key in keys[:-1]:
                if not isinstance(node.get(key), dict):
                    node[key] = {}
                node = node[key]
            node[keys[-1]] = value

    def as_dict(self) -> dict:
        with self._lock:
            return json.loads(json.dumps(self._data, ensure_ascii=False))

    # ------------------------------------------------------------ 业务便捷
    @property
    def mode(self) -> str:
        mode = self.get("mode", default="blacklist")
        return "whitelist" if mode == "whitelist" else "blacklist"

    @mode.setter
    def mode(self, value: str) -> None:
        self.set("mode", value=("whitelist" if value == "whitelist" else "blacklist"))
        self.save()

    @property
    def secret_key(self) -> str:
        return self.get("secret_key", default="") or "url-audit-fallback-key"

    @property
    def monitor_secret(self) -> str:
        """监控口令的混淆密钥。

        只生成一次且不随管理员密码变更而轮换 —— 否则已经存进库里的
        SNMP community / 认证口令会全部解不开。
        """
        with self._lock:
            secret = (self._data.get("monitor") or {}).get("secret")
            if not secret:
                secret = secrets.token_hex(32)
                self._data.setdefault("monitor", {})["secret"] = secret
                self._save_locked()
            return secret

    def check_credentials(self, username: str, password: str) -> bool:
        auth = self.get("auth", default={}) or {}
        if username != auth.get("username"):
            return False
        return verify_password(password, auth)

    def rotate_secret_key(self) -> str:
        """换一个会话签名密钥，让已经登录的网页端会话立即失效。"""
        with self._lock:
            self._data["secret_key"] = secrets.token_hex(32)
            self._save_locked()
            return self._data["secret_key"]

    def set_password(self, new_password: str, new_username: str | None = None) -> None:
        with self._lock:
            salt_hex = self._data["auth"].get("salt")
            self._data["auth"].update(hash_password(new_password, salt_hex))
            if new_username:
                self._data["auth"]["username"] = new_username
            self._save_locked()
