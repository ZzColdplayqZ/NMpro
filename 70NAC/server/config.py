# -*- coding: utf-8 -*-
"""服务端配置：数据目录定位 + config.json 读写。

配置项很少，全部即时生效：管理端改完立刻落盘，不需要重启。
"""
import json
import os
import sys

APP_NAME = "70NAC"
DEFAULT_PORT = 7080  # 避开 NMpro 的 8080

DEFAULT_CONFIG = {
    "version": "1.0.0",
    "web": {
        "host": "0.0.0.0",
        "port": DEFAULT_PORT,
    },
    # 来源 IP 没命中任何规则时怎么办
    #   url    -> 打开下面 default_url
    #   notice -> 显示内置提示页
    #   none   -> 客户端只显示空白 + 刷新按钮
    "default_policy": {
        "mode": "notice",
        "url": "",
    },
    # 内置提示页（只有一份，内容可改）
    "notice": {
        "title": "70NAC 访问提示",
        "body": "本设备暂未开通访问权限，请联系管理员。",
    },
}

_config_cache = {"path": None, "data": None}


def app_dir():
    """程序所在目录：打包成 exe 后是 exe 所在目录，源码运行是项目根目录。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    # server/config.py -> 上一级就是项目根
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def data_dir():
    path = os.path.join(app_dir(), "data")
    os.makedirs(path, exist_ok=True)
    return path


def config_path():
    return os.path.join(data_dir(), "config.json")


def db_path():
    return os.path.join(data_dir(), "nac.db")


def _deep_merge(base, extra):
    out = dict(base)
    for key, value in (extra or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config():
    """读配置，缺项用默认值补齐；文件不存在时自动创建。"""
    path = config_path()
    if _config_cache["data"] is not None and _config_cache["path"] == path:
        return _config_cache["data"]

    data = dict(DEFAULT_CONFIG)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = _deep_merge(DEFAULT_CONFIG, json.load(fh))
        except (OSError, ValueError):
            data = dict(DEFAULT_CONFIG)
    else:
        save_config(data)

    _config_cache["path"] = path
    _config_cache["data"] = data
    return data


def save_config(data):
    path = config_path()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    _config_cache["path"] = path
    _config_cache["data"] = data
    return data


def update_config(patch):
    """局部更新配置并立即落盘。"""
    data = _deep_merge(load_config(), patch)
    return save_config(data)


def web_bind():
    cfg = load_config().get("web") or {}
    host = cfg.get("host") or "0.0.0.0"
    try:
        port = int(cfg.get("port") or DEFAULT_PORT)
    except (TypeError, ValueError):
        port = DEFAULT_PORT
    if not (1 <= port <= 65535):
        port = DEFAULT_PORT
    return host, port


def notice_payload():
    """内置提示页内容，/api/resolve 和预览都用它。"""
    notice = load_config().get("notice") or {}
    return {
        "title": notice.get("title") or DEFAULT_CONFIG["notice"]["title"],
        "body": notice.get("body") or DEFAULT_CONFIG["notice"]["body"],
    }
