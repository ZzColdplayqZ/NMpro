"""配置落盘：黑白名单、跳过名单与姓名映射。

配置放在程序目录下的 ``data/config.json``；程序目录不可写时退回
``%APPDATA%\\UrlAnalyzer\\config.json``（例如装进 Program Files 的情况）。
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from .skip import SKIP_TYPES

DEFAULT_CONFIG = {
    "mode": "black", "blacklist": [], "whitelist": [], "skip": [], "names": {},
}
_cache_dir: Path | None = None


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _writable(folder: Path) -> bool:
    try:
        folder.mkdir(parents=True, exist_ok=True)
        probe = folder / ".write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def data_dir() -> Path:
    global _cache_dir
    if _cache_dir is not None:
        return _cache_dir
    candidate = app_dir() / "data"
    if _writable(candidate):
        _cache_dir = candidate
    else:
        fallback = Path(os.environ.get("APPDATA", str(Path.home()))) / "UrlAnalyzer"
        fallback.mkdir(parents=True, exist_ok=True)
        _cache_dir = fallback
    return _cache_dir


def config_path() -> Path:
    return data_dir() / "config.json"


def load_config() -> dict:
    config = dict(DEFAULT_CONFIG)
    config["blacklist"] = []
    config["whitelist"] = []
    config["skip"] = []
    config["names"] = {}
    path = config_path()
    if not path.exists():
        return config
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return config
    if isinstance(raw, dict):
        mode = str(raw.get("mode", "")).strip().lower()
        if mode in ("black", "white"):
            config["mode"] = mode
        for key in ("blacklist", "whitelist"):
            items = raw.get(key)
            if isinstance(items, list):
                config[key] = [str(x).strip() for x in items if str(x).strip()]
        skip = raw.get("skip")
        if isinstance(skip, list):
            entries: list[dict] = []
            for item in skip:
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("type", "")).strip().lower()
                value = str(item.get("value", "")).strip()
                if kind in SKIP_TYPES and value:
                    entries.append({
                        "type": kind,
                        "value": value,
                        "note": str(item.get("note", "")).strip(),
                        "enabled": item.get("enabled", True)
                        not in (False, 0, "0", "false", "no", "off"),
                    })
            config["skip"] = entries
        names = raw.get("names")
        if isinstance(names, dict):
            config["names"] = {
                str(k).strip().lower(): str(v).strip()
                for k, v in names.items() if str(k).strip()
            }
    return config


def save_config(config: dict) -> None:
    path = config_path()
    payload = {
        "mode": config.get("mode", "black"),
        "blacklist": config.get("blacklist", []),
        "whitelist": config.get("whitelist", []),
        "skip": [
            {
                "type": entry.get("type", ""),
                "value": entry.get("value", ""),
                "note": entry.get("note", ""),
                "enabled": bool(entry.get("enabled", True)),
            }
            for entry in config.get("skip", []) if isinstance(entry, dict)
        ],
        "names": config.get("names", {}),
    }
    tmp = path.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    os.replace(tmp, path)
