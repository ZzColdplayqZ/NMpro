# -*- coding: utf-8 -*-
"""SQLite 数据访问：只有一张业务表 rules。

规则字段：
    id / match_type / addr / mask / start_ip / end_ip
    kind（url=外部网址，notice=内置提示页）/ url / enabled / remark
    created_at / updated_at
"""
import sqlite3
import threading
from datetime import datetime

from . import config

_lock = threading.RLock()
_conn = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    match_type  TEXT    NOT NULL,
    addr        TEXT    NOT NULL DEFAULT '',
    mask        INTEGER NOT NULL DEFAULT 32,
    start_ip    TEXT    NOT NULL DEFAULT '',
    end_ip      TEXT    NOT NULL DEFAULT '',
    kind        TEXT    NOT NULL DEFAULT 'url',
    url         TEXT    NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    remark      TEXT    NOT NULL DEFAULT '',
    created_at  TEXT    NOT NULL DEFAULT '',
    updated_at  TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_rules_enabled ON rules(enabled);
"""

FIELDS = ("match_type", "addr", "mask", "start_ip", "end_ip",
          "kind", "url", "enabled", "remark")


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def connect():
    global _conn
    with _lock:
        if _conn is None:
            _conn = sqlite3.connect(config.db_path(), check_same_thread=False)
            _conn.row_factory = sqlite3.Row
            _conn.execute("PRAGMA journal_mode=WAL")
            _conn.execute("PRAGMA synchronous=NORMAL")
            _conn.executescript(SCHEMA)
            _conn.commit()
        return _conn


def close():
    global _conn
    with _lock:
        if _conn is not None:
            try:
                _conn.close()
            finally:
                _conn = None


def _rows(sql, params=()):
    with _lock:
        cur = connect().execute(sql, params)
        return [dict(row) for row in cur.fetchall()]


def list_rules(enabled_only=False):
    sql = "SELECT * FROM rules"
    if enabled_only:
        sql += " WHERE enabled = 1"
    sql += " ORDER BY id ASC"
    return _rows(sql)


def get_rule(rule_id):
    rows = _rows("SELECT * FROM rules WHERE id = ?", (rule_id,))
    return rows[0] if rows else None


def _payload_of(rule_id):
    rule = get_rule(rule_id)
    if rule is None:
        return None
    rule["enabled"] = int(rule.get("enabled") or 0)
    return rule


def add_rule(fields):
    data = {key: fields.get(key) for key in FIELDS}
    data["enabled"] = 1 if data.get("enabled") in (1, "1", True, "true", "on") else 0
    data["mask"] = int(data.get("mask") or 32)
    now = _now()
    with _lock:
        conn = connect()
        cur = conn.execute(
            "INSERT INTO rules (match_type, addr, mask, start_ip, end_ip, kind, url,"
            " enabled, remark, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (data["match_type"], data["addr"], data["mask"], data["start_ip"],
             data["end_ip"], data["kind"], data["url"], data["enabled"],
             data["remark"] or "", now, now))
        conn.commit()
        return _payload_of(cur.lastrowid)


def update_rule(rule_id, fields):
    data = {key: fields.get(key) for key in FIELDS}
    data["enabled"] = 1 if data.get("enabled") in (1, "1", True, "true", "on") else 0
    data["mask"] = int(data.get("mask") or 32)
    with _lock:
        conn = connect()
        conn.execute(
            "UPDATE rules SET match_type=?, addr=?, mask=?, start_ip=?, end_ip=?,"
            " kind=?, url=?, enabled=?, remark=?, updated_at=? WHERE id=?",
            (data["match_type"], data["addr"], data["mask"], data["start_ip"],
             data["end_ip"], data["kind"], data["url"], data["enabled"],
             data["remark"] or "", _now(), rule_id))
        conn.commit()
        return _payload_of(rule_id)


def set_enabled(rule_id, enabled):
    with _lock:
        conn = connect()
        conn.execute("UPDATE rules SET enabled=?, updated_at=? WHERE id=?",
                     (1 if enabled else 0, _now(), rule_id))
        conn.commit()
        return _payload_of(rule_id)


def delete_rule(rule_id):
    with _lock:
        conn = connect()
        cur = conn.execute("DELETE FROM rules WHERE id=?", (rule_id,))
        conn.commit()
        return cur.rowcount > 0


def count_rules():
    with _lock:
        cur = connect().execute("SELECT COUNT(*) AS n, SUM(enabled) AS e FROM rules")
        row = cur.fetchone()
        return int(row["n"] or 0), int(row["e"] or 0)


def replace_all(rules):
    """整体覆盖：导入 JSON 时用。返回写入条数。"""
    now = _now()
    with _lock:
        conn = connect()
        conn.execute("DELETE FROM rules")
        for item in rules:
            conn.execute(
                "INSERT INTO rules (match_type, addr, mask, start_ip, end_ip, kind,"
                " url, enabled, remark, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (item.get("match_type"), item.get("addr") or "", int(item.get("mask") or 32),
                 item.get("start_ip") or "", item.get("end_ip") or "",
                 item.get("kind") or "url", item.get("url") or "",
                 1 if item.get("enabled", 1) else 0, item.get("remark") or "",
                 item.get("created_at") or now, now))
        conn.commit()
        return len(rules)
