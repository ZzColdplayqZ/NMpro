"""把某一天的非法记录聚合成 CSV 留档。

规则（2026-11 改版）：同一用户的相同 URL 只保留一行，时间取**第一次访问**，
末尾附访问次数。用户名为空时退化成「源 IP + URL」。

列顺序沿用「访问明细」导出的 16 列 + 访问次数，方便和旧导出的表格对齐。
"""
from __future__ import annotations

import csv
import os
import sqlite3

from .daystore import CSV_HEADER
from .parser import format_ts

GROUP_SQL = (
    "CASE WHEN user_name <> '' THEN 'u:' || user_name ELSE 'i:' || src_ip END"
)

SELECT_SQL = f"""
SELECT MIN(visit_ts) AS first_ts,
       user_name, src_ip, src_mac, domain, url, application, protocol, action,
       url_category, policy_name, matched_rule, report_mode,
       syslog_host, sender_ip, received_ts,
       COUNT(*) AS cnt
FROM illegal_records
GROUP BY {GROUP_SQL}, url
ORDER BY first_ts
"""


def csv_path(out_dir: str, day: str) -> str:
    return os.path.join(out_dir, "illegal_url_%s.csv" % day)


def archive(disk_path: str, day: str, out_dir: str, name_map=None, logger=None) -> dict:
    """从当日磁盘库生成 CSV。返回 ``{'ok': bool, 'path':.., 'rows':.., 'error':..}``。"""
    if not day:
        return {"ok": False, "error": "缺少日期"}
    if not os.path.isfile(disk_path):
        return {"ok": False, "error": "当日冷备文件不存在：%s" % disk_path}
    os.makedirs(out_dir, exist_ok=True)
    target = csv_path(out_dir, day)
    partial = target + ".tmp"

    names = name_map or {}
    rows = 0
    try:
        conn = sqlite3.connect(disk_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.execute(SELECT_SQL)
        except sqlite3.Error:
            conn.close()
            raise
    except sqlite3.Error as exc:
        return {"ok": False, "error": "读取冷备失败：%s" % exc}

    try:
        with open(partial, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(CSV_HEADER)
            for row in cursor:
                user = row["user_name"] or ""
                writer.writerow([
                    format_ts(row["first_ts"]),
                    user,
                    names.get(str(user).strip().lower(), ""),
                    row["src_ip"],
                    row["src_mac"],
                    row["domain"],
                    row["url"],
                    row["application"],
                    row["protocol"],
                    row["action"],
                    row["url_category"],
                    row["policy_name"],
                    row["matched_rule"],
                    row["report_mode"],
                    row["syslog_host"] or row["sender_ip"],
                    format_ts(row["received_ts"]),
                    row["cnt"],
                ])
                rows += 1
        conn.close()
        os.replace(partial, target)
    except (OSError, sqlite3.Error) as exc:
        try:
            conn.close()
        except Exception:
            pass
        try:
            if os.path.isfile(partial):
                os.remove(partial)
        except OSError:
            pass
        return {"ok": False, "error": "写 CSV 失败：%s" % exc}

    if logger:
        try:
            logger("已生成每日非法 URL 文件：%s（%d 行）" % (target, rows))
        except Exception:
            pass
    return {"ok": True, "path": target, "rows": rows}
