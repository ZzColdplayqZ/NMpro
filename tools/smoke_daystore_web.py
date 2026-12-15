"""当日库（内存 + 冷备）改造后的端到端烟雾测试：起一个临时实例，走真实 HTTP 接口。

    python tools/smoke_daystore_web.py

全程在临时目录里跑，不碰源码下的 data\\，也不碰现场库。
"""
from __future__ import annotations

import http.cookiejar
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from server.service import ServiceManager  # noqa: E402

PASS, FAIL = [], []


def check(name: str, cond: bool, detail: str = "") -> None:
    (PASS if cond else FAIL).append(name)
    print("%s %s%s" % ("[ok]" if cond else "[FAIL]", name,
                       (" -> " + detail) if detail and not cond else ""))


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def rows(db, n, users=4):
    out = []
    now = int(time.time())
    for i in range(n):
        record = {
            "src_ip": "10.1.0.%d" % (i % 5 + 1),
            "src_mac": "aa:bb:cc:dd:ee:%02x" % (i % 100),
            "domain": "web%d.example.org" % (i % 3),
            "url": "http://web%d.example.org/a/%d" % (i % 3, i % 10),
            "application": "HTTP",
            "protocol": "TCP",
            "action": "deny",
            "url_category": "gamble",
            "policy_name": "p1",
            "user_name": "u%d" % (i % users),
            "dst_ip": "2.2.2.2",
            "dst_port": "80",
            "visit_ts": now + i,
            "received_ts": now + i,
            "syslog_host": "fw-test",
            "raw": "raw-line-" + ("y" * 500),
        }
        out.append(db.row_from_record(record, "r1", "block", "10.1.0.9"))
    return out


class Client:
    def __init__(self, port: int):
        self.base = "http://127.0.0.1:%d" % port
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, path: str, payload=None, raw=False):
        url = self.base + path
        data = None
        headers = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers)
        with self.opener.open(req, timeout=30) as resp:
            body = resp.read()
            if raw:
                return resp.status, body
            return resp.status, json.loads(body.decode("utf-8"))

    def get(self, path: str):
        """GET 一个页面/文件，返回 (状态码, 文本, 响应头)。"""
        with self.opener.open(self.base + path, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)


def main() -> int:
    data_dir = tempfile.mkdtemp(prefix="daystore-smoke-")
    port = free_port()
    svc = None
    try:
        svc = ServiceManager(BASE, data_dir)
        svc.config.set("web", "bind_ip", value="127.0.0.1")
        svc.config.set("web", "port", value=port)
        svc.config.save()
        svc._start_web()
        time.sleep(0.8)

        client = Client(port)
        status, body = client.call("/api/auth/login", {"username": "admin", "password": "admin123"})
        check("登录", status == 200 and body.get("ok") is True, str(body))

        # 页面本身也要能打开：现场常见「只换了 exe、忘了 _internal\web」
        status, html, _ = client.get("/")
        check("首页 HTML 可访问", status == 200 and "<title>" in html.lower(), "status=%s" % status)
        check("首页是改版后的前端", 'id="ov-day"' in html)

        # 未登录时接口必须拒绝，别把数据接口裸奔出去
        anon = Client(port)
        try:
            anon_status, _text, _ = anon.get("/api/overview?page=1")
            check("未登录被拒", False, "status=%s" % anon_status)
        except urllib.error.HTTPError as exc:
            check("未登录被拒", exc.code in (401, 403), "status=%s" % exc.code)

        check("写入前当日为空", svc.db.query_records({}, 1, 10)["total"] == 0)
        svc.db.insert_records(rows(svc.db, 200))
        check("写入 200 条", svc.db.query_records({}, 1, 10)["total"] == 200)

        status, body = client.call("/api/overview?page=1&page_size=10")
        data = (body or {}).get("data") or {}
        check("用户汇总接口", status == 200 and data.get("total") == 4,
              "total=%s" % data.get("total"))
        check("用户汇总带姓名列", all("name" in item for item in data.get("items") or []))

        status, body = client.call("/api/overview?page=1&page_size=10&user_name=u1")
        check("用户汇总支持用户名筛选",
              ((body or {}).get("data") or {}).get("total") == 1,
              str((body or {}).get("data"))[:120])
        # 日期参数不再生效：传去年的区间也照样只统计当天
        status, body = client.call("/api/overview?page=1&page_size=10&start=2020-01-01&end=2020-01-02")
        check("日期参数被忽略（仍看当天）",
              ((body or {}).get("data") or {}).get("total") == 4,
              str((body or {}).get("data"))[:120])

        status, body = client.call("/api/records?page=1&page_size=5")
        data = (body or {}).get("data") or {}
        check("访问明细接口", status == 200 and data.get("total") == 200, str(body)[:120])
        check("明细带访问时间", bool((data.get("items") or [{}])[0].get("visit_time")))

        status, body = client.call("/api/records/1/raw")
        record = (body or {}).get("record") or {}
        check("详情从冷备补 raw", record.get("raw", "").startswith("raw-line-"),
              str(record.get("raw"))[:40])

        status, body = client.call("/api/filters/options")
        check("下拉候选", status == 200 and len(body.get("users") or []) == 4, str(body)[:120])
        # 排行榜按二级域名合并：web0/1/2.example.org 都算 example.org
        check("域名 TOP", len(body.get("top_domains") or []) == 1,
              str(body.get("top_domains"))[:120])

        status, body = client.call("/api/status")
        day = (body.get("status") or {}).get("day_store") or {}
        check("状态含当日库", status == 200 and day.get("rows") == 200, str(day))
        check("当日库无冷备错误", not day.get("disk_error"), str(day.get("disk_error")))

        status, blob = client.call("/api/export.csv", raw=True)
        text = blob.decode("utf-8-sig", "replace")
        check("导出 CSV 行数", status == 200 and text.count("\n") >= 200,
              "行数 %d" % text.count("\n"))

        status, _csv, headers = client.get("/api/export.csv")
        disposition = headers.get("Content-Disposition") or ""
        check("导出带下载文件名", status == 200 and "attachment" in disposition.lower(),
              disposition)

        status, body = client.call("/api/home")
        check("首页总览", status == 200 and body.get("ok") is True, str(body)[:150])

        # 实时性：新写入 2 秒内应反映到用户汇总（缓存 TTL=2s）
        svc.db.insert_records(rows(svc.db, 40, users=6))
        time.sleep(2.6)
        status, body = client.call("/api/overview?page=1&page_size=10")
        total = ((body or {}).get("data") or {}).get("total")
        check("新增数据实时可见", total == 6, "total=%s" % total)

        # 冷备落地 + 关闭后重启恢复
        svc.db.current_day().flush()
        check("冷备已落盘", os.path.isfile(svc.db._day_db_path()))
    finally:
        if svc is not None:
            try:
                svc.shutdown()
            except Exception as exc:  # noqa: BLE001
                print("shutdown 异常：%r" % exc)
        time.sleep(0.5)
        shutil.rmtree(data_dir, ignore_errors=True)

    print("\n通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        print("失败：" + "，".join(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
