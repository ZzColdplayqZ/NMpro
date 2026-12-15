#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
H3C portal 凭据有效性与失败页 验证工具

*** 会真的把本机下线（logoff），再立刻重新认证。***
仅在你能够承受几秒钟断网时运行。

  --phase auth : logoff -> 用正确凭据认证      （验证凭据是否有效）
  --phase fail : logoff -> 错误密码认证 -> 正确凭据认证（抓失败页并恢复在线）

用法:
  py -3 portal_verify.py --server https://10.20.0.1/portal/ --user test01 --password test01 --phase auth --yes
"""

import argparse
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")

ONLINE_MARKS = ("用户在线", "您现在处于在线状态", 'value="Logoff"')
LOGIN_MARKS = ('name="PtUser"', 'id="PtUser"', 'value="Logon"')

HINT_PATTERNS = [
    r'<div[^>]*id=["\']tip["\'][^>]*>(.*?)</div>',
    r'<p[^>]*class=["\'](?:explain|tip|error)["\'][^>]*>(.*?)</p>',
    r'alert\(\s*["\']([^"\']{2,120})["\']\s*\)',
]
HINT_KEYWORDS = ("错误", "失败", "不正确", "不存在", "锁定", "次数", "超时",
                 "请输入", "已在线", "已登录", "无此", "拒绝", "请联系")


def decode(raw: bytes) -> str:
    for enc in ("utf-8", "gb18030", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def strip_tags(s: str) -> str:
    s = re.sub(r"<[^>]+>", "", s)
    s = s.replace("&nbsp;", " ").replace("&copy;", "©")
    return " ".join(s.split())


def classify(text: str) -> str:
    if any(m in text for m in ONLINE_MARKS):
        return "ONLINE"
    if any(m in text for m in LOGIN_MARKS):
        return "LOGIN"
    return "OTHER"


def extract_hints(text: str):
    out = []
    for pat in HINT_PATTERNS:
        for m in re.findall(pat, text, re.S | re.I):
            t = strip_tags(m)
            if t and t not in out:
                out.append(t)
    for line in re.split(r"[\r\n]+", strip_tags(text)):
        if any(k in line for k in HINT_KEYWORDS) and 2 <= len(line) <= 140:
            if line not in out:
                out.append(line)
    return out[:8]


class Portal:
    def __init__(self, server, timeout=10):
        self.server = server.rstrip("/") + "/"
        self.logon = urllib.parse.urljoin(self.server, "logon.cgi")
        self.timeout = timeout
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
        try:
            self.ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
        except ssl.SSLError:
            pass
        if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
            self.ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
        self.secrets = []

    def mask(self, s: str) -> str:
        for sec in self.secrets:
            if sec:
                s = s.replace(sec, "****")
        return s

    def request(self, url, data=None):
        headers = {
            "User-Agent": UA,
            "Accept": "*/*",
            "Connection": "close",
            "Referer": self.server,
            "Origin": self.server.rstrip("/"),
        }
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data, encoding="utf-8").encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=body, headers=headers)
        t0 = time.time()
        err = None
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                raw, status, hdrs = r.read(), r.status, r.headers
        except urllib.error.HTTPError as e:
            raw, status, hdrs, err = e.read(), e.code, e.headers, "HTTPError"
        except Exception as e:  # URLError / timeout / ssl
            raw, status, hdrs, err = b"", None, {}, repr(e)
        ms = int((time.time() - t0) * 1000)
        text = decode(raw)
        return {
            "url": url,
            "method": "POST" if body is not None else "GET",
            "headers": headers,
            "body": body,
            "status": status,
            "resp_headers": dict(hdrs),
            "text": text,
            "size": len(raw),
            "ms": ms,
            "err": err,
            "kind": classify(text) if text else "NO_BODY",
            "hints": extract_hints(text) if text else [],
        }

    def dump(self, rec) -> str:
        L = []
        L.append("%s %s" % (rec["method"], rec["url"]))
        L.append("--- 请求头 ---")
        for k, v in rec["headers"].items():
            L.append("%s: %s" % (k, self.mask(v)))
        if rec["body"]:
            L.append("--- 请求体 ---")
            L.append(self.mask(decode(rec["body"])))
        L.append("--- 响应 %s (耗时 %dms, %d 字节) ---" % (
            rec["status"] if rec["status"] is not None else "失败", rec["ms"], rec["size"]))
        for k, v in rec["resp_headers"].items():
            L.append("%s: %s" % (k, v))
        if rec["err"]:
            L.append("--- 错误 ---")
            L.append(rec["err"])
        L.append("--- 判定 ---")
        L.append(rec["kind"])
        if rec["hints"]:
            L.append("--- 页面提示 ---")
            L.extend(self.mask(h) for h in rec["hints"])
        L.append("--- 响应体 ---")
        L.append(self.mask(rec["text"]))
        return "\n".join(L)


def net_check(host="www.baidu.com", port=443, timeout=6):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, int((time.time() - t0) * 1000), ""
    except Exception as e:
        return False, int((time.time() - t0) * 1000), repr(e)


def main():
    ap = argparse.ArgumentParser(description="H3C portal 凭据验证（会短暂断网）")
    ap.add_argument("--server", default="https://10.20.0.1/portal/")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--wrong", default="zz_wrong_pwd_zz")
    ap.add_argument("--phase", choices=["auth", "fail", "both"], default="auth")
    ap.add_argument("--out", default=None)
    ap.add_argument("--yes", action="store_true", help="确认执行（不做交互确认）")
    args = ap.parse_args()

    if not args.yes:
        print("拒绝执行：这是会把本机下线的操作，请加 --yes 明确确认。")
        return 2

    p = Portal(args.server)
    p.secrets = [args.password, args.wrong]

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = args.out or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                      "portal_probe_out", ts + "_verify")
    os.makedirs(outdir, exist_ok=True)

    summary = []
    steps = []

    def save(name, rec):
        with open(os.path.join(outdir, name), "w", encoding="utf-8") as f:
            f.write(p.dump(rec))
        steps.append((name, rec))

    def note(s):
        print(s)
        summary.append(s)

    note("输出目录: %s" % outdir)
    note("阶段: %s   账号: %s   服务器: %s" % (args.phase, args.user, p.server))

    # 0) 基线
    base = p.request(p.server)
    save("00_base_before.txt", base)
    note("[基线] GET /portal/ -> %s  判定=%s" % (base["status"], base["kind"]))
    ok, ms, err = net_check()
    note("[联网] 提交前 internet=%s (%dms) %s" % (ok, ms, err))

    def do_logon(tag, pwd, filename):
        rec = p.request(p.logon, {"PtUser": args.user, "PtPwd": pwd, "PtButton": "Logon"})
        save(filename, rec)
        note("[%s] HTTP=%s 判定=%s 耗时=%dms 大小=%d" % (tag, rec["status"], rec["kind"], rec["ms"], rec["size"]))
        for h in rec["hints"]:
            note("         提示: %s" % h)
        if rec["err"]:
            note("         错误: %s" % rec["err"])
        return rec

    def do_logoff():
        rec = p.request(p.logon, {"PtButton": "Logoff"})
        save("02_logoff.txt", rec)
        note("[下线] HTTP=%s 判定=%s 耗时=%dms" % (rec["status"], rec["kind"], rec["ms"]))
        return rec

    # 1) 下线
    do_logoff()
    time.sleep(0.4)
    ok, ms, err = net_check(timeout=4)
    note("[联网] 下线后 internet=%s (%dms) %s" % (ok, ms, err))

    # 2) 失败页（仅 fail / both）
    fail_rec = None
    if args.phase in ("fail", "both"):
        fail_rec = do_logon("错误密码", args.wrong, "03_login_wrong.txt")
        time.sleep(0.3)

    # 3) 正确凭据
    ok_rec = do_logon("正确凭据", args.password, "04_login_correct.txt")

    # 4) 若失败，等 2 秒重试一次
    if ok_rec["kind"] != "ONLINE":
        note("[重试] 首次未回到在线页，2 秒后再试一次")
        time.sleep(2)
        ok_rec2 = do_logon("正确凭据(重试)", args.password, "05_login_correct_retry.txt")
        if ok_rec2["kind"] == "ONLINE":
            ok_rec = ok_rec2

    time.sleep(0.5)
    ok, ms, err = net_check()
    note("[联网] 重新认证后 internet=%s (%dms) %s" % (ok, ms, err))

    # 5) 结论
    note("")
    note("== 结论 ==")
    if fail_rec is not None:
        note("错误密码 -> %s（%s）" % (fail_rec["kind"], "防火墙确实校验了凭据" if fail_rec["kind"] != "ONLINE" else "未校验凭据（该 IP 其实仍在线？）"))
    if ok_rec["kind"] == "ONLINE":
        note("正确凭据 -> ONLINE  =>  %s / %s 有效" % (args.user, args.password))
    else:
        note("正确凭据 -> %s  =>  ！！！凭据无效或防火墙拒绝，本机可能处于断网状态 ！！！" % ok_rec["kind"])
    note("本机当前联网: %s" % ("正常" if ok else "异常(%s)" % err))

    with open(os.path.join(outdir, "99_verify_summary.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(summary) + "\n")
    print("\n完成。详见 " + outdir)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
