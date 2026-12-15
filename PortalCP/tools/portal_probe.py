#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""H3C Portal 认证探针（零风险）

只做三件事：GET 认证页并原样存档 -> 解析出登录表单/候选请求 -> 用真实账号提交一次并原样存档。
不写注册表、不碰登录界面；密码不进任何文件或日志（一律 ****）；默认只提交一次，提交前要你确认。

用法：
  py portal_probe.py --server https://10.20.0.1/portal/ --user zhangsan --stage inspect   # 只看协议，不提交
  py portal_probe.py --server https://10.20.0.1/portal/ --user zhangsan                   # 看协议 + 真提交一次
  py portal_probe.py --server https://10.20.0.1/portal/ --user zhangsan \
      --endpoint https://10.20.0.1/portal/login --user-field userName --pass-field passwd # 手工指定接口

输出目录：脚本同级 portal_probe_out/<时间戳>/  —— 把这个目录整个发我。
"""
import argparse, getpass, http.cookiejar, json, os, re, ssl, sys, time
import urllib.error, urllib.parse, urllib.request
from datetime import datetime
from html.parser import HTMLParser

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")
USER_PAT = re.compile(r"user|account|login|acct", re.I)
PASS_PAT = re.compile(r"pass|pwd|secret", re.I)
TOKEN_PAT = re.compile(r"ver|random|token|nonce|salt|session", re.I)
URL_PAT = re.compile(r"""['"]([^'"\s<>]{0,160}?(?:portal|login|auth|logout)[^'"\s<>]{0,160}?)['"]""", re.I)

OUT = None
SECRETS = []
LOG = []
JAR = http.cookiejar.CookieJar()


def note(msg, echo=True):
    LOG.append(msg)
    if echo:
        print(msg)


def mask(text):
    text = "" if text is None else str(text)
    for s in SECRETS:
        if s:
            text = text.replace(s, "****")
    return text


def decode(raw):
    for enc in ("utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1", "replace")


def save(name, text):
    path = os.path.join(OUT, name)
    os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(name) else None
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(mask(text))
    return path


# ------------------------------------------------------------------- HTTP

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_opener(insecure=True):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    except ssl.SSLError:
        pass
    if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return urllib.request.build_opener(
        NoRedirect(), urllib.request.HTTPCookieProcessor(JAR),
        urllib.request.HTTPSHandler(context=ctx))


def http(opener, method, url, data=None, headers=None, timeout=8, follow_get=True):
    hdrs = {"User-Agent": UA, "Accept": "*/*", "Connection": "close"}
    hdrs.update(headers or {})
    dump = ["%s %s" % (method, url), "--- 请求头 ---"]
    dump += ["%s: %s" % (k, v) for k, v in hdrs.items()]
    if data:
        dump += ["--- 请求体 ---", mask(decode(data))]
    note("[请求] %s %s" % (method, url))
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        resp = opener.open(req, timeout=timeout)
        code, hh, body = resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        code, hh, body = e.code, dict(e.headers), e.read()
    except Exception as e:
        note("[失败] %s -> %s" % (url, e))
        return None, {}, b"", "\n".join(dump + ["--- 异常 ---", str(e)])
    dump += ["--- 响应 %s ---" % code]
    dump += ["%s: %s" % (k, v) for k, v in hh.items()]
    dump += ["--- 响应体 (%d 字节) ---" % len(body), decode(body)]
    note("[响应] %s %s  %d 字节" % (code, hh.get("Content-Type", ""), len(body)))
    if follow_get and method == "GET" and code in (301, 302, 303, 307, 308) and hh.get("Location"):
        nxt = urllib.parse.urljoin(url, hh["Location"])
        note("[跳转] -> %s" % nxt)
        c2, h2, b2, d2 = http(opener, "GET", nxt, headers=headers, timeout=timeout)
        return c2, h2, b2, "\n".join([dump, "=== 跟随跳转 ===", d2])
    return code, hh, body, "\n".join(dump)


# ------------------------------------------------------------------- 解析

class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self.js_src, self.js_inline, self.hidden = [], [], [], []
        self._form, self._script, self._buf = None, False, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(),
                          "id": a.get("id", ""), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input":
            item = {"name": a.get("name", ""), "type": (a.get("type") or "text").lower(),
                    "value": a.get("value", "")}
            if item["type"] == "hidden":
                self.hidden.append(item)
            (self._form["inputs"] if self._form else self.hidden).append(item)
        elif tag == "button" and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""),
                                         "type": (a.get("type") or "submit").lower(),
                                         "value": a.get("value", "")})
        elif tag == "script":
            self._script, self._buf = True, []
            if a.get("src"):
                self.js_src.append(a["src"])
        elif tag in ("iframe", "frame") and a.get("src"):
            self.js_src.append(a["src"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._script = False
            self.js_inline.append("".join(self._buf))

    def handle_data(self, data):
        if self._script:
            self._buf.append(data)


def analyse(base_url, html_text, args):
    p = Parser()
    p.feed(html_text)
    lines = ["== 表单 =="]
    for i, f in enumerate(p.forms):
        lines.append("#%d %s %s" % (i + 1, f["method"], f["action"] or "(当前页)"))
        for it in f["inputs"]:
            lines.append("    name=%-18s type=%-10s value=%s" % (it["name"] or "(无名)", it["type"], it["value"]))
    lines.append("\n== 页面隐藏域 ==")
    lines += ["    %s = %s" % (h["name"], h["value"]) for h in p.hidden] or ["    (无)"]
    lines.append("\n== 引用的脚本 ==")
    lines += ["    %s" % s for s in p.js_src] or ["    (无)"]
    js_text = "\n".join(p.js_inline)
    urls = sorted(set(URL_PAT.findall(html_text) + URL_PAT.findall(js_text)))
    lines.append("\n== 页面/JS 里出现的疑似接口 ==")
    lines += ["    %s" % u for u in urls] or ["    (无)"]
    lines.append("\n== 内联 JS（前 4000 字，含 client 端编码逻辑就在这段里） ==")
    lines.append(js_text[:4000])
    save("02_analysis.txt", "\n".join(lines))
    # 页面状态提示
    for kw in ("注销", "logout", "已经在线", "已认证", "在线时长"):
        if kw in html_text:
            note("[提示] 页面里出现关键字「%s」，可能未认证/已认证页面结构不一样" % kw)
    return p


def build_candidates(base_url, p, user, password, args):
    cands = []
    for i, f in enumerate(p.forms):
        names = [x["name"] for x in f["inputs"] if x["name"]]
        if not any(PASS_PAT.search(n) for n in names):
            continue
        params = []
        for x in f["inputs"]:
            n = x["name"]
            if not n:
                continue
            if PASS_PAT.search(n):
                params.append((n, password))
            elif USER_PAT.search(n) and not TOKEN_PAT.search(n):
                params.append((n, user))
            else:
                params.append((n, x.get("value", "")))
        uf = next((n for n in names if PASS_PAT.search(n)), None)
        cands.append({"name": "页面表单 #%d" % (i + 1), "method": f["method"],
                      "url": urllib.parse.urljoin(base_url, f["action"] or ""), "params": params,
                      "pass_field": uf})
    if args.endpoint:
        uf = args.user_field or "userName"
        pf = args.pass_field or "passwd"
        cands.insert(0, {"name": "命令行指定", "method": args.method.upper(), "url": args.endpoint,
                         "params": [(uf, user), (pf, password)], "pass_field": pf})
    for guess in ("/login", "/portal/login", "/portal.cgi", "/login.cgi"):
        cands.append({"name": "猜测 %s" % guess, "method": "POST",
                      "url": urllib.parse.urljoin(base_url, guess),
                      "params": [("userName", user), ("passwd", password)], "pass_field": "passwd"})
    return cands


def show(cands):
    out = []
    for i, c in enumerate(cands):
        body = urllib.parse.urlencode([(k, mask(v)) for k, v in c["params"]], encoding="utf-8")
        curl = ("curl -k -X %s '%s' -H 'Content-Type: application/x-www-form-urlencoded' "
                "-H 'Referer: %s' --data '%s'") % (c["method"], c["url"], reload_base, body)
        out.append("#%d  %s\n    参数: %s\n    %s\n" % (
            i + 1, c["name"], json.dumps([(k, mask(v)) for k, v in c["params"]], ensure_ascii=False), curl))
    save("03_candidates.txt", "\n".join(out))
    print("\n".join(x.splitlines()[0] for x in out))


reload_base = ""


# ------------------------------------------------------------------- main

def main():
    global OUT, reload_base
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True, help="认证页地址，如 https://10.20.0.1/portal/")
    ap.add_argument("--user", required=True, help="网络认证账号")
    ap.add_argument("--password", default=None, help="网络认证密码（不传则交互输入）")
    ap.add_argument("--stage", choices=["inspect", "login", "all"], default="all")
    ap.add_argument("--candidate", type=int, default=1, help="提交第几个候选，默认 1")
    ap.add_argument("--endpoint", default=None, help="手工指定登录接口 URL")
    ap.add_argument("--method", default="POST")
    ap.add_argument("--user-field", default=None)
    ap.add_argument("--pass-field", default=None)
    ap.add_argument("--form-encoding", default="utf-8")
    ap.add_argument("--ajax", action="store_true", help="额外带 X-Requested-With")
    ap.add_argument("--verify", action="store_true", help="严格校验证书（默认忽略）")
    ap.add_argument("--check-url", action="append", default=[], help="认证前后探一次该 URL")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--yes", action="store_true")
    args = ap.parse_args()

    password = args.password or getpass.getpass("网络认证密码（不回显）: ")
    SECRETS.extend([password])
    reload_base = args.server
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "portal_probe_out", stamp)
    os.makedirs(OUT, exist_ok=True)
    note("输出目录: %s" % OUT)
    note("系统时间: %s   Python: %s" % (datetime.now().isoformat(timespec="seconds"), sys.version.split()[0]))

    opener = make_opener(insecure=not args.verify)
    headers = {"Referer": args.server, "Origin": args.server.rstrip("/")}
    if args.ajax:
        headers["X-Requested-With"] = "XMLHttpRequest"

    def probe_check():
        for u in args.check_url:
            c, _, b, _ = http(opener, "GET", u, timeout=min(args.timeout, 5))
            note("[连通性] %s -> %s (%d 字节)" % (u, c, len(b)))

    probe_check()
    code, hh, body, dump = http(opener, "GET", args.server, headers=headers, timeout=args.timeout)
    html_text = decode(body)
    save("01_get_base.txt", dump)
    save("01_base.html", html_text)
    if code is None:
        note("取不到认证页，先确认地址和网络；也可试试 https://10.20.0.1/portal 或直接 http://")
        return 1
    p = analyse(args.server, html_text, args)
    for src in p.js_src[:5]:
        u = urllib.parse.urljoin(args.server, src)
        if urllib.parse.urlparse(u).netloc == urllib.parse.urlparse(args.server).netloc:
            _, _, b, d = http(opener, "GET", u, headers=headers, timeout=args.timeout, follow_get=False)
            fname = os.path.basename(urllib.parse.urlparse(u).path) or "script.js"
            save("js/" + fname, d + "\n" + decode(b))

    cands = build_candidates(args.server, p, args.user, password, args)
    show(cands)
    if args.stage == "inspect":
        save("00_summary.txt", "\n".join(LOG) + "\n\n只做了探测，未提交认证。")
        note("inspect 完成，未提交。把 %s 整个目录发我。" % OUT)
        return 0
    if not args.yes:
        if input("\n按回车提交上面的候选 #%d（输入 n 取消）: " % args.candidate).strip().lower() == "n":
            return 0
    c = cands[max(0, min(args.candidate - 1, len(cands) - 1))]
    data = urllib.parse.urlencode(c["params"], encoding=args.form_encoding).encode(args.form_encoding)
    url = c["url"]
    if c["method"] == "GET":
        url = url + ("&" if "?" in url else "?") + decode(data)
        code, hh, body, dump = http(opener, "GET", url, headers=headers, timeout=args.timeout, follow_get=False)
    else:
        hdr = dict(headers, **{"Content-Type": "application/x-www-form-urlencoded"})
        code, hh, body, dump = http(opener, "POST", url, data=data, headers=hdr,
                                    timeout=args.timeout, follow_get=False)
    resp = decode(body)
    save("04_login_response.txt", dump)
    note("[认证返回] %s" % mask(resp[:600].replace("\n", " ")))
    time.sleep(1)
    c2, _, b2, d2 = http(opener, "GET", args.server, headers=headers, timeout=args.timeout)
    save("05_relogin_page.txt", d2)
    for kw in ("注销", "logout", "在线", "欢迎"):
        if kw in decode(b2) and kw not in html_text:
            note("[线索] 再次打开认证页出现「%s」，说明这次是真认证成功了" % kw)
    probe_check()
    save("00_summary.txt", "\n".join(LOG))
    note("完成。请把 %s 整个目录发我。" % OUT)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已中断")
        sys.exit(130)
