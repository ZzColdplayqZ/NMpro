# -*- coding: utf-8 -*-
"""管理端接口 + 客户端解析接口。

- 管理端（网页）不需要登录，内网直接用。
- 客户端只调 /api/resolve：服务端按 TCP 来源 IP 决定它该打开什么。
"""
import json
import os
import socket
from datetime import datetime
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, request, send_from_directory

from . import config, database, matcher, notice

VERSION = "1.0.0"
_LOCAL_ADDRS = ("127.0.0.1", "::1", "::ffff:127.0.0.1")


def _web_dir():
    """网页静态目录：源码运行在项目根 web/，打包后在 exe 同级或其 _internal 下。"""
    base = config.app_dir()
    candidates = [os.path.join(base, "web"), os.path.join(base, "_internal", "web")]
    for path in candidates:
        if os.path.isdir(path):
            return path
    return candidates[0]


def _err(message, code=400, **extra):
    payload = {"ok": False, "error": message}
    payload.update(extra)
    return jsonify(payload), code


def _ok(**payload):
    payload.setdefault("ok", True)
    return jsonify(payload)


def _valid_url(text):
    """只放行 http / https。"""
    text = (text or "").strip()
    if not text:
        return None
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return text


def _clean_payload(body):
    """把请求体整理成规则字段，返回 (fields, error)。"""
    match_type = (body.get("match_type") or matcher.MATCH_IP).strip().lower()
    fields, error = matcher.normalize_rule(
        match_type,
        addr=body.get("addr") or "",
        start_ip=body.get("start_ip") or "",
        end_ip=body.get("end_ip") or "",
    )
    if error:
        return None, error

    kind = (body.get("kind") or matcher.KIND_URL).strip().lower()
    if kind not in matcher.KINDS:
        return None, "规则类型只能是 url（外部网址）或 notice（内置提示页）"

    url = ""
    if kind == matcher.KIND_URL:
        url = _valid_url(body.get("url"))
        if not url:
            return None, "外部网址要以 http:// 或 https:// 开头"
    else:
        url = (body.get("url") or "").strip()  # 提示页规则也允许留备注式地址，不校验

    enabled = body.get("enabled", 1)
    if isinstance(enabled, str):
        enabled = 1 if enabled.lower() in ("1", "true", "on", "yes") else 0

    fields.update({
        "kind": kind,
        "url": url,
        "enabled": 1 if enabled else 0,
        "remark": (body.get("remark") or "").strip(),
    })
    return fields, None


def _duplicate(match_type, fields, exclude_id=None):
    """相同匹配条件是否已存在（避免两条规则打架）。"""
    want = (match_type, fields.get("addr") or "", int(fields.get("mask") or 32))
    for rule in database.list_rules():
        if exclude_id and int(rule["id"]) == int(exclude_id):
            continue
        got = (rule["match_type"], rule["addr"] or "", int(rule["mask"] or 32))
        if got == want:
            return rule
    return None


def _rule_view(rule):
    rule = dict(rule)
    rule["enabled"] = int(rule.get("enabled") or 0)
    rule["summary"] = matcher.rule_summary(rule)
    rule["kind_text"] = "外部网址" if rule.get("kind") == matcher.KIND_URL else "内置提示页"
    return rule


def _resolve_payload(source_ip, rule):
    """按规则 / 默认策略算出客户端该显示什么。"""
    cfg = config.load_config()
    payload = {
        "source_ip": source_ip,
        "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "rule_id": None,
        "rule_text": "",
        "mode": "none",
        "url": "",
        "title": "",
        "body": "",
    }
    if rule is not None:
        payload["rule_id"] = rule["id"]
        payload["rule_text"] = matcher.rule_summary(rule)
        if rule.get("kind") == matcher.KIND_URL:
            payload["mode"] = "url"
            payload["url"] = rule.get("url") or ""
        else:
            payload["mode"] = "notice"
            payload["title"] = config.notice_payload()["title"]
            payload["body"] = config.notice_payload()["body"]
        return payload

    policy = cfg.get("default_policy") or {}
    mode = (policy.get("mode") or "notice").lower()
    if mode == "url":
        url = _valid_url(policy.get("url"))
        if url:
            payload["mode"] = "url"
            payload["url"] = url
            payload["rule_text"] = "默认策略"
            return payload
        mode = "notice"  # 默认网址没配好就退回提示页
    if mode == "notice":
        info = config.notice_payload()
        payload["mode"] = "notice"
        payload["title"] = info["title"]
        payload["body"] = info["body"]
        payload["rule_text"] = "默认策略"
        return payload
    payload["mode"] = "none"
    payload["rule_text"] = "默认策略（不打开）"
    return payload


def create_app():
    app = Flask(__name__, static_folder=None)
    app.config["JSON_AS_ASCII"] = False

    web_dir = _web_dir()

    # ---------------------------------------------------------------- 静态页
    @app.get("/")
    def index():
        return send_from_directory(web_dir, "index.html")

    @app.get("/<path:filename>")
    def static_files(filename):
        if filename.startswith("api/"):
            return _err("接口不存在", 404)
        target = os.path.join(web_dir, filename)
        if os.path.isfile(target):
            return send_from_directory(web_dir, filename)
        return _err("文件不存在", 404)

    # ------------------------------------------------------------ 内置提示页
    @app.get("/notice")
    def notice_page():
        info = config.notice_payload()
        html = notice.render_notice_html(info["title"], info["body"])
        return Response(html, mimetype="text/html; charset=utf-8")

    # -------------------------------------------------------- 客户端解析接口
    @app.get("/api/resolve")
    def api_resolve():
        raw = request.remote_addr
        source_ip = matcher.clean_source_ip(raw)
        # 本机调试时允许用 ?ip= 指定一个来源地址，方便在服务器上直接验规则
        if raw in _LOCAL_ADDRS and request.args.get("ip"):
            override = matcher.clean_source_ip(request.args.get("ip"))
            if override:
                source_ip = override
        if source_ip is None:
            return _err("无法识别来源 IP：%s" % raw, 400)
        rule = matcher.match_rule(source_ip, database.list_rules(enabled_only=True))
        payload = _resolve_payload(source_ip, rule)
        return jsonify(payload)

    # ------------------------------------------------------------------ 规则
    @app.get("/api/rules")
    def api_rules():
        rules = [_rule_view(r) for r in database.list_rules()]
        rules.sort(key=matcher.sort_key)
        total = len(rules)
        enabled = len([r for r in rules if r["enabled"]])
        return jsonify({"ok": True, "rules": rules, "total": total, "enabled": enabled})

    @app.post("/api/rules")
    def api_rule_add():
        body = request.get_json(silent=True) or {}
        fields, error = _clean_payload(body)
        if error:
            return _err(error)
        dup = _duplicate(fields["match_type"], fields)
        if dup:
            return _err("同样的匹配条件已经有一条规则了（ID %s）" % dup["id"])
        rule = database.add_rule(fields)
        return _ok(rule=_rule_view(rule))

    @app.put("/api/rules/<int:rule_id>")
    def api_rule_update(rule_id):
        if database.get_rule(rule_id) is None:
            return _err("规则不存在", 404)
        body = request.get_json(silent=True) or {}
        fields, error = _clean_payload(body)
        if error:
            return _err(error)
        dup = _duplicate(fields["match_type"], fields, exclude_id=rule_id)
        if dup:
            return _err("同样的匹配条件已经有一条规则了（ID %s）" % dup["id"])
        rule = database.update_rule(rule_id, fields)
        return _ok(rule=_rule_view(rule))

    @app.post("/api/rules/<int:rule_id>/toggle")
    def api_rule_toggle(rule_id):
        body = request.get_json(silent=True) or {}
        enabled = body.get("enabled")
        if isinstance(enabled, str):
            enabled = enabled.lower() in ("1", "true", "on", "yes")
        rule = database.set_enabled(rule_id, bool(enabled))
        if rule is None:
            return _err("规则不存在", 404)
        return _ok(rule=_rule_view(rule))

    @app.delete("/api/rules/<int:rule_id>")
    def api_rule_delete(rule_id):
        if not database.delete_rule(rule_id):
            return _err("规则不存在", 404)
        return _ok()

    @app.get("/api/rules/export")
    def api_rules_export():
        data = {
            "app": config.APP_NAME,
            "version": VERSION,
            "exported_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "rules": database.list_rules(),
        }
        text = json.dumps(data, ensure_ascii=False, indent=2)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        return Response(
            text, mimetype="application/json; charset=utf-8",
            headers={"Content-Disposition":
                     "attachment; filename=70NAC-rules-%s.json" % stamp})

    @app.post("/api/rules/import")
    def api_rules_import():
        body = request.get_json(silent=True) or {}
        items = body.get("rules") if isinstance(body, dict) else body
        if not isinstance(items, list):
            return _err("导入内容格式不对：应包含 rules 数组")
        replace = bool(body.get("replace")) if isinstance(body, dict) else False

        cleaned, errors = [], []
        for index, item in enumerate(items, 1):
            fields, error = _clean_payload(item or {})
            if error:
                errors.append("第 %d 条：%s" % (index, error))
                continue
            cleaned.append(fields)
        if errors:
            return _err("导入失败，以下内容有问题：%s" % "；".join(errors[:8]))
        if not cleaned:
            return _err("没有可导入的规则")
        if not replace:
            for fields in cleaned:
                if _duplicate(fields["match_type"], fields):
                    return _err("导入内容与已有规则重复（%s），请先清理或改用整体覆盖" %
                                matcher.rule_summary(fields))
        count = database.replace_all(cleaned)
        return _ok(count=count, replaced=replace)

    # ------------------------------------------------------------------ 设置
    @app.get("/api/settings")
    def api_settings_get():
        cfg = config.load_config()
        return jsonify({
            "ok": True,
            "web": dict(cfg.get("web") or {}),
            "default_policy": dict(cfg.get("default_policy") or {}),
            "notice": config.notice_payload(),
            "data_dir": config.data_dir(),
        })

    @app.put("/api/settings")
    def api_settings_put():
        body = request.get_json(silent=True) or {}
        patch, need_restart = {}, False

        if "default_policy" in body:
            policy = body.get("default_policy") or {}
            mode = (policy.get("mode") or "notice").strip().lower()
            if mode not in ("url", "notice", "none"):
                return _err("默认策略只能是 url / notice / none")
            url = ""
            if mode == "url":
                url = _valid_url(policy.get("url"))
                if not url:
                    return _err("默认策略选了「打开默认网址」，但网址没填或不是 http(s) 开头")
            patch["default_policy"] = {"mode": mode, "url": url}

        if "notice" in body:
            info = body.get("notice") or {}
            title = (info.get("title") or "").strip() or config.DEFAULT_CONFIG["notice"]["title"]
            patch["notice"] = {"title": title, "body": (info.get("body") or "").strip()}

        if "web" in body:
            web = body.get("web") or {}
            current = config.load_config().get("web") or {}
            host = (web.get("host") or current.get("host") or "0.0.0.0").strip()
            try:
                port = int(web.get("port") or current.get("port") or config.DEFAULT_PORT)
            except (TypeError, ValueError):
                return _err("端口必须是数字")
            if not (1 <= port <= 65535):
                return _err("端口要在 1-65535 之间")
            if port != int(current.get("port") or 0) or host != (current.get("host") or ""):
                need_restart = True
            patch["web"] = {"host": host, "port": port}

        if not patch:
            return _err("没有需要保存的内容")
        config.update_config(patch)
        return _ok(need_restart=need_restart,
                   web=dict(config.load_config().get("web") or {}))

    # ------------------------------------------------------------ 调试 / 状态
    @app.post("/api/test-match")
    def api_test_match():
        body = request.get_json(silent=True) or {}
        ip_text = matcher.clean_source_ip(body.get("ip"))
        if ip_text is None:
            return _err("IP 格式不对，例如 10.20.1.5")
        rule = matcher.match_rule(ip_text, database.list_rules(enabled_only=True))
        payload = _resolve_payload(ip_text, rule)
        payload["ok"] = True
        payload["matched"] = rule is not None
        return jsonify(payload)

    @app.get("/api/status")
    def api_status():
        total, enabled = database.count_rules()
        host, port = config.web_bind()
        cfg = config.load_config()
        return jsonify({
            "ok": True,
            "app": config.APP_NAME,
            "version": VERSION,
            "host": host,
            "port": port,
            "hostname": socket.gethostname(),
            "rule_total": total,
            "rule_enabled": enabled,
            "default_policy": dict(cfg.get("default_policy") or {}),
            "data_dir": config.data_dir(),
            "web_dir": web_dir,
            "urls": discover_urls(port),
            "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        })

    return app


def discover_urls(port):
    """列出本机可用来访问管理端的地址，方便启动时打印。"""
    urls = ["http://127.0.0.1:%d/" % port]
    try:
        name = socket.gethostname()
        for info in socket.getaddrinfo(name, None, socket.AF_INET):
            addr = info[4][0]
            if not addr.startswith("127.") and addr not in [u[7:u.index(":", 7)] for u in urls]:
                urls.append("http://%s:%d/" % (addr, port))
    except OSError:
        pass
    return urls
