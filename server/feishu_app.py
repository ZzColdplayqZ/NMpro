"""飞书自建应用（机器人）通道：发告警卡片，并对「严重」级别触发官方应用内加急。

和 :mod:`webhook` 里的「自定义机器人 Webhook」是两条并行的路子：

* 自定义机器人只能发纯文本，也**没有**加急能力（官方明确不支持）；
* 自建应用机器人走 OpenAPI，可以发交互式卡片（标题按级别配色），
  并且能对「严重」告警调用 ``/im/v1/messages/:message_id/urgent_app``
  触发**官方应用内加急**——只在飞书端内强提醒，不打电话、不发短信。

只用标准库 ``urllib``，不给 PyInstaller 增加任何依赖。

给告警卡片挂上「确认处理 / 静默 1 小时 / 查看详情」按钮后，按钮点按会被飞书以
``card.action.trigger`` 事件推回来，由 :mod:`feishu_ws` 的长连接收下并处理——
**不需要公网回调地址**。没开长连接时不挂按钮，卡片退化成纯通知。

所需应用权限：``im:message:send_as_bot``（发消息）、``im:message.urgent``（应用内加急）；
若要自动取群成员当加急接收人，还需要 ``im:chat:readonly``；信息通知要把总览卡片图片
直接发进群，还必须开 ``im:resource``（获取与上传图片或文件资源）——不开的话文字卡片
照发、图片上传一定失败。用长连接收卡片按钮回调时，还要在开放平台把事件订阅方式选成
「使用长连接接收事件」，并订阅「卡片回传交互」。
"""

from __future__ import annotations

import http.client
import io
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import feishu_ws

BASE = "https://open.feishu.cn/open-apis"
TIMEOUT = 6.0
RETRIES = 1

#: 卡片标题（header.template）配色，按告警级别区分紧急程度
LEVEL_TEMPLATE = {"严重": "red", "警告": "orange", "提示": "blue"}
RECOVER_TEMPLATE = "green"
DEFAULT_TEMPLATE = "blue"
#: 只有这个级别才会触发官方加急
URGENT_LEVEL = "严重"
MAX_URGENT = 200
NOTE_TEXT = "网络综合管理系统 · 设备监控"

#: token 失效的错误码，命中后强制刷新一次
_TOKEN_ERRORS = ("99991663", "99991664", "99991668")

_token_lock = threading.Lock()
_token_cache: dict[str, tuple[str, float]] = {}


# ------------------------------------------------------------------ 基础请求

def _err(exc: Exception) -> str:
    """把 urllib 的异常翻译成一句人话。"""
    if isinstance(exc, urllib.error.HTTPError):
        try:
            body = json.loads(exc.read().decode("utf-8", "replace") or "{}")
        except Exception:
            body = {}
        detail = body.get("msg") or body.get("code") or ""
        return "HTTP %s%s" % (exc.code, ("：" + str(detail)) if detail else "")
    if isinstance(exc, urllib.error.URLError):
        return "网络错误：%s" % exc.reason
    return str(exc)


def _request(method: str, url: str, payload=None, token: str = "") -> dict:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8"}
    if token:
        headers["Authorization"] = "Bearer " + token
    # 复用到 open.feishu.cn 的那条 TLS 连接：每次重连要 100ms 上下，
    # 而机器人一张卡只发一条消息，这点开销占比相当大
    try:
        raw = _send_pooled(method, url, data, headers)
    except (http.client.HTTPException, OSError) as exc:
        # 连接被服务端回收是常态，丢一次重来即可，不要让它冒到业务层
        _drop_conn(url)
        if isinstance(exc, urllib.error.HTTPError):
            raise
        raw = _send_pooled(method, url, data, headers, fresh=True)
    return json.loads(raw or "{}")


#: host -> 复用的连接（飞书只有 open.feishu.cn 一个）
_conns: dict[str, http.client.HTTPSConnection] = {}
#: host -> 该连接上的锁：同一条连接不能并发读写
_conn_locks: dict[str, threading.Lock] = {}
_pool_lock = threading.Lock()


def _pool_slot(host: str):
    with _pool_lock:
        return _conn_locks.setdefault(host, threading.Lock())


def _drop_conn(url: str) -> None:
    host = urllib.parse.urlsplit(url).hostname or ""
    with _pool_lock:
        conn = _conns.pop(host, None)
    if conn is not None:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


def _send_pooled(method: str, url: str, body, headers: dict, fresh: bool = False) -> str:
    """走 keep-alive 连接发一次请求；服务端要求关连接时会自动丢掉旧的。"""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    path = parts.path + ("?" + parts.query if parts.query else "")
    with _pool_slot(host):
        with _pool_lock:
            conn = None if fresh else _conns.get(host)
            if conn is None:
                conn = http.client.HTTPSConnection(host, timeout=TIMEOUT)
                _conns[host] = conn
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.will_close:
            _drop_conn(url)
    if resp.status >= 400:
        raise urllib.error.HTTPError(url, resp.status, resp.reason,
                                     resp.getheaders(), io.BytesIO(raw))
    return raw.decode("utf-8", "replace")


def _code_error(data: dict) -> str:
    code = int(data.get("code") or 0)
    if code == 0:
        return ""
    return "飞书返回 %s：%s" % (code, data.get("msg") or "调用失败")


def _split_ids(raw) -> list:
    """把「ou_a, ou_b；ou_c」这种手填串切成列表。"""
    return [item for item in re.split(r"[,，;；\s]+", str(raw or "")) if item]


def configured(settings: dict) -> bool:
    """三项都填齐才算走「应用机器人」通道，否则回退到 Webhook 纯文本。"""
    settings = settings or {}
    return bool(str(settings.get("feishu_app_id") or "").strip()
                and str(settings.get("feishu_app_secret") or "").strip()
                and str(settings.get("feishu_chat_id") or "").strip())


# -------------------------------------------------------------------- token

def get_token(app_id: str, app_secret: str, force: bool = False) -> tuple[str, str]:
    """取（并缓存）``tenant_access_token``，返回 ``(token, 错误信息)``。"""
    app_id = (app_id or "").strip()
    app_secret = (app_secret or "").strip()
    if not app_id or not app_secret:
        return "", "未配置飞书应用的 App ID / App Secret"

    now = time.time()
    with _token_lock:
        hit = _token_cache.get(app_id)
        # 提前 60 秒过期，避免刚好卡在边界上
        if hit and not force and hit[1] - 60 > now:
            return hit[0], ""

    try:
        data = _request("POST", BASE + "/auth/v3/tenant_access_token/internal",
                        {"app_id": app_id, "app_secret": app_secret})
    except Exception as exc:
        return "", "获取 tenant_access_token 失败：%s" % _err(exc)
    error = _code_error(data)
    token = str(data.get("tenant_access_token") or "")
    if error or not token:
        return "", "获取 tenant_access_token 失败：%s" % (error or "响应里没有 token")
    expire = float(data.get("expire") or 7200)
    with _token_lock:
        _token_cache[app_id] = (token, now + expire)
    return token, ""


# --------------------------------------------------------------- 卡片与发送

def _fmt_value(value) -> str:
    """告警取值转成短文本：整数不带小数点，小数最多两位。"""
    if value is None:
        return "--"
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    if number == int(number):
        return "%d" % int(number)
    return ("%.2f" % number).rstrip("0").rstrip(".")


def _ts_text(ts) -> str:
    ts = int(ts or 0)
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "--"


def _button(text: str, style: str, value: dict) -> dict:
    return {
        "tag": "button",
        "text": {"tag": "plain_text", "content": text},
        "type": style,
        "value": value,
    }


#: open_id -> 昵称。一张告警卡可能被点很多次，别每次都打一次通讯录接口
_NAME_CACHE: dict = {}


def member_names(token: str, chat_id: str, limit: int = 200) -> tuple:
    """群成员 ``open_id -> 昵称``。

    通讯录接口要 ``contact:user.base:readonly`` 权限，应用没申请时读不到昵称，
    于是退一步从群成员列表里取——那里的 ``name`` 字段就是群昵称。
    """
    url = "%s/im/v1/chats/%s/members" % (BASE, urllib.parse.quote(str(chat_id), safe=""))
    names, page_token, guard = {}, "", 0
    while len(names) < limit and guard < 10:
        guard += 1
        params = {"member_id_type": "open_id", "page_size": min(100, limit - len(names))}
        if page_token:
            params["page_token"] = page_token
        try:
            data = _request("GET", url + "?" + urllib.parse.urlencode(params), None, token)
        except Exception as exc:  # noqa: BLE001 - 取不到昵称不影响确认本身
            return {}, _err(exc)
        error = _code_error(data)
        if error:
            return {}, error
        page = data.get("data") or {}
        for item in page.get("items") or []:
            member_id = str((item or {}).get("member_id") or "").strip()
            name = str((item or {}).get("name") or "").strip()
            if member_id and name:
                names[member_id] = name
        page_token = str(page.get("page_token") or "")
        if not page.get("has_more") or not page_token:
            break
    return names, ""


def user_name(token: str, open_id: str, chat_id: str = "") -> str:
    """取飞书昵称：先查通讯录，读不到再按群成员匹配。失败返回空串。"""
    open_id = str(open_id or "").strip()
    if not open_id or not token:
        return ""
    cached = _NAME_CACHE.get(open_id)
    if cached:
        return cached
    name = ""
    try:
        url = ("%s/contact/v3/users/%s?user_id_type=open_id"
               % (BASE, urllib.parse.quote(open_id, safe="")))
        data = _request("GET", url, None, token)
        if not _code_error(data):
            name = str(((data.get("data") or {}).get("user") or {}).get("name") or "").strip()
    except Exception:  # noqa: BLE001 - 没有通讯录权限就走下面的群成员兜底
        name = ""
    if not name and chat_id:
        names, _ = member_names(token, chat_id)
        name = names.get(open_id) or ""
    if name:
        _NAME_CACHE[open_id] = name
    return name


def action_row(record_id: int) -> dict:
    """告警卡片底部的按钮行：只留「确认处理」。

    ``value`` 会由飞书原样回传给长连接，动作标识与 :mod:`feishu_ws` 里的常量一致。
    """
    return {
        "tag": "action",
        "actions": [
            _button("确认处理", "primary", {"act": feishu_ws.ACTION_ACK, "id": record_id}),
        ],
    }


def card(title: str, text: str, level: str = "警告", recover: bool = False,
         record_id: int = 0) -> dict:
    """把告警渲染成一张飞书交互式卡片，标题配色按紧急程度划分。

    ``record_id`` 非 0 时在底部挂一行操作按钮（前提是长连接已开启，否则点了没反应，
    所以调用方只在开启时才传）。
    """
    level = str(level or "").strip()
    if recover:
        template = RECOVER_TEMPLATE
    else:
        template = LEVEL_TEMPLATE.get(level, DEFAULT_TEMPLATE)
    header = {
        "template": template,
        "title": {"tag": "plain_text", "content": title or NOTE_TEXT},
    }
    if not recover and level == URGENT_LEVEL:
        # 卡片头上挂一个红色的「加急」标签，和官方加急提醒呼应
        header["text_tag_list"] = [{
            "tag": "text_tag",
            "text": {"tag": "plain_text", "content": "加急"},
            "color": "red",
        }]
    elements = [{"tag": "div", "text": {"tag": "lark_md", "content": text or ""}}]
    if record_id and not recover:
        elements.append(action_row(int(record_id)))
    elements += [
        {"tag": "hr"},
        {"tag": "note", "elements": [{"tag": "plain_text", "content": NOTE_TEXT}]},
    ]
    return {"config": {"update_multi": True}, "header": header, "elements": elements}


def detail_card(record: dict) -> dict:
    """「查看详情」用的卡片：点按钮后原地替换掉原告警卡片。"""
    record = record or {}
    level = str(record.get("level") or "").strip() or "警告"
    record_id = int(record.get("id") or 0)
    ack_ts = int(record.get("ack_ts") or 0)
    rows = [
        ("设备", str(record.get("device_name") or "--")),
        ("规则", str(record.get("rule_name") or "--")),
        ("指标", "%s = %s" % (record.get("metric_name") or "--", _fmt_value(record.get("value")))),
        ("触发时间", _ts_text(record.get("ts"))),
    ]
    if int(record.get("recovered_ts") or 0):
        rows.append(("恢复时间", _ts_text(record.get("recovered_ts"))))
    if ack_ts:
        rows.append(("处理人", "%s  %s" % (record.get("ack_by") or "未知", _ts_text(ack_ts))))
    else:
        rows.append(("处理状态", "未确认"))
    lines = ["**%s**：%s" % (label, value) for label, value in rows]
    content = str(record.get("content") or "").strip()
    if content:
        lines += ["", content]

    elements = [{"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}}]
    if record_id and not ack_ts:
        elements.append(action_row(record_id))
    elements += [
        {"tag": "hr"},
        {"tag": "note", "elements": [{"tag": "plain_text", "content": NOTE_TEXT}]},
    ]
    return {
        "config": {"update_multi": True},
        "header": {
            "template": LEVEL_TEMPLATE.get(level, DEFAULT_TEMPLATE),
            "title": {"tag": "plain_text", "content": "告警详情 #%s" % record_id},
        },
        "elements": elements,
    }


def acked_card(record: dict) -> dict:
    """「确认处理」之后原地替换原告警卡：正文保留，按钮去掉，末尾写明谁确认的。"""
    record = record or {}
    content = str(record.get("content") or "").strip()
    ack_by = str(record.get("ack_by") or "").strip() or "未知"
    ack_ts = int(record.get("ack_ts") or 0)
    lines = [content] if content else []
    lines += ["", "**已确认处理**：%s  %s" % (ack_by, _ts_text(ack_ts))]
    return {
        "config": {"update_multi": True},
        "header": {
            "template": "green",
            "title": {"tag": "plain_text",
                      "content": "已确认 · %s" % (record.get("device_name") or "告警")},
        },
        "elements": [
            {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}},
            {"tag": "hr"},
            {"tag": "note", "elements": [{"tag": "plain_text", "content": NOTE_TEXT}]},
        ],
    }


def send_card(token: str, chat_id: str, payload: dict) -> tuple[str, str]:
    """发一张卡片到群，返回 ``(message_id, 错误信息)``。"""
    url = BASE + "/im/v1/messages?" + urllib.parse.urlencode({"receive_id_type": "chat_id"})
    body = {
        "receive_id": chat_id,
        "msg_type": "interactive",
        "content": json.dumps(payload, ensure_ascii=False),
    }
    data = _request("POST", url, body, token)
    error = _code_error(data)
    if error:
        return "", error
    return str((data.get("data") or {}).get("message_id") or ""), ""


def update_card(token: str, message_id: str, payload: dict) -> tuple[bool, str]:
    """原地更新一条卡片消息，返回 ``(是否成功, 错误信息)``。

    卡片回调里返回 ``card`` 只能换掉「当前这次点击」的那张卡；下命令是后台线程
    跑的，等它跑完回调早就返回了，只能用这个接口把「执行中」改成结果卡。

    限制：只能改**本应用自己发的**消息，且发出后 2 周内有效。超出范围会返回错误，
    调用方应当退回「另发一条结果消息」。
    """
    message_id = str(message_id or "").strip()
    if not message_id:
        return False, "缺少 message_id"
    url = "%s/im/v1/messages/%s" % (BASE, urllib.parse.quote(message_id, safe=""))
    body = {"content": json.dumps(payload, ensure_ascii=False)}
    try:
        data = _request("PATCH", url, body, token)
    except Exception as exc:
        return False, _err(exc)
    error = _code_error(data)
    if error:
        return False, error
    return True, ""


def _multipart_image(png: bytes, name: str = "card.png") -> tuple[bytes, str]:
    """手搓 multipart/form-data：飞书的图片上传接口不认 JSON。"""
    import uuid

    boundary = "----NMproForm" + uuid.uuid4().hex
    head = (
        "--%s\r\nContent-Disposition: form-data; name=\"image_type\"\r\n\r\n"
        "message\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"image\"; filename=\"%s\"\r\n"
        "Content-Type: image/png\r\n\r\n"
    ) % (boundary, boundary, name)
    body = head.encode("utf-8") + png + ("\r\n--%s--\r\n" % boundary).encode("utf-8")
    return body, "multipart/form-data; boundary=%s" % boundary


def upload_image(token: str, png: bytes, name: str = "card.png") -> tuple[str, str]:
    """把 PNG 传上飞书，返回 ``(image_key, 错误信息)``；卡片里的 img_key 就是这个。"""
    body, content_type = _multipart_image(png, name)
    request = urllib.request.Request(
        BASE + "/im/v1/images", data=body, method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": content_type},
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT + 6) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace") or "{}")
    except Exception as exc:
        return "", "上传卡片图片失败：%s" % _err(exc)
    error = _code_error(data)
    if error:
        return "", "上传卡片图片失败：%s" % error
    key = str((data.get("data") or {}).get("image_key") or "")
    return (key, "") if key else ("", "上传卡片图片失败：响应里没有 image_key")


def send_image_message(token: str, chat_id: str, image_key: str) -> tuple[str, str]:
    """发一条图片消息（``msg_type=image``），返回 ``(message_id, 错误信息)``。"""
    url = BASE + "/im/v1/messages?" + urllib.parse.urlencode(
        {"receive_id_type": "chat_id"})
    body = {
        "receive_id": chat_id,
        "msg_type": "image",
        "content": json.dumps({"image_key": image_key}, ensure_ascii=False),
    }
    data = _request("POST", url, body, token)
    error = _code_error(data)
    if error:
        return "", error
    return str((data.get("data") or {}).get("message_id") or ""), ""


def send_images(app_id: str, app_secret: str, chat_id: str, images: list,
                title: str = "总览看板") -> tuple[bool, str]:
    """把总览卡片图发到群：逐张上传换 image_key，再一张一条图片消息发出去。

    ``images = [{'title': '关键指标', 'png': b'...', 'id': 'kpi'}]``。飞书自定义
    机器人 Webhook 不能上传图片，所以这条只能走自建应用（:func:`configured`）。

    为什么不用「一张卡片里塞 ``img`` 元素」：那条路要客户端去渲染卡片图片，实测
    群里只到文字、图不显示；``msg_type=image`` 是图片消息本体，一定显示、还能点开
    放大。``title`` 只用来拼失败提示（图里自带标题）。
    """
    settings = {"feishu_app_id": app_id, "feishu_app_secret": app_secret,
                "feishu_chat_id": chat_id}
    if not configured(settings):
        return False, "未配置飞书应用的 App ID / App Secret / 群 chat_id"
    chat_id = str(chat_id).strip()
    if not images:
        return True, ""
    token, error = get_token(app_id, app_secret)
    if not token:
        return False, error
    sent = 0
    for item in images:
        png = item.get("png") or b""
        if not png:
            continue
        name = "card_%s.png" % (item.get("id") or "x")
        key, error = upload_image(token, png, name)
        if not key and any(code in error for code in _TOKEN_ERRORS):
            # token 刚好过期：刷一次再传，别让整批图因为一次 401 全丢
            token, error = get_token(app_id, app_secret, force=True)
            if not token:
                return False, error
            key, error = upload_image(token, png, name)
        if not key:
            return False, error
        message_id, last = send_image_message(token, chat_id, key)
        if not message_id:
            return False, last or "图片消息发送失败"
        sent += 1
    if not sent:
        return False, "%s：没有可上传的卡片图片" % (title or "总览看板")
    return True, ""


def chat_members(token: str, chat_id: str, limit: int = MAX_URGENT) -> tuple[list, str]:
    """拉群成员 open_id（最多 ``limit`` 个），失败时返回 ``([], 错误信息)``。"""
    url = "%s/im/v1/chats/%s/members" % (BASE, urllib.parse.quote(str(chat_id), safe=""))
    ids, page_token, guard = [], "", 0
    while len(ids) < limit and guard < 10:
        guard += 1
        params = {"member_id_type": "open_id", "page_size": min(100, limit - len(ids))}
        if page_token:
            params["page_token"] = page_token
        try:
            data = _request("GET", url + "?" + urllib.parse.urlencode(params), None, token)
        except Exception as exc:
            return [], _err(exc)
        error = _code_error(data)
        if error:
            return [], error
        page = data.get("data") or {}
        for item in page.get("items") or []:
            member_id = str((item or {}).get("member_id") or "")
            if member_id:
                ids.append(member_id)
        page_token = str(page.get("page_token") or "")
        if not page.get("has_more") or not page_token:
            break
    return ids[:limit], ""


def urgent_message(token: str, message_id: str, user_ids: list,
                   user_id_type: str = "open_id") -> tuple[bool, str]:
    """对指定消息触发官方「应用内加急」，返回 ``(是否成功, 提醒信息)``。"""
    if not user_ids:
        return False, "没有可加急的用户"
    url = "%s/im/v1/messages/%s/urgent_app?%s" % (
        BASE, urllib.parse.quote(str(message_id), safe=""),
        urllib.parse.urlencode({"user_id_type": user_id_type}),
    )
    payload = {"user_id_list": list(user_ids)[:MAX_URGENT]}
    data = _request("PATCH", url, payload, token)
    error = _code_error(data)
    if error:
        return False, error
    invalid = [str(x) for x in ((data.get("data") or {}).get("invalid_user_id_list") or [])]
    return True, ("以下用户加急失败：%s" % "、".join(invalid)) if invalid else ""


# ----------------------------------------------------------------- 对外入口

def send(app_id: str, app_secret: str, chat_id: str, title: str, text: str,
         level: str = "警告", recover: bool = False,
         urgent_ids: str = "", record_id: int = 0) -> tuple[bool, str, str]:
    """发一条飞书告警卡片，必要时加急。

    ``record_id`` 非 0 且长连接开着时，卡片底部会多出「确认处理 / 静默 1 小时 /
    查看详情」三个按钮（见 :mod:`feishu_ws`）。

    返回 ``(是否发送成功, 错误信息, 提醒信息)``：错误信息非空表示消息没发出去；
    提醒信息是非致命提示（例如卡片发出去了但加急失败），调用方写日志即可。
    """
    settings = {"feishu_app_id": app_id, "feishu_app_secret": app_secret,
                "feishu_chat_id": chat_id}
    if not configured(settings):
        return False, "未配置飞书应用的 App ID / App Secret / 群 chat_id", ""
    chat_id = str(chat_id).strip()
    if not chat_id.startswith("oc_"):
        return False, "飞书群 chat_id 必须以 oc_ 开头（形如 oc_xxxxxxxx）", ""

    payload = card(title, text, level, recover, record_id)
    message_id, last, token = "", "", ""
    for attempt in range(RETRIES + 1):
        token, error = get_token(app_id, app_secret, force=attempt > 0)
        if not token:
            return False, error, ""
        try:
            message_id, last = send_card(token, chat_id, payload)
        except Exception as exc:
            last = _err(exc)
            continue
        if message_id:
            break
        # 只有 token 失效才值得换一个 token 重试
        if not any(code in last for code in _TOKEN_ERRORS):
            return False, last, ""
    if not message_id:
        return False, last or "发送失败", ""

    if recover or str(level or "").strip() != URGENT_LEVEL:
        return True, "", ""
    return _urgent(token, message_id, chat_id, urgent_ids)


def _urgent(token: str, message_id: str, chat_id: str,
            urgent_ids: str) -> tuple[bool, str, str]:
    """对刚发出去的严重告警做加急；加急失败不影响「消息已发出」这个结论。"""
    ids = _split_ids(urgent_ids)
    if not ids:
        ids, error = chat_members(token, chat_id)
        if not ids:
            return True, "", "没能取到群成员，已跳过加急：%s" % (error or "群内没有成员")
    try:
        ok, note = urgent_message(token, message_id, ids)
    except Exception as exc:
        ok, note = False, _err(exc)
    if not ok:
        return True, "", "加急失败：%s" % note
    return True, "", ("已触发飞书官方加急" + ("；" + note if note else ""))
