"""告警推送：钉钉 / 飞书 自定义机器人 Webhook。

只用标准库 ``urllib``，不给 PyInstaller 增加任何依赖。
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

KIND_NAMES = {"dingtalk": "钉钉", "feishu": "飞书"}
TIMEOUT = 6.0
RETRIES = 2

#: 告警方式（二选一）：
#: * ``webhook`` —— 钉钉 / 飞书群机器人 Webhook 发纯文本，配置最省事；
#: * ``ws``      —— 飞书自建应用发彩色卡片，并用长连接回收卡片按钮回调。
MODE_WEBHOOK = "webhook"
MODE_WS = "ws"
MODE_NAMES = {MODE_WEBHOOK: "Webhook 模式", MODE_WS: "长连接模式"}
MODE_DESCS = {
    MODE_WEBHOOK: "钉钉 / 飞书群机器人 Webhook，发纯文本消息",
    MODE_WS: "飞书自建应用发彩色卡片 + 长连接接收按钮回调（可确认 / 静默）",
}


def alert_enabled(settings: dict) -> bool:
    """告警功能开关（推送总开关）；老配置里没有这个键时按开启处理。"""
    return bool((settings or {}).get("alert_enabled", True))


def alert_mode(settings: dict) -> str:
    """当前告警方式。

    以 ``alert_mode`` 为准；老配置没有这个字段时，勾过「飞书长连接」或填过自建应用
    App ID 的按长连接模式处理，保证升级前后的推送行为不变。
    """
    settings = settings or {}
    mode = str(settings.get("alert_mode") or "").strip().lower()
    if mode in MODE_NAMES:
        return mode
    if settings.get("feishu_ws_enabled") or str(settings.get("feishu_app_id") or "").strip():
        return MODE_WS
    return MODE_WEBHOOK


def alert_mode_text(settings: dict) -> str:
    """告警方式的中文名，给页面和日志用。"""
    return MODE_NAMES[alert_mode(settings)]


def _payload(kind: str, title: str, text: str) -> dict:
    if kind == "feishu":
        return {"msg_type": "text", "content": {"text": f"{title}\n{text}"}}
    # 默认按钉钉 markdown 机器人的格式发
    return {
        "msgtype": "markdown",
        "markdown": {"title": title, "text": f"### {title}\n\n{text}"},
    }


def _check(kind: str, raw: str) -> tuple[bool, str]:
    if not raw:
        return True, ""
    try:
        data = json.loads(raw)
    except ValueError:
        return True, ""  # 不是 JSON 就当发送成功，避免误报
    if not isinstance(data, dict):
        return True, ""
    if kind == "feishu":
        code = data.get("code", data.get("StatusCode", 0))
        if code not in (0, None):
            return False, str(data.get("msg") or data.get("StatusMessage") or code)
    else:
        code = data.get("errcode", 0)
        if code not in (0, None):
            return False, str(data.get("errmsg") or code)
    return True, ""


def send(kind: str, url: str, title: str, text: str,
         timeout: float = TIMEOUT, retries: int = RETRIES) -> tuple[bool, str]:
    """发送一条告警，返回 ``(是否成功, 错误信息)``。

    网络抖动时最多重试 ``retries`` 次，保证 "推送失败" 记录是真的失败。
    """
    url = (url or "").strip()
    if not url:
        return False, "未配置 Webhook 地址"
    if not url.lower().startswith(("http://", "https://")):
        return False, "Webhook 地址必须以 http:// 或 https:// 开头"

    body = json.dumps(_payload(kind, title, text), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    last = ""
    for attempt in range(max(0, int(retries)) + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                ok, error = _check(kind, resp.read().decode("utf-8", "replace"))
            if ok:
                return True, ""
            last = error
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}"
        except urllib.error.URLError as exc:
            last = f"网络错误：{exc.reason}"
        except Exception as exc:  # 兜底，推送失败不能影响采集线程
            last = str(exc)
    return False, last
