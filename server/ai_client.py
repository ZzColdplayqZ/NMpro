"""域名分析用的 AI 调用（OpenAI 兼容的 /chat/completions）。

现场是离线内网，只用标准库 urllib，不引第三方 SDK。DeepSeek、通义千问（兼容模式）、
Kimi、自建 vLLM / one-api 都按同一套参数填：base_url + api_key + model。
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

DEFAULT_BASE = "https://api.deepseek.com/v1"
DEFAULT_MODEL = "deepseek-chat"
LEVELS = ("low", "mid", "high")
MAX_TAGS = 3

PROMPT = (
    "你是企业上网行为审计系统的域名分析助手。下面是一批员工访问过的、尚未加白的域名，"
    "请逐个判断它们是什么网站/服务。\n"
    "要求：\n"
    "1. 每个域名给 1~3 个中文短标签（2~4 个字，例如：视频、短视频、云盘、办公协作、广告、"
    "CDN、远程控制、游戏、社交、下载、网盘、钓鱼风险）；\n"
    "2. 给一个风险等级：low（常规公开网站，风险低）、mid（可能涉及娱乐、下载、代理等，"
    "需要关注）、high（疑似钓鱼、诈骗、赌博、色情、远控等高风险）；\n"
    "3. 给一句 20 字以内的中文说明；\n"
    "4. 只输出 JSON 数组，不要任何解释文字，格式：\n"
    '[{"domain":"example.com","tags":["视频"],"level":"low","note":"示例站点"}]\n'
    "域名列表：\n"
)


def endpoint(settings: dict) -> str:
    """把配置里的 base_url 拼成完整的 chat/completions 地址。"""
    base = str((settings or {}).get("base_url") or DEFAULT_BASE).strip().rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return base + "/chat/completions"


def _post(settings: dict, messages: list, max_tokens: int = 1200) -> tuple[str, str, str]:
    """发一次对话请求，返回 ``(内容, 错误, finish_reason)``。"""
    settings = settings or {}
    key = str(settings.get("api_key") or "").strip()
    if not key:
        return "", "还没配置 API Key", ""
    payload = {
        "model": str(settings.get("model") or DEFAULT_MODEL).strip() or DEFAULT_MODEL,
        "messages": messages,
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "stream": False,
        # 推理模型（deepseek-v4 系列）默认先思考再写正文，思考会把 max_tokens 吃光；
        # 域名分类不需要推理，关掉后 20 个域名只要 600 tokens、几秒出结果。
        # 不认这个字段的网关会回 400，下面自动去掉再试一次。
        "thinking": {"type": "disabled"},
    }
    try:
        timeout = float(settings.get("timeout") or 60)
    except (TypeError, ValueError):
        timeout = 60.0

    def send(body: bytes):
        """返回 (原始响应, 错误)；错误里带上 HTTP 状态码便于回退判断。"""
        request = urllib.request.Request(
            endpoint(settings), data=body, method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + key,
                "User-Agent": "NMpro-DomainAI/1.0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=max(10.0, timeout)) as resp:
                return resp.read().decode("utf-8", "replace"), None
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:300]
            except Exception:  # noqa: BLE001 - 读不到响应体就只报状态码
                detail = ""
            return None, (exc.code, detail)
        except urllib.error.URLError as exc:
            return None, (None, "连不上 AI 接口：%s" % (exc.reason,))
        except Exception as exc:  # noqa: BLE001 - 超时等一律按失败处理
            return None, (None, "调用失败：%s" % (exc,))

    raw, error = send(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    if raw is None and error and error[0] == 400:
        fallback = dict(payload)
        fallback.pop("thinking", None)
        raw, error = send(json.dumps(fallback, ensure_ascii=False).encode("utf-8"))
    if raw is None:
        if error and error[0]:
            return "", "接口返回 HTTP %s %s" % (error[0], error[1]), ""
        return "", (error[1] if error else "调用失败"), ""
    try:
        body = json.loads(raw)
    except ValueError:
        return "", "接口返回的不是 JSON：%s" % raw[:200], ""
    choices = body.get("choices") or []
    if not choices:
        message = (body.get("error") or {}).get("message") if isinstance(body, dict) else ""
        return "", "接口没有返回内容%s" % (("：" + str(message)) if message else ""), ""
    choice = choices[0] or {}
    content = (choice.get("message") or {}).get("content") or ""
    return str(content), "", str(choice.get("finish_reason") or "")


def _parse_items(text: str) -> list:
    """从模型回复里抠出 JSON 数组，容忍 ```json 包裹和前后废话。"""
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start, end = text.find("["), text.rfind("]")
    if start >= 0 and end > start:
        text = text[start:end + 1]
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    items = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        domain = str(entry.get("domain") or "").strip().lower()
        if not domain:
            continue
        tags = []
        for tag in (entry.get("tags") or []):
            text_tag = str(tag).strip()
            if text_tag and text_tag not in tags:
                tags.append(text_tag[:12])
        level = str(entry.get("level") or "").strip().lower()
        items.append({
            "domain": domain,
            "tags": tags[:MAX_TAGS],
            "level": level if level in LEVELS else "",
            "note": str(entry.get("note") or "").strip()[:120],
        })
    return items


def analyze(settings: dict, domains: list) -> tuple[list, str]:
    """分析一批域名（建议 ≤20 个），返回 ``(结果列表, 错误)``。

    结果里只会保留请求过的域名；模型漏掉的域名由调用方按「未分析」处理。

    注意：推理类模型（deepseek-v4-flash 等）会先把输出额度花在思考上，
    批量大时 1200 tokens 会被思考吃光、正文为空（finish_reason=length）。
    所以输出上限按域名数放大，超时也一起放大；真被截断时明确报错，
    别再让上层误以为「分析成功」。
    """
    wanted = [str(d).strip().lower() for d in domains or [] if str(d).strip()]
    if not wanted:
        return [], ""
    settings = dict(settings or {})
    # 请求里已关掉模型思考（见 _post），20 个域名实测只要 ~600 tokens 就能答完；
    # 仍按个数放大额度，给非推理模型和个别不认 thinking 参数的网关留余量。
    max_tokens = min(8192, 1200 + 300 * len(wanted))
    try:
        timeout = float(settings.get("timeout") or 60)
    except (TypeError, ValueError):
        timeout = 60.0
    settings["timeout"] = max(timeout, 25.0 + 6.0 * len(wanted))
    message = PROMPT + "\n".join("- " + domain for domain in wanted)
    content, error, finish = _post(
        settings, [{"role": "user", "content": message}], max_tokens=max_tokens)
    if error:
        return [], error
    items = _parse_items(content)
    allowed = set(wanted)
    kept = [item for item in items if item["domain"] in allowed]
    if not kept and (finish == "length" or not content.strip()):
        return [], ("模型思考把输出额度用完了（%d 个域名 / 上限 %d tokens），"
                    "本批没有拿到结果" % (len(wanted), max_tokens))
    return kept, ""


def test(settings: dict) -> tuple[bool, str]:
    """测试配置：发一句最短的话，看能否正常拿到回复。

    推理类模型会把额度先用在思考上，20 tokens 时正文必空，所以留 300。
    """
    content, error, finish = _post(
        settings,
        [{"role": "user", "content": "只回复两个字：正常"}],
        max_tokens=300,
    )
    if error:
        return False, error
    reply = (content or "").strip().replace("\n", " ")[:60]
    model = str((settings or {}).get("model") or DEFAULT_MODEL)
    if not reply:
        if finish == "length":
            return True, "%s 可用（测试句被模型思考占用额度，正式分析不受影响）" % model
        return False, ("%s 返回了空内容（finish_reason=%s），检查模型名、额度和网关"
                       % (model, finish or "空"))
    return True, "%s 可用，回复：%s" % (model, reply)
