"""飞书「远程执行命令」卡片的渲染层。

只负责把数据拼成飞书交互式卡片的 JSON，不碰网络、不碰数据库——真正的执行逻辑
在 :mod:`feishu_cmd`，事件收在 :mod:`feishu_ws`。这样卡片长什么样可以单独改，
不用碰执行链路。

卡片共五种：

* :func:`pick_card`    选择命令模板（``select_static``，一个表单就能选完）；
* :func:`form_card`    按模板变量生成参数表单（只生成「人工填」的那些，设备信息 /
  MAC / 时间 / TFTP 地址由后端自动填，不出现）；
* :func:`confirm_card` 危险命令的二次确认（不重新填表，参数已经在服务端存着了）；
* :func:`busy_card`    已提交、正在逐台执行；
* :func:`result_card`  执行结果（每台一行，附失败原因）。

卡片上的按钮用 ``value.scene = "cmd"`` 和告警卡片的 ``act`` 区分开：长连接收到
回调时先看 ``scene``，是 ``cmd`` 才走进这个模块。
"""

from __future__ import annotations

import time

#: 卡片落款，和告警卡片保持一致
NOTE_TEXT = "网络综合管理系统 · 命令模板"

#: 下拉组件最多放这么多选项（飞书限制 100 个），超了退化成让用户手填设备
MAX_SELECT_OPTIONS = 100
#: 结果卡里最多逐台列出这么多行，多的折成一行说明
MAX_RESULT_ROWS = 15
#: 命令预览最多显示几行
PREVIEW_LINES = 6
#: 设备名 / 回显摘要的截断长度
MAX_TEXT = 60
#: 结果卡里「命令 + 回显」的总字节预算：卡片消息体有上限，超了飞书直接拒收
OUTPUT_BUDGET = 12000
#: 单台设备至少要留这么多字节，否则一台设备就把预算吃光了
OUTPUT_MIN = 800
#: 单台设备最多展示这么多字节
OUTPUT_MAX = 4000
#: 折叠状态下每台设备先给几行回显
PREVIEW_OUTPUT_LINES = 5
#: 点「显示全部回显」后放宽到的总预算。卡片 JSON 上限约 30 KB，而正文里的换行
#: 在 JSON 里会变成 ``\n``（体积放大三成多），所以预算按 12 KB 原文给更稳妥
EXPANDED_BUDGET = 12000

#: 这些变量类型由后端自动填，卡片上不给输入框
AUTO_TYPES = ("mac", "time", "device", "tftp_server")


# ------------------------------------------------------------------ 小工具

def _text(content: str) -> dict:
    return {"tag": "plain_text", "content": str(content or "")}


def _md(content: str) -> dict:
    return {"tag": "div", "text": {"tag": "lark_md", "content": str(content or "")}}


def _plain(content: str) -> dict:
    """命令原文用 plain_text 显示：lark_md 会吃掉命令里的 ``*`` / ``_``。"""
    return {"tag": "div", "text": {"tag": "plain_text", "content": str(content or "")}}


def _note(content: str) -> dict:
    return {"tag": "note", "elements": [_text(content)]}


def _clip(value, limit: int = MAX_TEXT) -> str:
    """单行文本截断：卡片有长度限制，回显尤其容易撑爆。"""
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _head(title: str, template: str = "blue") -> dict:
    return {"template": template, "title": _text(title)}


def _button(text: str, style: str, value: dict, name: str = "",
            submit: bool = False) -> dict:
    button = {"tag": "button", "text": _text(text), "type": style, "value": value}
    if name:
        button["name"] = name
    if submit:
        button["action_type"] = "form_submit"
    return button


def _wrap(header: dict, elements: list) -> dict:
    """统一收尾：加落款，顺手打开多端同步更新（手机 / 电脑看到的是同一张）。"""
    return {
        "config": {"update_multi": True},
        "header": header,
        "elements": list(elements) + [{"tag": "hr"}, _note(NOTE_TEXT)],
    }


def preview_text(content: str, lines: int = PREVIEW_LINES) -> str:
    """模板内容截成几行预览，空行略过。"""
    rows = [row.strip() for row in str(content or "").splitlines() if row.strip()]
    if not rows:
        return "（模板内容为空）"
    text = "\n".join(rows[:lines])
    if len(rows) > lines:
        text += "\n……共 %d 行" % len(rows)
    return text


def manual_variables(variables: list) -> list:
    """挑出需要人工填的变量：MAC / 时间 / 设备信息 / TFTP 地址都由后端算。"""
    picked = []
    for item in variables or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        if str(item.get("type") or "") in AUTO_TYPES or item.get("mac_var"):
            continue
        picked.append(item)
    return picked


def device_label(device: dict) -> str:
    """下拉里显示的设备名：``名字（IP）``，没名字就只显示地址。"""
    name = str(device.get("name") or "").strip()
    ip = str(device.get("ip") or "").strip()
    if name and ip:
        return "%s（%s）" % (name, ip)
    return name or ip or "设备 #%s" % device.get("id")


def _options(pairs: list) -> list:
    return [{"text": _text(label), "value": str(value)} for label, value in pairs]


# ------------------------------------------------------------------ 各类卡片

def pick_card(templates: list) -> dict:
    """第一步：从命令模板里选一个。

    用下拉而不是一排按钮：模板可能有几十个，按钮排下来卡片会长到手机屏幕装不下。
    """
    templates = list(templates or [])
    pairs = [(("%s（%s）" % (item.get("name") or "", item.get("kind_label") or "通用")),
              item.get("id")) for item in templates[:MAX_SELECT_OPTIONS]]
    hint = "共 **%d** 个命令模板，选一个进入参数填写。" % len(templates)
    if len(templates) > MAX_SELECT_OPTIONS:
        hint += "\n只列出前 %d 个，其余请到网页端执行。" % MAX_SELECT_OPTIONS
    if not pairs:
        return _wrap(_head("远程执行 · 没有可用模板", "orange"),
                     [_md("还没有命令模板。请先在网页端「命令模板」里新建一个。")])
    form = {
        "tag": "form",
        "name": "pick_form",
        "elements": [
            {
                "tag": "select_static",
                "name": "tid",
                "placeholder": _text("选择命令模板"),
                "options": _options(pairs),
            },
            _button("下一步", "primary", {"scene": "cmd", "act": "pick"},
                    name="next", submit=True),
        ],
    }
    return _wrap(_head("远程执行 · 选择命令模板"), [
        _md(hint),
        form,
        _md("**只读 / 查看类模板**可以放心点；改配置、重启类模板会再弹一次确认。"),
    ])


def form_card(template: dict, devices: list, note: str = "") -> dict:
    """第二步：填参数 + 选设备。

    ``devices`` 是 ``[{id, name, ip}]``；超过下拉上限就改成一个输入框，让人填
    设备名或 IP（后端按名字 / 地址反查），免得几十上百台设备把选项挤爆。
    """
    template = template or {}
    devices = list(devices or [])
    variables = manual_variables(template.get("variables"))
    elements = [
        _md("模板：**%s**（%s）" % (template.get("name") or "-",
                                  template.get("kind_label") or "通用")),
        _plain(preview_text(template.get("content"))),
    ]
    if note:
        elements.append(_md(note))

    form = {"tag": "form", "name": "run_form", "elements": []}
    if len(devices) > MAX_SELECT_OPTIONS:
        form["elements"].append({
            "tag": "input",
            "name": "devices_text",
            "max_length": 2000,
            "placeholder": _text("设备太多（%d 台），请填设备名或 IP，逗号 / 换行分隔"
                                 % len(devices)),
        })
    else:
        form["elements"].append({
            "tag": "multi_select_static",
            "name": "devices",
            "placeholder": _text("选择设备（可多选，共 %d 台）" % len(devices)),
            "options": _options([(device_label(item), item.get("id")) for item in devices]),
        })

    # MAC 类变量虽然是「自动填」，但值得人给：网页端也是单独一个输入框。
    # 不给这个框的话，带 {mac} 的模板在群里执行必然报「变量没有赋值」。
    has_mac = any(isinstance(item, dict) and (str(item.get("type") or "") == "mac"
                                              or item.get("mac_var"))
                  for item in (template.get("variables") or []))
    if has_mac:
        form["elements"].append({
            "tag": "input",
            "name": "mac",
            "max_length": 32,
            "placeholder": _text("MAC 地址（例：0011-2233-4455 / 00:11:22:33:44:55）"),
        })

    for item in variables:
        name = str(item.get("name") or "").strip()
        label = str(item.get("label") or item.get("desc") or "").strip()
        # 变量名做成输入框的 name 前缀，提交时按前缀剥回来，避免和 devices 撞名
        field = "var_" + name
        hint = "%s%s" % (name, ("：" + label) if label else "")
        choices = item.get("options")
        if str(item.get("type") or "") == "enum" and isinstance(choices, list) and choices:
            pairs = []
            for choice in choices:
                if isinstance(choice, dict):
                    text = str(choice.get("label") or choice.get("value") or "")
                    value = choice.get("value", text)
                else:
                    text = value = choice
                pairs.append((text, value))
            form["elements"].append({
                "tag": "select_static",
                "name": field,
                "placeholder": _text(hint),
                "options": _options(pairs),
            })
            continue
        default = str(item.get("default") or item.get("value") or "")
        widget = {
            "tag": "input",
            "name": field,
            "max_length": 200,
            "placeholder": _text(hint),
        }
        if default:
            widget["default_value"] = default
        form["elements"].append(widget)

    form["elements"].append(
        _button("执行", "danger",
                {"scene": "cmd", "act": "run", "tid": str(template.get("id") or "")},
                name="submit", submit=True))
    # 选错模板时不用重新 @机器人：这条按钮把卡片原地换回模板选择
    form["elements"].append(
        _button("取消", "default", {"scene": "cmd", "act": "cancel"}, name="cancel"))
    elements.append(form)
    if not variables and not has_mac and len(devices) <= MAX_SELECT_OPTIONS:
        elements.append(_md("这个模板没有需要填的变量，选好设备直接执行。"))
    return _wrap(_head("远程执行 · %s" % (template.get("name") or "命令")), elements)


def confirm_card(template: dict, target_text: str, labels: list,
                 token: str) -> dict:
    """危险命令的二次确认。

    参数不放在卡片里：一来卡片 ``value`` 有长度限制，二来参数（MAC、密码之类）
    没必要在群里可见。服务端用一次性 ``token`` 记住这次提交，确认按钮只带 token。
    """
    template = template or {}
    risk = "、".join(str(item) for item in (labels or []) if str(item).strip())
    elements = [
        _md("**这条模板包含危险操作**：%s\n\n确认要下发到下面的设备吗？"
            % (risk or "改配置类命令")),
        _md("模板：**%s**\n目标：%s" % (template.get("name") or "-", target_text or "-")),
        _plain(preview_text(template.get("content"))),
        {
            "tag": "action",
            "actions": [
                _button("确认执行", "danger",
                        {"scene": "cmd", "act": "confirm", "token": token}),
                _button("取消", "default", {"scene": "cmd", "act": "cancel"}),
            ],
        },
        _md("<font color='grey'>确认卡片 10 分钟内有效，只能由发起人本人操作。</font>"),
    ]
    return _wrap(_head("⚠️ 危险操作确认 · %s" % (template.get("name") or "命令"), "red"),
                 elements)


def busy_card(template: dict, target_text: str, who: str = "") -> dict:
    """已经提交、后台正在逐台执行。"""
    template = template or {}
    elements = [
        _md("正在执行，**结果出来后这张卡片会自动更新**，不用重复点。"),
        _md("模板：**%s**\n目标：%s%s" % (
            template.get("name") or "-", target_text or "-",
            ("\n发起人：%s" % who) if who else "")),
        _plain(preview_text(template.get("content"))),
    ]
    return _wrap(_head("执行中 · %s" % (template.get("name") or "命令"), "blue"), elements)


def _result_line(item: dict) -> str:
    """一台设备一行：成功打勾、跳过说明原因、失败带错误。"""
    name = _clip(item.get("device_name") or item.get("device_ip") or "设备", 40)
    ip = str(item.get("device_ip") or "").strip()
    label = "%s（%s）" % (name, ip) if ip and ip not in name else name
    if item.get("skipped"):
        return "⏭ %s：%s" % (label, _clip(item.get("error") or "跳过", 80))
    if item.get("ok"):
        return "✅ %s" % label
    return "❌ %s：%s" % (label, _clip(item.get("error") or "执行失败", 80))


def _head_bytes(text: str, limit: int) -> tuple:
    """保留**开头**、按字节截断：展开后的内容要和折叠时的前 5 行接得上。

    ``limit`` 按**字节**算（飞书对消息体的限制是按字节的），返回 ``(内容, 是否截断)``；
    截断点退回上一行行尾，免得贴出半截命令。
    """
    raw = str(text or "").strip("\r\n")
    data = raw.encode("utf-8")
    if len(data) <= limit:
        return raw, False
    cut = data[:limit].decode("utf-8", "ignore")
    newline = cut.rfind("\n")
    if newline > 200:
        cut = cut[:newline]
    return cut, True


def _output_blocks(item: dict, limit: int, expanded: bool = False) -> list:
    """一台设备的「下发命令 + 设备回显」。

    ``expanded=False`` 时回显只给前 :data:`PREVIEW_OUTPUT_LINES` 行，剩下的折起来；
    点旁边的「显示全部回显」后走 ``expanded=True``，按字节预算尽量全给。
    """
    if item.get("skipped"):
        return []
    commands = [str(line) for line in (item.get("commands") or []) if str(line).strip()]
    output = str(item.get("output") or "")
    blocks = []
    used = 0
    if commands:
        # 命令一般就几行，给它一半额度足够；剩下的都留给回显
        text, cut = _head_bytes("\n".join(commands), min(limit // 2, 2000))
        used = len(text.encode("utf-8"))
        blocks.append(_plain(("下发命令（多行已省略）：\n" if cut else "下发命令：\n") + text))
    if not output.strip():
        blocks.append(_plain("设备回显：（没有输出）"))
        return blocks

    budget = max(200, limit - used)
    rows = output.strip("\r\n").splitlines()
    if expanded:
        text, cut = _head_bytes("\n".join(rows), budget)
        if cut:
            blocks.append(_plain(
                "设备回显（共 %d 行，超出卡片的 %d 字节已省略，完整内容见网页端「执行记录」）：\n%s"
                % (len(rows), len(output.encode("utf-8")) - len(text.encode("utf-8")), text)))
        else:
            blocks.append(_plain("设备回显：\n" + text))
        return blocks

    preview, cut = _head_bytes("\n".join(rows[:PREVIEW_OUTPUT_LINES]), budget)
    more = len(rows) > PREVIEW_OUTPUT_LINES or cut
    if more:
        blocks.append(_plain("设备回显（共 %d 行，点下方「显示全部回显」展开）：\n%s"
                             % (len(rows), preview)))
    else:
        blocks.append(_plain("设备回显：\n" + preview))
    return blocks


def result_card(template: dict, target_text: str, outcome: dict,
                who: str = "", elapsed: float = 0.0, batch: str = "",
                expanded: bool = False) -> dict:
    """执行结果：逐台列出命令与回显，末尾给一行统计和按钮。

    ``batch`` 是本次执行在服务端的结果编号：点「显示全部回显」时只回传这个编号，
    服务端据此重渲染一张 ``expanded=True`` 的卡替换原消息（卡片 value 塞不下回显）。
    """
    template = template or {}
    outcome = outcome or {}
    results = list(outcome.get("results") or [])
    total = int(outcome.get("total") or len(results))
    success = int(outcome.get("success") or 0)
    failed = int(outcome.get("failed") or 0)
    skipped = sum(1 for item in results if item.get("skipped"))
    failed_real = max(0, failed - skipped)

    head = "执行完成 · %s" % (template.get("name") or "命令")
    fancy = "green" if failed_real == 0 else ("orange" if success else "red")
    summary = "共 **%d** 台：成功 **%d**，失败 **%d**" % (total, success, failed_real)
    if skipped:
        summary += "，跳过 **%d**" % skipped
    if elapsed > 0:
        summary += "（耗时 %.1f 秒）" % elapsed
    elements = [
        _md(summary),
        _md("模板：**%s**\n目标：%s%s" % (
            template.get("name") or "-", target_text or "-",
            ("\n发起人：%s" % who) if who else "")),
        {"tag": "hr"},
    ]

    shown = results[:MAX_RESULT_ROWS]
    if not shown:
        elements.append(_md("没有设备被下发。"))
    # 按台数均分回显预算：一台设备独占一份额度，十几台就各自少给点
    budget, cap, floor = ((EXPANDED_BUDGET, EXPANDED_BUDGET, 800) if expanded
                          else (OUTPUT_BUDGET, OUTPUT_MAX, OUTPUT_MIN))
    limit = cap if not shown else max(floor, min(cap, budget // len(shown)))
    for item in shown:
        elements.append(_md(_result_line(item)))
        elements.extend(_output_blocks(item, limit, expanded))

    has_output = any(str(item.get("output") or "").strip() and not item.get("skipped")
                     for item in shown)
    actions = []
    if batch and has_output:
        if expanded:
            actions.append(_button("收起回显", "default",
                                   {"scene": "cmd", "act": "collapse", "batch": batch}))
        else:
            actions.append(_button("显示全部回显", "default",
                                   {"scene": "cmd", "act": "expand", "batch": batch}))
    actions.append(_button("返回选择模板", "default",
                           {"scene": "cmd", "act": "cancel"}))
    elements.append({"tag": "action", "actions": actions})
    if len(results) > MAX_RESULT_ROWS:
        elements.append(_md("……另有 %d 台，详情见网页端「命令模板 → 执行记录」"
                            % (len(results) - MAX_RESULT_ROWS)))
    return _wrap(_head(head, fancy), elements)


def error_card(title: str, message: str) -> dict:
    """参数不对、设备连不上、模板缺值之类：一张红卡说清楚，别只弹 toast。"""
    return _wrap(_head(title or "执行失败", "red"), [
        _md(str(message or "未知错误")),
    ])


def denied_card(open_id: str) -> dict:
    """白名单外的人点了卡片：把 open_id 亮出来，管理员照着填进设置就行。"""
    return _wrap(_head("没有执行权限", "orange"), [
        _md("当前飞书账号没有远程执行权限。\n\nopen_id：`%s`\n\n"
            "请管理员把它加到「监控 → 告警设置 → 飞书自建应用 → 远程执行用户」里。"
            % (open_id or "未知")),
    ])


def help_card(text: str = "") -> dict:
    """@机器人 但没带关键字时回一张说明卡。"""
    return _wrap(_head("远程执行命令"), [
        _md(text or "在群里 **@机器人 发「命令」**，就会弹出可执行的模板列表。"),
        _md("• 只能执行网页端「命令模板」里已有的模板\n"
            "• 改配置 / 重启类模板会再确认一次\n"
            "• 每次执行都写进「执行记录」，可按发起人追溯"),
    ])
