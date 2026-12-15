"""飞书里「@机器人 → 选模板 → 填参数 → 执行」这一整套动作的业务实现。

分工：

* :mod:`feishu_ws` 负责把长连接上的事件收下来，判断是告警按钮还是远程执行；
* 本模块负责权限、参数解析、危险命令二次确认、后台执行、结果回填；
* :mod:`feishu_cmd_card` 只拼卡片，:mod:`nac_plan` 只渲染和下发。

几条硬规则（都是踩过的坑）：

1. **卡片回调必须 3 秒内响应**，所以真正的下发一定在后台线程里跑，回调只回一张
   「执行中」卡片；跑完再 ``PATCH`` 那条消息换成结果卡。
2. **群里谁都能点卡片**，所以每个动作都要重新校验白名单，不能只在入口卡校验一次。
3. **参数不放卡片 value 里**：确认卡片只带一个一次性 token，参数留在服务端，
   免得 MAC / 密码之类在群里可见，也避开卡片 value 的长度上限。
"""

from __future__ import annotations

import re
import secrets
import threading
import time

from . import feishu_app
from . import nac
from . import nac_plan
from . import feishu_cmd_card as card

#: 卡片 value 里的场景标识：``cmd`` 才走远程执行，其余仍归告警按钮
SCENE = "cmd"

#: 确认卡片的有效期：群消息翻回去还能点，但别让半年前的一张卡突然生效
CONFIRM_TTL = 600
#: 同时最多几个下发任务（每台设备一条 SSH，起太多会把设备侧会话挤掉）
MAX_RUNNING = 2
#: 执行结果在内存里留多久：结果卡上的「显示全部回显」要回来取这份数据
RESULT_TTL = 1800
#: 最多留多少份结果，防止长时间运行把内存吃满
MAX_RESULT_CACHE = 20
#: 确认卡片里最多列几个危险类型
MAX_RISKY_LABELS = 5

#: 需要二次确认的危险类型。
#:
#: 注意**不含**「撤销既有配置」：现场几乎所有配置模板都带 ``undo``，每次都弹确认
#: 只会让人养成闭眼点「确认」的习惯，反而更危险。保存配置、重启、删除、改启动
#: 这四类才是真正难以回退的。
RISKY_LABELS = (
    "设备重启/复位",
    "删除文件或格式化",
    "保存配置（会写启动配置）",
    "修改启动配置",
)


def _split_ids(raw) -> list:
    """白名单字符串切成列表，中英文逗号 / 分号 / 空白都认。"""
    return [item for item in re.split(r"[,，;；\s]+", str(raw or "")) if item]


def _to_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class CommandCenter:
    """把飞书卡片上的表单接到命令模板的执行链路上。

    ``settings`` 是个回调（不是快照）：每处理一个动作都重新读一次监控设置，
    这样管理员在网页上打开开关 / 加白名单后，不用重启连接就能生效。
    """

    def __init__(self, nac_store, monitor_store, settings, logger=None,
                 tftp_bind=None):
        self.nac_store = nac_store
        self.monitor_store = monitor_store
        self._settings = settings
        self._log = logger or (lambda message: None)
        self._tftp_bind = tftp_bind or (lambda: "")
        self._lock = threading.Lock()
        #: token -> 待确认的那次提交（参数留在服务端）
        self._pending: dict = {}
        #: batch -> 这次执行的结果（「显示全部回显」按钮回来取，卡片里塞不下）
        self._results: dict = {}
        #: 正在跑的任务数，用来挡住同时点一堆卡片的场面
        self._running = 0

    # ------------------------------------------------------------ 权限与开关
    def _webhook(self) -> dict:
        return self._settings() or {}

    def enabled(self) -> bool:
        return bool(self._webhook().get("feishu_cmd_enabled"))

    def allowed(self, ids: dict | set | list | None, who: str = "") -> bool:
        """白名单校验：user_id / open_id / union_id 命中任意一个就算通过。"""
        white = set(_split_ids(self._webhook().get("feishu_cmd_users")))
        if not white:
            return False  # 白名单为空 = 谁都不许，安全优先
        candidates = set()
        if isinstance(ids, dict):
            candidates = {str(value).strip() for value in ids.values() if value}
        elif isinstance(ids, (list, tuple, set)):
            candidates = {str(value).strip() for value in ids if value}
        if who:
            candidates.add(str(who).strip())
        candidates.discard("")
        return bool(candidates & white)

    # ------------------------------------------------------------ 卡片动作
    def handle_action(self, payload: dict) -> dict:
        """处理一次卡片回调，返回 ``{ok, message, card}``（与告警按钮同一套协议）。"""
        payload = payload or {}
        act = str(payload.get("act") or "").strip()
        form = payload.get("form") if isinstance(payload.get("form"), dict) else {}
        value = payload.get("value") if isinstance(payload.get("value"), dict) else {}
        ids = payload.get("ids") or {}
        who = str(payload.get("operator") or "")

        if not self.enabled():
            return {"ok": False, "message": "远程执行功能未开启",
                    "card": card.error_card("远程执行未开启",
                                            "请管理员在「监控 → 告警设置 → 飞书自建应用」里打开"
                                            "「允许远程执行命令」。")}
        if not self.allowed(ids, who):
            self._log("飞书远程执行被拒：%s 不在白名单" % (who or "未知用户"))
            return {"ok": True, "message": "没有执行权限",
                    "card": card.denied_card(self._display_id(ids, who))}

        if act == "cancel":
            return {"ok": True, "message": "已取消", "card": card.pick_card(
                self.nac_store.list_templates())}

        if act == "pick":
            return self._pick(form, value)

        if act == "run":
            return self._submit(form, value, ids, who, payload)

        if act == "confirm":
            return self._confirm(str(value.get("token") or ""), ids, who, payload)

        if act in ("expand", "collapse"):
            return self._expand(str(value.get("batch") or ""), act == "expand")

        return {"ok": False, "message": "不支持的卡片动作：%s" % (act or "空")}

    def _display_id(self, ids, who: str) -> str:
        if isinstance(ids, dict) and ids.get("open_id"):
            return str(ids.get("open_id"))
        return str(who or "")

    def _pick(self, form: dict, value: dict) -> dict:
        """选完模板：回一张带该模板参数的表单卡。"""
        template_id = _to_int(form.get("tid") or value.get("tid"))
        template = self.nac_store.get_template(template_id)
        if not template:
            return {"ok": False, "message": "模板不存在",
                    "card": card.error_card("模板不存在",
                                            "这个模板可能已经被删除了，请重新选一个。")}
        devices = self.monitor_store.list_devices()
        return {"ok": True, "message": "请填写参数",
                "card": card.form_card(template, devices)}

    def _submit(self, form: dict, value: dict, ids: dict, who: str,
                payload: dict) -> dict:
        """填完参数点执行：解析表单 → 危险判定 → 直接跑或弹确认。"""
        template_id = _to_int(value.get("tid") or form.get("tid"))
        template = self.nac_store.get_template(template_id)
        if not template:
            return {"ok": False, "message": "模板不存在",
                    "card": card.error_card("模板不存在",
                                            "这个模板可能已经被删除了，请重新选一个。")}

        device_ids, missing = self._parse_devices(form)
        if device_ids is None:
            return {"ok": False, "message": "设备填得不对",
                    "card": card.error_card("没有找到这些设备", missing)}
        if not device_ids:
            return {"ok": False, "message": "请先选择设备",
                    "card": card.error_card("没有选择设备",
                                            "至少选一台设备再点执行。")}

        values = {key[4:]: str(val) for key, val in form.items()
                  if key.startswith("var_") and str(val).strip()}
        mac = str(form.get("mac") or "").strip()
        target = self._target_text(device_ids)

        risky = self._risky_labels(template)
        if risky:
            token = secrets.token_hex(8)
            with self._lock:
                self._sweep_pending()
                self._pending[token] = {
                    "tid": template_id, "device_ids": device_ids, "values": values,
                    "mac": mac, "who": who, "ids": dict(ids or {}),
                    "ts": time.time(), "message_id": str(payload.get("message_id") or ""),
                    "chat_id": str(payload.get("chat_id") or ""),
                }
            return {"ok": True, "message": "这条模板会改设备配置，请再确认一次",
                    "card": card.confirm_card(template, target, risky, token)}

        return self._launch(template, device_ids, values, mac, ids, who,
                            payload.get("message_id") or "", payload.get("chat_id") or "")

    def _confirm(self, token: str, ids: dict, who: str, payload: dict) -> dict:
        """二次确认：token 一次性、只认发起人本人。"""
        with self._lock:
            self._sweep_pending()
            item = self._pending.pop(token, None)
        if not item:
            return {"ok": False, "message": "这次确认已过期",
                    "card": card.error_card("确认已过期",
                                            "确认卡片 10 分钟内有效，请重新 @机器人 发起。")}
        if item.get("who") and who and item["who"] != who:
            return {"ok": False, "message": "只能由发起人确认",
                    "card": card.error_card("不能代替别人确认",
                                            "这张确认卡片是别人发起的，请让发起人自己点。")}
        template = self.nac_store.get_template(item.get("tid") or 0)
        if not template:
            return {"ok": False, "message": "模板已被删除",
                    "card": card.error_card("模板不存在", "这个模板可能已经被删除了。")}
        return self._launch(template, item.get("device_ids") or [],
                            item.get("values") or {}, item.get("mac") or "",
                            ids, who, item.get("message_id") or "",
                            item.get("chat_id") or "")

    # ------------------------------------------------------------ 执行
    def _launch(self, template: dict, device_ids: list, values: dict, mac: str,
                ids: dict, who: str, message_id: str, chat_id: str) -> dict:
        """抢并发名额 → 起后台线程 → 回一张「执行中」卡片。"""
        with self._lock:
            if self._running >= MAX_RUNNING:
                return {"ok": False, "message": "已有任务在执行，请稍候",
                        "card": card.error_card(
                            "任务排队中",
                            "当前已有 %d 个任务在跑，等它们执行完再点。" % self._running)}
            self._running += 1

        target = self._target_text(device_ids)
        self._log("飞书远程执行「%s」→ %s（发起人 %s）"
                  % (template.get("name") or "-", target, who or "-"))
        thread = threading.Thread(
            target=self._run,
            args=(template, device_ids, values, mac, who, message_id, chat_id),
            name="feishu-cmd", daemon=True,
        )
        thread.start()
        return {"ok": True, "message": "已提交，正在执行",
                "card": card.busy_card(template, target, who)}

    def _run(self, template: dict, device_ids: list, values: dict, mac: str,
             who: str, message_id: str, chat_id: str) -> None:
        """后台线程：渲染 → 逐台下发 → 把结果卡贴回原消息。"""
        started = time.time()
        target = self._target_text(device_ids)
        try:
            plan = nac_plan.build_plan(
                self.nac_store, self.monitor_store,
                {"template_id": template.get("id"), "device_ids": device_ids,
                 "values": values, "mac": mac},
                tftp_bind=str(self._tftp_bind() or ""),
            )
        except (nac.NacError, ValueError) as exc:
            self._finish(message_id, chat_id,
                         card.error_card("参数不对，没有下发", str(exc)))
            return
        except Exception as exc:  # noqa: BLE001 - 线程里出错不能静默
            self._finish(message_id, chat_id,
                         card.error_card("执行准备失败", "渲染命令时出错：%s" % exc))
            return

        try:
            outcome = nac_plan.execute_plan(
                self.nac_store, plan, operator="飞书:%s" % (who or "unknown"))
        except Exception as exc:  # noqa: BLE001
            self._finish(message_id, chat_id,
                         card.error_card("执行失败", "下发过程中出错：%s" % exc))
            return

        elapsed = time.time() - started
        self._log("飞书远程执行「%s」→ %s 完成：成功 %s / 共 %s，用时 %.1f 秒"
                  % (template.get("name") or "-", target,
                     outcome.get("success"), outcome.get("total"), elapsed))
        batch = self._remember(template, target, who, elapsed, outcome)
        self._finish(message_id, chat_id,
                     card.result_card(template, target, outcome, who, elapsed, batch))

    def _finish(self, message_id: str, chat_id: str, payload: dict) -> None:
        """结果回填：优先原地更新那张卡片，更新不了就另发一条。"""
        with self._lock:
            self._running = max(0, self._running - 1)
        settings = self._webhook()
        app_id = str(settings.get("feishu_app_id") or "").strip()
        app_secret = str(settings.get("feishu_app_secret") or "").strip()
        chat_id = str(chat_id or settings.get("feishu_chat_id") or "").strip()
        token, error = feishu_app.get_token(app_id, app_secret)
        if not token:
            self._log("飞书执行结果没能回填：%s" % error)
            return
        updated, last = False, ""
        if message_id:
            try:
                updated, last = feishu_app.update_card(token, message_id, payload)
            except Exception as exc:  # noqa: BLE001
                last = str(exc)
        if updated:
            return
        if chat_id:
            try:
                sent, send_error = feishu_app.send_card(token, chat_id, payload)
            except Exception as exc:  # noqa: BLE001
                sent, send_error = "", str(exc)
            if sent:
                return
            last = send_error or last
        self._log("飞书执行结果没能回填（%s）" % (last or "缺少 chat_id"))

    # ------------------------------------------------- 回显展开 / 收起
    def _remember(self, template: dict, target: str, who: str, elapsed: float,
                  outcome: dict) -> str:
        """把这次的结果留在内存里，返回一个 batch 编号。

        卡片 ``value`` 有长度上限、更放不下整段回显，所以按钮只带编号回来，
        点「显示全部回显」时再从这里取数据重渲染。
        """
        batch = secrets.token_hex(4)
        now = time.time()
        with self._lock:
            self._sweep_results(now)
            if len(self._results) >= MAX_RESULT_CACHE:
                oldest = min(self._results, key=lambda key: self._results[key]["ts"])
                self._results.pop(oldest, None)
            self._results[batch] = {"template": template, "target": target, "who": who,
                                    "elapsed": elapsed, "outcome": outcome, "ts": now}
        return batch

    def _sweep_results(self, now: float) -> None:
        """清掉过期的结果缓存（调用方已持锁）。"""
        for key in [key for key, item in self._results.items()
                    if now - float(item.get("ts") or 0) > RESULT_TTL]:
            self._results.pop(key, None)

    def _expand(self, batch: str, expanded: bool) -> dict:
        """展开 / 收起回显：重渲染同一张结果卡，原地替换。"""
        now = time.time()
        with self._lock:
            self._sweep_results(now)
            hit = self._results.get(batch)
            if hit:
                hit["ts"] = now  # 点一次就续期，方便反复看
        if not hit:
            return {"ok": False,
                    "message": "这张卡片的回显已过期，完整内容见网页端「执行记录」"}
        return {"ok": True, "message": "已展开" if expanded else "已收起",
                "card": card.result_card(hit["template"], hit["target"], hit["outcome"],
                                         hit["who"], hit["elapsed"], batch, expanded)}

    # ------------------------------------------------------------ 群消息入口
    def handle_message(self, payload: dict) -> None:
        """群里 @机器人 发了关键字：回一张入口卡（发到同一个群）。

        这个回调跑在飞书 SDK 的事件循环线程里：抛异常或长时间阻塞，后面的事件
        就全都不处理（表现就是「@机器人 没反应」），所以这里兜住所有异常，
        并且每一步都记耗时——上次卡死时日志停在「收到消息」就断了，无从定位。
        """
        started = time.time()
        try:
            self._open_pick(payload, started)
        except Exception as exc:  # noqa: BLE001
            self._log("飞书远程执行入口卡处理异常：%s" % exc)
        self._log("入口卡处理结束，共 %.0f ms" % ((time.time() - started) * 1000))

    def _open_pick(self, payload: dict, started: float) -> None:
        if not self.enabled():
            return
        chat_id = str(payload.get("chat_id") or "")
        if not chat_id:
            return
        ids = payload.get("ids") or {}
        who = str(payload.get("operator") or "")
        settings = self._webhook()
        token, error = feishu_app.get_token(
            settings.get("feishu_app_id"), settings.get("feishu_app_secret"))
        if not token:
            self._log("飞书远程执行入口卡没能发送：%s（取 token 用时 %.0f ms）"
                      % (error, (time.time() - started) * 1000))
            return
        if not self.allowed(ids, who):
            payload_card = card.denied_card(self._display_id(ids, who))
        else:
            mark = time.time()
            templates = self.nac_store.list_templates()
            self._log("入口卡：查到 %d 条命令模板（%.0f ms）"
                      % (len(templates), (time.time() - mark) * 1000))
            payload_card = card.pick_card(templates)
        mark = time.time()
        try:
            message_id, send_error = feishu_app.send_card(token, chat_id, payload_card)
            self._log("入口卡：发送%s（%.0f ms）"
                      % ("" if message_id else "失败 " + str(send_error or "没有返回 message_id"),
                         (time.time() - mark) * 1000))
        except Exception as exc:  # noqa: BLE001
            self._log("飞书远程执行入口卡没能发送：%s" % exc)

    # ------------------------------------------------------------ 参数解析
    def _sweep_pending(self) -> None:
        """清掉过期的待确认项（调用方已持锁）。"""
        now = time.time()
        for token in [key for key, item in self._pending.items()
                      if now - float(item.get("ts") or 0) > CONFIRM_TTL]:
            self._pending.pop(token, None)

    def _parse_devices(self, form: dict) -> tuple:
        """从表单里取设备：优先多选下拉，退化成手填时按名字 / IP 反查。

        返回 ``(device_ids, 提示)``：``device_ids`` 为 ``None`` 表示手填里有认不出
        的设备，``提示`` 里写清楚是哪几个。
        """
        picked = form.get("devices")
        if isinstance(picked, list) and picked:
            return [_to_int(item) for item in picked if _to_int(item)], ""
        if isinstance(picked, str) and picked.strip():
            return [_to_int(picked)], ""
        text = str(form.get("devices_text") or "").strip()
        if not text:
            return [], ""
        wanted = _split_ids(text)
        devices = self.monitor_store.list_devices()
        by_name, by_ip, ids, unknown = {}, {}, [], []
        for item in devices:
            name = str(item.get("name") or "").strip().lower()
            ip = str(item.get("ip") or "").strip()
            if name:
                by_name[name] = item
            if ip:
                by_ip[ip] = item
        for token in wanted:
            hit = by_ip.get(token) or by_name.get(token.lower())
            if hit and _to_int(hit.get("id")) not in ids:
                ids.append(_to_int(hit.get("id")))
            elif not hit:
                unknown.append(token)
        if unknown:
            return None, "没有找到：%s\n请填设备名或 IP，用逗号分隔。" % "、".join(unknown[:10])
        return ids, ""

    def _target_text(self, device_ids: list) -> str:
        """执行目标的一句话描述，卡片上显示用。"""
        devices = {_to_int(item.get("id")): item
                   for item in self.monitor_store.list_devices()}
        names = [card.device_label(devices[item]) for item in device_ids if item in devices]
        if not names:
            return "%d 台设备" % len(device_ids)
        if len(names) <= 3:
            return "、".join(names)
        return "%s 等 %d 台" % ("、".join(names[:3]), len(names))

    def _risky_labels(self, template: dict) -> list:
        """这条模板命中哪些危险类型（用于决定要不要二次确认）。"""
        labels = []
        for line in nac.split_commands(template.get("content") or ""):
            for label in nac.command_warnings(line):
                if label in RISKY_LABELS and label not in labels:
                    labels.append(label)
        return labels[:MAX_RISKY_LABELS]
