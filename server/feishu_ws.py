"""飞书长连接（WebSocket）：把飞书推过来的事件收回来。

飞书通道的推送方向是「本系统 → 飞书」（见 :mod:`feishu_app`）；长连接解决的是
**相反方向**的问题：不暴露公网回调地址，也能收到飞书推过来的事件。目前收两类：

* ``card.action.trigger``：告警卡片上的「确认处理 / 静默 1 小时 / 查看详情」，
  以及远程执行命令卡片上的表单提交（按 ``value.scene`` 分流）；
* ``im.message.receive_v1``：群里 @机器人 的消息，用来拉起「远程执行」入口卡。

生命周期由 :class:`service.ServiceManager` 统一管：监控设置里打开开关并填齐
App ID / App Secret 后随监控一起启停，改配置时随监控重启。

依赖官方 SDK ``lark-oapi``（``lark_oapi.ws.Client``）——本项目唯一一处第三方
运行时依赖，且只有开关打开时才会去 import，关闭时进程里不会加载它。
"""

from __future__ import annotations

import collections
import importlib.util
import json
import logging
import os
import re
import threading
import time

from .monitor_store import now_ts

#: 卡片按钮回传的动作标识，与 :func:`feishu_app.card` 里写进 value 的值对应
ACTION_ACK = "ack"          # 确认处理
ACTION_SILENCE = "silence"  # 静默一段时间
ACTION_DETAIL = "detail"    # 查看详情

#: 卡片 value 里的场景标识：``cmd`` 走远程执行（见 :mod:`feishu_cmd`）
SCENE_CMD = "cmd"

#: 认领告警时给「静默 1 小时」按钮用的时长（分钟）
SILENCE_MINUTES = 60

#: 群里 @机器人 之后打这几个词，就认为是要执行命令
COMMAND_WORDS = ("命令", "执行", "cmd")

#: 飞书文本消息里 @ 人是 ``@_user_1`` 这种占位符，先剥掉再认关键字
_MENTION_RE = re.compile(r"@_user_\d+")

#: 一个 App 只允许一条长连接，多开会互相踢，所以给个进程内的互斥提示
_CONNECT_HINT = "同一应用的飞书长连接只允许存在一条，请确认没有第二个实例在跑"


def _mask(value: str) -> str:
    """日志里不打印完整 App ID。"""
    value = str(value or "")
    return value[:6] + "..." if len(value) > 9 else (value or "-")


def _to_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def available() -> tuple:
    """官方 SDK 是否可用，返回 ``(是否可用, 错误信息)``。"""
    try:
        if importlib.util.find_spec("lark_oapi") is None:
            return False, "未安装 lark-oapi，长连接不可用（pip install lark-oapi）"
    except (ImportError, ValueError) as exc:
        return False, "检查 lark-oapi 失败：%s" % exc
    return True, ""


def configured(settings: dict) -> bool:
    """开关打开、且 App ID / App Secret 都填了，才算启用长连接。"""
    settings = settings or {}
    if not settings.get("feishu_ws_enabled"):
        return False
    return bool(str(settings.get("feishu_app_id") or "").strip()
                and str(settings.get("feishu_app_secret") or "").strip())


class FeishuLongConn:
    """一条常驻的飞书长连接。

    ``start()`` 立即返回，连接跑在内部守护线程里；``stop()`` 关掉连接并回收线程。
    业务动作通过构造时传入的两个回调交出去：

    * ``on_action(act, record_id, operator, minutes) -> dict``：告警按钮（老路径，
      签名保持不变，免得动到已经跑通的告警闭环）；
    * ``on_command(payload) -> dict``：远程执行卡片的动作，``payload`` 里带
      ``act / value / form / operator / ids / message_id / chat_id``；
    * ``on_message(payload) -> None``：群里 @机器人 的文字消息。

    卡片回调返回 ``{"ok": bool, "message": str, "card": dict | None}``：``message``
    作为卡片上弹出的 toast 文案，``card`` 非空时替换掉原卡片。
    """

    def __init__(self, app_id: str, app_secret: str, on_action, logger=None,
                 on_command=None, on_message=None, log_dir: str = ""):
        self.app_id = str(app_id or "").strip()
        self.app_secret = str(app_secret or "").strip()
        self._on_action = on_action
        self._on_command = on_command
        self._on_message = on_message
        self._logger = logger
        # 「群里 @机器人 没反应」这类问题只能靠文件日志定位：内存日志页刷新就没了，
        # 而且分不清「飞书没推过来」和「推过来被入口词/类型挡掉了」
        self.log_path = (os.path.join(log_dir, "feishu_ws.log")
                         if log_dir else "")
        self._file_lock = threading.Lock()
        self._lock = threading.Lock()
        self._thread = None
        self._client = None
        self._stopped = threading.Event()
        # 消息事件可能重推，用最近 200 条 message_id 去重（deque 够用，不必上集合）
        self._seen_ids: collections.deque = collections.deque(maxlen=200)
        # 运行状态，供监控设置页展示
        self.started_at = 0
        self.connected = False
        self.events = 0
        self.actions = 0
        self.reconnects = 0
        self.last_event_ts = 0
        self.last_error = ""

    # ------------------------------------------------------------- 对外状态
    def status(self) -> dict:
        thread = self._thread
        return {
            "running": bool(thread and thread.is_alive()),
            "connected": bool(self.connected),
            "started_at": self.started_at,
            "events": self.events,
            "actions": self.actions,
            "reconnects": self.reconnects,
            "last_event_ts": self.last_event_ts,
            "last_error": self.last_error,
        }

    # --------------------------------------------------------------- 生命周期
    def start(self) -> bool:
        """拉起连接线程，返回是否真的启动（配置不全或没装 SDK 时返回 False）。"""
        if self._thread and self._thread.is_alive():
            return True
        ok, error = available()
        if not ok:
            self.last_error = error
            self._log("飞书长连接未启动：%s" % error)
            return False
        if not self.app_id or not self.app_secret:
            self.last_error = "未配置飞书应用的 App ID / App Secret"
            self._log("飞书长连接未启动：%s" % self.last_error)
            return False
        self._stopped.clear()
        self.last_error = ""
        self._thread = threading.Thread(target=self._run, name="feishu-ws", daemon=True)
        self._thread.start()
        return True

    def stop(self, timeout: float = 5.0) -> None:
        """关连接、停事件循环、回收线程。重复调用安全。"""
        self._stopped.set()
        thread = self._thread
        self._thread = None
        self._shutdown()
        if thread and thread.is_alive():
            thread.join(timeout=timeout)
        self.connected = False
        with self._lock:
            self._client = None

    # ------------------------------------------------------------------ 内部
    def write_log_file(self, message: str) -> None:
        """把一条飞书相关日志追加到 ``<data>/logs/feishu_ws.log``。"""
        if not self.log_path:
            return
        try:
            line = "%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), message)
            with self._file_lock:
                with open(self.log_path, "a", encoding="utf-8") as handle:
                    handle.write(line)
        except OSError:
            pass

    def _log(self, message: str) -> None:
        if self._logger:
            self._logger(message)
        self.write_log_file(message)

    def _on_reconnecting(self) -> None:
        self.connected = False
        self.reconnects += 1
        self._log("飞书长连接已断开，正在重连（第 %d 次）" % self.reconnects)

    def _on_reconnected(self) -> None:
        self.connected = True
        self.last_error = ""
        self._log("飞书长连接已恢复")

    def _run(self) -> None:
        # 官方 SDK 在 import 时就把事件循环建在「当前线程」上，所以必须在
        # 本线程里 import，保证 start() 和事件循环处在同一个线程。
        try:
            import lark_oapi as lark
        except Exception as exc:
            self.last_error = "导入 lark-oapi 失败：%s" % exc
            self._log("飞书长连接启动失败：%s" % self.last_error)
            return

        self.started_at = now_ts()
        try:
            builder = lark.EventDispatcherHandler.builder("", "")
            builder = builder.register_p2_card_action_trigger(self._handle)
            if self._on_message is not None:
                # 没配远程执行就不订阅消息事件：少一个事件就少一份权限要求，
                # 开放平台那边也不用非得加「接收群消息」权限
                builder = builder.register_p2_im_message_receive_v1(self._handle_message)
                self._log("已订阅事件 im.message.receive_v1（群 @机器人）")
            else:
                self._log("未订阅 im.message.receive_v1：没有配置远程执行")
            handler = builder.build()
            # SDK 自身的 DEBUG 日志也收进同一个文件：这样能分清「飞书没推帧」
            # 和「推了但 SDK 没分发到 handler」，否则只能靠猜
            if self.log_path:
                log_path = os.path.abspath(self.log_path)
                formatter = logging.Formatter(
                    "%(asctime)s [sdk] %(levelname)s %(name)s: %(message)s")
                targets = [logging.getLogger(), logging.getLogger("lark"),
                           logging.getLogger("lark_oapi")]
                for target in targets:
                    if any(getattr(h, "baseFilename", "") == log_path
                           for h in target.handlers):
                        continue
                    sdk_handler = logging.FileHandler(log_path, encoding="utf-8")
                    sdk_handler.setFormatter(formatter)
                    target.addHandler(sdk_handler)
                for name in ("lark", "lark_oapi"):
                    sdk_logger = logging.getLogger(name)
                    sdk_logger.setLevel(logging.DEBUG)
                    # 各自已挂文件 handler，别再往 root 传，免得一条日志写两遍
                    sdk_logger.propagate = False
            client = lark.ws.Client(
                self.app_id, self.app_secret,
                log_level=lark.LogLevel.DEBUG,
                event_handler=handler,
                auto_reconnect=True,
            )
            # 重连回调只能在构造后挂，SDK 的 __init__ 不接受这两个参数
            client.on_reconnecting = self._on_reconnecting
            client.on_reconnected = self._on_reconnected
        except Exception as exc:
            self.last_error = "初始化飞书长连接失败：%s" % exc
            self._log("飞书长连接初始化失败：%s" % exc)
            return

        with self._lock:
            self._client = client
        self.connected = True
        what = "告警卡片按钮" if self._on_message is None else "告警卡片按钮 / 群 @机器人 消息"
        self._log("飞书长连接已启动（App ID %s），等待%s" % (_mask(self.app_id), what))

        try:
            client.start()  # 阻塞，直到 stop() 或内置重连彻底失败
        except Exception as exc:
            if not self._stopped.is_set():
                self.last_error = "飞书长连接已断开：%s" % exc
                self._log("飞书长连接断开：%s；%s" % (exc, _CONNECT_HINT))
        finally:
            self.connected = False
            with self._lock:
                self._client = None
            self._log("飞书长连接已退出")

    def _shutdown(self) -> None:
        """把 SDK 里那条 WebSocket 关掉并让 ``start()`` 里的死循环退出来。"""
        import asyncio

        with self._lock:
            client = self._client
        try:
            # SDK 把事件循环放在模块级全局变量里，这里借它回主线程执行协程
            import lark_oapi.ws.client as ws_client
        except Exception:
            return
        loop = getattr(ws_client, "loop", None)
        if loop is None or not loop.is_running():
            return
        if client is not None:
            try:
                asyncio.run_coroutine_threadsafe(client._disconnect(), loop).result(timeout=2)
            except Exception:
                pass
        try:
            loop.call_soon_threadsafe(loop.stop)
        except Exception:
            pass

    # ------------------------------------------------------------- 事件处理
    @staticmethod
    def _ids_of(entity) -> dict:
        """把 operator / sender 里的三种 id 都取出来，白名单按任意一种匹配。"""
        ids = {}
        for field in ("user_id", "open_id", "union_id"):
            value = str(getattr(entity, field, "") or "").strip()
            if value:
                ids[field] = value
        return ids

    def _handle(self, data):
        """卡片回调：``scene=cmd`` 走远程执行，其余仍是告警按钮。"""
        from lark_oapi.event.callback.model.p2_card_action_trigger import (
            CallBackCard,
            CallBackToast,
            P2CardActionTriggerResponse,
        )

        self.events += 1
        self.last_event_ts = now_ts()

        event = getattr(data, "event", None)
        action = getattr(event, "action", None) if event is not None else None
        value = getattr(action, "value", None) if action is not None else None
        if not isinstance(value, dict):
            value = {}
        # 表单提交的内容在 form_value 里，和按钮自带的 value 同时回传
        form = getattr(action, "form_value", None) if action is not None else None
        if not isinstance(form, dict):
            form = {}
        context = getattr(event, "context", None) if event is not None else None
        message_id = str(getattr(context, "open_message_id", "") or "")
        chat_id = str(getattr(context, "open_chat_id", "") or "")
        ids = self._ids_of(getattr(event, "operator", None))
        who = ids.get("user_id") or ids.get("open_id") or ids.get("union_id") or ""

        act = str(value.get("act") or "").strip()
        self.actions += 1
        started = time.time()

        try:
            if str(value.get("scene") or "") == SCENE_CMD and self._on_command is not None:
                result = self._on_command({
                    "scene": SCENE_CMD,
                    "act": act,
                    "value": value,
                    "form": form,
                    "operator": who,
                    "ids": ids,
                    "message_id": message_id,
                    "chat_id": chat_id,
                }) or {}
            else:
                record_id = _to_int(value.get("id"))
                minutes = _to_int(value.get("minutes"), SILENCE_MINUTES)
                # ids / chat_id 也带过去：确认处理要拿 open_id 换成飞书昵称
                result = self._on_action(act, record_id, who, minutes, ids, chat_id) or {}
        except Exception as exc:  # 回调里出错也不能把连接带崩
            result = {"ok": False, "message": "处理失败：%s" % exc}

        ok = bool(result.get("ok"))
        message = str(result.get("message") or ("已处理" if ok else "处理失败"))
        self._log("飞书卡片操作「%s」记录 %s 操作人 %s：%s（耗时 %.0f ms）"
                  % (act or "-", _to_int(value.get("id")) or message_id or "-",
                     who or "-", message, (time.time() - started) * 1000))

        response = P2CardActionTriggerResponse()
        response.toast = CallBackToast({
            "type": "success" if ok else "error",
            "content": message[:120],
        })
        card = result.get("card")
        if isinstance(card, dict) and card:
            response.card = CallBackCard({"type": "raw", "data": card})
        return response

    # ------------------------------------------------------------- 群消息
    @staticmethod
    def _message_text(raw: str) -> str:
        """文本消息的 content 是 JSON 串；@ 机器人在里面是 ``@_user_1`` 占位符。"""
        try:
            content = json.loads(raw or "{}")
        except (TypeError, ValueError):
            return ""
        text = str((content or {}).get("text") or "")
        return _MENTION_RE.sub(" ", text).strip()

    @staticmethod
    def _is_command_text(text: str) -> bool:
        """认「命令 / 执行 / cmd」三个入口词。中文词后面不要求空格。"""
        lowered = str(text or "").strip().lower()
        if not lowered:
            return False
        for word in COMMAND_WORDS:
            if lowered == word or lowered.startswith(word + " "):
                return True
            if not word.isascii() and lowered.startswith(word):
                return True
        return False

    @staticmethod
    def _mentions_bot(message) -> bool:
        """事件里有没有 @ 到机器人本人。"""
        mentions = getattr(message, "mentions", None) or []
        for mention in mentions:
            if isinstance(mention, dict):
                kind = mention.get("mentioned_type")
            else:
                kind = getattr(mention, "mentioned_type", None)
            if str(kind or "") == "bot":
                return True
        return False

    def _handle_message(self, data):
        """群里 @机器人 的文本消息：只认入口词，其余消息一概不理。"""
        self.events += 1
        self.last_event_ts = now_ts()

        event = getattr(data, "event", None)
        message = getattr(event, "message", None)
        if message is None:
            self._log("收到消息事件，但没有 message 字段，忽略")
            return
        message_id = str(getattr(message, "message_id", "") or "")
        chat_id = str(getattr(message, "chat_id", "") or "")
        if message_id:
            # 长连接偶尔会重推同一条消息，重复弹卡片很烦
            if message_id in self._seen_ids:
                return
            self._seen_ids.append(message_id)
        # 字段名按 SDK 模型来：EventMessage.message_type；
        # sender 挂在事件顶层（P2ImMessageReceiveV1Data.sender），不在 message 上
        msg_type = str(getattr(message, "msg_type", "")
                       or getattr(message, "message_type", "") or "")
        text = self._message_text(getattr(message, "content", "") or "")
        hit = self._is_command_text(text)
        # 只 @ 了机器人、后面没跟字的（@ 完顺手回车就发出去了）也算入口：
        # 否则用户会一直觉得「没反应」。白名单和卡片的二次确认仍然把着关
        if not hit and not text and self._mentions_bot(message):
            hit = True
        sender = getattr(event, "sender", None) or getattr(message, "sender", None)
        ids = self._ids_of(getattr(sender, "sender_id", None)) if sender else {}
        who = ids.get("user_id") or ids.get("open_id") or ids.get("union_id") or ""
        # 推送延迟：create_time 是用户在飞书里发出的时刻。差十几秒通常意味着
        # 飞书先把事件推给了另一条（没应答的）长连接，超时后才重投到本连接
        try:
            delay = time.time() - int(getattr(message, "create_time", 0) or 0) / 1000.0
        except (TypeError, ValueError):
            delay = 0.0
        # 每条都落一行：这样能分清「飞书没推」和「推了但被这里挡掉」
        self._log("收到消息 id=%s chat=%s type=%s 发送者=%s 文本=%r 命中入口词=%s 推送延迟=%.1fs"
                  % (message_id or "-", chat_id or "-", msg_type or "-",
                     who or "-", text[:60], "是" if hit else "否", delay))
        # 实测部分事件里 msg_type 解析出来是空的，不能因此把消息丢掉；
        # 入口词已经判定过，真正的非文本消息也提取不出 text
        if msg_type and msg_type != "text":
            return
        if not hit:
            return

        self.actions += 1
        started = time.time()
        try:
            self._on_message({
                "chat_id": chat_id,
                "message_id": message_id,
                "operator": who,
                "ids": ids,
                "text": text,
            })
        except Exception as exc:  # 消息回调出错同样不能把连接带崩
            self._log("处理飞书群消息失败：%s" % exc)
        # 回调里会同步发卡片，卡多久直接决定「反应快不快」，落一行便于排查
        self._log("消息处理耗时 %.0f ms" % ((time.time() - started) * 1000))
