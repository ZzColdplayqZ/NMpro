"""告警引擎：按规则判断每台设备的最新指标是否触发告警。

判定流程（每轮采集后逐设备执行）：

1. 把设备的**最新指标值**（外加内置变量 ``online``）作为变量表；
2. 逐条启用中的规则求值，表达式为真即认为条件满足；
3. 条件第一次满足时记下 ``since_ts``，持续满 ``duration_sec`` 才真正告警；
4. 同一条规则在同一台设备上，两次推送之间至少间隔 ``silence_minutes``；
5. 条件恢复时把最近一条告警标记为"已恢复"。

这里只负责"生成告警记录"，真正的网络推送交给采集器里的推送线程，
以免 Webhook 超时拖慢采集节奏。
"""

from __future__ import annotations

import threading
import time

from . import expr
from .monitor_store import (
    BLANK_PREFIXES,
    KIND_CONN,
    KIND_DEVICE,
    KIND_LOG,
    KIND_NAMESPACES,
    LEVEL_WARNING,
    alert_rule_refs,
    ip_namespaced,
    namespaced,
    norm_kind,
)

# 内容模板内置变量说明，供页面做提示
DEFAULT_TPL = "设备 {device}（{ip}）的 {metric} 当前为 {value}{unit}，触发规则「{rule}」"


def log_time_text(stamp) -> str:
    """日志时间戳转可读文本；解析出来的记录只有 ts，没有现成的 time_text。"""
    try:
        value = int(stamp or 0)
    except (TypeError, ValueError):
        return ""
    if value <= 0:
        return ""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(value))


# 表达式没有引用具体指标时（例如 online == 0），用这句更通顺的文案
DEFAULT_TPL_NO_METRIC = "设备 {device}（{ip}）触发规则「{rule}」"

# 日志规则的默认文案：把这一条日志的关键列都带上，方便在手机上直接定位
DEFAULT_LOG_TPL = ("日志实例 {device} 触发规则「{rule}」\n"
                   "[{Time}] {Host} {Facility}/{Priority} {Tag} {Message}")

# 恢复通知的内置文案（规则里没填「恢复消息模板」时使用）
DEFAULT_RECOVER_TPL = "设备 {device}（{ip}）的 {metric} 已恢复到 {value}{unit}，规则「{rule}」已恢复"
DEFAULT_RECOVER_TPL_NO_METRIC = "设备 {device}（{ip}）的规则「{rule}」已恢复正常"
DEFAULT_LOG_RECOVER_TPL = "日志实例 {device} 的规则「{rule}」已恢复正常"

# 表达式连续这么多轮取不到变量，就当作"这次故障结束"。
# 设备停用、指标被删之后规则再也求不出值，"条件恢复"那条分支就走不到，
# 活动状态会永久停在 1（页面上就是永远「告警中」），必须有个兜底出口。
MISSING_ROUNDS_TO_CLOSE = 3


class AlertEngine:
    def __init__(self, store, config, logger=None):
        self.store = store
        self.config = config
        self.logger = logger
        self._lock = threading.Lock()
        self._rules: list = []
        self._cache_ts = 0.0
        # 按 IP 定位的变量（{net.10.20.1.5.cpu}）整表缓存：一轮采集里每台设备都要
        # 渲染，重复读一遍设备表太浪费
        self._ip_cache: dict = {}
        self._ip_cache_ts = 0.0
        # (类型, 设备 id, 规则 id) -> 连续取不到变量的轮数，用于结束僵尸告警状态
        self._missing: dict = {}
        self._missing_lock = threading.Lock()

    # ------------------------------------------------------------ 规则缓存
    def invalidate(self) -> None:
        with self._lock:
            self._cache_ts = 0.0
            self._ip_cache = {}
            self._ip_cache_ts = 0.0

    def ip_values(self, kind: str, device: dict, values: dict) -> dict:
        """按 IP 定位到指定设备的变量：``{net.10.20.1.5.cpu}`` 取那台设备的 CPU。

        表里存的是最近一次采样；当前这台设备手里就是本轮的真实取值，所以再用它
        覆盖同 IP 的条目，免得同一条消息里 ``{net.cpu}`` 与 ``{net.<本机 ip>.cpu}``
        数字对不上。整表 10 秒缓存。
        """
        cached = self._ip_cache
        if not cached or time.monotonic() - self._ip_cache_ts > 10:
            try:
                cached = ip_namespaced(self.store)
            except Exception as exc:  # 读设备表失败不该拖垮告警
                if self.logger:
                    self.logger("读取按 IP 的设备变量失败：%s" % exc)
                cached = {}
            self._ip_cache = cached
            self._ip_cache_ts = time.monotonic()
        context = dict(cached)
        ip = str(device.get("ip") or "").strip()
        if ip:
            ns = KIND_NAMESPACES[norm_kind(kind)]
            for key, value in (values or {}).items():
                if value is not None:
                    context["%s.%s.%s" % (ns, ip, key)] = value
        return context

    def context(self, kind: str, device: dict, values: dict, online: bool) -> dict:
        """一台设备本轮求值用的变量表：表达式与消息模板共用同一份。

        三种写法都能用：

        * 不带前缀（``cpu`` / ``mem`` / ``online``）—— 只看当前这台设备，
          两类设备用同一套名字；
        * 带命名空间前缀（``net.cpu`` / ``server.cpu``）—— 限定设备类型，
          类型对不上就没有这个变量，本轮跳过判断（``server.cpu > 80`` 只在
          服务器上判定）；
        * 前缀 + IP（``net.10.20.1.5.cpu`` / ``server.10.20.1.8.online``）——
          取指定那一台设备的值，跟当前判定的是哪台设备无关。
        """
        kind = norm_kind(kind)
        ns = KIND_NAMESPACES[kind]
        ctx = namespaced(values, kind)
        flag = 1.0 if online else 0.0
        ctx["online"] = flag
        ctx[ns + ".online"] = flag
        ctx["device"] = device.get("name") or device.get("ip") or ""
        ctx["ip"] = device.get("ip") or ""
        # 指定 IP 取值：{net.10.20.1.5.cpu} 这类，一台设备一条消息都能用
        ctx.update(self.ip_values(kind, device, values))
        ip = str(device.get("ip") or "").strip()
        if ip:
            # 当前这台设备的在线状态是本轮的真实结果，覆盖按 IP 表里那份（可能刚变）
            ctx["%s.%s.online" % (ns, ip)] = flag
        return ctx

    def _settings(self) -> dict:
        return self.config.get("monitor") or {}

    def rules(self) -> list:
        """取启用中的规则（带编译好的语法树），缓存 5 秒。"""
        with self._lock:
            if self._rules and time.monotonic() - self._cache_ts < 5:
                return self._rules
        rules = []
        for rule in self.store.list_alert_rules(enabled_only=True):
            try:
                ast = expr.compile_expr(rule["expr"])
            except expr.ExprError as exc:
                if self.logger:
                    self.logger("规则「%s」表达式无效，已跳过：%s" % (rule["name"], exc))
                continue
            rule["_ast"] = ast
            rule["_vars"] = sorted(expr.variables(ast))
            rules.append(rule)
        with self._lock:
            self._rules = rules
            self._cache_ts = time.monotonic()
        return rules

    def applies(self, rule: dict, device_id: int, kind: str = KIND_DEVICE) -> bool:
        """规则是否对这个对象生效（供测试推送挑选对象时复用）。

        设备规则不分「网络设备 / 服务器」，一条规则同时对两类设备生效；
        「适用范围 = 指定」时按带命名空间的引用比对（``net:3`` / ``server:2``），
        两类设备的自增 id 会重复，只有引用里的类型能说明是哪一台。

        日志规则（``device_kind = log``）只对日志中心的监听实例生效，引用形如
        ``log:3``；反过来设备规则也绝不会落到日志实例上。

        连通性规则（``device_kind = conn``）只对探测项生效，判定对象是
        **探测项 id**，引用形如 ``conn:11``。
        """
        kind = norm_kind(kind)
        rule_kind = norm_kind(rule.get("device_kind"))
        if kind == KIND_LOG:
            if rule_kind != KIND_LOG:
                return False
            refs = alert_rule_refs(rule)
            return not refs or ("%s:%d" % (KIND_NAMESPACES[KIND_LOG], int(device_id))) in refs
        if rule_kind == KIND_LOG:
            return False
        if kind == KIND_CONN:
            if rule_kind != KIND_CONN:
                return False
            refs = alert_rule_refs(rule)
            return not refs or ("%s:%d" % (KIND_NAMESPACES[KIND_CONN], int(device_id))) in refs
        if rule_kind == KIND_CONN:
            return False
        if rule.get("scope") != "device":
            return True
        ns = KIND_NAMESPACES[kind]
        return "%s:%d" % (ns, int(device_id)) in alert_rule_refs(rule)

    # ------------------------------------------------------------ 主流程
    def evaluate(self, device: dict, values: dict, online: bool, ts: int,
                 metric_map: dict, kind: str = KIND_DEVICE) -> list:
        """对一台设备执行全部规则，返回本轮新产生的告警（已入库、未推送）。

        规则两类设备通用，谁触发就对谁告警；``kind`` 用来区分网络设备与服务器
        ——告警状态、告警记录都要带上它，否则两类设备的自增 id 会互相串号。
        """
        kind = norm_kind(kind)
        rules = self.rules()
        if not rules:
            return []
        device_id = int(device["id"])
        silence = max(0, int(self._settings().get("silence_minutes", 10))) * 60
        fired: list = []
        # 本轮这台设备的变量表（表达式与消息模板共用），下面每条规则共用一份
        context = self.context(kind, device, values, online)

        for rule in rules:
            if not self.applies(rule, device_id, kind):
                continue
            notice = self._run_rule(rule, device, kind, context, ts, metric_map, silence)
            if notice:
                fired.append(notice)
        return fired

    # ------------------------------------------------------------ 日志实例
    def log_context(self, listener: dict, record: dict) -> dict:
        """一条日志本轮求值用的变量表：**列名即变量名**，表达式与消息模板共用。

        除表头那六列外，另外补三个：``PriorityNum`` 让规则可以直接比级别数字
        （``PriorityNum <= 3``，0 最紧急、7 最详细）；``device`` 是监听实例名、
        ``ip`` 是这条日志的**来源 IP**（发日志的那台设备，取 syslog 报文的发送方），
        于是模板能写 ``{device}`` / ``{ip}``，跟设备告警的模板习惯保持一致。
        """
        return {
            "Time": record.get("time_text") or log_time_text(record.get("ts")),
            "Host": record.get("host") or "",
            "Facility": record.get("facility") or "",
            "Priority": record.get("severity") or "",
            "Tag": record.get("tag") or "",
            "Message": record.get("message") or "",
            "PriorityNum": float(record.get("priority") or 0),
            "device": listener.get("name") or "",
            "ip": record.get("src_ip") or "",
            "online": 1.0,
        }

    def evaluate_log(self, listener: dict, records: list) -> list:
        """对刚到的一批日志逐条执行全部日志规则，返回本轮新产生的告警。

        日志的量级远高于设备轮询，所以：
        * 状态只在"命中"或"原本就在告警中"时才落库（``sparse``），避免每条日志
          都写一次状态表；
        * 规则命中但还在持续时间 / 静默期内的，状态照常推进，不重复推送。
        """
        rules = [rule for rule in self.rules()
                 if norm_kind(rule.get("device_kind")) == KIND_LOG]
        if not rules:
            return []
        listener_id = int(listener["id"])
        silence = max(0, int(self._settings().get("silence_minutes", 10))) * 60
        # 日志没有"指标表"：只给日志级别一个中文名，让 {metric} 不至于显示英文变量名
        metric_map = {"PriorityNum": {"name": "日志级别", "unit": ""}}
        fired: list = []
        for record in records:
            if not record:
                continue
            ts = int(record.get("recv_ts") or record.get("ts") or time.time())
            context = self.log_context(listener, record)
            for rule in rules:
                if not self.applies(rule, listener_id, KIND_LOG):
                    continue
                notice = self._run_rule(rule, listener, KIND_LOG, context, ts,
                                        metric_map, silence, sparse=True)
                if notice:
                    fired.append(notice)
        return fired

    # ------------------------------------------------------------ 状态机
    def _run_rule(self, rule: dict, entity: dict, kind: str, context: dict, ts: int,
                  metric_map: dict, silence: int, sparse: bool = False):
        """一条规则作用在一个对象上的状态机（设备 / 服务器 / 日志实例共用）。

        返回本次需要推送的内容（新告警或恢复通知），没有就返回 ``None``。
        ``sparse=True`` 时只在"命中"或"原本告警中"才写状态表 —— 日志逐条判定时
        没必要为每条日志都写一遍空状态。
        """
        entity_id = int(entity["id"])
        try:
            hit = expr.evaluate(rule["_ast"], context)
        except expr.ExprError:
            # 数据还没采到，本轮不判断；连续多轮都采不到就把状态收尾
            self._handle_missing(entity, rule, ts, kind)
            return None
        except Exception:
            return None
        self._forget_missing(entity_id, rule["id"], kind)

        state = self.store.get_alert_state(entity_id, rule["id"], kind)
        active = bool(state["active"])
        since = int(state["since_ts"] or 0)
        last_push = int(state["last_push_ts"] or 0)
        # 告警闭环：被静默的、或已被认领（飞书卡片/网页确认）的这一次故障，
        # 都只更新状态、不再重复推送；两者都在恢复时清零。
        silence_until = int(state.get("silence_until") or 0)
        ack_ts = int(state.get("ack_ts") or 0)
        ack_by = str(state.get("ack_by") or "")
        # 上一次「已恢复」通知的发送时间，用给恢复通知做冷却（跟告警推送的静默期分开）
        recover_ts = int(state.get("recover_ts") or 0)

        if hit:
            if not active:
                active, since = True, ts
            wait = max(0, int(rule["duration_sec"] or 0))
            ready = (ts - since) >= wait
            quiet = (ts - last_push) < silence
            muted = silence_until > ts or ack_ts > 0
            primary = self._primary(rule, context, metric_map)
            notice = None
            if ready and not quiet and not muted:
                last_push = ts
                notice = self._record(entity, rule, context, primary, since, ts, kind)
            self.store.save_alert_state(
                entity_id, rule["id"], since, last_push, True,
                primary[1] if primary else None, kind,
                silence_until, ack_ts, ack_by, recover_ts)
            return notice

        notice = None
        if active:
            marked = self.store.mark_recovered(entity_id, rule["id"], ts, kind)
            # 只有这次故障真的留下了告警记录（推过告警或至少落过一条）才补「已恢复」：
            # 瞬时尖峰只命中一轮、连持续时间都没满，从没产生过告警，这时发恢复就是
            # 一条没有对应告警的孤立消息。恢复通知本身也走静默期，同一条规则在
            # silence 内最多补发一条，避免尖峰抖动刷屏。
            if marked and (ts - recover_ts) >= silence:
                notice = self._recover_notice(entity, rule, context, metric_map, ts)
                if notice:
                    recover_ts = ts
        # 恢复时把静默计时和认领状态一并清零：之后再次满足条件属于新的一次故障，
        # 既不该被上一轮的静默期压住，也应该重新推送一遍。
        if not sparse or active:
            self.store.save_alert_state(entity_id, rule["id"], 0, 0, False, None, kind,
                                        recover_ts=recover_ts)
        return notice

    # ------------------------------------------------------------ 状态自愈
    def _forget_missing(self, device_id: int, rule_id: int, kind: str) -> None:
        """本轮取到值了，清掉「变量缺失」的计数。"""
        key = (norm_kind(kind), int(device_id), int(rule_id))
        with self._missing_lock:
            self._missing.pop(key, None)

    def _handle_missing(self, device: dict, rule: dict, ts: int, kind: str) -> None:
        """表达式取不到变量：连续多轮取不到就把这条告警状态收尾。

        设备停用、指标被删掉之后，这条规则再也求不出值，"条件恢复"那条分支
        永远走不到，``active`` 会一直停在 1（页面上就是永远「告警中」）。连续
        :data:`MISSING_ROUNDS_TO_CLOSE` 轮拿不到数据就按「这次故障结束」处理，
        之后设备恢复会重新计时、重新推送。
        """
        key = (norm_kind(kind), int(device["id"]), int(rule["id"]))
        with self._missing_lock:
            count = self._missing.get(key, 0) + 1
            self._missing[key] = count
        if count < MISSING_ROUNDS_TO_CLOSE:
            return
        with self._missing_lock:
            self._missing.pop(key, None)
        try:
            state = self.store.get_alert_state(device["id"], rule["id"], kind)
        except Exception:  # 读状态失败不该拖垮本轮采集
            return
        if not state.get("active"):
            return
        self.store.close_alert_states(ts=ts, rule_id=rule["id"],
                                      device_id=device["id"], kind=kind)
        if self.logger:
            self.logger("规则「%s」在 %s 上连续 %d 轮取不到变量，已结束其告警状态"
                        % (rule.get("name") or "",
                           device.get("name") or device.get("ip") or "", count))

    # ------------------------------------------------------------ 组装告警
    def compose(self, rule: dict, device: dict, values: dict, online: bool,
                metric_map: dict, recovering: bool = False, kind: str = KIND_DEVICE):
        """按规则渲染推送文案，**不落库、不推送**。

        供「测试推送」复用：传进来一台设备的真实取值，得到与真告警一致的
        标题/正文。表达式非法时抛 :class:`ValueError`。
        ``recovering=True`` 时改用「恢复消息模板」渲染（测试恢复通知用）。
        ``kind`` 决定指标变量归到哪个命名空间（``net.`` / ``server.``）。
        返回 ``(content, primary)``。
        """
        prepared = dict(rule)
        try:
            ast = expr.compile_expr(prepared.get("expr") or "")
        except expr.ExprError as exc:
            raise ValueError("规则触发表达式无效：%s" % exc)
        prepared["_ast"] = ast
        prepared["_vars"] = sorted(expr.variables(ast))

        context = self.context(kind, device, values, online)
        primary = self._primary(prepared, context, metric_map)
        return _content(prepared, context, primary, recovering=recovering), primary

    def compose_log(self, rule: dict, listener: dict, record: dict,
                    recovering: bool = False):
        """日志规则的文案预览：拿一条真实日志渲染，**不落库、不推送**。

        供「测试推送」复用；``recovering=True`` 时用「恢复消息模板」渲染。
        返回 ``(content, primary)``，表达式非法时抛 :class:`ValueError`。
        """
        prepared = dict(rule)
        try:
            ast = expr.compile_expr(prepared.get("expr") or "")
        except expr.ExprError as exc:
            raise ValueError("规则触发表达式无效：%s" % exc)
        prepared["_ast"] = ast
        prepared["_vars"] = sorted(expr.variables(ast))
        context = self.log_context(listener, record)
        primary = self._primary(prepared, context,
                                {"PriorityNum": {"name": "日志级别", "unit": ""}})
        return _content(prepared, context, primary, recovering=recovering), primary

    def _primary(self, rule: dict, context: dict, metric_map: dict):
        """挑出"主指标"：表达式里第一个有值的非 online 变量。

        带前缀的变量（``server.cpu`` / ``server.10.20.1.8.cpu``）拿最后一段
        （``cpu``）去指标表里找名称与单位，免得 ``{metric}`` 显示成一长串变量名。
        """
        for name in rule.get("_vars") or []:
            base = name.rsplit(".", 1)[-1]
            if base == "online" or name not in context:
                continue
            metric = metric_map.get(name) or metric_map.get(base) or {}
            return (name, context[name], metric.get("name") or base, metric.get("unit") or "")
        return None

    def _recover_notice(self, device: dict, rule: dict, context: dict,
                        metric_map: dict, ts: int):
        """组装一条「已恢复」推送，返回 ``None`` 表示不需要通知。

        恢复通知不写告警记录（原告警记录的 ``recovered_ts`` 已经标记过），
        只补一条推送，因此 ``id`` 固定为 0，推送线程不会去回填记录状态。
        没选推送通道的规则发不出去，直接跳过。
        """
        channels = [c.strip() for c in str(rule.get("channels") or "").split(",") if c.strip()]
        if not channels:
            return None
        if not recover_enabled(rule):
            return None
        primary = self._primary(rule, context, metric_map)
        return {
            "id": 0,
            "recover": True,
            "ts": ts,
            "level": rule.get("level") or LEVEL_WARNING,
            "rule_name": rule.get("name") or "",
            "content": _content(rule, context, primary, recovering=True),
            "channels": channels,
        }

    def _record(self, device: dict, rule: dict, context: dict,
                primary, since: int, ts: int, kind: str = KIND_DEVICE) -> dict:
        if primary:
            key, value, metric_name, unit = primary
        else:
            key, value, metric_name, unit = "", None, "", ""

        content = _content(rule, context, primary)
        channels = [c.strip() for c in str(rule.get("channels") or "").split(",") if c.strip()]

        record_id = self.store.add_alert_record({
            "ts": ts,
            "device_kind": norm_kind(kind),
            "device_id": device["id"],
            "device_name": device.get("name") or device.get("ip") or "",
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "level": rule.get("level") or LEVEL_WARNING,
            "metric_name": metric_name,
            "metric_key": key,
            "value": float(value) if isinstance(value, (int, float)) else None,
            "content": content,
            "channel": "",
            "pushed": 0,
        })
        return {
            "id": record_id,
            "ts": ts,
            "since_ts": since,
            "device_name": device.get("name") or device.get("ip") or "",
            "level": rule.get("level") or LEVEL_WARNING,
            "rule_name": rule["name"],
            "content": content,
            "channels": channels,
        }


def recover_enabled(rule: dict) -> bool:
    """规则的「恢复消息」开关：老规则没这个字段，按开启处理（与升级前一致）。"""
    value = (rule or {}).get("recover_enabled")
    if value is None:
        return True
    try:
        return bool(int(value))
    except (TypeError, ValueError):
        return bool(value)


def _content(rule: dict, context: dict, primary, recovering: bool = False) -> str:
    """渲染告警内容模板：把 ``{device} {value} {threshold}`` 等占位符换成实际值。

    ``recovering=True`` 时改用规则的「恢复消息模板」（``recover_tpl``），
    没填则用内置的恢复文案。模板里写另一类设备的变量（如服务器告警里写
    ``{net.cpu}``）会渲染成空，不会把占位符原样发出去。把 IP 写在中间则是指定
    那一台设备取值（``{net.10.20.1.5.cpu}``），跟当前是哪台设备触发无关。
    """
    if primary:
        _, value, metric_name, unit = primary
        shown = _fmt(value)
    else:
        metric_name, unit, shown = "", "", "-"

    options = dict(context)
    options["metric"] = metric_name
    options["rule"] = rule.get("name") or ""
    options["value"] = shown
    options["threshold"] = expr.extract_threshold(rule.get("_ast"))
    if options["threshold"] is None:
        options["threshold"] = ""
    options["level"] = rule.get("level") or LEVEL_WARNING
    options["unit"] = unit

    template = (rule.get("recover_tpl" if recovering else "content_tpl") or "").strip()
    if not template:
        if norm_kind(rule.get("device_kind")) == KIND_LOG:
            # 日志规则的默认文案按日志的六列来写，跟设备告警那套分开
            template = DEFAULT_LOG_RECOVER_TPL if recovering else DEFAULT_LOG_TPL
        elif recovering:
            template = DEFAULT_RECOVER_TPL if primary else DEFAULT_RECOVER_TPL_NO_METRIC
        else:
            template = DEFAULT_TPL if primary else DEFAULT_TPL_NO_METRIC
    return expr.render(template, options, blank_prefixes=BLANK_PREFIXES)


def _fmt(value) -> str:
    if isinstance(value, float):
        return f"{value:.4g}"
    return str(value)
