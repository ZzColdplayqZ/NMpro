"""命令模板的定时任务：到点自动下发，失败了发告警。

- 计划怎么算：``next_run_ts`` 支持每天 / 每周 / 每月 / 间隔 / 仅一次五类，算出来的
  "下次该跑的时刻"存在任务表里，重启也不会把节奏打乱；「仅一次」存的是绝对时刻，
  跑完（或错过太久）自动停用，不会重复执行；
- 谁在跑：``NacTaskRunner`` 一条后台线程，每 20 秒扫一遍到点的任务，调 ``nac_plan``
  （和手工下发、预览同一份实现）渲染并逐台下发，执行记录的 operator 写"定时任务"，
  在「网络访问控制 → 执行记录」里一眼能认出来；
- 失败了怎么办：一轮跑完汇总成**一条**告警（一次挂 20 台也只发一条，不刷屏），
  挂进设备告警列表，同时按任务配的通道推送。
"""

from __future__ import annotations

import calendar
import datetime
import threading
import time

from . import nac
from . import nac_plan
from .collector import PushWorker
from .database import now_ts
from .monitor_store import KIND_DEVICE, LEVELS, LEVEL_WARNING

# 执行记录里的操作人字段：一眼区分定时跑的与人工点的
OPERATOR = "定时任务"
# 扫描间隔（秒）：到点误差最多这么大，运维场景足够
CHECK_SECONDS = 20.0
# 间隔型任务的取值范围（分钟）：最短 1 分钟，最长 7 天
MIN_INTERVAL = 1
MAX_INTERVAL = 7 * 24 * 60
# 错过太久（比如关机放了一周）就不再补跑，直接重排下一次，免得开机瞬间一堆任务齐发
CATCHUP_LIMIT = 86400
# 「仅一次」的宽限：到点后这么多秒内还没跑上就补跑一次，再晚就直接停用
# （一次性任务的意义就在那个时刻，迟到一小时再写设备反而误事）
ONCE_GRACE = 600

FREQS = ("daily", "weekly", "monthly", "interval", "once")
FREQ_LABELS = {"daily": "每天", "weekly": "每周", "monthly": "每月",
               "interval": "间隔", "once": "仅一次"}
WEEKDAY_NAMES = ("周一", "周二", "周三", "周四", "周五", "周六", "周日")


def parse_flag(value, default: int = 1) -> int:
    """把界面上的开关（1/0、true/false、"on/off"）统一成 1 / 0，空值走默认。"""
    raw = "" if value is None else str(value).strip().lower()
    if not raw:
        return 1 if default else 0
    return 0 if raw in ("0", "false", "no", "off", "关") else 1


def parse_time_of_day(text, default=(2, 30)) -> tuple:
    """"02:30" → (2, 30)；写得不像时间就退回默认值，别让一条脏配置把任务卡死。"""
    raw = str(text or "").strip()
    for sep in (":", "：", "."):
        if sep in raw:
            head, _, tail = raw.partition(sep)
            try:
                hour, minute = int(head), int(tail)
            except ValueError:
                return default
            if 0 <= hour <= 23 and 0 <= minute <= 59:
                return hour, minute
            return default
    return default


def parse_weekdays(text) -> list:
    """把 "1,3,5" 解析成 [1, 3, 5]（1=周一 … 7=周日），去重排序。

    界面交上来的既可能是逗号分隔的字符串（定时任务），也可能是勾选框数组
    ``[1, 3]``（信息通知把勾选结果原样放进 JSON 里）——直接 ``str()`` 数组会变成
    ``"[1, 3]"``，一个都解析不出来，所以两种都收。
    """
    if isinstance(text, (list, tuple, set)):
        raw = ",".join(str(item) for item in text)
    else:
        raw = str(text or "")
    days = set()
    for chunk in raw.replace("，", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            day = int(chunk)
        except ValueError:
            continue
        if 1 <= day <= 7:
            days.add(day)
    return sorted(days)


def parse_moment(value) -> float:
    """把「2026-11-20 14:00」/「2026-11-20T14:00」/ epoch 秒统一成 epoch 秒。

    认不出来返回 0：由调用方决定是报错还是退回默认，别在这里抛。
    """
    if isinstance(value, (int, float)):
        return float(value) if value > 0 else 0.0
    raw = str(value or "").strip()
    if not raw:
        return 0.0
    if raw.isdigit():
        return float(raw)
    raw = raw.replace("T", " ").replace("/", "-").replace("：", ":")
    for text in (raw[:19], raw[:16], raw[:10]):
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                return time.mktime(datetime.datetime.strptime(text, fmt).timetuple())
            except ValueError:
                continue
    return 0.0


def normalize_task(data: dict, current: dict | None = None) -> dict:
    """把界面上交来的字段夹成合法的计划；缺项沿用原值，再缺就用默认。

    校验只做"能不能算出一个合法计划"这一层，模板是否存在、设备是否选好由接口层管。
    """
    base = dict(current or {})
    name = str(data.get("name", base.get("name") or "")).strip()
    if not name:
        raise nac.NacError("请填写任务名称")
    freq = str(data.get("freq", base.get("freq") or "daily")).strip() or "daily"
    if freq not in FREQS:
        raise nac.NacError("执行周期不认识：%s" % freq)
    weekdays = parse_weekdays(data.get("weekdays", base.get("weekdays")))
    if freq == "weekly" and not weekdays:
        raise nac.NacError("每周执行至少要选一个星期几")
    try:
        day = int(data.get("day", base.get("day") or 1))
    except (TypeError, ValueError):
        day = 1
    try:
        interval = int(data.get("interval_minutes", base.get("interval_minutes") or 60))
    except (TypeError, ValueError):
        interval = 60
    # 仅一次：界面传 once_at（datetime-local 的 "2026-11-20T14:00"）或 once_ts（epoch 秒）
    once_ts = 0
    if freq == "once":
        raw_once = data.get("once_at")
        if raw_once in (None, ""):
            raw_once = data.get("once_ts", base.get("once_ts") or 0)
        once_ts = int(parse_moment(raw_once))
        if not once_ts:
            raise nac.NacError("请选择「仅一次」的执行日期和时间")
        # datetime-local 只到分钟，选"此刻"时秒数已经过了，留一点宽容
        if once_ts < int(time.time()) - 60:
            raise nac.NacError("这个执行时间已经过了，请重新选一个时间点")
    return {
        "name": name[:60],
        "freq": freq,
        "at_time": str(data.get("at_time", base.get("at_time") or "02:30")).strip()[:5]
                   or "02:30",
        "weekdays": ",".join(str(item) for item in weekdays),
        "day": max(1, min(31, day)),
        "once_ts": once_ts,
        "interval_minutes": max(MIN_INTERVAL, min(MAX_INTERVAL, interval)),
        "channels": str(data.get("channels", base.get("channels") or "")).strip()[:120],
        "notify": parse_flag(data.get("notify", base.get("notify")), default=1),
        "enabled": parse_flag(data.get("enabled", base.get("enabled")), default=1),
        "remark": str(data.get("remark", base.get("remark") or "")).strip()[:200],
    }


def describe(task: dict) -> str:
    """人话描述计划："每天 02:30" / "每周 一、三、五 02:30" / "每月 1 日 02:30" / "每 60 分钟"。"""
    freq = str(task.get("freq") or "daily")
    if freq == "once":
        stamp = int(task.get("once_ts") or 0)
        if not stamp:
            return "仅一次（未定时间）"
        return "仅一次 " + time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))
    if freq == "interval":
        minutes = max(MIN_INTERVAL, int(task.get("interval_minutes") or 60))
        if minutes % 1440 == 0:
            return "每 %d 天" % (minutes // 1440)
        if minutes % 60 == 0:
            return "每 %d 小时" % (minutes // 60)
        return "每 %d 分钟" % minutes
    hour, minute = parse_time_of_day(task.get("at_time"))
    moment = " %02d:%02d" % (hour, minute)
    if freq == "weekly":
        days = parse_weekdays(task.get("weekdays"))
        if not days:
            return "每天" + moment
        # 说成"每周一、三、五"，重复的"周"字省掉，短一点更像运维平时念的
        names = "、".join(WEEKDAY_NAMES[item - 1][1:] for item in days)
        return "每周" + names + moment
    if freq == "monthly":
        return "每月 %d 日%s" % (max(1, min(31, int(task.get("day") or 1))), moment)
    return "每天" + moment


def _at_day(now: float, offset: int, hour: int, minute: int) -> float:
    """now 之后第 offset 天的 hour:minute（本地时区）。"""
    day = (datetime.datetime.fromtimestamp(now) + datetime.timedelta(days=offset)).date()
    return time.mktime((day.year, day.month, day.day, hour, minute, 0, 0, 0, -1))


def _month_day(now: float, offset: int, hour: int, minute: int, wanted: int) -> float:
    """now 往后第 offset 个月的当天 hour:minute；当月没这一天（如 31 号）就顺延到月末。"""
    today = datetime.datetime.fromtimestamp(now).date()
    month_index = today.month - 1 + offset
    year = today.year + month_index // 12
    month = month_index % 12 + 1
    day = min(wanted, calendar.monthrange(year, month)[1])
    return time.mktime((year, month, day, hour, minute, 0, 0, 0, -1))


def next_run_ts(task: dict, now: float | None = None) -> int:
    """算出"现在之后"的第一个执行时刻（epoch 秒）。"""
    now = time.time() if now is None else float(now)
    freq = str(task.get("freq") or "daily")
    if freq == "once":
        # 一次性任务：就是存的绝对时刻；已经过了就返回 0，调度层据此直接停用
        stamp = int(task.get("once_ts") or 0)
        return stamp if stamp > now else 0
    if freq == "interval":
        step = max(MIN_INTERVAL, int(task.get("interval_minutes") or 60)) * 60
        last = int(task.get("last_ts") or 0)
        if not last:
            # 新建的任务：先等一个间隔再跑第一次，免得保存的瞬间就打设备
            return int(now) + step
        nxt = last + step
        while nxt <= now:
            # 间隔型从上次执行往后推，重启 / 补跑都不会把节奏打乱
            nxt += step
        return int(nxt)
    hour, minute = parse_time_of_day(task.get("at_time"))
    if freq == "weekly":
        days = parse_weekdays(task.get("weekdays")) or [1]
        for offset in range(0, 8):
            stamp = _at_day(now, offset, hour, minute)
            weekday = datetime.datetime.fromtimestamp(stamp).weekday() + 1
            if stamp > now and weekday in days:
                return int(stamp)
        return int(_at_day(now, 7, hour, minute))
    if freq == "monthly":
        wanted = max(1, min(31, int(task.get("day") or 1)))
        for offset in range(0, 13):
            stamp = _month_day(now, offset, hour, minute, wanted)
            if stamp > now:
                return int(stamp)
        return int(_month_day(now, 12, hour, minute, wanted))
    today = _at_day(now, 0, hour, minute)
    return int(today if today > now else _at_day(now, 1, hour, minute))


class NacTaskRunner(threading.Thread):
    """定时任务调度线程：到点就按模板下发，失败按通道推一条告警。"""

    def __init__(self, nac_store, monitor_store, config, logger=None):
        super().__init__(name="nac-task-runner", daemon=True)
        self.nac_store = nac_store
        self.monitor_store = monitor_store
        self.config = config
        self.logger = logger
        # 推送线程只服务本调度器：告警记录写库 + 按通道外发（钉钉/飞书）
        self.pusher = PushWorker(monitor_store, config, logger)
        self._stop_event = threading.Event()
        self._guard = threading.Lock()
        self._locks: dict = {}
        self.last_tick = 0.0
        self.last_error = ""

    # ---------------------------------------------------------------- 生命周期
    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        self.pusher.start()
        try:
            while not self._stop_event.is_set():
                begin = time.monotonic()
                try:
                    self.tick(time.time())
                    self.last_error = ""
                except Exception as exc:  # 调度线程绝不能因为一个任务挂掉
                    self.last_error = str(exc)
                    self._log("定时任务调度出错：%s" % exc)
                elapsed = time.monotonic() - begin
                self._stop_event.wait(max(1.0, CHECK_SECONDS - elapsed))
        finally:
            self.pusher.stop()

    def status(self) -> dict:
        return {"running": self.is_alive(), "last_tick": int(self.last_tick),
                "last_error": self.last_error}

    def _log(self, message: str) -> None:
        if self.logger:
            self.logger(message)

    def _lock_of(self, task_id) -> threading.Lock:
        """每个任务一把锁：定时到点和人工点"立即执行"撞上时只跑一次。"""
        with self._guard:
            return self._locks.setdefault(int(task_id or 0), threading.Lock())

    def _tftp_bind(self) -> str:
        return str((self.config.get("tftp", default={}) or {}).get("bind_ip") or "")

    # ------------------------------------------------------------------ 调度
    def tick(self, now: float | None = None) -> None:
        """扫一遍任务表，把到点的任务跑掉；没排过下次时间的顺手排上。"""
        now = time.time() if now is None else float(now)
        self.last_tick = now
        for task in self.nac_store.list_tasks():
            if not task.get("enabled"):
                continue
            once = str(task.get("freq") or "") == "once"
            due = int(task.get("next_ts") or 0)
            if not due:
                nxt = next_run_ts(task, now)
                if nxt:
                    # 新存进来的任务（或老数据没有 next_ts）：先算好下次什么时候跑
                    self.nac_store.save_task_schedule(task["id"], nxt)
                elif once:
                    # 一次性任务的时间已经过去（跑完、或者保存后一直没轮到）：停用
                    self.nac_store.save_task({"enabled": 0}, task["id"])
                    self._log("定时任务「%s」是一次性任务，执行时刻已过，已自动停用"
                              % task.get("name"))
                continue
            if due > now:
                continue
            if once and now - due > ONCE_GRACE:
                # 一次性任务错过就是错过了，过一会儿再补跑反而容易在错误的时间动设备
                self._log("定时任务「%s」是一次性任务，已错过执行时刻 %d 分钟，跳过并停用"
                          % (task.get("name"), int((now - due) // 60)))
                self.nac_store.save_task_schedule(task["id"], 0)
                self.nac_store.save_task({"enabled": 0}, task["id"])
                continue
            if now - due > CATCHUP_LIMIT:
                # 太久没跑了（关机/宕机），补跑没意义还容易扎堆，直接重排
                self._log("定时任务「%s」错过执行时间太久，跳过本次，重排下次" % task.get("name"))
                self.nac_store.save_task_schedule(task["id"], next_run_ts(task, now))
                continue
            # 先把时间推进到下一次再执行：跑得久也不会被下一轮重复触发
            self.nac_store.save_task_schedule(task["id"], next_run_ts(task, now))
            self.run_task(task)
            if once:
                # 一次性任务跑完（不管成败）就收起来，别让「下次执行」一直挂着过去的时刻
                self.nac_store.save_task_schedule(task["id"], 0)
                self.nac_store.save_task({"enabled": 0}, task["id"])

    # ------------------------------------------------------------------ 执行
    def run_task(self, task: dict, operator: str = OPERATOR) -> dict:
        """执行一次任务：渲染 → 逐台下发 → 记录 → 按需告警。

        返回 ``{"ok", "error", "total", "success", "failed", "results"}``，
        供网页上的「立即执行」直接把结果回给界面。
        """
        task = dict(task or {})
        lock = self._lock_of(task.get("id"))
        if not lock.acquire(blocking=False):
            return {"ok": False, "error": "这个任务正在执行中，本次跳过",
                    "total": 0, "success": 0, "failed": 0, "results": []}
        started = now_ts()
        try:
            try:
                payload = {"template_id": int(task.get("template_id") or 0),
                           "device_ids": list(task.get("device_ids") or []),
                           "values": dict(task.get("var_values") or {})}
                plan = nac_plan.build_plan(self.nac_store, self.monitor_store, payload,
                                           tftp_bind=self._tftp_bind())
                outcome = nac_plan.execute_plan(self.nac_store, plan, operator=operator)
            except (nac.NacError, ValueError) as exc:
                # 模板被删了、设备没选、变量缺值：都算本轮失败，写进任务状态里
                error = str(exc)
                self.nac_store.save_task_result(task.get("id"), last_ts=int(started),
                                                ok=False, error=error, total=0, success=0)
                self._log("定时任务「%s」没跑成：%s" % (task.get("name"), error))
                if int(task.get("notify", 1)):
                    self._alert(task, {"results": [], "total": 0, "success": 0}, error)
                return {"ok": False, "error": error, "total": 0, "success": 0,
                        "failed": 0, "results": []}
        finally:
            lock.release()

        total = int(outcome.get("total") or 0)
        success = int(outcome.get("success") or 0)
        failed = total - success
        error_text = ""
        if failed:
            head = [item for item in outcome["results"] if not item.get("ok")]
            error_text = "%d/%d 台未成功：%s" % (
                failed, total, (head[0].get("error") or "未知原因")[:200])
        self.nac_store.save_task_result(task.get("id"), last_ts=int(started),
                                        ok=not failed, error=error_text,
                                        total=total, success=success)
        self._log("定时任务「%s」执行完成：%d/%d 台成功" % (task.get("name"), success, total))
        if failed and int(task.get("notify", 1)):
            self._alert(task, outcome, error_text)
        return {"ok": not failed, "error": error_text, "total": total,
                "success": success, "failed": failed,
                "results": outcome.get("results") or []}

    # ------------------------------------------------------------------ 告警
    def _alert(self, task: dict, outcome: dict, error_text: str) -> int:
        """把一轮失败汇总成一条告警：写进设备告警列表 + 按通道推送。"""
        failed = [item for item in (outcome.get("results") or []) if not item.get("ok")]
        total = int(outcome.get("total") or 0)
        success = int(outcome.get("success") or 0)
        brief = "；".join(
            "%s（%s）：%s" % (item.get("device_name") or "未知设备",
                            item.get("device_ip") or "-",
                            (item.get("error") or "未成功")[:60])
            for item in failed[:3])
        if len(failed) > 3:
            brief += "；另有 %d 台同类失败" % (len(failed) - 3)
        content = "定时任务「%s」执行失败：%s" % (
            task.get("name") or "--",
            ("%d/%d 台未成功。%s" % (len(failed), total, brief)) if total
            else (error_text or "任务没能执行"))
        # 一台没成功按「严重」，只是个别失败按「警告」；单台失败时把告警挂到那台设备上
        level = LEVELS[0] if (total and success == 0) else LEVEL_WARNING
        single = failed[0] if len(failed) == 1 else {}
        channels = [item.strip() for item in str(task.get("channels") or "").split(",")
                    if item.strip()]
        record_id = 0
        try:
            record_id = self.monitor_store.add_alert_record({
                "device_kind": KIND_DEVICE,
                "device_id": int(single.get("device_id") or 0),
                "device_name": single.get("device_name") or "",
                "rule_id": 0,
                "rule_name": "命令模板定时任务",
                "level": level,
                "metric_name": task.get("template_name") or "命令模板",
                "metric_key": "nac_task",
                "content": content,
                "channel": "",
                "pushed": 0,
            })
        except Exception as exc:  # 告警写不进去也不能影响任务本身
            self._log("写定时任务告警失败：%s" % exc)
        self._log("定时任务「%s」失败告警：%s" % (task.get("name"), content))
        if record_id and channels:
            self.pusher.submit({"id": record_id, "ts": now_ts(),
                                "device_name": single.get("device_name") or "",
                                "level": level, "rule_name": "命令模板定时任务",
                                "content": content, "channels": channels})
        return record_id


def task_view(task: dict, now: float | None = None) -> dict:
    """给界面的任务视图：补上"计划怎么说"和"下次什么时候跑"。"""
    view = dict(task or {})
    view["plan_text"] = describe(task)
    view["freq_label"] = FREQ_LABELS.get(str(task.get("freq") or ""), "每天")
    view["next_text"] = ""
    next_ts = int(task.get("next_ts") or 0)
    if next_ts:
        view["next_text"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(next_ts))
    last_ts = int(task.get("last_ts") or 0)
    view["last_text"] = ""
    if last_ts:
        view["last_text"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(last_ts))
    return view
