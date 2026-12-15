"""重查询进度板：告诉页面「现在在算什么、算了多久、大概还要多久」。

SQLite 的单条 SQL 给不出真实百分比：要么把查询按行段/时间段拆片（``GROUP BY``
拆完还得合并中间结果，改写成本和出错风险都高），要么就只能按已用时间估。这里选
后者 —— 同一类查询最近几次花多久，就拿这个平均值当分母，算已用时间的比例，封顶
95%，真正算完才跳到 100%。第一次跑没有基准，就只显示已用时间和「首次运行」。

进度不是逐条 SQL 手工埋的：所有重查询都过 :mod:`server.heavy` 的闸门，在那里
统一上报，所以页面、缓存、后台刷新、导出全都能自动出现在右上角，不用改 SQL。
"""

from __future__ import annotations

import json
import os
import threading
import time

# 算完之后还在页面上停留多久（让 100% 能被看见）
FINISH_KEEP = 2.5
# 每类查询保留最近几次耗时用来取平均
HISTORY_KEEP = 5
# 同时显示的任务上限，防止异常情况下堆成一片
MAX_TASKS = 12
# 跑得太快的查询不往页面上弹：一次页面刷新会顺带触发四五个小统计，
# 每条都闪一下反而像报错。跑够 0.8 秒才算「值得告诉用户」。
RUN_SHOW_MIN = 0.8
# 算完的卡片也要够久才留一会儿；太快的不显示，免得 100% 一闪而过
DONE_SHOW_MIN = 1.5
# 耗时统计落盘的节流间隔（秒）
SAVE_INTERVAL = 10.0

# 查询 key -> 页面上的中文名。没列到的走 :func:`label_for` 的兜底规则，
# 新增查询时忘了登记也不会显示成一串英文。
LABELS = {
    "home:src_ip_stats": "URL 概览 · 今日 TOP IP",
    "overview": "非法记录 · 概览统计",
    "overview:page": "非法记录 · 概览分页",
    "records:total": "非法记录 · 总数统计",
    "filters:firewalls": "筛选 · 防火墙清单",
    "filters:domains": "筛选 · 域名清单",
    "logcenter:records:search": "日志中心 · 检索",
    "logcenter:status": "日志中心 · 条数统计",
    "monitor:sample_stats": "设备监控 · 采样点数",
    "monitor:spark": "设备监控 · 曲线",
    "rollup:illegal": "非法记录 · 汇总表回填",
    "rollup:today": "非法记录 · 今日对账",
    "rollup:log": "日志中心 · 汇总表回填",
}


def label_for(key: str) -> str:
    """把查询 key 翻成页面上看得懂的名字。"""
    key = str(key or "")
    if key in LABELS:
        return LABELS[key]
    if key.startswith("filters:"):
        return "筛选 · 下拉选项"
    if key.startswith("db:daily"):
        return "日志 · 按天曲线"
    if key.startswith("db:"):
        return "日志 · 整表计数"
    if key.startswith("logcenter:"):
        return "日志中心 · 统计"
    if key.startswith("monitor:"):
        return "设备监控 · 统计"
    return key or "查询"


class Board:
    """进程内唯一的进度板；线程安全，``snapshot()`` 只读内存不碰库。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tasks: dict = {}
        self._seq = 0
        self._history: dict = {}
        self._path = ""
        self._logger = None
        self._saved_at = 0.0

    # ------------------------------------------------------------ 生命周期
    def attach(self, path: str, logger=None) -> None:
        """挂上耗时统计的文件（``data/progress_stats.json``），重启后仍有估算基准。"""
        self._path = str(path or "")
        self._logger = logger
        self._load()

    def _load(self) -> None:
        if not self._path:
            return
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        for key, values in data.items():
            if not isinstance(values, list):
                continue
            got = []
            for value in values:
                if isinstance(value, (int, float)) and value > 0:
                    got.append(float(value))
            if got:
                self._history[str(key)] = got[-HISTORY_KEEP:]

    def _save(self) -> None:
        """把耗时统计写回文件；失败就算了，只是下次少了估算基准。"""
        if not self._path:
            return
        with self._lock:
            data = {key: list(values) for key, values in self._history.items()}
        try:
            folder = os.path.dirname(self._path)
            if folder:
                os.makedirs(folder, exist_ok=True)
            tmp = self._path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
            os.replace(tmp, self._path)
        except Exception:
            pass

    # ------------------------------------------------------------ 任务
    def _expected(self, key: str) -> float:
        with self._lock:
            values = self._history.get(key) or []
            if not values:
                return 0.0
            return sum(values) / len(values)

    def begin(self, key: str, label: str | None = None, detail: str = "",
              source: str = "") -> int:
        """登记一个正在跑的重查询，返回任务号（给 :meth:`end` 用）。"""
        key = str(key or "query")
        label = label or label_for(key)
        expected = self._expected(key)
        now = time.time()
        with self._lock:
            # 先清掉早就结束的，别让列表无限长
            for tid in [t for t, item in self._tasks.items()
                        if item["state"] == "done" and now - item["ended"] > FINISH_KEEP]:
                self._tasks.pop(tid, None)
            if len(self._tasks) >= MAX_TASKS:
                for tid in [t for t, item in sorted(self._tasks.items())
                            if item["state"] == "done"]:
                    self._tasks.pop(tid, None)
                    if len(self._tasks) < MAX_TASKS:
                        break
            self._seq += 1
            tid = self._seq
            self._tasks[tid] = {
                "key": key,
                "label": label,
                "detail": detail,
                "source": source,
                "started": now,
                "ended": 0.0,
                "state": "run",
                "expected": expected,
                "ok": True,
            }
        return tid

    def step(self, tid: int, detail: str | None = None) -> None:
        """更新一句说明（例如「闸门被占用，直接计算」）。百分比是动态算的，不用给。"""
        if not tid or detail is None:
            return
        with self._lock:
            item = self._tasks.get(tid)
            if item is not None:
                item["detail"] = detail

    def end(self, tid: int, ok: bool = True, note: str = "") -> None:
        """任务结束：记耗时当下次的估算基准，并把状态改成已完成。"""
        if not tid:
            return
        now = time.time()
        with self._lock:
            item = self._tasks.get(tid)
            if item is None:
                return
            item["state"] = "done"
            item["ended"] = now
            item["ok"] = bool(ok)
            if note:
                item["detail"] = note
            cost = now - item["started"]
            key = item["key"]
        if cost <= 0.05:
            return
        with self._lock:
            values = self._history.setdefault(key, [])
            values.append(round(cost, 3))
            del values[:-HISTORY_KEEP]
            should_save = now - self._saved_at >= SAVE_INTERVAL
            if should_save:
                self._saved_at = now
        if should_save:
            self._save()

    # ------------------------------------------------------------ 读取
    def snapshot(self) -> list:
        """给 ``/api/progress``：当前在跑的 + 刚算完还没淡出的。"""
        now = time.time()
        out = []
        with self._lock:
            for tid, item in self._tasks.items():
                elapsed = max(0.0, (item["ended"] or now) - item["started"])
                expected = float(item["expected"] or 0)
                if item["state"] == "done":
                    if elapsed < DONE_SHOW_MIN:
                        continue
                    percent = 100
                elif elapsed < RUN_SHOW_MIN:
                    continue
                elif expected > 0.2:
                    percent = int(min(95.0, max(1.0, elapsed / expected * 100.0)))
                else:
                    percent = None
                out.append({
                    "id": tid,
                    "label": item["label"],
                    "detail": item["detail"],
                    "source": item["source"],
                    "state": item["state"],
                    "elapsed": round(elapsed, 1),
                    "expected": round(expected, 1) if expected else None,
                    "percent": percent,
                    "ok": item["ok"],
                })
        out.sort(key=lambda item: item["id"])
        return out

    def busy(self) -> bool:
        with self._lock:
            return any(item["state"] == "run" for item in self._tasks.values())


board = Board()


# ---------------------------------------------------------------- 便捷入口
# 重查询闸门（server/heavy.py）只关心「登记 / 更新说明 / 结束」三件事，
# 这里是它们对模块级单例的薄封装。
def begin(key: str, label: str | None = None, detail: str = "", source: str = "") -> int:
    return board.begin(key, label=label, detail=detail, source=source)


def step(tid: int, detail: str | None = None) -> None:
    board.step(tid, detail)


def end(tid: int, ok: bool = True, note: str = "") -> None:
    board.end(tid, ok=ok, note=note)
