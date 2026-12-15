"""Portal 认证数据的同步：常驻线程每小时把所有 portal 服务器刷一遍。

一个「portal 服务器」= 一台设备 + 一个用户组。同步就是 SSH 登上去跑两条只读
命令（见 ``nac.PORTAL_GROUP_CMDS`` / ``PORTAL_ONLINE_CMDS``），把回显解析成
「用户名 / IP / MAC」写进 nac_portal_users；原始回显留在 nac_portals.last_raw，
解析规则跟设备版本对不上时，页面上能直接看原始回显定位。

定时线程跟着服务一起启停；页面上的「立即同步」走同一个 ``sync_portal()``，
两边共用一把锁，免得定时和手点在同一台设备上撞出两条 SSH 会话。
"""

from __future__ import annotations

import threading
import time

from . import nac

# 自动同步周期：一小时。CHECK_SECONDS 是线程醒来看一眼的间隔。
SYNC_INTERVAL = 3600
CHECK_SECONDS = 60


def mac_text(value) -> str:
    """MAC 统一成 ``AA-BB-CC-DD-EE-FF``（大写、两位一组）。

    Portal 页面上的 MAC 一律用这个格式：设备回显可能是 ``aabb-ccdd-eeff`` /
    ``aabb.ccdd.eeff`` / 冒号写法，入库和展示前都先归一；认不出来（空值、
    带别的字符凑不齐 12 位）就原样返回，不丢信息。
    """
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return nac.normalize_mac(text)
    except ValueError:
        return text


class PortalSyncer(threading.Thread):
    """每小时把 nac_portals 里的每条记录同步一次；手点同步也走它的 sync_portal。"""

    def __init__(self, nac_store, monitor_store, logger=None):
        super().__init__(name="nac-portal-sync", daemon=True)
        self.nac_store = nac_store
        self.monitor_store = monitor_store
        self.logger = logger
        self._stop_event = threading.Event()
        # 一把大锁：两台设备也串行同步，SSH 会话不要同时开一堆
        self._lock = threading.Lock()
        self.last_tick = 0.0
        self.last_error = ""

    # ---------------------------------------------------------------- 生命周期
    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            begin = time.monotonic()
            try:
                self.tick(time.time())
            except Exception as exc:  # noqa: BLE001 - 线程不能因为一条脏数据退出
                self.last_error = str(exc)
                self._log("Portal 自动同步出错：%s" % exc)
            self._stop_event.wait(max(1.0, CHECK_SECONDS - (time.monotonic() - begin)))

    def status(self) -> dict:
        return {"running": self.is_alive(), "last_tick": int(self.last_tick),
                "last_error": self.last_error, "interval": SYNC_INTERVAL}

    def _log(self, message: str) -> None:
        if self.logger:
            self.logger(message)

    # ------------------------------------------------------------------ 调度
    def tick(self, now: float | None = None) -> None:
        """扫一遍 portal 服务器，上次同步超过一小时（或从没同步过）的就跑一次。"""
        now = time.time() if now is None else float(now)
        self.last_tick = now
        for portal in self.nac_store.list_portals():
            last = int(portal.get("last_ts") or 0)
            if last and now - last < SYNC_INTERVAL:
                continue
            try:
                result = self.sync_portal(int(portal["id"]))
            except Exception as exc:  # noqa: BLE001
                result = {"ok": False, "error": str(exc)}
            if not result.get("ok"):
                self._log("Portal [%s] 自动同步失败：%s"
                          % (portal.get("device_name") or portal.get("id"),
                             result.get("error") or "未知原因"))

    # ------------------------------------------------------------------ 执行
    def sync_portal(self, portal_id: int) -> dict:
        """同步一条 portal 服务器，返回 ``{"ok", "error", "total", "online"}``。

        失败也写库（last_ok=0 + last_error），这样页面能显示"上次同步失败及原因"，
        不会停在一个永远不会更新的旧数据上还看起来像好的。
        """
        portal = self.nac_store.get_portal(portal_id)
        if not portal:
            raise nac.NacError("portal 服务器不存在")
        pid = int(portal["id"])
        with self._lock:
            try:
                device = self.monitor_store.get_device(int(portal.get("device_id") or 0),
                                                       reveal=True)
                if not device:
                    raise nac.NacError("设备已被删除，请删掉这个 portal 服务器后重新添加")
                creds = self.nac_store.device_ssh_credentials(device)
                if not creds.get("host"):
                    raise nac.NacError("设备地址为空")
                if not (creds.get("username") or "").strip():
                    raise nac.NacError("这台设备还没配置 SSH 登录凭据")
                data = nac.read_portal_data(creds, portal.get("user_group") or "system")
            except Exception as exc:  # noqa: BLE001 - 网络/凭据/解析都可能出错
                error = str(exc) or "同步失败"
                self.nac_store.save_portal_sync(pid, [], False, error)
                return {"ok": False, "error": error, "total": 0, "online": 0,
                        "portal_id": pid}

            # 一个用户名对应多条会话（多 MAC / 多 IP）时拆成多行存，展示时再合并
            rows = []
            for item in data["rows"]:
                sessions = item.get("sessions") or []
                if not sessions:
                    rows.append({"username": item["username"], "ip": "", "mac": "",
                                 "online": bool(item.get("online")),
                                 "in_group": bool(item.get("in_group"))})
                    continue
                for ses in sessions:
                    rows.append({"username": item["username"],
                                 "ip": ses.get("ip") or "", "mac": mac_text(ses.get("mac")),
                                 "online": bool(item.get("online")),
                                 "in_group": bool(item.get("in_group"))})
            note = "；".join(data.get("notes") or [])
            self.nac_store.save_portal_sync(pid, rows, True, note,
                                            data.get("raw") or "",
                                            int(data.get("total") or 0),
                                            int(data.get("online") or 0))
            return {"ok": True, "error": note, "total": int(data.get("total") or 0),
                    "online": int(data.get("online") or 0), "portal_id": pid}

    def sync_all(self) -> list:
        """手动"全部同步"用；单条失败不影响后面的。"""
        results = []
        for portal in self.nac_store.list_portals():
            try:
                results.append(self.sync_portal(int(portal["id"])))
            except Exception as exc:  # noqa: BLE001
                results.append({"ok": False, "error": str(exc),
                                "portal_id": int(portal["id"])})
        return results


def merge_user_rows(rows: list) -> list:
    """把库里的「用户名 + 一条 IP/MAC」三元组按用户名合并成界面用的行。

    返回 ``[{"username", "ips", "macs", "sessions", "online", "in_group"}]``：
    sessions 是 ``[{"ip", "macs": [...], "online"}]``，一个 IP 一条、带上它自己的在线状态
    —— 界面在 IP 那一格里一行一个 IP，后面跟这个 IP 在不在线；同一个 IP 换过几个
    终端（MAC 不同）时 macs 里会排出多条。ips / macs 两个扁平列表留着给筛选和下发用。
    """
    order, merged = [], {}
    for row in rows or []:
        name = str(row.get("username") or "")
        if not name:
            continue
        if name not in merged:
            merged[name] = {"username": name, "ips": [], "macs": [], "sessions": [],
                            "online": False, "in_group": bool(row.get("in_group", 1))}
            order.append(name)
        item = merged[name]
        ip = str(row.get("ip") or "").strip()
        mac = mac_text(row.get("mac"))
        online = bool(row.get("online"))
        if ip and ip not in item["ips"]:
            item["ips"].append(ip)
        if mac and mac not in item["macs"]:
            item["macs"].append(mac)
        if online:
            item["online"] = True
        if not ip:
            continue        # 离线用户没有会话，IP 那一格显示 —
        session = next((ses for ses in item["sessions"] if ses["ip"] == ip), None)
        if session is None:
            session = {"ip": ip, "macs": [], "online": False}
            item["sessions"].append(session)
        if mac and mac not in session["macs"]:
            session["macs"].append(mac)
        session["online"] = session["online"] or online
    return [merged[name] for name in order]


def count_online_ips(rows: list) -> int:
    """顶部「在线设备」的数字：在线的 IP 去重后有几个。

    用户说的「在线设备」就是在线 IP 数，一台终端一个地址；同一个 IP 在两个账号下
    重复出现也只算一台。
    """
    ips = set()
    for item in rows or []:
        for session in item.get("sessions") or []:
            ip = str(session.get("ip") or "").strip()
            if ip and session.get("online"):
                ips.add(ip)
    return len(ips)
