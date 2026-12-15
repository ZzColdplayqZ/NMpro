#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""生成「设备监控」模块的本地演示数据。

在程序根目录执行：

    python scripts/seed_demo.py                  # 生成演示数据（并暂停采集器）
    python scripts/seed_demo.py --keep-monitor   # 生成后不暂停采集器
    python scripts/seed_demo.py --reset          # 先清空监控数据再生成

生成内容：
    * 3 个演示指标模板（核心交换机 / 接入交换机 / 出口路由器），含 TimeTicks 指标；
    * 26 台演示设备：在线、告警中、离线、未采集 四种状态各有覆盖，并挂到
      「核心网络 / 汇聚网络 / 接入层 / 无线网络」四个演示分组下（超过 20 台，
      设备列表能看出翻页效果）；
    * 每台设备 24 小时原始点、7 天 1 分钟聚合点、90 天 1 小时聚合点的历史曲线，
      并按「0%~50% 蓝 / 51%~80% 黄 / 80% 以上红」把末值落在不同配色区间；
    * 3 条演示告警规则 + 活动告警状态 + 若干条历史告警记录；
    * 9 台演示服务器（10.10.4.x）：PING 在线 / 离线 / 未采集都有覆盖，含 CPU / 内存
      24 小时曲线、内存容量与已用量、操作系统版本、已运行时长，**各分区占用**
      （一个盘一条：盘符 + 已用 / 总容量 + 利用率，涵盖绿 / 黄 / 红三档与单盘多盘），
      并带服务器的活动告警；
    * URL 审计演示记录：最近 14 天的非法访问（来源防火墙写「演示防火墙」），
      总览页的 14 天折线、当日非法条数、TOP 源 IP 都因此有数可看；
    * 3 个演示日志监听实例（15141~15143，绑 127.0.0.1）：2 个在监听、1 个停用，
      并给在监听的实例各补一批最近 3 小时的日志明细，总览页「正在监听的日志实例」
      卡片与日志中心页面都有数据。

为什么默认暂停采集器：
    演示设备用的是内网假地址（10.10.x.x），真实采集器连不上，几轮之后会把
    演示出来的「在线 / 告警」状态全部改成「离线」。生成数据时把 config.json
    里的 monitor.enabled 置为 false，界面状态才能保持住。
    想恢复真实采集：在「监控设置」里重新打开设备监控，或把 config.json 的
    monitor.enabled 改回 true 后重启程序。

重复执行本脚本是安全的：只会覆盖 10.10.* 的演示设备 / 演示服务器、名称以「（演示）」
结尾的模板 / 告警规则 / 日志监听实例（含它们的日志明细），以及 syslog_host 为
「演示防火墙」的 URL 审计记录，不会动你手写的其它数据。

注意：URL 审计的累计 / 当日计数（received / legal）由程序启动时从 counters 表读入
内存，所以「当日接收」这类数字要**重启一次程序**才会刷新；非法记录条数与 14 天折线
是直接查库的，生成完刷新页面即可看到。
"""

from __future__ import annotations

import argparse
import math
import os
import random
import sys
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from server.config import Config                                    # noqa: E402
from server.database import Database                                # noqa: E402
from server.logcenter import LogCenterStore                         # noqa: E402
from server.monitor_store import (                                  # noqa: E402
    BUILTIN_TEMPLATES, KIND_DEVICE, KIND_SERVER, MonitorStore, OFFLINE, ONLINE,
    RES_HOUR1, RES_MIN1, RES_RAW, UNKNOWN,
)
from server.service import (                                        # noqa: E402
    DAILY_KEYS, resolve_data_dir, today_stamp, today_start_ts,
)

# 采样分辨率：[名称, 步长（秒）, 覆盖时长（秒）]
RES_SPECS = (
    (RES_RAW, 5 * 60, 24 * 3600),
    (RES_MIN1, 30 * 60, 7 * 86400),
    (RES_HOUR1, 3600, 90 * 86400),
)

DEMO_IP_PREFIX = "10.10."
DEMO_SUFFIX = "（演示）"
DEMO_SERVER_PREFIX = "10.10.4."

# URL 审计演示记录靠这一列与真实数据区分：既能在界面上看出是演示数据，
# 又让 purge() 能干净地按这一列删掉（不依赖 id，重复执行不会误删手写数据）。
DEMO_FIREWALL = "演示防火墙"
DEMO_SENDER_IP = "10.10.9.9"

# 前端折线配色分段：0%~50% 蓝、51%~80% 黄、80% 以上红
BAND_BLUE = 40.0
BAND_YELLOW = 66.0
BAND_RED = 92.0


# ============================================================ 演示数据定义

TEMPLATES = [
    {
        "name": "核心交换机" + DEMO_SUFFIX,
        "desc": "演示模板：CPU / 内存 / 端口速率 / 运行时长",
        "metrics": [
            {"name": "CPU 利用率", "oid": "1.3.6.1.4.1.25506.2.6.1.1.1.1.6.1",
             "dtype": "Gauge32", "unit": "%", "var": "cpu", "alert": 1,
             "gen": {"base": 42, "amp": 26, "period": 88, "lo": 4, "hi": 99, "nd": 1}},
            {"name": "内存利用率", "oid": "1.3.6.1.4.1.25506.2.6.1.1.1.1.8.1",
             "dtype": "Gauge32", "unit": "%", "var": "mem", "alert": 1,
             "gen": {"base": 50, "amp": 18, "period": 146, "lo": 16, "hi": 97, "nd": 1}},
            {"name": "端口收包速率", "oid": "1.3.6.1.2.1.2.2.1.10.1",
             "dtype": "Counter32", "unit": "pps", "var": "in_pps", "alert": 0,
             "gen": {"base": 2.6e6, "amp": 1.8e6, "period": 120, "lo": 0, "hi": 9.0e6, "nd": 0}},
            {"name": "设备运行时长", "oid": "1.3.6.1.2.1.1.3.0",
             "dtype": "TimeTicks", "unit": "", "var": "uptime", "alert": 0, "gen": None},
        ],
    },
    {
        "name": "接入交换机" + DEMO_SUFFIX,
        "desc": "演示模板：CPU / 内存 / 在线用户数 / 运行时长",
        "metrics": [
            {"name": "CPU 利用率", "oid": "1.3.6.1.4.1.25506.2.6.1.1.1.1.6.1",
             "dtype": "Gauge32", "unit": "%", "var": "cpu", "alert": 1,
             "gen": {"base": 30, "amp": 18, "period": 74, "lo": 3, "hi": 96, "nd": 1}},
            {"name": "内存利用率", "oid": "1.3.6.1.4.1.25506.2.6.1.1.1.1.8.1",
             "dtype": "Gauge32", "unit": "%", "var": "mem", "alert": 1,
             "gen": {"base": 58, "amp": 20, "period": 120, "lo": 22, "hi": 96, "nd": 1}},
            {"name": "在线用户数", "oid": "1.3.6.1.4.1.25506.2.75.1.1.2.1.2.1",
             "dtype": "Integer", "unit": "个", "var": "users", "alert": 0,
             "gen": {"base": 420, "amp": 260, "period": 200, "lo": 30, "hi": 1200, "nd": 0}},
            {"name": "设备运行时长", "oid": "1.3.6.1.2.1.1.3.0",
             "dtype": "TimeTicks", "unit": "", "var": "uptime", "alert": 0, "gen": None},
        ],
    },
    {
        "name": "出口路由器" + DEMO_SUFFIX,
        "desc": "演示模板：CPU / 内存 / 会话数占用率 / 运行时长",
        "metrics": [
            {"name": "CPU 利用率", "oid": "1.3.6.1.4.1.2011.6.122.5.1.1.1.8.0",
             "dtype": "Gauge32", "unit": "%", "var": "cpu", "alert": 1,
             "gen": {"base": 48, "amp": 30, "period": 96, "lo": 6, "hi": 99, "nd": 1}},
            {"name": "内存利用率", "oid": "1.3.6.1.4.1.2011.6.122.5.1.1.1.9.0",
             "dtype": "Gauge32", "unit": "%", "var": "mem", "alert": 1,
             "gen": {"base": 46, "amp": 16, "period": 158, "lo": 18, "hi": 94, "nd": 1}},
            {"name": "会话数占用率", "oid": "1.3.6.1.4.1.2011.6.122.15.1.1.6.0",
             "dtype": "Gauge32", "unit": "%", "var": "session", "alert": 0,
             "gen": {"base": 38, "amp": 22, "period": 132, "lo": 5, "hi": 95, "nd": 1}},
            {"name": "设备运行时长", "oid": "1.3.6.1.2.1.1.3.0",
             "dtype": "TimeTicks", "unit": "", "var": "uptime", "alert": 0, "gen": None},
        ],
    },
]

RULES = [
    {"key": "cpu_high", "name": "CPU 持续过高" + DEMO_SUFFIX, "level": "严重",
     "expr": "cpu > 85", "duration_sec": 60},
    {"key": "mem_high", "name": "内存占用偏高" + DEMO_SUFFIX, "level": "警告",
     "expr": "mem > 80", "duration_sec": 120},
    {"key": "dev_offline", "name": "设备离线" + DEMO_SUFFIX, "level": "严重",
     "expr": "online < 0.5", "duration_sec": 0},
]

DEVICES = [
    {"name": "核心交换机-01", "ip": "10.10.1.1", "vendor": "H3C", "model": "S6520X-30QC-EI",
     "tpl": "核心交换机" + DEMO_SUFFIX, "status": ONLINE, "uptime_days": 233, "remark": "机房 A 区核心",
     "targets": {"cpu": BAND_RED, "mem": 62.0, "in_pps": 6.4e6}, "alerts": ["cpu_high"]},
    {"name": "核心交换机-02", "ip": "10.10.1.2", "vendor": "H3C", "model": "S6520X-30QC-EI",
     "tpl": "核心交换机" + DEMO_SUFFIX, "status": ONLINE, "uptime_days": 118, "remark": "机房 A 区备核心",
     "targets": {"cpu": BAND_YELLOW, "mem": 55.0, "in_pps": 3.1e6}, "alerts": []},
    {"name": "汇聚交换机-5F", "ip": "10.10.1.5", "vendor": "H3C", "model": "S5560X-30C-EI",
     "tpl": "核心交换机" + DEMO_SUFFIX, "status": UNKNOWN, "uptime_days": 0, "remark": "新上架，尚未采集",
     "targets": {}, "alerts": [], "no_data": True},
    {"name": "接入交换机-3F", "ip": "10.10.2.31", "vendor": "H3C", "model": "S5130S-28P-EI",
     "tpl": "接入交换机" + DEMO_SUFFIX, "status": ONLINE, "uptime_days": 356, "remark": "3 楼办公区",
     "targets": {"cpu": BAND_BLUE, "mem": 41.0, "users": 268}, "alerts": []},
    {"name": "接入交换机-4F", "ip": "10.10.2.41", "vendor": "H3C", "model": "S5130S-28P-EI",
     "tpl": "接入交换机" + DEMO_SUFFIX, "status": ONLINE, "uptime_days": 402, "remark": "4 楼办公区",
     "targets": {"cpu": 74.0, "mem": BAND_RED, "users": 812}, "alerts": ["mem_high"]},
    {"name": "接入交换机-6F", "ip": "10.10.2.61", "vendor": "H3C", "model": "S5130S-52P-EI",
     "tpl": "接入交换机" + DEMO_SUFFIX, "status": ONLINE, "uptime_days": 126, "remark": "6 楼会议室",
     "targets": {"cpu": 33.0, "mem": BAND_YELLOW, "users": 145}, "alerts": []},
    {"name": "出口路由器-01", "ip": "10.10.0.1", "vendor": "华为", "model": "AR6300",
     "tpl": "出口路由器" + DEMO_SUFFIX, "status": ONLINE, "uptime_days": 512, "remark": "电信主线路",
     "targets": {"cpu": 97.0, "mem": 71.0, "session": 88.0}, "alerts": ["cpu_high"]},
    {"name": "出口路由器-02", "ip": "10.10.0.2", "vendor": "华为", "model": "AR6300",
     "tpl": "出口路由器" + DEMO_SUFFIX, "status": ONLINE, "uptime_days": 108, "remark": "联通备用线路",
     "targets": {"cpu": 36.0, "mem": 48.0, "session": 27.0}, "alerts": []},
    {"name": "出口路由器-03", "ip": "10.10.0.3", "vendor": "华为", "model": "AR6120",
     "tpl": "出口路由器" + DEMO_SUFFIX, "status": OFFLINE, "uptime_days": 156, "remark": "备用线路，已失联",
     "targets": {"cpu": 52.0, "mem": 63.0, "session": 44.0}, "alerts": ["dev_offline"]},
    {"name": "无线控制器-AC1", "ip": "10.10.3.1", "vendor": "H3C", "model": "WX3520H",
     "tpl": "接入交换机" + DEMO_SUFFIX, "status": OFFLINE, "uptime_days": 132, "remark": "无线集中控制",
     "targets": {"cpu": 28.0, "mem": 57.0, "users": 640}, "alerts": ["dev_offline"]},
]

# 演示设备的分组：直接写 group_name 的话要等程序下次启动做「文本转分组」的迁移
# 才会出现在分组树里，生成数据时就把分组建好、挂上去，「全部设备」列表的
# 「分组」列立刻有内容。
DEMO_DEVICE_GROUPS = (
    ("出口路由器", "核心网络"),
    ("核心交换机", "核心网络"),
    ("汇聚交换机", "汇聚网络"),
    ("无线控制器", "无线网络"),
    ("接入交换机", "接入层"),
)


def device_group(name: str) -> str:
    """按名称前缀认领分组，认不出来就留在「未分组」。"""
    for prefix, group in DEMO_DEVICE_GROUPS:
        if str(name or "").startswith(prefix):
            return group
    return ""


# 再铺一批接入交换机：设备列表每页 20 行，得有 20 台以上才看得出翻页
for _floor in (7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22):
    _idx = _floor - 6
    DEVICES.append({
        "name": "接入交换机-%dF" % _floor, "ip": "10.10.2.%d" % _floor,
        "vendor": "H3C", "model": "S5130S-28P-EI",
        "tpl": "接入交换机" + DEMO_SUFFIX,
        # 每 7 台里塞一台离线，列表里在线 / 离线都有
        "status": OFFLINE if _idx % 7 == 0 else ONLINE,
        "uptime_days": 90 + _idx * 13, "remark": "%d 楼办公区" % _floor,
        "targets": {"cpu": 18.0 + _idx * 3.4, "mem": 34.0 + _idx * 2.6,
                    "users": 60 + _idx * 47},
        "alerts": ["mem_high"] if _idx % 5 == 0 else (["dev_offline"] if _idx % 7 == 0 else []),
    })


# 演示服务器：status 决定 PING 结果，targets 决定 CPU / 内存末值落在哪个配色区间，
# alerts 里的 key 复用上面的 RULES（规则 scope 是 all，两类设备通用）。
# disks 是「(盘符 / 挂载点, 总容量 GB, 已用 GB)」三元组：利用率由前两者算出来，
# 现场采集脚本回报的也是同一组字段（name / total / used / percent）。
SERVERS = [
    {"name": "应用服务器-01", "ip": DEMO_SERVER_PREFIX + "11", "group": "应用系统",
     "os": "CentOS 7.9 (Linux)", "status": ONLINE, "uptime_days": 186,
     "mem_total": 64.0, "mem_used": 41.2, "remark": "门户主节点",
     "targets": {"cpu": 38.0, "mem": 62.0}, "alerts": [],
     "disks": [("/", 200, 132.5), ("/data", 1000, 610.0)]},
    {"name": "应用服务器-02", "ip": DEMO_SERVER_PREFIX + "12", "group": "应用系统",
     "os": "CentOS 7.9 (Linux)", "status": ONLINE, "uptime_days": 97,
     "mem_total": 64.0, "mem_used": 52.8, "remark": "门户从节点",
     "targets": {"cpu": 88.0, "mem": 71.0}, "alerts": ["cpu_high"],
     "disks": [("/", 200, 96.0), ("/data", 1000, 861.0)]},
    {"name": "数据库服务器-01", "ip": DEMO_SERVER_PREFIX + "21", "group": "数据库",
     "os": "Ubuntu 22.04 (Linux)", "status": ONLINE, "uptime_days": 412,
     "mem_total": 128.0, "mem_used": 114.5, "remark": "Oracle 主库",
     "targets": {"cpu": 61.0, "mem": 93.0}, "alerts": ["mem_high"],
     "disks": [("/", 300, 210.0), ("/data", 4000, 3412.0)]},
    {"name": "数据库服务器-02", "ip": DEMO_SERVER_PREFIX + "22", "group": "数据库",
     "os": "Ubuntu 22.04 (Linux)", "status": ONLINE, "uptime_days": 412,
     "mem_total": 128.0, "mem_used": 96.4, "remark": "Oracle 备库",
     "targets": {"cpu": 44.0, "mem": 74.0}, "alerts": [],
     "disks": [("/", 300, 168.0), ("/data", 4000, 2260.0)]},
    {"name": "文件服务器-01", "ip": DEMO_SERVER_PREFIX + "31", "group": "基础服务",
     "os": "Windows Server 2019", "status": ONLINE, "uptime_days": 233,
     "mem_total": 32.0, "mem_used": 19.6, "remark": "部门共享盘",
     "targets": {"cpu": 22.0, "mem": 61.0}, "alerts": [],
     "disks": [("C:", 120, 74.5), ("D:", 2000, 1480.0), ("E:", 4000, 3928.0)]},
    {"name": "虚拟化主机-01", "ip": DEMO_SERVER_PREFIX + "51", "group": "虚拟化",
     "os": "Kylin V10 (Linux)", "status": ONLINE, "uptime_days": 156,
     "mem_total": 256.0, "mem_used": 198.7, "remark": "承载 32 台虚机",
     "targets": {"cpu": 74.0, "mem": 78.0}, "alerts": [],
     "disks": [("/", 500, 320.0), ("/data", 8000, 5240.0)]},
    {"name": "备份服务器-01", "ip": DEMO_SERVER_PREFIX + "41", "group": "基础服务",
     "os": "CentOS 7.9 (Linux)", "status": OFFLINE, "uptime_days": 78,
     "mem_total": 64.0, "mem_used": 48.3, "remark": "夜间备份，PING 不通",
     "targets": {"cpu": 66.0, "mem": 75.0}, "alerts": ["dev_offline"],
     "disks": [("/", 200, 141.0), ("/backup", 6000, 5580.0)]},
    {"name": "门禁服务器-01", "ip": DEMO_SERVER_PREFIX + "61", "group": "安防",
     "os": "Windows Server 2016", "status": OFFLINE, "uptime_days": 45,
     "mem_total": 16.0, "mem_used": 9.8, "remark": "已失联，等待现场处理",
     "targets": {"cpu": 31.0, "mem": 55.0}, "alerts": ["dev_offline"],
     "disks": [("C:", 80, 51.2), ("D:", 500, 214.0)]},
    {"name": "堡垒机-01", "ip": DEMO_SERVER_PREFIX + "81", "group": "安防",
     "os": "", "status": UNKNOWN, "uptime_days": 0,
     "mem_total": 0.0, "mem_used": 0.0, "remark": "新上架，尚未采集",
     "targets": {}, "alerts": [], "no_data": True},
]

SERVER_GEN = {
    "cpu": {"base": 34, "amp": 22, "period": 96, "lo": 3, "hi": 99},
    "mem": {"base": 56, "amp": 14, "period": 160, "lo": 20, "hi": 97},
}


def ensure_group(store: MonitorStore, kind: str, name: str, cache: dict) -> int:
    """取分组 id，没有就建一个（同名分组复用，重复执行安全）。"""
    name = str(name or "").strip()
    if not name:
        return 0
    if name not in cache:
        found = 0
        for one in store.list_group_options(kind):
            if one["name"] == name and not int(one.get("parent_id") or 0):
                found = int(one["id"])
                break
        cache[name] = found or store.add_group(kind, name)
    return cache[name]


def demo_disks(specs: list) -> list:
    """把「(盘符, 总容量 GB, 已用 GB)」折算成采集脚本回报的那几个字段。

    利用率统一由已用 / 总容量算，保证「磁盘利用率」和「已用 xx / 共 xx」这两处
    在页面上对得上（现场采集脚本也是这么算的）。
    """
    unit = 1024.0 ** 3
    out = []
    for name, total_gb, used_gb in specs or []:
        total = int(float(total_gb) * unit)
        used = int(min(float(used_gb), float(total_gb)) * unit)
        out.append({
            "name": name, "total": total, "used": used,
            "percent": round(used * 100.0 / total, 1) if total else 0.0,
        })
    return out

# ------------------------------------------------------------ URL 审计演示数据

# (域名, URL 分类, 策略名, 应用, 协议)
AUDIT_SITES = [
    ("www.5f-game.com", "网络游戏", "禁止游戏类网站", "网络游戏", "HTTP"),
    ("game.9pk.cn", "网络游戏", "禁止游戏类网站", "网络游戏", "HTTP"),
    ("v.qq-play.net", "在线视频", "工作时间禁止娱乐", "流媒体", "HTTPS"),
    ("live.douyu-open.com", "在线视频", "工作时间禁止娱乐", "流媒体", "HTTPS"),
    ("pan.baidu-share.xyz", "网盘存储", "禁止使用外部网盘", "文件传输", "HTTPS"),
    ("down.crack-soft.cn", "软件下载", "禁止非授权下载站", "HTTP 下载", "HTTP"),
    ("bh.king-bet168.com", "赌博网站", "严禁访问赌博类网站", "网页浏览", "HTTP"),
    ("www.lottery-888.net", "赌博网站", "严禁访问赌博类网站", "网页浏览", "HTTP"),
    ("t.cn-short-link.top", "短链接转换", "禁止短链接跳转", "网页浏览", "HTTP"),
    ("free.vpn-proxy.info", "代理翻墙", "禁止使用代理工具", "代理隧道", "HTTPS"),
]

AUDIT_PATHS = (
    "/index.html", "/login", "/home", "/play/list", "/download?id=1024",
    "/assets/app.js", "/static/pic/1.jpg", "/live/room/10086",
)

# (源 IP, 源 MAC, 用户)
AUDIT_HOSTS = [
    ("10.21.206.31", "3C-52-82-1A-4E-0B", "zhangwei"),
    ("10.21.206.47", "8C-16-45-77-2D-91", "lijuan"),
    ("10.21.206.58", "D4-61-9D-3E-88-12", "wangqiang"),
    ("10.21.206.63", "F0-2F-74-B1-05-CC", "chenlei"),
    ("10.21.206.72", "9C-B6-54-2A-7F-33", "sunyu"),
    ("10.21.206.88", "B4-96-91-C0-18-6D", "huangmin"),
    ("10.21.207.14", "00-1E-C9-44-90-A2", "zhaolei"),
    ("10.21.207.26", "38-63-BB-7D-22-0F", "徐工（访客）"),
]

AUDIT_RULES = {
    "网络游戏": ("关键词-网络游戏", "黑名单命中：游戏类域名"),
    "在线视频": ("关键词-在线视频", "黑名单命中：视频娱乐域名"),
    "网盘存储": ("关键词-外部网盘", "黑名单命中：个人网盘"),
    "软件下载": ("关键词-软件下载", "黑名单命中：下载站"),
    "赌博网站": ("关键词-赌博", "黑名单命中：赌博类域名"),
    "短链接转换": ("关键词-短链", "黑名单命中：短链接服务"),
    "代理翻墙": ("关键词-代理", "黑名单命中：代理翻墙工具"),
}

# ------------------------------------------------------------ 日志中心演示数据

# 演示日志监听实例：name 以「（演示）」结尾，重复执行本脚本时按这个后缀先清后建。
# 绑 127.0.0.1 + 高位端口，避开 URL 审计的 syslog 端口和真实业务端口；实例停用的那条
# 用来演示「配了但没在监听」的状态。程序启动时才会真正去绑端口。
LISTENERS = [
    {"name": "核心交换机日志" + DEMO_SUFFIX, "bind_ip": "127.0.0.1", "port": 15141,
     "source_ips": "10.10.1.1\n10.10.1.2\n10.10.2.0/24", "enabled": 1,
     "remark": "演示：网络设备 syslog", "src": ("10.10.1.1", "10.10.1.2", "10.10.2.31")},
    {"name": "出口防火墙日志" + DEMO_SUFFIX, "bind_ip": "127.0.0.1", "port": 15142,
     "source_ips": "10.10.0.1\n10.10.9.9", "enabled": 1,
     "remark": "演示：会话 / NAT 日志", "src": ("10.10.0.1", "10.10.9.9")},
    {"name": "旧汇聚交换机日志" + DEMO_SUFFIX, "bind_ip": "127.0.0.1", "port": 15143,
     "source_ips": "", "enabled": 0, "remark": "演示：设备已下线，实例停用", "src": ()},
]

# (主机名, 标签 / 进程, 日志正文)
LOG_SAMPLES = [
    ("sw-core-01", "%LINK-3-UPDOWN", "Interface GigabitEthernet1/0/24, changed state to down"),
    ("sw-core-01", "%LINK-3-UPDOWN", "Interface GigabitEthernet1/0/24, changed state to up"),
    ("sw-core-01", "%STP-6-ROOT", "Root bridge for MST instance 1 is unchanged"),
    ("sw-core-01", "%SHELL-5-LOGIN", "User admin logged in from vty0"),
    ("sw-acc-3f", "%SEC-6-MAC_LIMIT", "MAC address limit reached on port Ethernet1/0/8"),
    ("sw-acc-3f", "%DHCP-4-IP_CONFLICT", "IP address conflict detected for 10.21.206.88"),
    ("sw-acc-3f", "%IFNET-3-LINK_DOWN", "Ethernet1/0/12 link down"),
    ("fw-egress", "session", "built: 10.21.206.31:51422 -> 203.0.113.9:443 proto TCP"),
    ("fw-egress", "session", "closed: 10.21.206.47:33812 -> 198.51.100.24:80, 1.2 MB"),
    ("fw-egress", "deny", "10.21.206.47 -> bh.king-bet168.com on rule 严禁访问赌博类网站"),
    ("fw-egress", "user", "login: admin from 10.20.1.20 (tunnel 10.20.1.20:22)"),
]

# 日志中心里 severity 存的是名字，priority 是 0-7 的数字
LOG_SEVERITIES = (("info", 6), ("info", 6), ("notice", 5), ("warning", 4), ("err", 3))


# ============================================================ 曲线生成

def make_series(count: int, gen: dict, rnd: random.Random) -> list:
    """按正弦波 + 噪声生成一条有起伏的曲线。"""
    base, amp = float(gen["base"]), float(gen["amp"])
    period = max(6.0, float(gen["period"]))
    lo, hi = float(gen["lo"]), float(gen["hi"])
    phase = rnd.uniform(0.0, 2.0 * math.pi)
    vals = []
    for i in range(count):
        v = base + amp * math.sin(2.0 * math.pi * i / period + phase)
        v += rnd.uniform(-amp * 0.16, amp * 0.16)
        vals.append(min(hi, max(lo, v)))
    return vals


def tail_to(vals: list, target, span: int = 8) -> list:
    """把末尾若干点平滑拉到 target，保证末值落在期望的配色区间。"""
    if target is None or not vals:
        return vals
    k = min(int(span), len(vals))
    for j in range(k):
        idx = len(vals) - k + j
        w = (j + 1) / float(k)
        vals[idx] = vals[idx] * (1.0 - w) + float(target) * w
    return vals


def series_rows(device_id: int, metric_id: int, gen: dict | None, uptime_end: int,
                end_ts: int, rnd: random.Random) -> list:
    """生成三个分辨率的历史点。gen 为 None 表示 TimeTicks（运行时长，单调递增）。"""
    rows = []
    for res, step, span in RES_SPECS:
        count = span // step + 1
        base_ts = end_ts - (count - 1) * step
        if gen is None:
            for i in range(count):
                rows.append((device_id, metric_id, res, base_ts + i * step,
                             max(0, uptime_end - (count - 1 - i) * step)))
            continue
        vals = tail_to(make_series(count, gen, rnd), gen.get("target"))
        nd = int(gen.get("nd", 1))
        for i, v in enumerate(vals):
            rows.append((device_id, metric_id, res, base_ts + i * step, round(v, nd)))
    return rows


# ============================================================ 数据清理

def _reset_audit_counters(db: Database) -> None:
    """把 URL 审计的累计 / 当日计数清零（程序重启后才生效，见文件头的说明）。"""
    values = {"received": 0, "legal": 0, "skipped": 0, "other": 0, "no_domain": 0,
              "daily_date": today_stamp()}
    for key in DAILY_KEYS:
        values["daily_" + key] = 0
    db.set_counters(values)


def ensure_builtin_templates(store: MonitorStore) -> int:
    """补回缺失的内置指标模板。

    ``seed_defaults`` 只在 metric_templates 整表为空时才写内置模板，一旦表里
    已经有自定义模板就再也不会补；这里按名字逐个补齐，保证内置模板不丢。
    """
    conn = store.connect()
    have = {r["name"] for r in conn.execute(
        "SELECT name FROM metric_templates WHERE builtin = 1").fetchall()}
    added = 0
    for name, rows in BUILTIN_TEMPLATES.items():
        if name in have:
            continue
        tid = store.create_template(name, "内置模板")
        store.set_template_metrics(tid, rows)
        with conn:
            conn.execute("UPDATE metric_templates SET builtin = 1 WHERE id = ?", (tid,))
        added += 1
    return added


def purge(store: MonitorStore, db: Database, full: bool = False) -> dict:
    """清掉上次生成的演示数据（full=True 时清空全部监控数据与 URL 审计记录）。

    设备与服务器的自增 id 会重复，所以按 id 删告警状态 / 记录时**必须带
    device_kind**，否则删演示网络设备会顺手把同号的服务器告警一起带走。
    """
    conn = store.connect()
    stat = {"devices": 0, "templates": 0, "rules": 0, "servers": 0, "audit": 0}
    with conn:
        if full:
            for table in ("metric_samples", "alert_states", "alert_records", "device_metrics",
                          "devices", "template_metrics", "metric_templates", "alert_rules",
                          "server_samples", "servers"):
                conn.execute("DELETE FROM " + table)
            cur = conn.execute("DELETE FROM illegal_records")
            stat["audit"] = cur.rowcount or 0
            _reset_audit_counters(db)
            return stat
        dev_ids = [r["id"] for r in conn.execute(
            "SELECT id FROM devices WHERE ip LIKE ?", (DEMO_IP_PREFIX + "%",)).fetchall()]
        srv_ids = [r["id"] for r in conn.execute(
            "SELECT id FROM servers WHERE ip LIKE ?", (DEMO_SERVER_PREFIX + "%",)).fetchall()]
        tpl_ids = [r["id"] for r in conn.execute(
            "SELECT id FROM metric_templates WHERE name LIKE ?", ("%" + DEMO_SUFFIX,)).fetchall()]
        rule_ids = [r["id"] for r in conn.execute(
            "SELECT id FROM alert_rules WHERE name LIKE ?", ("%" + DEMO_SUFFIX,)).fetchall()]
        # device_metrics / metric_samples 只有网络设备在用，没有 device_kind 列；
        # 服务器的采样在 server_samples（按 server_id），两类只在告警表里按 kind 区分
        for table in ("device_metrics", "metric_samples"):
            if dev_ids:
                marks = ",".join("?" * len(dev_ids))
                conn.execute(f"DELETE FROM {table} WHERE device_id IN ({marks})", dev_ids)
        for kind, ids in ((KIND_DEVICE, dev_ids), (KIND_SERVER, srv_ids)):
            if not ids:
                continue
            marks = ",".join("?" * len(ids))
            args = list(ids) + [kind]
            for table in ("alert_states", "alert_records"):
                conn.execute(
                    f"DELETE FROM {table} WHERE device_id IN ({marks}) AND device_kind = ?", args)
        if srv_ids:
            marks = ",".join("?" * len(srv_ids))
            conn.execute(f"DELETE FROM server_samples WHERE server_id IN ({marks})", srv_ids)
        if rule_ids:
            marks = ",".join("?" * len(rule_ids))
            conn.execute(f"DELETE FROM alert_states WHERE rule_id IN ({marks})", rule_ids)
        # 历史记录按规则名清：脚本在程序运行期间执行过的话，早先的演示规则已经被删掉，
        # 记录里的 rule_id 就成了悬空值（按 id 清不干净），只有规则名还认得出是演示数据
        conn.execute("DELETE FROM alert_records WHERE rule_name LIKE ?", ("%" + DEMO_SUFFIX,))
        stat["audit"] = conn.execute(
            "DELETE FROM illegal_records WHERE syslog_host = ?", (DEMO_FIREWALL,)).rowcount or 0
        if srv_ids:
            marks = ",".join("?" * len(srv_ids))
            conn.execute(f"DELETE FROM servers WHERE id IN ({marks})", srv_ids)
            stat["servers"] = len(srv_ids)
        if dev_ids:
            marks = ",".join("?" * len(dev_ids))
            conn.execute(f"DELETE FROM devices WHERE id IN ({marks})", dev_ids)
            stat["devices"] = len(dev_ids)
        if tpl_ids:
            marks = ",".join("?" * len(tpl_ids))
            conn.execute(f"DELETE FROM template_metrics WHERE template_id IN ({marks})", tpl_ids)
            conn.execute(f"DELETE FROM metric_templates WHERE id IN ({marks})", tpl_ids)
            stat["templates"] = len(tpl_ids)
        if rule_ids:
            marks = ",".join("?" * len(rule_ids))
            conn.execute(f"DELETE FROM alert_rules WHERE id IN ({marks})", rule_ids)
            stat["rules"] = len(rule_ids)
    return stat


# ============================================================ 主流程

def build(store: MonitorStore, seed: int) -> dict:
    rnd = random.Random(seed)
    conn = store.connect()
    now = int(time.time())
    end_ts = now - (now % 300)
    counts = {"templates": 0, "devices": 0, "metrics": 0, "samples": 0, "rules": 0, "records": 0}

    # ---------------------------------------------------------- 模板
    tpl_ids = {}
    tpl_meta = {}
    for tpl in TEMPLATES:
        tid = store.create_template(tpl["name"], tpl["desc"])
        rows = [[m["name"], m["oid"], m["dtype"], m["unit"], m["var"], m["alert"]]
                for m in tpl["metrics"]]
        store.set_template_metrics(tid, rows)
        tpl_ids[tpl["name"]] = tid
        tpl_meta[tpl["name"]] = tpl
        counts["templates"] += 1

    # ---------------------------------------------------------- 告警规则
    rule_ids = {}
    for rule in RULES:
        rule_ids[rule["key"]] = store.add_alert_rule({
            "name": rule["name"], "level": rule["level"], "scope": "all",
            "expr": rule["expr"], "duration_sec": rule["duration_sec"],
            "channels": "dingtalk", "enabled": 1,
        })
        counts["rules"] += 1

    # ---------------------------------------------------------- 设备 + 指标 + 曲线
    sample_rows = []
    last_rows = []
    uptime_rows = []
    alert_rows = []
    group_cache: dict = {}
    for dev in DEVICES:
        tpl = tpl_meta[dev["tpl"]]
        device_id = store.add_device({
            "name": dev["name"], "ip": dev["ip"], "vendor": dev.get("vendor", ""),
            "model": dev.get("model", ""), "snmp_version": "2c", "port": 161,
            "community": "public", "timeout": 2.0, "retries": 1,
            "enabled": 1, "template_id": tpl_ids[dev["tpl"]],
            "remark": dev.get("remark", ""),
            "group_id": ensure_group(store, KIND_DEVICE, device_group(dev["name"]), group_cache),
        })
        counts["devices"] += 1

        # 离线设备的数据停在 45 分钟前，折线图上会自然出现断点
        dev_end = end_ts - (45 * 60 if dev["status"] == OFFLINE else 0)
        dev_end -= dev_end % 300
        uptime_end = int(dev["uptime_days"]) * 86400
        targets = dev.get("targets") or {}

        for idx, metric in enumerate(tpl["metrics"]):
            mid = store.add_device_metric(device_id, {
                "name": metric["name"], "oid": metric["oid"], "dtype": metric["dtype"],
                "unit": metric["unit"], "var_name": metric["var"], "source": "template",
                "alert_enabled": metric["alert"], "sort_order": idx,
            })
            counts["metrics"] += 1
            if dev.get("no_data"):
                continue

            gen = None
            if metric["gen"] is not None:
                gen = dict(metric["gen"])
                gen["target"] = targets.get(metric["var"])
            rows = series_rows(device_id, mid, gen, uptime_end, dev_end, rnd)
            sample_rows.extend(rows)
            raw_count = RES_SPECS[0][2] // RES_SPECS[0][1] + 1
            raw_last = rows[raw_count - 1]             # raw 段的最后一条 = 最新值
            last_rows.append((raw_last[4], raw_last[3], mid))

        # ------------------------------------------------------ 设备状态
        if dev["status"] == ONLINE:
            store.set_device_result(device_id, True, dev_end, uptime=uptime_end)
        elif dev["status"] == OFFLINE:
            for _ in range(3):
                store.set_device_result(device_id, False, dev_end, error="请求超时（演示数据）")
            uptime_rows.append((uptime_end, device_id))
        else:
            conn.execute("UPDATE devices SET status = ?, last_ts = 0, uptime = 0 WHERE id = ?",
                         (UNKNOWN, device_id))

        # ------------------------------------------------------ 活动告警
        for key in dev.get("alerts") or []:
            rid = rule_ids.get(key)
            if not rid:
                continue
            value = targets.get({"cpu_high": "cpu", "mem_high": "mem"}.get(key, ""))
            since = dev_end - rnd.randint(600, 3600)
            store.save_alert_state(device_id, rid, since, 0, True, value)
            rule = [r for r in RULES if r["key"] == key][0]
            metric_name = {"cpu_high": "CPU 利用率", "mem_high": "内存利用率",
                           "dev_offline": "设备状态"}[key]
            alert_rows.append((
                since, device_id, dev["name"], rid, rule["name"], rule["level"],
                metric_name, {"cpu_high": "cpu", "mem_high": "mem"}.get(key, "online"),
                value, "%s 触发「%s」" % (dev["name"], rule["name"]),
                "dingtalk", 1, "", 0,
            ))

    # ---------------------------------------------------------- 批量写库
    with conn:
        for i in range(0, len(sample_rows), 5000):
            conn.executemany(
                "INSERT OR REPLACE INTO metric_samples(device_id, metric_id, res, ts, value) "
                "VALUES(?, ?, ?, ?, ?)", sample_rows[i:i + 5000])
        conn.executemany(
            "UPDATE device_metrics SET last_value = ?, last_ts = ? WHERE id = ?", last_rows)
        if uptime_rows:
            conn.executemany("UPDATE devices SET uptime = ? WHERE id = ?", uptime_rows)
        if alert_rows:
            conn.executemany(
                "INSERT INTO alert_records(ts, device_id, device_name, rule_id, rule_name, "
                "level, metric_name, metric_key, value, content, channel, pushed, push_error, "
                "recovered_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", alert_rows)
    counts["samples"] = len(sample_rows)
    counts["records"] = len(alert_rows)

    # 已恢复的历史告警，让「告警记录」页面有恢复态可看
    dev_id_by_ip = {r["ip"]: r["id"] for r in conn.execute(
        "SELECT id, ip FROM devices WHERE ip LIKE ?", (DEMO_IP_PREFIX + "%",)).fetchall()}
    history = []
    for ip, rule_key, metric_name, key, value in (
        ("10.10.1.2", "cpu_high", "CPU 利用率", "cpu", 91.0),
        ("10.10.2.61", "mem_high", "内存利用率", "mem", 84.0),
        ("10.10.0.1", "dev_offline", "设备状态", "online", 0.0),
    ):
        did = dev_id_by_ip.get(ip)
        rid = rule_ids.get(rule_key)
        if not did or not rid:
            continue
        rule = [r for r in RULES if r["key"] == rule_key][0]
        name = [d["name"] for d in DEVICES if d["ip"] == ip][0]
        ts = end_ts - rnd.randint(6, 70) * 3600
        history.append((
            ts, did, name, rid, rule["name"], rule["level"], metric_name, key, value,
            "%s 触发「%s」" % (name, rule["name"]), "dingtalk", 1, "", ts + 1800,
        ))
    if history:
        with conn:
            conn.executemany(
                "INSERT INTO alert_records(ts, device_id, device_name, rule_id, rule_name, "
                "level, metric_name, metric_key, value, content, channel, pushed, push_error, "
                "recovered_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", history)
        counts["records"] += len(history)
    return counts


def _rule_ids_by_key(store: MonitorStore) -> dict:
    """取回库里的演示规则 id（按规则名匹配），两类设备的告警共用同一批规则。"""
    rows = store.connect().execute(
        "SELECT id, name FROM alert_rules WHERE name LIKE ?", ("%" + DEMO_SUFFIX,)).fetchall()
    found = {row["name"]: row["id"] for row in rows}
    return {rule["key"]: found[rule["name"]] for rule in RULES if rule["name"] in found}


def build_servers(store: MonitorStore, seed: int, end_ts: int, rule_ids: dict) -> dict:
    """生成演示服务器：在线状态 + CPU / 内存曲线 + 容量与运行时长 + 活动告警。

    服务器只采集 CPU / 内存两个指标（见 ``SERVER_METRICS``），采样落在
    ``server_samples`` 表（``raw`` 分辨率），容量 / 运行时长等元信息直接写
    ``servers`` 表的列，与采集脚本写回时同一套字段。
    """
    rnd = random.Random(seed + 7)
    conn = store.connect()
    counts = {"servers": 0, "samples": 0, "records": 0, "disks": 0}
    sample_rows, stat_rows, alerts = [], [], []
    ids_by_name = {}
    meta = {"cpu_high": ("CPU 利用率", "cpu"), "mem_high": ("内存利用率", "mem"),
            "dev_offline": ("在线状态", "online")}

    for srv in SERVERS:
        sid = store.add_server({
            "name": srv["name"], "ip": srv["ip"], "ssh_port": 22,
            "username": "audit", "password": "demo123", "script_path": "C:\\check.ps1",
            "group_name": srv["group"], "enabled": 1, "remark": srv.get("remark", ""),
        })
        ids_by_name[srv["name"]] = sid
        counts["servers"] += 1

        # 各分区占用：存到 servers.disks 一列上，设备列表与总览页的「磁盘利用率」
        # 按行显示每个盘的利用率与已用 / 总容量
        disks = demo_disks(srv.get("disks") or [])
        if disks:
            store.set_server_disks(sid, disks)
            counts["disks"] += len(disks)

        # 离线服务器的数据停在 40 分钟前，首页折线与列表时间戳都会自然断层
        srv_end = end_ts - (40 * 60 if srv["status"] == OFFLINE else 0)
        srv_end -= srv_end % 300
        # 加一段随机的时 / 分，免得每台服务器的运行时长都是「XX 天 00 时 00 分 00 秒」
        uptime = int(srv["uptime_days"]) * 86400 + rnd.randint(600, 82000)
        targets = srv.get("targets") or {}

        if not srv.get("no_data"):
            step = RES_SPECS[0][1]
            count = RES_SPECS[0][2] // step + 1
            base_ts = srv_end - (count - 1) * step
            for key in ("cpu", "mem"):
                gen = dict(SERVER_GEN[key])
                gen["target"] = targets.get(key)
                vals = tail_to(make_series(count, gen, rnd), gen.get("target"))
                for i, value in enumerate(vals):
                    sample_rows.append((sid, key, base_ts + i * step, round(value, 1)))

        if srv["status"] == ONLINE:
            store.set_server_result(sid, True, srv_end)
        elif srv["status"] == OFFLINE:
            for _ in range(3):
                store.set_server_result(sid, False, srv_end, error="PING 超时（演示数据）")

        mem_total = float(srv["mem_total"] or 0)
        mem_used = min(float(srv["mem_used"] or 0), mem_total)
        boot = srv_end - uptime
        stat_rows.append((
            srv["os"], uptime,
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(boot)) if uptime else "",
            1 if srv["os"] else 0, mem_total, mem_used, sid,
        ))

        for key in srv.get("alerts") or []:
            rid = rule_ids.get(key)
            if not rid:
                continue
            rule = [r for r in RULES if r["key"] == key][0]
            metric_name, metric_key = meta[key]
            since = srv_end - rnd.randint(300, 2400)
            store.save_alert_state(sid, rid, since, 0, True, targets.get(metric_key),
                                   kind=KIND_SERVER)
            alerts.append({
                "ts": since, "device_kind": KIND_SERVER, "device_id": sid,
                "device_name": srv["name"], "rule_id": rid, "rule_name": rule["name"],
                "level": rule["level"], "metric_name": metric_name, "metric_key": metric_key,
                "value": targets.get(metric_key),
                "content": "%s 触发「%s」" % (srv["name"], rule["name"]),
                "channel": "dingtalk", "pushed": 1,
            })

    store.insert_server_samples(sample_rows)
    with conn:
        conn.executemany(
            "UPDATE servers SET os_version = ?, uptime_secs = ?, boot_time = ?, "
            "script_ready = ?, mem_total = ?, mem_used = ? WHERE id = ?", stat_rows)
    # 已恢复的服务器历史告警，让「告警记录」里两类设备都有恢复态可看
    for name, key, value in ((SERVERS[1]["name"], "cpu_high", 91.0),
                             (SERVERS[3]["name"], "mem_high", 86.0)):
        sid = ids_by_name.get(name)
        rid = rule_ids.get(key)
        if not sid or not rid:
            continue
        rule = [r for r in RULES if r["key"] == key][0]
        ts = end_ts - rnd.randint(8, 60) * 3600
        alerts.append({
            "ts": ts, "device_kind": KIND_SERVER, "device_id": sid,
            "device_name": name, "rule_id": rid, "rule_name": rule["name"],
            "level": rule["level"], "metric_name": meta[key][0], "metric_key": meta[key][1],
            "value": value, "content": "%s 触发「%s」" % (name, rule["name"]),
            "channel": "dingtalk", "pushed": 1, "recovered_ts": ts + 1200,
        })
    for data in alerts:
        store.add_alert_record(data)
    counts["samples"] = len(sample_rows)
    counts["records"] = len(alerts)
    return counts


def build_audit(db: Database, seed: int) -> dict:
    """生成最近 14 天的 URL 审计演示记录，并写入总览页用到的计数值。

    记录标记在 ``syslog_host`` 上（「演示防火墙」），``purge()`` 按这一列删除；
    非法记录是直接查库统计的，生成完刷新页面就能看到 14 天折线、当日条数与
    TOP 源 IP；累计 / 当日接收数进 counters 表，需要重启程序才会读进内存。
    """
    rnd = random.Random(seed + 11)
    now = int(time.time())
    today_start = today_start_ts()
    counts = {"records": 0, "today": 0, "received_today": 0}

    rows = []
    per_day = []
    for day in range(14):
        day_start = today_start - (13 - day) * 86400
        # 周末访问少，今天只生成到当前时刻，曲线才有起伏而不是一根直线
        weight = 1.0 if time.localtime(day_start).tm_wday < 5 else 0.45
        if day == 13:
            weight *= max(0.15, (now - today_start) / 86400.0)
        per_day.append(int(rnd.uniform(21000, 38000) * weight))
        today = day == 13
        for _ in range(max(2, int(rnd.uniform(9, 22) * weight))):
            site = rnd.choice(AUDIT_SITES)
            host = rnd.choice(AUDIT_HOSTS)
            lo = day_start + 8 * 3600
            hi = now if today else day_start + 19 * 3600
            visit = int(rnd.uniform(lo, max(lo + 60, hi)))
            rule, mode = AUDIT_RULES[site[1]]
            rows.append(db.row_from_record({
                "src_ip": host[0], "src_mac": host[1], "domain": site[0],
                "url": "http://%s%s" % (site[0], rnd.choice(AUDIT_PATHS)),
                "application": site[3], "protocol": site[4], "action": "阻断",
                "url_category": site[1], "policy_name": site[2], "user_name": host[2],
                "dst_ip": ".".join(str(rnd.randint(1, 254)) for _ in range(4)),
                "dst_port": "443" if site[4] == "HTTPS" else "80",
                "visit_ts": visit, "received_ts": visit + rnd.randint(1, 8),
                "syslog_host": DEMO_FIREWALL, "raw": "",
            }, rule, mode, DEMO_SENDER_IP))
            if today:
                counts["today"] += 1

    db.insert_records(rows)
    counts["records"] = len(rows)

    # 计数口径与 service._persist_counters 一致：累计 5 项 + daily_date + 当日 5 项。
    # 合法数 = 接收 - 跳过 - 其它 - 无域名 - 已入库的非法数，保证页面上几个数字自洽。
    daily_skipped = rnd.randint(40, 140)
    daily_other = rnd.randint(5, 30)
    daily_no_domain = rnd.randint(10, 60)
    received = 1_284_500 + sum(per_day)
    skipped, other, no_domain = 3_120 + daily_skipped, 1_480 + daily_other, 9_360 + daily_no_domain
    illegal_all = db.count_illegal(ttl=0.0)
    values = {
        "received": received,
        "legal": max(0, received - skipped - other - no_domain - illegal_all),
        "skipped": skipped, "other": other, "no_domain": no_domain,
        "daily_date": today_stamp(), "daily_received": per_day[-1],
        "daily_skipped": daily_skipped, "daily_other": daily_other,
        "daily_no_domain": daily_no_domain,
        # 当日合法数按今天的接收量减去今天入库的非法条数估算
        "daily_legal": max(0, per_day[-1] - counts["today"] - daily_skipped
                           - daily_other - daily_no_domain),
    }
    db.set_counters(values)
    counts["received_today"] = per_day[-1]
    return counts


def build_logcenter(db: Database, seed: int) -> dict:
    """生成演示日志监听实例和最近的日志明细。

    只写 ``log_listeners`` / ``log_records`` 两张表，不碰 socket —— 程序下次启动时
    才会去真正绑端口，所以这里挑的是 15141+ 这种不会跟 URL 审计 syslog 撞车的端口。
    监听实例按 name 后缀「（演示）」先清后建，重复执行不会留下重复实例。
    """
    rnd = random.Random(seed + 23)
    store = LogCenterStore(db)
    store.init_schema()
    conn = db.connect()
    counts = {"listeners": 0, "records": 0}
    now = int(time.time())
    old_ids = [r["id"] for r in conn.execute(
        "SELECT id FROM log_listeners WHERE name LIKE ?", ("%" + DEMO_SUFFIX,)).fetchall()]
    with conn:
        if old_ids:
            marks = ",".join("?" * len(old_ids))
            conn.execute(f"DELETE FROM log_records WHERE listener_id IN ({marks})", old_ids)
            conn.execute(f"DELETE FROM log_listeners WHERE id IN ({marks})", old_ids)
        for item in LISTENERS:
            listener_id = conn.execute(
                "INSERT INTO log_listeners(name, bind_ip, port, source_ips, save_path, "
                "save_minutes, enabled, remark, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (item["name"], item["bind_ip"], item["port"], item["source_ips"], "",
                 60, item["enabled"], item["remark"],
                 time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))),
            ).lastrowid
            counts["listeners"] += 1
            # 停用的实例本来就不会收到日志，明细留空（也正好演示「配了没监听」）
            if not item["enabled"]:
                continue
            batch = []
            for _ in range(rnd.randint(26, 60)):
                host, tag, message = rnd.choice(LOG_SAMPLES)
                severity, priority = rnd.choice(LOG_SEVERITIES)
                ts = now - rnd.randint(20, 3 * 3600)
                batch.append((
                    listener_id, ts, ts + rnd.randint(0, 2), rnd.choice(item["src"]),
                    host, "daemon", priority, severity, tag, message, "",
                ))
            conn.executemany(
                "INSERT INTO log_records(listener_id, ts, recv_ts, src_ip, host, facility, "
                "priority, severity, tag, message, raw) VALUES(?,?,?,?,?,?,?,?,?,?,?)", batch)
            counts["records"] += len(batch)
    return counts


def running_instance(port: int) -> bool:
    """探测本机是否已经有程序实例在跑（占用 web 端口）。"""
    import socket
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=0.8):
            return True
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="生成设备监控的本地演示数据")
    parser.add_argument("--data-dir", default="", help="数据目录（默认自动探测）")
    parser.add_argument("--reset", action="store_true",
                        help="先清空全部监控数据（含真实设备/规则，内置模板除外）再生成")
    parser.add_argument("--keep-monitor", action="store_true", help="生成后不暂停采集器")
    parser.add_argument("--seed", type=int, default=20260923, help="随机种子")
    args = parser.parse_args()

    data_dir = os.path.abspath(args.data_dir) if args.data_dir else resolve_data_dir(BASE_DIR)
    os.makedirs(data_dir, exist_ok=True)
    config = Config(os.path.join(data_dir, "config.json"))
    port = config.get("web", "port", default=8080)
    alive = running_instance(port)
    db = Database(os.path.join(data_dir, "audit.db"))
    db.init_schema()
    store = MonitorStore(db, config.monitor_secret)
    store.init_schema()

    stat = purge(store, db, full=args.reset)
    builtins = ensure_builtin_templates(store)
    print("数据目录：%s" % data_dir)
    if args.reset:
        print("已清空全部监控数据与 URL 审计记录")
    else:
        print("已清理上次演示数据：设备 %d 台 / 服务器 %d 台 / 模板 %d 个 / 规则 %d 条 / "
              "审计记录 %d 条"
              % (stat["devices"], stat["servers"], stat["templates"],
                 stat["rules"], stat["audit"]))
    if builtins:
        print("已补回 %d 个内置指标模板" % builtins)

    counts = build(store, args.seed)
    end_ts = int(time.time()) - (int(time.time()) % 300)
    servers = build_servers(store, args.seed, end_ts, _rule_ids_by_key(store))
    audit = build_audit(db, args.seed)
    logcenter = build_logcenter(db, args.seed)

    if not args.keep_monitor:
        config.set("monitor", "enabled", value=False)
        config.save()

    print("生成完成：模板 %d 个、设备 %d 台（指标 %d 项 / 采样点 %d 条）、"
          "服务器 %d 台（采样点 %d 条 / 磁盘 %d 个）、告警规则 %d 条、告警记录 %d 条"
          % (counts["templates"], counts["devices"], counts["metrics"], counts["samples"],
             servers["servers"], servers["samples"], servers["disks"], counts["rules"],
             counts["records"] + servers["records"]))
    print("URL 审计：新增 %d 条非法记录（其中今天 %d 条）、当日接收 %d 条"
          % (audit["records"], audit["today"], audit["received_today"]))
    print("日志中心：%d 个监听实例（%d 条日志明细）"
          % (logcenter["listeners"], logcenter["records"]))
    print("登录：admin / admin123    访问：http://127.0.0.1:%s/" % port)

    if args.keep_monitor:
        print("提示：本次保留了采集器开关，程序在跑时演示状态会很快被真实采集结果覆盖。")
        return 0

    print("已把 config.json 的 monitor.enabled 置为 false（下次启动生效）。")
    if alive:
        print("！检测到程序正在运行（端口 %s 已被占用）——若该实例的采集器还开着，" % port)
        print("  它会把演示设备 / 服务器重新标成「离线」。最稳妥的做法是再重启一次")
        print("  程序（重启后配置里的关闭状态才生效，累计计数也会重新读库）。")
    else:
        print("  程序当前未运行，直接启动程序即可看到稳定的演示状态；")
        print("  需要恢复真实采集时，在「监控设置」里重新打开设备监控即可。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
