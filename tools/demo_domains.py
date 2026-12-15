# -*- coding: utf-8 -*-
"""生成「URL 审计 → 域名分析」的演示数据。

做两件事：
1. 往 audit.db 的 ``domain_catalog`` 写两百多个演示域名（含标签、AI 建议等级、
   一部分已人工定级、一部分未分析），方便直接看筛选、批量加白、批量定级和
   卡片内滚动；
2. 在 data\\illegal 下生成最近 14 天的归档 CSV（每天 60~90 行），用来演示
   「历史归档文件」翻页和「URL 分析日志」PDF。

用法：
    py -3 tools/demo_domains.py
    py -3 tools/demo_domains.py --days 14 --force --out data\\illegal

重复执行会先清掉 ``source='demo'`` 的演示域名；CSV 默认不覆盖已有文件，
加 ``--force`` 才重写（只用于演示库，别对真实归档用）。
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sqlite3
import sys
import time
from datetime import date, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from server.daystore import CSV_HEADER  # noqa: E402

# (根域名, 访问量, 标签, AI 建议等级, AI 说明, 人工等级)
# 人工等级留空 = 只给建议，等着人工确认（页面上的「有 AI 建议待确认」）
DEMO_DOMAINS = [
    ("douyin.com", 128400, ["视频", "短视频"], "low", "抖音主站，员工刷短视频", "low"),
    ("kuaishou.com", 96200, ["视频", "短视频"], "low", "快手主站，娱乐视频", "low"),
    ("bilibili.com", 87100, ["视频", "弹幕"], "low", "B 站，二次元与长视频", "low"),
    ("youku.com", 21400, ["视频", "长视频"], "low", "优酷，影视剧集", ""),
    ("iqiyi.com", 19800, ["视频", "长视频"], "low", "爱奇艺，影视剧集", "low"),
    ("mgtv.com", 7300, ["视频", "综艺"], "low", "芒果 TV，综艺节目", ""),
    ("douban.com", 6100, ["社区", "影评"], "low", "豆瓣，书影音社区", ""),
    ("steamcommunity.com", 5400, ["游戏", "社区"], "mid", "Steam 社区，游戏与交易", "mid"),
    ("steampowered.com", 4800, ["游戏", "商店"], "mid", "Steam 商店，游戏下载", "mid"),
    ("epicgames.com", 2600, ["游戏", "商店"], "mid", "Epic 游戏商店", ""),
    ("battlenet.com.cn", 1200, ["游戏", "对战平台"], "mid", "暴雪战网，对战平台", ""),
    ("weibo.com", 33200, ["社交", "微博"], "low", "新浪微博", "low"),
    ("zhihu.com", 28700, ["社区", "问答"], "low", "知乎问答社区", "low"),
    ("xiaohongshu.com", 25100, ["社交", "种草"], "low", "小红书", "low"),
    ("reddit.com", 9400, ["社区", "论坛"], "low", "境外论坛", ""),
    ("twitter.com", 15200, ["社交", "微博客"], "mid", "境外社交平台", "mid"),
    ("feishu.cn", 41300, ["办公协作", "即时通讯"], "low", "飞书，公司办公", "low"),
    ("dingtalk.com", 22600, ["办公协作", "即时通讯"], "low", "钉钉，公司办公", "low"),
    ("notion.so", 8100, ["办公协作", "笔记"], "low", "Notion 笔记", "low"),
    ("wps.cn", 18900, ["办公协作", "文档"], "low", "WPS 云文档", "low"),
    ("larksuite.com", 3200, ["办公协作", "即时通讯"], "low", "飞书国际版", ""),
    ("aliyundrive.com", 16400, ["云盘", "存储"], "mid", "阿里云盘，可上传文件", "mid"),
    ("115.com", 4300, ["云盘", "存储"], "mid", "115 网盘", ""),
    ("jianguoyun.com", 2100, ["云盘", "同步"], "mid", "坚果云同步", ""),
    ("dropbox.com", 1900, ["云盘", "同步"], "mid", "境外网盘同步", "mid"),
    ("mega.nz", 620, ["云盘", "加密存储"], "high", "境外加密网盘，易被用于带出资料", ""),
    ("xunlei.com", 11800, ["下载", "P2P"], "mid", "迅雷下载，P2P 流量", "mid"),
    ("2345.com", 5400, ["导航", "下载"], "mid", "2345 导航与软件下载", ""),
    ("onlinedown.net", 3300, ["下载", "软件站"], "mid", "软件下载站，附带捆绑", ""),
    ("teamviewer.com", 1500, ["远程控制", "办公"], "high", "远程控制工具，可能被用于外联", "high"),
    ("anydesk.com", 1180, ["远程控制", "穿透"], "high", "远程桌面穿透工具", "high"),
    ("oray.com", 980, ["远程控制", "向日葵"], "high", "向日葵远控", "high"),
    ("todesk.com", 860, ["远程控制", "穿透"], "high", "ToDesk 远程控制", ""),
    ("jsdelivr.net", 22400, ["CDN", "静态资源"], "low", "公共 CDN，正常网页加速", "low"),
    ("bootcdn.net", 7600, ["CDN", "静态资源"], "low", "国内公共 CDN", "low"),
    ("cloudflare.com", 13100, ["CDN", "DNS"], "low", "CDN 与 DNS 服务", "low"),
    ("unpkg.com", 4200, ["CDN", "前端资源"], "low", "前端包 CDN", ""),
    ("gstatic.com", 8800, ["CDN", "谷歌服务"], "low", "谷歌静态资源", ""),
    ("doubleclick.net", 3800, ["广告", "追踪"], "mid", "广告追踪，建议拦截", "mid"),
    ("googlesyndication.com", 2900, ["广告", "投放"], "mid", "谷歌广告投放", "mid"),
    ("admaster.com.cn", 1400, ["广告", "监测"], "mid", "广告监测", ""),
    ("github.com", 9700, ["开发", "代码托管"], "low", "代码托管，研发常用", "low"),
    ("stackoverflow.com", 4100, ["开发", "问答"], "low", "技术问答", "low"),
    ("deepseek.com", 3400, ["AI", "大模型"], "mid", "大模型对话，注意数据外发", ""),
    ("openai.com", 2600, ["AI", "大模型"], "mid", "境外大模型服务", "mid"),
    ("huggingface.co", 1500, ["AI", "模型社区"], "mid", "模型社区与推理", ""),
    ("pypi.org", 2200, ["开发", "包管理"], "low", "Python 包源", "low"),
    ("npmjs.com", 3100, ["开发", "包管理"], "low", "NPM 包源", "low"),
    ("secure-login-verify.com", 42, ["钓鱼", "仿冒登录"], "high", "仿冒企业登录页，疑似钓鱼", ""),
    ("free-vpn-download.net", 76, ["VPN", "翻墙工具"], "high", "免费 VPN 推广，风险高", "high"),
    ("casino-bet888.com", 18, ["赌博", "博彩"], "high", "境外博彩站点", "high"),
    ("crypto-airdrop-claim.xyz", 31, ["虚拟货币", "空投诈骗"], "high", "虚拟币空投骗局", ""),
    ("phishing-example.top", 9, ["钓鱼", "可疑站点"], "high", "新注册可疑站点", ""),
]

# 再补一批按类别生成的域名：域名库要够多，才能看出卡片内滚动。
# (标签, 根域名列表, AI 建议等级, AI 说明)
DEMO_GROUPS = [
    (["长视频"], ["ixigua.com", "acfun.cn", "sohu.com", "1905.com", "wasu.cn",
                 "pptv.com", "le.com"], "low", "视频站点，娱乐流量"),
    (["直播"], ["huya.com", "douyu.com", "zhanqi.tv", "yy.com", "inke.cn",
               "6.cn"], "low", "直播平台，非工作流量"),
    (["社交", "境外"], ["facebook.com", "instagram.com", "tiktok.com", "linkedin.com",
                       "discord.com", "snapchat.com", "pinterest.com", "tumblr.com",
                       "vk.com"], "mid", "境外社交平台，注意数据外发"),
    (["即时通讯", "境外"], ["telegram.org", "whatsapp.com", "signal.org", "line.me"],
     "mid", "境外即时通讯，存在外发风险"),
    (["办公协作"], ["zoom.us", "slack.com", "teambition.com", "worktile.com",
                   "yuque.com", "atlassian.com", "trello.com", "miro.com",
                   "canva.com", "figma.com"], "low", "办公协作类，正常业务"),
    (["云盘", "存储"], ["123pan.com", "alipan.com", "quark.cn", "terabox.com",
                       "mediafire.com", "4shared.com", "box.com", "pcloud.com",
                       "wetransfer.com"], "mid", "网盘类，可上传/外发文件"),
    (["下载", "软件站"], ["360.cn", "sourceforge.net", "filehippo.com", "softonic.com",
                         "cnet.com", "zol.com.cn", "pc6.com", "crsky.com"],
     "mid", "软件下载站，常带捆绑安装"),
    (["远程控制", "穿透"], ["rustdesk.com", "splashtop.com", "logmein.com", "parsec.app",
                          "realvnc.com", "ammyy.com", "radmin.com", "supremo.com"],
     "high", "远程控制工具，可能被用于绕过管控"),
    (["CDN", "静态资源"], ["akamai.net", "fastly.net", "cloudfront.net", "azureedge.net",
                          "bdstatic.com", "qiniucdn.com", "alicdn.com", "kwcdn.com",
                          "huaweicloud.com"], "low", "网页静态资源加速"),
    (["广告", "追踪"], ["googleadservices.com", "adnxs.com", "taboola.com", "outbrain.com",
                       "criteo.com", "applovin.com", "adcolony.com"],
     "mid", "广告投放与追踪，建议拦截"),
    (["开发", "代码托管"], ["gitlab.com", "gitee.com", "bitbucket.org", "docker.com",
                          "kubernetes.io", "crates.io", "rubygems.org", "packagist.org",
                          "nuget.org", "golang.org", "rust-lang.org", "jetbrains.com",
                          "postman.com"], "low", "研发工具链，正常业务"),
    (["AI", "大模型"], ["anthropic.com", "claude.ai", "midjourney.com", "stability.ai",
                       "ollama.com", "together.ai", "groq.com", "mistral.ai",
                       "cohere.com", "perplexity.ai", "poe.com", "character.ai",
                       "civitai.com"], "mid", "AI 服务，注意把资料贴出去"),
    (["邮箱"], ["outlook.com", "proton.me", "163.com", "126.com", "sina.com.cn",
               "mail.ru"], "low", "邮箱服务"),
    (["新闻", "资讯"], ["cnn.com", "bbc.com", "nytimes.com", "reuters.com",
                       "bloomberg.com", "ft.com", "theguardian.com", "xinhuanet.com",
                       "people.com.cn", "thepaper.cn", "caixin.com"],
     "low", "新闻资讯"),
    (["购物", "电商"], ["taobao.com", "tmall.com", "jd.com", "pinduoduo.com", "amazon.com",
                       "ebay.com", "aliexpress.com", "shopee.com", "temu.com", "shein.com",
                       "1688.com", "vip.com", "suning.com"], "low", "电商购物"),
    (["支付", "金融"], ["alipay.com", "paypal.com", "stripe.com", "coinbase.com",
                       "binance.com", "okx.com", "huobi.com"],
     "mid", "支付/虚拟币平台，涉及资金"),
    (["游戏"], ["garena.com", "igg.com", "mihoyo.com", "hoyoverse.com", "4399.com",
               "7k7k.com", "miniclip.com", "roblox.com", "minecraft.net", "ea.com",
               "ubisoft.com", "rockstargames.com", "riotgames.com", "blizzard.com"],
     "mid", "游戏平台，非工作流量"),
    (["在线教育"], ["coursera.org", "edx.org", "udemy.com", "khanacademy.org",
                   "duolingo.com", "icourse163.org", "xuetangx.com", "zhihuishu.com",
                   "chaoxing.com"], "low", "在线学习平台"),
    (["医疗", "健康"], ["dxy.cn", "haodf.com", "chunyuyisheng.com", "webmd.com",
                       "mayoclinic.org", "who.int"], "low", "医疗健康信息"),
    (["招聘", "求职"], ["zhaopin.com", "51job.com", "lagou.com", "zhipin.com",
                       "liepin.com"], "mid", "招聘求职，注意简历外泄"),
    (["出行", "旅行"], ["ctrip.com", "qunar.com", "ly.com", "booking.com", "airbnb.com",
                       "expedia.com", "trip.com", "12306.cn"], "low", "出行旅行"),
    (["生活服务"], ["meituan.com", "dianping.com", "ele.me", "sf-express.com",
                   "yto.net.cn", "sto.cn", "ems.com.cn"], "low", "生活服务"),
    (["VPN", "翻墙工具"], ["expressvpn.com", "nordvpn.com", "surfshark.com", "psiphon.ca",
                          "lantern.io", "betternet.co", "hide.me", "windscribe.com",
                          "mullvad.net"], "high", "翻墙/VPN 工具，违反上网规定"),
    (["赌博", "博彩"], ["bet365.com", "1xbet.com", "188bet.com", "dafabet.com",
                       "w88.com"], "high", "境外博彩站点"),
    (["钓鱼", "仿冒登录"], ["login-verify-account.com", "account-secure-update.net",
                          "m365-verify-login.com", "oa-sso-verify.com", "mail-owa-login.com",
                          "hr-payroll-check.com", "invoice-payment-portal.com"],
     "high", "仿冒企业登录/邮件页，疑似钓鱼"),
    (["虚拟货币", "空投诈骗"], ["usdt-airdrop.io", "claim-reward-now.com",
                              "crypto-giveaway.net", "token-claim.xyz"],
     "high", "虚拟币空投/领奖骗局"),
    (["盗版", "破解资源"], ["1337x.to", "thepiratebay.org", "fitgirl-repacks.site",
                          "oceanofgames.com", "igg-games.com", "steamunlocked.net"],
     "high", "盗版/破解资源站"),
]

DEMO_CSV_ROWS = [
    ("张三", "10.20.3.18", "douyin.com", "https://www.douyin.com/hot", "抖音", "HTTP", "告警", "视频", "默认策略", "白名单例外"),
    ("李四", "10.20.3.26", "steamcommunity.com", "https://steamcommunity.com/market/", "Steam", "HTTPS", "告警", "游戏", "默认策略", "黑名单命中"),
    ("王五", "10.20.4.7", "aliyundrive.com", "https://www.aliyundrive.com/drive", "阿里云盘", "HTTPS", "告警", "云盘", "默认策略", "黑名单命中"),
    ("赵六", "10.20.4.11", "doubleclick.net", "https://ad.doubleclick.net/ddm/", "广告", "HTTP", "告警", "广告", "默认策略", "黑名单命中"),
    ("孙七", "10.20.5.9", "anydesk.com", "https://anydesk.com/download", "AnyDesk", "HTTPS", "告警", "远程控制", "默认策略", "黑名单命中"),
    ("周八", "10.20.5.21", "huggingface.co", "https://huggingface.co/models", "Hugging Face", "HTTPS", "告警", "AI", "默认策略", "黑名单命中"),
]


def seed_catalog(conn: sqlite3.Connection, days: int = 7) -> int:
    """写演示域名。``source='demo'`` 便于重复执行时只清自己写的。"""
    rng = random.Random(20261125)
    now = int(time.time())
    conn.execute("DELETE FROM domain_catalog WHERE source = 'demo'")
    rows = []
    seen = set()

    def add(root, hits, tags, ai_level, note, risk):
        if root in seen:
            return
        seen.add(root)
        last_ts = now - rng.randint(0, days * 86400)
        first_ts = last_ts - rng.randint(3600, days * 86400)
        risk_level = risk or ""
        ai_ts = now if ai_level else 0
        rows.append((
            root, hits, first_ts, last_ts, "www." + root,
            json.dumps(tags, ensure_ascii=False) if tags else "",
            risk_level, "演示数据" if risk_level else "", now if risk_level else 0,
            ai_level, note, "demo-model" if ai_level else "", ai_ts,
            "demo",
        ))

    # 手写的重点域名优先（标签更具体）
    for root, hits, tags, ai_level, note, risk in DEMO_DOMAINS:
        add(root, hits, tags, ai_level, note, risk)

    # 分类批量补充：一半「人工已确认」，一半只留 AI 建议；
    # 每 5 个留 1 个完全没分析过的，方便演示「AI 分析未打标的 Top 100」。
    for tags, roots, ai_level, note in DEMO_GROUPS:
        for index, root in enumerate(roots):
            if index % 5 == 4:
                add(root, rng.randint(80, 90000), [], "", "", "")
                continue
            risk = ai_level if index % 2 == 0 else ""
            add(root, rng.randint(80, 90000), tags, ai_level, note, risk)

    conn.executemany(
        "INSERT INTO domain_catalog"
        "(root_domain, hits, first_ts, last_ts, sample_host, tags, risk_level, risk_by, "
        "risk_ts, ai_level, ai_note, ai_model, ai_ts, source) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    conn.commit()
    return len(rows)


USERS = [
    ("zhangsan", "张三", "10.20.3.18"), ("lisi", "李四", "10.20.3.26"),
    ("wangwu", "王五", "10.20.4.7"), ("zhaoliu", "赵六", "10.20.4.11"),
    ("sunqi", "孙七", "10.20.5.9"), ("zhouba", "周八", "10.20.5.21"),
    ("wujiu", "吴九", "10.20.3.33"), ("zhengshi", "郑十", "10.20.4.42"),
    ("chenyi", "陈一", "10.20.6.8"), ("linqiang", "林强", "10.20.6.19"),
    ("heshu", "何舒", "10.20.7.5"), ("guomin", "郭敏", "10.20.7.16"),
]

URL_PATHS = ["/", "/index.html", "/login", "/download/setup.exe", "/api/v1/data",
             "/news/2026", "/video/play", "/file/upload", "/docs/guide",
             "/account/signin", "/assets/app.js", "/shop/item/1024"]


def _risk_pools(db_path: str) -> dict:
    """从域名库取人工确认过风险的域名，按高/中/低分组。"""
    pools = {"high": [], "mid": [], "low": []}
    conn = sqlite3.connect(db_path, timeout=15)
    try:
        rows = conn.execute(
            "SELECT root_domain, risk_level, tags FROM domain_catalog"
            " WHERE risk_level IN ('high', 'mid', 'low')").fetchall()
    finally:
        conn.close()
    for root, level, tags in rows:
        if level in pools:
            pools[level].append((root, tags or ""))
    return pools


def _day_rows(day, offset: int, pools: dict, rng: random.Random) -> list:
    """一天 60~90 行：高/中/低各挑几个域名，每个域名给 2~5 位访问人。"""
    counts = {"high": rng.randint(2, 4), "mid": rng.randint(4, 7), "low": rng.randint(7, 10)}
    is_today = offset == 0
    max_hour = max(9, time.localtime().tm_hour - 1) if is_today else 21
    rows = []
    for level in ("high", "mid", "low"):
        candidates = pools.get(level) or []
        if not candidates:
            continue
        picked = rng.sample(candidates, min(counts[level], len(candidates)))
        for root, tags in picked:
            tag_list = [tag for tag in tags.replace("[", "").replace("]", "")
                        .replace('"', "").split(",") if tag.strip()]
            category = " / ".join(tag_list[:2]) or "其他"
            app = tag_list[0] if tag_list else "Web"
            for account, name, ip in rng.sample(USERS, rng.randint(2, 5)):
                for index in range(rng.randint(1, 2)):
                    hour = rng.randint(8, max_hour)
                    minute = rng.randint(0, 59)
                    visit = time.strftime(
                        "%Y-%m-%d %H:%M:%S",
                        time.strptime(day, "%Y-%m-%d")[:3] +
                        (hour, minute, rng.randint(0, 59), 0, 0, -1))
                    path = rng.choice(URL_PATHS)
                    if index:
                        path += "?v=%d" % rng.randint(2, 99)
                    rows.append([
                        visit, account, name, ip, "00-1A-2B-3C-4D-%02X" % rng.randint(0, 255),
                        root, "https://" + root + path, app, "HTTPS", "告警",
                        category, "默认策略", "黑名单命中", "URL过滤", "10.20.1.1",
                        visit, rng.randint(1, 18),
                    ])
    rows.sort(key=lambda row: row[0])
    return rows


def seed_csv(out_dir: str, days: int = 14, db_path: str = "", force: bool = False) -> list:
    """生成最近 N 天的归档 CSV；``force`` 时覆盖已有文件（只用于演示库）。"""
    os.makedirs(out_dir, exist_ok=True)
    pools = _risk_pools(db_path) if db_path else {}
    if not any(pools.values()):
        raise SystemExit("域名库里没有人工确认过风险的域名，先跑一次 seed_catalog")
    today = date.today()
    written = []
    for offset in range(days):
        current = today - timedelta(days=offset)
        day = current.isoformat()
        target = os.path.join(out_dir, "illegal_url_%s.csv" % day)
        if os.path.exists(target) and os.path.getsize(target) > 0 and not force:
            continue
        rng = random.Random(current.toordinal() * 31 + 7)
        rows = _day_rows(day, offset, pools, rng)
        with open(target, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(CSV_HEADER)
            writer.writerows(rows)
        written.append(target)
    return written


def main() -> int:
    parser = argparse.ArgumentParser(description="生成域名分析演示数据")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "audit.db"))
    parser.add_argument("--out", default=os.path.join(ROOT, "data", "illegal"))
    parser.add_argument("--days", type=int, default=14, help="生成几天的归档 CSV")
    parser.add_argument("--force", action="store_true", help="覆盖已存在的归档 CSV")
    args = parser.parse_args()

    conn = sqlite3.connect(args.db, timeout=15)
    try:
        # 演示库可能还没跑过新版本，把表补齐（与 server/database.py 的 SCHEMA 一致）
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS domain_catalog (
                root_domain TEXT PRIMARY KEY,
                hits INTEGER NOT NULL DEFAULT 0,
                first_ts INTEGER NOT NULL DEFAULT 0,
                last_ts INTEGER NOT NULL DEFAULT 0,
                sample_host TEXT NOT NULL DEFAULT '',
                tags TEXT NOT NULL DEFAULT '',
                risk_level TEXT NOT NULL DEFAULT '',
                risk_by TEXT NOT NULL DEFAULT '',
                risk_ts INTEGER NOT NULL DEFAULT 0,
                ai_level TEXT NOT NULL DEFAULT '',
                ai_note TEXT NOT NULL DEFAULT '',
                ai_model TEXT NOT NULL DEFAULT '',
                ai_ts INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'auto'
            );
            """)
        count = seed_catalog(conn, days=14)
    finally:
        conn.close()
    files = seed_csv(args.out, max(14, args.days), args.db, force=args.force)

    print("演示域名：%d 条（source='demo'，重复执行会先清掉旧的）" % count)
    print("演示归档：%d 个文件%s，目录 %s" % (
        len(files), "（已覆盖）" if args.force else "（已存在的不覆盖）", args.out))
    print("提示：AI 配置在「系统管理 → AI 域名分析」，填 base_url / model / api_key 后"
          "点「测试连接」，再去域名分析页点「分析未打标的 Top 100」。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
