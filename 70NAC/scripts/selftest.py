# -*- coding: utf-8 -*-
"""70NAC 自测：匹配引擎 + 规则校验 + 服务端接口（接口部分需要服务在跑）。

    py -3 scripts/selftest.py                # 只测本地逻辑
    py -3 scripts/selftest.py --server http://127.0.0.1:7080   # 连服务端再测一遍接口
"""
import argparse
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server import matcher as m  # noqa: E402

PASS, FAIL = [], []


def check(name, got, want):
    if got == want:
        PASS.append(name)
        print("  [ok]   %s" % name)
    else:
        FAIL.append(name)
        print("  [FAIL] %s  期望 %r，实际 %r" % (name, want, got))


def test_matcher():
    print("匹配引擎")
    rules = [
        {"id": 1, "match_type": "cidr", "addr": "10.20.0.0", "mask": 16, "enabled": 1},
        {"id": 2, "match_type": "ip", "addr": "10.20.1.5", "enabled": 1},
        {"id": 3, "match_type": "cidr", "addr": "10.20.1.0", "mask": 24, "enabled": 1},
        {"id": 4, "match_type": "range", "start_ip": "10.30.1.10",
         "end_ip": "10.30.1.20", "enabled": 1},
        {"id": 5, "match_type": "ip", "addr": "10.20.1.6", "enabled": 0},
        {"id": 6, "match_type": "cidr", "addr": "10.77.0.0", "mask": 16, "enabled": 0},
    ]

    def hit(ip):
        rule = m.match_rule(ip, rules)
        return rule["id"] if rule else None

    check("单 IP 优先于 /24", hit("10.20.1.5"), 2)
    check("/24 优先于 /16", hit("10.20.1.9"), 3)
    check("只命中 /16", hit("10.20.9.9"), 1)
    check("起止段命中", hit("10.30.1.15"), 4)
    check("段外不命中", hit("10.30.1.99"), None)
    check("停用的单 IP 回落到网段", hit("10.20.1.6"), 3)
    check("停用后没有任何规则命中", hit("10.77.1.1"), None)
    check("网段外不命中", hit("8.8.8.8"), None)

    print("来源地址归一")
    check("IPv4 映射地址", m.clean_source_ip("::ffff:10.20.1.5"), "10.20.1.5")
    check("普通地址", m.clean_source_ip("10.20.1.5"), "10.20.1.5")
    check("带端口", m.clean_source_ip("10.20.1.5:514"), "10.20.1.5")
    check("垃圾输入", m.clean_source_ip("hello"), None)
    check("IPv6 真实地址", m.clean_source_ip("fe80::1"), None)

    print("规则校验")
    check("CIDR 归一到网络地址",
          m.normalize_rule("cidr", addr="10.20.1.7/24")[0]["addr"], "10.20.1.0")
    check("CIDR 掩码", m.normalize_rule("cidr", addr="10.20.1.7/24")[0]["mask"], 24)
    check("起止段自动纠正顺序",
          m.normalize_rule("range", start_ip="10.0.0.9", end_ip="10.0.0.1")[0]["start_ip"],
          "10.0.0.1")
    check("非法 IP 报错", m.normalize_rule("ip", addr="10.20.1.999")[1] is not None, True)
    check("缺掩码报错", m.normalize_rule("cidr", addr="10.20.1.0")[1] is not None, True)
    check("段不填报错", m.normalize_rule("range", start_ip="10.0.0.1")[1] is not None, True)


def get_json(url, method="GET", payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_api(base):
    print("接口（%s）" % base)
    status = get_json(base + "/api/status")
    check("状态接口版本", status.get("version"), "1.0.0")
    check("状态接口 ok", status.get("ok"), True)

    created = get_json(base + "/api/rules", "POST", {
        "match_type": "cidr", "addr": "10.99.0.0/24",
        "kind": "url", "url": "http://example.com/app", "enabled": 1,
        "remark": "自测生成",
    })
    rule_id = created.get("rule", {}).get("id")
    check("新增规则返回 id", isinstance(rule_id, int), True)

    dup = None
    try:
        get_json(base + "/api/rules", "POST", {
            "match_type": "cidr", "addr": "10.99.0.0/24",
            "kind": "url", "url": "http://example.com/app",
        })
    except urllib.error.HTTPError as exc:
        dup = exc.code
    check("重复规则被拒", dup, 400)

    bad = None
    try:
        get_json(base + "/api/rules", "POST", {
            "match_type": "ip", "addr": "10.99.0.1",
            "kind": "url", "url": "ftp://example.com",
        })
    except urllib.error.HTTPError as exc:
        bad = exc.code
    check("非 http(s) 网址被拒", bad, 400)

    local = get_json(base + "/api/resolve?ip=10.99.0.7")
    check("本机调试解析命中 url", local.get("mode"), "url")
    check("解析出正确网址", local.get("url"), "http://example.com/app")

    other = get_json(base + "/api/resolve?ip=10.88.0.7")
    check("未命中走默认策略", other.get("mode"), "notice")
    check("提示页有正文", bool(other.get("body")), True)

    match = get_json(base + "/api/test-match", "POST", {"ip": "10.99.0.9"})
    check("调试接口 matched", match.get("matched"), True)

    get_json(base + "/api/rules/%d" % rule_id, "DELETE")
    after = get_json(base + "/api/rules")
    check("删除后规则回落",
          any(r["id"] == rule_id for r in after["rules"]), False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", default=None)
    args = parser.parse_args()

    test_matcher()
    if args.server:
        test_api(args.server.rstrip("/"))

    print("-" * 50)
    print("通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        for name in FAIL:
            print("  失败：%s" % name)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
