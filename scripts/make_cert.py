"""生成网页端 HTTPS 用的自签证书。

用法：
    py -3 scripts/make_cert.py                 # 生成到 certs/server.crt + certs/server.key
    py -3 scripts/make_cert.py --force         # 强制重签（默认在有效期内会直接复用）
    py -3 scripts/make_cert.py --ip 10.20.1.5  # 额外加一个访问地址
    py -3 scripts/make_cert.py --days 365      # 自定义有效期（上限 397 天）

生成后到服务端图形界面或网页端「系统配置 → 网页服务」里勾选「启用 HTTPS」，
重启程序生效。命令行模式下也可以直接改 data/config.json 里的 web.https。
"""

from __future__ import annotations

import argparse
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from server import certtool  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="生成网页端 HTTPS 自签证书")
    parser.add_argument("--base-dir", default=BASE_DIR, help="程序根目录（决定 certs 目录位置）")
    parser.add_argument("--cert", default="", help="证书输出路径（默认 certs/server.crt）")
    parser.add_argument("--key", default="", help="私钥输出路径（默认 certs/server.key）")
    parser.add_argument("--ip", action="append", default=[], help="额外写进证书的访问地址，可重复")
    parser.add_argument("--days", type=int, default=certtool.MAX_DAYS,
                        help=f"有效期天数（上限 {certtool.MAX_DAYS}，Chrome 不接受更长的自签证书）")
    parser.add_argument("--force", action="store_true", help="无视现有证书，强制重新生成")
    args = parser.parse_args(argv)

    cert_path, key_path = certtool.cert_paths(args.base_dir, args.cert, args.key)
    try:
        info = certtool.generate_self_signed(
            cert_path, key_path, days=args.days, extra_hosts=args.ip, force=args.force
        )
    except certtool.CertToolError as exc:
        print(f"生成失败：{exc}")
        return 1

    print("=" * 60)
    print(info.get("reason", "完成"))
    print(f"  证书     : {info.get('cert', cert_path)}")
    print(f"  私钥     : {info.get('key', key_path)}")
    print(f"  覆盖主机 : {'、'.join(info.get('hosts') or []) or '（无）'}")
    print(f"  有效期至 : {info.get('not_after', '-')}"
          + (f"（剩余 {info['days_left']} 天）" if info.get("days_left") is not None else ""))
    print("=" * 60)
    print("下一步：勾选「启用 HTTPS」并重启程序；浏览器首次访问会提示证书不受信任，")
    print("点「高级 → 继续前往」即可，或把上面的证书导入访问端电脑的「受信任的根证书颁发机构」。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
