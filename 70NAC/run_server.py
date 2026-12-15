# -*- coding: utf-8 -*-
"""70NAC 服务端入口。

    py -3 run_server.py                # 默认监听 0.0.0.0:7080
    py -3 run_server.py --port 7080    # 临时改端口（不改配置文件）
    py -3 run_server.py --headless     # 无输出模式（计划任务用，等价于直接跑）
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from server import config, database, web_api  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="70NAC 服务端")
    parser.add_argument("--host", default=None, help="监听地址，默认取配置（0.0.0.0）")
    parser.add_argument("--port", type=int, default=None, help="监听端口，默认取配置（7080）")
    parser.add_argument("--headless", action="store_true", help="后台运行（不打印多余信息）")
    args = parser.parse_args()

    host, port = config.web_bind()
    if args.host:
        host = args.host
    if args.port:
        port = args.port

    database.connect()
    app = web_api.create_app()

    if not args.headless:
        total, enabled = database.count_rules()
        print("=" * 60)
        print(" 70NAC 服务端  v%s" % web_api.VERSION)
        print(" 数据目录：%s" % config.data_dir())
        print(" 规则数量：%d 条（启用 %d 条）" % (total, enabled))
        print(" 监听地址：%s:%d" % (host, port))
        for url in web_api.discover_urls(port):
            print("   管理端 %s" % url)
        print(" 客户端解析接口：GET http://<本机IP>:%d/api/resolve" % port)
        print(" 按 Ctrl+C 停止")
        print("=" * 60)

    try:
        app.run(host=host, port=port, threaded=True, use_reloader=False, debug=False)
    except KeyboardInterrupt:
        pass
    finally:
        database.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
