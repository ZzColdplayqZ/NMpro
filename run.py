"""网络综合管理系统 - 服务端启动入口。

用法：
    python run.py              # 带图形界面启动（默认）
    python run.py --tray       # 带界面启动，但不弹窗口，直接以托盘图标常驻
    python run.py --headless   # 无界面后台运行（用于 Windows 服务/计划任务）

同一个数据目录只允许一个实例：重复启动会被 ``server.single_instance`` 拦下
（退出码 3），收尾交给 ``server.activate``——带界面的实例就把它的窗口唤到前台，
后台实例（``--headless``）或者唤不到的（跨会话）就打开它的网页端，只有都不通
时才弹一句提示。换个 ``--data-dir`` 就不算重复，调试照常用。
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import time

def _resolve_base_dir() -> str:
    """源码运行时用本文件目录；打包成 exe 后用 exe 所在目录（数据也放这里）。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = _resolve_base_dir()
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from server.activate import handle_already_running  # noqa: E402
from server.service import ServiceManager, resolve_data_dir  # noqa: E402
from server.single_instance import InstanceGuard  # noqa: E402

# 单实例锁拿不到时的退出码，脚本/计划任务可以据此和其它失败区分开
EXIT_ALREADY_RUNNING = 3


def run_headless(service: ServiceManager) -> int:
    service.start()
    status = service.status()
    print("=" * 60)
    print("网络综合管理系统 已启动（无界面模式）")
    print(f"  日志接收 : UDP {status['syslog']['bind_ip']}:{status['syslog']['port']}")
    scheme = "https" if status["web"]["https"]["active"] else "http"
    web_port = status["web"]["https"]["port"] if status["web"]["https"]["active"] else status["web"]["port"]
    print(f"  网页服务 : {scheme}://{status['web']['bind_ip']}:{web_port}/")
    if status["web"]["https"]["active"]:
        print(f"  HTTPS    : 已启用，明文端口 {status['web']['port']} 只做跳转")
    print(f"  数据目录 : {service.data_dir}")
    if status["receiver_error"]:
        print(f"  [警告] {status['receiver_error']}")
    if status["web_error"]:
        print(f"  [警告] {status['web_error']}")
    if status["web_https_error"]:
        print(f"  [警告] {status['web_https_error']}")
    print("按 Ctrl+C 退出")
    print("=" * 60)

    stop_flag = {"stop": False}

    def handle_signal(_signum, _frame):
        stop_flag["stop"] = True

    signal.signal(signal.SIGINT, handle_signal)
    try:
        signal.signal(signal.SIGTERM, handle_signal)
    except (AttributeError, ValueError):
        pass

    try:
        while not stop_flag["stop"]:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        print("正在停止服务...")
        service.shutdown()
    return 0


def run_gui(service: ServiceManager, start_minimized: bool = False) -> int:
    service.start()
    from server.gui import ServerGUI

    ServerGUI(service, start_minimized=start_minimized).run()
    service.shutdown()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="网络综合管理系统 服务端")
    parser.add_argument("--headless", "--no-gui", action="store_true", dest="headless",
                        help="不显示图形界面，后台运行")
    parser.add_argument("--tray", "--minimized", action="store_true", dest="tray",
                        help="服务照常启动，但主界面不弹出来，直接收进托盘常驻")
    parser.add_argument("--base-dir", default=BASE_DIR, help="程序根目录（默认取本文件所在目录）")
    parser.add_argument("--data-dir", default=None, help="数据目录（默认 程序目录\\data）")
    args = parser.parse_args(argv)

    # 锁按数据目录划分，得在开数据库之前拿到。这里先单独解析一遍数据目录，
    # 但下面仍旧把 args.data_dir 原样交给 ServiceManager：为空时由它自己解析，
    # 否则会把"命令行指定过"这个标记弄错（切换数据目录时要不要落盘看它）。
    guard_dir = os.path.abspath(args.data_dir) if args.data_dir else resolve_data_dir(args.base_dir)
    guard = InstanceGuard(guard_dir)
    if not guard.acquire():
        handle_already_running(guard, headless=args.headless)
        return EXIT_ALREADY_RUNNING
    try:
        service = ServiceManager(args.base_dir, args.data_dir)
        if args.headless:
            return run_headless(service)
        return run_gui(service, start_minimized=args.tray)
    finally:
        guard.release()


if __name__ == "__main__":
    raise SystemExit(main())
