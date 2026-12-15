# -*- coding: utf-8 -*-
"""检测系统里有没有 WebView2 运行时。

Win10 1803 之后的系统和 Win11 一般自带；没有的话客户端起不来，
需要在目标机上装一次微软的 WebView2 Runtime（安装包很小）。
"""
import os
import sys

# 微软公布的固定产品 ID
_CLIENT_KEYS = (
    (r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"),
    (r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"),
)


def runtime_version():
    """返回 WebView2 运行时版本号；没装返回 None。"""
    if not sys.platform.startswith("win"):
        return None
    try:
        import winreg
    except ImportError:
        return None

    for sub_key in _CLIENT_KEYS:
        for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                with winreg.OpenKey(root, sub_key) as key:
                    version, _ = winreg.QueryValueEx(key, "pv")
                    if version:
                        return str(version)
            except OSError:
                continue
    return None


def runtime_installer_path():
    """随程序附带的离线安装包（有就返回路径）。"""
    names = ("MicrosoftEdgeWebview2Setup.exe", "WebView2RuntimeInstaller.exe")
    roots = [os.path.dirname(os.path.abspath(__file__)),
             getattr(sys, "_MEIPASS", ""),
             os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))]
    for root in roots:
        if not root:
            continue
        for name in names:
            path = os.path.join(root, name)
            if os.path.isfile(path):
                return path
    return None
