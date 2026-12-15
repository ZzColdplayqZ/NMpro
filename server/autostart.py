"""「开机登录后打开启动器」：读写当前用户的注册表自启项。

放的是 ``HKEY_CURRENT_USER\\...\\Run``，登录后以当前用户身份拉起启动器界面，
和安装包注册的服务/计划任务互不影响。源码运行时用 ``pythonw.exe`` 拉 ``run.py``，
打包后直接拉 exe，所以两种部署方式都不用改这里。
"""

from __future__ import annotations

import os
import sys

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "网络综合管理系统"
# 改名前的值名：老版本写下的自启项要一起读、一起删。否则升级后同一个自启会在
# Run 里挂两条，登录时启动两次（第二个实例会抢不到端口，界面上看着像启动失败）。
LEGACY_VALUE_NAMES = ("网络综合管理平台", "URL 访问审计系统")
IS_WINDOWS = os.name == "nt"

# 打包后：exe 所在目录；源码运行时：本文件的上上层（仓库根）
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def launch_command(base_dir: str = "", argv0: str | None = None) -> str:
    """自启项要写的命令行（带引号，路径里有中文也没问题）。"""
    base = base_dir or BASE_DIR
    if getattr(sys, "frozen", False):
        target = argv0 or sys.executable
        return '"%s"' % target

    executable = sys.executable or ""
    pythonw = os.path.join(os.path.dirname(executable), "pythonw.exe")
    if os.path.isfile(pythonw):
        executable = pythonw
    script = os.path.join(base, "run.py")
    return '"%s" "%s"' % (executable, script)


def _open_key(write: bool = False):
    import winreg

    return winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                          winreg.KEY_SET_VALUE if write else winreg.KEY_READ)


def current_value() -> str:
    """自启项现在写着什么（没有就是空串）。新旧值名都看一眼。"""
    if not IS_WINDOWS:
        return ""
    import winreg

    for name in (VALUE_NAME,) + LEGACY_VALUE_NAMES:
        try:
            with _open_key() as key:
                value, _kind = winreg.QueryValueEx(key, name)
        except OSError:
            continue
        if value:
            return str(value or "")
    return ""


def is_enabled(base_dir: str = "") -> bool:
    return bool(current_value())


def set_enabled(enabled: bool, base_dir: str = "", argv0: str | None = None) -> tuple[bool, str]:
    """打开/关闭自启；返回 (是否成功, 失败原因)。"""
    if not IS_WINDOWS:
        return False, "仅 Windows 支持开机自启"
    import winreg

    if enabled:
        command = launch_command(base_dir, argv0)
        if not command:
            return False, "找不到要自启的程序路径"
        try:
            with _open_key(write=True) as key:
                winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_SZ, command)
                # 顺手清掉改名前的旧值，免得登录时被拉起两次
                for legacy in LEGACY_VALUE_NAMES:
                    try:
                        winreg.DeleteValue(key, legacy)
                    except OSError:
                        pass
        except OSError as exc:
            return False, "写入注册表失败：%s" % exc
        return True, ""

    if not current_value():
        return True, ""
    try:
        with _open_key(write=True) as key:
            for name in (VALUE_NAME,) + LEGACY_VALUE_NAMES:
                try:
                    winreg.DeleteValue(key, name)
                except OSError:
                    pass
    except FileNotFoundError:
        return True, ""
    except OSError as exc:
        return False, "删除注册表项失败：%s" % exc
    return True, ""
