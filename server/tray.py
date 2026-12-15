"""任务栏托盘图标：纯 ctypes 调 Win32 的 Shell_NotifyIcon，不依赖 pystray / Pillow。

只在 Windows 上有效。非 Windows、或系统调用失败时 ``TrayIcon.show()`` 返回 False，
调用方把「关闭窗口时最小化到托盘」降级成普通最小化即可，不要抛异常。

用法（都跑在 Tk 主线程里，由 ``pump()`` 转发消息）::

    tray = TrayIcon("网络综合管理系统", icon_path, [(1, "显示主界面"), ..., None, (9, "退出")],
                    on_activate=show_window, on_command=handle, dispatch=root.after)
    if tray.show():
        root.after(80, pump)         # 定时把托盘消息泵进 Python 回调
    ...
    tray.hide()

``menu`` 除了直接给列表，也可以给一个返回列表的函数（每次右键弹菜单时现算），
菜单项就能跟着服务状态变。"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

IS_WINDOWS = os.name == "nt"

# ---------------------------------------------------------------- Win32 常量
WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
WM_CONTEXTMENU = 0x007B
WM_APP = 0x8000
WM_TRAY = WM_APP + 1

NIM_ADD = 0x0000
NIM_DELETE = 0x0002
NIF_MESSAGE = 0x0001
NIF_ICON = 0x0002
NIF_TIP = 0x0004
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
LR_DEFAULTSIZE = 0x0040
MF_STRING = 0x0000
MF_SEPARATOR = 0x0800
TPM_RETURNCMD = 0x0100
TPM_RIGHTBUTTON = 0x0002
TPM_NONOTIFY = 0x0080
PM_REMOVE = 0x0001
IDI_APPLICATION = 32512

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT,
                             wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", ctypes.c_wchar * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", ctypes.c_wchar * 256),
        ("uVersion", wintypes.UINT),
        ("szInfoTitle", ctypes.c_wchar * 64),
        ("dwInfoFlags", wintypes.DWORD),
    ]


def available() -> bool:
    """当前环境能不能用托盘。"""
    if not IS_WINDOWS:
        return False
    try:
        ctypes.windll.shell32
        ctypes.windll.user32
    except (AttributeError, OSError):
        return False
    return True


class TrayIcon:
    """一个托盘图标 + 右键菜单。所有方法都在创建它的线程（Tk 主线程）里调用。"""

    def __init__(self, title: str, icon_path: str = "",
                 menu: list | None = None, on_activate=None, on_command=None,
                 dispatch=None):
        self.title = title
        self.icon_path = icon_path
        self.menu = menu or []
        self.on_activate = on_activate
        self.on_command = on_command
        self._dispatch = dispatch
        self._hwnd = None
        self._hicon = None
        self._visible = False
        self._wndproc = None      # 必须持有引用，否则会被 GC 掉导致进程崩溃
        self._taskbar_created = 0  # 任务栏重建的广播消息 ID，_create_window 里现注册
        self.last_error = ""

    # ------------------------------------------------------------ 对外接口
    def show(self) -> bool:
        if not available():
            self.last_error = "当前系统不支持托盘图标"
            return False
        try:
            self._create_window()
            self._add_icon()
        except Exception as exc:  # pragma: no cover - 只有真机上才走得到
            self.last_error = str(exc)
            self.hide()
            return False
        self._visible = True
        return True

    def hide(self) -> None:
        if self._hwnd and self._visible:
            data = self._data(NIF_MESSAGE | NIF_ICON | NIF_TIP)
            ctypes.windll.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(data))
        self._visible = False

    def destroy(self) -> None:
        self.hide()
        if self._hwnd:
            try:
                ctypes.windll.user32.DestroyWindow(self._hwnd)
            except Exception:
                pass
            self._hwnd = None
        if self._hicon:
            try:
                ctypes.windll.user32.DestroyIcon(self._hicon)
            except Exception:
                pass
            self._hicon = None

    def pump(self) -> None:
        """把投递给隐藏窗口的消息取出来处理（由 Tk 的 after 循环定时调用）。"""
        if not self._hwnd:
            return
        user32 = ctypes.windll.user32
        msg = wintypes.MSG()
        while user32.PeekMessageW(ctypes.byref(msg), self._hwnd, 0, 0, PM_REMOVE):
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def refresh(self) -> bool:
        """重新把图标挂回通知区（explorer 重启、任务栏重建后调用）。

        图标被系统清掉时 ``_visible`` 仍是 True，所以这里先删一次再加，免得留下
        重复的 uID；删不掉也无所谓，NIM_ADD 会把它补上。
        """
        if not self._hwnd or not self._visible:
            return False
        try:
            data = self._data(NIF_MESSAGE | NIF_ICON | NIF_TIP)
            shell32 = ctypes.windll.shell32
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(data))
            if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(data)):
                raise OSError("Shell_NotifyIcon 重新添加托盘图标失败")
        except Exception as exc:
            self.last_error = str(exc)
            return False
        return True

    # ------------------------------------------------------------ 内部
    def _schedule(self, func, *args) -> None:
        """回调统一排到 Tk 的事件队列里执行，避免在窗口过程里直接改界面。"""
        if func is None:
            return
        if self._dispatch is not None:
            self._dispatch(0, lambda: func(*args))
        else:
            func(*args)

    def _apply_prototypes(self) -> None:
        user32 = ctypes.windll.user32
        user32.RegisterWindowMessageW.restype = wintypes.UINT
        user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        user32.DefWindowProcW.restype = LRESULT
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT,
                                          wintypes.WPARAM, wintypes.LPARAM]
        user32.RegisterClassW.restype = wintypes.ATOM
        user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
        ]
        user32.LoadImageW.restype = wintypes.HANDLE
        user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                                      ctypes.c_int, ctypes.c_int, wintypes.UINT]
        user32.CreatePopupMenu.restype = wintypes.HMENU
        user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT,
                                       ctypes.c_size_t, wintypes.LPCWSTR]
        user32.TrackPopupMenu.restype = wintypes.UINT
        user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int,
                                          ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                          wintypes.LPVOID]
        user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        ctypes.windll.shell32.Shell_NotifyIconW.argtypes = [
            wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]

    def _create_window(self) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        self._apply_prototypes()

        instance = kernel32.GetModuleHandleW(None)
        class_name = "NMproTrayWindow"
        self._wndproc = WNDPROC(self._on_message)
        wc = WNDCLASSW()
        wc.style = 0
        wc.lpfnWndProc = self._wndproc
        wc.cbClsExtra = 0
        wc.cbWndExtra = 0
        wc.hInstance = instance
        wc.hIcon = 0
        wc.hCursor = 0
        wc.hbrBackground = 0
        wc.lpszMenuName = None
        wc.lpszClassName = class_name
        user32.RegisterClassW(ctypes.byref(wc))  # 已注册过也没关系

        self._hwnd = user32.CreateWindowExW(
            0, class_name, self.title, 0, 0, 0, 0, 0, None, None, instance, None)
        if not self._hwnd:
            raise ctypes.WinError(ctypes.get_last_error())
        # 远程桌面断开重连、explorer 崩溃重启都会重建任务栏，届时系统把所有托盘
        # 图标清空并广播 TaskbarCreated —— 收到这条消息得自己把图标挂回去。
        self._taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")

    def _load_icon(self):
        user32 = ctypes.windll.user32
        if self.icon_path and os.path.isfile(self.icon_path):
            handle = user32.LoadImageW(None, self.icon_path, IMAGE_ICON, 0, 0,
                                       LR_LOADFROMFILE | LR_DEFAULTSIZE)
            if handle:
                self._hicon = handle
                return handle
        return user32.LoadIconW(None, wintypes.LPCWSTR(IDI_APPLICATION))

    def _data(self, flags: int) -> NOTIFYICONDATAW:
        data = NOTIFYICONDATAW()
        data.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        data.hWnd = self._hwnd
        data.uID = 1
        data.uFlags = flags
        data.uCallbackMessage = WM_TRAY
        data.hIcon = self._icon_handle()
        data.szTip = self.title[:127]
        return data

    def _icon_handle(self):
        if not self._hicon:
            self._load_icon()
        return self._hicon

    def _add_icon(self) -> None:
        data = self._data(NIF_MESSAGE | NIF_ICON | NIF_TIP)
        if not ctypes.windll.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(data)):
            raise OSError("Shell_NotifyIcon 添加托盘图标失败")

    def _popup_menu(self) -> None:
        user32 = ctypes.windll.user32
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        try:
            # menu 写成可调用对象时每次右键现取一次，文案可以跟着服务状态变
            # （比如「启动服务」/「停止服务」）
            items = self.menu() if callable(self.menu) else self.menu
            for item in items:
                if item is None:
                    user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
                else:
                    item_id, label = item[0], item[1]
                    user32.AppendMenuW(menu, MF_STRING, item_id, label)
            point = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(point))
            user32.SetForegroundWindow(self._hwnd)
            chosen = user32.TrackPopupMenu(
                menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                point.x, point.y, 0, self._hwnd, None)
            user32.PostMessageW(self._hwnd, 0, 0, 0)
            if chosen:
                self._schedule(self.on_command, int(chosen))
        finally:
            user32.DestroyMenu(menu)

    def _on_message(self, hwnd, msg, wparam, lparam):
        try:
            if self._taskbar_created and msg == self._taskbar_created:
                # 任务栏刚重建：图标被清空了，先挂回去，别让程序「在跑但没图标」
                self.refresh()
            elif msg == WM_TRAY:
                if lparam in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._schedule(self.on_activate)
                elif lparam in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._popup_menu()
            elif msg == WM_COMMAND:
                self._schedule(self.on_command, int(wparam) & 0xFFFF)
        except Exception:  # 窗口过程里绝不能把异常抛回 Windows
            pass
        return ctypes.windll.user32.DefWindowProcW(hwnd, msg, wparam, lparam)
