"""单实例保护：同一份数据目录只允许一个 NMpro 常驻。

为什么需要：接收端口和网页端口都是靠 bind 抢的，而抢不到时程序只把原因记进
``receiver_error`` / ``web_error``，**不会退出**。于是第二个实例照样跑起来去开
同一个 ``audit.db``，两个进程抢 SQLite 的写锁 —— 表现出来就是界面一秒一卡、
点按钮没反应、日志里刷 ``database is locked``。

实现方式：数据目录下的 ``nmpro.lock`` 文件锁。

选择文件锁而不是"写个 PID 文件、启动时查那个进程还在不在"，是因为文件锁由操作
系统在进程结束时自动释放：程序被强杀、机器断电都不会留下"假死锁"，也就不需要
处理陈旧锁。占用者的 PID 另外写在 ``nmpro.pid`` 里 —— 不写进锁文件，是因为
Windows 的字节范围锁会连读取一起挡掉（``Get-Content`` / 记事本都会报"文件被
占用"），而 PID 就是给人看的，得留个能直接打开的。

锁按**数据目录**划分，不按程序目录：真正的互斥资源是那个 ``audit.db``。
所以「换个数据目录、换个端口再起一个」这种用法（调试、验证界面）不受影响。
"""

from __future__ import annotations

import os
import sys

LOCK_FILE_NAME = "nmpro.lock"
PID_FILE_NAME = "nmpro.pid"

_NOTIFY_TITLE = "网络综合管理系统"


def _try_lock(handle) -> bool:
    """非阻塞地独占锁文件的第 0 个字节；已被别的进程占着就返回 False。"""
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock(handle) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


class InstanceGuard:
    """数据目录上的独占锁。``acquire()`` 返回 False 表示已有实例在跑。"""

    def __init__(self, data_dir: str):
        self.data_dir = os.path.abspath(data_dir)
        self.path = os.path.join(self.data_dir, LOCK_FILE_NAME)
        self.pid_path = os.path.join(self.data_dir, PID_FILE_NAME)
        self.owner_pid = 0  # 抢锁失败时，持有者的 PID（读不到就是 0）
        self._handle = None

    def acquire(self) -> bool:
        """抢锁。抢到返回 True；已有实例占着返回 False（``owner_pid`` 是它的 PID）。

        锁文件本身出问题（目录只读、权限不够）时一律返回 True 放行 ——
        单实例保护没生效总比程序起不来强，真正的错误交给后面的启动流程去报。
        """
        try:
            os.makedirs(self.data_dir, exist_ok=True)
        except OSError:
            return True
        try:
            handle = open(self.path, "a+b")
            if os.path.getsize(self.path) < 1:
                # 空文件在个别系统上锁不住：先垫一个字节。
                # 文件为空说明没人在跑，这么写不会和别的实例打架。
                handle.write(b"\n")
                handle.flush()
        except OSError:
            return True
        try:
            if not _try_lock(handle):
                self.owner_pid = _read_pid(self.pid_path)
                handle.close()
                return False
        except OSError:
            try:
                handle.close()
            except OSError:
                pass
            return True
        self._handle = handle
        _write_pid(self.pid_path)
        return True

    def release(self) -> None:
        """释放锁。进程正常退出时调用；异常退出由操作系统兜底。"""
        handle, self._handle = self._handle, None
        if handle is None:
            return
        _unlock(handle)
        try:
            handle.close()
        except OSError:
            pass


def _read_pid(path: str) -> int:
    try:
        with open(path, "r", encoding="ascii") as fh:
            return int(fh.read(32).strip() or 0)
    except (OSError, ValueError):
        return 0


def _write_pid(path: str) -> None:
    try:
        with open(path, "w", encoding="ascii") as fh:
            fh.write("%d\n" % os.getpid())
    except OSError:
        pass


def already_running_text(guard: InstanceGuard) -> str:
    """第二个实例要给用户看的那段话。"""
    pid = guard.owner_pid
    return "\n".join([
        "网络综合管理系统 已经在运行%s。" % ("（PID %d）" % pid if pid else ""),
        "",
        "数据目录：%s" % guard.data_dir,
        "",
        "同一份数据只能由一个实例接管：两个进程会抢同一个数据库，",
        "表现为界面卡顿、操作没反应、日志里刷 “database is locked”。",
        "",
        "请先退出正在运行的那个实例（主界面的「停止服务」不退出程序，"
        "要用窗口关闭或托盘右键的「退出程序」），再重新启动。",
    ])


def _message_box(text: str) -> bool:
    """弹一个只带「确定」的信息框。弹不出来（非 Windows、调不到 API）返回 False。"""
    if os.name != "nt":
        return False
    try:
        import ctypes

        # MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST
        ctypes.windll.user32.MessageBoxW(None, text, _NOTIFY_TITLE,
                                         0x40 | 0x10000 | 0x40000)
    except Exception:
        return False
    return True


def notify_already_running(guard: InstanceGuard, headless: bool) -> None:
    """把"已经在运行"告诉用户。

    有界面就弹框（双击启动的场景）；无界面就往 stderr 写，好让计划任务/服务
    的日志收走。**后一条要当心**：PyInstaller 按 ``--noconsole`` 打出来的
    exe 根本没有 stderr，``sys.stderr`` 是 ``None``，往它写会抛
    ``AttributeError``，PyInstaller 接着弹一个 "Unhandled exception in script"
    的 traceback 框卡在那儿 —— 比不提示还糟。这种时候只靠退出码 3 说话，
    反正"无界面"本身就意味着没人守在屏幕前点确定。
    """
    text = already_running_text(guard)
    if not headless and _message_box(text):
        return
    stream = sys.stderr
    if stream is None:
        return
    try:
        stream.write(text + "\n")
        stream.flush()
    except Exception:
        pass
