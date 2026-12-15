# -*- coding: utf-8 -*-
"""把 Flask 服务放到后台线程里跑，方便以后接图形界面 / 托盘。"""
import threading

from . import config, database, web_api


class ServerThread(threading.Thread):
    """守护线程里跑 Flask，主线程可以干别的（关窗口就退出）。"""

    def __init__(self, host=None, port=None):
        super().__init__(daemon=True, name="70nac-web")
        self.host, self.port = config.web_bind()
        if host:
            self.host = host
        if port:
            self.port = port
        self.app = None
        self.error = None

    def run(self):
        try:
            database.connect()
            self.app = web_api.create_app()
            self.app.run(host=self.host, port=self.port, threaded=True,
                         use_reloader=False, debug=False)
        except Exception as exc:  # noqa: BLE001 - 启动失败要能反馈给界面
            self.error = str(exc)


def start_background(host=None, port=None):
    thread = ServerThread(host=host, port=port)
    thread.start()
    return thread
