---
name: 70NAC 访问控制项目（按 IP 放行固定网址）
description: 70NAC 项目的用途、位置、形态与 2026-10-15 的联调结论；含本机自测时来源 IP 是回环这个坑
type: project
---

2026-10-15 新建的独立项目 **70NAC**，与 NMpro 无关。位置：`c:\Users\周子健\CodeBuddy\20260911141708\70NAC\`。

用途：Windows 客户端按本机 IP（由服务端按 TCP 来源 IP 判定）打开一个固定 URL，窗口内**只保留刷新按钮**，其余操作（右键、F12、Ctrl 组合键、链接、拖放、缩放）全部拦截；窗口可最小化、可关闭，不是 kiosk 锁屏。服务端在后台管「IP / IP 段 → URL」规则。

形态：服务端 Flask + SQLite + 原生 HTML 管理端（`run_server.py`，默认 0.0.0.0:7080）；客户端 pywebview（Win 下 WebView2 + pythonnet）。

**Why:** 现场机器只允许访问一个指定页面，需要集中下发规则、按来源 IP 判权。

**How to apply:**
- 本机联调时客户端和服务端在同一台机器上，若 `client.json` 的 server 填 `http://127.0.0.1:7080`，服务端看到的来源 IP 就是回环 `127.0.0.1`，配 `10.21.x` 的规则**永远命中不了**。要测真实行为，把 server 改成本机局域网地址（如 `http://10.21.206.4:7080`）。
- 内网设备（门户、交换机 Web 界面）普遍是自签名证书，客户端必须开 `webview.settings["IGNORE_SSL_ERRORS"] = True`，否则规则命中了页面也是 `chrome-error://chromewebdata/`。
- 客户端日志在 `70NAC\client\client.log`，每次解析、守卫注入都记着；`__NAC_STATUS__` 返回 `{bar,bars,status,mode,page}` 可判断当时是 url / notice / error 哪种模式。
- 反复启停客户端会留残留进程，多个实例会争抢 WebView2 缓存目录，排障前先确认只有一个进程。
