---
name: 本地跑起来的约定（py 与独立端口）
description: 本机跑 Python 要用 py（python 是空壳别名）；重启本机实例走 _restart_instance.ps1 提权（计划任务 UrlAuditServer3/SYSTEM），自己别手起会话内进程；后台脚本必须重定向 stdout 否则 print 卡死；/api/status 需登录态
type: feedback
---

1. 本机执行 Python 一律用 `py`（`C:\WINDOWS\py.exe`）。`python` 是 Windows Store 的别名存根：命令返回退出码 0，但**不执行任何东西、也没有任何输出**，误用会让人以为脚本"跑过了"。
2. 当前 agent shell 不是管理员（IsInRole(Administrator) = False），因此**停不掉** SYSTEM 身份的计划任务 `UrlAuditServer3` 及其进程（Session 0，占 TCP 8080 + UDP 8443/69 + UDP 514）。**本机后端改动要生效就走项目根的 `_restart_instance.ps1`**：它提权后按端口找进程、`Stop-Process`、重新注册计划任务（SYSTEM、`AtStartup`、`cmd /c <python.exe> run.py --headless > logs\instance.out`）并 `Start-ScheduledTask`，跑完把探测结果写 `_restart_instance.log`（`task state = Running`、端口、HTTP 探测）。调用方式：`Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','<root>\_restart_instance.ps1')`，用户点一次 UAC 即可。
   **别自己 `Stop-Process` 后手起一个管理员/普通进程**：那样实例会落在 Session 1，用户注销就没了，而且计划任务失去管控（2026-11-20 这么绕过一次，又用脚本重来一遍才纠正）。
   只想看界面、不想动现场实例时，才用独立数据目录 + 空闲端口（示例：web 18080 / UDP 15140）。

**Why:** 2026-10-10 用户说「在本地运行」，我先花了几轮确认实例占用和权限才发现停不掉；又因为 `python` 是空壳多花了几轮。另外 `Get-CimInstance` 在这台机器上不可用，查进程/端口要用 `tasklist` + `netstat -ano`。

**How to apply:** 用户提到「在本地部署 / 本地看下效果」时：先分辨要做的是**让 8443 那个实例加载新后端**（走第 2 条的 `_restart_instance.ps1`），还是**另起一个不影响现场库的演示实例**（独立目录 + 空闲端口，可先拷一份现场 `data\audit.db` 快照让计数看着真实）。所有 py 命令都用 `py`；验证网页端登录用 .NET 的 `WebClient.UploadString` —— `curl.exe -d '{...}'` 在 PowerShell 里 JSON 会被拆坏，表现为接口返回「账号或密码错误」。前端文件被实例**直接读源码 `web/`**（用返回首页的 sha256 与 `web/index.html` 比对即可确认），所以前端改动刷新即生效，不需要重启。
3. 要后台跑脚本（打包、冒烟等长任务）时，`Start-Process` **必须**带 `-RedirectStandardOutput/-RedirectStandardError` 落到文件：不给它 stdout，隐藏控制台没人读，脚本第一个 `print` 就会永久阻塞（表现为脚本一直活着、中间结果一个不写、不退出）。反过来，**杀**这种后台脚本会连带杀掉它 `Popen` 出来的子进程（起好的实例会一起没），所以实例尽量用 `Start-Process` 直接从 tool shell 起，别挂在临时脚本下面。
4. 只读探针 `/api/status` 也要登录态（未登录返回 401 `未登录或登录已过期`），探活/取版本号得先 `POST /api/auth/login`。
