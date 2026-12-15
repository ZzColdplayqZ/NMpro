---
name: 实例重启与前后端生效差异
description: web/ 前端改动即时生效，server/*.py 后端改动必须重启实例；报 405/接口不存在通常是没重启；/api/status 的 version 只反映进程启动时的版本
type: project
---

实例是常驻进程（`py -3 run.py --headless`，网页 8080，UDP 514 收日志）。`web/` 下的静态文件每次请求从磁盘读，改了立刻生效；`server/*.py` 只在进程启动时导入，改了必须重启实例才生效。

**Why:** 2026-09-26 排查「请求失败（HTTP 405）」时确认——新前端调 `/api/tftp/*`、`/api/nac/tasks*`，而运行中的旧进程没有这些路由：POST 落到 GET-only 兜底路由 `/<path:filename>` 返回 405，GET 返回 `{"error":"接口不存在"}` 的 404。同一现象还表现为 UDP 69 不监听、新接口一律 401/404 异常。

**How to apply:** 后端新增接口后前端报 405 或「接口不存在」，先怀疑实例没重启，别当成代码问题；可用 `curl` 探测新路由是否返回 401（401=路由存在，404/405=还是旧后端）。重启要管理员权限（注册 SYSTEM 计划任务或杀进程），会弹 UAC；用户拒绝提权时不要重复请求，改用不需要提权的方式或交给用户自己执行。

`_restart_instance.ps1` 在非管理员的当前会话里直接跑会**假成功**：它开头是 `$ErrorActionPreference = 'Continue'`，`Stop-Process` 带 `-ErrorAction SilentlyContinue`，于是 `Register-ScheduledTask` 报 Access denied 后脚本照样把 `task registered: ...`、`listening 8080 = 1` 写进 `_restart_instance.log`，实际旧进程没被杀、也没新进程。正确做法是提权跑：`Start-Process powershell -Verb RunAs -ArgumentList '-ExecutionPolicy','Bypass','-File','<脚本绝对路径>'`（弹 UAC，用户点「是」），判断标准是 8080/8443 上的 **PID 换号**（2026-09-30 实测 6252 → 4488，日志出现 `task state = Running`，约 20 秒恢复）。后端改完后重启是常规动作，用户一般会直接同意，不必反复确认。`-ArgumentList` 要用单引号数组（`@('-NoProfile','-ExecutionPolicy','Bypass','-File','<绝对路径>')`）；把路径写成带 `\"` 的一整串（2026-10-10 实测）会让提权进程直接报错退出，**表现是 `_restart_instance.log` 的 mtime 不变、什么都没追加**——所以判断"脚本到底跑没跑"先看日志 mtime，再看接口 401/404。

探测本机接口（2026-09-30 实测，别再用 8080 直连）：`http://127.0.0.1:8080` 只返回 302 跳到 `https://127.0.0.1:8443/`（`certs\` 里的自签证书），所以要用 `https://127.0.0.1:8443` 且**不校验证书**（curl 加 `-k`，Python 用 `ssl._create_unverified_context()`），并且**绕过系统代理**（`--noproxy "*"` / `ProxyHandler({})`），否则本机请求会报 `CERTIFICATE_VERIFY_FAILED` 或 `WRONG_VERSION_NUMBER` 这类假故障。`GET /api/status` 返回的 `status.version`（`server\__init__.py` 的 `__version__`）与 `server_ip` 是确认「实例现在跑的是哪一版」最快的办法。默认账号 `admin/admin123`。

UI 层的问题（选择框空的、按钮没反应这类）可以开真浏览器实测，比读代码可靠。`@playwright/cli` 已全局装好（`%APPDATA%\npm`，node 24 自带），但 CLI 的 `open` 没有忽略证书的开关，会卡在自签证书页；改用它自带的模块自己写脚本：`require(path.join(process.env.APPDATA,'npm','node_modules','@playwright','cli','node_modules','playwright')).chromium.launch({channel:'msedge'})` + `newContext({ignoreHTTPSErrors:true, viewport:{...}})`，页面里用 `page.evaluate(() => AppGo('dev-alerts'))` 跳页、`page.evaluate(() => document.querySelector("[data-act='xxx']").click())` 驱动弹窗（`AppGo` 与 `[data-act=...]` 都能直接用）。2026-10-10 用它复现并验证了「新增告警规则选不到日志监听实例」。另外 PowerShell 管道会把中文输出变成 CLIXML 乱码，让脚本把结果写进 UTF-8 文件再 `read_file` 读，别靠控制台看中文。

**2026-10-20 实测补充：** 第一次 `Start-Process -Verb RunAs` 报 `The operation was canceled by the user`（UAC 被取消/超时），用户明确说「重启本地实例」时直接再发一次即可，第二次 12:32:39 成功。成功判据是 `_restart_instance.log` 里出现 `stopping pid <旧>` + 8080/8443 的 PID 换号（5616 → 20904）+ `task state = Running`；`logs\instance.out` 常为空（stdout 有缓冲），别拿它当启动证据。另外本机常驻实例的 admin 密码**不是**默认 `admin123`，用它去探测 `/api/status` 只会拿到「账号或密码错误」，要看版本就直接读 `server\__init__.py` 并对照进程启动时间。

但 `status.version` 是**进程启动那一刻**的 `__version__`，不是磁盘现值：2026-10-10 实测重启前报 `70NM_5.3`、重启后报 `70NM_5.4`（升版号发生在 2026-10-09 17:39，而上一次启动是 17:32），说明常驻实例一直落后于源码。所以拿 version 判断「线上是不是新版」要配合进程启动时间看，别拿磁盘上的 `__version__` 当运行版本；反过来，改了后端却只在源码里看到新版本号、接口行为还是旧的，也是没重启的典型表现。
