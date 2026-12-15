# 70NAC

按电脑 IP 决定打开哪个页面的小系统，两端：

- **服务端**（后台服务器）：配置「单 IP / IP 段 → 网址」规则，对外提供一个解析接口和一个管理页面。
- **客户端**（Windows 电脑）：启动后问服务端「我这个 IP 该开哪个页面」，用 WebView2 窗口显示，窗口里只留一个「刷新」按钮。

## 目录

```
70NAC/
  run_server.py            服务端入口
  server/                  服务端代码（匹配引擎、配置、SQLite、接口、提示页）
  web/                     管理端单页（规则管理 / 默认策略 / 提示页 / 匹配调试）
  client/
    main.py                客户端入口与主体
    guard.js               注入到页面里的守卫脚本（工具条 + 各种拦截）
    webview2_check.py      WebView2 运行时检测
    client.json            客户端配置（在界面里设置过服务器地址后生成）
    client.log             客户端日志（超过 512KB 自动转存 .old）
  scripts/selftest.py      自测脚本
  scripts/build_exe.ps1    PyInstaller 打包脚本
  data/                    服务端数据目录（rules.db）
```

## 跑起来

服务端（后台服务器上）：

```
py -3 run_server.py                 # 默认 0.0.0.0:7080
py -3 run_server.py --port 7081     # 临时换端口
```

启动后会打印管理端地址，浏览器打开 `http://<服务器IP>:7080/` 即可配置，不需要登录。

客户端（Windows 电脑上）：

```
py -3 client/main.py
```

直接打开主窗口，不弹任何配置页。如果 `client/client.json` 里还没有服务端地址，界面中央会显示
「还没有设置服务端地址」，点右上角「服务器」按钮填上（例如 `http://10.20.1.5:7080`），
确定后写进 `client/client.json` 并立刻生效；以后要改同样点这个按钮，或者直接改文件里的 `server`。

## 匹配规则

按优先级从高到低：**单 IP** → **CIDR**（掩码越长越优先）→ **起止段**（跨度越小越优先）；都没命中就走**默认策略**。

- 判定用的是 **TCP 来源 IP**，客户端不上报自己的 IP。
- 规则可以单独停用，停用后会被下层规则兜住（例如停掉 `10.20.1.5` 就会落到 `10.20.1.0/24`）。
- 默认策略三选一：打开默认网址 / 显示提示页 / 什么都不打开（客户端显示本地提示）。

管理端还有「匹配调试」：填一个 IP 就能看到会命中哪条规则、最终打开哪个网址。

## 客户端行为

- 窗口右上角固定一个工具条：左边显示「服务器 `xx:7080` · 本机 `xx`」，右边是「服务器」（改地址，弹窗填写）
  和「刷新」两个按钮；`F5` / `Ctrl+R` 等价于点刷新。
- 刷新不是刷浏览器缓存，而是**重新问一次服务端**（IP 变了、规则改了都能跟上）。
- 拦截：右键菜单、鼠标中键、拖放文件、链接跳转、`Ctrl/Alt/Win` 组合键、`F1-F12`、`Ctrl+滚轮`缩放、`window.open` 新窗口。
- 放行：表单提交、`href` 为 `#` / `javascript:` 的"假链接"按钮——内网认证页（`https://10.20.0.1/portal/`）
  就是靠 `<button type="submit">` 登录的，拦了这两样页面就变成死页面，输完账号密码点登录没反应。
- 窗口可以最小化、可以关闭，不是锁屏 kiosk。
- 还没设置服务端地址、连不上服务端、或默认策略是「什么都不打开」时，窗口显示本地提示页
  （右上角仍有「服务器」和「刷新」可补填 / 重试）。
- **拦不住页面自身发起的跳转**（例如页面里写 `location.href = ...`、`meta refresh`）——这是浏览器层面的行为，只有改造页面本身才能彻底避免。

## 打包

```
powershell -ExecutionPolicy Bypass -File scripts\build_exe.ps1            # 两端都打
powershell -ExecutionPolicy Bypass -File scripts\build_exe.ps1 -Target client -Clean
```

产物（便携目录，整个目录拷走即用）：

```
dist\70NAC-Server\70NAC-Server.exe    同级自动生成 data\，网页在 _internal\web
dist\70NAC-Client\70NAC-Client.exe    首次运行后点右上角「服务器」填服务端地址
```

## 自测

```
py -3 scripts/selftest.py                                   # 只测本地逻辑
py -3 scripts/selftest.py --server http://127.0.0.1:7080    # 连服务端再测一遍接口
```

## 已知注意点

- 客户端依赖系统的 **WebView2 运行时**（Win10 1803 之后的系统一般自带），缺了启动时会弹框提示并给出微软下载地址。
- 客户端缓存目录是 `client/webview_data`（打包后是 exe 同级）。**不要删它**，也不要在多个客户端实例之间共用；以前用默认的「私密模式」时退出会删缓存目录，两个实例同时起会互相删，表现为页面加载不出来、注入卡死。
- `js_api` 只能传小对象，不要直接把带窗口引用的对象传进 `webview.create_window`（原因见 `client/main.py` 里 `ClientApi` 的注释）。
