---
name: 现场部署必须 exe + 前端资源两步
description: 升级现场的脚本历来只传 NMpro.exe，_internal\web 从未更新；改了 web/* 就得再跑 _sync_web.py，否则页面还是旧样式
type: feedback
---

升级现场（`D:\NMpro`）时，**前端资源必须单独同步**：先传 `NMpro.exe`，再跑 `py -3 _sync_web.py`（把 `dist\NMpro\_internal\web` 下 9 个文件 SFTP 到 `D:\NMpro\_internal\web`，`--dry` 可先看差异）。

**Why:** 2026-10-26 做 5.36 时发现，5.29-5.36 各版部署脚本（`_deploy53x.py` 之类）**只 sftp 了 `NMpro.exe`**，现场 `_internal\web\app.js / index.html / style.css` 一直是 10-23 的旧文件。于是后端修复生效、前端改动全部没上：页面排查了半天「为什么样式没变」，实测服务端 `/style.css` 里根本没有新加的 `task-stack.is-empty`。后端在 exe 内的 PYZ 里，换 exe 就够；web 是 onedir 的独立数据文件，换 exe 不会带过去。

**How to apply:** 任何动了 `web/*` 的升级，部署清单固定两项——`NMpro.exe` + `_sync_web.py`。验证方式：浏览器里看 `<script src>` / `<link href>` 的 `?v=` 版本号是否已更新，或直接在服务器上查 `_internal\web` 文件的 `LastWriteTime`；别看页面长得像新旧，先看文件时间。

**例外（5.49 起）：产物新增了 `_internal` 二进制依赖**（2026-11-25 出 5.49 时，URL 分析日志带进 reportlab/Pillow/numpy/yaml，补丁里多出 numpy.libs 的 19.5MB openblas 等）。现场 `_internal` 是早期版本拷贝后一直只换 exe，缺这些目录，只传 exe 运行时会在 import 处直接崩。这时改用 `apply_patch.ps1` 整包覆盖：上传 `dist\patch\NMpro-patch-<版本>-<时间>.zip` → `Expand-Archive` 到 `D:\NMpro\update\p549` → `powershell -File ...\apply_patch.ps1 -Target "D:\NMpro" -TaskName "NMpro" -NoRestart -Force`（它会停进程/停任务/备份被覆盖文件/解压覆盖）→ 单独 sftp 覆盖 `_internal\base_library.zip`（apply_patch 按扩展名跳过 .zip）→ `schtasks /change /enable` + `schtasks /run`。判据：覆盖后 `D:\NMpro\NMpro.exe` 字节数要等于本地，且 `/api/status` 的 version 对新版。现场大库首启到 8443 可连约 160 秒，别急着判断启动失败。
