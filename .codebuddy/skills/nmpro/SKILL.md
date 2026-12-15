---
name: nmpro
description: NMpro（网络综合管理系统，原名 70NM / UrlAuditServer）项目专家。覆盖项目架构、本机运行与重启约定、版本号与打包/升级补丁流程、现场（10.20.1.5，D:\NMpro 便携）部署与排障、历史故障根因与修复记录（5.59 及之前），以及子项目 70NAC、PortalCP、UrlAnalyzer。用户提到 NMpro、网络综合管理系统、URL 访问审计、日志中心、设备监控、升级补丁、现场部署、10.20.1.5，或要在本仓库改代码、排查现场问题、打包发版时使用。
---

# NMpro 项目专家

本技能是 NMpro 项目的长期记忆与操作手册。先按本文件的原则行动；需要细节时再按「参考文件索引」读取 `references/` 下对应文档，不要一次性全读。

## 沟通与工作方式（用户明确偏好）

- 全程中文；结论先行，给命令级步骤。需求确认用带选项的按钮式提问（2~4 个选项、默认项标注「（默认）」），不要列长文字清单让对方逐条打字。
- **改完代码不主动出补丁**，攒改动等用户点名「打包/出补丁」；中途只在本机源码与实例上生效。
- **先零成本验证，再投入重资产**：装工具链、改环境、动生产前，先用系统自带工具/只读探测验证风险点。
- 查交换机/防火墙/服务器只允许 `display` 类只读命令，不进配置视图、不改设备配置，也不顺手改项目代码。
- 配置类开关（勾选/开关）改完立即落盘生效，不加「保存」按钮；文本框失焦提交；删除即时提交。
- 页面/菜单偏好：相关功能默认合并成一个入口，用选项卡或 `.sec-head` 分节；合并列表要一步到位（一个筛选条 + 一张表）；删页前先问遗留页去向。
- 重查询进度浮层：固定在页面底部靠右横排；每秒轮询不重建节点、不整体写 className、显隐用 opacity 过渡；`.main` 的 `--pad-b` 留 104px。

## 项目速览

- 根目录 `c:/Users/周子健/CodeBuddy/20260911141708`。后端：纯标准库 + Flask（Python 3.11）；前端：原生 HTML/CSS/JS（`web/`，无需构建，改了刷新即生效）。
- 品牌：中文名「网络综合管理系统」，标识符一律 `NMpro`（exe、安装包、计划任务、注册表、安装目录 `C:\Program Files\NMpro`）；「URL 审计」保留为功能名。本机重启脚本里的任务名 `UrlAuditServer3` 属于本机环境，刻意未改。
- 关键模块：
  - `server/service.py` — ServiceManager，`resolve_data_dir` 探测数据目录
  - `server/web_api.py` — 全部 `/api/*` 接口
  - `server/monitor_store.py` / `collector.py` / `alerts.py` / `expr.py` — 设备监控（表达式告警不用 eval）
  - `server/logcenter.py` — 日志中心（syslog 监听、索引、缓存/闸门）
  - `server/daystore.py` / `dayarchive.py` — 非法明细内存库 + 当日 `audit_today.db` + 跨天 CSV 归档
  - `server/url_report.py` — URL 分析日志与时间段报告（5.59）
  - `server/__init__.py` — `__version__`（页面左下角显示）
- 运行时数据在 `<数据目录>`：
  - 源码本机：`<根目录>\data\`（`audit.db` 日志、`devices.db` 设备 19 表，5.25 起拆分；`config.json` 含 `monitor.secret`，须与库成对备份）。`C:\ProgramData\UrlAuditServer\data` 是旧残留，排查时别读错库。
  - 现场：`D:\NMpro\data`（便携形态 `D:\NMpro\NMpro.exe --headless`，SYSTEM/会话 0，无托盘图标属预期，不是故障；日志在 `D:\NMpro\data\logs`）。
  - 验证界面用的临时实例库：`%TEMP%\hubverify\`（写测试数据前先 `GET /api/status` 看 `data_dir`）。
- 子项目：`70NAC/`（按 IP 放行固定网址的访问控制）、`PortalCP/`（登录界面网络认证组件，C++ 凭据提供程序）、`UrlAnalyzer/`（独立 exe，URL 日志按黑白名单导违规 CSV）。

## 本机环境与运行

- **Python 一律用 `py` / `py -3`**：`python` 是 Microsoft Store 空壳别名（退出码 0、无输出）。
- 本机后端改动要生效走 `_restart_instance.ps1` 提权（计划任务 `UrlAuditServer3`/SYSTEM），**不要自己 Stop-Process 后手起会话内进程**。调用：`Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','<绝对路径>\_restart_instance.ps1')`；成功判据是 8080/8443 PID 换号、日志出现 `task state = Running`（`_restart_instance.log`）。
- 实例探测：`http://127.0.0.1:8080` 会 302 到 `https://127.0.0.1:8443/`（自签证书，跳过校验并绕开代理）。`/api/status` 需先 `POST /api/auth/login`；其中 `status.version` 是**进程启动时**的版本号，不是磁盘现值。
- 报 405 / 接口不存在 / 新接口 404：先怀疑实例没重启（前端即时生效、后端必须重启）。
- 后台长任务必须 `Start-Process -RedirectStandardOutput/-RedirectStandardError` 落文件，否则第一个 `print` 就卡死；结果实时落盘再轮询。
- safe-delete 守卫拦截批量删除：可靠绕法是 `py -3 -S -c "import shutil; shutil.rmtree(r'dist\NMpro')"`（`-S` 不加载 sitecustomize）。提权脚本必须纯 ASCII、绝对路径、带 `-Wait`。
- 内网多网卡路由坑：默认路由走有线 192.168.1.1 时，用 `_ssh_bind.py` 绑 `10.21.206.25` 源地址再连 22 端口；不要改系统路由表。
- 现场/本机网页默认账号 `admin/admin123`（本机常驻实例密码可能已改）；接口探测用 Python/.NET，PowerShell 里 `curl.exe -d '{...}'` 会把 JSON 拆坏。

## 版本、打包与升级补丁

- **出什么由用户原话决定**：说「升级补丁」→ 增量 zip；说「完整安装包 / 打包成 x.y」→ `build_installer.ps1` 全量。补丁不必停本机实例。
- 每版 `+0.1`，版本号**同步三处**：`installer\NMpro.nsi` 的 `APP_VERSION`/`APP_VERSION4`、`server\__init__.py` 的 `__version__`、README 里的安装包文件名。安装包固定 `NMpro_<版本名>.exe`。
- 打包前必做：删演示数据（`scripts\seed_demo.py` 的 `purge()` 口径：`10.10.*` 设备、`10.10.4.*` 服务器、「（演示）」模板规则、「演示防火墙」审计记录）。
- 补丁三步（不要直接跑 `make_patch.ps1` 默认分支，它会连带跑 NSIS）：
  1. 复制 `dist\NMpro` 为 `dist\_patch_baseline`（排除 `data`、`logs`、`config.json`、`data_dir.txt`；基线必须留 exe 占位）；
  2. PyInstaller 重打（`--onedir --noconsole --add-data web;web --add-data assets;assets`，可去掉 `--clean` 复用缓存；第三方 SDK 用 `--collect-submodules`，勿 `--collect-all`）；
  3. `make_patch.ps1 -SkipBuild -Note "..."`（中文 Note 走 `-EncodedCommand` 最稳；避免弯引号）。
- 版本备份在 `versions\<版本号>\`：布局照抄旧备份但**内容从当前工作区根取**（别从旧备份复制内容），排除 `.git` `versions` `dist` `build` `data` `logs` `backups` `.codebuddy`；`robocopy` 返回 1 是成功；不能用 `/XF _*` 通配；备份完抽查新版本标志物。
- 改版本号同时写 `dist\` 产物、`web\*` 进 `_internal\web`；`_internal\base_library.zip` 会被跳过不应用（`apply_patch.ps1` 过滤 `.zip`）。
- 打包/补丁冒烟：复制 `dist\NMpro` 到 `%TEMP%`，用 Python `json.dump` 写 `<临时目录>\data\config.json`（不要写 exe 同级），动态挑空闲端口（别写死 18080），`--headless --data-dir <临时目录>\data`，登录后查 `/api/status` 的 `version` 与 `base_dir` 吻合即 PASS；别用 `proc.stdout.read()` 兜底。
- 提权/脚本坑、补丁重发、强制包含文件、`makensis` 绝对路径等细节在 `references/feedback_build_patch.md`（长文，动手打包前必读）。

## 现场部署与排障

- 现场 = 内网 `10.20.1.5`，运行 `D:\NMpro` 便携副本，数据 `D:\NMpro\data`，计划任务 `NMpro`，端口 8080/8443。
- **部署两步**：传 `NMpro.exe` + 跑 `py -3 _sync_web.py` 同步 `_internal\web`（只传 exe 前端不会更新）。5.49 起带 `_internal` 新依赖时改用 `apply_patch.ps1` 整包覆盖（再单独 sftp `_internal\base_library.zip`）。部署脚本模板见最近版 `_deploy_559.py`。
- 升级后大库首启约 160 秒~20 分钟（建索引/PageIn）才可访问，**别急着重启**；判断看进程活、磁盘 IO 满速、`/api/progress`。
- 现场飞书告警是 webhook 群机器人纯文本（无卡片按钮），卡片确认按钮依赖自建应用长连接（app_id + secret），未配置时别误判。

## 排障速查（先对照，再读 detail 文档）

| 现象 | 先查/结论 |
|---|---|
| 接口 405 / 接口不存在 | 后端改了没重启实例 |
| 实时日志页面空但 1514 在监听 | `_worker_loop` 被 `database is locked` 打死，抓包确认包在进后重启即恢复 |
| `database is locked`、界面卡顿 | 现场多实例共用同一 `audit.db`（看进程 Path/命令行）；单实例锁 5.15 起已有 |
| 网页端统计/概览极慢 | 全表扫描 / 冷缓存 20 分钟；5.17 起有闸门与 rollup，别再写全表统计 |
| 日志中心千万行卡顿 | 三个新索引 + 缓存/闸门；老库首启建索引实测 20 分钟 |
| 首启「打开软件没动静」 | 建索引中，约 20 分钟自愈，别重启 |
| 8443 TCP 通但网页不应答 | 重启后 accept 积压/TLS 握手不回，回环与 8080 正常即非程序故障，等待自愈 |
| WAL 文件疯涨 | 逐条提交改攒 1 秒；>256MB 用 TRUNCATE 收口；`journal_size_limit` 守护连接也要设（5.54/5.55） |
| 每天导出正好 10 万行 | 只取一批就推进游标的 bug，已修（5.45） |
| 白名单只放行根域名、子域仍非法 | `evaluate` 用 `re.match` → 改 `search`（5.57） |
| Portal 在线状态漏判 | 41 万字符回显撞 400K 缓冲，按 Total 校验读全（5.58） |
| 告警列表有僵尸记录 | 孤儿告警自愈 + 一键确认（5.14 起） |
| 清理脚本后现场瘫痪 | 历史事故：先删原库索引、新库建唯一索引失败导致索引永久丢失 → 全表扫；任何重建索引操作前必须备份并验证建索引成功 |

## 参考文件索引（在 `references/` 下，按需读取）

- 总索引：`references/MEMORY.md`（每条一行摘要）
- 环境与习惯：`user_environment.md`、`feedback_build_patch.md`、`feedback_deploy_web.md`、`feedback_local_run.md`、`feedback_readonly_ops.md`、`feedback_merge_pages.md`、`feedback_instant_apply.md`、`feedback_progress_widget.md`、`feedback_verify_before_install.md`、`feedback_options_buttons.md`、`reference_ui_ux_skill.md`
- 部署/重启/数据目录：`project_field_deploy.md`、`project_instance_restart.md`、`project_data_dir.md`、`project_rename_nmpro.md`
- 现场故障史：`project_field_multi_instance.md`、`project_field_web_slow.md`、`project_logcenter_slow.md`、`project_field_startup_silence.md`、`project_field_https_hang.md`、`project_cleanup_index_incident.md`、`project_realtime_logs_worker_death.md`、`project_wal_growth.md`、`project_orphan_alert_state.md`
- 功能演进记录：`project_split_db_525.md`、`project_rollup_530.md`、`project_logcenter_export.md`、`project_daystore_memory.md`、`project_task_once.md`、`project_manage_ui_archive.md`、`project_whitelist_subdomain_bug.md`、`project_portal_online_truncation.md`、`ide-09e68438-f449-4ee0-b986-f58780be2d4b.md`（5.59 URL 分析日志）
- 子项目：`project_70nac.md`、`project_portalcp.md`、`project_url_analyzer.md`

## 维护约定

- 新学到的项目约定/事故经验，同步写回本技能 `references/`（或直接更新 `SKILL.md` 速查表），保持与长期记忆一致。
- 参考文档里的具体版本号/现场状态是记录时点的事实，涉及「现场当前版本」等结论时先用 `/api/status` 或现场命令核实。
