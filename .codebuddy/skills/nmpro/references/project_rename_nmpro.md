---
name: 2026-10-13 全项目改名 NMpro（含安装目录）
description: 品牌由 70NM / UrlAuditServer 统一改成 NMpro，安装目录随之变为 C:\Program Files\NMpro；现场升级要手工迁数据、旧目录与旧卸载项需手工清
type: project
---

2026-10-13 起产品标识统一改为 **NMpro**：版本号 `NMpro_5.10`、安装包 `dist\NMpro_5.10.exe`、发布目录 `dist\NMpro`、安装脚本 `installer\NMpro.nsi`、程序主体 `NMpro.exe`、自启任务名与注册表项 `NMpro`。安装位置由 `C:\Program Files\UrlAuditServer` 改为 `C:\Program Files\NMpro`（用户明确选择「装完是全新目录」，不做自动迁移）。

**Why:** 用户要求把「所有 70NM 的地方」连同安装目录一起改成 NMpro，并让安装包/任务栏/任务管理器/托盘图标统一用 web 端那份 logo。安装目录改名是用户点名要的，因此接受"全新目录"这个后果。

**How to apply:** 现场升级到 5.10 时提醒用户两件事——① 历史审计库还在旧目录 `C:\Program Files\UrlAuditServer\data\`，新装程序读的是 `C:\Program Files\NMpro\data\`，需要手工把 `data\` 整个拷过去（否则界面看着像"数据没了"）；② 旧安装目录与它在控制面板里的旧卸载项不会被自动清理，装完新版后手动卸载/删除即可。旧自启任务与旧进程已由 `installer\NMpro.nsi` 的 SEC_MAIN 自动处理，不用管。另：本机专用的 `_restart_instance.ps1` 里任务名 `UrlAuditServer3` 属于本机环境，**刻意没改**，别当成漏改。

产品显示名（2026-10-13 追加，用户原话「安装包名前面的URL审计系统也要删掉」）：`installer\NMpro.nsi` 里 `APP_NAME` 定为 `"NMpro"`、`Name` 定为 `"${APP_VERSION}"`，于是安装包名 / 安装向导标题 / 控制面板显示名 / 桌面与开始菜单快捷方式统一成 `NMpro_5.10` 或 `NMpro`，安装包版本信息里的 ProductName 也随之变成 `NMpro`。旧版中文名留下的快捷方式已让 nsi 在安装与卸载时主动清理。**防火墙规则名仍是 `URL审计-*`，是刻意不动的**——改名会与现场已建的旧规则错位（新版建新名、旧卸载程序删旧名，反而留下残条）。**最终命名（2026-10-13 用户第三条要求，原话「安装程序中的所有URL 访问审计系统改成网络综合管理系统，飞书推送的卡片标题改为网络综合管理系统，「URL 访问审计系统」这个中文名在别的地方都改成网络综合管理系统，无法用中文名的地方用NMpro」）：中文品牌名 = 网络综合管理系统**（此前网页端 / gui / tray / 自启值叫「网络综合管理平台」，已一并统一成「系统」）。品牌位＝`installer\NMpro.nsi` 的 `APP_NAME`（安装向导、控制面板显示名、快捷方式、开始菜单）、`web\index.html` 的 title 与登录页/侧边栏、`server\gui.py` 的 `APP_TITLE`、`server\tray.py` 的托盘名、`server\autostart.py` 的 `VALUE_NAME`、`server\feishu_app.py` 与 `server\web_api.py` 的飞书卡片标题、`run.py` 的启动输出、四个 autostart/make_patch 脚本的描述。**标识符类一律 NMpro**：安装包名 `NMpro_<版本名>.exe`、`NMpro.exe`、`Program Files\NMpro`、计划任务 `NMpro`、注册表 `Software\NMpro`。**防火墙规则名前缀改为「网络综合管理系统-」**（旧的 `URL审计-*` 由 nsi 的安装段与卸载段各删一次；`server\firewall.py` 的 `RULE_PREFIX` 同步改）。`server\autostart.py` 的 `HKCU\...\Run` 值名也改了，因此加了 `LEGACY_VALUE_NAMES`——读取/写入/删除都会带上旧值名，否则升级后同一条自启在 Run 里挂两条、登录时启动两次。**「URL 审计」作为功能名保留**（网页端菜单、README 里「URL 审计和设备监控」这类说法指的是 URL 访问日志审计这项功能，不是产品名）。
