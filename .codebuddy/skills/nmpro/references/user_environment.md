---
name: 用户运维环境
description: 用户的工作机与外网/内网环境，用于远程桌面、网络类问题的排查背景
type: user
---

用户的工作机为 Windows（DESKTOP-5P2SQSD，未加域，工作组 WORKGROUP），日常通过 MSTSC 远程管理内网服务器集群 10.20.1.3 / 10.20.1.4 / 10.20.1.5 / 10.20.1.7 / 10.20.1.8。

常用网络为公司无线 SSID `70cs-BPO-12F-G`，客户端网段 10.21.206.0/24，网关 10.21.206.1，到 10.20.1.x 的路径为 10.21.206.1 → 10.1.2.2 → 目标。机器上装有 VMware Workstation（VMnet1/VMnet8）与 Clash 系代理工具（FlClash / Clash Verge，平时未运行），另有 TAP-Windows 适配器（未连接）。

用户以中文沟通，具备运维/排障基础，适合直接给结论 + 命令级排查步骤。

应用部署（2026-09-30 确认）：生产实例跑在内网服务器 **10.20.1.5**（Web = https://10.20.1.5:8443），工作机本身另有一个实例（https://127.0.0.1:8443，其 `/api/status` 报的 server_ip 是 10.21.206.4）。两个实例的 `admin/admin123` 都能登录，排查线上问题时可以直接打接口只读查（自签证书要跳过校验、并绕开代理），不必要求用户去服务器上翻库。

工作机上曾有一个第三方 syslog 收集器 **Visual Syslog Server**（`C:\Program Files (x86)\visualsyslog\visualsyslog.exe`）常驻占用 **UDP 1514**（2026-10-10 上午实测 PID 25296）——这就是日志中心里 1514 那条实例（21FW）长期停用的原因。当天该软件已被停掉，1514 改由本机实例自己持有（界面上的「系统日志」实例与停用的 21FW 共用同一个 socket）。之后再遇到「端口 xxx 已被其它程序占用」这类绑定失败，先用 `netstat -ano -p UDP | findstr :xxx` 查占用者，再决定关软件还是换端口，别直接当成程序 bug。

网络设备可从工作机直连：接入交换机 `SW-JR4` = 10.21.0.14（H3C S5120V3-52P-LI，Comware 7.1.070 Release 6343P05），SSH 22 端口可达，跑 MAC 认证（非 802.1X）。工作机上连它有两个坑：

1. `python` 是 Microsoft Store 占位符（执行无任何输出、退出码 0），必须用 `py -3`；
2. 该设备只提供 `ssh-rsa` 主机密钥与 sha1 系 KEX，而 paramiko 5.0 已彻底移除 `ssh-rsa` 实现（不只是默认禁用，`_key_info` 里没有该类型），因此需要临时装 paramiko 3.x 才能连上。

另：外层执行环境对引号的处理有坑 —— 实测 `$变量`（如 `"$env:USERPROFILE"`）能正常解析（2026-09-26 验证），但**单引号内的双引号会被剥掉**：`py -3 -c '...connect("file:...",uri=True)...'` 传进去后双引号消失，python 报 SyntaxError。含引号的复杂命令写成 `.ps1` / `.py` 文件再执行最稳（注意工具写出的 .ps1 是无 BOM UTF-8，PS 5.1 按 ANSI 读，所以脚本内容要保持纯 ASCII，中文路径用 `$env:USERPROFILE` 在运行时拼）。

2026-12-01 又出一个路由坑：工作机同时接了有线和无线，有线是 `192.168.1.4`（网关 `192.168.1.1`，接口 metric 25，比 WLAN 的 35 低），默认路由走有线出去，于是 `ping 10.20.1.5` 全丢、22/8443/3389 全超时，`tracert` 第一跳是 `192.168.1.1` 就是它。此时**不要改系统路由表**：python 里把 socket `bind(('10.21.206.25', 0))` 再连 22 端口即可通，SSH/SFTP 用 `paramiko.Transport(sock)` 建即可（项目里的 `_ssh_bind.py` 就是这套，`connect()` 直接返回带 `run()`/`sftp()` 的连接对象）。另注意 PowerShell 非交互执行时会把错误记录序列化成 CLIXML（`#< CLIXML` + `<Objs>`）写到 stderr，混进 stdout 再交给本地 PS 会报「无法处理 Output 流的 XML」，所以管道要 stdout/stderr 分开读。

防火墙（2026-10-10 实测）：工作机的 Windows 防火墙里有一条**程序级放行**规则，放行的是源码方式运行时用的解释器 `C:\Users\周子健\AppData\Local\Programs\Python\Python311\python.exe`（同级目录下还有一堆历次打包冒烟测试留下的 `urlauditserver.exe` 规则指向 %TEMP%，属于测试残留）。含义：**本机端口级规则有没有都不影响收包** —— 1514、69 都没有端口规则，报文照样进得来。所以本机再遇到「日志中心某个端口收不到」时，别被自检页面的「未放行」带偏、也别急着加规则，优先查端口占用、来源 IP 白名单和实例状态。当天另手动加过一条端口规则 `URL审计-日志中心-2514-UDP`（UDP 2514）。
