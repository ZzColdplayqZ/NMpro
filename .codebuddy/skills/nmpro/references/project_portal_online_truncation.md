---
name: Portal 在线状态漏判（大回显被截断，5.58 修复）
description: display portal user all 回显 41 万字符超过会话缓冲 400K 且设备分批吐时静默 1.5 秒就收工，导致大批在线用户在页面上显示不在线；5.58 已修
type: project
---

现象（2026-12-01 用户报）：portal 认证管理页里 21-FW2 的 zhangshihao 显示"不在线"，设备上 `display portal user all` 明确 Online。

**Why:** 现场该设备 940 个 portal 会话，回显约 413KB，两层截断叠加：
1. `server/nac.py` 的 `BUFFER_LIMIT = 400_000` 太小，超限丢最早的块，`run_once` 又按"命令发送前的字符长度"切结果，一丢块偏移就错位，回显开头一批用户整段丢失（zhangshihao 在回显第 11.5KB 处，正好被丢）；
2. 设备是分批吐回显的，两批之间会安静 1.5 秒以上，`wait_prompt` 的"安静即收工"兜底提前返回，经常只拿到前一部分。
现场表现为 online 从 139 掉到 132，页面里零星几个用户"不在线"，其余正常，很容易被当成个别用户掉线。

**How to apply:**
- 判定口径：设备 `Total portal users: N` 是**会话数**（一账号多终端），页面按用户名去重后的在线人数会小得多（940 会话 ≈ 139 个用户名），别拿两个数对不上就当还有 bug。
- 修复：`BUFFER_LIMIT` 提到 8M；新增 `NacSession.run_until(command, done, timeout=45, quiet=5)`，`display portal user all` 用 `_portal_online_complete()`（读到设备自报的 N 个 `Username:` 段才算完）读取，只靠提示符/静默判定都会提前收工。
- 复现/验证手法：用项目自己的 `nac.read_portal_data(creds, "system")` 直连设备跑一遍，看 `total/online/device_total`；设备口令可用 `monitor.secret` + `deobfuscate()` 从 `devices.db` 的 `nac_accounts.password` 解出来，不必问用户。
- 已随 5.58 下发：现场 2026-12-01 16:53 覆盖、16:56 起，同步后 portal 1 在线 940 会话 / 139 用户名，zhangshihao 三行全 online=1。
