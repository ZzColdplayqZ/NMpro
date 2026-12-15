---
name: 根域名白名单不匹配子域（5.57 修复）
description: RuleEngine.evaluate 用 re.match 导致 root 白名单只放行根域名本身、子域仍判非法；5.57 改 search 并已下发现场
type: project
---

2026-12-01 现场反馈「白名单里加了 convection.cn，非法名单里还有 convection.cn」。根因是 `server/rules.py` 的 `RuleEngine.evaluate` 用 `regex.match(domain)`，而 root 规则的正则是 `(?:^|\.)example\.com$` —— `match` 只从字符串位置 0 比对，子域 `a.b.example.com` 永远不命中，等于根域名加白只放行根域名本身。域名分析页的 `service.domain_is_white` 一直用 `search`，于是页面显示「已加白/已隐藏」、明细却继续记，两处口径不一致放大了困惑。5.57 把 evaluate 改成 `search` 并已下发。

**Why:** 当时现场白名单 486 条里 199 条是 root 模式；当天 32 万条明细中有 19 万条（2107 个域名）其实是命中 root 白名单的子域被误判，用户才会觉得「加了白完全没用」。
**How to apply:** 判定域名的地方统一用 `search`（通配正则自带 `^...$` 锚，`search` 与 `match` 等价，不会放宽范围）；再写 root/wildcard 匹配时若用 `match`，必须确认正则以 `^` 开头。历史明细不回溯——修好后旧记录仍在非法名单里，要清得单独做。

清理方式（2026-12-01 已执行，可复用 `_clean557.py`）：规则表在 **audit.db 的 rules 表**（不在 devices.db），导出 `list_type='white' AND enabled=1 AND match_type='root'` 的 199 个 pattern，按 `domain = p OR domain LIKE '%.'||p` 生成 SQL 文件用 `sqlite3 ".read"` 执行（199 条条件约 12KB，直接塞命令行会超 8191 字符限制）。流程必须是：停实例 → 备份 audit_today.db（连 -wal/-shm）→ 删除 → `wal_checkpoint(TRUNCATE)` + `VACUUM` → 启实例；重启后内存库从 audit_today.db 重新加载，页面数字才跟着变。当日实测删掉 208,508 条，448.8MB → 213.9MB。注意 `devices.db` 的 `rollup_day`/`rollup_meta` 现场是**空表**，今日统计不来自那里。
