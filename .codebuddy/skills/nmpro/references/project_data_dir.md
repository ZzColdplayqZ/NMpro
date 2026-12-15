---
name: 本机实例的数据目录
description: 本机实例跑的是源码下 data\；ProgramData\UrlAuditServer\data 是旧部署残留，排查时别读错库
type: project
---

本机实例由 `_restart_instance.ps1` 注册的计划任务 `UrlAuditServer3` 拉起，动作是 `python.exe run.py --headless`（**不带 `--data-dir`**），所以现场数据在 `c:\Users\周子健\CodeBuddy\20260911141708\data\`（`audit.db` / `config.json`）。

**Why:** 机器上还留着 `C:\ProgramData\UrlAuditServer\data\audit.db` 这份旧部署数据，里面有 10.20.1.5 等服务器记录、`last_ts` 停在 2026-09-25 前后。2026-10-09 排查「10.20.1.5 连不上」时，我误把这份当成现场库，据此推出了「监控停摆 12.7 天」的错误结论，绕了很大弯路。

**How to apply:** 查实例现场数据前，先用 `GET /api/status` 看 `data_dir` / `data_dir_from_cli` 确认实际目录，通常再核对 `_restart_instance.ps1` 的启动方式；不要默认 ProgramData 那份是活的，也不要直接拿它当排查依据。

**2026-10-12 补充：我用来验证界面的临时实例（127.0.0.1:18080）走 `--data-dir`，库在 `C:\Users\周子健\AppData\Local\Temp\hubverify\audit.db`。** 那天要给「设备列表」的 CPU/内存列造数据验证，我凭印象写进了源码 `data\audit.db`（用户的现场库），塞进去一台假设备，发现列表没变化才回头查 `/api/status` 发现跑错库，随后清掉了。**How to apply:** 往库里塞测试数据前，先 `GET /api/status` 确认 `data_dir` 指向的是草稿目录（`...\Temp\hubverify`）还是现场目录（`...\20260911141708\data`）；只往草稿目录写，写完把假数据删干净。
