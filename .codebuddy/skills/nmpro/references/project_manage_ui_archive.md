---
name: 系统管理页整理与历史归档 CSV 下载（已随 5.47 下发）
description: 删掉「非法记录保存位置」说明卡、保存配置按钮并入网页服务卡；数据管理新增归档 CSV 列表与下载接口；随 5.47 补丁下发到 10.20.1.5
type: project
---

系统管理（齿轮页）与数据管理的两处调整，2026-11-19 完成并随 **5.47** 打包下发：

- 「非法记录保存位置」纯说明卡删除；「保存配置」按钮从独立卡片移到「网页服务」卡底部（按钮只管 web/HTTPS 配置）。
- 数据管理新增「历史归档文件」卡：`GET /api/data/archives` 列 `data\illegal\illegal_url_YYYY-MM-DD.csv`（日期/大小/生成时间），`GET /api/data/archives/download?name=` 下载；文件名用正则 `^illegal_url_(\d{4}-\d{2}-\d{2})\.csv$` 白名单校验，非此格式 400、不存在 404。
- 2026-11-19 18:01 已下发 10.20.1.5（`exe` + `_sync_web.py` 两步），现场 `/api/data/archives` 返回 `dir=D:\NMpro\data\illegal`、`items=[]`（当天还没跨天归档，属正常）。

**Why:** 用户嫌纯说明卡占地方，且归档 CSV 只能去服务端目录翻，网页端需要下载入口。

**How to apply:** 归档文件名格式被接口写死，改 `dayarchive.csv_path` 的命名时要同步改 `web_api.py` 的 `ARCHIVE_CSV_RE`，否则列表里看不到文件。现场首次出现归档文件是 2026-11-20 00:00 之后。
