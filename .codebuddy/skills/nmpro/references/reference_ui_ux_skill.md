---
name: ui-ux-pro-max 技能在本机 Python 3.11 下跑不通
description: 用 ui-ux-pro-max 技能做界面美化时，其 design_system.py 有 3.11 语法错误，需复制到临时目录修补后再跑
type: reference
---

做界面美化时挂载的 `ui-ux-pro-max` 技能，脚本目录在
`C:\Users\周子健\.codebuddy\plugins\marketplaces\codebuddy-plugins-official\external_plugins\ui-ux-pro-max-skill\skills\ui-ux-pro-max\scripts`。

**Why:** 本机 `py` 是 Python 3.11，而 `scripts/design_system.py` 里有一行 f-string 表达式中带反斜杠（`anti_patterns.replace(' + ', '\n- ')`），3.11 会直接 SyntaxError；`search.py` 导入它时整体失败且不打印任何输出（退出码仍是 0），看起来像"搜索没结果"，很容易误判成数据缺失。

**How to apply:** 不要改插件源文件，把技能目录整个复制到 `$env:TEMP\uxpro`，把那一行拆成先赋值再 `lines.append(...)`，然后用 `py -X utf8` 在副本里跑 `--design-system`。用 `py` 而不是 `python`（`python` 是空壳别名）。查询数据 CSV 时同理走副本。
