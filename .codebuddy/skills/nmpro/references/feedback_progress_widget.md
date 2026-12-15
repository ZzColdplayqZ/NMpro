---
name: 重查询进度浮层的位置与"不许闪"
description: 进度浮层固定在页面底部靠右横排；每秒轮询刷新不能重建节点/重播动画/整体重写 className，显隐用透明度过渡
type: feedback
---

重查询进度浮层（`#task-stack` 里的 `.task-card`）**固定在页面最下面一排、靠右横排**（`position: fixed; right/bottom: 16/14px; flex-direction: row-reverse`），多个任务从右往左排开。早期的右上角位置不要再改回去。

**Why:** 2026-10-26 用户明确要求「把右上角的加载方块改到页面最下面一排，靠右排列，方块更新数据不要闪」。右上角会压住顶栏和图表区；闪烁是因为每秒轮询都 `appendChild` 搬节点、整体重写 `className`（导致 `animation: task-in` 每轮重播）、任务结束秒删秒建。

**How to apply:** 改这块时守住四条：① 节点只在新建时插入，已有节点不每轮搬动；② 文本/宽度与上次值比较后再写 DOM；③ 类名用 `classList.toggle` 逐个开关，不整体赋 `className`；④ 显隐与淡出走 `opacity`/`transform` 过渡（`.is-empty`、`.is-out`），不用 `display:none`。另外 `.main` 的 `--pad-b` 留到 104px，否则底部浮层会压住右下角翻页按钮。改完可用静态预览页 + playwright 量 `getBoundingClientRect`（bottom/right 应为 14/16）和 `getComputedStyle(...).animationName`（非 `is-enter` 卡应为 `none`）核对。
