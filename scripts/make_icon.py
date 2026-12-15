"""生成程序图标 assets/app.ico（与 web 端 logo 同源：蓝底白色星型拓扑）。

用法： py -3 scripts/make_icon.py
"""

from __future__ import annotations

import os

from PIL import Image, ImageDraw

SIZE = 256
SS = 4  # 超采样倍数，先画大图再缩小，边缘更平滑
W = SIZE * SS

ICON_SIZES = [16, 24, 32, 48, 64, 128, 256]

# 与 web/index.html 里内联的 SVG 完全同源：24x24 视口、蓝底圆角、白色星型拓扑
# （中心平台 + 三台外围设备），改这里就等于改站点图标与页面 logo
VIEW = 24.0
BACK_COLOR = (37, 99, 235)  # #2563eb
INK_COLOR = (255, 255, 255)
CORNER_RADIUS = 5.5
STROKE_WIDTH = 1.5
CORE_RADIUS = 2.4  # 中心平台节点（实心）
NODE_RADIUS = 1.8  # 三台外围设备（描边空心）
NODES = ((12.0, 4.2), (4.7, 17.9), (19.3, 17.9))
LINKS = (
    ((12.0, 9.4), (12.0, 6.1)),
    ((10.0, 13.6), (5.9, 17.0)),
    ((14.0, 13.6), (18.1, 17.0)),
)


def _px(value: float) -> float:
    """把 24x24 视口里的坐标换算成超采样画布上的像素。"""
    return value / VIEW * W


def build_image() -> Image.Image:
    image = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    draw.rounded_rectangle(
        [0, 0, W - 1, W - 1], radius=_px(CORNER_RADIUS), fill=BACK_COLOR
    )

    # 中心到三台设备的连线；两端都落在节点圆里，不必再做圆头
    stroke = max(1, int(round(_px(STROKE_WIDTH))))
    for (x1, y1), (x2, y2) in LINKS:
        draw.line(
            [_px(x1), _px(y1), _px(x2), _px(y2)], fill=INK_COLOR, width=stroke
        )

    for cx, cy in NODES:
        radius = _px(NODE_RADIUS)
        draw.ellipse(
            [_px(cx) - radius, _px(cy) - radius, _px(cx) + radius, _px(cy) + radius],
            outline=INK_COLOR,
            width=stroke,
        )

    radius = _px(CORE_RADIUS)
    draw.ellipse(
        [
            _px(12.0) - radius,
            _px(12.0) - radius,
            _px(12.0) + radius,
            _px(12.0) + radius,
        ],
        fill=INK_COLOR,
    )

    return image.resize((SIZE, SIZE), Image.LANCZOS)


def main() -> int:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assets = os.path.join(root, "assets")
    os.makedirs(assets, exist_ok=True)
    target = os.path.join(assets, "app.ico")

    image = build_image()
    image.save(target, format="ICO", sizes=[(size, size) for size in ICON_SIZES])
    print(f"已生成图标：{target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
