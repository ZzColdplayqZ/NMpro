# -*- coding: utf-8 -*-
"""内置提示页的渲染。

只有一份提示页，标题与正文在管理端改。客户端在「不打开任何外部网址」的情况下
就是加载这个页面（服务端渲染好直接给客户端用）。
"""
from html import escape


def _paragraphs(body):
    lines = [line.strip() for line in (body or "").replace("\r\n", "\n").split("\n")]
    blocks = ["<p>%s</p>" % escape(line) for line in lines]
    return "\n        ".join(blocks) if blocks else "<p></p>"


def render_notice_html(title, body):
    safe_title = escape((title or "访问提示").strip())
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{title}</title>
<style>
  * {{ box-sizing: border-box; }}
  html, body {{ height: 100%%; margin: 0; }}
  body {{
    display: flex; align-items: center; justify-content: center;
    background: #f4f6fb;
    font-family: "Microsoft YaHei", "PingFang SC", "Segoe UI", sans-serif;
    color: #1f2937; padding: 32px;
  }}
  .card {{
    width: 100%%; max-width: 560px; background: #fff; border-radius: 14px;
    box-shadow: 0 10px 30px rgba(23, 43, 99, .10);
    padding: 40px 44px; text-align: center;
  }}
  .badge {{
    width: 60px; height: 60px; margin: 0 auto 20px; border-radius: 50%%;
    background: #eef3ff; display: flex; align-items: center; justify-content: center;
  }}
  .badge svg {{ width: 30px; height: 30px; stroke: #2f6bff; fill: none;
    stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }}
  h1 {{ font-size: 20px; margin: 0 0 14px; letter-spacing: .5px; }}
  .body p {{ font-size: 15px; line-height: 1.9; color: #4b5563; margin: 0 0 6px; }}
  .foot {{ margin-top: 26px; font-size: 12px; color: #9aa3b2; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">
      <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.2"/><circle cx="12" cy="16.4" r=".9" fill="#2f6bff" stroke="none"/></svg>
    </div>
    <h1>{title}</h1>
    <div class="body">
        {body}
    </div>
    <div class="foot">70NAC · 网络访问控制</div>
  </div>
</body>
</html>
""".replace("%%", "%").format(title=safe_title, body=_paragraphs(body))
