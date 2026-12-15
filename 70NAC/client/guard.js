/* 客户端注入脚本：页面里只留「刷新」「服务器」两个按钮，其余操作基本拦掉。
 *
 * 由 main.py 在页面加载完成后注入，可重复注入（幂等）：第一次调用 install()，
 * 之后只刷新 window.__NAC_STATUS__，不会叠加工具条。
 * window.__NAC_BOOT__ 里带着服务端地址等运行信息（Python 侧先填好再注入）。
 *
 * 设计前提：窗口里显示的是「固定的展示界面」，所以链接跳转、右键、快捷键、
 * 新窗口、下载、缩放全部不作数；但两件事必须放行，否则页面会变成死页面：
 *   1. 表单提交 —— 内网认证页（如 https://10.20.0.1/portal/）就是
 *      <button type="submit"> + onsubmit 校验来登录的，拦了 submit 就登不进去；
 *   2. href 为 #/javascript: 的 <a> —— 那是被拿来当按钮用的假链接，点了不跳页。
 * 页面自身发起的跳转（JS 改 location）拦不住，见 README。
 */
(function () {
  "use strict";

  var BAR_ID = "__nac_toolbar";

  function boot() {
    return window.__NAC_BOOT__ || {};
  }

  function stop(event) {
    event.preventDefault();
    event.stopPropagation();
    if (event.stopImmediatePropagation) { event.stopImmediatePropagation(); }
    return false;
  }

  // ------------------------------------------------------------- 工具条
  // "http://10.21.206.4:7080/" -> "10.21.206.4:7080"
  function shortHost(url) {
    return String(url || "").replace(/^[a-z]+:\/\//i, "").replace(/\/+$/, "");
  }

  function statusText() {
    var b = boot();
    if (b.mode === "unset") { return "还没设置服务器地址，点右侧「服务器」按钮填写"; }
    var text = "服务器 " + (shortHost(b.server) || "未知")
      + " · 本机 " + (b.source_ip || "未知");
    if (b.mode === "error") { text += " · 连不上服务端"; }
    else if (b.mode === "notice") { text += " · 未匹配规则"; }
    return text;
  }

  function apiReady() {
    return !!(window.pywebview && window.pywebview.api && window.pywebview.api.refresh);
  }

  function makeBar() {
    var existing = document.getElementById(BAR_ID);
    if (existing && existing.isConnected) { return existing; }

    var bar = document.createElement("div");
    bar.id = BAR_ID;
    bar.style.cssText = "position:fixed;top:10px;right:14px;z-index:2147483647;display:flex;"
      + "align-items:center;gap:10px;padding:6px 8px 6px 12px;border-radius:10px;"
      + "background:rgba(24,33,54,.82);color:#fff;font:13px/1.5 'Microsoft YaHei','Segoe UI',sans-serif;"
      + "box-shadow:0 6px 18px rgba(10,16,30,.28);user-select:none;";

    var text = document.createElement("span");
    text.setAttribute("data-nac", "text");
    text.style.cssText = "opacity:.85;font-size:12px;letter-spacing:.2px;max-width:560px;"
      + "overflow:hidden;text-overflow:ellipsis;white-space:nowrap;";
    text.textContent = statusText();
    text.title = statusText();

    var button = document.createElement("button");
    button.id = "__nac_refresh";
    button.type = "button";
    button.textContent = "刷新";
    button.style.cssText = "border:0;border-radius:7px;padding:5px 14px;cursor:pointer;"
      + "background:#2563eb;color:#fff;font:13px/1.5 inherit;font-family:inherit;";
    button.addEventListener("mouseenter", function () { button.style.background = "#1d4ed8"; });
    button.addEventListener("mouseleave", function () { button.style.background = "#2563eb"; });
    button.addEventListener("click", function (event) {
      stop(event);
      doRefresh();
    });

    var serverButton = document.createElement("button");
    serverButton.id = "__nac_server";
    serverButton.type = "button";
    serverButton.textContent = "服务器";
    serverButton.title = "修改服务端地址";
    // 还没设置地址时，这个按钮是唯一出路，直接点亮成主色
    var highlight = boot().mode === "unset";
    if (highlight) { serverButton.style.fontWeight = "bold"; }
    serverButton.style.cssText = "border:1px solid rgba(255,255,255,.32);border-radius:7px;"
      + "padding:5px 12px;cursor:pointer;color:#fff;font:13px/1.5 inherit;font-family:inherit;";
    serverButton.style.background = highlight ? "#2563eb" : "transparent";
    serverButton.addEventListener("mouseenter", function () {
      serverButton.style.background = highlight ? "#1d4ed8" : "rgba(255,255,255,.14)";
    });
    serverButton.addEventListener("mouseleave", function () {
      serverButton.style.background = highlight ? "#2563eb" : "transparent";
    });
    serverButton.addEventListener("click", function (event) {
      stop(event);
      changeServer();
    });

    bar.appendChild(text);
    bar.appendChild(serverButton);
    bar.appendChild(button);

    var target = document.body || document.documentElement;
    if (target) { target.appendChild(bar); }
    return bar;
  }

  function barText(text) {
    var el = document.querySelector("#" + BAR_ID + " [data-nac='text']");
    if (el) { el.textContent = text; }
  }

  function ensureBar() {
    var bar = document.getElementById(BAR_ID);
    if (!bar || !bar.isConnected) { makeBar(); }
  }

  function doRefresh() {
    if (!apiReady()) {
      barText("刷新接口未就绪，请稍后再试");
      setTimeout(function () { barText(statusText()); }, 2500);
      return;
    }
    barText("正在刷新…");
    try {
      window.pywebview.api.refresh();
    } catch (err) {
      barText("刷新失败：" + err);
      return;
    }
    // 刷新是异步的（Python 侧重新问服务端再换页），几秒后把文案还原
    setTimeout(function () { barText(statusText()); }, 3000);
  }

  // 「服务器」按钮：弹窗填新的服务端地址，Python 侧存盘后自动重新解析
  function canChangeServer() {
    return !!(window.pywebview && window.pywebview.api && window.pywebview.api.change_server);
  }

  function changeServer() {
    if (!canChangeServer()) {
      barText("接口未就绪，请稍后再试");
      setTimeout(function () { barText(statusText()); }, 2500);
      return;
    }
    barText("请在弹出的窗口里填写新的服务端地址…");
    try {
      window.pywebview.api.change_server();
    } catch (err) {
      barText("打开失败：" + err);
      setTimeout(function () { barText(statusText()); }, 3000);
      return;
    }
    // 弹窗是异步的（Python 侧等用户填完再换页），几秒后把文案还原
    setTimeout(function () { barText(statusText()); }, 3000);
  }

  // ------------------------------------------------------------- 首次安装
  function install() {
    // 右键菜单、中键、拖放（表单提交必须放行：认证页靠它登录）
    document.addEventListener("contextmenu", stop, true);
    document.addEventListener("auxclick", stop, true);
    ["dragstart", "dragover", "drop"].forEach(function (name) {
      document.addEventListener(name, stop, true);
    });

    // Ctrl+滚轮缩放
    document.addEventListener("wheel", function (event) {
      if (event.ctrlKey) { stop(event); }
    }, { passive: false });

    // 链接点击不跳转；但 href 为 #/javascript: 的 <a> 是当按钮用的假链接，点了不离开
    // 当前页，必须放行，否则像认证页那种「登录」按钮会被拦死
    document.addEventListener("click", function (event) {
      var el = event.target;
      while (el && el.nodeType === 1) {
        if (el.tagName === "A") {
          var href = String(el.getAttribute("href") || "").trim();
          if (!href || href.charAt(0) === "#" || /^javascript:/i.test(href)) { return; }
          stop(event);
          return;
        }
        el = el.parentElement;
      }
    }, true);

    // 键盘：F5 / Ctrl+R 走「重新问服务端」，其余功能键与修饰键组合全屏蔽
    document.addEventListener("keydown", function (event) {
      var key = event.key;
      if (key === "F5" || ((event.ctrlKey || event.metaKey) && (key === "r" || key === "R"))) {
        stop(event);
        doRefresh();
        return;
      }
      if (event.ctrlKey || event.metaKey || event.altKey) { stop(event); return; }
      if (/^F\d{1,2}$/.test(key)) { stop(event); return; }
    }, true);

    // 新窗口
    try {
      window.open = function () { return null; };
    } catch (err) { /* 少数页面锁住 window.open，忽略 */ }

    // 工具条
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", ensureBar);
    } else {
      ensureBar();
    }
    // 有些页面（尤其 SPA）会重建 DOM，工具条被删掉就补回来
    setInterval(ensureBar, 1000);
  }

  // 供客户端自检 / 现场排查用
  window.__NAC_STATUS__ = function () {
    return {
      guard: !!window.__NAC_GUARD__,
      bar: !!document.getElementById(BAR_ID),
      bars: document.querySelectorAll("#" + BAR_ID).length,
      server: boot().server || "",
      server_api: canChangeServer(),
      status: statusText(),
      mode: boot().mode || "",
      page: location.href
    };
  };

  if (!window.__NAC_GUARD__) {
    window.__NAC_GUARD__ = true;
    install();
  }
})();
