/* 网络综合管理系统 - 网页端逻辑 */
(function () {
  "use strict";

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  const PAGE_TITLES = {
    home: "总览",
    dashboard: "URL 概览",
    overview: "用户汇总",
    records: "访问明细",
    logs: "实时日志",
    rules: "黑白名单",
    domains: "域名分析",
    skip: "跳过名单",
    manage: "系统管理",
    "log-listeners": "监听实例",
    "log-detail": "实例日志",
    "dev-list": "设备列表",
    "dev-detail": "设备详情",
    "dev-templates": "OID 配置（指标模板）",
    "dev-alerts": "告警规则",
    "dev-conn": "网络连通性",
    "dev-records": "告警记录",
    "dev-notify": "信息通知",
    "dev-settings": "监控设置",
    "nac-devices": "设备列表",
    "nac-remote": "远程连接",
    "nac-mac": "MAC 地址认证",
    "nac-portal": "Portal 认证管理",
    "nac-templates": "命令模板",
    "nac-records": "执行记录",
    tftp: "TFTP 服务",
  };

  const state = {
    page: "home",
    mode: "blacklist",
    ov: { page: 1, page_size: 20 },
    rc: { page: 1, page_size: 20 },
    lastRecords: [],
    lastLogs: [],
    statusTimer: null,
    logsTimer: null,
    progressTimer: null,
    username: "",
  };

  /* ---------------------------------------------------------- 基础工具 */
  function escapeHtml(value) {
    return String(value === undefined || value === null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtNumber(value) {
    const num = Number(value || 0);
    return num.toLocaleString("zh-CN");
  }

  function fmtSize(bytes) {
    const num = Number(bytes || 0);
    if (num < 1024) return num + " B";
    if (num < 1024 * 1024) return (num / 1024).toFixed(1) + " KB";
    if (num < 1024 * 1024 * 1024) return (num / 1024 / 1024).toFixed(1) + " MB";
    return (num / 1024 / 1024 / 1024).toFixed(2) + " GB";
  }

  /* 归档列表的时间戳是秒，展示到分钟就够了 */
  function fmtTime(ts) {
    const num = Number(ts || 0);
    if (!num) return "-";
    const date = new Date(num * 1000);
    if (isNaN(date.getTime())) return "-";
    const pad = (value) => String(value).padStart(2, "0");
    return date.getFullYear() + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate()) +
      " " + pad(date.getHours()) + ":" + pad(date.getMinutes());
  }

  function buildQuery(params) {
    const parts = [];
    Object.keys(params).forEach((key) => {
      const value = params[key];
      if (value === undefined || value === null || value === "") return;
      parts.push(encodeURIComponent(key) + "=" + encodeURIComponent(value));
    });
    return parts.length ? "?" + parts.join("&") : "";
  }

  async function api(path, options) {
    const opts = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
    if (opts.body && typeof opts.body !== "string") {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const response = await fetch(path, opts);
    let payload = null;
    try {
      payload = await response.json();
    } catch (err) {
      payload = null;
    }
    if (response.status === 401) {
      showLogin();
      throw new Error((payload && payload.error) || "未登录");
    }
    if (!response.ok || (payload && payload.ok === false)) {
      throw new Error((payload && payload.error) || "请求失败（HTTP " + response.status + "）");
    }
    return payload || { ok: true };
  }

  function showAlert(message, type) {
    // 顶栏下面那条提示条不再使用，统一改走浮窗：不占文档流，也不会把下面的内容顶下去
    const box = $("#alert-box");
    if (box) {
      box.className = "alert hidden";
      box.textContent = "";
    }
    if (!message) { hideToast(); return; }
    showToast(message, type === "ok" ? "ok" : (type === "warn" ? "warn" : (type === "error" ? "error" : "info")));
  }

  /* ---------------------------------------------------------- 登录流程 */
  /* 记住账号和密码：仅存本机浏览器，编码只为避免在存储里被一眼看穿，并非加密 */
  const REMEMBER_KEY = "netops.login.remember";

  function encodeSecret(text) {
    try {
      return btoa(String(text).split("").map((ch) => ch.charCodeAt(0).toString(16).padStart(2, "0")).join(""));
    } catch (err) {
      return "";
    }
  }

  function decodeSecret(text) {
    try {
      const hex = atob(String(text || ""));
      let out = "";
      for (let i = 0; i + 1 < hex.length; i += 2) {
        out += String.fromCharCode(parseInt(hex.substr(i, 2), 16));
      }
      return out;
    } catch (err) {
      return "";
    }
  }

  function readRemembered() {
    try {
      const raw = localStorage.getItem(REMEMBER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (err) {
      return null;
    }
  }

  function writeRemembered(username, password) {
    try {
      localStorage.setItem(REMEMBER_KEY, JSON.stringify({
        username: username,
        password: encodeSecret(password),
        at: Date.now(),
      }));
    } catch (err) {
      /* 隐私模式或存储已满：忽略，不影响登录 */
    }
  }

  function clearRemembered() {
    try {
      localStorage.removeItem(REMEMBER_KEY);
    } catch (err) {
      /* 忽略 */
    }
  }

  /* 打开登录页时回填上次保存的账号密码 */
  function fillRemembered() {
    const box = $("#login-remember");
    if (!box) return;
    const saved = readRemembered();
    if (!saved) {
      box.checked = false;
      return;
    }
    if (saved.username) $("#login-username").value = saved.username;
    if (saved.password) $("#login-password").value = decodeSecret(saved.password);
    box.checked = true;
  }

  function showLogin() {
    if (window.Monitor) window.Monitor.leave();
    fillRemembered();
    $("#login-view").classList.remove("hidden");
    $("#app-view").classList.add("hidden");
    stopHome();
    if (state.statusTimer) {
      clearTimeout(state.statusTimer);
      state.statusTimer = null;
    }
    if (state.logsTimer) {
      clearTimeout(state.logsTimer);
      state.logsTimer = null;
    }
    stopProgressRefresh();
  }

  /* 状态轮询：**上一次请求回来了**，再排下一次。
     原来是 setInterval 每 5 秒发一次，不看上一次是否返回 —— 接口一慢（现场的全表
     统计要几十秒），请求就一层层堆在服务端，库被占满，页面反而越来越出不来数据。
     间隔也放宽到 15 秒：这些数字不需要 5 秒一跳，省下来的全是数据库的扫描。 */
  const STATUS_REFRESH_MS = 15000;

  function startStatusRefresh() {
    if (state.statusTimer) return;
    const schedule = () => {
      state.statusTimer = setTimeout(async () => {
        state.statusTimer = null;
        if (!document.hidden) {
          try {
            await loadStatus();
          } catch (err) {
            /* 单次失败不影响下一轮 */
          }
        }
        if (!$("#app-view").classList.contains("hidden")) schedule();
      }, STATUS_REFRESH_MS);
    };
    schedule();
  }

  /* ---------------------------------------------------------- 重查询进度（页面底部靠右）
     /api/progress 只读进程内存，不碰数据库，所以 1 秒一次也不会给现场添压力。
     内容来自后端 heavy 闸门：所有整表 COUNT / GROUP BY / DISTINCT 都会自动登记
     一条，页面这边不需要知道是哪个接口在算。

     刷新要「稳」：每秒一次轮询如果每次都重建节点、重播动画、改 className，
     视觉上就是不停在闪。这里的做法是节点只建一次、文本变了才写、类名逐个 toggle。 */
  const PROGRESS_REFRESH_MS = 1000;
  /* 任务结束后在屏幕上再停一会儿才淡出：统计任务几秒就结束，
     来了就走会让这块区域一亮一灭。停留时间从「卡片变成完成」那一刻起算，
     与后端什么时候把任务从列表里摘掉无关 */
  const PROGRESS_LINGER_MS = 2000;
  const PROGRESS_FADE_MS = 180;
  const progressNodes = new Map();
  /* 已经关掉/已经淡出过的任务 id：后端可能还会在列表里返回它，
     不记住就又会重新出现在页面上 */
  const progressDismissed = new Set();

  function fmtElapsed(sec) {
    const total = Math.max(0, Math.round(Number(sec) || 0));
    if (total < 60) return total + " 秒";
    return Math.floor(total / 60) + " 分 " + (total % 60) + " 秒";
  }

  function progressCard(task) {
    const found = progressNodes.get(task.id);
    if (found) return found;
    const el = document.createElement("div");
    el.className = "task-card is-enter";
    el.innerHTML =
      '<div class="task-head">' +
        '<span class="task-dot"></span>' +
        '<span class="task-name"></span>' +
        '<span class="task-pct"></span>' +
      '</div>' +
      '<div class="task-bar"><i></i></div>' +
      '<div class="task-foot"></div>' +
      '<button class="task-close" type="button" aria-label="关闭" title="关闭">&times;</button>';
    el._name = el.querySelector(".task-name");
    el._pct = el.querySelector(".task-pct");
    el._fill = el.querySelector(".task-bar i");
    el._foot = el.querySelector(".task-foot");
    el._last = { name: null, pct: null, foot: null, width: null };
    el._doneAt = 0;
    el._leaving = false;
    /* 入场动画只播这一次：播完摘掉标记，之后每秒刷新不会重播 */
    el.addEventListener("animationend", () => el.classList.remove("is-enter"), { once: true });
    /* 叉号：不等淡出，直接移除；记进 dismissed 免得下一轮轮询又把它建回来 */
    el.querySelector(".task-close").addEventListener("click", () => {
      progressDismissed.add(task.id);
      progressNodes.delete(task.id);
      el.remove();
      const box = $("#task-stack");
      if (box) box.classList.toggle("is-empty", progressNodes.size === 0);
    });
    progressNodes.set(task.id, el);
    return el;
  }

  function updateProgressCard(el, task) {
    const done = task.state === "done";
    const unknown = !done && (task.percent === null || task.percent === undefined);
    /* 逐个 toggle，不整体重写 className —— 重写会让入场动画重播、看着在闪 */
    el.classList.toggle("is-run", !done);
    el.classList.toggle("is-done", done && task.ok !== false);
    el.classList.toggle("is-fail", done && task.ok === false);
    el.classList.toggle("is-unknown", !done && unknown);

    const name = task.label || "统计";
    if (el._last.name !== name) {
      el._last.name = name;
      el._name.textContent = name;
      el._name.title = name;
    }
    const pct = done ? (task.ok === false ? "跳过" : "完成") : (unknown ? "" : task.percent + "%");
    if (el._last.pct !== pct) {
      el._last.pct = pct;
      el._pct.textContent = pct;
    }
    const width = done ? "100%" : (unknown ? "38%" : (task.percent || 1) + "%");
    if (el._last.width !== width) {
      el._last.width = width;
      el._fill.style.width = width;
    }

    const parts = [];
    if (done) {
      parts.push((task.ok === false ? "本轮跳过" : "完成") + " · 用时 " + fmtElapsed(task.elapsed));
    } else if (unknown) {
      parts.push("已用 " + fmtElapsed(task.elapsed) + " · 首次运行，暂时无法预估");
    } else if (task.expected) {
      parts.push("已用 " + fmtElapsed(task.elapsed) + " · 预计 " + fmtElapsed(task.expected));
    } else {
      parts.push("已用 " + fmtElapsed(task.elapsed));
    }
    if (task.detail) parts.push(task.detail);
    if (task.source) parts.push(task.source);
    const foot = parts.join(" · ");
    if (el._last.foot !== foot) {
      el._last.foot = foot;
      el._foot.textContent = foot;
      el._foot.title = foot;
    }
  }

  function renderProgress(tasks) {
    const box = $("#task-stack");
    if (!box) return;
    const list = tasks || [];
    const now = Date.now();
    const alive = new Set();

    list.forEach((task) => {
      alive.add(task.id);
      if (progressDismissed.has(task.id)) return;
      let el = progressNodes.get(task.id);
      if (!el) {
        /* 只有新任务才插节点；已有节点保持在原位置，不每秒搬一次 */
        el = progressCard(task);
        box.appendChild(el);
      }
      updateProgressCard(el, task);
      if (task.state === "done") {
        /* 完成时刻只记一次：从这一刻起算停留 2 秒 */
        if (!el._doneAt) el._doneAt = now;
      } else {
        el._doneAt = 0;
      }
      el._leaving = false;
      el.classList.remove("is-out");
    });

    /* 该淡出的两种：完成满 2 秒（不管后端还返不返回），
       以及跑到一半后端就不返回了的 */
    progressNodes.forEach((el, id) => {
      if (el._leaving) return;
      const finished = el._doneAt > 0;
      if (finished && now - el._doneAt < PROGRESS_LINGER_MS) return;
      if (!finished && alive.has(id)) return;
      el._leaving = true;
      el.classList.add("is-out");
      progressDismissed.add(id);
      setTimeout(() => {
        el.remove();
        progressNodes.delete(id);
        if (!progressNodes.size) box.classList.add("is-empty");
      }, PROGRESS_FADE_MS);
    });

    /* 淡出中的卡片已经透明，不算「屏幕上还有东西」 */
    let visible = 0;
    progressNodes.forEach((el) => {
      if (!el._leaving) visible += 1;
    });
    box.classList.toggle("is-empty", visible === 0);
  }

  async function pollProgress() {
    const res = await api("/api/progress");
    renderProgress(res && res.tasks);
  }

  function startProgressRefresh() {
    if (state.progressTimer) return;
    const schedule = () => {
      state.progressTimer = setTimeout(async () => {
        state.progressTimer = null;
        if (!document.hidden && !$("#app-view").classList.contains("hidden")) {
          try {
            await pollProgress();
          } catch (err) {
            /* 单次失败不显示，不影响下一轮 */
          }
        }
        if (!$("#app-view").classList.contains("hidden")) schedule();
      }, PROGRESS_REFRESH_MS);
    };
    schedule();
  }

  function stopProgressRefresh() {
    if (state.progressTimer) {
      clearTimeout(state.progressTimer);
      state.progressTimer = null;
    }
    progressNodes.forEach((el) => el.remove());
    progressNodes.clear();
    progressDismissed.clear();
    const box = $("#task-stack");
    if (box) {
      box.classList.add("is-empty");
      box.innerHTML = "";
    }
  }

  function showApp(username) {
    state.username = username || "";
    $("#current-user").textContent = state.username || "-";
    $("#login-view").classList.add("hidden");
    $("#app-view").classList.remove("hidden");
    loadStatus();
    loadFilterOptions();
    startStatusRefresh();
    startProgressRefresh();
    go(state.page);
  }

  async function checkAuth() {
    try {
      const res = await api("/api/auth/status");
      if (res.authenticated) {
        showApp(res.username);
      } else {
        showLogin();
      }
    } catch (err) {
      showLogin();
    }
  }

  $("#login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("#login-submit");
    $("#login-error").textContent = "";
    button.disabled = true;
    button.textContent = "登录中...";
    const username = $("#login-username").value.trim();
    const password = $("#login-password").value;
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        body: { username: username, password: password },
      });
      // 勾选则记住本次账号密码，取消勾选则清掉本机记录
      if ($("#login-remember").checked) {
        writeRemembered(username, password);
      } else {
        clearRemembered();
      }
      $("#login-password").value = "";
      showApp(res.username);
    } catch (err) {
      $("#login-error").textContent = err.message;
    } finally {
      button.disabled = false;
      button.textContent = "登 录";
    }
  });

  $("#login-remember").addEventListener("change", (event) => {
    if (!event.target.checked) clearRemembered();
  });

  $("#login-pw-toggle").addEventListener("click", () => {
    const input = $("#login-password");
    const button = $("#login-pw-toggle");
    const shown = input.type === "text";
    input.type = shown ? "password" : "text";
    button.classList.toggle("on", !shown);
    button.setAttribute("aria-pressed", String(!shown));
    button.setAttribute("aria-label", shown ? "显示密码" : "隐藏密码");
    button.title = shown ? "显示密码" : "隐藏密码";
    input.focus();
  });

  $("#logout-btn").addEventListener("click", async () => {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch (err) {
      /* 忽略 */
    }
    showLogin();
  });

  /* ---------------------------------------------------------- 总览时钟 */
  let homeClockTimer = null;

  function tickHomeClock() {
    const box = $("#hm-clock");
    if (!box) return;
    const pad = (n) => String(n).padStart(2, "0");
    const now = new Date();
    // 时:分 用大号字，秒用小字跟在后面（等宽数字，跳动时不抖）
    box.innerHTML =
      "<span>" + pad(now.getHours()) + ":" + pad(now.getMinutes()) +
      "<b class='hm-clock-tz'>:" + pad(now.getSeconds()) + "</b></span>";
    const dateBox = $("#hm-date");
    if (dateBox) {
      const week = ["星期日", "星期一", "星期二", "星期三", "星期四", "星期五", "星期六"][now.getDay()];
      const offset = -now.getTimezoneOffset() / 60;
      dateBox.textContent =
        now.getFullYear() + " 年 " + pad(now.getMonth() + 1) + " 月 " + pad(now.getDate()) + " 日 " +
        week + " · 时区 UTC" + (offset >= 0 ? "+" : "-") + pad(Math.abs(offset)) + ":00";
    }
  }

  function startHomeClock() {
    tickHomeClock();
    if (homeClockTimer) clearInterval(homeClockTimer);
    homeClockTimer = setInterval(tickHomeClock, 1000);
  }

  function stopHomeClock() {
    if (homeClockTimer) {
      clearInterval(homeClockTimer);
      homeClockTimer = null;
    }
  }

  /* ---------------------------------------------------------- 总览数据 */
  const HOME_MODE_TEXT = { blacklist: "黑名单模式", whitelist: "白名单模式" };
  const HOME_STATUS = {
    online: { text: "在线", cls: "on" },
    offline: { text: "离线", cls: "off" },
    unknown: { text: "未知", cls: "ip" },
  };
  const HOME_REFRESH_MS = 10000;
  let homeTimer = null;

  function setText(selector, text) {
    const box = $(selector);
    if (box) box.textContent = text;
  }

  function fmtStamp(ts) {
    const secs = Number(ts) || 0;
    if (!secs) return "-";
    const d = new Date(secs * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " +
      pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  }

  function fmtDuration(seconds) {
    const total = Math.floor(Number(seconds) || 0);
    if (total <= 0) return "-";
    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    const minutes = Math.floor((total % 3600) / 60);
    if (days) return days + " 天 " + hours + " 小时";
    if (hours) return hours + " 小时 " + minutes + " 分";
    if (minutes) return minutes + " 分";
    return total + " 秒";
  }

  function fmtBytes(bytes) {
    const num = Number(bytes) || 0;
    if (num <= 0) return "-";
    const gb = num / 1073741824;
    if (gb >= 1) return gb.toFixed(gb >= 10 ? 1 : 2) + " GB";
    return (num / 1048576).toFixed(0) + " MB";
  }

  /* 网络速率：Byte/s 换算成 B/s、KB/s、MB/s（fmtBytes 对小于 1MB 的值会取整成 0，不能复用） */
  function fmtRate(bytesPerSec) {
    const num = Number(bytesPerSec);
    if (bytesPerSec === null || bytesPerSec === undefined || !isFinite(num) || num < 0) return "--";
    if (num >= 1048576) return (num / 1048576).toFixed(num >= 10485760 ? 0 : 1) + " MB/s";
    if (num >= 1024) return (num / 1024).toFixed(num >= 10240 ? 0 : 1) + " KB/s";
    return Math.round(num) + " B/s";
  }

  /* 链路带宽：bit/s 换算成 Mbps / Gbps */
  function fmtBitRate(bits) {
    const num = Number(bits);
    if (!isFinite(num) || num <= 0) return "--";
    if (num >= 1000000000) return (num / 1000000000).toFixed(1) + " Gbps";
    return (num / 1000000).toFixed(num >= 100000000 ? 0 : 1) + " Mbps";
  }

  function fmtMetric(value, unit) {
    const num = Number(value);
    if (!isFinite(num)) return "--";
    const text = Number.isInteger(num) ? String(num) : num.toFixed(Math.abs(num) < 10 ? 2 : 1);
    return text + (unit || "");
  }

  /** 级别徽章：与监控模块同一套（严重 = 红色闪烁），避免首页和设备页显示不一致 */
  function homeLevelBadge(level) {
    const util = (window.Monitor || {}).util;
    if (util && util.levelBadge) return util.levelBadge(level);
    const cls = level === "警告" ? "warn" : "info";
    return "<span class='badge " + cls + "'>" + escapeHtml(level || "-") + "</span>";
  }

  /** 行状态：与设备 / 服务器列表同一套（离线淡红闪、告警淡黄闪） */
  function homeRowClass(item) {
    const util = (window.Monitor || {}).util;
    if (util && util.rowClass) return util.rowClass(item);
    return "";
  }

  /** 严重告警排最前，同级别按时间倒序 */
  function homeUrgentFirst(list) {
    return (list || []).slice().sort((a, b) => {
      const ua = a.level === "严重" ? 1 : 0;
      const ub = b.level === "严重" ? 1 : 0;
      return ua === ub ? (Number(b.ts) || 0) - (Number(a.ts) || 0) : ub - ua;
    });
  }

  /* 从 spark 里挑出指定指标的最近一次取值（按变量名模糊匹配） */
  function homeSparkValue(spark, patterns) {
    const data = spark || {};
    const names = Object.keys(data);
    for (let i = 0; i < patterns.length; i += 1) {
      const pattern = patterns[i].toLowerCase();
      const hit = names.find((name) => name.toLowerCase().indexOf(pattern) >= 0);
      if (!hit) continue;
      const entry = data[hit] || {};
      const values = (entry.values || []).filter(
        (value) => value !== null && value !== undefined && isFinite(Number(value))
      );
      if (!values.length) continue;
      return escapeHtml(fmtMetric(values[values.length - 1], entry.unit));
    }
    return "<span class='muted'>--</span>";
  }

  /* 从 spark 里挑出指定指标，画成迷你折线图（和服务器列表的 CPU/内存同一套样式）；
     monitor.js 还没就绪或没有数据时退回纯数值显示。 */
  function homeSparkChart(spark, patterns) {
    const data = spark || {};
    const names = Object.keys(data);
    for (let i = 0; i < patterns.length; i += 1) {
      const pattern = patterns[i].toLowerCase();
      const hit = names.find((name) => name.toLowerCase().indexOf(pattern) >= 0);
      if (!hit) continue;
      const entry = data[hit] || {};
      const values = (entry.values || []).filter(
        (value) => value !== null && value !== undefined && isFinite(Number(value))
      );
      if (!values.length) continue;
      const util = (window.Monitor || {}).util;
      if (!util || !util.metricCell) break;
      return util.metricCell(
        {
          values: values,
          unit: entry.unit,
          dtype: entry.dtype,
          name: hit,
          last: values[values.length - 1],
        },
        { extra: "day home", w: 120, h: 24 }
      );
    }
    return homeSparkValue(spark, patterns);
  }

  /* 首页服务器卡片的 CPU / 内存：用和服务器列表同一套迷你折线图；
     spark 里没有曲线数据（刚添加、超过窗口没采到）时退回当前值文本。 */
  function homeServerMetric(server, key, fallbackHtml) {
    const entry = ((server && server.spark) || {})[key];
    const values = (entry && entry.values) || [];
    const util = (window.Monitor || {}).util;
    if (!values.length || !util || !util.metricCell) return fallbackHtml;
    return util.metricCell(
      {
        values: values,
        unit: entry.unit || "%",
        dtype: entry.dtype,
        name: entry.name || key,
        last: values[values.length - 1],
      },
      { extra: "day home", w: 120, h: 24 }
    );
  }

  /* 首页服务器卡片的内存折线后面补一行「已使用 / 内存大小 GB」；
     采集脚本还没回报容量（老脚本、刚添加）时返回空串。 */
  function homeMemSize(server) {
    const total = Number((server || {}).mem_total) || 0;
    const util = (window.Monitor || {}).util;
    if (total <= 0 || !util || !util.gbText) return "";
    const text = util.gbText(server.mem_used) + "/" + util.gbText(total) + " GB";
    return "<span class='mem-gb mono' title='" + escapeHtml("已使用内存 / 内存大小") + "'>" +
      escapeHtml(text) + "</span>";
  }

  /* 系统时间下面的「告警方式」：长连接模式时还要显示连没连上 */
  function renderHomeNotify(notify) {
    const box = $("#hm-notify");
    if (!box) return;
    const data = notify || {};
    const mode = data.mode === "ws" ? "ws" : "webhook";
    const name = data.mode_text || (mode === "ws" ? "长连接模式" : "Webhook 模式");
    let html = "<span class='badge ip' title='" + escapeHtml(data.mode_desc || "") + "'>" +
      escapeHtml(name) + "</span>";
    if (data.enabled === false) {
      html += " <span class='badge off'>推送已关闭</span>";
    } else if (mode === "ws") {
      const ws = data.ws || {};
      if (!ws.available) {
        html += " <span class='badge off' title='" +
          escapeHtml(ws.note || "未安装 lark-oapi") + "'>不可用</span>";
      } else if (ws.connected) {
        html += " <span class='badge on'>已连接</span>";
      } else {
        const hint = ws.note || (ws.running ? "长连接正在重连，稍等一下再看" : "开启监控后自动重连");
        html += " <span class='badge off' title='" + escapeHtml(hint) + "'>未连接</span>";
      }
    }
    box.innerHTML = html;
  }

  /* 首页服务器名称下的副标题：分组 + 备注 */
  function homeServerSub(server) {
    const bits = [];
    if (server.group_name) bits.push(server.group_name);
    if (server.remark) bits.push(server.remark);
    return bits.join(" · ");
  }

  /* 首页服务器卡片：已运行时长，按天/时/分/秒显示 */
  function homeUptime(server) {
    const seconds = Number(server && server.uptime_secs) || 0;
    if (seconds <= 0) return "<span class='muted'>--</span>";
    const util = (window.Monitor || {}).util;
    const text = util && util.fmtTicks ? util.fmtTicks(seconds) : fmtDuration(seconds);
    const boot = String((server && server.boot_time) || "").trim();
    return "<span class='dur-cell mono'" +
      (boot ? " title='" + escapeHtml("开机时间：" + boot) + "'" : "") + ">" +
      escapeHtml(text) + "</span>";
  }

  /* CPU / 内存进度条配色：正常绿、偏高琥珀、吃紧红 */
  function homeBarTone(percent) {
    const value = Number(percent);
    if (percent === null || percent === undefined || !isFinite(value)) return "";
    if (value >= 85) return "danger";
    if (value >= 60) return "warn";
    return "ok";
  }

  /* 环形仪表盘的周长（2πr，r=30，与 index.html 里的 circle 保持一致） */
  const HM_RING_C = 188.5;

  /* 百分比文案：拿不到值显示 -- */
  function homePercentText(percent) {
    return percent === null || percent === undefined || !isFinite(Number(percent))
      ? "--"
      : Number(percent).toFixed(1) + "%";
  }

  /* 画一个小仪表盘：环按百分比填充，配色跟进度条一样分绿/黄/红 */
  function paintHomeGauge(name, percent, valueText, footText) {
    const usable = percent !== null && percent !== undefined && isFinite(Number(percent));
    const value = usable ? Math.min(100, Math.max(0, Number(percent))) : 0;
    const box = $("#hm-gauge-" + name);
    if (box) box.dataset.tone = usable ? homeBarTone(value) || "slate" : "slate";
    const ring = $("#hm-ring-" + name);
    if (ring) ring.style.strokeDashoffset = (HM_RING_C * (1 - value / 100)).toFixed(2);
    setText("#hm-" + name + "-value", valueText);
    const foot = $("#hm-" + name + "-foot");
    if (foot) {
      foot.textContent = footText;
      foot.title = footText;
    }
  }

  /* 折线图的一条线：纵向 0%~100% 映射到 96%~6%，上下留白避免贴框 */
  function homeTrendPoints(items, key) {
    const total = items.length;
    const points = [];
    items.forEach((item, index) => {
      const value = Number(item[key]);
      if (item[key] === null || item[key] === undefined || !isFinite(value)) return;
      const x = total > 1 ? (index * 100) / (total - 1) : 50;
      const y = 96 - Math.min(100, Math.max(0, value)) * 0.9;
      points.push(x.toFixed(2) + "," + y.toFixed(2));
    });
    return points;
  }

  /* 最近一小时的 CPU / 内存曲线（两条线画在同一个图里） */
  function renderHomeTrend(system) {
    const items = (system && system.history) || [];
    const cpu = homeTrendPoints(items, "cpu");
    const mem = homeTrendPoints(items, "mem");
    const cpuLine = $("#hm-cpu-line");
    const memLine = $("#hm-mem-line");
    if (cpuLine) cpuLine.setAttribute("points", cpu.join(" "));
    if (memLine) memLine.setAttribute("points", mem.join(" "));

    // 刚启动时点太少，画出来是一条贴边的短线，不如直接提示在积累
    const empty = $("#hm-spark-empty");
    if (empty) empty.classList.toggle("hidden", cpu.length >= 3 || mem.length >= 3);
  }

  /* 首页服务器 / 网络设备卡片分页：每页 20 行。数据在 /api/home 里一次拿全，
     翻页只是前端切片，不再打接口。 */
  const HM_TABLE_PAGE_SIZE = 20;
  const hmSrvState = { page: 1, items: [] };
  const hmDevState = { page: 1, items: [] };

  function hmTableSlice(state) {
    const total = (state.items || []).length;
    const pages = Math.max(1, Math.ceil(total / HM_TABLE_PAGE_SIZE));
    state.page = Math.min(Math.max(1, Number(state.page) || 1), pages);
    const from = (state.page - 1) * HM_TABLE_PAGE_SIZE;
    return {
      rows: state.items.slice(from, from + HM_TABLE_PAGE_SIZE),
      pages: pages, total: total,
    };
  }

  /* 卡片底部的一排分页按钮，和告警卡片用的是同一套样式 */
  function paintHmTablePager(selector, state, pages) {
    const pager = $(selector);
    if (!pager) return;
    if (pages <= 1) {
      pager.innerHTML = "";
      return;
    }
    pager.innerHTML =
      "<button type='button' class='btn btn-sm' data-hm-page='prev'" +
      (state.page <= 1 ? " disabled" : "") + ">上一页</button>" +
      "<span class='muted small'>" + state.page + " / " + pages + "</span>" +
      "<button type='button' class='btn btn-sm' data-hm-page='next'" +
      (state.page >= pages ? " disabled" : "") + ">下一页</button>";
  }

  /* 磁盘仪表盘：后端给的 disks 就是「系统所在盘」和「软件所在盘」两块。

     两块盘是同一个盘时只留一个小仪表盘（标签还是「磁盘使用率」）；不在同一个盘时
     拆成「系统磁盘使用率」「存储磁盘使用率」。老后端不带 disks 时退化成原来的单盘。 */
  function paintHomeDiskGauges(data) {
    const source = data || {};
    const list = [];
    if (Array.isArray(source.disks) && source.disks.length) {
      source.disks.forEach((one) => { if (one) list.push(one); });
    } else if (Number(source.disk_total)) {
      list.push({
        root: source.disk_root || "", total: source.disk_total,
        used: source.disk_used, percent: source.disk_percent,
      });
    }
    const shown = list.length > 1 ? list.slice(0, 2) : list.slice(0, 1);
    const names = shown.length > 1
      ? ["系统磁盘使用率", "存储磁盘使用率"]
      : ["磁盘使用率"];
    if (!shown.length) {
      paintHomeGauge("disk", null, "--", "读不到磁盘信息");
      const empty = $("#hm-gauge-disk");
      if (empty) empty.title = "读不到磁盘信息";
    }
    shown.forEach((one, index) => {
      const name = index === 0 ? "disk" : "disk2";
      const label = $("#hm-" + name + "-label");
      if (label) label.textContent = names[index];
      paintHomeGauge(name, one.percent, homePercentText(one.percent), homeDiskFoot(one));
      const box = $("#hm-gauge-" + name);
      if (box) box.title = homeDiskTitle(one);
    });
    // 第二块只在「软件不在系统盘上」时露出来
    const second = $("#hm-gauge-disk2");
    if (second) second.classList.toggle("hidden", shown.length < 2);
  }

  /* 磁盘脚注 / 悬浮提示：盘符 + 已用 / 总容量，具体数值都写出来 */
  function homeDiskFoot(one) {
    if (!one || !Number(one.total)) return "读不到磁盘信息";
    return (one.root || "") + " 已用 " + fmtBytes(one.used) + " / 共 " + fmtBytes(one.total);
  }

  function homeDiskTitle(one) {
    if (!one || !Number(one.total)) return "读不到磁盘信息";
    return (one.root || "") + "：总容量 " + fmtBytes(one.total) +
      "，剩余 " + fmtBytes(Number(one.total) - Number(one.used));
  }

  /* 服务器 / 设备列表里的「磁盘利用率」：有几个盘就显示几行，
     每行是「C: 62.3%」加一行小字「已用 xx / 共 xx」。 */
  function homeDisksCell(item) {
    const disks = (item && item.disks) || [];
    if (!disks.length) return "<span class='muted'>--</span>";
    return disks
      .map((one) => {
        const percent = Number(one.percent);
        const text = isFinite(percent) ? percent.toFixed(1) + "%" : "--";
        const tone = homeBarTone(percent);
        const detail = Number(one.total)
          ? "已用 " + fmtBytes(one.used) + " / 共 " + fmtBytes(one.total)
          : "";
        return "<div class='disk-line'>" +
          "<span class='mono'>" + escapeHtml(one.name || "-") + "</span>" +
          "<b class='disk-pct" + (tone ? " is-" + tone : "") + "'>" + escapeHtml(text) + "</b>" +
          (detail ? "<div class='muted small'>" + escapeHtml(detail) + "</div>" : "") +
          "</div>";
      })
      .join("");
  }

  /* 秒数 → 「x 天 x 小时 x 分」，与监控模块的写法保持一致 */
  function homeUptimeText(seconds) {
    const secs = Number(seconds) || 0;
    if (secs <= 0) return "<span class='muted'>--</span>";
    const util = (window.Monitor || {}).util;
    const text = util && util.fmtTicks ? util.fmtTicks(secs) : fmtDuration(secs);
    return "<span class='dur-cell mono'>" + escapeHtml(text) + "</span>";
  }

  function renderHomeSystem(system) {
    const data = system || {};
    const host = $("#hm-host");
    if (host) {
      const bits = [];
      if (data.hostname) bits.push(data.hostname);
      if (data.cpu_count) bits.push(data.cpu_count + " 个逻辑核心");
      if (data.uptime) bits.push("已运行 " + fmtDuration(data.uptime));
      host.textContent = bits.join(" · ") || "-";
      host.title = data.platform || "";
    }

    // 卡片底部四个小仪表盘：CPU / 内存 / 磁盘 / 网络
    paintHomeGauge(
      "cpu", data.cpu_percent, homePercentText(data.cpu_percent),
      data.sampled_at ? "采样 " + fmtStamp(data.sampled_at) : "等待采样…"
    );
    paintHomeGauge(
      "mem", data.mem_percent, homePercentText(data.mem_percent),
      data.mem_total
        ? "已用 " + fmtBytes(data.mem_used) + " / 共 " + fmtBytes(data.mem_total)
        : "读不到内存信息"
    );
    // 磁盘：系统所在盘 + 软件所在盘。同一个盘时合并成一个小仪表盘，
    // 不在同一个盘时分成「系统磁盘使用率」「存储磁盘使用率」两块
    paintHomeDiskGauges(data);

    // 网络：环按「收 + 发」占链路带宽的比例填充，中间显示实时总速率
    const numberOr = (value) =>
      value === null || value === undefined || !isFinite(Number(value)) ? null : Number(value);
    const recv = numberOr(data.net_recv_bps);
    const send = numberOr(data.net_send_bps);
    const total = recv === null && send === null ? null : (recv || 0) + (send || 0);
    paintHomeGauge(
      "net", data.net_percent, total === null ? "--" : fmtRate(total),
      total === null ? "等待采样…" : "↑ " + fmtRate(recv) + " · ↓ " + fmtRate(send)
    );
    const netBox = $("#hm-gauge-net");
    if (netBox) {
      const link = numberOr(data.net_link_bps);
      const bits = [];
      if (link) bits.push("链路带宽 " + fmtBitRate(link));
      if (data.net_name) bits.push(data.net_name);
      bits.push("环形按链路占用率填充");
      netBox.title = bits.join(" · ");
    }

    renderHomeTrend(data);
  }

  function renderHomeAudit(audit) {
    const data = audit || {};
    setText("#hm-received", fmtNumber(data.received_today));
    setText("#hm-illegal", fmtNumber(data.illegal_today));

    const illegal = $("#hm-illegal");
    if (illegal) illegal.title = "库中累计 " + fmtNumber(data.illegal_stored) + " 条";

    const mode = $("#hm-mode");
    if (mode) {
      mode.textContent = HOME_MODE_TEXT[data.mode] || data.mode || "-";
      mode.className = "badge " + (data.mode === "whitelist" ? "white" : "black");
    }

    const tbody = $("#hm-top-ips");
    if (!tbody) return;
    const items = data.top_ips || [];
    if (!items.length) {
      tbody.innerHTML = "<tr><td class='empty' colspan='3'>今日暂无非法记录</td></tr>";
      return;
    }
    tbody.innerHTML = items
      .map(
        (item) =>
          "<tr>" +
          "<td class='mono'>" + escapeHtml(item.ip) + "</td>" +
          "<td class='num'>" + fmtNumber(item.count) + "</td>" +
          "<td class='mono'>" + escapeHtml(item.last_time || "-") + "</td>" +
          "</tr>"
      )
      .join("");
  }

  function renderHomeMonitor(monitor) {
    const data = monitor || {};
    const counts = data.counts || {};
    // 单位「台」写在标签结构里，这里只填数字
    setText("#hm-online", fmtNumber(counts.online));
    setText("#hm-offline", fmtNumber(counts.offline));
    setText("#hm-alerting", fmtNumber(data.alert_devices));

    hmDevState.items = data.devices || [];
    paintHomeDeviceRows();
  }

  /* 网络设备卡片按当前页码切片重绘（每页 20 行） */
  function paintHomeDeviceRows() {
    const tbody = $("#hm-devices");
    if (!tbody) return;
    const slice = hmTableSlice(hmDevState);
    paintHmTablePager("#hm-dev-pager", hmDevState, slice.pages);
    if (!slice.total) {
      tbody.innerHTML = "<tr><td class='empty' colspan='6'>还没有添加设备</td></tr>";
      return;
    }
    tbody.innerHTML = slice.rows
      .map((device) => {
        const status = HOME_STATUS[device.status] || HOME_STATUS.unknown;
        const active = Number(device.active_alerts) || 0;
        const badge =
          active > 0 && device.status !== "offline"
            ? "<span class='badge warn'>告警中</span>"
            : "<span class='badge " + status.cls + "'>" + status.text + "</span>";
        return (
          "<tr" + homeRowClass(device) + ">" +
          "<td><div>" + escapeHtml(device.name || "-") + "</div>" +
          (device.location ? "<div class='muted small'>" + escapeHtml(device.location) + "</div>" : "") +
          "</td>" +
          "<td class='mono'>" + escapeHtml(device.ip || "-") + "</td>" +
          "<td class='mono small'>" + homeUptimeText(device.uptime) + "</td>" +
          "<td>" + homeSparkChart(device.spark, ["cpu"]) + "</td>" +
          "<td>" + homeSparkChart(device.spark, ["mem", "内存"]) + "</td>" +
          "<td>" + badge + "</td>" +
          "</tr>"
        );
      })
      .join("");
  }

  /** 首页服务器卡片：在线状态来自 PING，CPU / 内存来自 SSH 采集的最近一次值。 */
  function renderHomeServers(servers) {
    const data = servers || {};
    const counts = data.counts || {};
    setText("#hm-srv-online", fmtNumber(counts.online));
    setText("#hm-srv-offline", fmtNumber(counts.offline));
    setText("#hm-srv-alerting", fmtNumber(data.alert_servers));

    hmSrvState.items = data.items || [];
    paintHomeServerRows();
  }

  /* 服务器卡片按当前页码切片重绘（每页 20 行；运行时长换成磁盘，见卡片表头） */
  function paintHomeServerRows() {
    const tbody = $("#hm-servers");
    if (!tbody) return;
    const slice = hmTableSlice(hmSrvState);
    paintHmTablePager("#hm-srv-pager", hmSrvState, slice.pages);
    if (!slice.total) {
      tbody.innerHTML = "<tr><td class='empty' colspan='6'>还没有添加服务器</td></tr>";
      return;
    }
    const pct = (value) =>
      value === null || value === undefined || !isFinite(Number(value))
        ? "<span class='muted'>--</span>"
        : escapeHtml(fmtMetric(value, "%"));
    tbody.innerHTML = slice.rows
      .map((server) => {
        const status = HOME_STATUS[server.status] || HOME_STATUS.unknown;
        const active = Number(server.active_alerts) || 0;
        const badge =
          active > 0 && server.status !== "offline"
            ? "<span class='badge warn'>告警中</span>"
            : "<span class='badge " + status.cls + "'>" + status.text + "</span>";
        const sub = homeServerSub(server);
        return (
          "<tr" + homeRowClass(server) + ">" +
          "<td><div>" + escapeHtml(server.name || "-") + "</div>" +
          (sub ? "<div class='muted small'>" + escapeHtml(sub) + "</div>" : "") +
          "</td>" +
          "<td class='mono'>" + escapeHtml(server.ip || "-") + "</td>" +
          "<td>" + homeServerMetric(server, "cpu", pct(server.cpu)) + "</td>" +
          "<td>" + homeServerMetric(server, "mem", pct(server.mem)) + homeMemSize(server) + "</td>" +
          "<td>" + homeDisksCell(server) + "</td>" +
          "<td>" + badge + "</td>" +
          "</tr>"
        );
      })
      .join("");
  }

  const HM_ALERT_PAGE_SIZE = 10;

  // 首页「告警信息」：网络设备与服务器合并成一张卡片，所以只有一份分页状态。
  // 第 1 页直接复用 /api/home 带回来的数据，翻到后面页码时才去拉监控模块的
  // 告警记录接口（不传 device_kind = 两类一起翻），首页轮询本身不会多打请求。
  const hmAlert = { page: 1, total: 0, sinceTs: 0, recent: [], items: null };

  // 告警记录里的对象类型：网络设备 / 服务器（与后端 monitor_store.KIND_NAMES 一致）
  const KIND_LABELS = { device: "网络设备", server: "服务器" };

  /** 翻页请求用的起始时间：优先用后端给的 since_ts，保证和统计口径完全一致。 */
  function alertSinceText(sinceTs) {
    const since = sinceTs
      ? new Date(sinceTs * 1000)
      : new Date(Date.now() - 24 * 3600 * 1000);
    const pad = (n) => (n < 10 ? "0" + n : String(n));
    return (
      since.getFullYear() + "-" + pad(since.getMonth() + 1) + "-" + pad(since.getDate()) +
      " " + pad(since.getHours()) + ":" + pad(since.getMinutes()) + ":" + pad(since.getSeconds())
    );
  }

  function alertPages(state) {
    return Math.max(1, Math.ceil(state.total / HM_ALERT_PAGE_SIZE));
  }

  /** 告警卡片翻页取数：设备与服务器共用，区别只在 device_kind。 */
  async function fetchAlertPage(state, kind, target) {
    const page = Math.min(Math.max(1, Number(target) || 1), alertPages(state));
    state.page = page;
    if (page <= 1) {
      state.items = null;
      return true;
    }
    try {
      const res = await api(
        "/api/monitor/alert-records?page=" + page + "&page_size=" + HM_ALERT_PAGE_SIZE +
        "&device_kind=" + encodeURIComponent(kind) +
        "&start=" + encodeURIComponent(alertSinceText(state.sinceTs))
      );
      state.items = (res.data || {}).items || [];
    } catch (err) {
      state.items = [];
    }
    return state.page === page;
  }

  /** 首页「告警信息」：后端 /api/home 的 alerts 已经把网络设备与服务器合在一起。 */
  function renderHomeAlerts(data) {
    const alerts = data || {};
    const levels = alerts.levels || {};
    const total = Number(alerts.total) || 0;
    const parts = ["严重", "警告", "提示"]
      .filter((level) => Number(levels[level]) > 0)
      .map((level) => level + " " + Number(levels[level]));

    setText(
      "#hm-alert-meta",
      "最近 24 小时 " + fmtNumber(total) + " 条" + (parts.length ? " · " + parts.join(" · ") : "")
    );

    hmAlert.total = total;
    hmAlert.sinceTs = Number(alerts.since_ts) || 0;
    hmAlert.recent = alerts.recent || [];
    if (hmAlert.page > alertPages(hmAlert)) {
      hmAlert.page = 1;
      hmAlert.items = null;
    }
    if (hmAlert.page > 1) {
      // 停在后面的页码上：按最新的总数重新拉一次当前页，避免翻页数据过期
      loadHmAlertPage(hmAlert.page);
      return;
    }
    paintHmAlerts();
  }

  /** 告警当前状态：样式与实现和告警记录页共用（monitor.js 暴露在 util 里） */
  function alertStateCell(item) {
    const util = window.Monitor && window.Monitor.util;
    if (util && util.alertStateCell) return util.alertStateCell(item);
    return Number((item || {}).recovered_ts || 0) > 0
      ? "<span class='badge on'>已恢复</span>"
      : "<span class='badge warn'>进行中</span>";
  }

  /** 告警卡片渲染：表体、空态、分页；网络设备与服务器记录同表展示，靠「类型」列区分。
   *  holder 是包住表格的滚动容器（不是 table 本身），空态时整块一起隐藏，
   *  否则表格没了还会留一个空的边框盒子。 */
  function paintAlertCard(state, ids, pagerSel) {
    const tbody = $(ids.body);
    const holder = $(ids.holder);
    const empty = $(ids.empty);
    if (!tbody) return;
    const items =
      state.page > 1
        ? state.items || []
        : homeUrgentFirst(state.recent).slice(0, HM_ALERT_PAGE_SIZE);
    tbody.innerHTML = items
      .map(
        (item) =>
          "<tr>" +
          "<td>" + homeLevelBadge(item.level) + "</td>" +
          "<td>" + escapeHtml(KIND_LABELS[item.device_kind] || "网络设备") + "</td>" +
          "<td>" + escapeHtml(item.device_name || "-") + "</td>" +
          "<td>" + escapeHtml(item.content || item.rule_name || "-") + "</td>" +
          "<td>" + alertStateCell(item) + "</td>" +
          "<td class='num mono'>" + escapeHtml(fmtStamp(item.ts)) + "</td>" +
          "</tr>"
      )
      .join("");
    if (holder) holder.classList.toggle("hidden", state.total === 0);
    if (empty) empty.classList.toggle("hidden", state.total > 0);

    const pager = $(pagerSel);
    if (!pager) return;
    const pages = alertPages(state);
    if (pages <= 1) {
      pager.innerHTML = "";
      return;
    }
    pager.innerHTML =
      "<button type='button' class='btn btn-sm' data-hm-page='prev'" +
      (state.page <= 1 ? " disabled" : "") + ">上一页</button>" +
      "<span class='muted small'>" + state.page + " / " + pages + "</span>" +
      "<button type='button' class='btn btn-sm' data-hm-page='next'" +
      (state.page >= pages ? " disabled" : "") + ">下一页</button>";
  }

  const HM_ALERT_IDS = {
    body: "#hm-alerts", holder: "#hm-alert-scroll", empty: "#hm-alert-empty",
  };

  function paintHmAlerts() {
    paintAlertCard(hmAlert, HM_ALERT_IDS, "#hm-alert-pager");
  }

  async function loadHmAlertPage(target) {
    const page = Math.min(Math.max(1, Number(target) || 1), alertPages(hmAlert));
    if (page <= 1) {
      // 第 1 页直接复用 /api/home 带回来的数据，不再打请求
      hmAlert.page = 1;
      hmAlert.items = null;
      paintHmAlerts();
      return;
    }
    // kind 传空 = 网络设备与服务器一起翻页
    if (await fetchAlertPage(hmAlert, "", page)) paintHmAlerts();
  }

  function renderHomeDaily(daily) {
    const items = daily || [];
    const line = $("#hm-line");
    const area = $("#hm-area");
    const axis = $("#hm-axis");
    const dots = $("#hm-dots");
    const yBox = $("#hm-chart-y");
    if (!items.length) {
      setText("#hm-daily-meta", "暂无数据");
      if (line) line.setAttribute("points", "");
      if (area) area.setAttribute("points", "0,100 100,100");
      if (axis) axis.innerHTML = "";
      if (dots) dots.innerHTML = "";
      if (yBox) yBox.innerHTML = "<span>--</span><span>--</span><span>0</span>";
      return;
    }

    const total = items.reduce((sum, item) => sum + (Number(item.count) || 0), 0);
    const peak = items.reduce(
      (best, item) => (Number(item.count) > Number(best.count) ? item : best),
      items[0]
    );
    setText(
      "#hm-daily-meta",
      total
        ? "合计 " + fmtNumber(total) + " 条 · 最高 " + fmtNumber(peak.count) + " 条（" + peak.date + "）"
        : "最近 " + items.length + " 天没有非法记录"
    );

    // 留出上下边距（12% ~ 92%），折线不会贴着框线跑，也给悬停数字留位置
    const max = Math.max(1, ...items.map((item) => Number(item.count) || 0));
    const step = items.length > 1 ? 100 / (items.length - 1) : 0;
    const yOf = (count) => 92 - ((Number(count) || 0) / max) * 80;
    const xs = items.map((item, index) => (items.length > 1 ? index * step : 50));
    const points = items.map((item, index) => xs[index].toFixed(2) + "," + yOf(item.count).toFixed(2));
    if (line) line.setAttribute("points", points.join(" "));
    if (area) area.setAttribute("points", "0,100 " + points.join(" ") + " 100,100");

    // 左侧纵轴刻度：最大 / 一半 / 0
    if (yBox) {
      yBox.innerHTML = [max, Math.round(max / 2), 0]
        .map((value) => "<span>" + fmtNumber(value) + "</span>")
        .join("");
    }

    // 每个数据点一个圆点，悬停显示日期 + 条数；最高的那天常显
    if (dots) {
      const peakIndex = items.findIndex((item) => (Number(item.count) || 0) === max);
      dots.innerHTML = items
        .map((item, index) => {
          const count = Number(item.count) || 0;
          return "<span class='hm-dot" + (index === peakIndex ? " peak" : "") +
            "' style='left:" + xs[index].toFixed(2) + "%;top:" + yOf(count).toFixed(2) + "%'>" +
            "<b>" + escapeHtml(String(item.date || "")) + " · " + fmtNumber(count) + " 条</b></span>";
        })
        .join("");
    }

    if (axis) {
      axis.innerHTML = items
        .map((item) => "<span>" + escapeHtml(String(item.date || "").slice(5)) + "</span>")
        .join("");
    }
  }

  /* 顶部 KPI 概览条：把设备 / 服务器 / 审计的关键数字汇总成一行 */
  function toggleTone(selector, cls, on) {
    const box = $(selector);
    if (box) box.classList.toggle(cls, !!on);
  }

  function renderHomeKpis(res) {
    const monitor = res.monitor || {};
    const mCounts = monitor.counts || {};
    const servers = res.servers || {};
    const sCounts = servers.counts || {};
    const audit = res.audit || {};
    const alerts = res.alerts || {};
    const log = res.logcenter || {};

    const devOnline = Number(mCounts.online) || 0;
    const devOffline = Number(mCounts.offline) || 0;
    const srvOnline = Number(sCounts.online) || 0;
    const srvOffline = Number(sCounts.offline) || 0;

    // 在线设备 = 网络设备 + 服务器，两个来源合成一个数字
    const online = devOnline + srvOnline;
    setText("#hm-mini-online", fmtNumber(online));
    setText(
      "#hm-mini-online-foot",
      "网络设备 " + fmtNumber(devOnline) + " · 服务器 " + fmtNumber(srvOnline)
    );

    const offline = devOffline + srvOffline;
    setText("#hm-mini-offline", fmtNumber(offline));
    setText(
      "#hm-mini-offline-foot",
      offline > 0
        ? "网络设备 " + fmtNumber(devOffline) + " · 服务器 " + fmtNumber(srvOffline)
        : "全部在线"
    );
    toggleTone("#hm-mini-offline-card", "is-danger", offline > 0);

    const alertUnits = (Number(monitor.alert_devices) || 0) + (Number(servers.alert_servers) || 0);
    setText("#hm-mini-alert", fmtNumber(alertUnits));
    setText(
      "#hm-mini-alert-foot",
      "网络设备 " + fmtNumber(monitor.alert_devices) + " · 服务器 " + fmtNumber(servers.alert_servers)
    );
    toggleTone("#hm-mini-alert-card", "is-warn", alertUnits > 0);

    const illegalToday = Number(audit.illegal_today) || 0;
    setText("#hm-mini-illegal", fmtNumber(illegalToday));
    setText("#hm-mini-illegal-foot", "库中累计 " + fmtNumber(audit.illegal_stored) + " 条");
    toggleTone("#hm-mini-illegal-card", "is-danger", illegalToday > 0);

    // 正在监听的日志实例：配置了却没在跑的实例要显眼提示
    const listening = Number(log.listening) || 0;
    const configured = Number(log.enabled) || 0;
    setText("#hm-mini-listen", fmtNumber(listening));
    setText(
      "#hm-mini-listen-foot",
      "共配置 " + fmtNumber(configured) + " 个" +
      (configured > listening ? " · " + fmtNumber(configured - listening) + " 个未监听" : "")
    );
    toggleTone("#hm-mini-listen-card", "is-danger", configured > listening);

    setText("#hm-mini-alerts-day", fmtNumber(res.alerts_today));
    setText("#hm-mini-alerts-day-foot", "近 24 小时 " + fmtNumber(alerts.total) + " 条");
    toggleTone("#hm-mini-alerts-day-card", "is-warn", (Number(res.alerts_today) || 0) > 0);
  }

  /* 第一行上方的「正在进行的告警」横幅：点确认或告警恢复前一直挂着 */
  function homeOngoingText(item) {
    const kind = KIND_LABELS[item.device_kind] || "网络设备";
    return escapeHtml(kind) + " · " + escapeHtml(item.device_name || "-");
  }

  function homeOngoingDuration(ts) {
    const since = Number(ts) || 0;
    if (!since) return "-";
    const mins = Math.max(0, Math.floor(Date.now() / 1000 - since));
    if (mins < 60) return mins + " 分钟";
    const hours = Math.floor(mins / 60);
    if (hours < 24) return hours + " 小时 " + (mins % 60) + " 分钟";
    return Math.floor(hours / 24) + " 天 " + (hours % 24) + " 小时";
  }

  function renderHomeOngoing(data) {
    const box = $("#hm-ongoing");
    const list = $("#hm-ongoing-list");
    if (!box || !list) return;
    const payload = data || {};
    const items = payload.items || [];
    const total = Number(payload.total) || 0;
    if (!items.length || !total) {
      box.classList.add("hidden");
      list.innerHTML = "";
      return;
    }
    box.classList.remove("hidden");
    setText("#hm-ongoing-count", fmtNumber(total));
    list.innerHTML = items
      .map(
        (item) =>
          "<div class='ho-item' data-level='" + escapeHtml(item.level || "") + "'>" +
          "<span class='ho-badge'>" + homeLevelBadge(item.level) + "</span>" +
          "<span class='ho-owner' title='" + escapeHtml(item.device_name || "") + "'>" +
            homeOngoingText(item) + "</span>" +
          "<span class='ho-text' title='" + escapeHtml(item.content || "") + "'>" +
            escapeHtml(item.content || item.rule_name || "-") + "</span>" +
          "<span class='ho-time mono' title='" + escapeHtml(fmtStamp(item.ts)) + "'>已持续 " +
            escapeHtml(homeOngoingDuration(item.ts)) + "</span>" +
          "<button type='button' class='btn btn-sm' data-hm-ack='" + Number(item.id) + "'>确认</button>" +
          "</div>"
      )
      .join("");
  }

  /* 横幅上的「确认」：和告警记录页的确认等价，确认后本条不再出现 */
  async function ackHomeOngoing(ids) {
    const targets = (ids || []).filter((id) => Number(id) > 0);
    if (!targets.length) return;
    try {
      const res = await api("/api/monitor/alert-records/ack", {
        method: "POST",
        body: { ids: targets },
      });
      showAlert("已确认 " + fmtNumber(res.acked) + " 条告警（" + (res.by || "") + "）", "ok");
      loadHome();
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  function bindHomeOngoing() {
    const list = $("#hm-ongoing-list");
    if (!list) return;
    list.addEventListener("click", (event) => {
      const button = event.target.closest("[data-hm-ack]");
      if (!button) return;
      button.disabled = true;
      ackHomeOngoing([button.dataset.hmAck]);
    });
  }

  bindHomeOngoing();

  /* 第三行「正在监听的日志实例」卡片 */
  function renderHomeListeners(log) {
    const data = log || {};
    const items = data.items || [];
    const listening = Number(data.listening) || 0;
    const idle = Math.max(0, items.length - listening);

    setText("#hm-log-listening", fmtNumber(listening));
    setText("#hm-log-idle", fmtNumber(idle));
    setText("#hm-log-records", fmtNumber(data.records));

    const badge = $("#hm-log-state");
    if (badge) {
      if (!items.length) {
        badge.className = "badge off";
        badge.textContent = "未配置实例";
      } else if (listening > 0) {
        badge.className = "badge on";
        badge.textContent = "运行中";
      } else {
        badge.className = "badge off";
        badge.textContent = "未监听";
      }
    }

    const tbody = $("#hm-listeners");
    if (!tbody) return;
    if (!items.length) {
      tbody.innerHTML = "<tr><td class='empty' colspan='6'>还没有配置监听实例</td></tr>";
      return;
    }
    tbody.innerHTML = items
      .map((item) => {
        let state;
        if (item.running) {
          state = "<span class='badge on'>监听中</span>";
        } else if (!item.enabled) {
          state = "<span class='badge off'>已停用</span>";
        } else {
          state = "<span class='badge warn' title='" + escapeHtml(item.error || "") +
            "'>未监听</span>";
        }
        return (
          "<tr>" +
          "<td>" + escapeHtml(item.name || "-") + "</td>" +
          "<td class='mono'>" + escapeHtml((item.bind_ip || "0.0.0.0") + ":" + (item.port || "-")) + "</td>" +
          "<td class='num'>" + fmtNumber(item.received) + "</td>" +
          "<td class='num'>" + fmtNumber(item.record_count) + "</td>" +
          "<td class='mono small'>" + escapeHtml(item.last_time || "-") + "</td>" +
          "<td>" + state + "</td>" +
          "</tr>"
        );
      })
      .join("");
  }

  /* 总览这包数据本地留一份：打开页面先把上次的画出来，不用对着空白等接口。
     后端也已经是「先给旧值 + 后台刷新」，这里管的是实例刚重启、服务端缓存还是空的
     那一次。接口回来会立刻覆盖，所以正常看不到旧数据。 */
  const HOME_CACHE_KEY = "nmpro.home.payload";
  const HOME_CACHE_MAX_AGE = 7 * 24 * 3600 * 1000;

  function readHomeCache() {
    try {
      const raw = window.localStorage.getItem(HOME_CACHE_KEY);
      if (!raw) return null;
      const saved = JSON.parse(raw);
      if (!saved || !saved.data || !saved.at) return null;
      // 太旧的快照画出来反而误导（设备状态、在线数都过期了），干脆不用
      if (Date.now() - Number(saved.at) > HOME_CACHE_MAX_AGE) return null;
      return saved;
    } catch (err) {
      return null;
    }
  }

  function writeHomeCache(res) {
    try {
      window.localStorage.setItem(HOME_CACHE_KEY, JSON.stringify({ at: Date.now(), data: res }));
    } catch (err) {
      /* 存不下（配额满、隐私模式）就当没有缓存，不影响页面 */
    }
  }

  /*
   * 「服务器监控 / 网络设备监控」两张卡片的高度收在「系统运行状况」卡片之下：
   * 卡片减掉自己的固定开销（内边距 + 标题 + 上面那排统计）之后，剩下的能有多高，
   * 就把表格区的 max-height 定多高（--hm-mon-scroll-h），行多了在卡片内部滚动。
   * hero 的高度随窗口和内容变，所以每次画总览、每次缩放都重量一遍；
   * 页面还没显示出来（量到 0）时不动它，保持 CSS 里 620px 的兜底上限。
   */
  function fitHomeMonitorCards() {
    const hero = $(".hm-hero");
    if (!hero) return;
    // 卡片被拖动/缩放过以后高度由布局决定，这里就别再伸手改表格高度了
    const board = $("#hm-board");
    if (board && board.classList.contains("is-free")) return;
    const heroH = Math.round(hero.getBoundingClientRect().height);
    if (heroH <= 0) return;
    ["hm-srv-scroll", "hm-dev-scroll"].forEach((id) => {
      const box = document.getElementById(id);
      const card = box && box.closest(".card");
      if (!box || !card) return;
      // 开销 = 表格区上方那截（内边距 + 标题 + 上面那排统计）+ 卡片自己的下边距。
      // 不用「卡片高 - 表格区高」：被同行另一张卡撑高时量到的开销会虚高，越算越小。
      const cs = window.getComputedStyle(card);
      const bottom = (parseFloat(cs.paddingBottom) || 0) + (parseFloat(cs.borderBottomWidth) || 0);
      const above = box.getBoundingClientRect().top - card.getBoundingClientRect().top;
      const room = Math.max(150, Math.round(heroH - above - bottom)); // 下限别把表格压成一条缝
      box.style.setProperty("--hm-mon-scroll-h", room + "px");
    });
  }

  let hmFitTimer = 0;
  window.addEventListener("resize", () => {
    clearTimeout(hmFitTimer);
    hmFitTimer = setTimeout(() => {
      fitHomeMonitorCards();
      // 自由栅格下按新的宽度等比缩放位置，高度不变
      hmRescale();
      hmApplyLayout();
      // 卡片宽度有 160ms 过渡，等它走完再按最终宽度重画折线
      setTimeout(() => hmRepaintCustom(true), 260);
    }, 180);
  });

    /* ------------------------------------------------------ 总览：卡片布局 */
  /*
   * 8 张内置卡片默认还是 CSS 行栅格排的（位置、大小和以前一模一样，窄屏也照旧单列）。
   * 第一动手柄之后整块切成 12 列自由栅格：每张卡记 {x, y, w, h} 像素几何。
   * 松手后整块从下往上挤压，掉下来的位置自动往前补，不留空档。
   *
   * 布局存在服务端的 config.json（home 段）里，所以换台电脑登录网页看到的是同一套；
   * localStorage 只是本机缓存，先拿它垫一下，再跟服务端对时（rev 不同就套服务端的）。
   * 服务端存的是保存那台机器的板宽 base_w，屏幕宽度不一样的机器按比例换算。
   */
  const HM_COLS = 12;
  const HM_GAP = 14;
  const HM_LAYOUT_KEY = "nmpro.home.layout.v1";
  const HM_CARDS_KEY = "nmpro.home.cards.v1";
  const HM_SERIES_COLORS = ["#2563eb", "#7c3aed", "#0ea5e9", "#f59e0b", "#16a34a"];
  const HM_HOURS = [
    { value: 1, label: "近 1 小时" },
    { value: 6, label: "近 6 小时" },
    { value: 24, label: "近 24 小时" },
    { value: 72, label: "近 3 天" },
    { value: 168, label: "近 7 天" },
  ];
  const HM_DEFAULT_NAMES = {
    sys: "系统运行状况",
    kpi: "关键指标",
    srv: "服务器监控",
    dev: "网络设备监控",
    audit: "URL 审计",
    listener: "正在监听的日志实例",
    alerts: "告警信息",
    daily: "每日非法记录趋势",
  };

  function readHmJson(key, fallback) {
    try {
      const raw = window.localStorage.getItem(key);
      if (!raw) return fallback;
      const saved = JSON.parse(raw);
      return saved && typeof saved === "object" ? saved : fallback;
    } catch (err) {
      return fallback;
    }
  }

  function writeHmJson(key, value) {
    try {
      window.localStorage.setItem(key, JSON.stringify(value));
    } catch (err) {
      /* 存不下就当没记住，不影响页面 */
    }
  }

  const hmState = {
    geom: {},
    names: {},
    hidden: [],
    cards: [],
    baseW: 0, // 上面这份 geom 是按多宽的板子量的
    rev: 0, // 服务端那份布局的版本号，用来判断要不要跟它对时
    savedAt: 0, // 本机最后一次保存的时间，刚存完别被轮询拉回来的旧数据盖掉
  };
  (function loadHmState() {
    const layout = readHmJson(HM_LAYOUT_KEY, {});
    hmState.geom = layout.geom && typeof layout.geom === "object" ? layout.geom : {};
    hmState.names = layout.names && typeof layout.names === "object" ? layout.names : {};
    hmState.hidden = Array.isArray(layout.hidden) ? layout.hidden : [];
    hmState.baseW = Number(layout.baseW) || 0;
    hmState.rev = Number(layout.rev) || 0;
    const saved = readHmJson(HM_CARDS_KEY, null);
    hmState.cards = saved && Array.isArray(saved.items) ? saved.items : [];
  })();

  function hmWriteLocal() {
    writeHmJson(HM_LAYOUT_KEY, {
      geom: hmState.geom,
      names: hmState.names,
      hidden: hmState.hidden,
      baseW: hmState.baseW,
      rev: hmState.rev,
    });
    writeHmJson(HM_CARDS_KEY, { items: hmState.cards });
  }

  function saveHmLayout() {
    hmWriteLocal();
    hmPushRemote();
  }

  function saveHmCards() {
    hmWriteLocal();
    hmPushRemote();
  }

  /* 推给服务端：拖动/缩放/改名都是一次一次的小操作，攒 400ms 再发，
     免得连拖几下把 config.json 写几十遍。 */
  let hmPushTimer = 0;
  let hmPushing = false;

  function hmPushRemote() {
    clearTimeout(hmPushTimer);
    hmPushTimer = setTimeout(async () => {
      if (hmPushing) return;
      hmPushing = true;
      try {
        const res = await api("/api/home/layout", {
          method: "PUT",
          body: {
            geom: hmState.geom,
            names: hmState.names,
            hidden: hmState.hidden,
            cards: hmState.cards,
            base_w: hmState.baseW || hmBoardWidth || 0,
          },
        });
        if (res && res.rev) {
          hmState.rev = Number(res.rev) || hmState.rev;
          hmState.savedAt = Date.now();
          hmWriteLocal();
        }
      } catch (err) {
        /* 服务端没起、或者是没这两个接口的旧版本：本机照旧能用 */
      } finally {
        hmPushing = false;
      }
    }, 400);
  }

  /** 服务端那份布局是不是空的（老版本升级上来、第一次打开时是空的）。 */
  function hmRemoteEmpty(layout) {
    const geom = layout && layout.geom ? Object.keys(layout.geom).length : 0;
    const cards = layout && Array.isArray(layout.cards) ? layout.cards.length : 0;
    const names = layout && layout.names ? Object.keys(layout.names).length : 0;
    const hidden = layout && Array.isArray(layout.hidden) ? layout.hidden.length : 0;
    return !geom && !cards && !names && !hidden;
  }

  /** 把服务端那份套到页面上。 */
  function hmApplyRemote(layout, rev) {
    hmState.geom = layout.geom && typeof layout.geom === "object" ? layout.geom : {};
    hmState.names = layout.names && typeof layout.names === "object" ? layout.names : {};
    hmState.hidden = Array.isArray(layout.hidden) ? layout.hidden : [];
    hmState.cards = Array.isArray(layout.cards) ? layout.cards : [];
    hmState.baseW = Number(layout.base_w) || 0;
    hmState.rev = Number(rev) || hmState.rev;
    hmWriteLocal();
    renderHmCustomCards();
    hmApplyNames();
    hmApplyHidden();
    hmApplyLayout();
    refreshHmCustomCards();
    const modal = $("#hm-cards-modal");
    if (modal && !modal.classList.contains("hidden")) hmRefreshManageLists();
  }

  /** 跟服务端对一次：版本不一样就套它的。返回是否真的套了。 */
  async function hmLoadRemote() {
    let res = null;
    try {
      // no-store：别的电脑刚改过的布局，别让浏览器拿缓存糊弄过去
      res = await api("/api/home/layout", { cache: "no-store" });
    } catch (err) {
      return false;
    }
    if (!res || !res.layout) return false;
    const rev = Number(res.rev) || 0;
    if (rev && rev === hmState.rev) return false;
    if (!rev && hmRemoteEmpty(res.layout)) {
      // 服务端一次都没存过（rev 还是 0）：把本机原来攒的布局推上去，别让升级把已有卡片弄没了。
      // 注意 rev>0 的「空布局」是用户自己清空的，不能拿本机的旧数据盖回去。
      if (Object.keys(hmState.geom).length || hmState.cards.length) hmPushRemote();
      return false;
    }
    hmApplyRemote(res.layout, rev);
    return true;
  }

  /** 轮询时顺手对个时：别的电脑改了布局，这边几十秒内也能看见。 */
  let hmRemotePollAt = 0;

  async function hmPollRemote() {
    if (document.body.classList.contains("hm-busy")) return; // 正在拖，别动
    if (Date.now() - hmRemotePollAt < 45000) return;
    hmRemotePollAt = Date.now();
    if (Date.now() - hmState.savedAt < 8000) return; // 刚存过，别拿旧版本盖回来
    await hmLoadRemote();
  }

  /** 参与布局的卡片：内置 8 张 + 自定义卡片，只算当前显示着的。 */
  function hmVisibleCards() {
    const board = $("#hm-board");
    if (!board) return [];
    return $$(".card[data-hm-card]", board).filter((card) => !card.classList.contains("hidden"));
  }

  function hmColWidth() {
    const board = $("#hm-board");
    const width = board ? board.clientWidth : 0;
    if (!width) return 0;
    return (width - (HM_COLS - 1) * HM_GAP) / HM_COLS;
  }

  /** 把一组 {x,w} 吸附到 12 列的列线上。
      列对齐了，往上填充时「谁挡着谁」才算得准（默认排版两行宽度不一样，
      缩放一下就可能横向错开几十像素，那样判断会一直认为被挡住）。 */
  function hmSnapBoxes(boxes, boardW) {
    if (!boardW || !boxes) return;
    const colW = (boardW - (HM_COLS - 1) * HM_GAP) / HM_COLS;
    if (!(colW > 0)) return;
    const step = colW + HM_GAP;
    boxes.forEach((box) => {
      let x = Math.round((Number(box.x) || 0) / step) * step;
      x = Math.max(0, Math.min(x, boardW - Math.min(step - HM_GAP, boardW)));
      let cols = Math.round(((Number(box.w) || boardW) + HM_GAP) / step);
      cols = Math.max(1, Math.min(HM_COLS, cols));
      let w = Math.min(boardW - x, cols * step - HM_GAP);
      if (w < 160 && boardW >= 160) {
        w = Math.min(boardW - x, step - HM_GAP);
      }
      box.x = x;
      box.w = w;
    });
  }

  let hmItems = [];
  let hmBoardWidth = 0;

  /** 卡片默认排版量出来的几何：同一视觉行等高（等价 CSS 的 align-items: stretch）。 */
  function hmMeasureBoard() {
    const board = $("#hm-board");
    if (!board) return [];
    const box = board.getBoundingClientRect();
    const rows = {};
    const raw = [];
    hmVisibleCards().forEach((card) => {
      const rect = card.getBoundingClientRect();
      const item = {
        card: card,
        id: card.dataset.hmCard,
        px: rect.left - box.left,
        py: rect.top - box.top,
        pw: rect.width,
        ph: rect.height,
        row: Math.round(rect.top - box.top),
      };
      raw.push(item);
      (rows[item.row] = rows[item.row] || []).push(item);
    });
    Object.keys(rows).forEach((key) => {
      const row = rows[key];
      const tall = Math.max.apply(null, row.map((item) => item.ph));
      row.forEach((item) => {
        item.ph = tall;
      });
    });
    // 位置和宽高按量到的像素原样记下来，第一次拖完之后外观和原来一模一样
    return raw.map((item) => ({
      card: item.card,
      id: item.id,
      x: Math.max(0, Math.round(item.px)),
      w: Math.max(160, Math.round(item.pw)),
      y: Math.max(0, Math.round(item.py)),
      h: Math.max(120, Math.round(item.ph)),
    }));
  }

  function hmHit(a, b) {
    return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
  }

  /** 把被挤到的卡片往下推：pinned 那张不动，其它按从上到下依次避让，绝不重叠。 */
  function hmResolve(items, pinned) {
    const placed = [];
    if (pinned >= 0 && items[pinned]) placed.push(items[pinned]);
    items
      .filter((item, index) => index !== pinned)
      .slice()
      .sort((a, b) => a.y - b.y || a.x - b.x)
      .forEach((item) => {
        let guard = 0;
        while (guard < 400) {
          guard += 1;
          const hit = placed.find((other) => hmHit(other, item));
          if (!hit) break;
          item.y = hit.y + hit.h + HM_GAP;
        }
        placed.push(item);
      });
  }

  /** 自动往前填充：按从上到下的顺序，把每张卡顶到它这一列能放的最上面。
      删卡、隐藏、改小之后留下的空档，下面的卡片会自己补上来。 */
  function hmCompact(items) {
    const order = items.slice().sort((a, b) => a.y - b.y || a.x - b.x);
    const placed = [];
    order.forEach((item) => {
      const startY = Math.max(0, Math.round(item.y));
      let y = 0;
      let guard = 0;
      while (y < startY && guard < 400) {
        guard += 1;
        const hit = placed.find((other) => hmHit(other, { x: item.x, y: y, w: item.w, h: item.h }));
        if (!hit) break;
        y = hit.y + hit.h + HM_GAP;
      }
      item.y = y < startY ? y : startY;
      placed.push(item);
    });
  }

  /** 别的电脑上存的布局是按那块屏幕的板宽量的，这边宽度不一样就等比换算一遍。
      换算完再吸附到列线：宽高比例缩放会把两行之间本来就差几十像素的偏移放大。 */
  function hmNormalizeGeom(boardW) {
    const boxes = Object.keys(hmState.geom)
      .map((id) => hmState.geom[id])
      .filter((geom) => geom && typeof geom === "object");
    if (!boardW) return;
    const base = Number(hmState.baseW) || 0;
    const ratio = base && Math.abs(boardW - base) >= 2 ? boardW / base : 0;
    boxes.forEach((geom) => {
      if (ratio) {
        geom.w = Math.max(Math.min(220, boardW), Math.min(boardW, Math.round((Number(geom.w) || boardW) * ratio)));
        geom.x = Math.max(0, Math.min(Math.round((Number(geom.x) || 0) * ratio), boardW - geom.w));
      }
      geom.y = Math.max(0, Math.round(Number(geom.y) || 0));
      geom.h = Math.max(120, Math.round(Number(geom.h) || 320));
    });
    hmSnapBoxes(boxes, boardW);
    hmState.baseW = boardW;
  }

  /** 把像素几何写到内联样式上；顺手把容器撑到内容高度。 */
  function hmPaintItems() {
    const board = $("#hm-board");
    if (!board) return;
    let bottom = 0;
    hmItems.forEach((item) => {
      item.card.style.left = item.x + "px";
      item.card.style.top = item.y + "px";
      item.card.style.width = item.w + "px";
      item.card.style.height = item.h + "px";
      bottom = Math.max(bottom, item.y + item.h);
    });
    board.style.height = bottom ? bottom + "px" : "";
    hmBoardWidth = board.clientWidth;
  }

  /** 窗口宽度变了：横向位置和宽度按比例缩放（高度、纵向位置不动），再重排一遍保证不重叠。 */
  function hmRescale() {
    const board = $("#hm-board");
    if (!board || !hmItems.length) return;
    const width = board.clientWidth;
    if (!width) return;
    const old = hmBoardWidth;
    hmBoardWidth = width;
    if (!old || Math.abs(width - old) < 2) return;
    const ratio = width / old;
    hmItems.forEach((item) => {
      item.x = Math.round(item.x * ratio);
      item.w = Math.round(item.w * ratio);
    });
    hmItems.forEach((item) => {
      item.w = Math.max(Math.min(220, width), Math.min(width, item.w));
      item.x = Math.max(0, Math.min(item.x, width - item.w));
    });
    hmSnapBoxes(hmItems, width);
    hmResolve(hmItems, -1);
    hmCompact(hmItems);
    hmPaintItems();
    hmSaveItems();
  }

  function hmSaveItems() {
    // 合并着存：被隐藏的卡片不在 hmItems 里，几何不能丢
    const geom = Object.assign({}, hmState.geom);
    hmItems.forEach((item) => {
      geom[item.id] = {
        x: item.x,
        w: item.w,
        y: Math.round(item.y),
        h: Math.round(item.h),
      };
    });
    hmState.geom = geom;
    // 这份几何是按当前板宽量的，顺手记下来，换台屏幕宽度不同的电脑要按它换算
    if (hmBoardWidth) hmState.baseW = hmBoardWidth;
    saveHmLayout();
  }

  function hmHasGeometry() {
    return Object.keys(hmState.geom).length > 0;
  }

  /** 第一次拖动：把当前默认排版量成几何，之后全用自由栅格。 */
  function hmEnterFree() {
    const board = $("#hm-board");
    if (!board) return;
    const measured = hmMeasureBoard();
    if (!measured.length) return;
    const geom = {};
    measured.forEach((item) => {
      geom[item.id] = { x: item.x, w: item.w, y: item.y, h: item.h };
    });
    // 量不到的老卡片（比如从旧版本升上来的）补成整行放最后
    let bottom = 0;
    measured.forEach((item) => {
      bottom = Math.max(bottom, item.y + item.h);
    });
    const boardW = board.clientWidth;
    hmVisibleCards().forEach((card) => {
      const id = card.dataset.hmCard;
      if (!geom[id]) {
        geom[id] = { x: 0, w: boardW, y: bottom + HM_GAP, h: 320 };
        bottom += 320 + HM_GAP;
      }
    });
    // 量出来的是像素，先对齐到列线，往后往上填充才判断得准
    hmSnapBoxes(Object.keys(geom).map((id) => geom[id]), boardW);
    hmState.geom = geom;
    saveHmLayout();
    hmApplyLayout();
  }

  /** 把保存的布局套到页面上；没存过就保持原来的行栅格。 */
  function hmApplyLayout() {
    const board = $("#hm-board");
    if (!board) return;
    const boardW = board.clientWidth;
    if (!hmHasGeometry()) {
      board.classList.remove("is-free");
      board.style.height = "";
      hmState.baseW = boardW || hmState.baseW;
      $$(".card[data-hm-card]", board).forEach((card) => {
        card.style.left = "";
        card.style.top = "";
        card.style.width = "";
        card.style.height = "";
      });
      return;
    }
    board.classList.add("is-free");
    hmNormalizeGeom(boardW);
    hmItems = hmVisibleCards().map((card) => {
      const geom = hmState.geom[card.dataset.hmCard] || { x: 0, w: boardW, y: 0, h: 320 };
      // 换了更窄的窗口打开时，别让卡片伸到板子外面
      const w = Math.max(Math.min(220, boardW), Math.min(boardW, Number(geom.w) || boardW));
      return {
        card: card,
        id: card.dataset.hmCard,
        x: Math.max(0, Math.min(Number(geom.x) || 0, boardW - w)),
        w: w,
        y: Math.max(0, Number(geom.y) || 0),
        h: Math.max(120, Number(geom.h) || 320),
      };
    });
    hmResolve(hmItems, -1);
    hmCompact(hmItems); // 每次套布局都压实一遍：隐藏/删掉的卡不会留下洞
    hmPaintItems();
    hmRepaintCustom(false);
  }

  /* 手柄：右上角拖动整块，右下角改大小 */
  function hmEnsureHandles(card) {
    if (!card || card.dataset.hmReady === "1") return;
    card.dataset.hmReady = "1";
    const grip = document.createElement("div");
    grip.className = "hm-grip";
    grip.title = "拖动卡片";
    grip.innerHTML =
      "<svg viewBox='0 0 16 16' aria-hidden='true'>" +
      "<circle cx='5' cy='4' r='1.25'/><circle cx='11' cy='4' r='1.25'/>" +
      "<circle cx='5' cy='8' r='1.25'/><circle cx='11' cy='8' r='1.25'/>" +
      "<circle cx='5' cy='12' r='1.25'/><circle cx='11' cy='12' r='1.25'/></svg>";
    const resize = document.createElement("div");
    resize.className = "hm-resize";
    resize.title = "拖动改变大小";
    card.appendChild(grip);
    card.appendChild(resize);
  }

  function hmBindHandles() {
    const board = $("#hm-board");
    if (!board || board.dataset.hmBound === "1") return;
    board.dataset.hmBound = "1";
    board.addEventListener("pointerdown", (event) => {
      const handle = event.target.closest(".hm-grip, .hm-resize");
      if (!handle || event.button !== 0) return;
      const card = handle.closest(".card");
      if (!card) return;
      event.preventDefault();
      event.stopPropagation();
      const resizing = handle.classList.contains("hm-resize");
      if (!hmHasGeometry()) hmEnterFree();
      const index = hmItems.findIndex((item) => item.card === card);
      if (index < 0) return;
      const item = hmItems[index];
      const colW = hmColWidth();
      if (!colW) return;
      // 吸附：左边缘对齐 12 列的列线，宽度按整列数取
      const step = colW + HM_GAP;
      const boardW = board.clientWidth;
      const startX = event.clientX;
      const startY = event.clientY;
      const start = { x: item.x, y: item.y, w: item.w, h: item.h };
      handle.setPointerCapture(event.pointerId);
      card.classList.add(resizing ? "is-resizing" : "is-dragging");
      document.body.classList.add("hm-busy");

      const move = (ev) => {
        const dx = ev.clientX - startX;
        const dy = ev.clientY - startY;
        if (resizing) {
          const target = start.w + dx;
          const cols = Math.max(1, Math.min(HM_COLS, Math.round((target + HM_GAP) / step)));
          item.w = Math.min(boardW - item.x, cols * step - HM_GAP);
          item.h = Math.max(130, Math.round((start.h + dy) / 10) * 10);
        } else {
          const left = Math.max(0, Math.round((start.x + dx) / step) * step);
          item.x = Math.max(0, Math.min(left, boardW - item.w));
          item.y = Math.max(0, Math.round((start.y + dy) / 10) * 10);
        }
        hmResolve(hmItems, index);
        hmPaintItems();
      };
      const end = () => {
        handle.removeEventListener("pointermove", move);
        handle.removeEventListener("pointerup", end);
        handle.removeEventListener("pointercancel", end);
        card.classList.remove("is-dragging", "is-resizing");
        document.body.classList.remove("hm-busy");
        hmCompact(hmItems);
        hmPaintItems();
        hmSaveItems();
        hmRepaintCustom(true);
      };
      handle.addEventListener("pointermove", move);
      handle.addEventListener("pointerup", end);
      handle.addEventListener("pointercancel", end);
    });
    // 默认卡片标题后的两个按钮，以及双击标题改名
    board.addEventListener("click", (event) => {
      const edit = event.target.closest("[data-hm-bedit]");
      if (edit) {
        const card = edit.closest(".card");
        if (card) hmRenameBoardCard(card);
        return;
      }
      const hide = event.target.closest("[data-hm-bhide]");
      if (hide) {
        const card = hide.closest(".card");
        if (card) hmHideBoardCard(card.dataset.hmCard);
      }
    });
    board.addEventListener("dblclick", (event) => {
      if (!event.target.closest(".hm-title-text")) return;
      const card = event.target.closest(".card[data-hm-card]");
      if (card) hmRenameBoardCard(card);
    });
  }

  /** 卡片名 / 显隐：都由「管理卡片」写，paint 时套一遍。 */
  function hmApplyNames() {
    $$("#hm-board .card[data-hm-card]").forEach((card) => {
      const id = card.dataset.hmCard;
      if (id.indexOf("c-") === 0) return; // 自定义卡片的标题由 renderHmCustomCards 管
      // 标题后面挂了改名/隐藏按钮，只能改文字那一段，不能整个 .card-title 覆盖
      const title = card.querySelector(".hm-title-text") || card.querySelector(".card-title");
      if (!title) return;
      const name = hmState.names[id] || HM_DEFAULT_NAMES[id] || "";
      if (name) title.textContent = name;
    });
  }

  /** 默认卡片：标题后面补「改名 / 隐藏」两个按钮，隐藏等于管理卡片里取消勾选。 */
  function hmEnsureCardActs(card) {
    if (!card || card.dataset.hmActs === "1") return;
    const id = card.dataset.hmCard || "";
    if (!id || id.indexOf("c-") === 0) return; // 自定义卡片自带两个按钮
    const title = card.querySelector(".card-title");
    if (!title) return;
    card.dataset.hmActs = "1";
    let text = title.querySelector(".hm-title-text");
    if (!text) {
      text = document.createElement("span");
      text.className = "hm-title-text";
      while (title.firstChild) text.appendChild(title.firstChild);
      title.appendChild(text);
    }
    const acts = document.createElement("span");
    acts.className = "hm-card-acts";
    acts.innerHTML =
      "<button class='hm-card-act' type='button' data-hm-bedit title='改卡片名'>" +
      "<svg viewBox='0 0 16 16' aria-hidden='true'>" +
      "<path d='M11.3 2.7l2 2-8 8-2.6.6.6-2.6 8-8z'/></svg></button>" +
      "<button class='hm-card-act is-danger' type='button' data-hm-bhide " +
      "title='隐藏这张卡片（可在「管理卡片」里勾回来）'>" +
      "<svg viewBox='0 0 16 16' aria-hidden='true'><path d='M4.2 4.2l7.6 7.6M11.8 4.2l-7.6 7.6'/></svg></button>";
    title.appendChild(acts);
    title.classList.add("hm-title-row");
  }

  function hmRenameBoardCard(card) {
    const id = card && card.dataset.hmCard;
    if (!id || id.indexOf("c-") === 0) return;
    const title = card.querySelector(".card-title");
    const text = title && title.querySelector(".hm-title-text");
    if (!text || title.querySelector(".hm-title-input")) return;
    const base = HM_DEFAULT_NAMES[id] || text.textContent.trim();
    const input = document.createElement("input");
    input.className = "hm-title-input";
    input.maxLength = 18;
    input.value = hmState.names[id] || base;
    input.placeholder = base;
    input.style.width = Math.max(110, Math.min(240, title.getBoundingClientRect().width - 60)) + "px";
    text.style.display = "none";
    title.insertBefore(input, text);
    input.focus();
    input.select();
    let done = false;
    const finish = (save) => {
      if (done) return;
      done = true;
      const next = save ? String(input.value || "").trim().slice(0, 18) : "";
      input.remove();
      text.style.display = "";
      if (!save) return;
      if (next && next !== base) hmState.names[id] = next;
      else delete hmState.names[id];
      saveHmLayout();
      hmApplyNames();
      hmRefreshManageLists();
    };
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        finish(true);
      } else if (event.key === "Escape") {
        event.preventDefault();
        finish(false);
      }
    });
    input.addEventListener("blur", () => finish(true));
  }

  function hmHideBoardCard(id) {
    if (!id || hmState.hidden.indexOf(id) >= 0) return;
    hmState.hidden.push(id);
    saveHmLayout();
    hmApplyHidden();
    hmApplyLayout();
    hmRefreshManageLists();
  }

  /** 进总览时套一遍：卡片名、显隐、自定义卡片、布局，再跟服务端对一次时。 */
  function hmEnter() {
    renderHmCustomCards();
    hmApplyNames();
    hmApplyHidden();
    hmBindHandles();
    $$("#hm-board .card[data-hm-card]").forEach((card) => {
      hmEnsureHandles(card);
      hmEnsureCardActs(card);
    });
    hmApplyLayout();
    refreshHmCustomCards();
    // 先拿本机缓存垫上，再问服务端要最新的（别的电脑改过的布局这时会盖过来）
    hmLoadRemote();
  }

  function hmApplyHidden() {
    $$("#hm-board .card[data-hm-card]").forEach((card) => {
      const id = card.dataset.hmCard;
      if (id.indexOf("c-") === 0) return; // 自定义卡片是删掉，不是隐藏
      card.classList.toggle("hidden", hmState.hidden.indexOf(id) >= 0);
    });
  }


  /* -------------------------------------------------- 总览：自定义卡片 */
  function hmHoursLabel(hours) {
    const hit = HM_HOURS.find((item) => Number(item.value) === Number(hours));
    return hit ? hit.label : "近 " + Number(hours || 24) + " 小时";
  }

  /** 「近 24 小时」的短写法，卡片窄了用这个。 */
  function hmHoursShort(hours) {
    const h = Number(hours) || 24;
    if (h === 1) return "1h";
    if (h === 6) return "6h";
    if (h === 24) return "24h";
    if (h === 72) return "3d";
    if (h === 168) return "7d";
    return h % 24 === 0 ? h / 24 + "d" : h + "h";
  }

  /** 时间范围徽标跟着卡片宽度走：够宽写「近 24 小时」，窄了缩成「24h」。 */
  function hmSyncRangeLabel(card) {
    const range = card && card.querySelector(".hm-custom-range");
    const def = card && card.__hm && card.__hm.def;
    if (!range || !def) return;
    const hours = Number(def.hours) || 24;
    const narrow = (card.clientWidth || 0) < 300;
    card.classList.toggle("is-narrow", narrow);
    const next = narrow ? hmHoursShort(hours) : hmHoursLabel(hours);
    // 拖动大小的时候这个回调每帧都来，文案没变就别碰 DOM
    if (range.textContent !== next) range.textContent = next;
    const tip = hmHoursLabel(hours) + " · 卡片拉宽会显示完整写法";
    if (range.title !== tip) range.title = tip;
  }

  let hmCardObserver = null;
  function hmWatchCardWidth(card) {
    if (!card || !window.ResizeObserver) return;
    if (!hmCardObserver) {
      hmCardObserver = new ResizeObserver((entries) => {
        entries.forEach((entry) => hmSyncRangeLabel(entry.target));
      });
    }
    if (card.dataset.hmWatched === "1") return;
    card.dataset.hmWatched = "1";
    hmCardObserver.observe(card);
  }

  function hmCustomTitle(def) {
    const names = (def.metrics || []).map((metric) => metric.name).filter(Boolean);
    const tail = names.length > 2 ? names.slice(0, 2).join(" / ") + " 等" : names.join(" / ");
    return (def.deviceName || "设备") + (tail ? " · " + tail : "");
  }

  function hmCustomShell() {
    return (
      "<div class='card-head'>" +
      "<div class='card-title hm-custom-title' title='双击可改卡片名'><span class='hm-custom-name'></span></div>" +
      "<div class='head-actions'>" +
      "<span class='badge off hm-custom-range'></span>" +
      "<button class='hm-card-act' type='button' data-hm-cedit title='改卡片名'>" +
      "<svg viewBox='0 0 16 16' aria-hidden='true'>" +
      "<path d='M11.3 2.7l2 2-8 8-2.6.6.6-2.6 8-8z'/></svg>" +
      "</button>" +
      "<button class='hm-card-act is-danger' type='button' data-hm-cdel title='删除这张卡片'>" +
      "<svg viewBox='0 0 16 16' aria-hidden='true'><path d='M4.2 4.2l7.6 7.6M11.8 4.2l-7.6 7.6'/></svg>" +
      "</button>" +
      "</div>" +
      "</div>" +
      "<div class='hm-legend'></div>" +
      "<div class='hm-custom-body'></div>"
    );
  }

  /** 卡片标题就地改名：回车或失焦保存，Esc 放弃。 */
  function hmRenameCustomCard(card) {
    const def = card && card.__hm && card.__hm.def;
    if (!def) return;
    const title = card.querySelector(".hm-custom-title");
    const nameEl = card.querySelector(".hm-custom-name");
    if (!title || !nameEl || title.querySelector(".hm-title-input")) return;
    const input = document.createElement("input");
    input.className = "hm-title-input";
    input.maxLength = 18;
    input.value = def.title || "";
    input.placeholder = hmCustomTitle(def);
    nameEl.classList.add("hidden");
    title.appendChild(input);
    input.focus();
    input.select();
    let done = false;
    const finish = (save) => {
      if (done) return;
      done = true;
      const next = save ? String(input.value || "").trim().slice(0, 18) : (def.title || "");
      input.remove();
      nameEl.classList.remove("hidden");
      if (save) {
        def.title = next;
        // 改名落盘后再回填卡片标题和弹窗里的那一行
        saveHmCards();
        nameEl.textContent = def.title || hmCustomTitle(def);
        hmRefreshManageLists();
      }
    };
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        finish(true);
      } else if (event.key === "Escape") {
        event.preventDefault();
        input.value = def.title || "";
        finish(false);
      }
    });
    input.addEventListener("blur", () => finish(true));
  }

  function hmClockText(ts, withDate) {
    const date = new Date(Number(ts) * 1000);
    const pad = (num) => String(num).padStart(2, "0");
    const hm = pad(date.getHours()) + ":" + pad(date.getMinutes());
    if (!withDate) return hm;
    return pad(date.getMonth() + 1) + "-" + pad(date.getDate()) + " " + hm;
  }

  function hmAxisNum(value) {
    const num = Number(value) || 0;
    if (Math.abs(num - Math.round(num)) < 1e-6) return String(Math.round(num));
    if (Math.abs(num) >= 1000) return num.toFixed(0);
    if (Math.abs(num) >= 10) return (Math.round(num * 10) / 10).toFixed(0);
    return (Math.round(num * 100) / 100).toFixed(Math.abs(num) < 1 ? 2 : 1);
  }

  function hmNiceCeil(value) {
    const num = Number(value) || 0;
    if (num <= 0) return 1;
    const exp = Math.pow(10, Math.floor(Math.log10(num)));
    const factor = num / exp;
    const nice = factor <= 1 ? 1 : factor <= 2 ? 2 : factor <= 5 ? 5 : 10;
    return nice * exp;
  }

  function hmLegendHtml(series) {
    return series
      .map((item) => {
        const points = (item.points || []).filter((point) => point && isFinite(Number(point.value)));
        const last = points.length ? points[points.length - 1] : null;
        const value = last ? hmAxisNum(last.value) + (item.unit ? " " + item.unit : "") : "--";
        return (
          "<button type='button' class='hm-chip" + (item.hidden ? " is-off" : "") +
          "' data-hm-metric='" + escapeHtml(item.key) + "' style='--c:" + item.color + "'>" +
          "<i></i><span>" + escapeHtml(item.name || "") + "</span><b>" + escapeHtml(value) + "</b></button>"
        );
      })
      .join("");
  }

  /** 多指标折线：时间做横轴，纵轴按可见指标的峰值统一定标，和监控页的折线一个画法。 */
  function hmBuildChart(series, width, height) {
    const visible = series.filter((item) => !item.hidden);
    if (!visible.length) return "<div class='hm-custom-empty'>指标都被隐藏了，点上面图例可以打开</div>";
    const values = [];
    let start = Infinity;
    let end = -Infinity;
    visible.forEach((item) => {
      (item.points || []).forEach((point) => {
        if (!point) return;
        const value = Number(point.value);
        if (isFinite(value)) values.push(value);
        const stamp = Number(point.ts);
        if (isFinite(stamp)) {
          if (stamp < start) start = stamp;
          if (stamp > end) end = stamp;
        }
      });
    });
    if (!values.length) return "<div class='hm-custom-empty'>所选时间范围内还没有采样点</div>";
    if (!isFinite(start) || !isFinite(end) || end <= start) {
      end = Number(Date.now() / 1000);
      start = end - 3600;
    }
    const high = Math.max.apply(null, values);
    const low = Math.min.apply(null, values);
    const percent = visible.some((item) => String(item.unit || "").indexOf("%") >= 0);
    let top = percent && high <= 100 ? 100 : hmNiceCeil(high);
    if (top <= high) top = hmNiceCeil(high * 1.15);
    const base = low < 0 ? low : 0;
    const span = top - base || 1;
    const padLeft = 46;
    const padRight = 12;
    const padTop = 10;
    const padBottom = 22;
    const innerW = Math.max(40, width - padLeft - padRight);
    const innerH = Math.max(40, height - padTop - padBottom);
    const atX = (stamp) => padLeft + ((Number(stamp) - start) / (end - start)) * innerW;
    const atY = (value) => padTop + innerH - ((Number(value) - base) / span) * innerH;

    let grid = "";
    for (let i = 0; i <= 4; i += 1) {
      const gy = padTop + (innerH * i) / 4;
      const gv = top - (span * i) / 4;
      grid +=
        "<line x1='" + padLeft + "' y1='" + gy.toFixed(1) + "' x2='" + (padLeft + innerW) +
        "' y2='" + gy.toFixed(1) + "' stroke='#eef2f7' stroke-width='1'/>" +
        "<text x='" + (padLeft - 8) + "' y='" + (gy + 4).toFixed(1) +
        "' text-anchor='end' fill='#94a3b8' font-size='10.5'>" + hmAxisNum(gv) + "</text>";
    }

    let paths = "";
    visible.forEach((item) => {
      const points = (item.points || []).filter((point) => point && isFinite(Number(point.value)));
      if (!points.length) return;
      let d = "";
      points.forEach((point, index) => {
        d += (index ? "L" : "M") + atX(point.ts).toFixed(1) + " " + atY(point.value).toFixed(1) + " ";
      });
      // 只有一条线时补一块面积，跟监控页的单指标折线保持一致
      if (visible.length === 1 && points.length > 1) {
        paths +=
          "<path d='" + d + "L" + atX(points[points.length - 1].ts).toFixed(1) + " " + (padTop + innerH) +
          " L" + atX(points[0].ts).toFixed(1) + " " + (padTop + innerH) + " Z' fill='" + item.color +
          "' fill-opacity='.08' stroke='none'/>";
      }
      paths +=
        "<path d='" + d + "' fill='none' stroke='" + item.color +
        "' stroke-width='2' stroke-linejoin='round' stroke-linecap='round'/>";
      const last = points[points.length - 1];
      paths +=
        "<circle cx='" + atX(last.ts).toFixed(1) + "' cy='" + atY(last.value).toFixed(1) +
        "' r='3' fill='" + item.color + "'/>";
    });

    const wide = end - start > 86400;
    const ticks = width < 320 ? 3 : 5;
    let axis = "";
    for (let i = 0; i < ticks; i += 1) {
      const stamp = start + ((end - start) * i) / (ticks - 1);
      const anchor = i === 0 ? "start" : i === ticks - 1 ? "end" : "middle";
      const text = i === ticks - 1 ? "现在" : hmClockText(stamp, wide);
      axis +=
        "<text x='" + atX(stamp).toFixed(1) + "' y='" + (height - 6) +
        "' text-anchor='" + anchor + "' fill='#94a3b8' font-size='10.5'>" + text + "</text>";
    }
    return (
      "<svg viewBox='0 0 " + width + " " + height + "' width='" + width + "' height='" + height + "' style='display:block'>" +
      grid + paths + axis + "</svg>"
    );
  }

  function hmPaintCustom(card) {
    if (!card) return;
    const body = card.querySelector(".hm-custom-body");
    const legend = card.querySelector(".hm-legend");
    if (!body || !legend) return;
    const state = card.__hm || {};
    if (!state.series) {
      legend.innerHTML = "";
      body.innerHTML =
        "<div class='hm-custom-empty'>" + (state.error ? escapeHtml(state.error) : "加载中…") + "</div>";
      return;
    }
    const width = Math.max(240, Math.round(body.clientWidth) || 480);
    const height = Math.max(110, Math.round(body.clientHeight) || 200);
    legend.innerHTML = hmLegendHtml(state.series);
    body.innerHTML = hmBuildChart(state.series, width, height);
  }

  function hmRepaintCustom(force) {
    $$("#hm-custom-wrap .hm-custom").forEach((card) => {
      const body = card.querySelector(".hm-custom-body");
      if (!body) return;
      const width = Math.round(body.clientWidth);
      const height = Math.round(body.clientHeight);
      if (!force && card.__hm && card.__hm.pw === width && card.__hm.ph === height) return;
      card.__hm = card.__hm || {};
      card.__hm.pw = width;
      card.__hm.ph = height;
      hmPaintCustom(card);
    });
  }

  function renderHmCustomCards() {
    const wrap = $("#hm-custom-wrap");
    if (!wrap) return;
    hmBindCustom();
    const defs = {};
    hmState.cards.forEach((def) => {
      defs["c-" + def.id] = def;
    });
    $$(".hm-custom", wrap).forEach((card) => {
      if (defs[card.dataset.hmCard]) return;
      if (hmCardObserver) hmCardObserver.unobserve(card);
      card.remove();
    });
    hmState.cards.forEach((def) => {
      const id = "c-" + def.id;
      let card = wrap.querySelector("[data-hm-card='" + id + "']");
      const fresh = !card;
      if (fresh) {
        card = document.createElement("div");
        card.className = "card hm-custom";
        card.dataset.hmCard = id;
        card.innerHTML = hmCustomShell();
        wrap.appendChild(card);
        card.__hm = {};
        hmEnsureHandles(card);
      }
      card.__hm = card.__hm || {};
      card.__hm.def = def;
      const name = card.querySelector(".hm-custom-name");
      if (name) name.textContent = def.title || hmCustomTitle(def);
      hmWatchCardWidth(card);
      hmSyncRangeLabel(card);
      if (fresh) hmPaintCustom(card);
    });
    wrap.classList.toggle("is-empty", !hmState.cards.length);
  }

  function hmBindCustom() {
    const wrap = $("#hm-custom-wrap");
    if (!wrap || wrap.dataset.hmBound === "1") return;
    wrap.dataset.hmBound = "1";
    wrap.addEventListener("click", (event) => {
      const del = event.target.closest("[data-hm-cdel]");
      if (del) {
        const card = del.closest(".hm-custom");
        const def = card && card.__hm && card.__hm.def;
        if (def) hmDeleteCustomCard(def.id);
        return;
      }
      const edit = event.target.closest("[data-hm-cedit]");
      if (edit) {
        const card = edit.closest(".hm-custom");
        if (card) hmRenameCustomCard(card);
        return;
      }
      const chip = event.target.closest(".hm-chip");
      if (!chip) return;
      const card = chip.closest(".hm-custom");
      const state = card && card.__hm;
      if (!state || !state.series) return;
      const hit = state.series.find((item) => item.key === chip.dataset.hmMetric);
      if (!hit) return;
      hit.hidden = !hit.hidden;
      hmPaintCustom(card);
    });
    // 双击标题也能改名，跟右上角的铅笔按钮等价
    wrap.addEventListener("dblclick", (event) => {
      if (!event.target.closest(".hm-custom-title")) return;
      const card = event.target.closest(".hm-custom");
      if (card) hmRenameCustomCard(card);
    });
  }

  /* 指标序列：同一张卡 55 秒内不重复取数，总览 10 秒一轮也不会把服务端刷爆 */
  const hmSeriesCache = new Map();

  async function hmLoadSeries(def) {
    const hours = Number(def.hours || 24);
    const metrics = def.metrics || [];
    const cacheKey = [def.kind, def.deviceId, hours, metrics.map((m) => m.id || m.key).join(",")].join("|");
    const hit = hmSeriesCache.get(cacheKey);
    if (hit && Date.now() - hit.at < 55000) return hit.series;
    const series = [];
    if (def.kind === "server") {
      const end = Math.floor(Date.now() / 1000);
      const start = end - hours * 3600;
      const res = await api("/api/servers/" + def.deviceId + "/series" + buildQuery({ start: start, end: end }));
      metrics.forEach((metric) => {
        const data = (res.series || {})[metric.key] || {};
        series.push({
          key: metric.key,
          name: data.name || metric.name,
          unit: data.unit || metric.unit || "",
          points: data.points || [],
        });
      });
    } else {
      for (let i = 0; i < metrics.length; i += 1) {
        const metric = metrics[i];
        const res = await api(
          "/api/monitor/devices/" + def.deviceId + "/series" +
          buildQuery({ metric_id: metric.id, hours: hours, points: 180 })
        );
        series.push({
          key: metric.key || String(metric.id),
          // 名称/单位优先用服务端当前配置：卡片里存的是建卡时的快照，
          // 指标单位后来从 MB/s 改成 Mbps 时，快照会让图例标着旧单位、数值却是新换算的
          name: res.name || metric.name,
          unit: res.unit || metric.unit || "",
          points: res.items || [],
        });
      }
    }
    series.forEach((item, index) => {
      item.color = HM_SERIES_COLORS[index % HM_SERIES_COLORS.length];
    });
    hmSeriesCache.set(cacheKey, { at: Date.now(), series: series });
    return series;
  }

  async function refreshHmCustomCards() {
    const cards = $$("#hm-custom-wrap .hm-custom").filter((card) => !card.classList.contains("hidden"));
    for (let i = 0; i < cards.length; i += 1) {
      const card = cards[i];
      const def = hmState.cards.find((item) => "c-" + item.id === card.dataset.hmCard);
      if (!def) continue;
      card.__hm = card.__hm || {};
      try {
        card.__hm.series = await hmLoadSeries(def);
        card.__hm.error = "";
      } catch (err) {
        card.__hm.series = null;
        card.__hm.error = "取数失败：" + ((err && err.message) || "接口异常");
      }
      hmPaintCustom(card);
    }
  }

  /* ------------------------------------------------ 总览：管理卡片弹窗 */
  function hmManageListHtml() {
    return Object.keys(HM_DEFAULT_NAMES)
      .map((id) => {
        const shown = hmState.hidden.indexOf(id) < 0;
        return (
          "<div class='hm-manage-row'>" +
          "<input class='hm-name-input' data-hm-name='" + id + "' maxlength='18' placeholder='" +
          escapeHtml(HM_DEFAULT_NAMES[id]) + "' value='" + escapeHtml(hmState.names[id] || "") + "'>" +
          "<label class='hm-check'><input type='checkbox' data-hm-show='" + id + "'" +
          (shown ? " checked" : "") + "><span>显示</span></label>" +
          "</div>"
        );
      })
      .join("");
  }

  function hmCustomListHtml() {
    if (!hmState.cards.length) {
      return "<div class='hm-manage-empty muted small'>还没有自定义卡片，点底部「新增卡片」挑一台设备和指标</div>";
    }
    return hmState.cards
      .map((def) => {
        // 行内下拉用短文案（「24 小时」而不是「近 24 小时」），省下的宽度留给标题输入框
        const options = HM_HOURS.map((item) => {
          const selected = Number(def.hours) === Number(item.value) ? " selected" : "";
          return "<option value='" + item.value + "'" + selected + ">" +
            item.label.replace(/^近\s*/, "") + "</option>";
        }).join("");
        // 每张卡前面点几颗彩色小点，跟图里的折线颜色/图例对得上
        const metrics = def.metrics || [];
        const dots = metrics
          .slice(0, HM_SERIES_COLORS.length)
          .map((metric, index) =>
            "<i class='hm-crow-dot' style='background:" +
            HM_SERIES_COLORS[index % HM_SERIES_COLORS.length] + "'></i>")
          .join("");
        const names = metrics.map((metric) => metric.name).filter(Boolean);
        const metricText = names.length ? names.join(" · ") : "未选指标";
        const kindText = def.kind === "server" ? "服务器" : "网络设备";
        return (
          "<div class='hm-crow' data-hm-cid='" + escapeHtml(def.id) + "'>" +
          "<div class='hm-crow-line'>" +
          "<span class='hm-crow-dots'>" + dots + "</span>" +
          "<input class='hm-name-input' data-hm-cname='" + escapeHtml(def.id) + "' maxlength='18' title='卡片标题' placeholder='" +
          "未命名卡片" + "' value='" + escapeHtml(def.title || "") + "'>" +
          "<select class='hm-hours-input' data-hm-chours='" + escapeHtml(def.id) + "' title='时间范围'>" +
          options + "</select>" +
          "<button class='hm-crow-del' type='button' data-hm-del='" + escapeHtml(def.id) + "'>删除</button>" +
          "</div>" +
          "<div class='hm-crow-meta'>" +
          "<span class='hm-crow-tag'>" + kindText + "</span>" +
          "<span class='hm-crow-dev' title='" + escapeHtml(def.deviceName || "") + "'>" +
          escapeHtml(def.deviceName || "设备") + "</span>" +
          "<span class='hm-crow-metrics' title='" + escapeHtml(metricText) + "'>" +
          escapeHtml(metricText) + "</span>" +
          "</div></div>"
        );
      })
      .join("");
  }

  function hmRefreshManageLists() {
    const list = $("#hm-manage-list");
    const custom = $("#hm-manage-custom");
    if (list) list.innerHTML = hmManageListHtml();
    if (custom) custom.innerHTML = hmCustomListHtml();
  }

  async function hmFillDeviceSelect() {
    const select = $("#hm-new-device");
    if (!select) return;
    select.innerHTML = "<option value=''>读取设备…</option>";
    let devices = [];
    let servers = [];
    try {
      const res = await api("/api/monitor/devices");
      devices = res.items || [];
    } catch (err) {
      devices = [];
    }
    try {
      const res = await api("/api/servers");
      servers = res.items || [];
    } catch (err) {
      servers = [];
    }
    const opt = (kind, item) =>
      "<option value='" + kind + ":" + item.id + "'>" +
      escapeHtml(item.name || "") + "（" + escapeHtml(item.ip || "-") + "）</option>";
    const deviceHtml = devices.map((item) => opt("d", item)).join("");
    const serverHtml = servers.map((item) => opt("s", item)).join("");
    let html = "";
    if (deviceHtml) html += "<optgroup label='网络设备'>" + deviceHtml + "</optgroup>";
    if (serverHtml) html += "<optgroup label='服务器'>" + serverHtml + "</optgroup>";
    select.innerHTML = html || "<option value=''>还没有设备，先去「设备列表」添加</option>";
    if (html) hmFillMetricOptions(select.value);
  }

  function hmMetricChip(attrs, name, unit, index) {
    const color = HM_SERIES_COLORS[index % HM_SERIES_COLORS.length];
    return (
      "<label class='hm-metric-opt'>" +
      "<input type='checkbox' " + attrs + ">" +
      "<i class='hm-metric-dot' style='background:" + color + "'></i>" +
      "<span>" + escapeHtml(name) + "</span>" +
      (unit ? "<em>" + escapeHtml(unit) + "</em>" : "") +
      "</label>"
    );
  }

  function hmSyncMetricCount() {
    const box = $("#hm-new-metrics");
    const count = $("#hm-metrics-count");
    if (!box || !count) return;
    const all = $$("input[type=checkbox]", box);
    all.forEach((input) => {
      const chip = input.closest(".hm-metric-opt");
      if (chip) chip.classList.toggle("is-on", input.checked);
    });
    const picked = all.filter((input) => input.checked).length;
    count.textContent = "已选 " + picked + " 个";
    count.classList.toggle("is-zero", !picked);
    const allBtn = $("#hm-metrics-all");
    if (allBtn) allBtn.textContent = all.length && picked === all.length ? "清空" : "全选";
  }

  async function hmFillMetricOptions(value) {
    const box = $("#hm-new-metrics");
    if (!box) return;
    const parts = String(value || "").split(":");
    if (parts.length !== 2) {
      box.innerHTML = "<span class='muted small'>先选一台设备，再挑要画成曲线的指标</span>";
      hmSyncMetricCount();
      return;
    }
    const kind = parts[0];
    const deviceId = parts[1];
    let items = [];
    if (kind === "s") {
      box.innerHTML =
        hmMetricChip("value='cpu' data-hm-key='cpu' data-hm-name='CPU 使用率' data-hm-unit='%'",
          "CPU 使用率", "%", 0) +
        hmMetricChip("value='mem' data-hm-key='mem' data-hm-name='内存使用率' data-hm-unit='%'",
          "内存使用率", "%", 1);
      hmSyncMetricCount();
      return;
    }
    box.innerHTML = "<span class='muted small'>读取指标…</span>";
    try {
      const res = await api("/api/monitor/devices/" + deviceId + "/metrics");
      items = res.items || [];
    } catch (err) {
      items = [];
    }
    if (!items.length) {
      box.innerHTML = "<span class='muted small'>这台设备还没有指标，先去「OID 配置（指标模板）」里加</span>";
      hmSyncMetricCount();
      return;
    }
    box.innerHTML = items
      .map((metric, index) => hmMetricChip(
        "value='" + metric.id +
        "' data-hm-key='" + escapeHtml(metric.var_name || metric.name || metric.id) +
        "' data-hm-name='" + escapeHtml(metric.name || "指标") +
        "' data-hm-unit='" + escapeHtml(metric.unit || "") + "'",
        metric.name || "指标", metric.unit || "", index))
      .join("");
    hmSyncMetricCount();
  }

  function hmResetNewPanel() {
    const title = $("#hm-new-title");
    if (title) title.value = "";
    const hours = $("#hm-new-hours");
    if (hours) hours.value = "24";
    const mode = $("#hm-new-mode");
    if (mode) mode.value = "merge";
    const box = $("#hm-new-metrics");
    if (box) box.innerHTML = "<span class='muted small'>先选一台设备</span>";
    hmFillDeviceSelect();
  }

  async function hmAddCustomCard() {
    const select = $("#hm-new-device");
    if (!select) return;
    const parts = String(select.value || "").split(":");
    if (parts.length !== 2) {
      showAlert("先选一台设备", "warn");
      return;
    }
    const picked = $$("#hm-new-metrics input:checked").map((input) => ({
      id: input.dataset.hmKey ? Number(input.value) || null : null,
      key: input.dataset.hmKey,
      name: input.dataset.hmName,
      unit: input.dataset.hmUnit || "",
    }));
    if (!picked.length) {
      showAlert("至少勾选一个指标", "warn");
      return;
    }
    const hours = Number($("#hm-new-hours").value || 24);
    const deviceText = select.options[select.selectedIndex]
      ? select.options[select.selectedIndex].textContent.replace(/（[^）]*）\s*$/, "").trim()
      : "设备";
    const title = ($("#hm-new-title").value || "").trim().slice(0, 18);
    // 指标可以合并到一张卡（多条线同图），也可以每个指标单独一张卡
    const mode = $("#hm-new-mode") ? $("#hm-new-mode").value : "merge";
    const metrics = picked.map((item) => ({
      id: parts[0] === "s" ? null : item.id,
      key: item.key,
      name: item.name,
      unit: item.unit,
    }));
    const common = {
      kind: parts[0] === "s" ? "server" : "device",
      deviceId: Number(parts[1]),
      deviceName: deviceText,
      hours: hours,
    };
    const stamp = Date.now().toString(36);
    const defs = mode === "split" && metrics.length > 1
      ? metrics.map((metric, index) => Object.assign({}, common, {
          id: "x" + stamp + index.toString(36),
          title: title ? (title + " · " + metric.name).slice(0, 18) : "",
          metrics: [metric],
        }))
      : [Object.assign({}, common, {
          id: "x" + stamp + "0",
          title: title,
          metrics: metrics,
        })];

    // 新卡片接在最底下：直接量已存的几何，别用可能过期的 hmItems
    let bottom = 0;
    Object.keys(hmState.geom).forEach((id) => {
      const geom = hmState.geom[id];
      if (geom) bottom = Math.max(bottom, (Number(geom.y) || 0) + (Number(geom.h) || 0));
    });
    const boardW = $("#hm-board") ? $("#hm-board").clientWidth : 960;
    defs.forEach((def) => {
      hmState.cards.push(def);
      if (hmHasGeometry()) {
        hmState.geom["c-" + def.id] = { x: 0, w: boardW, y: bottom + HM_GAP, h: 380 };
        bottom += 380 + HM_GAP;
      }
    });
    saveHmCards();
    renderHmCustomCards();
    hmApplyLayout();
    if (hmHasGeometry()) hmSaveItems();
    else saveHmLayout();
    refreshHmCustomCards();
    hmRefreshManageLists();
    $("#hm-new-panel").classList.add("hidden");
    showAlert(defs.length > 1 ? "已添加 " + defs.length + " 张卡片" : "自定义卡片已添加", "ok");
  }

  function hmDeleteCustomCard(id) {
    const def = hmState.cards.find((item) => item.id === id);
    if (!def) return;
    if (!window.confirm("删除卡片「" + (def.title || hmCustomTitle(def)) + "」？")) return;
    hmState.cards = hmState.cards.filter((item) => item.id !== id);
    delete hmState.geom["c-" + id];
    saveHmCards();
    saveHmLayout();
    renderHmCustomCards();
    hmApplyLayout();
    hmRefreshManageLists();
  }

  function hmResetLayout() {
    if (!window.confirm("恢复默认：所有卡片回到原来的位置、大小、名字和显示状态（别的电脑登录也会跟着变）。自定义卡片会保留。")) return;
    hmState.geom = {};
    hmState.names = {};
    hmState.hidden = [];
    saveHmLayout();
    hmApplyHidden();
    hmApplyNames();
    hmApplyLayout();
    hmRefreshManageLists();
    hmRepaintCustom(true);
  }

  function hmBuildModal() {
    const modal = document.createElement("div");
    modal.className = "modal hidden";
    modal.id = "hm-cards-modal";
    modal.innerHTML =
      "<div class='modal-box'>" +
      "<div class='modal-head'><div class='modal-head-text'>" +
      "<div class='modal-title'>管理卡片</div>" +
      "<div class='modal-sub'>改名字、勾选要显示的卡片；拖动卡片右上角挪位置，右下角改大小，" +
      "松手后自动往前补位。布局存在服务端，换台电脑登录网页也是这一套。</div></div>" +
      "<button class='modal-x' type='button' data-hm-close>×</button></div>" +
      "<div class='modal-body'>" +
      "<div class='hm-manage-head'>现有卡片</div>" +
      "<div class='hm-manage-list' id='hm-manage-list'></div>" +
      "<div class='hm-manage-head'>自定义卡片</div>" +
      "<div class='hm-manage-list' id='hm-manage-custom'></div>" +
      "<div class='hm-new-panel hidden' id='hm-new-panel'>" +
      "<div class='hm-new-grid'>" +
      "<label><span>卡片名称</span><input id='hm-new-title' maxlength='18' placeholder='留空按指标自动取名'></label>" +
      "<label><span>设备</span><select id='hm-new-device'></select></label>" +
      "<label><span>时间范围</span><select id='hm-new-hours'>" +
      HM_HOURS.map((item) => "<option value='" + item.value + "'>" + item.label + "</option>").join("") +
      "</select></label>" +
      "<label><span>指标摆放</span><select id='hm-new-mode'>" +
      "<option value='merge'>合并到一张卡（多条线同图）</option>" +
      "<option value='split'>每个指标单独一张卡</option></select></label></div>" +
      "<div class='hm-metrics-head'>" +
      "<span class='hm-metrics-title'>选择指标</span>" +
      "<span class='hm-metrics-count' id='hm-metrics-count'>已选 0 个</span>" +
      "<button class='hm-link-btn' type='button' id='hm-metrics-all'>全选</button></div>" +
      "<div class='hm-new-metrics' id='hm-new-metrics'><span class='muted small'>先选一台设备，再挑要画成曲线的指标</span></div>" +
      "<div class='hm-new-actions'>" +
      "<button class='btn btn-sm btn-primary' type='button' id='hm-new-save'>添加卡片</button>" +
      "<button class='btn btn-sm' type='button' id='hm-new-cancel'>取消</button></div>" +
      "</div></div>" +
      "<div class='modal-foot'>" +
      "<span class='foot-hint'>布局存在服务端，所有电脑共享</span>" +
      "<button class='btn btn-sm' type='button' id='hm-reset-btn'>恢复默认</button>" +
      "<button class='btn btn-sm' type='button' id='hm-new-btn'>新增卡片</button>" +
      "<button class='btn btn-sm btn-primary' type='button' data-hm-close>完成</button></div>" +
      "</div>";
    document.body.appendChild(modal);

    modal.addEventListener("click", (event) => {
      const target = event.target;
      if (target.closest("[data-hm-close]")) {
        modal.classList.add("hidden");
        return;
      }
      if (target.closest("#hm-reset-btn")) {
        hmResetLayout();
        return;
      }
      if (target.closest("#hm-new-btn")) {
        $("#hm-new-panel").classList.remove("hidden");
        hmResetNewPanel();
        return;
      }
      if (target.closest("#hm-new-cancel")) {
        $("#hm-new-panel").classList.add("hidden");
        return;
      }
      if (target.closest("#hm-new-save")) {
        hmAddCustomCard();
        return;
      }
      if (target.closest("#hm-metrics-all")) {
        const box = $("#hm-new-metrics");
        if (box) {
          const inputs = $$("input[type=checkbox]", box);
          const pickAll = inputs.some((input) => !input.checked);
          inputs.forEach((input) => { input.checked = pickAll; });
          hmSyncMetricCount();
        }
        return;
      }
      const del = target.closest("[data-hm-del]");
      if (del) hmDeleteCustomCard(del.dataset.hmDel);
    });

    modal.addEventListener("change", (event) => {
      const target = event.target;
      if (target.closest("#hm-new-metrics")) {
        hmSyncMetricCount();
        return;
      }
      if (target.matches("[data-hm-name]")) {
        const id = target.dataset.hmName;
        const name = String(target.value || "").trim().slice(0, 18);
        if (name) hmState.names[id] = name;
        else delete hmState.names[id];
        saveHmLayout();
        hmApplyNames();
        return;
      }
      if (target.matches("[data-hm-show]")) {
        const id = target.dataset.hmShow;
        const hidden = hmState.hidden.filter((item) => item !== id);
        if (!target.checked) hidden.push(id);
        hmState.hidden = hidden;
        saveHmLayout();
        hmApplyHidden();
        hmApplyLayout();
        return;
      }
      if (target.matches("[data-hm-cname]")) {
        const def = hmState.cards.find((item) => item.id === target.dataset.hmCname);
        if (!def) return;
        def.title = String(target.value || "").trim().slice(0, 18);
        saveHmCards();
        renderHmCustomCards();
        return;
      }
      if (target.matches("[data-hm-chours]")) {
        const def = hmState.cards.find((item) => item.id === target.dataset.hmChours);
        if (!def) return;
        def.hours = Number(target.value) || 24;
        saveHmCards();
        renderHmCustomCards();
        refreshHmCustomCards();
        return;
      }
      if (target.id === "hm-new-device") {
        hmFillMetricOptions(target.value);
      }
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !modal.classList.contains("hidden")) modal.classList.add("hidden");
    });
    return modal;
  }

  function openHmCardsModal() {
    const modal = $("#hm-cards-modal") || hmBuildModal();
    $("#hm-new-panel").classList.add("hidden");
    hmRefreshManageLists();
    modal.classList.remove("hidden");
  }

  const hmManageBtn = $("#hm-manage-btn");
  if (hmManageBtn) hmManageBtn.addEventListener("click", openHmCardsModal);

  /** 把一包总览数据画到页面上。各块渲染都是幂等的，快照和实时数据走同一条路。 */
  function paintHome(res) {
    renderHomeOngoing(res.ongoing);
    renderHomeSystem(res.system);
    renderHomeNotify(res.notify);
    renderHomeAudit(res.audit);
    renderHomeListeners(res.logcenter);
    renderHomeMonitor(res.monitor);
    renderHomeAlerts(res.alerts);
    renderHomeServers(res.servers);
    renderHomeDaily(res.daily);
    renderHomeKpis(res);
    renderHmCustomCards();
    hmApplyLayout();
    fitHomeMonitorCards();
  }

  async function loadHome() {
    let res;
    try {
      res = await api("/api/home?days=14&top=5");
    } catch (err) {
      return;
    }
    paintHome(res);
    writeHomeCache(res);
  }

  /** 告警卡片翻页按钮绑定。 */
  function bindAlertPager(selector, state, loader) {
    const pager = $(selector);
    if (!pager) return;
    pager.addEventListener("click", (event) => {
      const button = event.target.closest("[data-hm-page]");
      if (!button || button.disabled) return;
      loader(state.page + (button.dataset.hmPage === "next" ? 1 : -1));
    });
  }

  bindAlertPager("#hm-alert-pager", hmAlert, loadHmAlertPage);

  // 服务器 / 网络设备卡片的分页：只切页码，数据用 /api/home 上一次带回的那份
  bindAlertPager("#hm-srv-pager", hmSrvState, (page) => {
    hmSrvState.page = page;
    paintHomeServerRows();
  });
  bindAlertPager("#hm-dev-pager", hmDevState, (page) => {
    hmDevState.page = page;
    paintHomeDeviceRows();
  });

  // 快照只在本次会话第一次进总览时画：之后每次切回来都由轮询直接覆盖，
  // 再画一遍反而会闪一下旧数据
  let homeSnapshotPainted = false;

  function startHome() {
    startHomeClock();
    if (!homeSnapshotPainted) {
      homeSnapshotPainted = true;
      const snapshot = readHomeCache();
      if (snapshot) paintHome(snapshot.data);
    }
    loadHome();
    // 同样是「上一次回来再排下一次」：接口慢的时候不会把请求堆到服务端
    if (homeTimer) clearTimeout(homeTimer);
    const tickHome = async () => {
      homeTimer = null;
      if (state.page === "home" && !document.hidden) {
        try {
          await loadHome();
          // 自定义卡片的指标曲线自己取数（55 秒内命中缓存），失败不影响下一轮
          refreshHmCustomCards();
          // 别的电脑改过布局的话，这边几十秒内也跟上
          hmPollRemote();
        } catch (err) {
          /* 单次失败不影响下一轮 */
        }
      }
      if (state.page === "home" && !$("#app-view").classList.contains("hidden")) {
        homeTimer = setTimeout(tickHome, HOME_REFRESH_MS);
      }
    };
    homeTimer = setTimeout(tickHome, HOME_REFRESH_MS);
  }

  function stopHome() {
    stopHomeClock();
    if (homeTimer) {
      clearTimeout(homeTimer);
      homeTimer = null;
    }
  }

  /* 页面在后台期间上面的轮询都跳过，切回前台时立即补一次，不用再干等一个周期 */
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    const appView = $("#app-view");
    if (!appView || appView.classList.contains("hidden")) return;
    loadStatus();
    if (state.page === "home") loadHome();
    if (state.page === "logs") startLogsRefresh();
  });

  /* ---------------------------------------------------------- 页面切换 */
  /* 分组导航：标记所在分组、需要时展开分组，并同步顶栏面包屑 */
  function syncNav(page) {
    let groupName = "";
    $$(".nav-group").forEach((group) => {
      const hit = group.querySelector(".nav-item[data-page='" + page + "']");
      group.classList.toggle("has-active", !!hit);
      if (hit) {
        group.classList.remove("collapsed");
        const label = group.querySelector(".g-label");
        groupName = label ? label.textContent.trim() : "";
      }
    });
    const crumb = $("#page-crumb");
    const title = PAGE_TITLES[page] || "";
    if (crumb) crumb.textContent = groupName ? groupName + " / " + title : title;
  }

  function go(page) {
    if (!PAGE_TITLES[page]) page = "home";
    state.page = page;
    $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.page === page));
    syncNav(page);
    $$(".page").forEach((section) => section.classList.add("hidden"));
    $("#page-" + page).classList.remove("hidden");
    $("#page-title").textContent = PAGE_TITLES[page];
    showAlert("");
    if (page === "home") {
      startHome();
      hmEnter();
    } else stopHome();
    if (page === "dashboard") {
      dashboardExtraAt = 0; // 刚进页面：排行榜与当日曲线各强刷一次
      loadStatus();
    }
    if (page === "overview") {
      fillOverviewDatesToday();
      loadOverview();
      startOverviewRefresh();
    } else {
      stopOverviewRefresh();
    }
    if (page === "records") loadRecords();
    if (page === "logs") startLogsRefresh();
    else stopLogsRefresh();
    if (page === "rules") loadRules();
    if (page === "domains") {
      loadDomains();
      fitDomainsPage();
    }
    if (page === "skip") loadSkip();
    if (page === "manage") loadManage();
    if (window.Monitor) {
      // 合并后的「系统管理」页里就带着监控设置那两块，照样走 Monitor 的初始化
      if (page === "manage") window.Monitor.enter("dev-settings");
      else if (page.indexOf("dev-") === 0) window.Monitor.enter(page);
      else window.Monitor.leave();
    }
    if (window.LogCenter) {
      if (page.indexOf("log-") === 0) window.LogCenter.enter(page);
      else window.LogCenter.leave();
    }
    if (window.ServerMon) {
      // 服务器列表并进「设备列表」、服务器详情并进「设备详情」后，
      // 这两个页面里也有服务器那几块，要同时把服务器模块带起来
      if (page === "dev-list" || page === "dev-detail") window.ServerMon.enter(page);
      else if (page.indexOf("srv-") === 0) window.ServerMon.enter(page);
      else window.ServerMon.leave();
    }
    if (window.Nac) {
      if (page.indexOf("nac-") === 0) window.Nac.enter(page);
      else window.Nac.leave();
    }
    if (window.Tftp) {
      if (page === "tftp") window.Tftp.enter(page);
      else window.Tftp.leave();
    }
  }

  window.AppGo = go;

  $$(".nav-item").forEach((item) => {
    item.addEventListener("click", () => go(item.dataset.page));
  });

  /* 侧边栏分组折叠 */
  $$(".nav-group-head").forEach((head) => {
    head.addEventListener("click", () => {
      const group = head.parentNode;
      if (group) group.classList.toggle("collapsed");
    });
  });

  /* ---------------------------------------------------------- 运行状态 */
  /* 统计卡的值：只有真的非 0 才上语义色。
     之前「当日非法记录」恒为红色，全是 0 时一排彩色 0 反而看不出哪个真有事。 */
  function setStatValue(selector, value, tone) {
    const el = $(selector);
    if (!el) return;
    const num = Number(value) || 0;
    el.textContent = fmtNumber(num);
    el.className = "stat-value" + (num > 0 ? (tone ? " " + tone : "") : " muted");
    const card = el.closest(".stat");
    if (card) card.classList.toggle("zero", num <= 0);
  }

  /* 运行状态里的「日志接收 / 网页服务」：前面点一个状态点，绿=正常、红=异常、灰=没开 */
  function setStateValue(selector, state, text) {
    const el = $(selector);
    if (!el) return;
    el.textContent = text;
    el.className = "st-" + state;
  }

  async function loadStatus() {
    let status;
    try {
      const res = await api("/api/status");
      status = res.status;
    } catch (err) {
      return;
    }
    const counters = status.counters || {};

    /* 左下角：版本号 + 服务器 IP（方便同事照着地址访问） */
    const bv = $("#build-version");
    if (bv) bv.textContent = status.version || "--";
    const bi = $("#build-ip");
    if (bi) {
      const host = status.server_ip || window.location.hostname || "--";
      const port = window.location.port || (window.location.protocol === "https:" ? "443" : "80");
      bi.textContent = host + ":" + port;
    }

    setStatValue("#s-received-today", counters.received_today, "");
    setStatValue("#s-illegal-today", status.illegal_today, "danger");
    $("#s-illegal-total").textContent = "库中累计 " + fmtNumber(status.illegal_stored) + " 条";
    setStatValue("#s-legal-today", counters.legal_today, "ok");
    setStatValue("#s-skipped-today", counters.skipped_today, "");
    setStatValue("#s-other-today", counters.other_today, "");

    const listeners = (status.syslog && status.syslog.listeners) || [];
    const live = listeners.filter((item) => item.enabled)
      .map((item) => item.bind_ip + ":" + item.port);
    const liveText = live.join(" / ") || "未配置";
    /* 一个端口都没启用时，接收服务本来就不该在跑，这不算故障，别报成「已停止」 */
    const recvIdle = !status.receiver_running && !status.receiver_error && !live.length;

    /* 端口在监听只代表「能收包」，真正把日志解析写库的是处理线程。
       线程没了或卡住时端口照样在监听，日志却在被静默丢弃（2026-10-22
       现场就是这样丢了 3.5 小时），所以这两个状态必须分开报。 */
    /* 严格比 false：老版本后端没有这个字段，undefined 不该被当成「线程已停」 */
    const workerDown = !!status.receiver_running && status.worker_running === false;
    const workerStalled = !!status.worker_stalled;
    const workerBad = workerDown || workerStalled;
    const stallSec = Math.round(status.worker_stall_seconds || 0);

    $("#s-receiver").textContent = status.receiver_running
      ? workerDown
        ? "监听中 " + liveText + "，但处理线程已停止"
        : workerStalled
          ? "监听中 " + liveText + "，处理线程卡住 " + stallSec + " 秒"
          : "监听中 " + liveText + " (UDP)"
      : status.receiver_error || (recvIdle ? "未启用端口" : "已停止");
    renderReceivers(listeners);

    state.mode = status.mode;
    const modeText = status.mode === "blacklist" ? "黑名单模式" : "白名单模式";
    $("#d-mode").innerHTML =
      "<span class='badge " + (status.mode === "whitelist" ? "white" : "black") + "'>" +
      modeText + "</span>";

    /* 总览 · URL 审计卡片里的「运行模式」 */
    const homeMode = $("#hm-mode");
    if (homeMode) {
      homeMode.textContent = modeText;
      homeMode.className = "badge " + (status.mode === "whitelist" ? "white" : "black");
    }

    const webHttps = (status.web && status.web.https) || {};
    setStateValue(
      "#d-receiver",
      status.receiver_running ? (workerBad ? "err" : "ok") : recvIdle ? "idle" : "err",
      status.receiver_running
        ? workerDown
          ? "端口在收包，但处理线程已停止，日志正在丢失（系统会自动拉起，持续出现请点「重启接收」）"
          : workerStalled
            ? "处理线程已 " + stallSec + " 秒没有动静，队列积压 " + status.worker_queue +
              " 条，可能在等数据库锁"
            : "运行中（" + live.join("、") + " / UDP）"
        : status.receiver_error || (recvIdle ? "未启用端口（点「启用」即刻开始收）" : "已停止")
    );
    setStateValue(
      "#d-web",
      status.web_running ? "ok" : "err",
      status.web_running
        ? webHttps.active
          ? "运行中（HTTPS " + webHttps.port + "，端口 " + status.web.port + " 只做跳转）"
          : "运行中（端口 " + status.web.port + "）"
        : status.web_error || "已停止"
    );
    const httpsState = $("#cfg-web-https-state");
    if (httpsState) {
      if (webHttps.active) {
        httpsState.textContent = "已生效：https://本机IP:" + webHttps.port + "/（明文端口只做跳转）";
      } else if (webHttps.enabled) {
        httpsState.textContent = "配置已开启但未生效：" + (status.web_https_error || "需要重启程序");
      } else {
        httpsState.textContent = "未启用（登录密码和会话目前是明文传输）";
      }
    }
    const counts = status.rule_counts || {};
    $("#d-black").textContent = counts.black + " 条";
    $("#d-white").textContent = counts.white + " 条";
    $("#d-skip").innerHTML =
      "<span class='badge ip'>IP " + counts.skip_ip + "</span> " +
      "<span class='badge mac'>MAC " + counts.skip_mac + "</span> " +
      "<span class='badge cidr'>网段 " + counts.skip_cidr + "</span> " +
      "<span class='badge user'>用户 " + (counts.skip_user || 0) + "</span>";
    $("#d-other").innerHTML =
      fmtNumber(counters.other_today) + " 条<span class='note-inline'>（防火墙发来的其它模块日志）</span>";
    $("#d-nodomain").innerHTML =
      fmtNumber(counters.no_domain_today) + " 条<span class='note-inline'>（有 URL 字段但解析不出域名，需要关注）</span>";

    const alerts = [];
    if (status.whitelist_empty_warning) {
      alerts.push("警告：当前是白名单模式，但白名单为空，所有访问都会被判定为非法并记录！");
    }
    if (status.receiver_error) alerts.push("日志接收异常：" + status.receiver_error);
    if (workerDown) {
      alerts.push("日志处理线程已停止，端口仍在收包，日志正在被丢弃 —— 系统会尝试自动拉起，"
        + "持续出现请点「重启接收」。");
    } else if (workerStalled) {
      alerts.push("日志处理线程已 " + stallSec + " 秒没有动静（队列积压 " +
        status.worker_queue + " 条），可能在等数据库锁。");
    }
    if (status.worker_restarts) {
      alerts.push("处理线程已被自动重新拉起 " + status.worker_restarts + " 次。");
    }
    /* 只提示「新近」的异常：写库等锁超时（database is locked）是一次性的，
       过去之后这条字段还留在内存里，不按时间衰减就会在告警条上挂一整天。 */
    if (status.worker_last_error) {
      const errAt = Number(status.worker_last_error_at) || 0;
      const errAgo = errAt > 0 ? Date.now() / 1000 - errAt : 0;
      if (errAt <= 0 || errAgo <= 600) {
        alerts.push("最近一次处理异常" + (errAt > 0 ? "（" + fmtElapsed(errAgo) + "前）" : "") +
          "：" + status.worker_last_error + "。");
      }
    }
    if (status.web_https_error) alerts.push("HTTPS 未生效：" + status.web_https_error);
    if (status.receiver_dropped) alerts.push("接收队列溢出，已丢弃 " + status.receiver_dropped + " 条日志。");
    showAlert(alerts.join(" "), alerts.length ? "warn" : "");

    if (state.page === "dashboard") refreshDashboardExtras(false);
  }

  /* ------------------------------------------- 日志接收端口（URL 审计，可多个） */
  /* 运行状态里的这块是「改完即生效」的：改端口不用跟网页服务一起保存 */
  let recvRows = [];
  let recvDirty = false;

  function recvRowHtml(row, index) {
    // 启用状态直接挂在行上（data-on），行里不再有勾选框，收集时不会被旧节点状态带偏
    const on = !!row.enabled;
    return (
      "<div class='recv-row" + (on ? " on" : "") + "' data-i='" + index +
      "' data-on='" + (on ? "1" : "0") + "'>" +
      "<input class='recv-ip' type='text' value=\"" + escapeHtml(row.bind_ip || "") +
      "\" placeholder='0.0.0.0' title='监听地址' />" +
      "<span class='recv-colon'>:</span>" +
      "<input class='recv-port' type='number' min='1' max='65535' value=\"" +
      escapeHtml(row.port == null ? "" : row.port) + "\" placeholder='514' title='监听端口' />" +
      "<button class='btn btn-sm recv-toggle' data-recv-toggle='" + index + "'>" +
      (on ? "停用" : "启用") + "</button>" +
      "<button class='btn btn-sm danger' data-recv-del='" + index + "'>删除</button>" +
      "</div>"
    );
  }

  function renderReceivers(listeners) {
    if (listeners && !recvDirty) {
      recvRows = listeners.map((item) => ({
        bind_ip: item.bind_ip,
        port: item.port,
        enabled: !!item.enabled,
      }));
    }
    const box = $("#recv-rows");
    if (!box) return;
    box.innerHTML = recvRows.length
      ? recvRows.map(recvRowHtml).join("")
      : "<div class='muted small'>还没有接收端口，点「添加端口」加一条。</div>";
  }

  async function reloadReceivers() {
    recvDirty = false;
    try {
      const res = await api("/api/config");
      renderReceivers(((res.config || {}).syslog || {}).listeners || []);
    } catch (err) {
      const msg = $("#recv-msg");
      if (msg) msg.textContent = err.message;
    }
  }

  /* 从界面读回当前配置：地址/端口看输入框，启用状态看行上的 data-on */
  function collectReceivers() {
    const box = $("#recv-rows");
    if (!box) return [];
    return $$(".recv-row", box).map((row) => ({
      bind_ip: (row.querySelector(".recv-ip").value || "").trim() || "0.0.0.0",
      port: Number(row.querySelector(".recv-port").value || 0),
      enabled: row.dataset.on === "1",
    }));
  }

  function setRecvMsg(text, isError) {
    const msg = $("#recv-msg");
    if (!msg) return;
    msg.className = "recv-msg" + (isError ? " error" : "");
    msg.textContent = text || "";
  }

  /* 这块是「改完即生效」：勾「启用」/取消、删除端口都立刻落盘，接收服务就地重启，
     不用再点一次保存。地址和端口改完离开输入框也会自动提交。 */
  async function saveReceivers(hint) {
    const listeners = collectReceivers();
    if (!listeners.length) {
      setRecvMsg("请至少保留一个接收端口。", true);
      return false;
    }
    setRecvMsg(hint || "正在应用…");
    try {
      const res = await api("/api/config", { method: "PUT", body: { syslog: { listeners: listeners } } });
      recvDirty = false;
      setRecvMsg((res.messages || []).join(" ") || "接收配置已生效。");
      loadStatus();
      return true;
    } catch (err) {
      // 失败时保留输入内容，方便就地改；不清空也不回滚界面
      setRecvMsg(err.message, true);
      return false;
    }
  }

  if ($("#recv-rows")) {
    $("#recv-rows").addEventListener("input", () => { recvDirty = true; });
    $("#recv-rows").addEventListener("change", (event) => {
      // 地址/端口改完（失焦）立即提交
      if (event.target.closest(".recv-ip") || event.target.closest(".recv-port")) {
        recvDirty = true;
        saveReceivers();
      }
    });
    $("#recv-rows").addEventListener("click", (event) => {
      const toggle = event.target.closest("[data-recv-toggle]");
      if (toggle) {
        const row = toggle.closest(".recv-row");
        const on = row.dataset.on !== "1";
        // 先就地把按钮/绿条翻过来，再去落盘；失败时下面的提示会报错
        row.dataset.on = on ? "1" : "0";
        row.classList.toggle("on", on);
        toggle.textContent = on ? "停用" : "启用";
        recvDirty = true;
        saveReceivers(on ? "正在启用…" : "正在停用…");
        return;
      }
      const btn = event.target.closest("[data-recv-del]");
      if (!btn) return;
      const rows = collectReceivers();
      if (rows.length <= 1) {
        setRecvMsg("至少要保留一个接收端口。", true);
        return;
      }
      recvRows = rows;
      recvRows.splice(Number(btn.dataset.recvDel), 1);
      recvDirty = true;
      renderReceivers();
      saveReceivers("正在删除…");
    });
  }

  if ($("#recv-add")) {
    $("#recv-add").addEventListener("click", () => {
      recvRows = collectReceivers();
      // 新增的行先不启用：填好地址端口，点「启用」即刻生效
      recvRows.push({ bind_ip: "0.0.0.0", port: 514, enabled: false });
      recvDirty = true;
      renderReceivers();
      setRecvMsg("填好地址和端口后，点「启用」即刻生效。");
      const last = $$(".recv-row", $("#recv-rows")).pop();
      if (last) {
        const port = last.querySelector(".recv-port");
        if (port) { port.focus(); port.select(); }
      }
    });
  }

  /* 「二级域名 TOP 20」和当日曲线都是要扫整张表的统计，原来跟着状态轮询一起刷
     （5 秒一遍）。现在状态轮询本身 15 秒一轮，这里再各自限成最多 1 分钟一次；
     刚进页面时强制刷一次，保证打开就能看到。 */
  const DASHBOARD_EXTRA_MS = 60000;
  let dashboardExtraAt = 0;

  function refreshDashboardExtras(force) {
    const now = Date.now();
    if (!force && now - dashboardExtraAt < DASHBOARD_EXTRA_MS) return;
    dashboardExtraAt = now;
    renderTopDomains();
    refreshDailyChart();
  }

  async function renderTopDomains() {
    let items = [];
    try {
      const res = await api("/api/filters/options");
      items = res.top_domains || [];
    } catch (err) {
      return;
    }
    const box = $("#top-domain-bars");
    if (!box) return;

    const max = Math.max(1, ...items.map((item) => item.cnt));
    box.innerHTML = items
      .map((item, index) => {
        const percent = Math.max(2, Math.round((item.cnt / max) * 100));
        return (
          "<div class='bar-row' title='最近访问：" + escapeHtml(item.last_time || "-") + "'>" +
          "<div class='bar-rank'>" + (index + 1) + "</div>" +
          "<div class='bar-label mono'>" + escapeHtml(item.domain) + "</div>" +
          "<div class='bar-track'><div class='bar-fill' style='width:" + percent + "%'></div></div>" +
          "<div class='bar-value'>" + fmtNumber(item.cnt) + "</div>" +
          "</div>"
        );
      })
      .join("");

    $("#top-domain-empty").classList.toggle("hidden", items.length > 0);
    box.classList.toggle("hidden", items.length === 0);
  }

  /* -------------------------------------------------- 每日趋势折线图 */
  let lastDailyFetch = 0;
  let lastDailyItems = null;

  function refreshDailyChart(force) {
    const now = Date.now();
    if (!force && now - lastDailyFetch < 60000) return;
    lastDailyFetch = now;
    renderDailyChart();
  }

  async function renderDailyChart() {
    const box = $("#daily-chart");
    if (!box) return;
    const days = Number(($("#daily-range") && $("#daily-range").value) || 14);

    let items = [];
    try {
      const res = await api("/api/stats/daily?days=" + days);
      items = res.items || [];
    } catch (err) {
      box.innerHTML = "<div class='empty'>加载失败：" + escapeHtml(err.message) + "</div>";
      return;
    }
    lastDailyItems = items;
    drawDailyChart();

    const total = items.reduce((sum, item) => sum + item.count, 0);
    const peak = items.reduce((best, item) => (item.count > best.count ? item : best), items[0] || { count: 0, date: "-" });
    $("#daily-summary").textContent =
      "合计 " + fmtNumber(total) + " 条　最高 " + fmtNumber(peak.count) + " 条（" + (peak.date || "-") + "）";
  }

  /* 折线图按容器实际宽度 1:1 绘制。viewBox 若固定成 760×220 再铺满整卡，
     图形会被整体放大到两倍多（线变粗、字变大），所以这里用真实像素宽当坐标系。
     窗口尺寸变化只重画，不重新请求接口。 */
  function drawDailyChart() {
    const box = $("#daily-chart");
    if (!box || !lastDailyItems) return;
    box.innerHTML = buildLineChart(lastDailyItems, box.clientWidth);
  }

  let chartResizeTimer = 0;
  window.addEventListener("resize", () => {
    if (state.page !== "dashboard" || !lastDailyItems) return;
    clearTimeout(chartResizeTimer);
    chartResizeTimer = setTimeout(drawDailyChart, 180);
  });

  function niceCeil(value) {
    if (value <= 5) return 5;
    const power = Math.pow(10, Math.floor(Math.log10(value)));
    for (const step of [1, 2, 2.5, 5, 10]) {
      const candidate = step * power;
      if (candidate >= value) return candidate;
    }
    return 10 * power;
  }

  function buildLineChart(items, containerWidth) {
    if (!items.length) {
      return (
        "<div class='chart-empty'>" +
        "<svg viewBox='0 0 24 24' aria-hidden='true'>" +
        "<path d='M4 19V5'/><path d='M4 19h16'/><path d='M7.6 15.2l3.3-3.8 2.8 2.3 3.7-5.3'/>" +
        "</svg>" +
        "<span>这段时间还没有非法访问记录</span>" +
        "</div>"
      );
    }

    /* 坐标系按容器实际宽度 1:1 展开（高度固定 240）。
       若沿用固定的 760×220 坐标系再铺满整卡，图形会被整体放大两倍多：线变粗、字变大。 */
    const W = Math.max(560, Math.round(containerWidth || 760));
    const H = 240;
    const padL = 54;
    const padR = 18;
    const padT = 18;
    const padB = 34;
    const innerW = W - padL - padR;
    const innerH = H - padT - padB;

    const yMax = niceCeil(Math.max(1, ...items.map((item) => item.count)));
    const stepX = items.length > 1 ? innerW / (items.length - 1) : 0;
    const px = (index) => padL + index * stepX;
    const py = (value) => padT + innerH - (value / yMax) * innerH;

    const parts = [];
    parts.push(
      "<svg viewBox='0 0 " + W + " " + H + "' class='line-chart' preserveAspectRatio='xMidYMid meet'>" +
        "<defs><linearGradient id='dailyAreaFill' x1='0' y1='0' x2='0' y2='1'>" +
        "<stop offset='0%' stop-color='#2563eb' stop-opacity='.22'/>" +
        "<stop offset='100%' stop-color='#2563eb' stop-opacity='0'/>" +
        "</linearGradient></defs>"
    );

    // 横向网格线与 y 轴刻度
    const gridCount = 4;
    for (let i = 0; i <= gridCount; i += 1) {
      const value = (yMax / gridCount) * i;
      const y = py(value);
      parts.push(
        "<line x1='" + padL + "' y1='" + y + "' x2='" + (padL + innerW) + "' y2='" + y +
          "' class='grid' />"
      );
      parts.push(
        "<text x='" + (padL - 8) + "' y='" + (y + 4) + "' class='axis-label' text-anchor='end'>" +
          fmtNumber(Math.round(value)) + "</text>"
      );
    }

    const points = items.map((item, index) => px(index) + "," + py(item.count)).join(" ");
    const area =
      padL + "," + (padT + innerH) + " " + points + " " + (padL + innerW) + "," + (padT + innerH);

    parts.push("<polygon points='" + area + "' class='area' />");
    parts.push("<polyline points='" + points + "' class='line' />");

    // 点 + 悬浮提示
    items.forEach((item, index) => {
      parts.push(
        "<circle cx='" + px(index) + "' cy='" + py(item.count) + "' r='3.5' class='dot'>" +
          "<title>" + escapeHtml(item.date) + "：" + fmtNumber(item.count) + " 条</title></circle>"
      );
    });

    // x 轴日期标签：按可用宽度决定密度（约每 88px 一个），避免宽屏只标零星几个
    const maxLabels = Math.max(4, Math.floor(innerW / 88));
    const labelStep = Math.max(1, Math.ceil(items.length / maxLabels));
    items.forEach((item, index) => {
      if (index % labelStep !== 0 && index !== items.length - 1) return;
      parts.push(
        "<text x='" + px(index) + "' y='" + (H - 10) + "' class='axis-label' text-anchor='middle'>" +
          escapeHtml(item.date.slice(5)) + "</text>"
      );
    });

    parts.push("</svg>");
    return parts.join("");
  }

  if ($("#daily-range")) {
    $("#daily-range").addEventListener("change", () => renderDailyChart());
  }

  async function loadFilterOptions() {
    try {
      const res = await api("/api/filters/options");
      fillDatalist("#ip-options", res.ips || []);
      fillDatalist("#mac-options", res.macs || []);
      fillDatalist("#user-options", res.users || []);
      fillDatalist("#fw-options", res.firewalls || []);
    } catch (err) {
      /* 忽略 */
    }
  }

  function fillDatalist(selector, values) {
    const list = $(selector);
    if (!list) return;
    list.innerHTML = values.map((value) => "<option value='" + escapeHtml(value) + "'></option>").join("");
  }

  /* ------------------------------------------------------------ 分页器 */
  function renderPager(container, data, onGoto) {
    const totalPages = Math.max(1, Math.ceil(data.total / data.page_size));
    const page = data.page;
    container.innerHTML =
      "<span>共 " + fmtNumber(data.total) + " 条，第 " + page + " / " + totalPages + " 页</span>" +
      "<button class='btn btn-sm' data-goto='1' " + (page <= 1 ? "disabled" : "") + ">首页</button>" +
      "<button class='btn btn-sm' data-goto='" + (page - 1) + "' " + (page <= 1 ? "disabled" : "") + ">上一页</button>" +
      "<button class='btn btn-sm' data-goto='" + (page + 1) + "' " + (page >= totalPages ? "disabled" : "") + ">下一页</button>" +
      "<button class='btn btn-sm' data-goto='" + totalPages + "' " + (page >= totalPages ? "disabled" : "") + ">末页</button>";
    $$("button[data-goto]", container).forEach((button) => {
      button.addEventListener("click", () => onGoto(Number(button.dataset.goto)));
    });
  }

  /* ---------------------------------------------------------- 用户汇总 */
  /* 统计口径是「当天」：整表聚合在现场要几十秒，页面的默认范围就是今天。
     日期框默认填今天（留空时后端也按今天兜底），让人一眼看出统计范围。 */
  function todayText() {
    const now = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    return now.getFullYear() + "-" + pad(now.getMonth() + 1) + "-" + pad(now.getDate());
  }

  /* 用户汇总：数据在内存里实时更新，停在第 1 页时每 5 秒拉一次新数据。
     翻到第 2 页以后不自动刷，否则正在看的行会被挤走。 */
  let ovRefreshTimer = null;
  let ovLoading = false;
  /* 上一轮渲染的内容快照：静默刷新时数据没变就整块跳过，避免表格每 5 秒重画一次 */
  let ovSignature = "";

  function stopOverviewRefresh() {
    if (ovRefreshTimer) {
      clearInterval(ovRefreshTimer);
      ovRefreshTimer = null;
    }
  }

  function startOverviewRefresh() {
    stopOverviewRefresh();
    ovRefreshTimer = setInterval(() => {
      if (state.ov.page !== 1) return;
      if (document.hidden || ovLoading) return;
      loadOverview(true);
    }, 5000);
  }

  // 明细只保留当天，统计日期写死为今天，不再让用户选范围
  function fillOverviewDatesToday() {
    const el = $("#ov-day");
    if (el) el.value = "当天 " + todayText();
  }

  // 访问明细同理：数据只有当天，日期框只做展示
  function fillRecordsDatesToday() {
    const el = $("#rc-day");
    if (el) el.value = "当天 " + todayText();
  }

  function ovFilters() {
    return {
      user_name: $("#ov-user").value.trim(),
      src_ip: $("#ov-ip").value.trim(),
      src_mac: $("#ov-mac").value.trim(),
      domain: $("#ov-domain").value.trim(),
    };
  }

  async function loadOverview(silent) {
    if (ovLoading) return;
    ovLoading = true;
    const params = Object.assign({}, ovFilters(), {
      page: state.ov.page,
      page_size: state.ov.page_size,
    });
    let data;
    try {
      const res = await api("/api/overview" + buildQuery(params));
      data = res.data;
    } catch (err) {
      if (!silent) showAlert(err.message, "error");
      return;
    } finally {
      ovLoading = false;
    }

    const tbody = $("#overview-table tbody");
    const signature = JSON.stringify(data);
    if (silent && signature === ovSignature) return;
    ovSignature = signature;
    tbody.innerHTML = data.items
      .map((item) => {
        const listHtml = (values, unit) => {
          const shown = values.slice(0, 3);
          if (!shown.length) return "<span class='muted'>-</span>";
          return (
            "<div class='mac-list'>" +
            shown.map((value) => "<span class='mono'>" + escapeHtml(value) + "</span>").join("") +
            (values.length > shown.length
              ? "<span class='mac-more'>还有 " + (values.length - shown.length) + " 个 " + unit + "…</span>"
              : "") +
            "</div>"
          );
        };
        const user = item.user_name || "";
        const userHtml = user
          ? "<strong>" + escapeHtml(user) + "</strong>"
          : "<span class='muted'>（未带用户名）</span>";
        const detailHtml = user
          ? "<button class='btn-link' data-detail-user='" + escapeHtml(user) + "'>查看明细</button>"
          : "<span class='muted'>-</span>";
        return (
          "<tr>" +
          "<td class='mono'>" + userHtml + "</td>" +
          "<td class='nowrap'>" + (item.name ? escapeHtml(item.name) : "<span class='muted'>-</span>") + "</td>" +
          "<td>" + listHtml(item.ips || [], "IP") + "</td>" +
          "<td>" + listHtml(item.macs || [], "MAC") + "</td>" +
          "<td class='num'><strong>" + fmtNumber(item.illegal_count) + "</strong></td>" +
          "<td class='num'>" + fmtNumber(item.domain_count) + "</td>" +
          "<td class='mono'>" + escapeHtml(item.last_time || "-") + "</td>" +
          "<td class='mono'>" + escapeHtml(item.first_time || "-") + "</td>" +
          "<td class='num'>" + detailHtml + "</td>" +
          "</tr>"
        );
      })
      .join("");

    $("#ov-empty").classList.toggle("hidden", data.items.length > 0);
    $("#overview-table").classList.toggle("hidden", data.items.length === 0);
    $("#ov-count").textContent = "共 " + fmtNumber(data.total) + " 个用户";
    renderPager($("#ov-pager"), data, (page) => {
      state.ov.page = page;
      loadOverview();
    });

    $$("[data-detail-user]", tbody).forEach((button) => {
      button.addEventListener("click", () => showUserDetail(button.dataset.detailUser));
    });
  }

  async function showUserDetail(user) {
    state.rc.page = 1;
    $("#rc-user").value = user;
    $("#rc-ip").value = "";
    $("#rc-mac").value = "";
    $("#rc-domain").value = "";
    $("#rc-firewall").value = "";
    $("#rc-title").textContent = "用户 " + user + " 的非法访问明细";
    go("records");
  }

  $("#ov-search").addEventListener("click", () => {
    state.ov.page = 1;
    loadOverview();
  });
  $("#ov-reset").addEventListener("click", () => {
    ["#ov-user", "#ov-ip", "#ov-mac", "#ov-domain"].forEach((sel) => ($(sel).value = ""));
    fillOverviewDatesToday();
    state.ov.page = 1;
    loadOverview();
  });
  $("#ov-export").addEventListener("click", () => {
    window.location = "/api/export.csv" + buildQuery(ovFilters());
  });

  /* ---------------------------------------------------------- 访问明细 */
  function rcFilters() {
    return {
      user_name: $("#rc-user").value.trim(),
      src_ip: $("#rc-ip").value.trim(),
      src_mac: $("#rc-mac").value.trim(),
      domain: $("#rc-domain").value.trim(),
      firewall: $("#rc-firewall").value.trim(),
    };
  }

  async function loadRecords() {
    fillRecordsDatesToday();
    const params = Object.assign({}, rcFilters(), {
      page: state.rc.page,
      page_size: state.rc.page_size,
    });
    let data;
    try {
      const res = await api("/api/records" + buildQuery(params));
      data = res.data;
    } catch (err) {
      showAlert(err.message, "error");
      return;
    }
    state.lastRecords = data.items;

    const tbody = $("#records-table tbody");
    tbody.innerHTML = data.items
      .map((item, index) => {
        return (
          "<tr>" +
          "<td class='mono'>" + escapeHtml(item.visit_time || "-") + "</td>" +
          "<td class='mono'>" + escapeHtml(item.user_name || "-") + "</td>" +
          "<td>" + escapeHtml(item.name || "-") + "</td>" +
          "<td class='mono'>" + escapeHtml(item.src_ip) + "</td>" +
          "<td class='mono'>" + escapeHtml(item.src_mac || "-") + "</td>" +
          "<td>" + escapeHtml(item.firewall || "-") + "</td>" +
          "<td class='mono'>" + escapeHtml(item.domain) + "</td>" +
          "<td>" + escapeHtml(item.application || "-") + "</td>" +
          "<td>" + escapeHtml(item.action || "-") + "</td>" +
          "<td><span class='badge " + (item.report_mode === "whitelist" ? "white" : "black") + "'>" +
          escapeHtml(item.matched_rule || (item.report_mode === "whitelist" ? "不在白名单" : "-")) +
          "</span></td>" +
          "<td>" + escapeHtml(item.url_category || "-") + "</td>" +
          "<td class='num'>" +
          "<button class='btn-link' data-row='" + index + "'>详细</button>" +
          "<button class='btn-link' data-raw-id='" + item.id + "'>原始日志</button>" +
          "</td>" +
          "</tr>"
        );
      })
      .join("");

    $("#rc-empty").classList.toggle("hidden", data.items.length > 0);
    $("#records-table").classList.toggle("hidden", data.items.length === 0);
    $("#rc-count").textContent = "共 " + fmtNumber(data.total) + " 条";
    renderPager($("#rc-pager"), data, (page) => {
      state.rc.page = page;
      loadRecords();
    });

    $$("[data-row]", tbody).forEach((button) => {
      button.addEventListener("click", () => showRecordDetail(state.lastRecords[Number(button.dataset.row)]));
    });
    $$("[data-raw-id]", tbody).forEach((button) => {
      button.addEventListener("click", () => showRecordRaw(Number(button.dataset.rawId)));
    });
  }

  async function showRecordRaw(recordId) {
    let record;
    try {
      const res = await api("/api/records/" + recordId + "/raw");
      record = res.record;
    } catch (err) {
      alert(err.message);
      return;
    }
    const rows = [
      ["访问时间", record.visit_time],
      ["源 IP", record.src_ip],
      ["源 MAC", record.src_mac],
      ["来源防火墙", record.syslog_host || record.sender_ip],
      ["域名", record.domain],
      ["URL 原值", record.url],
      ["命中规则", record.matched_rule || (record.report_mode === "whitelist" ? "不在白名单中" : "-")],
      ["接收时间", record.received_time],
    ];
    const body =
      "<table class='kv'>" +
      rows
        .map(
          ([key, value]) =>
            "<tr><th>" + escapeHtml(key) + "</th><td class='mono'>" + escapeHtml(value || "-") + "</td></tr>"
        )
        .join("") +
      "</table>" +
      "<div class='card-title' style='margin-top:14px'>服务端收到的原始 URL 日志</div>" +
      (record.raw
        ? "<pre class='raw-pre'>" + escapeHtml(record.raw) + "</pre>"
        : "<div class='empty'>这条记录没有保存原始日志（可能是早期版本写入的）</div>") +
      "<div style='margin-top:12px'><button class='btn btn-sm' id='copy-raw-btn'>复制原始日志</button></div>";

    $("#modal-title").textContent = "原始 URL 日志";
    $("#modal-body").innerHTML = body;
    $("#modal").classList.remove("hidden");

    const copyButton = $("#copy-raw-btn");
    if (copyButton) {
      copyButton.addEventListener("click", () => {
        const text = record.raw || "";
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(
            () => {
              copyButton.textContent = "已复制";
              setTimeout(() => (copyButton.textContent = "复制原始日志"), 1500);
            },
            () => window.prompt("请手动复制：", text)
          );
        } else {
          window.prompt("请手动复制：", text);
        }
      });
    }
  }

  function showRecordDetail(item) {
    if (!item) return;
    const rows = [
      ["访问时间", item.visit_time],
      ["源 IP", item.src_ip],
      ["源 MAC", item.src_mac],
      ["来源防火墙", item.firewall],
      ["域名", item.domain],
      ["原始 URL", item.url],
      ["应用", item.application],
      ["协议", item.protocol],
      ["防火墙动作", item.action],
      ["URL 分类", item.url_category],
      ["策略名", item.policy_name],
      ["用户", item.user_name],
      ["目的 IP / 端口", (item.dst_ip || "") + (item.dst_port ? ":" + item.dst_port : "")],
      ["命中规则", item.matched_rule || (item.report_mode === "whitelist" ? "不在白名单中" : "-")],
      ["判定模式", item.report_mode === "whitelist" ? "白名单模式" : "黑名单模式"],
      ["接收时间", item.received_time],
      ["日志来源（防火墙）", item.syslog_host],
    ];
    $("#modal-title").textContent = "非法访问详情";
    $("#modal-body").innerHTML =
      "<table class='kv'>" +
      rows
        .map(([key, value]) => "<tr><th>" + escapeHtml(key) + "</th><td class='mono'>" + escapeHtml(value || "-") + "</td></tr>")
        .join("") +
      "</table>";
    $("#modal").classList.remove("hidden");
  }

  $("#modal-close").addEventListener("click", () => $("#modal").classList.add("hidden"));
  $("#modal").addEventListener("click", (event) => {
    if (event.target.id === "modal") $("#modal").classList.add("hidden");
  });

  $("#rc-search").addEventListener("click", () => {
    state.rc.page = 1;
    loadRecords();
  });
  $("#rc-reset").addEventListener("click", () => {
    ["#rc-user", "#rc-ip", "#rc-mac", "#rc-domain", "#rc-firewall"].forEach(
      (sel) => ($(sel).value = "")
    );
    $("#rc-title").textContent = "非法访问明细";
    state.rc.page = 1;
    loadRecords();
  });
  $("#rc-export").addEventListener("click", () => {
    window.location = "/api/export.csv" + buildQuery(rcFilters());
  });

  /* ---------------------------------------------------------- 实时日志 */
  if ($("#logs-user")) {
    $("#logs-user").addEventListener("input", () => loadRecentLogs());
  }
  function startLogsRefresh() {
    loadRecentLogs();
    stopLogsRefresh();
    if ($("#logs-auto").checked) {
      const tickLogs = async () => {
        state.logsTimer = null;
        if (state.page === "logs" && !document.hidden) {
          try {
            await loadRecentLogs();
          } catch (err) {
            /* 单次失败不影响下一轮 */
          }
        }
        if (state.page === "logs" && !$("#app-view").classList.contains("hidden")) {
          state.logsTimer = setTimeout(tickLogs, 5000);
        }
      };
      state.logsTimer = setTimeout(tickLogs, 5000);
    }
  }

  function stopLogsRefresh() {
    if (state.logsTimer) {
      clearTimeout(state.logsTimer);
      state.logsTimer = null;
    }
  }

  async function loadRecentLogs() {
    let items = [];
    let meta = {};
    try {
      const res = await api("/api/logs/recent?limit=60");
      items = res.items || [];
      meta = res || {};
    } catch (err) {
      showAlert(err.message, "error");
      return;
    }
    /* 用户过滤在前端做：实时日志最多 60 条，不必再向后端要多一个查询参数 */
    const userFilter = (($("#logs-user") && $("#logs-user").value) || "").trim().toLowerCase();
    if (userFilter) {
      items = items.filter((item) => {
        const name = (item.user_name || (item.fields && item.fields.user_name) || "").toLowerCase();
        return name.indexOf(userFilter) >= 0;
      });
    }
    state.lastLogs = items;

    const tbody = $("#logs-table tbody");
    tbody.innerHTML = items
      .map((item, index) => {
        let cls = "badge off";
        if (item.result === "非法") cls = "badge black";
        else if (item.result === "合法") cls = "badge white";
        const userName = item.user_name || (item.fields && item.fields.user_name) || "-";
        return (
          "<tr>" +
          "<td class='mono'>" + escapeHtml(item.time) + "</td>" +
          "<td class='mono'>" + escapeHtml(item.visit_time || "-") + "</td>" +
          "<td class='mono'>" + escapeHtml(userName) + "</td>" +
          "<td class='nowrap'>" + (item.name ? escapeHtml(item.name) : "<span class='muted'>-</span>") + "</td>" +
          "<td class='mono'>" + escapeHtml(item.src_ip) + "</td>" +
          "<td class='mono'>" + escapeHtml(item.src_mac) + "</td>" +
          "<td>" + escapeHtml(item.firewall || item.sender || "-") + "</td>" +
          "<td class='mono'>" + escapeHtml(item.domain) + "</td>" +
          "<td><span class='" + cls + "'>" + escapeHtml(item.result || "-") + "</span></td>" +
          "<td class='muted small'>" + escapeHtml(item.detail || "") + "</td>" +
          "<td class='num'><button class='btn-link' data-log='" + index + "'>原始报文</button></td>" +
          "</tr>"
        );
      })
      .join("");

    $("#logs-empty").classList.toggle("hidden", items.length > 0);
    $("#logs-table").classList.toggle("hidden", items.length === 0);
    if (!items.length) {
      /* 空列表有两种原因：真没流量，或者端口在收但处理线程停了在丢包。
         后者不说清楚，只能像以前那样靠人去抓包才发现（2026-10-22）。 */
      const empty = $("#logs-empty");
      if (meta.receiver_running && meta.worker_running === false) {
        empty.textContent = "接收端口在监听，但日志处理线程已停止，日志正在被丢弃。"
          + "系统会自动尝试拉起；若持续出现，请到「运行状态」点「重启接收」。";
      } else if (meta.worker_stalled) {
        empty.textContent = "日志处理线程已 " + Math.round(meta.worker_stall_seconds || 0) +
          " 秒没有动静（队列积压 " + (meta.worker_queue || 0) + " 条），可能在等数据库锁，请稍后刷新。";
      } else if (!meta.receiver_running) {
        empty.textContent = "日志接收端口没有在运行，请到「运行状态」里启用端口。";
      } else {
        empty.textContent = "还没有收到任何日志。请确认防火墙的 syslog 目标地址和端口是否正确。";
      }
    }

    $$("[data-log]", tbody).forEach((button) => {
      button.addEventListener("click", () => showLogRaw(state.lastLogs[Number(button.dataset.log)]));
    });
  }

  function showLogRaw(item) {
    if (!item) return;
    const f = item.fields || {};
    const rows = [
      ["接收时间", item.time],
      ["来源防火墙", item.firewall],
      ["发送方 IP", item.sender],
      ["访问时间", item.visit_time],
      ["判定结果", item.result],
      ["说明", item.detail],
      ["源 IP", item.src_ip],
      ["源 MAC", item.src_mac],
      ["域名", item.domain],
      ["URL 原值", f.url],
      ["应用 / 协议", (f.application || "") + " / " + (f.protocol || "")],
      ["防火墙动作", f.action],
      ["URL 分类", f.url_category],
      ["策略名", f.policy_name],
      ["用户", f.user_name],
      ["目的 IP:端口", (f.dst_ip || "") + (f.dst_port ? ":" + f.dst_port : "")],
    ];
    $("#modal-title").textContent = "日志详情";
    $("#modal-body").innerHTML =
      "<table class='kv'>" +
      rows
        .map(
          ([key, value]) =>
            "<tr><th>" + escapeHtml(key) + "</th><td class='mono'>" + escapeHtml(value || "-") + "</td></tr>"
        )
        .join("") +
      "</table>" +
      "<div class='card-title' style='margin-top:14px'>收到的原始报文</div>" +
      "<pre class='raw-pre'>" + escapeHtml(item.raw || "(空)") + "</pre>";
    $("#modal").classList.remove("hidden");
  }

  $("#logs-refresh").addEventListener("click", loadRecentLogs);
  $("#logs-auto").addEventListener("change", () => {
    if (state.page === "logs") startLogsRefresh();
  });

  $("#parse-btn").addEventListener("click", async () => {
    const raw = $("#parse-input").value;
    const msg = $("#parse-msg");
    const table = $("#parse-result");
    msg.style.color = "";
    msg.textContent = "";
    table.innerHTML = "";
    if (!raw.trim()) {
      msg.textContent = "请先把日志内容粘贴进来。";
      return;
    }
    let record;
    try {
      const res = await api("/api/parse/preview", { method: "POST", body: { raw: raw } });
      record = res.record;
    } catch (err) {
      msg.textContent = err.message;
      msg.style.color = "#dc2626";
      return;
    }
    if (record.domain) {
      msg.textContent = "解析成功，识别到域名：" + record.domain;
      msg.style.color = "#16a34a";
    } else {
      msg.textContent = "没能识别出域名。请看下面“URL 原值”：如果是空的，说明这行里没有 URL(1093)=... 字段，多半不是 URL 过滤日志。";
      msg.style.color = "#dc2626";
    }
    const rows = [
      ["域名", record.domain],
      ["URL 原值", record.url],
      ["源 IP", record.src_ip],
      ["源 MAC", record.src_mac],
      ["应用", record.application],
      ["协议", record.protocol],
      ["防火墙动作", record.action],
      ["URL 分类", record.url_category],
      ["策略名", record.policy_name],
      ["用户", record.user_name],
      ["访问时间", record.visit_time],
      ["日志来源（防火墙）", record.syslog_host],
    ];
    table.innerHTML = rows
      .map(
        ([key, value]) =>
          "<tr><th>" + escapeHtml(key) + "</th><td class='mono'>" + escapeHtml(value || "-") + "</td></tr>"
      )
      .join("");
  });

  /* ---------------------------------------------------------- 黑白名单 */
  async function loadRules() {
    try {
      const [blackRes, whiteRes] = await Promise.all([
        api("/api/rules?list_type=black"),
        api("/api/rules?list_type=white"),
      ]);
      renderRules("black", blackRes.items || []);
      renderRules("white", whiteRes.items || []);
      $$("input[name='mode']").forEach((radio) => {
        radio.checked = radio.value === state.mode;
      });
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  function renderRules(listType, items) {
    const tbody = $("#" + listType + "-table tbody");
    tbody.innerHTML = items
      .map(
        (rule) =>
          "<tr>" +
          "<td class='pick'><input type='checkbox' class='rule-pick' value='" + rule.id + "' /></td>" +
          "<td class='mono'>" + escapeHtml(rule.pattern) +
            (rule.match_type === "root"
              ? " <span class='badge root' title='按根域名匹配：命中自身与所有子域'>根域名</span>"
              : "") + "</td>" +
          "<td>" + escapeHtml(rule.remark || "-") + "</td>" +
          "<td><span class='badge " + (rule.enabled ? "on" : "off") + "'>" + (rule.enabled ? "启用" : "停用") + "</span></td>" +
          "<td class='num'>" +
          "<button class='btn-link' data-toggle='" + rule.id + "' data-list='" + listType + "' data-enabled='" + rule.enabled + "'>" +
          (rule.enabled ? "停用" : "启用") + "</button>" +
          "<button class='btn-link danger' data-delete='" + rule.id + "' data-list='" + listType + "'>删除</button>" +
          "</td></tr>"
      )
      .join("");
    $("#" + listType + "-empty").classList.toggle("hidden", items.length > 0);
    $("#" + listType + "-table").classList.toggle("hidden", items.length === 0);
    $("#" + listType + "-count").textContent = items.length + " 条";

    $$("[data-toggle]", tbody).forEach((button) => {
      button.addEventListener("click", async () => {
        try {
          await api("/api/rules/" + button.dataset.toggle, {
            method: "PUT",
            body: { enabled: button.dataset.enabled !== "1" },
          });
          loadRules();
          loadStatus();
        } catch (err) {
          alert(err.message);
        }
      });
    });
    $$("[data-delete]", tbody).forEach((button) => {
      button.addEventListener("click", async () => {
        if (!confirm("确定删除这条规则吗？")) return;
        try {
          await api("/api/rules/" + button.dataset.delete, { method: "DELETE" });
          loadRules();
        } catch (err) {
          alert(err.message);
        }
      });
    });

    wireRuleSelection(listType);
  }

  function wireRuleSelection(listType) {
    const table = document.getElementById(listType + "-table");
    const checkAll = document.getElementById(listType + "-check-all");
    if (!table) return;

    const boxes = () => Array.from(table.querySelectorAll("input.rule-pick"));
    const sync = () => {
      if (!checkAll) return;
      const list = boxes();
      const checked = list.filter((box) => box.checked).length;
      checkAll.checked = list.length > 0 && checked === list.length;
      checkAll.indeterminate = checked > 0 && checked < list.length;
    };

    if (checkAll) {
      checkAll.checked = false;
      checkAll.indeterminate = false;
      checkAll.onchange = () => {
        boxes().forEach((box) => {
          box.checked = checkAll.checked;
        });
        sync();
      };
    }
    boxes().forEach((box) => {
      box.onchange = sync;
    });
  }

  async function deleteSelectedRules(listType) {
    const table = document.getElementById(listType + "-table");
    if (!table) return;
    const ids = Array.from(table.querySelectorAll("input.rule-pick:checked")).map((box) =>
      Number(box.value)
    );
    if (!ids.length) {
      alert("请先勾选要删除的规则。");
      return;
    }
    if (!confirm("确定删除选中的 " + ids.length + " 条规则吗？删除后立即生效，且不可恢复。")) return;
    try {
      await api("/api/rules/batch-delete", { method: "POST", body: { ids: ids } });
      loadRules();
      loadStatus();
    } catch (err) {
      alert(err.message);
    }
  }

  $("#black-delete-selected").addEventListener("click", () => deleteSelectedRules("black"));
  $("#white-delete-selected").addEventListener("click", () => deleteSelectedRules("white"));

  async function addRule(listType) {
    const pattern = $("#" + listType + "-pattern").value.trim();
    const remark = $("#" + listType + "-remark").value.trim();
    if (!pattern) {
      alert("请填写规则内容");
      return;
    }
    try {
      await api("/api/rules", { method: "POST", body: { list_type: listType, pattern: pattern, remark: remark } });
      $("#" + listType + "-pattern").value = "";
      $("#" + listType + "-remark").value = "";
      loadRules();
      loadStatus();
    } catch (err) {
      alert(err.message);
    }
  }

  $("#black-add").addEventListener("click", () => addRule("black"));
  $("#white-add").addEventListener("click", () => addRule("white"));

  $("#black-bulk-toggle").addEventListener("click", () => $("#black-bulk").classList.toggle("hidden"));
  $("#white-bulk-toggle").addEventListener("click", () => $("#white-bulk").classList.toggle("hidden"));

  async function bulkImport(listType) {
    const text = $("#" + listType + "-bulk-text").value;
    if (!text.trim()) {
      alert("请填写要导入的规则");
      return;
    }
    try {
      const res = await api("/api/rules/bulk", { method: "POST", body: { list_type: listType, text: text } });
      alert("导入完成：新增 " + res.added + " 条，跳过 " + res.skipped + " 条。");
      $("#" + listType + "-bulk-text").value = "";
      loadRules();
      loadStatus();
    } catch (err) {
      alert(err.message);
    }
  }

  $("#black-bulk-import").addEventListener("click", () => bulkImport("black"));
  $("#white-bulk-import").addEventListener("click", () => bulkImport("white"));

  $$("input[name='mode']").forEach((radio) => {
    radio.addEventListener("change", async () => {
      const mode = radio.value;
      const label = mode === "blacklist" ? "黑名单模式" : "白名单模式";
      const tip =
        mode === "blacklist"
          ? "切换到黑名单模式后，只有命中黑名单的域名会被记录为非法。"
          : "切换到白名单模式后，不在白名单中的域名都会被记录为非法，请先确认白名单内容！";
      if (!confirm("确定切换到「" + label + "」吗？\n\n" + tip)) {
        loadRules();
        return;
      }
      try {
        await api("/api/config", { method: "PUT", body: { mode: mode } });
        state.mode = mode;
        loadRules();
        loadStatus();
      } catch (err) {
        alert(err.message);
        loadRules();
      }
    });
  });

  /* ---------------------------------------------------------- 跳过名单 */
  const SKIP_TYPE_LABEL = {
    ip: "单个 IP", mac: "单个 MAC", cidr: "IP 网段", user: "用户名", user_domain: "姓名 + 域名",
  };

  /* 姓名 + 域名这条才有时效，其他类型一直按永久处理 */
  function skipExpiryHtml(entry) {
    const expiresAt = Number(entry.expires_at || 0);
    if (!expiresAt) return "<span class='muted'>永久</span>";
    if (entry.expired) return "<span class='muted'>" + escapeHtml(fmtTime(expiresAt)) + "</span>";
    const left = Math.max(0, expiresAt - Math.floor(Date.now() / 1000));
    const hours = Math.floor(left / 3600);
    const minutes = Math.floor((left % 3600) / 60);
    const remain = hours >= 24
      ? Math.floor(hours / 24) + " 天" + (hours % 24 ? " " + (hours % 24) + " 小时" : "")
      : hours + " 小时" + (minutes ? " " + minutes + " 分" : "");
    return escapeHtml(fmtTime(expiresAt)) +
      "<br><span class='muted small'>剩 " + remain + "</span>";
  }

  function syncSkipInputs() {
    const isPair = $("#skip-type").value === "user_domain";
    $("#skip-pair").classList.toggle("hidden", !isPair);
    $("#skip-value").classList.toggle("hidden", isPair);
    $("#skip-bulk-text").placeholder = isPair
      ? "每行一条，格式：姓名,域名（如 张三,hide.me）"
      : "每行一条，类型按上面的下拉选择";
  }

  function syncSkipHours() {
    const forever = $("#skip-permanent").checked;
    $("#skip-hours").disabled = forever;
    if (forever) $("#skip-hours").value = "";
  }

  async function loadSkip() {
    let items = [];
    try {
      const res = await api("/api/skip");
      items = res.items || [];
    } catch (err) {
      showAlert(err.message, "error");
      return;
    }
    const tbody = $("#skip-table tbody");
    tbody.innerHTML = items
      .map((entry) => {
        const content = entry.entry_type === "user_domain"
          ? escapeHtml(entry.user_name || "") +
            " <span class='muted'>→</span> " + escapeHtml(entry.domain || "")
          : escapeHtml(entry.value);
        const state = entry.expired
          ? "<span class='badge off'>已过期</span>"
          : "<span class='badge " + (entry.enabled ? "on" : "off") + "'>" +
            (entry.enabled ? "启用" : "停用") + "</span>";
        return "<tr>" +
          "<td><span class='badge " + entry.entry_type + "'>" +
          escapeHtml(SKIP_TYPE_LABEL[entry.entry_type] || entry.entry_type) + "</span></td>" +
          "<td class='mono'>" + content + "</td>" +
          "<td>" + escapeHtml(entry.remark || "-") + "</td>" +
          "<td>" + skipExpiryHtml(entry) + "</td>" +
          "<td>" + state + "</td>" +
          "<td class='num'>" +
          "<button class='btn-link' data-toggle='" + entry.id + "' data-enabled='" + entry.enabled + "'>" +
          (entry.enabled ? "停用" : "启用") + "</button>" +
          "<button class='btn-link danger' data-delete='" + entry.id + "'>删除</button>" +
          "</td></tr>";
      })
      .join("");
    $("#skip-empty").classList.toggle("hidden", items.length > 0);
    $("#skip-table").classList.toggle("hidden", items.length === 0);
    $("#skip-count").textContent = items.length + " 条";

    $$("[data-toggle]", tbody).forEach((button) => {
      button.addEventListener("click", async () => {
        try {
          await api("/api/skip/" + button.dataset.toggle, {
            method: "PUT",
            body: { enabled: button.dataset.enabled !== "1" },
          });
          loadSkip();
          loadStatus();
        } catch (err) {
          alert(err.message);
        }
      });
    });
    $$("[data-delete]", tbody).forEach((button) => {
      button.addEventListener("click", async () => {
        if (!confirm("确定删除这条跳过名单吗？")) return;
        try {
          await api("/api/skip/" + button.dataset.delete, { method: "DELETE" });
          loadSkip();
          loadStatus();
        } catch (err) {
          alert(err.message);
        }
      });
    });
  }

  $("#skip-type").addEventListener("change", syncSkipInputs);
  $("#skip-permanent").addEventListener("change", syncSkipHours);
  syncSkipInputs();
  syncSkipHours();

  $("#skip-add").addEventListener("click", async () => {
    const entryType = $("#skip-type").value;
    const remark = $("#skip-remark").value.trim();
    const body = { entry_type: entryType, remark: remark };
    if (entryType === "user_domain") {
      const user = $("#skip-name").value.trim();
      const domain = $("#skip-domain").value.trim();
      if (!user || !domain) {
        alert("请填写姓名和域名");
        return;
      }
      body.user_name = user;
      body.domain = domain;
      if (!$("#skip-permanent").checked) {
        const hours = Number($("#skip-hours").value || 0);
        if (!hours || hours <= 0) {
          alert("请填写生效小时数，或勾选「永久有效」");
          return;
        }
        body.hours = hours;
      }
    } else {
      const value = $("#skip-value").value.trim();
      if (!value) {
        alert("请填写内容");
        return;
      }
      body.value = value;
    }
    try {
      await api("/api/skip", { method: "POST", body: body });
      $("#skip-value").value = "";
      $("#skip-name").value = "";
      $("#skip-domain").value = "";
      $("#skip-remark").value = "";
      loadSkip();
      loadStatus();
    } catch (err) {
      alert(err.message);
    }
  });

  $("#skip-bulk-toggle").addEventListener("click", () => $("#skip-bulk").classList.toggle("hidden"));
  $("#skip-bulk-import").addEventListener("click", async () => {
    const text = $("#skip-bulk-text").value;
    if (!text.trim()) {
      alert("请填写要导入的条目");
      return;
    }
    try {
      const entryType = $("#skip-type").value;
      const body = { entry_type: entryType, text: text };
      if (entryType === "user_domain" && !$("#skip-permanent").checked) {
        body.hours = Number($("#skip-hours").value || 0);
      }
      const res = await api("/api/skip/bulk", { method: "POST", body: body });
      alert("导入完成：新增 " + res.added + " 条，跳过 " + res.skipped + " 条。");
      $("#skip-bulk-text").value = "";
      loadSkip();
      loadStatus();
    } catch (err) {
      alert(err.message);
    }
  });

  /* ---------------------------------------------------------- 域名分析 */
  /* 域名库是后端累计的（明细只留当天，域名要长期记得），这里只管筛选、
     多选批量操作和 AI 分析。AI 标签直接生效；风险等级只是建议，得人工点一下。 */
  const DM_RISK_TEXT = { low: "低风险", mid: "中风险", high: "高风险" };
  const dmState = {
    page: 1, size: 50, rows: [], picked: new Set(), busy: false,
    tagsLoaded: false, aiConfigured: false,
  };

  function dmSelected() {
    return Array.from(dmState.picked);
  }

  function dmSetProgress(text, isError) {
    const box = $("#dm-progress");
    if (!box) return;
    box.textContent = text || "";
    box.className = "muted small" + (isError ? " dm-err" : "");
  }

  function dmFilters() {
    const value = (selector) => ($(selector) ? $(selector).value : "");
    return {
      q: ($("#dm-q") ? $("#dm-q").value.trim() : ""),
      tag: value("#dm-tag"),
      risk: value("#dm-risk"),
      state: value("#dm-state"),
    };
  }

  function dmTagHtml(tags) {
    if (!tags || !tags.length) return "<span class='muted small'>-</span>";
    return tags.map((tag) => "<span class='dm-tag'>" + escapeHtml(tag) + "</span>").join("");
  }

  function dmRiskHtml(row) {
    const manual = row.risk_level || "";
    const auto = row.ai_level || "";
    const level = manual || auto;
    if (!level) return "<span class='muted small'>未定级</span>";
    const badge = "<span class='badge risk-" + escapeHtml(level) + "'>" +
      escapeHtml(DM_RISK_TEXT[level] || level) + "</span>";
    // 没人工定级时用 AI 建议顶上，标个小「AI」标明来源
    return manual ? badge : badge + "<span class='dm-ai-src'>AI</span>";
  }

  /* AI 分析出的「这个网站是做什么的」一句话说明，单独一列（域名信息）展示；
     太长时 CSS 折两行，悬停 title 看全文。 */
  function dmInfoHtml(row) {
    const note = String(row.ai_note || "").trim();
    if (!note) return "<span class='muted small'>-</span>";
    return "<div class='dm-info' title='" + escapeHtml(note) + "'>" +
      escapeHtml(note) + "</div>";
  }

  function dmAiHtml(row) {
    const level = row.ai_level || "";
    if (!level) return "<span class='muted small'>-</span>";
    return "<span class='badge risk-" + escapeHtml(level) + "'>" +
      escapeHtml(DM_RISK_TEXT[level] || level) + "</span>";
  }

  function dmSyncPicked() {
    const count = dmState.picked.size;
    const bar = $("#dm-bulk-bar");
    const label = $("#dm-picked-count");
    if (label) label.textContent = String(count);
    if (bar) bar.classList.toggle("hidden", count === 0);
    const all = $("#dm-check-all");
    if (all) {
      const rows = dmState.rows || [];
      all.checked = rows.length > 0 && rows.every((row) => dmState.picked.has(row.root_domain));
      all.indeterminate = count > 0 && !all.checked;
    }
  }

  function renderDomains() {
    const body = $("#dm-table tbody");
    const empty = $("#dm-empty");
    if (!body) return;
    const rows = dmState.rows || [];
    body.innerHTML = rows.map((row) => {
      const root = row.root_domain || "";
      const picked = dmState.picked.has(root);
      const whiteBadge = row.whitelisted
        ? "<span class='badge white'>已加白</span>"
        : "";
      const busy = dmState.busy ? " disabled" : "";
      const action = row.whitelisted
        ? "<button class='btn btn-sm' disabled>已加白</button>"
        : "<button class='btn btn-sm' data-act='dm-white' data-root='" + escapeHtml(root) +
          "'" + busy + ">加白</button>";
      return "<tr>" +
        "<td class='pick'><input type='checkbox' data-root='" + escapeHtml(root) + "'" +
          (picked ? " checked" : "") + " /></td>" +
        "<td><span class='mono'>" + escapeHtml(root) + "</span> " + whiteBadge + "</td>" +
        "<td>" + dmTagHtml(row.tags) + "</td>" +
        "<td>" + dmInfoHtml(row) + "</td>" +
        "<td>" + dmAiHtml(row) + "</td>" +
        "<td>" + dmRiskHtml(row) + "</td>" +
        "<td class='num nowrap'>" + action +
          " <button class='btn btn-sm' data-act='dm-analyze' data-root='" + escapeHtml(root) +
          "'" + busy + ">" + (row.ai_ts ? "重分析" : "分析") + "</button></td>" +
        "</tr>";
    }).join("");
    if (empty) {
      const filtered = Object.keys(dmFilters()).some((key) => dmFilters()[key]);
      if (rows.length) {
        empty.classList.add("hidden");
      } else {
        empty.textContent = filtered
          ? "没有匹配的域名，换个筛选条件试试。"
          : "域名库还是空的：等有访问日志进来后会自动累计。";
        empty.classList.remove("hidden");
      }
    }
    dmSyncPicked();
  }

  async function dmLoadTags() {
    const select = $("#dm-tag");
    if (!select) return;
    try {
      const res = await api("/api/domains/tags");
      const current = select.value;
      const options = ["<option value=''>全部标签</option>"];
      (res.items || []).forEach((item) => {
        options.push("<option value='" + escapeHtml(item.tag) + "'>" +
          escapeHtml(item.tag) + "（" + fmtNumber(item.count) + "）</option>");
      });
      select.innerHTML = options.join("");
      // 之前选中的标签还在就保留；被清空了就回到「全部标签」
      if (current && Array.from(select.options).some((opt) => opt.value === current)) {
        select.value = current;
      }
    } catch (err) {
      /* 标签下拉加载失败不影响主列表；下次进页面再试 */
      dmState.tagsLoaded = false;
    }
  }

  /* 域名库卡片铺满可视区：高度写 --dm-fit-h 交给 style.css。
     .app 是 min-height:100vh、高度跟着内容长，纯 CSS 定不住这一页。 */
  function fitDomainsPage() {
    const sec = $("#page-domains");
    if (!sec || sec.classList.contains("hidden")) return;
    if (window.matchMedia("(max-width: 900px)").matches) {
      sec.style.removeProperty("--dm-fit-h");
      return;
    }
    const main = $(".main");
    const padB = main ? parseFloat(getComputedStyle(main).paddingBottom) || 0 : 0;
    const top = sec.getBoundingClientRect().top + window.pageYOffset;
    const avail = window.pageYOffset + window.innerHeight - top - padB;
    sec.style.setProperty("--dm-fit-h", Math.max(320, Math.round(avail)) + "px");
  }

  async function loadDomains(page) {
    if (!$("#page-domains")) return;
    if (page) dmState.page = page;
    if (!dmState.tagsLoaded) {
      dmState.tagsLoaded = true;
      dmLoadTags();
    }
    const params = Object.assign(dmFilters(), { page: dmState.page, page_size: dmState.size });
    try {
      const res = await api("/api/domains" + buildQuery(params));
      dmState.rows = res.items || [];
      // 翻页后把不在本页的勾选清掉，免得“选中了看不见的行”批量操作误伤
      const visible = new Set(dmState.rows.map((row) => row.root_domain));
      Array.from(dmState.picked).forEach((root) => {
        if (!visible.has(root)) dmState.picked.delete(root);
      });
      const summary = res.summary || {};
      const box = $("#dm-summary");
      if (box) {
        box.textContent = "共 " + fmtNumber(summary.total) + " 个域名 · 已分析 " +
          fmtNumber(summary.labeled) + " · 待确认建议 " + fmtNumber(summary.suggested) +
          " · 低 " + fmtNumber(summary.low) + " / 中 " + fmtNumber(summary.mid) +
          " / 高 " + fmtNumber(summary.high) + " · 未定级 " + fmtNumber(summary.unrated);
      }
      renderDomains();
      const pager = $("#dm-pager");
      if (pager) {
        pager.innerHTML = "";
        if ((res.total || 0) > (res.page_size || dmState.size)) {
          renderPager(pager, res, (next) => loadDomains(next));
        }
      }
      const auto = res.auto_analyze || {};
      const autoBox = $("#dm-auto-status");
      if (autoBox) {
        const last = auto.last || {};
        if (auto.running) {
          autoBox.textContent = "今天的自动分析正在后台跑（" +
            fmtNumber(last.total) + " 个），页面可以继续操作。";
        } else if (last.ts) {
          autoBox.textContent = "上次自动分析（" + (last.reason || "定时") + "）：未分析 " +
            fmtNumber(last.total) + " 个，成功 " + fmtNumber(last.analyzed) +
            "，失败 " + fmtNumber(last.failed) +
            (last.error ? "（" + last.error + "）" : "") +
            " · " + new Date(last.ts * 1000).toLocaleString();
        } else {
          autoBox.textContent = "";
        }
      }
      dmState.aiConfigured = !!res.ai_configured;
      if (!res.ai_configured && !dmState.busy && !$("#dm-progress").textContent) {
        dmSetProgress("还没配置 AI 接口：去「系统管理 → AI 域名分析」填 Key，否则只能人工打标。", true);
      } else if (res.ai_configured && !dmState.busy &&
                 /还没配置 AI 接口/.test($("#dm-progress").textContent)) {
        dmSetProgress("");
      }
      fitDomainsPage();
    } catch (err) {
      showAlert("域名库加载失败：" + err.message, "error");
    }
  }

  async function dmWhitelist(roots) {
    if (dmState.busy) {
      showAlert("AI 分析还在跑，等结束再改", "warn");
      return;
    }
    const list = roots || dmSelected();
    if (!list.length) {
      showAlert("先勾选要加白的域名", "warn");
      return;
    }
    if (!confirm("把选中的 " + list.length + " 个根域名加入白名单？\n\n" +
        "按「根域名」匹配：覆盖它自己和所有子域，不会误命中 notexample.com 这种。")) {
      return;
    }
    try {
      const res = await api("/api/domains/whitelist", {
        method: "POST", body: { domains: list },
      });
      showAlert("加白完成：新增 " + res.added + " 条" +
        (res.hidden ? "，" + res.hidden + " 个已从域名库隐藏（撤销加白后标签和等级仍在）" : "") +
        (res.skipped ? "，跳过 " + res.skipped + " 条（已存在）" : ""), "ok");
      dmState.picked.clear();
      loadDomains();
      if (typeof loadRules === "function") loadRules();
    } catch (err) {
      showAlert("加白失败：" + err.message, "error");
    }
  }

  async function dmSetRisk(level) {
    if (dmState.busy) {
      showAlert("AI 分析还在跑，等结束再改", "warn");
      return;
    }
    const list = dmSelected();
    if (!list.length) {
      showAlert("先勾选域名", "warn");
      return;
    }
    const label = level ? DM_RISK_TEXT[level] : "清除等级";
    try {
      const res = await api("/api/domains/risk", {
        method: "POST", body: { domains: list, level: level },
      });
      showAlert(label + "：已更新 " + res.changed + " 个域名", "ok");
      loadDomains();
    } catch (err) {
      showAlert("操作失败：" + err.message, "error");
    }
  }

  function dmExport() {
    // 导出当前筛选下的全部域名（服务端不分页），浏览器直接下载
    window.location.href = "/api/domains/export.csv" + buildQuery(dmFilters());
  }

  async function dmAddTags() {
    if (dmState.busy) {
      showAlert("AI 分析还在跑，等结束再改", "warn");
      return;
    }
    const list = dmSelected();
    if (!list.length) {
      showAlert("先勾选要加标签的域名", "warn");
      return;
    }
    const text = window.prompt(
      "给选中的 " + list.length + " 个域名追加标签（多个用逗号分隔，最多 5 个）：", "");
    if (text === null) return;
    const tags = text.split(/[,，、\s]+/).map((item) => item.trim())
      .filter(Boolean).slice(0, 5);
    if (!tags.length) {
      showAlert("标签不能为空", "warn");
      return;
    }
    try {
      const res = await api("/api/domains/tags", {
        method: "POST", body: { domains: list, tags: tags, mode: "append" },
      });
      showAlert("已给 " + res.changed + " 个域名追加标签：" + tags.join("、"), "ok");
      dmLoadTags();
      loadDomains();
    } catch (err) {
      showAlert("加标签失败：" + err.message, "error");
    }
  }

  async function dmAnalyze(roots, label) {
    if (dmState.busy) {
      showAlert("上一轮分析还没跑完，稍等一下", "warn");
      return;
    }
    const list = (roots || []).filter(Boolean);
    if (!list.length) {
      showAlert("先勾选要分析的域名", "warn");
      return;
    }
    if (!confirm("调用 AI 分析 " + list.length + " 个域名？\n标签会直接写入，风险等级只是建议。")) {
      return;
    }
    dmState.busy = true;
    let done = 0;
    let failed = 0;
    let lastError = "";
    /* 每批 10 个：服务端已关掉模型思考，单批 600 tokens 内就能返回。 */
    const chunks = [];
    for (let index = 0; index < list.length; index += 10) {
      chunks.push(list.slice(index, index + 10));
    }
    try {
      for (let index = 0; index < chunks.length; index += 1) {
        const chunk = chunks[index];
        dmSetProgress((label || "AI 分析") + "：第 " + (index + 1) + " / " + chunks.length +
          " 批（" + chunk.length + " 个）…");
        try {
          const res = await api("/api/domains/analyze", {
            method: "POST", body: { domains: chunk },
          });
          done += res.analyzed || 0;
          if (res.failed) failed += res.failed;
          else if (res.error) failed += chunk.length;
          if (res.error) lastError = res.error;
          else if (!res.analyzed && (res.errors || []).length) lastError = res.errors[0];
        } catch (err) {
          /* 单批失败不能中断整轮：前面批次已经写进库了，后面也还有机会成功 */
          failed += chunk.length;
          lastError = err.message || String(err);
        }
      }
      dmSetProgress("分析完成：成功 " + done + " 个" + (failed ? "，失败 " + failed + " 个" : ""));
      if (done) {
        showAlert("AI 分析完成，成功 " + done + " 个" + (failed ? "，失败 " + failed + " 个" : ""),
          failed ? "warn" : "ok");
      } else {
        showAlert("AI 没有返回可用的分析结果" + (lastError ? "：" + lastError : "，可稍后重试"),
          "error");
      }
      dmState.picked.clear();
      dmLoadTags();
      loadDomains();
    } catch (err) {
      dmSetProgress("分析失败：" + err.message, true);
      showAlert("分析失败：" + err.message, "error");
    } finally {
      dmState.busy = false;
    }
  }

  /* 分析所有域名：不分页地收集「未打标且未加白」的域名，再交给 dmAnalyze
     按批跑。域名库最多 2 万条，200 条一页地取，进度实时显示。 */
  async function dmAnalyzeAll() {
    if (dmState.busy) return;
    try {
      const first = await api("/api/domains" + buildQuery({
        state: "unlabeled", page: 1, page_size: 200,
      }));
      const total = first.total || 0;
      if (!total) {
        showAlert("没有待分析的域名（都打过标签，或者在白名单里）", "info");
        return;
      }
      const rows = (first.items || []).slice();
      const pages = Math.min(100, Math.ceil(total / 200));
      for (let page = 2; page <= pages && rows.length < 20000; page += 1) {
        dmSetProgress("正在收集待分析域名：" + rows.length + " / " + total + "…");
        const res = await api("/api/domains" + buildQuery({
          state: "unlabeled", page, page_size: 200,
        }));
        rows.push(...(res.items || []));
      }
      const roots = rows
        .filter((row) => !row.whitelisted)
        .map((row) => row.root_domain);
      if (!roots.length) {
        dmSetProgress("");
        showAlert("没有待分析的域名（都打过标签，或者在白名单里）", "info");
        return;
      }
      await dmAnalyze(roots, "分析所有域名");
    } catch (err) {
      dmSetProgress("收集待分析域名失败：" + err.message, true);
      showAlert("收集待分析域名失败：" + err.message, "error");
    }
  }

  async function dmAnalyzeTop() {
    if (dmState.busy) return;
    try {
      const res = await api("/api/domains" + buildQuery({
        state: "unlabeled", page: 1, page_size: 100,
      }));
      const roots = (res.items || [])
        .filter((row) => !row.whitelisted)
        .map((row) => row.root_domain);
      if (!roots.length) {
        showAlert("没有待分析的域名（都打过标签，或者在白名单里）", "info");
        return;
      }
      await dmAnalyze(roots, "分析待打标域名");
    } catch (err) {
      showAlert("取待分析域名失败：" + err.message, "error");
    }
  }

  (function bindDomains() {
    const page = $("#page-domains");
    if (!page) return;
    $("#dm-search").addEventListener("click", () => loadDomains(1));
    $("#dm-reset").addEventListener("click", () => {
      ["#dm-q", "#dm-tag", "#dm-risk", "#dm-state"].forEach((selector) => {
        if ($(selector)) $(selector).value = "";
      });
      dmState.picked.clear();
      loadDomains(1);
    });
    $("#dm-q").addEventListener("keydown", (event) => {
      if (event.key === "Enter") loadDomains(1);
    });
    // 下拉改完立即查询，不用再点「查询」
    ["#dm-tag", "#dm-risk", "#dm-state"].forEach((selector) => {
      const el = $(selector);
      if (el) el.addEventListener("change", () => loadDomains(1));
    });
    let dmFitTimer = 0;
    window.addEventListener("resize", () => {
      clearTimeout(dmFitTimer);
      dmFitTimer = setTimeout(fitDomainsPage, 120);
    });
    $("#dm-check-all").addEventListener("change", (event) => {
      const checked = event.target.checked;
      (dmState.rows || []).forEach((row) => {
        if (checked) dmState.picked.add(row.root_domain);
        else dmState.picked.delete(row.root_domain);
      });
      renderDomains();
    });
    $("#dm-table tbody").addEventListener("change", (event) => {
      const box = event.target.closest("input[data-root]");
      if (!box) return;
      const root = box.getAttribute("data-root");
      if (box.checked) dmState.picked.add(root);
      else dmState.picked.delete(root);
      dmSyncPicked();
    });
    $("#dm-table tbody").addEventListener("click", (event) => {
      const button = event.target.closest("button[data-act]");
      if (!button) return;
      const root = button.getAttribute("data-root");
      if (button.getAttribute("data-act") === "dm-white") dmWhitelist([root]);
      if (button.getAttribute("data-act") === "dm-analyze") dmAnalyze([root], "重新分析");
    });
    $("#dm-analyze-all").addEventListener("click", dmAnalyzeAll);
    $("#dm-analyze-top").addEventListener("click", dmAnalyzeTop);
    $("#dm-analyze-picked").addEventListener("click", () => dmAnalyze(dmSelected(), "分析所选"));
    $("#dm-whitelist").addEventListener("click", () => dmWhitelist());
    $("#dm-add-tags").addEventListener("click", dmAddTags);
    $("#dm-export").addEventListener("click", dmExport);
    $("#dm-risk-low").addEventListener("click", () => dmSetRisk("low"));
    $("#dm-risk-mid").addEventListener("click", () => dmSetRisk("mid"));
    $("#dm-risk-high").addEventListener("click", () => dmSetRisk("high"));
    $("#dm-risk-clear").addEventListener("click", () => dmSetRisk(""));
  })();

  /* ---------------------------------------------------------- 系统管理（系统配置 + 数据管理 + 监控设置） */
  function loadManage() {
    loadConfig();
    loadAiSettings();
    loadDataPage();
    reloadReceivers();
  }

  /* ---------------------------------------------------------- AI 域名分析配置 */
  async function loadAiSettings() {
    if (!$("#ai-base-url")) return;
    try {
      const res = await api("/api/ai/settings");
      const data = res.settings || {};
      $("#ai-enabled").checked = !!data.enabled;
      if ($("#ai-auto-daily")) $("#ai-auto-daily").checked = data.auto_daily !== false;
      $("#ai-base-url").value = data.base_url || "";
      $("#ai-model").value = data.model || "";
      $("#ai-timeout").value = data.timeout || 60;
      $("#ai-batch").value = data.batch_size || 20;
      $("#ai-api-key").value = "";
      $("#ai-key-hint").textContent = data.key_set
        ? "已配置（" + (data.key_hint || "****") + "），留空保存表示不修改"
        : "未配置";
    } catch (err) {
      showAlert("AI 配置读取失败：" + err.message, "error");
    }
  }

  async function saveAiSettings() {
    const button = $("#ai-save");
    const message = $("#ai-msg");
    if (button) button.disabled = true;
    try {
      const body = {
        enabled: $("#ai-enabled").checked,
        auto_daily: $("#ai-auto-daily") ? $("#ai-auto-daily").checked : true,
        base_url: $("#ai-base-url").value.trim(),
        model: $("#ai-model").value.trim(),
        timeout: Number($("#ai-timeout").value) || 60,
        batch_size: Number($("#ai-batch").value) || 20,
      };
      const key = $("#ai-api-key").value.trim();
      if (key) body.api_key = key;
      const res = await api("/api/ai/settings", { method: "PUT", body: body });
      const saved = res.settings || {};
      $("#ai-api-key").value = "";
      $("#ai-key-hint").textContent = saved.key_set
        ? "已配置（" + (saved.key_hint || "****") + "），留空保存表示不修改"
        : "未配置";
      if (message) message.textContent = "已保存，" + new Date().toLocaleTimeString();
      showAlert("AI 配置已保存", "ok");
    } catch (err) {
      if (message) message.textContent = "保存失败：" + err.message;
      showAlert("保存失败：" + err.message, "error");
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function testAiSettings() {
    const button = $("#ai-test");
    const message = $("#ai-msg");
    if (button) {
      button.disabled = true;
      button.textContent = "测试中…";
    }
    if (message) message.textContent = "正在连接 AI 接口…";
    try {
      const body = {
        base_url: $("#ai-base-url").value.trim(),
        model: $("#ai-model").value.trim(),
        timeout: Number($("#ai-timeout").value) || 60,
      };
      const key = $("#ai-api-key").value.trim();
      if (key) body.api_key = key;
      const res = await api("/api/ai/test", { method: "POST", body: body });
      if (message) message.textContent = res.message || (res.ok ? "连接正常" : "连接失败");
      showAlert(res.message || "连接正常", res.ok ? "ok" : "error");
    } catch (err) {
      if (message) message.textContent = "连接失败：" + err.message;
      showAlert("连接失败：" + err.message, "error");
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = "测试连接";
      }
    }
  }

  if ($("#ai-save")) {
    $("#ai-save").addEventListener("click", saveAiSettings);
    $("#ai-test").addEventListener("click", testAiSettings);
  }

  if ($("#ai-clear-key")) {
    $("#ai-clear-key").addEventListener("click", async () => {
      if (!confirm("清空已保存的 API Key？清空后自动分析会停止，手动分析也不可用。")) return;
      try {
        await api("/api/ai/settings", { method: "PUT", body: { clear_key: true } });
        $("#ai-key-hint").textContent = "未配置";
        $("#ai-api-key").value = "";
        showAlert("API Key 已清空", "ok");
      } catch (err) {
        showAlert("清空失败：" + err.message, "error");
      }
    });
  }

  async function loadConfig() {
    try {
      const res = await api("/api/config");
      const config = res.config;
      $("#cfg-web-ip").value = config.web.bind_ip;
      $("#cfg-web-port").value = config.web.port;

      const https = (config.web && config.web.https) || {};
      $("#cfg-web-https").checked = !!https.enabled;
      $("#cfg-web-https-port").value = https.port || 8443;
      $("#cfg-web-cert").value = https.cert || "";
      $("#cfg-web-key").value = https.key || "";
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  $("#cfg-save").addEventListener("click", async () => {
    const msg = $("#cfg-msg");
    msg.textContent = "";
    try {
      const res = await api("/api/config", {
        method: "PUT",
        body: {
          web: {
            bind_ip: $("#cfg-web-ip").value.trim(),
            port: Number($("#cfg-web-port").value),
            https: {
              enabled: $("#cfg-web-https").checked,
              port: Number($("#cfg-web-https-port").value),
              cert: $("#cfg-web-cert").value.trim(),
              key: $("#cfg-web-key").value.trim(),
            },
          },
        },
      });
      msg.textContent = (res.messages || []).join(" ") || "配置已保存。";
      loadStatus();
      loadConfig();
    } catch (err) {
      msg.textContent = err.message;
    }
  });

  /* 生成自签证书：覆盖本机主机名和所有本机 IP，免去手写配置 */
  $("#cfg-web-cert-gen").addEventListener("click", async () => {
    const msg = $("#cfg-web-cert-msg");
    if (!confirm("将在证书文件所在目录生成（或复用）一张自签证书，覆盖本机主机名和所有本机 IP。继续？")) return;
    msg.textContent = "正在生成…";
    try {
      const res = await api("/api/web/cert", { method: "POST", body: {} });
      const info = res.cert || {};
      msg.textContent =
        (info.reason || "已生成") +
        "；有效期至 " +
        (info.not_after || "-") +
        "；覆盖：" +
        ((info.hosts || []).join("、") || "-");
      loadConfig();
    } catch (err) {
      msg.textContent = err.message;
    }
  });

  $("#pwd-save").addEventListener("click", async () => {
    const msg = $("#pwd-msg");
    msg.textContent = "";
    const oldPassword = $("#pwd-old").value;
    const newPassword = $("#pwd-new").value;
    const confirmPassword = $("#pwd-confirm").value;
    if (newPassword !== confirmPassword) {
      msg.textContent = "两次输入的新密码不一致。";
      return;
    }
    if (newPassword.length < 6) {
      msg.textContent = "新密码至少 6 位。";
      return;
    }
    try {
      await api("/api/auth/password", {
        method: "POST",
        body: { old_password: oldPassword, new_password: newPassword },
      });
      msg.textContent = "密码已修改，下次登录请使用新密码。";
      $("#pwd-old").value = $("#pwd-new").value = $("#pwd-confirm").value = "";
    } catch (err) {
      msg.textContent = err.message;
    }
  });

  /* ---------------------------------------------------------- 数据管理 */
  async function loadDataPage() {
    try {
      const res = await api("/api/status");
      $("#dt-illegal").textContent = fmtNumber(res.status.illegal_stored) + " 条";
      const dir = res.status.data_dir || "";
      $("#dt-path").textContent = dir
        ? dir + "\\audit.db（配置与汇总）、audit_today.db（当日冷备）、illegal\\（每日 CSV）"
        : "-";
    } catch (err) {
      /* 忽略 */
    }
    bindArchives();
    loadArchives();
    loadUrlReports();
  }

  /* 每日 00:00 归档出来的 CSV：列出来点一下就能下载，不用去服务端翻目录。
     默认只给最近 7 天（7 个文件），更早的按「每页 7 天」往前翻。 */
  const ARCHIVE_PAGE_SIZE = 7;

  async function loadArchives(page) {
    const body = $("#dt-arch-body");
    const empty = $("#dt-arch-empty");
    const pager = $("#dt-arch-pager");
    if (!body) return;
    const target = Math.max(1, Number(page) || 1);
    try {
      const res = await api("/api/data/archives" + buildQuery({
        page: target, page_size: ARCHIVE_PAGE_SIZE,
      }));
      if (res.dir) $("#dt-arch-dir").textContent = res.dir;
      const items = res.items || [];
      const range = $("#dt-arch-range");
      if (range) {
        range.textContent = items.length
          ? (res.day_from === res.day_to
              ? res.day_from
              : res.day_from + " ~ " + res.day_to) + "（共 " + fmtNumber(res.count) + " 个文件）"
          : "";
      }
      if (pager) {
        pager.innerHTML = "";
        if ((res.count || 0) > ARCHIVE_PAGE_SIZE) {
          renderPager(pager, {
            total: res.count || 0, page: res.page || target, page_size: res.page_size || ARCHIVE_PAGE_SIZE,
          }, (next) => loadArchives(next));
        }
      }
      if (!items.length) {
        body.innerHTML = "";
        if (empty) empty.classList.remove("hidden");
        return;
      }
      if (empty) empty.classList.add("hidden");
      body.innerHTML = items.map((item) => (
        "<tr>" +
          "<td class='nowrap'>" + escapeHtml(item.day || "") + "</td>" +
          "<td class='mono small'>" + escapeHtml(item.name || "") + "</td>" +
          "<td class='num'>" + fmtSize(item.size) + "</td>" +
          "<td class='nowrap small'>" + fmtTime(item.mtime) + "</td>" +
          "<td class='num'><button class='btn btn-sm' data-act='dt-arch-download' data-name='" +
            escapeHtml(item.name || "") + "'>下载</button></td>" +
        "</tr>"
      )).join("");
    } catch (err) {
      body.innerHTML = "";
      if (pager) pager.innerHTML = "";
      if (empty) {
        empty.textContent = "归档列表加载失败：" + err.message;
        empty.classList.remove("hidden");
      }
    }
  }

  function bindArchives() {
    const body = $("#dt-arch-body");
    if (!body || body.dataset.bound) return;
    body.dataset.bound = "1";
    body.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-act='dt-arch-download']");
      if (!button) return;
      const name = button.dataset.name || "";
      if (!name) return;
      window.location.href = "/api/data/archives/download?name=" + encodeURIComponent(name);
    });
    const refresh = $("#dt-arch-refresh");
    if (refresh) refresh.addEventListener("click", () => loadArchives());
  }

  bindArchives();

  /* URL 分析日志：每个归档日一份 PDF，跨天归档后由后端自动生成，前端只负责列出。 */
  const REPORT_PAGE_SIZE = 7;
  let reportPage = 1;

  async function loadUrlReports(page) {
    const body = $("#dt-report-body");
    const empty = $("#dt-report-empty");
    const range = $("#dt-report-range");
    const pager = $("#dt-report-pager");
    if (!body) return;
    const target = Math.max(1, Number(page) || 1);
    reportPage = target;
    try {
      const res = await api("/api/data/url-reports" + buildQuery({
        page: target, page_size: REPORT_PAGE_SIZE,
      }));
      const items = res.items || [];
      if (range) {
        range.textContent = items.length
          ? (res.day_from === res.day_to
              ? res.day_from
              : res.day_from + " ~ " + res.day_to) +
            "（共 " + fmtNumber(res.total || 0) + " 份）"
          : "";
      }
      if (pager) {
        pager.innerHTML = "";
        if ((res.total || 0) > REPORT_PAGE_SIZE) {
          renderPager(pager, {
            total: res.total || 0, page: res.page || target,
            page_size: res.page_size || REPORT_PAGE_SIZE,
          }, (next) => loadUrlReports(next));
        }
      }
      if (!items.length) {
        body.innerHTML = "";
        if (empty) empty.classList.remove("hidden");
        return;
      }
      if (empty) empty.classList.add("hidden");
      body.innerHTML = items.map((item) => {
        const href = "/api/data/url-report?day=" + encodeURIComponent(item.day || "");
        return "<tr>" +
          "<td class='nowrap'>" + escapeHtml(item.day || "") + "</td>" +
          "<td class='mono small'>" + escapeHtml(item.name || "") + "</td>" +
          "<td class='num'>" + (item.pdf
            ? fmtSize(item.pdf_size)
            : "<span class='muted'>尚未生成</span>") + "</td>" +
          "<td class='nowrap small'>" + (item.pdf ? fmtTime(item.pdf_mtime) : "—") + "</td>" +
          "<td class='num nowrap'><a class='btn btn-sm' href='" + href +
            "' target='_blank' rel='noopener'>查看 PDF</a> " +
            "<a class='btn btn-sm' href='" + href + "&download=1'>下载</a></td>" +
        "</tr>";
      }).join("");
    } catch (err) {
      body.innerHTML = "";
      if (empty) {
        empty.textContent = "URL 分析日志加载失败：" + err.message;
        empty.classList.remove("hidden");
      }
    }
  }

  async function generateRangeReport() {
    const start = ($("#dt-range-start") || {}).value || "";
    const end = ($("#dt-range-end") || {}).value || "";
    if (!start || !end) {
      showToast("请先选择开始和结束日期", "warn");
      return;
    }
    if (end < start) {
      showToast("结束日期不能早于开始日期", "warn");
      return;
    }
    const span = Math.round((new Date(end) - new Date(start)) / 86400000) + 1;
    if (span > 31) {
      showToast("时间段最多 31 天", "warn");
      return;
    }
    const button = $("#dt-range-generate");
    if (button) {
      button.disabled = true;
      button.textContent = "生成中…";
    }
    try {
      const response = await fetch("/api/data/url-report/range" + buildQuery({
        start: start, end: end,
      }), { credentials: "same-origin" });
      if (response.status === 401) {
        showLogin();
        throw new Error("未登录");
      }
      const contentType = response.headers.get("Content-Type") || "";
      if (!response.ok || contentType.indexOf("application/pdf") < 0) {
        let message = "请求失败（HTTP " + response.status + "）";
        try {
          const data = await response.json();
          if (data && data.error) message = data.error;
        } catch (err) { /* 非 JSON 响应，用默认提示 */ }
        throw new Error(message);
      }
      const blob = await response.blob();
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = "URL分析报告_" + start + "_" + end + ".pdf";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      showToast("时间段报告已生成，共 " + span + " 天", "ok");
    } catch (err) {
      showToast("生成时间段报告失败：" + err.message, "error");
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = "生成时间段报告";
      }
    }
  }

  (function bindUrlReports() {
    const refresh = $("#dt-report-refresh");
    if (refresh) refresh.addEventListener("click", () => loadUrlReports(reportPage));
    const rangeButton = $("#dt-range-generate");
    if (rangeButton) rangeButton.addEventListener("click", generateRangeReport);
  })();

  /* ------------------------------------------------------- 全局浮窗提示
     原先各页面把 <div class="alert"> 插在内容正上方，提示一出现就把整页顶下去一截，
     切页后还容易残留；现在统一改成悬在内容区上方的浮窗：5 秒后自己淡出，
     点右上角叉号可以立刻关掉。其它模块的 flash() 都转到这里 */
  const toastState = { box: null, timer: 0 };
  const TOAST_ICON = { ok: "✓", warn: "!", error: "×", info: "i" };

  function hideToast() {
    if (!toastState.box) return;
    clearTimeout(toastState.timer);
    toastState.box.classList.remove("show");
  }

  function showToast(text, kind) {
    if (!text) { hideToast(); return; }
    const tone = kind === "ok" || kind === "warn" || kind === "info" ? kind : "error";
    if (!toastState.box || !toastState.box.isConnected) {
      const fresh = document.createElement("div");
      fresh.className = "sys-toast";
      fresh.id = "sys-toast";
      fresh.setAttribute("role", "status");
      fresh.setAttribute("aria-live", "polite");
      fresh.addEventListener("click", (e) => {
        if (e.target.closest(".sys-toast-x")) hideToast();
      });
      document.body.appendChild(fresh);
      toastState.box = fresh;
    }
    const box = toastState.box;
    box.className = "sys-toast " + tone;
    box.innerHTML =
      "<span class='sys-toast-icon' aria-hidden='true'>" + TOAST_ICON[tone] + "</span>" +
      "<span class='sys-toast-text'>" + escapeHtml(text) + "</span>" +
      "<button type='button' class='sys-toast-x' aria-label='关闭' title='关闭'>×</button>";
    void box.offsetWidth;          // 连着弹两条时让淡入动画重新开始
    box.classList.add("show");
    clearTimeout(toastState.timer);
    toastState.timer = setTimeout(hideToast, 5000);
  }

  window.Toast = { show: showToast, hide: hideToast };

  /* -------------------------------------------------------------- 启动 */
  fillRemembered();
  checkAuth();
})();
