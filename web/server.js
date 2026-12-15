/* ==========================================================================
   服务器监控模块（网页端）
   页面：服务器已并进「设备列表」合并页（和网络设备同一张表，行由下面 hubCells 拼），
       原「服务器详情」并进设备详情
       （S.page 内部仍记 srv-list / srv-detail，只是渲染到合并后的那两页上）
       与合并页的接口：ServerMon.hubItems() 取清单、ServerMon.hubCells() 给各列的单元格
       （列由 monitor.js 按当前视图决定，服务器比网络设备多一列「磁盘利用率」），
       筛选 / 排序 / 分页都由 monitor.js 统一做
   数据：/api/servers、/api/servers/overview、/api/servers/<id>、/api/servers/<id>/series
   采集：PING 探在线（默认 5 秒一轮，连续超时判定离线）+ SSH 取 CPU / 内存（默认 30 秒一次）
   入口：app.js 的 go() 调用 ServerMon.enter(page)
   复用：弹窗、折线图、请求封装来自 monitor.js 暴露的 window.Monitor.util
   ========================================================================== */
(function () {
  "use strict";

  if (!window.Monitor || !window.Monitor.util) {
    console.warn("server.js 依赖 monitor.js 暴露的公共工具，请确认它已先加载");
    return;
  }
  const {
    esc, api, qs, num, kv, setText, setHtml, ago, copyText,
    fmtTs, fmtVal, fmtTicks, gbText, bytesText, statusBadge, levelBadge, metricCell, rowClass,
    hubKindBadge, groupBadge, agoLine,   // 合并表里两类设备共用的几个单元格
    lineChart, modalShell, openModal, closeModal, confirmModal,
    groupOptionsHtml, openGroupManager,
    showDetailPane, detailPane,   // 设备详情页里两块面板的切换（网络设备 / 服务器）
  } = window.Monitor.util;

  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.prototype.slice.call((r || document).querySelectorAll(s));

  const REFRESH_MS = 15000;   // 概览 / 列表页的自动刷新间隔
  const ST_TEXT = { online: "在线", offline: "离线", unknown: "未知" };

  /* --------- SSH 安装向导用的安装包与命令（Windows 服务器） --------- */
  const SSH_MSI = "OpenSSH-Win64-v10.0.0.0.msi";
  const SSH_INSTALL_CMD = "msiexec /i " + SSH_MSI + " /qn";
  const SSH_SERVICE_CMDS = [
    "Start-Service sshd",
    "Set-Service -Name sshd -StartupType Automatic",
    "New-NetFirewallRule -Name sshd -DisplayName 'OpenSSH Server (sshd)' -Enabled True " +
      "-Direction Inbound -Protocol TCP -Action Allow -LocalPort 22",
  ];
  const SSH_CMD_TEXT = {
    install: SSH_INSTALL_CMD,
    service: SSH_SERVICE_CMDS.join("\n"),
    all: [SSH_INSTALL_CMD].concat(SSH_SERVICE_CMDS).join("\n"),
  };

  const S = {
    page: "",
    items: [],
    counts: {},
    groupOptions: [],   // /api/groups?kind=server 的扁平清单
    detail: null,
    pendingId: "",
    series: null,
    seriesKey: "cpu",
    timer: null,
  };

  /* ======================= 小工具 ======================= */

  function flash(text, kind) {
    // 页面顶部那些消息条不再使用，清空后统一走全局浮窗
    $$("[id^='msg-srv-']").forEach((el) => { el.innerHTML = ""; });
    if (window.Toast) window.Toast.show(text, kind);
  }

  /** 服务器列表重新画完后，顺手让合并页重算第一行的统计（只重画，不再拉数据） */
  function refreshHub() {
    const m = window.Monitor;
    if (m && typeof m.hubRefresh === "function") m.hubRefresh();
  }

  function stopTimer() {
    if (S.timer) {
      clearTimeout(S.timer);
      S.timer = null;
    }
  }

  function scheduleRefresh(callback) {
    stopTimer();
    S.timer = setTimeout(() => {
      if (S.page.indexOf("srv-") === 0) callback();
    }, REFRESH_MS);
  }

  function statusText(st) {
    return ST_TEXT[st] || "未知";
  }

  /** 取服务器最近一次采样值（后端 values 形如 {cpu: {value, ts}}）。 */
  function valueOf(item, key) {
    const hit = ((item && item.values) || {})[key];
    if (hit === null || hit === undefined) return null;
    const value = hit.value === undefined ? hit : hit.value;
    const n = Number(value);
    return isFinite(n) ? n : null;
  }

  function pctCell(value) {
    if (value === null) return "<span class='muted'>--</span>";
    return esc(fmtVal(value)) + " <span class='muted small'>%</span>";
  }

  /** CPU / 内存单元格：迷你折线 + 当前值，与网络设备列表的「监控指标（24 小时趋势）」同一套样式。 */
  function trendCell(server, key) {
    const spark = ((server && server.spark) || {})[key];
    if (!spark || !(spark.values || []).length) {
      // 后端没带曲线（或这台还没采到数）时退回纯数值
      return pctCell(valueOf(server, key));
    }
    return metricCell(spark, { extra: "day srv", w: 132, h: 26 });
  }

  /** 内存容量文本：已使用 / 内存大小（GB）；采集脚本还没回报时返回空串。 */
  function memSizeText(server) {
    const total = Number(server && server.mem_total) || 0;
    if (total <= 0) return "";
    return gbText(server && server.mem_used) + "/" + gbText(total) + " GB";
  }

  /** 内存单元格：内存利用率迷你折线 + 折线下面一行「已使用/内存大小 GB」。 */
  function memCell(server) {
    const chart = trendCell(server, "mem");
    const size = memSizeText(server);
    if (!size) return chart;
    return chart + "<span class='mem-gb mono' title='" + esc("已使用内存 / 内存大小") + "'>" +
      esc(size) + "</span>";
  }

  /** 系统版本：采集脚本回报的 Win32_OperatingSystem.Caption。 */
  function osCell(server) {
    const text = ((server && server.os_version) || "").trim();
    if (!text) return "<span class='muted'>--</span>";
    return "<span class='os-cell small' title='" + esc(text) + "'>" + esc(text) + "</span>";
  }

  /** 运行时长：采集脚本回报的已运行时长（秒），按天/时/分/秒显示，排在 CPU 利用率之前。 */
  function uptimeCell(server) {
    const secs = Number(server && server.uptime_secs) || 0;
    if (secs <= 0) return "<span class='muted'>--</span>";
    const boot = ((server && server.boot_time) || "").trim();
    const tip = (boot ? "开机时间：" + boot : "") +
      (server.status === "offline" ? "（当前离线，显示的是最近一次采集值）" : "");
    const cls = "dur-cell mono" + (server.status === "offline" ? " muted" : "");
    return "<span class='" + cls + "'" + (tip ? " title='" + esc(tip) + "'" : "") + ">" +
      esc(fmtTicks(secs)) + "</span>";
  }

  function enabledBadge(item) {
    return item.enabled ? "" : "<span class='badge off'>已停用</span> ";
  }

  function scriptBadge(item) {
    if (!item.last_ok_ts) return "";
    return item.script_ready
      ? " <span class='badge on'>脚本就绪</span>"
      : " <span class='badge ip'>待下发</span>";
  }

  function lastCell(item) {
    if (!item.last_ts) return "<span class='muted'>--</span>";
    return esc(fmtTs(item.last_ts)) +
      "<div class='dev-sub'>" + esc(ago(item.last_ts)) + "</div>";
  }

  /** 转成本地时间字符串，供曲线接口的 start / end 参数使用。 */
  function localStamp(secondsAgo) {
    const d = new Date(Date.now() - Math.max(0, Number(secondsAgo) || 0) * 1000);
    const p = (x) => (x < 10 ? "0" + x : String(x));
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " +
      p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }

  function maxValue(points) {
    let max = 0;
    (points || []).forEach((p) => {
      const v = Number(p.value);
      if (isFinite(v) && v > max) max = v;
    });
    return Math.max(100, Math.ceil(max / 10) * 10);
  }

  function serverById(id) {
    return (S.items || []).filter((s) => String(s.id) === String(id))[0] || null;
  }

  /* ======================= 服务器列表 ======================= */

  /** 服务器的分组：优先用后端算好的两级路径，退回分组名 */
  function srvGroupOf(s) {
    return String((s && (s.group_path || s.group_name)) || "").trim();
  }

  /** 合并表（设备列表）里服务器行的各个单元格：列与顺序由 monitor.js 的 hubCols() 决定 */
  function hubCells(s) {
    const sub = String(s.os_version || "").trim();
    const util = (window.Monitor || {}).util || {};
    return {
      name: "<div class='dev-name'>" + esc(s.name || s.ip) + " " + hubKindBadge("server") + "</div>" +
        (sub ? "<div class='dev-sub' title='" + esc(sub) + "'>" + esc(sub) + "</div>" : ""),
      group: groupBadge(s),
      ip: esc(s.ip),
      status: enabledBadge(s) + statusBadge(s.status, s.active_alerts) + scriptBadge(s) + agoLine(s),
      // 运行时长：服务器是采集脚本回报的 UptimeSec
      uptime: typeof util.uptimeText === "function" ? util.uptimeText(s.uptime_secs) : "",
      cpu: trendCell(s, "cpu"),
      mem: memCell(s),
      // 磁盘：采集脚本回报的各分区，有几个盘就显示几行（利用率 + 已用 / 总容量）
      disks: typeof util.disksCell === "function" ? util.disksCell(s) : "",
      actions:
        "<button class='btn sm' data-act='srv-detail' data-id='" + esc(s.id) + "'>详情</button> " +
        "<button class='btn sm' data-act='srv-edit' data-id='" + esc(s.id) + "'>编辑</button> " +
        "<button class='btn sm' data-act='srv-poll' data-id='" + esc(s.id) + "'>采集</button> " +
        "<button class='btn sm danger' data-act='srv-del' data-id='" + esc(s.id) + "'>删除</button>",
    };
  }

  async function loadServerGroups() {
    try {
      const res = await api("/api/groups" + qs({ kind: "server" }));
      S.groupOptions = res.options || [];
    } catch (e) {
      // 分组拿不到不影响列表，退化成「全部分组」
      S.groupOptions = [];
    }
  }

  async function loadList() {
    flash("");
    try {
      // 分组清单和列表并行拉；过滤、排序统一由合并表在前端做，这里只拉全量清单
      const [res] = await Promise.all([
        api("/api/servers" + qs({ spark: 1 })),
        loadServerGroups(),
      ]);
      S.items = res.items || [];
      S.counts = res.counts || {};
      refreshHub();
      scheduleRefresh(() => { if (S.page === "srv-list") loadList(); });
    } catch (e) {
      flash(e.message);
    }
  }

  function csvCell(value) {
    const text = value === null || value === undefined ? "" : String(value);
    return '"' + text.replace(/"/g, '""') + '"';
  }

  function exportCsv() {
    if (!S.items.length) {
      flash("当前列表没有可导出的服务器");
      return;
    }
    const head = ["服务器名称", "分组", "IP 地址", "SSH 端口", "登录账号", "状态", "系统版本", "运行时长",
      "CPU(%)", "内存(%)", "脚本路径", "脚本就绪", "最近采集", "活动告警", "启用", "备注"];
    const lines = [head.join(",")];
    S.items.forEach((s) => {
      const cpu = valueOf(s, "cpu");
      const mem = valueOf(s, "mem");
      lines.push([
        csvCell(s.name), csvCell(srvGroupOf(s)), csvCell(s.ip), csvCell(num(s.ssh_port, 22)),
        csvCell(s.username),
        csvCell(s.status === "offline" ? "离线"
          : (Number(s.active_alerts) > 0 ? "告警中" : statusText(s.status))),
        csvCell(s.os_version || ""),
        csvCell(Number(s.uptime_secs) > 0 ? fmtTicks(s.uptime_secs) : ""),
        csvCell(cpu === null ? "" : cpu), csvCell(mem === null ? "" : mem),
        csvCell(s.script_path || ""), csvCell(s.script_ready ? "是" : "否"),
        csvCell(s.last_ts ? fmtTs(s.last_ts) : ""), csvCell(num(s.active_alerts, 0)),
        csvCell(s.enabled ? "是" : "否"), csvCell(s.remark || ""),
      ].join(","));
    });
    const blob = new Blob(["\ufeff" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "servers-" + localStamp(0).slice(0, 10) + ".csv";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    flash("已导出 " + S.items.length + " 台服务器", "ok");
  }

  /* ======================= 服务器概览 ======================= */

  async function loadOverview() {
    flash("");
    try {
      const results = await Promise.all([
        api("/api/servers/overview"),
        api("/api/servers" + qs({ spark: 1 })),
      ]);
      const overview = results[0];
      S.counts = overview.counts || {};
      S.items = (results[1] || {}).items || [];
      renderOverview(overview);
      scheduleRefresh(() => { if (S.page === "srv-overview") loadOverview(); });
    } catch (e) {
      flash(e.message);
    }
  }

  function renderOverview(data) {
    const counts = data.counts || {};
    const alerts = data.alerts || {};
    const levels = alerts.levels || {};

    setText("#sv-online", num(counts.online, 0));
    setText("#sv-offline", num(counts.offline, 0));
    setText("#sv-alerts", num(counts.alerting, 0));
    setText("#sv-total-foot", "共 " + num(counts.total, 0) + " 台 · 已启用 " +
      num(counts.enabled, 0) + " 台 · 未知 " + num(counts.unknown, 0) + " 台");
    setText("#sv-alert-foot", "今日触发 " + num(alerts.total, 0) + " 条 · 严重 " +
      num(levels["严重"], 0) + " · 警告 " + num(levels["警告"], 0));

    // 平均值只统计已取到数的服务器，避免刚添加还没采集的把均值拉偏
    const cpus = S.items.map((s) => valueOf(s, "cpu")).filter((v) => v !== null);
    const mems = S.items.map((s) => valueOf(s, "mem")).filter((v) => v !== null);
    const avg = (list) => (list.length
      ? (list.reduce((sum, v) => sum + v, 0) / list.length).toFixed(1) + " %"
      : "--");
    setText("#sv-cpu", avg(cpus));
    setText("#sv-mem", avg(mems));
    setText("#sv-cpu-foot", "已采集 " + cpus.length + " / " + num(counts.total, 0) + " 台");
    setText("#sv-mem-foot", "已采集 " + mems.length + " / " + num(counts.total, 0) + " 台");

    renderChannel(data.monitor || {});
    renderOverviewServers();
    renderAlerts(alerts);
  }

  function renderChannel(st) {
    setHtml("#sv-channel", [
      kv("采集器", st.running
        ? "<span class='badge on'>运行中</span>"
        : "<span class='badge off'>已停止</span>"),
      kv("探测节奏", "PING 每 " + esc(num(st.interval, 5)) + " 秒一轮 · 每 " +
        esc(num(st.ssh_every, 6)) + " 轮取一次 CPU / 内存"),
      kv("离线判定", "连续 " + esc(num(st.offline_rounds, 3)) + " 次 PING 超时"),
      kv("累计轮次", esc(num(st.rounds, 0)) + " 轮 · PING " + esc(num(st.pings, 0)) +
        " 次（成功 " + esc(num(st.ping_oks, 0)) + "）"),
      kv("SSH 采集", "成功 " + esc(num(st.ssh_oks, 0)) + " 次 · 失败 " +
        esc(num(st.ssh_failed, 0)) + " 次"),
      kv("上一轮时间", esc(fmtTs(st.last_round_ts)) + "（" + esc(ago(st.last_round_ts)) + "）"),
      kv("推送队列", "待推送 " + esc(num(st.queued, 0)) + " · 已推送 " +
        esc(num(st.pushed, 0)) + " · 失败 " + esc(num(st.push_failed, 0))),
      kv("最近错误", st.last_error
        ? "<span class='expr-bad'>" + esc(st.last_error) + "</span>"
        : "无"),
      kv("服务器数量", "共 " + num(S.counts.total, 0) + " 台 · 已启用 " +
        num(S.counts.enabled, 0) + " 台"),
    ].join(""));
  }

  function renderOverviewServers() {
    const body = $("#sv-overview-body");
    if (!body) return;
    if (!S.items.length) {
      body.innerHTML = "<tr><td colspan='8' style='text-align:center;color:#94a3b8;padding:24px'>" +
        "还没有服务器，到「服务器列表」添加后这里会自动出现采集数据</td></tr>";
      return;
    }
    body.innerHTML = S.items.map((s) => "<tr" + rowClass(s) + ">" +
      "<td><div class='dev-name'>" + esc(s.name || s.ip) + "</div>" +
        "<div class='dev-sub mono'>" + esc(s.ip) + ":" + esc(num(s.ssh_port, 22)) + "</div></td>" +
      "<td>" + enabledBadge(s) + statusBadge(s.status, s.active_alerts) + "</td>" +
      "<td>" + osCell(s) + "</td>" +
      "<td class='small'>" + uptimeCell(s) + "</td>" +
      "<td>" + trendCell(s, "cpu") + "</td>" +
      "<td>" + memCell(s) + "</td>" +
      "<td class='small mono'>" + lastCell(s) + "</td>" +
      "<td class='num'><button class='btn btn-sm' data-act='srv-detail' data-id='" +
        esc(s.id) + "'>详情</button></td>" +
      "</tr>").join("");
  }

  function renderAlerts(alerts) {
    const levels = alerts.levels || {};
    const total = num(alerts.total, 0);
    const recovered = num(alerts.recovered, 0);
    setText("#sv-alert-sum", "共 " + total + " 条 · 严重 " +
      num(levels["严重"], 0) + " · 警告 " + num(levels["警告"], 0) +
      " · 提示 " + num(levels["提示"], 0) +
      (recovered ? " · 进行中 " + Math.max(0, total - recovered) + " 条 / 已恢复 " + recovered + " 条" : ""));
    const body = $("#sv-alert-list");
    if (!body) return;
    // 实时告警栏只列进行中的；已恢复的到「告警记录」页看（那里能按当前状态筛）
    const recent = (alerts.recent || []).filter((r) => !Number(r.recovered_ts || 0));
    if (!recent.length) {
      body.innerHTML = "<tr><td colspan='4' style='text-align:center;color:#94a3b8;padding:20px'>" +
        (total ? "今天没有进行中的服务器告警（已恢复 " + recovered + " 条）" : "今天还没有服务器告警") +
        "</td></tr>";
      return;
    }
    body.innerHTML = recent.slice(0, 8).map((r) => "<tr>" +
      "<td>" + levelBadge(r.level) + "</td>" +
      "<td><div class='dev-name'>" + esc(r.device_name || "--") + "</div>" +
        "<div class='dev-sub'>" + esc(r.rule_name || "--") + "</div></td>" +
      "<td class='small'>" + esc(r.content || "--") + "</td>" +
      "<td class='num small mono'>" + esc(fmtTs(r.ts)) + "</td>" +
      "</tr>").join("");
  }

  /* ======================= 服务器详情 ======================= */

  function openDetail(id) {
    S.detail = null;
    S.series = null;
    S.seriesKey = "cpu";
    S.pendingId = id; // 正在加载，先不要显示「未选择」提示
    // 服务器详情并进了「设备详情」页：先把面板切到服务器这块再跳页，
    // 这样 Monitor.enter 不会用网络设备那块把它顶掉
    showDetailPane("server");
    if (window.AppGo) window.AppGo("dev-detail");
    loadDetail(id);
  }

  async function loadDetail(id) {
    flash("");
    try {
      const res = await api("/api/servers/" + id);
      S.detail = res.server || null;
    } catch (e) {
      S.detail = null;
      flash(e.message);
      renderDetail();
      return;
    }
    renderDetail();
    loadSeries();
  }

  function renderDetail() {
    const d = S.detail;
    const title = $("#srv-detail-title");
    const badge = $("#srv-detail-status");

    if (!d) {
      if (title) title.textContent = "服务器详情";
      if (badge) badge.outerHTML = "<span class='badge ip' id='srv-detail-status'>未选择</span>";
      ["#srv-detail-info", "#srv-detail-info2", "#srv-detail-diag",
        "#srv-series-chart", "#srv-series-foot"]
        .forEach((sel) => setHtml(sel, ""));
      if (!S.pendingId) flash("请先在「服务器列表」点击某一台的「详情」按钮");
      return;
    }
    S.pendingId = "";

    if (title) title.textContent = d.name || d.ip || "服务器详情";
    if (badge) {
      badge.outerHTML = statusBadge(d.status, d.active_alerts)
        .replace("class='badge", "id='srv-detail-status' class='badge");
    }

    setHtml("#srv-detail-info", [
      kv("服务器名称", esc(d.name || "--")),
      kv("分组", esc(srvGroupOf(d) || "未分组")),
      kv("IP 地址", "<span class='mono'>" + esc(d.ip) + ":" + esc(num(d.ssh_port, 22)) + "</span>"),
      kv("登录账号", "<span class='mono'>" + esc(d.username || "--") + "</span>"),
      kv("登录口令", d.password_set ? "已保存" : "<span class='expr-bad'>未设置</span>"),
      kv("系统版本", osCell(d)),
      kv("检测脚本", "<span class='mono'>" + esc(d.script_path || "--") + "</span>"),
      kv("脚本状态", d.script_ready
        ? "<span class='badge on'>已下发</span>"
        : "<span class='badge ip'>待下发</span>"),
      kv("是否启用", d.enabled ? "已启用" : "<span class='badge off'>已停用</span>"),
      kv("备注", esc(d.remark || "--")),
    ].join(""));

    setHtml("#srv-detail-info2", [
      kv("CPU 利用率", pctCell(valueOf(d, "cpu"))),
      kv("内存利用率", pctCell(valueOf(d, "mem"))),
      kv("内存大小", memSizeText(d)
        ? esc(memSizeText(d))
        : "<span class='muted'>--</span>"),
      kv("在线状态", esc(statusText(d.status))),
      kv("最近成功 PING", esc(fmtTs(d.last_ok_ts)) + "（" + esc(ago(d.last_ok_ts)) + "）"),
      kv("最近采集", esc(fmtTs(d.last_ts)) + "（" + esc(ago(d.last_ts)) + "）"),
      kv("连续失败", esc(num(d.fail_count, 0)) + " 次"),
      kv("活动告警", Number(d.active_alerts) > 0
        ? "<span class='badge warn'>" + esc(d.active_alerts) + " 条</span>" : "无"),
      kv("添加时间", esc(d.created_at || "--")),
    ].join(""));

    setHtml("#srv-detail-diag", [
      kv("采集方式", "PING 探测在线状态 + SSH 执行检测脚本读取 CPU / 内存 / 内存容量"),
      kv("最近错误", d.last_error
        ? "<span class='expr-bad'>" + esc(d.last_error) + "</span>"
        : "无"),
      kv("离线与恢复", "连续多次 PING 超时判定离线，之后任意一次探测成功即恢复在线"),
      kv("脚本说明", "首次采集时通过 SFTP 自动下发到服务器，脚本只读 CPU / 内存 / 内存容量，不修改系统配置"),
    ].join(""));

    renderMetricOptions();
  }

  /** 时间窗下拉的取值：m1 = 最近 1 分钟，其余是小时数 */
  function seriesSpan(value) {
    const raw = String(value === undefined || value === null ? "" : value).trim();
    if (raw === "m1") return 1 / 60;
    const hours = Number(raw);
    return isFinite(hours) && hours > 0 ? hours : 1;
  }

  async function loadSeries() {
    if (!S.detail) return;
    const sel = $("#srv-series-hours");
    const span = seriesSpan(sel ? sel.value : "");
    // 后端按 start / end 取时间窗，这里换算成本地时间字符串
    const res = span <= 1 / 60 ? "raw" : (span <= 1 ? "min1" : "hour1");
    try {
      const data = await api("/api/servers/" + S.detail.id + "/series" +
        qs({ start: localStamp(span * 3600), end: localStamp(0), res: res }));
      S.series = data;
      renderMetricOptions();
      renderSeries();
    } catch (e) {
      flash(e.message);
    }
  }

  function metricName(key) {
    const series = (S.series && S.series.series) || {};
    const item = series[key] || {};
    return item.name || (key === "mem" ? "内存利用率" : "CPU 利用率");
  }

  function renderMetricOptions() {
    const sel = $("#srv-series-metric");
    if (!sel) return;
    const series = (S.series && S.series.series) || null;
    const keys = series ? Object.keys(series) : ["cpu", "mem"];
    if (keys.indexOf(S.seriesKey) < 0) S.seriesKey = keys[0] || "cpu";
    sel.innerHTML = keys.map((key) =>
      "<option value='" + esc(key) + "'" + (key === S.seriesKey ? " selected" : "") + ">" +
      esc(metricName(key)) + "</option>").join("");
  }

  /** 详情曲线脚下的内存容量补充（只在看内存曲线时显示），没采到容量时返回空串。 */
  function memSizeNote() {
    const total = Number((S.detail || {}).mem_total) || 0;
    if (total <= 0) return "";
    return " · 已使用 " + gbText(S.detail.mem_used) + " GB / 内存大小 " +
      gbText(total) + " GB";
  }

  function renderSeries() {
    const series = (S.series && S.series.series) || null;
    if (!series) {
      setHtml("#srv-series-chart", "");
      setHtml("#srv-series-foot", "");
      return;
    }
    const item = series[S.seriesKey] || series[Object.keys(series)[0]];
    const points = (item && item.points) || [];
    // 看内存曲线时，脚下再补一句内存容量（已使用 / 内存大小 GB）
    const note = S.seriesKey === "mem" ? memSizeNote() : "";
    if (!points.length) {
      setHtml("#srv-series-chart", "");
      setHtml("#srv-series-foot",
        "这个时间段还没有采集到数据；采集脚本正常运行时大约每 30 秒产生一个采样点" + note);
    } else {
      setHtml("#srv-series-chart", lineChart(points, {
        unit: item.unit || "%",
        top: maxValue(points),
      }));
      const values = points.map((p) => Number(p.value)).filter((v) => isFinite(v));
      setHtml("#srv-series-foot",
        "共 " + points.length + " 个采样点 · 最小 " + esc(fmtVal(Math.min.apply(null, values))) +
        (item.unit || "%") + " · 最大 " + esc(fmtVal(Math.max.apply(null, values))) +
        (item.unit || "%") + " · 最新 " + esc(fmtVal(values[values.length - 1])) +
        (item.unit || "%") + note);
    }
  }

  /* ======================= 新增 / 编辑 / 删除 ======================= */

  const DEFAULT_SCRIPT = "C:\\check.ps1";

  function formMsg(text, ok) {
    const box = $("#srv-test-msg");
    if (!box) return;
    if (!text) {
      box.innerHTML = "";
      return;
    }
    box.innerHTML = ok
      ? "<span style='color:#15803d'>" + esc(text) + "</span>"
      : "<span class='expr-bad'>" + esc(text) + "</span>";
  }

  async function openServerModal(id) {
    let item = null;
    if (id) {
      try {
        const res = await api("/api/servers/" + id);
        item = res.server || null;
      } catch (e) {
        item = serverById(id);
      }
      if (!item) {
        flash("服务器不存在或已被删除");
        return;
      }
    }
    const d = item || {};
    const hasPwd = !!d.password_set;
    // 概览 / 详情页进来时还没拉过分组清单，这里补一次，保证下拉里有可选的分组
    if (!(S.groupOptions || []).length) await loadServerGroups();
    openModal(modalShell({
      title: item ? "编辑服务器" : "添加服务器",
      sub: "在线状态用 PING 探测，CPU / 内存通过 SSH 执行检测脚本采集",
      body:
        "<input type='hidden' id='srv-id' value='" + esc(item ? item.id : "") + "'>" +
        "<div class='form-grid'>" +
          "<div class='field'><label>服务器名称<span class='req'>*</span></label>" +
            "<input id='srv-name' class='var-input' style='width:100%' " +
            "placeholder='例如：应用服务器 01' value='" + esc(d.name || "") + "'></div>" +
          "<div class='field'><label>IP 地址<span class='req'>*</span></label>" +
            "<input id='srv-ip' class='var-input' style='width:100%' " +
            "placeholder='例如：10.20.1.20' value='" + esc(d.ip || "") + "'></div>" +
          "<div class='field'><label>SSH 端口</label>" +
            "<input id='srv-ssh-port' type='number' min='1' max='65535' class='var-input' " +
            "style='width:100%' value='" + esc(num(d.ssh_port, 22)) + "'></div>" +
          "<div class='field'><label>分组</label>" +
            "<select id='srv-group' class='var-input' style='width:100%'>" +
              groupOptionsHtml(S.groupOptions, item ? (d.group_id || 0) : 0, "未分组") +
            "</select>" +
            "<div class='var-suggest'>两级分组，可在列表页「分组管理」里新建 / 调整</div></div>" +
          "<div class='field'><label>登录账号<span class='req'>*</span></label>" +
            "<input id='srv-username' class='var-input' style='width:100%' " +
            "placeholder='例如：Administrator' value='" + esc(d.username || "") + "'></div>" +
          "<div class='field'><label>登录口令" + (hasPwd ? "（留空表示不修改）" : "") +
            "</label>" +
            "<input id='srv-password' type='password' class='var-input' style='width:100%' " +
            "placeholder='" + (hasPwd ? "已保存，留空则保持不变" : "SSH 登录密码") + "'></div>" +
        "</div>" +
        "<div class='field'><label>检测脚本路径</label>" +
          "<input id='srv-script' class='var-input' style='width:100%' " +
          "value='" + esc(d.script_path || DEFAULT_SCRIPT) + "'>" +
          "<div class='var-suggest'>首次采集时自动下发到该路径（UTF-8 带 BOM），已存在则覆盖</div></div>" +
        "<div class='form-grid'>" +
          "<div class='field'><label>是否启用</label><select id='srv-enabled'>" +
            "<option value='1'" + (!item || d.enabled ? " selected" : "") + ">启用采集</option>" +
            "<option value='0'" + (item && !d.enabled ? " selected" : "") + ">停用采集</option>" +
          "</select></div>" +
          "<div class='field'><label>备注</label>" +
            "<input id='srv-remark' class='var-input' style='width:100%' " +
            "value='" + esc(d.remark || "") + "'></div>" +
        "</div>" +
        "<div id='srv-test-msg' class='block-hint'></div>",
      foot:
        "<button class='btn btn-left' data-act='srv-modal-test'>测试连接</button>" +
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='srv-modal-save'>保存</button>",
    }));
  }

  function collectForm() {
    const val = (sel, fallback) => {
      const el = $(sel);
      return el ? String(el.value || "") : (fallback || "");
    };
    return {
      id: val("#srv-id"),
      name: val("#srv-name").trim(),
      ip: val("#srv-ip").trim(),
      ssh_port: Number(val("#srv-ssh-port", "22")) || 22,
      group_id: Number(val("#srv-group")) || 0,
      username: val("#srv-username").trim(),
      password: val("#srv-password"),
      script_path: val("#srv-script").trim(),
      enabled: val("#srv-enabled", "1") === "1" ? 1 : 0,
      remark: val("#srv-remark").trim(),
    };
  }

  async function saveServer() {
    const body = collectForm();
    if (!body.name) { formMsg("请填写服务器名称"); return; }
    if (!body.ip) { formMsg("请填写 IP 地址"); return; }
    if (!body.username) { formMsg("请填写登录账号"); return; }
    if (!body.id && !body.password) { formMsg("请填写登录口令"); return; }
    try {
      if (body.id) {
        const payload = Object.assign({}, body);
        // 编辑时口令留空表示沿用原值，不能把空串写进去
        if (!payload.password) delete payload.password;
        await api("/api/servers/" + body.id, { method: "PUT", body: payload });
      } else {
        await api("/api/servers", { method: "POST", body: body });
      }
      closeModal();
      flash(body.id ? "服务器配置已更新" : "服务器已添加，稍后会自动开始采集", "ok");
      if (S.page === "srv-detail" && body.id) loadDetail(body.id);
      else if (S.page === "srv-overview") loadOverview();
      else loadList();
    } catch (e) {
      formMsg(e.message);
    }
  }

  async function testFromForm() {
    const body = collectForm();
    if (!body.ip) { formMsg("请填写 IP 地址"); return; }
    if (!body.username) { formMsg("请填写登录账号"); return; }
    // 编辑已有服务器时口令留空表示沿用库里的值：空串会把后端解密出来的真口令覆盖掉
    if (body.id && !body.password) delete body.password;
    formMsg("正在连接 " + body.ip + " ...", true);
    try {
      const res = await api("/api/servers/test", { method: "POST", body: body });
      const result = res.result || {};
      const values = result.values || {};
      const parts = ["连接成功"];
      if (result.os_version) parts.push("系统 " + result.os_version);
      if (values.cpu !== undefined && values.cpu !== null) parts.push("CPU " + fmtVal(values.cpu) + "%");
      if (values.mem !== undefined && values.mem !== null) parts.push("内存 " + fmtVal(values.mem) + "%");
      // 各分区占用：具体数值都摆出来（利用率 + 已用 / 总容量），别只回一个「成功」
      const disks = result.disks || [];
      disks.forEach((one) => {
        const percent = Number(one.percent);
        parts.push((one.name || "-") + " 已用 " + (isFinite(percent) ? percent.toFixed(1) + "%" : "--") +
          "（" + bytesText(one.used) + " / " + bytesText(one.total) + "）");
      });
      parts.push("脚本 " + (result.script_path || "--") + (result.deployed ? "（已下发）" : "（已存在）"));
      if (result.error) parts.push("脚本输出：" + result.error);
      formMsg(parts.join(" · "), true);
    } catch (e) {
      formMsg(e.message);
    }
  }

  async function pollServer(id, after) {
    flash("正在采集，请稍候 ...", "ok");
    try {
      const res = await api("/api/servers/" + id + "/poll", { method: "POST", body: {} });
      const online = res.online;
      flash("采集完成：" + (online ? "在线" : "PING 不通") +
        (res.error ? "（" + res.error + "）" : ""), online ? "ok" : undefined);
      if (after) after();
    } catch (e) {
      flash(e.message);
    }
  }

  async function pollAll() {
    const list = S.items.filter((s) => s.enabled);
    if (!list.length) {
      flash("没有已启用的服务器");
      return;
    }
    flash("开始采集 " + list.length + " 台服务器 ...", "ok");
    let ok = 0;
    for (let i = 0; i < list.length; i += 1) {
      try {
        const res = await api("/api/servers/" + list[i].id + "/poll", { method: "POST", body: {} });
        if (res.online) ok += 1;
      } catch (e) { /* 单台失败不影响其它服务器 */ }
    }
    flash("采集完成：" + ok + " / " + list.length + " 台在线", ok === list.length ? "ok" : undefined);
    if (S.page === "srv-overview") loadOverview();
    else loadList();
  }

  async function removeServer(id) {
    const item = serverById(id) || (S.detail && String(S.detail.id) === String(id) ? S.detail : null);
    const ok = await confirmModal({
      title: "删除服务器",
      text: "确定删除「" + esc((item && (item.name || item.ip)) || "该服务器") + "」？",
      note: "该服务器的采样数据与告警状态会一并清理，操作不可撤销。",
      okText: "删除服务器",
    });
    if (!ok) return;
    try {
      await api("/api/servers/" + id, { method: "DELETE" });
      S.detail = null;
      flash("服务器已删除", "ok");
      if (S.page === "srv-detail") openDetailBack();
      else if (S.page === "srv-overview") loadOverview();
      else loadList();
    } catch (e) {
      flash(e.message);
    }
  }

  function openDetailBack() {
    if (window.AppGo) window.AppGo("dev-list");
  }

  /* ======================= SSH 安装向导 ======================= */

  function sshStep(title, hint, preText, copyLabel, copyKey) {
    return "<div class='block-title'>" + esc(title) + "</div>" +
      (hint ? "<div class='block-hint'>" + hint + "</div>" : "") +
      (preText ? "<pre class='raw-pre'>" + esc(preText) + "</pre>" : "") +
      (copyKey
        ? "<div style='margin:6px 0 2px'><button class='btn btn-sm' data-act='srv-ssh-copy' data-copy='" +
          copyKey + "'>" + esc(copyLabel) + "</button></div>"
        : "");
  }

  /** 给还没装 OpenSSH 的 Windows 服务器用的安装向导 */
  function openSshWizard() {
    openModal(modalShell({
      title: "服务器 SSH 环境安装向导",
      sub: "Windows 服务器先装好 OpenSSH 服务，本系统才能用 SSH 采集它的 CPU / 内存和运行时长",
      body:
        sshStep("第 1 步 · 下载安装包",
          "安装包已随本程序一起提供（约 6.3 MB），先下载下来，再用共享目录 / U 盘 / MSTSC 复制粘贴的方式放到目标服务器上。",
          "", "", "") +
        "<div style='margin:6px 0 2px'><a class='btn btn-primary btn-sm' href='/api/openssh/package' download>" +
          "下载 " + esc(SSH_MSI) + "</a></div>" +
        sshStep("第 2 步 · 在目标服务器上安装",
          "双击安装包一路「下一步」即可；也可以在<b>管理员 PowerShell</b> 里静默安装：",
          SSH_INSTALL_CMD, "复制安装命令", "install") +
        sshStep("第 3 步 · 启动服务并放行防火墙",
          "在目标服务器上用<b>管理员身份</b>打开 PowerShell，把下面三条命令一起粘贴执行：服务立即启动、设为开机自启、放行 22 端口。",
          SSH_CMD_TEXT.service, "复制这三条命令", "service") +
        sshStep("第 4 步 · 验证 SSH 是否可用",
          "在目标服务器上执行 <span class='mono'>Get-Service sshd</span>，状态显示 <span class='mono'>Running</span> 即为成功；" +
          "也可以用 <span class='mono'>ssh 用户名@服务器IP</span> 实际连一次。", "", "", "") +
        sshStep("第 5 步 · 回到本系统添加服务器",
          "切到「设备列表」，点「+ 添加设备」选「服务器」，填服务器 IP、SSH 端口（默认 22）、账号和口令，保存后会自动下发检测脚本并开始采集。",
          "", "", ""),
      foot:
        "<button class='btn' data-act='srv-ssh-copy' data-copy='all'>复制全部命令</button>" +
        "<button class='btn btn-primary' data-act='srv-ssh-next'>去添加服务器</button>" +
        "<button class='btn' data-act='modal-close'>关闭</button>",
    }), true);
  }

  /* ======================= 事件 ======================= */

  const CLICK_ACTIONS = {
    "srv-refresh": () => {
      if (S.page === "srv-overview") loadOverview();
      else loadList();
    },
    "srv-ssh-wizard": () => openSshWizard(),
    "srv-ssh-copy": (el) => {
      const key = el.getAttribute("data-copy") || "all";
      copyText(SSH_CMD_TEXT[key] || SSH_CMD_TEXT.all, el);
    },
    "srv-ssh-next": () => {
      closeModal();
      if (window.AppGo) window.AppGo("dev-list");
      openServerModal("");
    },
    "srv-add": () => openServerModal(""),
    "srv-group-manage": () => openGroupManager("server", {
      onChanged: () => { loadServerGroups().then(refreshHub); },
    }),
    "srv-export": () => exportCsv(),
    "srv-poll-all": () => pollAll(),
    "srv-alert-more": () => { if (window.AppGo) window.AppGo("dev-records"); },
    "srv-detail": (el) => openDetail(el.getAttribute("data-id")),
    "srv-edit": (el) => openServerModal(el.getAttribute("data-id")),
    "srv-del": (el) => removeServer(el.getAttribute("data-id")),
    "srv-poll": (el) => {
      const id = el.getAttribute("data-id");
      pollServer(id, () => {
        if (S.page === "srv-overview") loadOverview();
        else loadList();
      });
    },
    "srv-detail-back": () => openDetailBack(),
    "srv-detail-edit": () => { if (S.detail) openServerModal(S.detail.id); },
    "srv-detail-poll": () => { if (S.detail) pollServer(S.detail.id, () => loadDetail(S.detail.id)); },
    "srv-detail-del": () => { if (S.detail) removeServer(S.detail.id); },
    "srv-detail-test": () => {
      const id = S.detail && S.detail.id;
      if (!id) return;
      flash("正在连接服务器 ...", "ok");
      api("/api/servers/test", { method: "POST", body: { id: id, deploy: 1 } })
        .then((res) => {
          const values = (res.result || {}).values || {};
          flash("连接成功 · CPU " + (values.cpu === undefined ? "--" : fmtVal(values.cpu) + "%") +
            " · 内存 " + (values.mem === undefined ? "--" : fmtVal(values.mem) + "%"), "ok");
        })
        .catch((e) => flash(e.message));
    },
    "srv-modal-save": () => saveServer(),
    "srv-modal-test": () => testFromForm(),
    "srv-modal-cancel": () => closeModal(),
  };

  function onClick(event) {
    const el = event.target.closest("[data-act]");
    if (!el) return;
    const act = el.getAttribute("data-act");
    const fn = CLICK_ACTIONS[act];
    if (!fn) return;
    event.preventDefault();
    fn(el);
  }

  function onChange(event) {
    const el = event.target;
    if (!el || !el.id) return;
    if (el.id === "srv-series-metric") {
      S.seriesKey = el.value;
      renderSeries();
      return;
    }
    if (el.id === "srv-series-hours") {
      loadSeries();
    }
  }

  /* ======================= 页面入口 ======================= */

  function enter(page) {
    stopTimer();
    // 服务器列表并进了「设备列表」、详情并进「设备详情」，进的是合并后的页面；
    // 内部照旧按 srv-list / srv-detail 记，下面那些判断和页内 id 都不用动
    S.page = page === "dev-list" ? "srv-list"
      : (page === "dev-detail" ? "srv-detail" : page);
    if (S.page === "srv-overview") {
      loadOverview();
    } else if (S.page === "srv-list") {
      loadList();
    } else if (S.page === "srv-detail") {
      // 这一页里还有网络设备那块面板：只在当前显示服务器这块时刷新
      if (detailPane() === "server") {
        renderDetail();
        if (S.detail) loadSeries();
      }
    }
  }

  document.addEventListener("click", onClick);
  document.addEventListener("change", onChange);

  window.ServerMon = {
    enter: enter,
    leave: stopTimer,
    /** 合并页（设备列表）取用：当前这份服务器清单 */
    hubItems: function () { return S.items || []; },
    /** 合并页（设备列表）取用：服务器那一行的单元格（列跟网络设备行对齐，由 monitor.js 拼行） */
    hubCells: function (s) { return hubCells(s); },
    /** 合并页表头上的「刷新」：把服务器这张表也刷一下 */
    refresh: function () { if (S.page === "srv-list") loadList(); },
    /** 合并页表头上的「导出 CSV」：类别选的是服务器时导出这张表 */
    exportCsv: function () { exportCsv(); },
    /** 合并页「+ 添加设备 → 服务器」走这里 */
    openAdd: function () { openServerModal(""); },
  };
})();
