/* =========================================================================
   日志中心：监听实例管理 + 实例实时日志
   后端见 server/logcenter.py。这里是一条独立于「URL 审计」的 syslog 接收链路：
   URL 审计只收 URL 日志，日志中心把任意 syslog 解析为
   Time/Host/Facility/Priority/Tag/Message 六列，列表里额外带一列「来源 IP」（发包设备 IP），
   并实时落库。
   同一个端口可以让多个实例共用：端口只绑一次，后端按来源 IP 分发
   （见 server/logcenter.py 的 port_group_key / RouteTable），空白名单的实例兜底。
   ========================================================================= */
(function () {
  "use strict";

  var U = (window.Monitor && window.Monitor.util) || {};
  var api = U.api;
  var esc = U.esc || function (v) { return String(v == null ? "" : v); };
  var kv = U.kv;

  /* 详情页实时刷新间隔：日志量可能很大，3 秒跟得上又不至于压垮浏览器 */
  var REFRESH_MS = 3000;
  /* 一轮实时刷新最多补多少条 */
  var FOLLOW_LIMIT = 300;

  var S = {
    page: "log-listeners",
    items: [],
    settings: {},
    firewalls: {},
    running: false,
    detailId: 0,
    detailItem: null,
    sources: [],
    src: "",
    severity: "",
    keyword: "",
    pageNo: 1,
    pageSize: 100,
    total: 0,
    rows: [],
    lastId: 0,
    follow: true,
    timer: null,
  };

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $$(sel, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(sel));
  }

  function num(value) {
    var n = Number(value || 0);
    if (!isFinite(n)) return "0";
    return n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  }

  function stamp(ts) {
    var t = Number(ts || 0);
    if (!t) return "-";
    var d = new Date(t * 1000);
    function p(n) { return (n < 10 ? "0" : "") + n; }
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " +
      p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }

  function msg(target, text, tone) {
    var box = $(target);
    // 弹窗里那条表单消息仍留在弹窗内：浮窗飘在遮罩外面，表单校验结果放那儿反而看不清
    if (box && box.closest("#log-modal")) {
      box.textContent = text || "";
      box.className = text ? ("alert" + (tone === "error" ? " error" : "")) : "alert hidden";
      return;
    }
    // 页面顶部那些消息条不再使用：先清掉旧内容，提示统一走全局浮窗
    if (box) {
      box.textContent = "";
      box.className = "alert hidden";
    }
    if (window.Toast) window.Toast.show(text, tone === "error" ? "error" : "ok");
  }

  function openModal(html) {
    var wrap = $("#log-modal");
    var box = $("#log-modal-box");
    if (!wrap || !box) return;
    box.innerHTML = html;
    wrap.classList.remove("hidden");
    var first = box.querySelector("input, select, textarea, button");
    if (first) first.focus();
  }

  function closeModal() {
    var wrap = $("#log-modal");
    if (wrap) wrap.classList.add("hidden");
  }

  function listenerById(id) {
    var wanted = Number(id || 0);
    for (var i = 0; i < S.items.length; i += 1) {
      if (Number(S.items[i].id) === wanted) return S.items[i];
    }
    return null;
  }

  /* ------------------------------------------------------------ 列表页 */
  /** 列表页概览；force 为真时把防火墙检测也强制重查一遍（点「刷新」时用）。 */
  function loadOverview(force) {
    return api("/api/logcenter/overview").then(function (res) {
      S.items = res.items || [];
      S.settings = res.settings || {};
      S.running = !!res.running;
      renderList();
      fillPicker();
      fillSettingsForm();
      // 防火墙检测要跑 netsh，单独一趟请求：慢，但不挡列表渲染
      loadFirewall(!!force);
      return res;
    }).catch(function (err) {
      msg("#msg-log-listeners", err.message, "error");
    });
  }

  function renderList() {
    var body = $("#log-list-body");
    if (!body) return;
    var empty = $("#log-list-empty");
    if (empty) empty.classList.toggle("hidden", S.items.length > 0);
    var count = $("#log-count");
    if (count) count.textContent = "共 " + S.items.length + " 个实例" + (S.running ? "" : "（服务未运行）");
    body.innerHTML = S.items.map(function (item) {
      var state = item.enabled
        ? (item.running ? "<span class='badge on'>监听中</span>"
          : "<span class='badge warn'>未启动</span>")
        : "<span class='badge off'>已停用</span>";
      if (item.listen_error) state += "<div class='dev-sub danger'>" + esc(item.listen_error) + "</div>";
      var save = Number(item.save_minutes) > 0 ? ("每 " + item.save_minutes + " 分钟")
        : "<span class='muted'>不自动保存</span>";
      var last = item.last_time_text ? "<div class='dev-sub mono'>" + esc(item.last_time_text) + "</div>" : "";
      return "<tr>" +
        "<td><b>" + esc(item.name || "未命名实例") + "</b>" +
        (item.remark ? "<div class='dev-sub'>" + esc(item.remark) + "</div>" : "") + "</td>" +
        "<td class='mono'>" + esc(item.bind_ip) + "</td>" +
        "<td class='num mono'>" + esc(item.port) + "</td>" +
        "<td class='mono small'>" + (item.source_ips ? esc(item.source_ips) : "<span class='muted'>不限</span>") + "</td>" +
        "<td class='mono small'>" + esc(item.resolve_save_dir || "-") + "</td>" +
        "<td class='num'>" + save + "</td>" +
        "<td class='num'>" + num(item.record_count) + last + "</td>" +
        "<td>" + state + "</td>" +
        "<td class='fw-cell' data-fw-id='" + item.id + "'>" +
        "<span class='muted'>检测中…</span></td>" +
        "<td class='num'>" +
        "<button class='btn btn-sm' data-act='log-detail' data-id='" + item.id + "'>日志</button> " +
        "<button class='btn btn-sm' data-act='log-edit' data-id='" + item.id + "'>编辑</button> " +
        "<button class='btn btn-sm' data-act='log-test' data-id='" + item.id + "'>测试</button> " +
        "<button class='btn btn-sm' data-act='log-save-one' data-id='" + item.id + "'>保存</button> " +
        "<button class='btn btn-sm' data-act='log-toggle' data-id='" + item.id + "'>" +
        (item.enabled ? "停用" : "启用") + "</button> " +
        "<button class='btn btn-sm danger' data-act='log-del' data-id='" + item.id + "'>删除</button>" +
        "</td></tr>";
    }).join("");
  }

  function fillSettingsForm() {
    var st = S.settings || {};
    var root = $("#log-save-root"); if (root) root.value = st.save_root_custom || "";
    var days = $("#log-retention"); if (days) days.value = st.retention_days || 0;
    var def = $("#log-default-root"); if (def) def.textContent = st.default_save_root || "-";
  }

  function saveSettings() {
    msg("#log-set-msg", "正在保存…");
    api("/api/logcenter/settings", {
      method: "PUT",
      body: {
        save_root: (($("#log-save-root") || {}).value || "").trim(),
        retention_days: Number(($("#log-retention") || {}).value || 0),
      },
    }).then(function () {
      msg("#log-set-msg", "设置已保存。");
      return loadOverview();
    }).catch(function (err) { msg("#log-set-msg", err.message, "error"); });
  }

  /* ------------------------------------------------------------ 防火墙放行 */
  /* 安装包只放行 514/UDP、69/UDP、8080/TCP、8443/TCP，日志中心自己配的端口
   * （1514、2514 这些）一条规则都没有。设备在发、这边一条都不来，最容易被忽略的
   * 就是包在防火墙这一层被丢了——列表里给个徽章 + 一键放行，换端口/换机器后不用猜。 */
  function fwCommandHtml(id) {
    var fw = S.firewalls[Number(id)] || {};
    if (!fw.cmd) return "";
    return "<div class='cmd-box'>" +
      "<pre class='cmd-pre'>" + esc(fw.cmd) + "</pre>" +
      "<button class='btn btn-sm' data-act='log-fw-copy' data-id='" + id + "'>复制命令</button>" +
      "</div>";
  }

  /** 一个实例的放行状态：已放行 / 未放行（带一键放行）/ 未检测（只提示，不报警）。 */
  function fwState(item) {
    var fw = S.firewalls[Number(item.id)];
    if (!fw) return "<span class='muted'>未检测</span>";
    if (fw.supported === false) return "<span class='muted'>非 Windows 系统，无需检测</span>";
    if (fw.allowed === true) {
      // 程序级放行（python.exe / NMpro.exe 整个放行）不是按端口建的规则，
      // 标出来省得现场以为「这个端口没规则、是不是漏了」
      return "<span class='badge ok'>" +
        (fw.scope === "program" ? "已放行（程序级）" : "已放行") + "</span>" +
        "<div class='muted small'>" + esc(fw.reason || "") + "</div>";
    }
    if (fw.allowed === false) {
      return "<span class='badge err'>未放行</span>" +
        "<button class='btn btn-sm btn-primary' data-act='log-fw-open' data-id='" + item.id +
        "'>一键放行 UDP " + esc(String(fw.port || item.port)) + "</button>" +
        "<div class='muted small'>" + esc(fw.reason || "") + "</div>" +
        fwCommandHtml(item.id);
    }
    // allowed 为 null：这次没检测出来，只提示不报警，免得把人带偏；
    // 顺带把手工命令给出来——现场多半是权限不够，或者规则是别人用别的名字建的
    return "<span class='badge ip'>未检测</span>" +
      "<div class='muted small'>" + esc(fw.reason || "") + "</div>" +
      fwCommandHtml(item.id);
  }

  function renderFirewall() {
    $$("[data-fw-id]").forEach(function (cell) {
      var item = listenerById(cell.getAttribute("data-fw-id"));
      if (item) cell.innerHTML = fwState(item);
    });
  }

  /** 放行状态单独取：netsh 慢，失败了也不影响列表，单元格退回「未检测」。 */
  function loadFirewall(force) {
    return api("/api/logcenter/firewall" + (force ? "?force=1" : ""))
      .then(function (res) {
        var map = {};
        (res.items || []).forEach(function (item) { map[Number(item.id)] = item; });
        S.firewalls = map;
        renderFirewall();
      })
      .catch(function () {
        $$("[data-fw-id]").forEach(function (cell) {
          cell.innerHTML = "<span class='muted'>未检测</span>";
        });
      });
  }

  function copyFwCommand(id, btn) {
    var fw = S.firewalls[Number(id)] || {};
    var text = fw.cmd || "";
    if (!text) return;
    if (typeof U.copyText === "function") U.copyText(text, btn);
    else window.prompt("手工放行命令", text);
  }

  function openListenerFirewall(id) {
    var item = listenerById(id);
    var fw = S.firewalls[Number(id)] || {};
    if (!item || !fw.port) return;
    confirmAsk({
      title: "放行日志中心端口",
      text: "将在本机防火墙加一条入站放行规则（UDP " + esc(fw.port) + "，规则名「" +
        esc(fw.rule || "") + "」）。同名规则会先删后加，不会重复堆积。确定放行吗？" +
        "<br><br>需要管理员权限（程序不是以管理员身份启动时会失败）；" +
        "失败时可以用管理员 PowerShell 手工执行：" +
        "<pre class='cmd-pre'>" + esc(fw.cmd || "") + "</pre>",
      okText: "一键放行",
    }).then(function (ok) {
      if (!ok) return;
      msg("#msg-log-listeners", "正在放行 UDP " + fw.port + "…");
      api("/api/logcenter/firewall/open", { method: "POST", body: { id: Number(id) } })
        .then(function () { return loadFirewall(true); })
        .then(function () {
          msg("#msg-log-listeners", "已放行 UDP " + fw.port + "，设备可以发过来了。");
        })
        .catch(function (err) { msg("#msg-log-listeners", err.message, "error"); });
    });
  }

  /* ------------------------------------------------------------ 新增 / 编辑 */
  function listenerForm(item) {
    var it = item || {};
    return "<div class='modal-head'>" +
      "<div class='modal-head-text'><div class='modal-title'>" +
      (it.id ? "编辑监听实例" : "添加监听实例") + "</div>" +
      "<div class='modal-sub'>一条实例 = 一个 UDP 监听端口，收到的日志按六列解析后实时入库。</div></div>" +
      "<button class='modal-x' data-act='log-modal-close' title='关闭'>&times;</button></div>" +
      "<div class='modal-body'>" +
      "<div id='log-form-msg' class='alert hidden'></div>" +
      "<label class='field'><span>实例名称</span><input type='text' id='log-f-name' " +
      "placeholder='例如：核心交换机 syslog' value=\"" + esc(it.name || "") + "\" /></label>" +
      "<div class='grid-3'>" +
      "<label class='field'><span>监听地址</span><input type='text' id='log-f-bind' " +
      "placeholder='0.0.0.0' value=\"" + esc(it.bind_ip || "0.0.0.0") + "\" /></label>" +
      "<label class='field'><span>监听端口（UDP）</span><input type='number' id='log-f-port' " +
      "min='1' max='65535' value=\"" + esc(it.port || "") + "\" /></label>" +
      "<label class='field'><span>定时保存（分钟）</span><input type='number' id='log-f-minutes' " +
      "min='0' max='10080' value=\"" + esc(it.save_minutes == null ? 60 : it.save_minutes) + "\" /></label>" +
      "</div>" +
      "<label class='field'><span>来源 IP 白名单</span><input type='text' id='log-f-sources' " +
      "placeholder='留空 = 都收；多个用逗号分隔，支持 10.20.1.5 或 10.20.1.0/24' value=\"" +
      esc(it.source_ips || "") + "\" /></label>" +
      "<label class='field'><span>保存路径</span><input type='text' id='log-f-save' " +
      "placeholder='留空 = 默认（根目录\\来源IP_端口）' value=\"" + esc(it.save_path || "") + "\" /></label>" +
      "<label class='field'><span>备注</span><input type='text' id='log-f-remark' value=\"" +
      esc(it.remark || "") + "\" /></label>" +
      "<label class='ck'><input type='checkbox' id='log-f-enabled'" +
      (it.id ? (it.enabled ? " checked" : "") : " checked") + " /> 保存后立即启用监听</label>" +
      "<div class='block-hint'>同一个端口可以让多个实例一起收：端口只绑一次，报文按来源 IP " +
      "分流到各实例——有白名单的实例之间来源 IP 不能重叠，留空（不限）的实例最多一个，" +
      "它兜底收其它实例没认领的报文。</div>" +
      "<div class='block-hint'>定时保存填 0 表示不自动导出，仍可随时手工点「保存」导一次增量；" +
      "导出只包含「上次保存之后」的新日志，并按<b>记录时间</b>分天落到 " +
      "<span class='mono'>日期.log</span>，跨天的增量会分别写进各自的日期文件。" +
      "一次保存会一直导到追平，攒了几天的积压也会补齐。</div>" +
      "</div>" +
      "<div class='modal-foot'><button class='btn' data-act='log-modal-close'>取消</button>" +
      "<button class='btn btn-primary' data-act='log-save' data-id='" + (it.id || "") + "'>保存</button></div>";
  }

  function openListenerModal(id) {
    var item = id ? listenerById(id) : null;
    if (id && !item) return;
    openModal(listenerForm(item));
  }

  function submitListener(id) {
    var value = function (sel) { return ($(sel) || {}).value || ""; };
    var port = Number(value("#log-f-port") || 0);
    if (!port) {
      msg("#log-form-msg", "请填写监听端口。", "error");
      return;
    }
    var body = {
      name: value("#log-f-name").trim() || ("UDP " + port),
      bind_ip: value("#log-f-bind").trim() || "0.0.0.0",
      port: port,
      source_ips: value("#log-f-sources").trim(),
      save_path: value("#log-f-save").trim(),
      save_minutes: Number(value("#log-f-minutes") || 0),
      remark: value("#log-f-remark").trim(),
      enabled: !!($("#log-f-enabled") || {}).checked,
    };
    msg("#log-form-msg", "正在保存…");
    var req = id
      ? api("/api/logcenter/listeners/" + id, { method: "PUT", body: body })
      : api("/api/logcenter/listeners", { method: "POST", body: body });
    req.then(function () {
      closeModal();
      return loadOverview();
    }).then(function () {
      msg("#msg-log-listeners", id ? "监听实例已更新。" : "监听实例已创建。");
    }).catch(function (err) { msg("#log-form-msg", err.message, "error"); });
  }

  function toggleListener(id) {
    api("/api/logcenter/listeners/" + id + "/toggle", { method: "POST", body: {} })
      .then(loadOverview)
      .catch(function (err) { msg("#msg-log-listeners", err.message, "error"); });
  }

  function deleteListener(id) {
    var item = listenerById(id);
    var name = (item && item.name) || ("#" + id);
    confirmAsk({
      title: "删除监听实例",
      text: "确定删除监听实例「" + esc(name) + "」？",
      note: "该实例已收到的日志明细也会一起删除，删除后不可恢复。",
      okText: "删除实例",
    }).then(function (ok) {
      if (!ok) return;
      return api("/api/logcenter/listeners/" + id, { method: "DELETE" }).then(function () {
        if (Number(S.detailId) === Number(id)) { S.detailId = 0; S.detailItem = null; }
        return loadOverview();
      }).then(function () {
        msg("#msg-log-listeners", "监听实例已删除。");
      }).catch(function (err) { msg("#msg-log-listeners", err.message, "error"); });
    });
  }

  /** 统一用项目里的确认弹窗；拿不到（模块还没加载）时退回原生 confirm。 */
  function confirmAsk(opt) {
    var fn = U.confirmModal;
    if (typeof fn === "function") return fn(opt);
    return Promise.resolve(window.confirm((opt && opt.text) || ""));
  }

  /** 保存结果的提示文案：跨天的增量会落到多个日期文件里。 */
  function savedText(res) {
    if (res && res.message) return res.message;
    if (!res || !res.count) return "没有新增日志，游标已推进到最新。";
    var files = res.files || [];
    if (files.length > 1) {
      return "已导出 " + res.count + " 条到 " + files.length + " 个文件（" + res.path + "）";
    }
    return "已导出 " + res.count + " 条到 " + res.file;
  }

  function saveOne(id) {
    api("/api/logcenter/listeners/" + id + "/save", { method: "POST", body: {} })
      .then(function (res) {
        msg("#msg-log-listeners", savedText(res));
        return loadOverview();
      })
      .catch(function (err) { msg("#msg-log-listeners", err.message, "error"); });
  }

  /** RFC5424 的时间戳必须是一个整词（不带空格），所以这里用 2026-10-09T14:00:00 形式。 */
  function isoStamp(ts) {
    var t = Number(ts || 0);
    var d = new Date(t * 1000);
    function p(n) { return (n < 10 ? "0" : "") + n; }
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + "T" +
      p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }

  /** 测试：把一条样例 syslog 投到自己这个端口，验证整条链路（收 -> 解析 -> 入库）。 */
  function testListener(id) {
    var item = listenerById(id);
    if (!item) return;
    var tags = ["firewall", "sshd", "kernel", "cron"];
    var tag = tags[Math.floor(Math.random() * tags.length)];
    var host = (item.bind_ip === "0.0.0.0" || item.bind_ip === "127.0.0.1") ? "test-host" : item.bind_ip;
    var text = "<134>1 " + isoStamp(Math.floor(Date.now() / 1000)) + " " + host + " " + tag +
      " - - - 来自日志中心的测试日志（tag=" + tag + "）";
    msg("#msg-log-listeners", "正在投递测试日志…");
    api("/api/logcenter/test", { method: "POST", body: { id: Number(id), text: text } })
      .then(function () {
        msg("#msg-log-listeners", "测试日志已投递，2 秒后自动刷新。");
        window.setTimeout(loadOverview, 2000);
      })
      .catch(function (err) { msg("#msg-log-listeners", err.message, "error"); });
  }

  /* ------------------------------------------------------------ 详情页 */
  function fillPicker() {
    var sel = $("#log-pick");
    if (!sel) return;
    var keep = S.detailId ? String(S.detailId) : "";
    sel.innerHTML = "<option value=''>请选择监听实例</option>" + S.items.map(function (item) {
      return "<option value='" + item.id + "'>" + esc(item.name || ("#" + item.id)) +
        "（UDP " + esc(item.bind_ip) + ":" + esc(item.port) + "）</option>";
    }).join("");
    sel.value = (keep && listenerById(keep)) ? keep : "";
  }

  function openDetail(id) {
    S.detailId = Number(id || 0);
    S.pageNo = 1;
    S.lastId = 0;
    S.keyword = "";
    S.severity = "";
    S.src = "";
    var kw = $("#log-keyword"); if (kw) kw.value = "";
    var sv = $("#log-sev"); if (sv) sv.value = "";
    if (window.AppGo && S.page !== "log-detail") {
      // 切页交给 go() -> enter()，它会重新拉概览、来源和明细，这里不用再来一遍
      window.AppGo("log-detail");
      return;
    }
    loadDetail();
  }

  function renderDetailInfo() {
    var box = $("#log-detail-info");
    if (!box) return;
    var item = S.detailItem;
    if (!item) {
      box.innerHTML = kv("提示", "<span class='muted'>请先在上面选择一个监听实例</span>");
      return;
    }
    var run = item.enabled
      ? (item.running ? "<span class='badge on'>监听中</span>" : "<span class='badge warn'>未启动</span>")
      : "<span class='badge off'>已停用</span>";
    var title = $("#log-detail-title");
    if (title) title.textContent = "实例日志 · " + (item.name || ("#" + item.id));
    box.innerHTML =
      kv("实例", esc(item.name || ("#" + item.id)) + " " + run) +
      kv("监听地址", "<span class='mono'>UDP " + esc(item.bind_ip) + ":" + esc(item.port) + "</span>") +
      kv("来源 IP 白名单", item.source_ips
        ? "<span class='mono'>" + esc(item.source_ips) + "</span>" : "<span class='muted'>不限</span>") +
      kv("保存路径", "<span class='mono small'>" + esc(item.resolve_save_dir || "-") + "</span>") +
      kv("定时保存", Number(item.save_minutes) > 0
        ? ("每 " + item.save_minutes + " 分钟" + (item.last_save_ts
          ? "<div class='dev-sub muted'>上次保存 " + esc(stamp(item.last_save_ts)) + "</div>" : ""))
        : "<span class='muted'>不自动保存</span>") +
      kv("日志条数", num(item.record_count)) +
      kv("接收 / 过滤", num(item.received) + " / " + num(item.filtered) +
        "<div class='dev-sub muted'>被来源白名单挡下的不计入条数</div>") +
      kv("最近一条", item.last_time_text
        ? "<span class='mono'>" + esc(item.last_time_text) + "</span>"
        : "<span class='muted'>还没有收到日志</span>") +
      (item.listen_error
        ? kv("监听异常", "<span class='danger'>" + esc(item.listen_error) + "</span>") : "");
  }

  function sevBadge(severity, priority) {
    var name = String(severity || "");
    var cls = "badge off";
    if (name === "emerg" || name === "alert" || name === "crit") cls = "badge crit";
    else if (name === "err") cls = "badge danger";
    else if (name === "warning") cls = "badge warn";
    else if (name === "notice" || name === "info") cls = "badge info";
    return "<span class='" + cls + "'>" + esc(priority) + " " + esc(name || "-") + "</span>";
  }

  function renderRecords() {
    var body = $("#log-body");
    if (!body) return;
    var empty = $("#log-empty");
    if (empty) empty.classList.toggle("hidden", S.rows.length > 0);
    body.innerHTML = S.rows.map(function (item) {
      var text = String(item.message || "");
      var short = text.length > 160 ? (text.slice(0, 160) + "…") : text;
      return "<tr>" +
        "<td class='mono small'>" + esc(item.time_text || stamp(item.ts)) + "</td>" +
        "<td class='mono'>" + esc(item.src_ip || "-") + "</td>" +
        "<td class='mono'>" + esc(item.host || "-") + "</td>" +
        "<td>" + esc(item.facility || "-") + "</td>" +
        "<td>" + sevBadge(item.severity, item.priority) + "</td>" +
        "<td class='mono'>" + esc(item.tag || "-") + "</td>" +
        "<td title=\"" + esc(text) + "\">" + esc(short) + "</td>" +
        "<td class='num'><button class='btn btn-sm' data-act='log-raw' data-id='" + item.id +
        "'>原文</button></td></tr>";
    }).join("");
    renderPager();
  }

  function renderPager() {
    var box = $("#log-pager");
    if (!box) return;
    var pages = Math.max(1, Math.ceil(S.total / S.pageSize));
    var html = "<span>共 " + num(S.total) + " 条</span>";
    if (S.total > S.pageSize) {
      html += "<span>第 " + S.pageNo + " / " + pages + " 页</span>" +
        "<button class='btn btn-sm' data-act='log-page' data-page='1'" +
        (S.pageNo <= 1 ? " disabled" : "") + ">首页</button>" +
        "<button class='btn btn-sm' data-act='log-page' data-page='" + (S.pageNo - 1) + "'" +
        (S.pageNo <= 1 ? " disabled" : "") + ">上一页</button>" +
        "<button class='btn btn-sm' data-act='log-page' data-page='" + (S.pageNo + 1) + "'" +
        (S.pageNo >= pages ? " disabled" : "") + ">下一页</button>" +
        "<button class='btn btn-sm' data-act='log-page' data-page='" + pages + "'" +
        (S.pageNo >= pages ? " disabled" : "") + ">末页</button>";
    }
    box.innerHTML = S.total ? html : "";
  }

  function queryString(page) {
    var params = ["page=" + (page || 1), "page_size=" + S.pageSize];
    if (S.keyword) params.push("keyword=" + encodeURIComponent(S.keyword));
    if (S.severity) params.push("severity=" + encodeURIComponent(S.severity));
    if (S.src) params.push("src_ip=" + encodeURIComponent(S.src));
    return params.join("&");
  }

  function noteMaxId(items) {
    S.lastId = items.reduce(function (max, item) {
      return Math.max(max, Number(item.id || 0));
    }, 0);
  }

  function loadSources() {
    if (!S.detailId) return;
    api("/api/logcenter/listeners/" + S.detailId + "/sources").then(function (res) {
      S.sources = res.items || [];
      var sel = $("#log-src");
      if (!sel) return;
      var keep = S.src;
      sel.innerHTML = "<option value=''>全部来源</option>" + S.sources.map(function (item) {
        return "<option value='" + esc(item.src_ip) + "'>" + esc(item.src_ip || "-") +
          "（" + num(item.cnt) + " 条）</option>";
      }).join("");
      sel.value = keep;
    }).catch(function () { /* 来源列表拿不到不影响看日志 */ });
  }

  function loadRecords(page) {
    if (!S.detailId) { renderDetailInfo(); renderRecords(); return; }
    if (page) S.pageNo = Number(page);
    api("/api/logcenter/listeners/" + S.detailId + "/records?" + queryString(S.pageNo))
      .then(function (res) {
        S.rows = res.items || [];
        S.total = Number(res.total || 0);
        S.pageNo = Number(res.page || 1);
        S.pageSize = Number(res.page_size || S.pageSize);
        noteMaxId(S.rows);
        renderDetailInfo();
        renderRecords();
      })
      .catch(function (err) { msg("#msg-log-detail", err.message, "error"); });
  }

  /** 实时刷新：按 after_id 取增量插到最前面，避免重复渲染整页。 */
  var following = false;    // 上一轮还没回来就不再发下一轮，别把慢查询堆成一串

  function follow() {
    if (!S.detailId || !S.follow || S.pageNo !== 1) return;
    if (following) return;
    // 首屏（loadRecords）还没回来的时候没有 lastId，这时发 after_id=0 等于让服务端
    // 从头算一遍全量（千万行级的 COUNT），实时刷新每 3 秒来一次就是把库拖死的元凶。
    // 等首屏拿到数据、有了 lastId，再开始跟增量。
    if (!S.lastId) return;
    following = true;
    var params = ["after_id=" + S.lastId, "page_size=" + FOLLOW_LIMIT];
    if (S.keyword) params.push("keyword=" + encodeURIComponent(S.keyword));
    if (S.severity) params.push("severity=" + encodeURIComponent(S.severity));
    if (S.src) params.push("src_ip=" + encodeURIComponent(S.src));
    return api("/api/logcenter/listeners/" + S.detailId + "/records?" + params.join("&"))
      .then(function (res) {
        var fresh = res.items || [];
        if (!fresh.length) return;
        // 增量接口不返回总数（省掉那次全表 COUNT），0 就保留原来显示的数字
        if (Number(res.total)) S.total = Number(res.total);
        fresh.reverse();                                  // 接口按 id 升序，页面上新的在最前
        S.rows = fresh.concat(S.rows).slice(0, FOLLOW_LIMIT);
        noteMaxId(fresh);
        renderRecords();
      })
      .catch(function () { /* 实时刷新失败不打扰用户，下一轮再试 */ })
      .then(function () { following = false; });
  }

  /** 定时器按「上一轮回来再排下一轮」走：服务端慢的时候不会把请求并发堆起来。 */
  function scheduleFollow() {
    stopTimer();
    // 离开详情页之后，在途的那一发回来还会走到这里，所以要连页面一起认，
    // 否则会在别的页面上继续排定时器。
    if (S.page !== "log-detail" || !S.detailId || !S.follow) return;
    S.timer = window.setTimeout(function () {
      S.timer = null;
      var pending = follow();
      if (pending && pending.then) pending.then(scheduleFollow, scheduleFollow);
      else scheduleFollow();
    }, REFRESH_MS);
  }

  function startTimer() {
    following = false;
    scheduleFollow();
  }

  function stopTimer() {
    if (S.timer) {
      window.clearTimeout(S.timer);
      S.timer = null;
    }
  }

  function loadDetail() {
    if (!S.detailId) {
      S.detailItem = null;
      renderDetailInfo();
      renderRecords();
      return;
    }
    var known = listenerById(S.detailId);
    if (known) S.detailItem = known;
    api("/api/logcenter/overview").then(function (res) {
      S.items = res.items || [];
      S.settings = res.settings || {};
      S.running = !!res.running;
      S.detailItem = listenerById(S.detailId) || S.detailItem;
      fillPicker();
      loadSources();
      loadRecords(1);
    }).catch(function (err) { msg("#msg-log-detail", err.message, "error"); });
  }

  function openRaw(recordId) {
    api("/api/logcenter/records/" + recordId + "/raw").then(function (res) {
      var r = res.record || {};
      openModal("<div class='modal-head'>" +
        "<div class='modal-head-text'><div class='modal-title'>日志原文</div>" +
        "<div class='modal-sub'>" + esc(r.time_text || "") + " · 来源 " + esc(r.src_ip || "-") +
        "</div></div><button class='modal-x' data-act='log-modal-close' title='关闭'>&times;</button></div>" +
        "<div class='modal-body'><table class='kv'>" +
        "<tr><th>Time</th><td class='mono'>" + esc(r.time_text || "") + "</td></tr>" +
        "<tr><th>Host</th><td class='mono'>" + esc(r.host || "") + "</td></tr>" +
        "<tr><th>Facility</th><td class='mono'>" + esc(r.facility || "") + "</td></tr>" +
        "<tr><th>Priority</th><td class='mono'>" + esc(r.priority) + " " + esc(r.severity || "") + "</td></tr>" +
        "<tr><th>Tag</th><td class='mono'>" + esc(r.tag || "") + "</td></tr>" +
        "<tr><th>Message</th><td>" + esc(r.message || "") + "</td></tr>" +
        "<tr><th>来源 IP</th><td class='mono'>" + esc(r.src_ip || "") + "</td></tr>" +
        "</table><label class='field'><span>原始报文</span>" +
        "<textarea rows='4' readonly>" + esc(r.raw || "") + "</textarea></label></div>" +
        "<div class='modal-foot'><button class='btn' data-act='log-modal-close'>关闭</button></div>");
    }).catch(function (err) { msg("#msg-log-detail", err.message, "error"); });
  }

  function saveDetailNow() {
    if (!S.detailId) return;
    api("/api/logcenter/listeners/" + S.detailId + "/save", { method: "POST", body: {} })
      .then(function (res) { msg("#msg-log-detail", savedText(res)); })
      .catch(function (err) { msg("#msg-log-detail", err.message, "error"); });
  }

  function clearDetail() {
    if (!S.detailId) return;
    var item = S.detailItem || {};
    confirmAsk({
      title: "清空日志明细",
      text: "确定清空实例「" + esc(item.name || S.detailId) + "」数据库里的日志明细？",
      note: "已经导出到文件的日志不受影响，但清空后「上次保存之后」的增量会重新从零开始。",
      okText: "清空",
    }).then(function (ok) {
      if (!ok) return;
      return api("/api/logcenter/listeners/" + S.detailId + "/clear", { method: "POST", body: {} })
        .then(function (res) {
          msg("#msg-log-detail", "已清空 " + num(res.removed) + " 条。");
          S.rows = [];
          S.total = 0;
          S.lastId = 0;
          loadDetail();
        })
        .catch(function (err) { msg("#msg-log-detail", err.message, "error"); });
    });
  }

  /* ------------------------------------------------------------ 页面切换 */
  /** 页面进出：列表页拉概览，明细页顺手把上一次看过的实例接上。 */
  async function enter(page) {
    S.page = page || "log-listeners";
    if (page === "log-detail") {
      await loadOverview();
      // 从没选过实例（例如直接从左侧导航点进来）时默认挑第一个，省一步点击
      if (!S.detailId && S.items.length) S.detailId = Number(S.items[0].id);
      S.pageNo = 1;
      S.lastId = 0;
      fillPicker();
      var sel = $("#log-pick");
      if (sel && S.detailId) sel.value = String(S.detailId);
      loadDetail();
      startTimer();
      return;
    }
    stopTimer();
    await loadOverview();
  }

  function leave() {
    stopTimer();
  }

  /* ------------------------------------------------------------ 事件 */
  var CLICK_ACTIONS = {
    "log-add": function () { openListenerModal(0); },
    "log-refresh": function () { msg("#msg-log-listeners", ""); loadOverview(true); },
    "log-edit": function (el) { openListenerModal(el.dataset.id); },
    "log-detail": function (el) { openDetail(el.dataset.id); },
    "log-test": function (el) { testListener(el.dataset.id); },
    "log-save-one": function (el) { saveOne(el.dataset.id); },
    "log-toggle": function (el) { toggleListener(el.dataset.id); },
    "log-del": function (el) { deleteListener(el.dataset.id); },
    "log-fw-open": function (el) { openListenerFirewall(el.dataset.id); },
    "log-fw-copy": function (el) { copyFwCommand(el.dataset.id, el); },
    "log-modal-close": function () { closeModal(); },
    "log-save": function (el) { submitListener(el.dataset.id); },
    "log-set-save": function () { saveSettings(); },
    "log-search": function () { readFilters(); loadRecords(1); },
    "log-reset": function () { resetFilters(); },
    "log-save-now": function () { saveDetailNow(); },
    "log-clear": function () { clearDetail(); },
    "log-page": function (el) { loadRecords(Number(el.dataset.page) || 1); },
    "log-raw": function (el) { openRaw(el.dataset.id); },
  };

  /** 把筛选控件里的当前值收进 state（查询 / 实时增量都用同一套条件）。 */
  function readFilters() {
    S.src = String((($("#log-src") || {}).value) || "");
    S.severity = String((($("#log-sev") || {}).value) || "");
    S.keyword = String((($("#log-keyword") || {}).value) || "").trim();
  }

  function setFilterControls() {
    var src = $("#log-src"); if (src) src.value = S.src;
    var sev = $("#log-sev"); if (sev) sev.value = S.severity;
    var kw = $("#log-keyword"); if (kw) kw.value = S.keyword;
  }

  function resetFilters() {
    S.src = "";
    S.severity = "";
    S.keyword = "";
    setFilterControls();
    loadRecords(1);
  }

  function onClick(event) {
    var el = event.target.closest ? event.target.closest("[data-act]") : null;
    if (!el) return;
    var fn = CLICK_ACTIONS[el.dataset.act];
    if (!fn) return;
    event.preventDefault();
    fn(el);
  }

  function onChange(event) {
    var el = event.target;
    if (!el) return;
    if (el.id === "log-pick") {
      if (el.value) openDetail(el.value);
      else { S.detailId = 0; S.detailItem = null; loadDetail(); }
      return;
    }
    if (el.id === "log-follow") {
      S.follow = !!el.checked;
      // 定时器是「一轮回来再排下一轮」，取消勾选后就不再往下排了；
      // 重新勾上要自己把链子接回去，否则实时刷新会一直是停的。
      if (S.page === "log-detail") scheduleFollow();
      return;
    }
    if (el.id === "log-src" || el.id === "log-sev") { readFilters(); loadRecords(1); }
  }

  function onKeydown(event) {
    if (event.key === "Escape") {
      var wrap = $("#log-modal");
      if (wrap && !wrap.classList.contains("hidden")) closeModal();
      return;
    }
    if (event.key !== "Enter" || event.target.id !== "log-keyword") return;
    event.preventDefault();
    readFilters();
    loadRecords(1);
  }

  function boot() {
    document.addEventListener("click", onClick);
    document.addEventListener("change", onChange);
    document.addEventListener("keydown", onKeydown);
    var follow = $("#log-follow");
    if (follow) S.follow = !!follow.checked;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }

  window.LogCenter = { enter: enter, leave: leave };
})();
