/* 70NAC 管理端：规则 / 默认策略 / 调试 / 设置，全部即时生效，无「保存」按钮 */
(function () {
  "use strict";

  var $ = function (sel) { return document.querySelector(sel); };
  var state = { rules: [], status: null, editing: null };

  // ------------------------------------------------------------------ 工具
  function esc(text) {
    return String(text == null ? "" : text)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function toast(message, kind) {
    var box = document.createElement("div");
    box.className = "toast" + (kind ? " " + kind : "");
    box.textContent = message;
    $("#toast-wrap").appendChild(box);
    setTimeout(function () { box.remove(); }, kind === "err" ? 4200 : 2400);
  }

  function api(path, method, body) {
    return fetch(path, {
      method: method || "GET",
      headers: { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body)
    }).then(function (resp) {
      return resp.json().catch(function () { return { ok: false, error: "服务端返回异常" }; })
        .then(function (data) {
          if (!resp.ok || data.ok === false) {
            throw new Error(data.error || ("请求失败 " + resp.status));
          }
          return data;
        });
    });
  }

  // ------------------------------------------------------------------ 选项卡
  $("#tabs").addEventListener("click", function (event) {
    var btn = event.target.closest(".tab");
    if (!btn) { return; }
    document.querySelectorAll(".tab").forEach(function (t) { t.classList.remove("active"); });
    document.querySelectorAll(".pane").forEach(function (p) { p.classList.remove("active"); });
    btn.classList.add("active");
    $("#pane-" + btn.dataset.tab).classList.add("active");
    if (btn.dataset.tab === "settings") { loadStatus(); }
  });

  // ------------------------------------------------------------------ 状态
  function loadStatus() {
    return api("/api/status").then(function (data) {
      state.status = data;
      $("#chip-rules").textContent = "规则 " + data.rule_enabled + "/" + data.rule_total;
      $("#chip-port").textContent = "端口 " + data.port;
      $("#chip-version").textContent = "v" + data.version;
      $("#kv-hostname").textContent = data.hostname || "—";
      $("#kv-datadir").textContent = data.data_dir || "—";
      $("#kv-webdir").textContent = data.web_dir || "—";
      $("#kv-time").textContent = data.server_time || "—";
      var urls = (data.urls || []).filter(function (u) { return u.indexOf("127.") === -1; });
      var main = urls.length ? urls[0] : (data.urls || ["http://127.0.0.1:" + data.port + "/"])[0];
      $("#client-url").value = main.replace(/\/$/, "");
      $("#web-host").value = data.host || "";
      $("#web-port").value = data.port || "";
      return data;
    });
  }

  // ------------------------------------------------------------------ 规则
  function visibleRules() {
    var keyword = $("#rule-search").value.trim().toLowerCase();
    var onlyEnabled = $("#rule-enabled-only").checked;
    return state.rules.filter(function (rule) {
      if (onlyEnabled && !rule.enabled) { return false; }
      if (!keyword) { return true; }
      var text = [rule.summary, rule.url, rule.remark,
        rule.kind === "url" ? "外部网址" : "内置提示页"].join(" ").toLowerCase();
      return text.indexOf(keyword) !== -1;
    });
  }

  function renderRules() {
    var body = $("#rules-body");
    var list = visibleRules();
    var order = 0;
    var html = list.map(function (rule) {
      var badge = "—";
      if (rule.enabled) { order += 1; badge = order; }
      var target;
      if (rule.kind === "url") {
        target = '<a class="link-cell" href="' + esc(rule.url) + '" target="_blank" rel="noreferrer">'
          + esc(rule.url) + "</a>";
      } else {
        target = '<span class="tag tag-notice">内置提示页</span>';
      }
      return '<tr data-id="' + rule.id + '"' + (rule.enabled ? "" : ' class="disabled"') + ">"
        + '<td><span class="order-badge">' + badge + "</span></td>"
        + '<td class="mono">' + esc(rule.summary) + "</td>"
        + '<td><span class="tag ' + (rule.kind === "url" ? "tag-url" : "tag-notice") + '">'
        + esc(rule.kind_text) + "</span></td>"
        + "<td>" + target + "</td>"
        + "<td>" + (rule.remark ? esc(rule.remark) : '<span style="color:#b6bdc9">—</span>') + "</td>"
        + '<td><label class="mini-switch"><input type="checkbox" data-act="toggle"'
        + (rule.enabled ? " checked" : "") + " /><span></span></label></td>"
        + '<td><div class="ops">'
        + '<button class="btn btn-ghost btn-sm" data-act="edit">编辑</button>'
        + '<button class="btn btn-danger btn-sm" data-act="del">删除</button>'
        + "</div></td></tr>";
    }).join("");
    body.innerHTML = html;
    $("#rules-empty").classList.toggle("hidden", list.length > 0);
    var enabledCount = state.rules.filter(function (r) { return r.enabled; }).length;
    $("#rule-count").textContent = "共 " + state.rules.length + " 条，启用 "
      + enabledCount + " 条" + (list.length !== state.rules.length ? "（当前显示 " + list.length + " 条）" : "");
  }

  function loadRules() {
    return api("/api/rules").then(function (data) {
      state.rules = data.rules || [];
      renderRules();
      $("#chip-rules").textContent = "规则 " + data.enabled + "/" + data.total;
    });
  }

  $("#rule-search").addEventListener("input", renderRules);
  $("#rule-enabled-only").addEventListener("change", renderRules);

  $("#rules-body").addEventListener("click", function (event) {
    var row = event.target.closest("tr");
    if (!row) { return; }
    var id = parseInt(row.dataset.id, 10);
    var act = event.target.dataset ? event.target.dataset.act : null;
    if (act === "edit") {
      openRuleModal(state.rules.filter(function (r) { return r.id === id; })[0]);
    } else if (act === "del") {
      var rule = state.rules.filter(function (r) { return r.id === id; })[0];
      if (!confirm("删除规则「" + rule.summary + "」？删除后该 IP 会走默认策略。")) { return; }
      api("/api/rules/" + id, "DELETE").then(function () {
        toast("已删除", "ok");
        return loadRules();
      }).catch(function (err) { toast(err.message, "err"); });
    }
  });

  $("#rules-body").addEventListener("change", function (event) {
    if (!event.target.dataset || event.target.dataset.act !== "toggle") { return; }
    var row = event.target.closest("tr");
    var id = parseInt(row.dataset.id, 10);
    var enabled = event.target.checked;
    api("/api/rules/" + id + "/toggle", "POST", { enabled: enabled }).then(function () {
      toast(enabled ? "已启用，立即生效" : "已停用，立即生效", "ok");
      return loadRules();
    }).catch(function (err) {
      toast(err.message, "err");
      event.target.checked = !enabled;
    });
  });

  // ------------------------------------------------------------ 规则弹窗
  function setSeg(container, value) {
    container.querySelectorAll(".seg-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.dataset.value === value);
    });
  }

  function segValue(container) {
    var btn = container.querySelector(".seg-btn.active");
    return btn ? btn.dataset.value : "";
  }

  function syncModalFields() {
    var matchType = segValue($("#match-type-seg"));
    $("#field-ip").classList.toggle("hidden", matchType !== "ip");
    $("#field-cidr").classList.toggle("hidden", matchType !== "cidr");
    $("#field-range").classList.toggle("hidden", matchType !== "range");
    $("#field-url").classList.toggle("hidden", segValue($("#kind-seg")) !== "url");
  }

  function openRuleModal(rule) {
    state.editing = rule || null;
    $("#rule-modal-title").textContent = rule ? "编辑规则" : "新增规则";
    $("#rule-error").classList.add("hidden");
    setSeg($("#match-type-seg"), rule ? rule.match_type : "ip");
    setSeg($("#kind-seg"), rule ? rule.kind : "url");
    $("#rule-addr").value = rule && rule.match_type === "ip" ? rule.addr : "";
    $("#rule-cidr").value = rule && rule.match_type === "cidr"
      ? rule.addr + "/" + rule.mask : "";
    $("#rule-start").value = rule ? rule.start_ip || "" : "";
    $("#rule-end").value = rule ? rule.end_ip || "" : "";
    $("#rule-url").value = rule ? rule.url || "" : "";
    $("#rule-remark").value = rule ? rule.remark || "" : "";
    $("#rule-enabled").checked = rule ? !!rule.enabled : true;
    syncModalFields();
    $("#rule-modal").classList.remove("hidden");
    setTimeout(function () { $("#rule-addr").focus(); }, 30);
  }

  function closeRuleModal() { $("#rule-modal").classList.add("hidden"); }

  $("#btn-add-rule").addEventListener("click", function () { openRuleModal(null); });
  $("#match-type-seg").addEventListener("click", function (event) {
    if (event.target.classList.contains("seg-btn")) {
      setSeg($("#match-type-seg"), event.target.dataset.value);
      syncModalFields();
    }
  });
  $("#kind-seg").addEventListener("click", function (event) {
    if (event.target.classList.contains("seg-btn")) {
      setSeg($("#kind-seg"), event.target.dataset.value);
      syncModalFields();
    }
  });
  $("#rule-modal").addEventListener("click", function (event) {
    if (event.target.dataset && event.target.dataset.close) { closeRuleModal(); }
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !$("#rule-modal").classList.contains("hidden")) {
      closeRuleModal();
    }
  });

  $("#btn-save-rule").addEventListener("click", function () {
    var matchType = segValue($("#match-type-seg"));
    var payload = {
      match_type: matchType,
      addr: matchType === "cidr" ? $("#rule-cidr").value.trim() : $("#rule-addr").value.trim(),
      start_ip: $("#rule-start").value.trim(),
      end_ip: $("#rule-end").value.trim(),
      kind: segValue($("#kind-seg")),
      url: $("#rule-url").value.trim(),
      remark: $("#rule-remark").value.trim(),
      enabled: $("#rule-enabled").checked ? 1 : 0
    };
    var path = state.editing ? "/api/rules/" + state.editing.id : "/api/rules";
    api(path, state.editing ? "PUT" : "POST", payload).then(function () {
      closeRuleModal();
      toast(state.editing ? "已保存，立即生效" : "已新增，立即生效", "ok");
      return loadRules();
    }).catch(function (err) {
      var box = $("#rule-error");
      box.textContent = err.message;
      box.classList.remove("hidden");
    });
  });

  // ------------------------------------------------------------ 导入导出
  $("#btn-export").addEventListener("click", function () {
    window.location.href = "/api/rules/export";
  });

  $("#btn-import").addEventListener("click", function () { $("#file-import").click(); });

  $("#file-import").addEventListener("change", function (event) {
    var file = event.target.files[0];
    event.target.value = "";
    if (!file) { return; }
    var reader = new FileReader();
    reader.onload = function () {
      var parsed;
      try {
        parsed = JSON.parse(reader.result);
      } catch (err) {
        toast("文件不是合法的 JSON", "err");
        return;
      }
      var replace = confirm("导入方式：\n\n【确定】整体覆盖 —— 先清空现有规则，再写入文件里的规则\n"
        + "【取消】追加导入 —— 保留现有规则，重复条件会被拒绝");
      var body = parsed && parsed.rules ? { rules: parsed.rules, replace: replace } : { rules: parsed, replace: replace };
      api("/api/rules/import", "POST", body).then(function (data) {
        toast("已导入 " + data.count + " 条规则", "ok");
        return loadRules();
      }).catch(function (err) { toast(err.message, "err"); });
    };
    reader.readAsText(file, "utf-8");
  });

  // ------------------------------------------------------- 默认策略 / 提示页
  function syncPolicyFields() {
    var checked = document.querySelector('input[name="policy"]:checked');
    var mode = checked ? checked.value : "notice";
    $("#policy-url-field").classList.toggle("hidden", mode !== "url");
  }

  document.querySelectorAll('input[name="policy"]').forEach(function (radio) {
    radio.addEventListener("change", function () {
      syncPolicyFields();
      savePolicy();
    });
  });

  function savePolicy() {
    var checked = document.querySelector('input[name="policy"]:checked');
    return api("/api/settings", "PUT", {
      default_policy: { mode: checked.value, url: $("#policy-url").value.trim() }
    }).then(function () {
      toast("默认策略已生效", "ok");
    }).catch(function (err) { toast(err.message, "err"); });
  }

  $("#policy-url").addEventListener("blur", function () {
    var checked = document.querySelector('input[name="policy"]:checked');
    if (checked && checked.value === "url") { savePolicy(); }
  });

  ["#notice-title", "#notice-body"].forEach(function (sel) {
    $(sel).addEventListener("blur", function () {
      api("/api/settings", "PUT", {
        notice: { title: $("#notice-title").value.trim(), body: $("#notice-body").value.trim() }
      }).then(function () { toast("提示页已保存，立即生效", "ok"); })
        .catch(function (err) { toast(err.message, "err"); });
    });
  });

  $("#btn-preview-notice").addEventListener("click", function () {
    window.open("/notice", "_blank");
  });

  // ------------------------------------------------------------ 匹配调试
  function runDebug() {
    var ip = $("#debug-ip").value.trim();
    if (!ip) { toast("先填一个 IP", "err"); return; }
    api("/api/test-match", "POST", { ip: ip }).then(function (data) {
      var modeText = { url: "打开外部网址", notice: "显示内置提示页", none: "不打开任何页面" }[data.mode];
      var hit = data.matched
        ? '命中规则 #' + data.rule_id + "（<span class='mono'>" + esc(data.rule_text) + "</span>）"
        : "没有命中任何规则，走默认策略";
      var html = '<div class="debug-mode ' + data.mode + '">' + modeText + "</div>"
        + '<div class="debug-line"><b>匹配结果</b>' + hit + "</div>"
        + '<div class="debug-line"><b>来源 IP</b><span class="mono">' + esc(data.source_ip) + "</span></div>";
      if (data.mode === "url") {
        html += '<div class="debug-line"><b>打开网址</b><a class="link-cell" href="'
          + esc(data.url) + '" target="_blank" rel="noreferrer">' + esc(data.url) + "</a></div>";
      } else if (data.mode === "notice") {
        html += '<div class="debug-line"><b>提示页标题</b>' + esc(data.title) + "</div>"
          + '<div class="debug-line"><b>提示页正文</b>' + esc(data.body) + "</div>";
      }
      var box = $("#debug-result");
      box.innerHTML = html;
      box.classList.remove("hidden");
    }).catch(function (err) { toast(err.message, "err"); });
  }

  $("#btn-debug").addEventListener("click", runDebug);
  $("#debug-ip").addEventListener("keydown", function (event) {
    if (event.key === "Enter") { runDebug(); }
  });

  // ------------------------------------------------------------ 系统设置
  function saveWeb(reload) {
    var host = $("#web-host").value.trim() || "0.0.0.0";
    var port = parseInt($("#web-port").value, 10);
    api("/api/settings", "PUT", { web: { host: host, port: port } }).then(function (data) {
      if (data.need_restart) {
        toast("监听方式已保存，重启服务端后生效", "ok");
        $("#web-restart-tip").textContent = "监听地址 / 端口改过了，重启服务端后才会生效。";
      } else {
        $("#web-restart-tip").textContent = "";
        if (reload) { toast("已保存", "ok"); }
      }
      if (reload) { loadStatus(); }
    }).catch(function (err) { toast(err.message, "err"); });
  }

  $("#web-host").addEventListener("blur", function () { saveWeb(false); });
  $("#web-port").addEventListener("blur", function () { saveWeb(false); });

  $("#btn-copy-url").addEventListener("click", function () {
    var input = $("#client-url");
    input.select();
    input.setSelectionRange(0, 999);
    var done = false;
    try { done = document.execCommand("copy"); } catch (err) { done = false; }
    if (!done && navigator.clipboard) {
      navigator.clipboard.writeText(input.value);
    }
    toast("已复制：" + input.value, "ok");
  });

  // ------------------------------------------------------------ 初始化
  function loadSettings() {
    return api("/api/settings").then(function (data) {
      var mode = (data.default_policy && data.default_policy.mode) || "notice";
      var radio = document.querySelector('input[name="policy"][value="' + mode + '"]');
      if (radio) { radio.checked = true; }
      $("#policy-url").value = (data.default_policy && data.default_policy.url) || "";
      $("#notice-title").value = (data.notice && data.notice.title) || "";
      $("#notice-body").value = (data.notice && data.notice.body) || "";
      syncPolicyFields();
    });
  }

  Promise.all([loadStatus(), loadRules(), loadSettings()]).catch(function (err) {
    toast("加载失败：" + err.message, "err");
  });
})();
