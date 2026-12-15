/* TFTP 服务：给交换机 / 路由器备份、下发配置文件
 *
 * 目录约定：share/ 放管理员上传的文件，设备 tftp get 从这里取；
 *           backup/<设备IP>/ 存设备 tftp put 上来的配置备份。
 */
(function () {
  "use strict";

  const util = window.Monitor.util;
  const { esc, api, setText, num, fmtTs, confirmModal, copyText } = util;

  const $ = (selector) => document.querySelector(selector);

  const S = {
    active: false,
    page: "tftp",
    timer: null,
    status: null,
    files: [],
    transfers: [],
    busy: false,
  };

  /* ======================= 小工具 ======================= */

  function flash(text, kind) {
    // 页面顶部那条消息条不再使用，提示统一走全局浮窗
    const box = $("#msg-tftp");
    if (box) box.innerHTML = "";
    if (window.Toast) window.Toast.show(text, kind);
  }

  function stopTimer() {
    if (S.timer) {
      clearTimeout(S.timer);
      S.timer = null;
    }
  }

  function scheduleRefresh() {
    stopTimer();
    // 页面只在自己可见时刷新，别在后台空转
    S.timer = setTimeout(() => {
      S.timer = null;
      if (S.active) {
        load(false);
      }
    }, 15000);
  }

  function bytesText(size) {
    let value = Number(size) || 0;
    const units = ["B", "KB", "MB", "GB"];
    let index = 0;
    while (value >= 1024 && index < units.length - 1) {
      value /= 1024;
      index += 1;
    }
    return (index === 0 ? value.toFixed(0) : value.toFixed(1)) + " " + units[index];
  }

  function timeText(ts) {
    const value = Number(ts) || 0;
    if (!value) return "--";
    return fmtTs(value) || "--";
  }

  function stateBadge(status) {
    if (status.running) return "<span class='badge ok'>运行中</span>";
    if (status.enabled) return "<span class='badge err'>启动失败</span>";
    return "<span class='badge ip'>已停止</span>";
  }

  /** 手工放行命令：程序不是以管理员身份启动时「一键放行」会失败，
   * 把这条命令粘到「管理员 PowerShell」里执行一次效果一样。
   * 端口跟着实际配置走（后端带 fw.cmd 就用它，只在拿不到时按页面端口兜底），不写死 69。 */
  function fwCommand(fw) {
    const port = num(fw.port, 69);
    if (fw.cmd) return String(fw.cmd);
    const protocol = String(fw.protocol || "UDP").toUpperCase();
    return "netsh advfirewall firewall add rule name=\"" +
      (fw.rule || ("网络综合管理系统-TFTP-" + port + "-" + protocol)) +
      "\" dir=in action=allow protocol=" + protocol + " localport=" + port;
  }

  /** 命令 + 「复制命令」按钮：未放行、未检测两种状态都给，现场照着敲一遍就能修好。 */
  function fwCommandHtml(fw) {
    return "<div class='cmd-box'>" +
      "<pre class='cmd-pre'>" + esc(fwCommand(fw)) + "</pre>" +
      "<button class='btn btn-sm' data-act='tftp-fw-copy'>复制命令</button>" +
      "</div>" +
      "<div class='muted small'>没有管理员权限（程序不是以管理员身份启动）时，" +
      "把上面的命令粘到「管理员 PowerShell」里执行一次即可。</div>";
  }

  /* 入站端口有没有放行：服务在跑但规则没有，是现场最常见的一种「查不出原因」——
   * 设备超时、服务端却一条记录都没有，因为包在防火墙那层就被丢了。 */
  function renderFirewall(status) {
    const cell = $("#tftp-firewall");
    if (!cell) return;
    const fw = status.firewall || {};
    const port = num(fw.port, 69);
    if (fw.supported === false) {
      cell.innerHTML = "<span class='muted'>非 Windows 系统，无需检测</span>";
      return;
    }
    if (fw.allowed === true) {
      cell.innerHTML = "<span class='badge ok'>已放行</span>" +
        "<div class='muted small'>" + esc(fw.reason || "") + "</div>";
      return;
    }
    if (fw.allowed === false) {
      cell.innerHTML = "<span class='badge err'>未放行</span> " +
        "<button class='btn btn-sm btn-primary' data-act='tftp-fw-open'>一键放行 UDP " +
        num(port, 69) + "</button>" +
        "<div class='muted small'>" + esc(fw.reason || "") + "</div>" +
        "<div class='muted small'>" + esc(fw.detail || "") + "</div>" +
        fwCommandHtml(fw);
      return;
    }
    // allowed 为 null：这次没检测出来，只提示不报警，免得把人带偏；
    // 顺带把手工命令给出来——现场多半就是权限不够、或者规则是别人用别的名字建的
    cell.innerHTML = "<span class='badge ip'>未检测</span>" +
      "<div class='muted small'>" + esc(fw.reason || "") + " " + esc(fw.detail || "") + "</div>" +
      fwCommandHtml(fw);
  }

  /* ======================= 渲染 ======================= */

  function renderStatus(status) {
    S.status = status;
    const cfg = status.settings || {};

    const state = $("#tftp-state");
    if (state) state.innerHTML = stateBadge(status);

    setText("#tftp-addr", status.running
      ? String(cfg.bind_ip || "0.0.0.0") + " : UDP " + num(cfg.port, 69)
      : "未监听");

    const ips = (status.local_ips || []).join("、") || "--";
    const ipsCell = $("#tftp-ips");
    if (ipsCell) {
      ipsCell.innerHTML = esc(ips) +
        "<div class='muted small'>设备上就填这里的地址，挑跟设备同网段的那个</div>";
    }

    setText("#tftp-root", status.root || "--");
    setText("#tftp-counters",
      "收到备份 " + num(status.received, 0) + " 次 · 下发文件 " + num(status.sent, 0) +
      " 次 · 失败 " + num(status.failed, 0) + " 次");
    setText("#tftp-usage",
      num(status.file_count, 0) + " 个文件，共 " + bytesText(status.total_size));

    renderFirewall(status);

    setText("#tftp-logpath", status.log_path
      ? "最近 300 条，保存在 " + status.log_path
      : "最近 300 条，会落盘保存，重启后仍在");

    const hint = $("#tftp-hint");
    if (hint) {
      if (status.error) {
        hint.innerHTML = "<b style='color:#b91c1c'>" + esc(status.error) + "</b>";
      } else {
        hint.innerHTML =
          "设备侧备份：<code>tftp " + esc((status.local_ips || ["本机地址"])[0]) +
          " put startup.cfg</code>　下发：<code>tftp " +
          esc((status.local_ips || ["本机地址"])[0]) + " get 文件名</code>" +
          "<br>端口是 UDP，" + num(cfg.port, 69) + " 需要放行入站，" +
          "上表「防火墙放行」显示「未放行」时点一下按钮即可；改端口后要重启服务才生效。";
      }
    }

    // 表单只在用户没有正在编辑时回填，避免刷新把输入冲掉
    const form = $("#tftp-bind");
    if (form && document.activeElement !== form) {
      $("#tftp-bind").value = cfg.bind_ip || "0.0.0.0";
      $("#tftp-port").value = num(cfg.port, 69);
      $("#tftp-block").value = num(cfg.max_block, 1024);
      $("#tftp-timeout").value = num(cfg.timeout, 5);
      $("#tftp-maxsize").value = num(cfg.max_size_mb, 200);
      $("#tftp-keep").value = num(cfg.keep_days, 180);
      $("#tftp-read").checked = !!cfg.allow_read;
      $("#tftp-write").checked = !!cfg.allow_write;
    }
  }

  function renderFiles(items) {
    S.files = items;
    const body = $("#tftp-file-body");
    const empty = $("#tftp-file-empty");
    if (!body) return;
    if (!items.length) {
      body.innerHTML = "";
      if (empty) empty.classList.remove("hidden");
      return;
    }
    if (empty) empty.classList.add("hidden");

    body.innerHTML = items.map((item) => {
      const isBackup = item.kind === "backup";
      const source = isBackup
        ? "<span class='badge info'>设备备份</span>"
        : "<span class='badge ok'>待下发</span>";
      const who = isBackup
        ? esc(item.device_name || "未登记设备") +
          "<div class='dev-sub mono'>" + esc(item.ip || "--") + "</div>"
        : "<span class='muted'>share 目录</span>";
      return "<tr>" +
        "<td class='mono small'>" + esc(item.name) + "</td>" +
        "<td>" + source + "</td>" +
        "<td>" + who + "</td>" +
        "<td class='num'>" + bytesText(item.size) + "</td>" +
        "<td class='small'>" + timeText(item.mtime) + "</td>" +
        "<td class='num'>" +
          "<button class='btn btn-sm' data-act='tftp-download' data-path='" + esc(item.path) + "'>下载</button> " +
          "<button class='btn btn-sm danger' data-act='tftp-delete' data-path='" + esc(item.path) +
            "' data-name='" + esc(item.name) + "'>删除</button>" +
        "</td></tr>";
    }).join("");
  }

  function renderTransfers(items) {
    S.transfers = items;
    const body = $("#tftp-xfer-body");
    const empty = $("#tftp-xfer-empty");
    if (!body) return;
    if (!items.length) {
      body.innerHTML = "";
      if (empty) empty.classList.remove("hidden");
      return;
    }
    if (empty) empty.classList.add("hidden");

    body.innerHTML = items.map((item) => {
      const ok = !!item.ok;
      const result = ok
        ? "<span class='badge ok'>成功</span>" +
          (item.note ? "<div class='muted small'>" + esc(item.note) + "</div>" : "")
        : "<span class='badge err'>失败</span>" +
          "<div class='muted small'>" + esc(item.error || "未知原因") + "</div>";
      return "<tr class='" + (ok ? "" : "row-alert") + "'>" +
        "<td class='small mono'>" + timeText(item.ts) + "</td>" +
        "<td>" + esc(item.op_text || "--") + "</td>" +
        "<td>" + esc(item.device_name || item.ip || "--") +
          "<div class='dev-sub mono'>" + esc(item.ip || "--") + "</div></td>" +
        "<td class='mono small'>" + esc(item.file || "--") + "</td>" +
        "<td class='num'>" + (ok ? bytesText(item.size) : "--") + "</td>" +
        "<td>" + result + "</td>" +
        "<td class='num small'>" + num(item.cost_ms, 0) + " ms</td>" +
        "</tr>";
    }).join("");
  }

  /* ======================= 数据 ======================= */

  async function load(showError) {
    if (!S.active) return;
    try {
      const status = await api("/api/tftp/status");
      renderStatus(status);
      const [files, transfers] = await Promise.all([
        api("/api/tftp/files"),
        api("/api/tftp/transfers"),
      ]);
      renderFiles(files.items || []);
      renderTransfers(transfers.items || []);
      if (showError !== false) flash("");
    } catch (err) {
      if (err && err.status === 401) {
        window.location.href = "/";
        return;
      }
      flash(err && err.message ? err.message : "读取 TFTP 状态失败");
    } finally {
      scheduleRefresh();
    }
  }

  /* 刷新前先让后台重查一次防火墙（结果有 30 秒缓存，正常轮询不必每次都跑 netsh），
   * 这样管理员在别处改了规则，点一下刷新就能看到最新结论。 */
  async function runFwCheck() {
    try {
      await api("/api/tftp/firewall?force=1");
    } catch (err) {
      // 检测本身失败不算刷新失败，继续走普通刷新
    }
    await load(true);
  }

  async function run(action, okText) {
    if (S.busy) return;
    S.busy = true;
    try {
      const data = await action();
      renderStatus(data);
      await load(false);
      flash(okText, "ok");
    } catch (err) {
      flash(err && err.message ? err.message : "操作失败");
    } finally {
      S.busy = false;
    }
  }

  /* ======================= 事件 ======================= */

  const CLICK_ACTIONS = {
    "tftp-start": () => run(() => api("/api/tftp/start", { method: "POST" }), "TFTP 服务已启动"),
    "tftp-stop": async () => {
      const ok = await confirmModal({
        title: "停止 TFTP 服务",
        text: "停止后设备端的 tftp 命令会直接超时，已备份的文件不受影响。确定停止吗？",
      });
      if (!ok) return;
      run(() => api("/api/tftp/stop", { method: "POST" }), "TFTP 服务已停止");
    },
    "tftp-restart": () => run(() => api("/api/tftp/restart", { method: "POST" }), "TFTP 服务已重启"),
    "tftp-refresh": () => runFwCheck(),
    // 复制手工放行命令：程序不是管理员身份启动时，就靠这条命令救场
    "tftp-fw-copy": (el) => {
      copyText(fwCommand((S.status && S.status.firewall) || {}), el);
    },
    // 一键放行：加一条入站规则。没有管理员权限会失败，失败原因直接显示出来；
    // 确认框里把手工命令也带上，免得失败后还要回页面找
    "tftp-fw-open": async () => {
      const fw = (S.status && S.status.firewall) || {};
      const ok = await confirmModal({
        title: "放行 TFTP 端口",
        text: "将在本机防火墙加一条入站放行规则（UDP " + num(fw.port, 69) +
          "，规则名「" + esc(fw.rule || "网络综合管理系统-TFTP-端口-UDP") + "」）。" +
          "同名规则会先删后加，不会重复堆积。确定放行吗？" +
          "<br><br>需要管理员权限；失败时可以用管理员 PowerShell 手工执行：" +
          "<pre class='cmd-pre'>" + esc(fwCommand(fw)) + "</pre>",
      });
      if (!ok) return;
      run(async () => {
        const data = await api("/api/tftp/firewall/open", { method: "POST" });
        if (data.ok === false) throw new Error(data.message || "放行失败");
        return data;
      }, "已放行，设备可以连过来了");
    },
    "tftp-save": () => {
      const body = {
        bind_ip: $("#tftp-bind").value.trim() || "0.0.0.0",
        port: Number($("#tftp-port").value),
        max_block: Number($("#tftp-block").value),
        timeout: Number($("#tftp-timeout").value),
        max_size_mb: Number($("#tftp-maxsize").value),
        keep_days: Number($("#tftp-keep").value),
        allow_read: $("#tftp-read").checked,
        allow_write: $("#tftp-write").checked,
      };
      run(() => api("/api/tftp/settings", { method: "POST", body: body }),
        "参数已保存" + (S.status && S.status.running ? "，服务已按新参数重启" : ""));
    },
    "tftp-upload": () => {
      const input = $("#tftp-file");
      if (input) {
        input.value = "";
        input.click();
      }
    },
    "tftp-cleanup": async () => {
      const days = S.status ? num(S.status.settings.keep_days, 180) : 180;
      const ok = await confirmModal({
        title: "清理过期备份",
        text: "将删除 backup 目录里超过 " + days + " 天的备份文件，删除后不可恢复。确定继续吗？",
      });
      if (!ok) return;
      try {
        const data = await api("/api/tftp/cleanup", { method: "POST", body: { days: days } });
        await load(false);
        flash(data.removed
          ? "已清理 " + data.removed + " 个超过 " + days + " 天的备份"
          : "没有超过 " + days + " 天的备份需要清理", "ok");
      } catch (err) {
        flash(err && err.message ? err.message : "清理失败");
      }
    },
    "tftp-download": (el) => {
      const path = el.getAttribute("data-path") || "";
      window.location.href = "/api/tftp/files/download?path=" + encodeURIComponent(path);
    },
    "tftp-delete": async (el) => {
      const path = el.getAttribute("data-path") || "";
      const name = el.getAttribute("data-name") || path;
      const ok = await confirmModal({
        title: "删除文件",
        text: "确定删除「" + esc(name) + "」吗？删除后不可恢复。",
      });
      if (!ok) return;
      try {
        // 删除接口只认 DELETE，单独调，走不了带 JSON body 的 api() 之外的路径
        const res = await fetch("/api/tftp/files", {
          method: "DELETE",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: path }),
        });
        const data = await res.json().catch(() => null);
        if (!res.ok || !data || data.ok === false) {
          throw new Error((data && data.error) || "删除失败");
        }
        await load(false);
        flash("已删除「" + name + "」", "ok");
      } catch (err) {
        flash(err && err.message ? err.message : "删除失败");
      }
    },
  };

  function onClick(event) {
    const el = event.target.closest("[data-act]");
    if (!el) return;
    const fn = CLICK_ACTIONS[el.getAttribute("data-act")];
    if (!fn) return;
    event.preventDefault();
    fn(el);
  }

  async function uploadFile(file) {
    const form = new FormData();
    form.append("file", file);
    try {
      // 上传是 multipart，不能走 util.api()（它会强制按 JSON 序列化）
      const res = await fetch("/api/tftp/files", {
        method: "POST",
        credentials: "same-origin",
        body: form,
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data || data.ok === false) {
        throw new Error((data && data.error) || "上传失败");
      }
      await load(false);
      flash("已上传到 share：" + (data.file && data.file.name ? data.file.name : file.name), "ok");
    } catch (err) {
      flash(err && err.message ? err.message : "上传失败");
    }
  }

  function onChange(event) {
    const el = event.target;
    if (el && el.id === "tftp-file" && el.files && el.files[0]) {
      uploadFile(el.files[0]);
    }
  }

  document.addEventListener("click", onClick);
  document.addEventListener("change", onChange);

  /* ======================= 页面入口 ======================= */

  function enter() {
    stopTimer();
    S.active = true;
    flash("");
    load(true);
  }

  function leave() {
    S.active = false;
    stopTimer();
    flash("");
  }

  window.Tftp = { enter: enter, leave: leave };
})();
