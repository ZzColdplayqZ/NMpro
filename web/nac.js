/* ==========================================================================
   网络设备配置管理 + 网络访问控制模块（网页端）
   页面：网络设备配置管理（设备列表 / 远程连接 / 命令模板 / 执行记录）
         网络访问控制（MAC 地址认证，侧边栏独立分组）
   对话框：账号管理（SSH 账号库，入口在设备列表页「添加设备」旁边）
   数据：/api/nac/devices、/api/nac/accounts、/api/nac/sessions
   入口：app.js 的 go() 调用 Nac.enter(page)，离开时调 Nac.leave()
   说明：设备清单复用设备监控的 devices 表（SSH 凭据就在那条记录上），
         远程连接是"轮询式"控制台：后端维持一条 paramiko 会话，
         前端定时拉增量输出，输入的命令原样下发到设备。
   ========================================================================== */
(function () {
  "use strict";

  if (!window.Monitor || !window.Monitor.util) {
    console.warn("nac.js 依赖 monitor.js 暴露的公共工具，请确认它已先加载");
    return;
  }
  const { esc, api, qs, fmtTs, ago, setText, modalShell, confirmModal } = window.Monitor.util;

  const $ = (s, r) => (r || document).querySelector(s);

  const POLL_MS = 800;        // 控制台拉取增量输出的间隔
  const SSH_TEXT = { ok: "正常", fail: "失败", "": "未测试" };
  const SSH_BADGE = { ok: "on", fail: "off", "": "ip" };

  // 这些是各页面顶部消息条（#msg-xxx）的 id；nac-acct 是账号库对话框里的那条
  const PAGE_IDS = ["nac-devices", "nac-remote", "nac-acct",
                    "nac-templates", "nac-mac", "nac-portal", "nac-records"];

  const S = {
    page: "",
    devices: [],
    accounts: [],
    ready: false,
    keyword: "",
    sess: null,      // { sid, cursor, deviceId, deviceName, timer }
    // ── 命令模板页
    templates: [],
    kinds: [],
    varTypes: [],
    macFormats: [],
    defaultFormat: "hy-uc",
    timeFormats: [],        // 时间变量的格式候选（来自后端，值就是 strftime 格式）
    defaultTimeFormat: "%Y-%m-%d %H:%M:%S",
    deviceFields: [],       // 设备变量能取哪些设备字段
    saveRoot: "",           // 「保存输出结果」相对路径的落脚点（后端给的数据目录\nac_output）
    saveFocus: null,        // 变量按钮要点进哪个框（输出目录 / 文件名）
    // ── MAC 认证页（两种模式共用一个大状态，各自记各自的清单）
    macMode: "local",       // local | white
    macDevices: [],         // 白名单模式勾选的设备 id
    macDevGroup: "",        // 白名单模式设备列表的分组筛选（网络设备分组 id）
    macLocalGroup: "",      // 本地认证模式设备单选的分组筛选（网络设备分组 id）
    macLocalDevice: 0,      // 本地认证模式选中的设备 id（0 = 还没选）
    macLocalPinTop: [],     // 本地认证模式置顶的设备 id（排到列表最前）
    macLocalPinBottom: [],  // 本地认证模式置底的设备 id（沉到列表最后）
    devGroups: [],          // 网络设备分组清单（/api/groups?kind=device 的 options，扁平带 level）
    macText: "",            // 白名单模式粘贴的原文
    macFound: [],           // 识别出来的 MAC（去重后）
    macFoundHits: 0,        // 正则一共命中的次数，用来说明合并了几个重复
    macFoundPicked: [],     // 勾选的 MAC
    macScanned: false,      // 是否已经点过「识别」
    macSilent: [],          // 本地认证：设备上读回来的静默 MAC
    macSilentPicked: [],    // 本地认证：勾选的 MAC
    macSilentInfo: null,    // 本地认证：上次读取的原始信息（命令 / 计数 / 回显）
    // ── 执行记录页
    records: { items: [], total: 0, page: 1, page_size: 20, q: "", ok: "" },
    // ── Portal 认证管理页（一个选项卡 = 一台设备 + 一个用户组）
    portal: {
      servers: [], devices: [], status: {}, active: 0,
      rows: [], count: 0, onlineCount: 0, onlineIpCount: 0, q: "",
      adding: false, syncing: false,
      // 用户名 → 姓名对照表（全局一份，弹窗里维护；列表每行自带 name，不用在这里查）
      nameList: [], nameQ: "",
      // 行末的操作按钮：一条操作 = 按钮文字 + 命令模板（模板内容跟着模板走）
      actions: [],
    },
  };

  /* ======================= 小工具 ======================= */

  function flash(text, kind) {
    // 页面顶部那些消息条不再使用，清空后统一走全局浮窗
    PAGE_IDS.forEach((p) => {
      const box = $("#msg-" + p);
      if (box) box.innerHTML = "";
    });
    if (!text) {
      if (window.Toast) window.Toast.hide();
      return;
    }
    // 账号库对话框盖在页面上，浮窗会被遮罩挡在后面，这种情况仍写对话框里那条消息条
    if (acctModalVisible()) {
      const inbox = $("#msg-nac-acct");
      if (inbox) {
        inbox.innerHTML = "<div class='alert " + (kind === "ok" ? "ok" : "error") + "'>" +
          esc(text) + "</div>";
        return;
      }
    }
    if (window.Toast) window.Toast.show(text, kind);
  }

  function portText(port) {
    return esc(String(port || 22));
  }

  function sshStatusCell(d) {
    const text = SSH_TEXT[d.ssh_status] === undefined ? (d.ssh_status || "未测试") : SSH_TEXT[d.ssh_status];
    const cls = SSH_BADGE[d.ssh_status] === undefined ? "ip" : SSH_BADGE[d.ssh_status];
    const title = d.ssh_last_error ? " title='" + esc(d.ssh_last_error) + "'" : "";
    return "<span class='badge " + cls + "'" + title + ">" + esc(text) + "</span>";
  }

  function loginCell(d) {
    if (!d.ssh_user_effective) return "<span class='badge off'>未配置</span>";
    const src = d.ssh_account_name
      ? "账号库：" + esc(d.ssh_account_name)
      : "本设备";
    const pwd = d.ssh_password_set || d.ssh_account_name
      ? "<span class='badge on'>口令已存</span>"
      : "<span class='badge off'>缺口令</span>";
    return "<span class='nac-mac'>" + esc(d.ssh_user_effective) + "</span> " +
      "<span class='muted small'>（" + src + "）</span> " + pwd;
  }

  /* ======================= 下拉选项 ======================= */

  function accountOptions(selected) {
    const items = ['<option value="0">不引用，本设备单独填</option>'];
    S.accounts.forEach((a) => {
      items.push("<option value='" + esc(a.id) + "'" +
        (String(selected || 0) === String(a.id) ? " selected" : "") + ">" +
        esc(a.name) + "（" + esc(a.username) + "）</option>");
    });
    return items.join("");
  }

  /** 设备在分组树里的层级：0 未分组，1 一级分组，2 二级分组 */
  function devGroupLevel(d) {
    if (!d || !Number(d.group_id || 0)) return 0;
    return Number(d.group_parent_id || 0) ? 2 : 1;
  }

  /** 二级分组的名字前面加个记号，让下拉/列表一眼看出层级 */
  function devGroupTag(d) {
    const level = devGroupLevel(d);
    if (level === 0) return "";
    return level === 2 ? "└ " + String(d.group_name || "") : String(d.group_root || "");
  }

  /** 按「一级分组」归并成 optgroup；二级分组在选项里带记号，两级都能看清 */
  function deviceOptionGroups(list, render) {
    const items = (list || []).slice().sort((a, b) => {
      const at = (d) => String(d.group_root || d.group_name || "").trim() || "\uffff";
      return at(a).localeCompare(at(b), "zh-Hans-CN")
        || devGroupLevel(a) - devGroupLevel(b)
        || String(a.name || a.ip || "")
          .localeCompare(String(b.name || b.ip || ""), "zh-Hans-CN");
    });
    const order = [];
    const buckets = {};
    items.forEach((d) => {
      const g = String(d.group_root || d.group_name || "").trim() || "未分组";
      if (!buckets[g]) { buckets[g] = []; order.push(g); }
      buckets[g].push(d);
    });
    if (order.length <= 1) return items.map(render).join("");
    order.sort((a, b) => {
      // 「未分组」永远排在最后
      if (a === "未分组") return 1;
      if (b === "未分组") return -1;
      return a.localeCompare(b, "zh-Hans-CN");
    });
    return order.map((g) =>
      "<optgroup label='" + esc(g + "（" + buckets[g].length + "）") + "'>" +
        buckets[g].map(render).join("") + "</optgroup>").join("");
  }

  function renderRemoteOptions() {
    const sel = $("#nac-remote-device");
    if (!sel) return;
    const keep = sel.value;
    sel.innerHTML = '<option value="">请选择设备</option>' +
      deviceOptionGroups(S.devices, (d) => {
        const tag = devGroupLevel(d) === 2 ? "└ " : "";
        const label = tag + (d.name || d.ip) + "（" + d.ip + "）" +
          (d.ssh_ready ? "" : " · 缺凭据");
        return "<option value='" + esc(d.id) + "'" + (d.ssh_ready ? "" : " disabled") +
          ">" + esc(label) + "</option>";
      });
    if (keep) sel.value = keep;
  }

  /* ======================= 设备列表 ======================= */

  async function loadDevices() {
    const data = await api("/api/nac/devices" + qs({ q: S.keyword }));
    S.devices = data.items || [];
    S.accounts = data.accounts || [];
    renderDevices();
    renderRemoteOptions();
  }

  /** 网络设备分组清单（两级）：设备列表页维护的，这里只读来当筛选项 */
  async function loadDevGroups() {
    try {
      const res = await api("/api/groups" + qs({ kind: "device" }));
      S.devGroups = res.options || [];
    } catch (err) {
      // 分组拿不到不影响选设备，下拉退化成按设备自带的分组名凑一份
      S.devGroups = [];
    }
  }

  function renderDevices() {
    const body = $("#nac-dev-body");
    if (!body) return;
    const list = S.devices;
    const count = $("#nac-dev-count");
    if (count) count.textContent = "共 " + list.length + " 台";

    if (!list.length) {
      body.innerHTML = "<tr><td colspan='7' class='muted'>还没有设备。点右上角「添加设备」，" +
        "填设备地址和 SSH 账号即可（只填 IP 也能先建好记录）。</td></tr>";
      return;
    }

    body.innerHTML = list.map((d) => {
      const name = d.name || d.ip;
      const meta = [d.vendor, d.model].filter(Boolean).join(" / ");
      return "<tr>" +
        "<td><div>" + esc(name) + "</div>" +
          (meta ? "<div class='muted small'>" + esc(meta) + "</div>" : "") + "</td>" +
        "<td class='nac-mac'>" + esc(d.ip) + ":" + portText(d.ssh_port) + "</td>" +
        "<td>" + loginCell(d) + "</td>" +
        "<td>" + sshStatusCell(d) + "</td>" +
        "<td>" + (d.enabled ? "<span class='badge on'>已纳入</span>"
                            : "<span class='badge ip'>未纳入</span>") + "</td>" +
        "<td class='muted small'>" + esc(ago(d.ssh_last_ts)) + "</td>" +
        "<td class='num'>" +
          "<button class='btn sm' data-act='nac-dev-test' data-id='" + esc(d.id) + "'>测试</button> " +
          "<button class='btn sm' data-act='nac-dev-remote' data-id='" + esc(d.id) + "'>连接</button> " +
          "<button class='btn sm' data-act='nac-dev-edit' data-id='" + esc(d.id) + "'>编辑</button> " +
          "<button class='btn sm danger' data-act='nac-dev-del' data-id='" + esc(d.id) + "'>删除</button>" +
        "</td></tr>";
    }).join("");
  }

  function deviceById(id) {
    return S.devices.filter((d) => String(d.id) === String(id))[0] || null;
  }

  function deviceForm(d) {
    const item = d || {};
    const isNew = !item.id;
    const body =
      "<div class='form-grid'>" +
        "<label class='field'><span>设备名称</span>" +
          "<input type='text' id='nac-f-name' value='" + esc(item.name || "") +
          "' placeholder='留空就用设备地址'></label>" +
        "<label class='field'><span>设备地址（IP）</span>" +
          "<input type='text' id='nac-f-ip' value='" + esc(item.ip || "") +
          "' placeholder='10.21.0.14'></label>" +
        "<label class='field'><span>SSH 端口</span>" +
          "<input type='number' id='nac-f-port' min='1' max='65535' value='" +
          esc(item.ssh_port || 22) + "'></label>" +
        "<label class='field'><span>启用访问控制</span>" +
          "<select id='nac-f-ssh-enabled'>" +
            "<option value='1'" + (item.ssh_enabled === false ? "" : " selected") + ">启用</option>" +
            "<option value='0'" + (item.ssh_enabled === false ? " selected" : "") + ">停用</option>" +
          "</select></label>" +
        "<label class='field'><span>引用账号库</span>" +
          "<select id='nac-f-account'>" + accountOptions(item.ssh_account_id) + "</select></label>" +
        "<label class='field'><span>SSH 用户名</span>" +
          "<input type='text' id='nac-f-user' value='" + esc(item.ssh_user || "") +
          "' placeholder='留空则用账号库里的用户名'></label>" +
        "<label class='field'><span>SSH 口令</span>" +
          "<input type='password' id='nac-f-pass' value='' placeholder='" +
          (item.ssh_password_set ? "留空表示不修改" : "设备登录口令") + "'></label>" +
        "<label class='field'><span>备注</span>" +
          "<input type='text' id='nac-f-remark' value='" + esc(item.remark || "") + "'></label>" +
        (isNew
          ? "<label class='field'><span>SNMP 监控</span>" +
            "<select id='nac-f-monitor'><option value='0' selected>暂不监控，只做访问控制</option>" +
            "<option value='1'>同时纳入 SNMP 监控</option></select></label>"
          : "") +
      "</div>" +
      "<div class='muted small'>设备清单复用设备监控的表：地址已存在时会直接复用那条记录，" +
      "不会出现同一台交换机两条数据。</div>";

    openNacModal(modalShell({
      title: isNew ? "添加受控设备" : "编辑设备",
      sub: isNew ? "填地址 + SSH 账号即可" : esc(item.ip || ""),
      body: body,
      foot:
        "<button class='btn' data-act='nac-modal-close'>取消</button>" +
        "<button class='btn primary' data-act='nac-dev-save' data-id='" + esc(item.id || "") +
        "'>保存</button>",
    }));
  }

  async function saveDevice(id) {
    const payload = {
      id: id ? Number(id) : 0,
      name: $("#nac-f-name").value.trim(),
      ip: $("#nac-f-ip").value.trim(),
      ssh_port: Number($("#nac-f-port").value || 22),
      ssh_enabled: $("#nac-f-ssh-enabled").value === "1",
      ssh_account_id: Number($("#nac-f-account").value || 0),
      ssh_user: $("#nac-f-user").value.trim(),
      ssh_pass: $("#nac-f-pass").value,
      remark: $("#nac-f-remark").value.trim(),
    };
    const monitor = $("#nac-f-monitor");
    if (monitor) payload.monitor_enabled = monitor.value === "1";
    if (!payload.ip) { flash("请填写设备地址"); return; }
    try {
      await api("/api/nac/devices/save", { method: "POST", body: payload });
      closeNacModal();
      await loadDevices();
      flash("已保存：" + (payload.name || payload.ip), "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  async function testDevice(id) {
    const d = deviceById(id);
    flash("正在连接 " + ((d && (d.name || d.ip)) || id) + " 测试 SSH …", "ok");
    try {
      const data = await api("/api/nac/devices/" + id + "/test", { method: "POST", body: {} });
      flash("连接成功" + (data.model ? "：" + data.model : ""), "ok");
      await loadDevices();
      const box = $("#nac-term");
      if (box) {
        box.innerHTML = "";
        termWrite("*** " + ((d && (d.name || d.ip)) || id) + " 测试连接输出（display version）\n", "nac-echo");
        termWrite((data.output || "").trim() + "\n");
      }
    } catch (err) {
      flash(err.message);
      await loadDevices().catch(() => {});
    }
  }

  async function deleteDevice(id) {
    const d = deviceById(id);
    const name = (d && (d.name || d.ip)) || id;
    const ok = await confirmModal({
      title: "删除设备",
      text: "确定删除设备 <b>" + esc(name) + "</b> ？",
      note: "这条记录同时属于设备监控，删除后它的 SNMP 指标、告警状态和历史数据也会一起清掉。",
      okText: "删除",
    });
    if (!ok) return;
    try {
      await api("/api/nac/devices/" + id, { method: "DELETE" });
      await loadDevices();
      flash("已删除：" + name, "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  /* ======================= 账号管理（对话框） ======================= */
  /* 列表本身是静态对话框 #nac-acct-modal；新增 / 编辑沿用公共的 #nac-modal 叠在上面 */

  function acctModalVisible() {
    const wrap = $("#nac-acct-modal");
    return !!wrap && !wrap.classList.contains("hidden");
  }

  function closeAcctModal() {
    const wrap = $("#nac-acct-modal");
    if (wrap) wrap.classList.add("hidden");
  }

  async function openAccounts() {
    const wrap = $("#nac-acct-modal");
    if (wrap) wrap.classList.remove("hidden");
    try {
      await loadAccounts();
    } catch (err) {
      flash(err.message);
    }
  }

  async function loadAccounts() {
    const data = await api("/api/nac/accounts");
    S.accounts = data.items || [];
    renderAccounts();
  }

  function renderAccounts() {
    const body = $("#nac-acct-body");
    if (!body) return;
    const count = $("#nac-acct-count");
    if (count) count.textContent = "共 " + S.accounts.length + " 个账号";
    if (!S.accounts.length) {
      body.innerHTML = "<tr><td colspan='5' class='muted'>还没有账号。多个设备用同一套用户名口令时，" +
        "建成账号后设备只引用它，以后改密码改一处就行。</td></tr>";
      return;
    }
    body.innerHTML = S.accounts.map((a) => "<tr>" +
      "<td>" + esc(a.name) + "</td>" +
      "<td class='nac-mac'>" + esc(a.username) + "</td>" +
      "<td>" + portText(a.port) + "</td>" +
      "<td class='muted small'>" + esc(a.remark || "--") + "</td>" +
      "<td class='num'>" +
        "<button class='btn sm' data-act='nac-acct-edit' data-id='" + esc(a.id) + "'>编辑</button> " +
        "<button class='btn sm danger' data-act='nac-acct-del' data-id='" + esc(a.id) + "'>删除</button>" +
      "</td></tr>").join("");
  }

  function accountForm(a) {
    const item = a || {};
    openNacModal(modalShell({
      title: item.id ? "编辑账号" : "新增 SSH 账号",
      sub: "设备引用账号后，改这里就能全设备生效",
      body:
        "<div class='form-grid'>" +
          "<label class='field'><span>账号名称</span>" +
            "<input type='text' id='nac-a-name' value='" + esc(item.name || "") +
            "' placeholder='例如：核心交换机运维'></label>" +
          "<label class='field'><span>登录用户名</span>" +
            "<input type='text' id='nac-a-user' value='" + esc(item.username || "") +
            "' placeholder='admin'></label>" +
          "<label class='field'><span>登录口令</span>" +
            "<input type='password' id='nac-a-pass' value='' placeholder='" +
            (item.password_set ? "留空表示不修改" : "登录口令") + "'></label>" +
          "<label class='field'><span>默认端口</span>" +
            "<input type='number' id='nac-a-port' min='1' max='65535' value='" +
            esc(item.port || 22) + "'></label>" +
          "<label class='field'><span>备注</span>" +
            "<input type='text' id='nac-a-remark' value='" + esc(item.remark || "") + "'></label>" +
        "</div>",
      foot:
        "<button class='btn' data-act='nac-modal-close'>取消</button>" +
        "<button class='btn primary' data-act='nac-acct-save' data-id='" + esc(item.id || "") +
        "'>保存</button>",
    }));
  }

  async function saveAccount(id) {
    const payload = {
      id: id ? Number(id) : 0,
      name: $("#nac-a-name").value.trim(),
      username: $("#nac-a-user").value.trim(),
      password: $("#nac-a-pass").value,
      port: Number($("#nac-a-port").value || 22),
      remark: $("#nac-a-remark").value.trim(),
    };
    try {
      await api("/api/nac/accounts", { method: "POST", body: payload });
      closeNacModal();
      await loadAccounts();
      await loadDevices().catch(() => {});
      flash("账号已保存：" + payload.name, "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  async function deleteAccount(id) {
    const a = S.accounts.filter((x) => String(x.id) === String(id))[0] || {};
    const ok = await confirmModal({
      title: "删除账号",
      text: "确定删除账号 <b>" + esc(a.name || id) + "</b> ？",
      note: "引用它的设备会变回「未配置凭据」，需要重新指定账号或单独填用户名口令。",
      okText: "删除",
    });
    if (!ok) return;
    try {
      await api("/api/nac/accounts/" + id, { method: "DELETE" });
      await loadAccounts();
      await loadDevices().catch(() => {});
      flash("已删除账号：" + (a.name || id), "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  /* ======================= 远程连接（轮询式控制台） ======================= */

  function termWrite(text, cls) {
    const box = $("#nac-term");
    if (!box || !text) return;
    const stick = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    if (cls) {
      const span = document.createElement("span");
      span.className = cls;
      span.textContent = text;
      box.appendChild(span);
    } else {
      box.appendChild(document.createTextNode(text));
    }
    if (stick) box.scrollTop = box.scrollHeight;
  }

  function termClear() {
    const box = $("#nac-term");
    if (box) box.innerHTML = "";
  }

  function setTermEnabled(on) {
    const line = $("#nac-term-line");
    const btn = $("[data-act='nac-remote-send']");
    if (line) {
      line.disabled = !on;
      if (on) line.focus();
    }
    if (btn) btn.disabled = !on;
  }

  function stopPoll() {
    if (S.sess && S.sess.timer) {
      clearTimeout(S.sess.timer);
      S.sess.timer = null;
    }
  }

  function sessionEnded(reason) {
    stopPoll();
    setTermEnabled(false);
    if (reason) termWrite("\n*** 会话已结束：" + reason + "\n", "nac-err");
    S.sess = null;
    const line = $("#nac-term-line");
    if (line) line.value = "";
  }

  async function pollOnce() {
    if (!S.sess) return;
    const sid = S.sess.sid;
    try {
      const data = await api("/api/nac/sessions/" + sid + "/poll" +
        qs({ cursor: S.sess.cursor || 0 }));
      if (!S.sess || S.sess.sid !== sid) return;
      S.sess.cursor = data.cursor;
      if (data.text) termWrite(data.text);
      if (!data.alive) {
        sessionEnded(data.error || "连接已断开");
        return;
      }
      S.sess.timer = setTimeout(pollOnce, POLL_MS);
    } catch (err) {
      sessionEnded(err.message);
    }
  }

  async function openSession() {
    const sel = $("#nac-remote-device");
    const deviceId = sel ? sel.value : "";
    if (!deviceId) { flash("请先选择设备"); return; }
    const d = deviceById(deviceId) || {};
    stopPoll();
    S.sess = null;
    termClear();
    termWrite("*** 正在连接 " + (d.name || d.ip || deviceId) + " …\n", "nac-echo");
    setTermEnabled(false);
    try {
      const data = await api("/api/nac/sessions", {
        method: "POST", body: { device_id: Number(deviceId) },
      });
      S.sess = {
        sid: data.sid, cursor: data.cursor || 0,
        deviceId: deviceId, deviceName: data.device_name || "", timer: null,
      };
      termWrite("*** 已连接（" + (data.username || "") + "@" + (d.ip || "") +
        "）。已自动关闭终端分页，直接输命令即可。\n", "nac-echo");
      if (data.text) termWrite(data.text);
      setTermEnabled(true);
      pollOnce();
      loadDevices().catch(() => {});
    } catch (err) {
      termWrite("*** 连接失败：" + err.message + "\n", "nac-err");
      flash(err.message);
      setTermEnabled(false);
    }
  }

  async function closeSession(silent) {
    const sess = S.sess;
    stopPoll();
    S.sess = null;
    setTermEnabled(false);
    if (!sess) {
      if (!silent) termWrite("*** 当前没有已连接的会话\n", "nac-err");
      return;
    }
    try {
      await api("/api/nac/sessions/" + sess.sid, { method: "DELETE" });
    } catch (err) { /* 断开失败不影响界面 */ }
    if (!silent) termWrite("*** 已断开连接\n", "nac-echo");
  }

  async function sendLine() {
    const line = $("#nac-term-line");
    if (!line || !S.sess) return;
    const text = line.value;
    line.value = "";
    if (!text.trim()) return;
    try {
      await api("/api/nac/sessions/" + S.sess.sid + "/input", {
        method: "POST", body: { text: text },
      });
      if (!S.sess.timer) pollOnce();
    } catch (err) {
      flash(err.message);
      sessionEnded(err.message);
    }
  }

  /* ======================= 弹窗 ======================= */

  function openNacModal(html, wide) {
    const box = $("#nac-modal-box");
    if (box) {
      box.innerHTML = html;
      // 模板编辑器内容多，用宽版弹窗（modal-box wide 是公共样式里已有的）
      box.className = wide ? "modal-box wide" : "modal-box";
    }
    const wrap = $("#nac-modal");
    if (wrap) wrap.classList.remove("hidden");
    const first = $("#nac-modal input, #nac-modal textarea");
    if (first) first.focus();
  }

  function closeNacModal() {
    const wrap = $("#nac-modal");
    if (wrap) wrap.classList.add("hidden");
  }

  function nacModalVisible() {
    const wrap = $("#nac-modal");
    return wrap && !wrap.classList.contains("hidden");
  }

  /* ======================= 命令模板 ======================= */

  // 与后端 nac.py 的 DANGEROUS_PATTERNS 对齐：编辑模板时实时标出来（只提示、不拦）
  const DANGER_RULES = [
    [/^\s*(reboot|reset|reload|shutdown)\b/i, "设备重启/复位"],
    [/^\s*(delete|remove|format|fdisk)\b/i, "删除文件或格式化"],
    [/^\s*(undo|no)\s+/i, "撤销既有配置"],
    [/^\s*(kill|free\s+user|clear)\b/i, "清理会话或统计"],
    [/^\s*save\b/i, "保存配置（会写启动配置）"],
    [/^\s*startup\s+/i, "修改启动配置"],
  ];

  function commandWarnings(text) {
    const hits = [];
    (text || "").split("\n").forEach((raw) => {
      const line = raw.trim();
      if (!line || line.charAt(0) === "#") return;
      DANGER_RULES.forEach((rule) => {
        if (rule[0].test(line) && hits.indexOf(rule[1]) < 0) hits.push(rule[1]);
      });
    });
    return hits;
  }

  function download(url) {
    const link = document.createElement("a");
    link.href = url;
    link.style.display = "none";
    document.body.appendChild(link);
    link.click();
    setTimeout(() => link.remove(), 0);
  }

  async function loadTemplates() {
    const data = await api("/api/nac/templates");
    S.templates = data.items || [];
    S.kinds = data.kinds || [];
    S.varTypes = data.var_types || [];
    S.macFormats = data.mac_formats || [];
    S.defaultFormat = data.default_format || "hy-uc";
    S.timeFormats = data.time_formats || [];
    S.defaultTimeFormat = data.default_time_format || "%Y-%m-%d %H:%M:%S";
    S.saveRoot = data.default_save_root || "";
    S.deviceFields = data.device_fields || [];
    renderTemplates();
    renderMacTemplateOptions();
  }

  function templateById(id) {
    return S.templates.filter((t) => String(t.id) === String(id))[0] || null;
  }

  function kindLabel(kind) {
    const hit = S.kinds.filter((x) => x.value === kind)[0];
    return hit ? hit.label : (kind || "通用");
  }

  function renderTemplates() {
    const body = $("#nac-tpl-body");
    if (!body) return;
    if (!S.templates.length) {
      body.innerHTML = "<tr><td colspan='6' class='muted'>还没有模板。点「新建模板」写几条命令，" +
        "需要填值的地方用 {变量名} 占位。</td></tr>";
      return;
    }
    body.innerHTML = S.templates.map((t) => {
      const names = (t.variables || []).map((v) => v.name +
        (v.type === "time" ? "（时间）" : v.type === "device" ? "（设备）"
          : v.type === "tftp_server" ? "（TFTP）" : "")).join("、")
        || "--";
      const danger = commandWarnings(t.content);
      return "<tr>" +
        "<td><div>" + esc(t.name) + "</div>" +
          (danger.length
            ? "<div class='muted small'>含" + esc(danger.join("、")) + "</div>" : "") +
        "</td>" +
        "<td>" + esc(kindLabel(t.kind)) + "</td>" +
        "<td class='nac-mac small'>" + esc(names) + "</td>" +
        "<td>" + (t.builtin
          ? "<span class='badge ip'>内置</span>"
          : "<span class='badge on'>自建</span>") + "</td>" +
        "<td class='muted small'>" + esc(t.remark || "--") + "</td>" +
        "<td class='num'>" +
          "<button class='btn sm primary' data-act='nac-tpl-apply' data-id='" + esc(t.id) +
            "'>应用</button> " +
          "<button class='btn sm' data-act='nac-tpl-view' data-id='" + esc(t.id) + "'>查看</button> " +
          "<button class='btn sm' data-act='nac-tpl-edit' data-id='" + esc(t.id) + "'>编辑</button> " +
          "<button class='btn sm' data-act='nac-tpl-copy' data-id='" + esc(t.id) + "'>复制</button>" +
          (t.builtin ? ""
            : " <button class='btn sm danger' data-act='nac-tpl-del' data-id='" +
              esc(t.id) + "'>删除</button>") +
        "</td></tr>";
    }).join("");
  }

  /* 时间变量的格式预览：只认常见的 strftime 记号，认不出的原样保留（跟 Python 一致） */
  function jsStrftime(fmt) {
    const d = new Date();
    const pad = (value, width) => {
      let text = String(value);
      while (text.length < (width || 2)) text = "0" + text;
      return text;
    };
    const dayOfYear = Math.floor((Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) -
      Date.UTC(d.getFullYear(), 0, 0)) / 86400000);
    const table = {
      "%Y": String(d.getFullYear()), "%y": pad(d.getFullYear() % 100),
      "%m": pad(d.getMonth() + 1), "%d": pad(d.getDate()),
      "%H": pad(d.getHours()), "%M": pad(d.getMinutes()), "%S": pad(d.getSeconds()),
      "%j": pad(dayOfYear, 3), "%%": "%",
    };
    return String(fmt || "").replace(/%%|%[YymdHMSj]/g, (token) => {
      const hit = table[token];
      return hit === undefined ? token : hit;
    });
  }

  /** 变量的「类型相关参数」：MAC 挑下发格式、当前时间挑时间格式、设备信息挑取哪个字段 */
  function varExtraHtml(v, keep) {
    const item = v || {};
    const type = String(item.type || "text");
    if (type === "mac") {
      // 换类型时把上一格的值带过来，但对不上号的（比如从时间格式换过来）就别硬塞
      const hit = (keep && S.macFormats.some((opt) => opt.value === keep)) ? keep : item.format;
      const value = String(hit || S.defaultFormat);
      return "<select class='v-extra' title='MAC 下发格式'>" +
        S.macFormats.map((opt) => "<option value='" + esc(opt.value) + "'" +
          (value === opt.value ? " selected" : "") + ">" +
          esc(opt.label) + "</option>").join("") + "</select>";
    }
    if (type === "time") {
      const hit = (keep && String(keep).indexOf("%") >= 0) ? keep : item.time_format;
      const value = String(hit || S.defaultTimeFormat);
      return "<input class='v-extra' list='nac-time-formats' title='时间格式（strftime 写法）'" +
        " value='" + esc(value) + "' placeholder='" + esc(S.defaultTimeFormat) + "'>";
    }
    if (type === "device") {
      const hit = (keep && S.deviceFields.some((opt) => opt.value === keep)) ? keep
        : item.device_field;
      const value = String(hit || "name");
      return "<select class='v-extra' title='取设备的哪个字段'>" +
        S.deviceFields.map((opt) => "<option value='" + esc(opt.value) + "'" +
          (value === opt.value ? " selected" : "") + ">" +
          esc(opt.label) + "</option>").join("") + "</select>";
    }
    if (type === "tftp_server") {
      // TFTP 服务器地址不用挑参数：地址是本机网卡，按目标设备自动匹配
      return "<span class='v-extra muted small' title='下发时按目标设备挑本机同网段地址'>" +
        "自动匹配本机地址</span>";
    }
    // 文本 / 整数没有额外参数，占着这一格保持各行对齐
    return "<span class='v-extra'></span>";
  }

  /** 枚举选项：只有「枚举（下拉）」用得上，别的类型留个隐藏框把原值带上 */
  function varOptionsHtml(v) {
    const item = v || {};
    const options = Array.isArray(item.options) ? item.options.join(",") : (item.options || "");
    if (String(item.type || "text") === "enum") {
      return "<span class='v-optcell'><input class='v-options' value='" + esc(options) +
        "' placeholder='枚举选项，逗号分隔'></span>";
    }
    return "<span class='v-optcell'><input type='hidden' class='v-options' value='" +
      esc(options) + "'></span>";
  }

  function varRowHtml(v) {
    const item = v || {};
    const types = (S.varTypes.length ? S.varTypes
      : [{ value: "text", label: "文本" }, { value: "mac", label: "MAC 地址" }])
      .map((opt) => "<option value='" + esc(opt.value) + "'" +
        (String(item.type || "text") === opt.value ? " selected" : "") + ">" +
        esc(opt.label) + "</option>").join("");
    return "<div class='nac-var-row'>" +
      "<input class='v-name' value='" + esc(item.name || "") + "' placeholder='变量名，如 vlan_id'>" +
      "<input class='v-label' value='" + esc(item.label || "") + "' placeholder='界面标签'>" +
      "<select class='v-type'>" + types + "</select>" +
      varExtraHtml(item) +
      varOptionsHtml(item) +
      "<label class='ck'><input type='checkbox' class='v-mac'" +
        (item.mac_var ? " checked" : "") + ">MAC 变量</label>" +
      "<button class='btn sm danger' data-act='nac-var-del'>删</button>" +
    "</div>";
  }

  /** 类型一改，右边的参数控件跟着换（原来是 MAC 格式，改成时间就换成时间格式） */
  function syncVarRow(row) {
    if (!row) return;
    const type = ($(".v-type", row) || {}).value || "text";
    const extra = $(".v-extra", row);
    const keep = extra && extra.value !== undefined ? extra.value : "";
    if (extra) {
      const holder = document.createElement("div");
      holder.innerHTML = varExtraHtml({ type: type }, keep);
      extra.replaceWith(holder.firstChild);
    }
    const cell = $(".v-optcell", row);
    if (cell) {
      const holder = document.createElement("div");
      holder.innerHTML = varOptionsHtml({ type: type,
        options: (($(".v-options", row) || {}).value || "") });
      cell.replaceWith(holder.firstChild);
    }
    renderTimeHints();
  }

  /** 时间变量在下发时会被换成"那一刻"的时间，这里先把格式的效果摆出来给人看 */
  function renderTimeHints() {
    const box = $("#nac-time-hint");
    if (!box) return;
    const parts = [];
    document.querySelectorAll("#nac-var-rows .nac-var-row").forEach((row) => {
      if (($(".v-type", row) || {}).value !== "time") return;
      const name = (($(".v-name", row) || {}).value || "").trim();
      if (!name) return;
      const fmt = (($(".v-extra", row) || {}).value || "").trim() || S.defaultTimeFormat;
      parts.push("{" + name + "} = " + jsStrftime(fmt) + "（" + fmt + "）");
    });
    box.innerHTML = parts.length ? "时间变量按实时时间填：" + esc(parts.join(" · ")) : "";
  }

  function addVarRow(v) {
    const box = $("#nac-var-rows");
    if (!box) return;
    const wrap = document.createElement("div");
    wrap.innerHTML = varRowHtml(v);
    box.appendChild(wrap.firstChild);
  }

  function collectVariables() {
    const out = [];
    document.querySelectorAll("#nac-var-rows .nac-var-row").forEach((row) => {
      const name = ($(".v-name", row) || {}).value;
      if (!name || !name.trim()) return;
      const type = ($(".v-type", row) || {}).value || "text";
      const extra = (($(".v-extra", row) || {}).value || "").trim();
      out.push({
        name: name.trim(),
        label: (($(".v-label", row) || {}).value || "").trim(),
        type: type,
        // 参数只对得上号的类型才提交，其余的交给后端按默认值兜底
        format: type === "mac" ? (extra || S.defaultFormat) : S.defaultFormat,
        time_format: type === "time" ? (extra || S.defaultTimeFormat) : "",
        device_field: type === "device" ? (extra || "name") : "name",
        options: (($(".v-options", row) || {}).value || "").trim(),
        mac_var: !!($(".v-mac", row) || {}).checked,
        required: true,
      });
    });
    return out;
  }

  function templateForm(tpl, asCopy) {
    const item = tpl || {};
    const isEdit = !!item.id && !asCopy;
    const name = asCopy ? (item.name || "") + " 副本" : (item.name || "");
    const body =
      "<input type='hidden' id='nac-tpl-id' value='" + esc(isEdit ? item.id : "") + "'>" +
      "<div class='form-grid'>" +
        "<label class='field'><span>模板名称</span>" +
          "<input type='text' id='nac-tpl-name' value='" + esc(name) + "'></label>" +
        "<label class='field'><span>用途</span>" +
          "<select id='nac-tpl-kind'>" +
            S.kinds.map((opt) => "<option value='" + esc(opt.value) + "'" +
              (String(item.kind || "other") === opt.value ? " selected" : "") + ">" +
              esc(opt.label) + "</option>").join("") +
          "</select></label>" +
        "<label class='field'><span>备注</span>" +
          "<input type='text' id='nac-tpl-remark' value='" + esc(item.remark || "") + "'></label>" +
      "</div>" +
      "<div class='form-block'><div class='block-title'>命令内容（一行一条，{变量} 由执行时填值）</div>" +
        "<textarea id='nac-tpl-content' rows='9' spellcheck='false'>" +
          esc(item.content || "") + "</textarea>" +
        "<div class='field-tools'><span class='muted small' id='nac-tpl-danger'></span></div>" +
      "</div>" +
      "<div class='form-block'><div class='block-title'>变量定义</div>" +
        "<div id='nac-var-rows'></div>" +
        "<div class='muted small' id='nac-time-hint'></div>" +
        "<datalist id='nac-time-formats'>" +
          S.timeFormats.map((opt) => "<option value='" + esc(opt.value) + "'>" +
            esc(opt.label) + "</option>").join("") +
        "</datalist>" +
        "<div class='field-tools'>" +
          "<button class='btn sm' data-act='nac-var-add'>+ 添加变量</button>" +
          "<span class='muted small'>「MAC 地址」「当前时间」「设备信息」「TFTP 服务器地址」" +
            "这几类下发时自动填：MAC 按选定写法转换，时间取执行那一刻的系统时间，" +
            "设备信息取目标设备自己的字段（同一个模板发给多台设备时，各自的设备名 / IP 会不一样），" +
            "TFTP 服务器地址取本机与目标设备同网段的那个网卡地址（多网卡也认得，用之前先把" +
            "「管理 → TFTP 服务」开起来）。只有「文本 / 整数 / 枚举」需要在执行时手填。</span>" +
        "</div>" +
      "</div>" +
      "<div class='form-block'><div class='block-title'>保存输出结果</div>" +
        "<label class='ck'><input type='checkbox' id='nac-tpl-save'" +
          (item.save_output ? " checked" : "") +
          ">把每台设备的回显存成本机文件（命令照常下发，只是多留一份）</label>" +
        "<div class='form-grid' id='nac-save-grid'>" +
          "<label class='field'><span>输出目录</span>" +
            "<input type='text' id='nac-tpl-savedir' spellcheck='false' value='" +
              esc(item.save_dir || "") +
              "' placeholder='留空 = 程序数据目录下的 nac_output'></label>" +
          "<label class='field'><span>文件名</span>" +
            "<input type='text' id='nac-tpl-savename' spellcheck='false' value='" +
              esc(item.save_name || "") +
              "' placeholder='留空 = 设备名_IP.txt'></label>" +
        "</div>" +
        "<div class='muted small' id='nac-save-hint'></div>" +
      "</div>";
    openNacModal(modalShell({
      title: isEdit ? "编辑模板" : (asCopy ? "复制模板" : "新建模板"),
      sub: isEdit ? esc(item.name) : "内置模板也可编辑；改过之后就不会再跟着程序升级了",
      body: body,
      foot:
        "<button class='btn' data-act='nac-modal-close'>取消</button>" +
        "<button class='btn primary' data-act='nac-tpl-save' data-id='" + esc(item.id || "") +
        "'>保存</button>",
    }), true);
    const rows = (item.variables || []).slice();
    if (!rows.length) rows.push(null);
    const box = $("#nac-var-rows");
    if (box) {
      box.innerHTML = rows.map((v) => varRowHtml(v)).join("");
      // 事件挂在容器上，后面「+ 添加变量」加进来的行也照样能用
      box.addEventListener("change", (ev) => {
        if (ev.target.classList.contains("v-type")) syncVarRow(ev.target.closest(".nac-var-row"));
        else renderTimeHints();
        renderSaveHints();
      });
      box.addEventListener("input", (ev) => {
        if (ev.target.classList.contains("v-extra")) renderTimeHints();
        renderSaveHints();
      });
      renderTimeHints();
    }
    const content = $("#nac-tpl-content");
    if (content) {
      content.addEventListener("input", () => showTemplateDanger(content.value));
      showTemplateDanger(content.value);
    }
    // ---- 保存输出结果：勾选框是总开关，路径里能写模板变量
    const saveBox = $("#nac-tpl-save");
    const syncSave = () => {
      const grid = $("#nac-save-grid");
      if (grid) grid.style.opacity = (saveBox && saveBox.checked) ? "1" : "0.55";
    };
    if (saveBox) {
      saveBox.addEventListener("change", syncSave);
      syncSave();
    }
    ["#nac-tpl-savedir", "#nac-tpl-savename"].forEach((sel) => {
      const input = $(sel);
      if (input) input.addEventListener("focusin", () => { S.saveFocus = input; });
    });
    renderSaveHints();
  }

  function showTemplateDanger(text) {
    const box = $("#nac-tpl-danger");
    if (!box) return;
    const hits = commandWarnings(text);
    box.innerHTML = hits.length
      ? "<span class='badge off'>危险命令：" + esc(hits.join("、")) + "</span>"
      : "<span class='muted'>未发现危险命令</span>";
  }

  /** 「保存输出结果」那块的说明：相对路径落在哪 + 可用变量点一下插到光标处 */
  function renderSaveHints() {
    const box = $("#nac-save-hint");
    if (!box) return;
    const names = collectVariables().map((v) => v.name);
    const chips = names.length
      ? names.map((name) =>
          "<button type='button' class='btn sm' data-act='nac-save-var' data-var='" +
          esc(name) + "' title='点一下插到光标处'>{" + esc(name) + "}</button>").join("")
      : "<span class='muted'>模板里还没定义变量；文件名留空时按「设备名_IP.txt」命名</span>";
    box.innerHTML =
      "<div>目录和文件名都认 <b>{变量}</b>：下发时按每台设备各自的取值替换，" +
        "所以带上「设备信息」这类变量就能一台一个文件。</div>" +
      "<div class='field-tools'>" + chips + "</div>" +
      "<div>相对路径落在 <b>" + esc(S.saveRoot || "程序数据目录\\nac_output") + "</b> 下，" +
        "绝对路径（如 <code>D:\\配置备份</code>）照填照用；文件名没写扩展名时补 .txt；" +
        "同一批里两台设备算成同一个文件时，后面的自动加 -2、-3，不会互相覆盖。</div>";
  }

  /** 点变量按钮：插到最近聚焦过的那个框，没聚焦过就当作在填文件名 */
  function insertSaveVar(name) {
    const target = (S.saveFocus && document.contains(S.saveFocus))
      ? S.saveFocus : $("#nac-tpl-savename");
    if (!target) return;
    const token = "{" + name + "}";
    const start = target.selectionStart == null ? target.value.length : target.selectionStart;
    const end = target.selectionEnd == null ? start : target.selectionEnd;
    target.value = target.value.slice(0, start) + token + target.value.slice(end);
    if (target.focus) target.focus();
    if (target.setSelectionRange) {
      try {
        target.setSelectionRange(start + token.length, start + token.length);
      } catch (err) {
        // 个别输入类型不支持定位光标，忽略即可
      }
    }
  }

  /** 一个变量在界面上怎么取到值：自动填的写明来源，手填的标出来 */
  function varTypeNote(v) {
    const item = v || {};
    const label = item.label && item.label !== item.name ? item.label + " · " : "";
    if (item.type === "mac" || item.mac_var) return label + "MAC 地址（下发时按格式自动填）";
    if (item.type === "time") {
      return label + "当前时间（下发时自动填，格式 " +
        (item.time_format || S.defaultTimeFormat) + "）";
    }
    if (item.type === "device") {
      const hit = (S.deviceFields || []).filter((opt) => opt.value === item.device_field)[0];
      return label + "设备信息 · " + ((hit && hit.label) || item.device_field || "设备名称") +
        "（按目标设备自动填）";
    }
    if (item.type === "tftp_server") {
      return label + "TFTP 服务器地址（下发时自动填本机与目标设备同网段的地址）";
    }
    if (item.type === "enum") {
      return label + "枚举（下发时手填：" +
        ((item.options || []).join(" / ") || "未设选项") + "）";
    }
    if (item.type === "int") return label + "整数（下发时手填）";
    return label + "文本（下发时手填）";
  }

  function viewTemplate(id) {
    const t = templateById(id);
    if (!t) return;
    const danger = commandWarnings(t.content);
    const vars = t.variables || [];
    openNacModal(modalShell({
      title: esc(t.name),
      sub: esc(kindLabel(t.kind)) + " · " + (t.builtin ? "内置模板" : "自建模板"),
      body:
        (danger.length ? "<div class='alert warn'>含危险命令：" + esc(danger.join("、")) +
          "</div>" : "") +
        "<pre class='nac-pre'>" + esc(t.content) + "</pre>" +
        (vars.length
          ? "<div class='block-title'>变量（共 " + vars.length + " 个）</div>" +
            "<div class='kv-list'>" + vars.map((v) =>
              "<div class='kv'><span>{" + esc(v.name) + "}</span><b class='small'>" +
              esc(varTypeNote(v)) + "</b></div>").join("") + "</div>"
          : "") +
        (t.save_output
          ? "<div class='block-title'>保存输出结果</div><div class='kv-list'>" +
            "<div class='kv'><span>输出目录</span><b class='small'>" +
              esc(t.save_dir || "（留空）程序数据目录\\nac_output") + "</b></div>" +
            "<div class='kv'><span>文件名</span><b class='small'>" +
              esc(t.save_name || "（留空）设备名_IP.txt") + "</b></div>" +
            "</div>"
          : "") +
        (t.remark ? "<div class='muted small'>" + esc(t.remark) + "</div>" : ""),
      foot: "<button class='btn' data-act='nac-modal-close'>关闭</button>",
    }), true);
  }

  async function saveTemplate() {
    const payload = {
      id: Number(($("#nac-tpl-id") || { value: 0 }).value || 0),
      name: $("#nac-tpl-name").value.trim(),
      kind: $("#nac-tpl-kind").value,
      remark: $("#nac-tpl-remark").value.trim(),
      content: $("#nac-tpl-content").value,
      variables: collectVariables(),
      save_output: !!(($("#nac-tpl-save") || {}).checked),
      save_dir: ($("#nac-tpl-savedir") || { value: "" }).value.trim(),
      save_name: ($("#nac-tpl-savename") || { value: "" }).value.trim(),
    };
    try {
      await api("/api/nac/templates/save", { method: "POST", body: payload });
      closeNacModal();
      await loadTemplates();
      flash("模板已保存：" + payload.name, "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  async function deleteTemplate(id) {
    const t = templateById(id);
    const ok = await confirmModal({
      title: "删除模板",
      text: "确定删除模板 <b>" + esc((t && t.name) || id) + "</b> ？",
      note: "只是删掉这份命令，历史执行记录不受影响。",
      okText: "删除",
    });
    if (!ok) return;
    try {
      await api("/api/nac/templates/" + id, { method: "DELETE" });
      await loadTemplates();
      flash("已删除模板：" + ((t && t.name) || id), "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  async function importTemplateFile(file) {
    if (!file) return;
    const text = await file.text();
    try {
      const data = await api("/api/nac/templates/import",
        { method: "POST", body: { text: text } });
      await loadTemplates();
      let message = "导入完成：新增 " + data.added + " 个，覆盖 " + data.updated + " 个";
      if (data.skipped && data.skipped.length) {
        message += "；跳过 " + data.skipped.length + " 个（" + data.skipped.join("；") + "）";
      }
      flash(message, "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  /* ======================= MAC 地址认证 ======================= */

  function normalizeMac(text) {
    const hex = String(text || "").toUpperCase().replace(/[^0-9A-F]/g, "");
    if (hex.length !== 12) return "";
    const parts = [];
    for (let i = 0; i < 12; i += 2) parts.push(hex.substr(i, 2));
    return parts.join("-");
  }

  // 两种模式的「最近使用」记在浏览器里：模板 / 设备优先自动选中上次用过的那个
  const RECENT = {
    localDevice: "nac.mac.local.device",
    localTpl: "nac.mac.local.tpl",
    localPinTop: "nac.mac.local.pinTop",       // 置顶的设备（JSON 数组，浏览器里记着）
    localPinBottom: "nac.mac.local.pinBottom", // 置底的设备（JSON 数组）
    whiteDevices: "nac.mac.white.devices",
    whiteTpl: "nac.mac.white.tpl",
    applyTpl: "nac.apply.tpl",   // 模板页「直接下发」上次用过的模板
  };

  // 每种模式的模板下拉 / 变量区 / 提示区 / MAC 列表 / 结果区
  const MAC_FORMS = [
    { mode: "local", tpl: "#nac-mac-local-template", values: "#nac-mac-local-values",
      hint: "#nac-mac-local-hint", list: "#nac-mac-local-list",
      count: "#nac-mac-local-count", plan: "#nac-mac-local-plan",
      result: "#nac-mac-local-result" },
    { mode: "white", tpl: "#nac-mac-white-template", values: "#nac-mac-white-values",
      hint: "#nac-mac-white-hint", list: "#nac-mac-white-list",
      count: "#nac-mac-white-count", plan: "#nac-mac-white-plan",
      result: "#nac-mac-white-result" },
  ];

  function formOf(mode) {
    return MAC_FORMS.filter((f) => f.mode === mode)[0] || MAC_FORMS[0];
  }

  function recentKeyOf(form) {
    return form.mode === "local" ? RECENT.localTpl : RECENT.whiteTpl;
  }

  function recentGet(key, fallback) {
    try {
      const v = window.localStorage.getItem(key);
      return v ? v : fallback;
    } catch (err) { return fallback; }
  }

  function recentSet(key, value) {
    try { window.localStorage.setItem(key, value); } catch (err) { /* 无痕模式等记不住就算了 */ }
  }

  // 每种模式各自该默认选中哪类模板
  const MAC_DEFAULT_KIND = { local: "mac-bind", white: "mac-whitelist" };

  function renderMacTemplateOptions() {
    MAC_FORMS.forEach((form) => {
      const sel = $(form.tpl);
      if (!sel) return;
      const keep = sel.value || recentGet(recentKeyOf(form), "");
      sel.innerHTML = S.templates.map((t) =>
        "<option value='" + esc(t.id) + "'>" + esc(t.name) +
        "（" + esc(kindLabel(t.kind)) + "）</option>").join("");
      if (keep && templateById(keep)) sel.value = String(keep);
      else {
        // 没记录就按模式挑：本地认证选「本地认证建账号」，白名单选「白名单放行」
        const want = MAC_DEFAULT_KIND[form.mode];
        const tpl = S.templates.filter((t) => t.kind === want)[0]
          || S.templates.filter((t) => t.kind === "mac-bind" || t.kind === "mac-whitelist")[0];
        if (tpl) sel.value = String(tpl.id);
      }
      renderMacValueFields(form);
      renderMacTemplateHint(form);
    });
  }

  // 模板提示：只有"不含 MAC 变量""还有别的变量要填"才提示，只有一个 MAC 变量时不再打扰
  function renderMacTemplateHint(form) {
    const box = $(form.hint);
    if (!box) return;
    const sel = $(form.tpl);
    const tpl = templateById(sel ? sel.value : "");
    if (!tpl) {
      box.innerHTML = "<span class='muted small'>还没有命令模板，先去「命令模板」建一个。</span>";
      return;
    }
    const vars = tpl.variables || [];
    const others = vars.filter((v) => !(v.mac_var || v.type === "mac"));
    const hasMac = vars.some((v) => v.mac_var || v.type === "mac");
    let html;
    if (!hasMac && !others.length) {
      html = "<span class='muted small'>这个模板不含 MAC 变量，会把同一条命令原样下发到每台设备。</span>";
    } else if (!others.length) {
      html = "";
    } else {
      html = "<span class='muted small'>这个模板还有 " + others.length +
        " 个变量，需要在下面填好。</span>";
    }
    const warn = commandWarnings(tpl.content || "");
    if (warn.length) {
      html += "<span class='badge danger'>含危险命令：" + esc(warn.join("、")) + "</span>";
    }
    // 拼好再一次性写入：innerHTML += 会把已写入的片段重新解析一遍，白费一次 DOM 解析
    box.innerHTML = html;
  }

  /** 单个变量的输入控件（MAC 类变量不在这里，由各页面的 MAC 列表统一负责） */
  function varFieldHtml(v) {
    const label = esc(v.label || v.name);
    if (v.type === "enum") {
      const opts = (v.options || []).map((one) =>
        "<option value='" + esc(one) + "'>" + esc(one) + "</option>").join("");
      return "<label class='field'><span>" + label + "</span>" +
        "<select data-var='" + esc(v.name) + "'><option value=''>请选择</option>" +
        opts + "</select></label>";
    }
    return "<label class='field'><span>" + label + "</span>" +
      "<input type='" + (v.type === "int" ? "number" : "text") +
      "' data-var='" + esc(v.name) + "' placeholder='" + esc(v.name) + "'></label>";
  }

  /** 需要手填的变量：MAC / 当前时间 / 设备信息 / TFTP 服务器地址都由系统自动填，这里不列 */
  function manualVarsOf(tpl) {
    return ((tpl && tpl.variables) || []).filter((v) =>
      !(v.mac_var || ["mac", "time", "device", "tftp_server"].indexOf(v.type) >= 0));
  }

  function hasMacVar(tpl) {
    return ((tpl && tpl.variables) || []).some((v) => v.mac_var || v.type === "mac");
  }

  function varFieldsHtml(tpl) {
    const vars = manualVarsOf(tpl);
    if (!vars.length) return "";   // 不需要手填变量时不占位、不提示
    return vars.map(varFieldHtml).join("");
  }

  /** 收集某个容器里 [data-var] 输入框的值（空的不提交，缺值让后端统一报错） */
  function collectValuesFrom(selector) {
    const out = {};
    document.querySelectorAll(selector + " [data-var]").forEach((el) => {
      if (el.value !== "") out[el.dataset.var] = el.value;
    });
    return out;
  }

  function renderMacValueFields(form) {
    const box = $(form.values);
    const sel = $(form.tpl);
    if (!box || !sel) return;
    box.innerHTML = varFieldsHtml(templateById(sel.value));
  }

  function collectMacValues(form) {
    return collectValuesFrom(form.values);
  }

  // MAC 勾选列表：一行一个 MAC，勾中的加亮；hintOf 给了就在下面补一行小字
  function macPickHtml(list, picked, hintOf) {
    return list.map((mac) => {
      const on = picked.indexOf(mac) >= 0;
      const hint = (hintOf && hintOf[mac]) || "";
      return "<label class='mac-pick-item" + (on ? " on" : "") + "'>" +
        "<input type='checkbox' value='" + esc(mac) + "'" + (on ? " checked" : "") + ">" +
        "<span class='mono'>" + esc(mac) + "</span>" +
        (hint ? "<span class='hint'>" + esc(hint) + "</span>" : "") +
      "</label>";
    }).join("");
  }

  /** 静默列表每条 MAC 下面那句小字：接入端口 + VLAN，方便照着找现场设备 */
  function macSilentHints() {
    const users = (S.macSilentInfo && S.macSilentInfo.users) || [];
    const out = {};
    users.forEach((one) => {
      const bits = [];
      if (one.port) bits.push(one.port);
      if (one.vlan) bits.push("VLAN " + one.vlan);
      if (bits.length) out[one.mac] = bits.join(" · ");
    });
    return out;
  }

  function pickedIn(sel) {
    const out = [];
    document.querySelectorAll(sel + " input[type=checkbox]").forEach((box) => {
      if (box.checked) out.push(box.value);
    });
    return out;
  }

  function setPicked(sel, on) {
    document.querySelectorAll(sel + " input[type=checkbox]:not(:disabled)").forEach((box) => {
      box.checked = on;
      const item = box.closest ? box.closest(".mac-pick-item") : null;
      if (item) item.classList.toggle("on", on);
    });
  }

  /** 勾选后只把高亮和计数补上，不重建列表——重建会把刚点的那一行换成新的，手感会跳 */
  function syncMacPickTicks(sel) {
    const box = $(sel);
    if (box) {
      box.querySelectorAll(".mac-pick-item").forEach((item) => {
        const input = item.querySelector("input[type=checkbox]");
        if (input) item.classList.toggle("on", input.checked);
      });
    }
    syncMacWhiteFound();
  }

  function pickCountText(picked, total) {
    return "已选 " + picked + " / 共 " + total + " 个";
  }

  // 白名单模式的「识别」：把文本里的 MAC 全部挑出来，按 6C1F-F718-0B0B 形式去重
  const MAC_RE = /[0-9a-fA-F]{2}(?:[:\-]?[0-9a-fA-F]{2}){5}/g;

  function extractMacs(text) {
    const seen = {};
    const list = [];
    const hits = String(text || "").match(MAC_RE) || [];
    hits.forEach((one) => {
      const mac = normalizeMac(one);
      if (mac && !seen[mac]) { seen[mac] = true; list.push(mac); }
    });
    return { list: list, hits: hits.length };
  }

  /** 设备勾选列表：一行一台，带两级分组徽标；没配 SSH 凭据的灰掉且不能勾 */
  function devicePickListHtml(list, picked) {
    return list.map((d) => {
      const checked = picked.indexOf(Number(d.id)) >= 0 ? " checked" : "";
      const grp = String(d.group_path || d.group_name || "").trim();
      return "<label class='nac-dev-pick" + (d.ssh_ready ? "" : " off") + "'>" +
        "<input type='checkbox' value='" + esc(d.id) + "'" + checked +
          (d.ssh_ready ? "" : " disabled") + ">" +
        "<span class='pick-name'>" + esc(d.name || d.ip) + "</span>" +
        (grp ? "<span class='badge group'>" + esc(grp) + "</span>" : "") +
        "<span class='muted small'>" + esc(d.ip) +
          (d.ssh_ready ? "" : " · 缺 SSH 凭据") + "</span>" +
      "</label>";
    }).join("");
  }

  /**
   * 设备在监控里采集到的在线情况。
   * NAC 设备就是设备监控里的设备，status 由 SNMP 采集写入：绿=在线，红=离线，灰=未知。
   * 灰色那档多半是没纳入 SNMP 监控（NAC 新建设备默认不入监控，免得误报离线），
   * 这时 SSH 测试结果反而更能说明设备通不通。
   */
  const DEV_STATE = {
    online: { cls: "st-online", text: "在线", note: "最近一轮 SNMP 采集正常" },
    offline: { cls: "st-offline", text: "离线", note: "最近一轮 SNMP 采集失败，设备可能已离线" },
  };
  const DEV_STATE_UNKNOWN = {
    cls: "st-unknown", text: "未知",
    note: "未纳入 SNMP 监控或还没采集过，在线情况看哪台能跑 SSH",
  };

  function devState(d) {
    return DEV_STATE[(d || {}).status] || DEV_STATE_UNKNOWN;
  }

  /* 置顶 / 置底只是排列表的小偏好，记在浏览器里，跟设备本身没关系 */
  function macLocalPinOf(deviceId) {
    const id = Number(deviceId) || 0;
    if (!id) return "";
    if ((S.macLocalPinTop || []).indexOf(id) >= 0) return "top";
    if ((S.macLocalPinBottom || []).indexOf(id) >= 0) return "bottom";
    return "";
  }

  /** 设备排序：置顶的最前、置底的最后，中间那拨「能跑的优先」；同层里保持设备原有顺序 */
  function macDeviceRank(d) {
    const pin = macLocalPinOf(d.id);
    return (pin === "top" ? 0 : (pin === "bottom" ? 2 : 1)) * 2 + (d.ssh_ready ? 0 : 1);
  }

  function loadMacLocalPins() {
    const read = (key) => {
      try {
        const arr = JSON.parse(recentGet(key, "[]"));
        return Array.isArray(arr) ? arr.map((x) => Number(x) || 0).filter(Boolean) : [];
      } catch (err) { return []; }
    };
    S.macLocalPinTop = read(RECENT.localPinTop);
    S.macLocalPinBottom = read(RECENT.localPinBottom);
  }

  function saveMacLocalPins() {
    recentSet(RECENT.localPinTop, JSON.stringify(S.macLocalPinTop || []));
    recentSet(RECENT.localPinBottom, JSON.stringify(S.macLocalPinBottom || []));
  }

  /** 点「置顶」/「置底」：再点同一个就取消；点另一个就是改主意，直接换成另一边 */
  function toggleMacLocalPin(deviceId, pin) {
    const id = Number(deviceId) || 0;
    if (!id || (pin !== "top" && pin !== "bottom")) return;
    const was = macLocalPinOf(id);
    const top = (S.macLocalPinTop || []).filter((x) => x !== id);
    const bottom = (S.macLocalPinBottom || []).filter((x) => x !== id);
    if (pin === "top") {
      S.macLocalPinTop = was === "top" ? top : top.concat([id]);
      S.macLocalPinBottom = bottom;
    } else {
      S.macLocalPinBottom = was === "bottom" ? bottom : bottom.concat([id]);
      S.macLocalPinTop = top;
    }
    saveMacLocalPins();
    renderMacLocalDevice();
    renderMacDeviceList();      // 白名单用的是同一套置顶规则，顺手一起刷
  }

  /** 本地认证的设备单选列表：一台一张卡，左边圆点用颜色标在线情况，选中的描蓝边；
      卡片右下角两个小按钮把常用的设备顶上去或压下去，点过的那个按钮高亮 */
  function deviceSinglePickHtml(list, currentId) {
    return list.map((d) => {
      const st = devState(d);
      const on = Number(d.id) === Number(currentId || 0);
      const off = !d.ssh_ready;
      const pin = macLocalPinOf(d.id);
      const grp = String(d.group_path || d.group_name || "").trim();
      const sshText = SSH_TEXT[d.ssh_status] === undefined
        ? (d.ssh_status || "未测试") : SSH_TEXT[d.ssh_status];
      const sub = [d.ip, grp, "SSH " + sshText, off ? "缺 SSH 凭据" : ""]
        .filter(Boolean).join(" · ");
      const pinBtn = (kind, label) =>
        "<button type='button' class='btn btn-sm dev-pin" +
        (pin === kind ? " active" : "") + "' data-pin='" + kind + "'>" + label + "</button>";
      return "<div class='mac-dev-card " + st.cls + (on ? " on" : "") + (off ? " off" : "") +
          "' data-id='" + esc(d.id) + "'" + (off ? "" : " role='button' tabindex='0'") +
          " title='" + esc(st.text + "：" + st.note) + "'>" +
        "<div class='dev-row'>" +
          "<span class='dev-dot' aria-hidden='true'></span>" +
          "<span class='dev-main'>" +
            "<span class='pick-name'>" + esc(d.name || d.ip) + "</span>" +
            "<span class='dev-sub'>" + esc(sub) + "</span>" +
          "</span>" +
          "<span class='dev-state'>" + esc(st.text) + "</span>" +
        "</div>" +
        "<div class='dev-actions'>" + pinBtn("top", "置顶") + pinBtn("bottom", "置底") + "</div>" +
      "</div>";
    }).join("");
  }

  /** 白名单的设备多选列表：卡片长相跟本地认证一样（含置顶 / 置底），点一下就切换选中，可同时选好几台 */
  function deviceMultiPickHtml(list, ids) {
    const picked = (ids || []).map(Number);
    return list.map((d) => {
      const st = devState(d);
      const on = picked.indexOf(Number(d.id)) >= 0;
      const off = !d.ssh_ready;
      const pin = macLocalPinOf(d.id);
      const grp = String(d.group_path || d.group_name || "").trim();
      const sshText = SSH_TEXT[d.ssh_status] === undefined
        ? (d.ssh_status || "未测试") : SSH_TEXT[d.ssh_status];
      const sub = [d.ip, grp, "SSH " + sshText, off ? "缺 SSH 凭据" : ""]
        .filter(Boolean).join(" · ");
      const pinBtn = (kind, label) =>
        "<button type='button' class='btn btn-sm dev-pin" +
        (pin === kind ? " active" : "") + "' data-pin='" + kind + "'>" + label + "</button>";
      return "<div class='mac-dev-card multi " + st.cls + (on ? " on" : "") + (off ? " off" : "") +
          "' data-id='" + esc(d.id) + "'" +
          (off ? "" : " role='button' tabindex='0' aria-pressed='" + (on ? "true" : "false") + "'") +
          " title='" + esc(st.text + "：" + st.note) + "'>" +
        "<div class='dev-row'>" +
          "<span class='dev-dot' aria-hidden='true'></span>" +
          "<span class='dev-main'>" +
            "<span class='pick-name'>" + esc(d.name || d.ip) + "</span>" +
            "<span class='dev-sub'>" + esc(sub) + "</span>" +
          "</span>" +
          "<span class='dev-state'>" + esc(st.text) + "</span>" +
        "</div>" +
        "<div class='dev-actions'>" + pinBtn("top", "置顶") + pinBtn("bottom", "置底") + "</div>" +
      "</div>";
    }).join("");
  }

  /** 分组清单兜底：/api/groups 拉不到时，按设备自己的分组凑一份（只有用到的那些） */
  function deviceGroupsFromList() {
    const out = [];
    const seen = {};
    (S.devices || []).forEach((d) => {
      const id = Number(d.group_id || 0);
      if (!id || seen[id]) return;
      seen[id] = true;
      const pid = Number(d.group_parent_id || 0);
      out.push({ id: id, name: String(d.group_name || ""), parent_id: pid,
                 level: pid ? 2 : 1, total: 0 });
    });
    return out;
  }

  /**
   * 分组筛选下拉：一级分组顶格，二级分组缩进；"全部分组"打头。
   * 返回真正生效的分组 id（分组被删掉时会被收敛成空），调用方要写回自己那份状态。
   */
  function deviceGroupOptions(sel, current, allText) {
    const options = S.devGroups.length ? S.devGroups : deviceGroupsFromList();
    if (!options.some((g) => String(g.id) === String(current || ""))) current = "";
    if (!sel) return current;
    sel.innerHTML = "<option value=''>" + esc(allText || "全部分组") + "</option>" +
      options.map((g) => {
        const cnt = Number(g.total || 0);
        const label = (Number(g.level) > 1 ? "　└ " : "") + g.name + (cnt ? "（" + cnt + "）" : "");
        return "<option value='" + esc(g.id) + "'>" + esc(label) + "</option>";
      }).join("");
    sel.value = String(current || "");
    return current;
  }

  /** 按分组 + 关键词过滤设备；选中一级分组时，它下面的二级分组里的设备一并列出 */
  function deviceFilteredList(groupId, keyword) {
    const g = String(groupId || "");
    return (S.devices || []).filter((d) =>
      (!g || String(d.group_id || 0) === g || String(d.group_parent_id || 0) === g) &&
      (!keyword || ((d.name || "") + " " + d.ip).toLowerCase().indexOf(keyword) >= 0));
  }

  /** 当前筛选出来的设备：全选 / 清空只作用在这一批上 */
  function macDeviceShownList() {
    const filterEl = $("#nac-mac-devfilter");
    return deviceFilteredList(S.macDevGroup || "",
      (filterEl ? filterEl.value : "").trim().toLowerCase());
  }

  function renderMacDeviceList() {
    const box = $("#nac-mac-devices");
    if (!box) return;
    S.macDevGroup = deviceGroupOptions($("#nac-mac-devgroup"), S.macDevGroup);
    const list = macDeviceShownList();
    if (!list.length) {
      box.innerHTML = "<div class='muted small'>没有匹配的设备。" +
        (S.devices.length ? "" : "先去「设备列表」添加设备。") + "</div>";
      renderMacDevCount();
      return;
    }
    // 置顶 / 置底规则跟本地认证共用一份，两边列表顺序看起来一致
    const ordered = list.slice().sort((a, b) => macDeviceRank(a) - macDeviceRank(b));
    box.innerHTML = deviceMultiPickHtml(ordered, S.macDevices);
    renderMacDevCount();
  }

  /** 左侧卡片底下那行：已选几台 */
  function renderMacDevCount() {
    const box = $("#nac-mac-dev-count");
    if (box) box.textContent = "已选 " + (S.macDevices || []).length + " 台";
  }

  /** 点一下设备卡：选中 / 取消选中，选完顺手重算一遍预览 */
  function toggleMacWhiteDevice(deviceId) {
    const id = Number(deviceId) || 0;
    if (!id) return;
    const at = S.macDevices.indexOf(id);
    if (at >= 0) S.macDevices.splice(at, 1);
    else S.macDevices.push(id);
    renderMacDeviceList();
    scheduleMacWhitePreview();
  }

  /** 目标设备：卡片列表上没有 checkbox 可读了，勾选集直接在 state 里维护 */
  function collectMacDeviceIds() {
    return (S.macDevices || []).slice();
  }

  /* 选中设备后不马上跑命令：等 2 秒，连点几台时只读最后停留的那台 */
  const SILENT_DELAY_MS = 2000;
  let silentTimer = null;
  let silentSeq = 0;        // 请求序号：换设备后，之前还在路上的结果直接丢掉

  function cancelMacSilent() {
    if (silentTimer) { clearTimeout(silentTimer); silentTimer = null; }
  }

  /** 静默 MAC 卡片右上角那行提示：等待自动读取 / 正在读取 */
  function setMacLocalAuto(text) {
    const box = $("#nac-mac-local-auto");
    if (box) box.textContent = text || "";
  }

  function scheduleMacSilent(deviceId) {
    cancelMacSilent();
    if (!deviceId) { setMacLocalAuto(""); return; }
    const cur = (S.devices || []).filter((d) => Number(d.id) === Number(deviceId))[0];
    setMacLocalAuto("2 秒后自动读取" + (cur ? " " + (cur.name || cur.ip) : "") + " …");
    silentTimer = setTimeout(() => {
      silentTimer = null;
      // 这 2 秒里可能已经切走页面或切到白名单模式，那就别再连设备了
      if (S.page !== "nac-mac" || S.macMode !== "local") return;
      if (Number(S.macLocalDevice) !== Number(deviceId)) return;
      macGetSilent({ auto: true });
    }, SILENT_DELAY_MS);
  }

  /** 选中一台设备：上一台的静默 MAC 立即作废，2 秒后自动读新的那台 */
  function pickMacLocalDevice(deviceId) {
    const id = Number(deviceId) || 0;
    if (id === Number(S.macLocalDevice)) return;
    S.macLocalDevice = id;
    recentSet(RECENT.localDevice, id ? String(id) : "");
    S.macSilent = [];
    S.macSilentPicked = [];
    S.macSilentInfo = null;
    silentSeq += 1;          // 上一台还在读的请求作废，别把结果画到新设备上
    cancelMacSilent();
    renderMacLocalDevice();
    renderMacLocalList();
    renderMacSilentInfo();
    if (!id) { setMacLocalAuto(""); return; }
    scheduleMacSilent(id);
  }

  // 本地认证模式：设备是一张张卡片（单选），圆点颜色标在线情况，缺 SSH 凭据的灰掉不可点
  function renderMacLocalDevice() {
    const box = $("#nac-mac-local-devices");
    if (!box) return;
    S.macLocalGroup = deviceGroupOptions($("#nac-mac-local-group"), S.macLocalGroup, "全部分组");
    const filterEl = $("#nac-mac-local-filter");
    const list = deviceFilteredList(S.macLocalGroup || "",
      (filterEl ? filterEl.value : "").trim().toLowerCase());
    // 首次进来：接着上次用过的那台设备，并自动读一次
    if (!S.macLocalDevice) {
      const last = Number(recentGet(RECENT.localDevice, "") || 0);
      if (last && list.some((d) => Number(d.id) === last && d.ssh_ready)) {
        S.macLocalDevice = last;
        scheduleMacSilent(last);
      }
    }
    // 排序：置顶的最前、置底的最后，中间那拨「能跑的优先」；同层里保持设备原有顺序
    const ordered = list.slice().sort((a, b) => macDeviceRank(a) - macDeviceRank(b));
    box.innerHTML = ordered.length
      ? deviceSinglePickHtml(ordered, S.macLocalDevice)
      : "<div class='muted small'>没有匹配的设备。" +
        (S.devices.length ? "换个分组或清掉筛选试试。" : "先去「设备列表」添加设备。") + "</div>";
  }

  function renderMacLocalList() {
    const form = formOf("local");
    const box = $(form.list);
    const countEl = $(form.count);
    if (countEl) countEl.textContent = pickCountText(S.macSilentPicked.length, S.macSilent.length);
    if (!box) return;
    box.innerHTML = S.macSilent.length
      ? macPickHtml(S.macSilent, S.macSilentPicked, macSilentHints())
      : "";
  }

  function renderMacWhiteList() {
    const form = formOf("white");
    const box = $(form.list);
    if (box) {
      box.innerHTML = S.macFound.length
        ? macPickHtml(S.macFound, S.macFoundPicked)
        : "";
    }
    syncMacWhiteFound();
  }

  /** 只刷「识别到的 MAC」那块的计数和显隐，不动列表本身 */
  function syncMacWhiteFound() {
    const countEl = $("#nac-mac-white-count");
    const wrap = $("#nac-mac-white-found");
    if (countEl) countEl.textContent = pickCountText(S.macFoundPicked.length, S.macFound.length);
    // 认出来的 MAC 就挂在粘贴框下面，没认出来时整块不占地方
    if (wrap) wrap.classList.toggle("hidden", !S.macFound.length);
  }

  function setMacTextHint() {
    const box = $("#nac-mac-text-hint");
    if (!box) return;
    if (!S.macScanned) { box.innerHTML = ""; return; }
    const dup = S.macFoundHits - S.macFound.length;
    box.innerHTML = "<span class='badge mac'>识别到 " + S.macFound.length + " 个 MAC</span>" +
      (dup > 0 ? "<span class='muted small'>合并了 " + dup + " 个重复</span>" : "");
  }

  function setMacMode(mode) {
    S.macMode = mode === "white" ? "white" : "local";
    // 切到白名单模式就别再惦记本地认证那台设备的自动读取了
    if (S.macMode !== "local") { cancelMacSilent(); setMacLocalAuto(""); }
    const panels = { local: $("#nac-mac-panel-local"), white: $("#nac-mac-panel-white") };
    Object.keys(panels).forEach((key) => {
      if (panels[key]) panels[key].classList.toggle("hidden", key !== S.macMode);
    });
    document.querySelectorAll("#nac-mac-tabs .mac-tab").forEach((tab) => {
      const on = tab.dataset.mode === S.macMode;
      tab.classList.toggle("active", on);
      tab.setAttribute("aria-selected", on ? "true" : "false");
    });
  }

  function renderMacPage() {
    setMacMode(S.macMode);
    renderMacTemplateOptions();
    renderMacLocalDevice();
    renderMacLocalList();
    renderMacWhiteList();
    renderMacDeviceList();
    const text = $("#nac-mac-text");
    if (text && text.value !== S.macText) text.value = S.macText;
    setMacTextHint();
  }

  /* ── 动作区 ────────────────────────────────────────────── */

  /** 预览：交给后端渲染「将下发的命令 + 目标设备」，保证看到的与发出去的一致 */
  function nacPreview(payload) {
    return api("/api/nac/preview", { method: "POST", body: payload });
  }

  /** 下发：后端要求显式 confirm，才肯把命令写进设备 */
  function nacExecute(payload) {
    return api("/api/nac/execute", { method: "POST",
      body: Object.assign({ confirm: true }, payload) });
  }

  function macCurrentDeviceId() {
    return Number(S.macLocalDevice || 0);
  }

  function macCurrentTemplate(form, quiet) {
    const sel = $(form.tpl);
    const tpl = templateById(sel ? sel.value : "");
    if (!tpl && !quiet) flash("请先选择命令模板");
    return tpl;
  }

  // 本地认证：在选中的设备上跑固定只读命令，读回「静默」（还没认证）的终端 MAC
  // opts.auto：选设备 2 秒后自动触发的那次，没选设备时不弹提示
  async function macGetSilent(opts) {
    const auto = !!(opts && opts.auto);
    cancelMacSilent();      // 手动点过按钮了，就不用再等自动那一次
    const deviceId = macCurrentDeviceId();
    if (!deviceId) { if (!auto) flash("请先选择设备"); return; }
    recentSet(RECENT.localDevice, String(deviceId));
    const seq = ++silentSeq;
    const dev = (S.devices || []).filter((d) => Number(d.id) === deviceId)[0];
    const btn = document.querySelector("[data-act='nac-mac-silent']");
    if (btn) btn.disabled = true;
    setMacLocalAuto("正在读取 " + (dev ? (dev.name || dev.ip) : deviceId) + " …");
    flash("正在设备上读取静默 MAC（只读命令 display mac-authentication）…", "ok");
    try {
      const data = await api("/api/nac/devices/" + deviceId + "/silent-macs",
        { method: "POST", body: {} });
      if (seq !== silentSeq) return;     // 这期间换了设备，这份结果已经不作数
      S.macSilentInfo = data;
      S.macSilent = data.items || [];
      S.macSilentPicked = [];
      renderMacLocalList();
      renderMacSilentInfo();
      setMacLocalAuto("");
      flash(S.macSilent.length
        ? "读到 " + S.macSilent.length + " 个静默 MAC，勾选后进入第三步"
        : "设备上没有静默终端（设备自报在线认证 " + (data.online_count || 0) + " 个）",
        S.macSilent.length ? "ok" : "");
    } catch (err) {
      if (seq !== silentSeq) return;
      S.macSilentInfo = null;
      S.macSilent = [];
      renderMacLocalList();
      renderMacSilentInfo();
      setMacLocalAuto("");
      flash(err.message);
    } finally {
      if (seq === silentSeq && btn) btn.disabled = false;
    }
  }

  /** 第二步的汇总条：固定命令、静默多少个、设备自报在线多少个 */
  function renderMacSilentInfo() {
    const box = $("#nac-mac-local-silent-info");
    if (!box) return;
    const info = S.macSilentInfo;
    if (!info) { box.innerHTML = ""; return; }
    box.innerHTML =
      "<span class='muted small'>固定命令：" +
        esc((info.commands || []).join(" → ")) + "</span>" +
      "<span class='badge mac'>静默 " + (info.silent_count || 0) + " 个</span>" +
      "<span class='muted small'>设备自报在线认证 " + (info.online_count || 0) + " 个</span>" +
      ((info.notes || []).length
        ? "<span class='badge off'>" + esc(info.notes.join("；")) + "</span>" : "");
  }

  /** 「原始回显」：把固定命令的原始返回贴出来，方便核对命令是否读到了想要的东西 */
  function viewSilentRaw() {
    const info = S.macSilentInfo;
    if (!info) { flash("先点「获取静默 MAC 地址」读一次"); return; }
    openNacModal(modalShell({
      title: "静默 MAC · 原始回显",
      sub: "固定只读命令：" + esc((info.commands || []).join(" → ")),
      body:
        ((info.notes || []).length
          ? "<div class='alert warn'>" + esc(info.notes.join("；")) + "</div>" : "") +
        "<div class='kv-list'>" +
          "<div class='kv'><span>静默终端</span><b>" + (info.silent_count || 0) + " 个</b></div>" +
          "<div class='kv'><span>设备自报在线认证</span><b>" + (info.online_count || 0) +
            " 个</b></div>" +
        "</div>" +
        (info.outputs || []).map((one) =>
          "<div class='block-title'>" + esc(one.command) + "</div>" +
          "<pre class='nac-pre'>" + esc(one.output || "（没有输出）") + "</pre>").join(""),
      foot: "<button class='btn' data-act='nac-modal-close'>关闭</button>",
    }), true);
  }

  // 白名单：「清空」——把粘贴框和它的识别结果一起清掉，方便重贴一段新文本
  function macClearText() {
    const box = $("#nac-mac-text");
    if (box) box.value = "";
    S.macText = "";
    S.macFound = [];
    S.macFoundHits = 0;
    S.macScanned = false;
    S.macFoundPicked = [];
    if (whitePreviewTimer) { clearTimeout(whitePreviewTimer); whitePreviewTimer = null; }
    setMacTextHint();
    renderMacWhiteList();
    renderPlanInto($(formOf("white").plan), null);   // 文本都清空了，之前那份预览也作废
    flash("已清空文本框和识别结果", "ok");
  }

  // 白名单：把粘贴文本里的 MAC 全部识别出来（纯前端，接不接后端都能用）
  function macScan() {
    const found = extractMacs(S.macText);
    S.macFound = found.list;
    S.macFoundHits = found.hits;
    S.macScanned = true;
    // 重新识别后，只保留还存在的勾选
    S.macFoundPicked = S.macFoundPicked.filter((mac) => S.macFound.indexOf(mac) >= 0);
    setMacTextHint();
    renderMacWhiteList();
    if (!found.list.length) flash("这段文本里没认出 MAC 地址");
  }

  /** 没有可下发设备时，把原因摊开说清楚（缺 SSH 凭据、变量填不上都在这儿） */
  function planBlockedNote(plan) {
    const list = ((plan && plan.plans) || []).filter((p) => !p.ready);
    if (!list.length) return "";
    return "没有可下发的设备：" + list.map((p) =>
      (p.device_name || p.device_ip || "未知设备") + "（" + (p.reason || "不可用") + "）")
      .join("；");
  }

  /** 把「这次要下发什么」渲染成清单：命令原文 + 目标设备（预览与下发前的核对都用它） */
  function renderPlanInto(box, plan, note) {
    if (!box) return;
    if (!plan) { box.innerHTML = ""; return; }
    const danger = [];
    (plan.warnings || []).forEach((w) => {
      if (danger.indexOf(w.label) < 0) danger.push(w.label);
    });
    const plans = plan.plans || [];
    const blocked = plans.filter((p) => !p.ready);
    const readyPlans = plans.filter((p) => p.ready);
    // 用到「设备信息」变量的模板，每台设备渲染出来的命令不一样，就逐台列出来
    const same = readyPlans.every((p) =>
      JSON.stringify(p.commands || []) === JSON.stringify(plan.commands || []));
    const commandBlock = !readyPlans.length
      ? "<div class='muted small'>没有可下发的设备，命令没得渲染。</div>"
      : (same
        ? "<pre class='nac-pre'>" + esc((plan.commands || []).join("\n")) + "</pre>"
        : readyPlans.map((p) =>
            "<div class='muted small'>" + esc(p.device_name || p.device_ip || "未知设备") +
              "</div>" +
            "<pre class='nac-pre'>" + esc((p.commands || []).join("\n")) + "</pre>").join(""));
    box.innerHTML =
      "<div class='kv-list'>" +
        "<div class='kv'><span>模板</span><b>" + esc(plan.template_name) + "</b></div>" +
        "<div class='kv'><span>MAC</span><b class='nac-mac'>" +
          esc(plan.mac || "（这个模板不含 MAC 变量）") + "</b></div>" +
        "<div class='kv'><span>可下发设备</span><b>" + plan.ready_count + " 台</b></div>" +
        (note ? "<div class='kv'><span>本次总量</span><b>" + esc(note) + "</b></div>" : "") +
      "</div>" +
      (danger.length
        ? "<div class='alert warn'>含危险命令：" + esc(danger.join("、")) +
          "，会直接写进设备配置</div>" : "") +
      "<div class='block-title'>将下发到每台设备的命令" +
        (same ? "" : "（按设备各渲染一份）") + "</div>" +
      commandBlock +
      (blocked.length
        ? "<div class='alert warn'>跳过 " + blocked.length + " 台：" +
          esc(blocked.map((p) => (p.device_name || p.device_ip) + "（" +
            (p.reason || "不可用") + "）").join("；")) + "</div>" : "") +
      "<div class='block-title'>目标设备</div>" +
      "<div class='nac-plan-devices'>" +
        plans.map((p) =>
          "<div class='nac-plan-dev" + (p.ready ? "" : " off") + "'>" +
            (p.ready ? "<span class='badge on'>将下发</span>" : "<span class='badge off'>跳过</span>") +
            "<span class='pick-name'>" + esc(p.device_name || p.device_ip || "未知设备") + "</span>" +
            "<span class='muted small'>" + esc(p.device_ip || "") + "</span>" +
            (p.ready ? "" : "<span class='muted small'>" + esc(p.reason || "") + "</span>") +
            (p.save_path
              ? "<span class='muted small' title='这台设备的回显会存到这个文件'>→ " +
                esc(p.save_path) + "</span>" : "") +
            (p.save_error
              ? "<span class='muted small'>输出不会保存：" + esc(p.save_error) + "</span>" : "") +
          "</div>").join("") +
      "</div>";
  }

  /** 汇总当前模式这次要下发的东西：勾选的 MAC、目标设备、模板、其它变量
      quiet：勾选 MAC / 换设备后自动预览的那一次，条件没齐就别弹消息条打扰人 */
  function macTask(mode, quiet) {
    const form = formOf(mode);
    const pickedRaw = pickedIn(form.list);
    const macs = pickedRaw.map(normalizeMac).filter(Boolean);
    if (mode === "local") {
      S.macSilentPicked = pickedRaw;
      renderMacLocalList();
    } else {
      S.macFoundPicked = pickedRaw;
      // 自动预览是勾选动作带起来的，这会儿列表刚被点过，重建会打断勾选手感
      if (quiet) syncMacWhiteFound(); else renderMacWhiteList();
    }
    if (!macs.length) { if (!quiet) flash("请先勾选要添加的 MAC 地址"); return null; }
    let deviceIds;
    if (mode === "local") {
      const deviceId = macCurrentDeviceId();
      if (!deviceId) { if (!quiet) flash("请先选择设备"); return null; }
      deviceIds = [deviceId];
    } else {
      deviceIds = collectMacDeviceIds();
      if (!deviceIds.length) { if (!quiet) flash("请先勾选目标设备"); return null; }
    }
    const tpl = macCurrentTemplate(form, quiet);
    if (!tpl) return null;
    return { form: form, macs: macs, device_ids: deviceIds, template: tpl,
             values: collectMacValues(form) };
  }

  /** 记住这次用到的模板与设备，下次进来自动选中 */
  function macRemember(mode, task) {
    recentSet(mode === "local" ? RECENT.localTpl : RECENT.whiteTpl, String(task.template.id));
    if (mode === "local") recentSet(RECENT.localDevice, String(task.device_ids[0]));
    else recentSet(RECENT.whiteDevices, JSON.stringify(task.device_ids));
  }

  /** 预览命令：先用勾选的第一个 MAC 渲染一份，核对命令与目标设备
      opts.quiet：勾选 MAC / 换设备后自动预览的那一次，条件没齐或出错都不弹消息条 */
  async function macPreviewOnly(mode, opts) {
    const quiet = !!(opts && opts.quiet);
    const task = macTask(mode, quiet);
    if (!task) {
      if (quiet) renderPlanInto($(formOf(mode).plan), null);
      return;
    }
    try {
      const plan = await nacPreview({
        template_id: task.template.id, mac: task.macs[0],
        device_ids: task.device_ids, values: task.values,
      });
      renderPlanInto($(task.form.plan), plan,
        task.macs.length + " 个 MAC × " + plan.ready_count + " 台设备 = " +
        task.macs.length * plan.ready_count + " 条下发");
      macRemember(mode, task);
      flash("");
    } catch (err) {
      renderPlanInto($(task.form.plan), null);
      if (!quiet) flash(err.message);
    }
  }

  /* 白名单：勾完 MAC、换完设备不马上跑预览，等 300ms，连点几下只跑最后一次 */
  const WHITE_PREVIEW_DELAY_MS = 300;
  let whitePreviewTimer = null;

  function scheduleMacWhitePreview() {
    if (whitePreviewTimer) clearTimeout(whitePreviewTimer);
    whitePreviewTimer = setTimeout(() => {
      whitePreviewTimer = null;
      // 这 300ms 里可能已经切走页面或切回本地认证了
      if (S.page !== "nac-mac" || S.macMode !== "white") return;
      const form = formOf("white");
      // MAC 或设备没选齐就没什么可预览的，把上一份作废
      if (!pickedIn(form.list).length || !collectMacDeviceIds().length) {
        renderPlanInto($(form.plan), null);
        return;
      }
      macPreviewOnly("white", { quiet: true });
    }, WHITE_PREVIEW_DELAY_MS);
  }

  /** 依次添加：确认后逐个 MAC 下发，结果一条条追加进结果区 */
  async function macApply(mode) {
    const task = macTask(mode);
    if (!task) return;
    let plan;
    try {
      plan = await nacPreview({
        template_id: task.template.id, mac: task.macs[0],
        device_ids: task.device_ids, values: task.values,
      });
    } catch (err) { flash(err.message); return; }
    if (!plan.ready_count) {
      flash(planBlockedNote(plan) ||
        "选中的设备都没有可用的 SSH 凭据，先去「设备列表」补上");
      return;
    }
    renderPlanInto($(task.form.plan), plan,
      task.macs.length + " 个 MAC × " + plan.ready_count + " 台设备 = " +
      task.macs.length * plan.ready_count + " 条下发");

    const danger = [];
    (plan.warnings || []).forEach((w) => {
      if (danger.indexOf(w.label) < 0) danger.push(w.label);
    });
    const total = task.macs.length * plan.ready_count;
    const ok = await confirmModal({
      title: "确认写进设备",
      text: "将依次执行 <b>" + task.macs.length + "</b> 个 MAC × <b>" + plan.ready_count +
        "</b> 台设备，共 <b>" + total + "</b> 条下发",
      note: "模板：" + plan.template_name +
        (danger.length ? "。含危险命令：" + danger.join("、") : "") +
        "。命令会直接写进设备配置，请确认无误。",
      okText: "确认下发",
    });
    if (!ok) return;

    const selector = "[data-act='nac-mac-" + (mode === "local" ? "local" : "white") + "-run']";
    const buttons = document.querySelectorAll(selector);
    buttons.forEach((b) => { b.disabled = true; });
    macRemember(mode, task);
    renderMacResult(task.form, []);

    const entries = [];
    for (let i = 0; i < task.macs.length; i++) {
      const mac = task.macs[i];
      flash("正在下发 " + (i + 1) + "/" + task.macs.length + "：" + mac);
      try {
        const data = await nacExecute({
          template_id: task.template.id, mac: mac,
          device_ids: task.device_ids, values: task.values,
        });
        (data.results || []).forEach((r) => entries.push(Object.assign({ mac: mac }, r)));
      } catch (err) {
        entries.push({ mac: mac, ok: false, error: err.message, output: "" });
      }
      renderMacResult(task.form, entries);
    }
    buttons.forEach((b) => { b.disabled = false; });
    const okCount = entries.filter((e) => e.ok).length;
    flash("下发完成：成功 " + okCount + " 条，失败 " + (entries.length - okCount) + " 条",
      okCount === entries.length ? "ok" : "");
    loadDevices().catch(() => {});
  }

  // 结果区：一个「MAC × 设备」一条，回显设备原始返回
  function renderMacResult(form, items) {
    const box = $(form.result);
    if (!box) return;
    const list = items || [];
    if (!list.length) { box.innerHTML = ""; return; }
    const okCount = list.filter((one) => one.ok).length;
    box.innerHTML =
      "<div class='alert " + (okCount === list.length ? "ok" : "warn") + "'>共 " + list.length +
        " 条：成功 " + okCount + "，失败 " + (list.length - okCount) + "</div>" +
      list.map((one) =>
        "<div class='nac-result " + (one.ok ? "ok" : "err") + "'>" +
          "<div class='result-head'>" +
            "<b class='nac-mac'>" + esc(one.mac || "-") + "</b>" +
            "<span class='pick-name'>" + esc(one.device_name || one.device_ip || "") + "</span>" +
            (one.ok ? "<span class='badge on'>成功</span>"
                    : "<span class='badge off'>" + (one.skipped ? "已跳过" : "失败") + "</span>") +
          "</div>" +
          (one.error ? "<div class='muted small'>" + esc(one.error) + "</div>" : "") +
          (one.save_path
            ? "<div class='muted small'>输出已保存：" + esc(one.save_path) + "</div>" : "") +
          (one.save_error
            ? "<div class='muted small'>输出未保存：" + esc(one.save_error) + "</div>" : "") +
          (one.output ? "<pre class='nac-pre'>" + esc(one.output) + "</pre>" : "") +
        "</div>").join("");
  }

  /* ======================= 命令模板：直接下发 ======================= */

  // 「直接下发」弹窗的临时状态：勾选的设备、分组筛选、上一次预览出来的计划
  const APPLY = { devices: [], group: "", plan: null, task: null };

  function applyFlash(text, kind) {
    const box = $("#nac-apply-msg");
    if (!box) return;
    box.innerHTML = text
      ? "<div class='alert " + (kind === "ok" ? "ok" : "warn") + "'>" + esc(text) + "</div>"
      : "";
  }

  function templateOptionsHtml(selected) {
    return S.templates.map((t) =>
      "<option value='" + esc(t.id) + "'" +
        (String(t.id) === String(selected) ? " selected" : "") +
      ">" + esc(t.name) + "（" + esc(kindLabel(t.kind)) + "）</option>").join("");
  }

  function applyTemplate() {
    const sel = $("#nac-apply-tpl");
    return templateById(sel ? sel.value : "");
  }

  /** 打开「直接下发」：先拉一次最新设备（分组随时可能被改），再开弹窗 */
  async function applyForm(templateId) {
    try {
      await loadDevices();
      await loadDevGroups();
      if (!S.templates.length) await loadTemplates();
    } catch (err) { flash(err.message); }
    if (!S.templates.length) { flash("还没有命令模板，先建一个"); return; }
    const tpl = templateById(templateId)
      || templateById(recentGet(RECENT.applyTpl, ""))
      || S.templates[0];
    APPLY.devices = [];
    APPLY.group = "";
    APPLY.plan = null;
    APPLY.task = null;
    openNacModal(modalShell({
      title: "直接下发命令",
      sub: "选模板 → 选设备 → 填变量 → 预览确认后下发",
      body:
        "<div id='nac-apply-msg'></div>" +
        "<label class='field'><span>命令模板</span>" +
          "<select id='nac-apply-tpl'>" + templateOptionsHtml(tpl.id) + "</select></label>" +
        "<div class='form-block'><div class='block-title'>变量</div>" +
          "<div class='form-grid' id='nac-apply-values'></div>" +
          "<label class='field' id='nac-apply-mac-field'>" +
            "<span>MAC 地址（模板里的 MAC 变量用这个值）</span>" +
            "<input type='text' id='nac-apply-mac' placeholder='例如 6C1F-F718-0B0B'>" +
          "</label>" +
        "</div>" +
        "<div class='form-block'>" +
          "<div class='block-head'><div class='block-title'>目标设备</div>" +
            "<div class='field-tools'>" +
              "<select id='nac-apply-devgroup'><option value=''>全部分组</option></select>" +
              "<input type='text' id='nac-apply-devfilter' placeholder='筛选设备'>" +
              "<button class='btn sm' data-act='nac-apply-dev-all'>全选</button>" +
              "<button class='btn sm' data-act='nac-apply-dev-none'>清空</button>" +
            "</div>" +
          "</div>" +
          "<div class='nac-dev-list' id='nac-apply-devices'></div>" +
          "<div class='pick-foot' id='nac-apply-dev-count'></div>" +
        "</div>" +
        "<div class='form-block'><div class='block-title'>预览与下发</div>" +
          "<div id='nac-apply-plan'></div>" +
          "<div id='nac-apply-confirm'></div>" +
          "<div id='nac-apply-result'></div>" +
        "</div>",
      foot:
        "<button class='btn' data-act='nac-modal-close'>取消</button>" +
        "<button class='btn' data-act='nac-apply-preview'>预览命令</button>" +
        "<button class='btn primary' data-act='nac-apply-run'>直接下发</button>",
    }), true);
    renderApplyVariables();
    renderApplyDevices();
  }

  function renderApplyVariables() {
    const tpl = applyTemplate();
    const box = $("#nac-apply-values");
    const macField = $("#nac-apply-mac-field");
    if (box) box.innerHTML = varFieldsHtml(tpl);
    if (macField) macField.classList.toggle("hidden", !hasMacVar(tpl));
  }

  function renderApplyDevices() {
    const box = $("#nac-apply-devices");
    if (!box) return;
    APPLY.group = deviceGroupOptions($("#nac-apply-devgroup"), APPLY.group);
    const filterEl = $("#nac-apply-devfilter");
    const list = deviceFilteredList(APPLY.group || "",
      (filterEl ? filterEl.value : "").trim().toLowerCase());
    renderApplyDevCount();
    if (!list.length) {
      box.innerHTML = "<div class='muted small'>没有匹配的设备。" +
        (S.devices.length ? "" : "先去「设备列表」添加设备。") + "</div>";
      return;
    }
    box.innerHTML = devicePickListHtml(list, APPLY.devices);
  }

  function renderApplyDevCount() {
    const box = $("#nac-apply-dev-count");
    if (!box) return;
    const ready = S.devices.filter((d) => d.ssh_ready).length;
    box.textContent = "已选 " + APPLY.devices.length + " 台 · 有 SSH 凭据可下发 " + ready + " 台";
  }

  /** 勾选集：只同步当前渲染出来的那些，切分组后已勾选的保持不动 */
  function collectApplyDeviceIds() {
    document.querySelectorAll("#nac-apply-devices input[type=checkbox]").forEach((box) => {
      const id = Number(box.value);
      const at = APPLY.devices.indexOf(id);
      if (box.checked && at < 0) APPLY.devices.push(id);
      if (!box.checked && at >= 0) APPLY.devices.splice(at, 1);
    });
    return APPLY.devices.slice();
  }

  /** 汇总这次要下发什么；缺模板 / 缺设备 / 缺 MAC 时顺手把提示写进弹窗 */
  function applyTask() {
    const tpl = applyTemplate();
    if (!tpl) { applyFlash("请先选择命令模板"); return null; }
    const deviceIds = collectApplyDeviceIds();
    if (!deviceIds.length) { applyFlash("请先勾选目标设备"); return null; }
    let mac = "";
    if (hasMacVar(tpl)) {
      const macEl = $("#nac-apply-mac");
      mac = normalizeMac(macEl ? macEl.value : "");
      if (!mac) {
        applyFlash("模板里的 MAC 变量需要填一个 MAC 地址，例如 6C1F-F718-0B0B");
        return null;
      }
    }
    return { template: tpl, device_ids: deviceIds, mac: mac,
             values: collectValuesFrom("#nac-apply-values") };
  }

  function applyPayload(task) {
    return { template_id: task.template.id, mac: task.mac,
             device_ids: task.device_ids, values: task.values };
  }

  /** 模板 / 设备 / 变量一改，上次预览出来的计划就作废，避免"看到的≠发出去的" */
  function applyInvalidate() {
    APPLY.plan = null;
    APPLY.task = null;
    const plan = $("#nac-apply-plan");
    if (plan) plan.innerHTML = "";
    renderApplyConfirm();
    renderApplyDevCount();
  }

  /** 计划下面的「确认下发」条：只有预览通过、且确实有可下发设备时才出现 */
  function renderApplyConfirm() {
    const box = $("#nac-apply-confirm");
    if (!box) return;
    const plan = APPLY.plan;
    if (!plan) { box.innerHTML = ""; return; }
    const danger = [];
    (plan.warnings || []).forEach((w) => {
      if (danger.indexOf(w.label) < 0) danger.push(w.label);
    });
    box.innerHTML =
      "<div class='alert warn'>确认无误后点「确认下发」：命令会直接写进 " + plan.ready_count +
        " 台设备" +
        (danger.length ? "，且含危险命令：" + esc(danger.join("、")) : "") + "。</div>" +
      "<div class='field-tools'><button class='btn danger' data-act='nac-apply-confirm'>" +
        "确认下发</button></div>";
  }

  /** 预览命令：只渲染计划，不写设备 */
  async function applyPreview() {
    const task = applyTask();
    if (!task) return;
    try {
      const plan = await nacPreview(applyPayload(task));
      applyFlash("");
      renderPlanInto($("#nac-apply-plan"), plan, task.device_ids.length + " 台设备");
    } catch (err) {
      renderPlanInto($("#nac-apply-plan"), null);
      applyFlash(err.message);
    }
    APPLY.plan = null;
    APPLY.task = null;
    renderApplyConfirm();
  }

  /** 直接下发：先按最新输入渲染计划，再让用户点「确认下发」 */
  async function applyRun() {
    const task = applyTask();
    if (!task) return;
    let plan;
    try {
      plan = await nacPreview(applyPayload(task));
    } catch (err) { applyFlash(err.message); return; }
    if (!plan.ready_count) {
      applyFlash(planBlockedNote(plan) ||
        "选中的设备都没有可用的 SSH 凭据，先去「设备列表」补上");
      return;
    }
    APPLY.task = task;
    APPLY.plan = plan;
    APPLY.devices = task.device_ids.slice();
    renderPlanInto($("#nac-apply-plan"), plan, task.device_ids.length + " 台设备");
    renderApplyConfirm();
    recentSet(RECENT.applyTpl, String(task.template.id));
    applyFlash("计划已生成，核对无误后点下面的「确认下发」", "ok");
  }

  async function applyConfirm() {
    const task = APPLY.task;
    if (!task || !APPLY.plan) { applyFlash("请先点「直接下发」生成计划"); return; }
    const buttons = document.querySelectorAll(
      "[data-act='nac-apply-confirm'], [data-act='nac-apply-run'], [data-act='nac-apply-preview']");
    buttons.forEach((b) => { b.disabled = true; });
    applyFlash("正在下发 " + task.device_ids.length + " 台设备 …", "ok");
    try {
      const data = await nacExecute(applyPayload(task));
      const list = data.results || [];
      renderApplyResult(list);
      const okCount = list.filter((one) => one.ok).length;
      applyFlash("下发完成：成功 " + okCount + " 台，失败 " + (list.length - okCount) + " 台",
        okCount === list.length ? "ok" : "warn");
    } catch (err) {
      applyFlash(err.message);
    } finally {
      buttons.forEach((b) => { b.disabled = false; });
    }
    APPLY.plan = null;
    APPLY.task = null;
    renderApplyConfirm();
    loadDevices().catch(() => {});
  }

  /** 下发结果：一台设备一条，回显设备原始返回 */
  /** 逐台结果清单的 HTML（直接下发、定时任务「立即执行」共用） */
  function nacResultHtml(items) {
    const list = items || [];
    if (!list.length) return "";
    const okCount = list.filter((one) => one.ok).length;
    return "<div class='alert " + (okCount === list.length ? "ok" : "warn") + "'>共 " +
        list.length + " 台：成功 " + okCount + "，失败 " + (list.length - okCount) + "</div>" +
      list.map((one) =>
        "<div class='nac-result " + (one.ok ? "ok" : "err") + "'>" +
          "<div class='result-head'>" +
            "<span class='pick-name'>" + esc(one.device_name || one.device_ip || "未知设备") +
              "</span>" +
            (one.ok ? "<span class='badge on'>成功</span>"
                    : "<span class='badge off'>" + (one.skipped ? "已跳过" : "失败") + "</span>") +
          "</div>" +
          (one.error ? "<div class='muted small'>" + esc(one.error) + "</div>" : "") +
          (one.save_path
            ? "<div class='muted small'>输出已保存：" + esc(one.save_path) + "</div>" : "") +
          (one.save_error
            ? "<div class='muted small'>输出未保存：" + esc(one.save_error) + "</div>" : "") +
          (one.output ? "<pre class='nac-pre'>" + esc(one.output) + "</pre>" : "") +
        "</div>").join("");
  }

  function renderApplyResult(items) {
    const box = $("#nac-apply-result");
    if (!box) return;
    box.innerHTML = nacResultHtml(items);
  }

  /* ======================= 定时执行 ======================= */

  const TASK = { items: [], status: {}, freqs: [], weekdays: [], id: 0, devices: [],
                 group: "", plan: null };

  // 接口万一拉不到选项时的兜底：和后端 nac_tasks 里的常量保持一致
  const TASK_FREQS = [{ value: "daily", label: "每天" }, { value: "weekly", label: "每周" },
                      { value: "monthly", label: "每月" }, { value: "interval", label: "间隔" },
                      { value: "once", label: "仅一次" }];
  const TASK_WEEKDAYS = [{ value: 1, label: "周一" }, { value: 2, label: "周二" },
                         { value: 3, label: "周三" }, { value: 4, label: "周四" },
                         { value: 5, label: "周五" }, { value: 6, label: "周六" },
                         { value: 7, label: "周日" }];

  function taskFlash(text, kind) {
    const box = $("#nac-task-msg");
    if (!box) { flash(text, kind); return; }
    setText(box, text || "");
    box.className = text ? ("alert " + (kind === "ok" ? "ok" : "warn")) : "hidden";
  }

  function taskById(id) {
    return TASK.items.filter((t) => String(t.id) === String(id))[0] || null;
  }

  async function loadTasks() {
    const data = await api("/api/nac/tasks");
    TASK.items = data.items || [];
    TASK.status = data.status || {};
    TASK.freqs = data.freqs && data.freqs.length ? data.freqs : TASK_FREQS;
    TASK.weekdays = data.weekdays && data.weekdays.length ? data.weekdays : TASK_WEEKDAYS;
    renderTaskStatus();
    renderTaskRows();
  }

  function renderTaskStatus() {
    const box = $("#nac-task-status");
    if (!box) return;
    const st = TASK.status || {};
    const on = TASK.items.filter((t) => t.enabled).length;
    box.innerHTML =
      "<span class='badge " + (st.running ? "on" : "off") + "'>调度" +
        (st.running ? "运行中" : "未运行") + "</span> " +
      "共 " + TASK.items.length + " 个任务，" + on + " 个已启用" +
      (st.running ? "" : "<br>调度线程没起来（服务的「监控 / 采集」没开？），定时任务不会自动跑，" +
        "可以先点「立即执行」手工跑一次。") +
      (st.last_error ? "<br>上次调度出错：" + esc(st.last_error) : "");
  }

  function renderTaskRows() {
    const box = $("#nac-task-body");
    if (!box) return;
    if (!TASK.items.length) {
      box.innerHTML = "<tr><td colspan='8' class='muted small'>还没有定时任务。" +
        "点右上角「新建定时任务」，比如每天凌晨把交换机配置备份回本机" +
        "（模板选内置的「TFTP 备份配置文件」）；也可以选「仅一次」，" +
        "只在指定的某天某时执行一趟。</td></tr>";
      return;
    }
    box.innerHTML = TASK.items.map((t) => {
      const count = (t.device_ids || []).length;
      const last = t.last_ts
        ? "<span class='badge " + (t.last_ok ? "on" : "off") + "'>" +
            (t.last_ok ? "成功" : "失败") + "</span> " +
          "<span class='muted small'>" + esc(t.last_text || "") +
            (t.last_total ? " · " + t.last_success + "/" + t.last_total + " 台" : "") + "</span>" +
          (t.last_error
            ? "<div class='muted small' title='" + esc(t.last_error) + "'>" +
                esc(t.last_error.slice(0, 40)) + (t.last_error.length > 40 ? "…" : "") + "</div>"
            : "")
        : "<span class='muted small'>还没跑过</span>";
      return "<tr>" +
        "<td><div>" + esc(t.name) + "</div>" +
          (t.remark ? "<div class='muted small'>" + esc(t.remark) + "</div>" : "") + "</td>" +
        "<td>" + (t.template_name ? esc(t.template_name)
                                  : "<span class='badge off'>模板已删</span>") + "</td>" +
        "<td>" + esc(t.plan_text || "--") + "</td>" +
        "<td class='num'>" + count + "</td>" +
        "<td>" + (t.enabled ? esc(t.next_text || "待排")
                            : "<span class='muted small'>已停用</span>") + "</td>" +
        "<td>" + last + "</td>" +
        "<td><span class='badge " + (t.enabled ? "on" : "off") + "'>" +
          (t.enabled ? "启用" : "停用") + "</span></td>" +
        "<td class='num'>" +
          "<button class='btn sm primary' data-act='nac-task-run' data-id='" + esc(t.id) +
            "'>立即执行</button> " +
          "<button class='btn sm' data-act='nac-task-edit' data-id='" + esc(t.id) + "'>编辑</button> " +
          "<button class='btn sm' data-act='nac-task-toggle' data-id='" + esc(t.id) + "'>" +
            (t.enabled ? "停用" : "启用") + "</button> " +
          "<button class='btn sm danger' data-act='nac-task-del' data-id='" + esc(t.id) +
            "'>删除</button>" +
        "</td>" +
      "</tr>";
    }).join("");
  }

  // ---------------------------------------------------------------- 编辑弹窗
  function taskFrequencyHtml() {
    return (TASK.freqs || TASK_FREQS).map((one) =>
      "<option value='" + esc(one.value) + "'>" + esc(one.label) + "</option>").join("");
  }

  function taskWeekdayHtml(picked) {
    return (TASK.weekdays || TASK_WEEKDAYS).map((one) =>
      "<label class='ck'><input type='checkbox' value='" + esc(one.value) + "'" +
        (picked.indexOf(Number(one.value)) >= 0 ? " checked" : "") + ">" +
        esc(one.label) + "</label>").join("");
  }

  function taskTemplate() {
    const sel = $("#nac-task-tpl");
    return templateById(sel ? sel.value : "");
  }

  /** epoch 秒 → datetime-local 要的 "2026-11-20T14:00"（本地时区） */
  function tsToLocalInput(ts) {
    const d = new Date(Number(ts || 0) * 1000);
    if (!ts || isNaN(d.getTime())) return "";
    const pad = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) +
      "T" + pad(d.getHours()) + ":" + pad(d.getMinutes());
  }

  /** 新建「仅一次」的默认时刻：一小时后的整分钟 */
  function defaultOnceValue() {
    return tsToLocalInput(Math.floor(Date.now() / 60000 + 60) * 60);
  }

  async function openTaskForm(taskId) {
    try {
      await loadTasks();
      await loadDevices();
      await loadDevGroups();
      if (!S.templates.length) await loadTemplates();
    } catch (err) {
      flash(err.message);
      return;
    }
    if (!S.templates.length) {
      flash("还没有命令模板，先建一个模板再来定定时任务");
      return;
    }
    const task = taskId ? taskById(taskId) : null;
    TASK.id = task ? task.id : 0;
    TASK.devices = task ? (task.device_ids || []).slice() : [];
    TASK.group = "";
    TASK.plan = null;
    const pickedTpl = (task && task.template_id) || (S.templates[0] || {}).id;
    const values = (task && task.var_values) || {};
    const days = String((task && task.weekdays) || "").split(",")
      .map((x) => Number(x)).filter((x) => x >= 1 && x <= 7);
    openNacModal(modalShell({
      title: task ? "编辑定时任务" : "新建定时任务",
      sub: "选模板与设备 → 填变量 → 定周期（每天 / 每周 / 每月 / 间隔）或只在某个时间点跑一次；" +
        "到点后按同一套逻辑渲染并下发，和下发的命令完全一致。",
      body:
        "<div id='nac-task-msg' class='alert warn hidden'></div>" +
        "<div id='nac-task-form'>" +
          "<div class='form-grid'>" +
            "<label class='field'><span>任务名称</span>" +
              "<input id='nac-task-name' type='text' maxlength='60' " +
                "placeholder='例如：每天备份交换机配置' value='" +
                esc((task && task.name) || "") + "'></label>" +
            "<label class='field'><span>命令模板</span><select id='nac-task-tpl'>" +
              S.templates.map((t) =>
                "<option value='" + esc(t.id) + "'" +
                  (String(t.id) === String(pickedTpl) ? " selected" : "") + ">" +
                  esc(t.name) + "（" + esc(kindLabel(t.kind)) + "）</option>").join("") +
            "</select></label>" +
          "</div>" +
          "<div class='form-grid'>" +
            "<label class='field'><span>执行周期</span><select id='nac-task-freq'>" +
              taskFrequencyHtml() + "</select></label>" +
            "<label class='field' id='nac-task-time-field'><span>执行时间</span>" +
              "<input id='nac-task-time' type='time' value='" +
                esc((task && task.at_time) || "02:30") + "'></label>" +
            "<label class='field' id='nac-task-once-field'><span>执行时刻（到点只跑一次）</span>" +
              "<input id='nac-task-once' type='datetime-local' value='" +
                esc(task && Number(task.once_ts) > Date.now() / 1000
                      ? tsToLocalInput(task.once_ts) : defaultOnceValue()) + "'></label>" +
            "<label class='field' id='nac-task-interval-field'><span>间隔（分钟）</span>" +
              "<input id='nac-task-interval' type='number' min='1' max='10080' value='" +
                esc((task && task.interval_minutes) || 60) + "'></label>" +
            "<label class='field' id='nac-task-day-field'><span>每月几号</span>" +
              "<input id='nac-task-day' type='number' min='1' max='31' value='" +
                esc((task && task.day) || 1) + "'></label>" +
          "</div>" +
          "<div class='field' id='nac-task-week-field'><span>星期几（可多选）</span>" +
            "<div id='nac-task-weekdays' class='ck-row'>" + taskWeekdayHtml(days) + "</div>" +
          "</div>" +
          "<div class='field'><span>手填变量</span>" +
            "<div id='nac-task-values'>" + varFieldsHtml(templateById(pickedTpl)) + "</div>" +
          "</div>" +
          "<div class='field'><span>目标设备</span>" +
            "<div class='muted small' id='nac-task-dev-count'></div>" +
            "<div class='head-actions'>" +
              "<select id='nac-task-devgroup'></select>" +
              "<input id='nac-task-devfilter' type='text' placeholder='按名称 / IP 过滤'>" +
              "<button class='btn sm' data-act='nac-task-dev-all'>全选</button>" +
              "<button class='btn sm' data-act='nac-task-dev-none'>清空</button>" +
            "</div>" +
            "<div id='nac-task-devices' class='nac-dev-list'></div>" +
          "</div>" +
          "<div class='form-grid'>" +
            "<label class='field'><span>失败告警通道</span>" +
              "<div class='ck-row'>" +
                "<label class='ck'><input type='checkbox' data-ch='dingtalk'" +
                  (String((task && task.channels) || "").indexOf("dingtalk") >= 0
                    ? " checked" : "") + ">钉钉</label>" +
                "<label class='ck'><input type='checkbox' data-ch='feishu'" +
                  (String((task && task.channels) || "").indexOf("feishu") >= 0
                    ? " checked" : "") + ">飞书</label>" +
              "</div></label>" +
            "<label class='field'><span>其它</span><div class='ck-row'>" +
              "<label class='ck'><input id='nac-task-notify' type='checkbox'" +
                (task && Number(task.notify) === 0 ? "" : " checked") + ">失败发告警</label>" +
              "<label class='ck'><input id='nac-task-enabled' type='checkbox'" +
                (task && Number(task.enabled) === 0 ? "" : " checked") + ">保存后启用</label>" +
            "</div></label>" +
          "</div>" +
          "<label class='field'><span>备注</span>" +
            "<input id='nac-task-remark' type='text' maxlength='200' value='" +
              esc((task && task.remark) || "") + "'></label>" +
          "<div id='nac-task-plan'></div>" +
        "</div>",
      foot: "<button class='btn' data-act='nac-modal-close'>取消</button>" +
        "<button class='btn' data-act='nac-task-preview'>预览命令</button>" +
        "<button class='btn primary' data-act='nac-task-save'>保存任务</button>",
    }), true);
    const freqEl = $("#nac-task-freq");
    if (freqEl) freqEl.value = (task && task.freq) || "daily";
    const chans = String((task && task.channels) || "");
    document.querySelectorAll("#nac-task-form input[data-ch]").forEach((el) => {
      el.checked = chans.indexOf(el.dataset.ch) >= 0;
    });
    // 变量值回填：varFieldsHtml 只生成空输入框，值要自己塞进去
    document.querySelectorAll("#nac-task-values [data-var]").forEach((el) => {
      const value = values[el.dataset.var];
      if (value !== undefined && value !== null) el.value = value;
    });
    renderTaskVariables();
    renderTaskDevices();
    syncTaskFreq();
  }

  function syncTaskFreq() {
    const freq = ($("#nac-task-freq") || {}).value || "daily";
    const show = (id, on) => {
      const el = $(id);
      if (el) el.classList.toggle("hidden", !on);
    };
    // 间隔型只要间隔，仅一次要完整日期时间，其余周期型只要时间点；
    // 每周多一组星期、每月多一个日期
    show("#nac-task-time-field", freq !== "interval" && freq !== "once");
    show("#nac-task-once-field", freq === "once");
    show("#nac-task-week-field", freq === "weekly");
    show("#nac-task-day-field", freq === "monthly");
    show("#nac-task-interval-field", freq === "interval");
  }

  function renderTaskVariables() {
    const box = $("#nac-task-values");
    if (!box) return;
    const tpl = taskTemplate();
    const before = collectValuesFrom("#nac-task-values");
    box.innerHTML = varFieldsHtml(tpl);
    document.querySelectorAll("#nac-task-values [data-var]").forEach((el) => {
      if (before[el.dataset.var] !== undefined) el.value = before[el.dataset.var];
    });
  }

  function renderTaskDevices() {
    const box = $("#nac-task-devices");
    if (!box) return;
    TASK.group = deviceGroupOptions($("#nac-task-devgroup"), TASK.group);
    const filterEl = $("#nac-task-devfilter");
    const list = deviceFilteredList(TASK.group || "",
      (filterEl ? filterEl.value : "").trim().toLowerCase());
    renderTaskDevCount();
    if (!list.length) {
      box.innerHTML = "<div class='muted small'>没有匹配的设备。" +
        (S.devices.length ? "" : "先去「设备列表」添加设备。") + "</div>";
      return;
    }
    box.innerHTML = devicePickListHtml(list, TASK.devices);
  }

  function renderTaskDevCount() {
    const box = $("#nac-task-dev-count");
    if (!box) return;
    const ready = S.devices.filter((d) => d.ssh_ready).length;
    box.textContent = "已选 " + TASK.devices.length + " 台 · 有 SSH 凭据可下发 " + ready + " 台";
  }

  function collectTaskDeviceIds() {
    document.querySelectorAll("#nac-task-devices input[type=checkbox]").forEach((box) => {
      const id = Number(box.value);
      const at = TASK.devices.indexOf(id);
      if (box.checked && at < 0) TASK.devices.push(id);
      if (!box.checked && at >= 0) TASK.devices.splice(at, 1);
    });
    return TASK.devices.slice();
  }

  function taskSetAllDevices(on) {
    document.querySelectorAll("#nac-task-devices input[type=checkbox]").forEach((box) => {
      if (box.disabled) return;
      box.checked = on;
    });
    collectTaskDeviceIds();
    renderTaskDevCount();
  }

  /** 汇总这个任务要下发什么；缺模板 / 缺设备 / 缺名字时把提示写进弹窗 */
  function taskCollect() {
    const tpl = taskTemplate();
    if (!tpl) { taskFlash("请先选择命令模板"); return null; }
    if (!collectTaskDeviceIds().length) { taskFlash("请先勾选目标设备"); return null; }
    const nameEl = $("#nac-task-name");
    const name = (nameEl ? nameEl.value : "").trim();
    if (!name) { taskFlash("请填写任务名称"); return null; }
    const freqEl = $("#nac-task-freq");
    const freq = (freqEl ? freqEl.value : "daily") || "daily";
    const weekdays = [];
    document.querySelectorAll("#nac-task-weekdays input:checked").forEach((box) => {
      weekdays.push(box.value);
    });
    if (freq === "weekly" && !weekdays.length) {
      taskFlash("每周执行至少要勾一个星期几");
      return null;
    }
    const onceEl = $("#nac-task-once");
    if (freq === "once" && !(onceEl && onceEl.value)) {
      taskFlash("请选择「仅一次」的执行日期和时间");
      return null;
    }
    const channels = [];
    document.querySelectorAll("#nac-task-form input[data-ch]:checked").forEach((box) => {
      channels.push(box.dataset.ch);
    });
    const num = (id, fallback) => {
      const el = $(id);
      const value = el ? Number(el.value) : NaN;
      return isNaN(value) ? fallback : value;
    };
    const timeEl = $("#nac-task-time");
    const notifyEl = $("#nac-task-notify");
    const enabledEl = $("#nac-task-enabled");
    const remarkEl = $("#nac-task-remark");
    return {
      id: TASK.id || 0,
      name: name,
      template_id: Number(tpl.id),
      device_ids: TASK.devices.slice(),
      values: collectValuesFrom("#nac-task-values"),
      freq: freq,
      at_time: (timeEl && timeEl.value) || "02:30",
      once_at: freq === "once" && onceEl ? onceEl.value : "",
      weekdays: weekdays.join(","),
      day: num("#nac-task-day", 1),
      interval_minutes: num("#nac-task-interval", 60),
      channels: channels.join(","),
      notify: notifyEl && notifyEl.checked ? 1 : 0,
      enabled: enabledEl && enabledEl.checked ? 1 : 0,
      remark: remarkEl ? remarkEl.value.trim() : "",
    };
  }

  async function saveTask() {
    const payload = taskCollect();
    if (!payload) return;
    const btn = $("[data-act='nac-task-save']");
    if (btn) btn.disabled = true;
    try {
      const data = await api("/api/nac/tasks", { method: "POST", body: payload });
      TASK.items = data.items || [];
      renderTaskStatus();
      renderTaskRows();
      closeNacModal();
      flash("定时任务已保存", "ok");
    } catch (err) {
      taskFlash(err.message);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  /** 预览命令：只拿第一台设备试渲染，确认变量都填得对 */
  async function previewTask() {
    const payload = taskCollect();
    if (!payload) return;
    const box = $("#nac-task-plan");
    try {
      if (box) box.innerHTML = "<div class='muted small'>正在渲染…</div>";
      const plan = await nacPreview({ template_id: payload.template_id,
        device_ids: [payload.device_ids[0]], values: payload.values });
      TASK.plan = plan;
      renderPlanInto(box, plan, "按第一台设备试渲染");
    } catch (err) {
      if (box) box.innerHTML = "";
      taskFlash(err.message);
    }
  }

  async function runTaskNow(id) {
    const task = taskById(id);
    if (!task) return;
    const go = await confirmModal({
      title: "立即执行定时任务",
      text: "现在就跑一次「" + esc(task.name) + "」？",
      note: "会按任务里配的设备和变量把命令写进设备，结果记进执行记录" +
        "（操作人写「定时任务（手工）」），不影响原本的排期。",
    });
    if (!go) return;
    try {
      flash("正在下发，设备多的时候请稍等…", "ok");
      const data = await api("/api/nac/tasks/" + id + "/run", { method: "POST" });
      TASK.items = data.items || [];
      renderTaskStatus();
      renderTaskRows();
      const failed = Number(data.failed || 0);
      flash("任务执行完成：成功 " + data.success + " / 共 " + data.total + " 台",
        failed ? "" : "ok");
      openNacModal(modalShell({
        title: "执行结果：" + task.name,
        sub: data.error || ("成功 " + data.success + " / 共 " + data.total + " 台"),
        body: "<div id='nac-task-result'>" + nacResultHtml(data.results || []) + "</div>",
        foot: "<button class='btn' data-act='nac-modal-close'>关闭</button>",
      }), true);
    } catch (err) {
      flash(err.message);
    }
  }

  async function toggleTask(id) {
    const task = taskById(id);
    if (!task) return;
    try {
      const data = await api("/api/nac/tasks/" + id + "/toggle", { method: "POST" });
      TASK.items = data.items || [];
      renderTaskStatus();
      renderTaskRows();
      flash("任务已" + (task.enabled ? "停用" : "启用"), "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  async function deleteTask(id) {
    const task = taskById(id);
    if (!task) return;
    const go = await confirmModal({
      title: "删除定时任务",
      text: "删除「" + esc(task.name) + "」？",
      note: "只删这个排期，已经下发的命令和「执行记录」里的历史都留着。",
    });
    if (!go) return;
    try {
      const data = await api("/api/nac/tasks/" + id, { method: "DELETE" });
      TASK.items = data.items || [];
      renderTaskStatus();
      renderTaskRows();
      flash("定时任务已删除", "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  /* ======================= 执行记录 ======================= */

  async function loadRecords(page) {
    const state = S.records;
    if (page) state.page = page;
    const data = await api("/api/nac/records" + qs({
      page: state.page, page_size: state.page_size, q: state.q, ok: state.ok,
    }));
    state.items = data.items || [];
    state.total = data.total || 0;
    state.page = data.page || 1;
    state.page_size = data.page_size || state.page_size;
    renderRecords();
  }

  function renderRecords() {
    const body = $("#nac-rec-body");
    if (!body) return;
    const state = S.records;
    if (!state.items.length) {
      body.innerHTML = "<tr><td colspan='7' class='muted'>还没有执行记录。到「MAC 地址认证」" +
        "页下发一次配置，这里就会留下痕迹。</td></tr>";
    } else {
      body.innerHTML = state.items.map((item) =>
        "<tr>" +
          "<td class='muted small'>" + esc(fmtTs(item.ts)) + "</td>" +
          "<td>" + esc(item.kind_label || item.kind || "") + "</td>" +
          "<td class='nac-mac small'>" + esc(item.mac || "--") + "</td>" +
          "<td><div>" + esc(item.device_name || "--") + "</div>" +
            "<div class='muted small'>" + esc(item.device_ip || "") + "</div></td>" +
          "<td class='muted small'>" + esc(item.template_name || "--") + "</td>" +
          "<td>" + (item.ok ? "<span class='badge on'>成功</span>"
                            : "<span class='badge off'>失败</span>") +
            (item.save_path ? "<span class='badge on' title='" + esc(item.save_path) +
              "'>已存文件</span>" : "") +
            (item.error ? "<div class='muted small'>" + esc(item.error) + "</div>" : "") +
          "</td>" +
          "<td class='num'><button class='btn sm' data-act='nac-rec-view' data-id='" +
            esc(item.id) + "'>详情</button></td>" +
        "</tr>").join("");
    }
    renderNacPager();
  }

  // 分页条（monitor.js 里那个 renderPager 是它内部的，没导出，这里自己来一份）
  function renderNacPager() {
    const box = $("#nac-rec-pager");
    if (!box) return;
    const state = S.records;
    const pages = Math.max(1, Math.ceil(state.total / state.page_size));
    if (state.total <= state.page_size) { box.innerHTML = ""; return; }
    box.innerHTML =
      "<button class='btn sm' data-act='nac-rec-page' data-page='" + (state.page - 1) + "'" +
        (state.page <= 1 ? " disabled" : "") + ">上一页</button>" +
      "<span class='muted small' style='margin:0 10px'>第 " + state.page + " / " + pages +
        " 页 · 共 " + state.total + " 条</span>" +
      "<button class='btn sm' data-act='nac-rec-page' data-page='" + (state.page + 1) + "'" +
        (state.page >= pages ? " disabled" : "") + ">下一页</button>";
  }

  function viewRecord(id) {
    const item = S.records.items.filter((r) => String(r.id) === String(id))[0];
    if (!item) return;
    openNacModal(modalShell({
      title: (item.device_name || item.device_ip || "设备") + " · " +
        (item.ok ? "成功" : "失败"),
      sub: esc(fmtTs(item.ts)) + " · " + esc(item.kind_label || "") + " · MAC " +
        esc(item.mac || "--"),
      body:
        (item.error ? "<div class='alert warn'>" + esc(item.error) + "</div>" : "") +
        (item.save_path
          ? "<div class='muted small'>输出文件：" + esc(item.save_path) + "</div>" : "") +
        "<div class='block-title'>下发的命令</div>" +
        "<pre class='nac-pre'>" + esc(item.commands || "") + "</pre>" +
        (item.output
          ? "<div class='block-title'>设备回显</div><pre class='nac-pre'>" +
            esc(item.output) + "</pre>" : "") +
        "<div class='muted small'>执行人：" + esc(item.operator || "--") + " · 模板：" +
          esc(item.template_name || "--") + "</div>",
      foot: "<button class='btn' data-act='nac-modal-close'>关闭</button>",
    }), true);
  }

  function cleanRecords() {
    openNacModal(modalShell({
      title: "清理执行记录",
      sub: "按保留天数删除",
      body:
        "<label class='field'><span>保留最近多少天</span>" +
          "<input type='number' id='nac-rec-days' min='1' max='3650' value='90'></label>" +
        "<div class='muted small'>比这个时间更早的记录会被永久删除，此操作不可撤销。</div>",
      foot:
        "<button class='btn' data-act='nac-modal-close'>取消</button>" +
        "<button class='btn danger' data-act='nac-rec-clean-do'>开始清理</button>",
    }));
  }

  async function doCleanRecords() {
    const days = Number(($("#nac-rec-days") || {}).value || 90);
    const ok = await confirmModal({
      title: "确认清理",
      text: "删除 " + days + " 天前的执行记录？",
      note: "删除后无法恢复，导出的 CSV 不受影响。",
      okText: "清理",
    });
    if (!ok) return;
    try {
      const data = await api("/api/nac/records", { method: "DELETE", body: { days: days } });
      closeNacModal();
      await loadRecords(1);
      flash("已清理 " + data.removed + " 条记录", "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  /* ======================= Portal 认证管理 ======================= */
  /* 一个选项卡 = 一台设备 + 一个用户组。用户组里的全部用户（identity-member）
     和设备上在线的 portal 用户由后端每小时同步一次（server/nac_portal.py），
     这里只负责展示和手点同步；数据来自 nac_portals / nac_portal_users 两张表。 */

  const PORTAL_GROUP_DEFAULT = "system";

  function portalActive() {
    const list = S.portal.servers || [];
    return list.find((item) => Number(item.id) === Number(S.portal.active)) || null;
  }

  /** 选项卡标题：设备名 + （非默认用户组时才带）用户组 */
  function portalTitleOf(item) {
    const name = item.device_name || item.device_ip || ("设备 " + item.device_id);
    const group = String(item.user_group || PORTAL_GROUP_DEFAULT);
    return group === PORTAL_GROUP_DEFAULT ? name : name + " · " + group;
  }

  /** 选项卡条：每个 portal 服务器一个，末尾固定一个「+」 */
  function renderPortalTabs() {
    const box = $("#nac-portal-tabs");
    if (!box) return;
    const activeId = Number(S.portal.active || 0);
    const tabs = (S.portal.servers || []).map((item) => {
      const on = Number(item.id) === activeId;
      // 小圆点：绿=上次同步正常，红=失败，灰=还没同步过
      const dot = !item.last_ts ? " idle" : (item.last_ok ? "" : " bad");
      const hint = !item.last_ts ? "还没同步过"
        : (item.last_ok ? "上次同步正常" : "上次同步失败");
      return "<button type='button' role='tab' class='mac-tab portal-tab" +
        (on ? " active" : "") + "' aria-selected='" + (on ? "true" : "false") + "'" +
        " data-act='nac-portal-tab' data-id='" + esc(item.id) + "' title='" +
        esc(portalTitleOf(item) + " · " + hint) + "'>" +
        "<i class='portal-dot" + dot + "'></i>" +
        "<span class='portal-tab-name'>" + esc(portalTitleOf(item)) + "</span>" +
        "<span class='portal-tab-x' data-act='nac-portal-tab-close' data-id='" +
          esc(item.id) + "' title='删除这个 portal 服务器'>×</span>" +
      "</button>";
    }).join("");
    box.innerHTML = tabs +
      "<button type='button' class='mac-tab portal-tab-add' data-act='nac-portal-add-open'" +
      " title='添加 Portal 认证服务器'>+</button>";
  }

  /** MAC 一律显示成 AA-BB-CC-DD-EE-FF（后端已归一，这里兜底老数据） */
  function fmtMac(value) {
    const hex = String(value || "").replace(/[^0-9a-fA-F]/g, "").toUpperCase();
    if (hex.length !== 12) return String(value || "");
    return hex.slice(0, 2) + "-" + hex.slice(2, 4) + "-" + hex.slice(4, 6) + "-" +
      hex.slice(6, 8) + "-" + hex.slice(8, 10) + "-" + hex.slice(10, 12);
  }

  /** IP / MAC 两格：IP 一个地址一行、后面跟它自己的在线状态；
      MAC 那格按用户去重后列（同一个 MAC 挂好几个 IP 时只出现一次） */
  function portalSessionCells(item) {
    const sessions = (item.sessions || []).filter((ses) => String(ses.ip || "").trim());
    const dash = "<span class='portal-dash'>—</span>";
    const macs = (item.macs || []).map((mac) =>
      "<span class='portal-line mono'>" + esc(fmtMac(mac)) + "</span>").join("");
    if (!sessions.length) return { ips: dash, macs: macs || dash };
    const ips = sessions.map((ses) => {
      const on = !!ses.online;
      return "<span class='portal-ip-line'>" +
        "<span class='portal-line mono'>" + esc(ses.ip) + "</span>" +
        "<span class='badge micro " + (on ? "on" : "off") + "'>" + (on ? "在线" : "离线") +
        "</span></span>";
    }).join("");
    return { ips: ips, macs: macs || dash };
  }

  /** 表格行：一个用户名一行，多 IP / 多 MAC 在单元格里换行 */
  function portalRowHtml(item) {
    const cells = portalSessionCells(item);
    return "<tr class='" + (item.online ? "portal-online" : "") + "'>" +
      "<td><span class='portal-user'>" + esc(item.username) + "</span>" +
        (item.in_group ? "" : "<span class='portal-sub'>不在本用户组</span>") + "</td>" +
      "<td>" + (item.name
        ? "<span class='portal-name'>" + esc(item.name) + "</span>"
        : "<span class='portal-dash'>—</span>") + "</td>" +
      "<td>" + cells.ips + "</td>" +
      "<td>" + cells.macs + "</td>" +
      "<td>" + (item.online
        ? "<span class='badge on'>在线</span>"
        : "<span class='badge'>离线</span>") + "</td>" +
      "<td class='portal-op-cell'>" + portalOpButtons(item) + "</td>" +
    "</tr>";
  }

  /** 行末操作按钮：每个已挂的操作一个按钮，点开是先看图板命令、确认后才下发 */
  function portalOpButtons(item) {
    const actions = S.portal.actions || [];
    if (!actions.length) return "<span class='portal-dash'>—</span>";
    return actions.map((action) =>
      "<button type='button' class='op-btn" + (action.template_missing ? " bad" : "") + "'" +
      " data-act='nac-portal-op-run' data-id='" + esc(action.id) +
      "' data-user='" + esc(item.username) + "'" +
      " title='" + esc(action.label + " · " + (action.template_name || "命令模板已删除")) + "'>" +
      esc(action.label) + "</button>").join("");
  }

  /** 顶部那排小标记：同步状态、用户数、在线用户数、在线设备数（就是在线的 IP）、失败原因 */
  function portalMetaHtml(portal) {
    const rows = portalFilteredRows();
    const parts = [];
    if (!portal.last_ts) parts.push("<span class='badge ip'>尚未同步</span>");
    else if (portal.last_ok) parts.push("<span class='badge on'>同步正常</span>");
    else parts.push("<span class='badge off'>上次同步失败</span>");
    parts.push("<span class='badge'>用户 " + (S.portal.count || 0) + " 个</span>");
    parts.push("<span class='badge online'>在线用户 " + (S.portal.onlineCount || 0) + " 个</span>");
    // 在线设备 = 在线的 IP 数：一个账号挂两个地址时算两台
    parts.push("<span class='badge online-ip'>在线设备 " +
      (S.portal.onlineIpCount || 0) + " 个</span>");
    if (S.portal.q && rows.length !== (S.portal.rows || []).length) {
      parts.push("<span class='muted small'>筛出 " + rows.length + " 个</span>");
    }
    if (portal.last_error) {
      parts.push("<span class='portal-note " + (portal.last_ok ? "warn" : "bad") + "'>" +
        esc(portal.last_error) + "</span>");
    }
    return parts.join("");
  }

  function portalFilteredRows() {
    const rows = S.portal.rows || [];
    const q = (S.portal.q || "").trim().toLowerCase();
    if (!q) return rows;
    // MAC 连字符写法各不相同，用户可能直接粘 6c1ff7…，这里两边都去掉分隔符再比一次
    const digits = q.replace(/[^0-9a-f]/g, "");
    return rows.filter((item) =>
      String(item.username || "").toLowerCase().indexOf(q) >= 0 ||
      String(item.name || "").toLowerCase().indexOf(q) >= 0 ||
      (item.ips || []).some((ip) => String(ip).toLowerCase().indexOf(q) >= 0) ||
      (item.macs || []).some((mac) => {
        const text = String(mac).toLowerCase();
        if (text.indexOf(q) >= 0) return true;
        return digits.length >= 4 &&
          text.replace(/[^0-9a-f]/g, "").indexOf(digits) >= 0;
      }));
  }

  /** 数据面板与添加面板互斥显示：点「+」就是一个新标签页那样换成添加页 */
  function renderPortalBody() {
    const panel = $("#nac-portal-panel");
    const add = $("#nac-portal-add");
    if (!panel || !add) return;
    panel.classList.toggle("hidden", !!S.portal.adding);
    add.classList.toggle("hidden", !S.portal.adding);
    const meta = $("#nac-portal-meta");
    const body = $("#nac-portal-rows");
    const blank = $("#nac-portal-empty");
    const table = $("#nac-portal-table");
    const portal = portalActive();

    if (!portal) {
      if (meta) meta.innerHTML = "<span class='muted small'>还没有 Portal 认证服务器</span>";
      if (body) body.innerHTML = "";
      if (table) table.classList.add("hidden");
      if (blank) {
        blank.classList.remove("hidden");
        blank.innerHTML = "<div class='portal-blank'><b>还没有 Portal 认证服务器</b>" +
          "<span>点选项卡末尾的「+」，选一台网络设备、填用户组（默认 system）就能加一个。</span></div>";
      }
      return;
    }

    if (table) table.classList.remove("hidden");
    if (blank) { blank.classList.add("hidden"); blank.innerHTML = ""; }
    const rows = portalFilteredRows();
    if (meta) meta.innerHTML = portalMetaHtml(portal);
    if (body) {
      body.innerHTML = rows.length ? rows.map(portalRowHtml).join("")
        : "<tr><td colspan='6' class='portal-none'>" +
          (S.portal.q ? "没有匹配的用户" : "还没有数据，点「立即同步」读一次") +
          "</td></tr>";
    }
  }

  /** 进页面时在页面中上部弹一下「上次同步」，5 秒后淡出；点右上角叉号可以立刻关掉 */
  let portalToastTimer = 0;
  function hidePortalToast() {
    const box = $("#nac-portal-toast");
    if (!box) return;
    clearTimeout(portalToastTimer);
    box.classList.remove("show");
  }
  function showPortalSyncedToast() {
    const box = $("#nac-portal-toast");
    if (!box) return;
    const portal = portalActive();
    let html;
    if (!portal) {
      html = "还没有 Portal 认证服务器，点选项卡末尾的「+」加一台。";
    } else if (!portal.last_ts) {
      html = "还没同步过 · 点「立即同步」读一次「" +
        esc(portal.user_group || PORTAL_GROUP_DEFAULT) + "」用户组的用户";
    } else {
      html = "<span class='portal-toast-lead'>上次同步 " + esc(ago(portal.last_ts)) + "</span> · " +
        esc(fmtTs(portal.last_ts)) + " · 共 " + (S.portal.count || 0) +
        " 个用户，在线用户 " + (S.portal.onlineCount || 0) +
        " 个，在线设备 " + (S.portal.onlineIpCount || 0) + " 个";
    }
    box.innerHTML = "<button type='button' class='portal-toast-x' aria-label='关闭' title='关闭'>×</button>" +
      html;
    if (!box.dataset.bound) {
      box.dataset.bound = "1";
      box.addEventListener("click", (e) => {
        if (e.target.closest(".portal-toast-x")) hidePortalToast();
      });
    }
    box.classList.add("show");
    clearTimeout(portalToastTimer);
    portalToastTimer = setTimeout(hidePortalToast, 5000);
  }

  /** 添加面板的设备下拉：只列配了 SSH 凭据的设备，按分组归并 */
  function renderPortalAdd() {
    const sel = $("#nac-portal-add-device");
    if (!sel) return;
    const keep = sel.value;
    const list = S.portal.devices || [];
    if (!list.length) {
      sel.innerHTML = "<option value=''>没有可用设备（先在别的页面把设备的 SSH 凭据配好）</option>";
    } else {
      sel.innerHTML = "<option value=''>请选择网络设备…</option>" +
        deviceOptionGroups(list, (d) =>
          "<option value='" + esc(d.id) + "'>" + esc(
            (devGroupLevel(d) === 2 ? "└ " : "") + (d.name || d.ip) + "（" + d.ip + "）" +
            (d.ssh_ready ? "" : " · 凭据不全")) + "</option>");
    }
    if (keep) sel.value = keep;
    const group = $("#nac-portal-add-group");
    if (group && !String(group.value || "").trim()) group.value = PORTAL_GROUP_DEFAULT;
  }

  async function loadPortalUsers(portalId) {
    const data = await api("/api/nac/portal/users" + qs({ portal_id: portalId }));
    S.portal.rows = data.items || [];
    S.portal.count = Number(data.count || 0);
    S.portal.onlineCount = Number(data.online || 0);
    S.portal.onlineIpCount = Number(data.online_ips || 0);
    const portal = (S.portal.servers || [])
      .find((item) => Number(item.id) === Number(portalId));
    if (portal && data.portal) Object.assign(portal, data.portal);
    renderPortalBody();
  }

  async function loadPortalServers() {
    const data = await api("/api/nac/portal/servers");
    S.portal.servers = data.items || [];
    S.portal.devices = data.devices || [];
    S.portal.status = data.status || {};
    const list = S.portal.servers;
    if (!list.length) {
      S.portal.active = 0;
      S.portal.rows = [];
      S.portal.count = 0;
      S.portal.onlineCount = 0;
      S.portal.onlineIpCount = 0;
    } else if (!list.some((item) => Number(item.id) === Number(S.portal.active))) {
      S.portal.active = Number(list[0].id);
    }
    renderPortalAdd();
    renderPortalTabs();
    renderPortalBody();
    if (S.portal.active && !S.portal.adding) await loadPortalUsers(S.portal.active);
  }

  async function portalActivate(portalId) {
    S.portal.active = Number(portalId || 0);
    S.portal.adding = false;
    S.portal.q = "";
    const box = $("#nac-portal-q");
    if (box) box.value = "";
    renderPortalAdd();
    renderPortalTabs();
    renderPortalBody();
    try {
      await loadPortalUsers(S.portal.active);
      showPortalSyncedToast();     // 换到这台服务器后，也浮一下它上次同步的时间
    } catch (err) { flash(err.message); }
  }

  async function portalDelete(portalId) {
    const portal = (S.portal.servers || [])
      .find((item) => Number(item.id) === Number(portalId));
    if (!portal) return;
    const ok = await confirmModal({
      title: "删除 Portal 服务器",
      text: "确定删掉「" + esc(portalTitleOf(portal)) + "」吗？",
      note: "已同步的用户数据会一起删掉，设备上的配置不受影响。",
      okText: "删除",
    });
    if (!ok) return;
    try {
      await api("/api/nac/portal/servers/" + portalId, { method: "DELETE" });
      await loadPortalServers();
      flash("已删除", "ok");
    } catch (err) { flash(err.message); }
  }

  async function portalSave() {
    const sel = $("#nac-portal-add-device");
    const groupBox = $("#nac-portal-add-group");
    const deviceId = Number((sel && sel.value) || 0);
    if (!deviceId) { flash("先选一台网络设备"); return; }
    const group = String((groupBox && groupBox.value) || "").trim() || PORTAL_GROUP_DEFAULT;
    try {
      const data = await api("/api/nac/portal/servers", {
        method: "POST", body: { device_id: deviceId, user_group: group },
      });
      S.portal.active = Number(data.id || 0);
      S.portal.adding = false;
      await loadPortalServers();
      flash("已添加，正在读取「" + group + "」用户组的用户…", "ok");
      await portalSync();            // 添加完立刻读一次，不用再去点同步
    } catch (err) { flash(err.message); }
  }

  async function portalSync() {
    const portal = portalActive();
    if (!portal) { flash("先在选项卡上选一个 portal 服务器"); return; }
    if (S.portal.syncing) return;
    S.portal.syncing = true;
    const btn = document.querySelector("[data-act='nac-portal-sync']");
    if (btn) { btn.disabled = true; btn.textContent = "同步中…"; }
    try {
      const data = await api("/api/nac/portal/sync", {
        method: "POST", body: { portal_id: portal.id },
      });
      const result = data.result || {};
      await loadPortalServers();
      if (result.ok) {
        flash("同步完成：共 " + (result.total || 0) + " 个用户，在线 " +
          (result.online || 0) + " 个" + (result.error ? "（" + result.error + "）" : ""), "ok");
      } else {
        flash("同步失败：" + (result.error || "未知原因"));
      }
    } catch (err) {
      flash("同步失败：" + err.message);
    } finally {
      S.portal.syncing = false;
      if (btn) { btn.disabled = false; btn.textContent = "立即同步"; }
    }
  }

  /* ================= 行操作：命令模板按钮 ================= */
  /* 一条操作 = 按钮文字 + 一条命令模板。模板里写 {用户名} {IP} {MAC} {用户组}
     （另认 {姓名} {设备} {设备IP} 和小写英文别名），点行末按钮时按这一行取值渲染，
     命令先摆出来看清楚，确认后才下发到这台 Portal 服务器的设备。
     命令下发不在这里拼：服务端只认库里这条用户的 IP / MAC 名单，取值一并复核。 */

  const OP_RUN = { action: null, row: null, portalId: 0 };
  const OP_VAR_RE = /\{([\p{L}_][\p{L}\p{N}_]*)\}/gu;

  function opModalVisible() {
    const box = $("#nac-op-modal");
    return !!box && !box.classList.contains("hidden");
  }

  function opRunVisible() {
    const box = $("#nac-op-run-modal");
    return !!box && !box.classList.contains("hidden");
  }

  async function loadPortalActions() {
    const data = await api("/api/nac/portal/actions");
    S.portal.actions = data.items || [];
    S.opTemplates = data.templates || [];
    S.opVars = data.vars || [];
    renderOpList();
    renderPortalBody();        // 行末按钮跟着变
  }

  function renderOpList() {
    const sel = $("#nac-op-template");
    if (sel) {
      const templates = S.opTemplates || [];
      sel.innerHTML = templates.length
        ? templates.map((tpl) => "<option value='" + esc(tpl.id) + "'>" + esc(tpl.name) +
            ((tpl.variables || []).length ? " · " + esc(tpl.variables.join(" ")) : "") +
            "</option>").join("")
        : "<option value=''>还没有命令模板，先去「命令模板」页建一条</option>";
    }
    const body = $("#nac-op-body");
    if (!body) return;
    const actions = S.portal.actions || [];
    body.innerHTML = actions.length ? actions.map((action) => {
      const vars = (action.variables || []).map((one) => "{" + one + "}").join(" ");
      return "<tr><td><b>" + esc(action.label) + "</b></td>" +
        "<td>" + (action.template_missing
          ? "<span class='portal-note bad'>模板已删除，重新挂一个</span>"
          : esc(action.template_name)) + "</td>" +
        "<td class='mono small'>" + esc(vars || "（没有变量）") + "</td>" +
        "<td class='right'><button class='btn btn-sm' data-act='nac-op-del' data-id='" +
          esc(action.id) + "'>删除</button></td></tr>";
    }).join("")
      : "<tr><td colspan='4' class='muted'>还没挂操作：上面选一条命令模板、填个按钮文字，" +
        "点「挂到用户行」，每个用户行末尾就多一个按钮。</td></tr>";
  }

  async function openOpModal() {
    const box = $("#nac-op-modal");
    if (!box) return;
    const label = $("#nac-op-label");
    if (label) label.value = "";
    try {
      await loadPortalActions();
    } catch (err) {
      flash(err.message);
      return;
    }
    box.classList.remove("hidden");
    if (label) label.focus();
  }

  function closeOpModal() {
    const box = $("#nac-op-modal");
    if (box) box.classList.add("hidden");
  }

  async function addOpAction() {
    const label = ($("#nac-op-label") || {}).value || "";
    const sel = $("#nac-op-template");
    const templateId = sel ? Number(sel.value || 0) : 0;
    if (!String(label).trim()) { flash("先填按钮文字，比如「踢下线」"); return; }
    if (!templateId) { flash("先选一条命令模板"); return; }
    const btn = document.querySelector("[data-act='nac-op-add']");
    if (btn) btn.disabled = true;
    try {
      const data = await api("/api/nac/portal/actions", {
        method: "POST", body: { label: label, template_id: templateId },
      });
      S.portal.actions = data.items || [];
      renderOpList();
      renderPortalBody();
      const input = $("#nac-op-label");
      if (input) input.value = "";
      flash("已挂上按钮「" + String(label).trim() + "」", "ok");
    } catch (err) {
      flash(err.message);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function deleteOpAction(actionId) {
    const action = (S.portal.actions || [])
      .find((one) => Number(one.id) === Number(actionId));
    if (!action) return;
    const ok = await confirmModal({
      title: "删除操作按钮",
      text: "确定删掉按钮「" + esc(action.label) + "」吗？",
      note: "只是把按钮从用户行末尾去掉，命令模板本身还在「命令模板」页。",
      okText: "删除",
    });
    if (!ok) return;
    try {
      const data = await api("/api/nac/portal/actions/" + actionId, { method: "DELETE" });
      S.portal.actions = data.items || [];
      renderOpList();
      renderPortalBody();
      flash("已删除", "ok");
    } catch (err) {
      flash(err.message);
    }
  }

  /** 引入命令模板：把导出的模板 JSON 导进来，导完直接在列表里选 */
  async function importOpTemplate(file) {
    if (!file) return;
    try {
      const text = await file.text();
      const data = await api("/api/nac/templates/import", {
        method: "POST", body: { text: text, overwrite: true },
      });
      await loadPortalActions();
      flash("引入 " + (data.added || 0) + " 条模板" +
        (data.updated ? "，覆盖 " + data.updated + " 条" : ""), "ok");
    } catch (err) {
      flash("引入失败：" + err.message);
    }
  }

  function openOpRun(actionId, username) {
    const action = (S.portal.actions || [])
      .find((one) => Number(one.id) === Number(actionId));
    const row = (S.portal.rows || []).find((item) => item.username === username);
    if (!action) return;
    if (action.template_missing) {
      flash("这个按钮引用的命令模板已经删了，去「操作」里重新挂一个");
      return;
    }
    if (!row) { flash("这一行已经不在列表里了，刷新一下再点"); return; }
    const portal = portalActive();
    OP_RUN.action = action;
    OP_RUN.row = row;
    OP_RUN.portalId = portal ? Number(portal.id) : 0;

    const ipSel = $("#nac-op-run-ip");
    const macSel = $("#nac-op-run-mac");
    const ips = row.ips || [];
    const macs = row.macs || [];
    if (ipSel) {
      ipSel.innerHTML = ips.length
        ? ips.map((one) => "<option value='" + esc(one) + "'>" + esc(one) + "</option>").join("")
        : "<option value=''>（该用户还没有 IP）</option>";
    }
    if (macSel) {
      macSel.innerHTML = macs.length
        ? macs.map((one) => "<option value='" + esc(one) + "'>" + esc(one) + "</option>").join("")
        : "<option value=''>（该用户还没有 MAC）</option>";
    }
    syncOpRunMac();
    const title = $("#nac-op-run-title");
    if (title) title.textContent = "执行「" + action.label + "」";
    const sub = $("#nac-op-run-sub");
    if (sub) {
      sub.innerHTML = "目标用户 <b>" + esc(row.username) + "</b>" +
        (row.name ? "（" + esc(row.name) + "）" : "") +
        " · 用户组 " + esc((portal && portal.user_group) || PORTAL_GROUP_DEFAULT) +
        " · 设备 " + esc((portal && portal.device_name) || "—");
    }
    const result = $("#nac-op-run-result");
    if (result) result.innerHTML = "";
    renderOpRunCommands();
    const box = $("#nac-op-run-modal");
    if (box) box.classList.remove("hidden");
  }

  function closeOpRun() {
    const box = $("#nac-op-run-modal");
    if (box) box.classList.add("hidden");
    OP_RUN.action = null;
    OP_RUN.row = null;
  }

  /** 换 IP 就把 MAC 选到同一个会话上的那个：一个账号挂两台终端时不会拿错 MAC */
  function syncOpRunMac() {
    const row = OP_RUN.row || {};
    const ipSel = $("#nac-op-run-ip");
    const macSel = $("#nac-op-run-mac");
    if (!ipSel || !macSel) return;
    const session = (row.sessions || []).find((ses) => ses.ip === ipSel.value);
    const list = (session && session.macs) || [];
    if (!list.length) return;
    if (list.indexOf(macSel.value) < 0) macSel.value = list[0];
  }

  function opRunValues() {
    const row = OP_RUN.row || {};
    const portal = portalActive() || {};
    const ip = String((($("#nac-op-run-ip") || {}).value) || "");
    const mac = String((($("#nac-op-run-mac") || {}).value) || "");
    const group = portal.user_group || PORTAL_GROUP_DEFAULT;
    const deviceName = portal.device_name || "";
    const deviceIp = portal.device_ip || "";
    return {
      "用户名": row.username || "", "姓名": row.name || "", "IP": ip, "MAC": mac,
      "用户组": group, "设备": deviceName, "设备IP": deviceIp,
      username: row.username || "", name: row.name || "", ip: ip, mac: mac,
      group: group, device: deviceName, device_ip: deviceIp,
    };
  }

  function renderOpRunCommands() {
    const pre = $("#nac-op-run-cmds");
    const hint = $("#nac-op-run-hint");
    const go = document.querySelector("[data-act='nac-op-run-go']");
    if (!pre) return;
    const content = String((OP_RUN.action || {}).content || "");
    const values = opRunValues();
    const missing = [];
    const text = content.replace(OP_VAR_RE, (all, name) => {
      if (values[name] !== undefined && String(values[name]) !== "") return String(values[name]);
      if (missing.indexOf(name) < 0) missing.push(name);
      return all;
    });
    pre.textContent = text || "（这条模板是空的）";
    const ready = !!content.trim() && !missing.length;
    if (go) go.disabled = !ready;
    if (hint) {
      hint.classList.toggle("err", missing.length > 0);
      hint.textContent = missing.length
        ? "这些变量取不到值：" + missing.join("、") +
          "（用户可能还没有 IP / MAC，或模板里的变量名写错了）"
        : "命令会直接写进设备配置，确认无误再执行";
    }
  }

  function renderOpRunResult(data) {
    const box = $("#nac-op-run-result");
    if (!box) return;
    const errors = data.errors || [];
    const ok = !!data.cmd_ok;
    const detail = errors.map((one) =>
      (one.label ? one.label + "：" : "") + (one.line || "")).join("；");
    box.innerHTML =
      "<div class='alert " + (ok ? "ok" : "warn") + "'>" +
        (ok ? "执行成功" : "设备回了错误，命令已下发，结果见下") +
        " · " + esc(data.username || "") + " · " + esc(data.ip || "无 IP") +
        " · " + (data.commands || []).length + " 条命令" +
        (data.record_id ? " · 记录 #" + esc(data.record_id) : "") + "</div>" +
      "<div class='nac-result " + (ok ? "ok" : "err") + "'>" +
        "<div class='result-head'>" +
          "<span class='pick-name'>" + esc(data.device_name || "—") + "</span>" +
          (ok ? "<span class='badge on'>成功</span>"
              : "<span class='badge off'>有报错</span>") +
        "</div>" +
        (detail ? "<div class='muted small'>" + esc(detail) + "</div>" : "") +
        (data.output ? "<pre class='nac-pre'>" + esc(data.output) + "</pre>" : "") +
      "</div>";
  }

  async function runOp() {
    const action = OP_RUN.action;
    const row = OP_RUN.row;
    if (!action || !row) return;
    const values = opRunValues();
    const go = document.querySelector("[data-act='nac-op-run-go']");
    if (go) { go.disabled = true; go.textContent = "执行中…"; }
    try {
      const data = await api("/api/nac/portal/actions/run", {
        method: "POST",
        body: {
          action_id: action.id, portal_id: OP_RUN.portalId,
          username: row.username, ip: values.IP, mac: values.MAC, confirm: true,
        },
      });
      renderOpRunResult(data);
      flash(data.cmd_ok ? "「" + action.label + "」执行完成"
                       : "设备返回了错误，看弹窗里的回显", data.cmd_ok ? "ok" : "");
    } catch (err) {
      const box = $("#nac-op-run-result");
      if (box) box.innerHTML = "<div class='alert warn'>" + esc(err.message) + "</div>";
      flash(err.message);
    } finally {
      if (go) { go.textContent = "确认执行"; }
      renderOpRunCommands();      // 重新按当前变量算一次：能不能再点、提示文案回到正常态
    }
  }

  /* ================= 添加 Portal 用户 ================= */
  /* 命令序列与后端 nac.portal_user_commands 一致，这里只做预览；真正下发以服务端为准。
     姓名单独走「用户名映射」，不进设备配置。 */

  function userModalVisible() {
    const box = $("#nac-user-modal");
    return !!box && !box.classList.contains("hidden");
  }

  function userFormValues() {
    const val = (id) => String((($(id) || {}).value) || "").trim();
    const portalId = Number((($("#nac-user-portal") || {}).value) || 0);
    return {
      portal_id: portalId,
      portal: (S.portal.servers || []).find((item) => Number(item.id) === portalId) || null,
      username: val("#nac-user-name"),
      name: val("#nac-user-real"),
      password: String((($("#nac-user-pass") || {}).value) || "").trim(),
      group: val("#nac-user-group") || PORTAL_GROUP_DEFAULT,
    };
  }

  /** 当前 portal 用户列表里有没有这个用户名：只用来预览要下发哪一串，真正以设备为准 */
  function userExistsInList(username) {
    const name = String(username || "").trim().toLowerCase();
    if (!name) return false;
    return (S.portal.rows || []).some((item) =>
      String(item.username || "").trim().toLowerCase() === name);
  }

  function userCommandLines(values) {
    const user = values.username || "<用户名>";
    const pwd = values.password || "<密码>";
    if (userExistsInList(values.username)) {
      // 用户已存在：只改密码，不动原来的服务类型 / 用户组
      return [
        "system-view",
        "local-user " + user + " class network",
        "password simple " + pwd,
        "quit",
      ];
    }
    return [
      "system-view",
      "local-user " + user + " class network",
      "password simple " + pwd,
      "service-type lan-access",
      "service-type portal",
      "quit",
      "user-group " + values.group,
      "identity-member user " + user,
      "quit",
    ];
  }

  function renderUserPreview() {
    const pre = $("#nac-user-preview");
    const values = userFormValues();
    if (pre) pre.textContent = userCommandLines(values).join("\n");
    const hint = $("#nac-user-hint");
    if (hint) {
      hint.classList.remove("err");
      hint.textContent = userExistsInList(values.username)
        ? "「" + values.username + "」已在当前列表里：保存后只改密码，服务类型和用户组不动"
        : "用户已存在就只改密码；密码明文写进设备配置，和设备上手敲等价";
    }
  }

  function openUserModal() {
    const box = $("#nac-user-modal");
    if (!box) return;
    const servers = S.portal.servers || [];
    if (!servers.length) {
      flash("还没有 Portal 认证服务器：先点选项卡末尾的「+」加一台");
      return;
    }
    const sel = $("#nac-user-portal");
    if (sel) {
      sel.innerHTML = servers.map((item) =>
        "<option value='" + esc(item.id) + "'>" + esc(portalTitleOf(item)) +
        (item.device_ip ? "（" + esc(item.device_ip) + "）" : " · 设备已删除") + "</option>").join("");
      const current = portalActive();
      if (current) sel.value = String(current.id);
    }
    ["#nac-user-name", "#nac-user-real", "#nac-user-pass"].forEach((id) => {
      const el = $(id);
      if (el) el.value = "";
    });
    const group = $("#nac-user-group");
    const current = portalActive();
    if (group) group.value = (current && current.user_group) || PORTAL_GROUP_DEFAULT;
    renderUserPreview();
    box.classList.remove("hidden");
    const name = $("#nac-user-name");
    if (name) name.focus();
  }

  function closeUserModal() {
    const box = $("#nac-user-modal");
    if (box) box.classList.add("hidden");
  }

  async function userSave() {
    const values = userFormValues();
    const hint = $("#nac-user-hint");
    if (!values.portal) { flash("先选一台 Portal 认证服务器"); return; }
    const bad = (!values.username && "请填写用户名") || (!values.password && "请填写密码") ||
      (/\s/.test(values.username) && "用户名不能包含空格") ||
      (/\s/.test(values.password) && "密码不能包含空格") ||
      (/\s/.test(values.group) && "用户组不能包含空格");
    if (bad) {
      if (hint) { hint.classList.add("err"); hint.textContent = bad; }
      flash(bad);
      return;
    }
    const btn = document.querySelector("[data-act='nac-user-save']");
    if (btn) { btn.disabled = true; btn.textContent = "下发中…"; }
    try {
      const data = await api("/api/nac/portal/users", {
        method: "POST",
        body: {
          portal_id: values.portal_id, username: values.username,
          password: values.password, name: values.name, user_group: values.group,
        },
      });
      if (!data.ok) {
        const first = (data.errors || [])[0];
        const why = first ? first.label + "：" + first.line : "设备没确认成功，看设备回显";
        if (hint) { hint.classList.add("err"); hint.textContent = "下发失败 · " + why; }
        flash((data.existed ? "改密码失败：" : "添加失败：") + why);
        return;
      }
      const where = values.portal.device_name || portalTitleOf(values.portal);
      const changed = !!data.existed;
      closeUserModal();
      flash((changed ? "已改「" + where + "」上用户 " + values.username + " 的密码"
        : "已在「" + where + "」添加用户 " + values.username) +
        (data.mapping && data.mapping.name ? "，姓名：" + data.mapping.name : ""), "ok");
      S.portal.active = Number(values.portal_id);
      renderPortalTabs();
      await portalSync();        // 建完顺手读一次，新用户立刻出现在列表里
    } catch (err) {
      if (hint) { hint.classList.add("err"); hint.textContent = err.message; }
      flash(err.message);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "保存"; }
    }
  }

  /* ================= 用户名 → 姓名对照表 ================= */
  /* 表是全局一份（同一个人在几台设备上都是同一个用户名），存在 nac_portal_names。
     列表里的「姓名」由后端查表补上，所以这里改一条只要重读一次列表就见效，
     不用再连设备重新同步。 */

  function nameModalVisible() {
    const box = $("#nac-name-modal");
    return !!box && !box.classList.contains("hidden");
  }

  function openNameModal() {
    const box = $("#nac-name-modal");
    if (!box) return;
    box.classList.remove("hidden");
    S.portal.nameQ = "";
    const q = $("#nac-name-q");
    if (q) { q.value = ""; q.focus(); }
    loadPortalNames().catch((err) => flash(err.message));
  }

  function closeNameModal() {
    const box = $("#nac-name-modal");
    if (box) box.classList.add("hidden");
    const file = $("#nac-name-file");
    if (file) file.value = "";
  }

  async function loadPortalNames() {
    const data = await api("/api/nac/portal/names");
    S.portal.nameList = data.items || [];
    renderNameMap();
  }

  function nameMapRows() {
    const q = (S.portal.nameQ || "").trim().toLowerCase();
    const list = S.portal.nameList || [];
    if (!q) return list;
    return list.filter((item) =>
      String(item.username || "").toLowerCase().indexOf(q) >= 0 ||
      String(item.name || "").toLowerCase().indexOf(q) >= 0);
  }

  function renderNameMapCount() {
    const count = $("#nac-name-count");
    if (!count) return;
    const list = S.portal.nameList || [];
    const mapped = list.filter((item) => !item.unmapped).length;
    const unmapped = list.length - mapped;
    const shown = nameMapRows().length;
    let text = "共 " + mapped + " 条映射";
    if (unmapped) text += " · " + unmapped + " 个未映射（已置顶）";
    if (S.portal.nameQ && shown !== list.length) text += " · 筛出 " + shown + " 条";
    count.textContent = text;
  }

  function renderNameMap() {
    const body = $("#nac-name-body");
    if (!body) return;
    const rows = nameMapRows();
    const total = (S.portal.nameList || []).length;
    renderNameMapCount();
    if (!rows.length) {
      body.innerHTML = "<tr class='name-map-empty'><td colspan='3'>" +
        (total ? "没有匹配的用户名或姓名"
          : "还没有映射：可以在上面逐条添加，或者点「导入表格」导一份「姓名 / 拼音」对照表") +
        "</td></tr>";
      return;
    }
    body.innerHTML = rows.map((item) => {
      const unmapped = !!item.unmapped;
      return "<tr" + (unmapped ? " class='name-map-unmapped'" : "") + ">" +
        "<td class='nac-mac'>" + esc(item.username) +
          (unmapped ? "<span class='name-map-tag'>未映射</span>" : "") + "</td>" +
        "<td><input type='text' class='name-input" + (item.name ? " on" : "") + "'" +
          " data-name-user='" + esc(item.username) + "' value='" + esc(item.name || "") +
          "' placeholder='" + (unmapped ? "填姓名" : "") + "'" +
          " autocomplete='off' spellcheck='false'" +
          " title='改完点别处就保存；清空等于删掉这条映射'></td>" +
        "<td class='num'>" + (unmapped ? "" :
          "<button class='btn sm danger' data-act='nac-name-del'" +
          " data-user='" + esc(item.username) + "'>删除</button>") + "</td>" +
      "</tr>";
    }).join("");
  }

  /** 静默保存后把这一行就地摘掉「未映射」标记，不整表重画（免得抢走输入焦点） */
  function markNameRowMapped(username) {
    const body = $("#nac-name-body");
    if (!body) return;
    const inputs = body.querySelectorAll("input.name-input");
    for (let i = 0; i < inputs.length; i += 1) {
      const input = inputs[i];
      if (input.dataset.nameUser !== username) continue;
      const row = input.closest("tr");
      if (!row) return;
      row.classList.remove("name-map-unmapped");
      const tag = row.querySelector(".name-map-tag");
      if (tag) tag.parentNode.removeChild(tag);
      input.classList.add("on");
      input.removeAttribute("placeholder");
      const cell = row.lastElementChild;
      if (cell && !cell.querySelector("button")) {
        cell.innerHTML = "<button class='btn sm danger' data-act='nac-name-del'" +
          " data-user='" + esc(username) + "'>删除</button>";
      }
      return;
    }
  }

  /** 列表里的姓名跟着变：重读一次当前选项卡的数据（后端会带上最新姓名） */
  async function refreshPortalRows() {
    if (!S.portal.active) return;
    try {
      await loadPortalUsers(S.portal.active);
    } catch (err) { /* 映射没对上不影响列表本身 */ }
  }

  async function saveNameMapping(username, name, quiet) {
    try {
      await api("/api/nac/portal/names", {
        method: "POST", body: { username: username, name: name },
      });
      if (quiet) {
        // 表里逐条改的：只在本地改这一条，不整表重画，免得输完跳到下一行时焦点被抢走
        const hit = (S.portal.nameList || [])
          .find((item) => String(item.username) === String(username));
        if (hit) {
          hit.name = name;
          if (name) hit.unmapped = false;
        } else if (name) {
          S.portal.nameList.push({ username: username, name: name, updated_at: "" });
        }
        if (name) markNameRowMapped(username);
        renderNameMapCount();
      } else {
        await loadPortalNames();
      }
      await refreshPortalRows();
      if (!quiet) {
        flash(name ? "已保存：" + username + " → " + name : "已删除 " + username + " 的映射", "ok");
      }
    } catch (err) {
      flash(err.message);
      await loadPortalNames();      // 保存失败把输入框恢复成库里的值
    }
  }

  async function addNameMapping() {
    const userBox = $("#nac-name-user");
    const realBox = $("#nac-name-real");
    const username = String((userBox && userBox.value) || "").trim();
    const name = String((realBox && realBox.value) || "").trim();
    if (!username) { flash("先填用户名（拼音）"); if (userBox) userBox.focus(); return; }
    if (!name) { flash("先填姓名"); if (realBox) realBox.focus(); return; }
    await saveNameMapping(username, name);
    if (userBox) userBox.value = "";
    if (realBox) realBox.value = "";
    if (S.portal.nameQ) {                       // 新加的不在筛选结果里会看不见，顺手清掉筛选
      S.portal.nameQ = "";
      const q = $("#nac-name-q");
      if (q) q.value = "";
    }
    renderNameMap();
    if (userBox) userBox.focus();
  }

  async function deleteNameMapping(username) {
    await saveNameMapping(username, "");
  }

  /** 导入表格：xlsx / csv 都交给后端解析，成功后就地刷新对照表和列表 */
  async function importNameFile(file) {
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    const btn = document.querySelector("[data-act='nac-name-import']");
    if (btn) { btn.disabled = true; btn.textContent = "导入中…"; }
    try {
      const res = await fetch("/api/nac/portal/names/import", {
        method: "POST", body: form, credentials: "same-origin",
      });
      let data = null;
      try { data = await res.json(); } catch (e) { data = null; }
      if (!res.ok || !data || !data.ok) {
        throw new Error((data && data.error) || ("导入失败（HTTP " + res.status + "）"));
      }
      await loadPortalNames();
      await refreshPortalRows();
      flash("导入完成：新增 " + (data.added || 0) + " 条，更新 " + (data.updated || 0) +
        " 条，没变 " + (data.same || 0) + " 条" +
        (data.skipped ? "，跳过 " + data.skipped + " 行" : ""), "ok");
    } catch (err) {
      flash("导入失败：" + err.message);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "导入表格"; }
      const box = $("#nac-name-file");
      if (box) box.value = "";
    }
  }

  /* ======================= 事件 ======================= */

  const ACTIONS = {
    // ---- Portal 认证管理
    "nac-portal-tab": (el) => { portalActivate(el.dataset.id); },
    "nac-portal-tab-close": (el) => { portalDelete(el.dataset.id); },
    "nac-portal-add-open": () => {
      S.portal.adding = true;
      renderPortalAdd();
      renderPortalTabs();
      renderPortalBody();
      const sel = $("#nac-portal-add-device");
      if (sel) sel.focus();
    },
    "nac-portal-add-cancel": () => {
      S.portal.adding = false;
      renderPortalBody();
    },
    "nac-portal-add-save": () => { portalSave(); },
    "nac-portal-sync": () => { portalSync(); },
    // ---- 行操作（命令模板按钮）
    "nac-portal-actions-open": () => { openOpModal(); },
    "nac-op-close": () => closeOpModal(),
    "nac-op-add": () => { addOpAction(); },
    "nac-op-del": (el) => { deleteOpAction(el.dataset.id); },
    "nac-portal-op-run": (el) => { openOpRun(el.dataset.id, el.dataset.user); },
    "nac-op-run-close": () => closeOpRun(),
    "nac-op-run-go": () => { runOp(); },
    // ---- 添加用户
    "nac-portal-user-open": () => openUserModal(),
    "nac-user-close": () => closeUserModal(),
    "nac-user-save": () => { userSave(); },
    // ---- 用户名 → 姓名对照表
    "nac-portal-names-open": () => openNameModal(),
    "nac-name-close": () => closeNameModal(),
    "nac-name-add": () => { addNameMapping(); },
    "nac-name-del": (el) => { deleteNameMapping(el.dataset.user); },
    "nac-name-import": () => {
      const box = $("#nac-name-file");
      if (box) box.click();
    },
    "nac-dev-refresh": () => { loadDevices().catch((e) => flash(e.message)); },
    "nac-dev-add": () => deviceForm(null),
    "nac-dev-edit": (el) => {
      const d = deviceById(el.dataset.id);
      if (d) deviceForm(d);
    },
    "nac-dev-save": (el) => saveDevice(el.dataset.id),
    "nac-dev-del": (el) => deleteDevice(el.dataset.id),
    "nac-dev-test": (el) => testDevice(el.dataset.id),
    "nac-dev-remote": (el) => {
      const d = deviceById(el.dataset.id);
      if (d && !d.ssh_ready) {
        flash("这台设备还没配好 SSH 登录凭据（用户名或口令缺失），先在编辑里补上");
        deviceForm(d);
        return;
      }
      const nav = document.querySelector("[data-page='nac-remote']");
      if (nav) nav.click();
      const sel = $("#nac-remote-device");
      if (sel) sel.value = el.dataset.id;
      openSession();
    },
    "nac-acct-open": () => openAccounts(),
    "nac-acct-close": () => closeAcctModal(),
    "nac-acct-add": () => accountForm(null),
    "nac-acct-edit": (el) => {
      const a = S.accounts.filter((x) => String(x.id) === String(el.dataset.id))[0];
      if (a) accountForm(a);
    },
    "nac-acct-save": (el) => saveAccount(el.dataset.id),
    "nac-acct-del": (el) => deleteAccount(el.dataset.id),
    "nac-remote-open": () => openSession(),
    "nac-remote-close": () => closeSession(false),
    "nac-remote-clear": () => termClear(),
    "nac-remote-send": () => sendLine(),
    // ---- 命令模板
    "nac-tpl-new": () => templateForm(null),
    "nac-tpl-edit": (el) => {
      const t = templateById(el.dataset.id);
      if (t) templateForm(t);
    },
    "nac-tpl-copy": (el) => {
      const t = templateById(el.dataset.id);
      if (t) templateForm(t, true);
    },
    "nac-tpl-view": (el) => viewTemplate(el.dataset.id),
    "nac-tpl-save": () => saveTemplate(),
    "nac-tpl-del": (el) => deleteTemplate(el.dataset.id),
    // ---- 命令模板：直接下发
    "nac-tpl-apply": (el) => { applyForm(el.dataset.id).catch((e) => flash(e.message)); },
    "nac-tpl-apply-new": () => { applyForm("").catch((e) => flash(e.message)); },
    "nac-apply-preview": () => applyPreview(),
    "nac-apply-run": () => applyRun(),
    "nac-apply-confirm": () => applyConfirm(),
    "nac-apply-dev-all": () => {
      document.querySelectorAll("#nac-apply-devices input[type=checkbox]:not(:disabled)")
        .forEach((box) => { box.checked = true; });
      collectApplyDeviceIds();
      renderApplyDevices();
      applyInvalidate();
    },
    "nac-apply-dev-none": () => {
      document.querySelectorAll("#nac-apply-devices input[type=checkbox]")
        .forEach((box) => { box.checked = false; });
      APPLY.devices = [];
      renderApplyDevices();
      applyInvalidate();
    },
    // ---- 命令模板：定时执行
    "nac-task-refresh": () => { loadTasks().catch((e) => flash(e.message)); },
    "nac-task-new": () => { openTaskForm(null).catch((e) => flash(e.message)); },
    "nac-task-edit": (el) => { openTaskForm(el.dataset.id).catch((e) => flash(e.message)); },
    "nac-task-save": () => saveTask(),
    "nac-task-preview": () => previewTask(),
    "nac-task-run": (el) => runTaskNow(el.dataset.id),
    "nac-task-toggle": (el) => toggleTask(el.dataset.id),
    "nac-task-del": (el) => deleteTask(el.dataset.id),
    "nac-task-dev-all": () => taskSetAllDevices(true),
    "nac-task-dev-none": () => taskSetAllDevices(false),
    "nac-tpl-export": () => download("/api/nac/templates/export"),
    "nac-tpl-import": () => {
      const input = $("#nac-tpl-file");
      if (input) { input.value = ""; input.click(); }
    },
    "nac-var-add": () => addVarRow(null),
    "nac-var-del": (el) => {
      const row = el.closest ? el.closest(".nac-var-row") : null;
      if (row) row.remove();
      renderSaveHints();          // 删掉的变量也要从可用变量按钮里消失
    },
    "nac-save-var": (el) => insertSaveVar(el.dataset.var),
    // ---- MAC 地址认证
    "nac-mac-mode": (el) => {
      setMacMode(el.dataset.mode);
    },
    "nac-mac-silent": () => macGetSilent(),
    "nac-mac-silent-raw": () => viewSilentRaw(),
    "nac-mac-scan": () => macScan(),
    "nac-mac-clear": () => macClearText(),
    "nac-mac-local-preview": () => macPreviewOnly("local"),
    "nac-mac-white-preview": () => macPreviewOnly("white"),
    "nac-mac-local-run": () => macApply("local"),
    "nac-mac-white-run": () => macApply("white"),
    "nac-mac-local-all": () => {
      setPicked(formOf("local").list, true);
      S.macSilentPicked = pickedIn(formOf("local").list);
      renderMacLocalList();
    },
    "nac-mac-local-none": () => {
      setPicked(formOf("local").list, false);
      S.macSilentPicked = [];
      renderMacLocalList();
    },
    "nac-mac-white-all": () => {
      setPicked(formOf("white").list, true);
      S.macFoundPicked = pickedIn(formOf("white").list);
      renderMacWhiteList();
      scheduleMacWhitePreview();
    },
    "nac-mac-white-none": () => {
      setPicked(formOf("white").list, false);
      S.macFoundPicked = [];
      renderMacWhiteList();
      scheduleMacWhitePreview();
    },
    "nac-mac-dev-all": () => {
      // 只全选当前筛选出来的这批；缺 SSH 凭据的下发不了，跳过
      macDeviceShownList().forEach((d) => {
        const id = Number(d.id);
        if (d.ssh_ready && S.macDevices.indexOf(id) < 0) S.macDevices.push(id);
      });
      renderMacDeviceList();
      scheduleMacWhitePreview();
    },
    "nac-mac-dev-none": () => {
      S.macDevices = [];
      renderMacDeviceList();
      scheduleMacWhitePreview();
    },
    // ---- 执行记录
    "nac-rec-page": (el) => {
      const page = Number(el.dataset.page || 1);
      if (page >= 1) loadRecords(page).catch((err) => flash(err.message));
    },
    "nac-rec-view": (el) => viewRecord(el.dataset.id),
    "nac-rec-refresh": () => loadRecords().catch((err) => flash(err.message)),
    "nac-rec-clean": () => cleanRecords(),
    "nac-rec-clean-do": () => doCleanRecords(),
    "nac-rec-export": () => download("/api/nac/records/export" +
      qs({ q: S.records.q, ok: S.records.ok })),
    "nac-modal-close": () => closeNacModal(),
  };

  document.addEventListener("click", (ev) => {
    const el = ev.target.closest ? ev.target.closest("[data-act]") : null;
    if (!el) return;
    const act = el.dataset.act;
    // 关闭按钮是公共骨架生成的，只在点到本模块弹窗时处理
    if (act === "modal-close") {
      if (nacModalVisible() && el.closest("#nac-modal")) {
        ev.preventDefault();
        closeNacModal();
      }
      return;
    }
    if (act.indexOf("nac-") !== 0) return;
    const handler = ACTIONS[act];
    if (!handler) return;
    ev.preventDefault();
    handler(el);
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      // 表单弹窗叠在账号库上面，先关最上面那层
      if (nacModalVisible()) { closeNacModal(); return; }
      if (acctModalVisible()) { closeAcctModal(); return; }
      if (nameModalVisible()) { closeNameModal(); return; }
      if (userModalVisible()) { closeUserModal(); return; }
      if (opRunVisible()) { closeOpRun(); return; }
      if (opModalVisible()) { closeOpModal(); return; }
    }
    if (ev.key !== "Enter") return;
    const line = $("#nac-term-line");
    if (line && ev.target === line && !line.disabled) {
      ev.preventDefault();
      sendLine();
    }
  });

  /* ======================= 页面出入口 ======================= */

  /* MAC 认证页：整页刚好铺满可视区，卡片不许顶出窗口，多出来的内容只在卡片里滚动。
     .app 是 min-height:100vh、高度跟着内容长，纯 CSS 定不住这一页的高度，
     所以按「窗口下沿 - 这一页顶部 - 主区下内边距」算个 max-height 写到 --mac-fit-h 上，
     style.css 里 #page-nac-mac 用它（拿不到/太矮时有个 320px 兜底）。 */
  function fitMacPage() {
    const sec = $("#page-nac-mac");
    if (!sec || sec.classList.contains("hidden")) return;
    const main = $(".main");
    const padB = main ? parseFloat(getComputedStyle(main).paddingBottom) || 0 : 0;
    const top = sec.getBoundingClientRect().top + window.pageYOffset;
    const avail = window.pageYOffset + window.innerHeight - top - padB;
    sec.style.setProperty("--mac-fit-h", Math.max(320, Math.round(avail)) + "px");
  }

  window.addEventListener("resize", fitMacPage);

  async function enter(page) {
    S.page = page;
    if (page === "nac-devices") {
      const kw = $("#nac-dev-keyword");
      if (kw && kw.value !== S.keyword) kw.value = S.keyword;
      try {
        await loadDevices();
      } catch (err) { flash(err.message); }
      return;
    }
    if (page === "nac-remote") {
      try {
        await loadDevices();
      } catch (err) { flash(err.message); }
      setTermEnabled(!!S.sess);
      if (S.sess) pollOnce();
      return;
    }
    if (page === "nac-templates") {
      try {
        await loadTemplates();
        await loadTasks();   // 定时任务卡片就在这一页，一起拉最新的排期
      } catch (err) { flash(err.message); }
      return;
    }
    if (page === "nac-mac") {
      try {
        // 模板和设备都得有：一个决定下发什么，一个决定发给谁
        if (!S.templates.length) await loadTemplates();
        await loadDevices();
        await loadDevGroups();   // 分组随时可能被改，进页面就重新拉一次
        renderMacPage();
      } catch (err) { flash(err.message); }
      fitMacPage();              // 页面铺满可视区的那条高度限制，进来就按当前窗口算一次
      return;
    }
    if (page === "nac-portal") {
      try {
        S.portal.adding = false;
        await loadPortalServers();   // 服务器清单 + 当前选项卡的用户一起拉
        await loadPortalActions();   // 行末那几个操作按钮挂在谁身上
      } catch (err) { flash(err.message); }
      showPortalSyncedToast();       // 进来先浮一下「上次同步」，5 秒后自己淡出
      return;
    }
    if (page === "nac-records") {
      try {
        await loadRecords(S.records.page);
      } catch (err) { flash(err.message); }
    }
  }

  function leave() {
    // 离开页面只停轮询，不断开会话：用户多半是去别处看一眼就回来
    stopPoll();
  }

  function boot() {
    const kw = $("#nac-dev-keyword");
    if (kw) {
      kw.addEventListener("input", () => { S.keyword = kw.value.trim(); });
      kw.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") { ev.preventDefault(); loadDevices().catch((e) => flash(e.message)); }
      });
    }
    const sel = $("#nac-remote-device");
    if (sel) sel.addEventListener("change", () => { if (S.sess) closeSession(true); });

    // ---- MAC 认证页
    loadMacLocalPins();
    MAC_FORMS.forEach((form) => {
      const tplSel = $(form.tpl);
      if (tplSel) {
        tplSel.addEventListener("change", () => {
          recentSet(recentKeyOf(form), tplSel.value);
          renderMacValueFields(form);
          renderMacTemplateHint(form);
          if (form.mode === "white") scheduleMacWhitePreview();   // 换个模板，预览跟着重来一遍
        });
      }
      const list = $(form.list);
      if (list) {
        // 勾选状态同步回 state，切换模式/离开页面再回来不会丢
        list.addEventListener("change", () => {
          if (form.mode === "local") {
            S.macSilentPicked = pickedIn(form.list);
            renderMacLocalList();
          } else {
            // 白名单：勾完 MAC 自动预览；只补高亮和计数，别重建列表，免得把这一行点掉
            S.macFoundPicked = pickedIn(form.list);
            syncMacPickTicks(form.list);
            scheduleMacWhitePreview();
          }
        });
      }
    });
    const localDevBox = $("#nac-mac-local-devices");
    if (localDevBox) {
      // 设备是一张张卡片（单选）：点哪张就选哪张，2 秒后自动读它的静默 MAC；
      // 点卡片右下角的「置顶」「置底」只动排序，不换选中的设备
      localDevBox.addEventListener("click", (ev) => {
        const card = ev.target.closest(".mac-dev-card");
        if (!card) return;
        const pinBtn = ev.target.closest(".dev-pin");
        if (pinBtn) { toggleMacLocalPin(card.dataset.id, pinBtn.dataset.pin); return; }
        if (card.classList.contains("off")) return;
        pickMacLocalDevice(card.dataset.id);
      });
      localDevBox.addEventListener("keydown", (ev) => {
        if (ev.key !== "Enter" && ev.key !== " ") return;
        const card = ev.target.closest(".mac-dev-card");
        if (!card || ev.target.closest(".dev-pin") || card.classList.contains("off")) return;
        ev.preventDefault();
        pickMacLocalDevice(card.dataset.id);
      });
    }
    const localFilter = $("#nac-mac-local-filter");
    if (localFilter) {
      localFilter.addEventListener("input", () => renderMacLocalDevice());
    }
    const localGroup = $("#nac-mac-local-group");
    if (localGroup) {
      localGroup.addEventListener("change", () => {
        S.macLocalGroup = localGroup.value;
        // 换分组只影响候选设备：选中的设备不动，已经读回来的静默 MAC 也还作数
        renderMacLocalDevice();
      });
    }
    const macText = $("#nac-mac-text");
    if (macText) {
      macText.addEventListener("input", () => { S.macText = macText.value; });
    }
    const devFilter = $("#nac-mac-devfilter");
    if (devFilter) devFilter.addEventListener("input", renderMacDeviceList);
    const devGroup = $("#nac-mac-devgroup");
    if (devGroup) {
      devGroup.addEventListener("change", () => {
        S.macDevGroup = devGroup.value;
        renderMacDeviceList();
      });
    }
    // 白名单的设备也是一张张卡片（可多选）：点一下选上，再点一下取消
    const devBox = $("#nac-mac-devices");
    if (devBox) {
      devBox.addEventListener("click", (ev) => {
        const card = ev.target.closest(".mac-dev-card");
        if (!card) return;
        // 右下角那两个小按钮只管把设备顶上去 / 压下去，不动选中状态
        const pinBtn = ev.target.closest(".dev-pin");
        if (pinBtn) { toggleMacLocalPin(card.dataset.id, pinBtn.dataset.pin); return; }
        if (card.classList.contains("off")) return;
        toggleMacWhiteDevice(card.dataset.id);
      });
      devBox.addEventListener("keydown", (ev) => {
        if (ev.key !== "Enter" && ev.key !== " ") return;
        const card = ev.target.closest(".mac-dev-card");
        if (!card || ev.target.closest(".dev-pin") || card.classList.contains("off")) return;
        ev.preventDefault();
        toggleMacWhiteDevice(card.dataset.id);
      });
    }

    // ---- 「直接下发」弹窗：模板 / 设备 / 变量一变，之前预览出来的计划就作废
    const nacModal = $("#nac-modal");
    if (nacModal) {
      nacModal.addEventListener("change", (ev) => {
        const el = ev.target;
        if (!el || !el.closest) return;
        if (el.id === "nac-apply-tpl") {
          renderApplyVariables();
          applyInvalidate();
        } else if (el.id === "nac-apply-devgroup") {
          APPLY.group = el.value;
          renderApplyDevices();
          applyInvalidate();
        } else if (el.closest("#nac-apply-devices")) {
          collectApplyDeviceIds();
          applyInvalidate();
        } else if (el.closest("#nac-apply-values") || el.id === "nac-apply-mac") {
          applyInvalidate();
        } else if (el.id === "nac-task-freq") {
          syncTaskFreq();          // 换周期只要相关的那几个输入框
        } else if (el.id === "nac-task-tpl") {
          renderTaskVariables();   // 换模板就换一套变量输入框
        } else if (el.id === "nac-task-devgroup") {
          TASK.group = el.value;
          renderTaskDevices();
        } else if (el.closest("#nac-task-devices")) {
          collectTaskDeviceIds();
          renderTaskDevCount();
        }
      });
      nacModal.addEventListener("input", (ev) => {
        const el = ev.target;
        if (!el || !el.closest) return;
        if (el.id === "nac-apply-devfilter") renderApplyDevices();
        else if (el.id === "nac-apply-mac" || el.closest("#nac-apply-values")) applyInvalidate();
        else if (el.id === "nac-task-devfilter") renderTaskDevices();
      });
    }

    // ---- 模板导入（本地选 JSON 文件后直接提交）
    const file = $("#nac-tpl-file");
    if (file) {
      file.addEventListener("change", () => {
        const picked = file.files && file.files[0];
        if (picked) importTemplateFile(picked).catch((err) => flash(err.message));
      });
    }

    // ---- Portal 认证管理：筛选框即时过滤，添加面板里回车直接提交
    const portalQ = $("#nac-portal-q");
    if (portalQ) {
      portalQ.addEventListener("input", () => {
        S.portal.q = portalQ.value;
        renderPortalBody();
      });
      portalQ.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") ev.preventDefault();
      });
    }
    const portalGroup = $("#nac-portal-add-group");
    if (portalGroup) {
      portalGroup.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") { ev.preventDefault(); portalSave(); }
      });
    }

    // ---- 用户名映射弹窗：筛选即时过滤、表里改完离开就存、回车也能加/存
    const nameQ = $("#nac-name-q");
    if (nameQ) {
      nameQ.addEventListener("input", () => {
        S.portal.nameQ = nameQ.value;
        renderNameMap();
      });
      nameQ.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") ev.preventDefault();
      });
    }
    const nameBody = $("#nac-name-body");
    if (nameBody) {
      // 姓名输入框：离开时提交（配置类输入不留「保存」按钮），值没变就不发请求
      nameBody.addEventListener("focusout", (ev) => {
        const input = ev.target;
        if (!input || !input.dataset || input.dataset.nameUser === undefined) return;
        const username = input.dataset.nameUser;
        const before = ((S.portal.nameList || [])
          .find((item) => String(item.username) === String(username)) || {}).name || "";
        const value = String(input.value || "").trim();
        if (value === before) return;
        input.classList.toggle("on", !!value);
        saveNameMapping(username, value, true);
      });
      nameBody.addEventListener("keydown", (ev) => {
        if (ev.key !== "Enter") return;
        if (!ev.target || !ev.target.dataset || ev.target.dataset.nameUser === undefined) return;
        ev.preventDefault();
        ev.target.blur();          // 回车＝失焦提交
      });
    }
    const nameFile = $("#nac-name-file");
    if (nameFile) {
      nameFile.addEventListener("change", () => {
        const picked = nameFile.files && nameFile.files[0];
        importNameFile(picked);
      });
    }
    // ---- 行操作弹窗：输入按钮文字回车直接挂上；引入模板文件
    const opLabel = $("#nac-op-label");
    if (opLabel) {
      opLabel.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") { ev.preventDefault(); addOpAction(); }
      });
    }
    const opFile = $("#nac-op-file");
    if (opFile) {
      opFile.addEventListener("change", () => {
        const file = opFile.files && opFile.files[0];
        opFile.value = "";
        importOpTemplate(file);
      });
    }
    // ---- 执行确认弹窗：换 IP / MAC 就重算命令；换 IP 时 MAC 跟着切到同一会话上
    ["nac-op-run-ip", "nac-op-run-mac"].forEach((id) => {
      const box = $("#" + id);
      if (!box) return;
      box.addEventListener("change", () => {
        if (id === "nac-op-run-ip") syncOpRunMac();
        renderOpRunCommands();
      });
    });
    // ---- 添加用户弹窗：输入即时更新命令预览，回车就下发
    ["nac-user-name", "nac-user-real", "nac-user-pass", "nac-user-group"].forEach((id) => {
      const box = $("#" + id);
      if (!box) return;
      box.addEventListener("input", renderUserPreview);
      box.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") { ev.preventDefault(); userSave(); }
      });
    });
    const userPortal = $("#nac-user-portal");
    if (userPortal) {
      userPortal.addEventListener("change", () => {
        const portal = (S.portal.servers || [])
          .find((item) => Number(item.id) === Number(userPortal.value));
        const group = $("#nac-user-group");
        if (group && portal) group.value = portal.user_group || PORTAL_GROUP_DEFAULT;
        renderUserPreview();
      });
    }
    ["nac-name-user", "nac-name-real"].forEach((id) => {
      const box = $("#" + id);
      if (box) {
        box.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter") { ev.preventDefault(); addNameMapping(); }
        });
      }
    });

    // ---- 执行记录筛选
    const recQ = $("#nac-rec-q");
    if (recQ) {
      recQ.addEventListener("input", () => { S.records.q = recQ.value.trim(); });
      recQ.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          loadRecords(1).catch((err) => flash(err.message));
        }
      });
    }
    const recOk = $("#nac-rec-ok");
    if (recOk) {
      recOk.addEventListener("change", () => {
        S.records.ok = recOk.value;
        loadRecords(1).catch((err) => flash(err.message));
      });
    }
    S.ready = true;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }

  window.Nac = { enter: enter, leave: leave };
})();
