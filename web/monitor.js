/* ==========================================================================
   设备监控模块（网页端）
   页面：设备概览（含服务器）/ 网络设备列表 / 设备详情（含服务器）/
        OID 配置（指标模板）/ 告警规则 / 告警记录 / 监控设置
   数据：全部来自 /api/monitor/* 真实接口，响应信封统一为 {ok:true, ...}
   入口：app.js 的 go() 调用 Monitor.enter(page)
   ========================================================================== */
(function () {
  "use strict";

  /* ======================= 基础工具 ======================= */

  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.prototype.slice.call((r || document).querySelectorAll(s));
  const num = (v, d) => (v === null || v === undefined || v === "" ? (d === undefined ? 0 : d) : v);

  function esc(v) {
    return String(v === null || v === undefined ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  /** 统一请求封装：自动 JSON 序列化，按 {ok:false,error} 抛错 */
  async function api(path, opt) {
    const cfg = Object.assign({ method: "GET", credentials: "same-origin", headers: {} }, opt || {});
    if (cfg.body !== undefined && typeof cfg.body !== "string") {
      cfg.headers["Content-Type"] = "application/json";
      cfg.body = JSON.stringify(cfg.body);
    }
    const res = await fetch(path, cfg);
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok || !data || data.ok === false) {
      const err = new Error((data && data.error) || ("请求失败（HTTP " + res.status + "）"));
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function qs(obj) {
    const p = [];
    Object.keys(obj).forEach((k) => {
      const v = obj[k];
      if (v !== "" && v !== null && v !== undefined) p.push(encodeURIComponent(k) + "=" + encodeURIComponent(v));
    });
    return p.length ? "?" + p.join("&") : "";
  }

  /* ---------------- 时间与数值 ---------------- */

  const pad2 = (x) => (x < 10 ? "0" + x : String(x));

  function fmtTs(ts) {
    const n = Number(ts) || 0;
    if (!n) return "--";
    const d = new Date(n * 1000);
    return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " +
      pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds());
  }

  function ago(ts) {
    const n = Number(ts) || 0;
    if (!n) return "从未";
    const s = Math.max(0, Math.floor(Date.now() / 1000) - n);
    if (s < 60) return s + " 秒前";
    if (s < 3600) return Math.floor(s / 60) + " 分钟前";
    if (s < 86400) return Math.floor(s / 3600) + " 小时前";
    return Math.floor(s / 86400) + " 天前";
  }

  function shortTime(ts) {
    const n = Number(ts) || 0;
    if (!n) return "";
    const d = new Date(n * 1000);
    return pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes());
  }

  function fmtVal(v) {
    const n = Number(v);
    if (!isFinite(n)) return "--";
    const a = Math.abs(n);
    if (a >= 1000000) return (n / 1000000).toFixed(1) + "M";
    if (a >= 1000) return (n / 1000).toFixed(1) + "k";
    if (Number.isInteger(n)) return String(n);
    return n.toFixed(a < 10 ? 2 : 1);
  }

  /** GB 数值文本：保留一位小数，整数不带小数点（15.92 -> 15.9，128 -> 128）。 */
  function gbText(v) {
    const n = Math.round((Number(v) || 0) * 10) / 10;
    return Number.isInteger(n) ? String(n) : n.toFixed(1);
  }

  function fmtDur(sec) {
    const s = Math.floor(Number(sec) || 0);
    if (s <= 0) return "--";
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d) return d + " 天 " + h + " 小时";
    if (h) return h + " 小时 " + m + " 分";
    if (m) return m + " 分";
    return s + " 秒";
  }

  /* ---------------- 状态映射 ---------------- */

  const ST_TEXT = { online: "在线", offline: "离线", unknown: "未知" };
  const ST_BADGE = { online: "on", offline: "off", unknown: "ip" };

  function statusBadge(st, alerts) {
    if (Number(alerts) > 0 && st !== "offline") return "<span class='badge warn'>告警中</span>";
    return "<span class='badge " + (ST_BADGE[st] || "ip") + "'>" + (ST_TEXT[st] || "未知") + "</span>";
  }

  /** 级别徽章：严重级别用红色闪烁的醒目样式，其余照常显示级别名 */
  function levelBadge(level) {
    if (level === "严重") return "<span class='badge urgent' title='严重告警，需优先处理'>严重</span>";
    const cls = level === "警告" ? "warn" : "info";
    return "<span class='badge " + cls + "'>" + esc(level || "--") + "</span>";
  }

  /**
   * 告警当前状态徽标：进行中（还没恢复）/ 已恢复（带恢复时刻）。
   * 首页「告警信息」和告警记录页都用它，保证两处口径一致。
   */
  function alertStateCell(item) {
    const rec = item || {};
    if (Number(rec.recovered_ts || 0) > 0) {
      return "<span class='badge on'>已恢复</span>" +
        "<div class='dev-sub mono'>" + esc(rec.recovered_time || fmtTs(rec.recovered_ts)) + "</div>";
    }
    return "<span class='badge warn' title='条件未恢复，状态仍在告警中'>进行中</span>";
  }

  function kv(label, value) {
    return "<div class='kv'><span class='kv-k'>" + esc(label) + "</span><span class='kv-v'>" + value + "</span></div>";
  }

  /* ---------------- 复制 ---------------- */

  /** 复制文本到剪贴板；传了按钮就把按钮文字临时换成「已复制 ✓」。
   *
   * 内网大多是 http 访问，`navigator.clipboard` 在非安全上下文里根本不存在，
   * 所以一定有 textarea + execCommand 这条退路；两条都不行才弹 prompt 让用户手抄。
   */
  function copyText(text, btn) {
    const value = text == null ? "" : String(text);
    const done = () => {
      if (!btn) return;
      const old = btn.textContent;
      btn.textContent = "已复制 ✓";
      setTimeout(() => { btn.textContent = old; }, 1600);
    };
    const legacy = () => {
      try {
        const ta = document.createElement("textarea");
        ta.value = value;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.top = "-1000px";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand && document.execCommand("copy");
        document.body.removeChild(ta);
        if (ok) { done(); return; }
      } catch (e) { /* 落到手动复制 */ }
      window.prompt("请手动复制下面的命令：", value);
    };
    if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(done, legacy);
    } else {
      legacy();
    }
  }

  /* ======================= 图表 ======================= */

  function niceCeil(v) {
    const n = Number(v);
    if (!isFinite(n) || n <= 0) return 1;
    const mag = Math.pow(10, Math.floor(Math.log10(n)));
    const norm = n / mag;
    let step = 10;
    if (norm <= 1) step = 1;
    else if (norm <= 2) step = 2;
    else if (norm <= 2.5) step = 2.5;
    else if (norm <= 5) step = 5;
    return step * mag;
  }

  /** 折线分区配色：0%~50% 蓝、51%~80% 黄、80% 以上红 */
  const BAND_COLOR = { ok: "#2563eb", warn: "#d97706", danger: "#dc2626" };

  function levelClass(v, top) {
    const n = Number(v);
    const t = Number(top);
    if (!isFinite(n) || !isFinite(t) || t <= 0) return "flat";
    const r = n / t;
    if (r > 0.8) return "danger";
    if (r > 0.5) return "warn";
    return "ok";
  }

  /**
   * 指标的满量程：百分比指标（单位含 %）固定按 100 配色，
   * 其它指标按窗口内峰值自动定标，这样「占满量程多少」才有意义。
   */
  function metricScale(it, vals) {
    if (String((it && it.unit) || "").indexOf("%") >= 0) return 100;
    const real = (vals || []).filter((v) => v !== null && v !== undefined && isFinite(Number(v)));
    if (!real.length) return null;
    return niceCeil(Math.max.apply(null, real.map(Number)));
  }

  /** TimeTicks 这类累计时长：换算成「天-时-分-秒」 */
  function isDurType(dtype) {
    const t = String(dtype || "").toLowerCase();
    return t === "timeticks" || t === "time_ticks";
  }

  /** 单位为「秒」的指标（uptime 之类）同样按时间显示，不画折线 */
  function isDurUnit(unit) {
    const u = String(unit || "").trim().toLowerCase();
    if (!u) return false;
    if (u.indexOf("毫") >= 0) return false;   // 毫秒仍按数值显示
    if (/^(s|sec|secs|second|seconds)$/.test(u)) return true;
    return u.indexOf("秒") >= 0;
  }

  /** 时长类指标：变量类型是 TimeTicks，或者单位标的是「秒」 */
  function isDurMetric(it) {
    return isDurType(it && it.dtype) || isDurUnit(it && it.unit);
  }

  /* ---------------- 指标单位换算与图例样式 ---------------- */

  const CHART_STYLES = [["", "自动"], ["line", "折线图"], ["time", "时间样式"], ["value", "纯数值"]];
  let UNIT_GROUPS = null;   // 单位清单（按量纲分组），首次用到时从后端拉一次

  async function ensureUnits() {
    if (UNIT_GROUPS) return UNIT_GROUPS;
    try {
      const res = await api("/api/monitor/units");
      UNIT_GROUPS = res.groups || [];
    } catch (e) {
      return [];   // 拉不到先不缓存，下次打开弹窗再试
    }
    return UNIT_GROUPS;
  }

  /** 单位属于哪个量纲；认不出来（老数据里的自由文本）返回空串 */
  function unitGroupOf(unit) {
    const u = String(unit || "").trim();
    if (!u) return "";
    const groups = UNIT_GROUPS || [];
    for (let i = 0; i < groups.length; i += 1) {
      const unitList = groups[i].units || [];
      for (let j = 0; j < unitList.length; j += 1) {
        if (unitList[j].value === u) return groups[i].key;
      }
    }
    return "";
  }

  /**
   * 单位下拉的选项。给了量纲就只列同量纲的单位（跨量纲换算不了），
   * 否则列出全部分组；单位表里没有的历史值额外补一条「自定义」。
   */
  function unitOptions(current, groupKey) {
    const cur = String(current || "").trim();
    const groups = UNIT_GROUPS || [];
    let out = "";
    let hit = false;
    groups.forEach((g) => {
      if (groupKey && g.key !== groupKey) return;
      (g.units || []).forEach((item) => {
        if (item.value === cur) hit = true;
        out += "<option value='" + esc(item.value) + "'" +
          (item.value === cur ? " selected" : "") + ">" + esc(item.label) + "</option>";
      });
    });
    if (cur && !hit) {
      out = "<option value='" + esc(cur) + "' selected>" + esc(cur) + "（自定义）</option>" + out;
    }
    return out;
  }

  /** 图例样式的下拉选项 */
  function chartStyleOptions(current) {
    const cur = String(current || "").trim();
    return CHART_STYLES.map((item) =>
      "<option value='" + item[0] + "'" + (item[0] === cur ? " selected" : "") + ">" +
      item[1] + "</option>").join("");
  }

  /** 指标图例样式：折线 / 时间 / 纯数值；没配过时按数据类型与单位自动判断 */
  function metricStyle(it) {
    const s = String((it && it.chart_style) || "").trim();
    if (s === "line" || s === "time" || s === "value") return s;
    return isDurMetric(it) ? "time" : "line";
  }

  /** 单位列文案：源单位与展示单位不同的时候显示「源 → 展示」 */
  function unitText(m) {
    const from = String((m && m.unit_from) || "").trim();
    const to = String((m && m.unit) || "").trim();
    if (from && to && from !== to) return from + " → " + to;
    return to || from || "--";
  }

  /** 指标当前值的展示：时间样式走「天-时-分-秒」，纯数值样式带上单位 */
  function metricValueHtml(m) {
    const v = m ? m.last_value : null;
    if (v === null || v === undefined || v === "") return "<span class='muted'>--</span>";
    const style = metricStyle(m);
    if (style === "time") return "<span class='dur-cell mono'>" + esc(fmtTicks(v)) + "</span>";
    return esc(fmtVal(v) + (style === "value" ? ((m && m.unit) || "") : ""));
  }

  function fmtTicks(sec) {
    const s = Math.floor(Number(sec));
    if (!isFinite(s) || s < 0) return "--";
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    return d + " 天 " + pad2(h) + " 时 " + pad2(m) + " 分 " + pad2(s % 60) + " 秒";
  }

  /**
   * 折线按值所在区间分段着色（pts 为 [x, y, value]）。
   * 取每段两个端点的较大值判定，保证「冲进红区的那一段」整体变红。
   * 量程无效时返回 null，调用方回退到原来的单色曲线。
   */
  function bandPaths(pts, top) {
    const t = Number(top);
    if (!isFinite(t) || t <= 0 || pts.length < 2) return null;
    const out = [];
    let cls = "";
    let d = "";
    for (let i = 1; i < pts.length; i += 1) {
      const seg = levelClass(Math.max(Number(pts[i - 1][2]), Number(pts[i][2])), t);
      if (!d) {
        cls = seg;
        d = "M" + pts[0][0].toFixed(1) + " " + pts[0][1].toFixed(1);
      } else if (seg !== cls) {
        out.push("<path d='" + d + "' fill='none' stroke='" +
          (BAND_COLOR[cls] || BAND_COLOR.ok) +
          "' stroke-width='1.6' stroke-linejoin='round' stroke-linecap='round'/>");
        cls = seg;
        d = "M" + pts[i - 1][0].toFixed(1) + " " + pts[i - 1][1].toFixed(1);
      }
      d += " L" + pts[i][0].toFixed(1) + " " + pts[i][1].toFixed(1);
    }
    if (d) {
      out.push("<path d='" + d + "' fill='none' stroke='" + (BAND_COLOR[cls] || BAND_COLOR.ok) +
        "' stroke-width='1.6' stroke-linejoin='round' stroke-linecap='round'/>");
    }
    return out.join("");
  }

  /** 迷你趋势曲线；values 可含 null（断点） */
  function sparkSvg(values, cls, top, opt) {
    const o = opt || {};
    const w = o.w || 104;
    const h = o.h || 24;
    const pad = 2;
    const vals = (values || []).map((v) => {
      const n = Number(v);
      return v === null || v === undefined || !isFinite(n) ? null : n;
    });
    const real = vals.filter((v) => v !== null);
    const head = "<svg class='spark " + (cls || "") + "' viewBox='0 0 " + w + " " + h + "' preserveAspectRatio='none'>";
    if (real.length < 2) {
      return head + "<line class='s-base' x1='0' y1='" + (h - pad) + "' x2='" + w + "' y2='" + (h - pad) + "'/></svg>";
    }
    const lo = Math.min.apply(null, real);
    const hi = Math.max.apply(null, real);
    const base = lo < 0 ? lo : 0;
    let hiTop = top === undefined || top === null ? niceCeil(hi) : Number(top);
    if (hiTop <= base) hiTop = base + 1;
    const n = vals.length;
    const x = (i) => (n <= 1 ? w / 2 : (i * w) / (n - 1));
    const y = (v) => h - pad - ((v - base) / (hiTop - base)) * (h - pad * 2);
    const pts = [];
    for (let i = 0; i < n; i += 1) {
      if (vals[i] === null) continue;
      pts.push([x(i), y(vals[i]), vals[i]]);
    }
    if (pts.length < 2) return head + "</svg>";
    const d = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
    const area = d + " L" + pts[pts.length - 1][0].toFixed(1) + " " + h + " L" + pts[0][0].toFixed(1) + " " + h + " Z";
    const bands = bandPaths(pts, top === undefined || top === null ? null : hiTop);
    const line = bands || "<path class='s-line' d='" + d + "'/>";
    return head + "<path class='s-area' d='" + area + "'/>" + line + "</svg>";
  }

  function sparkCell(values, unit, top, opt) {
    const o = opt || {};
    const real = (values || []).filter((v) => v !== null && v !== undefined && isFinite(Number(v)));
    if (!real.length) return "<div class='spark-cell'><span class='spark-val muted'>无数据</span></div>";
    const last = Number(real[real.length - 1]);
    const peak = Math.max.apply(null, real.map(Number));
    const hiTop = top === undefined || top === null ? niceCeil(peak) : Number(top);
    const cls = levelClass(last, hiTop);
    const svgCls = (cls + " " + (o.extra || "")).trim();
    let txt = fmtVal(last) + (unit || "");
    if (o.showPeak) txt += " / 峰 " + fmtVal(peak) + (unit || "");
    return "<div class='spark-cell'>" + sparkSvg(values, svgCls, hiTop, o) +
      "<span class='spark-val " + (cls || "") + "'>" + esc(txt) + "</span></div>";
  }

  /** 表格单元格：按图例样式渲染 —— 折线图 / 时间（天-时-分-秒）/ 纯数值 */
  function metricCell(it, opt) {
    const o = opt || {};
    if (!it) return "<span class='muted small'>--</span>";
    const style = metricStyle(it);
    if (style === "time" || style === "value") {
      const v = it.last;
      const empty = v === null || v === undefined || v === "";
      const txt = empty ? "--"
        : (style === "time" ? fmtTicks(v) : fmtVal(v) + (it.unit || ""));
      return "<span class='dur-cell mono" + (empty ? " muted" : "") + "'>" + esc(txt) + "</span>";
    }
    const vals = it.values || [];
    return sparkCell(vals, it.unit, metricScale(it, vals),
      { showPeak: !!o.showPeak, extra: o.extra || "day", w: o.w || 176, h: o.h || 26 });
  }

  /** 离线行淡红缓慢闪烁、告警行淡黄闪烁 */
  function rowClass(d) {
    if (!d) return "";
    if (d.status === "offline") return " class='row-offline'";
    if (Number(d.active_alerts) > 0) return " class='row-alert'";
    return "";
  }

  /** 带坐标轴的大折线图；points: [{ts, value}] */
  function lineChart(points, opt) {
    const o = opt || {};
    const w = 960;
    const h = o.h || 220;
    const pl = 52;
    const pr = 14;
    const pt = 14;
    const pb = 26;
    const list = (points || []).filter((p) => p && p.value !== null && p.value !== undefined && isFinite(Number(p.value)));
    if (list.length < 2) {
      return "<div style='padding:38px 0;text-align:center;color:#94a3b8;font-size:13px'>当前时间范围内没有采样点</div>";
    }
    const vals = list.map((p) => Number(p.value));
    const hi = Math.max.apply(null, vals);
    const lo = Math.min.apply(null, vals);
    // 百分比指标以 100 为满量程（超出 100 时按实际峰值放大），其余指标按峰值自动定标
    const pct = String(o.unit || "").indexOf("%") >= 0;
    let top = pct && hi <= 100 ? 100 : niceCeil(hi === lo ? (hi > 0 ? hi : 1) : hi);
    if (o.top !== undefined && o.top !== null && isFinite(Number(o.top))) top = Number(o.top);
    const base = pct ? 0 : (lo < 0 ? lo : 0);
    const span = (top - base) || 1;
    const iw = w - pl - pr;
    const ih = h - pt - pb;
    const x = (i) => pl + (list.length <= 1 ? iw / 2 : (i * iw) / (list.length - 1));
    const y = (v) => pt + ih - ((v - base) / span) * ih;

    let grid = "";
    for (let g = 0; g <= 4; g += 1) {
      const gy = pt + (ih * g) / 4;
      const gv = top - (span * g) / 4;
      grid += "<line x1='" + pl + "' y1='" + gy.toFixed(1) + "' x2='" + (w - pr) + "' y2='" + gy.toFixed(1) + "' stroke='#eef2f7' stroke-width='1'/>" +
        "<text x='" + (pl - 8) + "' y='" + (gy + 4).toFixed(1) + "' text-anchor='end' fill='#94a3b8' font-size='11'>" + fmtVal(gv) + "</text>";
    }
    let d = "";
    list.forEach((p, i) => { d += (i ? "L" : "M") + x(i).toFixed(1) + " " + y(Number(p.value)).toFixed(1) + " "; });
    const area = d + "L" + x(list.length - 1).toFixed(1) + " " + (pt + ih) + " L" + x(0).toFixed(1) + " " + (pt + ih) + " Z";

    const ticks = Math.min(5, list.length);
    let xt = "";
    for (let g = 0; g < ticks; g += 1) {
      const idx = Math.round(((list.length - 1) * g) / Math.max(1, ticks - 1));
      xt += "<text x='" + x(idx).toFixed(1) + "' y='" + (h - 6) + "' text-anchor='" +
        (g === 0 ? "start" : g === ticks - 1 ? "end" : "middle") + "' fill='#94a3b8' font-size='11'>" +
        esc(list[idx].label || shortTime(list[idx].ts)) + "</text>";
    }
    const last = list[list.length - 1];
    // 折线按「0%~50% 蓝 / 51%~80% 黄 / 80% 以上红」分段着色
    const tri = list.map((p, i) => [x(i), y(Number(p.value)), Number(p.value)]);
    const bands = bandPaths(tri, top);
    const lastCls = levelClass(Number(last.value), top);
    const lastColor = BAND_COLOR[lastCls] || "#2563eb";
    return "<svg viewBox='0 0 " + w + " " + h + "' style='width:100%;height:" + h + "px;display:block'>" +
      grid +
      "<path d='" + area + "' fill='rgba(37,99,235,.08)' stroke='none'/>" +
      (bands || ("<path d='" + d + "' fill='none' stroke='#2563eb' stroke-width='2' stroke-linejoin='round' stroke-linecap='round'/>")) +
      "<circle cx='" + x(list.length - 1).toFixed(1) + "' cy='" + y(Number(last.value)).toFixed(1) + "' r='3.5' fill='" + lastColor + "'/>" +
      xt + "</svg>";
  }

  /* ======================= 全局状态 ======================= */

  const S = {
    page: "",
    // 信息通知：任务列表 + 推送线程状态 + 编辑弹窗要用的设备/变量清单
    notify: {},
    // 可选的总览卡片（推送成图片用）：{items:[{id,title,subtitle,kind}], images:bool}
    notifyCards: null,
    status: null,
    counts: {},
    devices: [],
    keyword: "",
    statusFilter: "",
    verFilter: "",
    sort: "",
    groupOptions: [],
    // 设备列表（合并页）：左边选中的范围 + 网络设备/服务器两套分组 + 正在告警
    hubScope: { kind: "all", group: 0 },
    hubGroups: { device: [], server: [] },
    hubAlerts: [],
    devPage: 1,
    devPageSize: 20,
    devPending: 0,       // 设备列表接口连着回了几个 pending 占位包（缓存刚被作废时会有）
    devRetryTimer: null, // pending 时的补拉定时器
    detail: null,
    seriesMetric: "",
    seriesHours: 1,
    ovTpl: [],
    ovCols: null,
    tpl: { list: [], cur: null, rows: [] },
    mib: { rows: [] },   // MIB 查询最近一次的结果（复制用）
    mappings: [],
    rules: [],
    servers: [],
    logListeners: [], // 日志中心的监听实例（日志规则的候选 / 告警范围 / 记录筛选）
    connDevs: [],     // 网络连通性：探测设备（SSH 登录的那台，下面挂多条 ip1 → ip2 探测）
    connItems: [],    // 网络连通性：探测项拍平（连通性规则的候选 + 携带所属设备信息）
    conn: { keyword: "", state: "", enabled: "" },
    ruleVarCache: {}, // 规则变量清单缓存（设备两类 + 日志字段，按规则类型过滤展示）
    rec: { page: 1, pageSize: 20, total: 0, items: [], summary: {}, states: {},
           kind: "", pickKind: "", level: "", status: "", keyword: "", deviceId: "",
           start: "", end: "" },
    settings: {},
    timer: null,
  };

  /* ======================= 提示 · 定时器 ======================= */

  function setText(sel, v) {
    const el = typeof sel === "string" ? $(sel) : sel;
    if (el) el.textContent = v;
  }

  function setHtml(sel, v) {
    const el = typeof sel === "string" ? $(sel) : sel;
    if (el) el.innerHTML = v;
  }

  function flash(text, kind) {
    // 页面顶部那些消息条不再使用，清空后统一走全局浮窗
    $$("[id^='msg-dev-']").forEach((el) => { el.innerHTML = ""; });
    if (window.Toast) window.Toast.show(text, kind);
  }

  function stopTimer() {
    if (S.timer) { clearTimeout(S.timer); S.timer = null; }
  }

  function scheduleRefresh(fn) {
    stopTimer();
    S.timer = setTimeout(() => { S.timer = null; fn(); }, 15000);
  }

  /* ================= 设备详情页的两个面板 =================
     「服务器详情」并进「设备详情」后，一页里放了两块详情：
     #detail-device（网络设备）与 #detail-server（服务器），
     点哪一台的「详情」就切到哪一块；两个模块分别渲染各自那块，
     所以这里挂成公共工具，server.js 也用这一份。 */

  function showDetailPane(kind) {
    const dev = $("#detail-device");
    const srv = $("#detail-server");
    if (dev) dev.classList.toggle("hidden", kind !== "device");
    if (srv) srv.classList.toggle("hidden", kind !== "server");
  }

  function detailPane() {
    const srv = $("#detail-server");
    return srv && !srv.classList.contains("hidden") ? "server" : "device";
  }

  function levelText(levels) {
    const obj = levels || {};
    const keys = Object.keys(obj).filter((k) => Number(obj[k]) > 0);
    if (!keys.length) return "暂无告警";
    return keys.map((k) => k + " " + obj[k]).join(" · ");
  }

  /* ======================= 设备概览 ======================= */

  async function loadOverview(silent) {
    if (!silent) flash("");
    try {
      const [st, dev, tpl] = await Promise.all([
        api("/api/monitor/status"),
        api("/api/monitor/devices" + qs({ spark: 1 })),
        api("/api/monitor/templates").catch(() => ({ items: [] })),
      ]);
      S.status = st.status || {};
      S.counts = S.status.devices || {};
      S.devices = dev.items || [];
      S.ovTpl = tpl.items || S.ovTpl || [];
      renderOverview();
      scheduleRefresh(() => { if (S.page === "dev-overview") loadOverview(true); });
    } catch (e) {
      flash(e.message);
    }
  }

  function renderOverviewChannel() {
    const st = S.status || {};
    const sm = st.samples || {};
    setHtml("#dv-channel", [
      kv("采集器", st.running ? "<span class='badge on'>运行中</span>" : "<span class='badge off'>已停止</span>"),
      kv("监控总开关", st.enabled ? "<span class='badge on'>已启用</span>" : "<span class='badge off'>已关闭</span>"),
      kv("采集间隔", esc(num(st.interval, 0)) + " 秒"),
      kv("累计轮次", esc(num(st.rounds, 0)) + " 轮 · 采集 " + esc(num(st.polls, 0)) + " 次 · 成功 " + esc(num(st.oks, 0)) + " 次"),
      kv("上一轮时间", esc(fmtTs(st.last_round_ts)) + "（" + esc(ago(st.last_round_ts)) + "）"),
      kv("服务启动时间", esc(fmtTs(st.started_at))),
      kv("最近错误", st.last_error ? "<span class='expr-bad'>" + esc(st.last_error) + "</span>" : "无"),
      kv("推送队列", "待推送 " + esc(num(st.queued, 0)) + " · 已推送 " + esc(num(st.pushed, 0)) + " · 失败 " + esc(num(st.push_failed, 0))),
      // 采样点数是整表计数（现场要一分多钟），实例刚起来时先显示「统计中…」，
      // 后台算完自动就填上了，不为了这个数字把页面卡住
      kv("采样数据量", sm.pending
        ? "<span class='note-inline'>统计中…</span>"
        : "原始 " + esc(num(sm.raw, 0)) + " · 1 分钟 " + esc(num(sm.min1, 0)) + " · 1 小时 " + esc(num(sm.hour1, 0))),
    ].join(""));
  }

  /* ---- 概览列：默认「设备 + 状态」，其余指标列可自定义增删（按指标名称分列） ---- */

  const OV_COL_KEY = "monitor.overview.cols";

  function readOvCols() {
    try {
      const raw = window.localStorage.getItem(OV_COL_KEY);
      const arr = raw ? JSON.parse(raw) : null;
      return Array.isArray(arr) ? arr : null;
    } catch (e) { return null; }
  }

  function writeOvCols(cols) {
    try { window.localStorage.setItem(OV_COL_KEY, JSON.stringify(cols)); } catch (e) { /* 忽略 */ }
  }

  /** 可选指标名称：模板里的指标名称优先，再补上设备实际配置的指标 */
  function availableMetricNames() {
    const names = [];
    const push = (n) => {
      const v = String(n || "").trim();
      if (v && names.indexOf(v) < 0) names.push(v);
    };
    (S.ovTpl || []).forEach((t) => (t.metrics || []).forEach((m) => push(m.name)));
    (S.devices || []).forEach((d) => Object.keys(d.spark || {}).forEach((k) => {
      push(((d.spark || {})[k] || {}).name || k);
    }));
    return names;
  }

  /** 当前生效的概览列：未自定义时默认取前 3 个指标名称 */
  function ovCols(avail) {
    const saved = S.ovCols || readOvCols();
    if (!saved) return avail.slice(0, 3);
    return saved.filter((n) => avail.indexOf(n) >= 0);
  }

  /** 在设备的 spark 数据里按「指标名称」取指标 */
  function sparkByName(d, name) {
    const spark = (d && d.spark) || {};
    const keys = Object.keys(spark);
    for (let i = 0; i < keys.length; i += 1) {
      const it = spark[keys[i]] || {};
      if (String(it.name || keys[i]) === name) return it;
    }
    return null;
  }

  function renderOverviewDevices() {
    const head = $("#dv-bars-head");
    const body = $("#dv-bars");
    if (!body) return;
    if (!S.devices.length) {
      if (head) head.innerHTML = "";
      body.innerHTML = "<tr><td colspan='3' style='text-align:center;color:#94a3b8;padding:22px'>" +
        "还没有添加设备，请到「设备列表」新增</td></tr>";
      return;
    }
    const avail = availableMetricNames();
    const use = ovCols(avail);
    setText("#dv-cols-tip", use.length
      ? "已选 " + use.length + " / " + avail.length + " 个指标列（点「自定义列」调整）"
      : "未选择指标列，点「自定义列」添加");
    if (head) {
      head.innerHTML = "<tr><th>设备</th><th>状态</th>" +
        use.map((n) => "<th class='spk-day'>" + esc(n) + "</th>").join("") + "</tr>";
    }
    body.innerHTML = S.devices.map((d) => {
      const cells = use.map((n) =>
        "<td>" + metricCell(sparkByName(d, n), { showPeak: true }) + "</td>").join("");
      return "<tr" + rowClass(d) + ">" +
        "<td><div class='dev-name'>" + esc(d.name || d.ip) + "</div>" +
        "<div class='dev-sub mono'>" + esc(d.ip) + ":" + esc(num(d.port, 161)) + "</div></td>" +
        "<td>" + statusBadge(d.status, d.active_alerts) + "</td>" + cells + "</tr>";
    }).join("");
  }

  function openOvColsModal() {
    const avail = availableMetricNames();
    if (!avail.length) { flash("还没有可用的指标，请先到「指标模板」维护指标并套用到设备"); return; }
    const cur = ovCols(avail);
    // 已选列排在前面（保持当前左右顺序），未选的按原名次跟在后面：拖动行即调整列的显示顺序
    const ordered = cur.concat(avail.filter((n) => cur.indexOf(n) < 0));
    openModal(modalShell({
      title: "自定义概览列",
      sub: "勾选要显示在「各设备主要指标」里的指标，按住左侧 ⋮⋮ 手柄上下拖动即可调整列的左右顺序",
      body:
        "<div class='pick-head'><span class='var-suggest' id='ov-col-count'></span></div>" +
        "<div class='ov-col-list' id='ov-col-picker'>" +
          ordered.map((n) =>
            "<div class='ov-col-row" + (cur.indexOf(n) >= 0 ? " on" : "") +
              "' draggable='true' data-col='" + esc(n) + "'>" +
              "<span class='ov-col-drag' title='按住拖动调整列的左右顺序'>⋮⋮</span>" +
              "<label class='ck'><input type='checkbox' draggable='false' data-col='" + esc(n) + "'" +
                (cur.indexOf(n) >= 0 ? " checked" : "") + "> " + esc(n) + "</label>" +
            "</div>").join("") +
        "</div>" +
        "<div class='var-suggest'>列顺序就是表格里的左右顺序，保存在本机浏览器设置里；" +
          "TimeTicks 类型的指标显示「天-时-分-秒」，其余按原折线图显示。</div>",
      foot:
        "<span style='margin-right:auto;display:flex;gap:8px'>" +
          "<button class='btn' data-act='ov-cols-toggle' data-on='1'>全选</button>" +
          "<button class='btn' data-act='ov-cols-toggle' data-on='0'>全不选</button>" +
        "</span>" +
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='ov-cols-save'>保存列</button>",
    }));
    bindColDrag("#ov-col-picker", "#ov-col-count", "指标");
    updateOvColCount();
  }

  /** 已选列计数提示（勾选变化时同步刷新） */
  function updateOvColCount() {
    const all = $$("#ov-col-picker input[data-col]");
    const on = all.filter((el) => el.checked).length;
    setText("#ov-col-count", "共 " + all.length + " 个可选指标，已选 " + on + " 个（顺序即列顺序）");
  }

  /**
   * 自定义列弹窗的拖动排序：整行可拖，落点在目标行的上半区就插到它前面，下半区插到后面。
   * 只用原生 DnD（无第三方库），排序结果由保存函数按 DOM 顺序读取。
   * 概览的「各设备主要指标」和设备表的「自定义表头」共用这一套（ov-col-* 样式）。
   */
  function bindColDrag(listSelector, countSelector, unit) {
    const list = $(listSelector);
    if (!list) return;
    const rows = () => $$(".ov-col-row", list);
    const clearMark = () => rows().forEach((r) => r.classList.remove("drop-before", "drop-after"));
    let dragging = null;

    rows().forEach((row) => {
      row.addEventListener("dragstart", (e) => {
        dragging = row;
        row.classList.add("dragging");
        e.dataTransfer.effectAllowed = "move";
        // Firefox 必须写入数据，否则拖动不会触发
        try { e.dataTransfer.setData("text/plain", row.getAttribute("data-col") || ""); } catch (err) { /* 忽略 */ }
      });
      row.addEventListener("dragend", () => {
        if (dragging) dragging.classList.remove("dragging");
        dragging = null;
        clearMark();
      });
      row.addEventListener("dragover", (e) => {
        if (!dragging || dragging === row) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = "move";
        const r = row.getBoundingClientRect();
        clearMark();
        row.classList.add((e.clientY - r.top) < r.height / 2 ? "drop-before" : "drop-after");
      });
      row.addEventListener("drop", (e) => {
        if (!dragging || dragging === row) return;
        e.preventDefault();
        const r = row.getBoundingClientRect();
        if ((e.clientY - r.top) < r.height / 2) list.insertBefore(dragging, row);
        else list.insertBefore(dragging, row.nextSibling);
        clearMark();
      });
    });

    list.addEventListener("change", (e) => {
      const el = e.target;
      if (!el || el.getAttribute("data-col") === null) return;
      const row = el.closest(".ov-col-row");
      if (row) row.classList.toggle("on", !!el.checked);
      updatePickCount(listSelector, countSelector, unit);
    });
  }

  /** 已选计数提示（概览列 / 设备表头共用） */
  function updatePickCount(listSelector, countSelector, unit) {
    const list = $(listSelector);
    if (!list) return;
    const all = $$("input[data-col]", list);
    const on = all.filter((el) => el.checked).length;
    setText(countSelector, "共 " + all.length + " 个可选" + (unit || "项") +
      "，已选 " + on + " 个（顺序即列顺序）");
  }

  function toggleOvCols(on) {
    $$("#ov-col-picker input[data-col]").forEach((el) => {
      el.checked = !!on;
      const row = el.closest(".ov-col-row");
      if (row) row.classList.toggle("on", !!on);
    });
    updateOvColCount();
  }

  function saveOvCols() {
    // 按 DOM 顺序（= 拖动后的顺序）读取勾选项，它同时也是表格里的列顺序
    const picked = $$("#ov-col-picker input[data-col]")
      .filter((el) => el.checked).map((el) => el.getAttribute("data-col"));
    S.ovCols = picked;
    writeOvCols(picked);
    closeModal();
    renderOverviewDevices();
    flash("概览列已更新：共 " + picked.length + " 个指标列", "ok");
  }

  /* ---------------- 设备表「自定义表头」（网络设备视图，沿用上面那套勾选 + 拖动） ---------------- */

  function openHubHeadModal() {
    const cur = hubCols().filter((k) => k !== "actions");
    // 固定列 + 设备自己的监控指标（m:<指标名称>）：没勾上的排在后面（未勾选状态），方便随时加回来
    const metricCols = availableMetricNames().map((n) => HUB_METRIC_PREFIX + n);
    const ordered = cur
      .concat(HUB_CUSTOM_COLS.filter((k) => k !== "actions" && cur.indexOf(k) < 0))
      .concat(metricCols.filter((k) => cur.indexOf(k) < 0));
    openModal(modalShell({
      title: "自定义表头",
      sub: "勾选要显示在设备表里的列（含该设备模板里配的监控指标），按住左侧手柄上下拖动即可调整列的左右顺序",
      body:
        "<div class='var-suggest' id='hub-col-count'></div>" +
        "<div class='ov-col-list' id='hub-col-picker'>" +
          ordered.map((key) =>
            "<div class='ov-col-row" + (cur.indexOf(key) >= 0 ? " on" : "") +
              "' draggable='true' data-col='" + esc(key) + "'>" +
              "<span class='ov-col-drag' title='按住拖动调整列的左右顺序'>⋮⋮</span>" +
              "<label class='ck'><input type='checkbox' draggable='false' data-col='" + esc(key) + "'" +
                (cur.indexOf(key) >= 0 ? " checked" : "") + "> " +
                esc(hubColLabel(key)) +
                (isHubMetricCol(key) ? " <span class='muted small'>指标</span>" : "") +
              "</label>" +
            "</div>").join("") +
        "</div>" +
        "<div class='var-suggest'>列表里从上到下就是表格里的从左到右；「操作」列固定在最后；" +
          "带「指标」的那几条是设备模板里的监控指标，列里显示最新值。</div>",
      foot:
        "<span style='margin-right:auto;display:flex;gap:8px'>" +
          "<button class='btn' data-act='hub-cols-toggle' data-on='1'>全选</button>" +
          "<button class='btn' data-act='hub-cols-toggle' data-on='0'>全不选</button>" +
        "</span>" +
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='hub-cols-save'>保存表头</button>",
    }));
    bindColDrag("#hub-col-picker", "#hub-col-count", "列");
    updatePickCount("#hub-col-picker", "#hub-col-count", "列");
  }

  function toggleHubCols(on) {
    $$("#hub-col-picker input[data-col]").forEach((el) => {
      el.checked = !!on;
      const row = el.closest(".ov-col-row");
      if (row) row.classList.toggle("on", !!on);
    });
    updatePickCount("#hub-col-picker", "#hub-col-count", "列");
  }

  function saveHubCols() {
    // 按 DOM 顺序（= 拖动后的顺序）读取勾选项，它同时就是表格里的列顺序
    const picked = $$("#hub-col-picker input[data-col]")
      .filter((el) => el.checked).map((el) => el.getAttribute("data-col"));
    if (!picked.length) {
      flash("至少要保留一列", "warn");
      return;
    }
    writeHubHeadCols(picked.concat(["actions"]));
    closeModal();
    renderHubList();
    flash("表头已更新：共 " + picked.length + " 列", "ok");
  }

  /* 实时告警栏：只列出今日仍未恢复（进行中）的告警，没有则整条隐藏 */

  function renderAlertBar() {
    const bar = $("#dv-alert-bar");
    if (!bar) return;
    const al = (S.status || {}).alerts || {};
    const active = (al.recent || []).filter((r) => !Number(r.recovered_ts || 0));
    if (!active.length) {
      bar.classList.add("hidden");
      setHtml("#dv-alert-list", "");
      setText("#dv-alert-sum", "-");
      return;
    }
    bar.classList.remove("hidden");
    const recovered = num(al.recovered, 0);
    const today = num(al.total, 0);
    setHtml("#dv-alert-sum",
      "<span class='badge warn'>进行中 " + Math.max(0, today - recovered) + " 条</span> 今日触发 " +
      today + " 条" +
      (recovered ? " · <span class='badge on'>已恢复 " + recovered + " 条</span>" : ""));
    setHtml("#dv-alert-list", active.map((r) =>
      "<tr>" +
      "<td>" + levelBadge(r.level) + "</td>" +
      "<td><div class='dev-name'>" + esc(r.device_name || "--") + "</div>" +
      "<div class='dev-sub'>" + esc(r.rule_name || "--") + "</div></td>" +
      "<td class='small'>" + esc(r.content || "--") + "</td>" +
      "<td class='num small mono'>" + esc(fmtTs(r.ts)) + "</td>" +
      "</tr>").join(""));
  }

  function renderOverview() {
    const st = S.status || {};
    const d = st.devices || {};
    const al = st.alerts || {};
    let metrics = 0;
    let alerting = 0;
    (S.devices || []).forEach((x) => {
      metrics += (x.metrics || []).length;
      if (Number(x.active_alerts) > 0) alerting += 1;
    });
    setText("#dv-online", num(d.online, 0));
    setText("#dv-offline", num(d.offline, 0));
    setText("#dv-alerts", alerting);
    setText("#dv-metrics", metrics);
    setText("#dv-total-foot", "共 " + num(d.total, 0) + " 台 · 已启用 " + num(d.enabled, 0) +
      " 台 · 未知 " + num(d.unknown, 0) + " 台");
    setText("#dv-alert-foot", "活动告警 " + num(al.total, 0) + " 条 · " + levelText(al.levels));
    renderOverviewChannel();
    renderOverviewDevices();
    renderAlertBar();
  }

  /* ======================= 设备列表 ======================= */

  /* 设备列表本地留一份：这页每条曲线的 spark 要扫采样表，实例刚起来或服务端缓存
     是空的时候能等好几秒。先拿上次的画上，别让页面空着，接口回来立刻覆盖。 */
  const DEVICE_CACHE_KEY = "nmpro.devices.payload";
  const DEVICE_CACHE_MAX_AGE = 7 * 24 * 3600 * 1000;

  function readDeviceCache() {
    try {
      const raw = window.localStorage.getItem(DEVICE_CACHE_KEY);
      if (!raw) return null;
      const saved = JSON.parse(raw);
      if (!saved || !saved.data || !saved.at) return null;
      if (Date.now() - Number(saved.at) > DEVICE_CACHE_MAX_AGE) return null;
      return saved.data;
    } catch (err) {
      return null;
    }
  }

  function writeDeviceCache(res) {
    try {
      window.localStorage.setItem(DEVICE_CACHE_KEY, JSON.stringify({ at: Date.now(), data: res }));
    } catch (err) {
      /* 存不下（配额满、隐私模式）就当没有缓存，不影响页面 */
    }
  }

  /**
   * 把设备列表接口的结果铺到页面上。
   *
   * 返回 false 表示这次拿到的是服务端「还在重算」的占位包，调用方要保留当前画面。
   * 缓存刚被作废（例如刚加完设备）时接口会先回这个包，直接铺上去等于把用户正在
   * 看的列表清空成 0 台，比旧数据还糟。
   */
  function applyDevices(res) {
    if (!res || (res.pending && !(res.items || []).length)) return false;
    S.devices = res.items || [];
    S.counts = res.counts || {};
    renderHub();
    renderHubList();
    return true;
  }

  /**
   * 占位包之后隔一会儿再要一次：服务端在后台重算整包（带迷你曲线，现场要十几秒），
   * 算完之前请求只会拿到 pending。间隔递增，拿到真数据就停。
   */
  const DEVICES_RETRY_DELAYS = [600, 1200, 2000, 3000, 5000, 8000];

  function scheduleDevicesRetry() {
    if (S.devRetryTimer) return;
    const n = Number(S.devPending || 0);
    if (n >= DEVICES_RETRY_DELAYS.length) return;
    S.devPending = n + 1;
    S.devRetryTimer = setTimeout(() => {
      S.devRetryTimer = null;
      loadDevices();
    }, DEVICES_RETRY_DELAYS[n]);
  }

  async function loadDevices() {
    flash("");
    // 只有内存里还没有设备时才用快照垫：已经有数据说明页面正显示着新拉的，
    // 这时再画一遍旧的反而是往回闪
    if (!S.devices || !S.devices.length) {
      const cached = readDeviceCache();
      if (cached) applyDevices(cached);
    }
    try {
      // 分组清单、正在告警和列表并行拉，回来后只画一次表格：
      // 串行再 renderHubList 一次等于把整张表重建两遍（loadDeviceGroups 自己吞异常）
      // 关键字 / 状态也放在前端过滤：这一页第一行要按分组统计在线离线，
      // 拿的是全量设备，筛选后再统计会跟左边分组的台数对不上
      const [res] = await Promise.all([
        api("/api/monitor/devices" + qs({ spark: 1 })),
        loadDeviceGroups(),
        loadServerGroups(),
        loadHubAlerts(),
      ]);
      if (applyDevices(res)) {
        S.devPending = 0;
        writeDeviceCache(res);
      } else {
        // 占位包别写进 localStorage：否则下次打开页面先闪一遍空列表
        scheduleDevicesRetry();
      }
    } catch (e) {
      flash(e.message);
    }
  }

  /**
   * 设备增 / 改之后先把这一条并进本地列表。
   *
   * 服务端那份带曲线的整包要重算几秒到十几秒，光靠 loadDevices() 会有一段
   * 「提示已添加、列表里却没有」的空窗，正是现场反馈的那个现象。接口本来就
   * 回传了这台设备，先用它把画面补上，等整包回来再整体覆盖。
   * 缺 spark 不影响渲染（CPU / 内存显示 --，第一次采集后就有了）。
   */
  function upsertLocalDevice(dev) {
    if (!dev || !dev.id) return;
    const id = String(dev.id);
    const list = (S.devices || []).slice();
    const idx = list.findIndex((x) => String(x.id) === id);
    const item = Object.assign({}, idx >= 0 ? list[idx] : {}, dev);
    if (idx >= 0) list[idx] = item;
    else list.push(item);
    S.devices = list;
    renderHub();
    renderHubList();
  }

  /** 删除成功后立刻从本地列表里摘掉（整包重算同样有延迟） */
  function dropLocalDevice(id) {
    const key = String(id);
    S.devices = (S.devices || []).filter((x) => String(x.id) !== key);
    renderHub();
    renderHubList();
  }

  /* ======================= 分组（两级 · 设备/服务器各一套） ======================= */

  /**
   * 分组下拉的选项 HTML：一级分组顶格，二级分组带缩进前缀。
   * options 用 /api/groups 返回的 options（扁平、带 level/path/total）。
   */
  function groupOptionsHtml(options, current, allText) {
    const head = "<option value=''>" + esc(allText || "全部分组") + "</option>";
    const body = (options || []).map((g) => {
      const cnt = Number(g.total || 0);
      const label = (Number(g.level) > 1 ? "　└ " : "") + g.name + (cnt ? "（" + cnt + "）" : "");
      return "<option value='" + esc(g.id) + "'" +
        (String(current || "") === String(g.id) ? " selected" : "") + ">" + esc(label) + "</option>";
    }).join("");
    return head + body;
  }

  /** 设备 / 服务器的分组：优先用后端算好的两级路径，退回分组名（两类用的是同名字段） */
  function hubGroupOf(item) {
    return String((item && (item.group_path || item.group_name)) || "").trim();
  }

  /** 按分组排序的比较键：先一级分组、再二级分组；未分组统一排在最后 */
  function groupSortKey(d) {
    if (!d || !Number(d.group_id || 0)) return [1, 0, "", 0, ""];
    return [0, Number(d.group_root_sort || 0), String(d.group_root || ""),
            Number(d.group_sort || 0), String(d.group_name || "")];
  }

  function compareKey(a, b) {
    const len = Math.max(a.length, b.length);
    for (let i = 0; i < len; i += 1) {
      const x = a[i] === undefined ? "" : a[i];
      const y = b[i] === undefined ? "" : b[i];
      if (typeof x === "number" && typeof y === "number") {
        if (x !== y) return x - y;
      } else {
        const r = String(x).localeCompare(String(y), "zh-Hans-CN");
        if (r) return r;
      }
    }
    return 0;
  }

  /** 合并表里的一行：{ kind: "device" | "server", item: 设备 / 服务器本身 } */
  function hubEntries() {
    const s = S.hubScope || { kind: "all", group: 0 };
    const kw = String(S.keyword || "").trim().toLowerCase();
    const st = String(S.statusFilter || "");
    const v = S.verFilter;
    const g = Number(s.group || 0);
    const out = [];
    const push = (kind, item) => {
      if (s.kind !== "all" && s.kind !== kind) return;      // 类别对不上
      // 选中一级分组时，它下面的二级分组里的设备一并显示
      if (g && String(item.group_id || 0) !== String(g) &&
          String(item.group_parent_id || 0) !== String(g)) return;
      if (st && String(item.status || "unknown") !== st) return;
      if (kind === "device" && v &&
          String(item.snmp_version || "2c").replace(/^v/i, "") !== v) return;
      if (kw && !hubHit(item, kind, kw)) return;
      out.push({ kind: kind, item: item });
    };
    (S.devices || []).forEach((d) => push("device", d));
    hubServerItems().forEach((x) => push("server", x));
    return sortHubEntries(out);
  }

  /** 关键字命中（前端过滤：两类各自能搜的字段，加分组名） */
  function hubHit(item, kind, kw) {
    const fields = kind === "device"
      ? [item.name, item.ip, item.vendor, item.model, item.serial, item.remark]
      : [item.name, item.ip, item.username, item.os_version, item.remark];
    return fields.concat([hubGroupOf(item)])
      .some((x) => String(x === null || x === undefined ? "" : x).toLowerCase().indexOf(kw) >= 0);
  }

  /** 合并表排序：默认网络设备在前、服务器在后（各自保持后端顺序） */
  function sortHubEntries(list) {
    const mode = S.sort || "";
    if (!mode) return list;
    const byName = (a, b) => String(a.item.name || a.item.ip || "")
      .localeCompare(String(b.item.name || b.item.ip || ""), "zh-Hans-CN");
    const out = list.slice();
    if (mode === "type") {
      out.sort((a, b) => (a.kind === b.kind ? 0 : (a.kind === "device" ? -1 : 1)) || byName(a, b));
    } else if (mode === "group") {
      out.sort((a, b) => compareKey(groupSortKey(a.item), groupSortKey(b.item)) || byName(a, b));
    } else if (mode === "name") {
      out.sort(byName);
    } else if (mode === "status") {
      const rank = { online: 0, unknown: 1, offline: 2 };
      const at = (e) => (rank[e.item.status] === undefined ? 1 : rank[e.item.status]);
      out.sort((a, b) => at(a) - at(b) || byName(a, b));
    }
    return out;
  }

  /** 只取网络设备（导出 CSV 用）：过滤与排序口径跟合并表一致 */
  function devFiltered() {
    return hubEntries().filter((e) => e.kind === "device").map((e) => e.item);
  }

  async function loadDeviceGroups() {
    try {
      const res = await api("/api/groups" + qs({ kind: "device" }));
      S.groupOptions = res.options || [];
      S.hubGroups.device = S.groupOptions;
    } catch (e) {
      // 分组拿不到不影响设备列表，退化成「全部分组」
      S.groupOptions = [];
      S.hubGroups.device = [];
    }
  }

  async function loadServerGroups() {
    try {
      const res = await api("/api/groups" + qs({ kind: "server" }));
      S.hubGroups.server = res.options || [];
    } catch (e) {
      S.hubGroups.server = [];
    }
  }

  /* ======================= 设备列表合并页 =======================
     网络设备列表 + 服务器列表合成一页：
     第一行是设备总览（在线 / 离线 / 告警）和正在告警的消息条，
     左边一栏按分组选范围（网络设备与服务器各一套两级分组），
     右边按选中的类型显示对应那张表（网络设备表由本模块画，服务器表由 server.js 画）。 */

  /** 左边选中的分组 id：不是这个类型、或选的是「全部」（group 为 0）时返回空串（即不按分组过滤） */
  function hubGroupId(kind) {
    const s = S.hubScope || {};
    if (s.kind !== kind) return "";
    const g = Number(s.group || 0);
    return g ? String(g) : "";
  }

  /**
   * 新增设备时分组下拉的默认值。
   *
   * 左边既然选着「网络设备 > 某分组」，新加的这台就该落在这个分组里；默认留「未分组」
   * 会出现「加完在当前分组里找不到」的错觉（添加弹窗上的提示也写着「当前分组」）。
   * 选的是「全部设备」或分组已不存在时仍然留空。
   */
  function hubAddGroupValue() {
    const g = hubGroupId("device");
    if (!g) return "";
    return (S.groupOptions || []).some((x) => String(x.id) === g) ? g : "";
  }

  /** 设备是否落在某个分组里（选中一级分组时，它下面的二级分组也算） */
  function inHubGroup(item, kind) {
    const g = hubGroupId(kind);
    if (!g) return true;
    return String(item.group_id || 0) === g || String(item.group_parent_id || 0) === g;
  }

  /** 服务器那块的数据由 server.js 管，这里只按范围取用 */
  function hubServerItems() {
    const m = window.ServerMon;
    return m && typeof m.hubItems === "function" ? (m.hubItems() || []) : [];
  }

  /** 当前范围里某一类设备的清单（范围是「全部设备」时两类都算） */
  function hubScopeItems(kind) {
    const s = S.hubScope || { kind: "all", group: 0 };
    if (s.kind !== "all" && s.kind !== kind) return [];
    const src = kind === "device" ? (S.devices || []) : hubServerItems();
    return src.filter((it) => inHubGroup(it, kind));
  }

  /** 第一行：在线 / 离线 / 告警设备（按左边选的范围统计） */
  function renderHubStats() {
    const devs = hubScopeItems("device");
    const srvs = hubScopeItems("server");
    const all = devs.concat(srvs);
    const cnt = (k) => all.filter((it) => String(it.status || "unknown") === k).length;
    const alerts = all.filter((it) => Number(it.active_alerts || 0) > 0).length;
    setText("#hub-online", num(cnt("online"), 0));
    setText("#hub-offline", num(cnt("offline"), 0));
    setText("#hub-alerts", num(alerts, 0));
    /* 「在线 / 离线」两块牌子兼作状态筛选的开关，标一下当前生效的那块 */
    const sf = String(S.statusFilter || "");
    [["#hub-stat-online", "online"], ["#hub-stat-offline", "offline"]].forEach((pair) => {
      const el = $(pair[0]);
      if (!el) return;
      const on = sf === pair[1];
      el.classList.toggle("on", on);
      el.setAttribute("aria-pressed", on ? "true" : "false");
    });
    renderHubListCount();
  }

  /* 分组卡片里的几个小图标（不用 emoji，跟界面其它地方保持一致） */
  const HUB_GROUP_ICON = {
    all: "<svg class='gt-ico' viewBox='0 0 24 24' aria-hidden='true'>" +
      "<rect x='3.5' y='3.5' width='7' height='7' rx='1.8'/><rect x='13.5' y='3.5' width='7' height='7' rx='1.8'/>" +
      "<rect x='3.5' y='13.5' width='7' height='7' rx='1.8'/><rect x='13.5' y='13.5' width='7' height='7' rx='1.8'/></svg>",
    device: "<svg class='gt-ico' viewBox='0 0 24 24' aria-hidden='true'>" +
      "<rect x='2.5' y='6.5' width='19' height='11' rx='2'/>" +
      "<path d='M6 10.6h1.3M10.4 10.6h1.3M14.8 10.6h1.3M6 13.9h1.3M10.4 13.9h1.3M14.8 13.9h1.3'/></svg>",
    server: "<svg class='gt-ico' viewBox='0 0 24 24' aria-hidden='true'>" +
      "<rect x='3.5' y='4' width='17' height='7' rx='1.8'/><rect x='3.5' y='13' width='17' height='7' rx='1.8'/>" +
      "<path d='M7 7.5h.01M7 16.5h.01'/></svg>",
  };

  /** 左边一栏：全部设备 / 网络设备（带分组）/ 服务器（带分组） */
  function renderHubGroups() {
    const box = $("#hub-group-list");
    if (!box) return;
    const scope = S.hubScope || { kind: "all", group: 0 };
    const devCnt = (S.devices || []).length;
    const srvCnt = hubServerItems().length;
    const row = (kind, gid, name, count, lv2) => {
      const on = scope.kind === kind && String(scope.group) === String(gid);
      return "<a class='hub-group-item" + (lv2 ? " lv2" : "") + (on ? " active" : "") +
        "' data-act='hub-scope' data-kind='" + esc(kind) + "' data-group='" + esc(gid) + "'" +
        (on ? " aria-current='true'" : "") + " title='" + esc(name) + "'>" +
        "<span class='g-name'>" + esc(name) + "</span>" +
        "<span class='cnt'>" + esc(num(count, 0)) + "</span></a>";
    };
    const block = (kind, label, cnt) => {
      const opts = S.hubGroups[kind] || [];
      return "<div class='hub-group-type'>" + HUB_GROUP_ICON[kind] + esc(label) +
        "<button type='button' class='g-add' data-act='hub-group-pick' data-kind='" + esc(kind) +
        "' title='新建" + esc(label) + "分组'>+</button></div>" +
        row(kind, 0, "全部" + label, cnt, false) +
        opts.map((g) => row(kind, g.id, (Number(g.level) > 1 ? "└ " : "") + g.name,
          num(g.total, 0), Number(g.level) > 1)).join("");
    };
    box.innerHTML = row("all", 0, "全部设备", devCnt + srvCnt, false) +
      block("device", "网络设备", devCnt) +
      block("server", "服务器", srvCnt);
  }

  /** 正在告警：只列还没恢复、也没被确认掉的，确认或恢复后这条就消失 */
  async function loadHubAlerts() {
    try {
      // 这个接口的列表在 data 里（和告警记录页同一份数据）
      const res = await api("/api/monitor/alert-records" +
        qs({ status: "active", page: 1, page_size: 20 }));
      const d = res.data || {};
      S.hubAlerts = (d.items || []).filter((r) => !r.acked);
    } catch (e) {
      S.hubAlerts = [];
    }
    renderHubAlerts();
  }

  function renderHubAlerts() {
    const box = $("#hub-alert-list");
    if (!box) return;
    const list = S.hubAlerts || [];
    setText("#hub-alert-sum", list.length ? list.length + " 条未处理" : "");
    if (!list.length) {
      // 空的时候也给点颜色，别让右边空一块（之前是一行灰字）
      box.innerHTML = "<div class='hub-alert-empty'>" +
        "<svg viewBox='0 0 24 24' aria-hidden='true'><circle cx='12' cy='12' r='9'/><path d='M8.2 12.3l2.6 2.6 5-5.4'/></svg>" +
        "<span>当前没有正在告警的设备</span>" +
        "<span class='ae-sub small'>已确认或已恢复的不再显示</span></div>";
      return;
    }
    const lvClass = (lv) => {
      const t = String(lv || "");
      if (t.indexOf("严重") >= 0 || t.indexOf("紧急") >= 0) return "lv-urgent";
      if (t.indexOf("警告") >= 0) return "lv-warn";
      return "lv-info";
    };
    box.innerHTML = list.map((r) => {
      const text = String(r.content || r.rule_name || "");
      return "<div class='hub-alert-item " + lvClass(r.level) + "'>" +
        levelBadge(r.level) +
        "<span class='ha-kind'>" + (r.device_kind === "server" ? "服务器" : "设备") + "</span>" +
        "<span class='ha-dev'>" + esc(r.device_name || "--") + "</span>" +
        "<span class='ha-text' title='" + esc(text) + "'>" + esc(text) + "</span>" +
        "<span class='ha-time small'>" + esc(ago(r.ts)) + "</span>" +
        "<button class='btn btn-sm' data-act='hub-alert-ack' data-id='" + esc(r.id) + "'>确认</button>" +
      "</div>";
    }).join("");
  }

  /**
   * 设备列表要「卡片铺满页面」：页面高度 = 视口 - 顶部（顶栏 + 页面偏移）- 主区底部留白。
   * 顶部这一段随窗口宽度会变（顶栏会换行），所以量出来写成 --hub-offset，CSS 里用它算高度。
   */
  function syncHubFill() {
    const page = $("#page-dev-list");
    const main = document.querySelector(".main");
    if (!page || !main) return;
    if (!page.offsetHeight && !page.getBoundingClientRect().height) return;  // 页面藏着的时候量不准
    const top = page.getBoundingClientRect().top;
    const padB = parseFloat(getComputedStyle(main).paddingBottom) || 0;
    const px = Math.max(0, Math.round(top + padB));
    if (px) document.documentElement.style.setProperty("--hub-offset", px + "px");
  }

  function renderHub() {
    syncHubFill();
    renderHubStats();
    renderHubGroups();
    renderHubAlerts();
    renderHubList();
  }

  /** 这一类当前要不要显示（左边选的是它、或是「全部设备」）→ 决定合并表里放不放它的行 */
  function hubVisible(kind) {
    const s = S.hubScope || { kind: "all", group: 0 };
    return s.kind === "all" || s.kind === kind;
  }

  /** 类别 / 分组变了：重画合并表（筛选条上的类别、计数都跟着走） */
  function applyHubScope() {
    renderHubList();
  }

  /** 左边点了某个分组（或某一类）：切换右边那张表（合并表）的类别与分组过滤 */
  function setHubScope(kind, gid) {
    S.hubScope = {
      kind: kind === "device" || kind === "server" ? kind : "all",
      group: Number(gid) || 0,
    };
    S.devPage = 1;
    applyHubScope();
    renderHubStats();
    renderHubGroups();
  }

  /** 分组改动后重拉两类分组，并校正当前选中的范围 */
  async function reloadHubGroups() {
    await Promise.all([loadDeviceGroups(), loadServerGroups()]);
    const s = S.hubScope || { kind: "all", group: 0 };
    if (s.kind !== "all" && !(S.hubGroups[s.kind] || [])
      .some((g) => String(g.id) === String(s.group))) {
      S.hubScope = { kind: s.kind, group: 0 };
    }
    applyHubScope();
    renderHubGroups();
    renderHubStats();
  }

  /** 管理分组（含新建）：先问管的是网络设备的分组还是服务器的分组 */
  function openHubGroupPicker() {
    openModal(modalShell({
      title: "管理分组",
      sub: "网络设备与服务器的分组各自独立（都是两级），先选要管理哪一类",
      body: "<div class='hub-pick'>" +
        "<button data-act='hub-group-pick' data-kind='device'>" +
          "<div class='pk-title'>网络设备分组</div>" +
          "<div class='pk-sub'>交换机 / 路由器 / 防火墙等 SNMP 设备</div></button>" +
        "<button data-act='hub-group-pick' data-kind='server'>" +
          "<div class='pk-title'>服务器分组</div>" +
          "<div class='pk-sub'>用 SSH 采集 CPU / 内存的服务器</div></button>" +
        "</div>",
      foot: "<button class='btn' data-act='modal-close'>取消</button>",
    }), true);
  }

  /** 添加设备：先问新增的是网络设备还是服务器，再走各自原来的表单 */
  function openHubAddPicker() {
    const s = S.hubScope || { kind: "all" };
    const cur = (k) => (s.kind === k ? "<span class='muted small'>（当前分组）</span>" : "");
    openModal(modalShell({
      title: "添加设备",
      sub: "两类设备接入方式不同：网络设备走 SNMP，服务器走 SSH，先选要新增哪一类",
      body: "<div class='hub-pick'>" +
        "<button data-act='hub-add-pick' data-kind='device'>" +
          "<div class='pk-title'>网络设备 " + cur("device") + "</div>" +
          "<div class='pk-sub'>填管理地址与 SNMP 参数，按 OID 采集指标</div></button>" +
        "<button data-act='hub-add-pick' data-kind='server'>" +
          "<div class='pk-title'>服务器 " + cur("server") + "</div>" +
          "<div class='pk-sub'>填 SSH 地址与账号，自动下发脚本采集 CPU / 内存</div></button>" +
        "</div>",
      foot: "<button class='btn' data-act='modal-close'>取消</button>",
    }), true);
  }

  /** 确认一条告警：确认后它就从「正在告警」里消失 */
  async function ackHubAlert(id) {
    if (!id) return;
    try {
      await api("/api/monitor/alert-records/ack", { method: "POST", body: { ids: [Number(id)] } });
      await loadHubAlerts();
      renderHubStats();
    } catch (e) {
      flash(e.message);
    }
  }

  /* ---------------- 分组管理弹窗（设备 / 服务器共用一套界面） ---------------- */

  let grpCtx = null;

  async function openGroupManager(kind, opt) {
    const o = opt || {};
    const isServer = kind === "server";
    grpCtx = {
      kind: isServer ? "server" : "device",
      title: o.title || (isServer ? "服务器分组管理" : "网络设备分组管理"),
      itemWord: o.itemWord || (isServer ? "服务器" : "设备"),
      groupId: 0, options: [], items: [], keyword: "",
      renaming: 0, addingChild: 0, changed: false, onChanged: o.onChanged,
    };
    openModal(modalShell({
      title: grpCtx.title,
      sub: "两级分组：一级分组下可以再建二级分组；右侧勾选即可把" + grpCtx.itemWord + "加进分组或移出",
      body: "<div class='grp-wrap'>" +
        "<div class='grp-left'>" +
          "<div class='grp-new'>" +
            "<input class='var-input' id='grp-new-name' placeholder='新的一级分组名称'>" +
            "<button class='btn sm primary' data-act='grp-create'>+ 新建分组</button>" +
          "</div>" +
          "<div class='block-hint' id='grp-msg'></div>" +
          "<div class='grp-tree' id='grp-tree'></div>" +
        "</div>" +
        "<div class='grp-right'>" +
          "<div class='grp-right-head'>" +
            "<span id='grp-right-title' class='grp-right-title'>未选择分组</span>" +
            "<input class='var-input' id='grp-keyword' placeholder='筛选" + esc(grpCtx.itemWord) + "'>" +
          "</div>" +
          "<div class='grp-members' id='grp-members'></div>" +
        "</div>" +
      "</div>",
      foot: "<button class='btn' data-act='modal-close'>关闭</button>" +
        "<button class='btn primary' data-act='grp-apply'>保存成员调整</button>",
    }), true);
    renderGroupManager();
    await reloadGroupManager();
  }

  async function reloadGroupManager() {
    const ctx = grpCtx;
    if (!ctx) return;
    try {
      const [res, items] = await Promise.all([
        api("/api/groups" + qs({ kind: ctx.kind })),
        loadGroupItems(ctx.kind),
      ]);
      if (grpCtx !== ctx) return;
      ctx.options = res.options || [];
      ctx.items = items;
    } catch (e) {
      if (grpCtx === ctx) grpMsg(e.message, true);
      return;
    }
    if (!ctx.options.some((g) => String(g.id) === String(ctx.groupId))) ctx.groupId = 0;
    renderGroupManager();
  }

  /** 分组成员的候选清单：设备用 /api/monitor/devices，服务器用 /api/servers */
  async function loadGroupItems(kind) {
    const path = kind === "server" ? "/api/servers" : "/api/monitor/devices";
    const res = await api(path);
    return (res.items || []).map((it) => ({
      id: Number(it.id),
      name: String(it.name || it.ip || ""),
      sub: String(it.ip || ""),
      group_id: Number(it.group_id || 0),
    }));
  }

  function grpMsg(text, bad) {
    const box = $("#grp-msg");
    if (!box) return;
    box.textContent = text || "";
    box.style.color = bad ? "#e11d48" : "#16a34a";
  }

  function grpSelected() {
    const ctx = grpCtx;
    if (!ctx) return null;
    return (ctx.options || []).filter((g) => String(g.id) === String(ctx.groupId))[0] || null;
  }

  function renderGroupManager() {
    const ctx = grpCtx;
    const tree = $("#grp-tree");
    if (!ctx || !tree) return;
    const options = ctx.options || [];
    tree.innerHTML = options.length ? options.map((g) => {
      const lv2 = Number(g.level) > 1;
      const active = String(ctx.groupId) === String(g.id);
      if (ctx.renaming === g.id) {
        return "<div class='grp-row" + (lv2 ? " lv2" : "") + "'>" +
          "<input class='var-input' id='grp-rename-input' value='" + esc(g.name) + "'>" +
          "<button class='btn sm primary' data-act='grp-rename-save' data-id='" + esc(g.id) + "'>保存</button>" +
          "<button class='btn sm' data-act='grp-rename-cancel'>取消</button></div>";
      }
      if (ctx.addingChild === g.id) {
        return "<div class='grp-row" + (lv2 ? " lv2" : "") + "'>" +
          "<span class='grp-name'>" + esc(g.name) + "</span>" +
          "<input class='var-input' id='grp-child-input' placeholder='二级分组名称'>" +
          "<button class='btn sm primary' data-act='grp-child-save' data-id='" + esc(g.id) + "'>建子分组</button>" +
          "<button class='btn sm' data-act='grp-child-cancel'>取消</button></div>";
      }
      return "<div class='grp-row" + (lv2 ? " lv2" : "") + (active ? " active" : "") + "'>" +
        "<button class='grp-name' data-act='grp-select' data-id='" + esc(g.id) + "'>" +
          esc(g.name) + "</button>" +
        "<span class='grp-count muted small'>" + esc(num(g.total, 0)) + " 台</span>" +
        "<span class='grp-tools'>" +
          (lv2 ? "" : "<button class='btn sm' data-act='grp-add-child' data-id='" + esc(g.id) + "'>+ 子分组</button>") +
          "<button class='btn sm' data-act='grp-rename' data-id='" + esc(g.id) + "'>改名</button>" +
          "<button class='btn sm danger' data-act='grp-del' data-id='" + esc(g.id) + "'>删除</button>" +
        "</span></div>";
    }).join("") : "<div class='grp-empty muted small'>还没有分组，先在上面新建一个一级分组</div>";

    const kwEl = $("#grp-keyword");
    if (kwEl) {
      kwEl.value = ctx.keyword || "";
      if (!kwEl.dataset.bound) {
        kwEl.dataset.bound = "1";
        kwEl.addEventListener("input", () => {
          if (!grpCtx) return;
          grpCtx.keyword = kwEl.value.trim();
          renderGroupMembers();
        });
      }
    }
    renderGroupMembers();
  }

  function renderGroupMembers() {
    const ctx = grpCtx;
    const box = $("#grp-members");
    if (!ctx || !box) return;
    const title = $("#grp-right-title");
    const group = grpSelected();
    if (!group) {
      if (title) title.textContent = "未选择分组";
      box.innerHTML = "<div class='grp-empty muted small'>先在左侧点一个分组，再勾选" +
        esc(ctx.itemWord) + "把它加进去或移出来。</div>";
      return;
    }
    if (title) title.textContent = "「" + group.path + "」的" + ctx.itemWord;
    const kw = String(ctx.keyword || "").toLowerCase();
    const inside = [];
    const outside = [];
    (ctx.items || []).forEach((it) => {
      if (kw && (it.name + " " + it.sub).toLowerCase().indexOf(kw) < 0) return;
      (String(it.group_id) === String(group.id) ? inside : outside).push(it);
    });
    const row = (it) => "<label class='grp-ck'><input type='checkbox' value='" + esc(it.id) + "'" +
      (String(it.group_id) === String(group.id) ? " checked" : "") + ">" +
      "<span class='grp-ck-name'>" + esc(it.name) + "</span>" +
      "<span class='grp-ck-sub mono muted'>" + esc(it.sub) + "</span></label>";
    const parts = [];
    if (inside.length) {
      parts.push("<div class='grp-sec'>已在本分组（" + inside.length + "）</div>" +
        inside.map(row).join(""));
    }
    if (outside.length) {
      parts.push("<div class='grp-sec'>未加入（" + outside.length + "）</div>" +
        outside.map(row).join(""));
    }
    box.innerHTML = parts.join("") ||
      "<div class='grp-empty muted small'>没有符合条件的" + esc(ctx.itemWord) + "</div>";
  }

  async function grpCall(path, opt, okText) {
    const ctx = grpCtx;
    if (!ctx) return false;
    try {
      await api(path, opt);
    } catch (e) {
      grpMsg(e.message, true);
      return false;
    }
    ctx.changed = true;
    if (okText) grpMsg(okText);
    if (typeof ctx.onChanged === "function") ctx.onChanged();
    return true;
  }

  async function grpCreate(parentId) {
    const ctx = grpCtx;
    if (!ctx) return;
    // 建二级分组时名字在行内输入框里，不能去读上面那个一级分组的输入框
    const parent = Number(parentId) || 0;
    const input = $(parent ? "#grp-child-input" : "#grp-new-name");
    const name = String((input || {}).value || "").trim();
    if (!name) {
      grpMsg(parent ? "请先填二级分组名称" : "请先填分组名称", true);
      return;
    }
    const ok = await grpCall("/api/groups", {
      method: "POST", body: { kind: ctx.kind, name: name, parent_id: parent },
    }, parent ? "已新建二级分组「" + name + "」" : "已新建分组「" + name + "」");
    if (!ok) return;
    if (!parent) input.value = "";
    ctx.addingChild = 0;
    await reloadGroupManager();
  }

  async function grpRenameSave(id) {
    const ctx = grpCtx;
    if (!ctx) return;
    const name = String(($("#grp-rename-input") || {}).value || "").trim();
    if (!name) {
      grpMsg("分组名称不能为空", true);
      return;
    }
    const ok = await grpCall("/api/groups/" + id, { method: "PUT", body: { name: name } },
      "已改名为「" + name + "」");
    if (!ok) return;
    ctx.renaming = 0;
    await reloadGroupManager();
  }

  async function grpDelete(id) {
    const ctx = grpCtx;
    if (!ctx) return;
    const group = (ctx.options || []).filter((g) => String(g.id) === String(id))[0] || {};
    const children = (ctx.options || []).filter((g) => String(g.parent_id) === String(id)).length;
    const ok = await confirmModal({
      title: "删除分组",
      text: "确定删除分组「" + esc(group.path || group.name || "") + "」？",
      note: (children ? "它下面的 " + children + " 个子分组会一起删除；" : "") +
        "组内的 " + esc(num(group.total, 0)) + " 台" + esc(ctx.itemWord) +
        "会退回「未分组」，" + esc(ctx.itemWord) + "本身不会被删除。",
      okText: "删除",
    });
    if (!ok) return;
    if (!await grpCall("/api/groups/" + id, { method: "DELETE" }, "分组已删除")) return;
    ctx.groupId = 0;
    await reloadGroupManager();
  }

  async function grpApplyMembers() {
    const ctx = grpCtx;
    const group = grpSelected();
    if (!ctx || !group) {
      grpMsg("请先在左侧选一个分组", true);
      return;
    }
    const before = {};
    (ctx.items || []).forEach((it) => { before[it.id] = Number(it.group_id || 0); });
    const add = [];
    const remove = [];
    $$("#grp-members input[type=checkbox]").forEach((ck) => {
      const id = Number(ck.value);
      const wasIn = String(before[id] || 0) === String(group.id);
      if (ck.checked && !wasIn) add.push(id);
      if (!ck.checked && wasIn) remove.push(id);
    });
    if (!add.length && !remove.length) {
      grpMsg("成员没有变化");
      return;
    }
    if (add.length && !await grpCall("/api/groups/" + group.id + "/members",
      { method: "POST", body: { ids: add, action: "add" } })) return;
    if (remove.length && !await grpCall("/api/groups/" + group.id + "/members",
      { method: "POST", body: { ids: remove, action: "remove" } })) return;
    grpMsg("已更新「" + group.path + "」：" +
      (add.length ? "加入 " + add.length + " 台" : "") +
      (add.length && remove.length ? "，" : "") +
      (remove.length ? "移出 " + remove.length + " 台" : ""));
    await reloadGroupManager();
  }

  /* -------- 合并表（设备列表）共用的几个单元格：两类设备口径一致 -------- */

  /** 类型标签：网络设备 / 服务器（同一张表里靠它区分；告警记录那边的 kindBadge 是另一套，别混用） */
  function hubKindBadge(kind) {
    return kind === "server"
      ? "<span class='badge hub-kind srv'>服务器</span>"
      : "<span class='badge hub-kind'>网络设备</span>";
  }

  /** 分组单元格：两级分组的路径，没分组显示 -- */
  function groupBadge(item) {
    const g = hubGroupOf(item);
    return g ? "<span class='badge group'>" + esc(g) + "</span>" : "<span class='muted'>--</span>";
  }

  /** 最近采集：挂在状态格下面的一行相对时间，悬停看绝对时间；没采过就不显示 */
  function agoLine(item) {
    if (!item || !item.last_ts) return "";
    return "<div class='dev-sub' title='" + esc(fmtTs(item.last_ts)) + "'>" +
      esc(ago(item.last_ts)) + "</div>";
  }

  /**
   * 设备的 CPU / 内存利用率指标：变量名是用户自己起的（cpu、mem_used…），
   * 所以先认常见变量名，再按变量名 / 指标名里的关键字认，最后才认指标名；
   * 同分时优先单位含 % 的那条（利用率），避免挑到「内存大小 GB」这类指标。
   */
  function devUtilSpark(d, want) {
    const spark = (d && d.spark) || {};
    const keys = Object.keys(spark);
    if (!keys.length) return null;
    const exact = want === "cpu"
      ? ["cpu", "cpu_used", "cpu_usage", "cpu_util", "cpu_rate", "cpu_usage_rate"]
      : ["mem", "mem_used", "mem_usage", "mem_util", "mem_rate", "memory", "mem_usage_rate"];
    const words = want === "cpu" ? ["cpu", "处理器"] : ["mem", "memory", "内存"];
    const isPct = (it) => String((it && it.unit) || "").indexOf("%") >= 0;
    const hasWord = (text, list) => list.some((w) => text.indexOf(w) >= 0);
    let best = null;
    keys.forEach((k) => {
      const it = spark[k] || {};
      const varName = String(it.var_name || k).trim().toLowerCase();
      const name = String(it.name || "").trim().toLowerCase();
      let score = 0;
      if (exact.indexOf(varName) >= 0) score = isPct(it) ? 100 : 90;
      else if (hasWord(varName, words)) score = isPct(it) ? 80 : 70;
      else if (hasWord(name, words)) score = isPct(it) ? 60 : 50;
      if (score && (!best || score > best.score)) best = { score: score, it: it };
    });
    return best ? best.it : null;
  }

  /** 设备的 CPU / 内存利用率单元格：有曲线画曲线，没采到数退回纯数值，没这个指标显示 -- */
  function devUtilCell(d, want) {
    const it = devUtilSpark(d, want);
    if (!it) return "<span class='muted'>--</span>";
    if (!(it.values || []).length) {
      const v = it.last;
      if (v === null || v === undefined || v === "") return "<span class='muted'>--</span>";
      return "<span class='mono'>" + esc(fmtVal(v)) +
        " <span class='muted small'>" + esc(it.unit || "") + "</span></span>";
    }
    return metricCell(it, { extra: "day", w: 132, h: 26 });
  }

  function renderHubPager(total) {
    const box = $("#hub-pager");
    if (!box) return;
    const pages = Math.max(1, Math.ceil(total / S.devPageSize));
    if (total <= S.devPageSize) { box.innerHTML = ""; return; }
    box.innerHTML =
      "<button class='btn sm' data-act='hub-page' data-page='" + (S.devPage - 1) + "'" +
        (S.devPage <= 1 ? " disabled" : "") + ">上一页</button>" +
      "<span class='muted small' style='margin:0 10px'>第 " + S.devPage + " / " + pages +
        " 页 · 每页 " + S.devPageSize + " 台</span>" +
      "<button class='btn sm' data-act='hub-page' data-page='" + (S.devPage + 1) + "'" +
        (S.devPage >= pages ? " disabled" : "") + ">下一页</button>";
  }

  /** 筛选条：把当前状态回写到各控件（正在输入的不动，免得顶掉光标） */
  function syncHubFilters() {
    const kw = $("#hub-keyword");
    if (kw && kw.value !== S.keyword && document.activeElement !== kw) kw.value = S.keyword;
    const kd = $("#hub-kind-filter");
    const kind = (S.hubScope || {}).kind || "all";
    if (kd && kd.value !== kind) kd.value = kind;
    const sf = $("#hub-status-filter");
    if (sf && sf.value !== S.statusFilter) sf.value = S.statusFilter;
    const vf = $("#hub-ver-filter");
    if (vf && vf.value !== S.verFilter) vf.value = S.verFilter;
    const so = $("#hub-sort");
    if (so && so.value !== S.sort) so.value = S.sort;
  }

  /** 有没有在筛（左边选了分组也算） */
  function hubFiltersOn() {
    const s = S.hubScope || {};
    return !!(S.keyword || S.statusFilter || S.verFilter || S.sort || Number(s.group || 0));
  }

  /** 卡片表头上的计数：按当前筛选结果算（网络设备与服务器合起来一份） */
  function renderHubListCount(list) {
    const all = list || hubEntries();
    const devs = all.filter((e) => e.kind === "device").length;
    setText("#hub-list-count", "共 " + all.length + " 台" +
      (devs && all.length - devs
        ? "（网络设备 " + devs + " · 服务器 " + (all.length - devs) + "）" : "") +
      (hubFiltersOn() ? " · 已筛选" : ""));
  }

  /* ---------------- 设备列表的表头与列 ---------------- */

  /* 三种分组视图的列：全部设备 / 全部网络设备是基础列，全部服务器在内存后面多一列磁盘 */
  const HUB_BASE_COLS = ["name", "group", "ip", "status", "uptime", "cpu", "mem"];
  const HUB_COL_LABELS = {
    name: "设备名", group: "分组", ip: "IP 地址", status: "在线状态",
    uptime: "运行时长", cpu: "CPU 利用率", mem: "内存利用率",
    disks: "磁盘利用率", actions: "操作",
  };
  const HUB_TH_CLASS = {
    ip: " class='hub-ip'", cpu: " class='hub-metric'", mem: " class='hub-metric'",
    actions: " class='num'",
  };
  const HUB_TD_CLASS = {
    group: " class='small'", ip: " class='mono small'",
    uptime: " class='mono small'", actions: " class='metric-actions'",
  };

  /* 网络设备视图的表头可以自己定（勾选 + 拖动排序），存在本机浏览器里 */
  const HUB_HEAD_KEY = "monitor.hub.header.cols";
  const HUB_CUSTOM_COLS = HUB_BASE_COLS.concat(["actions"]);

  /*
   * 自定义表头里除固定列之外，还可以挂设备自己的监控指标（模板里配了哪些就能选哪些）。
   * 指标列的 key 用 m:<指标名称>，取数走设备接口带回来的 spark（按指标名称匹配），
   * 这样换个设备、换个模板都不用在本地存 OID。
   */
  const HUB_METRIC_PREFIX = "m:";
  const isHubMetricCol = (key) => String(key || "").indexOf(HUB_METRIC_PREFIX) === 0;
  const hubMetricName = (key) => String(key || "").slice(HUB_METRIC_PREFIX.length);
  /** 列标题：固定列查表，指标列直接用指标名 */
  const hubColLabel = (key) => (isHubMetricCol(key)
    ? hubMetricName(key) : (HUB_COL_LABELS[key] || key));
  /** 表头 / 单元格的 class：指标列和 CPU、内存一样走 hub-metric，列宽保持一致 */
  const hubColThClass = (key) => (isHubMetricCol(key)
    ? " class='hub-metric'" : (HUB_TH_CLASS[key] || ""));
  const hubColTdClass = (key) => (isHubMetricCol(key)
    ? " class='hub-metric'" : (HUB_TD_CLASS[key] || ""));

  /** 自定义过的列；没存过、或存坏了，就退回默认的全列 */
  function readHubHeadCols() {
    try {
      const raw = window.localStorage.getItem(HUB_HEAD_KEY);
      const arr = raw ? JSON.parse(raw) : null;
      if (Array.isArray(arr)) {
        // 固定的那几列 + 自己挑出来的指标列（m:<指标名称>）
        const list = arr.filter((k) => HUB_CUSTOM_COLS.indexOf(k) >= 0 || isHubMetricCol(k));
        // 第一列固定是设备名：表格总得有个主角
        if (list.indexOf("name") < 0) list.unshift("name");
        if (list.length > 1) return list;
      }
    } catch (e) { /* 忽略 */ }
    return HUB_CUSTOM_COLS.slice();
  }

  function writeHubHeadCols(cols) {
    try { window.localStorage.setItem(HUB_HEAD_KEY, JSON.stringify(cols)); } catch (e) { /* 忽略 */ }
  }

  /** 当前分组视图要显示的列 */
  function hubCols() {
    const kind = (S.hubScope || {}).kind || "all";
    if (kind === "server") return HUB_BASE_COLS.concat(["disks", "actions"]);
    if (kind === "device") return readHubHeadCols();
    return HUB_BASE_COLS.concat(["actions"]);
  }

  /** 表头跟着视图走；「自定义表头」按钮只在网络设备视图下露出来 */
  function renderHubHead() {
    const head = $("#hub-list-head");
    if (head) {
      head.innerHTML = "<tr>" + hubCols()
        .map((key) => "<th" + hubColThClass(key) + ">" +
          esc(hubColLabel(key)) + "</th>")
        .join("") + "</tr>";
    }
    const btn = $("#hub-head-custom");
    if (btn) btn.classList.toggle("hidden", ((S.hubScope || {}).kind || "all") !== "device");
  }

  /** 字节文本：磁盘容量用，GB / TB */
  function bytesText(v) {
    const n = Number(v) || 0;
    if (n <= 0) return "--";
    const gb = n / 1024 / 1024 / 1024;
    if (gb >= 1024) return (gb / 1024).toFixed(2) + " TB";
    if (gb >= 1) return gb.toFixed(1) + " GB";
    return (n / 1024 / 1024).toFixed(0) + " MB";
  }

  /** 利用率配色：<70 绿、<90 黄、其余红 */
  function diskTone(percent) {
    if (!isFinite(Number(percent))) return "";
    if (Number(percent) >= 90) return "bad";
    if (Number(percent) >= 70) return "warn";
    return "ok";
  }

  /** 磁盘单元格：有几个盘就显示几行，每行「C: 62.3%」+ 小字「已用 xx / 共 xx」 */
  function disksCell(item) {
    const disks = (item && item.disks) || [];
    if (!disks.length) return "<span class='muted'>--</span>";
    return disks
      .map((one) => {
        const percent = Number(one.percent);
        const text = isFinite(percent) ? percent.toFixed(1) + "%" : "--";
        const tone = diskTone(percent);
        const detail = Number(one.total)
          ? "已用 " + bytesText(one.used) + " / 共 " + bytesText(one.total)
          : "";
        return "<div class='disk-line'>" +
          "<span class='mono'>" + esc(one.name || "-") + "</span>" +
          "<b class='disk-pct" + (tone ? " is-" + tone : "") + "'>" + esc(text) + "</b>" +
          (detail ? "<div class='muted small'>" + esc(detail) + "</div>" : "") +
          "</div>";
      })
      .join("");
  }

  /** 已运行时长：网络设备是 SNMP sysUpTime（秒） */
  function uptimeText(seconds) {
    const secs = Number(seconds) || 0;
    if (secs <= 0) return "<span class='muted'>--</span>";
    return "<span class='dur-cell mono'>" + esc(fmtTicks(secs)) + "</span>";
  }

  /** 网络设备行的各个单元格（列由 hubCols() 决定，这里只负责取数） */
  function devCells(d) {
    const sub = [d.vendor, d.model].filter(Boolean).join(" ");
    return {
      name: "<div class='dev-name'>" + esc(d.name || d.ip) + " " + hubKindBadge("device") + "</div>" +
        (sub ? "<div class='dev-sub' title='" + esc(sub) + "'>" + esc(sub) + "</div>" : ""),
      group: groupBadge(d),
      ip: esc(d.ip),
      status: (d.enabled ? "" : "<span class='badge off'>已停用</span> ") +
        statusBadge(d.status, d.active_alerts) + agoLine(d),
      uptime: uptimeText(d.uptime),
      cpu: devUtilCell(d, "cpu"),
      mem: devUtilCell(d, "mem"),
      actions:
        "<button class='btn sm' data-act='detail' data-id='" + esc(d.id) + "'>详情</button> " +
        "<button class='btn sm' data-act='edit' data-id='" + esc(d.id) + "'>编辑</button> " +
        "<button class='btn sm' data-act='poll' data-id='" + esc(d.id) + "'>采集</button> " +
        "<button class='btn sm danger' data-act='del' data-id='" + esc(d.id) + "'>删除</button>",
    };
  }

  /** 服务器行的单元格由 server.js 提供（两边列名一致） */
  function srvCells(s) {
    const m = window.ServerMon;
    return m && typeof m.hubCells === "function" ? m.hubCells(s) : {};
  }

  /** 指标列的单元格：按指标名称在 spark 里取最新值 / 迷你曲线，没这个指标就显示 -- */
  function metricColCell(item, key) {
    if (!isHubMetricCol(key)) return "";
    const it = sparkByName(item, hubMetricName(key));
    return it ? metricCell(it, { extra: "day", w: 132, h: 26 }) : "<span class='muted'>--</span>";
  }

  /** 一行 = 按当前列顺序拼 <td>；表头是动态的，行也必须跟着走 */
  function hubRow(item, kind) {
    const cells = kind === "server" ? srvCells(item) : devCells(item);
    return "<tr" + rowClass(item) + ">" + hubCols()
      .map((key) => "<td" + hubColTdClass(key) + ">" +
        (cells[key] || metricColCell(item, key)) + "</td>")
      .join("") + "</tr>";
  }

  /** 合并表：网络设备与服务器同一张表、同一套筛选与分页（每页 20 行） */
  function renderHubList() {
    const body = $("#hub-list-body");
    if (!body) return;
    const all = hubEntries();
    syncHubFilters();
    renderHubListCount(all);
    renderHubHead();

    const pages = Math.max(1, Math.ceil(all.length / S.devPageSize));
    if (S.devPage > pages) S.devPage = pages;
    if (S.devPage < 1) S.devPage = 1;
    const start = (S.devPage - 1) * S.devPageSize;
    const rows = all.slice(start, start + S.devPageSize);

    if (!rows.length) {
      body.innerHTML = "<tr><td colspan='" + hubCols().length +
        "' class='hub-empty-cell'><span class='hub-empty'>" +
        "<svg viewBox='0 0 24 24' aria-hidden='true'><circle cx='11' cy='11' r='7'/><path d='M16.5 16.5L21 21'/></svg>" +
        (hubFiltersOn() ? "没有符合条件的设备 / 服务器，换个条件试试"
          : "这里还没有设备，点右上角「+ 添加设备」开始") + "</span></td></tr>";
      renderHubPager(0);
      return;
    }
    body.innerHTML = rows.map((e) => hubRow(e.item, e.kind)).join("");
    renderHubPager(all.length);
  }

  function stamp() {
    const d = new Date();
    return String(d.getFullYear()) + pad2(d.getMonth() + 1) + pad2(d.getDate()) + "_" +
      pad2(d.getHours()) + pad2(d.getMinutes()) + pad2(d.getSeconds());
  }

  function downloadBlob(text, filename, mime) {
    const blob = new Blob([text], { type: mime || "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }

  function csvCell(v) {
    const s = v === null || v === undefined ? "" : String(v);
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  function exportDevices() {
    const all = devFiltered();
    if (!all.length) { flash("没有可导出的设备"); return; }
    const head = ["设备名称", "管理地址", "端口", "SNMP版本", "厂商", "型号", "序列号",
      "分组", "状态", "已启用", "指标数", "活动告警", "最近采集", "备注"];
    const lines = [head.join(",")];
    all.forEach((d) => {
      lines.push([
        csvCell(d.name || ""), csvCell(d.ip || ""), csvCell(num(d.port, 161)),
        csvCell("v" + String(d.snmp_version || "2c").replace(/^v/i, "")),
        csvCell(d.vendor || ""), csvCell(d.model || ""), csvCell(d.serial_no || ""),
        csvCell(devGroupOf(d)),
        csvCell(d.status === "offline" ? "离线" : (Number(d.active_alerts) > 0 ? "告警中" : (ST_TEXT[d.status] || "未知"))),
        csvCell(d.enabled ? "是" : "否"),
        csvCell((d.metrics || []).length), csvCell(num(d.active_alerts, 0)),
        csvCell(d.last_ts ? fmtTs(d.last_ts) : ""), csvCell(d.remark || ""),
      ].join(","));
    });
    downloadBlob("\ufeff" + lines.join("\r\n"), "devices_" + stamp() + ".csv");
    flash("已导出 " + all.length + " 台设备", "ok");
  }

  /* ======================= 设备详情 ======================= */

  function goDetail() {
    // 「设备详情」现在是侧边栏里独立的选项卡，不再借用「网络设备列表」的高亮；
    // 一页里放着两个面板，点设备的详情就把面板切到网络设备这块
    showDetailPane("device");
    if (window.AppGo) window.AppGo("dev-detail");
  }

  async function openDetail(id) {
    flash("");
    try {
      const res = await api("/api/monitor/devices/" + id);
      S.detail = res.device;
      const ms = S.detail.metrics || [];
      S.seriesMetric = ms.length ? String(ms[0].id) : "";
      S.seriesHours = 1;
      goDetail();
    } catch (e) {
      flash(e.message);
    }
  }

  function authText(d) {
    const ver = String(d.snmp_version || "2c");
    if (ver === "3") {
      const parts = ["用户 " + esc(d.username || "--"),
        "认证 " + esc(d.auth_algo || "--") + (d.auth_key_set ? "（已设置）" : "（未设置）")];
      if (d.priv_algo) parts.push("加密 " + esc(d.priv_algo) + (d.priv_key_set ? "（已设置）" : "（未设置）"));
      parts.push("级别 " + esc(d.sec_level || "--"));
      return parts.join(" · ");
    }
    return "团体名 <span class='mono'>" + esc(d.community || "--") + "</span>";
  }

  function renderDetail() {
    const d = S.detail;
    setText("#detail-title", d ? (d.name || d.ip) : "设备详情");
    const badge = $("#detail-status");
    if (badge && d) {
      badge.className = "badge " + (d.active_alerts ? "warn" : (ST_BADGE[d.status] || "ip"));
      badge.textContent = d.active_alerts ? "告警中 " + d.active_alerts : (ST_TEXT[d.status] || "未知");
    }
    if (!d) {
      if (badge) { badge.className = "badge"; badge.textContent = "未选择"; }
      setHtml("#detail-info", "<div class='muted small'>请先在「网络设备列表」或「服务器列表」里点某一台的「详情」按钮。</div>");
      setHtml("#detail-info2", "");
      setHtml("#detail-metrics", "");
      setHtml("#series-chart", "");
      return;
    }
    const gInt = num((S.status || {}).interval, 0);
    setHtml("#detail-info", [
      kv("设备名称", esc(d.name || "--")),
      kv("IP 地址", "<span class='mono'>" + esc(d.ip) + ":" + esc(num(d.port, 161)) + "</span>"),
      kv("SNMP 版本", "SNMP " + esc(d.snmp_version || "2c")),
      kv("厂商 / 型号", esc([d.vendor, d.model].filter(Boolean).join(" ") || "--")),
      kv("序列号", "<span class='mono'>" + esc(d.serial_no || "--") + "</span>"),
      kv("采集间隔", d.interval ? esc(d.interval) + " 秒" : "跟随全局（" + esc(gInt) + " 秒）"),
      kv("超时 / 重试", esc(num(d.timeout, 2)) + " 秒 / " + esc(num(d.retries, 1)) + " 次"),
      kv("备注", esc(d.remark || "--")),
    ].join(""));
    setHtml("#detail-info2", [
      kv("启用状态", d.enabled ? "<span class='badge on'>已启用</span>" : "<span class='badge off'>已停用</span>"),
      kv("运行时长", "<span class='mono'>" + esc(fmtTicks(d.uptime)) + "</span>"),
      kv("最近成功", esc(fmtTs(d.last_ok_ts)) + "（" + esc(ago(d.last_ok_ts)) + "）"),
      kv("最近采集", esc(fmtTs(d.last_ts)) + "（" + esc(ago(d.last_ts)) + "）"),
      kv("连续失败", esc(num(d.fail_count, 0)) + " 次"),
      kv("活动告警", d.active_alerts ? "<span class='badge warn'>" + esc(d.active_alerts) + " 条</span>" : "无"),
      kv("最近错误", d.last_error ? "<span class='expr-bad'>" + esc(d.last_error) + "</span>" : "无"),
      kv("认证信息", authText(d)),
    ].join(""));
    renderDetailMetrics();
    renderSeriesOptions();
    loadSeries();
  }

  function renderDetailMetrics() {
    const ms = (S.detail && S.detail.metrics) || [];
    const body = $("#detail-metrics");
    if (!body) return;
    if (!ms.length) {
      body.innerHTML = "<tr><td colspan='8' style='text-align:center;color:#94a3b8;padding:20px'>" +
        "该设备还没有指标，可点「从模板导入」或「新增指标」</td></tr>";
      return;
    }
    body.innerHTML = ms.map((m) => "<tr>" +
      "<td>" + esc(m.name) + "</td>" +
      "<td class='mono small'>" + esc(m.oid) + "</td>" +
      "<td class='small muted'>" + (m.source === "manual" ? "手动" : "模板") + "</td>" +
      "<td class='small'>" + esc(m.dtype) + "</td>" +
      "<td class='small'>" + esc(unitText(m)) + "</td>" +
      "<td class='small'>" + metricValueHtml(m) + "</td>" +
      "<td class='small'>" + (m.alert_enabled ? "<span class='badge on'>参与</span>" : "<span class='badge off'>忽略</span>") + "</td>" +
      "<td class='metric-actions'>" +
        "<button class='btn sm' data-act='edit-metric' data-id='" + esc(m.id) + "'>编辑</button> " +
        "<button class='btn sm danger' data-act='del-metric' data-id='" + esc(m.id) + "'>删除</button>" +
      "</td></tr>").join("");
  }

  function renderSeriesOptions() {
    const ms = (S.detail && S.detail.metrics) || [];
    const sel = $("#series-metric");
    if (sel) {
      sel.innerHTML = ms.map((m) => "<option value='" + esc(m.id) + "'>" + esc(m.name || m.var_name) + "</option>").join("");
      if (S.seriesMetric) sel.value = S.seriesMetric;
    }
    const hr = $("#series-hours");
    if (hr) hr.value = String(S.seriesHours);
  }

  async function loadSeries() {
    const box = $("#series-chart");
    if (!box) return;
    if (!S.detail || !S.seriesMetric) {
      box.innerHTML = "<div style='padding:38px 0;text-align:center;color:#94a3b8;font-size:13px'>请先为该设备添加指标</div>";
      return;
    }
    box.innerHTML = "<div style='padding:38px 0;text-align:center;color:#94a3b8;font-size:13px'>加载中…</div>";
    try {
      const range = String(S.seriesHours) === "m1" ? "m1" : String(Number(S.seriesHours) || 1);
      const q = { metric_id: S.seriesMetric };
      if (range === "m1") {
        q.hours = 1;
        q.res = "raw";
        q.points = 0;
      } else {
        q.hours = Number(range);
      }
      const res = await api("/api/monitor/devices/" + S.detail.id + "/series" + qs(q));
      let items = res.items || [];
      if (range === "m1") {
        const cut = Math.floor(Date.now() / 1000) - 60;
        items = items.filter((p) => Number(p.ts || 0) >= cut);
      }
      const wide = range !== "m1" && Number(range) > 24;
      const pts = items.map((p) => ({
        ts: Number(p.ts || 0),
        label: (wide ? p.date : p.time) || p.time || p.date || "",
        value: p.value,
      }));
      const m = ((S.detail.metrics || []).filter((x) => String(x.id) === String(S.seriesMetric))[0]) || {};
      box.innerHTML = lineChart(pts, { unit: m.unit });
      const real = pts.filter((p) => isFinite(Number(p.value))).map((p) => Number(p.value));
      const foot = $("#series-foot");
      if (foot) {
        if (!real.length) {
          foot.innerHTML = "";
        } else {
          const avg = real.reduce((a, b) => a + b, 0) / real.length;
          foot.innerHTML = "<span>采样点 <b>" + real.length + "</b> 个" +
            (range === "m1" ? "（5 秒粒度）" : "") + "</span>" +
            "<span>最新 <b>" + esc(fmtVal(real[real.length - 1]) + (m.unit || "")) + "</b></span>" +
            "<span>峰值 <b>" + esc(fmtVal(Math.max.apply(null, real)) + (m.unit || "")) + "</b></span>" +
            "<span>均值 <b>" + esc(fmtVal(avg) + (m.unit || "")) + "</b></span>" +
            "<span class='mono'>" + esc(m.oid || "") + "</span>";
        }
      }
    } catch (e) {
      box.innerHTML = "<div class='alert error'>" + esc(e.message) + "</div>";
    }
  }

  /* ======================= MIB 查询 ======================= */

  /** MIB 查询的设备下拉：只列在线设备（离线设备往往连不上，列出来只会误导） */
  function renderMibDevices() {
    const sel = $("#mib-device");
    if (!sel) return;
    const online = (S.devices || []).filter((d) => String(d.status) === "online");
    const keep = sel.value;
    sel.innerHTML = online.length
      ? online.map((d) => "<option value='" + esc(d.id) + "'>" +
          esc(d.name || d.ip) + "（" + esc(d.ip) + "）</option>").join("")
      : "<option value=''>没有在线设备</option>";
    if (keep && online.some((d) => String(d.id) === String(keep))) sel.value = keep;
  }

  /** 把 MIB 查询的失败原因说清楚，别只留一句「请求失败」 */
  function mibErrorText(e) {
    if (!e) return "查询失败";
    if (e.name === "AbortError") {
      return "查询超时（90 秒）：设备响应太慢或 OID 范围太大，请调小「最多返回」再试";
    }
    if (e.status === 401) return "登录已过期，请刷新页面重新登录";
    if (e.status === 404 || e.status === 405) {
      return "这台服务端还没有 MIB 查询接口（HTTP " + e.status +
        "）：后端还是旧版本，需要更新并重启实例后再用";
    }
    if (e.status) return "查询失败（HTTP " + e.status + "）：" + (e.message || "服务端出错");
    return e.message || "网络异常：请确认页面与服务端之间的连接";
  }

  async function runMibWalk() {
    const sel = $("#mib-device");
    const deviceId = sel ? String(sel.value || "") : "";
    const oid = String((($("#mib-oid") || {}).value) || "").trim();
    const maxRows = Number((($("#mib-max") || {}).value) || 500) || 500;
    if (!deviceId) { flash("请先选择一台在线设备"); return; }
    if (!oid) { flash("请填写要遍历的 OID，例如 1.3.6.1.2.1.1"); return; }
    const btn = $("#mib-walk-btn");
    const body = $("#mib-rows");
    const copyBtn = $("#mib-copy");
    if (btn) { btn.disabled = true; btn.textContent = "遍历中…"; }
    if (copyBtn) copyBtn.disabled = true;
    setText("#mib-tip", "正在遍历 " + oid + "，设备响应慢时需要等一会儿…");
    if (body) body.innerHTML = "<tr><td colspan='4' style='text-align:center;color:#94a3b8;padding:18px'>查询中…</td></tr>";
    try {
      // 大表可能让设备慢慢回，给个上限，免得页面一直转圈
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 90000);
      let res;
      try {
        res = await api("/api/monitor/devices/" + deviceId + "/walk", {
          method: "POST", body: { oid: oid, max_rows: maxRows }, signal: ctrl.signal,
        });
      } finally {
        clearTimeout(timer);
      }
      S.mib.rows = res.rows || [];
      renderMibRows(res);
    } catch (e) {
      S.mib.rows = [];
      const reason = mibErrorText(e);
      if (body) {
        body.innerHTML = "<tr><td colspan='4' style='text-align:center;color:#dc2626;padding:18px'>" +
          esc(reason) + "</td></tr>";
      }
      setText("#mib-tip", "");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "开始遍历"; }
    }
  }

  function renderMibRows(res) {
    const body = $("#mib-rows");
    const rows = res.rows || [];
    const copyBtn = $("#mib-copy");
    if (copyBtn) copyBtn.disabled = !rows.length;
    const dev = res.device || {};
    const head = "设备 " + (dev.name || dev.ip || "") + " · OID " + (res.oid || "") + " · ";
    if (!body) return;
    if (!rows.length) {
      setText("#mib-tip", head + "该 OID 下没有可读的子节点（设备不支持、OID 写错或权限受限）");
      body.innerHTML = "<tr><td colspan='4' style='text-align:center;color:#94a3b8;padding:18px'>没有查到子节点</td></tr>";
      return;
    }
    const tail = res.truncated
      ? "（已到 " + num(res.max_rows, 0) + " 条上限，可能还有更多，请缩小 OID 范围或调大条数）"
      : "";
    setText("#mib-tip", head + "共 " + rows.length + " 条，用时 " +
      num(res.elapsed, 0) + " 秒" + tail);
    body.innerHTML = rows.map((r, i) =>
      "<tr>" +
      "<td class='muted small'>" + (i + 1) + "</td>" +
      "<td class='mono small' style='word-break:break-all'>" + esc(r.oid) + "</td>" +
      "<td class='small'>" + esc(r.type || "—") + "</td>" +
      "<td class='mono small' style='word-break:break-all;white-space:pre-wrap'>" +
        (r.display ? esc(r.display) : "<span class='muted'>（空）</span>") + "</td>" +
      "</tr>").join("");
  }

  async function copyMibRows() {
    const rows = (S.mib && S.mib.rows) || [];
    if (!rows.length) { flash("还没有可复制的查询结果"); return; }
    const text = rows.map((r) => r.oid + "\t" + (r.type || "") + "\t" + (r.display || "")).join("\n");
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      flash("已复制 " + rows.length + " 行结果", "ok");
    } catch (e) {
      flash("复制失败：" + e.message);
    }
  }

  /* ======================= 指标模板 ======================= */

  const VAR_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
  const TYPES = ["Gauge32", "Counter32", "Integer", "TimeTicks", "OctetString"];

  // 采集方式：空串就是「当前值」（直接读这一个 OID），跟老数据保持一致
  const AGG_MODES = [
    ["", "当前值", "直接读这一个 OID 的值"],
    ["avg", "平均值", "遍历该 OID 子树，把所有实例的值取平均"],
    ["sum", "和值", "遍历该 OID 子树，把所有实例的值求和"],
  ];

  function aggOptions(cur) {
    const mode = cur === "avg" || cur === "sum" ? cur : "";
    return AGG_MODES.map((m) =>
      "<option value='" + m[0] + "' title='" + m[2] + "'" +
      (m[0] === mode ? " selected" : "") + ">" + m[1] + "</option>").join("");
  }

  function curTpl() {
    return S.tpl.list.filter((x) => String(x.id) === String(S.tpl.cur))[0] || null;
  }

  async function loadTemplates() {
    flash("");
    try {
      const [t, m] = await Promise.all([api("/api/monitor/templates"), api("/api/monitor/mappings")]);
      S.tpl.list = t.items || [];
      S.mappings = m.items || [];
      const hit = S.tpl.list.filter((x) => String(x.id) === String(S.tpl.cur))[0];
      if (!hit) S.tpl.cur = S.tpl.list.length ? S.tpl.list[0].id : null;
      const cur = curTpl();
      S.tpl.rows = cur ? JSON.parse(JSON.stringify(cur.metrics || [])) : [];
      renderTemplates();
      renderMappings();
    } catch (e) {
      flash(e.message);
    }
  }

  function renderTemplates() {
    const tabs = $("#tpl-tabs");
    if (tabs) {
      tabs.innerHTML = S.tpl.list.map((t) =>
        "<button class='tpl-tab" + (String(t.id) === String(S.tpl.cur) ? " active" : "") +
        "' data-act='tpl-tab' data-id='" + esc(t.id) + "'>" + esc(t.name) + (t.builtin ? " ★" : "") + "</button>").join("");
    }
    const t = curTpl();
    setText("#tpl-tip", t
      ? (t.builtin ? "内置模板（★）可直接套用到设备；如需修改，请先「新建模板」再自行维护指标。" : "自定义模板，可编辑指标明细后保存。")
      : "还没有模板，点「新建模板」创建，或在下方直接维护映射规则。");
    const nameEl = $("#tpl-name");
    if (nameEl) nameEl.value = t ? t.name : "";
    const descEl = $("#tpl-desc");
    if (descEl) descEl.value = t ? (t.description || "") : "";
    const delBtn = $("#tpl-del");
    if (delBtn) delBtn.disabled = !t || !!t.builtin;
    const applyBtn = $("#tpl-apply-all");
    if (applyBtn) {
      const n = t ? Number(t.device_count || 0) : 0;
      applyBtn.disabled = !t || !(t.metrics || []).length || !n;
      applyBtn.textContent = t ? "一键应用到设备（" + n + " 台）" : "一键应用到设备";
      applyBtn.title = t
        ? (n ? "把模板「" + t.name + "」的指标应用到使用该模板的 " + n + " 台设备"
             : "还没有设备套用该模板，请先到「设备详情 → 从模板导入」套用一次")
        : "请先选择模板";
    }
    renderTplMetrics();
  }

  /** 指标模板：一键把当前模板的指标应用到所有使用该模板的设备 */
  async function applyTemplateAll() {
    const t = curTpl();
    if (!t) { flash("请先选择要应用的模板"); return; }
    const ms = t.metrics || [];
    if (!ms.length) { flash("该模板还没有指标，请先添加指标再保存"); return; }
    const n = Number(t.device_count || 0);
    if (!n) {
      flash("还没有设备使用该模板，请先到「设备详情 → 从模板导入」把模板套用到至少一台设备");
      return;
    }
    const okGo = await confirmModal({
      title: "一键应用模板",
      sub: "模板「" + esc(t.name) + "」",
      text: "把该模板的 <b>" + ms.length + "</b> 条指标应用到 <b>" + n + "</b> 台设备？",
      note: "OID 相同的指标会保留历史采样数据，其余指标会被替换。",
      okText: "开始应用",
      danger: false,
    });
    if (!okGo) return;
    flash("正在应用模板，请稍候…", "ok");
    try {
      const res = await api("/api/monitor/templates/" + t.id + "/apply-all", {
        method: "POST", body: { mode: "replace" },
      });
      const failed = res.failed || [];
      await loadTemplates();
      if (failed.length) {
        flash("已应用到 " + num(res.applied, 0) + " 台设备，" + failed.length + " 台失败：" +
          failed.map((f) => (f.name || f.ip || f.id)).join("、"));
      } else {
        flash("已把模板「" + t.name + "」应用到 " + num(res.applied, 0) + " 台设备", "ok");
      }
    } catch (e) {
      flash(e.message);
    }
  }

  /** 统计每行变量名出现次数，用于重复提示 */
  function varCounts() {
    const c = {};
    (S.tpl.rows || []).forEach((m) => {
      const v = String(m.var_name || "").trim();
      if (v) c[v] = (c[v] || 0) + 1;
    });
    return c;
  }

  function renderTplMetrics() {
    const body = $("#tpl-metrics");
    if (!body) return;
    const rows = S.tpl.rows || [];
    const counts = varCounts();
    if (!rows.length) {
      body.innerHTML = "<tr><td colspan='8' style='text-align:center;color:#94a3b8;padding:20px'>该模板暂无指标</td></tr>";
      renderTplVars();
      return;
    }
    body.innerHTML = rows.map((m, i) => {
      const vn = String(m.var_name || "").trim();
      const vBad = vn && !VAR_RE.test(vn) ? " bad" : "";
      const vDup = vn && counts[vn] > 1 ? " dup" : "";
      const tip = vn && counts[vn] > 1 ? " title='变量名重复，告警表达式会取最后一条指标的值'" : "";
      return "<tr>" +
      "<td><input class='var-input' style='width:100%' data-f='name' data-i='" + i + "' value='" + esc(m.name || "") + "'></td>" +
      "<td style='min-width:250px'><div class='oid-cell'>" +
        "<input class='var-input' style='width:100%' data-f='oid' data-i='" + i + "' value='" + esc(m.oid || "") + "'>" +
        "<select class='agg-sel' data-f='agg' data-i='" + i + "' " +
          "title='当前值：直接读该 OID；平均值 / 和值：遍历该 OID 子树，把所有实例的值取平均或求和'>" +
          aggOptions(m.agg) + "</select>" +
      "</div></td>" +
      "<td><select data-f='dtype' data-i='" + i + "'>" +
        TYPES.map((x) => "<option" + (x === m.dtype ? " selected" : "") + ">" + x + "</option>").join("") + "</select></td>" +
      "<td style='white-space:nowrap'>" +
        "<select style='width:86px' data-f='unit_from' data-i='" + i + "'>" +
          unitOptions(m.unit_from, "") + "</select>" +
        "<span class='muted small'> → </span>" +
        "<select style='width:86px' data-f='unit' data-i='" + i + "'>" +
          unitOptions(m.unit, unitGroupOf(m.unit_from)) + "</select></td>" +
      "<td><select style='width:94px' data-f='chart_style' data-i='" + i + "'>" +
        chartStyleOptions(m.chart_style) + "</select></td>" +
      "<td style='min-width:96px'><input class='var-input" + vBad + vDup + "' style='width:100%' " + tip +
        " data-f='var_name' data-i='" + i + "' value='" + esc(m.var_name || "") + "'></td>" +
      "<td style='text-align:center'><input type='checkbox' data-f='alert_enabled' data-i='" + i + "'" +
        (Number(m.alert_enabled) ? " checked" : "") + "></td>" +
      "<td class='metric-actions'>" +
        "<button class='btn sm' data-act='tpl-sug' data-i='" + i + "'>建议</button> " +
        "<button class='btn sm danger' data-act='tpl-rm' data-i='" + i + "'>删除</button>" +
      "</td></tr>";
    }).join("");
    renderTplVars();
  }

  function renderTplVars() {
    const box = $("#tpl-vars");
    if (!box) return;
    const counts = varCounts();
    const used = Object.keys(counts);
    box.innerHTML = "<span class='var-hint'>告警表达式可用变量：</span>" +
      (used.length
        ? used.map((v) => {
            const dup = counts[v] > 1;
            const cls = (!VAR_RE.test(v) || dup) ? " bad" : "";
            const tip = dup ? " title='变量名重复（" + counts[v] + " 处），表达式会取最后一条指标的值'" : "";
            return "<span class='var-name" + cls + "'" + tip + ">" + esc(v) + (dup ? " ×" + counts[v] : "") + "</span>";
          }).join("")
        : "<span class='muted small'>暂无（需为指标填写变量名）</span>");
  }

  function tplAddRow() {
    S.tpl.rows = S.tpl.rows || [];
    S.tpl.rows.push({ name: "", oid: "", dtype: "Gauge32", unit: "", unit_from: "",
      chart_style: "", var_name: "", agg: "", alert_enabled: 1,
      sort_order: S.tpl.rows.length });
    renderTplMetrics();
  }

  function createTemplate() {
    openModal(modalShell({
      title: "新建指标模板",
      sub: "模板是一组指标配置，可一次套用到多台设备",
      body:
        "<div class='form-grid'>" +
          "<div class='field'><label>模板名称<span class='req'>*</span></label>" +
            "<input class='var-input' style='width:100%' id='tpl-new-name' placeholder='例如：H3C 交换机通用指标'></div>" +
          "<div class='field'><label>模板说明</label>" +
            "<input class='var-input' style='width:100%' id='tpl-new-desc' placeholder='可选，便于区分用途'></div>" +
        "</div>" +
        "<div class='block-hint'>新模板默认不带指标，创建后可逐条添加；也可以用「导出 JSON」备份、用「导入 JSON」批量还原。</div>",
      foot:
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='tpl-create'>创建模板</button>",
    }));
  }

  async function submitCreateTemplate() {
    const name = String((($("#tpl-new-name") || {}).value) || "").trim();
    if (!name) { flash("请填写模板名称"); return; }
    const desc = String((($("#tpl-new-desc") || {}).value) || "").trim();
    try {
      const res = await api("/api/monitor/templates", {
        method: "POST",
        body: { name: name, description: desc, metrics: [] },
      });
      S.tpl.cur = res.id;
      closeModal();
      await loadTemplates();
      flash("模板「" + name + "」已创建，可开始添加指标", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  function tplExportRow(m) {
    return {
      name: m.name || "",
      oid: m.oid || "",
      dtype: m.dtype || "Gauge32",
      unit: m.unit || "",
      unit_from: m.unit_from || "",
      chart_style: m.chart_style || "",
      var_name: m.var_name || "",
      agg: m.agg || "",
      alert_enabled: Number(m.alert_enabled) ? 1 : 0,
    };
  }

  function exportTemplate() {
    const t = curTpl();
    if (!t) { flash("请先选择要导出的模板"); return; }
    const payload = {
      name: t.name || "未命名模板",
      description: t.description || "",
      metrics: (S.tpl.rows || []).map(tplExportRow),
    };
    downloadBlob(JSON.stringify(payload, null, 2),
      "template_" + String(t.name || "export").replace(/[\\/:*?"<>|\s]+/g, "_") + ".json",
      "application/json;charset=utf-8");
    flash("已导出模板 JSON，共 " + payload.metrics.length + " 条指标", "ok");
  }

  function importTemplate() {
    const input = $("#tpl-file");
    if (!input) return;
    input.value = "";
    input.click();
  }

  async function onTemplateFile(e) {
    const file = e && e.target && e.target.files && e.target.files[0];
    if (!file) return;
    let data = null;
    try {
      data = JSON.parse(await file.text());
    } catch (err) {
      flash("JSON 解析失败，请确认文件内容格式正确");
      return;
    }
    const list = Array.isArray(data) ? data : [data];
    let created = 0;
    let firstId = null;
    try {
      for (let i = 0; i < list.length; i += 1) {
        const raw = list[i] || {};
        const name = String(raw.name || "").trim();
        if (!name) continue;
        const metrics = (raw.metrics || []).map((m) => {
          if (Array.isArray(m)) {
            // 老格式的 6 项数组：名称、OID、类型、单位、变量、告警
            if (m.length <= 6) {
              return { name: m[0] || "", oid: m[1] || "", dtype: m[2] || "Gauge32", unit: m[3] || "",
                unit_from: "", chart_style: "", var_name: m[4] || "",
                alert_enabled: Number(m[5]) ? 1 : 0 };
            }
            return { name: m[0] || "", oid: m[1] || "", dtype: m[2] || "Gauge32", unit: m[3] || "",
              unit_from: m[4] || "", chart_style: m[5] || "", var_name: m[6] || "",
              agg: m[8] === "avg" || m[8] === "sum" ? m[8] : "",
              alert_enabled: Number(m[7]) ? 1 : 0 };
          }
          return {
            name: (m && m.name) || "",
            oid: (m && m.oid) || "",
            dtype: (m && m.dtype) || "Gauge32",
            unit: (m && m.unit) || "",
            unit_from: (m && m.unit_from) || "",
            chart_style: (m && m.chart_style) || "",
            var_name: (m && m.var_name) || "",
            agg: m && (m.agg === "avg" || m.agg === "sum") ? m.agg : "",
            alert_enabled: Number(m && m.alert_enabled) ? 1 : 0,
          };
        });
        const res = await api("/api/monitor/templates", {
          method: "POST",
          body: { name: name, description: String(raw.description || ""), metrics: metrics },
        });
        created += 1;
        if (firstId === null) firstId = res.id;
      }
    } catch (err) {
      flash("导入中断：" + err.message + (created ? "（已成功 " + created + " 个）" : ""));
      return;
    }
    if (!created) { flash("文件里没有带 name 的模板，未导入任何数据"); return; }
    if (firstId !== null) S.tpl.cur = firstId;
    await loadTemplates();
    flash("已导入 " + created + " 个模板", "ok");
  }

  async function saveTplMetrics() {
    const t = curTpl();
    if (!t) { flash("请先选择或新建模板"); return; }
    const name = String((($("#tpl-name") || {}).value) || "").trim();
    if (!name) { flash("模板名称不能为空"); return; }
    const bad = (S.tpl.rows || []).filter((m) => !VAR_RE.test(String(m.var_name || "").trim()));
    if (bad.length) { flash("有 " + bad.length + " 条指标的变量名不合法：只能是字母、数字、下划线，且不能以数字开头"); return; }
    const counts = varCounts();
    const dups = Object.keys(counts).filter((k) => counts[k] > 1);
    if (dups.length) {
      flash("变量名重复：" + dups.slice(0, 5).join("、") + "。告警表达式只能取到其中一条指标的值，请改成唯一变量名后再保存");
      return;
    }
    try {
      if (!t.builtin) {
        await api("/api/monitor/templates/" + t.id, {
          method: "PUT",
          body: { name: name, description: String((($("#tpl-desc") || {}).value) || "") },
        });
      }
      await api("/api/monitor/templates/" + t.id + "/metrics", { method: "PUT", body: { metrics: S.tpl.rows || [] } });
      await loadTemplates();
      flash("模板已保存，共 " + (S.tpl.rows || []).length + " 条指标", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function deleteTemplate() {
    const t = curTpl();
    if (!t) return;
    if (!(await confirmModal({
      title: "删除指标模板",
      text: "确定删除模板「" + esc(t.name) + "」？",
      note: "删除后该模板及其指标配置不可恢复。",
      okText: "删除模板",
    }))) return;
    try {
      await api("/api/monitor/templates/" + t.id, { method: "DELETE" });
      S.tpl.cur = null;
      await loadTemplates();
      flash("模板已删除", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function suggestVar(i) {
    const row = (S.tpl.rows || [])[i];
    if (!row) return;
    try {
      const res = await api("/api/monitor/mappings/suggest" + qs({ name: row.name || "" }));
      if (res.var_name) {
        row.var_name = res.var_name;
        renderTplMetrics();
        flash("已按映射规则填出变量名：" + res.var_name, "ok");
      } else {
        flash("没有匹配到映射规则，请手动填写变量名");
      }
    } catch (e) {
      flash(e.message);
    }
  }

  function onTplInput(e) {
    const el = e.target;
    if (!el || !el.dataset || el.dataset.f === undefined || el.dataset.i === undefined) return;
    const row = (S.tpl.rows || [])[Number(el.dataset.i)];
    if (!row) return;
    const f = el.dataset.f;
    if (f === "alert_enabled") row[f] = el.checked ? 1 : 0;
    else row[f] = el.value;
    if (f === "var_name") {
      const counts = varCounts();
      $$("#tpl-metrics input[data-f='var_name']").forEach((el2) => {
        const v = String(el2.value || "").trim();
        el2.classList.toggle("bad", !!v && !VAR_RE.test(v));
        el2.classList.toggle("dup", !!v && counts[v] > 1);
      });
      renderTplVars();
    }
    // 改了采集单位，「展示单位」的下拉要跟着换成同量纲的选项
    if (f === "unit_from") renderTplMetrics();
  }

  /* ---------------- 变量名映射规则 ---------------- */

  const MATCH_TYPES = ["按 OID", "按名称"];

  function renderMappings() {
    const body = $("#map-body");
    if (!body) return;
    const rows = S.mappings || [];
    if (!rows.length) {
      body.innerHTML = "<tr><td colspan='4' style='text-align:center;color:#94a3b8;padding:18px'>暂无映射规则</td></tr>";
      return;
    }
    body.innerHTML = rows.map((m, i) => "<tr>" +
      "<td><select data-f='match_type' data-i='" + i + "'>" +
        MATCH_TYPES.map((x) => "<option" + (x === m.match_type ? " selected" : "") + ">" + x + "</option>").join("") +
      "</select></td>" +
      "<td><input class='var-input' style='width:100%' data-f='pattern' data-i='" + i + "' value='" + esc(m.pattern || "") + "'></td>" +
      "<td><input class='var-input' style='width:100%' data-f='var_name' data-i='" + i + "' value='" + esc(m.var_name || "") + "'></td>" +
      "<td class='metric-actions'><button class='btn sm danger' data-act='map-rm' data-i='" + i + "'>删除</button></td>" +
      "</tr>").join("");
  }

  function onMapInput(e) {
    const el = e.target;
    if (!el || !el.dataset || el.dataset.f === undefined || el.dataset.i === undefined) return;
    const row = (S.mappings || [])[Number(el.dataset.i)];
    if (!row) return;
    row[el.dataset.f] = el.value;
  }

  function mapAddRow() {
    S.mappings = S.mappings || [];
    S.mappings.push({ match_type: "按名称", pattern: "", var_name: "" });
    renderMappings();
  }

  async function saveMappings() {
    try {
      const res = await api("/api/monitor/mappings", { method: "PUT", body: { items: S.mappings || [] } });
      S.mappings = res.items || S.mappings;
      renderMappings();
      flash("映射规则已保存，共 " + (S.mappings || []).length + " 条", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /* ======================= 告警规则 ======================= */

  const CH_TEXT = { dingtalk: "钉钉", feishu: "飞书" };

  function channelText(ch) {
    const list = String(ch || "").split(",").filter(Boolean);
    if (!list.length) return "未配置";
    return list.map((x) => CH_TEXT[x] || x).join(" / ");
  }

  function scopeText(r) {
    // 规则两类设备通用，范围文案由后端算好（全部设备 / 指定（网络设备 2 台、服务器 1 台））
    if (ruleKindOf(r) === "conn") {
      return r.scope_text || ((!r.scope || r.scope === "all") ? "全部探测任务" : "指定探测任务");
    }
    return r.scope_text || ((!r.scope || r.scope === "all") ? "全部设备" : "指定设备");
  }

  async function loadRules() {
    flash("");
    S.ruleVarCache = {}; // 指标可能已被改动，变量清单缓存一并失效
    try {
      const res = await api("/api/monitor/alert-rules");
      S.rules = res.items || [];
      renderRules();
    } catch (e) {
      flash(e.message);
    }
  }

  /** 告警对象类型的中文名与徽标（网络设备 / 服务器 / 日志监听实例）。 */
  function kindName(kind) {
    if (kind === "server") return "服务器";
    if (kind === "log") return "日志实例";
    if (kind === "conn") return "连通性";
    return "网络设备";
  }

  function kindBadge(kind) {
    const cls = kind === "server" ? "ip" : (kind === "log" ? "info" : "on");
    return "<span class='badge " + cls + "'>" + esc(kindName(kind)) + "</span>";
  }

  /**
   * 规则弹窗里「指定设备」的候选：两类设备各一组，一个都不勾就按「全部设备」处理。
   * 引用写成 net:3 / server:2 —— 两类设备的自增 id 会重复，必须带类型才分得清。
   */
  const RULE_PICK_GROUPS = [
    { ns: "net", label: "网络设备", key: "devices", hint: "网络设备监控" },
    { ns: "server", label: "服务器", key: "servers", hint: "服务器监控" },
  ];

  /** 日志规则的候选只有一类：日志中心的监听实例（引用写 log:3）。 */
  const RULE_LOG_GROUPS = [
    { ns: "log", label: "日志监听实例", key: "logListeners", hint: "日志中心" },
  ];

  /** 连通性规则的候选只有一类：网络连通性页建的探测任务（引用写 conn:3）。 */
  const RULE_CONN_GROUPS = [
    { ns: "conn", label: "连通性探测项", key: "connItems", hint: "网络连通性" },
  ];

  function rulePickGroups(kind) {
    if (kind === "log") return RULE_LOG_GROUPS;
    if (kind === "conn") return RULE_CONN_GROUPS;
    return RULE_PICK_GROUPS;
  }

  /** 规则的对象类型：device（网络设备 + 服务器）/ log（日志监听实例）/ conn（网络连通性探测任务）。 */
  function ruleKindOf(r) {
    if (!r) return "device";
    if (r.device_kind === "log") return "log";
    if (r.device_kind === "conn") return "conn";
    return "device";
  }

  function curRuleKind() {
    const el = $("#rule-kind");
    const v = el ? String(el.value || "") : "";
    return (v === "log" || v === "conn") ? v : "device";
  }

  /** 规则列表里的对象类型徽标（设备类规则不显示，默认即设备）。 */
  function ruleKindBadge(r) {
    const k = ruleKindOf(r);
    if (k === "log") return "<span class='badge info'>日志</span> ";
    if (k === "conn") return "<span class='badge proto'>连通性</span> ";
    return "";
  }

  function rulePickItems(group) {
    return S[group.key] || [];
  }

  function ruleDeviceRef(ns, item) {
    return ns + ":" + item.id;
  }

  function pickItemName(item) {
    return item.name || item.ip || ("设备 " + item.id);
  }

  /** 候选后面跟的地址：日志实例写「监听地址:端口」，探测任务写「源 → 目标」，设备写 IP。 */
  function pickItemAddr(item, ns) {
    if (ns === "log") return item.bind_ip ? (item.bind_ip + ":" + item.port) : "";
    if (ns === "conn") return (item.src_ip || "") + " → " + (item.dst_ip || "");
    return item.ip || "";
  }

  function renderRules() {
    const body = $("#rule-body");
    if (!body) return;
    setText("#rule-count", "共 " + S.rules.length + " 条规则");
    if (!S.rules.length) {
      body.innerHTML = "<tr><td colspan='8' style='text-align:center;color:#94a3b8;padding:24px'>" +
        "还没有告警规则，点右上角「+ 新增规则」创建</td></tr>";
      return;
    }
    body.innerHTML = S.rules.map((r) => "<tr>" +
      "<td><div class='dev-name'>" + esc(r.name) + "</div><div class='dev-sub'>" +
        ruleKindBadge(r) +
        esc(scopeText(r)) + "</div></td>" +
      "<td>" + levelBadge(r.level) + "</td>" +
      "<td class='expr'>" + esc(r.expr || "--") +
        (r.expr_valid === false ? " <span class='expr-bad'>语法错误</span>" : "") + "</td>" +
      "<td class='small'>" + (Number(r.duration_sec) > 0 ? esc(fmtDur(r.duration_sec)) : "立即触发") + "</td>" +
      "<td class='small'>" + esc(channelText(r.channels)) + "</td>" +
      "<td>" + (r.enabled ? "<span class='badge on'>启用</span>" : "<span class='badge off'>停用</span>") + "</td>" +
      "<td class='small muted'>" + esc(r.created_at || "--") + "</td>" +
      "<td class='metric-actions'>" +
        "<button class='btn sm' data-act='rule-test' data-id='" + esc(r.id) + "'>测试</button> " +
        "<button class='btn sm' data-act='rule-edit' data-id='" + esc(r.id) + "'>编辑</button> " +
        "<button class='btn sm' data-act='rule-toggle' data-id='" + esc(r.id) + "'>" + (r.enabled ? "停用" : "启用") + "</button> " +
        "<button class='btn sm danger' data-act='rule-del' data-id='" + esc(r.id) + "'>删除</button>" +
      "</td></tr>").join("");
  }

  /* ======================= 弹窗 ======================= */

  /**
   * 统一弹窗骨架：标题栏（含右上关闭图标）+ 可滚动主体 + 底部操作条。
   * o.title / o.sub / o.body / o.foot 均为已经转义好的 HTML 片段。
   */
  function modalShell(o) {
    const opt = o || {};
    return "<div class='modal-head'>" +
        "<div class='modal-head-text'>" +
          "<div class='modal-title'>" + (opt.title || "") + "</div>" +
          (opt.sub ? "<div class='modal-sub'>" + opt.sub + "</div>" : "") +
        "</div>" +
        "<button type='button' class='modal-x' data-act='modal-close' title='关闭（Esc）' aria-label='关闭'>&times;</button>" +
      "</div>" +
      "<div class='modal-body'>" + (opt.body || "") + "</div>" +
      (opt.foot ? "<div class='modal-foot'>" + opt.foot + "</div>" : "");
  }

  function openModal(html, wide) {
    const box = $("#dev-modal-box");
    if (box) {
      box.className = "modal-box" + (wide ? " wide" : "");
      box.innerHTML = html;
      const body = $(".modal-body", box);
      if (body) body.scrollTop = 0;
    }
    const wrap = $("#dev-modal");
    if (wrap) wrap.classList.remove("hidden");
  }

  function closeModal() {
    grpCtx = null;
    const wrap = $("#dev-modal");
    if (wrap) wrap.classList.add("hidden");
    closeConfirm(false);
  }

  /* ---------------------------------------------------------- 确认弹窗 ----
   * 统一的确认对话框，替代浏览器原生 confirm()，样式与其它弹窗保持一致。
   * 返回 Promise：用户点「确认」时 resolve(true)，取消 / 关闭 / Esc 时 false。
   */
  let confirmResolve = null;

  function closeConfirm(ok) {
    const wrap = $("#warn-modal");
    if (wrap) wrap.classList.add("hidden");
    const done = confirmResolve;
    confirmResolve = null;
    if (done) done(!!ok);
  }

  function confirmModal(opt) {
    const o = opt || {};
    const wrap = $("#warn-modal");
    const box = $("#warn-modal-box");
    if (!wrap || !box) return Promise.resolve(window.confirm(o.text || "")); // 兜底
    closeConfirm(false);
    box.innerHTML = modalShell({
      title: o.title || "操作确认",
      sub: o.sub || "",
      body:
        "<div class='confirm-text'>" + (o.text || "") + "</div>" +
        (o.note ? "<div class='confirm-note'>" + o.note + "</div>" : ""),
      foot:
        "<button class='btn' data-cf='0'>" + (o.cancelText || "取消") + "</button>" +
        "<button class='btn " + (o.danger === false ? "primary" : "danger") + "' data-cf='1'>" +
          (o.okText || "确定") + "</button>",
    });
    wrap.classList.remove("hidden");
    const okBtn = $("[data-cf='1']", box);
    if (okBtn) okBtn.focus();
    return new Promise((resolve) => { confirmResolve = resolve; });
  }

  /** 「指定设备 / 指定监听实例」勾选框：按类型分组，每组可一键全选。 */
  function ruleDeviceOptions(refs, kind) {
    const picked = (refs || []).map(String);
    return rulePickGroups(kind).map((g) => {
      const list = rulePickItems(g);
      const head = "<div class='pick-group'>" +
        "<span class='pick-group-name'>" + esc(g.label) + "（" + list.length + "）</span>" +
        (list.length
          ? "<button type='button' class='btn sm' data-act='rule-dev-group' data-ns='" +
            g.ns + "'>本组全选</button>"
          : "") +
      "</div>";
      if (!list.length) {
        return head + "<div class='var-suggest'>还没有" + g.label +
          "，请先到「" + g.hint + "」添加。</div>";
      }
      return head + list.map((d) => {
        const ref = ruleDeviceRef(g.ns, d);
        const addr = pickItemAddr(d, g.ns);
        return "<label class='ck' data-ns='" + g.ns + "'>" +
          "<input type='checkbox' data-act='rule-dev' value='" + esc(ref) + "'" +
          (picked.indexOf(ref) >= 0 ? " checked" : "") + "> " +
          esc(pickItemName(d)) +
          (d.name && addr ? " <span class='muted small'>" + esc(addr) + "</span>" : "") +
          (d.enabled ? "" : " <span class='badge off'>停用</span>") +
          "</label>";
      }).join("");
    }).join("");
  }

  function renderRuleDevices(refs, kind) {
    const box = $("#rule-devices");
    if (!box) return;
    box.innerHTML = ruleDeviceOptions(refs || pickedDeviceIds(), kind || curRuleKind());
    updateDevicePickCount();
  }

  /* ------------------------------------------- 规则弹窗的文案（随对象类型切换） ---- */
  function kindTip(kind) {
    if (kind === "log") return "日志规则判定「日志中心」监听实例收到的每一条 syslog，命中即告警。";
    if (kind === "conn") {
      return "连通性规则判定「网络连通性」里探测任务每次 ping 的结果（通 / 丢包 / 时延），命中即告警。";
    }
    return "设备规则判定网络设备与服务器的采集指标，两类设备一起判定。";
  }

  function scopeTip(kind) {
    if (kind === "log") return "一个实例都不选时按「全部日志监听实例」处理";
    if (kind === "conn") return "一条任务都不选时按「全部探测任务」处理";
    return "网络设备与服务器一起判定，同一个表达式都适用";
  }

  function devHint(kind) {
    if (kind === "conn") return "只列「网络连通性」里建的探测任务；一条都不选时按「全部探测任务」处理。";
    return kind === "log"
      ? "一个都不选时按「全部日志监听实例」处理。"
      : "网络设备与服务器可以混着勾；一个都不选时按「全部设备」处理。";
  }

  function exprHint(kind) {
    if (kind === "conn") {
      return "连通性变量直接写：state（1 通 / 0 不通）、loss（本轮丢包数，0 = 通 / 1 = 丢）、" +
        "loss_rate（丢包率 %）、rtt（时延 ms，丢包时为 -1），例如 state == 0 或 rtt > 200";
    }
    if (kind === "log") {
      return "日志字段不带前缀直接写：Time / Host / Facility / Priority / Tag / Message" +
        "（Priority 是 0-7 的数字级别，PriorityNum 同义），ip 是这条日志的来源 IP" +
        "（发日志的那台设备）；文本比较用 contains / icontains /" +
        " startswith / endswith / lower / upper / len，" +
        "例如：Priority <= 3 && icontains(Message, 'login failed')";
    }
    return "不带前缀（cpu / mem）两类设备一起判定；带前缀限定类型" +
      "（server.cpu 只判服务器、net.cpu 只判网络设备）；中间写 IP 取指定设备" +
      "（server.10.20.1.8.cpu）";
  }

  function tplHint(kind) {
    if (kind === "conn") {
      return "连通性占位符：{ip}（源地址 ip1，告警对应的地址）{target}（目标地址 ip2）" +
        "{device}（执行 ping 的设备名）{rtt} {loss} {loss_rate} {state}；{rule} {level} {time} 通用";
    }
    if (kind === "log") {
      return "日志占位符：{Time} {Host} {Facility} {Priority} {Tag} {Message} {PriorityNum}；" +
        "{ip} 是这条日志的来源 IP（发日志的那台设备），{device}（监听实例名）" +
        "{level} 也是通用的";
    }
    return "含当前时间、设备名、数值等；指标变量带前缀（{net.cpu} / {server.cpu}），" +
      "按触发的那台设备取值；中间写上 IP 则取指定设备的值，如 {net.10.20.1.5.cpu}";
  }

  function ruleScopeSelectHtml(kind, value) {
    const all = kind === "conn" ? "全部探测任务"
      : (kind === "log" ? "全部日志监听实例" : "全部设备");
    const one = kind === "conn" ? "指定探测任务"
      : (kind === "log" ? "指定监听实例" : "指定设备");
    return "<select id='rule-scope' data-act='rule-scope'>" +
      "<option value='all'" + (value !== "device" ? " selected" : "") + ">" + all + "</option>" +
      "<option value='device'" + (value === "device" ? " selected" : "") + ">" + one + "</option>" +
      "</select>";
  }

  async function openRuleModal(id) {
    const r = id ? S.rules.filter((x) => String(x.id) === String(id))[0] : null;
    const kind = ruleKindOf(r);
    await ensureDevices();
    await ensureServers();
    // 候选清单两类都备好：新增规则默认是设备类型，但用户随时会切到「日志监听实例」，
    // 之前只在「编辑已有的日志规则」时才取实例清单，新增时切过去就是一个空的候选框。
    await ensureLogListeners();
    await ensureConnTasks();
    // 老规则只勾了一类设备，device_ids 里可能是纯数字，按规则原类型补上前缀
    const refs = [];
    if (r) {
      refs.push.apply(refs, (r.device_refs || []).slice());
      if (!refs.length && r.device_ids) {
        const ns = kind === "log" ? "log"
          : (kind === "conn" ? "conn" : (r.device_kind === "server" ? "server" : "net"));
        String(r.device_ids).split(",").map((x) => x.trim()).filter(Boolean)
          .forEach((x) => refs.push(x.indexOf(":") >= 0 ? x : ns + ":" + Number(x)));
      }
    }
    const devOpts = ruleDeviceOptions(refs, kind);
    const chs = String((r && r.channels) || "dingtalk").split(",");
    const lv = r ? r.level : "警告";
    const scopeVal = (r && r.scope && r.scope !== "all") ? "device" : "all";
    // 老规则没有这个字段时按「开」处理，跟后端保持一致
    const recoverOn = !r || r.recover_enabled === undefined || Number(r.recover_enabled) !== 0;
    openModal(modalShell({
      title: r ? "编辑告警规则" : "新增告警规则",
      sub: r ? "修改后对后续采集立即生效" : "表达式命中后按所选通道推送告警",
      body:
        "<input type='hidden' id='rule-id' value='" + esc(r ? r.id : "") + "'>" +
        "<div class='form-grid'>" +
          "<div class='field'><label>规则名称<span class='req'>*</span></label>" +
            "<input id='rule-name' class='var-input' style='width:100%' " +
            "placeholder='例如：CPU 持续过高' value='" + esc(r ? r.name : "") + "'></div>" +
          "<div class='field'><label>适用对象</label><select id='rule-kind' data-act='rule-kind'>" +
            "<option value='device'" + (kind === "device" ? " selected" : "") +
            ">监控设备（网络设备 / 服务器）</option>" +
            "<option value='log'" + (kind === "log" ? " selected" : "") +
            ">日志监听实例（日志中心）</option>" +
            "<option value='conn'" + (kind === "conn" ? " selected" : "") +
            ">网络连通性（探测任务）</option>" +
          "</select>" +
          "<div class='var-suggest' id='rule-kind-tip'>" + esc(kindTip(kind)) + "</div></div>" +
          "<div class='field'><label>告警级别</label><select id='rule-level'>" +
            ["严重", "警告", "提示"].map((x) => "<option" + (x === lv ? " selected" : "") + ">" + x + "</option>").join("") +
          "</select></div>" +
          "<div class='field'><label>生效范围</label><div id='rule-scope-wrap'>" +
            ruleScopeSelectHtml(kind, scopeVal) +
            "<div class='var-suggest'>" + esc(scopeTip(kind)) + "</div>" +
          "</div></div>" +
          "<div class='field'><label>持续时间（秒，0 = 立即触发）</label>" +
            "<input id='rule-duration' type='number' min='0' step='10' class='var-input' style='width:100%' " +
            "value='" + esc(r ? r.duration_sec : 0) + "'>" +
            "<div class='var-suggest'>持续判定用于抑制抖动；日志规则建议填 0，逐条判定</div></div>" +
        "</div>" +
        "<div class='field' id='rule-dev-wrap'><label id='rule-dev-label'>指定设备</label>" +
          "<div class='pick-head'>" +
            "<button type='button' class='btn sm' data-act='rule-dev-all'>全选</button>" +
            "<button type='button' class='btn sm' data-act='rule-dev-none'>清空</button>" +
            "<span class='var-suggest' id='rule-dev-count'></span></div>" +
          "<div class='device-picker' id='rule-devices'>" + devOpts + "</div>" +
          "<div class='var-suggest' id='rule-dev-hint'>" + esc(devHint(kind)) + "</div></div>" +
        "<div class='field'><label>触发表达式</label>" +
          "<input id='rule-expr' class='var-input expr' style='width:100%' " +
          "placeholder='例如：cpu &gt; 80 &amp;&amp; mem &gt; 70' value='" + esc(r ? r.expr : "") + "'>" +
          "<div class='field-tools'>" +
            "<button type='button' class='btn sm' data-act='rule-var-open' data-target='expr'>+ 添加变量</button>" +
            "<span class='var-suggest' id='rule-expr-hint'>" + esc(exprHint(kind)) + "</span></div>" +
          "<div class='pick-panel hidden' id='rule-expr-vars'></div>" +
          "<div id='rule-expr-msg' style='margin-top:6px'></div></div>" +
        "<div class='field'><label>推送通道<span class='req'>*</span></label>" +
          "<label class='ck'><input type='checkbox' id='rule-ch-dingtalk'" +
            (chs.indexOf("dingtalk") >= 0 ? " checked" : "") + "> 钉钉</label>" +
          "<label class='ck'><input type='checkbox' id='rule-ch-feishu'" +
            (chs.indexOf("feishu") >= 0 ? " checked" : "") + "> 飞书</label></div>" +
        "<div class='field'><label>告警内容模板</label>" +
          "<textarea id='rule-tpl' class='var-input' rows='4' style='width:100%' " +
          "placeholder='支持 {device} {level} {value} 等占位符'>" + esc(r ? r.content_tpl : "") + "</textarea>" +
          "<div class='field-tools'>" +
            "<button type='button' class='btn sm' data-act='rule-var-open' data-target='tpl'>+ 插入占位符</button>" +
            "<button type='button' class='btn sm' data-act='rule-preview' data-kind='alert'>预览内容</button>" +
            "<span class='var-suggest' id='rule-tpl-hint'>" + esc(tplHint(kind)) + "</span></div>" +
          "<div class='pick-panel hidden' id='rule-tpl-vars'></div>" +
          "<div id='rule-preview' class='block-hint'></div></div>" +
        "<div class='field'><label>恢复消息</label>" +
          "<label class='ck'><input type='checkbox' id='rule-recover-enabled'" +
          (recoverOn ? " checked" : "") + "> 条件恢复正常时推送恢复消息" +
          "<span class='muted small'>（关掉则只推告警，不推恢复）</span></label>" +
          "<textarea id='rule-recover-tpl' class='var-input' rows='3' style='width:100%' " +
          "placeholder='告警恢复正常后推送的文案，留空使用默认文案'>" +
          esc((r && r.recover_tpl) || "") + "</textarea>" +
          "<div class='field-tools'>" +
            "<button type='button' class='btn sm' data-act='rule-var-open' data-target='recover'>+ 插入占位符</button>" +
            "<button type='button' class='btn sm' data-act='rule-preview' data-kind='recover'>预览恢复消息</button>" +
            "<span class='var-suggest'>条件恢复正常时按这条文案推送，占位符与上面相同</span></div>" +
          "<div class='pick-panel hidden' id='rule-recover-vars'></div>" +
          "<div id='rule-recover-preview' class='block-hint'></div></div>" +
        "<label class='ck'><input type='checkbox' id='rule-enabled'" +
          (!r || r.enabled ? " checked" : "") + "> 启用该规则</label>",
      foot:
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='rule-save'>保存规则</button>",
    }), true);
    syncRuleScope();
    if (r && r.expr) checkExpr();
  }

  function syncRuleScope() {
    const el = $("#rule-scope");
    const w = $("#rule-dev-wrap");
    if (w) w.style.display = el && el.value === "device" ? "block" : "none";
    updateDevicePickCount();
  }

  /**
   * 切换「适用对象」：范围下拉的选项名、候选清单、表达式与占位符提示都要换一套。
   * 已勾选的候选直接清掉 —— 两个类型的引用（net:3 / log:3）含义不同，留着只会误判。
   */
  function syncRuleKind() {
    const kind = curRuleKind();
    const scope = $("#rule-scope");
    const wasDevice = scope ? scope.value === "device" : false;
    const wrap = $("#rule-scope-wrap");
    if (wrap) {
      wrap.innerHTML = ruleScopeSelectHtml(kind, wasDevice ? "device" : "all") +
        "<div class='var-suggest'>" + esc(scopeTip(kind)) + "</div>";
    }
    setText("#rule-kind-tip", kindTip(kind));
    setText("#rule-dev-label", kind === "conn" ? "指定探测任务"
      : (kind === "log" ? "指定监听实例" : "指定设备"));
    setText("#rule-dev-hint", devHint(kind));
    setText("#rule-expr-hint", exprHint(kind));
    setText("#rule-tpl-hint", tplHint(kind));
    renderRuleDevices([], kind);
    // 兜底：清单还没取过（例如刚在「日志中心」加完实例再回来建规则）时就补一次请求再重绘
    if (kind === "log" && !(S.logListeners || []).length) {
      ensureLogListeners().then(() => {
        if (curRuleKind() === "log") renderRuleDevices(null, "log");
      });
    }
    if (kind === "conn" && !(S.connDevs || []).length) {
      ensureConnTasks().then(() => {
        if (curRuleKind() === "conn") renderRuleDevices(null, "conn");
      });
    }
    ["#rule-expr-vars", "#rule-tpl-vars", "#rule-recover-vars"].forEach((sel) => {
      const panel = $(sel);
      if (panel) { panel.classList.add("hidden"); panel.innerHTML = ""; }
    });
    setHtml("#rule-preview", "");
    setHtml("#rule-recover-preview", "");
    setHtml("#rule-expr-msg", "");
    syncRuleScope();
  }

  /* ------------------------------------------- 指定设备：多选勾选框 ---- */
  function pickedDeviceIds() {
    const box = $("#rule-devices");
    if (!box) return [];
    return Array.prototype.filter.call(
      box.querySelectorAll("input[type='checkbox']"), (c) => c.checked
    ).map((c) => c.value);
  }

  function updateDevicePickCount() {
    const tip = $("#rule-dev-count");
    if (!tip) return;
    const picked = pickedDeviceIds();
    // 对象名跟着适用对象走：连通性是「探测任务」、日志是「监听实例」，都只有设备类才叫设备
    const kind = curRuleKind();
    const all = kind === "conn" ? "全部探测任务" : (kind === "log" ? "全部监听实例" : "全部设备");
    const unit = kind === "conn" ? "条" : (kind === "log" ? "个" : "台");
    tip.textContent = picked.length
      ? "已选 " + picked.length + " " + unit
      : "未选择（按" + all + "处理）";
  }

  function setDevicePick(checked) {
    const box = $("#rule-devices");
    if (!box) return;
    Array.prototype.forEach.call(
      box.querySelectorAll("input[type='checkbox']"), (c) => { c.checked = !!checked; }
    );
    updateDevicePickCount();
  }

  /* --------------------------------- 变量名 / 占位符选择面板 ---- */
  /**
   * 拉取并缓存变量清单。
   * 规则两类设备通用：触发表达式不带前缀（cpu / mem / online）时两类一起判定，
   * 两类合并去重只列一次；加前缀（server.cpu）则只判那一类。「前缀 + IP」
   * （server.10.20.1.8.cpu）表达式与模板都能写，IP 自己填，清单里不列。
   */
  async function ruleVarList(which) {
    if (!S.ruleVarCache.all) {
      const res = await api("/api/monitor/alert-rules/variables");
      const device = "device";
      const expr = (res.expr_vars || []).map((v) => ({
        insert: v.key, label: v.key + "：" + v.label,
      })).concat((res.expr_metrics || []).map((m) => ({
        insert: m.key, kind: device,
        label: m.key + "：" + (m.name || m.key) + (m.unit ? "（" + m.unit + "）" : "") +
          " · " + ((m.kinds || []).join(" / ") || "暂无设备") + " 共 " + m.devices + " 台",
      })));
      // 带前缀的写法：只对那一类设备判定，另一类设备本轮直接跳过（不会当成 0）
      const prefixed = [];
      (res.namespaces || []).forEach((ns) => {
        (ns.metrics || []).forEach((m) => prefixed.push({
          insert: ns.ns + "." + m.var_name, kind: device,
          label: ns.ns + "." + m.var_name + "：" + (m.name || m.var_name) +
            (m.unit ? "（" + m.unit + "）" : "") + " · 只判" + ns.label,
        }));
        prefixed.push({
          insert: ns.ns + ".online", kind: device,
          label: ns.ns + ".online：只判" + ns.label + "在线状态",
        });
      });
      if (prefixed.length) {
        expr.push({ title: "限定设备类型（前缀 + 变量，另一类设备不判定）", kind: device });
        prefixed.forEach((item) => expr.push(item));
      }
      expr.push({
        title: "指定某一台设备：把设备 IP 写在中间，如 server.10.20.1.8.cpu、" +
          "net.10.20.1.5.online；设备不存在或还没采到值的当轮不判定",
        kind: device,
      });
      // 日志规则专用：解析出来的六个字段直接当变量用（不带前缀）
      const logVars = res.log_vars || [];
      if (logVars.length) {
        expr.push({ title: "日志字段（日志监听实例规则专用）", kind: "log" });
        logVars.forEach((v) => expr.push({
          insert: v.key, kind: "log", label: v.key + "：" + v.label,
        }));
        expr.push({
          title: "日志文本比较：contains / icontains / startswith / endswith / lower / upper / len，" +
            "例如 icontains(Message, 'login failed')",
          kind: "log",
        });
      }
      // 连通性规则专用：探测项的判定结果（连续丢包到阈值才算不通）
      const connVars = res.conn_vars || [];
      if (connVars.length) {
        expr.push({ title: "连通性探测项变量（「网络连通性」规则专用）", kind: "conn" });
        connVars.forEach((v) => expr.push({
          insert: v.key, kind: "conn", label: v.key + "：" + v.label,
        }));
      }
      // 模板占位符：内置的通用占位符 + 两类带前缀的指标变量（用分组小标题隔开）
      const tpl = (res.tpl_vars || []).map((v) => ({
        insert: "{" + v.key + "}", label: "{" + v.key + "}：" + v.label,
      }));
      (res.namespaces || []).forEach((ns) => {
        const list = ns.metrics || [];
        if (!list.length) return;
        tpl.push({ title: ns.label + "指标", kind: device });
        list.forEach((m) => tpl.push({
          insert: "{" + ns.ns + "." + m.var_name + "}", kind: device,
          label: "{" + ns.ns + "." + m.var_name + "}：" + (m.name || m.var_name) +
            (m.unit ? "（" + m.unit + "）" : "") + " · " + m.devices + " 台" + ns.label,
        }));
      });
      tpl.push({
        title: "指定某一台设备：把设备 IP 写在中间，如 {server.10.20.1.8.cpu}、" +
          "{net.10.20.1.5.online}；设备不存在或还没采到值的渲染成空",
        kind: device,
      });
      if (logVars.length) {
        tpl.push({ title: "日志字段（日志监听实例规则专用）", kind: "log" });
        logVars.forEach((v) => tpl.push({
          insert: "{" + v.key + "}", kind: "log", label: "{" + v.key + "}：" + v.label,
        }));
      }
      // 连通性规则的占位符：state / loss / loss_rate / rtt，外加 {target} = 目标地址 ip2
      const connTpl = res.conn_tpl_vars || [];
      if (connTpl.length) {
        tpl.push({ title: "连通性探测项占位符（「网络连通性」规则专用）", kind: "conn" });
        connTpl.forEach((v) => tpl.push({
          insert: "{" + v.key + "}", kind: "conn", label: "{" + v.key + "}：" + v.label,
        }));
      }
      S.ruleVarCache.all = { expr: expr, tpl: tpl, recover: tpl };
    }
    // 只列当前「适用对象」用得上的：日志字段给设备规则看只会添乱
    const kind = curRuleKind();
    const list = (S.ruleVarCache.all[which] || []).filter((e) => !e.kind || e.kind === kind);
    if (kind !== "log") return list;
    // 日志规则里 {ip} 由「日志字段」组给出（= 这条日志的来源 IP）；通用组那条
    // 「{ip}：设备地址」说的是同一件事的另一种说法，重复列两条只会让人挑花眼
    const logInserts = {};
    list.forEach((e) => { if (e.kind === "log" && e.insert) logInserts[e.insert] = true; });
    return list.filter((e) => e.kind || !e.insert || !logInserts[e.insert]);
  }

  async function toggleRuleVars(target) {
    const which = target === "expr" ? "expr" : target === "recover" ? "recover" : "tpl";
    const panel = which === "expr" ? $("#rule-expr-vars")
      : which === "recover" ? $("#rule-recover-vars") : $("#rule-tpl-vars");
    if (!panel) return;
    const wasOpen = !panel.classList.contains("hidden");
    ["#rule-expr-vars", "#rule-tpl-vars", "#rule-recover-vars"].forEach((s) => {
      const el = $(s);
      if (el) el.classList.add("hidden");
    });
    if (wasOpen) return; // 再点一次收起

    panel.innerHTML = "<div class='pick-title'>加载中…</div>";
    panel.classList.remove("hidden");
    try {
      const list = await ruleVarList(which);
      if (!list.length) {
        panel.innerHTML = "<div class='pick-title'>暂无可用变量。请先到「网络设备监控 → 设备详情」" +
          "为设备添加监控指标，或到「服务器监控」添加服务器。</div>";
        return;
      }
      // 以分组小标题（title）为界，把变量切成几块渲染
      const blocks = [];
      let chips = [];
      const flush = () => {
        if (!chips.length) return;
        blocks.push("<div class='pick-chips'>" + chips.map((item) =>
          "<button type='button' class='pick-chip' data-act='rule-var-ins' data-target='" + which +
          "' data-insert='" + esc(item.insert) + "'>" + esc(item.label) + "</button>").join("") +
          "</div>");
        chips = [];
      };
      list.forEach((item) => {
        if (item.title) { flush(); blocks.push("<div class='pick-title'>" + esc(item.title) + "</div>"); }
        else chips.push(item);
      });
      flush();
      panel.innerHTML = "<div class='pick-title'>点击即可插入到" +
        (which === "expr" ? "触发表达式" : which === "recover" ? "恢复消息模板" : "告警内容模板") +
        "的光标位置</div>" + blocks.join("");
    } catch (e) {
      panel.innerHTML = "<div class='pick-title expr-bad'>" + esc(e.message) + "</div>";
    }
  }

  /** 在输入框 / 文本域的光标处插入文本。 */
  function insertAtCursor(el, text) {
    if (!el || !text) return;
    const value = String(el.value || "");
    const start = typeof el.selectionStart === "number" ? el.selectionStart : value.length;
    const end = typeof el.selectionEnd === "number" ? el.selectionEnd : start;
    el.value = value.slice(0, start) + text + value.slice(end);
    const pos = start + text.length;
    try { el.focus(); el.setSelectionRange(pos, pos); } catch (e) { /* 该控件不支持选区 */ }
  }

  function insertRuleVar(el) {
    const target = el.dataset.target === "expr" ? "expr"
      : el.dataset.target === "recover" ? "recover" : "tpl";
    const box = target === "expr" ? $("#rule-expr")
      : target === "recover" ? $("#rule-recover-tpl") : $("#rule-tpl");
    insertAtCursor(box, el.dataset.insert || "");
    if (target === "expr") checkExpr();
  }

  async function checkExpr() {
    const msg = $("#rule-expr-msg");
    if (!msg) return;
    const expr = String((($("#rule-expr") || {}).value) || "").trim();
    if (!expr) { msg.innerHTML = "<span class='muted small'>留空表示不自动触发（仅保留规则配置）</span>"; return; }
    try {
      const res = await api("/api/monitor/expr/check", {
        method: "POST",
        body: {
          expr: expr,
          content_tpl: String((($("#rule-tpl") || {}).value) || ""),
          name: String((($("#rule-name") || {}).value) || ""),
        },
      });
      const r = res.result || {};
      if (r.valid) {
        const vars = (r.variables || []).map((v) => "<span class='var-name'>" + esc(v) + "</span>").join(" ");
        msg.innerHTML = "<span class='expr-ok'>✓ 表达式合法</span>" +
          (vars ? " <span class='muted small'>涉及变量：</span> " + vars : "");
      } else {
        msg.innerHTML = "<span class='expr-bad'>✗ " + esc(r.error || "表达式不合法") + "</span>";
      }
    } catch (e) {
      msg.innerHTML = "<span class='expr-bad'>" + esc(e.message) + "</span>";
    }
  }

  /** 预览推送文案：按钮上的 data-kind=recover 时预览「恢复消息模板」。 */
  async function previewRule(el) {
    const kind = el && el.dataset && el.dataset.kind === "recover" ? "recover" : "alert";
    const box = kind === "recover" ? $("#rule-recover-preview") : $("#rule-preview");
    if (!box) return;
    box.innerHTML = "生成中…";
    try {
      const res = await api("/api/monitor/alert-rules/preview", {
        method: "POST",
        body: {
          kind: kind,
          // 连通性规则的占位符（{target} / {loss} …）要用探测项的数据渲染
          device_kind: curRuleKind(),
          content_tpl: String((($("#rule-tpl") || {}).value) || ""),
          recover_tpl: String((($("#rule-recover-tpl") || {}).value) || ""),
        },
      });
      box.innerHTML = "<div class='block-title' style='margin:8px 0 6px'>" +
        (kind === "recover" ? "恢复消息预览" : "推送内容预览") + "</div>" +
        "<div class='expr'>" + esc(res.content || "（空）") + "</div>";
    } catch (e) {
      box.innerHTML = "<span class='expr-bad'>" + esc(e.message) + "</span>";
    }
  }

  async function saveRule() {
    const id = String((($("#rule-id") || {}).value) || "");
    // 勾选的候选带上类型（net:3 / server:2 / log:4）：设备与实例的 id 会重复
    const kind = curRuleKind();
    const refs = pickedDeviceIds();
    const scope = String((($("#rule-scope") || {}).value) || "all");
    const chs = [];
    if (($("#rule-ch-dingtalk") || {}).checked) chs.push("dingtalk");
    if (($("#rule-ch-feishu") || {}).checked) chs.push("feishu");
    // 设备规则里，老数据可能限定了单一类型（server / net），编辑时保持原样不动
    const prev = id ? (S.rules.filter((x) => String(x.id) === String(id))[0] || {}) : {};
    const prevKind = String(prev.device_kind || "");
    const body = {
      name: String((($("#rule-name") || {}).value) || "").trim(),
      level: String((($("#rule-level") || {}).value) || "警告"),
      device_kind: kind === "log" ? "log"
        : (kind === "conn" ? "conn" : (prevKind === "log" || prevKind === "conn" ? "" : prevKind)),
      scope: scope,
      device_ids: scope === "device" ? refs : [],
      expr: String((($("#rule-expr") || {}).value) || "").trim(),
      duration_sec: Number((($("#rule-duration") || {}).value) || 0),
      channels: chs,
      content_tpl: String((($("#rule-tpl") || {}).value) || ""),
      recover_tpl: String((($("#rule-recover-tpl") || {}).value) || ""),
      recover_enabled: ($("#rule-recover-enabled") || {}).checked ? 1 : 0,
      enabled: ($("#rule-enabled") || {}).checked ? 1 : 0,
    };
    if (!body.name) { flash("规则名称不能为空"); return; }
    if (!chs.length) { flash("请至少选择一个推送通道"); return; }
    try {
      if (id) await api("/api/monitor/alert-rules/" + id, { method: "PUT", body: body });
      else await api("/api/monitor/alert-rules", { method: "POST", body: body });
      closeModal();
      await loadRules();
      flash("规则已保存", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function toggleRule(id) {
    const r = S.rules.filter((x) => String(x.id) === String(id))[0];
    if (!r) return;
    try {
      await api("/api/monitor/alert-rules/" + id, { method: "PUT", body: { enabled: r.enabled ? 0 : 1 } });
      await loadRules();
      flash("规则已" + (r.enabled ? "停用" : "启用"), "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function delRule(id) {
    const r = S.rules.filter((x) => String(x.id) === String(id))[0];
    if (!(await confirmModal({
      title: "删除告警规则",
      text: "确定删除规则「" + esc((r && r.name) || id) + "」？",
      note: "删除后该规则的告警状态一并清除，已产生的告警记录保留。",
      okText: "删除规则",
    }))) return;
    try {
      await api("/api/monitor/alert-rules/" + id, { method: "DELETE" });
      await loadRules();
      flash("规则已删除", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /* ------------------------------------------- 规则测试推送 ---- */
  /**
   * 打开「测试推送」弹窗：选一台范围内的设备（网络设备 / 服务器），或用所选监听
   * 实例上最近的一条日志渲染告警模板，发到该规则已配置的通道，并回显结果。
   */
  async function testRule(ruleId) {
    const r = S.rules.filter((x) => String(x.id) === String(ruleId))[0];
    if (!r) return;
    const kind = ruleKindOf(r);
    await ensureDevices();
    await ensureServers();
    if (kind === "log") await ensureLogListeners();
    if (kind === "conn") await ensureConnTasks();
    // 候选按规则类型给：设备规则合两类设备（net:3 / server:2），日志规则只给实例（log:4）
    const refs = ((r && r.device_refs) || []).slice();
    const list = [];
    rulePickGroups(kind).forEach((g) => {
      rulePickItems(g).forEach((d) => {
        if (!d.enabled) return;
        const ref = ruleDeviceRef(g.ns, d);
        if (refs.length && refs.indexOf(ref) < 0) return;
        list.push({ ref: ref, label: g.label, item: d, ns: g.ns });
      });
    });
    if (!list.length) {
      flash(kind === "conn"
        ? "规则生效范围内没有已启用的探测任务，无法测试推送"
        : (kind === "log"
          ? "规则生效范围内没有已启用的日志监听实例，无法测试推送"
          : "规则生效范围内没有已启用的设备或服务器，无法测试推送"));
      return;
    }
    const opts = list.map((row) => {
      const addr = pickItemAddr(row.item, row.ns);
      return "<option value='" + esc(row.ref) + "'>" + esc(row.label + "｜" + pickItemName(row.item) +
        (row.item.name && addr ? "（" + addr + "）" : "")) + "</option>";
    }).join("");
    openModal(modalShell({
      title: "测试告警推送：" + esc(r.name),
      sub: kind === "log"
        ? "用所选实例上最近的一条日志渲染推送文案，再发送到该规则配置的推送通道"
        : "用所选设备的实时取值渲染推送文案，再发送到该规则配置的推送通道",
      body:
        "<div class='field'><label>消息类型</label>" +
          "<select id='rt-kind' style='width:100%'>" +
            "<option value='alert'>告警消息（条件触发时推送）</option>" +
            "<option value='recover'>恢复消息（条件恢复正常时推送）</option>" +
          "</select></div>" +
        "<div class='field'><label>生效范围</label>" +
          "<div>" + esc(scopeText(r)) +
          (kind === "log"
            ? " <span class='muted small'>逐条日志判定，命中就告警</span>"
            : " <span class='muted small'>两类设备一起判定，谁触发就对谁告警</span>") +
          "</div></div>" +
        "<div class='field'><label>" +
          (kind === "log" ? "测试监听实例" : "测试设备 / 服务器") + "</label>" +
          "<select id='rt-device' style='width:100%'>" + opts + "</select>" +
          "<div class='var-suggest'>" +
          (kind === "log"
            ? "只列出规则生效范围内、且已启用的监听实例；实例上还没有日志时用一条样本渲染。"
            : "只列出规则生效范围内、且已启用的设备与服务器。") +
          "</div></div>" +
        "<div class='block-hint'>" +
          "推送通道：" + esc(channelText(r.channels)) + "<br>" +
          "告警级别：" + esc(r.level || "警告") + "<br>" +
          "触发表达式：" + esc(r.expr || "（未设置）") + "<br>" +
          "告警内容模板：" + esc(r.content_tpl || "（使用默认模板）") + "<br>" +
          "恢复消息：" + (r.recover_enabled === undefined || Number(r.recover_enabled) !== 0
            ? "开启" : "已关闭（只推告警）") + "<br>" +
          "恢复消息模板：" + esc(r.recover_tpl || "（使用默认模板）") + "</div>" +
        "<div id='rt-msg' class='block-hint'></div>",
      foot:
        "<button class='btn' data-act='modal-close'>关闭</button>" +
        "<button class='btn primary' data-act='rule-test-run' data-id='" + esc(r.id) + "'>发送测试消息</button>",
    }));
  }

  async function runRuleTest(ruleId) {
    const box = $("#rt-msg");
    const deviceRef = String((($("#rt-device") || {}).value) || "");
    const recover = String((($("#rt-kind") || {}).value) || "alert") === "recover";
    const rule = S.rules.filter((x) => String(x.id) === String(ruleId))[0];
    const isLog = ruleKindOf(rule) === "log";
    if (box) {
      box.innerHTML = "<div class='muted small'>正在读取" +
        (isLog ? "最近一条日志" : "设备取值") + "并推送，请稍候…</div>";
    }
    try {
      const res = await api("/api/monitor/alert-rules/" + ruleId + "/test", {
        method: "POST",
        body: { device_ref: deviceRef, kind: recover ? "recover" : "alert" },
      });
      const results = (res.results || []).map((item) =>
        "<div class='" + (item.ok ? "expr-ok" : "expr-bad") + "'>" +
        (item.ok ? "✓ " : "✗ ") + esc(item.name || item.kind) +
        (item.ok ? " 推送成功" : " 推送失败：" + esc(item.error || "未知错误")) +
        (item.ok && item.notice ? "（" + esc(item.notice) + "）" : "") +
        "</div>").join("");
      const values = Object.keys(res.values || {}).map((key) =>
        "<span class='var-name'>" + esc(key) + " = " +
        esc(res.values[key] === null || res.values[key] === undefined ? "--" : fmtVal(res.values[key])) +
        "</span>").join(" ");
      if (box) {
        box.innerHTML =
          "<div class='alert " + (res.online ? "ok" : "error") + "' style='margin:8px 0'>" +
            esc(res.online
              ? (isLog
                ? "已用该监听实例上最近的一条日志渲染模板。"
                : "已从" + kindName((res.device || {}).ns) + "读取到实时取值。")
              : "实时取值读取失败，已改用最近一次采集值：" + (res.live_error || "")) +
          "</div>" +
          "<div class='block-title' style='margin:10px 0 4px'>推送标题</div>" +
          "<div class='expr'>" + esc(res.title || "") + "</div>" +
          "<div class='block-title' style='margin:10px 0 4px'>推送内容</div>" +
          "<div class='expr'>" + esc(res.content || "（空）") + "</div>" +
          (values
            ? "<div class='block-title' style='margin:10px 0 4px'>参与判定的取值</div>" +
              "<div class='var-list'>" + values + "</div>"
            : "") +
          "<div class='block-title' style='margin:10px 0 4px'>通道结果</div>" +
          (results || "<div class='muted small'>没有可用的推送通道。</div>");
      }
    } catch (e) {
      if (box) box.innerHTML = "<div class='alert error' style='margin:8px 0'>" + esc(e.message) + "</div>";
    }
  }

  /* ======================= 告警推送通道 ======================= */

  const WH_KINDS = [["dingtalk", "钉钉"], ["feishu", "飞书"]];

  function whLabel(kind) {
    const hit = WH_KINDS.filter((x) => x[0] === kind)[0];
    return hit ? hit[1] : kind;
  }

  /* 告警方式二选一：webhook = 群机器人纯文本，ws = 飞书自建应用卡片 + 长连接 */
  const ALERT_MODES = [
    ["webhook", "Webhook 模式", "钉钉 / 飞书群机器人 Webhook，发纯文本消息"],
    ["ws", "长连接模式", "飞书自建应用发彩色卡片，按钮经长连接回收（可确认 / 静默）"],
  ];

  function savedAlertMode() {
    const wh = (S.settings || {}).webhook || {};
    const mode = String(wh.alert_mode || "").trim().toLowerCase();
    if (mode === "webhook" || mode === "ws") return mode;
    // 后端按同一套规则兜底，保证没保存过新字段的机器显示正确
    return wh.feishu_ws_enabled ? "ws" : "webhook";
  }

  /* 「告警功能 / 告警方式」两个控件的当前值：保存任意一张表都带上，
     免得改了单选框忘了点「保存设置」，被别的保存动作冲掉 */
  function alertSettingPayload() {
    const box = $("#alert-enabled");
    const picked = document.querySelector("input[name='alert-mode']:checked");
    const data = {};
    if (box) data.alert_enabled = !!box.checked;
    if (picked) data.alert_mode = picked.value;
    return data;
  }

  function renderAlertMode() {
    const wh = (S.settings || {}).webhook || {};
    const enabled = wh.alert_enabled === undefined ? true : !!wh.alert_enabled;
    const mode = savedAlertMode();
    const ck = $("#alert-enabled");
    if (ck) ck.checked = enabled;
    const radio = $("#alert-mode-" + mode);
    if (radio) radio.checked = true;
    const enabledDesc = $("#alert-enabled-desc");
    if (enabledDesc) {
      enabledDesc.innerHTML = enabled
        ? "<span class='badge on'>已开启</span>"
        : "<span class='badge off'>已关闭</span> 不再推送任何告警";
    }
    const modeDesc = $("#alert-mode-desc");
    if (modeDesc) {
      const hit = ALERT_MODES.filter((x) => x[0] === mode)[0];
      const wsBox = mode === "ws"
        ? " <span id='alert-ws-state'>" + feishuWsState((S.status || {}).feishu_ws) + "</span>"
        : "";
      modeDesc.innerHTML = "<span class='badge ip'>" + esc(hit[1]) + "</span> " +
        esc(hit[2]) + wsBox;
    }
    toggleAlertModeCards(mode);
  }

  /* 两张明细表跟着告警方式显示：Webhook 模式看机器人地址，长连接模式看自建应用 */
  function toggleAlertModeCards(mode) {
    const whCard = $("#wh-card-webhook");
    const wsCard = $("#wh-card-ws");
    if (whCard) whCard.classList.toggle("hidden", mode !== "webhook");
    if (wsCard) wsCard.classList.toggle("hidden", mode !== "ws");
  }

  async function saveAlertSettings() {
    const box = $("#alert-enabled");
    const picked = document.querySelector("input[name='alert-mode']:checked");
    const mode = picked ? picked.value : savedAlertMode();
    if (mode === "ws" && !feishuAppReady()) {
      flash("「长连接模式」需要飞书自建应用：请先在下面填齐 App ID / App Secret / 目标群 chat_id");
    }
    try {
      const res = await api("/api/monitor/settings", {
        method: "PUT",
        body: { webhook: { alert_enabled: !!(box && box.checked), alert_mode: mode } },
      });
      S.settings = res.settings || S.settings;
      const st = await api("/api/monitor/status").catch(() => null);
      if (st && st.status) S.status = st.status;
      renderAlertMode();
      flash((res.messages || []).join("；") || "告警推送设置已保存", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function loadWebhook() {
    try {
      const [res, st] = await Promise.all([
        api("/api/monitor/settings"),
        api("/api/monitor/status").catch(() => ({ status: {} })),
      ]);
      S.settings = res.settings || {};
      S.status = st.status || S.status || {};
      renderAlertMode();
      renderWebhook();
      renderFeishuApp();
      // 长连接会自己重连，停在页面上时定期刷新连接状态
      scheduleRefresh(() => { if (S.page === "dev-alerts") refreshFeishuWs(); });
    } catch (e) {
      flash(e.message);
    }
  }

  async function refreshFeishuWs() {
    try {
      const res = await api("/api/monitor/status");
      S.status = res.status || S.status || {};
      const state = feishuWsState(S.status.feishu_ws);
      ["#whf-ws-state", "#alert-ws-state"].forEach((sel) => {
        const box = $(sel);
        if (box) box.innerHTML = state;
      });
    } catch (e) { /* 状态拿不到不影响配置 */ }
    scheduleRefresh(() => { if (S.page === "dev-alerts") refreshFeishuWs(); });
  }

  function renderWebhook() {
    const body = $("#wh-body");
    if (!body) return;
    const wh = (S.settings || {}).webhook || {};
    body.innerHTML = WH_KINDS.map((pair) => {
      const kind = pair[0];
      return "<tr>" +
        "<td><span class='badge ip'>" + esc(pair[1]) + "机器人</span></td>" +
        "<td><input class='var-input' style='width:100%' id='wh-" + kind +
          "' placeholder='https://.../robot/send?access_token=...' value='" + esc(wh[kind] || "") + "'></td>" +
        "<td class='metric-actions'><button class='btn sm' data-act='wh-test' data-kind='" + kind +
          "'>测试推送</button></td>" +
        "</tr>";
    }).join("");
  }

  async function saveWebhook() {
    const body = { webhook: {} };
    WH_KINDS.forEach((pair) => {
      const el = $("#wh-" + pair[0]);
      body.webhook[pair[0]] = String((el || {}).value || "").trim();
    });
    Object.assign(body.webhook, alertSettingPayload());
    try {
      const res = await api("/api/monitor/settings", { method: "PUT", body: body });
      S.settings = res.settings || S.settings;
      renderAlertMode();
      renderWebhook();
      flash((res.messages || []).join("；") || "推送通道已保存", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /* 飞书自建应用：填齐 App ID / App Secret / chat_id 后，飞书通道改发彩色卡片，
     并且「严重」级别的告警会调用飞书官方的应用内加急（只端内强提醒，不打电话/短信）。 */

  const WHF_FIELDS = [
    ["feishu_app_id", "whf-app-id", "应用 App ID", "cli_xxxxxxxx",
      "开发者后台 → 凭证与基础信息"],
    ["feishu_app_secret", "whf-app-secret", "应用 App Secret", "应用密钥",
      "只保存在本机配置里"],
    ["feishu_chat_id", "whf-chat-id", "目标群 chat_id", "oc_xxxxxxxx",
      "机器人必须已被拉进该群"],
    ["feishu_urgent_ids", "whf-urgent-ids", "加急接收人 open_id", "ou_aaa, ou_bbb",
      "留空则自动取群成员（需 im:chat:readonly）"],
    ["feishu_cmd_users", "whf-cmd-users", "远程执行用户", "ou_aaa, ou_bbb",
      "只有这些飞书用户能 @机器人 执行命令；留空表示谁都不许"],
  ];

  function feishuAppReady() {
    return WHF_FIELDS.slice(0, 3).every((row) =>
      String((($("#" + row[1]) || {}).value) || "").trim());
  }

  /* 飞书长连接：勾上之后告警卡片底部会长出「确认处理 / 静默 1 小时 / 查看详情」，
     点按钮的事件由长连接收回本机处理，不用暴露公网回调地址。 */
  function feishuWsState(ws) {
    ws = ws || {};
    if (!ws.available) {
      return "<span class='badge off'>不可用</span> <span class='muted small'>" +
        esc(ws.note || "未安装 lark-oapi") + "</span>";
    }
    if (!ws.enabled) return "<span class='badge off'>未开启</span>";
    if (ws.connected) {
      return "<span class='badge on'>已连接</span> <span class='muted small'>事件 " +
        esc(num(ws.events, 0)) + " · 操作 " + esc(num(ws.actions, 0)) +
        " · 重连 " + esc(num(ws.reconnects, 0)) + " 次</span>";
    }
    return "<span class='badge off'>未连接</span> <span class='muted small'>" +
      esc(ws.note || ws.last_error || "开启监控后自动重连") + "</span>";
  }

  function renderFeishuApp() {
    const body = $("#wh-feishu-body");
    if (!body) return;
    const wh = (S.settings || {}).webhook || {};
    const rows = WHF_FIELDS.map((row) => {
      const isSecret = row[0] === "feishu_app_secret";
      return "<tr>" +
        "<td>" + esc(row[2]) + "</td>" +
        "<td><input class='var-input' style='width:100%' id='" + row[1] +
          "' type='" + (isSecret ? "password" : "text") +
          "' placeholder='" + esc(row[3]) + "' value='" + esc(wh[row[0]] || "") + "'></td>" +
        "<td class='muted small'>" + esc(row[4]) + "</td>" +
        "</tr>";
    });
    rows.push("<tr>" +
      "<td>长连接</td>" +
      "<td><span id='whf-ws-state'>" + feishuWsState((S.status || {}).feishu_ws) +
        "</span></td>" +
      "<td class='muted small'>选「长连接模式」并保存后自动连接；免公网地址，" +
        "需在开放平台把事件订阅方式选为「使用长连接接收事件」并订阅卡片回传交互</td>" +
      "</tr>");
    rows.push("<tr>" +
      "<td>远程执行</td>" +
      "<td><label class='ck'><input type='checkbox' id='whf-cmd-enabled'" +
        (wh.feishu_cmd_enabled ? " checked" : "") +
        "> 允许群里 @机器人 执行命令</label></td>" +
      "<td class='muted small'>还要在开放平台加事件「接收消息 im.message.receive_v1」" +
        "和权限 im:message.group_at_msg:readonly；改配置 / 重启类模板会再确认一次</td>" +
      "</tr>");
    body.innerHTML = rows.join("");

    // 开关和文本框都即时落盘：这类设置改完就要生效，不该再逼人点一次保存
    const cmdBox = $("#whf-cmd-enabled");
    if (cmdBox) {
      cmdBox.addEventListener("change", async () => {
        if (await saveFeishuApp(true)) {
          flash("远程执行已" + (cmdBox.checked ? "开启" : "关闭"), "ok");
        }
      });
    }
    const cmdUsers = $("#whf-cmd-users");
    if (cmdUsers) {
      const before = String(wh.feishu_cmd_users || "").trim();
      cmdUsers.addEventListener("blur", async () => {
        if (cmdUsers.value.trim() === before) return;
        if (await saveFeishuApp(true)) flash("远程执行用户已保存", "ok");
      });
    }
  }

  async function saveFeishuApp(silent) {
    const body = { webhook: {} };
    WHF_FIELDS.forEach((row) => {
      body.webhook[row[0]] = String((($("#" + row[1]) || {}).value) || "").trim();
    });
    const cmdBox = $("#whf-cmd-enabled");
    if (cmdBox) body.webhook.feishu_cmd_enabled = !!cmdBox.checked;
    Object.assign(body.webhook, alertSettingPayload());
    try {
      const res = await api("/api/monitor/settings", { method: "PUT", body: body });
      S.settings = res.settings || S.settings;
      // 后端会按新配置重连长连接，这里把最新状态取回来
      const st = await api("/api/monitor/status").catch(() => null);
      if (st && st.status) S.status = st.status;
      if (!silent) {
        renderAlertMode();
        renderFeishuApp();
        flash((res.messages || []).join("；") || "飞书应用配置已保存", "ok");
      }
      return true;
    } catch (e) {
      flash(e.message);
      return false;
    }
  }

  async function testFeishuApp() {
    if (!feishuAppReady()) {
      flash("请先填齐「应用 App ID / App Secret / 目标群 chat_id」再测试");
      return;
    }
    // 后端测试用的是已保存的配置，所以先落盘再发
    if (!(await saveFeishuApp(true))) return;
    try {
      const res = await api("/api/monitor/webhook/test",
        { method: "POST", body: { kind: "feishu", level: "严重" } });
      flash("测试卡片已发送（严重级别，含官方加急）" +
        (res.notice ? "：" + res.notice : "") +
        (res.alert_disabled ? "。注意：告警功能开关当前是关闭的，正式告警不会推送" : ""), "ok");
    } catch (e) {
      flash("飞书测试推送失败：" + e.message);
    }
  }

  async function testFeishuImage() {
    if (!feishuAppReady()) {
      flash("请先填齐「应用 App ID / App Secret / 目标群 chat_id」再自检");
      return;
    }
    // 自检读的是已保存的配置，先落盘
    if (!(await saveFeishuApp(true))) return;
    try {
      const res = await api("/api/monitor/webhook/feishu-image-test", { method: "POST" });
      flash("图片上传自检通过（" + num(res.bytes, 0) + " 字节），图片链路是通的；" +
        "若群里还是没图，看通知任务的「最近错误」里卡片图的报错", "ok");
    } catch (e) {
      flash("图片上传自检失败：" + e.message);
    }
  }

  async function testWebhook(kind) {
    const kinds = kind ? [kind] : WH_KINDS.map((x) => x[0]);
    let sent = 0;
    let skipped = 0;
    let off = false;
    for (let i = 0; i < kinds.length; i += 1) {
      const k = kinds[i];
      const url = String((($("#wh-" + k) || {}).value) || "").trim();
      // 长连接模式下飞书走自建应用，即便没填 Webhook 地址也能测
      const useApp = k === "feishu" && savedAlertMode() === "ws" && feishuAppReady();
      if (!url && !useApp) {
        if (kind) { flash("请先填写「" + whLabel(k) + "」的 Webhook 地址再测试"); return; }
        skipped += 1;
        continue;
      }
      try {
        const res = await api("/api/monitor/webhook/test",
          { method: "POST", body: { kind: k, url: url } });
        if (res.alert_disabled) off = true;
        sent += 1;
      } catch (e) {
        flash("「" + whLabel(k) + "」测试推送失败：" + e.message);
        return;
      }
    }
    if (sent) {
      flash("测试消息已发送（" + sent + " 个通道），请到群里确认" +
        (skipped ? "；另有 " + skipped + " 个通道未配置地址" : "") +
        (off ? "。注意：告警功能开关当前是关闭的，正式告警不会推送" : ""), "ok");
    } else {
      flash("还没有配置可用的 Webhook 地址");
    }
  }

  /* ======================= 网络连通性 ======================= */

  /**
   * 数据结构（后端 /api/monitor/conn-devs 的原样返回）：
   *   探测设备 = { id, device_id, device_name, device_ip, vendor, interval,
   *               fail_times, enabled, ssh_ok, ssh_error, last_ts, remark,
   *               device_missing, items: [...] }
   *   探测项   = { id, dev_id, src_ip(ip1), dst_ip(ip2), enabled, state,
   *               rtt, loss_count, last_ts, remark }
   * 列表页、规则弹窗的候选、推送测试都读 S.connDevs。
   */

  /** 探测项的名字：设备 + 路径。规则候选与测试下拉都用它。 */
  function connItemName(dev, item) {
    return (dev.device_name || dev.device_ip || "设备") + " · " +
      ((item && item.src_ip) || "--") + " → " + ((item && item.dst_ip) || "--");
  }

  /** 把「探测设备 → 探测项」拍平成一维，供告警规则的候选与推送测试使用。 */
  function connFlatItems() {
    const out = [];
    (S.connDevs || []).forEach((d) => {
      (d.items || []).forEach((it) => {
        out.push(Object.assign({}, it, {
          name: connItemName(d, it),
          dev_id: d.id,
          device_id: d.device_id,
          device_name: d.device_name,
          device_ip: d.device_ip,
          vendor: d.vendor,
          interval: d.interval,
          fail_times: d.fail_times,
          dev_enabled: d.enabled,
          enabled: (d.enabled && it.enabled) ? 1 : 0,
        }));
      });
    });
    return out;
  }

  /** 一台设备的探测结果汇总：几通、几丢、几个判定不了、几个还没探过。 */
  function connDevSummary(d) {
    const items = (d.items || []).filter((x) => x.enabled);
    if (!(d.items || []).length) return "<span class='badge off'>暂无探测项</span>";
    if (!items.length) return "<span class='badge off'>探测项全停用</span>";
    const ok = items.filter((x) => x.state === "ok").length;
    const lost = items.filter((x) => x.state === "lost").length;
    const err = items.filter((x) => x.state === "error").length;
    const un = items.length - ok - lost - err;
    const parts = [];
    if (ok) parts.push("<span class='badge on'>通 " + ok + "</span>");
    if (lost) parts.push("<span class='badge crit'>丢包 " + lost + "</span>");
    if (err) parts.push("<span class='badge warn'>探测失败 " + err + "</span>");
    if (un) parts.push("<span class='badge off'>未探测 " + un + "</span>");
    return parts.join(" ");
  }

  /**
   * 探测设备清单：列表页、规则弹窗的候选、规则测试都要用。
   * 取完同步拍平一份 S.connItems，给「告警规则 → 适用对象：网络连通性」当候选。
   */
  async function ensureConnTasks() {
    if (!(S.connDevs || []).length) {
      try {
        const res = await api("/api/monitor/conn-devs");
        S.connDevs = res.items || [];
      } catch (e) {
        S.connDevs = [];
      }
    }
    S.connItems = connFlatItems();
    return S.connDevs;
  }

  async function loadConnTasks(reset) {
    flash("");
    if (reset || !(S.connDevs || []).length) {
      try {
        const res = await api("/api/monitor/conn-devs");
        S.connDevs = res.items || [];
      } catch (e) {
        flash(e.message);
      }
    }
    S.connItems = connFlatItems();
    renderConnTasks();
  }

  /**
   * 厂商分组：设备上的 ping 语法不一样。
   * H3C / 华为（Comware、VRP）是 ping -a 源 目标；思科 / 锐捷是 ping 目标 source 源。
   * 厂商为空时按 H3C 语法下发，再看回显兜底判断。
   */
  function connFamily(vendor) {
    const v = String(vendor || "").toUpperCase();
    if (v.indexOf("CISCO") >= 0 || v.indexOf("思科") >= 0) return "cisco";
    if (v.indexOf("RUIJIE") >= 0 || v.indexOf("锐捷") >= 0 || v.indexOf("RGOS") >= 0) return "ruijie";
    return "h3c";
  }

  /**
   * 实际下发到设备上的 ping 命令。
   * item 是探测项（带 src_ip / dst_ip），dev 是执行 ping 的设备（对象或 vendor 字符串）。
   * count 是每条命令发送的包数：优先用显式传入的，其次探测项上的，最后取设备上的。
   */
  function connCmdText(item, dev, count) {
    const vendor = (dev && typeof dev === "object") ? dev.vendor : dev;
    const src = (item && item.src_ip) || "";
    const dst = (item && item.dst_ip) || "";
    let n = count;
    if (n === undefined || n === null || n === "") n = item && item.packet_count;
    if (n === undefined || n === null || n === "") {
      n = (dev && typeof dev === "object") ? dev.packet_count : 0;
    }
    n = Number(n) || 0;
    return connFamily(vendor) === "h3c"
      ? "ping" + (n > 0 ? " -c " + n : "") + " -a " + src + " " + dst
      : "ping " + dst + " source " + src + (n > 0 ? " repeat " + n : "");
  }

  /** 每次探测发送的包数：库里的值，缺省按 5 个包。 */
  function connPacketCount(d) {
    const n = Number(d && d.packet_count) || 0;
    return n > 0 ? n : 5;
  }

  function connTimeText(ts) {
    const n = Number(ts);
    if (!n) return "";
    const d = new Date(n * 1000);
    const p = (x) => (x < 10 ? "0" + x : String(x));
    return p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " +
      p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }

  function connStateBadge(t) {
    if (!t.enabled) return "<span class='badge off'>已停用</span>";
    if (t.state === "lost") return "<span class='badge crit'>丢包</span>";
    // error：这一轮 ping 命令没跑成，判定不了通不通 —— 不能显示成「连通」
    if (t.state === "error") {
      return "<span class='badge warn'" +
        (t.last_error ? " title='" + esc(t.last_error) + "'" : "") + ">探测失败</span>";
    }
    if (t.state === "ok") return "<span class='badge on'>连通</span>";
    return "<span class='badge off'>未探测</span>";
  }

  /** 最近一次探测的结果文案。 */
  function connLastText(t) {
    if (!t.last_ts) return "尚未探测";
    const when = connTimeText(t.last_ts);
    if (t.state === "error") {
      return when + " · 判定不了" + (t.last_error ? "：" + esc(t.last_error) : "");
    }
    if (t.state === "ok") return when + " · 通" + (Number(t.rtt) >= 0 ? " " + t.rtt + " ms" : "");
    if (t.state === "lost") return when + " · 丢包";
    return when;
  }

  /**
   * 探测设备与它下面挂的探测项，按设备分组展示。
   * 一台设备 = 一次 SSH 会话，会话里把该设备下的探测项挨个 ping 一遍。
   */
  function renderConnTasks() {
    const body = $("#conn-body");
    if (!body) return;
    const kw = String(S.conn.keyword || "").toLowerCase();
    const st = String(S.conn.state || "");
    const en = String(S.conn.enabled || "");
    const devs = S.connDevs || [];
    const blocks = [];
    devs.forEach((d) => {
      const kwDev = kw && [d.device_name, d.device_ip, d.vendor, d.remark]
        .join(" ").toLowerCase().indexOf(kw) >= 0;
      const items = (d.items || []).filter((it) => {
        if (st && String(it.state || "unknown") !== st) return false;
        if (en !== "" && String(it.enabled ? 1 : 0) !== en) return false;
        if (!kw || kwDev) return true;
        return [it.src_ip, it.dst_ip, it.remark, connItemName(d, it)]
          .join(" ").toLowerCase().indexOf(kw) >= 0;
      });
      if ((kw || st || en !== "") && !items.length && !kwDev) return;
      blocks.push({ dev: d, items: items });
    });
    const itemTotal = devs.reduce((n, d) => n + (d.items || []).length, 0);
    const shown = blocks.reduce((n, b) => n + b.items.length, 0);
    const cnt = $("#conn-count");
    if (cnt) {
      cnt.textContent = "共 " + devs.length + " 台探测设备 / " + itemTotal + " 条探测项" +
        (shown === itemTotal ? "" : "，筛选出 " + shown + " 条");
    }
    if (!blocks.length) {
      body.innerHTML = "<tr><td colspan='9' style='text-align:center;color:#94a3b8;padding:24px'>" +
        (devs.length ? "没有符合筛选条件的探测项" : "还没有探测设备，点右上角「+ 添加探测设备」创建") +
        "</td></tr>";
      return;
    }
    body.innerHTML = blocks.map((b) => {
      const d = b.dev;
      const rows = [];
      rows.push("<tr class='conn-dev-row'><td colspan='9'>" +
        "<div class='conn-dev-bar'>" +
          "<span class='conn-dev-caret'>" + (b.items.length ? "▾" : "▸") + "</span>" +
          "<span class='dev-name'>" + esc(d.device_name || d.device_ip || ("设备 " + d.id)) + "</span>" +
          "<span class='mono muted'>" + esc(d.device_ip || "") + "</span>" +
          (d.vendor ? "<span class='badge proto'>" + esc(d.vendor) + "</span>" : "") +
          (d.enabled
            ? (d.ssh_ok
              ? "<span class='badge on'>SSH 正常</span>"
              : "<span class='badge warn'>SSH 未验证</span>")
            : "<span class='badge off'>已停用</span>") +
          "<span class='conn-dev-meta'>每 " + esc(String(d.interval || 30)) + " 秒 · 连续丢包 " +
            esc(String(d.fail_times || 2)) + " 次告警 · 每次 " +
            esc(String(connPacketCount(d))) + " 个包</span>" +
          "<span class='conn-dev-meta'>" + connDevSummary(d) + "</span>" +
          "<span class='conn-dev-actions'>" +
            "<button class='btn sm' data-act='conn-test-dev' data-id='" + esc(d.id) + "'>测试该设备</button> " +
            "<button class='btn sm' data-act='conn-add-item' data-id='" + esc(d.id) + "'>+ 探测项</button> " +
            "<button class='btn sm' data-act='conn-edit-dev' data-id='" + esc(d.id) + "'>编辑</button> " +
            "<button class='btn sm' data-act='conn-toggle-dev' data-id='" + esc(d.id) + "'>" +
              (d.enabled ? "停用" : "启用") + "</button> " +
            "<button class='btn sm danger' data-act='conn-del-dev' data-id='" + esc(d.id) + "'>删除</button>" +
          "</span>" +
        "</div></td></tr>");
      if (!b.items.length) {
        rows.push("<tr class='conn-item-row'><td></td><td colspan='8' class='conn-empty'>" +
          "这台设备下还没有探测项，点「+ 探测项」添加 ip1 → ip2</td></tr>");
        return rows.join("");
      }
      b.items.forEach((it) => {
        const on = !!(d.enabled && it.enabled);
        rows.push("<tr class='conn-item-row'><td><div class='conn-item-name'>" +
          esc(it.remark || "探测项") + "</div><div class='dev-sub'>#" + esc(String(it.id)) + "</div></td>" +
          "<td><span class='conn-path'><span class='mono'>" + esc(it.src_ip || "--") + "</span>" +
            "<span class='arrow'>→</span><span class='mono'>" + esc(it.dst_ip || "--") + "</span></span></td>" +
          "<td><span class='conn-cmd'>" + esc(connCmdText(it, d)) + "</span></td>" +
          "<td class='small'><span class='muted'>同上</span></td>" +
          "<td class='small'><span class='muted'>同上</span></td>" +
          "<td><span class='conn-state'><i class='conn-state-dot " +
            esc(on ? (it.state || "unknown") : "unknown") + "'></i>" +
            connStateBadge({ enabled: on, state: it.state }) + "</span>" +
            (on && Number(it.loss_count) > 0
              ? "<div class='conn-loss'>连续失败 " + esc(String(it.loss_count)) + " 次</div>" : "") +
          "</td>" +
          "<td class='small'>" + esc(connLastText(it)) + "</td>" +
          "<td>" + (it.enabled
            ? "<span class='badge on'>启用</span>" : "<span class='badge off'>停用</span>") + "</td>" +
          "<td class='metric-actions'>" +
            "<button class='btn sm' data-act='conn-test-item' data-dev='" + esc(d.id) +
              "' data-id='" + esc(it.id) + "'>测试</button> " +
            "<button class='btn sm' data-act='conn-edit-item' data-dev='" + esc(d.id) +
              "' data-id='" + esc(it.id) + "'>编辑</button> " +
            "<button class='btn sm' data-act='conn-toggle-item' data-dev='" + esc(d.id) +
              "' data-id='" + esc(it.id) + "'>" + (it.enabled ? "停用" : "启用") + "</button> " +
            "<button class='btn sm danger' data-act='conn-del-item' data-dev='" + esc(d.id) +
              "' data-id='" + esc(it.id) + "'>删除</button>" +
          "</td></tr>");
      });
      return rows.join("");
    }).join("");
  }

  /** 源设备下拉：只列监控里加过的设备（执行 ping 的那台）。 */
  function connDeviceOptions(t) {
    const cur = t ? String(t.device_id || "") : "";
    const opts = ["<option value=''>请选择执行 ping 的源设备</option>"];
    (S.devices || []).forEach((d) => {
      if (!d) return;
      const val = String(d.id);
      opts.push("<option value='" + esc(val) + "'" + (val === cur ? " selected" : "") + ">" +
        esc(d.name || d.ip || ("设备 " + d.id)) + "（" + esc(d.ip || "--") + "）" +
        (d.vendor ? " · " + esc(d.vendor) : "") + "</option>");
    });
    return opts.join("");
  }

  /** 新增 / 编辑探测设备：SSH 登录的那台，加上整轮探测的周期与告警阈值。 */
  function openConnDevModal(id) {
    const d = id ? (S.connDevs || []).filter((x) => String(x.id) === String(id))[0] : null;
    openModal(modalShell({
      title: d ? "编辑探测设备" : "添加探测设备",
      sub: d ? "改完下一轮探测立即生效"
             : "先添加要 SSH 登录的设备，保存后再在它下面添加 ip1 → ip2 探测项",
      body:
        "<input type='hidden' id='conn-id' value='" + esc(d ? d.id : "") + "'>" +
        "<div class='form-grid'>" +
          "<div class='field'><label>探测设备（SSH 登录后执行 ping）<span class='req'>*</span></label>" +
            "<select id='conn-device' data-act='conn-device'>" + connDeviceOptions(d) + "</select>" +
            "<div class='var-suggest'>只列「网络设备监控」里已添加的设备，需要先配好 SSH 账号</div></div>" +
          "<div class='field'><label>探测周期（秒）</label>" +
            "<input id='conn-interval' type='number' min='5' step='5' class='var-input' style='width:100%' " +
            "value='" + esc(String(d ? d.interval : 30)) + "'>" +
            "<div class='var-suggest'>每隔多久 SSH 登录一次该设备，把它下面的探测项挨个 ping 一遍；" +
            "最小 5 秒</div></div>" +
          "<div class='field'><label>连续丢包次数</label>" +
            "<input id='conn-fail' type='number' min='1' step='1' class='var-input' style='width:100%' " +
            "value='" + esc(String(d ? d.fail_times : 2)) + "'>" +
            "<div class='var-suggest'>同一条探测项连续丢这么多次就告警（默认 2 次）；" +
            "任意一次 ping 通立即恢复</div></div>" +
          "<div class='field'><label>每次探测发送的包数</label>" +
            "<input id='conn-packet' type='number' min='1' max='20' step='1' class='var-input' style='width:100%' " +
            "value='" + esc(String(connPacketCount(d))) + "'>" +
            "<div class='var-suggest'>每条 ping 命令发送几个包（1~20，默认 5）：H3C / 华为下发 " +
            "<code>ping -c N -a ip1 ip2</code>，思科 / 锐捷下发 <code>ping ip2 source ip1 repeat N</code>；" +
            "包少判定更灵敏，包多才看得出偶尔丢包、也才有的丢包率</div></div>" +
          "<div class='field'><label>备注</label>" +
            "<input id='conn-remark' class='var-input' style='width:100%' placeholder='选填' " +
            "value='" + esc(d ? (d.remark || "") : "") + "'></div>" +
        "</div>" +
        "<label class='ck'><input type='checkbox' id='conn-on'" + (!d || d.enabled ? " checked" : "") +
          "> 启用该探测设备</label>",
      foot:
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='conn-save-dev'>保存</button>",
    }), true);
  }

  /** 新增 / 编辑探测项：挂在某台探测设备下，只管 ip1 → ip2。 */
  function openConnItemModal(devId, itemId) {
    const d = (S.connDevs || []).filter((x) => String(x.id) === String(devId))[0];
    if (!d) return;
    const it = itemId ? (d.items || []).filter((x) => String(x.id) === String(itemId))[0] : null;
    openModal(modalShell({
      title: it ? "编辑探测项" : "添加探测项",
      sub: "在 " + esc(d.device_name || d.device_ip || "") + "（" + esc(d.device_ip || "--") +
        "）上 SSH 下发 ping，用源地址 ip1 探测到目标地址 ip2 通不通",
      body:
        "<input type='hidden' id='conn-id' value='" + esc(it ? it.id : "") + "'>" +
        "<input type='hidden' id='conn-dev' value='" + esc(d.id) + "'>" +
        "<div class='form-grid'>" +
          "<div class='field'><label>源地址 ip1<span class='req'>*</span></label>" +
            "<input id='conn-src' class='var-input' style='width:100%' placeholder='例如：10.20.100.1' " +
            "value='" + esc(it ? it.src_ip : "") + "'>" +
            "<div class='var-suggest'>自定义地址，一般填该设备上的本机接口地址；它就是告警里的 {ip}</div></div>" +
          "<div class='field'><label>目标地址 ip2<span class='req'>*</span></label>" +
            "<input id='conn-dst' class='var-input' style='width:100%' placeholder='例如：223.5.5.5' " +
            "value='" + esc(it ? it.dst_ip : "") + "'></div>" +
          "<div class='field'><label>备注</label>" +
            "<input id='conn-remark' class='var-input' style='width:100%' " +
            "placeholder='选填，例如：专线口到公网 DNS' " +
            "value='" + esc(it ? (it.remark || "") : "") + "'></div>" +
        "</div>" +
        "<div class='field'><label>下发命令（按设备厂商自动选语法）</label>" +
          "<div class='conn-cmd-preview' id='conn-cmd-preview'>--</div></div>" +
        "<label class='ck'><input type='checkbox' id='conn-on'" + (!it || it.enabled ? " checked" : "") +
          "> 启用该探测项</label>",
      foot:
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='conn-save-item'>保存</button>" +
        (it ? "" : "<button class='btn primary' data-act='conn-save-item-more'>保存并继续添加</button>"),
    }), true);
    renderConnCmdPreview();
  }

  /** 弹窗里的命令预览：跟着所属探测设备的厂商与 ip1 / ip2 走。 */
  function renderConnCmdPreview() {
    const box = $("#conn-cmd-preview");
    if (!box) return;
    const devId = String((($("#conn-dev") || {}).value) || "");
    const dev = (S.connDevs || []).filter((x) => String(x.id) === devId)[0];
    const src = String((($("#conn-src") || {}).value) || "").trim();
    const dst = String((($("#conn-dst") || {}).value) || "").trim();
    if (!src && !dst) {
      box.textContent = "填好 ip1 与 ip2 后，这里显示实际下发到设备的命令";
      return;
    }
    box.textContent = connCmdText({ src_ip: src, dst_ip: dst }, dev) +
      "    ← 包数取探测设备上配的 " + connPacketCount(dev) + " 个（" +
      (connFamily(dev && dev.vendor) === "h3c"
        ? "H3C / 华为 语法：ping -c 包数 -a 源 目标）"
        : "思科 / 锐捷 语法：ping 目标 source 源 repeat 包数）");
  }

  /** 换源设备：源地址还空着就顺手填上设备 IP。 */
  function onConnDeviceChange() {
    const devEl = $("#conn-device");
    const dev = (S.devices || []).filter((d) => String(d.id) === String(devEl ? devEl.value : ""))[0];
    const srcEl = $("#conn-src");
    if (dev && srcEl && !String(srcEl.value || "").trim()) srcEl.value = dev.ip || "";
    renderConnCmdPreview();
  }

  function isIpv4(v) {
    const parts = String(v || "").trim().split(".");
    if (parts.length !== 4) return false;
    return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
  }

  /** 保存探测设备。 */
  async function saveConnDev() {
    const id = String((($("#conn-id") || {}).value) || "");
    const devId = String((($("#conn-device") || {}).value) || "");
    const prev = id ? (S.connDevs || []).filter((x) => String(x.id) === String(id))[0] : null;
    const dev = (S.devices || []).filter((d) => String(d.id) === devId)[0] ||
      (prev && String(prev.device_id) === devId ? prev : null);
    const body = {
      device_id: Number(devId) || 0,
      device_name: dev ? (dev.name || dev.ip || "") : "",
      device_ip: dev ? (dev.ip || "") : "",
      vendor: dev ? (dev.vendor || "") : "",
      interval: Number((($("#conn-interval") || {}).value) || 30),
      fail_times: Number((($("#conn-fail") || {}).value) || 2),
      packet_count: Number((($("#conn-packet") || {}).value) || 5),
      enabled: ($("#conn-on") || {}).checked ? 1 : 0,
      remark: String((($("#conn-remark") || {}).value) || "").trim(),
    };
    if (!body.device_id) { flash("请选择要 SSH 登录的探测设备"); return; }
    if (body.interval < 5) { flash("探测周期最小 5 秒"); return; }
    if (body.fail_times < 1) { flash("连续丢包次数至少 1 次"); return; }
    if (body.packet_count < 1 || body.packet_count > 20) {
      flash("每次探测发送的包数填 1 ~ 20，默认 5");
      return;
    }
    const dup = (S.connDevs || []).filter((x) => String(x.device_id) === String(body.device_id) &&
      (!prev || String(x.id) !== String(prev.id)))[0];
    if (dup) { flash("这台设备已经在探测列表里了，直接编辑它，或往它下面添加探测项"); return; }
    try {
      await api(id ? "/api/monitor/conn-devs/" + id : "/api/monitor/conn-devs",
        { method: id ? "PUT" : "POST", body: body });
      closeModal();
      await loadConnTasks(true);
      flash("探测设备已保存", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /** 保存探测项（ip1 → ip2）。keepOpen 时保存后清空表单，方便一台设备连着加好几条。 */
  async function saveConnItem(keepOpen) {
    const devId = String((($("#conn-dev") || {}).value) || "");
    const d = (S.connDevs || []).filter((x) => String(x.id) === devId)[0];
    if (!d) { flash("探测设备不存在，请重新打开"); return; }
    const id = String((($("#conn-id") || {}).value) || "");
    const prev = id ? (d.items || []).filter((x) => String(x.id) === String(id))[0] : null;
    const body = {
      src_ip: String((($("#conn-src") || {}).value) || "").trim(),
      dst_ip: String((($("#conn-dst") || {}).value) || "").trim(),
      enabled: ($("#conn-on") || {}).checked ? 1 : 0,
      remark: String((($("#conn-remark") || {}).value) || "").trim(),
    };
    if (!isIpv4(body.src_ip)) { flash("源地址 ip1 要填 IPv4 地址"); return; }
    if (!isIpv4(body.dst_ip)) { flash("目标地址 ip2 要填 IPv4 地址"); return; }
    if (body.src_ip === body.dst_ip) { flash("源地址与目标地址不能相同"); return; }
    const dup = (d.items || []).filter((x) => x.src_ip === body.src_ip && x.dst_ip === body.dst_ip &&
      (!prev || String(x.id) !== String(prev.id)))[0];
    if (dup) { flash("这条 ip1 → ip2 已经在设备下了，不用重复添加"); return; }
    try {
      await api("/api/monitor/conn-devs/" + d.id + "/items" + (id ? "/" + id : ""),
        { method: id ? "PUT" : "POST", body: body });
      await loadConnTasks(true);
      if (keepOpen) {
        // 「保存并继续添加」：表单留在原地，清空后接着填下一条
        const s = $("#conn-src"), t = $("#conn-dst"), r = $("#conn-remark");
        if (s) s.value = "";
        if (t) t.value = "";
        if (r) r.value = "";
        renderConnCmdPreview();
        if (s) s.focus();
        flash("已添加 " + body.src_ip + " → " + body.dst_ip + "，可以继续添加下一条", "ok");
        return;
      }
      closeModal();
      flash("探测项已保存", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /** 启用 / 停用一台探测设备（停用后它下面所有探测项都不再探测）。 */
  async function toggleConnDev(id) {
    const d = (S.connDevs || []).filter((x) => String(x.id) === String(id))[0];
    if (!d) return;
    const next = d.enabled ? 0 : 1;
    try {
      await api("/api/monitor/conn-devs/" + id, { method: "PUT", body: { enabled: next } });
      await loadConnTasks(true);
      flash("探测设备已" + (next ? "启用" : "停用"), "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /** 启用 / 停用一条探测项。 */
  async function toggleConnItem(devId, itemId) {
    const d = (S.connDevs || []).filter((x) => String(x.id) === String(devId))[0];
    const it = d ? (d.items || []).filter((x) => String(x.id) === String(itemId))[0] : null;
    if (!it) return;
    const next = it.enabled ? 0 : 1;
    try {
      await api("/api/monitor/conn-devs/" + devId + "/items/" + itemId,
        { method: "PUT", body: { enabled: next } });
      await loadConnTasks(true);
      flash("探测项已" + (next ? "启用" : "停用"), "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /** 删除探测设备（它下面的探测项一起删）。 */
  async function delConnDev(id) {
    const d = (S.connDevs || []).filter((x) => String(x.id) === String(id))[0];
    const n = ((d && d.items) || []).length;
    if (!(await confirmModal({
      title: "删除探测设备",
      text: "确定删除「" + esc((d && (d.device_name || d.device_ip)) || id) + "」？",
      note: n
        ? "这台设备下面的 " + n + " 条探测项一起删除；对应的告警状态一并清除，已产生的告警记录保留。"
        : "删除后不再 SSH 登录这台设备探测；已产生的告警记录保留。",
      okText: "删除设备",
    }))) return;
    try {
      await api("/api/monitor/conn-devs/" + id, { method: "DELETE" });
      await loadConnTasks(true);
      flash("探测设备已删除", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /** 删除一条探测项。 */
  async function delConnItem(devId, itemId) {
    const d = (S.connDevs || []).filter((x) => String(x.id) === String(devId))[0];
    const it = d ? (d.items || []).filter((x) => String(x.id) === String(itemId))[0] : null;
    if (!it) return;
    if (!(await confirmModal({
      title: "删除探测项",
      text: "确定删除「" + esc((it.src_ip || "--") + " → " + (it.dst_ip || "--")) + "」？",
      note: "删除后这条探测项不再 ping；对应的告警状态一并清除，已产生的告警记录保留。",
      okText: "删除探测项",
    }))) return;
    try {
      await api("/api/monitor/conn-devs/" + devId + "/items/" + itemId, { method: "DELETE" });
      await loadConnTasks(true);
      flash("探测项已删除", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /**
   * 手动触发一次探测。
   * 不传 itemId 时把该设备下所有启用的探测项跑一遍（真实探测也是这样：一次 SSH 会话里连着 ping）。
   * 后端真登设备执行 ping，把设备回显原样带回来展示；测试不写探测结果、不触发告警。
   */
  function testConnDev(devId, itemId) {
    const d = (S.connDevs || []).filter((x) => String(x.id) === String(devId))[0];
    if (!d) return;
    if (!d.enabled) { flash("该探测设备已停用，先启用再测试"); return; }
    let items = (d.items || []).filter((x) => x.enabled);
    if (itemId) items = items.filter((x) => String(x.id) === String(itemId));
    if (!items.length) { flash("该设备下没有启用的探测项，先添加一条 ip1 → ip2"); return; }
    openModal(modalShell({
      title: itemId ? "连通性测试 · 单条探测项" : "连通性测试 · 整台设备",
      sub: esc(d.device_name || d.device_ip || "") + "（" + esc(d.device_ip || "--") + "）· 本次下发 " +
        items.length + " 条 ping",
      body:
        "<div class='block-hint'>SSH 登录该设备后按顺序执行下面这些命令，按回显判断通不通；" +
        "整轮只建一次 SSH 连接，不为每条探测项重连。</div>" +
        "<div class='conn-echo' id='conn-echo'>正在 SSH 登录 " + esc(d.device_ip || "") + " …</div>",
      foot: "<button class='btn primary' data-act='modal-close'>关闭</button>",
    }), true);
    api("/api/monitor/conn-devs/" + devId + "/test",
      { method: "POST", body: { item_id: itemId || 0 } }).then((res) => {
        const box = $("#conn-echo");
        if (box) box.textContent = (res && res.echo) || "（设备没有返回内容）";
      }).catch((e) => {
        const box = $("#conn-echo");
        if (box) box.textContent = "探测失败：" + e.message;
      });
  }

  /* ======================= 告警记录 ======================= */

  function recQuery() {
    return {
      level: S.rec.level,
      status: S.rec.status,
      keyword: S.rec.keyword,
      device_kind: S.rec.pickKind || S.rec.kind,
      device_id: S.rec.deviceId,
      start: S.rec.start,
      end: S.rec.end,
      page: S.rec.page,
      page_size: S.rec.pageSize,
    };
  }

  async function loadRecords(page) {
    flash("");
    if (page) S.rec.page = Number(page);
    try {
      const res = await api("/api/monitor/alert-records" + qs(recQuery()));
      const d = res.data || {};
      S.rec.items = d.items || [];
      S.rec.total = Number(d.total || 0);
      S.rec.summary = d.summary || {};
      S.rec.states = d.states || {};
      S.rec.page = Number(d.page || S.rec.page);
      S.rec.pageSize = Number(d.page_size || S.rec.pageSize);
      renderRecords();
    } catch (e) {
      flash(e.message);
    }
  }

  function renderPager() {
    const box = $("#rec-pager");
    if (!box) return;
    const pages = Math.max(1, Math.ceil(S.rec.total / S.rec.pageSize));
    if (S.rec.total <= S.rec.pageSize) { box.innerHTML = ""; return; }
    box.innerHTML = "<button class='btn sm' data-act='rec-page' data-page='" + (S.rec.page - 1) + "'" +
      (S.rec.page <= 1 ? " disabled" : "") + ">上一页</button>" +
      "<span class='small muted' style='margin:0 10px'>第 " + S.rec.page + " / " + pages + " 页</span>" +
      "<button class='btn sm' data-act='rec-page' data-page='" + (S.rec.page + 1) + "'" +
      (S.rec.page >= pages ? " disabled" : "") + ">下一页</button>";
  }

  function renderRecords() {
    const body = $("#rec-body");
    if (!body) return;
    setText("#rec-total", "共 " + S.rec.total + " 条记录");
    const sm = S.rec.summary || {};
    const st = S.rec.states || {};
    const stParts = [];
    if (Number(st.active) > 0) stParts.push("<span class='badge warn'>进行中 " + esc(st.active) + "</span>");
    if (Number(st.recovered) > 0) stParts.push("<span class='badge on'>已恢复 " + esc(st.recovered) + "</span>");
    const parts = stParts.concat(Object.keys(sm).filter((k) => Number(sm[k]) > 0)
      .map((k) => levelBadge(k) + " <b>" + esc(sm[k]) + "</b>"));
    setHtml("#rec-summary", parts.length ? parts.join(" &nbsp; ") : "<span class='muted small'>当前条件下没有记录</span>");

    const lv = $("#rec-level");
    if (lv && lv.value !== S.rec.level) lv.value = S.rec.level;
    const stSel = $("#rec-status");
    if (stSel && stSel.value !== S.rec.status) stSel.value = S.rec.status;
    const kd = $("#rec-kind");
    if (kd && kd.value !== S.rec.kind) kd.value = S.rec.kind;
    const ds = $("#rec-start");
    if (ds && ds.value !== S.rec.start) ds.value = S.rec.start;
    const de = $("#rec-end");
    if (de && de.value !== S.rec.end) de.value = S.rec.end;

    if (!S.rec.items.length) {
      body.innerHTML = "<tr><td colspan='10' style='text-align:center;color:#94a3b8;padding:24px'>没有符合条件的告警记录</td></tr>";
      renderPager();
      return;
    }
    body.innerHTML = S.rec.items.map((r) => "<tr>" +
      "<td style='text-align:center'><input type='checkbox' class='rec-ck' value='" + esc(r.id) + "'></td>" +
      "<td class='small mono'>" + esc(r.time || fmtTs(r.ts)) + "</td>" +
      "<td>" + levelBadge(r.level) + "</td>" +
      "<td><div class='dev-name'>" + esc(r.device_name || "--") + " " +
        kindBadge(r.device_kind) + "</div>" +
        "<div class='dev-sub'>" + esc(r.rule_name || "--") + "</div></td>" +
      "<td class='small'>" + esc(r.metric_name || "--") + "</td>" +
      "<td class='small mono'>" + (r.value === null || r.value === undefined ? "--" : esc(fmtVal(r.value))) + "</td>" +
      "<td class='small'>" + esc(r.content || "--") + "</td>" +
      "<td class='small'>" + alertStateCell(r) + "</td>" +
      "<td class='small'>" + (r.pushed ? "<span class='badge on'>已推送</span>" : "<span class='badge off'>未推送</span>") +
        (r.push_error ? "<div class='expr-bad small'>" + esc(r.push_error) + "</div>" : "") + "</td>" +
      "<td class='small'>" + ackCell(r) + "</td>" +
      "</tr>").join("");
    renderPager();
  }

  /* 处理状态 / 处理人：飞书卡片上的「确认处理」和网页端的「确认」写的是同一份数据 */
  function ackCell(r) {
    if (r.acked) {
      return "<span class='badge on'>已确认</span>" +
        (r.ack_by ? "<div class='dev-sub'>" + esc(r.ack_by) + "</div>" : "") +
        (r.ack_time ? "<div class='dev-sub mono'>" + esc(r.ack_time) + "</div>" : "");
    }
    return "<span class='badge off'>未确认</span>" +
      "<div style='margin-top:4px'><button class='btn sm' data-act='rec-ack' data-id='" +
      esc(r.id) + "'>确认</button></div>";
  }

  function exportRecords() {
    window.location.href = "/api/monitor/alert-records/export.csv" + qs(recQuery());
  }

  /* 网页端确认告警：和飞书卡片上的「确认处理」等价，确认后本次故障不再重复推送 */
  async function ackRecords(ids) {
    if (!ids.length) { flash("请先勾选要确认的告警"); return; }
    try {
      const res = await api("/api/monitor/alert-records/ack",
        { method: "POST", body: { ids: ids } });
      await loadRecords(S.rec.page);
      flash("已确认 " + num(res.acked, 0) + " 条告警（" + (res.by || "") + "）" +
        "，本次故障不再重复提醒", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  function ackSelectedRecords() {
    ackRecords($$(".rec-ck").filter((c) => c.checked).map((c) => Number(c.value)));
  }

  /* 交给后端的筛选条件：和列表查询同一套口径，去掉分页参数 */
  function recFilters() {
    const q = recQuery();
    return {
      level: q.level,
      status: q.status,
      keyword: q.keyword,
      device_kind: q.device_kind,
      device_id: q.device_id,
      start: q.start,
      end: q.end,
    };
  }

  /* 一键确认：按当前筛选条件把所有未确认的告警一次认领，跨页、不必逐条勾选 */
  async function ackAllRecords() {
    readRecFilters();
    if (!(await confirmModal({
      title: "一键确认告警",
      text: "按当前筛选条件确认所有未确认的告警记录？",
      note: "包含其他页上符合条件的记录；确认后这些故障不再重复推送。",
      okText: "全部确认",
    }))) return;
    try {
      const res = await api("/api/monitor/alert-records/ack",
        { method: "POST", body: { filters: recFilters() } });
      await loadRecords(S.rec.page);
      flash("已确认 " + num(res.acked, 0) + " 条告警（" + (res.by || "") + "）" +
        "，这些故障不再重复提醒", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function deleteRecords() {
    const ids = $$(".rec-ck").filter((c) => c.checked).map((c) => Number(c.value));
    if (!ids.length) { flash("请先勾选要删除的记录"); return; }
    if (!(await confirmModal({
      title: "删除告警记录",
      text: "确定删除选中的 " + ids.length + " 条记录？",
      note: "删除后不可恢复。",
      okText: "删除记录",
    }))) return;
    try {
      await api("/api/monitor/alert-records/delete", { method: "POST", body: { ids: ids } });
      await loadRecords(1);
      flash("已删除 " + ids.length + " 条记录", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function clearRecords() {
    const days = Number((($("#rec-clear-days") || {}).value) || 0);
    const tip = days > 0 ? ("删除 " + days + " 天前的记录") : "清空全部告警记录";
    if (!(await confirmModal({
      title: days > 0 ? "清理历史告警记录" : "清空全部告警记录",
      text: "确定" + tip + "？",
      note: days > 0
        ? ("仅删除 " + days + " 天前的记录，操作不可恢复。")
        : "全部告警记录将被删除，操作不可恢复。",
      okText: days > 0 ? "开始清理" : "全部清空",
    }))) return;
    try {
      const res = await api("/api/monitor/alert-records/clear", {
        method: "POST",
        body: days > 0 ? { days: days } : { all: true },
      });
      await loadRecords(1);
      flash("已清理 " + num(res.deleted, 0) + " 条记录", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /* ======================= 信息通知 ======================= */

  // 一条通知同时覆盖网络设备与服务器：变量分 net. / server. 两套前缀
  // （{net.total}、{server.cpu}），设备勾选也用 "net:3" / "server:2" 这种带类型的
  // 引用——两类设备的自增 id 会重复，光靠 id 分不清是哪一类。

  async function loadNotifyTasks() {
    flash("");
    try {
      const res = await api("/api/monitor/notify-tasks");
      S.notify = res || {};
      renderNotifyTasks();
    } catch (e) {
      flash(e.message);
    }
    loadNotifyCards();
  }

  /** 可选卡片清单跟着总览布局走：总览上隐藏的卡片不出现。 */
  async function loadNotifyCards() {
    try {
      S.notifyCards = await api("/api/monitor/notify-cards");
    } catch (e) {
      S.notifyCards = { items: [], images: false, error: e.message };
    }
    updateNotifyCardCount();
    return S.notifyCards;
  }

  function notifyCardIds() {
    return ((S.notifyCards || {}).items || []).map((x) => String(x.id));
  }

  function notifyRunnerBadge(running) {
    return running
      ? "<span class='badge on'>定时推送运行中</span>"
      : "<span class='badge off'>定时推送未运行</span>（监控没开？）";
  }

  function renderNotifyTasks() {
    const st = S.notify.status || {};
    const items = S.notify.items || [];
    const enabled = items.filter((x) => x.enabled).length;
    setHtml("#notify-summary",
      "共 " + items.length + " 个任务，启用 " + enabled + " 个 · " +
      notifyRunnerBadge(st.running) +
      " · 本次启动已推送 " + num(st.sent, 0) + " 次，失败 " + num(st.failed, 0) + " 次" +
      (st.last_error ? " · <span class='expr-bad'>" + esc(st.last_error) + "</span>" : ""));

    const body = $("#notify-body");
    if (!body) return;
    if (!items.length) {
      body.innerHTML = "<tr><td colspan='7' style='text-align:center;color:#94a3b8;padding:24px'>" +
        "还没有通知任务，点右上角「新增通知任务」建一个</td></tr>";
      return;
    }
    body.innerHTML = items.map(notifyRow).join("");
  }

  function notifyRow(x) {
    const last = Number(x.last_ts || 0)
      ? (esc(x.last_text) + " " + (x.last_ok
        ? "<span class='badge on'>成功</span>" : "<span class='badge off'>失败</span>"))
      : "<span class='muted small'>还没推过</span>";
    return "<tr>" +
      "<td><b>" + esc(x.name) + "</b>" + (x.enabled ? "" : " <span class='badge off'>已停用</span>") +
        (x.remark ? "<div class='muted small'>" + esc(x.remark) + "</div>" : "") + "</td>" +
      "<td>" + esc(x.kinds_text || "网络设备 + 服务器") +
        "<div class='muted small'>" + esc(x.scope_text) + "</div></td>" +
      "<td>" + esc(x.plan_text) + "</td>" +
      "<td>" + esc(x.channel_text) +
        (x.cards_count ? "<div class='muted small'>附带 " + x.cards_count + " 张卡片图</div>" : "") +
      "</td>" +
      "<td class='small'>" + (x.next_text ? esc(x.next_text) : "<span class='muted'>--</span>") + "</td>" +
      "<td class='small'>" + last +
        (x.last_error ? "<div class='expr-bad'>" + esc(x.last_error) + "</div>" : "") + "</td>" +
      "<td class='num nowrap'>" +
        "<button class='btn sm' data-act='notify-run' data-id='" + esc(x.id) + "'>立即推送</button>" +
        "<button class='btn sm' data-act='notify-edit' data-id='" + esc(x.id) + "'>编辑</button>" +
        "<button class='btn sm' data-act='notify-toggle' data-id='" + esc(x.id) + "'>" +
          (x.enabled ? "停用" : "启用") + "</button>" +
        "<button class='btn sm danger' data-act='notify-del' data-id='" + esc(x.id) + "'>删除</button>" +
      "</td></tr>";
  }

  /* ------------------------------------------- 编辑弹窗 ---- */

  /** 勾选区：网络设备与服务器分两组列出来，value 用带命名空间的引用（net:3）。 */
  function notifyDeviceOptions() {
    const groups = [
      { label: "网络设备", list: S.notify.devices || [] },
      { label: "服务器", list: S.notify.servers || [] },
    ];
    return groups.map((g) => {
      const head = "<div class='pick-title'>" + g.label + "（" + g.list.length + " 台）</div>";
      if (!g.list.length) {
        return head + "<div class='var-suggest'>还没有" + g.label +
          "，请先到「" + g.label + "监控」添加。</div>";
      }
      return head + g.list.map((d) =>
        "<label class='ck'><input type='checkbox' data-act='notify-dev' value='" + esc(d.ref) + "'> " +
        esc(d.name || d.ip) +
        (d.name && d.ip ? " <span class='muted small'>" + esc(d.ip) + "</span>" : "") +
        (d.status === "online" ? " <span class='badge on'>在线</span>" : "") +
        "</label>").join("");
    }).join("");
  }

  /** 两台设备的 id 可能相同，所以"全选"收集的是 net:3 / server:2 这种引用。 */
  function notifyRefs() {
    return (S.notify.devices || []).concat(S.notify.servers || [])
      .map((d) => String(d.ref || "")).filter(Boolean);
  }

  function setNotifyPick(refs) {
    const box = $("#nf-devices");
    if (!box) return;
    const wanted = (refs || []).map(String);
    $$("input[type='checkbox']", box).forEach((c) => {
      c.checked = wanted.indexOf(String(c.value)) >= 0;
    });
    updateNotifyPickCount();
  }

  function updateNotifyPickCount() {
    const box = $("#nf-devices");
    if (!box) return;
    const picked = $$("input[type='checkbox']", box).filter((c) => c.checked).length;
    setText("#nf-dev-count", picked ? "已选 " + picked + " 台" : "还没选，至少选一台");
  }

  /** 总览卡片勾选区：内置卡片与自定义卡片混在一张清单里。 */
  function notifyCardOptions() {
    const items = ((S.notifyCards || {}).items) || [];
    if (!items.length) {
      return "<div class='var-suggest'>总览上暂时没有可推送的卡片" +
        (S.notifyCards ? "" : "（清单没加载出来，关掉弹窗再开一次）") + "。</div>";
    }
    return items.map((item) =>
      "<label class='ck'><input type='checkbox' data-act='notify-card' value='" + esc(item.id) + "'> " +
      esc(item.title) +
      (item.subtitle ? " <span class='muted small'>" + esc(item.subtitle) + "</span>" : "") +
      (item.kind === "custom" ? " <span class='badge info'>自定义</span>" : "") +
      "</label>").join("");
  }

  function setNotifyCards(ids) {
    const box = $("#nf-cards");
    if (!box) return;
    const wanted = (ids || []).map(String);
    $$("input[type='checkbox']", box).forEach((c) => {
      c.checked = wanted.indexOf(String(c.value)) >= 0;
    });
    updateNotifyCardCount();
  }

  function updateNotifyCardCount() {
    const box = $("#nf-cards");
    if (!box) return;
    if (S.notifyCards && S.notifyCards.images === false) {
      setText("#nf-card-count", "服务器上没有 Pillow，暂时只能推文字");
      return;
    }
    const picked = $$("input[type='checkbox']", box).filter((c) => c.checked).length;
    setText("#nf-card-count", picked ? "已选 " + picked + " 张（最多 8 张）" : "不选则只推文字");
  }

  async function openNotifyModal(id) {
    // 卡片清单没拉到就先拉一次，否则勾选区会是空的
    if (!S.notifyCards) await loadNotifyCards();
    const task = id ? (S.notify.items || []).filter((x) => String(x.id) === String(id))[0] : null;
    const meta = S.notify || {};
    const defs = meta.defaults || {};
    const chs = String((task && task.channels) || "").split(",").filter(Boolean);
    const isNew = !task;
    const scopes = meta.scopes || [];
    const freqs = meta.freqs || [];
    const weeks = meta.weekdays || [];
    const pickedWeeks = String((task && task.weekdays) || "").split(",").filter(Boolean);

    openModal(modalShell({
      title: isNew ? "新增通知任务" : "编辑通知任务",
      sub: "到点把设备状态按模板渲染成消息，推到所选通道",
      body:
        "<input type='hidden' id='nf-id' value='" + esc(task ? task.id : "") + "'>" +
        "<div class='form-grid'>" +
          "<div class='field'><label>任务名称<span class='req'>*</span></label>" +
            "<input id='nf-name' class='var-input' style='width:100%' " +
            "placeholder='例如：每天早八点设备状态' value='" + esc(task ? task.name : "") + "'></div>" +
          "<div class='field'><label>推送对象</label>" +
            "<div class='var-suggest'>网络设备 + 服务器一起统计：变量按 {net.xxx} / {server.xxx} " +
            "两套前缀分开，同一份模板里两类都能写</div></div>" +
          "<div class='field'><label>设备范围</label><select id='nf-scope' data-act='notify-scope'>" +
            scopes.map((s) => "<option value='" + esc(s.value) + "'" +
              ((task ? task.scope : "all") === s.value ? " selected" : "") + ">" +
              esc(s.label) + "</option>").join("") +
          "</select></div>" +
          "<div class='field'><label>启用</label>" +
            "<label class='ck'><input type='checkbox' id='nf-enabled'" +
            (!task || task.enabled ? " checked" : "") + "> 启用这个任务</label>" +
            "<div class='var-suggest'>停用后不再自动推送，但仍然可以手动「立即推送」</div></div>" +
        "</div>" +
        "<div class='field' id='nf-dev-wrap'><label>指定设备（网络设备 / 服务器都能勾）</label>" +
          "<div class='pick-head'>" +
            "<button type='button' class='btn sm' data-act='notify-dev-all'>全选</button>" +
            "<button type='button' class='btn sm' data-act='notify-dev-none'>清空</button>" +
            "<span class='var-suggest' id='nf-dev-count'></span></div>" +
          "<div class='device-picker' id='nf-devices'>" + notifyDeviceOptions() + "</div>" +
        "</div>" +
        "<div class='form-grid'>" +
          "<div class='field'><label>推送周期</label>" +
            "<select id='nf-freq' data-act='notify-freq'>" +
              freqs.map((f) => "<option value='" + esc(f.value) + "'" +
                ((task ? task.freq : "daily") === f.value ? " selected" : "") + ">" +
                esc(f.label) + "</option>").join("") +
            "</select></div>" +
          "<div class='field' id='nf-at-wrap'><label>推送时刻</label>" +
            "<input id='nf-at' type='time' class='var-input' value='" +
            esc((task && task.at_time) || "08:30") + "'></div>" +
          "<div class='field' id='nf-interval-wrap'><label>间隔（分钟）</label>" +
            "<input id='nf-interval' type='number' min='1' class='var-input' style='width:100%' value='" +
            esc((task && task.interval_minutes) || 60) + "'></div>" +
          "<div class='field hidden' id='nf-week-wrap'><label>星期几</label>" +
            weeks.map((w) => "<label class='ck'><input type='checkbox' value='" + esc(w.value) + "'" +
              (pickedWeeks.indexOf(String(w.value)) >= 0 ? " checked" : "") + "> " +
              esc(w.label) + "</label>").join("") + "</div>" +
          "<div class='field hidden' id='nf-day-wrap'><label>每月几号</label>" +
            "<input id='nf-day' type='number' min='1' max='31' class='var-input' style='width:100%' value='" +
            esc((task && task.day) || 1) + "'></div>" +
        "</div>" +
        "<div class='field'><label>推送通道<span class='req'>*</span></label>" +
          "<label class='ck'><input type='checkbox' id='nf-ch-dingtalk'" +
            (isNew || chs.indexOf("dingtalk") >= 0 ? " checked" : "") + "> 钉钉</label>" +
          "<label class='ck'><input type='checkbox' id='nf-ch-feishu'" +
            (isNew || chs.indexOf("feishu") >= 0 ? " checked" : "") + "> 飞书</label>" +
          "<div class='var-suggest'>用的是「告警规则 → 告警推送设置」里配好的通道，没配过先去那儿配</div></div>" +
        "<div class='field'><label>标题</label>" +
          "<input id='nf-title' class='var-input' style='width:100%' placeholder='留空用默认标题' value='" +
          esc(task ? task.title_tpl : (defs.title_tpl || "")) + "'>" +
          "<div class='field-tools'>" +
            "<button type='button' class='btn sm' data-act='notify-var-open' data-target='title'>+ 添加变量</button>" +
            "<span class='var-suggest'>点开后可看到所有可用变量，点击即插入光标处</span></div>" +
          "<div class='pick-panel hidden' id='nf-title-vars'></div></div>" +
        "<div class='field'><label>正文<span class='req'>*</span></label>" +
          "<textarea id='nf-body' class='var-input' rows='6' style='width:100%'>" +
          esc(task ? task.body_tpl : (defs.body_tpl || "")) + "</textarea>" +
          "<div class='field-tools'>" +
            "<button type='button' class='btn sm' data-act='notify-var-open' data-target='body'>+ 添加变量</button>" +
            "<span class='var-suggest'>汇总写这里，两类各一套；{net.details} / {server.details} 是下面的明细</span></div>" +
          "<div class='pick-panel hidden' id='nf-body-vars'></div></div>" +
        "<div class='field'><label>明细行（每台设备渲染一行，拼进 {net.details} / {server.details}）</label>" +
          "<textarea id='nf-line' class='var-input' rows='3' style='width:100%'>" +
          esc(task ? task.line_tpl : (defs.line_tpl || "")) + "</textarea>" +
          "<div class='field-tools'>" +
            "<button type='button' class='btn sm' data-act='notify-var-open' data-target='line'>+ 添加变量</button>" +
            "<span class='var-suggest'>留空则不发明细；指标变量带前缀（{net.cpu} / {server.cpu}），" +
            "一行里两类都写也行，只有本行那类有值；中间写上 IP 则取指定设备的值，" +
            "如 {net.10.20.1.5.cpu}</span></div>" +
          "<div class='pick-panel hidden' id='nf-line-vars'></div></div>" +
        "<div class='field'><label>备注</label>" +
          "<input id='nf-remark' class='var-input' style='width:100%' value='" +
          esc(task ? task.remark : "") + "'></div>" +
        "<div class='field'><label>附带总览卡片（推成图片）</label>" +
          "<div class='pick-head'>" +
            "<button type='button' class='btn sm' data-act='notify-card-all'>全选</button>" +
            "<button type='button' class='btn sm' data-act='notify-card-none'>清空</button>" +
            "<span class='var-suggest' id='nf-card-count'></span></div>" +
          "<div class='device-picker' id='nf-cards'>" + notifyCardOptions() + "</div>" +
          "<div class='var-suggest'>勾中的卡片在推送那一刻现画成图片：飞书自建应用直接附在卡片消息里；" +
          "群机器人发不了图，会在正文末尾补上图片链接（免登录可打开，保留最近 200 张）</div></div>" +
        "<div class='field'><label>预览</label>" +
          "<div class='field-tools'>" +
            "<button type='button' class='btn sm' data-act='notify-preview'>用当前数据预览</button>" +
            "<span class='var-suggest'>预览是真实渲染结果，跟发出去的内容一致；勾了卡片就一起出图</span></div>" +
          "<div id='nf-preview' class='block-hint'></div></div>",
      foot:
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='notify-save'>保存任务</button>",
    }), true);
    syncNotifyScope();
    syncNotifyFreq();
    setNotifyPick((task && task.device_ids) || []);
    setNotifyCards((task && task.cards) || []);
  }

  function syncNotifyScope() {
    const wrap = $("#nf-dev-wrap");
    const scope = String((($("#nf-scope") || {}).value) || "all");
    if (wrap) wrap.style.display = scope === "pick" ? "block" : "none";
  }

  /** 周期换了要把"用不上的控件"收起来：间隔只看分钟数，每天/每周/每月才看时刻。 */
  function syncNotifyFreq() {
    const freq = String((($("#nf-freq") || {}).value) || "daily");
    const toggle = (sel, show) => {
      const el = $(sel);
      if (el) el.classList.toggle("hidden", !show);
    };
    toggle("#nf-interval-wrap", freq === "interval");
    toggle("#nf-at-wrap", freq !== "interval");
    toggle("#nf-week-wrap", freq === "weekly");
    toggle("#nf-day-wrap", freq === "monthly");
  }

  /* ------------------------------------------- 变量面板 ---- */

  /** 变量清单跟着任务列表一起来，分好组直接用。 */
  function notifyVarList() {
    return S.notify.variables || {};
  }

  async function toggleNotifyVars(target) {
    const which = target === "title" ? "title" : target === "line" ? "line" : "body";
    const panel = $("#nf-" + which + "-vars");
    if (!panel) return;
    const wasOpen = !panel.classList.contains("hidden");
    ["#nf-title-vars", "#nf-body-vars", "#nf-line-vars"].forEach((sel) => {
      const el = $(sel);
      if (el) el.classList.add("hidden");
    });
    if (wasOpen) return; // 再点一次收起

    const vars = notifyVarList();
    if (!vars.common) {
      panel.innerHTML = "<div class='pick-title expr-bad'>变量清单没加载出来，刷新页面再试。</div>";
      panel.classList.remove("hidden");
      return;
    }
    const spaces = vars.namespaces || [];
    // 标题 / 正文是整条汇总，逐台的指标变量放这儿没意义；明细行才逐台渲染
    const groups = which === "line"
      ? [{ title: "行变量（每台设备的字段）", items: vars.line || [] }]
        .concat(spaces.map((n) => ({ title: n.label + " · 指标（本行有值）", items: n.metrics || [] })))
        .concat(spaces.map((n) => ({
          title: n.label + " · 汇总", items: (n.sum || []).filter((v) => !/\.details\}$/.test(v.value)),
        })))
        .concat([{ title: "整条通用", items: vars.common || [] }])
      : [{ title: "整条通用", items: vars.common || [] }]
        .concat(spaces.map((n) => ({ title: n.label + " · 汇总", items: n.sum || [] })));

    const blocks = groups.filter((g) => (g.items || []).length).map((g) =>
      "<div class='pick-title'>" + esc(g.title) + "</div><div class='pick-chips'>" +
      g.items.map((item) =>
        "<button type='button' class='pick-chip' data-act='notify-var-ins' data-target='" + which +
        "' data-insert='" + esc(item.value) + "'>" + esc(item.value + "：" + item.label) +
        "</button>").join("") + "</div>").join("");
    if (!blocks) {
      panel.innerHTML = "<div class='pick-title'>暂时没有可用变量。</div>";
      panel.classList.remove("hidden");
      return;
    }
    panel.innerHTML = "<div class='pick-title'>点击即可插入到" +
      (which === "title" ? "标题" : which === "line" ? "明细行" : "正文") +
      "的光标位置</div>" + blocks;
    panel.classList.remove("hidden");
  }

  function insertNotifyVar(el) {
    const target = el.dataset.target === "title" ? "title"
      : el.dataset.target === "line" ? "line" : "body";
    insertAtCursor($("#nf-" + target), el.dataset.insert || "");
  }

  /* ------------------------------------------- 保存 / 预览 / 操作 ---- */

  function notifyPayload() {
    const id = String((($("#nf-id") || {}).value) || "");
    const chs = [];
    if (($("#nf-ch-dingtalk") || {}).checked) chs.push("dingtalk");
    if (($("#nf-ch-feishu") || {}).checked) chs.push("feishu");
    return {
      id: id ? Number(id) : 0,
      name: String((($("#nf-name") || {}).value) || "").trim(),
      scope: String((($("#nf-scope") || {}).value) || "all"),
      // "net:3" / "server:2"：两类设备的 id 会撞车，必须带上类型
      device_ids: $$("#nf-devices input[type='checkbox']")
        .filter((c) => c.checked).map((c) => String(c.value)),
      freq: String((($("#nf-freq") || {}).value) || "daily"),
      at_time: String((($("#nf-at") || {}).value) || "08:30"),
      // 和后端存库格式一致（"1,3"），别把勾选框数组原样丢过去
      weekdays: $$("#nf-week-wrap input[type='checkbox']")
        .filter((c) => c.checked).map((c) => String(c.value)).join(","),
      day: Number((($("#nf-day") || {}).value) || 1),
      interval_minutes: Number((($("#nf-interval") || {}).value) || 60),
      channels: chs.join(","),
      title_tpl: String((($("#nf-title") || {}).value) || ""),
      body_tpl: String((($("#nf-body") || {}).value) || ""),
      line_tpl: String((($("#nf-line") || {}).value) || ""),
      enabled: ($("#nf-enabled") || {}).checked ? 1 : 0,
      remark: String((($("#nf-remark") || {}).value) || ""),
      // 附带推送的总览卡片 id；后端 parse_cards 会去重、限 8 张
      cards: $$("#nf-cards input[type='checkbox']")
        .filter((c) => c.checked).map((c) => String(c.value)),
    };
  }

  async function saveNotifyTask() {
    const body = notifyPayload();
    if (!body.name) { flash("请填写任务名称"); return; }
    try {
      const res = await api("/api/monitor/notify-tasks", { method: "POST", body: body });
      S.notify.items = res.items || [];
      S.notify.status = res.status || {};
      closeModal();
      renderNotifyTasks();
      flash("已保存任务「" + body.name + "」", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /** 预览：拿当前表单里的模板 + 真实设备数据渲染一遍，只渲染不发送。 */
  async function previewNotify() {
    const box = $("#nf-preview");
    const body = notifyPayload();
    if (body.scope === "pick" && !body.device_ids.length) {
      if (box) box.innerHTML = "<span class='expr-bad'>范围选了「指定设备」，请至少勾选一台</span>";
      return;
    }
    if (box) box.innerHTML = "<span class='muted small'>渲染中…</span>";
    try {
      const res = await api("/api/monitor/notify-tasks/preview",
        { method: "POST", body: body });
      if (!box) return;
      box.innerHTML =
        "<div class='block-title' style='margin:8px 0 6px'>推送内容预览</div>" +
        "<div class='notify-preview-title'>" + esc(res.title) + "</div>" +
        "<div class='notify-preview'>" + esc(res.text || "（空）") + "</div>" +
        "<div class='var-suggest'>范围内 " + num(res.count, 0) + " 台（网络设备 " +
        num(res.net_count, 0) + " · 服务器 " + num(res.server_count, 0) + "） · 在线 " +
        num(res.online, 0) + " · 离线 " + num(res.offline, 0) +
        " · 进行中告警 " + num(res.alerts, 0) + " 条</div>";
      renderNotifyCardPreview(box, body.cards);
    } catch (e) {
      if (box) box.innerHTML = "<span class='expr-bad'>" + esc(e.message) + "</span>";
    }
  }

  /** 预览卡片图：后端现画 PNG 回 base64，直接塞进 <img>。 */
  async function renderNotifyCardPreview(box, cards) {
    if (!box || !(cards || []).length) return;
    const holder = document.createElement("div");
    holder.className = "notify-card-preview";
    holder.innerHTML = "<div class='var-suggest'>卡片图渲染中…</div>";
    box.appendChild(holder);
    try {
      const res = await api("/api/monitor/notify-cards/preview",
        { method: "POST", body: { cards: cards } });
      const items = res.items || [];
      holder.innerHTML = items.length
        ? items.map((item) =>
          "<figure><img src='" + item.data + "' alt='" + esc(item.title) + "'>" +
          "<figcaption>" + esc(item.title) + "</figcaption></figure>").join("")
        : "<div class='var-suggest'>没有出图（该卡片可能没有数据）</div>";
    } catch (e) {
      holder.innerHTML = "<div class='expr-bad'>卡片图渲染失败：" + esc(e.message) + "</div>";
    }
  }

  async function notifyToggle(id) {
    try {
      const res = await api("/api/monitor/notify-tasks/" + encodeURIComponent(id) + "/toggle",
        { method: "POST" });
      S.notify.items = res.items || [];
      S.notify.status = res.status || {};
      renderNotifyTasks();
    } catch (e) {
      flash(e.message);
    }
  }

  async function notifyRun(id) {
    flash("正在推送，请稍候…", "ok");
    try {
      const res = await api("/api/monitor/notify-tasks/" + encodeURIComponent(id) + "/run",
        { method: "POST" });
      S.notify.items = res.items || [];
      S.notify.status = res.status || {};
      renderNotifyTasks();
      if (res.ok) {
        // 文字发出去但卡片图没跟上时，后端会在 notice 里写明原因，别只说"成功"
        const hint = res.notice ? "；" + res.notice : "";
        flash("已推送到" + (res.channels || "通道") + "：" + (res.title || "") + hint,
              res.notice ? "error" : "ok");
      } else {
        flash("推送失败：" + (res.error || "未知原因"));
      }
    } catch (e) {
      flash(e.message);
    }
  }

  async function notifyDelete(id) {
    const task = (S.notify.items || []).filter((x) => String(x.id) === String(id))[0] || {};
    if (!(await confirmModal({
      title: "删除通知任务",
      text: "确定删除「" + esc(task.name || "该任务") + "」？",
      note: "删除后不再推送，操作不可恢复。",
      okText: "删除任务",
    }))) return;
    try {
      const res = await api("/api/monitor/notify-tasks/" + encodeURIComponent(id),
        { method: "DELETE" });
      S.notify.items = res.items || [];
      S.notify.status = res.status || {};
      renderNotifyTasks();
      flash("已删除任务", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /* ======================= 监控设置 ======================= */

  const SET_LABELS = {
    enabled: "启用设备监控",
    interval: "全局采集间隔（秒）",
    timeout: "SNMP 超时（秒）",
    retries: "SNMP 重试次数",
    offline_rounds: "连续失败多少次判定离线",
    silence_minutes: "同一告警静默时长（分钟）",
    retention_raw_days: "原始采样保留天数",
    retention_min_days: "1 分钟聚合保留天数",
    retention_hour_days: "1 小时聚合保留天数",
    max_workers: "并发采集线程数",
    server_interval: "服务器 PING 间隔（秒）",
    server_ssh_rounds: "每多少轮 PING 取一次 CPU / 内存",
    server_workers: "服务器并发探测线程数",
  };

  const SET_HINTS = {
    enabled: "关闭后所有设备停止采集，但配置与历史数据保留。",
    interval: "设备未单独设置采集间隔时使用该值，范围 1 ~ 3600 秒。",
    retries: "单次采集失败后的重试次数，0 表示不重试。",
    offline_rounds: "设备状态由在线转为离线所需的连续失败轮次。",
    silence_minutes: "同一条告警在静默期内不会重复推送，0 表示每次都推送。",
    retention_raw_days: "原始采样点（5 秒粒度）的保存时长。",
    retention_min_days: "1 分钟聚合数据的保存时长。",
    retention_hour_days: "1 小时聚合数据的保存时长。",
    max_workers: "同时采集的设备数量，过大可能加重设备负担。",
    server_interval: "服务器在线探测的间隔，默认 5 秒，范围 2 ~ 3600 秒。",
    server_ssh_rounds: "每探测这么多轮才 SSH 取一次 CPU / 内存，默认 6 轮（约 30 秒一次）。",
    server_workers: "同时探测的服务器数量，过大可能加重网络与服务端负担。",
  };

  function settingsField(key, val, labelOverride) {
    const label = labelOverride || SET_LABELS[key] || key;
    const hint = SET_HINTS[key] ? "<div class='var-suggest'>" + esc(SET_HINTS[key]) + "</div>" : "";
    if (typeof val === "boolean") {
      return "<div class='field'><label><input type='checkbox' data-set='" + esc(key) + "'" +
        (val ? " checked" : "") + "> " + esc(label) + "</label>" + hint + "</div>";
    }
    if (typeof val === "number") {
      return "<div class='field'><label>" + esc(label) + "</label>" +
        "<input class='var-input' type='number' step='any' style='width:100%' data-set='" + esc(key) +
        "' value='" + esc(val) + "'>" + hint + "</div>";
    }
    return "<div class='field'><label>" + esc(label) + "</label>" +
      "<input class='var-input' style='width:100%' data-set='" + esc(key) + "' value='" + esc(val || "") + "'>" + hint + "</div>";
  }

  async function loadSettings() {
    flash("");
    try {
      const res = await api("/api/monitor/settings");
      S.settings = res.settings || {};
      renderSettings();
    } catch (e) {
      flash(e.message);
    }
  }

  function renderSettings() {
    const s = S.settings || {};
    const st = S.status || {};
    const keys = Object.keys(s).filter((k) => k !== "secret_set" && k !== "webhook" && typeof s[k] !== "object");
    setHtml("#set-fields", "<div class='form-grid'>" + keys.map((k) => settingsField(k, s[k])).join("") + "</div>");
    setText("#set-secret", s.secret_set ? "已配置（SNMP 口令以可逆加密方式存储）" : "未配置");
    setHtml("#set-runtime", [
      kv("采集器", st.running ? "<span class='badge on'>运行中</span>" : "<span class='badge off'>已停止</span>"),
      kv("监控总开关", st.enabled ? "已启用" : "已关闭"),
      kv("服务启动时间", esc(fmtTs(st.started_at))),
      kv("累计轮次", esc(num(st.rounds, 0)) + " 轮 · 成功 " + esc(num(st.oks, 0)) + " 次"),
      kv("上一轮时间", esc(fmtTs(st.last_round_ts)) + "（" + esc(ago(st.last_round_ts)) + "）"),
      kv("最近错误", st.last_error ? "<span class='expr-bad'>" + esc(st.last_error) + "</span>" : "无"),
      kv("飞书长连接", feishuWsState(st.feishu_ws)),
    ].join(""));
  }

  async function saveSettings() {
    const body = {};
    $$("#set-fields [data-set]").forEach((el) => {
      const key = el.dataset.set;
      body[key] = el.type === "checkbox" ? el.checked : (el.type === "number" ? Number(el.value) : el.value);
    });
    try {
      const res = await api("/api/monitor/settings", { method: "PUT", body: body });
      if (res.settings) S.settings = res.settings;
      renderSettings();
      const msgs = res.messages || [];
      flash(msgs.length ? msgs.join("；") : "设置已保存", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function monitorAction(act, label) {
    try {
      const res = await api("/api/monitor/" + act, { method: "POST", body: {} });
      if (res.status) S.status = res.status;
      renderSettings();
      flash((label || act) + " 已完成", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function runCleanup() {
    if (!(await confirmModal({
      title: "清理过期采样数据",
      text: "确定立即清理过期的采样数据？",
      note: "只删除超出保留期的历史采样点，设备与指标配置不受影响。",
      okText: "立即清理",
    }))) return;
    try {
      const res = await api("/api/monitor/cleanup", { method: "POST", body: {} });
      const r = res.result || {};
      const txt = Object.keys(r).map((k) => k + " " + r[k]).join(" · ");
      flash("清理完成：" + (txt || "无过期数据"), "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function pollDevice(id) {
    flash("正在采集，请稍候…", "ok");
    try {
      const res = await api("/api/monitor/devices/" + id + "/poll", { method: "POST", body: {} });
      const okRun = res.collected !== false;
      flash(okRun ? "采集完成" : "采集未成功，请检查设备连通性与 SNMP 配置", okRun ? "ok" : "error");
      // 采集接口带回了这台设备的最新状态：先就地更新那一行，别等整包重算
      if (res.device) upsertLocalDevice(res.device);
      if (S.page === "dev-list") loadDevices();
      else if (S.page === "dev-detail") openDetail(id);
    } catch (e) {
      flash(e.message);
    }
  }

  /* ======================= 设备表单 ======================= */

  function syncDeviceVersion() {
    const v = ($("#d-ver") || {}).value;
    const a = $("#d-v2c");
    const b = $("#d-v3");
    if (a) a.style.display = v === "3" ? "none" : "grid";
    if (b) b.style.display = v === "3" ? "grid" : "none";
  }

  const fld = (id, label, value, ph, type, req) =>
    "<div class='field'><label>" + esc(label) + (req ? "<span class='req'>*</span>" : "") +
    "</label><input id='" + id + "' type='" + (type || "text") +
    "' class='var-input' style='width:100%' placeholder='" + esc(ph || "") + "' value='" + esc(value === undefined || value === null ? "" : value) + "'></div>";

  async function openDeviceModal(id) {
    if (!(S.tpl.list || []).length) {
      try {
        const t = await api("/api/monitor/templates");
        S.tpl.list = t.items || [];
      } catch (e) { /* 模板不可用时仍可新增设备 */ }
    }
    let d = null;
    if (id) {
      try {
        const res = await api("/api/monitor/devices/" + id);
        d = res.device;
      } catch (e) {
        flash(e.message);
        return;
      }
    }
    const isNew = !d;
    const ver = d ? String(d.snmp_version || "2c").replace(/^v/, "") : "2c";
    const ph = isNew ? "" : "留空表示不修改";
    const tplOpts = (S.tpl.list || []).map((t) =>
      "<option value='" + esc(t.id) + "'>" + esc(t.name) + (t.builtin ? "（内置）" : "") + "</option>").join("");
    openModal(modalShell({
      title: isNew ? "新增设备" : "编辑设备：" + esc(d.name || d.ip),
      sub: isNew
        ? "保存后可在「设备详情」继续维护指标与趋势"
        : "SNMP 口令留空表示不修改原有配置",
      body:
        "<input type='hidden' id='dev-id' value='" + esc(isNew ? "" : d.id) + "'>" +
        "<div class='form-grid'>" +
          fld("d-name", "设备名称", isNew ? "" : d.name, "例如：核心交换机-1", "text", true) +
          fld("d-ip", "管理 IP", isNew ? "" : d.ip, "192.168.1.1", "text", true) +
          fld("d-port", "SNMP 端口", isNew ? 161 : d.port, "", "number") +
          "<div class='field'><label>SNMP 版本</label><select id='d-ver' data-act='dev-ver'>" +
            ["2c", "1", "3"].map((x) => "<option value='" + x + "'" + (x === ver ? " selected" : "") + ">SNMP " + x + "</option>").join("") +
          "</select></div>" +
          fld("d-vendor", "厂商", isNew ? "" : d.vendor, "H3C / 华为 / 思科…") +
          fld("d-model", "型号", isNew ? "" : d.model, "S5560X…") +
          fld("d-serial", "序列号", isNew ? "" : d.serial_no, "测试连接可自动获取") +
          fld("d-interval", "采集间隔（秒，0 = 跟随全局）", isNew ? 0 : d.interval, "", "number") +
          "<div class='field'><label>分组</label>" +
            "<select id='d-group'>" +
              groupOptionsHtml(S.groupOptions, isNew ? hubAddGroupValue() : (d.group_id || 0), "未分组") +
            "</select>" +
            "<div class='var-suggest'>两级分组，可在列表页「分组管理」里新建 / 调整</div>" +
          "</div>" +
          fld("d-remark", "备注", isNew ? "" : d.remark, "位置、责任人…") +
        "</div>" +
        "<div class='form-block'><div class='block-title'>SNMP 认证</div>" +
          "<div id='d-v2c' class='form-grid'>" +
            fld("d-community", "团体名（Community）", isNew ? "public" : "", ph) +
          "</div>" +
          "<div id='d-v3' class='form-grid'>" +
            fld("d-username", "用户名", isNew ? "" : d.username, "") +
            "<div class='field'><label>安全级别</label><select id='d-seclevel'>" +
              ["noAuthNoPriv", "authNoPriv", "authPriv"].map((x) =>
                "<option" + (!isNew && String(d.sec_level) === x ? " selected" : "") + ">" + x + "</option>").join("") +
            "</select></div>" +
            fld("d-authalgo", "认证算法", isNew ? "" : d.auth_algo, "MD5 / SHA") +
            fld("d-authkey", "认证口令", "", ph, "password") +
            fld("d-privalgo", "加密算法", isNew ? "" : d.priv_algo, "DES / AES") +
            fld("d-privkey", "加密口令", "", ph, "password") +
          "</div>" +
        "</div>" +
        (isNew
          ? "<div class='form-block'><div class='block-title'>初始指标</div>" +
            "<div class='field'><label>从指标模板套用</label><select id='d-tpl' style='width:100%'>" +
            "<option value=''>不套用，稍后手动添加</option>" + tplOpts + "</select>" +
            "<div class='var-suggest'>套用后可在「设备详情」继续增删指标。</div></div></div>"
          : "") +
        "<label class='ck'><input type='checkbox' id='d-enabled'" +
          (!d || d.enabled ? " checked" : "") + "> 启用采集</label>" +
        "<div id='dev-test-msg'></div>",
      foot:
        "<button class='btn btn-left' data-act='dev-test'>测试连通性</button>" +
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='dev-save'>保存</button>",
    }), true);
    syncDeviceVersion();
  }

  function deviceFormPayload() {
    const val = (id) => String((($("#" + id) || {}).value) || "").trim();
    const ver = val("d-ver") || "2c";
    const body = {
      name: val("d-name"),
      ip: val("d-ip"),
      port: Number(val("d-port")) || 161,
      snmp_version: ver,
      vendor: val("d-vendor"),
      model: val("d-model"),
      serial_no: val("d-serial"),
      interval: Number(val("d-interval")) || 0,
      group_id: Number(val("d-group")) || 0,
      remark: val("d-remark"),
      enabled: ($("#d-enabled") || {}).checked ? 1 : 0,
    };
    if (ver === "3") {
      body.username = val("d-username");
      body.sec_level = val("d-seclevel");
      body.auth_algo = val("d-authalgo");
      body.auth_key = val("d-authkey");
      body.priv_algo = val("d-privalgo");
      body.priv_key = val("d-privkey");
    } else {
      body.community = val("d-community");
    }
    return body;
  }

  async function saveDevice() {
    const id = String((($("#dev-id") || {}).value) || "");
    const body = deviceFormPayload();
    if (!body.name) { flash("请填写设备名称"); return; }
    if (!body.ip) { flash("请填写管理 IP"); return; }
    try {
      let res;
      if (id) {
        res = await api("/api/monitor/devices/" + id, { method: "PUT", body: body });
      } else {
        const tpl = String((($("#d-tpl") || {}).value) || "");
        if (tpl) body.template_id = Number(tpl);
        res = await api("/api/monitor/devices", { method: "POST", body: body });
      }
      closeModal();
      flash(id ? "设备已保存" : "设备已添加", "ok");
      // 先把这台并进本地列表：服务端整包重算有几秒到十几秒的空窗，
      // 空着的那几秒正好是用户盯着列表看的时候
      if (res && res.device) upsertLocalDevice(res.device);
      if (id && S.page === "dev-detail") openDetail(id);
      else loadDevices();
    } catch (e) {
      flash(e.message);
    }
  }

  const INFO_LABELS = {
    sys_descr: "系统描述",
    sys_object_id: "标识 OID",
    sys_name: "设备名称",
    sys_location: "设备位置",
    uptime: "运行时长（秒）",
    vendor: "厂商",
    model: "型号",
    serial_no: "序列号",
  };
  const INFO_ORDER = ["sys_descr", "sys_object_id", "sys_name", "sys_location", "uptime",
    "vendor", "model", "serial_no"];

  // 把 SNMP 识别出的厂商 / 型号 / 序列号填进表单（已经填过的不覆盖）
  function applyIdentity(info) {
    const filled = [];
    [["vendor", "d-vendor", "厂商"], ["model", "d-model", "型号"], ["serial_no", "d-serial", "序列号"]]
      .forEach((item) => {
        const value = String(info[item[0]] || "").trim();
        const el = $("#" + item[1]);
        if (!value || !el || String(el.value || "").trim()) return;
        el.value = value;
        filled.push(item[2]);
      });
    return filled;
  }

  async function testDevice() {
    const id = String((($("#dev-id") || {}).value) || "");
    const body = deviceFormPayload();
    const box = $("#dev-test-msg");
    if (box) box.innerHTML = "<div class='muted small' style='margin:4px 0'>正在测试连接，请稍候…</div>";
    try {
      const res = id
        ? await api("/api/monitor/devices/" + id + "/test", { method: "POST", body: body })
        : await api("/api/monitor/test", { method: "POST", body: body });
      const info = res.info || {};
      const filled = applyIdentity(info);
      const pairs = [];
      INFO_ORDER.forEach((key) => {
        if (info[key] !== "" && info[key] !== null && info[key] !== undefined) {
          pairs.push([INFO_LABELS[key] || key, info[key]]);
        }
      });
      Object.keys(info).forEach((key) => {
        if (INFO_LABELS[key]) return;
        if (info[key] === "" || info[key] === null || info[key] === undefined) return;
        pairs.push([key, info[key]]);
      });
      const infoHtml = pairs
        .map((item) => "<div class='small'><span class='muted'>" + esc(item[0]) + "</span> " + esc(item[1]) + "</div>")
        .join("");
      const rows = (res.values || []).map((v) => "<tr>" +
        "<td>" + esc(v.name || v.oid || "--") + "</td>" +
        "<td class='mono small'>" + esc(v.oid || "") + "</td>" +
        "<td class='small'>" + esc(v.display || (v.value === null || v.value === undefined ? "--" : (fmtVal(v.value) + (v.unit || "")))) + "</td>" +
        "</tr>").join("");
      if (box) {
        box.innerHTML = "<div class='alert ok' style='margin:6px 0'>连通性正常，SNMP 响应成功。" +
          (filled.length ? "已自动识别并填充：" + esc(filled.join(" / ")) + "（点「保存」后生效）" : "") +
          "</div>" +
          (infoHtml ? "<div style='margin:6px 0'>" + infoHtml + "</div>" : "") +
          (rows
            ? "<table class='table compact' style='margin-top:6px'><thead><tr><th>指标</th><th>OID</th><th>取值</th></tr></thead><tbody>" + rows + "</tbody></table>"
            : "<div class='var-suggest'>当前还没有指标可读，保存后可在「设备详情」添加。</div>");
      }
    } catch (e) {
      if (box) box.innerHTML = "<div class='alert error' style='margin:6px 0'>连接失败：" + esc(e.message) + "</div>";
    }
  }

  /* ======================= 设备指标编辑 ======================= */

  async function openMetricModal(metricId) {
    const d = S.detail;
    if (!d) return;
    await ensureUnits();   // 单位下拉要按量纲分组，先确保清单已拉回来
    const m = metricId
      ? (d.metrics || []).filter((x) => String(x.id) === String(metricId))[0]
      : null;
    openModal(modalShell({
      title: m ? "编辑指标：" + esc(m.name || m.oid) : "新增指标",
      sub: "指标名称与 OID 至少填写一项；变量名留空时由映射规则自动生成",
      body:
        "<input type='hidden' id='m-id' value='" + esc(m ? m.id : "") + "'>" +
        "<div class='form-grid'>" +
          fld("m-name", "指标名称", m ? m.name : "", "例如：CPU 利用率") +
          fld("m-oid", "OID", m ? m.oid : "", "1.3.6.1.4.1.25506.2.6.1.1.1.1.6.1") +
          "<div class='field'><label>数据类型</label><select id='m-dtype'>" +
            TYPES.map((x) => "<option" + (m && m.dtype === x ? " selected" : "") + ">" + x + "</option>").join("") +
          "</select></div>" +
          "<div class='field'><label>采集方式</label><select id='m-agg' " +
            "title='当前值：直接读该 OID；平均值 / 和值：遍历该 OID 子树，把所有实例的值取平均或求和'>" +
            aggOptions(m ? m.agg : "") + "</select></div>" +
          "<div class='field'><label>采集单位（设备上报值）</label>" +
            "<select id='m-unit-from' data-act='m-unit-from'>" +
            unitOptions(m ? m.unit_from : "", "") + "</select></div>" +
          "<div class='field'><label>展示单位（图例与列表）</label>" +
            "<select id='m-unit'>" +
            unitOptions(m ? m.unit : "", unitGroupOf(m ? m.unit_from : "")) + "</select></div>" +
          "<div class='field'><label>图例样式</label><select id='m-chart'>" +
            chartStyleOptions(m ? m.chart_style : "") + "</select></div>" +
          fld("m-var", "表达式变量名", m ? m.var_name : "", "cpu / mem_used") +
        "</div>" +
        "<div class='var-suggest'>变量名只能包含字母、数字、下划线且不能以数字开头。</div>" +
        "<label class='ck'><input type='checkbox' id='m-alert'" +
          (!m || m.alert_enabled ? " checked" : "") + "> 参与告警判定</label>" +
        "<div class='field' style='margin-top:14px'><label>测试取值</label>" +
          "<div class='field-tools' style='margin-top:0'>" +
            "<button type='button' class='btn sm' data-act='metric-test'>读取该设备当前值</button>" +
            "<span class='var-suggest'>按上面的 OID 实时读一次，只用于验证，不会保存</span></div>" +
          "<div id='metric-test-msg' class='block-hint'></div></div>",
      foot:
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='metric-save'>保存指标</button>",
    }));
  }

  /** 「测试取值」：直接到设备上读一次当前表单里的 OID。 */
  async function testMetric() {
    const d = S.detail;
    const box = $("#metric-test-msg");
    if (!d) return;
    const oid = String((($("#m-oid") || {}).value) || "").trim();
    if (!oid) {
      if (box) box.innerHTML = "<div class='expr-bad'>请先填写 OID 再测试取值。</div>";
      return;
    }
    const unitFrom = String((($("#m-unit-from") || {}).value) || "").trim();
    const unit = String((($("#m-unit") || {}).value) || "").trim();
    if (box) box.innerHTML = "<div class='muted small'>正在到设备读取，请稍候…</div>";
    try {
      const res = await api("/api/monitor/devices/" + d.id + "/read", {
        method: "POST",
        body: {
          oid: oid,
          dtype: String((($("#m-dtype") || {}).value) || "Gauge32"),
          agg: String((($("#m-agg") || {}).value) || ""),
          unit_from: unitFrom,
          unit: unit,
        },
      });
      if (!box) return;
      if (res.value === null || res.value === undefined) {
        box.innerHTML = "<div class='alert error' style='margin:6px 0'>设备已响应，但该 OID 取不到值；" +
          "请确认 OID 是否正确、以及设备是否支持该节点。</div>";
      } else {
        const shown = (res.display === null || res.display === undefined || res.display === "")
          ? fmtVal(res.value) : res.display;
        box.innerHTML = "<div class='alert ok' style='margin:6px 0'>读取成功，当前值：" +
          "<b class='mono'>" + esc(shown) + esc(unit) + "</b></div>";
      }
    } catch (e) {
      if (box) box.innerHTML = "<div class='alert error' style='margin:6px 0'>读取失败：" + esc(e.message) + "</div>";
    }
  }

  async function saveMetric() {
    const d = S.detail;
    if (!d) return;
    const id = String((($("#m-id") || {}).value) || "");
    const body = {
      name: String((($("#m-name") || {}).value) || "").trim(),
      oid: String((($("#m-oid") || {}).value) || "").trim(),
      dtype: String((($("#m-dtype") || {}).value) || "Gauge32"),
      unit: String((($("#m-unit") || {}).value) || "").trim(),
      unit_from: String((($("#m-unit-from") || {}).value) || "").trim(),
      chart_style: String((($("#m-chart") || {}).value) || "").trim(),
      var_name: String((($("#m-var") || {}).value) || "").trim(),
      agg: String((($("#m-agg") || {}).value) || ""),
      alert_enabled: ($("#m-alert") || {}).checked ? 1 : 0,
    };
    if (!body.name && !body.oid) { flash("请至少填写指标名称或 OID"); return; }
    if (body.var_name && !VAR_RE.test(body.var_name)) {
      flash("变量名不合法：只能包含字母、数字、下划线，且不能以数字开头");
      return;
    }
    try {
      if (id) await api("/api/monitor/metrics/" + id, { method: "PUT", body: body });
      else await api("/api/monitor/devices/" + d.id + "/metrics", { method: "POST", body: body });
      closeModal();
      await openDetail(d.id);
      flash(id ? "指标已保存" : "指标已添加", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function delMetric(id) {
    const d = S.detail;
    if (!d) return;
    const m = (d.metrics || []).filter((x) => String(x.id) === String(id))[0] || {};
    if (!(await confirmModal({
      title: "删除指标",
      text: "确定删除指标「" + esc(m.name || m.oid || id) + "」？",
      note: "该指标的历史采样数据会一并删除，操作不可恢复。",
      okText: "删除指标",
    }))) return;
    try {
      await api("/api/monitor/metrics/" + id, { method: "DELETE" });
      await openDetail(d.id);
      flash("指标已删除", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  async function applyTemplateToDevice() {
    const d = S.detail;
    if (!d) return;
    if (!(S.tpl.list || []).length) {
      try {
        const t = await api("/api/monitor/templates");
        S.tpl.list = t.items || [];
      } catch (e) { /* 稍后提示 */ }
    }
    if (!(S.tpl.list || []).length) { flash("还没有可用的指标模板"); return; }
    const cur = ($("#series-metric") || {}).value || "";
    openModal(modalShell({
      title: "从模板导入指标",
      sub: "模板指标将写入设备「" + esc(d.name || d.ip) + "」",
      body:
        "<div class='field'><label>选择模板</label><select id='imp-tpl' style='width:100%'>" +
          (S.tpl.list || []).map((t) =>
            "<option value='" + esc(t.id) + "'>" + esc(t.name) + "（" + ((t.metrics || []).length) + " 条指标）</option>").join("") +
        "</select></div>" +
        "<div class='field'><label>导入方式</label><select id='imp-mode' style='width:100%'>" +
          "<option value='append'>追加：只补充设备上没有的 OID</option>" +
          "<option value='replace'>覆盖：以模板为准重建指标（同 OID 保留历史数据）</option>" +
        "</select></div>" +
        "<div class='var-suggest'>导入后可继续在「设备详情」里手动增删指标。</div>",
      foot:
        "<button class='btn' data-act='modal-close'>取消</button>" +
        "<button class='btn primary' data-act='metric-import'>开始导入</button>",
    }));
    const sel = $("#imp-tpl");
    if (sel && cur) sel.value = cur;
  }

  async function importTemplateToDevice() {
    const d = S.detail;
    if (!d) return;
    const tid = String((($("#imp-tpl") || {}).value) || "");
    const mode = String((($("#imp-mode") || {}).value) || "append");
    if (!tid) return;
    try {
      await api("/api/monitor/devices/" + d.id + "/apply-template", {
        method: "POST",
        body: { template_id: Number(tid), mode: mode },
      });
      closeModal();
      await openDetail(d.id);
      flash("模板指标已导入", "ok");
    } catch (e) {
      flash(e.message);
    }
  }

  /* ======================= 设备删除 · 辅助 ======================= */

  async function delDevice(id) {
    const hit = (S.devices || []).filter((x) => String(x.id) === String(id))[0] ||
      (S.detail && String(S.detail.id) === String(id) ? S.detail : {});
    if (!(await confirmModal({
      title: "删除设备",
      text: "确定删除设备「" + esc(hit.name || hit.ip || id) + "」？",
      note: "该设备的指标与全部采样数据会一并删除，操作不可恢复。",
      okText: "删除设备",
    }))) return;
    try {
      await api("/api/monitor/devices/" + id, { method: "DELETE" });
      dropLocalDevice(id);
      if (S.detail && String(S.detail.id) === String(id)) {
        S.detail = null;
        if (window.AppGo) window.AppGo("dev-list");
      }
      flash("设备已删除", "ok");
      loadDevices();
    } catch (e) {
      flash(e.message);
    }
  }

  async function ensureDevices() {
    if ((S.devices || []).length) return;
    try {
      const res = await api("/api/monitor/devices");
      // 占位包不代表「没有设备」：保留上次的结果，别把候选清空
      if (!res.pending) S.devices = res.items || [];
    } catch (e) { /* 下拉框为空即可 */ }
  }

  async function ensureServers() {
    if ((S.servers || []).length) return;
    try {
      const res = await api("/api/servers");
      S.servers = res.items || [];
    } catch (e) { /* 下拉框为空即可 */ }
  }

  /** 日志监听实例：告警规则要按它设生效范围，日志规则的候选也用它。 */
  async function ensureLogListeners() {
    try {
      const res = await api("/api/logcenter/overview");
      S.logListeners = res.items || [];
    } catch (e) { /* 列表为空即可 */ }
  }

  /** 告警记录的设备下拉：不选类型时各类都列出，选中后只列该类。 */
  function renderRecDeviceOptions() {
    const sel = $("#rec-device");
    if (!sel) return;
    // value 带「类型:」前缀：服务器与网络设备的自增 id 会撞号，不带类型无法区分
    const options = (list, kind) => (list || []).map((d) =>
      "<option value='" + kind + ":" + esc(d.id) + "'>" + esc(d.name || d.ip) + "</option>").join("");
    const groups = [];
    // 连通性探测的告警挂在「探测项」上（记录里的 device_id 就是探测项 id），
    // 候选用拍平后的 ip1 → ip2 清单
    if (S.rec.kind === "conn") {
      groups.push("<optgroup label='连通性探测项'>" +
        (S.connItems || []).map((it) =>
          "<option value='conn:" + esc(it.id) + "'>" + esc(it.name) + "</option>").join("") +
        "</optgroup>");
      sel.innerHTML = "<option value=''>全部设备</option>" + groups.join("");
      sel.value = S.rec.deviceId ? S.rec.pickKind + ":" + S.rec.deviceId : "";
      return;
    }
    // 日志规则产生的告警记录，设备那一栏记的是「日志监听实例」
    if (S.rec.kind !== "server" && S.rec.kind !== "device") {
      groups.push("<optgroup label='日志监听实例'>" +
        (S.logListeners || []).map((d) =>
          "<option value='log:" + esc(d.id) + "'>" +
          esc(pickItemName(d) + "（UDP " + d.bind_ip + ":" + d.port + "）") + "</option>").join("") +
        "</optgroup>");
    }
    if (S.rec.kind !== "server" && S.rec.kind !== "log") {
      // 网络设备按「设备分组」再细分一层，长列表里好定位
      const byGroup = {};
      const order = [];
      (S.devices || []).forEach((d) => {
        const g = hubGroupOf(d) || "未分组";
        if (!byGroup[g]) { byGroup[g] = []; order.push(g); }
        byGroup[g].push(d);
      });
      if (order.length <= 1) {
        groups.push("<optgroup label='网络设备'>" + options(S.devices, "device") + "</optgroup>");
      } else {
        order.sort((a, b) => {
          if (a === "未分组") return 1;
          if (b === "未分组") return -1;
          return a.localeCompare(b, "zh-Hans-CN");
        });
        order.forEach((g) => {
          groups.push("<optgroup label='" +
            esc("网络设备 · " + g + "（" + byGroup[g].length + "）") + "'>" +
            options(byGroup[g], "device") + "</optgroup>");
        });
      }
    }
    if (S.rec.kind !== "device" && S.rec.kind !== "log") {
      groups.push("<optgroup label='服务器'>" + options(S.servers, "server") + "</optgroup>");
    }
    sel.innerHTML = "<option value=''>全部设备</option>" + groups.join("");
    sel.value = S.rec.deviceId ? S.rec.pickKind + ":" + S.rec.deviceId : "";
  }

  function readRecFilters() {
    const picked = String((($("#rec-device") || {}).value) || "");
    const cut = picked.indexOf(":");
    S.rec.kind = String((($("#rec-kind") || {}).value) || "");
    S.rec.pickKind = cut > 0 ? picked.slice(0, cut) : S.rec.kind;
    S.rec.deviceId = cut > 0 ? picked.slice(cut + 1) : picked;
    S.rec.keyword = String((($("#rec-keyword") || {}).value) || "").trim();
    S.rec.level = String((($("#rec-level") || {}).value) || "");
    S.rec.status = String((($("#rec-status") || {}).value) || "");
    S.rec.start = String((($("#rec-start") || {}).value) || "");
    S.rec.end = String((($("#rec-end") || {}).value) || "");
  }

  function ymd(d) {
    return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate());
  }

  /** 首次进入告警记录时默认查询最近 7 天 */
  function defaultRecRange() {
    if (S.rec.start || S.rec.end) return;
    const now = new Date();
    S.rec.start = ymd(new Date(now.getTime() - 6 * 86400000));
    S.rec.end = ymd(now);
    const a = $("#rec-start");
    if (a) a.value = S.rec.start;
    const b = $("#rec-end");
    if (b) b.value = S.rec.end;
  }

  function openTplTab(id) {
    S.tpl.cur = id;
    const cur = curTpl();
    S.tpl.rows = cur ? JSON.parse(JSON.stringify(cur.metrics || [])) : [];
    renderTemplates();
  }

  /* ======================= 事件绑定 ======================= */

  const CLICK_ACTIONS = {
    "modal-close": () => closeModal(),
    /* 设备 */
    "dev-add": () => openDeviceModal(""),
    "dev-refresh": () => loadDevices(),
    "dev-export": exportDevices,
    "hub-page": (el) => { S.devPage = Number(el.dataset.page) || 1; renderHubList(); },
    "dev-save": saveDevice,
    "dev-test": testDevice,
    /* 设备列表合并页：分组选择 / 正在告警 / 添加设备 */
    "hub-scope": (el) => setHubScope(el.dataset.kind, el.dataset.group),
    /* 状态牌：点「在线 / 离线」按状态筛（和筛选条里的下拉同步），再点一下取消 */
    "hub-stat-filter": (el) => {
      const st = el.dataset.status === "offline" ? "offline" : "online";
      S.statusFilter = String(S.statusFilter || "") === st ? "" : st;
      S.devPage = 1;
      renderHubStats();
      renderHubList();
    },
    "hub-group-manage": openHubGroupPicker,
    "hub-group-pick": (el) => {
      const kind = el.dataset.kind === "server" ? "server" : "device";
      openGroupManager(kind, { onChanged: reloadHubGroups });
    },
    "hub-alert-ack": (el) => ackHubAlert(el.dataset.id),
    "hub-alert-more": () => { if (window.AppGo) window.AppGo("dev-records"); },
    "hub-add": openHubAddPicker,
    /* 合并卡片上的刷新 / 导出：只显示一张表时针对那一张，两张都显示时刷新两张、导出网络设备 */
    "hub-refresh": () => {
      loadDevices();
      if (hubVisible("server")) {
        const m = window.ServerMon;
        if (m && typeof m.refresh === "function") m.refresh();
      }
    },
    "hub-export": () => {
      const m = window.ServerMon;
      const sc = S.hubScope || {};
      if (sc.kind === "server" && m && typeof m.exportCsv === "function") m.exportCsv();
      else exportDevices();
    },
    "hub-add-pick": (el) => {
      const isServer = el.dataset.kind === "server";
      closeModal();
      if (isServer) {
        if (window.ServerMon && window.ServerMon.openAdd) window.ServerMon.openAdd();
      } else {
        openDeviceModal("");
      }
    },
    /* 分组（设备 / 服务器共用） */
    "dev-group-manage": () => openGroupManager("device", { onChanged: reloadHubGroups }),
    "grp-create": () => grpCreate(0),
    "grp-select": (el) => {
      if (!grpCtx) return;
      grpCtx.groupId = Number(el.dataset.id) || 0;
      grpCtx.renaming = 0;
      grpCtx.addingChild = 0;
      grpMsg("");
      renderGroupManager();
    },
    "grp-rename": (el) => {
      if (!grpCtx) return;
      grpCtx.renaming = Number(el.dataset.id) || 0;
      grpCtx.addingChild = 0;
      renderGroupManager();
      const input = $("#grp-rename-input");
      if (input) input.select();
    },
    "grp-rename-save": (el) => grpRenameSave(el.dataset.id),
    "grp-rename-cancel": () => { if (grpCtx) { grpCtx.renaming = 0; renderGroupManager(); } },
    "grp-add-child": (el) => {
      if (!grpCtx) return;
      grpCtx.addingChild = Number(el.dataset.id) || 0;
      grpCtx.renaming = 0;
      renderGroupManager();
      const input = $("#grp-child-input");
      if (input) input.focus();
    },
    "grp-child-save": (el) => grpCreate(el.dataset.id),
    "grp-child-cancel": () => { if (grpCtx) { grpCtx.addingChild = 0; renderGroupManager(); } },
    "grp-del": (el) => grpDelete(el.dataset.id),
    "grp-apply": grpApplyMembers,
    "detail": (el) => openDetail(el.dataset.id),
    "edit": (el) => openDeviceModal(el.dataset.id),
    "poll": (el) => pollDevice(el.dataset.id),
    "del": (el) => delDevice(el.dataset.id),
    "detail-edit": () => { if (S.detail) openDeviceModal(S.detail.id); },
    "detail-poll": () => { if (S.detail) pollDevice(S.detail.id); },
    "detail-del": () => { if (S.detail) delDevice(S.detail.id); },
    "detail-back": () => { if (window.AppGo) window.AppGo("dev-list"); },
    /* 指标 */
    "add-metric": () => openMetricModal(""),
    "edit-metric": (el) => openMetricModal(el.dataset.id),
    "del-metric": (el) => delMetric(el.dataset.id),
    "metric-save": saveMetric,
    "metric-test": testMetric,
    "metric-import-open": applyTemplateToDevice,
    "metric-import": importTemplateToDevice,
    /* 模板 */
    "tpl-add": createTemplate,
    "tpl-create": submitCreateTemplate,
    "tpl-import": importTemplate,
    "tpl-export": exportTemplate,
    "tpl-add-row": tplAddRow,
    "tpl-save": saveTplMetrics,
    "tpl-del": deleteTemplate,
    "tpl-tab": (el) => openTplTab(el.dataset.id),
    "tpl-sug": (el) => suggestVar(Number(el.dataset.i)),
    "tpl-rm": (el) => { S.tpl.rows.splice(Number(el.dataset.i), 1); renderTplMetrics(); },
    "tpl-apply-all": applyTemplateAll,
    /* MIB 查询 */
    "mib-walk": runMibWalk,
    "mib-copy": copyMibRows,
    /* 概览列 */
    "ov-cols": openOvColsModal,
    "ov-cols-toggle": (el) => toggleOvCols(el.dataset.on === "1"),
    "ov-cols-save": saveOvCols,
    /* 设备表的自定义表头（网络设备视图） */
    "hub-head-cols": openHubHeadModal,
    "hub-cols-toggle": (el) => toggleHubCols(el.dataset.on === "1"),
    "hub-cols-save": saveHubCols,
    /* 映射 */
    "map-add": mapAddRow,
    "map-save": saveMappings,
    "map-rm": (el) => { S.mappings.splice(Number(el.dataset.i), 1); renderMappings(); },
    /* 告警规则 */
    "alert-save": saveAlertSettings,
    "wh-save": saveWebhook,
    "wh-test": (el) => testWebhook(el.dataset.kind || ""),
    "wh-feishu-save": () => saveFeishuApp(false),
    "wh-feishu-test": testFeishuApp,
    "wh-feishu-image-test": testFeishuImage,
    /* 网络连通性：探测设备 */
    "conn-add-dev": () => openConnDevModal(""),
    "conn-edit-dev": (el) => openConnDevModal(el.dataset.id),
    "conn-del-dev": (el) => delConnDev(el.dataset.id),
    "conn-toggle-dev": (el) => toggleConnDev(el.dataset.id),
    "conn-test-dev": (el) => testConnDev(el.dataset.id, ""),
    "conn-save-dev": saveConnDev,
    /* 网络连通性：探测项（data-dev 是所属设备） */
    "conn-add-item": (el) => openConnItemModal(el.dataset.id, ""),
    "conn-edit-item": (el) => openConnItemModal(el.dataset.dev, el.dataset.id),
    "conn-del-item": (el) => delConnItem(el.dataset.dev, el.dataset.id),
    "conn-toggle-item": (el) => toggleConnItem(el.dataset.dev, el.dataset.id),
    "conn-test-item": (el) => testConnDev(el.dataset.dev, el.dataset.id),
    "conn-save-item": () => saveConnItem(false),
    "conn-save-item-more": () => saveConnItem(true),
    "conn-refresh": () => loadConnTasks(true),
    /* 告警规则 */
    "rule-add": () => openRuleModal(""),
    "rule-edit": (el) => openRuleModal(el.dataset.id),
    "rule-toggle": (el) => toggleRule(el.dataset.id),
    "rule-del": (el) => delRule(el.dataset.id),
    "rule-save": saveRule,
    "rule-preview": previewRule,
    "rule-test": (el) => testRule(el.dataset.id),
    "rule-test-run": (el) => runRuleTest(el.dataset.id),
    "rule-var-open": (el) => toggleRuleVars(el.dataset.target || "expr"),
    "rule-var-ins": insertRuleVar,
    "rule-dev-all": () => setDevicePick(true),
    "rule-dev-none": () => setDevicePick(false),
    "rule-dev-group": (el) => {
      const box = $("#rule-devices");
      if (!box) return;
      // 按命名空间分组全选：网络设备组和服务器组各选各的
      const want = String(el.dataset.ns || "");
      Array.prototype.forEach.call(box.querySelectorAll("label.ck"), (lb) => {
        if (String(lb.dataset.ns || "") !== want) return;
        const c = lb.querySelector("input[type='checkbox']");
        if (c) c.checked = true;
      });
      updateDevicePickCount();
    },
    /* 告警记录 */
    "dv-alert-more": () => { if (window.AppGo) window.AppGo("dev-records"); },
    "rec-search": () => { readRecFilters(); loadRecords(1); },
    "rec-reset": () => {
      ["#rec-keyword", "#rec-device", "#rec-kind", "#rec-status"].forEach((s) => {
        const el = $(s);
        if (el) el.value = "";
      });
      const lv = $("#rec-level"); if (lv) lv.value = "";
      ["#rec-start", "#rec-end"].forEach((s) => { const el = $(s); if (el) el.value = ""; });
      S.rec.start = "";
      S.rec.end = "";
      readRecFilters();
      renderRecDeviceOptions();
      defaultRecRange();
      loadRecords(1);
    },
    "rec-export": exportRecords,
    "rec-ack": (el) => ackRecords([Number(el.dataset.id)]),
    "rec-ack-sel": ackSelectedRecords,
    "rec-ack-all": ackAllRecords,
    "rec-del": deleteRecords,
    "rec-clear": clearRecords,
    "rec-page": (el) => loadRecords(Number(el.dataset.page)),
    /* 信息通知 */
    "notify-refresh": () => loadNotifyTasks(),
    "notify-add": () => openNotifyModal(""),
    "notify-edit": (el) => openNotifyModal(el.dataset.id),
    "notify-toggle": (el) => notifyToggle(el.dataset.id),
    "notify-run": (el) => notifyRun(el.dataset.id),
    "notify-del": (el) => notifyDelete(el.dataset.id),
    "notify-save": saveNotifyTask,
    "notify-preview": previewNotify,
    "notify-var-open": (el) => toggleNotifyVars(el.dataset.target || "body"),
    "notify-var-ins": insertNotifyVar,
    "notify-dev-all": () => setNotifyPick(notifyRefs()),
    "notify-dev-none": () => setNotifyPick([]),
    "notify-card-all": () => setNotifyCards(notifyCardIds()),
    "notify-card-none": () => setNotifyCards([]),
    /* 设置 */
    "set-save": saveSettings,
    "mon-start": () => monitorAction("start", "启动采集"),
    "mon-stop": () => monitorAction("stop", "停止采集"),
    "mon-restart": () => monitorAction("restart", "重启采集"),
    "mon-cleanup": runCleanup,
  };

  function onClick(e) {
    const el = e.target.closest ? e.target.closest("[data-act]") : null;
    if (!el) return;
    const act = el.dataset.act;
    const fn = CLICK_ACTIONS[act];
    if (!fn) return;
    e.preventDefault();
    fn(el);
  }

  function onChange(e) {
    const el = e.target;
    if (!el || !el.dataset) return;
    const act = el.dataset.act;
    if (act === "dev-ver") { syncDeviceVersion(); return; }
    if (act === "rule-scope") { syncRuleScope(); return; }
    if (act === "rule-kind") { syncRuleKind(); return; }
    if (act === "rule-dev") { updateDevicePickCount(); return; }
    if (act === "conn-device") { onConnDeviceChange(); return; }

    if (act === "notify-scope") { syncNotifyScope(); return; }
    if (act === "notify-freq") { syncNotifyFreq(); return; }
    if (act === "notify-dev") { updateNotifyPickCount(); return; }
    if (act === "notify-card") { updateNotifyCardCount(); return; }
    if (el.id === "rule-expr") { checkExpr(); return; }
    if (el.id === "series-metric") { S.seriesMetric = el.value; loadSeries(); return; }
    if (el.id === "series-hours") {
      S.seriesHours = el.value === "m1" ? "m1" : (Number(el.value) || 1);
      loadSeries();
      return;
    }
    // 合并表的筛选条：类别 / 分组走 setHubScope，其余都是前端过滤（全量清单已在本地）
    if (el.id === "hub-kind-filter") { setHubScope(el.value, 0); return; }
    if (el.id === "hub-ver-filter") { S.verFilter = el.value; S.devPage = 1; renderHubList(); return; }
    if (el.id === "hub-sort") { S.sort = el.value; S.devPage = 1; renderHubList(); return; }
    // 告警方式二选一：立刻切换下面两张明细表的显示（保存后才真正生效）
    if (el.name === "alert-mode") { toggleAlertModeCards(el.value); return; }
    if (el.id === "hub-status-filter") { S.statusFilter = el.value; S.devPage = 1; renderHubList(); return; }
    if (el.id === "tpl-file") { onTemplateFile(e); return; }
    if (el.id === "m-unit-from") {
      // 采集单位换了量纲，展示单位的下拉只留同量纲的选项（跨量纲没法换算）
      const target = $("#m-unit");
      if (target) {
        const keep = String(target.value || "");
        const group = unitGroupOf(el.value);
        const usable = keep && group && unitGroupOf(keep) === group;
        target.innerHTML = unitOptions(usable ? keep : el.value, group);
      }
      return;
    }
    if (el.id === "rec-kind") {
      // 换了类型，之前选中的设备可能属于另一类，清掉重选
      S.rec.kind = el.value;
      S.rec.pickKind = "";
      S.rec.deviceId = "";
      renderRecDeviceOptions();
      // 连通性探测项的候选是单独一份清单，没取过就补一次再重绘下拉
      if (S.rec.kind === "conn" && !(S.connItems || []).length) {
        ensureConnTasks().then(renderRecDeviceOptions);
      }
      loadRecords(1);
      return;
    }
    if (el.id === "conn-state" || el.id === "conn-enabled") {
      S.conn.state = String((($("#conn-state") || {}).value) || "");
      S.conn.enabled = String((($("#conn-enabled") || {}).value) || "");
      renderConnTasks();
      return;
    }
    if (el.id === "rec-level" || el.id === "rec-start" || el.id === "rec-end" ||
        el.id === "rec-device" || el.id === "rec-keyword") {
      readRecFilters();
      loadRecords(1);
      return;
    }
    if (el.dataset.f === undefined) return;
    if (el.closest("#tpl-metrics")) onTplInput(e);
    else if (el.closest("#map-body")) onMapInput(e);
  }

  function onInput(e) {
    const el = e.target;
    if (!el) return;
    // 合并表：关键字实时过滤（网络设备 + 服务器都在本地，不用再打接口）
    if (el.id === "hub-keyword") {
      const v = el.value.trim();
      if (v !== S.keyword) { S.keyword = v; S.devPage = 1; renderHubList(); }
      return;
    }
    // 网络连通性：关键词实时过滤；源 / 目标地址变化时同步命令预览
    if (el.id === "conn-keyword") { S.conn.keyword = el.value.trim(); renderConnTasks(); return; }
    if (el.id === "conn-src" || el.id === "conn-dst") { renderConnCmdPreview(); return; }
    if (!el.dataset || el.dataset.f === undefined) return;
    if (el.closest("#tpl-metrics")) onTplInput(e);
    else if (el.closest("#map-body")) onMapInput(e);
  }

  function onKeydown(e) {
    if (e.key !== "Enter") return;
    const el = e.target;
    if (!el || !el.id) return;
    if (el.id === "dev-keyword") { S.keyword = el.value.trim(); S.devPage = 1; renderHubList(); }
    else if (el.id === "rule-expr") previewRule();
  }

  function bindEvents() {
    document.addEventListener("click", onClick);
    /* 窗口尺寸变了顶栏可能换行，设备列表那块要按新高度重新量一次 */
    window.addEventListener("resize", () => {
      if (S.page === "dev-list") syncHubFill();
    });
    const wrap = $("#dev-modal");
    if (wrap) {
      wrap.addEventListener("click", (e) => { if (e.target === wrap) closeModal(); });
    }
    const warn = $("#warn-modal");
    if (warn) {
      warn.addEventListener("click", (e) => {
        if (e.target === warn) { closeConfirm(false); return; }
        const btn = e.target.closest ? e.target.closest("[data-cf]") : null;
        if (btn) closeConfirm(btn.dataset.cf === "1");
      });
    }
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      if (warn && !warn.classList.contains("hidden")) { closeConfirm(false); return; }
      closeModal();
    });
    document.addEventListener("change", onChange);
    document.addEventListener("input", onInput);
    document.addEventListener("keydown", onKeydown);
    $$("[data-page]").forEach((el) => {
      el.addEventListener("click", () => {
        if (el.dataset.page === "dev-detail" && !S.detail) S.detail = null;
      });
    });
  }

  /* ======================= 入口 ======================= */

  function enter(page) {
    S.page = page || "dev-list";
    stopTimer();
    ensureUnits();   // 单位清单只拉一次，之后打开指标弹窗就能直接渲染下拉
    if (S.page === "dev-list") {
      // 合并后的设备列表：先按上次选的分组定好右边显示哪张表，再拉数据
      applyHubScope();
      loadDevices();
    } else if (S.page === "dev-detail") {
      // 这一页里并进来服务器详情这块面板了：只刷新当前显示的那一块，
      // 免得点开服务器详情时又被设备这块顶掉
      if (detailPane() === "device") {
        renderDetail();
        if (S.detail) loadSeries();
        else { setHtml("#series-chart", ""); setHtml("#series-foot", ""); }
      }
    } else if (S.page === "dev-templates") {
      loadTemplates();
      ensureDevices().then(renderMibDevices);
    } else if (S.page === "dev-alerts") {
      flash("");
      ensureDevices();
      ensureServers();
      ensureLogListeners();   // 日志规则的候选清单，进页面就取好，弹窗里切换类型时不再空
      loadRules();
      loadWebhook();
    } else if (S.page === "dev-conn") {
      flash("");
      ensureDevices();   // 源设备下拉用监控里的网络设备清单
      loadConnTasks();
    } else if (S.page === "dev-records") {
      flash("");
      ensureDevices().then(renderRecDeviceOptions);
      ensureServers().then(renderRecDeviceOptions);
      ensureLogListeners().then(renderRecDeviceOptions);
      ensureConnTasks().then(renderRecDeviceOptions);   // 连通性探测项的候选
      renderRecDeviceOptions();
      defaultRecRange();
      loadRecords(1);
    } else if (S.page === "dev-notify") {
      loadNotifyTasks();
    } else if (S.page === "dev-settings") {
      loadSettings();
      api("/api/monitor/status").then((res) => {
        S.status = res.status || {};
        renderSettings();
      }).catch(() => { /* 状态拿不到不影响设置 */ });
    }
  }

  // 服务器监控（server.js）与设备监控共用同一套弹窗、图表和请求封装，
  // 这里把这些内部工具挂出去，避免两个模块各写一份。
  window.Monitor = {
    enter: enter,
    leave: stopTimer,
    /** 合并页（设备列表）：服务器那块重画完自己那份表后，回来重算第一行统计 */
    hubRefresh: renderHub,
    util: {
      api: api, qs: qs, esc: esc, num: num, kv: kv, setText: setText, setHtml: setHtml,
      fmtTs: fmtTs, fmtVal: fmtVal, fmtDur: fmtDur, fmtTicks: fmtTicks, gbText: gbText,
      ago: ago, copyText: copyText,
      statusBadge: statusBadge, levelBadge: levelBadge, alertStateCell: alertStateCell,
      rowClass: rowClass,
      /* 合并表（设备列表）共用的单元格：类型标签 / 分组 / 最近采集 / 运行时长 / 磁盘，
         两类设备口径一致（服务器行那几列的取数在 server.js） */
      hubKindBadge: hubKindBadge, groupBadge: groupBadge, agoLine: agoLine,
      uptimeText: uptimeText, disksCell: disksCell, bytesText: bytesText,
      lineChart: lineChart, sparkCell: sparkCell, metricCell: metricCell,
      modalShell: modalShell,
      openModal: openModal, closeModal: closeModal, confirmModal: confirmModal,
      showDetailPane: showDetailPane, detailPane: detailPane,
      /* 分组：两级分组的下拉选项与「分组管理」弹窗（设备 / 服务器共用） */
      groupOptionsHtml: groupOptionsHtml, openGroupManager: openGroupManager,
    },
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindEvents);
  } else {
    bindEvents();
  }
})();
