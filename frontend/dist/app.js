// 数普智能日志服务 (SUPOOL_Rsyslogs) 前端交互主逻辑

let STATE = {};
let LOG_ITEMS = [];
let LOG_PAGE = 1;
let LOG_TOTAL = 0;
let LOG_TOTAL_PAGES = 1;
const SELECTED_LOG_IDS = new Set();
let DETAIL_LOGS = [];

let RPT_ITEMS = [];
let RPT_PAGE = 1;
let RPT_TOTAL_PAGES = 1;
let ACTIVE_REPORT = null;

let AUTO_TIMER = null;
let OVERVIEW_AUTO_TIMER = null;
let AUTO_REFRESH_MINUTES = 10;

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(msg, type = "ok") {
  const c = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = "toast " + type;
  el.textContent = msg;
  c.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function openModal(id) { document.getElementById(id).classList.add("open"); }
function closeModal(id) { document.getElementById(id).classList.remove("open"); }

async function apiFetch(url, opts = {}) {
  const res = await fetch(url, opts);
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return await res.json();
  }
  const txt = await res.text();
  return { ok: res.ok, error: txt };
}

function switchTab(id) {
  document.querySelectorAll(".tab-panel").forEach((el) => el.classList.toggle("active", el.id === "tab-" + id));
  document.querySelectorAll(".nav-btn").forEach((el) => el.classList.toggle("active", el.dataset.tab === id));
  if (id === "overview") loadArchives();
  if (id === "logs") loadLogs();
  if (id === "reports") loadAIReports();
}

// ==================== 全局状态加载 ====================

async function loadState() {
  try {
    const d = await apiFetch("/api/state");
    if (!d.ok) return;
    STATE = d;
    syncAutoRefreshSettings();
    renderSidebarStatus();
    renderOverview();
    renderFacets();
    renderSSHTasks();
    renderRemoteChecks();
    renderSettings();
    renderReportHostDatalist();
  } catch (e) {
    toast("拉取服务状态失败：" + e.message, "err");
  }
}

function renderSidebarStatus() {
  const sv = STATE.service_status || {};
  const tcpEl = document.getElementById("stTcp");
  tcpEl.textContent = sv.tcpRunning ? "运行中" : "已停止";
  tcpEl.className = "pill " + (sv.tcpRunning ? "pill-ok" : "pill-err");

  const udpEl = document.getElementById("stUdp");
  udpEl.textContent = sv.udpRunning ? "运行中" : "已停止";
  udpEl.className = "pill " + (sv.udpRunning ? "pill-ok" : "pill-err");

  const sshEl = document.getElementById("stSsh");
  sshEl.textContent = `${sv.activeSshTasks || 0} 启用`;
  sshEl.className = "pill " + ((sv.activeSshTasks || 0) > 0 ? "pill-ok" : "pill-neutral");

  document.getElementById("stTotal").textContent = String(sv.totalLogs || 0);

  const hideBtn = document.getElementById("btnHideToTray");
  if (hideBtn) {
    hideBtn.classList.toggle("hidden", !!sv.headlessMode);
  }
}

// ==================== 1. 服务概览与归档 ====================

function renderOverview() {
  const sv = STATE.service_status || {};
  const st = STATE.stats || {};

  document.getElementById("k-svc-state").textContent = sv.running ? "运行中" : "已停止";
  const tTxt = sv.tcpRunning ? `TCP ${sv.tcpAddress}` : "TCP 未启动";
  const uTxt = sv.udpRunning ? `UDP ${sv.udpAddress}` : "UDP 未启动";
  document.getElementById("k-svc-ports").textContent = `${tTxt} · ${uTxt}`;
  document.getElementById("k-total").textContent = String(st.total || 0);
  document.getElementById("k-today").textContent = `今日入库 ${st.todayCount || 0} 条`;
  document.getElementById("k-err").textContent = String(st.errorCount || 0);
  document.getElementById("k-warn").textContent = `警告（WARN）${st.warnCount || 0} 条`;
  document.getElementById("k-hosts").textContent = String(st.sourceHosts || 0);
  document.getElementById("k-recv").textContent = `本次会话实时接收 ${sv.receivedCount || 0} 条`;

  const errs = [sv.tcpError, sv.udpError].filter(Boolean);
  const errBox = document.getElementById("svc-err-box");
  if (errs.length) {
    errBox.classList.remove("hidden");
    errBox.textContent = "监听告警：" + errs.join("；");
  } else {
    errBox.classList.add("hidden");
  }

  document.getElementById("acl-warn-box").classList.toggle("hidden", !sv.allowAllClientsWarning);

  const sevs = ["EMERG", "ALERT", "CRIT", "ERR", "WARN", "NOTICE", "INFO", "DEBUG"];
  const bySev = st.bySeverity || {};
  const total = Math.max(1, st.total || 0);
  document.getElementById("sev-bars").innerHTML = sevs.map((k) => {
    const cnt = bySev[k] || 0;
    const pct = Math.round((cnt / total) * 100);
    const col = (k === "EMERG" || k === "ALERT" || k === "CRIT" || k === "ERR") ? "#dc2626" : (k === "WARN" ? "#d97706" : "#1b5fa3");
    return `<div class="dim-row">
      <span class="dim-name"><span class="badge b-${k}">${k}</span></span>
      <div class="dim-bar"><div class="dim-fill" style="width:${pct}%;background:${col}"></div></div>
      <b style="width:62px;text-align:right">${cnt}</b>
    </div>`;
  }).join("");

  const top = st.topHosts || [];
  const maxH = top.length ? Math.max(1, top[0].count) : 1;
  document.getElementById("host-bars").innerHTML = top.length ? top.map((h) => {
    const pct = Math.round((h.count / maxH) * 100);
    return `<div class="dim-row">
      <span class="dim-name" style="width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(h.host)}">${esc(h.host)}</span>
      <div class="dim-bar"><div class="dim-fill" style="width:${pct}%"></div></div>
      <b style="width:62px;text-align:right">${h.count}</b>
    </div>`;
  }).join("") : '<div class="muted">暂无入库日志，可点击右上角「发送 UDP 自检」或「发送 TCP 自检」验证 514 接收链路。</div>';
}

async function loadArchives() {
  try {
    const d = await apiFetch("/api/logs/archives");
    document.getElementById("arch-dir-lbl").textContent = d.archiveDir ? `（目录：${d.archiveDir}）` : "";
    const files = d.files || [];
    const tb = document.getElementById("archives-tbody");
    if (!files.length) {
      tb.innerHTML = '<tr><td colspan="5" class="empty-cell">暂无本地归档文件（开启同步归档并接收日志后自动按来源 IP 目录生成）</td></tr>';
      return;
    }
    tb.innerHTML = files.map((f) => `<tr>
      <td><code>${esc(f.sourceIp)}</code></td>
      <td><code>${esc(f.name)}</code></td>
      <td>${(f.size / 1024).toFixed(1)} KB</td>
      <td class="mono">${esc(f.modTime)}</td>
      <td><a class="btn btn-sm btn-green" href="/api/logs/archives/download?path=${encodeURIComponent(f.relPath)}">下载保存</a></td>
    </tr>`).join("");
  } catch (e) {
    toast("加载归档列表失败：" + e.message, "err");
  }
}

async function serviceAction(act) {
  const d = await apiFetch("/api/service/" + act, { method: "POST" });
  toast(d.ok ? `本地 514 服务操作（${act}）成功` : (d.error || "操作失败"), d.ok ? "ok" : "err");
  await loadState();
}

async function sendTestLog(proto) {
  const d = await apiFetch("/api/service/test-send", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ protocol: proto, message: `SUPOOL_Rsyslogs ${proto.toUpperCase()} 514 端口本地服务自检日志` }),
  });
  toast(d.ok ? `已发送 ${proto.toUpperCase()} 测试日志并成功入库与归档` : ("发送失败：" + (d.error || "未知错误")), d.ok ? "ok" : "err");
  await loadState();
  await loadArchives();
}

// ==================== 2. 日志中心与检索 ====================

function renderFacets() {
  const fc = STATE.facets || {};
  const fill = (id, label, arr) => {
    const sel = document.getElementById(id);
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = `<option value="">${label}</option>` + (arr || []).map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join("");
    if (prev) sel.value = prev;
  };
  fill("f-host", "全部主机", fc.hosts);
  fill("f-ip", "全部来源 IP", fc.sourceIps);
  fill("f-source", "全部来源", fc.logSources);
}

function buildLogParams() {
  const p = new URLSearchParams();
  const st = document.getElementById("f-start").value;
  const et = document.getElementById("f-end").value;
  if (st) p.set("startTime", st.replace("T", " ") + (st.length === 16 ? ":00" : ""));
  if (et) p.set("endTime", et.replace("T", " ") + (et.length === 16 ? ":59" : ""));
  const host = document.getElementById("f-host").value;
  const ip = document.getElementById("f-ip").value;
  const src = document.getElementById("f-source").value;
  const proto = document.getElementById("f-proto").value;
  const lv = document.getElementById("f-level").value;
  const kw = document.getElementById("f-kw").value.trim();
  const ps = document.getElementById("f-pagesize").value || "50";
  if (host) p.set("host", host);
  if (ip) p.set("sourceIp", ip);
  if (src) p.set("logSource", src);
  if (proto) p.set("protocol", proto);
  if (lv) p.set("level", lv);
  if (kw) p.set("keyword", kw);
  p.set("page", String(LOG_PAGE));
  p.set("pageSize", ps);
  return p;
}

async function loadLogs() {
  try {
    const d = await apiFetch("/api/logs?" + buildLogParams().toString());
    if (!d.ok) { toast(d.error || "查询失败", "err"); return; }
    LOG_ITEMS = d.items || [];
    LOG_TOTAL = d.total || 0;
    LOG_PAGE = d.page || 1;
    LOG_TOTAL_PAGES = d.totalPages || 1;

    const tb = document.getElementById("logs-tbody");
    if (!LOG_ITEMS.length) {
      tb.innerHTML = '<tr><td colspan="8" class="empty-cell">暂无匹配的日志记录</td></tr>';
    } else {
      tb.innerHTML = LOG_ITEMS.map((l) => {
        const checked = SELECTED_LOG_IDS.has(l.id) ? "checked" : "";
        return `<tr>
          <td><input type="checkbox" ${checked} onchange="toggleSelectLog(${l.id}, this.checked)" /></td>
          <td class="mono">${l.id}</td>
          <td class="mono" style="white-space:nowrap">${esc(l.receivedAt)}</td>
          <td><b>${esc(l.host || "-")}</b><div class="muted mono">${esc(l.sourceIp || "")}${l.sourcePort ? ":" + l.sourcePort : ""}</div></td>
          <td><span class="badge b-proto">${esc(l.protocol)}</span></td>
          <td><span class="badge b-${esc(l.level)}">${esc(l.level)}</span> <span class="muted">${esc(l.sevName)}</span></td>
          <td><code>${esc(l.logSource || "-")}</code></td>
          <td class="log-msg-cell" onclick="viewSingleLogDetail(${l.id})">${esc(l.message || l.rawContent)}</td>
        </tr>`;
      }).join("");
    }
    document.getElementById("logs-page-info").textContent = `共 ${LOG_TOTAL} 条记录`;
    document.getElementById("logs-page-ind").textContent = `${LOG_PAGE} / ${LOG_TOTAL_PAGES}`;
    updateSelectedCountUI();
  } catch (e) {
    toast("加载日志失败：" + e.message, "err");
  }
}

function toggleSelectLog(id, checked) {
  if (checked) SELECTED_LOG_IDS.add(id);
  else SELECTED_LOG_IDS.delete(id);
  updateSelectedCountUI();
}

function selectAllCurrentPage(checked) {
  LOG_ITEMS.forEach((l) => {
    if (checked) SELECTED_LOG_IDS.add(l.id);
    else SELECTED_LOG_IDS.delete(l.id);
  });
  const chkAll = document.getElementById("chk-page-all");
  if (chkAll) chkAll.checked = checked;
  loadLogs();
}

function clearSelectedLogs() {
  SELECTED_LOG_IDS.clear();
  const chkAll = document.getElementById("chk-page-all");
  if (chkAll) chkAll.checked = false;
  loadLogs();
}

function updateSelectedCountUI() {
  const n = String(SELECTED_LOG_IDS.size);
  document.getElementById("sel-count").textContent = n;
  document.getElementById("sel-detail-cnt").textContent = n;
}

function changeLogPage(delta) {
  const next = LOG_PAGE + delta;
  if (next < 1 || next > LOG_TOTAL_PAGES) return;
  LOG_PAGE = next;
  loadLogs();
}

function resetLogFilters() {
  ["f-start", "f-end", "f-host", "f-ip", "f-source", "f-proto", "f-level", "f-kw"].forEach((id) => {
    document.getElementById(id).value = "";
  });
  LOG_PAGE = 1;
  loadLogs();
}

function syncAutoRefreshSettings() {
  const mins = parseInt((STATE.settings && STATE.settings.autoRefreshMinutes) || 10, 10);
  const nextMins = mins >= 1 ? mins : 10;
  const changed = nextMins !== AUTO_REFRESH_MINUTES;
  AUTO_REFRESH_MINUTES = nextMins;

  const ovLbl = document.getElementById("overviewAutoRefreshLabel");
  if (ovLbl) ovLbl.textContent = `自动刷新 (${AUTO_REFRESH_MINUTES} 分钟)`;
  const logLbl = document.getElementById("autoRefreshLabel");
  if (logLbl) logLbl.textContent = `自动刷新 (${AUTO_REFRESH_MINUTES} 分钟)`;

  if (changed || !OVERVIEW_AUTO_TIMER) {
    toggleOverviewAutoRefresh();
  }
  if (changed || !AUTO_TIMER) {
    toggleAutoRefresh();
  }
}

function toggleOverviewAutoRefresh() {
  if (OVERVIEW_AUTO_TIMER) { clearInterval(OVERVIEW_AUTO_TIMER); OVERVIEW_AUTO_TIMER = null; }
  const chk = document.getElementById("chkOverviewAutoRefresh");
  if (chk && chk.checked) {
    OVERVIEW_AUTO_TIMER = setInterval(() => {
      if (document.getElementById("tab-overview").classList.contains("active")) {
        loadState();
        loadArchives();
      }
    }, AUTO_REFRESH_MINUTES * 60 * 1000);
  }
}

async function refreshOverviewNow() {
  await loadState();
  await loadArchives();
  toast("概览与归档数据已刷新");
}

function toggleAutoRefresh() {
  if (AUTO_TIMER) { clearInterval(AUTO_TIMER); AUTO_TIMER = null; }
  const chk = document.getElementById("chkAutoRefresh");
  if (chk && chk.checked) {
    AUTO_TIMER = setInterval(() => {
      if (document.getElementById("tab-logs").classList.contains("active")) {
        loadState();
        loadLogs();
      }
    }, AUTO_REFRESH_MINUTES * 60 * 1000);
  }
}

function exportLogs(fmt) {
  const p = buildLogParams();
  p.set("format", fmt);
  if (SELECTED_LOG_IDS.size > 0) {
    p.set("ids", Array.from(SELECTED_LOG_IDS).join(","));
  }
  window.location.href = "/api/logs/export?" + p.toString();
}

async function deleteSelectedLogs() {
  if (SELECTED_LOG_IDS.size === 0) { toast("请先勾选需要删除的日志", "err"); return; }
  if (!confirm(`确认永久删除已勾选的 ${SELECTED_LOG_IDS.size} 条日志？`)) return;
  const d = await apiFetch("/api/logs", {
    method: "DELETE",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids: Array.from(SELECTED_LOG_IDS) }),
  });
  if (d.ok) {
    SELECTED_LOG_IDS.clear();
    toast(`已删除 ${d.deleted} 条日志`);
    await loadLogs();
    await loadState();
  } else {
    toast(d.error || "删除失败", "err");
  }
}

function viewSingleLogDetail(id) {
  const item = LOG_ITEMS.find((x) => x.id === id);
  if (!item) return;
  renderLogDetailModal([item], `日志详情 #${item.id}`);
}

async function viewSelectedDetails() {
  const ids = Array.from(SELECTED_LOG_IDS);
  if (!ids.length) { toast("请先勾选至少一条日志", "err"); return; }
  const d = await apiFetch("/api/logs/by-ids", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids }),
  });
  if (!d.ok) { toast(d.error || "加载详情失败", "err"); return; }
  renderLogDetailModal(d.items || [], `选中日志详情（共 ${(d.items || []).length} 条）`);
}

function renderLogDetailModal(items, title) {
  DETAIL_LOGS = items;
  document.getElementById("log-detail-title").textContent = title;
  document.getElementById("log-detail-body").innerHTML = items.map((l, idx) => {
    let prettyJson = "";
    try {
      const obj = JSON.parse(l.structuredJson || "{}");
      if (Object.keys(obj).length > 0) prettyJson = JSON.stringify(obj, null, 2);
    } catch (_) {}
    return `<div class="finding-card">
      <div class="row" style="justify-content:space-between;margin-bottom:6px">
        <b>#${idx + 1} · ID ${l.id} · ${esc(l.host || l.sourceIp)} (${esc(l.protocol)})</b>
        <span class="badge b-${esc(l.level)}">${esc(l.level)} / ${esc(l.sevName)}</span>
      </div>
      <div class="muted" style="margin-bottom:6px">
        接收时间：${esc(l.receivedAt)} ｜ 日志时间：${esc(l.logTime)} ｜ 来源地址：${esc(l.sourceIp)}${l.sourcePort ? ":" + l.sourcePort : ""} ｜ 来源/应用：<code>${esc(l.logSource)}</code> ｜ Facility：${esc(l.facName)}
      </div>
      <div style="font-weight:600;font-size:12px;margin-bottom:4px">原始内容</div>
      <pre class="code-block" style="max-height:180px;margin-bottom:8px">${esc(l.rawContent || l.message)}</pre>
      ${prettyJson ? `<div style="font-weight:600;font-size:12px;margin-bottom:4px">结构化字段 (JSON)</div><pre class="code-block" style="max-height:180px">${esc(prettyJson)}</pre>` : ""}
    </div>`;
  }).join("");
  openModal("log-detail-modal");
}

function exportDetailLogsDocx() {
  if (!DETAIL_LOGS.length) return;
  const ids = DETAIL_LOGS.map((x) => x.id).join(",");
  const title = document.getElementById("log-detail-title").textContent;
  window.location.href = `/api/logs/export?format=docx&ids=${encodeURIComponent(ids)}&title=${encodeURIComponent(title)}`;
}

function printLogDetails() {
  if (!DETAIL_LOGS.length) return;
  const html = DETAIL_LOGS.map((l, idx) => `
    <div style="border:1px solid #cbd5e1;padding:10px;margin-bottom:12px;border-radius:6px">
      <h4 style="margin:0 0 6px">#${idx + 1} ID:${l.id} [${esc(l.level)}/${esc(l.sevName)}] ${esc(l.host)} (${esc(l.sourceIp)})</h4>
      <div style="font-size:12px;color:#475569;margin-bottom:6px">接收时间: ${esc(l.receivedAt)} | 协议: ${esc(l.protocol)} | 来源: ${esc(l.logSource)}</div>
      <pre style="white-space:pre-wrap;word-break:break-all;background:#f8fafc;padding:8px;border-radius:4px;font-size:12px">${esc(l.rawContent || l.message)}</pre>
    </div>
  `).join("");
  printDocumentHTML(document.getElementById("log-detail-title").textContent, html);
}

// ==================== 3. AI 日志分析与历史报告 ====================

async function runAILogAnalysis() {
  const ids = Array.from(SELECTED_LOG_IDS);
  if (!ids.length) { toast("请先在日志列表中勾选至少 1 条日志", "err"); return; }

  const btn = document.getElementById("btn-ai-analyze");
  btn.disabled = true;
  btn.textContent = "AI 分析中...";
  toast(`正在分析所选 ${ids.length} 条日志，请稍候...`, "info");

  try {
    const d = await apiFetch("/api/ai/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        logIds: ids,
        question: document.getElementById("ai-question").value.trim(),
        mode: document.getElementById("ai-mode").value,
      }),
    });
    if (!d.ok) {
      toast("AI 分析失败：" + (d.error || "未知错误"), "err");
      return;
    }
    ACTIVE_REPORT = d.report;
    renderActiveReport(ACTIVE_REPORT);
    switchTab("reports");
    toast(`分析完成（共 ${d.report.analyzedCount} 条，引擎：${d.report.model}，耗时 ${d.report.elapsedMs}ms）`);
    await loadState();
  } catch (e) {
    toast("请求失败：" + e.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "AI 一键分析所选日志";
  }
}

function renderActiveReport(rec) {
  const wrap = document.getElementById("ai-active-wrap");
  if (!rec) { wrap.classList.add("hidden"); return; }
  wrap.classList.remove("hidden");

  document.getElementById("ai-act-title").textContent = rec.reportName || "AI 分析报告";
  document.getElementById("ai-act-meta").textContent = ` · ${rec.createdAt} · 引擎：${rec.model} (${rec.mode}) · ${rec.analyzedCount} 条日志 · ${rec.elapsedMs || 0}ms`;

  const rk = document.getElementById("ai-act-risk");
  rk.textContent = "风险评级：" + (rec.riskLevel || "NORMAL");
  rk.className = "badge b-" + (rec.riskLevel || "NORMAL");

  document.getElementById("ai-act-summary").textContent = rec.summary || "已完成所选日志深度分析，详见下方报告正文。";

  const findings = rec.findings || [];
  document.getElementById("ai-act-findings").innerHTML = findings.length ? findings.map((f, i) => `
    <div class="finding-card" style="border-left:4px solid ${f.severity === "CRIT" ? "var(--crit)" : "var(--warn)"}">
      <div class="row" style="justify-content:space-between;margin-bottom:6px">
        <div><span class="badge b-${esc(f.severity)}">${esc(f.severity)}</span> <b style="margin-left:6px">${i + 1}. [${esc(f.category)}] ${esc(f.title)}</b></div>
        <span class="muted">命中 ${f.count} 条</span>
      </div>
      <div style="font-size:12.5px;line-height:1.7">
        <div><b>现象摘要：</b>${esc(f.detail)}</div>
        <div><b>根因分析：</b>${esc(f.rootCause)}</div>
        <div><b>处置建议：</b>${esc(f.suggestion)}</div>
        ${f.command ? `<div><b>排查命令：</b><code>${esc(f.command)}</code></div>` : ""}
      </div>
    </div>
  `).join("") : '<div style="color:var(--ok);font-size:13px">离线专家规则未检测到已知高危入侵或崩溃特征。</div>';

  document.getElementById("ai-act-content").textContent = rec.content || "";
}

function renderReportHostDatalist() {
  const ips = STATE.report_ips || [];
  document.getElementById("rpt-ip-list").innerHTML = ips.map((ip) => `<option value="${esc(ip)}"></option>`).join("");
}

async function loadAIReports() {
  const p = new URLSearchParams();
  const sd = document.getElementById("rpt-start").value;
  const ed = document.getElementById("rpt-end").value;
  const ip = document.getElementById("rpt-ip").value.trim();
  const rk = document.getElementById("rpt-risk").value;
  if (sd) p.set("startDate", sd);
  if (ed) p.set("endDate", ed);
  if (ip) p.set("hostIp", ip);
  if (rk) p.set("riskLevel", rk);
  p.set("page", String(RPT_PAGE));
  p.set("pageSize", "15");

  const d = await apiFetch("/api/ai/reports?" + p.toString());
  if (!d.ok) return;
  RPT_ITEMS = d.items || [];
  RPT_PAGE = d.page || 1;
  RPT_TOTAL_PAGES = d.totalPages || 1;
  if (!ACTIVE_REPORT && RPT_ITEMS.length) {
    ACTIVE_REPORT = RPT_ITEMS[0];
    renderActiveReport(ACTIVE_REPORT);
  }

  const tb = document.getElementById("reports-tbody");
  if (!RPT_ITEMS.length) {
    tb.innerHTML = '<tr><td colspan="7" class="empty-cell">暂无 AI 历史分析报告</td></tr>';
  } else {
    tb.innerHTML = RPT_ITEMS.map((r) => `<tr>
      <td><b>${esc(r.reportName)}</b></td>
      <td class="mono">${esc(r.hostIps || "-")}</td>
      <td class="mono" style="white-space:nowrap">${esc(r.createdAt)}</td>
      <td><code>${esc(r.model)}</code> <span class="muted">(${esc(r.mode)})</span></td>
      <td><span class="badge b-${esc(r.riskLevel)}">${esc(r.riskLevel)}</span></td>
      <td>${r.analyzedCount} 条</td>
      <td style="white-space:nowrap">
        <button class="btn btn-sm" onclick="viewAIReport(${r.id})">查看</button>
        <button class="btn btn-sm btn-red" onclick="deleteAIReport(${r.id})">删除</button>
      </td>
    </tr>`).join("");
  }
  document.getElementById("rpt-page-info").textContent = `共 ${d.total || 0} 份报告`;
  document.getElementById("rpt-page-ind").textContent = `${RPT_PAGE} / ${RPT_TOTAL_PAGES}`;
}

function viewAIReport(id) {
  const f = RPT_ITEMS.find((x) => x.id === id);
  if (f) {
    ACTIVE_REPORT = f;
    renderActiveReport(f);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
}

async function deleteAIReport(id) {
  if (!confirm("确认删除该 AI 分析报告？")) return;
  const d = await apiFetch("/api/ai/reports?id=" + id, { method: "DELETE" });
  if (d.ok) {
    if (ACTIVE_REPORT && ACTIVE_REPORT.id === id) { ACTIVE_REPORT = null; renderActiveReport(null); }
    toast("报告已删除");
    await loadAIReports();
  }
}

function resetReportFilters() {
  ["rpt-start", "rpt-end", "rpt-ip", "rpt-risk"].forEach((id) => { document.getElementById(id).value = ""; });
  RPT_PAGE = 1;
  loadAIReports();
}

function changeReportPage(delta) {
  const next = RPT_PAGE + delta;
  if (next < 1 || next > RPT_TOTAL_PAGES) return;
  RPT_PAGE = next;
  loadAIReports();
}

function copyActiveReport() {
  if (!ACTIVE_REPORT || !ACTIVE_REPORT.content) { toast("暂无报告可复制", "err"); return; }
  navigator.clipboard.writeText(ACTIVE_REPORT.content).then(
    () => toast("已复制报告正文到剪贴板"),
    () => toast("复制失败", "err")
  );
}

function downloadActiveReportMD() {
  if (!ACTIVE_REPORT || !ACTIVE_REPORT.content) { toast("暂无报告可导出", "err"); return; }
  const blob = new Blob([ACTIVE_REPORT.content], { type: "text/markdown;charset=utf-8" });
  const u = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = u;
  a.download = `SUPOOL_Rsyslogs_${ACTIVE_REPORT.reportName || "report"}.md`;
  a.click();
  URL.revokeObjectURL(u);
}

async function exportActiveReportDocx() {
  if (!ACTIVE_REPORT || !ACTIVE_REPORT.content) { toast("暂无报告可导出", "err"); return; }
  const meta = `报告名称：${ACTIVE_REPORT.reportName} | 主机 IP：${ACTIVE_REPORT.hostIps || "-"} | 引擎：${ACTIVE_REPORT.model} | 风险评级：${ACTIVE_REPORT.riskLevel} | 日志数：${ACTIVE_REPORT.analyzedCount} 条`;
  const res = await fetch("/api/ai/reports/export-docx", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ title: ACTIVE_REPORT.reportName || "数普智能日志分析报告", meta, content: ACTIVE_REPORT.content }),
  });
  if (!res.ok) { toast("导出 Word 失败", "err"); return; }
  const blob = await res.blob();
  const u = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = u;
  a.download = `${ACTIVE_REPORT.reportName || "SUPOOL_Rsyslogs_AI报告"}.docx`;
  a.click();
  URL.revokeObjectURL(u);
}

function printActiveReport() {
  if (!ACTIVE_REPORT || !ACTIVE_REPORT.content) { toast("暂无报告可打印", "err"); return; }
  const meta = `生成时间：${ACTIVE_REPORT.createdAt} ｜ 主机 IP：${ACTIVE_REPORT.hostIps || "-"} ｜ 引擎：${ACTIVE_REPORT.model} ｜ 风险评级：${ACTIVE_REPORT.riskLevel} ｜ 分析日志：${ACTIVE_REPORT.analyzedCount} 条`;
  const body = `<div style="font-size:12px;color:#475569;margin-bottom:12px">${esc(meta)}</div>
    <pre style="white-space:pre-wrap;word-break:break-word;font-family:'Microsoft YaHei',Consolas,sans-serif;font-size:13px;line-height:1.7">${esc(ACTIVE_REPORT.content)}</pre>`;
  printDocumentHTML(`数普智能日志分析报告 - ${ACTIVE_REPORT.reportName}`, body);
}

function printDocumentHTML(title, bodyHTML) {
  const iframe = document.createElement("iframe");
  iframe.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0";
  document.body.appendChild(iframe);
  const doc = iframe.contentWindow.document;
  const logoImg = window.SUPOOL_FULL_LOGO_DATA_URI ? `<img src="${window.SUPOOL_FULL_LOGO_DATA_URI}" style="height:34px;margin-bottom:6px" />` : "";
  doc.open();
  doc.write(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>${esc(title)}</title></head>
    <body style="font-family:'Microsoft YaHei',sans-serif;color:#0f172a;padding:24px">
      <div style="border-bottom:2px solid #162b49;padding-bottom:10px;margin-bottom:16px">
        ${logoImg}
        <h2 style="margin:4px 0 0">${esc(title)}</h2>
        <div style="font-size:12px;color:#64748b">数普智能日志服务 (SUPOOL_Rsyslogs)</div>
      </div>
      ${bodyHTML}
    </body></html>`);
  doc.close();
  setTimeout(() => {
    iframe.contentWindow.focus();
    iframe.contentWindow.print();
    setTimeout(() => iframe.remove(), 1000);
  }, 150);
}

// ==================== 4. 远端 Rsyslog 运维 ====================

function renderRemoteChecks() {
  const list = STATE.remote_checks || [];
  const tb = document.getElementById("remote-checks-tbody");
  if (!list.length) {
    tb.innerHTML = '<tr><td colspan="8" class="empty-cell">暂无远端巡检记录，点击右上角「一键巡检全部远端 Rsyslog」执行检查</td></tr>';
    return;
  }
  tb.innerHTML = list.map((r) => `<tr>
    <td class="mono" style="white-space:nowrap">${esc(r.checkedAt)}</td>
    <td><b>${esc(r.hostName)}</b><div class="muted mono">${esc(r.hostIp)}</div></td>
    <td>${r.reachable ? '<span class="badge b-OK">在线</span>' : `<span class="badge b-CRIT">不可达</span><div class="muted" style="color:var(--crit)">${esc(r.error)}</div>`}</td>
    <td><span class="badge ${r.rsyslogState === "active" ? "b-OK" : "b-WARN"}">${esc(r.rsyslogState || "-")}</span></td>
    <td>${esc(r.journaldState || "-")}</td>
    <td><code>${esc(r.remoteRules || "未配置")}</code></td>
    <td>${esc(r.varLogSize || "-")}</td>
    <td>${r.forwardOk ? '<span class="badge b-OK">已集中转发</span>' : '<span class="badge b-WARN">未转发</span>'}</td>
  </tr>`).join("");
}

async function runRemoteInspect() {
  const btn = document.getElementById("btn-remote-inspect");
  btn.disabled = true;
  btn.textContent = "巡检中...";
  try {
    const d = await apiFetch("/api/remote/inspect", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    toast(d.ok ? `远端 Rsyslog 巡检完成（共检测 ${(d.results || []).length} 台主机）` : (d.error || "巡检失败"), d.ok ? "ok" : "err");
    await loadState();
  } finally {
    btn.disabled = false;
    btn.textContent = "一键巡检全部远端 Rsyslog";
  }
}

async function pushRemoteForward() {
  const taskId = parseInt(document.getElementById("rm-task-sel").value, 10) || 0;
  const targetHost = document.getElementById("rm-target-ip").value.trim();
  const port = parseInt(document.getElementById("rm-target-port").value, 10) || 514;
  const protocol = document.getElementById("rm-target-proto").value;
  if (!taskId) { toast("请先选择远端主机", "err"); return; }
  if (!targetHost) { toast("请填写本机日志服务 IP", "err"); return; }
  if (!confirm(`确认在目标 Linux 主机下发 /etc/rsyslog.d/99-supool-rsyslogs-forward.conf 转发至 ${protocol.toUpperCase()} ${targetHost}:${port}？`)) return;

  const d = await apiFetch("/api/remote/configure-forward", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ taskId, targetHost, port, protocol }),
  });
  toast(d.ok ? `下发成功：${d.output}` : ("下发失败：" + (d.error || "未知错误")), d.ok ? "ok" : "err");
}

async function pullRemoteLogs() {
  const taskId = parseInt(document.getElementById("rm-task-sel").value, 10) || 0;
  if (!taskId) { toast("请先选择远端主机", "err"); return; }
  toast("正在通过 SSH 拉取远端日志...", "info");
  const d = await apiFetch("/api/remote/pull", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      taskId,
      source: document.getElementById("rm-pull-src").value,
      lines: parseInt(document.getElementById("rm-pull-lines").value, 10) || 100,
    }),
  });
  toast(d.ok ? `拉取成功，共入库并归档 ${d.pulled} 条日志` : ("拉取失败：" + (d.error || "未知错误")), d.ok ? "ok" : "err");
  await loadState();
}

// ==================== 5. SSH 主动采集与主机管理 ====================

function renderSSHTasks() {
  const tasks = STATE.ssh_tasks || [];
  const sv = STATE.service_status || {};

  // 同步远端运维下拉框 & 跳板机下拉框
  const rmSel = document.getElementById("rm-task-sel");
  const prevRm = rmSel.value;
  rmSel.innerHTML = tasks.length
    ? tasks.map((t) => `<option value="${t.id}">[${esc(t.groupName)}] ${esc(t.name)} (${esc(t.host)})</option>`).join("")
    : '<option value="">请先添加远端主机</option>';
  if (prevRm) rmSel.value = prevRm;

  const banner = document.getElementById("ssh-schedule-banner");
  if ((sv.activeSshTasks || 0) > 0) {
    banner.textContent = `自动错峰调度已激活：共 ${sv.activeSshTasks} 台主机开启自动采集，每台依次延后 1 分钟启动，当前生效轮询周期 ${sv.effectiveSshIntervalMin} 分钟。`;
  } else {
    banner.textContent = "当前所有 SSH 主机均处于「仅手动采集」模式，点击「立即采集」即可执行断点增量拉取。";
  }

  const taskMap = {};
  tasks.forEach((t) => { taskMap[t.id] = t; });

  const tb = document.getElementById("ssh-tbody");
  if (!tasks.length) {
    tb.innerHTML = '<tr><td colspan="8" class="empty-cell">暂无远端主机 / SSH 采集任务，点击右上角「新增主机 / 采集任务」或「CSV 批量导入」</td></tr>';
    return;
  }

  tb.innerHTML = tasks.map((t) => {
    const dirs = (t.remotePath || "/var/log").split("\n").filter(Boolean);
    const jumpLabel = t.jumpTaskId && taskMap[t.jumpTaskId] ? `<div class="muted">跳板机: ${esc(taskMap[t.jumpTaskId].name)}</div>` : "";
    const fpBadge = t.hostKeyTrusted
      ? `<span class="badge b-OK" title="${esc(t.expectedFingerprint)}">已信任</span>`
      : '<span class="badge b-WARN">待探测信任</span>';
    const modeBadge = t.enabled ? '<span class="badge b-OK">自动错峰</span>' : '<span class="badge b-UNKNOWN">仅手动</span>';
    return `<tr>
      <td><span class="badge b-proto">${esc(t.groupName)}</span><div style="margin-top:3px"><b>${esc(t.name)}</b></div><div class="muted">${esc(t.note || "")}</div></td>
      <td class="mono">${esc(t.host)}:${t.port}<div class="muted">${esc(t.username)}</div></td>
      <td><code>${esc(t.authType)}</code>${jumpLabel}</td>
      <td>${dirs.map((d) => `<div><code>${esc(d)}</code></div>`).join("")}</td>
      <td>${t.intervalMinutes} 分钟 / 近 ${t.recentDays} 天</td>
      <td>${fpBadge}</td>
      <td>${modeBadge}<div class="muted" style="margin-top:3px">${esc(t.lastStatus || "未执行")}</div>${t.lastError ? `<div class="muted" style="color:var(--crit);max-width:180px;word-break:break-all">${esc(t.lastError)}</div>` : ""}</td>
      <td style="white-space:nowrap">
        <button class="btn btn-sm btn-green" onclick="runSSHTaskNow(${t.id})">立即采集</button>
        <button class="btn btn-sm btn-gray" onclick="editSSHTask(${t.id})">编辑</button>
        <button class="btn btn-sm btn-red" onclick="deleteSSHTask(${t.id})">删除</button>
      </td>
    </tr>`;
  }).join("");
}

function populateJumpSelect(excludeId, selectedVal) {
  const tasks = STATE.ssh_tasks || [];
  const sel = document.getElementById("ssh-jump");
  sel.innerHTML = '<option value="0">直连（不使用跳板机）</option>' +
    tasks.filter((t) => t.id !== excludeId).map((t) => `<option value="${t.id}">[${esc(t.groupName)}] ${esc(t.name)} (${esc(t.host)})</option>`).join("");
  sel.value = String(selectedVal || 0);
}

function syncSSHAuthUI() {
  const mode = document.getElementById("ssh-auth").value;
  document.getElementById("ssh-pass-wrap").classList.toggle("hidden", mode !== "password");
  document.getElementById("ssh-keytext-wrap").classList.toggle("hidden", mode !== "private_key");
  document.getElementById("ssh-keyfile-wrap").classList.toggle("hidden", mode !== "key_file");
  document.getElementById("ssh-passphrase-wrap").classList.toggle("hidden", mode === "password");
}

function addRemoteDirInput(val) {
  const wrap = document.getElementById("ssh-dirs-wrap");
  const row = document.createElement("div");
  row.className = "remote-dir-row";
  row.innerHTML = `<input class="ssh-dir-input" value="${esc(val)}" placeholder="/var/log" />
    <button type="button" class="btn btn-sm btn-outline" onclick="this.parentElement.remove()">移除</button>`;
  wrap.appendChild(row);
}

function getRemoteDirsValue() {
  const vals = Array.from(document.querySelectorAll(".ssh-dir-input")).map((el) => el.value.trim()).filter(Boolean);
  return vals.length ? vals.join("\n") : "/var/log";
}

function openSSHModal() {
  document.getElementById("ssh-modal-title").textContent = "新增远端主机 / SSH 采集任务";
  document.getElementById("ssh-id").value = "0";
  document.getElementById("ssh-group").value = "默认分组";
  ["ssh-name", "ssh-note", "ssh-host", "ssh-pass", "ssh-privkey", "ssh-keypath", "ssh-passphrase", "ssh-fp"].forEach((id) => {
    document.getElementById(id).value = "";
  });
  document.getElementById("ssh-port").value = "22";
  document.getElementById("ssh-user").value = "root";
  document.getElementById("ssh-auth").value = "password";
  document.getElementById("ssh-interval").value = "60";
  document.getElementById("ssh-days").value = "1";
  document.getElementById("ssh-trusted").checked = false;
  document.getElementById("ssh-enabled").checked = false;
  document.getElementById("ssh-test-hint").textContent = "";
  document.getElementById("ssh-dirs-wrap").innerHTML = "";
  addRemoteDirInput("/var/log");
  populateJumpSelect(0, 0);
  syncSSHAuthUI();
  openModal("ssh-modal");
}

function editSSHTask(id) {
  const t = (STATE.ssh_tasks || []).find((x) => x.id === id);
  if (!t) return;
  document.getElementById("ssh-modal-title").textContent = `编辑主机：${t.name}`;
  document.getElementById("ssh-id").value = String(t.id);
  document.getElementById("ssh-group").value = t.groupName || "默认分组";
  document.getElementById("ssh-name").value = t.name || "";
  document.getElementById("ssh-note").value = t.note || "";
  document.getElementById("ssh-host").value = t.host || "";
  document.getElementById("ssh-port").value = String(t.port || 22);
  document.getElementById("ssh-user").value = t.username || "root";
  document.getElementById("ssh-auth").value = t.authType || "password";
  document.getElementById("ssh-pass").value = "";
  document.getElementById("ssh-privkey").value = "";
  document.getElementById("ssh-keypath").value = t.keyFilePath || "";
  document.getElementById("ssh-passphrase").value = "";
  document.getElementById("ssh-interval").value = String(t.intervalMinutes || 60);
  document.getElementById("ssh-days").value = String(t.recentDays || 1);
  document.getElementById("ssh-fp").value = t.expectedFingerprint || "";
  document.getElementById("ssh-trusted").checked = !!t.hostKeyTrusted;
  document.getElementById("ssh-enabled").checked = !!t.enabled;
  document.getElementById("ssh-test-hint").textContent = "";
  document.getElementById("ssh-dirs-wrap").innerHTML = "";
  const dirs = (t.remotePath || "/var/log").split("\n").filter(Boolean);
  (dirs.length ? dirs : ["/var/log"]).forEach((d) => addRemoteDirInput(d));
  populateJumpSelect(t.id, t.jumpTaskId);
  syncSSHAuthUI();
  openModal("ssh-modal");
}

function collectSSHFormPayload() {
  return {
    id: parseInt(document.getElementById("ssh-id").value, 10) || 0,
    groupName: document.getElementById("ssh-group").value.trim(),
    name: document.getElementById("ssh-name").value.trim(),
    note: document.getElementById("ssh-note").value.trim(),
    host: document.getElementById("ssh-host").value.trim(),
    port: parseInt(document.getElementById("ssh-port").value, 10) || 22,
    username: document.getElementById("ssh-user").value.trim(),
    authType: document.getElementById("ssh-auth").value,
    password: document.getElementById("ssh-pass").value,
    privateKey: document.getElementById("ssh-privkey").value,
    keyFilePath: document.getElementById("ssh-keypath").value.trim(),
    passphrase: document.getElementById("ssh-passphrase").value,
    jumpTaskId: parseInt(document.getElementById("ssh-jump").value, 10) || 0,
    remotePath: getRemoteDirsValue(),
    intervalMinutes: parseInt(document.getElementById("ssh-interval").value, 10) || 60,
    recentDays: parseInt(document.getElementById("ssh-days").value, 10) || 1,
    expectedFingerprint: document.getElementById("ssh-fp").value.trim(),
    hostKeyTrusted: document.getElementById("ssh-trusted").checked,
    enabled: document.getElementById("ssh-enabled").checked,
  };
}

async function pickSSHKeyFile() {
  const sv = STATE.service_status || {};
  if (!sv.headlessMode) {
    const d = await apiFetch("/api/ssh/select-key", { method: "POST" });
    if (d.ok && d.file && d.file.content) {
      document.getElementById("ssh-privkey").value = d.file.content;
      document.getElementById("ssh-key-fname").textContent = "已读取：" + d.file.fileName;
      return;
    }
  }
  document.getElementById("ssh-key-file-input").click();
}

function readLocalKeyInput(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById("ssh-privkey").value = String(reader.result || "");
    document.getElementById("ssh-key-fname").textContent = "已读取：" + file.name;
  };
  reader.readAsText(file);
}

async function probeHostKey() {
  const host = document.getElementById("ssh-host").value.trim();
  const port = parseInt(document.getElementById("ssh-port").value, 10) || 22;
  if (!host) { toast("请先填写 SSH 主机地址", "err"); return; }
  document.getElementById("ssh-test-hint").textContent = "正在探测远程主机公钥指纹...";
  const d = await apiFetch("/api/ssh/probe", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host, port }),
  });
  if (d.ok && d.result) {
    document.getElementById("ssh-fp").value = d.result.fingerprintSha256;
    document.getElementById("ssh-test-hint").textContent = `获取成功 (${d.result.keyType})，请核对后勾选信任`;
    toast("已获取远程主机 SHA-256 指纹");
  } else {
    document.getElementById("ssh-test-hint").textContent = "探测失败：" + (d.error || "");
    toast(d.error || "探测失败", "err");
  }
}

async function testSSHModalConn() {
  document.getElementById("ssh-test-hint").textContent = "正在测试 SSH 连通性与目录可读性...";
  const d = await apiFetch("/api/ssh/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(collectSSHFormPayload()),
  });
  document.getElementById("ssh-test-hint").textContent = d.ok ? d.message : ("失败：" + (d.error || ""));
  toast(d.ok ? d.message : (d.error || "连接失败"), d.ok ? "ok" : "err");
}

async function saveSSHTask() {
  const d = await apiFetch("/api/ssh/tasks", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(collectSSHFormPayload()),
  });
  if (d.ok) {
    closeModal("ssh-modal");
    toast("SSH 主机任务已加密保存");
    await loadState();
  } else {
    toast(d.error || "保存失败", "err");
  }
}

async function runSSHTaskNow(id) {
  toast("正在执行 SSH 断点增量采集...", "info");
  const d = await apiFetch("/api/ssh/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id }),
  });
  toast(d.ok ? d.message : ("采集失败：" + (d.error || "")), d.ok ? "ok" : "err");
  await loadState();
}

async function deleteSSHTask(id) {
  if (!confirm("确认删除该远端主机及关联的采集断点？")) return;
  const d = await apiFetch("/api/ssh/tasks?id=" + id, { method: "DELETE" });
  if (d.ok) { toast("已删除"); await loadState(); }
}

function openCSVImportModal() {
  document.getElementById("csv-text").value = "";
  openModal("csv-modal");
}

function loadCSVFileIntoTextarea(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => { document.getElementById("csv-text").value = String(reader.result || ""); };
  reader.readAsText(file, "utf-8");
}

async function submitCSVImport() {
  const csv = document.getElementById("csv-text").value.trim();
  if (!csv) { toast("请先选择或粘贴 CSV 内容", "err"); return; }
  const d = await apiFetch("/api/ssh/import-csv", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ csv }),
  });
  if (d.ok) {
    closeModal("csv-modal");
    const skipTxt = (d.skipped && d.skipped.length) ? `，跳过 ${d.skipped.length} 行` : "";
    toast(`批量导入完成：成功导入 ${d.imported} 台主机${skipTxt}`);
    await loadState();
  } else {
    toast(d.error || "导入失败", "err");
  }
}

// ==================== 6. 系统与 AI 设置 ====================

function renderSettings() {
  const c = STATE.settings || {};
  document.getElementById("cfg-tcp-en").checked = c.tcpEnabled !== false;
  document.getElementById("cfg-tcp-host").value = c.tcpHost || "0.0.0.0";
  document.getElementById("cfg-tcp-port").value = c.tcpPort ?? 514;
  document.getElementById("cfg-udp-en").checked = c.udpEnabled !== false;
  document.getElementById("cfg-udp-host").value = c.udpHost || "0.0.0.0";
  document.getElementById("cfg-udp-port").value = c.udpPort ?? 514;
  document.getElementById("cfg-auto-svc").checked = c.autoStartService !== false;
  document.getElementById("cfg-ipv6").checked = !!c.enableIpv6;
  document.getElementById("cfg-acl").value = (c.allowedClients || []).join("\n");

  document.getElementById("cfg-max-conc").value = c.maxConcurrency ?? 12;
  document.getElementById("cfg-ssh-timeout").value = c.sshTimeoutSeconds ?? 15;
  document.getElementById("cfg-max-batches").value = c.maxHistoryBatches ?? 50;
  document.getElementById("cfg-refresh-min").value = c.autoRefreshMinutes ?? 10;

  document.getElementById("cfg-min-tray").checked = c.minimizeToTray !== false;
  document.getElementById("cfg-autostart").checked = !!c.autoStart;
  document.getElementById("cfg-autostart-min").checked = !!c.autoStartMinimized;

  document.getElementById("cfg-archive-en").checked = c.archiveToFile !== false;
  document.getElementById("cfg-log-dir").value = c.logDir || "logs";
  document.getElementById("cfg-ret-days").value = c.retentionDays ?? 30;
  document.getElementById("cfg-max-file-mb").value = c.maxFileSizeMb ?? 100;
  document.getElementById("cfg-max-total-gb").value = c.maxTotalLogSizeGb ?? 10;
  document.getElementById("cfg-max-db-logs").value = c.maxDbLogs ?? 200000;

  const ai = STATE.ai_config || {};
  document.getElementById("cfg-ai-en").checked = !!ai.enabled;
  document.getElementById("cfg-ai-url").value = ai.apiUrl || "http://127.0.0.1:11434/v1/chat/completions";
  document.getElementById("cfg-ai-model").value = ai.model || "qwen2.5:7b";
  document.getElementById("cfg-ai-key").value = "";
  document.getElementById("cfg-ai-key-status").textContent = ai.hasApiKey ? `（已加密保存：${ai.apiKeyMasked || "****"}）` : "（未设置）";
  document.getElementById("cfg-ai-timeout").value = ai.timeoutSeconds ?? 120;
  document.getElementById("cfg-ai-tokens").value = ai.maxInputTokens ?? 6000;
  document.getElementById("cfg-ai-temp").value = ai.temperature ?? 0.2;
  document.getElementById("cfg-ai-prompt").value = ai.extraPrompt || "";

  const sv = STATE.service_status || {};
  document.getElementById("env-status-box").innerHTML = `
    <div><b>软件名称：</b>${esc(STATE.app_name || "数普智能日志服务")} (<code>${esc(STATE.app_en_name || "SUPOOL_Rsyslogs")}</code> v${esc(STATE.app_version || "2.0.0")})</div>
    <div><b>运行模式：</b>${sv.headlessMode ? "Headless Linux/Server Web 服务模式" : "桌面独立窗口模式 (Wails v2)"}</div>
    <div><b>WebView2 状态：</b><code>${esc(sv.webview2Status || "-")}</code></div>
    <div><b>凭据加密机制：</b>${esc(sv.keyProtectionMode || "-")}</div>
    <div><b>数据库文件：</b><code>${esc(sv.dbPath || "-")}</code></div>
    <div><b>日志落盘目录：</b><code>${esc(sv.logDir || "-")}</code></div>
  `;
}

async function saveSettings(restartNow) {
  const aclLines = document.getElementById("cfg-acl").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const payload = {
    restartNow,
    settings: {
      tcpEnabled: document.getElementById("cfg-tcp-en").checked,
      tcpHost: document.getElementById("cfg-tcp-host").value.trim() || "0.0.0.0",
      tcpPort: parseInt(document.getElementById("cfg-tcp-port").value, 10) || 514,
      udpEnabled: document.getElementById("cfg-udp-en").checked,
      udpHost: document.getElementById("cfg-udp-host").value.trim() || "0.0.0.0",
      udpPort: parseInt(document.getElementById("cfg-udp-port").value, 10) || 514,
      autoStartService: document.getElementById("cfg-auto-svc").checked,
      allowedClients: aclLines,
      enableIpv6: document.getElementById("cfg-ipv6").checked,
      archiveToFile: document.getElementById("cfg-archive-en").checked,
      logDir: document.getElementById("cfg-log-dir").value.trim() || "logs",
      retentionDays: parseInt(document.getElementById("cfg-ret-days").value, 10) || 30,
      maxFileSizeMb: parseInt(document.getElementById("cfg-max-file-mb").value, 10) || 100,
      maxTotalLogSizeGb: parseInt(document.getElementById("cfg-max-total-gb").value, 10) || 10,
      maxDbLogs: parseInt(document.getElementById("cfg-max-db-logs").value, 10) || 200000,
      maxConcurrency: parseInt(document.getElementById("cfg-max-conc").value, 10) || 12,
      sshTimeoutSeconds: parseInt(document.getElementById("cfg-ssh-timeout").value, 10) || 15,
      maxHistoryBatches: parseInt(document.getElementById("cfg-max-batches").value, 10) || 50,
      autoRefreshMinutes: parseInt(document.getElementById("cfg-refresh-min").value, 10) || 10,
      minimizeToTray: document.getElementById("cfg-min-tray").checked,
      autoStart: document.getElementById("cfg-autostart").checked,
      autoStartMinimized: document.getElementById("cfg-autostart-min").checked,
    },
  };
  const d = await apiFetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  toast(d.ok ? (restartNow ? "配置已保存并重启 514 服务" : "配置已保存") : (d.error || "保存失败"), d.ok ? "ok" : "err");
  await loadState();
}

async function purgeLogsNow() {
  if (!confirm("确认立即按当前保留天数、最大条数与总容量上限清理过期日志？")) return;
  const d = await apiFetch("/api/logs/purge", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  toast(d.ok ? `清理完成，共清理 ${d.deleted} 条数据库记录并已校验归档文件` : (d.error || "清理失败"), d.ok ? "ok" : "err");
  await loadState();
  await loadArchives();
}

async function saveAIConfig(clearApiKey) {
  if (clearApiKey && !confirm("确认清除已加密保存的 AI API Key？")) return;
  const payload = {
    enabled: document.getElementById("cfg-ai-en").checked,
    apiUrl: document.getElementById("cfg-ai-url").value.trim(),
    model: document.getElementById("cfg-ai-model").value.trim(),
    apiKey: document.getElementById("cfg-ai-key").value.trim(),
    clearApiKey: !!clearApiKey,
    timeoutSeconds: parseInt(document.getElementById("cfg-ai-timeout").value, 10) || 120,
    maxInputTokens: parseInt(document.getElementById("cfg-ai-tokens").value, 10) || 6000,
    temperature: parseFloat(document.getElementById("cfg-ai-temp").value) || 0.2,
    extraPrompt: document.getElementById("cfg-ai-prompt").value.trim(),
  };
  const d = await apiFetch("/api/ai/config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  toast(d.ok ? (clearApiKey ? "已清除 AI API Key" : (d.message || "AI 配置已保存")) : (d.error || "保存失败"), d.ok ? "ok" : "err");
  if (d.ok) await loadState();
}

async function testAIConnection() {
  toast("正在测试 AI 接口连通性...", "info");
  const d = await apiFetch("/api/ai/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      apiUrl: document.getElementById("cfg-ai-url").value.trim(),
      model: document.getElementById("cfg-ai-model").value.trim(),
      apiKey: document.getElementById("cfg-ai-key").value.trim(),
      timeoutSeconds: 30,
    }),
  });
  toast(d.ok ? `AI 接口连通正常（${d.elapsedMs}ms，返回：${d.reply}）` : ("连接失败：" + (d.error || "未知错误")), d.ok ? "ok" : "err");
}

async function backupDatabase() {
  const sv = STATE.service_status || {};
  if (!sv.headlessMode && window.go && window.go.main && window.go.main.App && window.go.main.App.BackupDatabase) {
    try {
      const savedPath = await window.go.main.App.BackupDatabase();
      if (savedPath) {
        toast("数据库热备份成功：" + savedPath);
      }
      return;
    } catch (e) {
      toast("热备份失败：" + (e && e.message ? e.message : String(e)), "err");
      return;
    }
  }
  window.location.href = "/api/db/backup";
  toast("已开始下载 SQLite 热备份文件 (.db)", "info");
}

// ==================== 托盘与退出 ====================

async function hideToTray() {
  const d = await apiFetch("/api/desktop/hide-tray", { method: "POST" });
  if (!d.ok) toast(d.error || "操作失败", "err");
}

async function shutdownApp() {
  if (!confirm("确认退出数普智能日志服务（SUPOOL_Rsyslogs）？退出后本地 514 监听与 SSH 调度将停止。")) return;
  try { await apiFetch("/api/shutdown", { method: "POST" }); } catch (_) {}
}

// 初始化品牌 Favicon 与数据
if (window.SUPOOL_ICON_LOGO_DATA_URI) {
  document.getElementById("appFavicon").href = window.SUPOOL_ICON_LOGO_DATA_URI;
}
if (window.SUPOOL_FULL_LOGO_DATA_URI) {
  document.getElementById("brandFullLogo").src = window.SUPOOL_FULL_LOGO_DATA_URI;
}

loadState();
loadArchives();
