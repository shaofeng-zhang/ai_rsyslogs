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

// ==================== 右侧通知中心 & 自定义确认弹窗（彻底取代原生 alert/confirm/toast） ====================

let NOTIFY_AUTO_CLOSE_SEC = 60;
const SEEN_NOTIF_IDS = new Set();
let NOTIF_BOOTSTRAPPED = false;
const ACTIVE_TOAST_TIMERS = new Map();
let CONFIRM_RESOLVER = null;
let ACTIVE_DETAIL_NOTIF_ID = "";

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function appConfirm(title, message, opts = {}) {
  return new Promise((resolve) => {
    CONFIRM_RESOLVER = resolve;
    const mask = document.getElementById("confirm-modal");
    const titleEl = document.getElementById("confirm-modal-title");
    const bodyEl = document.getElementById("confirm-modal-body");
    const okBtn = document.getElementById("confirm-modal-ok");
    const cancelBtn = document.getElementById("confirm-modal-cancel");
    if (titleEl) titleEl.textContent = title || "操作确认";
    if (bodyEl) bodyEl.textContent = message || "";
    if (okBtn) {
      okBtn.textContent = opts.okText || "确认";
      okBtn.className = opts.danger ? "btn btn-red" : "btn";
    }
    if (cancelBtn) cancelBtn.textContent = opts.cancelText || "取消";
    mask.classList.add("open");
    setTimeout(() => okBtn && okBtn.focus(), 40);
  });
}

function resolveConfirmModal(accepted) {
  const mask = document.getElementById("confirm-modal");
  if (mask) mask.classList.remove("open");
  if (CONFIRM_RESOLVER) {
    const fn = CONFIRM_RESOLVER;
    CONFIRM_RESOLVER = null;
    fn(!!accepted);
  }
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && CONFIRM_RESOLVER) {
    resolveConfirmModal(false);
  }
});

function notifyLevelMeta(level) {
  switch ((level || "info").toLowerCase()) {
    case "success":
    case "ok":
      return { label: "成功", icon: "✓", cls: "ntf-success", badge: "b-OK" };
    case "warn":
    case "warning":
      return { label: "告警", icon: "!", cls: "ntf-warn", badge: "b-WARN" };
    case "error":
    case "err":
      return { label: "错误", icon: "✕", cls: "ntf-error", badge: "b-CRIT" };
    default:
      return { label: "信息", icon: "i", cls: "ntf-info", badge: "b-proto" };
  }
}

function dismissToast(toastKey) {
  const entry = ACTIVE_TOAST_TIMERS.get(toastKey);
  if (entry) {
    if (entry.timeout) clearTimeout(entry.timeout);
    if (entry.interval) clearInterval(entry.interval);
    ACTIVE_TOAST_TIMERS.delete(toastKey);
  }
  const safeKey = window.CSS && CSS.escape ? CSS.escape(toastKey) : toastKey;
  const el = document.querySelector(`.ntf-toast[data-key="${safeKey}"]`);
  if (el) {
    el.classList.add("leaving");
    setTimeout(() => el.remove(), 220);
  }
}

function showNotifyToast(rec) {
  const stack = document.getElementById("notify-stack");
  if (!stack || !rec) return;
  const sec = Math.max(5, parseInt(STATE.notify_auto_close_sec || NOTIFY_AUTO_CLOSE_SEC || 60, 10));
  const toastKey = rec.id || ("local_" + Date.now() + "_" + Math.random().toString(36).slice(2, 6));
  if (ACTIVE_TOAST_TIMERS.has(toastKey)) return;

  const meta = notifyLevelMeta(rec.level);
  const timePart = (rec.created_at || "").slice(11) || new Date().toTimeString().slice(0, 8);
  const el = document.createElement("div");
  el.className = `ntf-toast ${meta.cls}`;
  el.dataset.key = toastKey;
  el.innerHTML = `
    <div class="ntf-head">
      <div class="ntf-title-wrap">
        <span class="ntf-icon">${meta.icon}</span>
        <span class="ntf-title">${esc(rec.title || "系统通知")}</span>
      </div>
      <span class="ntf-source">${esc(rec.source || "系统")}</span>
    </div>
    <div class="ntf-body">${esc(rec.message || "")}</div>
    <div class="ntf-foot">
      <span class="ntf-timer" data-sec="${sec}">${sec} 秒后自动消失 · ${esc(timePart)}</span>
      <div class="row" style="gap:6px">
        <button type="button" class="btn btn-gray btn-sm" style="padding:3px 9px;font-size:12px" onclick="switchTab('notifications')">历史</button>
        <button type="button" class="btn btn-sm" style="padding:3px 12px;font-size:12px" onclick="confirmToastNotification('${esc(toastKey)}','${esc(rec.id || "")}')">确认</button>
      </div>
    </div>
    <div class="ntf-progress"><div class="ntf-progress-bar" style="animation-duration:${sec}s"></div></div>
  `;
  stack.prepend(el);

  // 最多同时堆叠 6 条，超出自动折叠最早一条（历史记录仍完整保留在通知中心）
  const cards = stack.querySelectorAll(".ntf-toast:not(.leaving)");
  if (cards.length > 6) {
    const oldest = cards[cards.length - 1];
    if (oldest && oldest.dataset.key) dismissToast(oldest.dataset.key);
  }

  let remain = sec;
  const timerEl = el.querySelector(".ntf-timer");
  const iv = setInterval(() => {
    remain -= 1;
    if (timerEl && remain > 0) {
      timerEl.textContent = `${remain} 秒后自动消失 · ${timePart}`;
    }
  }, 1000);
  const to = setTimeout(() => dismissToast(toastKey), sec * 1000);
  ACTIVE_TOAST_TIMERS.set(toastKey, { timeout: to, interval: iv });
}

async function confirmToastNotification(toastKey, notifId) {
  dismissToast(toastKey);
  if (notifId && !notifId.startsWith("local_")) {
    await ackNotification(notifId, false);
  }
}

async function appNotify(level, title, message, source) {
  const normLevel = level === "ok" ? "success" : (level === "err" ? "error" : (level || "info"));
  const payload = {
    level: normLevel,
    title: title || "系统通知",
    message: message || "",
    source: source || "系统",
  };
  try {
    const res = await fetch("/api/notifications", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await res.json();
    if (d.ok && d.notification) {
      if (d.auto_close_sec) NOTIFY_AUTO_CLOSE_SEC = d.auto_close_sec;
      SEEN_NOTIF_IDS.add(d.notification.id);
      if (!Array.isArray(STATE.notifications)) STATE.notifications = [];
      STATE.notifications.unshift(d.notification);
      STATE.unread_notifications = typeof d.unread_count === "number" ? d.unread_count : (STATE.unread_notifications || 0) + 1;
      updateNotifyBadge();
      renderNotifications();
      showNotifyToast(d.notification);
      return d.notification;
    }
  } catch (_) {}
  const localRec = {
    id: "local_" + Date.now() + "_" + Math.random().toString(36).slice(2, 6),
    ...payload,
    acknowledged: false,
    created_at: new Date().toLocaleString("zh-CN", { hour12: false }),
  };
  showNotifyToast(localRec);
  return localRec;
}

// 兼容旧调用，全部转发至右侧持久化通知系统
function toast(msg, type = "ok") {
  const lvl = type === "err" ? "error" : (type === "info" ? "info" : (type === "warn" ? "warn" : "success"));
  const title = lvl === "error" ? "操作失败" : (lvl === "warn" ? "告警提示" : (lvl === "info" ? "系统提示" : "操作成功"));
  return appNotify(lvl, title, msg, "系统");
}

function syncNotificationsFromState() {
  if (STATE.notify_auto_close_sec) NOTIFY_AUTO_CLOSE_SEC = STATE.notify_auto_close_sec;
  const list = Array.isArray(STATE.notifications) ? STATE.notifications : [];
  if (!NOTIF_BOOTSTRAPPED) {
    list.forEach((n) => SEEN_NOTIF_IDS.add(n.id));
    NOTIF_BOOTSTRAPPED = true;
  } else {
    const newlyArrived = list.filter((n) => !SEEN_NOTIF_IDS.has(n.id));
    newlyArrived.reverse().forEach((n) => {
      SEEN_NOTIF_IDS.add(n.id);
      if (!n.acknowledged) showNotifyToast(n);
    });
  }
  updateNotifyBadge();
  renderNotifications();
}

function updateNotifyBadge() {
  const badge = document.getElementById("nav-notify-badge");
  const list = Array.isArray(STATE.notifications) ? STATE.notifications : [];
  const unread = typeof STATE.unread_notifications === "number"
    ? STATE.unread_notifications
    : list.filter((n) => !n.acknowledged).length;
  if (badge) {
    if (unread > 0) {
      badge.textContent = unread > 99 ? "99+" : String(unread);
      badge.style.display = "inline-block";
    } else {
      badge.style.display = "none";
    }
  }
}

function renderNotifications() {
  const list = Array.isArray(STATE.notifications) ? STATE.notifications : [];
  const lvlFlt = document.getElementById("ntf-level-filter")?.value || "";
  const stFlt = document.getElementById("ntf-status-filter")?.value || "";
  const srcFlt = document.getElementById("ntf-source-filter")?.value || "";
  const kw = (document.getElementById("ntf-keyword")?.value || "").trim().toLowerCase();

  const srcSel = document.getElementById("ntf-source-filter");
  if (srcSel) {
    const sources = [...new Set(list.map((n) => n.source || "系统"))].sort();
    srcSel.innerHTML = '<option value="">全部模块</option>' + sources.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
    srcSel.value = sources.includes(srcFlt) ? srcFlt : "";
  }

  const totalEl = document.getElementById("ntf-kpi-total");
  const unreadEl = document.getElementById("ntf-kpi-unread");
  const alertEl = document.getElementById("ntf-kpi-alert");
  const ttlEl = document.getElementById("ntf-kpi-ttl");
  if (totalEl) totalEl.textContent = String(list.length);
  if (unreadEl) unreadEl.textContent = String(list.filter((n) => !n.acknowledged).length);
  if (alertEl) alertEl.textContent = String(list.filter((n) => n.level === "warn" || n.level === "error").length);
  if (ttlEl) ttlEl.textContent = `${STATE.notify_auto_close_sec || NOTIFY_AUTO_CLOSE_SEC || 60} 秒`;

  const activeSrc = srcSel ? srcSel.value : "";
  const filtered = list.filter((n) => {
    if (lvlFlt && n.level !== lvlFlt) return false;
    if (stFlt === "unread" && n.acknowledged) return false;
    if (stFlt === "ack" && !n.acknowledged) return false;
    if (activeSrc && (n.source || "系统") !== activeSrc) return false;
    if (kw && !(`${n.title} ${n.message} ${n.source} ${n.created_at}`.toLowerCase().includes(kw))) return false;
    return true;
  });

  const tb = document.getElementById("notifications-tbody");
  if (!tb) return;
  if (!filtered.length) {
    tb.innerHTML = '<tr><td colspan="7" class="empty-cell">暂无历史通知记录</td></tr>';
    return;
  }
  tb.innerHTML = filtered.map((n) => {
    const meta = notifyLevelMeta(n.level);
    const preview = (n.message || "").length > 140 ? (n.message.slice(0, 140) + "...") : (n.message || "-");
    return `<tr style="${n.acknowledged ? "" : "background:#f8fbff"}">
      <td class="mono" style="white-space:nowrap;color:var(--muted)">${esc(n.created_at)}</td>
      <td style="white-space:nowrap"><span class="badge ${meta.badge}">${meta.label}</span></td>
      <td style="white-space:nowrap"><span class="badge b-proto">${esc(n.source || "系统")}</span></td>
      <td><b>${esc(n.title)}</b></td>
      <td style="white-space:pre-line;max-width:420px;word-break:break-word">${esc(preview)}</td>
      <td style="white-space:nowrap">${n.acknowledged
        ? `<span class="badge b-OK">已确认</span>${n.ack_at ? `<div class="muted" style="font-size:11px;margin-top:2px">${esc(n.ack_at)}</div>` : ""}`
        : '<span class="badge b-WARN">待确认</span>'}</td>
      <td class="row" style="gap:6px;white-space:nowrap">
        ${n.acknowledged ? "" : `<button class="btn btn-green btn-sm" onclick="ackNotification('${esc(n.id)}', false)">确认</button>`}
        <button class="btn btn-gray btn-sm" onclick="viewNotificationDetail('${esc(n.id)}')">详情</button>
        <button class="btn btn-red btn-sm" onclick="deleteNotification('${esc(n.id)}')">删除</button>
      </td>
    </tr>`;
  }).join("");
}

function viewNotificationDetail(id) {
  const n = (STATE.notifications || []).find((x) => x.id === id);
  if (!n) return;
  ACTIVE_DETAIL_NOTIF_ID = n.id;
  const meta = notifyLevelMeta(n.level);
  document.getElementById("notify-detail-title").textContent = `通知详情 · ${n.title}`;
  document.getElementById("notify-detail-body").innerHTML = `
    <div class="kv-grid">
      <div><b>通知标题：</b>${esc(n.title)}</div>
      <div><b>级别：</b><span class="badge ${meta.badge}">${meta.label}</span></div>
      <div><b>来源模块：</b>${esc(n.source || "系统")}</div>
      <div><b>触发时间：</b>${esc(n.created_at)}</div>
      <div><b>确认状态：</b>${n.acknowledged ? "已确认（" + esc(n.ack_at || "-") + "）" : "待确认"}</div>
      <div><b>通知 ID：</b><code>${esc(n.id)}</code></div>
    </div>
    <div style="font-weight:700;font-size:13px;color:var(--primary);margin:10px 0 6px">完整通知内容</div>
    <pre style="white-space:pre-wrap;word-break:break-word;background:#f8fafc;border:1px solid var(--border);padding:12px 14px;border-radius:6px;font-size:13px;line-height:1.7;margin:0">${esc(n.message || "(无详细内容)")}</pre>
  `;
  const ackBtn = document.getElementById("notify-detail-ack-btn");
  if (ackBtn) ackBtn.classList.toggle("hidden", !!n.acknowledged);
  openModal("notify-detail-modal");
}

async function ackActiveDetailNotification() {
  if (!ACTIVE_DETAIL_NOTIF_ID) return;
  await ackNotification(ACTIVE_DETAIL_NOTIF_ID, false);
  closeModal("notify-detail-modal");
}

async function ackNotification(id, ackAll) {
  try {
    const res = await fetch("/api/notifications/ack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(ackAll ? { all: true } : { id }),
    });
    const d = await res.json();
    if (d.ok) {
      const nowStr = new Date().toLocaleString("zh-CN", { hour12: false });
      (STATE.notifications || []).forEach((n) => {
        if (ackAll || n.id === id) {
          n.acknowledged = true;
          if (!n.ack_at) n.ack_at = nowStr;
        }
      });
      STATE.unread_notifications = typeof d.unread_count === "number" ? d.unread_count : 0;
      if (ackAll) {
        for (const k of [...ACTIVE_TOAST_TIMERS.keys()]) dismissToast(k);
      } else if (id) {
        dismissToast(id);
      }
      updateNotifyBadge();
      renderNotifications();
    }
  } catch (_) {}
}

async function deleteNotification(id) {
  if (!(await appConfirm("删除通知记录", "确认删除该条历史通知记录？", { danger: true, okText: "确认删除" }))) return;
  await fetch("/api/notifications?id=" + encodeURIComponent(id), { method: "DELETE" });
  STATE.notifications = (STATE.notifications || []).filter((n) => n.id !== id);
  STATE.unread_notifications = STATE.notifications.filter((n) => !n.acknowledged).length;
  dismissToast(id);
  updateNotifyBadge();
  renderNotifications();
}

async function clearAllNotifications() {
  if (!(await appConfirm("清空全部历史通知", "确认清空「通知中心」里的全部历史通知记录？此操作不可恢复。", { danger: true, okText: "确认清空" }))) return;
  await fetch("/api/notifications?all=1", { method: "DELETE" });
  STATE.notifications = [];
  STATE.unread_notifications = 0;
  for (const k of [...ACTIVE_TOAST_TIMERS.keys()]) dismissToast(k);
  updateNotifyBadge();
  renderNotifications();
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
  if (id === "notifications") renderNotifications();
}

// ==================== 全局状态加载 ====================

async function loadState() {
  try {
    const d = await apiFetch("/api/state");
    if (!d.ok) return;
    STATE = d;
    syncAutoRefreshSettings();
    syncNotificationsFromState();
    renderSidebarStatus();
    renderOverview();
    renderFacets();
    renderSSHTasks();
    renderRemoteChecks();
    renderSettings();
    renderReportHostDatalist();
  } catch (e) {
    appNotify("error", "拉取服务状态失败", e.message || "网络或服务异常", "系统状态");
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
    appNotify("error", "加载归档列表失败", e.message || "未知错误", "服务概览");
  }
}

async function serviceAction(act) {
  const actMap = { start: "启动", stop: "停止", restart: "重启" };
  const label = actMap[act] || act;
  const d = await apiFetch("/api/service/" + act, { method: "POST" });
  if (d.ok) {
    appNotify("success", `本地 514 服务${label}成功`, `已完成本地 Rsyslog 514 服务${label}操作。`, "514 服务");
  } else {
    appNotify("error", `本地 514 服务${label}失败`, d.error || "操作失败", "514 服务");
  }
  await loadState();
}

async function sendTestLog(proto) {
  const up = proto.toUpperCase();
  const d = await apiFetch("/api/service/test-send", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ protocol: proto, message: `SUPOOL_Rsyslogs ${up} 514 端口本地服务自检日志` }),
  });
  if (d.ok) {
    appNotify("success", `${up} 514 自检日志发送成功`, `已发送 ${up} 测试日志并成功入库与归档。`, "514 服务");
  } else {
    appNotify("error", `${up} 自检日志发送失败`, d.error || "未知错误", "514 服务");
  }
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
    if (!d.ok) { appNotify("error", "查询日志失败", d.error || "查询失败", "日志中心"); return; }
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
    appNotify("error", "加载日志失败", e.message || "未知错误", "日志中心");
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
  appNotify("success", "概览数据已刷新", "服务状态、统计指标与本地归档文件列表已更新。", "服务概览");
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
  appNotify("info", `开始导出日志 (.${fmt})`, SELECTED_LOG_IDS.size > 0 ? `正在导出已勾选的 ${SELECTED_LOG_IDS.size} 条日志。` : "正在导出当前筛选结果日志。", "报告导出");
}

async function deleteSelectedLogs() {
  if (SELECTED_LOG_IDS.size === 0) {
    appNotify("warn", "未勾选日志", "请先在日志列表中勾选需要删除的日志。", "日志中心");
    return;
  }
  if (!(await appConfirm("永久删除日志", `确认永久删除已勾选的 ${SELECTED_LOG_IDS.size} 条日志？删除后不可恢复。`, { danger: true, okText: "确认删除" }))) return;
  const d = await apiFetch("/api/logs", {
    method: "DELETE",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids: Array.from(SELECTED_LOG_IDS) }),
  });
  if (d.ok) {
    SELECTED_LOG_IDS.clear();
    appNotify("success", "日志删除成功", `已永久删除 ${d.deleted} 条日志记录。`, "日志中心");
    await loadLogs();
    await loadState();
  } else {
    appNotify("error", "删除日志失败", d.error || "删除失败", "日志中心");
  }
}

function viewSingleLogDetail(id) {
  const item = LOG_ITEMS.find((x) => x.id === id);
  if (!item) return;
  renderLogDetailModal([item], `日志详情 #${item.id}`);
}

async function viewSelectedDetails() {
  const ids = Array.from(SELECTED_LOG_IDS);
  if (!ids.length) {
    appNotify("warn", "未勾选日志", "请先勾选至少一条日志再查看详情。", "日志中心");
    return;
  }
  const d = await apiFetch("/api/logs/by-ids", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids }),
  });
  if (!d.ok) {
    appNotify("error", "加载日志详情失败", d.error || "加载详情失败", "日志中心");
    return;
  }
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

async function exportDetailLogsDocx() {
  if (!DETAIL_LOGS.length) {
    appNotify("warn", "暂无可导出日志", "请先打开需要导出的日志详情。", "报告导出");
    return;
  }
  const ids = DETAIL_LOGS.map((x) => x.id);
  const title = document.getElementById("log-detail-title").textContent;
  const sv = STATE.service_status || {};
  if (!sv.headlessMode && window.go && window.go.main && window.go.main.App && window.go.main.App.ExportLogsDocx) {
    try {
      const savedPath = await window.go.main.App.ExportLogsDocx(ids, title);
      if (savedPath) {
        appNotify("success", "日志 Word 报告导出成功", "已保存至：\n" + savedPath, "报告导出");
      }
      return;
    } catch (e) {
      appNotify("error", "导出 Word 失败", (e && e.message) ? e.message : String(e), "报告导出");
      return;
    }
  }
  window.location.href = `/api/logs/export?format=docx&ids=${encodeURIComponent(ids.join(","))}&title=${encodeURIComponent(title)}`;
  appNotify("success", "日志 Word 报告已开始下载", `正在导出共 ${ids.length} 条日志详情 (.docx)。`, "报告导出");
}

function triggerPrintArea() {
  document.body.classList.add("printing-detail");
  const cleanup = () => {
    document.body.classList.remove("printing-detail");
    window.removeEventListener("afterprint", cleanup);
  };
  window.addEventListener("afterprint", cleanup);
  setTimeout(() => {
    window.print();
    setTimeout(cleanup, 1500);
  }, 60);
}

function printLogDetails() {
  if (!DETAIL_LOGS.length) {
    appNotify("warn", "暂无可打印内容", "请先打开需要打印的日志详情。", "报告打印");
    return;
  }
  const title = document.getElementById("log-detail-title").textContent || "日志完整详情";
  const nowStr = new Date().toLocaleString("zh-CN", { hour12: false });
  const logoImg = window.SUPOOL_FULL_LOGO_DATA_URI
    ? `<img src="${window.SUPOOL_FULL_LOGO_DATA_URI}" style="height:40px;width:auto;object-fit:contain;flex-shrink:0" alt="SUPOOL 数普" />`
    : "";

  const rowsHTML = DETAIL_LOGS.map((l, idx) => `
    <tr>
      <td>#${idx + 1} (ID:${l.id})</td>
      <td>${esc(l.receivedAt)}</td>
      <td><b>${esc(l.host || "-")}</b><br /><small>${esc(l.sourceIp || "")}${l.sourcePort ? ":" + l.sourcePort : ""}</small></td>
      <td>${esc(l.protocol)}</td>
      <td><span class="badge b-${esc(l.level)}">${esc(l.level)} / ${esc(l.sevName)}</span></td>
      <td><code>${esc(l.logSource || "-")}</code></td>
      <td><pre style="margin:0">${esc(l.rawContent || l.message)}</pre></td>
    </tr>
  `).join("");

  const area = document.getElementById("print-area");
  area.innerHTML = `
    <div style="display:flex;align-items:center;gap:12px;border-bottom:2px solid #1b6ca8;padding-bottom:10px;margin-bottom:12px">
      ${logoImg}
      <div>
        <h1>${esc(title)}</h1>
        <div class="meta">数普智能日志服务 (SUPOOL_Rsyslogs) &nbsp;|&nbsp; 日志条数：${DETAIL_LOGS.length} 条 &nbsp;|&nbsp; 打印时间：${esc(nowStr)}</div>
      </div>
    </div>
    <table>
      <thead>
        <tr>
          <th style="width:10%">序号 / ID</th>
          <th style="width:14%">接收时间</th>
          <th style="width:14%">主机 / 来源 IP</th>
          <th style="width:7%">协议</th>
          <th style="width:10%">级别</th>
          <th style="width:12%">日志来源</th>
          <th style="width:33%">日志原始内容</th>
        </tr>
      </thead>
      <tbody>${rowsHTML}</tbody>
    </table>
    <div style="margin-top:16px;padding-top:8px;border-top:1px solid #cbd5e1;font-size:11.5px;color:#64748b">由数普智能日志服务（SUPOOL_Rsyslogs）生成</div>
  `;
  triggerPrintArea();
}

// ==================== 3. AI 日志分析与历史报告 ====================

function formatReportCode(rec) {
  if (!rec) return "-";
  const name = String(rec.reportName || "").trim();
  if (rec.id > 0 && name) return `RPT-${rec.id} (${name})`;
  if (rec.id > 0) return `RPT-${rec.id}`;
  return name || "-";
}

function formatReportScope(rec) {
  if (!rec) return "-";
  const ips = String(rec.hostIps || "").trim() || "所选日志主机";
  return rec.analyzedCount > 0 ? `${ips}（共 ${rec.analyzedCount} 条日志）` : ips;
}

function formatReportBatch(rec) {
  if (!rec) return "-";
  const ids = Array.isArray(rec.logIds) ? rec.logIds : [];
  if (ids.length > 0) {
    let minId = ids[0], maxId = ids[0];
    for (const id of ids) {
      if (id < minId) minId = id;
      if (id > maxId) maxId = id;
    }
    return minId === maxId
      ? `日志批次 #${minId}（共 1 条）`
      : `日志批次 #${minId} ~ #${maxId}（共 ${ids.length} 条）`;
  }
  return rec.reportDate ? `归档批次 ${rec.reportDate}` : "-";
}

function formatRiskLabel(level) {
  switch (String(level || "NORMAL").toUpperCase()) {
    case "HIGH": return "HIGH（高危）";
    case "MEDIUM": return "MEDIUM（中危）";
    case "LOW": return "LOW（低危）";
    case "NORMAL":
    case "PASS": return "NORMAL（正常）";
    default: return String(level || "NORMAL");
  }
}

function resolveFindingPriority(f) {
  if (f && String(f.priority || "").trim()) return String(f.priority).trim();
  const sev = String((f && f.severity) || "").toUpperCase();
  if (sev === "CRIT" || sev === "HIGH" || sev === "FATAL") return "P0 紧急整改";
  if (sev === "WARN" || sev === "MEDIUM") return "P1 优先整改";
  return "P2 建议关注";
}

function resolveFindingRollback(f) {
  if (f && String(f.rollbackHint || "").trim()) return String(f.rollbackHint).trim();
  return "执行加固或配置变更前请先备份原配置并保留应急会话，异常时按备份恢复并重载对应服务。";
}

async function runAILogAnalysis() {
  const ids = Array.from(SELECTED_LOG_IDS);
  if (!ids.length) {
    appNotify("warn", "未勾选日志", "请先在日志列表中勾选至少 1 条日志后再执行 AI 分析。", "AI 分析");
    return;
  }

  const btn = document.getElementById("btn-ai-analyze");
  btn.disabled = true;
  btn.textContent = "AI 分析中...";
  appNotify("info", "开始 AI 日志分析", `正在分析所选 ${ids.length} 条日志，请稍候...`, "AI 分析");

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
      appNotify("error", "AI 分析失败", d.error || "未知错误", "AI 分析");
      return;
    }
    ACTIVE_REPORT = d.report;
    renderActiveReport(ACTIVE_REPORT);
    switchTab("reports");
    appNotify(
      "success",
      `AI 分析报告已生成 · ${d.report.reportName || ("#" + d.report.id)}`,
      `共分析 ${d.report.analyzedCount} 条日志\n引擎：${d.report.model} (${d.report.mode})\n综合风险：${d.report.riskLevel} · 耗时 ${d.report.elapsedMs || 0} ms`,
      "AI 分析"
    );
    await loadState();
  } catch (e) {
    appNotify("error", "AI 分析请求异常", e.message || "网络或服务异常", "AI 分析");
  } finally {
    btn.disabled = false;
    btn.textContent = "AI 一键分析所选日志";
  }
}

function renderActiveReport(rec) {
  const wrap = document.getElementById("ai-active-wrap");
  if (!rec) { wrap.classList.add("hidden"); return; }
  wrap.classList.remove("hidden");

  const findings = rec.findings || [];
  document.getElementById("ai-act-title").textContent = rec.reportName || "AI 分析报告";
  document.getElementById("ai-act-meta").textContent = ` · ${rec.createdAt || "-"}`;

  const rk = document.getElementById("ai-act-risk");
  rk.textContent = "风险评级：" + formatRiskLabel(rec.riskLevel);
  rk.className = "badge b-" + (rec.riskLevel || "NORMAL");

  const metaGrid = document.getElementById("ai-act-meta-grid");
  if (metaGrid) {
    metaGrid.innerHTML = `
      <div><b>报告编号：</b>${esc(formatReportCode(rec))}</div>
      <div><b>评估范围：</b>${esc(formatReportScope(rec))}</div>
      <div><b>关联批次：</b>${esc(formatReportBatch(rec))}</div>
      <div><b>综合风险等级：</b><span class="badge b-${esc(rec.riskLevel || "NORMAL")}">${esc(formatRiskLabel(rec.riskLevel))}</span></div>
      <div><b>分析模式 / 模型：</b>${esc(rec.mode || "offline")} (${esc(rec.model || "-")})</div>
      <div><b>待整改建议数 / 耗时：</b>${findings.length} 条 / ${rec.elapsedMs || 0} ms</div>
    `;
  }

  let summaryText = rec.summary || "已完成所选日志深度分析，详见下方报告正文。";
  if (rec.question && String(rec.question).trim()) {
    summaryText += "\n指定分析关注点：" + String(rec.question).trim();
  }
  document.getElementById("ai-act-summary").textContent = summaryText;

  document.getElementById("ai-act-findings").innerHTML = findings.length ? findings.map((f, i) => `
    <div class="finding-card" style="border-left:4px solid ${f.severity === "CRIT" ? "var(--crit)" : "var(--warn)"}">
      <div class="row" style="justify-content:space-between;margin-bottom:6px">
        <div>
          <span class="badge b-${esc(f.severity)}">${esc(resolveFindingPriority(f))}</span>
          <b style="margin-left:6px">${i + 1}. [${esc(f.category)}] ${esc(f.title)}</b>
        </div>
        <span class="muted">主机：${esc(f.host || rec.hostIps || "-")} · 命中 ${f.count} 条</span>
      </div>
      <div style="font-size:12.5px;line-height:1.75">
        <div><b>当前核查结果：</b>${esc(f.detail || "-")}</div>
        <div><b>风险分析：</b>${esc(f.rootCause || "-")}</div>
        <div><b>修改意见：</b>${esc(f.suggestion || "-")}</div>
        ${f.command ? `<div><b>参考加固命令：</b><code>${esc(f.command)}</code></div>` : ""}
        <div style="color:#475569"><b>回滚提示：</b>${esc(resolveFindingRollback(f))}</div>
      </div>
    </div>
  `).join("") : '<div style="color:var(--ok);font-size:13px">当前分析范围内未识别到已知高危入侵或系统崩溃特征，暂无紧急整改项。</div>';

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
        <button class="btn btn-sm btn-outline" onclick="exportActiveReportDocx(${r.id})">Word</button>
        <button class="btn btn-sm btn-gray" onclick="printActiveReport(${r.id})">打印</button>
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
  if (!(await appConfirm("删除 AI 分析报告", `确认删除 AI 分析报告 #${id}？删除后不可恢复。`, { danger: true, okText: "确认删除" }))) return;
  const d = await apiFetch("/api/ai/reports?id=" + id, { method: "DELETE" });
  if (d.ok) {
    if (ACTIVE_REPORT && ACTIVE_REPORT.id === id) { ACTIVE_REPORT = null; renderActiveReport(null); }
    appNotify("success", "已删除 AI 分析报告", `报告 #${id} 已从历史归档中移除。`, "AI 分析");
    await loadAIReports();
  } else {
    appNotify("error", "删除报告失败", d.error || "未知错误", "AI 分析");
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
  if (!ACTIVE_REPORT || !ACTIVE_REPORT.content) {
    appNotify("warn", "暂无可复制内容", "尚无 AI 分析报告正文可复制。", "AI 分析");
    return;
  }
  navigator.clipboard.writeText(ACTIVE_REPORT.content).then(
    () => appNotify("success", "已复制报告正文", "完整评估报告正文已复制到剪贴板。", "AI 分析"),
    () => appNotify("warn", "复制失败", "浏览器未授予剪贴板权限，请手动选中正文复制。", "AI 分析")
  );
}

async function exportActiveReportDocx(reportId) {
  let target = reportId ? RPT_ITEMS.find((r) => r.id === reportId) : ACTIVE_REPORT;
  if (!target && reportId) {
    const d = await apiFetch("/api/ai/reports?id=" + encodeURIComponent(reportId));
    if (d.ok && d.report) target = d.report;
  }
  if (!target || (!target.content && !target.summary && !(target.findings || []).length)) {
    appNotify("warn", "暂无可导出内容", "尚无 AI 评估报告可导出为 Word。", "报告导出");
    return;
  }

  const sv = STATE.service_status || {};
  if (!sv.headlessMode && target.id > 0 && window.go && window.go.main && window.go.main.App && window.go.main.App.ExportAIReportDocxByID) {
    try {
      const savedPath = await window.go.main.App.ExportAIReportDocxByID(target.id);
      if (savedPath) {
        appNotify("success", `AI 评估 Word 报告导出成功 · ${formatReportCode(target)}`, "已保存至：\n" + savedPath, "报告导出");
      }
      return;
    } catch (e) {
      appNotify("error", "导出 Word 失败", (e && e.message) ? e.message : String(e), "报告导出");
      return;
    }
  }

  try {
    const body = target.id > 0 ? { id: target.id } : { report: target };
    const res = await fetch("/api/ai/reports/export-docx", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const txt = await res.text();
      appNotify("error", "导出 Word 失败", txt || "服务端生成 Word 文档失败", "报告导出");
      return;
    }
    const blob = await res.blob();
    const filename = `${target.reportName || "SUPOOL_Rsyslogs_AI报告"}.docx`;
    const u = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = u;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(u);
    appNotify("success", "AI 评估 Word 报告已导出", "文件名：" + filename, "报告导出");
  } catch (e) {
    appNotify("error", "导出 Word 异常", e.message || "未知错误", "报告导出");
  }
}

function renderMarkdownForPrint(md) {
  const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let inCode = false;
  let codeLang = "";
  let codeLines = [];
  const fmtInline = (s) => esc(s)
    .replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");

  const flushCode = () => {
    const langTag = codeLang ? `<div style="font-size:10px;color:#64748b;font-weight:700;text-transform:uppercase;margin-bottom:3px">${esc(codeLang)}</div>` : "";
    out.push(`<pre>${langTag}${esc(codeLines.join("\n"))}</pre>`);
    codeLines = [];
    codeLang = "";
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith("```")) {
      if (inCode) {
        flushCode();
        inCode = false;
      } else {
        inCode = true;
        codeLang = trimmed.slice(3).trim();
      }
      continue;
    }
    if (inCode) {
      codeLines.push(rawLine);
      continue;
    }
    if (!trimmed) continue;
    if (/^[-*_]{3,}$/.test(trimmed)) {
      out.push('<hr style="border:0;border-top:1px solid #cbd5e1;margin:8px 0" />');
    } else if (/^#{1,6}\s*/.test(trimmed)) {
      const hTxt = trimmed.replace(/^#{1,6}\s*/, "").trim();
      if (hTxt) out.push(`<h3 style="margin:10px 0 4px;font-size:13.5px;color:#0f172a">${fmtInline(hTxt)}</h3>`);
    } else if (/^>\s?/.test(trimmed)) {
      out.push(`<div style="border-left:3px solid #94a3b8;padding:4px 10px;margin:5px 0;background:#f8fafc;font-size:12px;color:#475569;line-height:1.65">${fmtInline(trimmed.replace(/^>\s?/, ""))}</div>`);
    } else if (/^[-*]\s+/.test(trimmed)) {
      out.push(`<div style="margin:3px 0 3px 14px;font-size:12px;line-height:1.65">• ${fmtInline(trimmed.replace(/^[-*]\s+/, ""))}</div>`);
    } else if (/^\d+[.)]\s+/.test(trimmed)) {
      const m = trimmed.match(/^(\d+[.)])\s+(.+)$/);
      out.push(`<div style="margin:3px 0 3px 14px;font-size:12px;line-height:1.65"><b>${esc(m[1])}</b> ${fmtInline(m[2])}</div>`);
    } else {
      out.push(`<p style="margin:4px 0;font-size:12px;line-height:1.7;color:#0f172a">${fmtInline(trimmed)}</p>`);
    }
  }
  if (inCode && codeLines.length) {
    flushCode();
  }
  return out.join("");
}

async function printActiveReport(reportId) {
  let rec = reportId ? RPT_ITEMS.find((r) => r.id === reportId) : ACTIVE_REPORT;
  if (!rec && reportId) {
    const d = await apiFetch("/api/ai/reports?id=" + encodeURIComponent(reportId));
    if (d.ok && d.report) rec = d.report;
  }
  if (!rec) {
    appNotify("warn", "暂无可打印内容", "尚无 AI 评估报告可打印。", "报告打印");
    return;
  }

  const nowStr = new Date().toLocaleString("zh-CN", { hour12: false });
  const reportCode = formatReportCode(rec);
  const metaParts = [
    "报告编号：" + esc(reportCode),
    "评估时间：" + esc(rec.createdAt || "-"),
    "分析引擎：" + esc(rec.model || "-"),
    "打印时间：" + esc(nowStr),
  ];

  const findings = rec.findings || [];
  const findingsHTML = findings.length ? `
    <h2>二、逐项整改优先级与修改意见</h2>
    <table>
      <thead>
        <tr>
          <th style="width:9%">优先级</th>
          <th style="width:13%">主机 / 范围</th>
          <th style="width:16%">检查项 / 分类</th>
          <th style="width:16%">当前核查结果</th>
          <th style="width:26%">风险分析与修改意见</th>
          <th style="width:20%">参考加固命令与回滚</th>
        </tr>
      </thead>
      <tbody>${findings.map((f) => {
        const bCls = f.severity === "CRIT" ? "b-CRIT" : "b-WARN";
        const riskAndFix = [
          f.rootCause ? `<div><b>风险分析：</b>${esc(f.rootCause)}</div>` : "",
          f.suggestion ? `<div style="white-space:pre-line;margin-top:3px"><b>修改意见：</b>${esc(f.suggestion)}</div>` : "",
        ].filter(Boolean).join("") || "-";
        const cmdAndRollback = [
          f.command ? `<div><code>${esc(f.command)}</code></div>` : "",
          `<div style="margin-top:3px;color:#475569"><b>回滚提示：</b>${esc(resolveFindingRollback(f))}</div>`,
        ].filter(Boolean).join("") || "-";
        return `<tr>
          <td><span class="badge ${bCls}">${esc(resolveFindingPriority(f))}</span></td>
          <td>${esc(f.host || rec.hostIps || "-")}</td>
          <td><b>[${esc(f.category || "-")}] ${esc(f.title || "-")}</b><br /><small style="color:#64748b">(命中 ${f.count || 0} 条 · 级别 ${esc(f.severity || "-")})</small></td>
          <td><code>${esc(f.detail || "-")}</code></td>
          <td>${riskAndFix}</td>
          <td>${cmdAndRollback}</td>
        </tr>`;
      }).join("")}</tbody>
    </table>` : '<h2>二、逐项整改优先级与修改意见</h2><p style="color:#15803d;font-size:12.5px">当前分析范围内未识别到已知高危入侵或系统崩溃特征，暂无紧急整改项。</p>';

  const mdRaw = String(rec.content || "").trim();
  const markdownHTML = mdRaw ? `
    <h2>三、完整评估报告原文</h2>
    <div style="border:1px solid #cbd5e1;border-radius:6px;padding:10px 12px;background:#fff">${renderMarkdownForPrint(mdRaw)}</div>
  ` : "";

  const logoImg = window.SUPOOL_FULL_LOGO_DATA_URI
    ? `<img src="${window.SUPOOL_FULL_LOGO_DATA_URI}" style="height:40px;width:auto;object-fit:contain;flex-shrink:0" alt="SUPOOL 数普" />`
    : "";

  const summaryBlock = [
    esc(rec.summary || "已完成所选日志深度分析，详见下方报告正文。"),
    rec.question && String(rec.question).trim() ? `\n指定分析关注点：${esc(rec.question)}` : "",
  ].join("");

  const area = document.getElementById("print-area");
  area.innerHTML = `
    <div style="display:flex;align-items:center;gap:12px;border-bottom:2px solid #1b6ca8;padding-bottom:10px;margin-bottom:12px">
      ${logoImg}
      <div>
        <h1 style="margin:0;font-size:18px;color:#0f172a">AI 日志安全评估与整改意见报告</h1>
        <div style="font-size:11.5px;color:#64748b;margin-top:3px">${metaParts.join(" &nbsp;|&nbsp; ")}</div>
      </div>
    </div>
    <div class="kv-grid">
      <div><b>报告编号：</b>${esc(reportCode)}</div>
      <div><b>评估范围：</b>${esc(formatReportScope(rec))}</div>
      <div><b>关联批次：</b>${esc(formatReportBatch(rec))}</div>
      <div><b>综合风险等级：</b>${esc(formatRiskLabel(rec.riskLevel))}</div>
      <div><b>分析模式 / 模型：</b>${esc(rec.mode || "offline")} (${esc(rec.model || "-")})</div>
      <div><b>待整改建议数 / 耗时：</b>${findings.length} 条 / ${rec.elapsedMs || 0} ms</div>
    </div>
    <h2>一、总体评估摘要</h2>
    <p style="margin:6px 0 12px;font-size:12.5px;line-height:1.75;white-space:pre-wrap;color:#0f172a">${summaryBlock}</p>
    ${findingsHTML}
    ${markdownHTML}
    <div style="margin-top:16px;padding-top:8px;border-top:1px solid #cbd5e1;font-size:11.5px;color:#64748b">由数普智能日志服务（SUPOOL_Rsyslogs）生成</div>
  `;
  triggerPrintArea();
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
    if (d.ok) {
      appNotify("success", "远端 Rsyslog 巡检完成", `共完成 ${(d.results || []).length} 台远端主机的 rsyslog / journald 与转发规则巡检。`, "远端运维");
    } else {
      appNotify("error", "远端巡检失败", d.error || "巡检失败", "远端运维");
    }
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
  if (!taskId) { appNotify("warn", "未选择远端主机", "请先选择目标远端主机。", "远端运维"); return; }
  if (!targetHost) { appNotify("warn", "缺少目标 IP", "请填写本机日志服务 IP（远端主机可达地址）。", "远端运维"); return; }
  if (!(await appConfirm("下发集中转发配置", `确认在目标 Linux 主机下发 /etc/rsyslog.d/99-supool-rsyslogs-forward.conf 转发至 ${protocol.toUpperCase()} ${targetHost}:${port}？`, { okText: "确认下发" }))) return;

  const d = await apiFetch("/api/remote/configure-forward", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ taskId, targetHost, port, protocol }),
  });
  if (d.ok) {
    appNotify("success", "集中转发配置下发成功", d.output || "已完成配置下发并重启 rsyslog。", "远端运维");
  } else {
    appNotify("error", "集中转发配置下发失败", d.error || "未知错误", "远端运维");
  }
}

async function pullRemoteLogs() {
  const taskId = parseInt(document.getElementById("rm-task-sel").value, 10) || 0;
  if (!taskId) { appNotify("warn", "未选择远端主机", "请先选择要拉取日志的远端主机。", "远端运维"); return; }
  appNotify("info", "开始拉取远端日志", "正在通过 SSH 拉取远端主机日志，请稍候...", "远端运维");
  const d = await apiFetch("/api/remote/pull", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      taskId,
      source: document.getElementById("rm-pull-src").value,
      lines: parseInt(document.getElementById("rm-pull-lines").value, 10) || 100,
    }),
  });
  if (d.ok) {
    appNotify("success", "远端日志拉取成功", `本次共拉取并入库归档 ${d.pulled} 条日志。`, "远端运维");
  } else {
    appNotify("error", "远端日志拉取失败", d.error || "未知错误", "远端运维");
  }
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
  if (!host) { appNotify("warn", "缺少主机地址", "请先填写 SSH 主机地址再探测指纹。", "SSH 采集"); return; }
  document.getElementById("ssh-test-hint").textContent = "正在探测远程主机公钥指纹...";
  const d = await apiFetch("/api/ssh/probe", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host, port }),
  });
  if (d.ok && d.result) {
    document.getElementById("ssh-fp").value = d.result.fingerprintSha256;
    document.getElementById("ssh-test-hint").textContent = `获取成功 (${d.result.keyType})，请核对后勾选信任`;
    appNotify("success", "远程主机指纹获取成功", `主机 ${host}:${port}\n密钥类型：${d.result.keyType}\nSHA-256：${d.result.fingerprintSha256}`, "SSH 采集");
  } else {
    document.getElementById("ssh-test-hint").textContent = "探测失败：" + (d.error || "");
    appNotify("error", "探测主机指纹失败", d.error || "探测失败", "SSH 采集");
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
  if (d.ok) {
    appNotify("success", "SSH 连通性测试通过", d.message || "连接正常", "SSH 采集");
  } else {
    appNotify("error", "SSH 连通性测试失败", d.error || "连接失败", "SSH 采集");
  }
}

async function saveSSHTask() {
  const d = await apiFetch("/api/ssh/tasks", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(collectSSHFormPayload()),
  });
  if (d.ok) {
    closeModal("ssh-modal");
    appNotify("success", "SSH 主机任务已保存", "远端主机与 SSH 采集配置已通过加密方式持久化保存。", "SSH 采集");
    await loadState();
  } else {
    appNotify("error", "保存 SSH 主机任务失败", d.error || "保存失败", "SSH 采集");
  }
}

async function runSSHTaskNow(id) {
  appNotify("info", "开始 SSH 增量采集", `正在对主机任务 #${id} 执行断点增量日志采集...`, "SSH 采集");
  const d = await apiFetch("/api/ssh/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id }),
  });
  if (d.ok) {
    appNotify("success", "SSH 增量采集完成", d.message || `新增写入 ${d.inserted || 0} 条日志。`, "SSH 采集");
  } else {
    appNotify("error", "SSH 增量采集失败", d.error || "采集失败", "SSH 采集");
  }
  await loadState();
}

async function deleteSSHTask(id) {
  if (!(await appConfirm("删除远端主机", "确认删除该远端主机及关联的采集断点？删除后不可恢复。", { danger: true, okText: "确认删除" }))) return;
  const d = await apiFetch("/api/ssh/tasks?id=" + id, { method: "DELETE" });
  if (d.ok) {
    appNotify("success", "远端主机已删除", "目标主机及其加密凭据和采集断点已移除。", "SSH 采集");
    await loadState();
  } else {
    appNotify("error", "删除远端主机失败", d.error || "删除失败", "SSH 采集");
  }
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
  if (!csv) { appNotify("warn", "CSV 内容为空", "请先选择本地 CSV 文件或粘贴 CSV 内容。", "SSH 采集"); return; }
  const d = await apiFetch("/api/ssh/import-csv", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ csv }),
  });
  if (d.ok) {
    closeModal("csv-modal");
    const skipTxt = (d.skipped && d.skipped.length) ? `\n跳过 ${d.skipped.length} 行：${d.skipped.slice(0, 5).join("；")}` : "";
    appNotify("success", "CSV 批量导入完成", `成功导入 ${d.imported} 台远端主机。${skipTxt}`, "SSH 采集");
    await loadState();
  } else {
    appNotify("error", "CSV 批量导入失败", d.error || "导入失败", "SSH 采集");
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
  if (d.ok) {
    appNotify("success", restartNow ? "配置已保存并重启 514 服务" : "系统配置已保存", restartNow ? "新配置已生效并重启本地 TCP/UDP 514 监听服务。" : "系统与存储配置已成功保存。", "系统设置");
  } else {
    appNotify("error", "保存系统配置失败", d.error || "保存失败", "系统设置");
  }
  await loadState();
}

async function purgeLogsNow() {
  if (!(await appConfirm("清理过期日志", "确认立即按当前保留天数、最大条数与总容量上限清理过期日志？", { danger: true, okText: "确认清理" }))) return;
  const d = await apiFetch("/api/logs/purge", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  if (d.ok) {
    appNotify("success", "过期日志清理完成", `共清理 ${d.deleted} 条数据库记录并已校验本地归档文件。`, "系统设置");
  } else {
    appNotify("error", "清理过期日志失败", d.error || "清理失败", "系统设置");
  }
  await loadState();
  await loadArchives();
}

async function saveAIConfig(clearApiKey) {
  if (clearApiKey && !(await appConfirm("清除 AI API Key", "确认清除已加密保存的 AI API Key？清除后外部大模型鉴权将失效。", { danger: true, okText: "确认清除" }))) return;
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
  if (d.ok) {
    if (clearApiKey) {
      appNotify("info", "已清除 AI API Key", "本地加密保存的 AI API Key 已清除。", "系统设置");
    } else {
      appNotify("success", "AI 配置已加密保存", d.message || "AI 大模型接口配置已保存。", "系统设置");
    }
    await loadState();
  } else {
    appNotify("error", "保存 AI 配置失败", d.error || "保存失败", "系统设置");
  }
}

async function testAIConnection() {
  appNotify("info", "测试 AI 连通性", "正在检测配置的外部大模型接口连通性...", "系统设置");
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
  if (d.ok) {
    appNotify("success", "AI 接口连通正常", `响应耗时：${d.elapsedMs} ms\n模型返回：${d.reply}`, "系统设置");
  } else {
    appNotify("error", "AI 接口连接失败", d.error || "未知错误", "系统设置");
  }
}

async function backupDatabase() {
  const sv = STATE.service_status || {};
  if (!sv.headlessMode && window.go && window.go.main && window.go.main.App && window.go.main.App.BackupDatabase) {
    try {
      const savedPath = await window.go.main.App.BackupDatabase();
      if (savedPath) {
        appNotify("success", "数据库热备份成功", "已保存至：\n" + savedPath, "系统设置");
      }
      return;
    } catch (e) {
      appNotify("error", "数据库热备份失败", (e && e.message) ? e.message : String(e), "系统设置");
      return;
    }
  }
  window.location.href = "/api/db/backup";
  appNotify("info", "开始下载数据库热备份", "已开始下载 SQLite 一致性热备份文件 (.db)。", "系统设置");
}

// ==================== 托盘与退出 ====================

async function hideToTray() {
  const d = await apiFetch("/api/desktop/hide-tray", { method: "POST" });
  if (!d.ok) appNotify("error", "隐藏到托盘失败", d.error || "操作失败", "系统控制");
}

async function shutdownApp() {
  if (!(await appConfirm("退出数普智能日志服务", "确认彻底退出数普智能日志服务（SUPOOL_Rsyslogs）？\n退出后本地 514 监听与 SSH 调度将停止。", { danger: true, okText: "彻底退出" }))) return;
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
