"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  tab: "overview", stats: null, sig: {}, lastFetch: {},
  trafficFilter: "all", trafficQuery: "", domainsQuery: "", domainsSort: "hits", domainsFilter: "all",
};

const REASONS = { custom: "Lista manual", feed: "Feed de amenazas", whitelist: "Lista blanca" };
const KINDS = {
  threat_intel: "Feed de amenazas", suspicious_domain: "Dominio sospechoso", burst: "Ráfaga de bloqueos",
  ech: "Destino oculto (ECH)", feed_error: "Fallo de feed", driver: "Driver",
};

/* ---------------------------------------------------------------- utilidades */
function el(tag, opts = {}, children = []) {
  const node = document.createElement(tag);
  if (opts.class) node.className = opts.class;
  if (opts.text !== undefined) node.textContent = opts.text;   // textContent: nunca interpreta HTML
  if (opts.title) node.title = opts.title;
  if (opts.data) for (const [k, v] of Object.entries(opts.data)) node.dataset[k] = v;
  for (const child of children) node.appendChild(child);
  return node;
}
const tag = (cls, text, title) => el("span", { class: "tag " + cls, text, title });
const td = (children, cls) => el("td", { class: cls || "" }, [].concat(children));
const tdText = (text, cls) => el("td", { class: cls || "", text: String(text) });
const fmt = (n) => Number(n).toLocaleString("es-ES");

function fmtUptime(s) {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

function changed(key, value) {
  const sig = JSON.stringify(value);
  if (state.sig[key] === sig) return false;
  state.sig[key] = sig;
  return true;
}

function toast(message, isError = false) {
  const node = $("toast");
  node.textContent = message;
  node.className = "toast show" + (isError ? " err" : "");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (node.className = "toast"), 3500);
}

async function getJSON(path) {
  const res = await fetch(path, { cache: "no-store" });
  if (!res.ok) throw new Error(res.status);
  return res.json();
}

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}),
  });
  let data = {};
  try { data = await res.json(); } catch (_) { /* sin JSON */ }
  if (!res.ok || data.ok === false) toast(data.message || `Error ${res.status}`, true);
  return data;
}

const flagTags = (flags) => flags.map((f) => tag("flag", f));
const riskTag = (risk) => (risk && risk !== "ninguno" ? tag("risk-" + risk, risk) : el("span", { class: "muted", text: "—" }));
const actionTag = (blocked) => tag(blocked ? "block" : "pass", blocked ? "BLOQUEADO" : "PERMITIDO");

function quickButton(blocked, domain) {
  return blocked
    ? el("button", { class: "success sm", text: "Permitir", data: { action: "quick-allow", domain } })
    : el("button", { class: "danger sm", text: "Bloquear", data: { action: "quick-block", domain } });
}

function emptyRow(cols, text) {
  const cell = el("td", { class: "empty", text });
  cell.colSpan = cols;
  return el("tr", {}, [cell]);
}

/* ---------------------------------------------------------------- resumen */
function renderStatus(d) {
  const badge = $("status-badge");
  const running = d.driver_status === "running";
  badge.className = "badge " + (running ? "ok" : d.driver_status === "starting" ? "warn" : "err");
  badge.textContent = running ? "● PROTECCIÓN ACTIVA"
    : d.driver_status === "starting" ? "● INICIANDO" : "● SIN PROTECCIÓN (" + d.driver_status + ")";
  $("meta").textContent = `v${d.version} · activo ${fmtUptime(d.uptime_s)}`;
  $("pill-domains").textContent = d.unique_domains ? fmt(d.unique_domains) : "";
  $("pill-alerts").textContent = d.alerts_count ? fmt(d.alerts_count) : "";
}

function renderCards(d) {
  $("stat-blocked").textContent = fmt(d.blocked_count);
  $("stat-inspected").textContent = fmt(d.inspected_count);
  $("stat-unique").textContent = fmt(d.unique_domains);
  $("stat-signatures").textContent = fmt(d.total_signatures);
  $("stat-resets").textContent = fmt(d.resets_sent);
  $("stat-quic").textContent = fmt(d.quic_dropped);
  $("stat-ech").textContent = fmt(d.ech_seen);
  $("last-update").textContent = "Última: " + d.last_update;
}

function renderChart(timeline) {
  if (!changed("chart", timeline)) return;
  const max = Math.max(1, ...timeline.map((p) => p.inspected));
  $("chart").replaceChildren(...timeline.map((p) => {
    const insp = el("div", { class: "bar insp" });
    const blk = el("div", { class: "bar blk" });
    insp.style.height = (p.inspected / max * 100) + "%";
    blk.style.height = (p.blocked / max * 100) + "%";
    return el("div", { class: "col-bar", title: `${p.t} — ${p.inspected} inspeccionadas, ${p.blocked} bloqueadas` }, [insp, blk]);
  }));
  const mid = timeline[Math.floor(timeline.length / 2)];
  $("chart-axis").replaceChildren(el("span", { text: timeline[0].t }), el("span", { text: mid.t }),
    el("span", { text: timeline[timeline.length - 1].t }));
}

function renderProtocols(d) {
  const https = d.protocols.HTTPS || 0, http = d.protocols.HTTP || 0, total = https + http;
  if (!changed("proto", [https, http])) return;
  const a = el("div", { class: "seg-https" }), b = el("div", { class: "seg-http" });
  a.style.width = total ? (https / total * 100) + "%" : "0%";
  b.style.width = total ? (http / total * 100) + "%" : "0%";
  $("proto-bar").replaceChildren(a, b);
  const pct = (n) => (total ? Math.round(n / total * 100) : 0);
  $("proto-text").textContent = total
    ? `HTTPS ${pct(https)}% (${fmt(https)}) · HTTP sin cifrar ${pct(http)}% (${fmt(http)})`
    : "Sin datos todavía.";
}

function renderTopList(id, items, build, emptyText) {
  if (!changed(id, items)) return;
  const box = $(id);
  box.replaceChildren(...(items.length ? items.map(build) : [el("p", { class: "empty", text: emptyText })]));
}

function renderMiniEvents(events) {
  if (!changed("mini", events)) return;
  const rows = events.map((e) => el("tr", {}, [
    tdText(e.time, "muted"), td(actionTag(e.action === "BLOQUEADO")),
    tdText(e.domain, "mono wrap"), tdText(e.process || "—", "muted"),
  ]));
  $("mini-events").replaceChildren(...(rows.length ? rows : [emptyRow(4, "Sin tráfico todavía.")]));
}

function renderRules(containerId, items, type, emptyText) {
  if (!changed(containerId, items)) return;
  const box = $(containerId);
  if (!items.length) { box.replaceChildren(el("p", { class: "empty", text: emptyText })); return; }
  box.replaceChildren(...items.map((domain) => el("div", { class: "list-item" }, [
    el("span", { class: "mono", text: domain }),
    el("button", { class: "danger sm", text: "Quitar", data: { action: "remove-rule", list: type, domain } }),
  ])));
}

function renderFeeds(feeds) {
  if (!changed("feeds", feeds)) return;
  $("feeds-body").replaceChildren(...feeds.map((f) => {
    let cls = "idle", label = "pendiente", title = "";
    if (f.note) { label = "omitido"; title = f.note; }
    else if (f.ok === true) { cls = "ok"; label = "OK"; }
    else if (f.ok === false) { cls = "err"; label = "error"; title = f.error; }
    return el("tr", {}, [
      tdText(f.name), td(tag(cls, label, title)),
      tdText(fmt(f.count), "muted"), tdText(f.updated, "muted"),
    ]);
  }));
}

function renderOverview(d) {
  renderCards(d);
  renderChart(d.timeline);
  renderProtocols(d);
  $("proc-note").textContent = d.process_attribution ? "" : "instala psutil para activarlo";
  renderTopList("top-processes", d.top_processes, (p) => el("div", { class: "list-item" }, [
    el("span", { text: p.name }),
    el("span", {}, [tag("pass", fmt(p.inspected)), document.createTextNode(" "),
      p.blocked ? tag("block", fmt(p.blocked)) : document.createTextNode("")]),
  ]), d.process_attribution ? "Sin datos todavía." : "Atribución de procesos desactivada.");
  renderTopList("top-blocked", d.top_blocked, (t) => el("div", { class: "list-item" }, [
    el("span", { class: "mono", text: t.domain }), tag("block", fmt(t.count)),
  ]), "Sin bloqueos todavía.");
  renderMiniEvents(d.recent_events);
  renderRules("white-list", d.whitelist, "whitelist", "Sin excepciones.");
  renderRules("black-list", d.blacklist, "blacklist", "Sin bloqueos manuales.");
  renderFeeds(d.feeds);
}

/* ---------------------------------------------------------------- tráfico */
function renderTraffic(events) {
  $("traffic-count").textContent = `${events.length} eventos (máx. 1000 en memoria)`;
  if (!changed("traffic:" + state.trafficFilter + state.trafficQuery, events)) return;
  const rows = events.map((e) => {
    const blocked = e.action === "BLOQUEADO";
    return el("tr", {}, [
      tdText(e.time, "muted"), td(actionTag(blocked)),
      td(e.protocol === "HTTP" ? tag("http", "HTTP", "Sin cifrar") : el("span", { text: e.protocol })),
      td([el("span", { class: "mono", text: e.domain })].concat(e.ech ? [document.createTextNode(" "), tag("ech", "ECH", "Destino real oculto")] : [])),
      tdText(e.process || "—", "muted"), td(riskTag(e.risk)),
      tdText(REASONS[e.reason] || "", "muted"), tdText(e.dst_ip, "muted mono"),
      td(quickButton(blocked, e.domain)),
    ]);
  });
  $("traffic-body").replaceChildren(...(rows.length ? rows : [emptyRow(9, "Sin eventos para este filtro.")]));
}

/* ---------------------------------------------------------------- dominios */
function renderDomains(data) {
  $("domains-count").textContent = `${fmt(data.total)} coinciden · ${fmt(data.unique)} únicos en total`;
  if (!changed("domains:" + state.domainsSort + state.domainsFilter + state.domainsQuery, data.rows)) return;
  const rows = data.rows.map((r) => {
    const ips = r.ips.length > 1 ? `${r.ips[0]} (+${r.ips.length - 1})` : (r.ips[0] || "—");
    const proto = r.protocols.map((p) => (p === "HTTP" ? tag("http", "HTTP", "Sin cifrar") : el("span", { text: p + " " })));
    const signals = flagTags(r.flags).concat(r.ech ? [tag("ech", "ECH", "Destino real oculto")] : []);
    const action = r.policy === "whitelist" ? tag("ok", "lista blanca")
      : quickButton(r.policy === "blocked", r.domain);
    return el("tr", {}, [
      td([el("span", { class: "mono", text: r.domain })].concat(r.risk !== "ninguno" ? [document.createTextNode(" "), riskTag(r.risk)] : []), "wrap"),
      tdText(fmt(r.hits)), td(r.blocked ? tag("block", fmt(r.blocked)) : el("span", { class: "muted", text: "0" })),
      tdText(r.first_seen_str, "muted"), tdText(r.last_seen_str, "muted"),
      td(proto), el("td", { class: "muted mono", title: r.ips.join(", "), text: ips }),
      tdText(r.processes.join(", ") || "—", "muted wrap"),
      td(signals.length ? signals : el("span", { class: "muted", text: "—" })), td(action),
    ]);
  });
  $("domains-body").replaceChildren(...(rows.length ? rows : [emptyRow(10, "Sin dominios para este filtro.")]));
}

/* ---------------------------------------------------------------- alertas */
function renderAlerts(alerts) {
  if (!changed("alerts", alerts)) return;
  const rows = alerts.map((a) => el("tr", {}, [
    tdText(a.time, "muted"), td(tag("sev-" + a.severity, a.severity.toUpperCase())),
    tdText(KINDS[a.kind] || a.kind), tdText(a.message, "wrap"),
    td(a.host && a.host.includes(".") ? quickButton(false, a.host) : []),
  ]));
  $("alerts-body").replaceChildren(...(rows.length ? rows : [emptyRow(5, "Sin alertas. Todo tranquilo.")]));
}

/* ---------------------------------------------------------------- bucle de refresco */
const FETCHERS = {
  traffic: () => getJSON(`/api/events?action=${state.trafficFilter}&q=${encodeURIComponent(state.trafficQuery)}&limit=500`).then(renderTraffic),
  domains: () => getJSON(`/api/domains?sort=${state.domainsSort}&filter=${state.domainsFilter}&q=${encodeURIComponent(state.domainsQuery)}&limit=500`).then(renderDomains),
  alerts: () => getJSON("/api/alerts").then(renderAlerts),
};
const INTERVALS = { traffic: 1500, domains: 3000, alerts: 3000 };

async function refresh(force = false) {
  try {
    const stats = await getJSON("/api/stats");
    state.stats = stats;
    renderStatus(stats);
    if (state.tab === "overview") renderOverview(stats);
    const fetcher = FETCHERS[state.tab];
    const now = Date.now();
    if (fetcher && (force || now - (state.lastFetch[state.tab] || 0) >= INTERVALS[state.tab])) {
      state.lastFetch[state.tab] = now;
      await fetcher();
    }
  } catch (_) {
    const badge = $("status-badge");
    badge.className = "badge err";
    badge.textContent = "● SIN CONEXIÓN CON EL SERVICIO";
  }
}

function selectTab(name) {
  state.tab = name;
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.value === name));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== "tab-" + name));
  history.replaceState(null, "", "#" + name);
  refresh(true);
}

const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };

/* ---------------------------------------------------------------- acciones */
async function addRule(list) {
  const input = $(list === "whitelist" ? "white-input" : "black-input");
  const domain = input.value.trim();
  if (!domain) return;
  const res = await api("/api/rules", { list, action: "add", domain });
  if (res.ok) input.value = "";
  refresh(true);
}

document.addEventListener("click", async (ev) => {
  const target = ev.target.closest("[data-action]");
  if (!target) return;
  const { action, list, domain, value } = target.dataset;
  if (target.tagName === "A") ev.preventDefault();

  switch (action) {
    case "tab": selectTab(value); break;
    case "update-feeds":
      target.disabled = true; target.textContent = "Actualizando…";
      await api("/api/update");
      setTimeout(() => { target.disabled = false; target.textContent = "↻ Actualizar feeds"; refresh(true); }, 4000);
      break;
    case "quick-block": await api("/api/rules", { list: "blacklist", action: "add", domain }); refresh(true); break;
    case "quick-allow": await api("/api/rules", { list: "whitelist", action: "add", domain }); refresh(true); break;
    case "remove-rule": await api("/api/rules", { list, action: "remove", domain }); refresh(true); break;
    case "add-rule": await addRule(list); break;
    case "traffic-filter":
      state.trafficFilter = value;
      document.querySelectorAll('[data-action="traffic-filter"]').forEach((b) => b.classList.toggle("active", b.dataset.value === value));
      refresh(true);
      break;
  }
});

document.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && ev.target.dataset && ev.target.dataset.list) addRule(ev.target.dataset.list);
});
$("traffic-search").addEventListener("input", debounce((e) => { state.trafficQuery = e.target.value; refresh(true); }, 250));
$("domains-search").addEventListener("input", debounce((e) => { state.domainsQuery = e.target.value; refresh(true); }, 250));
$("domains-sort").addEventListener("change", (e) => { state.domainsSort = e.target.value; refresh(true); });
$("domains-filter").addEventListener("change", (e) => { state.domainsFilter = e.target.value; refresh(true); });

const initial = location.hash.slice(1);
if (["overview", "traffic", "domains", "alerts"].includes(initial)) selectTab(initial); else refresh(true);
setInterval(() => refresh(false), 1500);
