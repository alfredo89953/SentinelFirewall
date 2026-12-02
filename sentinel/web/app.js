"use strict";

const $ = (id) => document.getElementById(id);
const state = { filter: "all", query: "", data: null, sig: {} };

const REASONS = { custom: "Lista manual", feed: "Feed de amenazas", whitelist: "Lista blanca" };

function el(tag, opts = {}, children = []) {
  const node = document.createElement(tag);
  if (opts.class) node.className = opts.class;
  if (opts.text !== undefined) node.textContent = opts.text;   // textContent: nunca interpreta HTML
  if (opts.title) node.title = opts.title;
  if (opts.data) for (const [k, v] of Object.entries(opts.data)) node.dataset[k] = v;
  for (const child of children) node.appendChild(child);
  return node;
}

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

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  let data = {};
  try { data = await res.json(); } catch (_) { /* respuesta sin JSON */ }
  if (!res.ok || data.ok === false) toast(data.message || `Error ${res.status}`, true);
  return data;
}

/* ---------------------------------------------------------------- render */
function renderStatus(d) {
  const badge = $("status-badge");
  const running = d.driver_status === "running";
  badge.className = "badge " + (running ? "ok" : d.driver_status === "starting" ? "warn" : "err");
  badge.textContent = running ? "● PROTECCIÓN ACTIVA"
    : d.driver_status === "starting" ? "● INICIANDO"
    : "● SIN PROTECCIÓN (" + d.driver_status + ")";
  $("meta").textContent = `v${d.version} · activo ${fmtUptime(d.uptime_s)}`;
}

function renderCards(d) {
  $("stat-blocked").textContent = fmt(d.blocked_count);
  $("stat-inspected").textContent = fmt(d.inspected_count);
  $("stat-signatures").textContent = fmt(d.total_signatures);
  $("stat-resets").textContent = fmt(d.resets_sent);
  $("stat-quic").textContent = fmt(d.quic_dropped);
  $("stat-ech").textContent = fmt(d.ech_seen);
  $("last-update").textContent = "Última: " + d.last_update;
}

function renderChart(timeline) {
  if (!changed("chart", timeline)) return;
  const max = Math.max(1, ...timeline.map((p) => p.inspected));
  const chart = $("chart");
  chart.replaceChildren(...timeline.map((p) => {
    const insp = el("div", { class: "bar insp" });
    const blk = el("div", { class: "bar blk" });
    insp.style.height = (p.inspected / max * 100) + "%";
    blk.style.height = (p.blocked / max * 100) + "%";
    return el("div", { class: "col-bar", title: `${p.t} — ${p.inspected} inspeccionadas, ${p.blocked} bloqueadas` }, [insp, blk]);
  }));
  const axis = $("chart-axis");
  const mid = timeline[Math.floor(timeline.length / 2)];
  axis.replaceChildren(el("span", { text: timeline[0].t }), el("span", { text: mid.t }),
    el("span", { text: timeline[timeline.length - 1].t }));
}

function renderTop(top) {
  if (!changed("top", top)) return;
  const box = $("top-blocked");
  if (!top.length) { box.replaceChildren(el("p", { class: "empty", text: "Sin bloqueos todavía." })); return; }
  box.replaceChildren(...top.map((t) => el("div", { class: "list-item" }, [
    el("span", { class: "mono", text: t.domain }),
    el("span", { class: "tag block", text: fmt(t.count) }),
  ])));
}

function renderEvents() {
  const d = state.data;
  if (!d) return;
  const q = state.query.trim().toLowerCase();
  const rows = d.recent_events
    .filter((e) => state.filter === "all" || e.action === "BLOQUEADO")
    .filter((e) => !q || e.domain.toLowerCase().includes(q) || e.dst_ip.includes(q))
    .slice(0, 100);
  if (!changed("events:" + state.filter + ":" + q, rows)) return;

  $("events-body").replaceChildren(...rows.map((e) => {
    const blocked = e.action === "BLOQUEADO";
    const btn = blocked
      ? el("button", { class: "success sm", text: "Permitir", data: { action: "quick-allow", domain: e.domain } })
      : el("button", { class: "danger sm", text: "Bloquear", data: { action: "quick-block", domain: e.domain } });
    return el("tr", {}, [
      el("td", { class: "muted", text: e.time }),
      el("td", {}, [el("span", { class: "tag " + (blocked ? "block" : "pass"), text: e.action })]),
      el("td", { text: e.protocol }),
      el("td", { class: "mono", text: e.domain }),
      el("td", { class: "muted", text: REASONS[e.reason] || "" }),
      el("td", { class: "muted mono", text: e.dst_ip }),
      el("td", {}, [btn]),
    ]);
  }));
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
    const cls = f.ok === null ? "idle" : f.ok ? "ok" : "err";
    const label = f.ok === null ? "pendiente" : f.ok ? "OK" : "error";
    return el("tr", {}, [
      el("td", { text: f.name }),
      el("td", {}, [el("span", { class: "tag " + cls, text: label, title: f.error || "" })]),
      el("td", { class: "muted", text: fmt(f.count) }),
      el("td", { class: "muted", text: f.updated }),
    ]);
  }));
}

function render(d) {
  state.data = d;
  renderStatus(d);
  renderCards(d);
  renderChart(d.timeline);
  renderTop(d.top_blocked);
  renderEvents();
  renderRules("white-list", d.whitelist, "whitelist", "Sin excepciones.");
  renderRules("black-list", d.blacklist, "blacklist", "Sin bloqueos manuales.");
  renderFeeds(d.feeds);
}

async function refresh() {
  try {
    const res = await fetch("/api/stats", { cache: "no-store" });
    if (!res.ok) throw new Error(res.status);
    render(await res.json());
  } catch (_) {
    const badge = $("status-badge");
    badge.className = "badge err";
    badge.textContent = "● SIN CONEXIÓN CON EL SERVICIO";
  }
}

/* ---------------------------------------------------------------- acciones */
async function addRule(list) {
  const input = $(list === "whitelist" ? "white-input" : "black-input");
  const domain = input.value.trim();
  if (!domain) return;
  const res = await api("/api/rules", { list, action: "add", domain });
  if (res.ok) input.value = "";
  refresh();
}

document.addEventListener("click", async (ev) => {
  const target = ev.target.closest("[data-action]");
  if (!target) return;
  const { action, list, domain, value } = target.dataset;

  switch (action) {
    case "update-feeds": {
      target.disabled = true;
      target.textContent = "Actualizando…";
      await api("/api/update");
      setTimeout(() => { target.disabled = false; target.textContent = "↻ Actualizar feeds"; refresh(); }, 4000);
      break;
    }
    case "quick-block":
      await api("/api/rules", { list: "blacklist", action: "add", domain }); refresh(); break;
    case "quick-allow":
      await api("/api/rules", { list: "whitelist", action: "add", domain }); refresh(); break;
    case "remove-rule":
      await api("/api/rules", { list, action: "remove", domain }); refresh(); break;
    case "add-rule":
      await addRule(list); break;
    case "filter":
      state.filter = value;
      document.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.value === value));
      renderEvents();
      break;
  }
});

document.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && ev.target.dataset && ev.target.dataset.list) addRule(ev.target.dataset.list);
});

$("event-search").addEventListener("input", (ev) => { state.query = ev.target.value; renderEvents(); });

setInterval(refresh, 1500);
refresh();
