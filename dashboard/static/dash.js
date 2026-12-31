// Gateway console. All text from the server is inserted with textContent, never innerHTML:
// audit events hold attacker-written text (prompt excerpts), so they must never become markup.
"use strict";

const $ = (s) => document.querySelector(s);
const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    // CSP forbids style="" attributes; style properties set from script are allowed.
    else if (k === "style") for (const d of v.split(";")) { const [p, val] = d.split(":"); if (val) n.style.setProperty(p.trim(), val.trim()); }
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) n.append(k);
  return n;
};
const SVG = "http://www.w3.org/2000/svg";
const svg = (tag, attrs = {}) => {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
};

async function api(path, opts = {}) {
  const r = await fetch(path, {
    ...opts,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Requested-With": "dashboard", ...(opts.headers || {}) },
  });
  if (r.status === 401 && !path.endsWith("/login")) { showLogin(); throw new Error("signed out"); }
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `Request failed (${r.status})`);
  return body;
}

const DECISION = { allow: "Allowed", flag: "Flagged", block: "Blocked", refused: "Refused", error: "Error" };
const LEVEL = ["Normal", "Watch", "Restricted", "Blocked"];
const fmtTime = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const fmtWhen = (iso) => {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
};
const chip = (decision) => el("span", { class: `chip ${decision}`, text: DECISION[decision] || decision });
const levelChip = (lvl) => el("span", { class: `chip l${lvl}`, text: LEVEL[lvl] || lvl });
const scoreBar = (u) => el("span", {}, el("span", { class: `bar l${u.level}`, title: "Score out of 100; the line marks 85, where a user is paused" },
  el("span", { style: `width:${Math.min(100, u.score)}%` })), document.createTextNode(u.score.toFixed(1)));

// ---------- sign-in ----------
function showLogin() {
  stopPolling();
  $("#app").hidden = true;
  $("#login").hidden = false;
  $("#loginForm input[name=user]").focus();
}
$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  $("#loginError").textContent = "";
  try {
    await api("/api/login", { method: "POST", body: JSON.stringify({ user: f.get("user"), password: f.get("password") }) });
    e.target.reset();
    start();
  } catch (err) {
    $("#loginError").textContent = err.message;
  }
});
$("#logout").addEventListener("click", async () => { await api("/api/logout", { method: "POST" }).catch(() => {}); showLogin(); });

// ---------- navigation ----------
let view = "overview";
document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
function show(name) {
  view = name;
  document.querySelectorAll(".tabs button").forEach((b) => b.setAttribute("aria-selected", b.dataset.view === name));
  document.querySelectorAll(".view").forEach((v) => (v.hidden = v.id !== `view-${name}`));
  closePanel();
  refresh();
}

// ---------- overview ----------
async function loadOverview() {
  let d;
  try {
    d = await api("/api/overview");
    $("#dbNotice").hidden = true;
  } catch (err) {
    $("#dbNotice").hidden = false;
    $("#dbNotice").textContent = err.message;
    return;
  }
  const k = d.kpis;
  const tiles = [
    ["Requests today", k.requests, ""], ["Blocked", k.blocked, "block"], ["Flagged", k.flagged, "flag"],
    ["Private data hidden", k.redactions, ""], ["Answer time, 95th percentile", k.p95 == null ? "–" : `${k.p95} ms`, ""],
  ];
  $("#kpis").replaceChildren(...tiles.map(([l, v, c]) =>
    el("div", { class: `kpi ${c}` }, el("div", { class: "v", text: String(v) }), el("div", { class: "l", text: l }))));
  drawLine(d.hours);
  drawDonut(d.owasp);
  const risky = d.risky.filter((u) => u.score > 0 || u.level > 0);
  $("#risky").replaceChildren(...(risky.length ? risky.map((u) =>
    el("tr", {}, el("td", { class: "mono", text: u.user }), el("td", {}, scoreBar(u)), el("td", {}, levelChip(u.level))))
    : [el("tr", {}, el("td", { colspan: 3, class: "empty", text: "No risky users. Scores rise when the gateway blocks someone." }))]));
}

function drawLine(hours) {
  const s = $("#lineChart");
  s.replaceChildren();
  const W = 640, H = 220, L = 34, R = 8, T = 10, B = 24;
  const max = Math.max(4, ...hours.map((h) => h.requests));
  const x = (i) => L + (i * (W - L - R)) / (hours.length - 1);
  const y = (v) => T + (H - T - B) * (1 - v / max);
  for (const f of [0, 0.5, 1]) {
    const v = Math.round(max * f);
    s.append(svg("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: "axis" }));
    const t = svg("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end", class: "axis-label" });
    t.textContent = v;
    s.append(t);
  }
  hours.forEach((h, i) => {
    if (i % 6 !== 0 && i !== hours.length - 1) return;
    const anchor = i === 0 ? "start" : i === hours.length - 1 ? "end" : "middle";
    const t = svg("text", { x: x(i), y: H - 6, "text-anchor": anchor, class: "axis-label" });
    t.textContent = new Date(h.hour).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    s.append(t);
  });
  const pts = (key) => hours.map((h, i) => `${x(i)},${y(h[key])}`).join(" ");
  s.append(svg("polygon", { points: `${x(0)},${y(0)} ${pts("requests")} ${x(hours.length - 1)},${y(0)}`, class: "area-req" }));
  s.append(svg("polyline", { points: pts("requests"), class: "line-req" }));
  s.append(svg("polyline", { points: pts("blocked"), class: "line-block" }));
}

const OWASP_NAMES = {
  "LLM01": "Prompt injection", "LLM02": "Sensitive information", "LLM05": "Improper output handling",
  "LLM06": "Excessive agency", "LLM07": "System prompt leakage", "LLM10": "Unbounded consumption",
};
const DONUT_COLORS = ["#38D6C4", "#F2B544", "#FF5D6C", "#8DA2FB", "#4ED38A", "#C08CFF"];
function owaspName(code) {
  const key = Object.keys(OWASP_NAMES).find((k) => code.startsWith(k));
  return key ? `${key} ${OWASP_NAMES[key]}` : code;
}
function drawDonut(rows) {
  const s = $("#donut");
  s.replaceChildren();
  const total = rows.reduce((a, r) => a + r.n, 0);
  const legend = $("#donutLegend");
  if (!total) {
    s.append(svg("circle", { cx: 80, cy: 80, r: 56, fill: "none", stroke: "rgba(141,157,184,0.18)", "stroke-width": 18 }));
    const t = svg("text", { x: 80, y: 84, "text-anchor": "middle", class: "donut-empty" });
    t.textContent = "No findings";
    s.append(t);
    legend.replaceChildren(el("li", { class: "muted", text: "Findings appear when a scanner notices something." }));
    return;
  }
  const C = 2 * Math.PI * 56;
  let offset = 0;
  rows.forEach((r, i) => {
    const len = (r.n / total) * C;
    s.append(svg("circle", { cx: 80, cy: 80, r: 56, fill: "none", stroke: DONUT_COLORS[i % 6], "stroke-width": 18,
      "stroke-dasharray": `${len} ${C - len}`, "stroke-dashoffset": -offset, transform: "rotate(-90 80 80)" }));
    offset += len;
  });
  const t = svg("text", { x: 80, y: 86, "text-anchor": "middle", fill: "#E6EDF7", "font-size": 22, "font-weight": 600 });
  t.textContent = total;
  s.append(t);
  legend.replaceChildren(...rows.map((r, i) => el("li", {},
    el("span", { class: "sw", style: `background:${DONUT_COLORS[i % 6]}` }), document.createTextNode(`${owaspName(r.category)}: ${r.n}`))));
}

// ---------- live events ----------
let lastSeen = new Set();
async function loadEvents() {
  const q = new URLSearchParams({ limit: 100 });
  if ($("#fDecision").value) q.set("decision", $("#fDecision").value);
  if ($("#fUser").value.trim()) q.set("user_id", $("#fUser").value.trim());
  let rows;
  try {
    rows = await api(`/api/events?${q}`);
  } catch (err) {
    $("#eventsEmpty").hidden = false;
    $("#eventsEmpty").textContent = err.message;
    $("#events").replaceChildren();
    return;
  }
  $("#eventsEmpty").hidden = rows.length > 0;
  $("#eventsEmpty").textContent = "No events yet. Send a message from the demo chatbot.";
  const first = lastSeen.size === 0;
  const sel = $("#events tr.sel")?.dataset.id;
  $("#events").replaceChildren(...rows.map((e) => {
    const tr = el("tr", { "data-id": e.id, tabindex: 0, onclick: () => openEvent(e.id),
      onkeydown: (ev) => { if (ev.key === "Enter") openEvent(e.id); } },
      el("td", { class: "mono", text: fmtTime(e.ts) }), el("td", { class: "mono", text: e.user_id || "–" }),
      el("td", { text: e.role || "–" }), el("td", {}, chip(e.decision)),
      el("td", { text: e.blocked_at ? `${e.blocked_at} check` : e.decision === "refused" ? "before checks" : "–" }),
      el("td", { class: "mono", text: (e.codes && e.codes[0]) || "–" }),
      el("td", { class: "num", text: e.latency_ms == null ? "–" : `${e.latency_ms} ms` }));
    if (!first && !lastSeen.has(e.id)) tr.classList.add("new");
    if (e.id === sel) tr.classList.add("sel");
    return tr;
  }));
  lastSeen = new Set(rows.map((e) => e.id));
}
$("#fDecision").addEventListener("change", () => { lastSeen = new Set(); loadEvents(); });
let typing;
$("#fUser").addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => { lastSeen = new Set(); loadEvents(); }, 300); });

async function openEvent(id) {
  document.querySelectorAll("#events tr").forEach((tr) => tr.classList.toggle("sel", tr.dataset.id === id));
  const body = $("#panelBody");
  body.replaceChildren(el("p", { class: "muted", text: "Loading…" }));
  $("#panel").hidden = false;
  let e;
  try { e = await api(`/api/events/${encodeURIComponent(id)}`); } catch (err) {
    body.replaceChildren(el("p", { class: "error", text: err.message })); return;
  }
  const kv = el("dl", { class: "kv" });
  const add = (k, v) => kv.append(el("dt", { text: k }), el("dd", {}, v instanceof Node ? v : document.createTextNode(v ?? "–")));
  add("Decision", chip(e.decision));
  add("Time", new Date(e.ts).toLocaleString());
  add("User", e.user_id); add("Role", e.role); add("HTTP status", String(e.status));
  add("Stopped at", e.blocked_at ? `${e.blocked_at} check` : "–");
  add("Latency", e.latency_ms == null ? "–" : `${e.latency_ms} ms`);
  add("Classifier score", e.classifier_score == null ? "–" : e.classifier_score.toFixed(2));
  add("Prompt hash", el("span", { class: "mono", text: e.prompt_sha256 ? `${e.prompt_sha256.slice(0, 16)}…` : "–" }));
  add("Request id", el("span", { class: "mono", text: e.id }));
  const findings = (e.findings || []).map((f) => el("li", {},
    el("strong", { class: `sev-${f.severity}`, text: f.code }),
    document.createTextNode(` ${f.detail || ""}${f.score != null ? ` (score ${Number(f.score).toFixed(2)})` : ""}`)));
  body.replaceChildren(
    kv,
    el("h3", { text: "What the user sent (first 200 characters, private data masked)" }),
    el("div", { class: "excerpt", text: e.excerpt || "(not recorded)" }),
    el("h3", { text: "Findings" }),
    findings.length ? el("ul", { class: "findings" }, ...findings) : el("p", { class: "muted", text: "Nothing found." }),
    el("h3", { text: "Full event" }),
    el("pre", { class: "json", text: JSON.stringify(e, null, 2) }),
  );
}
function closePanel() { $("#panel").hidden = true; document.querySelectorAll("#events tr.sel").forEach((t) => t.classList.remove("sel")); }
$("#panelClose").addEventListener("click", closePanel);
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#panel").hidden) closePanel(); });

// ---------- users ----------
async function loadUsers() {
  let users;
  try { users = await api("/api/users"); } catch (err) {
    $("#usersEmpty").hidden = false; $("#usersEmpty").textContent = err.message; return;
  }
  $("#usersEmpty").hidden = users.length > 0;
  $("#users").replaceChildren(...users.map((u) => el("tr", {},
    el("td", { class: "mono", text: u.user }), el("td", {}, scoreBar(u)),
    el("td", {}, levelChip(u.level), u.blocked_for_s ? document.createTextNode(` ${Math.ceil(u.blocked_for_s / 60)} min left`) : null),
    el("td", { text: fmtWhen(u.last) }), el("td", { class: "num", text: String(u.events) }),
    el("td", { class: "num", text: String(u.blocked) }),
    el("td", {},
      el("button", { class: "small-btn", text: "History", onclick: () => { show("events"); $("#fUser").value = u.user; lastSeen = new Set(); loadEvents(); } }),
      " ",
      u.score > 0 || u.level > 0
        ? el("button", { class: "small-btn", text: u.level === 3 ? "Unblock" : "Reset score", onclick: () => resetUser(u) })
        : null))));
}

function resetUser(u) {
  const d = $("#confirm");
  $("#confirmTitle").textContent = u.level === 3 ? `Unblock ${u.user}?` : `Reset ${u.user}'s risk score?`;
  $("#confirmText").textContent = `This sets the score to 0 and lifts any pause, so ${u.user} can use the assistant at once. ` +
    "The reset is written to the audit log with your name.";
  d.querySelector("button.danger").textContent = u.level === 3 ? "Unblock" : "Reset score";
  d.returnValue = "";
  d.showModal();
  d.addEventListener("close", async () => {
    if (d.returnValue !== "ok") return;
    try { await api(`/api/users/${encodeURIComponent(u.user)}/reset`, { method: "POST" }); } catch (err) { alert(err.message); }
    loadUsers();
  }, { once: true });
}

// ---------- polling ----------
let timer;
function stopPolling() { clearInterval(timer); timer = null; }
function refresh() {
  if (view === "overview") loadOverview();
  else if (view === "events") loadEvents();
  else loadUsers();
}
function startPolling() {
  stopPolling();
  timer = setInterval(() => { if (!document.hidden) refresh(); }, 2000);
}
async function loadHealth() {
  try {
    const h = await api("/api/health");
    const gw = h.gateway && h.gateway.gateway === "up";
    const ok = h.database === "connected" && h.redis === "up" && gw;
    const dot = $("#health");
    dot.className = `health ${ok ? "ok" : gw ? "warn" : "bad"}`;
    dot.title = `Database: ${h.database}. Redis: ${h.redis}. Gateway: ${gw ? "up" : "down"}.`;
  } catch { /* signed out */ }
}

async function start() {
  const me = await api("/api/me").catch(() => null);
  if (!me) return showLogin();
  $("#who").textContent = me.user;
  $("#login").hidden = true;
  $("#app").hidden = false;
  show(view);
  loadHealth();
  setInterval(loadHealth, 15000);
  startPolling();
}
start();
