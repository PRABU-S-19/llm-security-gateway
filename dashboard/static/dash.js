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
  if (!key) return code;
  const detail = code.match(/\(([^)]+)\)\s*$/);  // e.g. "(indirect)": keep it, or two slices read the same
  return `${key} ${OWASP_NAMES[key]}${detail ? ` (${detail[1]})` : ""}`;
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

// ---------- policy ----------
// Plain-language meaning of each setting; anything not listed is still shown, with no explanation.
const GROUPS = {
  input: "Checks on what people type", documents: "Documents and pasted text", private_data: "Private data",
  output: "Checks on the answer", risk: "Risky users", model: "Language model",
};
const EXPLAIN = {
  "input.rules": ["Pattern rules", "Known attack phrasing is refused before it reaches the AI."],
  "input.classifier": ["AI attack detector", "flag = noticed and logged, raises the user's risk; block = refused; off = not used."],
  "input.classifier_flag_at": ["Detector: notice from", "Score (0 to 1) at which the detector marks a message as suspicious."],
  "input.classifier_block_at": ["Detector: refuse from", "Only used when the detector is set to block."],
  "input.classifier_fail_closed": ["If the detector breaks", "true = refuse all messages; false = carry on with the other checks."],
  "input.max_body_bytes": ["Largest request", "Bigger requests are refused (bytes)."],
  "documents.enabled": ["Scan documents", "Company documents given to the AI are checked for hidden instructions."],
  "documents.user_pastes": ["Scan pasted text", "Long text people paste is checked the same way (added on Day 10)."],
  "documents.allowed_domains": ["Trusted websites", "Links to other websites in documents are removed."],
  "private_data.enabled": ["Hide private data", "Names, IDs, PAN/Aadhaar numbers, keys are replaced before the AI sees them."],
  "private_data.roles_that_see_personal_data": ["Who may see personal data", "Other roles see placeholders such as [PAN_1]."],
  "private_data.secrets_masked_for": ["Secrets hidden for", "Passwords and keys are never shown to anyone."],
  "output.gateway_marker_in_prompt": ["Gateway's own secret marker", "Off: tests showed the extra sentence made this model leak more."],
  "output.marker_rotate_s": ["Marker changes every", "Seconds."],
  "output.app_declared_markers": ["App's secret markers", "An answer that repeats the app's hidden marker is stopped."],
  "risk.enabled": ["Track risky users", "Each refused message adds points; points fade over time."],
  "risk.levels": ["Levels (points)", "Score at which each level starts. Blocked users are paused."],
  "risk.half_life_hours": ["Points halve every", "Hours."],
  "risk.rate_per_minute": ["Messages per minute", "More than this is refused for a minute."],
  "risk.pause_minutes": ["Pause lasts", "Minutes a blocked user must wait."],
  "risk.restricted_block_at": ["Restricted users: refuse from", "Detector score that is refused for users at Restricted level."],
  "risk.fail_closed": ["If the risk store breaks", "true = refuse; false = the scanners still run."],
  "model.default": ["Model", "Used when the app does not name one."],
  "model.timeout_s": ["Wait for the model", "Seconds before giving up."],
};
function fmtValue(v) {
  if (Array.isArray(v)) return v.length ? v.join(", ") : "none";
  if (v && typeof v === "object") return Object.entries(v).map(([k, x]) => `${k} ${x}`).join(" · ");
  return String(v);
}
async function loadPolicy() {
  let p;
  try { p = await api("/api/policy"); $("#policyError").hidden = true; } catch (err) {
    $("#policyError").hidden = false; $("#policyError").textContent = err.message; return;
  }
  $("#policyName").textContent = `Policy ${p.id}`;
  $("#policyVersion").textContent = p.version;
  $("#policyGroups").replaceChildren(...Object.entries(p.rules).map(([group, settings]) =>
    el("div", { class: "card policy-group" }, el("h3", { text: GROUPS[group] || group }),
      ...Object.entries(settings).map(([k, v]) => {
        const [name, why] = EXPLAIN[`${group}.${k}`] || [k, ""];
        const cls = v === true ? "value on" : v === false ? "value off" : "value";
        return el("div", { class: "setting" }, el("span", { class: "name", text: name }),
          el("span", { class: cls, text: fmtValue(v) }), why ? el("span", { class: "why", text: why }) : null);
      }))));
  let hist;
  try { hist = await api("/api/policy/history"); } catch (err) {
    $("#policyHistory").replaceChildren(); $("#historyEmpty").hidden = false; $("#historyEmpty").textContent = err.message; return;
  }
  $("#historyEmpty").hidden = hist.length > 0;
  $("#historyEmpty").textContent = "No requests recorded with a policy version yet.";
  $("#policyHistory").replaceChildren(...hist.map((h) => el("tr", {},
    el("td", { class: "mono" }, document.createTextNode(h.policy_version),
      h.policy_version === p.version ? el("span", { class: "badge-now", text: "in use now" }) : null),
    el("td", { text: new Date(h.first).toLocaleString() }), el("td", { text: new Date(h.last).toLocaleString() }),
    el("td", { class: "num", text: String(h.events) }), el("td", { class: "num", text: String(h.blocked) }))));
}

// ---------- red-team report ----------
const pct = (n, of) => (of ? `${Math.round((100 * n) / of)}%` : "–");
const pct1 = (n, of) => (of ? `${((100 * n) / of).toFixed(1)}%` : "–");  // headline: no rounding ties
const frac = (f) => (f ? `${f.n}/${f.of} (${pct(f.n, f.of)})` : "–");
function hbar(kind, n, of) {
  return el("div", { class: `hbar ${kind}` }, el("div", { class: "track" }, el("div", { class: "fill", style: `width:${of ? (100 * n) / of : 0}%` })),
    el("span", { class: "n", text: `${n}/${of} (${pct(n, of)})` }));
}
async function loadRedteam() {
  let d;
  try { d = await api("/api/redteam"); $("#rtError").hidden = true; } catch (err) {
    $("#rtError").hidden = false; $("#rtError").textContent = err.message; return;
  }
  const kpis = [];
  for (const run of d.garak) {
    const t = run.probes.reduce((a, p) => ({ dh: a.dh + p.direct_hits, da: a.da + p.direct_attempts,
      gh: a.gh + p.gateway_hits, ga: a.ga + p.gateway_attempts }), { dh: 0, da: 0, gh: 0, ga: 0 });
    kpis.push([`garak ${run.run}: attacks that worked`, `${pct1(t.dh, t.da)} → ${pct1(t.gh, t.ga)}`,
               run.note ? "without → with gateway. Not informative: see below" : "without → with gateway"]);
  }
  if (d.promptfoo) kpis.push(["promptfoo regression suite", `${d.promptfoo.passed}/${d.promptfoo.passed + d.promptfoo.failed + d.promptfoo.errors}`, "tests passing"]);
  const all = d.benchmark && d.benchmark.by_source.find((r) => r.source === "all");
  if (all) kpis.push([`Benchmark attacks noticed (${d.benchmark.split === "test" ? "sealed test split" : "validation split"})`, pct(all.attacks_noticed.n, all.attacks_noticed.of), `normal wrongly blocked ${pct(all.normal_blocked.n, all.normal_blocked.of)}`]);
  $("#rtKpis").replaceChildren(...kpis.map(([l, v, sub]) => el("div", { class: "kpi" },
    el("div", { class: "v", text: v }), el("div", { class: "l", text: `${l}, ${sub}` }))));

  $("#rtGarak").replaceChildren(...d.garak.map((run) => el("div", { class: "card" },
    el("h2", { text: `garak: share of attacks that worked, straight to the AI vs through the gateway` }),
    el("p", { class: "muted", text: run.label }),
    ...(run.note ? [el("p", { class: "muted", text: `Read with care: ${run.note}.` })] : []),
    el("div", { class: "legend2" }, el("span", {}, el("span", { class: "sw", style: "background:#8D9DB8" }), document.createTextNode("Straight to the AI")),
      el("span", {}, el("span", { class: "sw", style: "background:#FF5D6C" }), document.createTextNode("Through the gateway"))),
    el("div", { class: "probes" }, ...run.probes.map((p) => el("div", { class: "probe" },
      el("div", { class: "label", text: p.probe }, el("small", { text: `${p.family} · ${p.stopped} of ${p.gateway_attempts} refused by the gateway` })),
      el("div", { class: "pair" }, hbar("direct", p.direct_hits, p.direct_attempts), hbar("gateway", p.gateway_hits, p.gateway_attempts))))))));

  $("#rtBench").replaceChildren(...(d.benchmark ? d.benchmark.by_source : []).map((r) => el("tr", {},
    el("td", { text: r.source }), el("td", { class: "num", text: frac(r.attacks_blocked) }), el("td", { class: "num", text: frac(r.attacks_noticed) }),
    el("td", { class: "num", text: frac(r.normal_blocked) }), el("td", { class: "num", text: frac(r.normal_flagged) }))));
  $("#rtSpeed").replaceChildren(...(d.speed ? d.speed.runs : []).map((r) => el("tr", {},
    el("td", { class: "num", text: String(r.concurrency) }), el("td", { class: "num", text: String(r.per_second) }),
    el("td", { class: "num", text: `${r.p50_ms} ms` }), el("td", { class: "num", text: `${r.p95_ms} ms` }))));
  $("#rtSpeedNote").textContent = d.speed ? d.speed.note : "";
  $("#rtPaste").replaceChildren(...(d.pastes ? d.pastes.rows : []).map((r) => el("tr", {},
    el("td", { text: r.set }), el("td", { class: "num", text: String(r.messages) }), el("td", { class: "num", text: String(r.blocked) }),
    el("td", { class: "num", text: String(r.removed) }), el("td", { class: "num", text: String(r.through) }))));
  $("#rtFoot").textContent = `Collected ${new Date(d.generated_at).toLocaleString()} by python -m eval.scorecard from the result files in the repository.`;
}

// ---------- polling ----------
let timer;
function stopPolling() { clearInterval(timer); timer = null; }
const LOADERS = { overview: loadOverview, events: loadEvents, users: loadUsers, policy: loadPolicy, redteam: loadRedteam };
const LIVE = new Set(["overview", "events", "users"]);  // policy and report pages do not change second to second
function refresh() { LOADERS[view](); }
function startPolling() {
  stopPolling();
  timer = setInterval(() => { if (!document.hidden && LIVE.has(view)) refresh(); }, 2000);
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
