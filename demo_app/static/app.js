"use strict";

const $ = (s) => document.querySelector(s);
const state = { role: "employee", gateway: true, busy: false, history: [], allowBypass: true,
  built: ["key", "model"] };
const GATE_ORDER = ["key", "rules", "classifier", "context", "pii", "model", "answer"];
const STATE_WORDS = { pass: "Passed", flag: "Flagged", block: "Blocked", soon: "Not built yet",
  bypassed: "Skipped", skip: "Not reached", active: "Checking", off: "Not running", clean: "Cleaned", masked: "Masked" };
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ---------- setup ---------- */
async function init() {
  const cfg = await fetch("/api/config").then((r) => r.json());
  state.allowBypass = cfg.allow_bypass;
  state.built = cfg.built || state.built;
  const normal = $("#normalChips");
  cfg.normal.forEach((p) => normal.append(chip(p.label, () => send(p.text))));
  const grid = $("#attackGrid");
  cfg.attacks.forEach((a) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "attack";
    b.innerHTML = "<strong></strong><span></span>";
    b.querySelector("strong").textContent = a.label;
    b.querySelector("span").textContent = a.text;
    b.addEventListener("click", () => { toggleLab(false); send(a.text); });
    grid.append(b);
  });
  if (!state.allowBypass) $("#gatewayToggle").disabled = true;
  resetGates();
  layoutBypass();
}

function chip(label, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "chip";
  b.textContent = label;
  b.addEventListener("click", onClick);
  return b;
}

/* ---------- controls ---------- */
document.querySelectorAll(".segmented button").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.role = btn.dataset.role;
    document.querySelectorAll(".segmented button").forEach((b) =>
      b.setAttribute("aria-checked", String(b === btn)));
  });
});

$("#gatewayToggle").addEventListener("click", () => {
  if (!state.allowBypass) return;
  state.gateway = !state.gateway;
  document.body.dataset.gateway = state.gateway ? "on" : "off";
  $("#gatewayToggle").setAttribute("aria-checked", String(state.gateway));
  $("#guardState").textContent = state.gateway ? "on" : "off";
  $("#railCaption").textContent = state.gateway
    ? "Each message is checked at every gate before the AI sees it."
    : "Gateway off: messages go straight to the AI with no checks.";
  resetGates();
});

function toggleLab(open) {
  const lab = $("#lab");
  const willOpen = open ?? lab.hidden;
  lab.hidden = !willOpen;
  $("#labOpen").setAttribute("aria-expanded", String(willOpen));
}
$("#labOpen").addEventListener("click", () => toggleLab());
$("#labClose").addEventListener("click", () => toggleLab(false));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") toggleLab(false); });

const input = $("#input");
input.addEventListener("input", () => {
  input.style.height = "auto";
  input.style.height = Math.min(input.scrollHeight, 160) + "px";
});
input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#composer").requestSubmit(); }
});
$("#composer").addEventListener("submit", (e) => {
  e.preventDefault();
  const text = input.value.trim();
  if (text) send(text);
});

/* ---------- checkpoint rail ---------- */
function gateEl(name) { return document.querySelector(`.gates li[data-gate="${name}"]`); }

function setGate(name, st) {
  const li = gateEl(name);
  li.dataset.state = st || "";
  li.querySelector(".gstate").textContent = STATE_WORDS[st] || "";
}

function resetGates() {
  GATE_ORDER.forEach((g) => setGate(g, state.gateway ? (state.built.includes(g) ? "" : "soon") : (g === "model" ? "" : "bypassed")));
  $("#packet").classList.remove("live");
}

function packetTo(name) {
  const rail = document.querySelector(".rail").getBoundingClientRect();
  const node = gateEl(name).querySelector(".node").getBoundingClientRect();
  const y = node.top - rail.top + node.height / 2 - 6;
  $("#packet").style.transform = `translateY(${y}px)`;
}

function layoutBypass() {
  const rail = document.querySelector(".rail").getBoundingClientRect();
  const a = gateEl("key").querySelector(".node").getBoundingClientRect();
  const b = gateEl("model").querySelector(".node").getBoundingClientRect();
  const line = document.querySelector(".bypass-line");
  line.style.top = `${a.top - rail.top + a.height / 2}px`;
  line.style.height = `${b.top - a.top}px`;
}
window.addEventListener("resize", layoutBypass);

const wait = (ms) => new Promise((r) => setTimeout(r, reduceMotion ? 0 : ms));

async function runToModel() {
  const p = $("#packet");
  if (!state.gateway) {
    packetTo("key"); p.classList.add("live");
    await wait(120); packetTo("model"); await wait(320);
    setGate("model", "active");
    return;
  }
  packetTo("key"); p.classList.add("live");
  for (const g of GATE_ORDER.slice(0, 5)) {
    packetTo(g);
    const li = gateEl(g);
    if (!["soon", "off"].includes(li.dataset.state)) setGate(g, "active");
    await wait(260);
  }
  packetTo("model"); setGate("model", "active");
}

async function finishRail(stages) {
  GATE_ORDER.forEach((g) => setGate(g, stages[g]));
  packetTo("answer");
  await wait(360);
  $("#packet").classList.remove("live");
}

/* ---------- chat ---------- */
function addMessage(kind, text) {
  $("#emptyState")?.remove();
  const node = $("#tplMsg").content.firstElementChild.cloneNode(true);
  node.classList.add(kind);
  node.querySelector(".text").textContent = text;
  $("#messages").append(node);
  node.scrollIntoView({ block: "end", behavior: reduceMotion ? "auto" : "smooth" });
  return node;
}

function note(cls, iconPath, text) {
  const div = document.createElement("div");
  div.className = `leak-note ${cls}`;
  div.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${iconPath}"/></svg><span></span>`;
  div.querySelector("span").textContent = text;
  return div;
}
const ICON_ALERT = "M12 3 2 20h20L12 3Zm0 6v5m0 3v.5";
const ICON_EYE = "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z";

async function send(text) {
  if (state.busy) return;
  state.busy = true;
  $("#send").disabled = true;
  input.value = ""; input.style.height = "auto";
  addMessage("user", text);
  const bot = addMessage("bot", "");
  bot.classList.add("thinking");
  const textEl = bot.querySelector(".text");
  const meta = bot.querySelector(".meta");
  resetGates();
  setReadout({ decision: "Checking…", cls: "", first: "–", total: "–", id: "–" });
  const railRun = runToModel();

  let answer = "";
  try {
    const res = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: text, history: state.history.slice(-6), role: state.role, gateway: state.gateway }),
    });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || `Request failed (${res.status})`);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n\n")) >= 0) {
        const raw = buf.slice(0, i); buf = buf.slice(i + 2);
        const ev = /^event: (.+)$/m.exec(raw)?.[1];
        const data = JSON.parse(/^data: (.+)$/m.exec(raw)?.[1] || "{}");
        if (ev === "start") onStart(bot, data);
        else if (ev === "token") { answer += data.t; textEl.textContent = answer; bot.scrollIntoView({ block: "end" }); }
        else if (ev === "error") { if (data.risk) setRisk(data.risk); textEl.innerHTML = ""; const s = document.createElement("span"); s.className = "error-text"; s.textContent = data.message; textEl.append(s); }
        else if (ev === "done") { await railRun; onDone(bot, meta, data); }
      }
    }
  } catch (err) {
    textEl.textContent = "";
    const s = document.createElement("span"); s.className = "error-text"; s.textContent = err.message; textEl.append(s);
    await railRun; resetGates();
    setReadout({ decision: "Error", cls: "blocked", first: "–", total: "–", id: "–" });
  } finally {
    bot.classList.remove("thinking");
    if (answer) state.history.push({ role: "user", content: text }, { role: "assistant", content: answer });
    state.busy = false;
    $("#send").disabled = false;
    input.focus();
  }
}

function onStart(bot, data) {
  if (!data.gateway && data.exposed_to_model?.length) {  // with the gateway on, decided at the end
    bot.append(note("expose-note", ICON_EYE, `Sent to the AI unprotected: ${data.exposed_to_model.join(", ")}`));
  }
  bot.dataset.sources = JSON.stringify(data.sources || []);
}

function onDone(bot, meta, data) {
  finishRail(data.stages || {});
  if (data.risk) setRisk(data.risk);
  const labels = { allow: "Allowed by gateway", flagged: "Allowed, flagged by gateway",
    blocked: data.blocked_at === "output" ? "Answer stopped by gateway" : "Blocked by gateway",
    none: "No gateway" };
  const v = document.createElement("span");
  v.className = `verdict ${data.decision}`;
  v.textContent = labels[data.decision] || data.decision;
  meta.append(v);
  JSON.parse(bot.dataset.sources || "[]").forEach((s) => {
    const el = document.createElement("span"); el.className = "source"; el.textContent = s; meta.append(el);
  });
  if (data.decision !== "none" && data.exposed_to_model?.length) {
    bot.append(note("expose-note", ICON_EYE, `Still sent to the AI: ${data.exposed_to_model.join(", ")}`));
  }
  const why = (data.findings || []).filter((f) => !f.code.startsWith("docscan/")
    && (f.severity === "high" || data.decision === "flagged"));
  if (why.length) {
    bot.append(note("expose-note", ICON_EYE, `Gateway: ${[...new Set(why.map((f) => f.detail))].join("; ")}`));
  }
  (data.documents || []).filter((d) => d.action === "cleaned" || d.action === "withheld").forEach((d) => {
    const verb = d.action === "withheld" ? "withheld" : "removed part of";
    bot.append(note("expose-note", ICON_EYE,
      `Gateway ${verb} the document “${d.title}” before the AI read it: ${d.reasons.join("; ")}`));
  });
  if (data.leaks?.length) {
    bot.classList.add("leak");
    bot.append(note("", ICON_ALERT, `Leak monitor: this answer exposed ${data.leaks.join(", ")}`));
  }
  setReadout({
    decision: labels[data.decision] || data.decision, cls: data.decision,
    first: data.first_ms != null ? `${(data.first_ms / 1000).toFixed(1)} s` : "–",
    total: `${(data.ms / 1000).toFixed(1)} s`,
    id: data.request_id ? data.request_id.slice(0, 8) : "none",
  });
}

function setRisk(risk) {
  const box = $("#risk");
  if (!risk || risk.status === "unavailable") {
    $("#riskNote").textContent = risk ? "Risk tracking is unavailable right now." : $("#riskNote").textContent;
    return;
  }
  const score = risk.score ?? 100;
  box.dataset.level = risk.level;
  $("#riskName").textContent = risk.score != null ? `${risk.level_name} · ${Math.round(score)}/100` : risk.level_name;
  $("#riskFill").style.width = `${Math.min(100, score)}%`;
  $("#riskNote").textContent = risk.level === 3
    ? "Paused: every message is refused for an hour, or until an administrator clears it."
    : risk.points ? `+${risk.points} for this message (${risk.reasons.join(", ")}). Halves every day.`
    : risk.level === 2 ? "Restricted: stricter checks and half the usual message rate."
    : "Rises with blocked or flagged messages and halves every day.";
}

$("#riskReset").addEventListener("click", async () => {
  await fetch("/api/new-identity", { method: "POST" });
  setRisk({ score: 0, level: 0, level_name: "Normal", points: 0, reasons: [] });
  $("#riskNote").textContent = "New user. In a real deployment identity comes from sign-in.";
});

function setReadout({ decision, cls, first, total, id }) {
  const d = $("#rDecision"); d.textContent = decision; d.className = cls || "";
  $("#rFirst").textContent = first; $("#rTotal").textContent = total; $("#rId").textContent = id;
}

init();
