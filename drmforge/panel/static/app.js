"use strict";
let CATALOG = [], MODES = [], ACTIONS = [], CFG = null;

const $ = (s, r = document) => r.querySelector(s);
const el = (tag, cls, txt) => { const e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; };

function status(msg, kind = "info") { const s = $("#status"); s.textContent = msg; s.className = "status " + kind; }

async function api(path, opts) {
  const r = await fetch(path, opts);
  return r.json();
}

// ---------- carga inicial ----------
async function boot() {
  const cat = await api("/api/catalog");
  CATALOG = cat.catalog; MODES = cat.modes; ACTIONS = cat.actions;
  const cfgResp = await api("/api/config");
  CFG = cfgResp.config;
  $("#project").value = CFG.project || "";
  const dm = $("#defaultMode"); dm.innerHTML = "";
  MODES.forEach(m => { const o = el("option", null, m); o.value = m; dm.appendChild(o); });
  dm.value = (CFG.defaults && CFG.defaults.mode) || "enforce";
  renderControls();
  loadDoctor();
  if (!cfgResp.exists) status("config nueva (aún no guardada): " + cfgResp.path, "info");
  else status("config cargada: " + cfgResp.path, "ok");
}

// ---------- controles ----------
function riskClass(r){ return r === "alto" ? "high" : r === "medio" ? "med" : "low"; }

function renderControls() {
  const root = $("#controls"); root.innerHTML = "";
  CFG.target = CFG.target || "linux";

  // selector de plataforma objetivo
  const bar = el("div", "targetbar");
  bar.appendChild(el("span", "targetlbl", "Plataforma objetivo:"));
  ["windows", "linux"].forEach(t => {
    const b = el("button", "tbtn" + (CFG.target === t ? " active" : ""), t);
    b.onclick = () => { if (CFG.target !== t) { CFG.target = t; markDirty(); renderControls(); } };
    bar.appendChild(b);
  });
  root.appendChild(bar);

  const groups = {};
  CATALOG.filter(c => c.platform === CFG.target)
         .forEach(c => { (groups[c.group] = groups[c.group] || []).push(c); });
  Object.entries(groups).forEach(([gname, ctrls]) => {
    const g = el("div", "group");
    g.appendChild(el("h2", null, gname));
    ctrls.forEach(c => g.appendChild(renderControl(c)));
    root.appendChild(g);
  });
}

function entryFor(c) {
  CFG.controls = CFG.controls || {};
  if (!CFG.controls[c.id]) CFG.controls[c.id] = JSON.parse(JSON.stringify(c.default));
  return CFG.controls[c.id];
}

function renderControl(c) {
  const entry = entryFor(c);
  const card = el("div", "ctrl" + (entry.enabled ? " on" : ""));

  const head = el("div", "ctrl-head");
  const sw = el("label", "switch");
  const cb = el("input"); cb.type = "checkbox"; cb.checked = !!entry.enabled;
  cb.onchange = () => { entry.enabled = cb.checked; card.classList.toggle("on", cb.checked); markDirty(); };
  sw.appendChild(cb); sw.appendChild(el("span", "slider"));
  head.appendChild(sw);
  head.appendChild(el("span", "ctrl-title", c.title));
  const badge = el("span", "badge " + riskClass(c.risk), "riesgo " + c.risk);
  const sp = el("span", "spacer"); head.appendChild(sp); head.appendChild(badge);
  card.appendChild(head);
  card.appendChild(el("div", "ctrl-id", c.id));
  card.appendChild(el("div", "ctrl-desc", c.desc));
  if (c.notes) card.appendChild(el("div", "ctrl-note", "⚠ " + c.notes));

  const opts = el("div", "ctrl-opts");
  if (c.supports_mode) opts.appendChild(selField("modo", MODES, entry.mode, v => { entry.mode = v; markDirty(); }));
  if (c.supports_action) opts.appendChild(selField("reacción", c.actions, entry.action, v => { entry.action = v; markDirty(); }));
  (c.params || []).forEach(p => {
    opts.appendChild(numField(p.key, entry[p.key] != null ? entry[p.key] : p.default,
      p.desc, v => { entry[p.key] = v; markDirty(); }));
  });
  if (opts.children.length) card.appendChild(opts);
  return card;
}

function selField(label, options, value, onchange) {
  const w = el("label"); w.appendChild(document.createTextNode(label));
  const s = el("select");
  options.forEach(o => { const op = el("option", null, o); op.value = o; s.appendChild(op); });
  s.value = value; s.onchange = () => onchange(s.value);
  w.appendChild(s); return w;
}
function numField(label, value, title, onchange) {
  const w = el("label"); w.title = title || ""; w.appendChild(document.createTextNode(label));
  const i = el("input"); i.type = "number"; i.value = value; i.style.width = "90px";
  i.onchange = () => onchange(parseInt(i.value, 10) || 0);
  w.appendChild(i); return w;
}

let dirty = false;
function markDirty() { dirty = true; status("cambios sin guardar", "info"); }

// ---------- guardar ----------
async function save() {
  CFG.project = $("#project").value;
  CFG.defaults = CFG.defaults || {}; CFG.defaults.mode = $("#defaultMode").value;
  const r = await api("/api/config", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ config: CFG }) });
  if (r.ok) { dirty = false; status("guardado en " + r.path, "ok"); }
  else if (r.problems) status("config inválida: " + r.problems.join(" · "), "err");
  else status("error: " + (r.error || "desconocido"), "err");
}

// ---------- build ----------
async function protect() {
  const input = $("#protIn").value.trim();
  const output = $("#protOut").value.trim();
  if (!input) { status("indica el binario de entrada", "err"); return; }
  status("protegiendo…", "info");
  const r = await api("/api/protect", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ input, output }) });
  renderBuildResult(r, "protect");
}
async function genlib() {
  const output = $("#libOut").value.trim() || "libdrmrt.a";
  status("generando libdrmrt…", "info");
  const r = await api("/api/genlib", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ output }) });
  renderBuildResult(r, "genlib");
}

function renderBuildResult(r, what) {
  const root = $("#buildResult"); root.innerHTML = "";
  if (r.error && !r.buildlog) { root.appendChild(el("div", "empty", "error: " + r.error)); status("error", "err"); return; }
  const doc = r.buildlog;
  const card = el("div", "card");
  const okTxt = r.ok ? "OK" : "CON FALLOS";
  card.appendChild(el("h3", null, (what === "genlib" ? "libdrmrt" : "protect") + " — " + okTxt + (r.output ? "  →  " + r.output : "")));
  if (r.error) card.appendChild(el("div", "ctrl-note", "⚠ " + r.error));
  if (doc) {
    card.appendChild(buildSummary(doc.summary));
    card.appendChild(buildEventsTable(doc.events, "build"));
  }
  root.appendChild(card);
  status(r.ok ? "build OK" : "build con fallos", r.ok ? "ok" : "err");
}

function buildSummary(s) {
  const d = el("div", "summary");
  const add = (k, v) => { const w = el("span"); w.appendChild(el("span", "k", k + ": ")); w.appendChild(document.createTextNode(v)); d.appendChild(w); };
  add("aplicadas", (s.aplicadas || []).length);
  add("omitidas", (s.omitidas || []).length);
  add("fallidas", (s.fallidas || []).length);
  add("duración", Math.round(s.duracion_total_ms) + " ms");
  return d;
}

// ---------- logs ----------
async function loadLog() {
  const path = $("#logPath").value.trim();
  const kind = $("#logKind").value;
  const r = await api("/api/log?kind=" + encodeURIComponent(kind) + "&path=" + encodeURIComponent(path));
  const sumRoot = $("#logSummary"), tblRoot = $("#logTable");
  sumRoot.innerHTML = ""; tblRoot.innerHTML = "";
  if (!r.ok) { tblRoot.appendChild(el("div", "empty", r.error || "no se pudo cargar")); return; }
  if (r.kind === "build") {
    sumRoot.appendChild(buildSummary(r.doc.summary));
    tblRoot.appendChild(buildEventsTable(r.doc.events, "build"));
    status("log de build cargado: " + r.path, "ok");
  } else {
    const info = el("div", "summary"); info.appendChild(el("span", "k", r.events.length + " eventos de runtime"));
    sumRoot.appendChild(info);
    tblRoot.appendChild(buildEventsTable(r.events, "runtime"));
    status("log de runtime cargado: " + r.path, "ok");
  }
}

function buildEventsTable(events, kind) {
  const t = el("table");
  const thead = el("thead"), htr = el("tr");
  const cols = kind === "build"
    ? ["#", "capa", "acción", "estado", "detalle", "ms"]
    : ["hora", "módulo", "veredicto", "modo", "acción", "actuó", "detalle"];
  cols.forEach(c => htr.appendChild(el("th", null, c)));
  thead.appendChild(htr); t.appendChild(thead);
  const tb = el("tbody");
  (events || []).forEach(e => {
    const tr = el("tr");
    if (kind === "build") {
      tr.appendChild(el("td", "v", e.seq));
      tr.appendChild(el("td", null, e.layer));
      tr.appendChild(el("td", null, e.action));
      const st = el("td"); st.appendChild(pill(e.status)); tr.appendChild(st);
      tr.appendChild(el("td", null, e.detail || ""));
      tr.appendChild(el("td", "v", e.duration_ms != null ? Math.round(e.duration_ms) : ""));
    } else {
      const d = e.ts ? new Date(e.ts * 1000).toLocaleTimeString() : "";
      tr.appendChild(el("td", "v", d));
      tr.appendChild(el("td", null, e.module || ""));
      const vd = el("td"); vd.appendChild(pill(e.verdict || "info")); tr.appendChild(vd);
      tr.appendChild(el("td", null, e.mode || ""));
      tr.appendChild(el("td", null, e.action || ""));
      tr.appendChild(el("td", "v", e.acted === true ? "sí" : e.acted === false ? "no" : ""));
      tr.appendChild(el("td", null, e.detail || ""));
    }
    tb.appendChild(tr);
  });
  t.appendChild(tb);
  return t;
}
function pill(kind) { return el("span", "pill " + kind, kind); }

// ---------- doctor ----------
async function loadDoctor() {
  const d = await api("/api/doctor");
  const root = $("#doctor"); root.innerHTML = "";
  const line = (label, ok, optional) => {
    const p = el("div");
    const cls = ok ? "doc-ok" : (optional ? "doc-opt" : "doc-no");
    p.appendChild(el("span", cls, ok ? "● " : "○ "));
    p.appendChild(document.createTextNode(label + ": " + (ok ? "disponible" : (optional ? "no (opcional)" : "FALTA"))));
    root.appendChild(p);
  };
  line("compilador C", d.cc); line("objcopy", d.objcopy); line("strip", d.strip, true);
  line("strace (para pruebas)", d.strace, true); line("arquitectura ELF64 x86-64", d.arch_ok);
}

// ---------- tabs ----------
document.querySelectorAll(".tab").forEach(t => t.onclick = () => {
  document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
  document.querySelectorAll(".panel").forEach(x => x.classList.remove("active"));
  t.classList.add("active");
  $("#tab-" + t.dataset.tab).classList.add("active");
});

$("#saveBtn").onclick = save;
$("#protectBtn").onclick = protect;
$("#genlibBtn").onclick = genlib;
$("#loadLogBtn").onclick = loadLog;
window.addEventListener("beforeunload", e => { if (dirty) { e.preventDefault(); e.returnValue = ""; } });

boot();
