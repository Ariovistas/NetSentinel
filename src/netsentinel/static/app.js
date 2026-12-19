// NetSentinel console. Plain ES module, no build step and no third-party code.
// Every value from the API is placed with textContent or attributes, never as HTML.

const SVGNS = "http://www.w3.org/2000/svg";
const state = { me: null, auth: null, view: "overview", selected: null };

// ------------------------------------------------------------------ DOM helpers
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v; // CSSOM, allowed by the strict CSP (style attributes are not)
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined) continue;
    if (k === "style") el.style.cssText = v; else el.setAttribute(k, String(v));
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}
const $ = (sel) => document.querySelector(sel);
const fmt = (n) => (n === null || n === undefined ? "-" : Number(n).toLocaleString());
const t = (iso) => (iso ? iso.replace("T", " ").replace(/\.\d+Z$/, "Z").replace(/:00Z$/, "Z") : "-");
const hm = (iso) => (iso ? iso.slice(11, 16) : "");
const bytes = (n) => {
  if (n === null || n === undefined) return "unknown";
  const u = ["B", "KiB", "MiB", "GiB"]; let i = 0; let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
};
const badge = (text, cls) => h("span", { class: `badge ${cls || ""}` }, text);
const roleAtLeast = (r) => ({ viewer: 1, operator: 2, admin: 3 }[state.me?.role] || 0) >= ({ viewer: 1, operator: 2, admin: 3 }[r]);

function toast(msg) {
  const el = $("#toast"); el.textContent = msg; el.classList.add("show");
  clearTimeout(toast.timer); toast.timer = setTimeout(() => el.classList.remove("show"), 3200);
}

// ------------------------------------------------------------------ API
async function api(path, { method = "GET", body } = {}) {
  const headers = { Accept: "application/json" };
  if (state.auth?.token) headers.Authorization = `Bearer ${state.auth.token}`;
  if (state.auth?.csrf && method !== "GET") headers["X-CSRF-Token"] = state.auth.csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const resp = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
  const type = resp.headers.get("content-type") || "";
  const data = type.includes("json") ? await resp.json() : await resp.text();
  if (resp.status === 401 && path !== "/v1/auth/login") { signOutLocal(); throw new Error("Signed out"); }
  if (!resp.ok) throw Object.assign(new Error(data?.message || resp.statusText), { status: resp.status, data });
  return data;
}
async function guard(fn) {
  try { return await fn(); } catch (err) { toast(`Error: ${err.message}`); throw err; }
}

// ------------------------------------------------------------------ auth
function loadAuth() {
  const m = location.hash.match(/token=([\w-]+)/);
  if (m) {
    sessionStorage.setItem("ns-auth", JSON.stringify({ token: m[1] }));
    history.replaceState(null, "", location.pathname + "#/overview");
  }
  try { state.auth = JSON.parse(sessionStorage.getItem("ns-auth") || "null"); } catch { state.auth = null; }
}
function signOutLocal() {
  sessionStorage.removeItem("ns-auth"); state.auth = null; state.me = null;
  $("#shell").hidden = true; $("#login").hidden = false;
}
async function signIn(ev) {
  ev.preventDefault();
  const form = new FormData(ev.target);
  $("#login-error").textContent = "";
  try {
    const out = await api("/v1/auth/login", { method: "POST", body: { username: form.get("username"), password: form.get("password") } });
    state.auth = { csrf: out.csrf_token };
    sessionStorage.setItem("ns-auth", JSON.stringify(state.auth));
    ev.target.reset();
    await start();
  } catch (err) {
    $("#login-error").textContent = err.status === 429 ? `${err.message} (try again later)` : err.message;
  }
}
async function signOut() {
  try { if (state.auth?.csrf) await api("/v1/auth/logout", { method: "POST" }); } catch { /* already gone */ }
  signOutLocal();
}

// ------------------------------------------------------------------ shell and routing
const VIEWS = {};
async function start() {
  try { state.me = await api("/v1/me"); } catch { signOutLocal(); return; }
  $("#login").hidden = true; $("#shell").hidden = false;
  $("#ws-name").textContent = `${state.me.workspace} · v${state.me.version}`;
  $("#role").textContent = `${state.me.label} · ${state.me.role}`;
  route();
}
function route() {
  if (!state.me) return;
  const [, view = "overview", arg] = (location.hash.match(/^#\/([\w-]+)(?:\/(.+))?/) || []);
  state.view = VIEWS[view] ? view : "overview";
  document.querySelectorAll(".sidenav a").forEach((a) => a.classList.toggle("active", a.dataset.view === state.view));
  const main = $("#main");
  main.replaceChildren(h("p", { class: "muted" }, "Loading…"));
  VIEWS[state.view](main, arg ? decodeURIComponent(arg) : null).catch((err) => {
    main.replaceChildren(h("div", { class: "card" }, h("h2", {}, "Could not load this view"), h("p", { class: "error" }, err.message)));
  });
}
function page(main, title, sub, ...body) {
  main.replaceChildren(h("h1", {}, title), h("p", { class: "sub" }, sub), ...body);
  main.focus({ preventScroll: true });
}
function card(title, ...body) { return h("section", { class: "card" }, title ? h("h2", {}, title) : null, ...body); }
function kpi(label, value, note) { return h("div", { class: "card kpi" }, h("div", { class: "v" }, value), h("div", { class: "l" }, label), note ? h("div", { class: "small muted" }, note) : null); }
function table(cols, rows, onClick, selectedKey) {
  const head = h("tr", {}, cols.map((c) => h("th", {}, c[0])));
  const body = rows.map((r) => h("tr", { class: `${onClick ? "click" : ""} ${selectedKey && selectedKey(r) ? "sel" : ""}`, onclick: onClick ? () => onClick(r) : null },
    cols.map((c) => h("td", {}, c[1](r)))));
  return rows.length ? h("div", { class: "scroll" }, h("table", {}, h("thead", {}, head), h("tbody", {}, body))) : h("div", { class: "empty" }, "Nothing here yet.");
}
function facts(obj) {
  const dl = h("dl", { class: "facts" });
  for (const [k, v] of Object.entries(obj || {})) {
    if (v === null || v === undefined) continue;
    dl.append(h("dt", {}, k.replaceAll("_", " ")), h("dd", {}, typeof v === "object" ? JSON.stringify(v) : String(v)));
  }
  return dl;
}

// ------------------------------------------------------------------ charts
function coverageStrip(wins) {
  return h("div", {}, h("div", { class: "cov", title: "One cell per minute" }, wins.map((w) => h("span", { class: w.coverage, title: `${hm(w.bucket_start)} ${w.coverage}${w.loss_pct ? ` (${w.loss_pct}% loss)` : ""}` }))),
    h("div", { class: "legend" }, [["ok", "var(--ok)"], ["degraded", "var(--warn)"], ["unknown", "var(--unk)"], ["no data", "var(--nodata)"]].map(([l, c]) => h("span", {}, h("i", { style: `background:${c}` }), l))));
}
function barChart(wins, key, { height = 170, label = "" } = {}) {
  const W = 900, H = height, pad = { l: 44, r: 8, t: 10, b: 22 };
  const max = Math.max(1, ...wins.map((w) => w[key] || 0));
  const bw = (W - pad.l - pad.r) / Math.max(wins.length, 1);
  const y = (v) => H - pad.b - (v / max) * (H - pad.t - pad.b);
  const svg = s("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label });
  wins.forEach((w, i) => { if (w.coverage !== "ok") svg.append(s("rect", { class: `shade-${w.coverage}`, x: pad.l + i * bw, y: pad.t, width: Math.max(bw, 1), height: H - pad.t - pad.b })); });
  for (let g = 0; g <= 4; g++) {
    const v = (max * g) / 4;
    svg.append(s("line", { class: "gridline", x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v) }), s("text", { x: pad.l - 6, y: y(v) + 4, "text-anchor": "end" }, fmt(Math.round(v))));
  }
  wins.forEach((w, i) => {
    const v = w[key] || 0;
    if (v > 0) svg.append(s("rect", { class: "bar", x: pad.l + i * bw + 0.15 * bw, y: y(v), width: Math.max(bw * 0.7, 1), height: H - pad.b - y(v) }, s("title", {}, `${hm(w.bucket_start)}: ${fmt(v)}`)));
  });
  const step = Math.max(1, Math.ceil(wins.length / 8));
  wins.forEach((w, i) => { if (i % step === 0) svg.append(s("text", { x: pad.l + i * bw, y: H - 6 }, hm(w.bucket_start))); });
  return svg;
}
function hbars(obj) {
  const entries = Object.entries(obj || {}).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...entries.map((e) => e[1]));
  return h("div", {}, entries.length ? entries.map(([k, v]) => h("div", { class: "hbar" }, h("span", {}, k.replaceAll("_", " ")), h("div", { class: "track" }, h("div", { class: "fill", style: `width:${(100 * v) / max}%` })), h("span", { class: "mono" }, v))) : h("div", { class: "empty" }, "None"));
}

// ------------------------------------------------------------------ views
VIEWS.overview = async (main) => {
  const ov = await api("/v1/overview");
  const cov = ov.coverage_minutes || {};
  const totalMin = Object.values(cov).reduce((a, b) => a + b, 0) || 1;
  page(main, "Overview", ov.range ? `Data from ${t(ov.range.from)} to ${t(ov.range.to)}. Snapshot ${ov.snapshot_version}.` : "No data yet. Run `netsentinel demo` or import logs.",
    h("div", { class: "kpis" },
      kpi("Events stored", fmt(ov.events_total)), kpi("Connections", fmt(ov.connections)),
      kpi("Open detections", fmt(ov.detections.open), `${fmt(ov.detections.total)} total`),
      kpi("Open investigations", fmt(ov.investigations.open)),
      kpi("Minutes with full coverage", `${Math.round((100 * (cov.ok || 0)) / totalMin)}%`, `${cov.degraded || 0} degraded · ${cov.no_data || 0} no data`)),
    h("div", { class: "grid" },
      card("Connections per minute", h("p", { class: "small muted" }, "Shaded minutes are degraded or have no data. A gap is not zero traffic."), barChart(ov.windows, "conns", { label: "Connections per minute" }), coverageStrip(ov.windows)),
      h("div", { class: "grid cols-3" },
        card("Detections by family", hbars(ov.detections.by_kind)),
        card("By severity", hbars(ov.detections.by_severity)),
        card("Detector status", table([["Family", (r) => r[0].replaceAll("_", " ")], ["Status", (r) => r[1].status], ["Note", (r) => r[1].drift ? `drift ${r[1].drift}` : (r[1].reason || "")]], Object.entries(ov.detector_status || {})))),
      card("Events by source", hbars(ov.events_by_source))));
};

VIEWS.traffic = async (main) => {
  const form = h("form", { class: "toolbar" },
    h("label", {}, "Source", h("select", { name: "kind" }, ["", "zeek.conn", "zeek.dns", "zeek.ssl", "zeek.capture_loss", "suricata.eve"].map((k) => h("option", { value: k }, k || "any")))),
    h("label", {}, "IP address", h("input", { name: "ip", placeholder: "192.0.2.41", maxlength: 45 })),
    h("label", {}, "App protocol", h("input", { name: "app_proto", placeholder: "dns, ssl…", maxlength: 16 })),
    h("button", { type: "submit", class: "primary" }, "Search"));
  const results = h("div");
  const detail = card("Event", h("p", { class: "muted" }, "Pick a row to see its normalized fields and provenance."));
  let cursor = null;
  async function load(append) {
    const q = new URLSearchParams();
    for (const [k, v] of new FormData(form)) if (v) q.set(k, v);
    q.set("limit", "100"); if (append && cursor) q.set("cursor", cursor);
    const out = await guard(() => api(`/v1/events?${q}`));
    cursor = out.next_cursor;
    const rows = append ? [...(load.rows || []), ...out.items] : out.items;
    load.rows = rows;
    results.replaceChildren(table([
      ["Time", (r) => t(r.observed_at)], ["Source", (r) => r.source_kind], ["From", (r) => `${r.src_ip || "-"}${r.src_port ? `:${r.src_port}` : ""}`],
      ["To", (r) => `${r.dst_ip || "-"}${r.dst_port ? `:${r.dst_port}` : ""}`], ["Proto", (r) => [r.transport, r.app_proto].filter(Boolean).join("/")]],
      rows, (r) => detail.replaceChildren(h("h2", {}, `${r.source_kind} at ${t(r.observed_at)}`), h("pre", { class: "json" }, JSON.stringify(r, null, 2)))),
    cursor ? h("button", { onclick: () => load(true) }, "Load more") : h("p", { class: "small muted" }, `${rows.length} shown, end of results.`));
  }
  form.addEventListener("submit", (e) => { e.preventDefault(); load(false); });
  page(main, "Traffic", "Normalized Zeek and Suricata records. Payloads, secrets and certificates are never stored.", form, h("div", { class: "split" }, card(null, results), detail));
  await load(false);
};

VIEWS.detections = async (main, selected) => {
  const kinds = ["", "signature", "beacon_periodicity", "dns_tunnel", "nxdomain_burst", "tls_legacy", "upload_volume", "baseline_anomaly", "ml_anomaly"];
  const form = h("form", { class: "toolbar" },
    h("label", {}, "Status", h("select", { name: "status" }, ["", "open", "confirmed_concern", "benign", "inconclusive", "deferred"].map((k) => h("option", { value: k }, k || "any")))),
    h("label", {}, "Family", h("select", { name: "kind" }, kinds.map((k) => h("option", { value: k }, k || "any")))),
    h("label", {}, "IP", h("input", { name: "ip", maxlength: 45 })), h("label", {}, "Title contains", h("input", { name: "q", maxlength: 64 })),
    h("button", { type: "submit", class: "primary" }, "Filter"));
  const list = h("div"); const detail = h("div");
  async function load() {
    const q = new URLSearchParams(); for (const [k, v] of new FormData(form)) if (v) q.set(k, v);
    const out = await api(`/v1/detections?${q}`);
    list.replaceChildren(table([
      ["First seen", (r) => t(r.first_seen)], ["Family", (r) => r.kind.replaceAll("_", " ")], ["Severity", (r) => badge(r.severity, `sev-${r.severity}`)],
      ["Title", (r) => r.title], ["Status", (r) => badge(r.status.replaceAll("_", " "), `st-${r.status}`)]], out.items,
      (r) => { location.hash = `#/detections/${r.id}`; }, (r) => r.id === selected), h("p", { class: "small muted" }, `${out.items.length} detection(s)`));
  }
  form.addEventListener("submit", (e) => { e.preventDefault(); load(); });
  page(main, "Detections", "Every detection keeps its evidence, coverage and policy version. A score means rare, not malicious.", form, h("div", { class: "split" }, card(null, list), detail));
  await load();
  if (selected) await showDetection(detail, selected, load);
  else detail.replaceChildren(card("Detection", h("p", { class: "muted" }, "Pick a detection to see its facts, evidence graph and review history.")));
};

async function showDetection(box, id, reload) {
  const [d, graph, invs] = await Promise.all([api(`/v1/detections/${id}`), api(`/v1/detections/${id}/graph`), api("/v1/investigations")]);
  const review = h("form", { class: "grid" },
    h("label", {}, "Disposition", h("select", { name: "disposition" }, ["confirmed_concern", "benign", "inconclusive", "deferred"].map((k) => h("option", { value: k }, k.replaceAll("_", " "))))),
    h("label", {}, "Reason", h("textarea", { name: "reason", maxlength: 500, required: true, placeholder: "What did you check?" })),
    h("button", { type: "submit", class: "primary" }, "Save review"));
  review.addEventListener("submit", async (e) => {
    e.preventDefault(); const f = new FormData(review);
    try {
      await api(`/v1/detections/${id}/reviews`, { method: "POST", body: { expected_version: d.review_version, disposition: f.get("disposition"), reason: f.get("reason") } });
      toast("Review saved"); await reload(); await showDetection(box, id, reload);
    } catch (err) { toast(err.status === 409 ? "Someone reviewed this since you opened it; reloaded." : err.message); if (err.status === 409) await showDetection(box, id, reload); }
  });
  const open = invs.items.filter((i) => i.status === "open");
  const addInv = h("form", { class: "row" },
    h("select", { name: "inv" }, open.map((i) => h("option", { value: i.id }, i.title)), h("option", { value: "__new" }, "New investigation…")),
    h("button", { type: "submit" }, "Add to investigation"));
  addInv.addEventListener("submit", async (e) => {
    e.preventDefault(); const v = new FormData(addInv).get("inv");
    await guard(async () => {
      if (v === "__new") {
        const title = prompt("Investigation title", `Review ${d.src_ip || "detection"}`);
        if (!title) return;
        const inv = await api("/v1/investigations", { method: "POST", body: { title, detection_ids: [id] } });
        location.hash = `#/investigations/${inv.id}`;
      } else { await api(`/v1/investigations/${v}/detections`, { method: "POST", body: { detection_id: id } }); toast("Added"); }
    });
  });
  box.replaceChildren(card(d.title,
    h("div", { class: "row" }, badge(d.kind.replaceAll("_", " ")), badge(d.severity, `sev-${d.severity}`), badge(d.status.replaceAll("_", " "), `st-${d.status}`), badge(`evidence ${d.evidence_state}`), badge(`rev ${d.revision}`), badge(`coverage ${(d.coverage || []).join(", ")}`)),
    h("p", { class: "small muted" }, `${t(d.first_seen)} → ${t(d.last_seen)} · ${d.policy_version}`),
    h("div", { class: "row" }, d.src_ip ? h("a", { href: `#/assets/${d.src_ip}` }, `Source ${d.src_ip}`) : null, d.dst_ip ? h("a", { href: `#/assets/${d.dst_ip}` }, `Destination ${d.dst_ip}`) : null),
    h("h3", {}, "Facts"), facts(d.facts),
    h("h3", {}, "Evidence graph"), evidenceGraph(graph),
    h("h3", {}, `Evidence (${d.evidence.length})`),
    table([["Role", (r) => r.role], ["Link", (r) => `${r.method} · ${r.confidence}`], ["Event", (r) => r.event ? `${r.event.source_kind} ${t(r.event.observed_at)}` : "purged"]], d.evidence.slice(0, 50)),
    h("h3", {}, "History"), h("ul", { class: "timeline" }, (d.history || []).map((x) => h("li", {}, `revision ${x.revision} · ${t(x.recorded_at)} · evidence ${String(x.evidence_digest || "").slice(0, 19)}`)), (d.reviews || []).map((r) => h("li", { class: "note" }, `${r.disposition.replaceAll("_", " ")} by ${r.actor} · ${t(r.reviewed_at)}: ${r.reason}`))),
    roleAtLeast("operator") ? [h("h3", {}, "Review"), review, h("h3", {}, "Investigation"), addInv] : h("p", { class: "small muted" }, "Viewers cannot review.")));
}

function evidenceGraph(g) {
  const W = 520, H = 300, cx = W / 2, cy = H / 2;
  const svg = s("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Evidence graph" });
  const addrs = g.nodes.filter((n) => n.type === "address");
  const events = g.nodes.filter((n) => n.type === "event").slice(0, 36);
  const pos = { [g.detection_id]: [cx, cy] };
  addrs.forEach((n, i) => { const a = (2 * Math.PI * i) / Math.max(addrs.length, 1) - Math.PI / 2; pos[n.id] = [cx + 210 * Math.cos(a) * 0.95, cy + 120 * Math.sin(a)]; });
  events.forEach((n, i) => { const a = (2 * Math.PI * i) / Math.max(events.length, 1); pos[n.id] = [cx + 110 * Math.cos(a), cy + 70 * Math.sin(a)]; });
  for (const e of g.edges) if (pos[e.from] && pos[e.to]) svg.append(s("line", { class: "graph-edge", x1: pos[e.from][0], y1: pos[e.from][1], x2: pos[e.to][0], y2: pos[e.to][1] }, s("title", {}, e.label)));
  events.forEach((n) => svg.append(s("circle", { class: "graph-node-event", cx: pos[n.id][0], cy: pos[n.id][1], r: 4 }, s("title", {}, `${n.label} · ${n.role} · ${n.confidence}`))));
  addrs.forEach((n) => {
    const [x, y] = pos[n.id];
    svg.append(s("circle", { class: n.zone === "external" ? "graph-node-external" : "graph-node-address", cx: x, cy: y, r: 9 }, s("title", {}, n.label)), s("text", { x, y: y + 22, "text-anchor": "middle" }, n.label));
  });
  svg.append(s("circle", { class: "graph-node-detection", cx, cy, r: 14 }, s("title", {}, "Detection")));
  return h("div", {}, svg, h("p", { class: "small muted" }, `Centre: detection · blue: lab address · red: external · grey: evidence events${g.truncated ? " (first 60 shown)" : ""}.`));
}

VIEWS.investigations = async (main, selected) => {
  const list = await api("/v1/investigations");
  const detail = h("div");
  const create = h("form", { class: "row" }, h("input", { name: "title", placeholder: "New investigation title", maxlength: 120, required: true }), h("button", { type: "submit", class: "primary" }, "Create"));
  create.addEventListener("submit", async (e) => {
    e.preventDefault();
    const inv = await guard(() => api("/v1/investigations", { method: "POST", body: { title: new FormData(create).get("title") } }));
    location.hash = `#/investigations/${inv.id}`;
  });
  page(main, "Investigations", "Group detections, keep notes and close the case. Changes use version checks so two analysts cannot overwrite each other.",
    roleAtLeast("operator") ? create : null,
    h("div", { class: "split", style: "margin-top:12px" }, card(null, table([["Title", (r) => r.title], ["Status", (r) => badge(r.status, r.status === "open" ? "st-open" : "st-benign")], ["Detections", (r) => r.detections], ["Notes", (r) => r.notes], ["Updated", (r) => t(r.updated_at)]], list.items, (r) => { location.hash = `#/investigations/${r.id}`; }, (r) => r.id === selected)), detail));
  if (!selected) { detail.replaceChildren(card("Investigation", h("p", { class: "muted" }, "Pick or create an investigation."))); return; }
  const inv = await api(`/v1/investigations/${selected}`);
  const note = h("form", { class: "grid" }, h("textarea", { name: "body", maxlength: 2000, required: true, placeholder: "Add a note" }), h("button", { type: "submit" }, "Add note"));
  note.addEventListener("submit", async (e) => { e.preventDefault(); await guard(() => api(`/v1/investigations/${selected}/notes`, { method: "POST", body: { body: new FormData(note).get("body") } })); route(); });
  const toggle = h("button", { class: inv.status === "open" ? "danger" : "", onclick: async () => {
    try { await api(`/v1/investigations/${selected}/status`, { method: "POST", body: { status: inv.status === "open" ? "closed" : "open", expected_version: inv.version } }); route(); }
    catch (err) { toast(err.status === 409 ? "The investigation changed since you loaded it; reloaded." : err.message); route(); }
  } }, inv.status === "open" ? "Close investigation" : "Reopen");
  detail.replaceChildren(card(inv.title,
    h("div", { class: "row" }, badge(inv.status), badge(`version ${inv.version}`), h("span", { class: "small muted" }, `by ${inv.created_by} · ${t(inv.created_at)}`)),
    h("h3", {}, "Assets"), h("div", { class: "row" }, inv.assets.map((a) => h("a", { href: `#/assets/${a}` }, a))),
    h("h3", {}, "Timeline"), h("ul", { class: "timeline" }, inv.timeline.map((x) => h("li", { class: x.kind }, h("span", { class: "small muted" }, `${t(x.at)} · `), x.kind === "detection" ? h("a", { href: `#/detections/${x.ref}` }, x.text) : x.text))),
    roleAtLeast("operator") ? [h("h3", {}, "Note"), note, h("div", { class: "row", style: "margin-top:10px" }, toggle)] : null));
};

VIEWS.assets = async (main, selected) => {
  const out = await api("/v1/assets");
  const detail = h("div");
  page(main, "Assets", "Addresses seen in this interval. An address is evidence, not a permanent device identity.",
    h("div", { class: "split" }, card(null, table([["Address", (r) => r.address], ["Zone", (r) => r.zone], ["Out", (r) => fmt(r.as_originator)], ["In", (r) => fmt(r.as_responder)], ["Peers", (r) => r.peers], ["Alerts", (r) => r.alerts_as_source]], out.items, (r) => { location.hash = `#/assets/${r.address}`; }, (r) => r.address === selected)), detail));
  if (!selected) { detail.replaceChildren(card("Asset", h("p", { class: "muted" }, "Pick an address to see its activity, peers and detections."))); return; }
  const a = await api(`/v1/assets/${encodeURIComponent(selected)}`);
  detail.replaceChildren(card(a.address,
    h("div", { class: "row" }, badge(a.zone), badge(`${a.peers} peers`), h("span", { class: "small muted" }, `${t(a.first_seen)} → ${t(a.last_seen)}`)),
    h("h3", {}, "Connections per minute (feature windows)"), a.activity.length ? barChart(a.activity, "conns", { height: 130, label: "Activity" }) : h("p", { class: "muted small" }, "No feature windows for this address."),
    h("h3", {}, "Top peers"), table([["Peer", (r) => r.address], ["Connections", (r) => fmt(r.connections)]], a.top_peers, (r) => { location.hash = `#/assets/${r.address}`; }),
    h("h3", {}, "Services offered"), h("p", {}, a.services_offered.join(", ") || "none seen"),
    h("h3", {}, "Names looked up"), h("p", { class: "small" }, a.names_looked_up.join(", ") || "none (or names withheld)"),
    h("h3", {}, `Detections (${a.detections.length})`), table([["Family", (r) => r.kind.replaceAll("_", " ")], ["Title", (r) => r.title]], a.detections, (r) => { location.hash = `#/detections/${r.id}`; })));
};

VIEWS.topology = async (main) => {
  const topo = await api("/v1/topology");
  const W = 900, H = 560, cx = W / 2, cy = H / 2;
  const internal = topo.nodes.filter((n) => n.zone !== "external"), external = topo.nodes.filter((n) => n.zone === "external");
  const pos = {};
  internal.forEach((n, i) => { const a = (2 * Math.PI * i) / Math.max(internal.length, 1); pos[n.address] = [cx + 150 * Math.cos(a), cy + 150 * Math.sin(a)]; });
  external.forEach((n, i) => { const a = (2 * Math.PI * i) / Math.max(external.length, 1) + 0.1; pos[n.address] = [cx + 400 * Math.cos(a), cy + 245 * Math.sin(a)]; });
  const maxC = Math.max(1, ...topo.edges.map((e) => e.observed_count));
  const svg = s("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Observed topology" });
  for (const e of topo.edges) if (pos[e.src] && pos[e.dst]) svg.append(s("line", { class: "topo-edge", x1: pos[e.src][0], y1: pos[e.src][1], x2: pos[e.dst][0], y2: pos[e.dst][1], "stroke-width": 0.6 + 3 * Math.sqrt(e.observed_count / maxC) }, s("title", {}, `${e.src} → ${e.dst}: ${e.observed_count} conns, ports ${e.dst_ports.join(",")}`)));
  for (const n of topo.nodes) {
    const [x, y] = pos[n.address]; const link = s("a", { href: `#/assets/${n.address}` });
    link.append(s("circle", { class: n.zone === "external" ? "graph-node-external" : "graph-node-address", cx: x, cy: y, r: 4 + Math.min(10, Math.sqrt(n.degree || 1) * 1.6) }, s("title", {}, `${n.address} (${n.degree} peers)`)), s("text", { x, y: y - 12, "text-anchor": "middle" }, n.address));
    svg.append(link);
  }
  const cov = topo.coverage_minutes || {};
  page(main, "Topology", topo.note || "", card(null, svg, h("p", { class: "small muted" }, `Inner ring: lab addresses · outer ring: external. Line width follows connection count. Coverage: ${cov.ok || 0} ok, ${cov.degraded || 0} degraded, ${cov.no_data || 0} no-data minutes${topo.truncated ? ". Busiest edges only." : "."}`)));
};

VIEWS.sensors = async (main) => {
  const [sensors, scopes] = await Promise.all([api("/v1/sensors"), api("/v1/scopes")]);
  const out = h("div");
  const reg = h("form", { class: "toolbar" }, h("label", {}, "Sensor name", h("input", { name: "name", required: true, maxlength: 64, placeholder: "collector-02" })),
    h("label", {}, "Scope", h("select", { name: "scope_id" }, scopes.items.map((sc) => h("option", { value: sc.id }, `${sc.observation_domain} (${sc.mode})`)))), h("button", { type: "submit", class: "primary" }, "Register"));
  reg.addEventListener("submit", async (e) => {
    e.preventDefault(); const f = new FormData(reg);
    const r = await guard(() => api("/v1/sensors", { method: "POST", body: { name: f.get("name"), scope_id: f.get("scope_id") } }));
    out.replaceChildren(card("Enrollment code (shown once, valid 15 minutes)", h("div", { class: "secret" }, r.enrollment_code), h("p", { class: "small muted" }, "On the collector host: "), h("pre", { class: "json" }, `netsentinel collect --dir /var/log/zeek --server ${location.origin} --enroll ${r.enrollment_code}`)));
    VIEWS.sensors.refresh();
  });
  const scope = h("form", { class: "toolbar" }, h("label", {}, "Observation domain", h("input", { name: "observation_domain", required: true, maxlength: 64, placeholder: "lab-segment-b" })),
    h("label", {}, "Mode", h("select", { name: "mode" }, ["offline_import", "synthetic", "live"].map((m) => h("option", { value: m }, m)))),
    h("label", {}, "Interfaces (live only)", h("input", { name: "ifaces", placeholder: "eth1", maxlength: 64 })),
    h("label", {}, "Owner attestation", h("input", { name: "owner_attestation", required: true, minlength: 10, maxlength: 300, placeholder: "I own or am authorized to monitor this network." })),
    h("button", { type: "submit" }, "Add scope"));
  scope.addEventListener("submit", async (e) => {
    e.preventDefault(); const f = new FormData(scope);
    await guard(() => api("/v1/scopes", { method: "POST", body: { observation_domain: f.get("observation_domain"), mode: f.get("mode"), owner_attestation: f.get("owner_attestation"), allowed_interfaces: (f.get("ifaces") || "").split(",").map((x) => x.trim()).filter(Boolean) } }));
    toast("Scope added"); route();
  });
  const sensorTable = (items) => table([["Name", (r) => r.name], ["Kind", (r) => r.kind], ["Health", (r) => badge(r.health.replaceAll("_", " "), `h-${r.health}`)], ["Scope", (r) => `${r.observation_domain} (${r.mode})`],
    ["Events", (r) => fmt(r.events)], ["Batches", (r) => fmt(r.batches)], ["Last seen", (r) => t(r.heartbeat_at || r.last_seen)], ["Spool", (r) => r.heartbeat ? `${fmt(r.heartbeat.spool_depth)} / ${fmt(r.heartbeat.spool_capacity)}` : "-"],
    ["", (r) => roleAtLeast("admin") && r.enabled ? h("button", { class: "danger", onclick: async (ev) => { ev.stopPropagation(); if (confirm(`Revoke ${r.name}? Its token stops working at once.`)) { await guard(() => api(`/v1/sensors/${r.id}/revoke`, { method: "POST" })); route(); } } }, "Revoke") : ""]], items);
  const sensorBox = h("div", {}, sensorTable(sensors.items));
  VIEWS.sensors.refresh = async () => sensorBox.replaceChildren(sensorTable((await api("/v1/sensors")).items));
  page(main, "Sensors & scopes", "Live capture is allowed only by a live scope that names the interface. Synthetic and offline-import scopes never allow it.",
    card("Sensors", sensorBox), roleAtLeast("admin") ? card("Register a collector", reg, out) : null,
    card("Scopes", table([["Domain", (r) => r.observation_domain], ["Mode", (r) => r.mode], ["Capture allowed", (r) => (r.capture_allowed ? `yes: ${r.allowed_interfaces.join(", ")}` : "no")], ["Valid until", (r) => t(r.valid_until)], ["Attestation", (r) => r.owner_attestation]], scopes.items), roleAtLeast("admin") ? scope : null));
};

VIEWS.models = async (main, selected) => {
  const out = await api("/v1/models");
  const id = selected || out.active || out.items.at(-1)?.id;
  const box = h("div");
  const train = h("button", { class: "primary", onclick: async () => { train.disabled = true; try { const m = await guard(() => api("/v1/models/train", { method: "POST" })); location.hash = `#/models/${m.id}`; } finally { train.disabled = false; } } }, "Train candidate");
  const rollback = h("button", { onclick: async () => { await guard(() => api("/v1/models/rollback", { method: "POST" })); toast("Rolled back"); route(); } }, "Roll back");
  page(main, "Models", "Isolation Forest over per-minute feature windows. Candidates never score until an admin promotes them after reading the held-out report.",
    roleAtLeast("admin") ? h("div", { class: "row", style: "margin-bottom:12px" }, train, rollback) : null,
    h("div", { class: "split" }, card(null, table([["Model", (r) => r.id.slice(0, 8)], ["Status", (r) => badge(r.status, `m-${r.status}`)], ["Created", (r) => t(r.created_at)], ["Held-out alert rate", (r) => r.report.test_alert_rate]], out.items, (r) => { location.hash = `#/models/${r.id}`; }, (r) => r.id === id)), box));
  if (!id) { box.replaceChildren(card("Model", h("p", { class: "muted" }, "No model yet. Train one once 200+ clean feature windows exist."))); return; }
  const m = await api(`/v1/models/${id}`);
  const rep = m.report;
  const psi = Object.fromEntries(Object.entries(m.drift?.psi || {}).map(([k, v]) => [k, Math.round(v * 1000)]));
  box.replaceChildren(card(`Model ${m.id.slice(0, 8)}`,
    h("div", { class: "row" }, badge(m.status, `m-${m.status}`), badge(m.kind), badge(`features ${m.feature_version}`), m.status_reason ? h("span", { class: "error" }, m.status_reason) : null),
    h("h3", {}, "Held-out report"), facts({ train_windows: rep.split.train_windows, validation_windows: rep.split.validation_windows, test_windows: rep.split.test_windows, train_until: t(rep.split.train_end), threshold: `${rep.threshold.value} (${rep.threshold.rule})`, validation_alert_rate: rep.validation_alert_rate, held_out_alert_rate: rep.test_alert_rate, test_score_quantiles: rep.test_score_quantiles, trees: rep.runtime.n_trees, seed: rep.runtime.seed, artifact: m.artifact_sha256 }),
    h("p", { class: "small muted" }, rep.limitations),
    h("h3", {}, `Input drift: ${m.drift?.status || "n/a"}`), h("p", { class: "small muted" }, `${m.drift?.rule || ""} (bars are PSI × 1000)`), hbars(psi),
    roleAtLeast("admin") ? h("div", { class: "row", style: "margin-top:12px" },
      m.status === "candidate" ? h("button", { class: "primary", onclick: async () => { await guard(() => api(`/v1/models/${m.id}/promote`, { method: "POST" })); toast("Promoted and rescored"); route(); } }, "Promote") : null,
      m.status === "active" || m.status === "candidate" ? h("button", { class: "danger", onclick: async () => { await guard(() => api(`/v1/models/${m.id}/disable`, { method: "POST", body: { reason: "disabled from the console" } })); route(); } }, "Disable") : null) : null));
};

VIEWS.admin = async (main) => {
  if (!roleAtLeast("admin")) { page(main, "Admin", "Admins only.", card(null, h("p", { class: "muted" }, "Your role cannot see this page."))); return; }
  const [st, users, audit, backups, pipe] = await Promise.all([api("/v1/admin/status"), api("/v1/users"), api("/v1/audit?limit=60"), api("/v1/admin/backups"), api("/v1/pipeline")]);
  const retentionOut = h("div");
  const userOut = h("div");
  const newUser = h("form", { class: "toolbar" }, h("label", {}, "Username", h("input", { name: "username", required: true, maxlength: 32, pattern: "[a-z0-9._-]{3,32}" })),
    h("label", {}, "Role", h("select", { name: "role" }, ["viewer", "operator", "admin"].map((r) => h("option", { value: r }, r)))), h("button", { type: "submit" }, "Add user"));
  newUser.addEventListener("submit", async (e) => {
    e.preventDefault(); const f = new FormData(newUser);
    const u = await guard(() => api("/v1/users", { method: "POST", body: { username: f.get("username"), role: f.get("role") } }));
    userOut.replaceChildren(card("Initial password (shown once)", h("div", { class: "secret" }, u.initial_password)));
  });
  const retention = (dry) => async () => {
    const r = await guard(() => api("/v1/admin/retention", { method: "POST", body: { dry_run: dry } }));
    retentionOut.replaceChildren(h("pre", { class: "json" }, JSON.stringify(r, null, 2)));
  };
  page(main, "Admin", `Schema v${st.schema_version} · retention ${st.retention_days} days on the ${st.clock} clock · database ${bytes(st.database_bytes)}`,
    h("div", { class: "kpis" }, Object.entries(st.counts).map(([k, v]) => kpi(k.replaceAll("_", " "), fmt(v))), kpi("quota used", `${(st.quota_used * 100).toFixed(2)}%`)),
    h("div", { class: "grid cols-2" },
      card("Pipeline", facts({ mode: pipe.mode, ...pipe.worker }), h("div", { class: "row" }, h("button", { onclick: async () => { const r = await guard(() => api("/v1/pipeline/run", { method: "POST" })); toast(`Pipeline: ${r.detections.created} new, ${r.detections.updated} updated`); } }, "Run pipeline now"), h("a", { href: "/metrics", target: "_blank", rel: "noopener" }, "Prometheus metrics"))),
      card("Backups", table([["File", (r) => r.file], ["Size", (r) => bytes(r.manifest?.bytes)], ["Verified", (r) => (r.ok ? "ok" : r.problems.join("; "))]], backups.items),
        h("button", { onclick: async () => { await guard(() => api("/v1/admin/backups", { method: "POST" })); toast("Backup written and verified"); route(); } }, "Back up now")),
      card("Retention", h("p", { class: "small muted" }, "Removes events older than the retention window. Detections stay, marked as partially or fully purged."), h("div", { class: "row" }, h("button", { onclick: retention(true) }, "Dry run"), h("button", { class: "danger", onclick: () => confirm("Purge old events now?") && retention(false)() }, "Apply")), retentionOut),
      card("Users", table([["User", (r) => r.username], ["Role", (r) => r.role], ["Sessions", (r) => r.active_sessions], ["Created", (r) => t(r.created_at)]], users.items), newUser, userOut)),
    card("Audit log (newest first)", table([["When", (r) => t(r.at)], ["Actor", (r) => r.actor], ["Action", (r) => r.action], ["Target", (r) => h("span", { class: "mono" }, r.target)]], audit.items)));
};

// ------------------------------------------------------------------ boot
function applyTheme(theme) { document.documentElement.dataset.theme = theme; localStorage.setItem("ns-theme", theme); }
document.addEventListener("DOMContentLoaded", () => {
  applyTheme(localStorage.getItem("ns-theme") || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
  $("#theme").addEventListener("click", () => applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
  $("#login-form").addEventListener("submit", signIn);
  $("#signout").addEventListener("click", signOut);
  window.addEventListener("hashchange", route);
  loadAuth();
  start();
});
