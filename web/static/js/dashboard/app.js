/* ReconAI dashboard shell: routing (#/<scanId>/<view>), sidebar, header, jobs, map wiring. */
import { api, apiSend, closeDrawer, esc, fmtDate, forget, isDrawerOpen, openDrawer, parseMaybe, plural, scanDepth, scoreColor, sevBadge, stateBadge, timeAgo, toast, kv } from "./core.js";
import { buildMapData, createAttackMap, TYPE_STYLE } from "./map3d.js";
import * as views from "./views.js";

const VIEWS = {
  overview: views.overview, map: null, findings: views.findingsView, assets: views.assetsView, paths: views.pathsView,
  fixes: views.fixesView, ai: views.aiView, changes: views.changesView, report: views.reportView,
};
const el = {
  list: document.getElementById("scan-list"), filter: document.getElementById("scan-filter"), header: document.getElementById("scan-header"),
  tabs: document.getElementById("tabs"), view: document.getElementById("view"), jobs: document.getElementById("job-panel"),
};
const state = { scans: [], scanId: null, view: "overview", ctx: null, map: null, mini: null, cleanup: null, pendingMap: null, loadToken: 0 };

/* ---------- theme ---------- */
const savedTheme = localStorage.getItem("reconai-theme");
if (savedTheme) document.documentElement.dataset.theme = savedTheme;
document.getElementById("theme-toggle").onclick = () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("reconai-theme", next);
};

/* ---------- sidebar ---------- */
async function loadScans(fresh = false) {
  try {
    state.scans = await api("/api/scans?limit=100", { fresh });
  } catch (e) {
    el.list.innerHTML = `<p class="error pad">${esc(e.message)}</p>`;
    return;
  }
  drawScanList();
}
function drawScanList() {
  const q = el.filter.value.trim().toLowerCase();
  const rows = state.scans.filter((s) => !q || s.domain.toLowerCase().includes(q) || String(s.id) === q);
  el.list.innerHTML = rows.map((s) => {
    const score = s.security_score;
    return `<button class="scan-item" data-id="${s.id}" aria-current="${s.id === state.scanId}">
      <span class="domain">${esc(s.domain)}</span><span class="score" style="color:${scoreColor(score)}" title="Security score">${score == null ? "" : Math.round(score)}</span>
      <span class="meta"><span>#${s.id}</span><span>${esc(timeAgo(s.finished_at || s.started_at))}</span>${s.critical_count ? `<span style="color:var(--critical)">${s.critical_count} critical</span>` : `<span>${plural(s.finding_count || 0, "finding")}</span>`}</span>
    </button>`;
  }).join("") || `<p class="muted pad">${state.scans.length ? "No scan matches." : "No assessments yet. Start your first scan."}</p>`;
}
el.filter.oninput = drawScanList;
el.list.onclick = (e) => { const b = e.target.closest("[data-id]"); if (b) navigate(Number(b.dataset.id), state.view); };

/* ---------- routing ---------- */
function parseHash() {
  const [, id, view] = location.hash.match(/^#\/(\d+)(?:\/(\w+))?/) || [];
  return { id: id ? Number(id) : null, view: VIEWS[view] !== undefined ? view : "overview" };
}
function navigate(id, view = "overview") { location.hash = `#/${id}/${view}`; }
window.addEventListener("hashchange", route);
async function route() {
  const { id, view } = parseHash();
  if (!id) { if (state.scans[0]) navigate(state.scans[0].id); else showWelcome(); return; }
  if (id !== state.scanId) await loadScan(id);
  if (state.ctx) showView(view);
}
function showWelcome() {
  el.header.innerHTML = `<div class="scan-title"><h1>Welcome to ReconAI</h1></div><div class="scan-sub">Map what a company exposes to the internet, then see what to fix first.</div>`;
  el.tabs.hidden = true;
  el.view.innerHTML = `<div class="empty"><h3>No assessments yet</h3><p>Start a scan of a domain you are allowed to test.</p><button class="btn btn-primary" onclick="document.getElementById('new-scan').click()">+ New scan</button></div>`;
}

/* ---------- loading a scan ---------- */
async function loadScan(id) {
  const token = ++state.loadToken;
  teardownView();
  closeDrawer();
  state.scanId = id;
  state.ctx = null;
  drawScanList();
  el.tabs.hidden = false;
  el.header.innerHTML = `<div class="skeleton" style="width:260px;height:22px"></div><div class="skeleton" style="width:420px"></div>`;
  el.view.innerHTML = `<div class="skeleton" style="width:40%"></div><div class="skeleton"></div><div class="skeleton" style="width:70%"></div>`;
  try {
    const [scan, graph, summary, remediation] = await Promise.all([
      api(`/api/scan/${id}`), api(`/api/scan/${id}/graph`).catch(() => null),
      api(`/api/scan/${id}/summary`).catch(() => null), api(`/api/scan/${id}/remediation`).catch(() => null),
    ]);
    if (token !== state.loadToken) return;
    // Some columns are stored as JSON text; decode them once for every view.
    for (const key of ["health", "timings", "completeness"]) scan[key] = parseMaybe(scan[key]) || {};
    if (typeof scan.health !== "object") scan.health = {};
    for (const a of scan.assets || []) { const ips = parseMaybe(a.ip_addresses); a.ip_addresses = Array.isArray(ips) ? ips : ips ? [String(ips)] : []; }
    const mapData = buildMapData(graph, scan);
    state.ctx = { scan, graph, summary, remediation, mapData, ui: {}, go: (v) => navigate(id, v), showOnMap, mountMini };
    drawHeader();
    el.tabs.querySelector('[data-count="findings"]').textContent = (scan.findings || []).length || "";
    el.tabs.querySelector('[data-count="paths"]').textContent = mapData.paths.length || "";
  } catch (e) {
    if (token !== state.loadToken) return;
    el.header.innerHTML = `<div class="scan-title"><h1>Assessment #${id}</h1></div>`;
    el.view.innerHTML = `<div class="notice bad">Could not load this assessment: ${esc(e.message)}</div>`;
  }
}
function drawHeader() {
  const { scan, summary } = state.ctx;
  const status = String(scan.status || "unknown").toUpperCase();
  const tone = status === "COMPLETED" ? "ok" : status === "PARTIAL" ? "warn" : status === "FAILED" ? "bad" : "neutral";
  const score = summary?.security_score ?? scan.security_score;
  const counts = { critical: scan.critical_count || 0, high: scan.high_count || 0 };
  const synthetic = (scan.errors || []).some((e) => /SYNTHETIC/i.test(e)) || /SYNTHETIC/i.test(scan.notes || "") || /SYNTHETIC/i.test(scan.authorization || "")
    || (scan.findings || []).some((f) => /^SYNTHETIC DEMO DATA/.test(f.description || "")) || /\.example$/i.test(scan.domain || "");
  el.header.innerHTML = `
    <div class="scan-title"><button class="icon-btn menu-btn" data-menu aria-label="Show assessments">☰</button><h1>${esc(scan.domain)}</h1>${stateBadge(status.toLowerCase(), tone)}${synthetic ? stateBadge("synthetic demo data", "warn") : ""}
      <span class="muted small">#${scan.id} · ${fmtDate(scan.finished_at || scan.started_at)}</span></div>
    <div class="scan-sub">
      <span>Security score <b style="color:${scoreColor(score)}">${score == null ? "—" : Math.round(score)}</b>/100</span><span class="sep">|</span>
      <span><b>${(scan.findings || []).length}</b> findings${counts.critical ? ` · <b style="color:var(--critical)">${counts.critical}</b> critical` : ""}${counts.high ? ` · <b style="color:var(--high)">${counts.high}</b> high` : ""}</span><span class="sep">|</span>
      <span><b>${(scan.assets || []).length}</b> hosts</span><span class="sep">|</span>
      <span><b>${(scan.services || []).filter((s) => s.state === "open").length}</b> open ports</span>
      ${scanDepth(scan) ? `<span class="sep">|</span><span>${esc(scanDepth(scan))} scan</span>` : ""}
    </div>`;
}

/* ---------- views ---------- */
function teardownView() {
  state.cleanup?.(); state.cleanup = null;
  state.map?.destroy(); state.map = null;
  state.mini?.destroy(); state.mini = null;
}
function showView(view) {
  teardownView();
  state.view = view;
  for (const b of el.tabs.querySelectorAll("[data-view]")) b.setAttribute("aria-selected", String(b.dataset.view === view));
  el.view.classList.toggle("is-map", view === "map");
  // The map uses the whole window unless the user switched that off (⤢ Expand on the map toolbar).
  document.body.classList.toggle("map-focus", view === "map" && localStorage.getItem("reconai.mapFocus") !== "0");
  el.view.scrollTop = 0;
  if (view === "map") return mountMap();
  const cleanup = VIEWS[view](state.ctx, el.view);
  if (typeof cleanup === "function") state.cleanup = cleanup;
}
el.tabs.onclick = (e) => { const b = e.target.closest("[data-view]"); if (b && state.scanId) navigate(state.scanId, b.dataset.view); };
el.tabs.onkeydown = (e) => {
  if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
  const tabs = [...el.tabs.querySelectorAll("[data-view]")], i = tabs.findIndex((t) => t.dataset.view === state.view);
  const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
  next.focus(); next.click();
};

/* ---------- map ---------- */
async function mountMap() {
  const { mapData } = state.ctx;
  el.view.innerHTML = `<div class="map-shell" data-map></div>`;
  const host = el.view.querySelector("[data-map]");
  if (mapData.nodes.length < 2) { host.innerHTML = `<div class="map-empty"><div><h3>No graph saved</h3><p>This assessment has nothing to draw yet.</p></div></div>`; return; }
  const scanId = state.scanId;
  try {
    const map = await createAttackMap(host, mapData, { onSelect: nodeDrawer });
    if (state.view !== "map" || state.scanId !== scanId || !host.isConnected) { map.destroy(); return; }
    state.map = map;
    if (state.pendingMap) { applyMapRequest(state.pendingMap); state.pendingMap = null; }
  } catch (e) {
    host.innerHTML = `<div class="map-empty"><div><h3>The 3D map could not start</h3><p>${esc(e.message)}. Your browser may have WebGL turned off.</p></div></div>`;
  }
}
async function mountMini(container) {
  const scanId = state.scanId;
  try {
    const holder = container.appendChild(document.createElement("div"));
    holder.style.cssText = "position:absolute;inset:0";
    const mini = await createAttackMap(holder, state.ctx.mapData, { mini: true, onOpen: () => navigate(scanId, "map") });
    if (state.view !== "overview" || state.scanId !== scanId || !container.isConnected) { mini.destroy(); return; }
    state.mini = mini;
  } catch { container.querySelector(".open-map")?.insertAdjacentHTML("beforebegin", '<div class="map-empty">3D preview unavailable</div>'); }
}
function showOnMap(request) {
  state.pendingMap = request;
  closeDrawer();
  if (state.view === "map" && state.map) { applyMapRequest(request); state.pendingMap = null; }
  else navigate(state.scanId, "map");
}
function applyMapRequest({ findingId, hostname, cve, pathIndex }) {
  if (pathIndex != null) return state.map.showPath(pathIndex);
  const nodes = state.ctx.mapData.nodes;
  const match = (findingId && nodes.find((n) => n.raw?.finding_id === findingId && n.type === "SECURITY_FINDING"))
    || (cve && nodes.find((n) => n.type === "VULNERABILITY" && n.name === cve))
    || (hostname && nodes.find((n) => n.name === hostname && ["SUBDOMAIN", "TARGET", "DOMAIN", "host"].includes(n.type)))
    || (hostname && nodes.find((n) => n.id === hostname));
  if (match) state.map.focusId(match.id, true);
  else toast("That item is not drawn on this map.");
}
function nodeDrawer(node, data) {
  const { scan } = state.ctx;
  const style = TYPE_STYLE[node.type] || TYPE_STYLE.host;
  const host = node.raw?.hostname || (["SUBDOMAIN", "TARGET", "DOMAIN", "host"].includes(node.type) ? node.name : null);
  const related = (scan.findings || []).filter((f) => (node.raw?.finding_id && f.finding_id === node.raw.finding_id) || (node.type === "VULNERABILITY" && f.cve_id === node.name)
    || (host && ["SUBDOMAIN", "TARGET", "DOMAIN", "host"].includes(node.type) && f.hostname === host)
    || (node.type === "SERVICE" && f.hostname === host && Number(f.port) === Number(node.raw?.port)));
  const paths = data.paths.map((p, i) => ({ p, i })).filter(({ p }) => p.nodes.includes(node.id));
  const services = host && ["SUBDOMAIN", "host", "TARGET", "DOMAIN"].includes(node.type) ? (scan.services || []).filter((s) => s.hostname === host && s.state === "open") : [];
  openDrawer(node.name, `
    <div class="ai-meta"><span class="badge state-neutral" style="color:${style.color}">${esc(style.label)}</span>${node.sev ? sevBadge(node.sev) : ""}${node.entry ? stateBadge("public entry point", "warn") : ""}${node.synthetic ? stateBadge("drawing aid", "neutral") : ""}</div>
    ${node.synthetic ? '<p class="muted">The Internet node is a drawing aid. It links to services the scan saw open to the public.</p>' : ""}
    ${kv([["Host", host ? esc(host) : null], ["IP", node.raw?.ip ? `<span class="mono">${esc(node.raw.ip)}</span>` : (node.raw?.ip_addresses || []).length ? `<span class="mono">${esc(node.raw.ip_addresses.join(", "))}</span>` : null],
      ["Port", node.raw?.port ? esc(node.raw.port) : null], ["Confidence", node.raw?.confidence ? esc(node.raw.confidence) : null], ["Connections", esc(node.degree)], ["On attack paths", paths.length ? esc(paths.length) : null]])}
    ${services.length ? `<div class="block"><h4>Open services</h4><div class="tech-list" style="padding:0">${services.map((s) => `<span class="tag mono">${esc(s.port)} ${esc(s.service_name || "")}</span>`).join("")}</div></div>` : ""}
    ${related.length ? `<div class="block"><h4>Findings (${related.length})</h4><div class="list">${related.map((f) => `<div class="list-row" data-f="${esc(f.finding_id)}">${sevBadge(f.severity)}<div class="grow"><div class="title">${esc(views.findingTitle(scan, f))}</div></div></div>`).join("")}</div></div>` : ""}
    ${paths.length ? `<div class="block"><h4>Attack paths through here</h4><div class="list">${paths.map(({ p, i }) => `<div class="list-row" data-p="${i}"><span class="rank">${Math.round(p.risk ?? 0)}</span><div class="grow"><div class="title">${esc(p.objective)}</div><div class="sub">Replay on map</div></div></div>`).join("")}</div></div>` : ""}`);
  const body = document.getElementById("drawer-body");
  body.querySelectorAll("[data-f]").forEach((r) => r.onclick = () => views.findingDrawer(state.ctx, scan.findings.find((f) => f.finding_id === r.dataset.f)));
  body.querySelectorAll("[data-p]").forEach((r) => r.onclick = () => { closeDrawer(); state.map?.showPath(Number(r.dataset.p)); });
}

/* ---------- narrow-screen menu ---------- */
const sidebar = document.querySelector(".sidebar");
el.header.addEventListener("click", (e) => { if (e.target.closest("[data-menu]")) sidebar.classList.toggle("open"); });
el.list.addEventListener("click", () => sidebar.classList.remove("open"));
el.view.addEventListener("click", () => sidebar.classList.remove("open"));

/* ---------- drawer ---------- */
document.querySelector("[data-close-drawer]").onclick = closeDrawer;
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && isDrawerOpen()) closeDrawer();
  if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
    const search = el.view.querySelector('input[type="search"]');
    if (search) { e.preventDefault(); search.focus(); }
  }
});

/* ---------- new scan + jobs ---------- */
const dialog = document.getElementById("scan-dialog"), form = document.getElementById("scan-form");
const newScan = document.getElementById("new-scan");
if (document.body.dataset.role === "viewer") { newScan.disabled = true; newScan.title = "Analyst access is required to start scans"; }
newScan.onclick = () => { document.getElementById("scan-error").textContent = ""; dialog.showModal(); form.domain.focus(); };
form.addEventListener("submit", async (e) => {
  if (e.submitter?.value !== "start") return;
  e.preventDefault();
  const domain = form.domain.value.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  const button = e.submitter;
  button.disabled = true;
  try {
    await apiSend("/api/scan/start", "POST", { domain, mode: form.mode.value });
    dialog.close();
    form.reset();
    toast(`Scan of ${domain} queued`);
    pollJobs();
  } catch (err) {
    document.getElementById("scan-error").textContent = err.message;
  } finally { button.disabled = false; }
});

const ACTIVE = new Set(["QUEUED", "RUNNING", "CLAIMED", "PENDING", "RETRY"]);
let jobTimer, seenActive = new Set();
async function pollJobs() {
  clearTimeout(jobTimer);
  let jobs = [];
  try { jobs = await api("/api/jobs?limit=10", { fresh: true }); } catch { /* keep polling */ }
  const active = jobs.filter((j) => ACTIVE.has(String(j.status).toUpperCase()));
  for (const j of jobs) {
    if (seenActive.has(j.id) && !ACTIVE.has(String(j.status).toUpperCase())) {
      seenActive.delete(j.id);
      forget("/api/scans");
      await loadScans(true);
      if (j.result_id) { toast(`Scan of ${j.domain} finished`); navigate(j.result_id); }
      else toast(`Scan of ${j.domain} ended: ${j.status}${j.error ? " · " + j.error : ""}`);
    }
  }
  active.forEach((j) => seenActive.add(j.id));
  el.jobs.hidden = !active.length;
  el.jobs.innerHTML = active.map((j) => `<div class="job"><div class="job-top"><b>${esc(j.domain)}</b><button class="icon-btn" data-cancel="${j.id}" title="Cancel scan" style="width:22px;height:22px;font-size:12px">✕</button></div>
    <div class="progress"><i style="width:${Math.max(4, Math.min(100, Number(j.progress) || 0))}%"></i></div><span class="muted">${esc(j.message || j.status)}</span></div>`).join("");
  if (active.length) jobTimer = setTimeout(pollJobs, 2000);
}
el.jobs.onclick = async (e) => {
  const b = e.target.closest("[data-cancel]");
  if (!b) return;
  try { await apiSend(`/api/jobs/${b.dataset.cancel}/cancel`, "POST"); toast("Cancel requested"); } catch (err) { toast(err.message); }
  pollJobs();
};

/* ---------- start ---------- */
(async () => {
  await loadScans();
  await route();
  pollJobs();
})();
