/* Dashboard views. Each view renders saved assessment data only; nothing is recomputed here. */
import {
  api, apiSend, esc, fmtDate, healthTone, kv, openDrawer, parseMaybe, plural, scanDepth, scoreColor, sevBadge, sevKey,
  sevRank, SEVERITIES, SEV_COLOR, stateBadge, toast,
} from "./core.js";

/** Readable title for CVE findings: "CVE-X in product version", taken from the saved CVE record. */
export function findingTitle(scan, f) {
  if (!f || f.category !== "cve" || !f.cve_id) return f?.title || "";
  const c = (scan?.cves || []).find((x) => x.cve_id === f.cve_id && (!f.hostname || x.hostname === f.hostname));
  const product = c ? [c.technology || c.normalized_product, c.observed_version || c.normalized_version].filter(Boolean).join(" ") : "";
  return product ? `${f.cve_id} in ${product}` : f.title;
}
/** Product + version of a CVE finding, from the saved CVE record ("" when unknown). */
function cveProduct(scan, f) {
  const c = (scan?.cves || []).find((x) => x.cve_id === f.cve_id && (!f.hostname || x.hostname === f.hostname));
  return c ? [c.technology || c.normalized_product, c.observed_version || c.normalized_version].filter(Boolean).join(" ") : "";
}
const PLAIN_WHY = {
  cve: "This software version has publicly known security flaws. Attackers look for exactly these versions.",
  port: "A service is reachable from the whole internet. Anyone can try to connect to it.",
  tls: "The website's certificate has a problem, so browsers may warn visitors or the connection can be faked.",
  email: "Email protection records are missing or weak, so others can more easily send mail pretending to be this domain.",
  technology: "The site reveals which software it runs, which helps attackers plan.",
};
/** Group findings into issues: one group per outdated product version, or per repeated problem. */
export function groupFindings(scan, list) {
  const groups = new Map();
  for (const f of list) {
    let key, title, action;
    if (f.category === "cve" && f.cve_id) {
      const product = cveProduct(scan, f) || "Detected software";
      key = `cve|${product}`; title = `Outdated ${product}`; action = `Upgrade ${product} to a supported, patched version.`;
    } else {
      const host = f.hostname || "";
      title = (host ? String(f.title || "").replace(` on ${host}`, "").replace(host, "") : String(f.title || "")).replace(/:\s*$/, "").trim() || f.title;
      key = `${f.category}|${title}`; action = f.remediation;
    }
    const g = groups.get(key) || groups.set(key, { key, title, action, category: f.category, items: [], hosts: new Set(), kev: 0, cvss: null, worst: "info" }).get(key);
    g.items.push(f);
    if (f.hostname) g.hosts.add(f.hostname);
    if (f.is_kev) g.kev++;
    if (f.cvss_score != null) g.cvss = Math.max(g.cvss ?? 0, Number(f.cvss_score));
    if (sevRank(f.severity) < sevRank(g.worst)) g.worst = sevKey(f.severity);
  }
  return [...groups.values()].sort((a, b) => sevRank(a.worst) - sevRank(b.worst) || b.kev - a.kev || (b.cvss ?? 0) - (a.cvss ?? 0) || b.items.length - a.items.length);
}
const explainHtml = (r) => `<div class="ai-explain"><p>${esc(r.answer || "")}</p><div class="ai-meta">${r.source === "llm" ? stateBadge(`Explained by ${r.provider} · checked against the evidence`, "ok") : stateBadge("No checked explanation", "warn")}</div></div>`;
const fixTitle = (scan, r) => { const f = (scan.findings || []).find((x) => x.title === r.title || (r.finding_ids || []).includes(x.finding_id)); return f ? findingTitle(scan, f) : (r.title || r.action); };
const empty = (title, text) => `<div class="empty"><h3>${esc(title)}</h3><p>${esc(text)}</p></div>`;
const severityCounts = (findings) => {
  const c = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) c[sevKey(f.severity)]++;
  return c;
};
const nmapTone = (cmp) => (/^agree/i.test(cmp || "") ? "ok" : /disagree/i.test(cmp || "") ? "bad" : cmp ? "warn" : "neutral");
const HEALTH_NAMES = { ct: "Certificate logs (crt.sh)", dns: "DNS resolution", nvd: "NVD vulnerability data", kev: "CISA KEV list", email: "Email security (DNS)", nmap: "Nmap second opinion", subfinder: "subfinder second opinion", sslyze: "SSLyze second opinion", checkdmarc: "checkdmarc second opinion" };

/* ---------------- Overview ---------------- */
export function overview(ctx, el) {
  const { scan, summary, mapData, remediation } = ctx;
  const findings = scan.findings || [];
  const counts = severityCounts(findings);
  const total = findings.length || 1;
  const score = summary?.security_score ?? scan.security_score;
  const openServices = (scan.services || []).filter((s) => s.state === "open");
  const hosts = new Set(openServices.map((s) => s.hostname));
  const topPath = [...mapData.paths].sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0))[0];
  const errors = scan.errors || [];
  const status = String(scan.status || "").toUpperCase();
  const fixes = (remediation?.ranking || remediation?.remediations || []).slice(0, 5);
  const health = Object.entries(scan.health || {});

  el.innerHTML = `
    ${status && status !== "COMPLETED" ? `<div class="notice warn"><b>${esc(status)}</b><span>Some checks did not finish, so results may be incomplete. See <a href="#" data-goto="coverage">coverage</a> below.</span></div>` : ""}
    <div class="grid cols-4">
      <div class="card kpi"><span class="label">Security score</span>
        <div class="kpi-row"><div class="score-ring" style="--p:${score ?? 0};--c:${scoreColor(score)}"><span>${score == null ? "—" : Math.round(score)}</span></div>
        <div class="foot">${score == null ? "Not scored for this save" : score >= 80 ? "Good posture" : score >= 50 ? "Needs attention" : "High exposure"}<br><span class="muted small">0 worst · 100 best</span></div></div></div>
      <div class="card kpi"><span class="label">Findings</span><span class="value">${findings.length}</span>
        <div class="sev-bar">${SEVERITIES.map((s) => counts[s] ? `<i style="width:${(counts[s] / total) * 100}%;background:${SEV_COLOR[s]}" title="${counts[s]} ${s}"></i>` : "").join("")}</div>
        <div class="legend-inline">${SEVERITIES.filter((s) => counts[s]).map((s) => `<span><span class="dot" style="background:${SEV_COLOR[s]}"></span>${counts[s]} ${s}</span>`).join("") || "<span>None</span>"}</div></div>
      <div class="card kpi"><span class="label">Exposed services</span><span class="value">${openServices.length}</span>
        <span class="foot">on ${plural(hosts.size, "host")} · ${plural((scan.assets || []).length, "asset")} discovered</span></div>
      <div class="card kpi"><span class="label">Attack paths</span><span class="value">${mapData.paths.length}</span>
        <span class="foot">${topPath ? `Highest modelled risk <b>${Math.round(topPath.risk ?? 0)}</b>/100` : "No modelled path in this save"}</span></div>
    </div>

    <div class="grid cols-2 ai-row" style="margin-top:16px">
      <div class="card ai-card" data-briefing><div class="card-head"><h3>🤖 AI briefing</h3><a href="#" data-goto="ai" class="hint">Full AI analysis →</a></div><div data-brief-body><div class="skeleton"></div><div class="skeleton" style="width:70%"></div></div></div>
      <div class="card ai-card" data-askcard><div class="card-head"><h3>💬 Ask ReconAI</h3><span class="hint">Answers only from this scan's evidence</span></div>
        <form data-ask class="ask-form"><input type="text" maxlength="400" placeholder="e.g. Which server should we fix first and why?" data-question aria-label="Question about this scan"><button class="btn btn-primary btn-sm" type="submit">Ask</button></form>
        <div class="ask-suggest">${["Which server should we fix first?", "What is the most dangerous issue?", "Explain the top attack route simply"].map((q) => `<button class="chip" type="button" data-suggest>${esc(q)}</button>`).join("")}</div>
        <div data-answers class="ask-answers"></div></div>
    </div>

    <div class="grid cols-2" style="margin-top:16px">
      <div class="card"><div class="card-head"><h3>Fix these first</h3><a href="#" data-goto="fixes" class="hint">Full fix plan →</a></div>
        <div class="list">${fixes.length ? fixes.map((r, i) => `
          <div class="list-row" data-fix="${i}"><span class="rank">${i + 1}</span><div class="grow"><div class="title">${esc(fixTitle(scan, r))}</div>
          <div class="sub">${esc(prettyCategory(r.category))}${r.assets_protected ? ` · protects ${plural(r.assets_protected, "asset")}` : ""}${(r.broken_paths || []).length ? ` · breaks ${plural(r.broken_paths.length, "path")}` : ""}</div></div>${r.severity ? sevBadge(r.severity) : ""}</div>`).join("")
          : findings.slice().sort((a, b) => sevRank(a.severity) - sevRank(b.severity)).slice(0, 5).map((f, i) => `
          <div class="list-row" data-finding="${esc(f.finding_id)}"><span class="rank">${i + 1}</span><div class="grow"><div class="title">${esc(findingTitle(scan, f))}</div><div class="sub">${esc(f.hostname || "")}</div></div>${sevBadge(f.severity)}</div>`).join("") || empty("Nothing to fix", "No findings were saved for this assessment.")}
        </div></div>
      <div class="card" id="coverage"><div class="card-head"><h3>Coverage &amp; second opinions</h3><span class="hint">What was checked</span></div>
        <div class="checks">${health.length ? health.map(([k, v]) => `<span class="name">${esc(HEALTH_NAMES[k] || k)}</span>${stateBadge(shortHealth(v), healthTone(v))}${String(v).length > 14 ? `<span class="detail">${esc(v)}</span>` : ""}`).join("") : '<span class="muted">No coverage record saved.</span>'}</div>
        ${errors.length ? `<details style="margin-top:12px"><summary class="muted">${plural(errors.length, "warning")} during the scan</summary><ul class="small muted">${errors.slice(0, 12).map((e) => `<li>${esc(e)}</li>`).join("")}</ul></details>` : ""}
      </div>
    </div>

    <div class="grid cols-2" style="margin-top:16px">
      <div class="card"><div class="card-head"><h3>Attack map</h3><a href="#" data-goto="map" class="hint">Open full map →</a></div>
        <div class="mini-map" data-mini>${mapData.nodes.length > 1 ? "" : '<div class="map-empty">No graph saved for this assessment.</div>'}<button class="btn btn-sm open-map" data-goto="map">Explore in 3D</button></div></div>
      <div class="card"><div class="card-head"><h3>Highlights</h3></div>
        ${kv([
          ["Most dangerous", summary?.most_dangerous_issue ? `${sevBadge(summary.most_dangerous_issue.severity)} ${esc(summary.most_dangerous_issue.title || "")}` : null],
          ["Most exposed host", summary?.most_exposed_asset ? `<b>${esc(summary.most_exposed_asset.hostname)}</b> · ${plural(summary.most_exposed_asset.finding_count, "finding")}` : null],
          ["Top attack path", topPath ? `${esc(topPath.objective)}` : null],
          ["Scan depth", scanDepth(scan) ? esc(scanDepth(scan)) : null],
          ["Duration", scan.duration_seconds ? `${Math.round(scan.duration_seconds)} s` : null],
          ["Finished", fmtDate(scan.finished_at)],
          ["Assessment ID", `<span class="mono small">${esc(scan.assessment_uid || scan.id)}</span>`],
        ])}
      </div>
    </div>`;

  el.querySelectorAll("[data-fix]").forEach((row) => row.onclick = () => fixDrawer(fixes[Number(row.dataset.fix)]));
  el.querySelectorAll("[data-finding]").forEach((row) => row.onclick = () => findingDrawer(ctx, findings.find((f) => f.finding_id === row.dataset.finding)));
  el.querySelectorAll("[data-goto]").forEach((a) => a.onclick = (e) => {
    e.preventDefault();
    if (a.dataset.goto === "coverage") el.querySelector("#coverage").scrollIntoView({ behavior: "smooth" });
    else ctx.go(a.dataset.goto);
  });
  const mini = el.querySelector("[data-mini]");
  if (mapData.nodes.length > 1) ctx.mountMini(mini);
  return mountAi(ctx, el);
}

/* ---------------- AI on the overview: automatic briefing + Ask ReconAI ---------------- */
const aiBadge = (r) => r.source === "llm" ? stateBadge(`Checked answer · ${r.provider}`, "ok") : stateBadge("No checked answer", "warn");
function mountAi(ctx, el) {
  const brief = el.querySelector("[data-brief-body]");
  let timer, started = false;
  const showBrief = async () => {
    let r;
    try { r = await api(`/api/scan/${ctx.scan.id}/ai-analysis`, { fresh: true }); } catch (e) { r = { status: "error", error: e.message }; }
    if (!el.isConnected) return;
    if (r.status === "ready" && r.analysis) {
      const a = r.analysis;
      brief.innerHTML = `<div class="ai-meta">${r.source === "fallback" ? stateBadge("Rule-based summary (the AI answer did not pass the evidence check)", "warn") : stateBadge(`Written by ${r.provider} · checked against the evidence`, "ok")}</div>
        <p class="ai-summary">${esc(a.executive_summary || "")}</p>
        ${(a.remediation_plan || []).length ? `<p class="small"><b>First step:</b> ${esc(a.remediation_plan[0].action || a.remediation_plan[0].finding_title || "")}</p>` : ""}`;
    } else if (r.status === "pending") {
      brief.innerHTML = `${stateBadge("Writing…", "warn")} <span class="muted small">The AI is reading this scan (1–3 minutes). You can keep working; this box updates by itself.</span><div class="skeleton" style="margin-top:12px"></div>`;
      timer = setTimeout(showBrief, 4000);
    } else if (r.status === "not_generated" && !started) {
      // Automatic: the first time a scan is opened, ask the default AI for its briefing.
      started = true;
      try { await apiSend(`/api/scan/${ctx.scan.id}/ai-analysis`, "POST"); } catch (e) { brief.innerHTML = `<p class="muted small">${esc(e.message)}</p>`; return; }
      showBrief();
    } else {
      brief.innerHTML = `<p class="muted small">${esc(r.error || "No AI briefing yet.")}</p><button class="btn btn-sm" data-retry>Try again</button>`;
      brief.querySelector("[data-retry]").onclick = async () => { try { await apiSend(`/api/scan/${ctx.scan.id}/ai-analysis?refresh=1`, "POST"); } catch (e) { toast(e.message); } showBrief(); };
    }
  };
  showBrief();

  const form = el.querySelector("[data-ask]"), input = el.querySelector("[data-question]"), answers = el.querySelector("[data-answers]");
  const history = ctx.ui.asked ||= {};
  const list = history[ctx.scan.id] ||= [];
  const drawAnswers = () => {
    answers.innerHTML = list.map((x) => `<div class="ask-item"><p class="ask-q">${esc(x.q)}</p>${x.pending ? `<div class="skeleton"></div><span class="muted small">Thinking… (about 20 seconds)</span>`
      : `<p class="ask-a">${esc(x.r.answer)}</p><div class="ai-meta">${aiBadge(x.r)}${(x.r.cited || []).map((c) => `<span class="badge state-neutral" title="Evidence used">${esc(c.id)} · ${esc(String(c.label || "").slice(0, 40))}</span>`).join("")}</div>`}</div>`).reverse().join("");
  };
  const askNow = async (q) => {
    q = q.trim(); if (!q) return;
    const item = { q, pending: true }; list.push(item); drawAnswers(); input.value = "";
    try { item.r = (await apiSend(`/api/scan/${ctx.scan.id}/ask`, "POST", { question: q })).body; }
    catch (e) { item.r = { source: "none", answer: e.message, cited: [] }; }
    item.pending = false; if (el.isConnected) drawAnswers();
  };
  form.onsubmit = (e) => { e.preventDefault(); askNow(input.value); };
  el.querySelectorAll("[data-suggest]").forEach((b) => b.onclick = () => askNow(b.textContent));
  drawAnswers();
  return () => clearTimeout(timer);
}
const shortHealth = (v) => {
  const t = String(v || "");
  const m = t.match(/^(\w[\w ]*?)(:|$)/);
  return (m ? m[1] : t).slice(0, 22) || "—";
};
const ACRONYMS = { cve: "CVE", tls: "TLS", dns: "DNS", http: "HTTP", kev: "KEV", ssl: "SSL" };
const prettyCategory = (c) => String(c || "").replace(/_/g, " ").toLowerCase().replace(/\w+/g, (w) => ACRONYMS[w] || w).replace(/^\w/, (x) => x.toUpperCase());

/* ---------------- Findings ---------------- */
export function findingsView(ctx, el) {
  const all = ctx.scan.findings || [];
  if (!all.length) { el.innerHTML = empty("No findings", "This assessment saved no findings. Check coverage on the Overview to see what was assessed."); return; }
  const f = ctx.ui.findings ||= { q: "", sev: new Set(), cat: "", kev: false, sort: "severity", dir: 1, mode: "grouped", open: new Set() };
  const counts = severityCounts(all);
  const categories = [...new Set(all.map((x) => x.category).filter(Boolean))].sort();
  el.innerHTML = `
    <div class="section-title"><h2>Findings</h2><span class="muted small">"By issue" puts each problem on one card with every affected host inside. Click a row for evidence and the fix.</span>
      <div class="seg" role="group" aria-label="Findings layout"><button class="chip" data-mode="grouped" aria-pressed="${f.mode === "grouped"}">By issue</button><button class="chip" data-mode="list" aria-pressed="${f.mode === "list"}">Full list</button></div></div>
    <div class="toolbar">
      <input type="search" placeholder="Search title, host, CVE…" value="${esc(f.q)}" data-q>
      ${SEVERITIES.filter((s) => counts[s]).map((s) => `<button class="chip" data-sev="${s}" aria-pressed="${f.sev.has(s)}"><span class="dot" style="background:${SEV_COLOR[s]}"></span>${s} ${counts[s]}</button>`).join("")}
      <select data-cat><option value="">All categories</option>${categories.map((c) => `<option ${c === f.cat ? "selected" : ""} value="${esc(c)}">${esc(prettyCategory(c))}</option>`).join("")}</select>
      <button class="chip" data-kev aria-pressed="${f.kev}">Known exploited only</button>
      <button class="btn btn-sm btn-ghost" data-csv>Export CSV</button>
    </div>
    <div data-groups class="issues"></div>
    <div class="table-wrap" data-table><table><thead><tr>
      <th data-sort="severity">Severity</th><th data-sort="title">Finding</th><th data-sort="category">Category</th><th data-sort="cvss" class="num">CVSS</th><th>Signals</th><th data-sort="confidence" class="num">Confidence</th>
    </tr></thead><tbody data-rows></tbody></table></div>
    <p class="muted small" data-shown></p>`;
  const rowsEl = el.querySelector("[data-rows]");
  const filtered = () => {
    const q = f.q.toLowerCase();
    return all.filter((x) => (!f.sev.size || f.sev.has(sevKey(x.severity))) && (!f.cat || x.category === f.cat) && (!f.kev || x.is_kev)
      && (!q || [findingTitle(ctx.scan, x), x.hostname, x.cve_id, x.description, x.category].join(" ").toLowerCase().includes(q)))
      .sort((a, b) => f.dir * ({
        severity: sevRank(a.severity) - sevRank(b.severity) || (b.cvss_score ?? 0) - (a.cvss_score ?? 0),
        title: String(a.title).localeCompare(b.title), category: String(a.category).localeCompare(b.category),
        cvss: (b.cvss_score ?? -1) - (a.cvss_score ?? -1), confidence: (b.confidence ?? 0) - (a.confidence ?? 0),
      }[f.sort]));
  };
  const groupsEl = el.querySelector("[data-groups]"), tableEl = el.querySelector("[data-table]");
  const explained = (ctx.ui.explained ||= {})[ctx.scan.id] ||= {};
  const drawGroups = (rows) => {
    const groups = groupFindings(ctx.scan, rows);
    groupsEl.innerHTML = groups.map((g) => {
      const open = f.open.has(g.key) || g.items.length === 1;
      return `<article class="issue" style="--sev:${SEV_COLOR[g.worst]}" data-key="${esc(g.key)}">
        <button class="issue-head" data-toggle aria-expanded="${open}">
          ${sevBadge(g.worst)}
          <span class="issue-title">${esc(g.title)}</span>
          <span class="issue-meta">${g.kev ? '<span class="badge kev" title="Listed in CISA Known Exploited Vulnerabilities">KEV</span>' : ""}${g.category === "cve" ? `<span>${plural(g.items.length, "CVE")}</span>` : ""}<span>${plural(g.hosts.size || 1, "host")}</span>${g.cvss != null ? `<span>CVSS up to ${g.cvss.toFixed(1)}</span>` : ""}<span class="chev">${open ? "▾" : "▸"}</span></span>
        </button>
        <div class="issue-body">
          ${PLAIN_WHY[g.category] ? `<p class="issue-why">${esc(PLAIN_WHY[g.category])}</p>` : ""}
          ${g.action ? `<p class="issue-fix"><b>Fix:</b> ${esc(g.action)}</p>` : ""}
          <p class="muted small issue-hosts">${[...g.hosts].map(esc).join(" · ")}</p>
          <div class="issue-ai" data-ai-for="${esc(g.key)}">${explained[g.key] ? explainHtml(explained[g.key]) : `<button class="btn btn-sm" data-explain>🤖 Explain simply</button>`}</div>
          ${open ? `<table class="issue-items"><tbody>${g.items.map((x) => `<tr data-id="${esc(x.finding_id)}"><td>${sevBadge(x.severity)}</td><td><div class="cell-title">${esc(findingTitle(ctx.scan, x))}</div><div class="cell-sub">${esc(x.hostname || "")}${x.port ? `:${esc(x.port)}` : ""}</div></td><td class="num">${x.cvss_score != null ? Number(x.cvss_score).toFixed(1) : "—"}</td><td>${x.is_kev ? '<span class="badge kev">KEV</span>' : ""}</td></tr>`).join("")}</tbody></table>`
            : `<button class="btn btn-sm btn-ghost" data-toggle>Show ${plural(g.items.length, "finding")}</button>`}
        </div></article>`;
    }).join("") || empty("No match", "No findings match these filters.");
    el.querySelector("[data-shown]").textContent = `${plural(groups.length, "issue")} from ${rows.length} of ${all.length} findings`;
  };
  const draw = () => {
    const rows = filtered();
    groupsEl.hidden = f.mode !== "grouped"; tableEl.hidden = f.mode === "grouped";
    if (f.mode === "grouped") return drawGroups(rows);
    rowsEl.innerHTML = rows.map((x) => `<tr data-id="${esc(x.finding_id)}">
      <td>${sevBadge(x.severity)}</td>
      <td><div class="cell-title">${esc(findingTitle(ctx.scan, x))}</div><div class="cell-sub">${esc(x.hostname || "")}${x.port ? `:${esc(x.port)}` : ""}</div></td>
      <td>${esc(prettyCategory(x.category))}</td>
      <td class="num">${x.cvss_score != null ? Number(x.cvss_score).toFixed(1) : "—"}</td>
      <td>${x.is_kev ? '<span class="badge kev" title="Listed in CISA Known Exploited Vulnerabilities">KEV</span> ' : ""}${x.fact_kind === "inference" ? '<span class="badge state-neutral" title="Inferred from version match, not observed directly">inferred</span>' : '<span class="badge state-neutral" title="Directly observed">observed</span>'}</td>
      <td class="num">${x.confidence ?? "—"}%</td></tr>`).join("") || `<tr><td colspan="6">${empty("No match", "No findings match these filters.")}</td></tr>`;
    el.querySelector("[data-shown]").textContent = `Showing ${rows.length} of ${all.length}`;
  };
  el.querySelector("[data-q]").oninput = (e) => { f.q = e.target.value; draw(); };
  el.querySelector("[data-cat]").onchange = (e) => { f.cat = e.target.value; draw(); };
  el.querySelector("[data-kev]").onclick = (e) => { f.kev = !f.kev; e.currentTarget.setAttribute("aria-pressed", f.kev); draw(); };
  el.querySelectorAll("[data-sev]").forEach((b) => b.onclick = () => { const s = b.dataset.sev; f.sev.has(s) ? f.sev.delete(s) : f.sev.add(s); b.setAttribute("aria-pressed", f.sev.has(s)); draw(); });
  el.querySelectorAll("th[data-sort]").forEach((th) => th.onclick = () => { f.dir = f.sort === th.dataset.sort ? -f.dir : 1; f.sort = th.dataset.sort; draw(); });
  rowsEl.onclick = (e) => { const tr = e.target.closest("tr[data-id]"); if (tr) findingDrawer(ctx, all.find((x) => x.finding_id === tr.dataset.id)); };
  groupsEl.onclick = async (e) => {
    const ex = e.target.closest("[data-explain]");
    if (ex) {
      const card = ex.closest("[data-key]"), key = card.dataset.key, title = card.querySelector(".issue-title").textContent;
      const box = card.querySelector("[data-ai-for]");
      box.innerHTML = `<div class="skeleton"></div><span class="muted small">The AI is writing a plain explanation… (about 20 seconds)</span>`;
      try { explained[key] = (await apiSend(`/api/scan/${ctx.scan.id}/explain-issue`, "POST", { key, title })).body; }
      catch (err) { explained[key] = { source: "none", answer: err.message, cited: [] }; }
      if (box.isConnected) box.innerHTML = explainHtml(explained[key]);
      return;
    }
    const tr = e.target.closest("tr[data-id]");
    if (tr) return findingDrawer(ctx, all.find((x) => x.finding_id === tr.dataset.id));
    const t = e.target.closest("[data-toggle]");
    if (t) { const k = t.closest("[data-key]").dataset.key; f.open.has(k) ? f.open.delete(k) : f.open.add(k); draw(); }
  };
  el.querySelectorAll("[data-mode]").forEach((b) => b.onclick = () => { f.mode = b.dataset.mode; el.querySelectorAll("[data-mode]").forEach((x) => x.setAttribute("aria-pressed", String(x === b))); draw(); });
  el.querySelector("[data-csv]").onclick = () => {
    const cols = ["severity", "title", "hostname", "port", "category", "cve_id", "cvss_score", "is_kev", "confidence", "remediation"];
    const csv = [cols.join(","), ...filtered().map((x) => cols.map((c) => `"${String(x[c] ?? "").replace(/"/g, '""')}"`).join(","))].join("\n");
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" })); a.download = `reconai-findings-${ctx.scan.id}.csv`; a.click();
  };
  draw();
}

export function findingDrawer(ctx, f) {
  if (!f) return;
  const evidence = parseMaybe(f.evidence);
  openDrawer(findingTitle(ctx.scan, f), `
    <div class="ai-meta">${sevBadge(f.severity)}${f.is_kev ? '<span class="badge kev">Known exploited (KEV)</span>' : ""}<span class="badge state-neutral">${esc(f.fact_kind === "inference" ? "Inferred" : "Observed")}</span></div>
    ${kv([["Host", esc(f.hostname || "—") + (f.port ? `:${esc(f.port)}` : "")], ["Category", esc(prettyCategory(f.category))], ["CVE", f.cve_id ? `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f.cve_id)}" target="_blank" rel="noopener noreferrer">${esc(f.cve_id)} ↗</a>` : null],
      ["CVSS", f.cvss_score != null ? esc(f.cvss_score) : null], ["MITRE ATT&CK", f.mitre_technique ? esc(f.mitre_technique) : null], ["Confidence", f.confidence != null ? `${esc(f.confidence)}%` : null], ["Source", esc(f.evidence_source || "")], ["Finding ID", `<span class="mono small">${esc(f.finding_id)}</span>`]])}
    <div class="block"><h4>What was found</h4><p>${esc(f.description || "No description saved.")}</p></div>
    <div class="block"><h4>How to fix</h4><p>${esc(f.remediation || "No remediation saved.")}</p></div>
    ${evidence ? `<div class="block"><h4>Evidence</h4><pre class="evidence">${esc(typeof evidence === "string" ? evidence : JSON.stringify(evidence, null, 2))}</pre></div>` : ""}
    <div><button class="btn btn-sm" data-show-map>Show on attack map</button></div>`);
  document.querySelector("[data-show-map]").onclick = () => ctx.showOnMap({ findingId: f.finding_id, hostname: f.hostname, cve: f.cve_id });
}

/* ---------------- Assets & services ---------------- */
export function assetsView(ctx, el) {
  const { scan } = ctx;
  const byHost = new Map();
  for (const a of scan.assets || []) byHost.set(a.hostname, { asset: a, services: [], tech: [], tls: [], findings: [] });
  const host = (h) => { if (!byHost.has(h)) byHost.set(h, { asset: { hostname: h }, services: [], tech: [], tls: [], findings: [] }); return byHost.get(h); };
  for (const s of scan.services || []) host(s.hostname).services.push(s);
  for (const t of scan.technologies || []) if (t.hostname) host(t.hostname).tech.push(t);
  for (const t of scan.tls || []) if (t.hostname) host(t.hostname).tls.push(t);
  for (const f of scan.findings || []) if (f.hostname && byHost.has(f.hostname)) byHost.get(f.hostname).findings.push(f);
  const hosts = [...byHost.values()].sort((a, b) => worst(a.findings) - worst(b.findings) || b.services.length - a.services.length);
  const allServices = scan.services || [];
  const nmapAgree = allServices.filter((s) => nmapTone(s.nmap_check?.comparison) === "ok").length;
  const nmapDis = allServices.filter((s) => nmapTone(s.nmap_check?.comparison) === "bad").length;
  const nmapChecked = allServices.filter((s) => s.nmap_check).length;
  const q = ctx.ui.assetQ || "";
  el.innerHTML = `
    <div class="section-title"><h2>Assets &amp; services</h2>
      <div class="ai-meta">${stateBadge(`${hosts.length} hosts`)}${stateBadge(`${allServices.filter((s) => s.state === "open").length} open ports`)}
      ${!nmapChecked ? stateBadge("Nmap not run", "neutral") : nmapAgree === nmapChecked ? stateBadge(`Nmap agrees on all ${nmapChecked}`, "ok") : stateBadge(`Nmap: ${nmapAgree} agree · ${nmapChecked - nmapAgree - nmapDis} incomplete`, "warn")}${nmapDis ? stateBadge(`${nmapDis} disagreement${nmapDis > 1 ? "s" : ""}`, "bad") : ""}</div></div>
    ${scan.health?.subfinder ? `<div class="notice"><b>Subdomains</b><span>${esc(scan.health.subfinder)}</span></div>` : ""}
    <div class="toolbar"><input type="search" placeholder="Filter hosts, IPs, services, technologies…" value="${esc(q)}" data-q></div>
    <div class="hosts" data-hosts></div>`;
  const draw = () => {
    const term = (ctx.ui.assetQ || "").toLowerCase();
    const shown = hosts.filter((h) => !term || JSON.stringify([h.asset.hostname, h.asset.ip_addresses, h.services.map((s) => [s.port, s.service_name]), h.tech.map((t) => t.name)]).toLowerCase().includes(term));
    el.querySelector("[data-hosts]").innerHTML = shown.map((h) => {
      const open = h.services.filter((s) => s.state === "open");
      const tls = h.tls[0];
      return `<article class="card host-card">
        <header><div style="min-width:0"><h3 title="${esc(h.asset.hostname)}">${esc(h.asset.hostname)}</h3><div class="ips mono">${esc(listOf(h.asset.ip_addresses).join(", ") || "no address")}</div></div>
        <div class="ai-meta">${h.findings.length ? sevBadge(worstKey(h.findings)) : stateBadge("no findings", "ok")}${tls ? stateBadge(`TLS ${tls.certificate_state || tls.check_state || ""}`.trim(), tls.check_state === "PASS" ? "ok" : tls.check_state === "FAIL" ? "bad" : "neutral") : ""}</div></header>
        ${checked(h).length ? `<table class="ports"><thead><tr><th>Port</th><th>Service</th><th>ReconAI</th><th>Nmap</th></tr></thead><tbody>${checked(h).sort((a, b) => a.port - b.port).map((s) => `
          <tr><td class="mono">${esc(s.port)}/${esc(s.protocol || "tcp")}</td><td>${esc(s.service_name || "—")}${s.version ? ` <span class="muted">${esc(s.version)}</span>` : ""}</td>
          <td>${stateBadge(s.state, s.state === "open" ? "ok" : s.state === "closed" ? "neutral" : "warn")}</td>
          <td>${s.nmap_check ? stateBadge(s.nmap_check.comparison || s.nmap_check.state || "checked", nmapTone(s.nmap_check.comparison)) : '<span class="muted small">—</span>'}</td></tr>`).join("")}</tbody></table>` : `<p class="muted pad small">${h.services.length ? "No port answered, so nothing could be confirmed open or closed." : "No ports recorded for this host."}</p>`}
        ${failed(h).length ? `<details class="pad small"><summary class="muted">${failed(h).length} port check${failed(h).length > 1 ? "s" : ""} could not complete (no route or timeout)</summary><p class="mono muted" style="margin:6px 0 0">${[...new Set(failed(h).map((s) => s.port))].sort((a, b) => a - b).join(", ")}</p></details>` : ""}
        ${h.tech.length ? `<div class="tech-list">${h.tech.map((t) => `<span class="tag" title="${esc(t.evidence || "")}">${esc(t.name)}${t.version ? " " + esc(t.version) : ""}</span>`).join("")}</div>` : ""}
        ${open.length || h.findings.length ? `<div class="tech-list" style="padding-top:0"><button class="btn btn-sm btn-ghost" data-map="${esc(h.asset.hostname)}">Show on map</button>${h.findings.length ? `<button class="btn btn-sm btn-ghost" data-findings="${esc(h.asset.hostname)}">${plural(h.findings.length, "finding")}</button>` : ""}</div>` : ""}
      </article>`;
    }).join("") || empty("No match", "No host matches this filter.");
  };
  el.querySelector("[data-q]").oninput = (e) => { ctx.ui.assetQ = e.target.value; draw(); };
  el.onclick = (e) => {
    const m = e.target.closest("[data-map]"), f = e.target.closest("[data-findings]");
    if (m) ctx.showOnMap({ hostname: m.dataset.map });
    if (f) { ctx.ui.findings = { q: f.dataset.findings, sev: new Set(), cat: "", kev: false, sort: "severity", dir: 1 }; ctx.go("findings"); }
  };
  draw();
}
const checked = (h) => h.services.filter((s) => ["open", "closed", "filtered"].includes(s.state));
const failed = (h) => h.services.filter((s) => !["open", "closed", "filtered"].includes(s.state));
const listOf = (value) => { const v = parseMaybe(value); return Array.isArray(v) ? v : v ? [String(v)] : []; };
const worst = (findings) => Math.min(5, ...findings.map((f) => sevRank(f.severity)));
const worstKey = (findings) => SEVERITIES[worst(findings)] || "info";

/* ---------------- Attack paths ---------------- */
export function pathsView(ctx, el) {
  const { mapData } = ctx;
  const byId = new Map(mapData.nodes.map((n) => [n.id, n]));
  if (!mapData.paths.length) { el.innerHTML = empty("No attack paths", mapData.typed ? "The saved graph has no modelled path from the internet to a weakness." : "This assessment was saved before attack-path modelling existed. Run a new scan to get paths."); return; }
  const paths = mapData.paths.map((p, i) => ({ ...p, index: i })).sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0));
  el.innerHTML = `
    <div class="section-title"><h2>Attack paths</h2><span class="muted small">Modelled hypotheses built from saved evidence. They show what an attacker <i>could</i> try; exploitation was not tested.</span></div>
    <div class="stack">${paths.map((p) => {
      const names = [];
      for (const id of p.nodes) { const n = byId.get(id); const label = n && (n.type === "SERVICE" && n.raw?.hostname ? `${n.raw.hostname}:${n.raw.port} ${n.name}` : n.name); if (label && !names.includes(label)) names.push(label); }
      const color = p.risk >= 80 ? "var(--critical)" : p.risk >= 60 ? "var(--high)" : p.risk >= 40 ? "var(--medium)" : "var(--low)";
      return `<article class="card path-card" data-path="${p.index}">
        <div class="risk-num" style="color:${color}">${Math.round(p.risk ?? 0)}<small>risk</small></div>
        <div style="min-width:0"><div class="cell-title">${esc(p.objective)}</div>
          <div class="chain"><span class="step">Internet</span>${names.map((n) => `<span class="arrow">→</span><span class="step">${esc(n)}</span>`).join("")}</div>
          <div class="ai-meta" style="margin-top:8px">${p.kev ? '<span class="badge kev">KEV</span>' : ""}${p.techniques.map((t) => `<span class="badge state-neutral">${esc(t)}</span>`).join("")}<span class="badge state-neutral">${plural(p.steps.length || p.nodes.length, "step")}</span></div></div>
        <button class="btn btn-sm">▶ Replay on map</button></article>`;
    }).join("")}</div>`;
  el.querySelectorAll("[data-path]").forEach((card) => card.onclick = () => ctx.showOnMap({ pathIndex: Number(card.dataset.path) }));
}

/* ---------------- Fix plan ---------------- */
export function fixesView(ctx, el) {
  const r = ctx.remediation;
  const items = r?.ranking || r?.remediations || [];
  if (!items.length) { el.innerHTML = empty("No fix plan saved", "Fix plans are saved with newer assessments. The Findings tab still lists a fix for every finding."); return; }
  el.innerHTML = `
    <div class="section-title"><h2>Fix plan</h2><span class="muted small">Ordered by how much risk each fix removes (attack paths broken, assets protected, severity).</span></div>
    <div class="table-wrap"><table><thead><tr><th class="num">#</th><th>Action</th><th>Type</th><th class="num">Paths broken</th><th class="num">Assets protected</th><th>Residual</th></tr></thead><tbody>
    ${items.map((x, i) => `<tr data-i="${i}"><td class="num"><span class="rank">${i + 1}</span></td><td><div class="cell-title">${esc(fixTitle(ctx.scan, x))}</div>${x.title && x.action ? `<div class="cell-sub">${esc(x.action)}</div>` : ""}</td>
      <td>${esc(prettyCategory(x.category))}</td><td class="num">${(x.broken_paths || []).length}</td><td class="num">${x.assets_protected ?? "—"}</td>
      <td>${x.alternatives_remain ? stateBadge("other paths remain", "warn") : stateBadge("closes all linked paths", "ok")}</td></tr>`).join("")}
    </tbody></table></div>`;
  el.querySelector("tbody").onclick = (e) => { const tr = e.target.closest("tr[data-i]"); if (tr) fixDrawer(items[Number(tr.dataset.i)]); };
}
function fixDrawer(x) {
  if (!x) return;
  openDrawer(x.title || "Remediation", `
    <div class="block"><h4>Action</h4><p>${esc(x.action || "—")}</p></div>
    ${kv([["Type", esc(prettyCategory(x.category))], ["Paths broken", esc((x.broken_paths || []).length)], ["Assets protected", esc(x.assets_protected ?? "—")], ["Other paths remain", x.alternatives_remain ? "Yes" : "No"], ["Effort", esc(x.effort || "")], ["ID", `<span class="mono small">${esc(x.remediation_id || "")}</span>`]])}
    ${x.rationale || x.reason ? `<div class="block"><h4>Why this is ranked here</h4><p>${esc(x.rationale || x.reason)}</p></div>` : ""}
    ${(x.finding_ids || []).length ? `<div class="block"><h4>Findings fixed</h4><p class="mono small">${x.finding_ids.map(esc).join(", ")}</p></div>` : ""}`);
}

/* ---------------- AI analyst ---------------- */
export function aiView(ctx, el) {
  el.innerHTML = `<div class="section-title"><h2>AI analyst</h2><span class="muted small">The AI only explains saved results. Every claim is checked against the evidence; if the model fails, a rule-based summary is used instead.</span></div><div data-ai><div class="skeleton" style="width:60%"></div><div class="skeleton"></div><div class="skeleton" style="width:80%"></div></div>`;
  const box = el.querySelector("[data-ai]");
  let timer;
  const controls = (status) => `
    <div class="card" style="margin-bottom:16px"><div class="toolbar" style="margin:0">
      <label class="muted small">Model&nbsp;<select data-provider><option value="">Default (${esc(status?.provider || "local")})</option><option value="ollama">Local · Ollama</option><option value="nvidia">Cloud · NVIDIA Nemotron</option><option value="nvidia_mistral">Cloud · NVIDIA Mistral</option><option value="deepseek">Cloud · DeepSeek</option></select></label>
      <label class="muted small" data-cloud hidden><input type="checkbox" data-confirm> I agree to send this assessment's evidence to the cloud provider</label>
      <button class="btn btn-primary btn-sm" data-generate>Generate analysis</button>
      <span class="muted small">${status ? (status.usable ? `Default model ready: ${esc(status.provider)} · ${esc(status.model || "")}` : `Default model unavailable: ${esc(status.reason || "")}`) : ""}</span>
    </div></div>`;
  const render = async () => {
    const [status, result] = await Promise.all([api("/api/ai/status").catch(() => null), api(`/api/scan/${ctx.scan.id}/ai-analysis`, { fresh: true }).catch((e) => ({ status: "error", error: e.message }))]);
    if (!el.isConnected) return;
    let body = "";
    if (result.status === "pending") { body = `<div class="card">${stateBadge("Generating…", "warn")} <span class="muted">The model is writing the analysis. This page refreshes on its own.</span><div class="skeleton" style="margin-top:14px"></div><div class="skeleton" style="width:70%"></div></div>`; timer = setTimeout(render, 2500); }
    else if (result.status === "ready" && result.analysis) body = analysisHtml(result);
    else if (result.status === "failed" || result.status === "error") body = `<div class="notice bad">${esc(result.error || "Analysis failed.")}</div>`;
    else body = empty("No AI analysis yet", "Generate one with the button above. The deterministic findings are complete without it.");
    box.innerHTML = controls(status) + body;
    const provider = box.querySelector("[data-provider]");
    provider.onchange = () => { box.querySelector("[data-cloud]").hidden = !["nvidia", "nvidia_mistral", "deepseek"].includes(provider.value); };
    box.querySelector("[data-generate]").onclick = async () => {
      const payload = provider.value ? { provider: provider.value, cloud_confirmed: box.querySelector("[data-confirm]").checked } : undefined;
      try {
        await apiSend(`/api/scan/${ctx.scan.id}/ai-analysis?refresh=1`, "POST", payload);
        toast("AI analysis started");
        clearTimeout(timer); render();
      } catch (e) { toast(e.message); }
    };
  };
  render();
  return () => clearTimeout(timer);
}
function analysisHtml(r) {
  const a = r.analysis || {};
  const risk = String(a.overall_risk || "").toLowerCase();
  return `
    <div class="card" style="margin-bottom:16px">
      <div class="ai-meta" style="margin-bottom:12px">${risk ? `<span class="badge sev sev-${sevKey(risk)}">overall ${esc(risk)}</span>` : ""}
        ${stateBadge(r.source === "fallback" ? "Rule-based fallback (model output not used)" : `Written by ${r.provider} · ${r.model}`, r.source === "fallback" ? "warn" : "ok")}
        ${stateBadge(`revision ${r.revision ?? 1}`)}${r.saved_at ? stateBadge(fmtDate(r.saved_at)) : ""}</div>
      <p class="ai-summary">${esc(a.executive_summary || "")}</p>
      ${a.attack_chain_summary ? `<p class="muted">${esc(a.attack_chain_summary)}</p>` : ""}
    </div>
    <div class="grid cols-2">
      <div class="card"><div class="card-head"><h3>Attack stories</h3></div><div class="prose">${(a.path_narratives || []).map((p) => `<p><b>${esc(p.headline || "")}</b><br>${esc(p.attacker_narrative || "")}${p.likelihood ? ` <span class="badge state-neutral">${esc(p.likelihood)}</span>` : ""}</p>`).join("") || '<p class="muted">No path narratives.</p>'}</div></div>
      <div class="card"><div class="card-head"><h3>Recommended order</h3></div><div class="list">${(a.remediation_plan || []).map((s, i) => `<div class="list-row" style="cursor:default"><span class="rank">${s.priority ?? i + 1}</span><div class="grow"><div class="title" style="white-space:normal">${esc(s.finding_title || s.action)}</div><div class="sub" style="white-space:normal">${esc(s.action || "")}${s.breaks_path ? ` · ${esc(s.breaks_path)}` : ""}</div></div>${s.effort ? stateBadge(s.effort) : ""}</div>`).join("") || '<p class="muted">No plan.</p>'}</div></div>
    </div>`;
}

/* ---------------- Changes ---------------- */
export async function changesView(ctx, el) {
  el.innerHTML = `<div class="section-title"><h2>Changes since an earlier scan</h2></div><div data-body><div class="skeleton"></div></div>`;
  const body = el.querySelector("[data-body]");
  let history;
  try { history = await api(`/api/scan/${ctx.scan.id}/history`); } catch (e) { body.innerHTML = `<div class="notice bad">${esc(e.message)}</div>`; return; }
  const older = (history.entries || []).filter((x) => x.id !== ctx.scan.id);
  if (!older.length) { body.innerHTML = empty("Nothing to compare yet", `This is the only saved assessment of ${ctx.scan.domain}. Scan it again later to see what changed.`); return; }
  const chosen = ctx.ui.baseline || history.default_baseline_id || older[0].id;
  body.innerHTML = `<div class="toolbar"><label class="muted small">Compare with&nbsp;<select data-base>${older.map((x) => `<option value="${x.id}" ${x.id === chosen ? "selected" : ""}>#${x.id} · ${fmtDate(x.finished_at)} · ${plural(x.finding_count ?? 0, "finding")}</option>`).join("")}</select></label></div><div data-cmp></div>`;
  const draw = async (baseline) => {
    ctx.ui.baseline = baseline;
    const out = body.querySelector("[data-cmp]");
    out.innerHTML = `<div class="skeleton"></div>`;
    let c;
    try { c = await api(`/api/scan/${ctx.scan.id}/history/compare/${baseline}`); } catch (e) { out.innerHTML = `<div class="notice bad">${esc(e.message)}</div>`; return; }
    const sections = ["findings", "assets", "exposure", "technologies", "vulnerabilities", "attack_paths", "remediations"];
    const tone = { NEW: "bad", CHANGED: "warn", RESOLVED: "ok", REMOVED: "ok", PERSISTENT: "neutral", NOT_REASSESSED: "neutral" };
    const sc = c.scores || {};
    out.innerHTML = `
      ${c.comparability?.state && c.comparability.state !== "COMPARABLE" ? `<div class="notice warn"><b>Comparison confidence: ${esc(c.comparability.state)}</b><span>${esc((c.comparability.reasons || []).slice(0, 3).join(" · "))}</span></div>` : ""}
      <div class="grid cols-4">${sections.slice(0, 4).map((s) => `<div class="card kpi"><span class="label">${esc(prettyCategory(s))}</span><div class="ai-meta">${Object.entries(c[s]?.counts || {}).map(([k, v]) => stateBadge(`${v} ${k.toLowerCase().replace(/_/g, " ")}`, tone[k] || "neutral")).join("") || '<span class="muted small">No change recorded</span>'}</div></div>`).join("")}</div>
      ${sc.baseline || sc.current ? `<div class="card" style="margin-top:16px">${kv([["Risk before", esc(sc.baseline?.overall_risk ?? "—")], ["Risk now", esc(sc.current?.overall_risk ?? "—")]])}</div>` : ""}
      <div class="card" style="margin-top:16px"><div class="card-head"><h3>Important changes</h3><span class="hint">${plural(c.major_change_count || 0, "major change")}</span></div>
        <div class="list">${(c.important_changes || []).map((x) => `<div class="list-row" style="cursor:default">${stateBadge(x.state, tone[x.state] || "neutral")}<div class="grow"><div class="title">${esc(changeTitle(c, x))}</div><div class="sub" style="white-space:normal">${esc(prettyCategory(x.section))} · ${esc(x.reason || "")}</div></div></div>`).join("") || '<p class="muted">No important change.</p>'}</div></div>`;
  };
  body.querySelector("[data-base]").onchange = (e) => draw(Number(e.target.value));
  draw(chosen);
}
function changeTitle(c, x) {
  for (const r of c[x.section]?.records || []) {
    const item = (r.current?.length ? r.current : r.baseline || [])[0];
    if (item && (r.identity === x.identity || item.finding_id === x.identity || item.asset_id === x.identity)) return item.title || item.hostname || item.name || x.identity;
  }
  return x.identity;
}

/* ---------------- Report ---------------- */
export async function reportView(ctx, el) {
  el.innerHTML = `<div class="section-title"><h2>PDF report</h2></div><div data-body><div class="skeleton"></div></div>`;
  let o;
  try { o = await api(`/api/scan/${ctx.scan.id}/report-options`); } catch (e) { el.querySelector("[data-body]").innerHTML = `<div class="notice bad">${esc(e.message)}</div>`; return; }
  el.querySelector("[data-body]").innerHTML = `
    <div class="card" style="max-width:640px"><form data-form class="stack">
      <label class="stack" style="gap:6px"><b>Report type</b><select name="type">${o.types.map((t) => `<option value="${esc(t)}">${t === "executive" ? "Executive (short, for managers)" : t === "technical" ? "Technical (full detail)" : esc(t)}</option>`).join("")}</select></label>
      <label class="stack" style="gap:6px"><b>Classification</b><select name="classification">${o.classifications.map((c) => `<option>${esc(c)}</option>`).join("")}</select></label>
      <label class="map-toggle" style="color:var(--text)"><span>Include the saved AI analysis${o.ai_revisions?.length ? "" : " <span class='muted'>(none saved)</span>"}</span><input type="checkbox" name="include_ai" ${o.default_include_ai ? "checked" : ""} ${o.ai_revisions?.length ? "" : "disabled"}></label>
      <label class="map-toggle" style="color:var(--text)"><span>Include changes since the previous scan</span><input type="checkbox" name="include_history" ${o.default_include_history ? "checked" : ""}></label>
      <div><button class="btn btn-primary">Download PDF</button></div>
      <p class="muted small">The report is built from this saved assessment only; nothing is scanned again.</p>
    </form></div>`;
  el.querySelector("[data-form]").onsubmit = async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const q = new URLSearchParams({ type: f.get("type"), classification: f.get("classification"), include_ai: f.get("include_ai") ? "1" : "0", include_history: f.get("include_history") ? "1" : "0" });
    if (f.get("include_history")) {
      // The report needs an explicit baseline: use the one chosen on the Changes tab, else the default.
      const history = await api(`/api/scan/${ctx.scan.id}/history`).catch(() => null);
      const baseline = ctx.ui.baseline || history?.default_baseline_id || (history?.entries || []).find((x) => x.id !== ctx.scan.id)?.id;
      if (!baseline) { toast("There is no earlier scan of this target to compare with."); return; }
      q.set("baseline", baseline);
    }
    window.location.href = `/api/scan/${ctx.scan.id}/report?${q}`;
    toast("Preparing the PDF…");
  };
}
