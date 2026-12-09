import { filterFindings } from "./finding-filters.js";
import { apiFetch } from "./session.js";
/* Phase 10: saved evidence presentation; backend security contracts remain authoritative. */
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);
const val = (value) => value === void 0 || value === null ? "Not saved" : esc(typeof value === "object" ? JSON.stringify(value) : value);
const button = (kind, id, text, extra = "") => `<button type="button" class="object-link" data-object="${kind}" data-id="${esc(id)}" ${extra}>${esc(text)}</button>`;
const empty = (text) => `<div class="empty-state"><b>${esc(text)}</b><p>Review assessment coverage before interpreting missing results.</p></div>`;
const fields = (object, compact = false) => `<dl class="fact-grid">${Object.entries(object).map(([key, value]) => `<div><dt>${esc(key)}</dt><dd>${compact && typeof value === "number" && Number.isFinite(value) ? `<span title="Saved value: ${esc(value)}">${displayNumber(value)}</span>` : val(value)}</dd></div>`).join("")}</dl>`;
// Presentation helpers never mutate or recompute saved risk or priority.
const severityBadge = (value) => {
  const key = String(value || "unknown").toLowerCase();
  const labels = {critical:"Critical",high:"High",medium:"Medium",low:"Low",info:"Informational",informational:"Informational"};
  return `<span class="severity-badge severity-${labels[key] ? key : "unknown"}"><span aria-hidden="true">${key === "critical" ? "!" : "•"}</span>${labels[key] || "Unknown"}</span>`;
};
const listText = value => {
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "string") {
    try { const items=JSON.parse(value); if(Array.isArray(items)) return items.join(", "); } catch (_) { /* Legacy scalar observation. */ }
  }
  return value;
};
const displayNumber = value => typeof value === "number" && Number.isFinite(value) ? value.toLocaleString("en-US", {maximumFractionDigits:2}) : val(value);
const coverage = (title, value) => `<details class="coverage-record"><summary>${esc(title)}</summary><pre>${esc(JSON.stringify(value ?? { status: "UNKNOWN", reason: "Snapshot not saved" }, null, 2))}</pre></details>`;
const savedFields = (record) => Object.fromEntries(Object.entries(record).filter(([key]) => !key.startsWith("__") && !["x", "y", "z", "vx", "vy", "vz", "index"].includes(key)));
function mapSavedGraph(snapshot, findings = []) {
  if (!snapshot?.available) return { ...snapshot, nodes: [], links: [], paths: [], available: false };
  return {
    ...snapshot,
    nodes: (snapshot.graph?.nodes || []).map((n) => ({
      ...n,
      id: n.node_id,
      name: n.label,
      role: n.type,
      // Shape/color are presentation categories. No risk or confidence is derived.
      severity: n.severity || findings.find((f) => f.finding_id && f.finding_id === n.finding_id)?.severity || "unknown"
    })),
    links: (snapshot.graph?.edges || []).map((e) => ({
      ...e,
      id: e.edge_id,
      label: e.type,
      structural: ["SUBDOMAIN_OF", "RESOLVES_TO", "HOSTS", "RELATED_TO"].includes(e.type)
    })),
    paths: (snapshot.paths || []).map((p) => ({ ...p, nodes: [...p.node_ids], steps: (p.steps || []).map((e) => ({ ...e, from: e.source, to: e.target })) }))
  };
}
function impactMembership(paths, remediation) {
  const effects = new Map((remediation?.path_effects || []).map((e) => [e.path_id, e.status]));
  const edges = /* @__PURE__ */ new Map(), nodes = /* @__PURE__ */ new Map();
  for (const path of paths) {
    const effect = effects.get(path.path_id);
    if (!effect) continue;
    for (const [ids, index] of [[path.edge_ids || [], edges], [path.node_ids || [], nodes]]) {
      for (const id of ids) {
        if (!index.has(id)) index.set(id, /* @__PURE__ */ new Set());
        index.get(id).add(effect);
      }
    }
  }
  return { edges, nodes, effects };
}
function searchIndex(state) {
  const rows = [];
  const add = (kind, id, label, record) => rows.push({ kind, id, label, type: record.type || kind, text: JSON.stringify(savedFields(record)).toLowerCase() });
  for (const a of state.scanRecord?.assets || []) add("assessment-asset", String(a.asset_uid || a.id), a.hostname, a);
  for (const n of state.data?.nodes || []) add("node", n.id, n.name, n);
  for (const f of state.scanRecord?.findings || []) add("finding", f.finding_id, f.title, f);
  for (const s of state.scanRecord?.services || []) add("service", s.observation_id, `${s.hostname} / ${s.ip}:${s.port} ${s.service_name || ""}`, s);
  for (const c of state.scanRecord?.cves || []) add("cve", c.record_id || `${c.cve_id}@${c.hostname}:${c.ip}:${c.port}`, `${c.cve_id} / ${c.hostname}:${c.port}`, c);
  for (const p of state.data?.paths || []) add("path", p.path_id, p.path_id, p);
  for (const r of state.savedFixes || []) add("fix", r.remediation_id, `${r.remediation_id} / ${r.title}`, r);
  return rows;
}
function publishedPolicySummary(email) {
  const policies = [["Published SPF all mechanism", email?.published_spf_all_check], ["Published DMARC policy", email?.published_policy_check]]
    .map(([label, check]) => policySummary(label, check)).join("");
  const verdict = value => value === true ? "decoded" : value === false ? "rejected" : "unknown";
  const selectors = Object.entries(email?.dkim_selectors || {}).map(([selector, observation]) => {
    const check = observation?.key_check;
    if (!check) return "";
    const labels = {DKIM_REVOKED: "Key revoked", DKIM_AMBIGUOUS: "Multiple key records", DKIM_INVALID: "Invalid key", DKIM_PRESENT: "Key decoded", DKIM_NOT_OBSERVED: "No key observed"};
    const label = labels[observation.state || check.selector_state] || "Key status unknown";
    return `<p><strong>DKIM key · ${esc(selector)} · ${label}</strong> · ${esc(check.comparison)} · ReconAI: ${verdict(check.reconai_decodes)} · dkimpy: ${verdict(check.dkimpy_decodes)}${check.status === "Completed" ? "" : ` · ${esc(check.status)}`}</p>`;
  });
  const mx = email?.mx_check;
  const records = rows => (rows || []).map(([priority, host]) => esc(priority) + " " + esc(host)).join(", ");
  const mxLine = mx ? `<p><strong>Published MX routing · ${esc(mx.comparison)}</strong> · ReconAI: ${esc(mx.reconai_status)} ${records(mx.reconai_records)} · dnslib: ${esc(mx.dnslib_status || "unknown")} ${records(mx.dnslib_records)}</p>` : "";
  const spf = email?.published_spf_all_check;
  const posture = spf?.reconai_policy === "pass" ? "<p><strong>SPF permits senders that reach its first all mechanism.</strong></p>" : "";
  const dmarc = email?.dmarc_effective_policy ? `<p>Effective DMARC policy: <strong>${esc(email.dmarc_effective_policy)}</strong></p>` : "";
  return posture + dmarc + policies + selectors.join("") + mxLine;
}
function policySummary(label, check) {
  if (!check) return "";
  return `<details${check.comparison === "Agreement" ? "" : " open"}><summary>${esc(label)} · ${esc(check.reconai_policy ?? "unknown")} · ${esc(check.comparison)}</summary><p>ReconAI: ${esc(check.reconai_policy ?? "unknown")} · checkdmarc: ${esc(check.checkdmarc_policy ?? check.status)}</p></details>`;
}
function tlsTrustSummary(check) {
  const verdict = value => value === true ? "trusted" : value === false ? "rejected" : "unknown";
  const second = check.status === "Completed" ? verdict(check.trusted) : check.status;
  if (check.basis === "captured_chain") {
    return `<p><strong>Captured certificate · ${esc(check.comparison)}</strong> · Local CA store: ${verdict(check.local_ca_trusted)} · SSLyze (Mozilla): ${esc(second)}</p><p>Live TLS connection: ${verdict(check.live_trusted)}</p>`;
  }
  return `<p><strong>TLS trust · ${esc(check.comparison)}</strong> · ReconAI (system): ${verdict(check.native_trusted)} · SSLyze (Mozilla): ${esc(second)}</p>`;
}

function createInvestigation({ state, evidenceValue, elements, onRender, navigate, selectNode, selectPath, selectFix, showFinding, renderAI, refreshAI, checkAI, fetchJson, refreshGraph, renderComparison, pollAI, renderHistory, renderReports }) {
  let revisionRequest = 0;
  const content = elements.dashboardContent;
  const fixes = () => state.savedFixes || [];
  const paths = () => state.data?.paths || [];
  const score = () => state.scanRecord?.scoring_provenance?.breakdown || state.summary?.scoring || {};
  const find = (kind, id) => {
    if (kind === "assessment-asset") return state.scanRecord?.assets?.find((a) => String(a.asset_uid || a.id) === id);
    if (kind === "node") return state.data?.nodes.find((n) => n.id === id);
    if (kind === "finding") return state.scanRecord?.findings?.find((f) => f.finding_id === id);
    if (kind === "path") return paths().find((p) => p.path_id === id);
    if (kind === "fix") return fixes().find((r) => r.remediation_id === id);
    if (kind === "service") return state.scanRecord?.services?.find((s) => s.observation_id === id);
    if (kind === "cve") return state.scanRecord?.cves?.find((c) => (c.record_id || `${c.cve_id}@${c.hostname}:${c.ip}:${c.port}`) === id);
  };
  const objectName = (row, id) => row.path_id || (row.remediation_id ? `${row.remediation_id} · ${row.title || "Saved remediation"}` : null) || row.name || row.title || row.cve_id || (row.observation_id ? `${row.hostname} · ${row.protocol}/${row.port}` : null) || row.hostname || id;
  const objectArea = (kind) => ({path: "Attack Paths", fix: "Remediation", finding: "Attack Surface", node: "Attack Surface", service: "Attack Surface", cve: "Attack Surface", "assessment-asset": "Attack Surface"})[kind];
  function remember(kind, id) {
    if (!find(kind, id)) return;
    state.investigationContext = {kind, id, assessment: state.currentScanId};
    renderContext();
  }
  function renderContext() {
    const host = document.getElementById("investigation-context"), context = state.investigationContext;
    const row = context?.assessment === state.currentScanId ? find(context.kind, context.id) : null;
    host.hidden = !row || state.loading;
    if (!row) return;
    host.innerHTML = `<span>INVESTIGATING · ${esc(objectArea(context.kind))}</span>${button(context.kind, context.id, objectName(row, context.id), 'title="Reopen saved context"')}<button type="button" data-clear-context aria-label="Clear investigation context">×</button>`;
    wire(host);
    host.querySelector("[data-clear-context]").onclick = () => { state.investigationContext = null; host.hidden = true; };
  }
  function renderGuide(group) {
    const host = document.getElementById("investigation-guide");
    host.hidden = !state.scanRecord || state.loading;
    if (host.hidden) return;
    const steps = [["overview", "Posture"], ["findings", "Exposure"], ["paths", "Attack Path"], ["fixes", "Remediate"], ["reports", "Report"]];
    const active = {overview:0, surface:1, paths:2, remediation:3, reports:4}[group];
    const opened = host.querySelector("details")?.open ?? false;
    host.innerHTML = `<details ${opened ? "open" : ""}><summary>Investigation guide <span>Optional · explore in any order</span></summary><nav aria-label="Guided investigation">${steps.map(([section,label], i) => `<button type="button" data-nav="${section}" ${i === active ? 'aria-current="step"' : ""}><span>${i + 1}</span> ${label}</button>`).join("")}</nav></details>`;
    wire(host);
  }
  function significance(kind, row) {
    if (kind === "path") return `<section class="why-matters"><h3>Why this matters</h3><p>This retained modeled route links ${(row.finding_ids || []).length} saved finding(s), with Path Risk ${val(row.risk)} and confidence ${val(row.confidence)}. It is a hypothesis requiring validation, not confirmed compromise.</p></section>`;
    if (kind === "fix") return `<section class="why-matters"><h3>Why this matters</h3><p>Saved priority rank ${val(row.priority_rank)}. The modeled effect records ${val(row.paths_removed)} retained paths broken and ${val(row.paths_weakened)} weakened. Security Score ${val(row.security_score_before)} → ${val(row.security_score_after)} is a modeled outcome; verify after remediation.</p></section>`;
    return "";
  }
  function evidenceSummary(evidence, row) {
    return `<section class="evidence-record-section"><h3>Evidence</h3>${fields({Assessment: state.currentScanId, Source: row.source || row.evidence_source || row.provider || evidence.map(e => e.source || e.payload?.source || e.payload?.evidence_source || "Not saved").join(", ") || "Not saved", Confidence: row.confidence ?? row.match_confidence ?? "Not saved", "Observed state": row.state || row.applicability || "Not saved", "Observed at": row.observed_at || "Not saved"})}<details><summary>Advanced raw evidence (${evidence.length})</summary><pre>${esc(JSON.stringify(evidence, null, 2))}</pre></details></section>`;
  }
  function panel(kind, id) {
    if (state.dashboardTab === "ai") elements.details._returnFocus = document.activeElement;
    const row = find(kind, id);
    if (!row) return;
    remember(kind, id);
    if (kind === "finding") {
      showFinding(row);
      return;
    }
    elements.details.classList.remove("hidden");
    const nodes = state.data?.nodes || [], links = state.data?.links || [];
    const evidenceMap = new Map((state.data?.evidence || []).map((e) => [e.evidence_id, e.payload]));
    const linkedNodes = ["service", "cve"].includes(kind) ? nodes.filter((n) => (n.evidence_refs || []).some((ref) => {
      const payload = evidenceMap.get(ref);
      return kind === "service" ? payload?.observation_id === row.observation_id : row.record_id && payload?.record_id === row.record_id;
    })) : [];
    const related = kind === "node" ? nodes.filter((n) => n.id !== id && (row.asset_id && n.asset_id === row.asset_id || links.some((e) => (e.source?.id || e.source) === id && (e.target?.id || e.target) === n.id || (e.target?.id || e.target) === id && (e.source?.id || e.source) === n.id))) : linkedNodes;
    const relatedPaths = kind === "node" ? paths().filter((p) => p.node_ids.includes(id)) : kind === "fix" ? paths().filter((p) => (row.affected_path_ids || []).includes(p.path_id)) : paths().filter(p => linkedNodes.some(n => p.node_ids.includes(n.id)));
    const relatedFixes = kind === "path" ? fixes().filter((r) => (r.affected_path_ids || []).includes(id)) : kind === "node" && row.finding_id ? fixes().filter((r) => (r.finding_ids || []).includes(row.finding_id)) : [];
    const evidenceIds = row.evidence_refs || [];
    const evidence = (state.data?.evidence || []).filter((e) => evidenceIds.includes(e.evidence_id));
    const assetScore = score().assets?.find((a) => a.asset_id && a.asset_id === row.asset_id);
    const membership = state.inventory?.assets?.find((a) => a.asset_id === row.asset_id);
    elements.detailsContent.innerHTML = `<nav class="context-breadcrumb" aria-label="Investigation breadcrumb"><button data-nav="${kind === "path" ? "paths" : kind === "fix" ? "fixes" : "assets"}">${esc(objectArea(kind))}</button><span>› ${esc(["path", "fix"].includes(kind) ? objectName(row, id) : row.hostname || objectName(row, id))}${kind === "service" ? ` › ${esc(row.protocol)}/${esc(row.port)}` : ""}</span></nav><span class="eyebrow">${esc(kind)} / SAVED CONTEXT</span><h2>${esc(objectName(row, id))}</h2>
            ${assetScore ? fields({ "Asset Risk": assetScore.risk_score }) : ""}${membership ? fields({ "Persistent attribution": membership.confidence, "Analyst Review State": membership.review_state, "First seen": membership.first_seen, "Last seen": membership.last_seen, "Evidence sources": [...new Set((membership.evidence || []).map((e) => e.source))] }) : ""}${row.attribution ? fields({ "Attribution Confidence": row.attribution, "Analyst Review State": "See persistent Digital Footprint" }) : ""}
            ${kind === "fix" ? fixMetrics(row) : kind === "path" ? pathMetrics(row) : fields({ "Identity": id, "Type": row.type, "Confidence": row.confidence, "Asset ID": row.asset_id })}
            ${kind === "node" ? button("node", id, "Focus in explorer", "data-focus-node") : ""}${row.finding_id && kind !== "finding" ? button("finding", row.finding_id, "Inspect finding evidence") : ""}
            ${related.length ? `<h3>Linked observations & relationships</h3>${related.map((n) => button("node", n.id, `${n.type} \xB7 ${n.name}`)).join("")}` : ""}
            ${relatedPaths.length ? `<h3>Saved attack paths</h3>${relatedPaths.map((p) => button("path", p.path_id, p.path_id)).join("")}` : ""}
            ${relatedFixes.length ? `<h3>Saved remediation</h3>${relatedFixes.map((r) => button("fix", r.remediation_id, r.remediation_id)).join("")}` : ""}
            ${kind === "path" || kind === "fix" ? `<h3>Related finding evidence</h3>${(row.finding_ids || []).filter(fid => find("finding", fid)).map(fid => button("finding", fid, find("finding", fid).title)).join("") || '<p>No related finding record is saved.</p>'}` : ""}
            ${kind === "path" ? `<button data-action="trace" data-id="${esc(id)}">Trace in explorer</button>` : ""}
            ${kind === "fix" ? `<button data-action="impact" data-id="${esc(id)}">Show remediation impact</button>` : ""}
            <button data-nav="ai">Open AI Analysis</button><details><summary>Saved facts</summary><pre>${esc(JSON.stringify(savedFields(row), null, 2))}</pre></details>
            ${evidenceSummary(evidence, row)}`;
    wire(elements.detailsContent);
    if (state.dashboardTab === "ai") elements.closeDetails.focus({preventScroll:true});
  }
  function routeStrip(p) {
    return `<ol class="route-strip" aria-label="Ordered saved route">${(p.node_ids || []).map(id => {
      const node = (state.data?.nodes || []).find(n => n.id === id);
      return `<li><small>${esc((node?.type || "Saved node").replaceAll("_", " "))}</small>${button("node", id, node?.name || id)}</li>`;
    }).join("")}</ol>`;
  }
  function linkedPathsForCVE(record) {
    // Link using saved record IDs; a CVE name alone is not an asset association.
    if (!record.record_id) return [];
    const evidence = new Set((state.data?.evidence || []).filter(e => e.payload?.record_id === record.record_id).map(e => e.evidence_id));
    const nodes = new Set((state.data?.nodes || []).filter(n => (n.evidence_refs || []).some(id => evidence.has(id))).map(n => n.id));
    return paths().filter(p => (p.node_ids || []).some(id => nodes.has(id)));
  }
  function assetTable(rows) {
    const filtered = filterRows(rows);
    return `<div class="inventory-table-wrap" role="region" aria-label="Asset inventory" tabindex="0"><table class="inventory-table"><caption>${filtered.length} of ${rows.length} saved graph identities · Select an identity for its evidence and relationships</caption><thead><tr><th scope="col">Identity / type</th><th scope="col">Observed IPs</th><th scope="col">Services / technologies</th><th scope="col">Asset Risk</th><th scope="col">Paths on this asset</th><th scope="col">Last seen / review</th></tr></thead><tbody>${filtered.map(n => {
      const a = (state.scanRecord.assets || []).find(a => a.asset_uid === n.asset_id || a.hostname === n.name);
      const membership = state.inventory?.assets?.find(a => a.asset_id === n.asset_id);
      const services = (state.scanRecord.services?.length ? state.scanRecord.services : (state.scanRecord.ports || []).map(p => ({...p,hostname:p.host,protocol:p.protocol || "tcp",state:p.state || "not recorded"}))).filter(s => a && s.hostname === a.hostname);
      const tech = (state.scanRecord.technologies || []).filter(t => a && t.hostname === a.hostname);
      const risk = score().assets?.find(a => n.asset_id && a.asset_id === n.asset_id)?.risk_score;
      return `<tr><td>${button("node", n.id, n.name)}<small>${esc(n.type)} · Assessment Attribution: ${esc(n.attribution || "Not saved")}</small></td><td>${val(listText(a?.ip_addresses || n.ip_addresses || (n.type === "IP_ADDRESS" ? [n.name] : null)))}</td><td>${services.length ? services.map(s => `<span class="endpoint-chip">${esc(s.port)}/${esc(s.protocol)} · ${esc(s.state)}</span>`).join("") : '<span class="muted">No linked service observations</span>'}<small>${tech.length ? esc([...new Set(tech.map(t=>t.name))].join(", ")) : "Technology not saved"}</small></td><td class="numeric">${displayNumber(risk)}</td><td>${paths().filter(p=>(p.node_ids || []).some(id => id===n.id || n.asset_id && state.data.nodes.some(other=>other.id===id && other.asset_id===n.asset_id))).map(p=>button("path",p.path_id,p.path_id)).join("") || "No saved links"}</td><td>${val(membership?.last_seen)}<small>${esc(membership?.review_state || "Not reviewed here")}</small></td></tr>`;
    }).join("") || '<tr><td colspan="6">No assets matched this filter. Clear filters to see all saved identities.</td></tr>'}</tbody></table></div>`;
  }
  function pathCard(path, index) {
    return `<article class="path-card path-summary ${index === state.activePathIndex ? 'selected' : ''}" data-path-id="${esc(path.path_id)}">
      <div class="path-summary-heading"><span class="path-rank">Saved rank ${index + 1}</span><span class="path-model-label">Modeled hypothesis</span></div>
      <button type="button" data-action="trace" data-id="${esc(path.path_id)}" aria-pressed="${index === state.activePathIndex}">${esc(path.path_id)}</button>
      <p class="path-entry">${esc(path.entry?.hostname || 'Entry host not saved')}${path.entry?.port != null ? ':'+esc(path.entry.port) : ''}</p>
      <p>${esc((path.objectives || []).join(' ') || 'Conditional objective not saved.')}</p>
      ${fields({'Path Risk':path.risk,'Confidence':path.confidence,'Saved steps':path.edge_ids?.length},true)}
      <div class="path-mitre">${(path.mitre_mappings || []).map(m=>`<span>${esc(m.technique_id)}${m.technique_name?' · '+esc(m.technique_name):''}</span>`).join('') || 'No MITRE mapping saved'}</div>
      ${button('path',path.path_id,'Inspect path evidence')}
    </article>`;
  }
  function selectedPath(path) {
    const nodeLink = id => `<span class="path-endpoint">${button('node',id,(state.data?.nodes || []).find(n=>n.id===id)?.name || id)}<small>${esc(id)}</small></span>`;
    const steps = path.steps || [];
    const relatedFixes = fixes().filter(f=>(f.affected_path_ids || []).includes(path.path_id));
    return `<section class="selected-path-detail" aria-label="Selected saved attack path"><header class="selected-path-heading"><span class="eyebrow">SELECTED SAVED ROUTE</span><h2>${esc(path.path_id)}</h2></header>
      ${routeStrip(path)}${pathMetrics(path)}
      <details class="validation-checklist" open><summary>Ordered saved path & evidence</summary><ol class="path-step-list">${steps.map((step,index)=>`<li><span class="path-step-number">${index+1}</span><div><h3>${esc((step.type || 'Saved relationship').replaceAll('_',' '))}</h3><div class="path-step-endpoints">${nodeLink(step.from || step.source)}<span aria-hidden="true">→</span>${nodeLink(step.to || step.target)}</div><p>${esc(step.reason || 'Relationship explanation not saved.')}</p><small>Saved relationship confidence: ${val(step.confidence)} · Evidence references: ${step.evidence_refs?.length ?? 0}</small></div></li>`).join('') || '<li>Ordered relationship records were not saved.</li>'}</ol>
      <h3>Validation required</h3><ul class="path-prerequisites">${(path.verification_required || []).map(text=>`<li>${esc(text)}</li>`).join('') || '<li>No validation checklist saved. Do not infer that prerequisites are satisfied.</li>'}</ul></details>
      <section class="path-linked-evidence"><h3>Supporting findings</h3>${(path.finding_ids || []).filter(id=>find('finding',id)).map(id=>button('finding',id,find('finding',id).title || id)).join('') || '<p>No linked finding record is available.</p>'}<h3>Related saved remediation</h3>${relatedFixes.map(f=>button('fix',f.remediation_id,`Priority ${f.priority_rank} · ${f.title || f.remediation_id}`)).join('') || '<p>No remediation is linked to this path in the saved snapshot.</p>'}<p>Remediation effects are modeled; no change has been deployed.</p></section></section>`;
  }
  function pathMetrics(p) {
    return significance("path", p) + fields({
      "AP ID": p.path_id,
      "Entry": p.entry ? `${p.entry.hostname} / ${p.entry.ip}:${p.entry.port} ${p.entry.protocol}` : null,
      "Path Risk": p.risk,
      "Confidence": p.confidence,
      "Terminal finding": (p.finding_ids || []).join(", "),
      "MITRE": (p.mitre_mappings || []).map((m) => `${m.technique_id} \xB7 ${m.technique_name}`).join(" / ") || "None saved",
      "Conditional objective": (p.objectives || []).join(" "),
      "Step count": p.edge_ids?.length
    });
  }
  function fixMetrics(r) {
    return `${significance("fix", r)}<div class="modeled-label">MODELED REMEDIATION EFFECT \xB7 not deployed</div>${fields({
      "RM ID": r.remediation_id,
      "Priority rank": r.priority_rank,
      "Finding Risk": r.finding_risk,
      "Path Impact": r.path_impact_score,
      "Priority Score": r.priority_score,
      "Risk before \u2192 after": `${r.risk_before} \u2192 ${r.risk_after}`,
      "Security Score before \u2192 after": `${r.security_score_before} \u2192 ${r.security_score_after}`,
      "Paths affected": r.path_count,
      "Retained paths broken": r.paths_removed,
      "Retained paths weakened": r.paths_weakened,
      "Paths before": r.paths_before,
      "Paths after": r.paths_after,
      "Confidence": r.confidence,
      "Completeness": r.completeness?.status
    })}
            <div class="effect-list">${(r.path_effects || []).map((e) => `<div class="effect-${esc(e.status)}"><b>${esc(e.status)}</b> ${button("path", e.path_id, e.path_id)}<p>${esc(e.reason || "")}</p></div>`).join("")}</div>`;
  }
  function welcome() {
    const role = document.body.dataset.userRole;
    const failed = state.loadError || state.scanListError;
    if (failed) return `<section class="journey-empty" role="alert"><span class="eyebrow">ASSESSMENT UNAVAILABLE</span><h1>Return to saved evidence</h1><p>${esc(failed)}</p><p>This request did not establish a clean result. Retry, or choose another assessment from History. If access was denied, ask your administrator to review your account.</p><button data-action="${state.currentScanId ? 'retry-load' : 'retry-scans'}">Retry ${state.currentScanId ? 'assessment' : 'assessment list'}</button><button data-nav="history">Open history</button></section>`;
    if (role === 'viewer') {
      return `<section class="journey-empty"><h1>No saved assessment selected</h1>
        <p>Open History to choose a saved assessment. New results appear after an analyst completes a scan.</p>
        <button data-nav="history">Open history</button></section>`;
    }
    const instruction = role === 'admin'
      ? 'Enter a domain you own or have permission to assess, then confirm permission in the scan form.'
      : 'Enter a domain covered by your approved scope and its permission reference.';
    return `<section class="journey-empty"><h1>Start your first investigation</h1>
      <p>${instruction} Choose a scan depth and review the target before starting.</p>
      <button data-action="new-scan">Start a scan</button>
      <p class="journey-note">Once the result is saved, open a finding to see the observation behind it.</p></section>`;
  }
  function overview() {
    const s = score(), contributors = s.top_contributors || [], r = fixes()[0], top = contributors[0];
    const findings = state.scanRecord.findings || [];
    const finding = top?.finding_id && findings.find(f => f.finding_id === top.finding_id);
    const findingIds = fix => [...new Set([...(fix.finding_ids || []), fix.finding_id].filter(Boolean))];
    const linkedFix = finding && fixes().find(fix => findingIds(fix).includes(finding.finding_id));
    const saved = evidenceValue(finding?.evidence);
    const evidence = saved && typeof saved === "object" && !Array.isArray(saved) ? saved : {};
    // Prefer the measurement most relevant to this kind of finding.
    const preferred = {port:["service","ip"], tls:["days_remaining","not_after"], email:["policy","dmarc","spf"],
      technology:["technology","version"], cve:["cpe","vector"]};
    const keys = [...new Set([...(preferred[finding?.category] || []), ...Object.keys(evidence)])];
    const key = keys.find(k => ["string","number","boolean"].includes(typeof evidence[k]) && String(evidence[k]).trim());
    const observation = key
      ? key.replaceAll("_", " ") + " · " + String(evidence[key]).slice(0, 200)
      : typeof saved === "string" && saved.trim() ? saved.trim().slice(0, 200) : null;
    const fixTargets = r ? findingIds(r).map(id => {
      const target = findings.find(f => f.finding_id === id);
      return target ? button("finding", id, [target.title, target.hostname].filter(Boolean).join(" · ")) : esc(id);
    }) : [];
    const hasScore = s.security_score !== undefined && s.security_score !== null;
    const metric = (label, value, suffix = "") => `<div class="overview-metric${label === "Security Score:" && !hasScore ? " unavailable" : ""}"><span>${label}</span><strong>${val(value)}${suffix}</strong></div>`;
    return `<header class="view-heading"><h1>Assessment overview</h1><p>${esc(state.scanRecord.domain)} · Assessment #${esc(state.currentScanId)}</p>${state.scanRecord.status === "PARTIAL" ? '<p class="assessment-note">Partial assessment · Collection was incomplete. Review coverage before interpreting the findings.</p>' : ""}<button data-nav="explorer">Open map</button></header>
      <div class="decision-grid"><section><span class="eyebrow">TOP RISK</span><h2>${top ? esc(top.title) : "No saved risk contributor"}</h2>${top ? `<p>${esc(top.hostname)} · Finding Risk ${displayNumber(top.risk_score ?? s.findings?.find(f => f.finding_id === top.finding_id)?.risk_score)}</p><div class="overview-observation"><strong>Saved evidence</strong><p>${observation ? esc(observation) : "No observation detail available in this record."}</p></div>${finding ? button("finding", top.finding_id, "Inspect risk evidence") : ""}${linkedFix && linkedFix !== r ? button("fix", linkedFix.remediation_id, "Linked fix · " + linkedFix.title) : ""}` : '<p>Review the findings and collection coverage for this assessment.</p>'}<button data-nav="findings">All findings →</button></section>
      <section><span class="eyebrow">${r && linkedFix === r ? "FIX FOR THIS FINDING" : "ASSESSMENT REMEDIATION PRIORITY"}</span><h2>${esc(r?.title || "No saved remediation")}</h2>${r ? `<p>${esc(r.action)}</p>${linkedFix !== r ? '<div class="overview-observation"><strong>Applies to</strong><p>' + (fixTargets.join(" · ") || "Finding link unavailable in this assessment.") + '</p></div>' : ""}${fields({"Priority": r.priority_rank, "Finding Risk": r.finding_risk, "Path Impact": r.path_impact_score}, true)}${button("fix", r.remediation_id, "Inspect remediation & modeled impact")}` : '<p>No remediation snapshot was saved for this assessment.</p>'}<button data-nav="fixes">All prioritized fixes →</button></section></div>
      <section id="scoring-summary" class="overview-summary">
        <div class="overview-metrics">${metric("Security Score:", hasScore ? s.security_score : "Unavailable", hasScore ? '<small>/100</small>' : "")}${metric("Overall Risk:", s.risk_score ?? state.scanRecord?.risk_score, '<small>/100</small>')}${metric("Assets", state.scanRecord?.assets?.length)}${metric("Findings", state.scanRecord?.findings?.length)}${metric("Attack Paths", state.data?.available ? paths().length : "Unavailable")}</div>
        ${!hasScore ? '<p class="missing-score">Historical assessment does not contain a saved scoring snapshot.</p>' : `<p>${esc(s.rating || "Rating unavailable")}</p>`}
        <p>Assessment confidence: <b>${esc(s.confidence?.state || "UNKNOWN")}</b></p>
      </section>
      <nav class="dashboard-next-actions" aria-label="Assessment next actions"><button data-nav="findings"><span class="dashboard-action-number">01</span><span><b>Review the findings</b><small>Inspect the evidence behind the risk</small></span><span aria-hidden="true">↗</span></button><button data-nav="changes"><span class="dashboard-action-number">02</span><span><b>Compare assessments</b><small>Understand changes and coverage</small></span><span aria-hidden="true">↗</span></button><button data-nav="reports"><span class="dashboard-action-number">03</span><span><b>Share the assessment</b><small>Prepare an evidence-backed report</small></span><span aria-hidden="true">↗</span></button></nav>
      <section class="exposure-triage" aria-label="Finding severity distribution"><div><span class="eyebrow">FINDING SEVERITY</span><p>Severity describes the finding. Saved paths and priority add context.</p></div><div class="severity-distribution">${["critical","high","medium","low","info","unknown"].map(level => {
        const count = (state.scanRecord.findings || []).filter(f => (f.severity || "unknown").toLowerCase() === level).length;
        return `<button type="button" data-severity-filter="${level}" title="Review ${level} findings">${severityBadge(level)}<b>${count}</b></button>`;
      }).join("")}</div></section>
      <section class="overview-path"><span class="eyebrow">ATTACK PATH TO INVESTIGATE</span><h2>${esc(paths()[0]?.path_id || "No saved attack paths")}</h2>${paths()[0] ? `<p>Saved Path Risk ${val(paths()[0].risk)} · Confidence ${val(paths()[0].confidence)} · ${esc(paths()[0].entry?.hostname || "Entry not saved")}</p><button data-action="trace" data-id="${esc(paths()[0].path_id)}">View attack path</button>` : `<p>${state.data?.available ? "No retained modeled routes were saved. This does not prove the target is secure." : "This assessment does not contain an available saved attack graph snapshot."}</p><button data-nav="findings">Review saved findings</button>`}</section>
      <section class="coverage-section"><h2>Coverage / Assessment Confidence</h2><p>${esc(s.confidence?.state || "UNKNOWN")} · Missing or incomplete checks limit what this assessment can establish.</p>${coverage("Assessment checks", state.scanRecord?.completeness)}${coverage("Graph coverage / truncation", state.data?.completeness)}${coverage("Remediation coverage", state.scanRecord?.remediation_provenance?.completeness)}</section>
      <details class="advanced-scoring"><summary>Score explanation and coverage</summary><p>Engine version: ${esc(s.engine_version || "Not saved")}</p><h3>Main negative contributors</h3>${contributors.map(c => `<p>${button("finding", c.finding_id, c.title)} · ${esc(c.hostname)} · Finding Risk ${val(c.risk_score)}</p>`).join("")}${coverage("Scoring coverage", s.confidence)}<h2>Risk factors</h2><div class="factor-list">${(s.factors || []).map(f => `<article><h3>${esc(f.name || f.factor)}</h3>${fields({"Risk Score": f.risk_score, "Security Score": f.security_score, "Findings": f.finding_count})}<details><summary>Saved contributors</summary><pre>${esc(JSON.stringify(f.top_contributors || [], null, 2))}</pre></details></article>`).join("") || empty("Factor breakdown not saved")}</div></details>`;
  }
  function footprint(url) {
    const inv = state.inventory, canReview = ["admin", "analyst"].includes(document.body.dataset.userRole);
    const assets = inv?.assets || [];
    return `<header class="view-heading"><span class="eyebrow">ATTACK SURFACE / PERSISTENT INVENTORY</span><h1>Digital Footprint</h1><p>Attribution describes observed associations, not verified ownership. Analyst confirmation never grants scan authorization. Excluded assets retain their history.</p></header>
      ${state.inventoryError ? `<p class="load-error">Inventory could not load: ${esc(state.inventoryError)}</p><button data-action="retry-load">Retry assessment</button>` : ""}
      ${inv ? `<h2>${esc(inv.target.root)}</h2><section class="view-filters" aria-label="Inventory filters"><label>Search saved inventory<input id="footprint-search" type="search"></label><label>Attribution Confidence<select id="footprint-confidence"><option value="">All</option>${["CONFIRMED", "LIKELY", "POSSIBLE", "UNKNOWN"].map(v => `<option>${v}</option>`).join("")}</select></label><label>Analyst Review State<select id="footprint-review"><option value="">All</option>${["UNREVIEWED", "CONFIRMED", "EXCLUDED"].map(v => `<option>${v}</option>`).join("")}</select></label><button id="footprint-clear">Clear filters</button><p id="footprint-matched" role="status"></p></section>
      <p id="footprint-message" role="status"></p><div class="object-grid">${assets.map(a => `<article class="footprint-asset" data-asset="${esc(a.asset_id)}" data-confidence="${esc(a.confidence)}" data-review="${esc(a.review_state)}"><h2>${esc(a.value)}</h2><p>${esc(a.asset_type)} · Attribution: <strong>${esc(a.confidence)}</strong> · Analyst: <strong data-review-state>${esc(a.review_state)}</strong></p><p>${esc(a.explanation)}</p><details><summary>Evidence and observations (${a.evidence?.length || 0})</summary><p>First seen ${esc(a.first_seen)} (assessment ${esc(a.first_assessment)})<br>Last seen ${esc(a.last_seen)} (assessment ${esc(a.last_assessment)})</p>${(a.evidence || []).map(e => `<p>${esc(e.source)} · ${esc(e.evidence_type)} · Assessment ${esc(e.scan_id)} · ${esc(e.observed_at)}</p><pre>${esc(JSON.stringify(e.payload, null, 2))}</pre>`).join("")}</details>
      ${canReview ? `<form class="footprint-review" data-target="${esc(inv.target.target_id)}" data-asset="${esc(a.asset_id)}"><label>Decision<select name="action" aria-label="Decision for ${esc(a.value)}"><option value="confirm">Confirm association</option><option value="exclude">Exclude association</option>${a.review_state === "EXCLUDED" ? '<option value="restore">Restore for review</option>' : ""}</select></label><label>Reason<input name="reason" required maxlength="2000" aria-label="Reason for ${esc(a.value)}"></label><button>Save decision</button></form>` : ""}
      <details><summary>Review and discovery history</summary>${(inv.events || []).filter(e => e.asset_id === a.asset_id).map(e => `<p>${esc(e.occurred_at)} · ${esc(e.event_type)}<br>${esc(e.reason)}${e.actor_id ? ` · Account ${esc(e.actor_id)}` : ""}</p>`).join("")}</details></article>`).join("") || empty("No saved inventory assets")}</div><details><summary>Relationships (${inv.relationships?.length || 0})</summary>${(inv.relationships || []).map(r => `<p>${esc(assets.find(a => a.asset_id === r.from_asset_id)?.value)} → ${esc(r.relationship_type)} → ${esc(assets.find(a => a.asset_id === r.to_asset_id)?.value)}</p>`).join("")}</details>` : empty("No persistent inventory is available for this assessment")}
      <details><summary>Other target inventories</summary><p>Use the inventory target picker to review any saved root target.</p><a href="${esc(url)}">Open inventory target picker →</a></details>`;
  }
  function render() {
    const openedAI = [...content.querySelectorAll(".ai-provenance[open],.ai-revisions[open]")].map(el => el.className);
    const section = state.dashboardTab;
    const footprintURL = state.inventory?.target?.target_id ? `/footprint?target=${encodeURIComponent(state.inventory.target.target_id)}` : "/footprint";
    const footprintLink = document.getElementById("open-footprint");
    if (footprintLink) footprintLink.href = footprintURL;
    const selected = state.loading ? null : state.scanRecord;
    const identity = {
      "workspace-target": state.loading ? "Loading selected assessment…" : selected?.domain || "Choose an assessment",
      "workspace-assessment-id": selected ? `#${state.currentScanId}` : "Not selected",
      "workspace-started": selected?.started_at || "Not saved",
      "workspace-status": state.loading ? "LOADING" : selected?.status || (state.loadError ? "UNAVAILABLE" : "NO ASSESSMENT"),
      "workspace-risk": selected && (score().risk_score ?? selected.risk_score) != null ? `${displayNumber(score().risk_score ?? selected.risk_score)} / 100` : "Unavailable"
    };
    Object.entries(identity).forEach(([id, value]) => { document.getElementById(id).textContent = value; });
    document.querySelectorAll('[data-workspace-view]').forEach(button => {
      const active = button.dataset.workspaceView === section;
      button.setAttribute('aria-pressed', String(active));
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    const mapHeader = document.getElementById("map-context-header");
    const inspector = document.getElementById("inspector");
    const summary = document.querySelector(".assessment-summary");
    const navigation = document.querySelector(".assessment-navigation");
    if (section === "explorer") {
      if (summary.parentElement !== mapHeader) mapHeader.append(summary);
    } else if (summary.parentElement === mapHeader) {
      inspector.prepend(summary);
    }
    const shell = document.getElementById("shell-navigation");
    if (navigation.parentElement !== shell) shell.insertBefore(navigation, shell.querySelector(".shell-account"));
    mapHeader.hidden = section !== "explorer";
    document.body.dataset.section = section;
    document.body.dataset.graphMode = state.graphMode || "surface";
    document.getElementById("inspector").setAttribute("aria-hidden", "false");
    const group = ["footprint", "assets", "services", "vulnerabilities", "findings"].includes(section) ? "surface" : ["paths", "explorer"].includes(section) ? "paths" : ["fixes", "impact"].includes(section) ? "remediation" : section;
    document.querySelectorAll('[data-global]').forEach(button => {
      const active = section === button.dataset.global;
      button.setAttribute('aria-pressed', String(active));
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    renderGuide(group);
    renderContext();
    content.removeAttribute("aria-labelledby");
    document.querySelectorAll("[data-tab],[data-primary],[data-utility]").forEach(b => {
      const active = b.dataset.tab ? b.dataset.tab === section && (!b.dataset.dimension || b.dataset.dimension === state.viewMode) : (b.dataset.primary || b.dataset.utility) === group;
      b.classList.toggle("active", active);
      if (!b.dataset.tab) {
        if (active) b.setAttribute("aria-current", "page");
        else b.removeAttribute("aria-current");
      }
      b.setAttribute(b.dataset.tab ? "aria-selected" : "aria-pressed", String(active));
      b.id ||= `investigation-${b.dataset.tab ? "tab" : b.dataset.primary ? "section" : "utility"}-${b.dataset.tab || b.dataset.primary || b.dataset.utility}-${b.dataset.dimension || "view"}`;
      if (b.dataset.tab) {
        b.hidden = b.dataset.group !== group;
        b.setAttribute("tabindex", active ? "0" : "-1");
      }
      if (active) content.setAttribute("aria-labelledby", b.id);
    });
    const destination = section === "overview" ? shell.querySelector('[data-global="overview"]') : shell.querySelector(`[data-workspace-view="${section}"]`) || shell.querySelector(`[data-section="${section}"], [data-utility="${section}"]`);
    shell.querySelectorAll('[aria-current="page"]').forEach(button => {
      if (button !== destination) button.removeAttribute('aria-current');
    });
    if (destination) destination.setAttribute('aria-current', 'page');
    const sectionStrip = document.querySelector('.assessment-sections');
    if (sectionStrip.dataset.currentSection !== section) {
      sectionStrip.dataset.currentSection = section;
      requestAnimationFrame(() => {
        const active = sectionStrip.querySelector('[aria-current="page"]');
        if (!active) return;
        const box = active.getBoundingClientRect(), frame = sectionStrip.getBoundingClientRect();
        if (box.left < frame.left) sectionStrip.scrollLeft += box.left - frame.left - 4;
        else if (box.right > frame.right) sectionStrip.scrollLeft += box.right - frame.right + 4;
      });
    }
    elements.dashboardTabs.hidden = !["surface", "paths", "remediation"].includes(group);
    elements.dashboardDomain.textContent = state.loading ? "Loading selected assessment\u2026" : state.scanRecord?.domain || "Choose an assessment";
    elements.dashboardStatus.textContent = state.loading ? "LOADING" : state.scanRecord?.status || (state.loadError || state.scanListError ? "UNAVAILABLE" : "NO ASSESSMENT");
    document.getElementById("nav-finding-count").textContent = state.scanRecord?.findings?.length ?? "\u2014";
    const aiStatus = state.aiAnalysis?.analysis_status || state.aiAnalysis?.status;
    document.getElementById("nav-ai-status").textContent = ({QUEUED: "Queued", RUNNING: "Generating", FAILED: "Unavailable", COMPLETED: "Saved", NOT_REQUESTED: "Not generated", not_generated: "Not generated", FALLBACK: "Engine summary", pending: "Generating", ready: "Saved", failed: "Unavailable"})[aiStatus] || (aiStatus ? String(aiStatus).replaceAll("_", " ") : "Not generated");
    elements.dashboardKpis.innerHTML = state.scanRecord ? fields({
      "Assets": state.scanRecord.assets?.length,
      "Services": state.scanRecord.services?.length,
      "Findings": state.scanRecord.findings?.length,
      "Saved paths": state.data?.available ? paths().length : "Unavailable"
    }) : "";
    if (state.loading) {
      content.innerHTML = '<div class="empty-state" role="status"><b>Loading this assessment\u2026</b><p>Previous scores and explanations have been cleared.</p></div>';
      return;
    }
    if (state.graphPending && ["explorer", "paths", "impact"].includes(section)) {
      content.innerHTML = '<div class="empty-state" role="status">Loading the saved map…</div>';
      return;
    }
    if (!state.scanRecord) {
      content.innerHTML = section === "footprint" ? footprint(footprintURL) : welcome();
      wire(content);
      return;
    }
    if (section === "overview") content.innerHTML = overview();
    else if (section === "ai") {
      content.innerHTML = `<header class="view-heading"><span class="eyebrow">EXPLAIN / SAVED EVIDENCE</span><h1>AI Analysis</h1><p>Read the saved explanation, then inspect its supporting evidence.</p></header>${renderAI()}
                <details class="ai-revisions"><summary>Processing boundary &amp; saved revisions</summary>${fields({ "Processing boundary": state.aiAnalysis?.data_boundary || "Not recorded", "Analysis status": state.aiAnalysis?.analysis_status || state.aiAnalysis?.status })}
                <form id="ai-revision-form"><label>AI attachment revision <input id="ai-revision" type="number" min="1" max="${esc(state.latestAiRevision || state.aiAnalysis?.revision || "")}" required></label><button>View saved revision</button><button type="button" data-action="ai-latest">Latest attachment</button></form><p id="revision-message" role="status"></p></details>`;
    } else if (section === "footprint") content.innerHTML = footprint(footprintURL);
    else if (section === "assets") {
      const rows = (state.data?.nodes || []).filter((n) => ["TARGET", "DOMAIN", "SUBDOMAIN", "IP_ADDRESS"].includes(n.type));
      content.innerHTML = `<header class="view-heading"><span class="eyebrow">DISCOVER / SAVED IDENTITIES</span><h1>Assets in context</h1><p>Select an identity to inspect its saved relationships, evidence and modeled routes.</p><button data-nav="footprint">Open Digital Footprint →</button>${evidenceValue(state.scanRecord?.health)?.subfinder ? `<p>Subdomain cross-check (subfinder): ${esc(evidenceValue(state.scanRecord?.health).subfinder)}</p>` : ""}</header>${filterBar("Asset type", [...new Set(rows.map((n) => n.type))])}${assetTable(rows)}`;
      if (!rows.length && state.scanRecord.assets?.length) content.innerHTML += `<h2>Retained asset observations</h2><p>Graph snapshot missing. Relationships and attribution are unavailable here.</p>${state.scanRecord.assets.map((a) => `<article>${button("assessment-asset", String(a.asset_uid || a.id), a.hostname)}${fields({ "Observation ID": a.asset_uid, "IPs": a.ip_addresses })}</article>`).join("")}`;
    } else if (section === "services" || section === "vulnerabilities") {
      const nmapStatus = evidenceValue(state.scanRecord?.health)?.nmap;
      const services = section === "services", rows = services ? state.scanRecord.services?.length ? state.scanRecord.services : (state.scanRecord.ports || []).map((p) => ({ ...p, hostname: p.host, service_name: p.service })) : state.scanRecord.cves || [];
      content.innerHTML = `<header class="view-heading"><h1>${services ? "Services & exposure" : "Vulnerability intelligence"}</h1><p>${services ? "Unknown and error outcomes remain visible beside observed open endpoints." : "Applicability, CVSS, KEV and freshness are independent saved facts. Exploitation is unverified."}</p>${services && nmapStatus ? `<p>Nmap TCP check: ${esc(nmapStatus)}</p>` : ""}</header>${filterBar(services ? "Exposure state" : "Applicability", [...new Set(rows.map((r) => String(services ? r.state : r.applicability)))])}<div class="record-list" aria-label="Saved observation inventory">${filterRows(rows).map((r) => `<article class="${services ? "service-record" : "cve-record"}"><div class="record-heading"><span class="state-chip" data-state="${esc(services ? String(r.state).toUpperCase() : r.applicability)}">${esc(services ? String(r.state).toUpperCase() : r.applicability)}</span><h2>${esc(services ? `${r.hostname} \xB7 ${r.ip}:${r.port}` : r.cve_id)}</h2></div>${services && r.tls?.sslyze_check ? tlsTrustSummary(r.tls.sslyze_check) : ""}${services && r.nmap_check ? `<p><strong>${esc(r.nmap_check.comparison)}</strong> · ReconAI: ${esc(r.state)} · Nmap: ${esc(r.nmap_check.state)}</p>` : ""}<div class="record-summary">${services ? fields({"Service": r.service_name, "Protocol / port": `${r.protocol || "tcp"}/${r.port}`, "Exposure": r.exposure_class, "Technology": (r.technologies || []).map(t => t.name || t).join(", ") || null}) : `${severityBadge(r.severity)}${fields({"CVSS": r.cvss_score, "Affected asset": r.hostname, "Software": r.technology, "KEV state": r.kev_status})}<div class="path-relevance"><span>Saved path relevance</span>${linkedPathsForCVE(r).map(p=>button("path",p.path_id,p.path_id)).join("") || '<small>No exact record links saved</small>'}</div>`}</div>
                ${services && !r.observation_id ? "<p>Legacy port record; service observation identity was not saved.</p>" : button(services ? "service" : "cve", services ? r.observation_id : r.record_id || `${r.cve_id}@${r.hostname}:${r.ip}:${r.port}`, "Inspect saved evidence")}<details><summary>Saved observation evidence</summary>${fields(services ? { "Protocol": r.protocol, "Service": r.service_name, "Service confidence": r.confidence, "Exposure classification": r.exposure_class, "HTTP status": r.http?.status, "HTTP check": r.http?.check_state, "TLS state": r.tls?.certificate_state, "TLS check": r.tls?.check_state, "TLS trust": r.tls?.chain_valid === true ? "VERIFIED" : r.tls?.chain_valid === false ? "FAILED" : "UNKNOWN", "Technology": r.technologies, "Nmap TCP check": r.nmap_check ? `${r.nmap_check.state} (${r.nmap_check.comparison})${r.nmap_check.note ? " - " + r.nmap_check.note : ""}` : "Not run" } : { "Asset": r.hostname, "IP": r.ip, "Port": r.port, "Technology": r.technology, "Observed version": r.observed_version, "Normalized product": r.normalized_product, "Match confidence": r.match_confidence, "CVSS score": r.cvss_score, "CVSS version": r.cvss_version, "KEV state": r.kev_status, "Provider freshness": r.freshness, "Query state": r.query_state, "Provider": r.provider, "Retrieved at": r.retrieved_at })}
                ${r.banner ? `<pre>${esc(r.banner)}</pre>` : ""}<pre>${esc(JSON.stringify(r, null, 2))}</pre></details></article>`).join("") || empty(`No ${services ? "service" : "vulnerability"} records matched this filter`)}</div>${coverage("Collection coverage", services ? state.scanRecord.completeness : state.scanRecord.intelligence_completeness)}${services && state.scanRecord.email_security ? publishedPolicySummary(state.scanRecord.email_security) + coverage("Email security / DKIM", state.scanRecord.email_security) : ""}`;
    } else if (section === "findings") {
      const rows = state.scanRecord.findings || [];
      const matches = filterFindings(rows, state);
      const choices = (key, selected) => [...new Set(rows.map(f => f[key] || "Not saved"))].sort().map(value => `<option value="${esc(value)}" ${value === selected ? 'selected' : ''}>${esc(value)}</option>`).join('');
      content.innerHTML = `<header class="view-heading"><span class="eyebrow">TRIAGE / SAVED OBSERVATIONS</span><h1>Findings & evidence</h1><p>Inspect the evidence before deciding what to fix. Severity and saved risk describe different measurements.</p></header>
      <div class="view-filters finding-toolbar"><label>Filter findings<input id="finding-search" type="search" value="${esc(state.findingQuery)}" placeholder="Title, CVE, finding ID or evidence…"></label>
      <label>Severity<select id="finding-severity"><option value="">All severities</option>${["critical","high","medium","low","info","unknown"].map(s=>`<option value="${s}" ${state.findingSeverity===s ? "selected" : ""}>${s}</option>`).join("")}</select></label>
      <label>Asset<select id="finding-asset"><option value="">All assets</option>${choices('hostname',state.findingAsset)}</select></label>
      <label>Category<select id="finding-category"><option value="">All categories</option>${choices('category',state.findingCategory)}</select></label>
      <button id="finding-clear" type="button">Clear filters</button><button data-export="findings">Export filtered CSV</button></div>
      <p class="finding-results" role="status">${matches.length} of ${rows.length} saved findings</p>
      <div class="findings-list" aria-label="Saved findings">${matches.map(f=>`<article class="finding-card finding-row ${state.findingSelected===f.finding_id?'selected':''}" data-finding-id="${esc(f.finding_id)}">
      <div class="finding-title">${severityBadge(f.severity)}${button("finding", f.finding_id, f.title, `aria-pressed="${state.findingSelected===f.finding_id}" aria-controls="details-panel"`)}<p>${esc(f.description || 'No summary saved. Inspect the recorded evidence.')}</p></div>
      <dl class="finding-row-facts"><div><dt>Asset</dt><dd>${esc(f.hostname || 'Not saved')}</dd></div><div><dt>Category</dt><dd>${esc(f.category || 'Not saved')}</dd></div><div><dt>Evidence confidence</dt><dd>${typeof f.confidence==='number'?esc(f.confidence)+'%':'Not saved'}</dd></div><div><dt>Finding Risk</dt><dd>${displayNumber(score().findings?.find(r=>r.finding_id===f.finding_id)?.risk_score)}</dd></div><div><dt>Saved paths</dt><dd>${paths().filter(p=>(p.finding_ids || []).includes(f.finding_id)).length}</dd></div></dl>
      <small class="finding-record-id">${esc(f.finding_id)}</small></article>`).join('') || empty(rows.length ? 'No findings match these filters' : 'No findings saved for this assessment')}</div>`;
    } else if (section === "fixes") {
      content.innerHTML = `<header class="view-heading"><span class="eyebrow">REMEDIATION / SAVED PRIORITIES</span><h1>Prioritized fixes</h1><p>Finding Risk, Path Impact and Priority are distinct. These effects are modeled; no fix has been deployed.</p></header>${filterBar("Priority", [])}${filterRows(fixes()).map((r) => `<article class="fix-card"><div class="fix-heading"><span class="priority-marker">P${esc(r.priority_rank)}</span><div><span class="eyebrow">Priority #${esc(r.priority_rank)} · Modeled recommendation</span><h2>${esc(r.title)}</h2></div></div>${button("fix", r.remediation_id, "Inspect remediation")}<p>${esc(r.action)}</p>${fields({"Finding Risk": r.finding_risk, "Path Impact": r.path_impact_score, "Priority Score": r.priority_score}, true)}<div class="impact-summary"><span><b>${val(r.paths_removed)}</b> retained paths broken</span><span><b>${val(r.paths_weakened)}</b> weakened</span><span>Modeled Security Score <b>${val(r.security_score_before)} → ${val(r.security_score_after)}</b></span></div><details><summary>Modeled effect, IDs &amp; saved metrics</summary><p>${esc(r.explanation)}</p>${fixMetrics(r)}</details><button data-action="impact" data-id="${esc(r.remediation_id)}">Show remediation impact</button></article>`).join("") || empty("No saved remediation snapshot exists for this historical assessment")}`;
    } else if (section === "reports") {
      renderReports();
      return;
    } else if (section === "changes" || section === "history") {
      renderHistory();
      return;
    } else if (section === "paths" || section === "explorer" || section === "impact") {
      const p = paths()[state.activePathIndex], r = fixes().find((r2) => r2.remediation_id === state.selectedFix);
      content.innerHTML = `<header class="view-heading"><span class="eyebrow">ATTACK PATHS / SAVED MODEL</span><h1>${section === "paths" ? "Attack Paths" : section === "impact" ? "Path Impact" : `${state.viewMode === "2d" ? "2D" : "3D"} Explorer`}</h1></header><aside class="assessment-note">Modeled hypotheses, not verified compromise. Prerequisites require validation.</aside>${state.rendererError ? `<div class="empty-state" role="alert"><b>Visualization unavailable</b><p>${esc(state.rendererError)}</p></div>` : !state.data?.available ? `<div class="empty-state" role="status"><b>No saved graph snapshot for this assessment</b><p>This scan has no available retained graph to display. This is missing saved data, not evidence that the target is safe. </p><button data-nav="findings">Review saved findings</button></div>` : ''}
                <div class="graph-options"><label>Graph mode <select id="graph-mode"><option value="surface">Attack Surface</option><option value="path">Attack Path</option><option value="impact">Remediation Impact</option></select></label><label>Node type <select id="graph-node-type"><option value="">All saved types</option>${[...new Set((state.data?.nodes || []).map((n) => n.type))].map((type) => `<option value="${esc(type)}">${esc(type)}</option>`).join("")}</select></label></div><details class="graph-filter-disclosure" ${state.graphQuery || state.pathMembersOnly || state.graphSeverity ? "open" : ""}><summary>More graph filters</summary><div class="graph-options"><label>Evidence search<input id="graph-evidence-filter" type="search" placeholder="Service, port or technology" value="${esc(state.graphQuery || "")}"></label><label>Path membership<select id="graph-membership"><option value="">All nodes</option><option value="member" ${state.pathMembersOnly ? "selected" : ""}>In a saved path</option></select></label><label>Severity<select id="graph-severity"><option value="">All severities</option>${["critical","high","medium","low","info","unknown"].map(s=>`<option value="${s}" ${state.graphSeverity===s ? "selected" : ""}>${s}</option>`).join("")}</select></label></div><p class="graph-filter-note">Selection and its immediate context stay visible while filtering. Search matches saved node evidence.</p></details><div class="graph-actions"><button data-action="clear-graph">Reset selection & filters</button><button data-action="fit-path">Fit selected route</button><button data-action="fullscreen">Fullscreen graph</button></div>
                ${state.graphMode === "impact" ? '<p class="effect-legend">BROKEN: dashed red · WEAKENED: amber · UNAFFECTED: slate. Shared segments keep all saved labels.</p>' : ""}
                ${state.graphMode === "impact" ? `<label>Remediation <select id="impact-fix"><option value="">Choose saved RM ID</option>${fixes().map((r2) => `<option value="${esc(r2.remediation_id)}">#${esc(r2.priority_rank)} ${esc(r2.remediation_id)}</option>`).join("")}</select></label>${r ? fixMetrics(r) : "<p>Select a remediation to view its saved path effects.</p>"}` : ""}
                ${p && state.graphMode === "path" ? selectedPath(p) : ""}
                <div class="path-list" aria-label="Saved attack paths">${paths().map(pathCard).join('') || empty(state.data?.available ? "No saved attack paths. Review findings and graph coverage; absence of retained routes is not proof of safety." : "No saved attack paths: this assessment has no available saved graph snapshot.")}</div>${coverage("Graph coverage / truncation", state.data?.completeness)}`;
    }
    if (state.inventoryError && section === "assets") content.insertAdjacentHTML("afterbegin", `<p class="load-error">Persistent inventory could not load: ${esc(state.inventoryError)}. Assessment context remains available.</p>`);
    if (state.loadErrors?.length) content.insertAdjacentHTML("afterbegin", `<div class="load-error" role="alert"><h2>Some assessment data could not load</h2><p>${esc(state.loadErrors.join(" \xB7 "))}</p><button data-action="retry-load">Retry assessment</button></div>`);
    openedAI.forEach(className => content.querySelector(`.${className}`)?.setAttribute("open", ""));
    wire(content);
    wireFootprint();
    onRender?.();
    content.querySelector("#graph-mode")?.addEventListener("change", (e) => {
      state.graphMode = e.target.value;
      if (state.graphMode !== "path") state.activePathIndex = -1;
      if (state.graphMode === "path" && state.activePathIndex < 0 && paths().length) state.activePathIndex = 0;
      refreshGraph();
      render();
    });
    if (content.querySelector("#graph-node-type")) {
      content.querySelector("#graph-node-type").value = state.nodeType || "";
      content.querySelector("#graph-node-type").onchange = (e) => {
        state.nodeType = e.target.value;
        refreshGraph();
      };
    }
    content.querySelector("#graph-evidence-filter")?.addEventListener("input", e=>{state.graphQuery=e.target.value;refreshGraph();});
    content.querySelector("#graph-membership")?.addEventListener("change", e=>{state.pathMembersOnly=!!e.target.value;refreshGraph();});
    content.querySelector("#graph-severity")?.addEventListener("change", e=>{state.graphSeverity=e.target.value;refreshGraph();});
    if (content.querySelector("#graph-mode")) content.querySelector("#graph-mode").value = state.graphMode || "surface";
    if (content.querySelector("#impact-fix")) {
      content.querySelector("#impact-fix").value = state.selectedFix || "";
      content.querySelector("#impact-fix").onchange = (e) => selectFix(e.target.value);
    }
    for (const [id, field] of [['finding-severity','findingSeverity'],['finding-asset','findingAsset'],['finding-category','findingCategory']]) {
      content.querySelector(`#${id}`)?.addEventListener('change', e => {state[field]=e.target.value; render(); content.querySelector(`#${id}`)?.focus({preventScroll:true});});
    }
    content.querySelector('#finding-clear')?.addEventListener('click', () => {
      state.findingQuery = state.findingSeverity = state.findingAsset = state.findingCategory = '';
      render(); content.querySelector('#finding-search')?.focus();
    });
    content.querySelector('#finding-search')?.addEventListener('input', e => {
      state.findingQuery=e.target.value; render(); content.querySelector('#finding-search')?.focus({preventScroll:true});
    });
    content.querySelector("#ai-revision-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      await revision(content.querySelector("#ai-revision").value);
    });
    content.querySelector('[data-action="ai-latest"]')?.addEventListener("click", () => revision());
    content.querySelectorAll("[data-ai-retry]").forEach(button => { button.onclick = refreshAI; });
    content.querySelector("[data-ai-check]")?.addEventListener("click", checkAI);
    content.querySelectorAll("[data-path-index]").forEach((b) => b.onclick = () => selectPath(paths()[Number(b.dataset.pathIndex)]?.path_id));
    content.querySelectorAll("button[data-review]").forEach((b) => b.onclick = () => navigate(b.dataset.review));
    content.querySelectorAll(".finding-card[data-finding-id]").forEach((b) => b.onclick = event => { if (!event.target.closest("button")) panel("finding", b.dataset.findingId); });
    content.querySelectorAll(".path-card").forEach((b) => b.onclick = (event) => {
      if (event.target === b) selectPath(b.querySelector('[data-action="trace"]').dataset.id);
    });
    content.querySelectorAll("[data-export]").forEach((b) => b.onclick = () => window.dispatchEvent(new CustomEvent("reconai-export", { detail: b.dataset.export })));
  }
  function wireFootprint() {
    if (!content.querySelector("#footprint-search")) return;
    const cards = [...content.querySelectorAll(".footprint-asset")];
    const filter = () => {
      const query = content.querySelector("#footprint-search").value.toLowerCase();
      const confidence = content.querySelector("#footprint-confidence").value;
      const review = content.querySelector("#footprint-review").value;
      for (const card of cards) card.hidden = !card.textContent.toLowerCase().includes(query) || !!confidence && card.dataset.confidence !== confidence || !!review && card.dataset.review !== review;
      content.querySelector("#footprint-matched").textContent = `${cards.filter(c => !c.hidden).length} of ${cards.length} saved assets match. Attribution and analyst decisions are separate.`;
    };
    content.querySelectorAll("#footprint-search,#footprint-confidence,#footprint-review").forEach(input => input.addEventListener("input", filter));
    content.querySelector("#footprint-clear").onclick = () => {
      content.querySelectorAll("#footprint-search,#footprint-confidence,#footprint-review").forEach(input => input.value = "");
      filter();
    };
    filter();
    content.querySelectorAll(".footprint-review").forEach(form => form.onsubmit = async event => {
      event.preventDefault();
      const scanId = state.currentScanId, inventory = state.inventory, button = form.querySelector("button");
      button.disabled = true;
      const message = content.querySelector("#footprint-message");
      try {
        const response = await apiFetch(`/api/footprint/${encodeURIComponent(form.dataset.target)}/assets/${encodeURIComponent(form.dataset.asset)}/review`, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(Object.fromEntries(new FormData(form)))});
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Could not save decision.");
        const updated = await fetchJson(`/api/footprint/${encodeURIComponent(inventory.target.target_id)}`);
        if (state.currentScanId !== scanId || state.inventory !== inventory) return;
        state.inventory = updated;
        if (state.dashboardTab === "footprint") render();
      } catch (error) {
        if (state.currentScanId === scanId && message.isConnected) message.textContent = error.message;
      } finally { if (button.isConnected) button.disabled = false; }
    });
  }
  function filterBar(label, options) {
    return `<form class="view-filters"><label>Search these records<input id="view-search" type="search" value="${esc(state.viewQuery || "")}"></label>${options.length ? `<label>${esc(label)}<select id="view-filter"><option value="">All</option>${options.map((o) => `<option value="${esc(o)}" ${state.viewFilter === o ? "selected" : ""}>${esc(o)}</option>`).join("")}</select></label>` : ""}${state.dashboardTab === "fixes" ? "" : `<label>Order<select id="view-sort"><option value="saved" ${state.viewSort !== "name" ? "selected" : ""}>Saved order</option><option value="name" ${state.viewSort === "name" ? "selected" : ""}>Name / identity A–Z</option></select></label>`}<button type="button" data-action="clear-filter">Clear filters</button><span>${state.viewQuery || state.viewFilter ? "Active filters" : "All saved records"}</span></form>`;
  }
  function filterRows(rows) {
    const filtered = rows.filter((r) => JSON.stringify(r).toLowerCase().includes((state.viewQuery || "").toLowerCase()) && (!state.viewFilter || [r.type, r.state, r.applicability].includes(state.viewFilter)));
    return state.viewSort === "name" && state.dashboardTab !== "fixes" ? filtered.slice().sort((a,b) => String(a.name || a.hostname || a.cve_id || "").localeCompare(String(b.name || b.hostname || b.cve_id || ""))) : filtered;
  }
  function wire(host) {
    host.querySelector('[data-action="retry-scans"]')?.addEventListener('click', () => window.dispatchEvent(new Event('reconai-retry-scans')));
    host.querySelector('[data-action="new-scan"]')?.addEventListener('click', () => window.dispatchEvent(new Event('reconai-new-scan')));
    host.querySelectorAll('[data-ai-topic]').forEach(b => b.onclick = () => {
      const target = document.getElementById(`analyst-section-${b.dataset.aiTopic}`);
      target?.focus({preventScroll:true});
      target?.scrollIntoView({block:'start'});
    });
    host.querySelectorAll("[data-report-section]").forEach(b => b.onclick = () => {
      const section = document.getElementById(`analyst-section-${b.dataset.reportSection}`);
      section?.scrollIntoView({block:"start"});
    });
    host.querySelectorAll("[data-object]").forEach((b) => b.onclick = () => b.hasAttribute("data-focus-node") ? (navigate("explorer"), selectNode(find("node", b.dataset.id))) : panel(b.dataset.object, b.dataset.id));
    host.querySelector("#view-sort")?.addEventListener("change", e => {state.viewSort=e.target.value; render();});
    host.querySelectorAll("[data-severity-filter]").forEach(b => b.onclick = () => {navigate("findings"); state.findingSeverity=b.dataset.severityFilter; render();});
    host.querySelectorAll("[data-nav]").forEach((b) => b.onclick = () => navigate(b.dataset.nav));
    host.querySelectorAll('[data-action="trace"]').forEach((b) => b.onclick = () => selectPath(b.dataset.id));
    host.querySelectorAll('[data-action="impact"]').forEach((b) => b.onclick = () => selectFix(b.dataset.id));
    host.querySelector('[data-action="clear-graph"]')?.addEventListener("click", () => {
      state.nodeType = "";
      state.graphQuery = "";
      state.pathMembersOnly = false;
      state.graphSeverity = "";
      state.graphMode = "surface";
      state.activePathIndex = -1;
      state.selectedFix = null;
      state.query = "";
      state.selectedNode = null;
      state.entryOnly = false;
      state.hideStructural = false;
      state.severities = /* @__PURE__ */ new Set(["critical", "high", "medium", "low", "info", "unknown"]);
      elements.graphSearch.value = "";
      refreshGraph();
      render();
    });
    host.querySelector('[data-action="fit-path"]')?.addEventListener("click", () => window.dispatchEvent(new Event("reconai-fit-path")));
    host.querySelector('[data-action="fullscreen"]')?.addEventListener("click", () => {
      const el = document.getElementById("graph-container");
      if (document.fullscreenElement) document.exitFullscreen?.();
      else el.requestFullscreen?.().catch(() => {
      });
    });
    host.querySelector('[data-action="retry-load"]')?.addEventListener("click", () => window.dispatchEvent(new Event("reconai-reload")));
    host.querySelector('[data-action="clear-filter"]')?.addEventListener("click", () => {
      state.viewQuery = "";
      state.viewFilter = "";
      state.viewSort = "saved";
      render();
    });
    host.querySelector("#view-filter")?.addEventListener("change", (e) => {
      state.viewFilter = e.target.value;
      render();
    });
    host.querySelector("#view-search")?.addEventListener("input", (e) => {
      state.viewQuery = e.target.value;
      render();
      host.querySelector("#view-search")?.focus();
    });
  }
  async function revision(value) {
    const scanId = state.currentScanId, request = ++revisionRequest;
    const message = content.querySelector("#revision-message");
    if (message) message.textContent = "Loading saved attachment\u2026";
    try {
      const result = await fetchJson(`/api/scan/${scanId}/ai-analysis${value ? `?revision=${encodeURIComponent(value)}` : ""}`);
      if (scanId !== state.currentScanId || request !== revisionRequest) return;
      state.aiViewingRevision = value || null;
      state.latestAiRevision = Math.max(state.latestAiRevision || 0, state.aiAnalysis?.revision || 0, result.revision || 0);
      state.aiAnalysis = result;
      render();
      if (result.status === "pending") pollAI?.(scanId);
    } catch (error) {
      if (scanId === state.currentScanId && request === revisionRequest && message) message.textContent = error.message;
    }
  }
  return { render, panel, remember, searchIndex: () => searchIndex(state) };
}
export {
  createInvestigation,
  esc,
  impactMembership,
  mapSavedGraph,
  searchIndex
};
