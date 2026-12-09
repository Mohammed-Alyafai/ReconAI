import { esc } from "./investigation.js";
const sections = ["assets", "relationships", "exposure", "technologies", "configuration", "vulnerabilities", "findings", "attack_paths", "remediations"];
const title = (value) => value.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
const saved = (value) => value === null || value === void 0 ? "Not available" : esc(value);
const json = (value) => `<pre>${esc(JSON.stringify(value, null, 2))}</pre>`;
function createHistory({ state, content, fetchJson, openObject, details, detailContent }) {
  let scanId, assessmentRequest, epoch = 0, timeline = null, comparison = null, baseline = null, loading = false, error = null;
  let timelineQuery = "";
  let mode = "overview", group = "all", changeState = "changed", query = "";
  function active() {
    return state.currentScanId === scanId && ["history", "changes"].includes(state.dashboardTab);
  }
  async function load(reset = true) {
    const request = ++epoch, id = state.currentScanId, selection = state.scanRequest;
    scanId = id;
    assessmentRequest = selection;
    loading = true;
    error = null;
    details.classList.add("hidden");
    if (reset) {
      timeline = null;
      comparison = null;
      baseline = null;
    }
    draw();
    try {
      const data = await fetchJson(`/api/scan/${id}/history${reset ? "" : `?offset=${timeline.next_offset}`}`);
      if (request !== epoch || id !== state.currentScanId || selection !== state.scanRequest) return;
      timeline = reset ? data : { ...data, entries: [...timeline.entries, ...data.entries], trends: [...data.trends, ...timeline.trends] };
      baseline = baseline || data.default_baseline_id;
      if (baseline) comparison = await fetchJson(`/api/scan/${id}/history/compare/${baseline}`);
      if (request !== epoch || id !== state.currentScanId || selection !== state.scanRequest) return;
    } catch (e) {
      if (request === epoch) error = e.message;
    }
    if (request === epoch) {
      loading = false;
      if (active()) draw();
    }
  }
  async function compare(id) {
    const request = ++epoch, current = state.currentScanId, selection = state.scanRequest;
    details.classList.add("hidden");
    baseline = Number(id);
    comparison = null;
    loading = true;
    error = null;
    draw();
    try {
      const data = await fetchJson(`/api/scan/${current}/history/compare/${baseline}`);
      if (request !== epoch || current !== state.currentScanId || selection !== state.scanRequest) return;
      comparison = data;
    } catch (e) {
      if (request === epoch) error = e.message;
    }
    if (request === epoch) {
      loading = false;
      if (active()) draw();
    }
  }
  function periods() {
    if (!comparison) return "";
    return `<div class="history-periods">${["baseline", "current"].map((side) => `<section><span class="eyebrow">${title(side)}</span><b>${esc(comparison[side].started_at)}</b><span>Assessment #${esc(comparison[side].id)} \xB7 ${esc(comparison[side].status)}</span></section>`).join("")}</div>`;
  }
  function scores() {
    const s = comparison.scores;
    return `<section class="history-movement ${s.coverage_limited ? "coverage-limited" : ""}"><h2>Saved score movement</h2><p>${esc(s.label)} \xB7 ${s.coverage_limited ? "COVERAGE-LIMITED MOVEMENT: do not interpret this as verified improvement." : "Movement in saved observed posture; coverage limits interpretation."}</p><div class="history-score-pair">${["security_score", "overall_risk"].map((f) => `<article><span>${title(f)}</span><strong>${saved(s.baseline[f])} \u2192 ${saved(s.current[f])}</strong><b>${s.deltas[f] === null ? "Delta unavailable" : `${s.deltas[f] > 0 ? "+" : ""}${esc(s.deltas[f])}`}</b></article>`).join("")}</div><details><summary>Saved ratings, versions, coverage and contributors</summary>${json(s)}</details></section>`;
  }
  function timelineView() {
    const entries = timeline.entries.filter(e => `${e.domain} ${e.id} ${e.started_at} ${e.status}`.toLowerCase().includes(timelineQuery.toLowerCase()));
    return `<section class="timeline-library"><div class="timeline-library-heading"><div><span class="eyebrow">SAVED ASSESSMENTS</span><h2>Assessment timeline</h2></div><label>Search loaded history<input id="history-timeline-search" type="search" placeholder="Target, date, status or ID" value="${esc(timelineQuery)}"></label></div><p>Newest first. ${esc(timeline.trend_window)} Search covers the loaded entries for this target.</p><ol class="history-timeline">${entries.map((e) => `<li><time>${esc(e.started_at)}</time><h3>${esc(e.domain)} \xB7 #${esc(e.id)}</h3><p>${esc(e.status)} \xB7 Security Score ${saved(e.scores.security_score)} \xB7 Overall Risk ${saved(e.scores.overall_risk)} \xB7 ${esc(e.scores.confidence?.state || "UNKNOWN")}</p><p>${e.asset_count} assets \xB7 ${e.finding_count} findings \xB7 ${saved(e.path_count)} modeled paths \xB7 ${saved(e.major_change_count)} important changes</p><button data-history-open="${esc(e.id)}">Open assessment #${esc(e.id)}</button><a href="#assessment=${Number(e.id)}&section=explorer">View map</a> <a href="#assessment=${Number(e.id)}&section=paths">View attack paths</a>${e.id !== state.currentScanId ? `<button data-history-baseline="${esc(e.id)}">Use as baseline</button>` : ""}</li>`).join("")}</ol>${entries.length ? "" : '<p class="timeline-empty" role="status">No loaded assessments match. Clear the search or load older history.</p>'}${timeline.next_offset !== null ? '<button id="history-older">Load older history</button>' : ""}</section>`;
  }
  function trends() {
    const points = timeline.trends;
    const xy = (p, i) => [30 + i * 640 / Math.max(1, points.length - 1), 150 - Number(p.security_score) * 1.2];
    const marks = points.map((p, i) => {
      if (p.security_score === null) return `<text x="${xy(p, i)[0]}" y="175" text-anchor="middle">gap</text>`;
      const [x, y] = xy(p, i), prev = i ? points[i - 1] : null;
      return `${p.connect_to_previous && prev?.security_score !== null ? `<line x1="${xy(prev, i - 1)[0]}" y1="${xy(prev, i - 1)[1]}" x2="${x}" y2="${y}"/>` : ""}<circle cx="${x}" cy="${y}" r="5" class="${p.coverage?.state === "COMPLETE" ? "complete" : "partial"}"><title>Assessment #${p.assessment_id}: ${esc(p.security_score)}; ${esc(p.coverage?.state || "UNKNOWN")}; ${esc(p.engine_version)}; ${esc(p.boundary_reason || "Comparable point")}</title></circle>${points.length <= 12 ? `<text x="${x}" y="${y - 12}" text-anchor="middle">${esc(p.security_score)}</text><text x="${x}" y="174" text-anchor="middle">#${esc(p.assessment_id)}</text>` : ""}`;
    }).join("");
    return `<section class="history-trends"><h2>Security Score over saved assessments</h2><p>Gaps and separate points preserve missing values, incomplete coverage, policy differences and engine boundaries. No interpolation.</p><svg viewBox="0 0 700 190" role="img" aria-label="Saved Security Score assessment points, with comparison boundaries"><path d="M30 20V150H680" class="axis"/><text x="4" y="32">100</text><text x="12" y="150">0</text>${marks}</svg><div class="history-table-wrap"><table><caption>Saved assessment trend values and boundaries</caption><thead><tr>${["Assessment", "Security Score", "Overall Risk", "Coverage / version", "Assets", "Open services", "Strong CVEs", "Paths", "High-risk paths \u226570", "Fixes", "Continuity"].map((x) => `<th scope="col">${x}</th>`).join("")}</tr></thead><tbody>${points.map((p) => `<tr><th scope="row">#${esc(p.assessment_id)}<br>${esc(p.started_at)}</th>${["security_score", "overall_risk"].map((f) => `<td>${saved(p[f])}</td>`).join("")}<td>${esc(p.coverage?.state || "UNKNOWN")}<br>${saved(p.engine_version)}</td>${["asset_count", "open_service_count", "strong_vulnerability_count", "path_count", "high_risk_path_count", "remediation_count"].map((f) => `<td>${saved(p[f])}</td>`).join("")}<td>${esc(p.boundary_reason || "Comparable score point")}</td></tr>`).join("")}</tbody></table></div></section>`;
  }
  function changes() {
    let rows = sections.flatMap((s) => (comparison[s].records || []).map((r, i) => ({ ...r, section: s, index: i })));
    rows = rows.filter((r) => (group === "all" || r.section === group) && (changeState === "all" || (changeState === "changed" ? r.state !== "PERSISTENT" : r.state === changeState)) && JSON.stringify(r).toLowerCase().includes(query.toLowerCase()));
    return `<section><h2>Evidence changes</h2><div class="history-filters"><label>Change group<select id="history-group"><option value="all">All evidence</option>${sections.map((s) => `<option value="${s}" ${group === s ? "selected" : ""}>${title(s)}</option>`).join("")}</select></label><label>Change state<select id="history-state">${["changed", "all", "NEW", "PERSISTENT", "CHANGED", "RESOLVED", "NOT_REASSESSED", "UNKNOWN", "REMOVED", "NO_LONGER_NEEDED", "CHANGED_PRIORITY"].map((s) => `<option value="${s}" ${changeState === s ? "selected" : ""}>${s === "changed" ? "Changes and uncertainty" : s === "all" ? "All states" : s}</option>`).join("")}</select></label><label>Search historical evidence<input id="history-search" value="${esc(query)}" type="search"></label><button id="history-clear">Clear filters</button></div><p role="status">${rows.length} comparison records match.</p>${sections.filter((s) => !comparison[s].available).map((s) => `<aside class="assessment-note">${title(s)}: NOT_AVAILABLE \xB7 ${esc(comparison[s].reason)}</aside>`).join("")}<div class="history-records">${rows.map((r) => {
      const item = (r.current.length ? r.current : r.baseline)[0];
      return `<article class="history-record" data-change-state="${esc(r.state)}"><span class="history-state ${esc(r.state.toLowerCase())}">${esc(r.state)}</span><span class="eyebrow">${title(r.section)}</span><h3>${esc(item.title || item.cve_id || item.hostname || item.value || item.path_id || item.remediation_id || item.name || r.identity)}</h3><p>${esc(r.reason)}</p><button data-history-detail="${r.section}:${r.index}">Inspect before / after evidence</button></article>`;
    }).join("") || '<div class="empty-state">No comparison records match these filters.</div>'}</div></section>`;
  }
  function showDetail(section, index) {
    const r = comparison[section].records[index];
    details.classList.remove("hidden");
    detailContent.innerHTML = `<header><span class="eyebrow">Historical evidence / ${title(section)}</span><h2>${esc(r.state)}</h2><p>${esc(r.reason)}</p><p>Stable identity: ${esc(r.identity)}</p></header><details open><summary>Material saved differences</summary>${json(r.differences)}</details>${["baseline", "current"].map((side) => `<section><h3>${title(side)} \xB7 Assessment #${esc(comparison[side].id)}</h3>${r[side].length ? `<button data-history-investigate="${side}">Investigate ${side} saved object</button>${json(r[side])}` : "<p>No retained observation on this side. Absence is not proof of resolution.</p>"}</section>`).join("")}`;
    detailContent.querySelectorAll("[data-history-investigate]").forEach((b) => b.addEventListener("click", () => openObject(comparison[b.dataset.historyInvestigate].id, section, r[b.dataset.historyInvestigate][0])));
  }
  function importantChanges() {
    return comparison.important_changes.map((r) => {
      const index = comparison[r.section]?.records?.findIndex((row) => row.identity === r.identity);
      const link = index >= 0 ? `<button data-history-detail="${r.section}:${index}">Inspect ${esc(r.state)} ${title(r.section)}</button>` : "";
      return `<p>${link}<b>${esc(r.state)} \xB7 ${title(r.section)}</b> ${esc(r.reason)}</p>`;
    }).join("") || "<p>No important object changes in this comparison.</p>";
  }
  function baselineControls() {
    return `<label class="history-baseline">Baseline assessment<select id="history-baseline"><option value="">Choose an earlier assessment</option>${timeline.entries.filter((e) => e.id !== state.currentScanId).map((e) => `<option value="${esc(e.id)}" ${e.id === baseline ? "selected" : ""}>#${esc(e.id)} \xB7 ${esc(e.started_at)} \xB7 ${esc(e.status)}</option>`).join("")}</select></label><p class="muted">Baseline selection: ${esc(timeline.baseline_selection || "Selected saved assessment")}</p>`;
  }
  function comparisonIntelligence() {
    if(!comparison)return "";
    const ai=state.aiAnalysis, provenance=ai?.comparison;
    const matched=ai?.status==="ready" && provenance?.baseline?.id===baseline && provenance?.current?.id===state.currentScanId;
    const notes=matched ? (ai.analysis?.coverage_notes || []).filter(n=>String(n).startsWith("Saved scan comparison:")) : [];
    return `<section class="comparison-intelligence"><span class="eyebrow">COMPARISON / SAVED EVIDENCE</span><h2>${matched ? ai.source==="llm" ? "Saved AI comparison context" : "Saved engine comparison context" : "Comparison analysis"}</h2><p>${esc(comparison.scores.label)}</p><p>${notes.length ? esc(notes.join(" ")) : "No matching AI comparison explanation is saved. The changes below are calculated by the existing deterministic history engine; missing observations do not establish resolution."}</p><button id="review-comparison-ai">Review AI comparison options</button><p class="muted">Generation is explicit and requires the existing LangGraph workflow. No provider is called by opening this view.</p></section>`;
  }
  function draw() {
    if (!active()) return;
    content.innerHTML = `<header class="view-heading"><span class="eyebrow">Monitor / saved assessments</span><h1>History & changes</h1><p>Return to a saved assessment. Compare what changed, with the evidence in view.</p></header><nav class="history-nav" aria-label="History views">${["overview", "changes", "trends", "compare"].map((m) => `<button data-history-view="${m}" aria-pressed="${mode === m}">${title(m)}</button>`).join("")}</nav>${error ? `<div role="alert" class="load-error">History unavailable: ${esc(error)} <button id="history-retry">Retry history</button></div>` : loading ? '<div class="empty-state" role="status">Loading saved assessment history\u2026</div>' : timeline ? `${comparison ? `${mode === "overview" ? timelineView() : ""}${comparisonIntelligence()}${baselineControls()}${periods()}<details class="assessment-note history-confidence"><summary>Comparison confidence: ${esc(comparison.comparability.state)} \xB7 ${comparison.comparability.reasons.length} limitations</summary><ul>${comparison.comparability.reasons.map((r) => `<li>${esc(r)}</li>`).join("") || "<li>Comparable retained coverage and versions.</li>"}</ul></details>${mode === "trends" ? trends() : mode === "changes" ? changes() : mode === "compare" ? `${scores()}${changes()}<details><summary>Saved scan-policy differences</summary>${json(comparison.policy_differences)}</details>` : `${scores()}<section><h2>Change summary</h2><div class="history-summary">${Object.entries(comparison.summary).map(([s, counts]) => `<article><h3>${title(s)}</h3><p>${Object.entries(counts).map(([k, v]) => `${esc(v)} ${esc(k)}`).join(" \xB7 ") || "No retained comparison records"}</p></article>`).join("")}</div><h2>Important changes</h2><p>Deterministic selection from saved KEV, severity, management endpoints and path risk. No new risk score.</p>${importantChanges()}</section>`}` : `${baselineControls()}<div class="empty-state"><h2>No earlier saved assessment for this target</h2><p>History needs at least two relevant assessments. No comparison was fabricated.</p></div>${mode === "trends" ? trends() : timelineView()}`}` : ""}`;
    content.querySelector("#review-comparison-ai")?.addEventListener("click",()=>window.dispatchEvent(new CustomEvent("reconai-compare-ai",{detail:{scan:state.currentScanId,baseline}})));
    content.querySelectorAll("[data-history-view]").forEach((b) => b.addEventListener("click", () => {
      mode = b.dataset.historyView;
      draw();
    }));
    content.querySelector("#history-timeline-search")?.addEventListener("input", e => {
      timelineQuery = e.target.value;
      draw();
      content.querySelector("#history-timeline-search")?.focus({preventScroll:true});
    });
    content.querySelector("#history-retry")?.addEventListener("click", () => load());
    content.querySelector("#history-baseline")?.addEventListener("change", (e) => {
      if (e.target.value) compare(e.target.value);
    });
    content.querySelector("#history-older")?.addEventListener("click", () => load(false));
    content.querySelectorAll("[data-history-baseline]").forEach((b) => b.addEventListener("click", () => compare(b.dataset.historyBaseline)));
    content.querySelectorAll("[data-history-open]").forEach((b) => b.addEventListener("click", () => openObject(Number(b.dataset.historyOpen))));
    content.querySelector("#history-group")?.addEventListener("change", (e) => {
      group = e.target.value;
      draw();
    });
    content.querySelector("#history-state")?.addEventListener("change", (e) => {
      changeState = e.target.value;
      draw();
    });
    content.querySelector("#history-search")?.addEventListener("input", (e) => {
      query = e.target.value;
      const pos = e.target.selectionStart;
      draw();
      const input = content.querySelector("#history-search");
      input.focus();
      input.setSelectionRange?.(pos, pos);
    });
    content.querySelector("#history-clear")?.addEventListener("click", () => {
      group = "all";
      changeState = "changed";
      query = "";
      draw();
    });
    content.querySelectorAll("[data-history-detail]").forEach((b) => b.addEventListener("click", () => {
      const [s, i] = b.dataset.historyDetail.split(":");
      showDetail(s, Number(i));
    }));
  }
  return { enter(section) { mode = section === "changes" ? "compare" : "overview"; }, render() {
    if (scanId !== state.currentScanId || assessmentRequest !== state.scanRequest) {
      mode = state.dashboardTab === "changes" ? "compare" : "overview";
      timelineQuery = "";
      group = "all";
      query = "";
      changeState = "changed";
      load();
    } else draw();
  } };
}
export {
  createHistory
};
