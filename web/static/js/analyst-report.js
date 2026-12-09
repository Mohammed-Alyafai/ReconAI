/* A saved investigation report; model prose and copied evidence stay distinct. */

import { esc } from "./investigation.js";



const value = x => x === undefined || x === null ? "Not saved" : esc(typeof x === "object" ? JSON.stringify(x) : x);

const link = (kind, id, text) => id ? `<button type="button" data-object="${kind}" data-id="${esc(id)}">${esc(text || id)}</button>` : "";

const facts = rows => `<dl class="report-facts">${rows.map(([label, val]) => `<div><dt>${esc(label)}</dt><dd>${value(val)}</dd></div>`).join("")}</dl>`;

const prose = text => `<p class="analyst-prose">${esc(text || "No explanation is saved for this section.")}</p>`;



export const providerGroups = {
  local: [{id: "ollama", label: "Ollama"}],
  cloud: [{id: "deepseek", label: "DeepSeek"}, {id: "nvidia", label: "NVIDIA Nemotron"}, {id: "nvidia_mistral", label: "Mistral Large 4 (NVIDIA)"}]
};

export function providerGroup(provider) {
  return Object.keys(providerGroups).find(group => providerGroups[group].some(item => item.id === provider));
}

export function renderAIConnection(provider) {
  const name = String(provider?.provider || '').toLowerCase();
  const mode = providerGroup(name) || 'unknown';
  const title = mode === 'local' ? 'Your Ollama workspace' : mode === 'cloud' ? 'Your cloud AI workspace' : 'AI connection';
  const health = !provider || provider.checking ? 'checking' : provider.usable ? 'connected' : 'unavailable';
  const label = {checking:'Checking connection',connected:'Connected',unavailable:'Unavailable'}[health];
  const icon = mode === 'cloud' ? '<path d="M7 18h11a4 4 0 0 0 .5-8A7 7 0 0 0 5 8a5 5 0 0 0 2 10Z"/>' : '<rect x="5" y="5" width="14" height="14" rx="3"/><path d="M9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/>';
  return `<section class="ai-connection provider-studio" data-provider-mode="${mode}" aria-label="Configured AI connection">
    <div class="provider-studio-top"><span class="provider-emblem" aria-hidden="true"><svg viewBox="0 0 24 24">${icon}</svg></span><div><span class="eyebrow">CURRENT AI CONNECTION</span><h2>${title}</h2></div><span class="ai-health" data-health="${health}" role="status">${label}</span></div>
    <div class="provider-route" role="group" aria-label="Processing mode">
      ${Object.keys(providerGroups).map(group => `<button type="button" data-provider-group="${group}" aria-pressed="${mode === group}">${group === "local" ? "Local" : "Cloud"}</button>`).join("")}
    </div>
    ${providerGroups[mode] ? `<label>Provider for next generation<select data-ai-provider aria-label="Provider for next generation" ${providerGroups[mode].length === 1 ? "disabled" : ""}>
      ${providerGroups[mode].map(item => `<option value="${item.id}" ${name === item.id ? "selected" : ""}>${item.label}</option>`).join("")}
    </select></label>` : ""}
    ${mode === 'local' ? '<p>Ollama uses the configured endpoint, which may be remote.</p>' : ''}
    ${mode === 'cloud' ? `<label><input type="checkbox" data-cloud-confirm> I agree to send this assessment evidence to ${esc(providerGroups.cloud.find(item => item.id === name).label)} when I generate an explanation.</label>` : ''}
    <dl class="provider-details"><div><dt>Configured provider</dt><dd>${esc(provider?.provider || 'Not reported')}</dd></div><div><dt>Model</dt><dd>${esc(provider?.model || 'Not reported')}</dd></div></dl>
    ${provider?.reason && provider.reason !== 'ok' ? `<p class="provider-reason">${esc(provider.reason)}</p>` : ''}
    <div class="provider-studio-footer"><p>${mode === 'cloud' ? 'New AI requests use the configured cloud provider.' : mode === 'local' ? 'New AI requests use the configured Ollama endpoint.' : 'Check the configured provider before requesting a new analysis.'} Saved reports keep their recorded provider and model.</p><button type="button" data-ai-check>Check AI provider</button></div>
  </section>`;
}

export function renderAnalystReport(ai, provider, role) {

  const r = ai.investigation, e = r.report_evidence;

  const steps = ["Executive Assessment", "Attack Surface Findings", "Primary Security Risks", "Attack Path Analysis", "Attacker Perspective", "Remediation Priorities", "Expected Modeled Impact", "Coverage and Uncertainty", "Analyst Conclusion"];

  const section = (n, body) => `<section id="analyst-section-${n}" class="analyst-section" tabindex="-1"><p class="ai-answer-source">${generated ? "Saved AI interpretation · verify against evidence" : "Saved deterministic explanation · engine fallback"}</p><h2><span>${String(n).padStart(2, "0")}</span>${steps[n - 1]}</h2>${body}</section>`;

  const scoped = Object.entries(r.discussion_scope || ai.discussion_scope || {});

  const omissions = scoped.filter(([, s]) => s.omitted > 0);

  const generated = ai.source === "llm";

  const findingsScope = (r.discussion_scope || ai.discussion_scope)?.findings;
  const hasCounts = Number.isInteger(findingsScope?.provided) && Number.isInteger(findingsScope?.saved);
  const attempts = Array.isArray(ai.attempts) ? ai.attempts : [];
  const responseReceived = generated || attempts.some(a => a.rule);
  const disposition = generated ? "Provider response validated"
    : responseReceived ? "Provider response rejected · engine fallback"
    : ai.provider_status === "INPUT_LIMIT" ? "Request blocked by input limit · engine fallback"
    : ai.provider_status === "UNAVAILABLE" ? "Provider unavailable · engine fallback"
    : "Provider receipt unconfirmed · engine fallback";
  const scopeSummary = hasCounts
    ? `${findingsScope.provided} of ${findingsScope.saved} saved findings ${responseReceived ? "included in the provider input" : "selected for provider input"}`
    : "Finding counts unavailable for this saved revision";
  const source = generated ? "AI-assisted investigation" : "Engine-generated investigation · fallback";

  const confidence = r.saved_deterministic?.scoring?.confidence;
  const synthetic = (e.asset_observations || []).some(a => a.source === "synthetic-fixture") || (e.findings || []).some(f => /SYNTHETIC/i.test(f.description || ""));

  const assets = (e.asset_observations || []).map(a => {

    const node = (e.assets || []).find(n => n.label === a.hostname);

    return `<tr><td>${node ? link("node", node.node_id, a.hostname) : esc(a.hostname)}</td><td>${value(a.ip_addresses?.join(", "))}</td><td>${value(a.source)}</td><td>${value(node?.attribution ?? "Not saved")}</td><td>${value(node?.review_state ?? "Not saved in this assessment")}</td></tr>`;

  }).join("");

  const table = (caption, headers, rows) => rows ? `<div class="analyst-table"><table><caption>${caption}</caption><thead><tr>${headers.map(h => `<th scope="col">${h}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div>` : "";

  const legacy = (e.legacy_ports || []).map(p => `<tr><td>${value(p.host)} · ${value(p.protocol)}/${value(p.port)}</td><td>${value(p.ip)}</td><td>${value(p.service)} ${value(p.version)}</td><td>${value(p.state)}</td></tr>`).join("");

  const services = (e.services || []).map(s => `<tr><td>${link("service", s.observation_id, `${s.hostname} · ${s.protocol}/${s.port}`)}</td><td>${value(s.ip)}</td><td>${value(s.service_name)} ${value(s.version)}</td><td>${value(s.state)}</td><td>${value(s.exposure_class)}</td><td>${value(s.confidence)}</td></tr>`).join("");

  const risks = (r.top_risks || []).map(f => {

    const row = (e.findings || []).find(x => x.finding_id === f.finding_id) || {};

    const c = row.vulnerability;
    const supportingContext = (row.description ? `<h4>Saved finding context</h4>${prose(row.description)}` : "") + (c?.explanation ? `<h4>Saved applicability rationale</h4>${prose(c.explanation)}` : "");

    return `<article class="analyst-object"><h3>${esc(row.title || f.finding_id)}</h3>${link("finding", f.finding_id, `Open finding ${f.finding_id}`)}${prose(f.text)}${supportingContext}${c ? facts([["Product / detected version", `${c.technology ?? "Not saved"} / ${c.observed_version ?? "Not saved"}`], ["CVE applicability", c.applicability], ["CVSS", c.cvss_score], ["KEV state", c.kev_status], ["Match confidence", c.match_confidence], ["Saved query outcome / freshness", `${c.query_state} / ${c.freshness}`]]) : ""}${(row.related_path_ids || []).map(id => `<button data-action="trace" data-id="${esc(id)}">Show ${esc(id)} on map</button>`).join("")}${(row.related_remediation_ids || []).map(id => link("fix", id, `Open remediation ${id}`)).join("")}${c ? (e.vulnerabilities || []).filter(v => v.cve_id === c.cve_id && v.hostname === row.hostname && (row.port == null || v.port === row.port)).map(v => link("cve", v.record_id || `${v.cve_id}@${v.hostname}:${v.ip}:${v.port}`, `Open ${v.cve_id} evidence`)).join("") : ""}</article>`;

  }).join("");

  const paths = (r.attack_path_narratives || []).map(p => {

    const saved = (e.paths || []).find(x => x.path_id === p.path_id);

    return `<article class="analyst-object"><h3>${esc(p.path_id)}</h3>${prose(p.text)}${saved ? facts([["Saved entry point", saved.entry ? `${saved.entry.hostname} / ${saved.entry.ip}:${saved.entry.port}` : null], ["Saved MITRE mappings", (saved.mitre_mappings || []).map(m => `${m.technique_id} · ${m.technique_name}`).join("; ") || "None saved"]]) : ""}<button data-action="trace" data-id="${esc(p.path_id)}">Show AP on map</button></article>`;

  }).join("");

  const fixes = (r.priority_explanations || []).map(p => `<article class="analyst-object"><h3>${esc(p.remediation_id)}</h3>${prose(p.text)}${link("fix", p.remediation_id, "Open remediation")}</article>`).join("");

  const impact = (e.remediations || []).map(f => `<article class="analyst-object"><h3>${esc(f.remediation_id)}</h3>${facts([["Risk before", f.risk_before], ["Risk after", f.risk_after], ["Security Score before", f.security_score_before], ["Security Score after", f.security_score_after], ["Retained paths broken", f.paths_removed], ["Retained paths weakened", f.paths_weakened], ["Path Impact", f.path_impact_score], ["Confidence", f.confidence], ["Completeness", f.completeness?.status]])}</article>`).join("");

  const checks = [...(e.services || []).filter(s => s.http || s.tls).map(s => [s.hostname, `HTTP: ${s.http?.check_state || "Not saved"}; TLS: ${s.tls?.check_state || "Not saved"} / ${s.tls?.certificate_state || "Not saved"}`]), ...(e.tls_observations || []).map(t => [t.hostname, `TLS: ${t.check_state} / ${t.certificate_state}`])];

  const coverageNotes = (r.coverage_notes || []).map(n => n.split("Saved completeness:")[0].trim()).filter(Boolean).map(prose).join("");

  return `${renderAIConnection(provider)}<article class="analyst-report llm-response" aria-label="Saved analyst investigation"><header class="analyst-report-heading"><span class="eyebrow ai-source-badge">${esc(source)}</span><h2>${esc(e.assessment?.target || "Saved assessment")} <span>Security investigation</span></h2><p>Assessment ${value(e.assessment?.started_at)} · Profile ${value(e.assessment?.profile)} · Confidence ${value(confidence?.state || "UNKNOWN")}</p><p>Narrative explains retained evidence. Saved findings, scores and modeled effects remain authoritative.</p>${synthetic ? "<p class='assessment-note'>Synthetic assessment: these are test observations. Saved SUCCESS/LIVE query labels are fixture values, not proof of a live lookup.</p>" : ""}</header>

    <section class="overview-observation ai-input-scope" aria-label="AI evidence coverage"><strong>AI evidence coverage</strong><p>${esc(scopeSummary)}</p><p>${esc(disposition)}</p></section>
    <nav class="ai-topic-shortcuts" aria-label="Saved analysis topics">${[[1,'Assessment summary'],[3,'Biggest risks'],[4,'Attack paths'],[6,'Remediation'],[8,'Coverage limits']].map(([id,label]) => `<button type="button" data-ai-topic="${id}">${label}</button>`).join('')}</nav>
    <aside class="ai-saved-context" aria-label="Saved analysis context">${facts([["Saved revision",ai.revision],["Recorded provider",ai.provider],["Recorded model",ai.model],["Saved at",ai.saved_at || ai.response_timestamp],["Current connection",provider ? provider.usable ? "Connected" : "Unavailable" : "Checking"]])}<p>Current connection health does not change this saved attachment. Topic shortcuts read existing sections; they do not generate a response.</p></aside>
    <details class="analyst-contents"><summary>In this investigation</summary><nav aria-label="Investigation report contents">${steps.map((s, i) => `<button type="button" data-report-section="${i + 1}">${i + 1}. ${s}</button>`).join("")}</nav></details>

    ${section(1, prose(r.executive_summary) + facts([["Saved assessment rating", r.saved_deterministic?.scoring?.rating], ["Saved coverage confidence", confidence?.state || "UNKNOWN"]]))}

    ${section(2, prose(r.technical_summary) + table("Retained asset relationships", ["Asset", "Observed IPs", "Source", "Attribution", "Review state"], assets) + table("Retained endpoint observations", ["Endpoint", "IP", "Service / version", "Observed state", "Exposure class", "Confidence"], services) + table("Legacy port observations · normalized service record not saved", ["Endpoint", "IP", "Service / version", "Observed state"], legacy) + (checks.length ? facts(checks) : "") + `<details><summary>Email-security observations</summary>${facts(Object.entries(e.email_posture || {status:"Not saved"}))}</details>`)}

    ${section(3, risks || prose("No identified findings are saved in this report scope. Review the coverage limitations before interpreting absence."))}

    ${section(4, paths || prose("No saved attack paths are available in this report scope. This does not establish absence of exposure."))}

    ${section(5, prose(r.attacker_perspective))}

    ${section(6, fixes || prose("No saved remediation priority is available."))}

    ${section(7, '<span class="modeled-label">MODELED REMEDIATION EFFECT · not deployed</span>' + prose(r.modeled_impact) + "<p>These effects cover the saved modeled findings and paths. Missing checks remain unknown after this simulation.</p>" + impact)}

    ${section(8, '<p>These are the original saved collection limitations. Generating this report does not rerun checks or update coverage. Coverage states describe collection completeness; applicability and confidence describe individual retained records. A saved match does not establish complete coverage.</p>' + coverageNotes + (omissions.length ? `<aside class="assessment-note"><b>Bounded discussion scope</b><p>${omissions.map(([name, s]) => `${esc(name)}: ${s.provided} included / ${s.omitted} omitted (${esc(s.reason)})`).join("; ")}. Omitted items are retained in their evidence views; absence from this report is not reassessment.</p></aside>` : scoped.length ? '<p>All saved items in the supported evidence categories fit this report’s discussion scope.</p>' : '<p>Discussion scope was not recorded for this revision.</p>') + `<p>History: ${esc(e.history?.reason || "No explicit comparison selected.")}</p><details><summary>Exact saved completeness and discussion scope</summary><pre>${esc(JSON.stringify({completeness:r.completeness,scope:r.discussion_scope,budget:ai.context_budget},null,2))}</pre></details>`)}

    ${section(9, prose(r.analyst_conclusion))}

    <details class="ai-provenance"><summary>Provider, model &amp; response provenance</summary><div class="ai-source-record ai-attachment-record">${facts([["Response source", generated ? "LLM" : "Deterministic engine"], ["Recorded model", ai.model], ["Recorded provider", ai.provider], ["Saved revision", ai.revision], ["Analysis status", ai.analysis_status], ["Analysis version", ai.analysis_version], ["Saved at", ai.saved_at || ai.response_timestamp], ["Processing boundary", ai.data_boundary], ["Configured model", provider?.model], ["Current connection", provider?.usable ? "Connected" : provider?.reason || "Checking"]])}</div><button data-ai-check>Check AI provider</button></details>

    <details class="ai-diagnostics"><summary>Generation &amp; validation details</summary>${(ai.attempts || []).map(a => prose(`Attempt ${a.attempt}: ${a.accepted ? "Accepted" : "Not accepted"}. ${a.reason}`)).join("")}</details>

    ${role !== "viewer" ? '<button class="ai-retry" type="button" data-ai-retry>Regenerate AI explanation</button>' : ""}

    <button data-review="findings">Open findings &amp; evidence</button></article>`;

}

