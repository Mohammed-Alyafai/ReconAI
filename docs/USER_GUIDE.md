# Analyst user guide

## Start an assessment

Sign in. Viewers can investigate saved assessments; analysts/admins can run scans.
Ask an administrator to approve the target scope with an expiry date. Open **New
scan**, enter target domain/IP and its permission reference, choose profile/host
limit, then submit. A batch accepts at most 20 targets. Review queue state and
errors; reloading does not lose queued jobs. Cancellation can retain partial results.
Only assess targets you own or have explicit permission to test.

Profiles are deliberately bounded: Focused/safe uses web ports, normal/full use
the curated port set and wider discovery; host mode stays on one host with
22/80/443 and no HTTP path probes. No private/metadata target scanning is permitted.
An absent result or provider outage is not evidence of a clean service.

## Read posture first

Select an assessment. **Overview** shows its saved Security Score, Overall Risk,
rating, completeness, factors and contributors. Security Score is the inverse of
observed modeled risk; it is not a breach probability. A high score with **Unrated
— incomplete assessment** remains incomplete. Expand coverage before interpreting
counts or comparing assessments.

## Follow the evidence

- **Attack Surface → Digital Footprint** shows persistent assets/relationships and retained
  association evidence. Attribution confidence is separate from analyst confirmation/
  exclusion. Reviews require reasons; they do not grant scan permission or erase
  historical findings.
- **Attack Surface → Assets** connects the selected assessment's names/IPs, services,
  technologies and findings. Use object links to open the shared context drawer.
- **Services** separates open, closed, unknown and error endpoints. Inspect banners,
  HTTP/TLS evidence, confidence and collection state. A port name is only a hint.
- **Vulnerabilities** separates APPLICABLE, POTENTIALLY_APPLICABLE, UNKNOWN and
  NOT_APPLICABLE; inspect product/version, provider freshness, CVSS and KEV context.
  Applicability is not proof that exploitation succeeds.
- **Findings** exposes IDs, source evidence, confidence and Finding Risk. Select a
  contributor/finding to inspect its service, CVE, saved path and remediation links.

## Graph and 3D/2D investigation

Open **Attack Paths**, then **Paths**, **3D Explorer** or **2D Explorer**. Node icons/shapes and labels identify target,
name, IP, port, service, technology, vulnerability, finding and MITRE context.
Use the legend rather than color alone. Lines show saved relationships; visual
proximity is not a relationship or compromise.

**Attack Surface** mode shows retained structure. **Attack Path** focuses a saved
AP route and ordered steps. **Remediation Impact** shows saved effects for a selected
RM fix. Read the conditional objective/validation checklist and exact AP/RM IDs.
An external opportunity path is not a demonstrated intrusion.

Drag to orbit, right-drag to pan, scroll to zoom; use camera presets/Fit/Home when
lost. Search/filter by the visible controls; select a node to open its evidence
drawer. Reset selection & filters restores surface context. Use 2D for a flatter
reading view, and lists for exact evidence. WebGL failure should expose the 2D
alternative. Large scenes may stutter; filter or focus a path. No hardware-GPU
performance guarantee is made.

## Remediation and AI

**Remediation → Prioritized Fixes** retains the backend's saved ranking. Open **Path Impact** for saved effects. Read Finding Risk,
Path Impact and Priority as distinct values. Before/after Risk/Security Score and
BROKEN/WEAKENED effects are **MODELED REMEDIATION EFFECT**, not applied changes.
Independent benefits cannot be added together. Missing old snapshots may be
explicitly labeled current-model simulation in legacy views.

**AI Analysis** shows source and expandable provenance/revisions. Generation
is an explicit analyst action; visiting the panel only reads stored state. Engine
summary is deterministic fallback, not an LLM response. Select saved revisions
to inspect earlier explanations. AI prose is non-authoritative; saved findings,
scores, AP/RM IDs, Path Impact and priorities remain the authority. Review privacy
boundary before generation; remote Ollama and DeepSeek can leave the workstation.

## History and reports

**History** offers overview, changes, trends and comparison. Select an earlier
same-target baseline, then inspect before/after evidence and comparison confidence.
NOT_REASSESSED, UNKNOWN and NOT_AVAILABLE are not resolved. Different score
versions have no numeric delta; apparent improvement may reflect limited coverage.

**Reports**: choose Executive for management or Technical for retained detail.
Select classification; optional AI requires an explicit saved revision, optional
history an explicit baseline. Download PDF. No new scan, provider call, model
generation or recalculation occurs. Reports disclose omitted long/bounded content.
Treat downloaded PDFs as sensitive evidence; classification is a handling label.

## Errors

Keep the assessment/job ID, time and X-Request-ID where available. Retry a failed
read using its visible action. Do not regenerate historical evidence to make a
panel look populated. For failed/interrupted scans or AI generation, consult the
administrator before resubmitting. See [troubleshooting](TROUBLESHOOTING.md).
