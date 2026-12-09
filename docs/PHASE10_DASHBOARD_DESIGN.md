# Phase 10 — Dashboard and Visualization Design

## Scope and design decision

ReconAI presents saved Phase 3–9 evidence as one investigation. Overview is the
decision screen; the graph is an investigation view. The existing vanilla
JavaScript, Three.js, force-graph libraries, Flask templates, authentication and
session transport are retained. No framework, provider, schema, score formula,
path algorithm, Path Impact model or AI validation rule was added.

The implementation plan was to reuse working renderers and evidence records,
replace the narrow graph-first reading layout, connect objects by saved IDs, add
exact AP/RM graph modes, improve inventory and AI history access, then verify
contracts, screenshots, keyboard/responsive behavior and synthetic performance.

## Enterprise inspiration and original design

Public sources informed product principles only:

- Inventory validation and drill-down: [SecurityScorecard Digital Footprint](https://support.securityscorecard.com/hc/en-us/articles/4402645460763-Manage-and-validate-your-Digital-Footprint).
- External exposure context: [SecurityScorecard EASM](https://support.securityscorecard.com/hc/en-us/articles/36886359742107-External-Attack-Surface-Management-EASM)
  and [Attack Surface Intelligence](https://support.securityscorecard.com/hc/en-us/articles/8528362400539-How-SecurityScorecard-collects-data-for-ASI).
- Explain the relationship between fixes and routes: [XM Cyber remediation operations](https://xmcyber.com/platform/remediation-operations/).
- Keep selected-object relationships accessible: [JupiterOne Security Graph](https://www.jupiterone.com/security-graph).
- Present risk in context: [Wiz Security Graph](https://www.wiz.io/lp/wiz-security-graph?trk=article-ssr-frontend-pulse_little-text-block).
- Connect posture to analyst action: [Cortex Exposure Management](https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR/Cortex-XDR-5.x-Documentation/Get-started-with-Exposure-Management).

These are our design interpretations of public product concepts. ReconAI does not
copy vendor branding, layouts, component assets, colors, workflows or scoring.
Vendor claims about validated exploitability do not describe ReconAI's conditional
modeled paths. ReconAI retains its own evidence, transparent scores, AP/RM identities
and interactive spatial investigation.

## Information architecture

Five primary groups organize the workspace:

| Group | Views and purpose |
| --- | --- |
| Overview | Saved posture, contributors, highest saved Asset Risk, next remediation and coverage |
| Attack Surface | Assets, Services, Vulnerabilities, Findings and persistent Digital Footprint |
| Attack Graph | Explorer, saved Attack Paths, 3D/2D and remediation impact |
| Remediation | Saved prioritized fixes and modeled effects |
| AI Investigation | Saved explanations, processing boundary and attachment revisions |

The secondary tab strip provides direct access to working views. Assessment/job
selection remains in a drawer. The existing explicit comparison of saved
assessments remains a secondary drawer utility; it has not become a monitoring or
trend engine. URL state retains assessment, section, dimension and selected AP/RM
when navigating to these objects. Browser back restores supported selections.

## Overview, scores and factors

Security Score and Overall Risk are separate labeled values. Rating, confidence,
engine version and coverage are taken from saved Phase 6 provenance. An incomplete
assessment preserves `Unrated - incomplete assessment`, even with a high numeric
score. Its posture band uses an uncertainty treatment rather than granting a new
rating. Historical missing values remain unavailable.

Overview displays saved contributor identities and Finding Risk, source severity
and confidence, highest saved Asset Risk, the first saved remediation and AI
attachment state. Selecting a contributor opens evidence; selecting its asset or
fix opens context. Saved factors show independent Risk Score, Security Score,
finding counts and contributor records. The browser never averages factors or
recomputes the overall result. Counts summarize retained records and are read
together with explicit coverage.

## Attack Surface and persistent inventory

Assets expose saved graph identities and relationships. The context panel uses
existing asset IDs, graph endpoints, evidence references and finding/path/fix IDs.
Persistent inventory is loaded through the existing target/inventory APIs. Target-preserving links use the loaded persistent target ID. Current
membership review and lifecycle metadata remain distinct from assessment-captured
attribution. No client-side ownership or confidence rule is introduced.

Digital Footprint retains root selection, asset types, attribution, analyst review,
first/last sightings, evidence, relationships and the existing confirm/exclude/
restore forms. Search, independent attribution/review filters and a clear action
make the retained inventory easier to investigate. Review still does not authorize
scanning. Historical assessments without graph snapshots can expose retained raw
asset observations without inventing relationships.

Services retain each IP/port/protocol observation. OPEN, CLOSED, UNKNOWN, ERROR
and NOT_ASSESSED labels do not collapse into each other. Service confidence,
classification, technologies, HTTP state, TLS certificate/check/trust and saved
observation details remain accessible. Legacy port rows are explicitly identified
when service-observation identities were not retained. Email/DKIM coverage remains
visible separately from transport exposure.

Vulnerability records show applicability, match confidence, observed product/version,
normalized product, CVSS/version, KEV, provider/query state, retrieval time and
freshness. APPLICABLE, POTENTIALLY_APPLICABLE, UNKNOWN and NOT_APPLICABLE have
distinct text/status treatments. Applicability and KEV are never presented as
proof of exploitation. Evidence remains available in expandable saved records.

## Graph architecture and modes

`investigation.js` projects saved Phase 7 `node_id`/`edge_id` fields into the existing
renderer identifiers. Saved path `node_ids` and `edge_ids` supply route order and
membership. The host-collapsed compatibility API remains unchanged for earlier
consumers; the new explorer uses typed snapshots from the assessment record.
Missing historical graphs do not produce reconstructed paths.

| Mode | Behavior and source |
| --- | --- |
| Attack Surface | Render saved typed relationships and expose entity/edge context |
| Attack Path | Select an AP ID, highlight its exact edges, dim other context, fit its nodes, display saved risk/confidence, entry, terminal finding, MITRE, objective and ordered evidence |
| Remediation Impact | Select an RM ID and display the saved Phase 8 `path_effects` on the corresponding saved routes |

BROKEN routes use dashed red segments; WEAKENED uses amber and UNAFFECTED uses
slate. Shared segments retain the union of saved effect labels, with a mixed
treatment and hover context. No winning effect, new path membership or Path Impact
value is calculated. Numeric simulation values always come from saved Phase 8.

The path list offers AP IDs, entry, risk/confidence, terminal finding, MITRE and
step count. Selected detail exposes ordered node identities, prerequisites and
coverage/truncation. Previous/next/reset/playback controls remain available.

## 3D and 2D interaction

Both renderers support selection, context inspection, search-driven navigation,
filtering, AP highlighting, RM effects, reset and fit. 3D adds orbit/pan/zoom,
camera presets and fullscreen where the browser supports it. WebGL failure has
an explicit 2D fallback. Lists and details remain usable without graph interaction.

The icon vocabulary distinguishes Target, Domain, Subdomain, IP, Port, Service,
Technology, Vulnerability, Security Finding and MITRE. Labels and outlines provide
meaning beyond color. Sparse scenes include solid geometry; denser scenes use
shared icon billboards to reduce draw calls. Relationship labels appear on hover,
selection or relevant effects rather than on every edge continuously.

Camera fitting uses selected-node coordinate bounds and viewport padding. 2D fit
caps automatic zoom so custom glyphs do not fill or exceed the viewport. Switching
dimension intentionally reframes the route/view. Filters and ordinary context
selection do not reset the camera. User camera interaction prevents an unsolicited
3D settle-fit from replacing that view.

## Progressive disclosure and performance

- Geometries and icon textures are cached; node objects survive selection.
- Selection changes styles, not graph topology. Filters update visibility rather
  than submitting a replacement topology or reheating physics.
- Simulations stop after 150 ticks or the configured six-second 3D cooldown.
- Hidden renderers pause. Settled views rest when idle and wake for interaction,
  camera commands or explicit animation. Auto-orbit/particles are opt-in.
- Labels favor root, selected/hovered objects and the selected path; dense scenes
  do not receive permanent labels everywhere.
- Search is debounced and indexes saved fields without serializing renderer objects.

Small/medium/large synthetic review records are under `test-artifacts/phase10/`.
Counts, timing observations, settling, selection and filter behavior are summarized
in the handoff. Chromium SwiftShader is a software renderer; these measurements
are not an enterprise capacity or GPU performance certification. Large full scenes
can still stutter while interacting. Filtering and 2D are practical alternatives.

## Remediation and AI Investigation

Fixes retain saved priority rank/order and clearly separate Finding Risk, Path
Impact and Priority Score. Action, explanation, affected/broken/weakened routes,
before/after Risk and Security Score, confidence and completeness are accessible.
Every simulation is labeled `MODELED REMEDIATION EFFECT · not deployed`.

AI Investigation preserves Phase 9's provider, model, saved processing boundary,
revision, time, analysis status and source distinction. Fresh cached attachments
show their recorded response timestamp when a separate saved-at field is absent.
Missing saved provider/model metadata is labeled `Not recorded`; current
provider settings never fill historical provenance. Late polling failures
cannot overwrite an attachment revision the analyst is reading. Structured executive/
technical text, path/MITRE/fix explanations, coverage and safe next steps remain
separate from the deterministic results. Fallback is labeled Engine summary.
Ollama is not assumed to be local. Missing boundary metadata is identified.

AI generation/regeneration requires an explicit action. Opening an assessment
reads saved state and does not automatically POST context to a provider. The
existing positive revision API supports older attachments and a latest-attachment
action. Revision reads are fenced against assessment changes and pending latest
polls; none of these UI controls changes AI validation or deterministic snapshots.

## Connected investigation, search and filters

One context panel supports assets/nodes, service observations, CVEs, findings,
paths and fixes. It exposes saved evidence and links to related saved objects.
Joins use retained asset IDs, evidence IDs, observation IDs, finding IDs, AP IDs
and RM IDs; they do not infer routes from host position or visual proximity.

Global search identifies object type and navigates existing host/IP/port/service/
technology/CVE/F/AP/RM data. It never scans. View filters support text, asset type,
service state and CVE applicability; the graph adds node type, severity and entry/
structural controls. Footprint review and attribution filters remain separate.
Clear/reset actions restore the presentation. A selected route retains its saved
members even when a general filter would otherwise hide them.

## State, security and accessibility

Assessment switches immediately clear previous records, metrics, AI and graph
content. A request sequence rejects stale responses. Independent read failures
show what failed and provide retry; failed reads never become a clean posture.
Historical missing snapshots and valid empty results have explicit messages.
Coverage is visible in reusable expandable records, not only tooltips.

Untrusted titles, banners, DNS/certificate data, finding evidence and AI prose are
escaped before HTML insertion. Fixed icon markup is code-owned. Server-rendered
inventory retains Jinja escaping. Regression strings render as data, not scripts.
Browser formatting/search/highlighting never supplies authoritative security logic.

Backend authorization and CSRF remain unchanged. Viewer mutation controls stay
disabled/absent; analyst/admin actions use existing authenticated session transport.
Hiding a control is not an access-control boundary.

Controls have semantic labels, visible focus, keyboard tab navigation and Escape
closure. Statuses have text and icons/lines as well as color. Details/lists provide
graph alternatives. Desktop and 1024-pixel laptop layouts are reviewed; narrower
graph views stack the reading pane and canvas. No WCAG conformance certification
or assistive-technology matrix is claimed.

## Demo workflow and limitations

1. Open Overview; explain saved Security Score, Overall Risk, rating and coverage.
2. Select a contributor or highest-risk asset; inspect linked evidence/services.
3. Open its saved path and inspect ordered steps in 3D, then switch to 2D.
4. Open the related fix; distinguish Finding Risk, Path Impact and Priority.
5. Choose Remediation Impact; inspect BROKEN/WEAKENED/UNAFFECTED saved effects and
   modeled before/after values.
6. Read AI Investigation, its source/boundary and a saved revision.

Limits: discussion/projections cannot restore missing historical evidence; large
full software-rendered graphs remain expensive; inventory reads are not paginated;
context can require scrolling; fullscreen depends on browser support. The work
does not introduce historical monitoring, schedules, PDF reports, deployment
changes or new security engines. Phase 11 requires separate approval.
