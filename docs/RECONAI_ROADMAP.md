# ReconAI canonical development roadmap

Frozen by the user on 2026-10-11. This file is the single source of truth for phase status. Older plans, reviews and audit status tables are historical and cannot override it. Existing code in later areas does not mean their canonical phases have been delivered.

## Phase 0 — Repository Audit

Status: COMPLETE

Purpose:
Understand the repository, architecture, existing implementation, defects and technical debt before modifying the application.

--------------------------------------------------

## Phase 1 — Correctness & Core Stability

Status: COMPLETE

Purpose:
Repair correctness defects in the existing foundation before expanding functionality.

Scope:

A01
Fix risk monotonicity so removing/remediating a valid finding cannot increase risk.

A02
Fix attack-path selection so bounded path limits cannot exclude higher-risk paths.

A03
Separate DNS outcomes:
record exists
record absent
query timeout
resolver failure
unknown

A failed DNS query must never produce an asserted missing SPF/DMARC/MX finding.

A04
A job must never be marked completed unless its result was successfully committed and has a valid retrievable assessment ID.

A05
Validate every AI-generated structured reference against deterministic evidence, including:
finding IDs
path IDs
CVE references
remediation references
severs_path_ids
other structured identifiers

A06
Repair historical finding identity/comparison semantics.

Also:

fix public/multicast address classification noted in the audit

reproduce and fix the intermittent browser navigation failure

Add regression tests for all corrected defects.

PHASE 1 MUST NOT introduce major new product features.

--------------------------------------------------

## Phase 2 — Core Platform & Data Model

Status: COMPLETE

Purpose:
Make the underlying system durable and maintainable.

Scope:

versioned database migrations
stable identities
scan policy persistence
scan completeness metadata
observation provenance
scoring provenance/version
typed failure/degraded states
durable job execution
worker ownership
job claims/leases
retry policy
idempotency
restart recovery
cancellation durability

Refactor large responsibilities only where required and preserve existing APIs where practical.

--------------------------------------------------

## Phase 3 — Digital Footprint & Asset Discovery

Status: COMPLETE

Purpose:
Create the organization's persistent external asset inventory.

Scope:

organization/domain model
subdomain discovery
DNS relationships
IP relationships
CNAME relationships
certificate relationships
source provenance
wildcard handling
stable cross-scan asset identity
asset attribution

Asset attribution states may include:

CONFIRMED
LIKELY
POSSIBLE
EXCLUDED

Provide the architecture required for analyst confirm/exclude decisions.

--------------------------------------------------

## Phase 4 — Reconnaissance & Exposure Analysis

Status: COMPLETE

Purpose:
Reliably describe externally observable exposure.

Scope:

port discovery
service identification
HTTP fingerprinting
technology fingerprinting
TLS analysis
SPF
DKIM
DMARC
MX
exposed/risky service checks
multi-service host representation

Every check should have explicit states such as:

PASS
FAIL
UNKNOWN
ERROR
NOT_ASSESSED

A failed check must never be interpreted as a clean result.

--------------------------------------------------

## Phase 5 — Vulnerability Intelligence

Status: COMPLETE

Purpose:
Map exposed technologies to defensible vulnerability intelligence.

Scope:

CPE normalization
CVE matching
NVD integration
pagination
CVSS
KEV
vulnerability age
cache freshness
deduplication
confidence
product/version applicability
parallel lookup
failure/degraded coverage indicators

Every vulnerability should retain evidence explaining why it applies to the affected asset.

--------------------------------------------------

## Phase 6 — Risk Scoring Engine

Status: COMPLETE

Purpose:
Calculate transparent deterministic risk.

Create/complete:

Finding Risk Score
Asset Risk Score
Overall Domain Risk
Overall Security Score

Potential factors include:

CVSS
exposure
exploitability
KEV status
asset importance
finding confidence
vulnerability age
service exposure
configuration weakness

Do not allow the LLM to calculate the authoritative score.

Every score must expose its calculation inputs and explanation.

Keep Risk Score and Security Score as explicitly different concepts.

--------------------------------------------------

## Phase 7 — Attack Graph & Attack Path Engine

Status: COMPLETE

Purpose:
Model how discovered assets and weaknesses relate.

Potential nodes:

Domain
Subdomain
IP
Port
Service
Technology
Vulnerability
Misconfiguration
MITRE technique

Potential relationships:

resolves_to
hosts
exposes
runs
affected_by
enables
leads_to
related_to

Identify plausible evidence-backed attack paths.

Do not implement vulnerability exploitation.

Attack paths must have stable identities and confidence/evidence.

--------------------------------------------------

## Phase 8 — Path Impact & Remediation Prioritization

Status: COMPLETE

Purpose:
Prioritize fixes based on actual reduction of attack opportunities rather than CVSS alone.

Implement/review metrics such as:

Path Count
Weighted Path Count
Critical Path Count
Path Centrality
Path Impact Score

The system should be able to explain:

which remediation should happen first
which attack paths it breaks
how many attack paths are removed
how much calculated risk is reduced

--------------------------------------------------

## Phase 9 — AI Investigation Agent

Status: COMPLETE

Purpose:
Interpret deterministic ReconAI evidence.

Input:

assets
services
technologies
vulnerabilities
risk
attack paths
path impact
history

Output:

technical explanations
executive explanations
attacker-perspective narratives
MITRE ATT&CK interpretation
remediation explanations

Current provider:

Ollama + Llama 3.1 8B

Future provider:

DeepSeek API

Maintain provider abstraction such as:

AI_PROVIDER=ollama

or

AI_PROVIDER=deepseek

AI must never become the source of truth for scanner evidence, scores or attack paths.

Every structured AI reference must be validated.

--------------------------------------------------

## Phase 10 — Dashboard & Visualization

Status: COMPLETE

Purpose:
Present existing analysis clearly.

Scope:

security score
digital footprint
assets
findings
risk
attack paths
path impact
remediation priorities
AI analysis

Maintain and improve:

Three.js 3D graph
2D fallback

Support useful filtering/search/path focus.

Do not place scoring or attack-path business logic in frontend code.

--------------------------------------------------

## Phase 11 — Historical Monitoring

Status: COMPLETE

Purpose:
Track changes in the external attack surface.

Compare assessments using states such as:

NEW
RESOLVED
PERSISTENT
CHANGED
NOT_REASSESSED
UNKNOWN

Track:

assets
ports
services
vulnerabilities
security configuration
risk
security score
attack paths

Answer:

"What changed since the previous assessment?"

--------------------------------------------------

## Phase 12 — Reporting

Status: COMPLETE

Purpose:
Produce professional project outputs.

Technical PDF:

asset inventory
services
technologies
findings
CVE/CVSS
evidence
risk
attack paths
MITRE ATT&CK
remediation

Executive PDF:

Security Score
overall posture
highest-risk assets
important attack paths
business-level explanation
top remediation priorities
historical improvement/degradation

Reports must use application evidence and not invent findings.

--------------------------------------------------

## Phase 13 — Final Testing, Hardening, Documentation & Deployment

Status: COMPLETE

Purpose:
Qualify ReconAI v1.0.

Scope:

unit tests
integration tests
browser tests
end-to-end testing
negative testing
failure/recovery testing
AI failure handling
scanner failure handling
database recovery
performance qualification
authentication/authorization
CSRF
input validation
secret handling
approved scan scopes
SSRF protections
deployment configuration

Documentation:

README
architecture guide
installation guide
configuration guide
user guide
administrator guide
troubleshooting
deployment guide

Final output:

ReconAI v1.0 release candidate.

==================================================
PHASE CONTROL RULES
==================================================

These rules are mandatory.

1. Work on ONE PHASE at a time.

2. Do not implement functionality belonging to a later phase.

3. You may inspect later-phase code to understand dependencies, but inspection does not authorize implementation.

4. If the current phase requires a change in another area of the codebase, make only the minimum compatibility change required.

Label this clearly in the handoff as:

CROSS-PHASE DEPENDENCY FIX

Explain why it was necessary.

5. Do not silently expand project scope.

6. Do not start the next phase automatically.

7. At the end of every phase, STOP and wait for approval.

8. Every completed phase must produce a handoff containing:

Phase:
Status:

Objectives completed:
Files changed:
Architecture changes:
Database changes:
Tests added:
Tests passed:
Known limitations:
Cross-phase dependency fixes:
Remaining work:
Recommended next phase:

9. A phase can only be marked COMPLETE when its completion gate has been satisfied.

10. If tests fail, the phase is not complete.

11. Preserve working functionality from previous completed phases.

12. Update docs/RECONAI_ROADMAP.md at the end of each phase.

The roadmap should show only:

NOT STARTED
IN PROGRESS
BLOCKED
COMPLETE

## Current position

Phases 0–13 are COMPLETE. ReconAI v1.0 is qualified for CLP demonstration,
evaluation and controlled single-organization deployment under the documented
single-process/local-disk assumptions. Final gates and operational limits are in
[Phase 13 handoff](PHASE13_HANDOFF.md). Saved scoring/path/Path Impact/priority/AI/
history/reporting contracts are frozen. Source data and historical uncommitted
work are preserved. No future feature phase has started; explicit approval is required.

### Phase 1 completion gate

- Each defect is confirmed against current code and has a regression.
- Affected tests and full backend/browser suites pass without hiding failures through retries.
- Existing assessment data and APIs remain usable.
- Record files, architecture/database changes, tests, limitations and any CROSS-PHASE DEPENDENCY FIX in the handoff.
- Update this document, STOP, and wait for explicit approval before Phase 2.

### Phase 1 completion evidence — 2026-10-11

- Confirmed defects against the Phase 0 audit before implementation and added reproducing regressions.
- Final backend suite: 398 passed; coverage 80.52% (existing gate: 70%).
- Final browser suite: 16 passed without retries; preceding full run also passed all 16 tests.
- Focused Phase 1 regressions: 46 passed. Ruff and JavaScript syntax checks passed.
- No SQL schema migration, historical score rewrite, new deployment dependency or later-phase feature.
- See [Phase 1 handoff](PHASE1_HANDOFF.md) for changes, evidence, limitations and CROSS-PHASE DEPENDENCY FIX details.
- STOP: Phase 2 requires explicit user approval.

### Phase 2 completion evidence — 2026-10-12

- Reviewed the canonical scope, Phase 0 audit, Phase 1 handoff and current implementation before the implementation plan and changes.
- Ordered transactional migrations and explicit schema versions 1–2; legacy compatibility, migration rollback and unknown future-version refusal tested.
- Policy/configuration, explicit completeness, observation identities/provenance and historical scoring provenance persisted.
- Durable claims/leases, bounded preparation retries, execution fencing, cancellation, submission idempotency and restart recovery tested.
- Import starts no scan thread; explicit embedded/standalone worker startup and shutdown available.
- Assessment persistence and terminal job publication are atomic. Existing AI attachments persist coverage/provenance atomically and surface storage failure.
- Final backend suite: **435 passed**, **81.29% coverage** (existing gate: 70%).
- Final browser suite: **17 passed without retries**. Ruff and JavaScript checks passed.
- Backup/upgrade drill on a copy of the actual local database preserved every original column/row and passed integrity/foreign-key checks. Source unchanged by the drill; see [verification evidence](PHASE2_UPGRADE_DRILL.json).
- See [Phase 2 handoff](PHASE2_HANDOFF.md) for migration design, lifecycle, transitions, recovery, exact files, limitations and CROSS-PHASE DEPENDENCY FIX details.
- STOP: Phase 3 requires explicit user approval.

### Phase 3 completion evidence — 2026-10-12

- Persistent organization/root targets, canonical cross-assessment assets and distinct assessment observations.
- Explicit DNS A/AAAA/CNAME, certificate, hierarchy and discovery relationships with multiple sources and supporting evidence.
- Deterministic attribution rules version 1 (CONFIRMED/LIKELY/POSSIBLE/UNKNOWN) separate from analyst review (UNREVIEWED/CONFIRMED/EXCLUDED).
- Authenticated analyst confirm/exclude/restore with reasons, actors and history; exclusion survives rediscovery. First/last sightings and assessments retained.
- Bounded wildcard controls/filtering; discovery and review do not grant active scanning permission. Existing public-IP pinning and scope guards remain enforced.
- Migration 3 transaction/backfill/rollback and a backup-copy drill preserve original assessments and all original columns; integrity and foreign keys pass.
- Final backend: **472 passed, 82.17% coverage**. Final browser: **19 passed without retries**. Ruff and JavaScript checks passed.
- See [Phase 3 handoff](PHASE3_HANDOFF.md), [public-documentation design research](PHASE3_SECURITYSCORECARD_INSPIRATION.md) and [upgrade drill evidence](PHASE3_UPGRADE_DRILL.json).
- STOP: Phase 4 requires explicit user approval. No later-phase implementation was started.

### Phase 4 completion evidence — 2026-10-12

- Independent hostname/IP/port/protocol observations preserve open, closed, unknown and error outcomes, service evidence, source, timestamp and confidence.
- Every eligible open HTTP/TLS endpoint is inspected separately; technologies retain endpoint provenance. Failed technology path checks degrade completeness independently of HTTP collection success.
- Explicit certificate/check/trust states; failed or unverified handshakes cannot produce an overall PASS.
- SPF/DMARC/MX retain all Phase 1 DNS outcomes. DKIM uses at most ten explicitly configured selectors, retains publication evidence and never infers global absence from unchecked selectors.
- Exposure classification uses existing central rules; asset attribution, risk and AI versions remain unchanged.
- Migration 4 attaches service evidence to Phase 3 assets/assessment observations inside the existing fenced transaction. Legacy backfill, rollback and repeat initialization tested; original-data backup-copy drill passes integrity/foreign keys.
- Final backend: **518 passed, 83.50% coverage**. Final browser: **20 passed without retries**. Affected group: **76 passed**. Ruff and JavaScript checks passed.
- See [Phase 4 handoff](PHASE4_HANDOFF.md) and [upgrade evidence](PHASE4_UPGRADE_DRILL.json) for exact models, files, limitations and CROSS-PHASE DEPENDENCY FIX details.
- STOP: Phase 5 requires explicit user approval. No Phase 5 or later implementation was started.

### Phase 5 completion evidence — 2026-10-12

- Deterministic product aliases/CPE identities with exact/strong/heuristic/unknown mapping quality; Spring Boot separated from Spring Framework; weak identities cannot fabricate authoritative CPEs.
- Exact versions and inclusive/exclusive ranges evaluated against retained NVD configuration expressions; missing versions, unsupported conditions and stale/incomplete intelligence stay downgraded.
- Bounded NVD pagination with explicit zero-success, failure, rate-limit, cancellation, cached and stale states; process-wide rate spacing and client cooldown.
- NVD/KEV age policies, successful refresh timestamps, provider/data version and query provenance retained. Failed refresh cannot erase previous valid evidence or imply clean coverage.
- CVSS 4.0/3.1/3.0/2.0 metric preservation and deterministic selection; no invented score. KEV status and retained feed metadata remain distinct from CVSS severity.
- Assessment/asset/service/IP/port vulnerability records merge supporting query evidence while retaining distinct affected endpoints. Strong finding thresholds preserve stable IDs; uncertain intelligence is separately visible.
- Migration 5, atomic persistence rollback, Phase 4 upgrade and actual-data backup-copy preservation passed. Attribution, review, authorization and risk/AI versions remain unchanged.
- Final backend: **586 passed, 85.08% coverage**. Final browser: **21 passed without retries**. Affected group: **108 passed**. Ruff and JavaScript checks passed.
- See [Phase 5 handoff](PHASE5_HANDOFF.md) and [upgrade evidence](PHASE5_UPGRADE_DRILL.json) for models, files, tests, limitations and CROSS-PHASE DEPENDENCY FIX details.
- STOP: Phase 6 requires explicit user approval. No Phase 6 or later implementation was started.

### Phase 6 completion evidence — 2026-10-12

- Independent finding, asset and target risk; distinct inverse Security Score; CVSS, fresh KEV, observed endpoint exposure, confidence/applicability/freshness and configured importance exposed as separate components.
- Bounded monotonic strongest-plus-geometric-tail aggregation; clean footprint growth neither hides nor inflates risk. Exact contributor allocations, factors, rounding and coverage explanations retained.
- Validated single scoring policy with content-addressed versions. Complete inputs/context, policy and calculations persisted. Migration 6 adds only nullable Security Score; historical scores/versions remain unchanged.
- Counterfactual removal uses captured policy and discloses its model. Historical AI posture/explain/summary use saved scores. Provider-order invariance and authoritative empty intelligence replay have regressions.
- Final backend: **664 passed, 85.43% coverage**. Scoring engine 97%; configuration 100%. Affected group: **299 passed**.
- Final browser: **23 passed without retries**. Ruff, JavaScript checks and original-data backup-copy upgrade/integrity/foreign-key/repeat checks passed. Source database unchanged by the drill.
- See [Phase 6 handoff](PHASE6_HANDOFF.md), [scoring model](PHASE6_SCORING_MODEL.md) and [upgrade evidence](PHASE6_UPGRADE_DRILL.json) for formulas, files, limits and CROSS-PHASE DEPENDENCY FIX details.
- STOP: Phase 7 requires explicit approval. No later-phase implementation was started.

### Phase 7 completion evidence — 2026-10-12

- Structured evidence graph using Phase 3 identities, Phase 4 endpoint observations, Phase 5 applicability/freshness and Phase 6 independent finding risk.
- Stable N/E/AP identities, evidence merging, deterministic all-candidate top selection, explicit depth/path truncation and graph coverage.
- Observed public service entries; supported CVE and non-CVE opportunities; no credential reuse, internal trust, exploitation or compromise inference.
- Versioned conservative MITRE mapping, validated future PathContext and unchanged Phase 6 production score.
- Migration 7 persists graph/path provenance atomically. History retains saved selections/versions; omitted candidates are not promoted and missing old paths remain absent.
- Final affected backend **392 passed**. Full backend **707 passed**, **85.99% coverage**; new core graph **98.40%**. Full browser **25 passed without retries**.
- Ruff application/affected files, JavaScript syntax, database upgrade/repeat/rollback and original-data backup-copy integrity/foreign-key checks passed. Source database unchanged by verification.
- See [Phase 7 handoff](PHASE7_HANDOFF.md), [graph model](PHASE7_ATTACK_GRAPH_MODEL.md) and [upgrade evidence](PHASE7_UPGRADE_DRILL.json) for contracts, files, limitations and CROSS-PHASE DEPENDENCY FIX details.
- STOP: Phase 8 requires explicit approval. No Phase 8 or later implementation was started.


### Phase 8 completion gate

COMPLETE — 2026-10-12. Details: [handoff](PHASE8_HANDOFF.md),
[model](PHASE8_PATH_IMPACT_MODEL.md), [upgrade evidence](PHASE8_UPGRADE_DRILL.json).

- Finding-to-stable-AP mapping, weighted/critical counts and retained coverage.
- BROKEN / WEAKENED / UNAFFECTED effects; association alone cannot sever a route.
- Bounded Path Impact and normalized deterministic priority; no extra CVSS/KEV/
  importance/centrality bonuses or duplicated Security Score improvement term.
- Captured Phase 6 before/after risk and Security Score simulation; no production
  scoring change, historical overwrite, path reconstruction or candidate promotion.
- Low-CVSS shared-path regression plus actual Phase 7 multi-endpoint integration;
  isolated critical findings remain prominent.
- Stable RM/group identities, deterministic safe actions/explanations, preserved
  confidence and explicit partial/truncated/unavailable/unsupported semantics.
- Atomic versioned snapshots, structured authenticated API and minimal existing
  Fixes display compatibility; conservative individual groups, no combinations.
- Affected backend: 229 passed. Full backend: 749 passed, 86.33% statement coverage;
  new engine 100%. Browser: 27 passed. Ruff/JavaScript/diff checks passed.
- Backup-copy upgrade through schema 8 preserved all original rows, with integrity,
  foreign-key and repeat checks. Schema 7 regression and rollback checks passed.
- Source database unchanged; activation requires documented backup/restart.
- STOP: Phase 9 requires explicit approval. No Phase 9 or later work was started.

### Phase 9 completion gate — 2026-10-13

COMPLETE. See [handoff](PHASE9_HANDOFF.md),
[AI architecture](PHASE9_AI_ARCHITECTURE.md) and [upgrade evidence](PHASE9_UPGRADE_DRILL.json).

- Structured, reference-validated investigation and deterministic fallback explain
  saved findings, attack paths, MITRE mappings, remediation priority and coverage.
- Phase 6 Finding Risk/Overall Risk/Security Score, Phase 7 AP/path risk/confidence/
  order, and Phase 8 RM/Priority/Path Impact/before-after values are copied from
  saved snapshots. No AI route or fallback invokes a score, graph or fix builder.
- Missing historical Phase 6–8 snapshots remain explicitly unavailable; they are
  never silently backfilled or regenerated by AI.
- Ollama local/default and explicit optional DeepSeek selection; no silent cloud
  fallback. Cloud payload omits raw scanned text, explicit endpoint IP fields and
  internal IDs/metadata; necessary target/hostname labels may contain IP addresses.
- Append-only AI attachment versions; Phase 8 AI history is copied unchanged to
  revision one in additive migration 9. Durable bounded background AI work does
  not block assessment completion.
- Existing AI panel minimally exposes the full saved deterministic values next to
  narration. No dashboard or 2D/3D redesign, reporting, reconnaissance, new risk
  formula, or Phase 10 functionality.
- Focused AI/provider/migration/backup tests: 66 passed. Full backend: 779 passed.
- Full browser: 27 passed without retries.
- Ruff using repository CI rules (`--isolated --select E4,E7,E9,F`), all five
  JavaScript syntax checks and tracked diff whitespace checks passed.
- Backup-copy upgrade through schema 9 preserved all original rows and legacy AI
  payloads/metadata; integrity, foreign-key and repeated initialization checks
  passed. The source database SHA-256 remained unchanged and it was not migrated.
- CLI and web explicit generation append attachment history. AI persistence never
  rewrites saved assessment completeness. Provider tests use fakes; live-model
  performance remains an optional operator acceptance check.

**STOP:** Phase 10 requires separate explicit approval.


### Phase 10 completion gate — 2026-10-13

COMPLETE. See [handoff](PHASE10_HANDOFF.md), [dashboard design](PHASE10_DASHBOARD_DESIGN.md)
and [performance evidence](PHASE10_PERFORMANCE_REVIEW.json).

- Posture-first Overview preserves Security Score, Overall Risk, Unrated rating,
  factors, contributors and coverage from saved Phase 6 data.
- Connected asset/service/CVE/finding/path/fix context, typed search and filters;
  persistent footprint attribution/review separation and target-preserving links.
- Typed saved Phase 7 node/edge identities in 3D and 2D; exact AP highlighting and
  saved Phase 8 RM effects, with Finding Risk/Path Impact/Priority kept distinct.
- Explicit AI generation, saved processing boundary/provider/model/time, fallback
  distinction and attachment revisions; deterministic metrics remain authoritative.
- New renderer/presentation module; geometry/texture/object reuse, bounded settling,
  idle/hidden rest and visibility filtering without topology resubmission.
- Full backend: **784 passed**. Full browser: **46 passed without retries**.
  Affected backend: **66 passed**. CI Ruff, six JavaScript syntax checks and
  tracked diff whitespace checks passed.
- Synthetic complete/partial/empty UI captures reviewed; small/medium/large graphs
  measured at 15/315/1,215 nodes. Software-rendering limits are documented; no
  enterprise-scale performance or live-provider quality claim.
- No schema/migration, scoring/path/priority/AI-engine or deployment change.
  Source database hash unchanged. Existing comparison remains an explicit utility;
  no Phase 11 monitoring/trending, scheduling or later functionality was added.

**STOP:** Phase 11 requires separate explicit approval.


### Phase 11 completion gate — 2026-10-13

COMPLETE. See [handoff](PHASE11_HANDOFF.md), [history model](PHASE11_HISTORY_MODEL.md)
and [performance review](PHASE11_PERFORMANCE_REVIEW.json).

- Versioned on-demand comparison over stable saved assets/relationships/endpoints,
  technologies/configuration, CVEs, findings, score contributors, APs and RMs.
- Positive scoped reassessment required for resolution; absence, provider failure,
  missing capabilities and partial/truncated graphs retain explicit uncertainty.
- Saved score versions and policy differences control comparability. No historical
  scoring, paths, Path Impact, ranking or AI is regenerated.
- Target-specific timeline/pagination, compatible baseline selection, trend gaps,
  important changes and connected History/Changes/Trends/Compare views.
- Full backend **855 passed**, coverage **87.34%**; full browser **57 passed** without
  retries; affected backend **184 passed**. CI Ruff, seven JS syntax checks and
  tracked diff whitespace checks passed.
- Reviewed improved/worsened/partial/version-mismatch/missing-capability synthetic
  screens, real saved fixture navigation and 1024/640-pixel layouts. Offline local
  timings documented; no enterprise capacity or live-provider acceptance claim.
- No schema/migration, source database writes, scheduling, deployment overhaul,
  new scanners/providers/security engines or Phase 12 reporting implementation.

**STOP:** Phase 12 requires separate explicit approval.


### Phase 12 completion gate — 2026-10-13

COMPLETE. See [handoff](PHASE12_HANDOFF.md),
[reporting model](PHASE12_REPORTING_MODEL.md) and
[PDF review metadata](PHASE12_PDF_REVIEW.json).

- Distinct executive/technical reports preserve saved assessment identity,
  versions, Security Score/rating, inventory, exposure/CVE uncertainty, findings,
  AP/MITRE/RM outputs and separate Finding Risk/Path Impact/Priority.
- Query-only snapshot capture and explicit immutable AI revision/history baseline;
  no scanning, provider calls, AI generation or security engine recomputation.
- Authenticated download/options routes, Reports controls and exclusive-create CLI;
  escaped evidence, safe filenames, portable fonts and bounded pagination.
- Five representative PDFs validated and visually reviewed; long-table continuation,
  static paths, modeled effects and incompatible historical versions reviewed.
  Synthetic layout measurements retained; no enterprise capacity claim.
- Final full backend **912 passed** (76.83 s), coverage **88.03%**; full browser
  **61 passed** (164.61 s) without test retries; affected backend **128 passed**.
  CI Ruff, all eight JS syntax checks and diff whitespace checks passed.
- Cross-phase dependencies: database read-view reuse, dashboard Reports integration
  and a browser-fixture safe dynamic-port allocation fix. No schema change;
  existing backup/migration regressions pass and source database hash is unchanged.
- No deployment hardening, production packaging or Phase 13 implementation.

**STOP:** Phase 13 requires separate explicit approval.


### Phase 13 completion gate — 2026-10-13

COMPLETE. ReconAI v1.0 READY within its documented controlled-deployment scope.
See [handoff](PHASE13_HANDOFF.md), [security review](PHASE13_SECURITY_REVIEW.json),
[recovery review](PHASE13_RECOVERY_REVIEW.json), [clean installation](PHASE13_INSTALL_REVIEW.json)
and [known limitations](KNOWN_LIMITATIONS.md).

- Production Waitress lifecycle, loopback default, strict configuration, exact
  HTTPS proxy trust, safe cookies/debug/headers and configured-secret log redaction.
- Default-deny roles, CSRF/XSS/input/target safety and frozen saved authority reviewed.
  Minimal verified search-overlay defect fixed with a normal-click regression.
- No schema or semantic engine changes. Backup/restore/versions 1–9/repeat init,
  original-row preservation and source hash/integrity/FK verified on copies.
- Real offline queue/pipeline acceptance, AI fallback, history, 3D/2D modes and
  both report types accepted. No real public scan, cloud request or live model claim.
- Full backend **956 passed**, coverage **88.20%**; full browser **63 passed**
  without retries. Whole-source CI Ruff profile, 8 JS checks, repeat bundle build,
  dependency audits and whitespace checks pass.
- Production-only clean archive installation, bootstrap/login/read/download/startup
  verified. Allowlisted archive excludes secrets/databases/backups/QA; manifest and
  external checksum identify contents. All required operational/user/admin docs exist.
- Public TLS, host ACL/supervision/backup policy, optional live providers/OIDC and
  enterprise capacity remain explicit per-host assumptions/limits.

**STOP:** v1.0 contracts frozen. Future post-v1.0 work requires explicit approval.
