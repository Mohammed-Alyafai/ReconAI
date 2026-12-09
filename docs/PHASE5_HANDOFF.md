# Phase 5 — Vulnerability Intelligence

Phase: 5

Status: COMPLETE — 2026-10-12

## Objectives completed

Reviewed the canonical roadmap, repository audit A07 and Phase 1–4 handoffs,
then the existing CPE/NVD/KEV/cache, orchestration, findings and persistence code.
The implementation plan was supplied before major changes: conservative identity
and applicability; bounded typed providers/freshness; service-linked persistence;
finding thresholds/completeness; regression and upgrade gates; handoff and STOP.

Working HTTP/banner collectors and Phase 3/4 inventory are reused. NVD response
parsing, rate controls and KEV lookup interfaces are extended; the NVD list helper
remains available while production uses typed query envelopes. Provider matching
and persistence are now separate modules from network adapters and orchestration.

## Technology normalization

`product-map-v1` uses explicit product aliases and curated vendor/product pairs.
Apache, Apache httpd, httpd and literal Apache/version observations normalize to
Apache HTTP Server. Spring Boot now maps to `vmware:spring_boot`, never Spring
Framework. OpenSSH and MariaDB product observations from Phase 4 have mappings.
Generic SSH/HTTP and unknown products cannot become authoritative CPEs.

Each normalization retains raw product/version, normalized product/version,
mapping quality, observation confidence, rule/version/source, version rule and
reason. Conflicting embedded/explicit versions downgrade the identity and prevent
lookup. Unsupported vendor/distribution/prerelease suffixes retain raw evidence
and leave normalized version unknown instead of stripping meaningful suffixes.

## CPE design

EXACT means the canonical curated product name, STRONG an explicit known alias;
both require observation confidence at least 80. Recognized low-confidence hints
are HEURISTIC; unknown products are UNKNOWN. Neither weak class fabricates a CPE
or performs an authoritative product lookup. CPEs are deterministic static
vendor/product plus constrained observed version; unknown versions use a product
wildcard query and can never establish version applicability.

nginx uses both retained historical `f5:nginx` and newer `f5:nginx_open_source`
query identities. Query evidence retains each actual CPE; the record's canonical
primary CPE keeps finding identity independent of which alias query finishes first.
Mappings are curated, not a complete live CPE dictionary resolver. Relevant primary
catalog references: [Spring Boot identity](https://nvd.nist.gov/products/cpe/detail/6ad49f0e-e80c-44f8-b038-b9207e8c8b22),
[historical nginx identity](https://nvd.nist.gov/products/cpe/detail/31864108-B325-48B6-BEFD-CB141269BC14),
[newer nginx configuration](https://nvd.nist.gov/vuln/detail/CVE-2024-7347).

No LLM creates or approves mappings.

## Version applicability

Retained NVD configurations are evaluated with three-valued AND/OR logic. Only
matching part/vendor/product criteria marked vulnerable participate as affected
software. Exact versions and inclusive/exclusive bounds are supported using
numeric dotted comparisons; portable `pN` suffixes compare only with other
portable versions. Unsupported comparisons remain unknown.

APPLICABLE requires a satisfied expression with a known version and no unresolved
configuration prerequisites. Unknown versions, additional platform/update/edition
constraints, negation, malformed or unevaluable conditions remain potential or
unknown. Out-of-range evaluated expressions are NOT_APPLICABLE. Missing product
configuration evidence is UNKNOWN. Rejected CVEs are excluded from enrichment.
All retained states include the constraints and deterministic explanation.

This evaluates provider product/version applicability, not deployment exploitability,
patch backports, enabled vulnerable features or real compromise. No PoC is run.

## NVD behavior

Production `NVDClient.query` returns records plus provider/source, CPE query key,
request/retrieval/provider timestamps, data version, page count/total, completeness,
freshness and typed outcome. SUCCESS with zero records is distinct from TIMEOUT,
HTTP_ERROR, RATE_LIMIT, INVALID_RESPONSE, PARTIAL, CANCELLED, NOT_ASSESSED,
CACHE_HIT and STALE_CACHE. No failed query is cached as a successful empty result.

Live requests retain the existing API-key requirement. Missing keys allow fresh
cache reads, otherwise live coverage is explicitly unassessed. Keys are sent in
the API header and never persisted in query evidence. Requests contain only
product/CPE/version identifiers and pagination, never hostnames, IPs, assessment
IDs, banners or internal scanner evidence.

## Pagination

Reads and validates `totalResults`, `startIndex`, `resultsPerPage`. Offsets advance
by consumed rows. Invalid/non-progressing metadata, count changes and malformed
rows retain valid evidence but mark incomplete coverage. CVEs deduplicate by ID
within a query. Default ten pages × 200 records, configurable and clamped to
1–50 pages and 1–2000 records/page; assessment deadlines also apply.

Five async lookup slots reuse one query for all observations sharing a CPE.
Blocking requests/cache I/O run in threads. Process-wide provider rate spacing
retains keyed/anonymous limits with a small margin. HTTP 429 starts a bounded
client cooldown and retains Retry-After; queued queries cannot hammer the same
client. HTTP 403 is a provider/access error, not proof of a rate limit. No retry
loop is added. Pagination contract reference:
[NVD vulnerability API](https://nvd.nist.gov/developers/vulnerabilities).

## Caching/freshness

The new SQLite cache keys provider + source URL + CPE, keeping providers/queries
separate. Only complete successful query envelopes are written, including genuine
zero results. Fetch timestamps, provider timestamp/data version and provenance
are retained. `RECON_NVD_CACHE_TTL` defaults to 86400 seconds; future, missing,
naive or invalid retrieval times are not fresh. Queued policies snapshot the TTL
and pagination settings through existing execution configuration.

Expired data triggers refresh. Provider failure with a previous successful
envelope returns STALE_CACHE with the upstream failure retained. New partial rows
can accompany stale rows, but every resulting match stays downgraded. Refresh
failure does not overwrite prior successful cache. Legacy `cve_cache` rows remain
unchanged; its compatibility reader now enforces age, and production does not
promote old records lacking applicability/provenance into fresh structured cache.

## KEV behavior

Disk cache envelopes retain source, last successful retrieval and catalog version.
`RECON_KEV_CACHE_TTL` defaults to 21600 seconds. Fresh disk/in-memory data avoids
network calls; expired data refreshes. Catalogue entry/count validation prevents
malformed feeds replacing valid data. Unique temporary files and atomic replacement
protect readers. Failed refresh preserves prior evidence as STALE_CACHE. Legacy
raw feeds without retrieval metadata are stale, never newly dated by file mtime.

Per CVE: LISTED, NOT_LISTED, STALE_LISTED or UNKNOWN. A stale negative is UNKNOWN.
Only fresh positive membership supplies the existing `is_kev` compatibility flag;
stale positives remain visible without pretending they are a fresh catalogue check.
Retained feed entries include dateAdded, knownRansomwareCampaignUse, requiredAction
and dueDate where supplied. Catalogue membership indicates known exploitation of
the CVE, not evidence that the assessed host was exploited. Due dates/actions
are feed metadata, not a newly asserted obligation for this organization.
Primary schema: [CISA KEV schema](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json).

## CVSS behavior

Retains the provider's metric families, numeric score, vector, version and source.
Selection is deterministic: valid score from newest available family 4.0, 3.1,
3.0, then 2.0; within family prefer Primary, then NVD source, then stable
source/vector ordering. Non-finite, Boolean and out-of-range scores are rejected;
unscored CVEs stay unscored. No vectors or scores are invented or converted.
CVSS severity and KEV exploitation membership remain separate concepts.
Existing severity/risk formulas were not redesigned.

## Match confidence

- HIGH: exact curated identity and known version satisfying retained constraints,
  with fresh complete provider coverage.
- MEDIUM: strong explicit alias meeting the same applicability threshold.
- LOW: potentially applicable due to missing version, unresolved conditions,
  stale intelligence or incomplete provider coverage.
- UNKNOWN: insufficient or not-applicable evidence.

Labels are deterministic grades, not probabilities. Raw observation confidence
and normalization confidence remain available separately.

## False-positive handling

Missing versions, weak identities, unsupported ranges, incomplete provider data,
unobserved environment prerequisites and stale records cannot create a new strong
vulnerability finding. Uncertain/not-applicable records are retained separately
with explanations rather than erased or labeled vulnerable. Generic product names
are never matched merely by keyword appearing in descriptions.

## Service linkage

Each new `CVEMatch` retains intelligence version, record UUID, persistent asset ID,
assessment UUID, service observation UUID, hostname, IP, port/protocol, service,
technology and observed version. Original scanner evidence is separate from
normalization, provider query and version-constraint evidence.

One CVE per affected hostname/IP/port/protocol within an assessment merges supporting
technology/query references; different ports, IPs and assets remain distinct.
Persistent record IDs derive from assessment + CVE + endpoint. Exposure/asset writes
and vulnerability writes share the existing fenced assessment commit. No changes
to attribution, review state, ownership or active authorization were made.

## Finding behavior

New strong findings require APPLICABLE plus HIGH/MEDIUM. They remain inferences
about software exposure and explicitly require deployment validation. Potential,
unknown and not-applicable intelligence is available in Services and the API.
Historical candidates retain their earlier clearly labeled, unverified behavior;
storage alone cannot promote them to the new matching contract.

Stable finding-ID algorithm is unchanged. Finding deduplication now uses that
ID, preserving separate service ports. Multiple IP observations sharing the same
historical host/port/CVE identity merge endpoint evidence in one finding to avoid
duplicate risk contributions. Canonical CPE choice avoids alias-order ID changes.

## Files changed

Phase 5 edits within the already dirty workspace:

- New: `reconai/core/vulnerability.py`, `intelligence.py`, `intelligence_cache.py`.
- Existing: `reconai/scanners/cve.py`; `reconai/core/models.py`, `config.py`,
  `migrations.py`, `database.py`, `orchestrator.py`, `provenance.py`, `analyzer.py`;
  `reconai/version.py`, `.env.example`.
- Existing web compatibility: `web/access.py`, `web/app.py`, `web/static/js/main.js`, `web/static/css/style.css`.
- Tests: new `tests/test_vulnerability_phase5.py`; existing `test_cve.py`,
  `test_orchestrator.py`, `test_access_control.py`, `tests/browser/test_dashboard.py`.
- Upgrade evidence: `scripts/verify_phase5_upgrade.py`, `docs/PHASE5_UPGRADE_DRILL.json`.
- Documentation: this handoff, `docs/RECONAI_ROADMAP.md`, `docs/OPERATIONS.md`, `README.md`.

Earlier unrelated changes were preserved. No commit, public scan or deployment
was performed.

## Database changes

Migration 5 adds `vulnerability_intelligence` with scan/asset/service foreign keys,
record/CVE/applicability columns and full typed JSON payload; scan/asset indexes;
`intelligence_assessments` with query provenance and completeness; and the provider
`intelligence_cache`. No existing table rows, scores or findings are rewritten.

Assessment reads and model reconstruction retain structured records without
rebuilding them from finding summaries. Missing historical structured intelligence
stays UNKNOWN, and historical findings remain readable. The authenticated read
endpoint `/api/scan/<id>/vulnerabilities` returns records, queries and completeness
for viewer/analyst/admin; anonymous callers are denied.

## Migration changes

Versions 1–4 are unchanged. Version 5 uses the existing migration transaction;
failure rolls back DDL and the version ledger. Repeat startup is idempotent.
No old finding is retroactively assigned a version range or confirmed applicability.

The actual-source drill upgrades only a verified new backup copy, compares every
original column/row, initializes twice and checks integrity/foreign keys. It
preserved 12 assessments, 32 assets, 56 findings, 18 technologies, three cache rows,
three jobs and seven AI outcomes. Schema versions 1–5 passed; new intelligence
tables remain empty for legacy history without the new evidence contract.
See [machine-readable upgrade evidence](PHASE5_UPGRADE_DRILL.json). Source unchanged.

Before activation stop server/workers and retain a verified backup. Start
`.venv\Scripts\python.exe -m web.app` from `D:\ReconAI` to migrate before workers.
Rollback requires a pre-upgrade database and matching code; no automatic downgrade.

## Tests added

Normalization and exact/strong/heuristic/unknown mappings; Spring separation;
version boundaries and unknown suffixes; complex/unobserved configuration states;
NVD pagination, genuine zero, malformed responses, errors, timeouts, limits and
cooldown; cache reuse/restart, expiry, stale fallback and provider isolation;
KEV freshness/stale retention/legacy data; metric families and deterministic
selection; endpoint dedup, same product on multiple services/assets, confidence,
finding threshold/identity, completeness/provenance, persistence links,
transaction rollback and Phase 4 migration/history preservation.

Three real-identity API role cases plus a browser workflow verify uncertain
intelligence visibility, stale labels, unknown versions and safe evidence rendering.
Earlier cancellation and NVD fixtures now model typed query and pagination
contracts without removing their assertions.

## Tests passed

- Final full backend: **586 passed** in 28.29 seconds; **85.08% coverage**
  (existing gate: 70%). Includes 65 Phase 5 regressions and three added identity cases.
- Final full browser: **21 passed** in 71.62 seconds, without retries. Two preceding
  full 21-test runs also passed. External request guards and page-error assertions
  remained enabled; the final run checks evidence text stays within the panel.
- Final affected provider/applicability/orchestrator/persistence/migration/lab group:
  **108 passed** in 2.42 seconds.
- Ruff E4/E7/E9/F passed on application source, Phase 5 and changed tests, browser
  tests and the new upgrade script. `npm run check` passed for all five modules.
- Actual database backup-copy upgrade drill passed, preserving every original row
  and column, with schema versions 1–5, integrity OK, no foreign-key violations and
  successful repeat initialization. Backup:
  `D:\ReconAI\backups\phase5-before-upgrade-8bc235530139.sqlite3`.
- Final browser screenshot inspected:
  `D:\ReconAI\test-artifacts\browser\phase5-intelligence.png`.

Intermediate runs caught finding deduplication before ID assignment, copied health
metadata, legacy null retrieval timestamps and outdated provider fixture contracts.
They were fixed and the original quality gates retained. Historical candidate
identity, separate service-port findings and legacy KEV behavior have regressions.

## Known limitations

- Curated mappings are not a complete CPE catalog. Unmapped products remain unknown.
  Identity changes outside retained aliases require a later reviewed map update.
- Version semantics are deliberately narrow. Vendor backports, nonnumeric releases,
  additional platform/edition constraints and unsupported expressions remain
  uncertain. No exploitability or vulnerability absence certification is claimed.
- Pagination is bounded; large/unknown-version product queries may remain partial.
  NVD count changes during pagination are inconclusive, not silently accepted.
- Rate coordination is process-local, not a multi-worker distributed quota service.
  Cancellation stops new work; an already running blocking HTTP request may finish
  within its timeout and refresh cache. Completed assessment evidence is retained.
- KEV refresh has a bounded blocking request; failures keep stale data. Feed due
  dates do not establish the organization's regulatory obligations.
- Raw provider metrics and scanner evidence can be verbose; no new pagination,
  retention system, dashboard redesign or enterprise load qualification was added.
- Historical records cannot recover unrecorded endpoint/version/provider evidence.
  Legacy unverified candidates remain explicitly unverified.
- Provider verification uses controlled responses and local browser servers. No
  real API-key acceptance test, public scan, exploit run or AI call was performed.

## Cross-phase dependency fixes

Each is a **CROSS-PHASE DEPENDENCY FIX** restricted to this phase's integration:

- Phase 2 policy/configuration, completeness/provenance and fenced persistence
  retain intelligence evidence; job lifecycle and score calculation are unchanged.
- Phase 3/4 links attach to existing canonical assets/services without changing
  attribution, analyst review, scanner behavior or authorization.
- Existing finding consumers retain stable identities and distinguish strong
  matches from uncertain intelligence; no Phase 6 risk weights/formula changed.
- Existing Services panel and read-role classification expose the new records;
  no Phase 10 dashboard/2D/3D redesign or new AI capability.
- Pipeline label becomes `v5-intelligence`; risk and AI validation versions remain
  `v2-monotonic` and `v3-references`.

## Remaining work

No implementation work remains against the Phase 5 completion gate. Local
activation uses the documented backup/restart procedure. Real provider acceptance
and enterprise production qualification remain operational work; later roadmap
capabilities require separate approval.

## Recommended next phase

Phase 6 — Risk Scoring Engine, only after explicit approval. STOP after Phase 5.
