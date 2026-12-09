# Phase 3 handoff — 2026-10-12

## Phase

Phase 3 — Digital Footprint & Asset Discovery from the canonical [roadmap](RECONAI_ROADMAP.md). Reviewed the Phase 0 audit, Phase 1/2 handoffs, existing assessment identities, persistence, discovery, DNS, TLS evidence, history and asset UI. Reused the existing collectors and assessment transaction.

## Status

COMPLETE. Final backend/browser/static/migration gates passed. Work is stopped; Phase 4 has not started and requires explicit approval.

## Objectives completed

- Persistent organization/root targets and canonical assets independent of per-assessment records.
- Explicit name hierarchy, DNS A/AAAA/CNAME, certificate and discovery relationships, with assessment-linked source evidence.
- Multiple CT/enumeration sources and certificate identifiers retained through merging, persistence and reload.
- Deterministic, explainable attribution separate from analyst review.
- Confirm/exclude/restore with actor, timestamp, required reason and durable change history.
- Excluded rediscovery retains exclusion and records a new observation/event.
- First/last sighting and assessment identities, including older assessment imports.
- Bounded wildcard controls and conservative enumeration filtering.
- Read APIs and a minimal Digital Footprint review page with real role/CSRF protection.
- Transactional migration/backfill and compatibility with existing assessments and Phase 2 execution fencing.

## Digital Footprint model

Eight SQLite tables: `footprint_organizations`, `footprint_targets`, `footprint_assets`, `footprint_memberships`, `footprint_observations`, `footprint_relationships`, `footprint_evidence`, `footprint_events`.

One lightweight local organization owns explicit root targets. A root is a configured assessment seed, not an inferred registrable domain or legal entity. Target memberships carry ROOT_DOMAIN, DOMAIN, SUBDOMAIN or IP_ADDRESS roles, attribution, review and lifecycle. Asset identity is separate from target-specific membership. An IP seed has IP_ADDRESS role.

Observations retain assessment, timestamp and original asset payload. Evidence rows retain source, evidence type, strength and payload, linked to an observation and optionally a relationship. The original Phase 2 `assets` table remains the assessment snapshot with its original integer keys and observation UUIDs; it is not converted into the persistent asset table. No service/port/vulnerability inventory is implemented.

## Asset identity design

UUID5 from a versioned namespace and canonical identity kind/value. DNS names are lowercase IDNA, with trailing dots removed; IPs use `ipaddress` canonical formatting. Name identities are independent of their root/subdomain role, so the same name can be a root in one target and subdomain in another without duplication or shared review state. Target IDs derive from canonical root names. Inventory observation IDs derive from target, asset and assessment UUID. No guessed ownership merges across different names/IPs.

Historical observations remain distinct; saving an assessment again uses Phase 2 idempotency and does not re-ingest it. Inventory writes share the assessment and fenced job completion transaction. An inventory failure rolls back assessment publication.

## Relationship model

- SUBDOMAIN_OF: lexical relationship to the explicit root.
- RESOLVES_TO: retained successful A/AAAA records, validated against IP family.
- CNAME_TO: direct retained CNAME values; no recursive alias crawling.
- CERTIFICATE_ASSOCIATED_WITH: CT-discovered name to target, or existing TLS host to SAN name. Wildcard SAN patterns are not instantiated as hosts.
- DISCOVERED_FROM: other source association to the target.

Relationships have stable IDs, target/endpoint foreign keys, first/last timestamps and a uniqueness constraint. Multiple evidence rows preserve sources and assessments without duplicating the edge. Both endpoints must belong to the same target inventory. API relationships expose supporting evidence IDs, sources, evidence strength, assessment IDs and timestamps. Complete evidence remains available with each asset.

Evidence strength describes the retained association, independently of asset attribution: EXPLICIT_TARGET, lexical ROOT_RELATION and successful DNS answers are CONFIRMED evidence; CT/TLS/indirect DNS/enumeration evidence is POSSIBLE; unqualified reported IPs and generic discovery are UNKNOWN. A confirmed DNS record never establishes IP ownership.

## Attribution rules

Rules version 1, deterministic and independent of AI:

| Priority | Retained evidence | Asset attribution |
| --- | --- | --- |
| 1 | Root target explicitly recorded in the assessment policy | CONFIRMED association with the configured target; ownership not independently verified |
| 2 | SUBDOMAIN beneath the root with a successful direct A, AAAA or CNAME answer | LIKELY |
| 3 | CT, TLS SAN, indirect DNS association, DNS answer for another role, reported IP or enumeration evidence | POSSIBLE |
| 4 | No qualifying retained evidence | UNKNOWN |

Use all retained evidence. A later resolver outage does not erase a previous successful sighting; evidence dates and current failed query states remain visible. This is historical association confidence, not a current reachability guarantee. Source counts do not raise confidence automatically. Shared IPs, provider CNAMEs and SANs do not prove ownership. Legacy policy absence is not retroactively confirmed; legacy IP lists become weak reported-address evidence, never successful DNS edges without retained EXISTS states.

## Analyst review behavior

UNREVIEWED, CONFIRMED and EXCLUDED are separate from attribution confidence. Confirm/exclude require a reason of 1–2000 characters. Restore applies only to an excluded asset and returns it to UNREVIEWED. Each decision retains authenticated actor ID, time, reason and before/after state. Rediscovery preserves decisions and appends observations; an excluded rediscovery also emits EXCLUDED_REDISCOVERED. Other events: ASSET_DISCOVERED, RELATIONSHIP_ADDED, CONFIDENCE_CHANGED and REVIEW_CONFIRM/EXCLUDE/RESTORE. No deletion or automatic reset.

Review is specific to the asset/target membership. Exclusion does not rewrite historical findings or risk scores, or change scan scope. Approved scope must be revoked separately when active scanning should stop. Analyst confirmation cannot grant scan authorization.

## SecurityScorecard-inspired concepts

Evidence-first domain/IP inventory, separate analyst validation, explainable associations and traceable attribution changes. Public documentation research and direct sources: [inspiration document](PHASE3_SECURITYSCORECARD_INSPIRATION.md).

## What was intentionally NOT copied

No proprietary scoring, intelligence feeds, UI clone, global scanning, DAST, geolocation, WHOIS/RDAP collector, cloud ownership inference, Support ticket workflow, AI attribution or vendor score exceptions. No Phase 4–13 features or dashboard redesign.

## Files changed

Paths relative to `D:\ReconAI`. The checkout already contained substantial uncommitted work; this list identifies Phase 3 edits.

- New: `reconai/core/footprint.py`, `web/templates/footprint.html`, `web/static/js/footprint.js`, `tests/test_footprint_phase3.py`, `scripts/verify_phase3_upgrade.py`.
- Core integration: `reconai/core/migrations.py`, `models.py`, `database.py`, `orchestrator.py`, `provenance.py`, `reconai/version.py`.
- Discovery: `reconai/scanners/subdomains.py`.
- Minimal web integration: `web/app.py`, `web/access.py`, `web/templates/index.html`, `web/static/css/governance.css`, `package.json`.
- Regressions/compatibility: `tests/test_platform_phase2.py`, `tests/test_scope_engine.py`, `tests/test_access_control.py`, `tests/browser/test_identity.py`.
- Documentation: this handoff, inspiration document, `docs/PHASE3_UPGRADE_DRILL.json`, `docs/RECONAI_ROADMAP.md`, `docs/OPERATIONS.md`, `README.md`.

## Database changes

Migration 3 adds the eight inventory tables and indexes plus `assets.discovery_payload` for lossless discovery/DNS round trips. The existing observation blob gains a passive `footprint_candidates` array on new saves, preserving discoveries omitted by active scope/host limits and names blocked by public-address guards. Existing SQL keys, UUIDs, original columns, findings, scores and AI outcomes are preserved.

APIs: GET `/api/footprint/targets`, GET `/api/footprint/<target_id>`, POST `/api/footprint/<target_id>/assets/<asset_id>/review` with JSON `action` and `reason`. Read requires sign-in; mutation requires analyst/admin and CSRF. `/footprint` uses existing administration styles, escaped server-rendered evidence and the existing same-origin session transport.

## Migration changes

Versions 1 and 2 are unchanged. Version 3 runs inside the existing migration transaction and imports retained history conservatively, including known Phase 2 DNS outcomes and existing TLS SANs. Reinitialization is idempotent; partial schema/backfill failure rolls back. Missing historical evidence is not invented. Corrupt stored JSON or invalid required metadata fails the upgrade transaction rather than silently dropping assessments; restore/repair before retrying.

Final backup-copy drill preserved 12 assessments, 32 assessment assets, 56 findings, 18 technologies, 3 cache rows, 3 jobs, 7 AI outcomes, 1 raw observation blob and 3 audit events. It created 4 targets, 20 persistent assets/memberships, 43 inventory observations, 22 relationships, 83 evidence rows and 61 change events. Integrity and foreign keys passed after two initializations. The source database was not migrated by the drill. See [machine-readable evidence](PHASE3_UPGRADE_DRILL.json).

Before deployment, stop HTTP/worker processes and retain a verified backup. Normal `python -m web.app` startup applies migrations before starting workers. No automatic downgrade: restore the pre-upgrade database with matching code. See [operations](OPERATIONS.md).

## Tests added

- 33 new Phase 3 backend cases: stable identity, assessment observations, source preservation, explicit relationships/dedup, attribution and confidence history, uncertainty/invalid DNS values, A/AAAA/CNAME collection, certificate associations, review transitions/reasons/rediscovery, target-specific review, lifecycle ordering, atomic commit/idempotency, round trips, Phase 2 upgrade/backfill/rollback, wildcard controls and discovery-versus-probe scope.
- Four real-authentication cases: viewer/analyst/admin permissions, CSRF, actor journaling, no authorization grant and unauthenticated denial.
- Two browser workflows: analyst confirm/exclude/restore with history, and viewer read-only inventory.
- Existing migration tests now derive the latest schema version rather than assuming version 2. The single-host enumeration test expects no sibling wildcard controls or speculative lookups outside its approval.

## Tests passed

- Final full backend gate: **472 passed** in 30.69 seconds, **82.17% coverage** (existing gate 70%).
- Final full browser gate: **19 passed** in 67.12 seconds, without retries. Two earlier full 19-test runs also passed without retries.
- Affected migration/inventory/scope/platform group: **75 passed**.
- Ruff correctness profile E4/E7/E9/F passed on application source, the new inventory tests and upgrade script.
- JavaScript syntax checks passed, including the new review module.
- Final actual-database backup-copy upgrade drill passed; source unchanged. Backup: `D:\ReconAI\backups\phase3-before-upgrade-983245db51dd.sqlite3`.
- Browser review screenshot inspected: `D:\ReconAI\test-artifacts\browser\phase3-footprint.png`.

An earlier full backend run exposed the old single-host enumeration expectation. It was corrected to require the stronger scope boundary; the subsequent full run passed. Browser failures were not hidden through retries.

## Known limitations

- Local single-organization inventory; no multitenancy, organization management workflow or ownership verification.
- Read APIs and minimal UI return retained target history together. Pagination, advanced filtering and large-inventory UX remain later work; no scale/load qualification is claimed.
- Existing CT response bounds/retries and CertSpotter single-page behavior remain. Historical sources or certificate details that were never stored cannot be recovered.
- Wildcard controls query A records only, at most three control names. Matching static answers are filtered; variable or inconclusive controls skip speculative enumeration. Host-specific wildcard behavior and novel rotating response sets cannot be exhaustively identified. CT-correlated names are retained independently. Single-host scopes cannot authorize sibling controls, so enumeration is skipped for them.
- DNS captures direct A/AAAA/CNAME answers within current scope and execution deadlines. No recursive CNAME expansion, new scanner, or active lookup of certificate/alias-related foreign names. Unsupported/malformed names are not made inventory assets.
- CT associations and existing TLS SANs are correlation evidence. No certificate fingerprint entity, complete CT archive or certificate graph is claimed.
- First/last timestamps are collection/assessment sightings, not packet timestamps or proof of current exposure. Unobserved assets are not automatically retired. Full monitoring/comparison belongs to Phase 11.
- No live external scan or real model evaluation was performed. Full production readiness remains subject to later approved phases.

## Cross-phase dependency fixes

Each is a **CROSS-PHASE DEPENDENCY FIX**, limited to supporting this inventory:

- Existing assessment persistence/provenance stores new discovery evidence and candidates and ingests inventory in the fenced transaction. No worker redesign, score changes or AI capability changes.
- Existing DNS collector adds bounded direct CNAME evidence to the current resolver loop; existing TLS results supply SANs. No Phase 4 port/service/TLS scanner expansion.
- Existing web access classification, CSRF transport, header link and administration CSS support the minimal review page. No Phase 10 dashboard/2D/3D redesign.
- Pipeline label becomes `v3-footprint`; risk and AI validation versions remain unchanged.
- Existing test fixtures account for CNAME states and schema version 3 without weakening earlier correctness assertions.

## Remaining work

No Phase 3 implementation work remains against its completion gate. Activate locally by restarting the normal application after backing up; the upgrade drill intentionally leaves the source database unchanged. Open `http://127.0.0.1:5000/footprint` after startup. Production qualification and later roadmap capabilities remain separate work.

## Recommended next phase

Phase 4 — Reconnaissance & Exposure Analysis, only after explicit approval. STOP after Phase 3; no later implementation is authorized.
