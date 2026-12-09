# Phase 7 handoff — Attack Graph & Attack Path Engine

## Phase

Phase 7 only, canonical ReconAI roadmap.

## Status

COMPLETE — 2026-10-12. Phase 8 has not started and requires explicit approval.

## Objectives completed

Structured evidence graph, stable node/edge/path identities, deterministic
deduplication and highest-risk selection, explicit completeness, observed public
entries, supported CVE/non-CVE opportunities, versioned snapshots and historical
replay. Phase 6 production scores remain unchanged. No exploitation is added.

## Graph model

Pure local construction in `reconai/core/attack_graph.py`. Versions: `graph-1`,
`paths-1`, `mitre-rules-1`. Graph relationships, selected paths and underlying
evidence are separate contracts. Full rules, formula, examples and limitations:
[PHASE7_ATTACK_GRAPH_MODEL.md](PHASE7_ATTACK_GRAPH_MODEL.md).

## Node design

TARGET, DOMAIN, SUBDOMAIN, IP_ADDRESS, PORT, SERVICE, TECHNOLOGY, VULNERABILITY,
SECURITY_FINDING and supported MITRE_TECHNIQUE. Stable semantic IDs, assessment
identity, Phase 3 asset UUIDs, endpoint linkage, evidence and confidence retained.
Native misconfigurations use existing finding identities; no decorative impact nodes.

## Edge design

SUBDOMAIN_OF, RESOLVES_TO, HOSTS, EXPOSES, RUNS, USES, HAS_FINDING, AFFECTED_BY,
RELATED_TO and MAPS_TO_TECHNIQUE. Each edge retains stable ID, reason, rule version,
confidence and supporting references. DNS requires successful retained answers.
Shared IP context grants no access or trust.

## Attack path design

Finite supported templates: public service to native risky-service/TLS finding;
service to fingerprinted exposed material to finding; service to observed
technology to fresh applicable CVE to finding. Ordered typed IDs/steps, stable
finding IDs, conditional objectives, confidence/risk and evidence are retained.
No credential validity, internal escalation, lateral trust or successful compromise
is inferred. Strong CVE paths require AV:N/PR:N/UI:N and endpoint/version linkage.

## Entry points

Actual open TCP service, positive confidence, no observation error and public
global IP excluding multicast/private/loopback/documentation ranges. UNKNOWN,
failed, filtered, closed and missing-IP observations cannot create entries.
Finding titles, CVSS and KEV alone are insufficient. Clean public services can be
entries without attack paths. Phase 4 observations supersede legacy port rows.

## Path confidence

Weakest retained component: attribution, service, fingerprint, finding,
applicability and route node/edge confidence. HIGH/MEDIUM/LOW/UNKNOWN; numeric
heuristic is not probability. Phase 3 membership confidence is captured during
the existing transaction, without modifying ownership, analyst review or permission.

## Path risk

`clamp(maximum associated Phase 6 finding risk,0,100) * (0.5+0.5*confidence/100)`,
rounded to four decimals. Current templates have one terminal finding. Existing
severity/CVSS/KEV/exposure/importance context is retained without duplicate bonuses.
Formula, input risk, modifier and scoring version are stored. No length bonus,
raw sum, centrality or Path Impact.

## Stable path IDs

AP SHA-256 prefix over path version, ordered semantic graph identities and
opportunity semantics. Collection positions, provider order and timestamps are
excluded. History replays its saved selection; omitted candidates cannot be
promoted by current defaults. Existing AI narrative positions are display references.

## Deduplication

Equivalent endpoint/product/version/CVE routes share AP IDs. Provider/query and
service copies merge supporting references. Weakest retained confidence is
reconciled after construction. Distinct assets/services/vulnerabilities stay separate.

## MITRE mapping

One conservative rule maps qualified fresh applicable unaided network CVEs to a
possible T1190 opportunity. Official ID/name/source, reason, rule/version,
finding ID and typed edge ID are retained. Generic ports, management exposure,
TLS expiry and exposed material receive no automatic technique. Existing finding
tags and AI vocabulary do not authorize authoritative snapshot mappings.

## Completeness

Selected count, full candidate count, depth/path limits, depth omissions,
truncation, uncertain CVE exclusions, graph completeness/partial state and scope.
All supported candidates are ranked before selection: the Phase 1 late-high-risk
guarantee is preserved. Defaults: four typed edges and 25 paths. No claim of
exhaustive Internet/internal attacker reachability.

## Phase 6 integration

Validated PathContext exposes selected counts, risk bands at 70/90, maximum risk
and finding-to-stable-AP references. Strict count types, ordering, finite risk and
ID shape are checked. Phase 6 scoring is unchanged and `path_context_used=false`.
Existing counterfactual simulations filter saved routes for the removed finding;
their preexisting ranking algorithm is not expanded.

## SecurityScorecard inspiration

Public EASM concepts: asset relationships, external exposure chains and
transparent security context, continuing the earlier documented product direction.

## What was intentionally not copied

No proprietary attack-path algorithm, vendor UI, weights, breach correlation,
statistical calibration, global dataset or risk methodology. Rules, identities
and formulas are independently defined.

## Architecture changes

A pure graph engine supplies the authoritative contract. Existing graph objects
adapt saved paths for AI and host-based canvases. Snapshots are captured within
the existing fenced assessment transaction and replayed without invoking newer
construction rules. No new service, scanner or external dependency.

## Files changed

- New `reconai/core/attack_graph.py` — graph/path engine and PathContext.
- `reconai/ai/graph.py` — existing interfaces and host projection over snapshots.
- `reconai/core/models.py` — optional stored graph provenance.
- `reconai/core/database.py` — atomic capture, duplicate restoration and replay.
- `reconai/core/migrations.py` — migration 7, no historical backfill.
- `reconai/ai/counterfactual.py` — saved-route simulation compatibility.
- `web/app.py` — stored structured API and existing canvas projection.
- New `tests/test_attack_graph_phase7.py`, `tests/browser/test_attack_graph_phase7.py`.
- Existing graph/AI/evidence/Phase 1/scoring/resilience/web-route tests and browser
  fixture: explicit endpoint evidence and corrected unsupported expectations.
- New `scripts/verify_phase7_upgrade.py`, graph model, handoff and upgrade evidence.
- Roadmap, README and operations activation notes.

Preexisting workspace changes were preserved. No production server, active scan,
source database migration or real LLM request was started during verification.

## Database changes

Nullable `scans.graph_provenance` JSON snapshot stores assessment/engine versions,
typed graph, evidence, full candidates, saved paths, ordered steps, confidence,
risk/components, MITRE, completeness and future context. It shares the transaction
with scoring, footprint, services/intelligence and terminal job publication.
Graph failure rolls back the assessment; duplicate commits restore existing
versions. Missing historical outputs remain absent.

## Migration changes

Migration 7 adds only the nullable snapshot column. No previous score, policy,
attribution/review or graph rewrite. Phase 6-to-7 upgrade/repeat and injected failure
rollback have regressions. Actual-data backup-copy drill preserved all original
columns/rows and passed integrity, foreign keys and repeat initialization.
Source unchanged. See [PHASE7_UPGRADE_DRILL.json](PHASE7_UPGRADE_DRILL.json).

## Tests added

Node/edge identity and evidence chains; Phase 3 UUID linkage; DNS success/failure;
IP/port/service/technology/CVE relationships; native service/TLS paths; order
invariance, stable AP IDs and merged evidence; highest-risk selection under limits;
depth/truncation metadata; confidence/risk formula/bounds; applicability, uncertain,
stale, local and KEV CVEs; incorrect asset/assessment/service/IP attribution;
unnamed technology attribution; failed/private/missing-IP entries; clean entries;
empty/single/multiple assets/services/vulnerabilities; partial coverage;
API projection; snapshot/version replay and absence; original historical selection;
duplicate commit and atomic failure; Phase 6 score invariance; strict PathContext;
upgrade/repeat/rollback. Browser tests exercise typed CVE playback/replay and
historical absence through local HTTP.

## Tests passed

- Final affected backend: **392 passed**, 8.17s.
- Full backend: **707 passed**, 38.41s, **85.99% overall coverage**.
  Core graph: **98.40%**; compatibility projection: **92.36%**.
- Full browser: **25 passed**, 78.07s, without retries; two new Phase 7 tests.
- Ruff E4/E7/E9/F passed for application source, browser tests, affected backend
  tests and Phase 7 upgrade script. Five JavaScript modules passed syntax checks.
- Actual-data upgrade through migrations 1–7 preserved 12 assessments, 32 assets,
  56 findings, 18 technologies, 3 cache rows, 3 jobs, 7 AI attachments,
  1 raw snapshot and 3 audit events. Integrity OK, no foreign-key violations,
  repeat initialization PASS. Source database unchanged.
- Phase 6-to-7 migration/repeat/rollback tests passed. `git diff --check` passed
  with only existing LF/CRLF advisories.

Backend command: `.venv\Scripts\python.exe -m pytest tests --ignore=tests/browser -q --tb=short --cov=reconai --cov=web --cov-report=term --cov-report=json:.test-tmp/phase7-coverage.json`.
Browser command: `.venv\Scripts\python.exe -m pytest tests/browser -q --tb=short`.
TEMP/TMP used `D:\ReconAI\.test-tmp`. Coverage JSON is local verification output.

Intermediate gates caught finding-only entry fixtures, invented credential reuse,
generic technique expectations and an obsolete schema assertion. They were
corrected with evidence-based fixtures and negative controls. Final review added
historical selection preservation. Failing/intermediate runs are not final passes.

## Known limitations

- Conservative external templates, no authenticated/internal attacker model,
  exploitation proof, valid credentials or lateral movement.
- Uncertain/stale CVEs are context; missing legacy endpoint evidence excludes paths.
  No old paths are backfilled.
- Public TCP only; private environments and missing IPs need later explicit
  scope-aware evidence rules. No internal topology inferred from shared IPs.
- Heuristic risk/confidence, not breach probability or empirical calibration.
- All candidate/evidence snapshots are retained; representative production load,
  storage retention and scale remain unqualified.
- Canvas remains host-based; richer typed visualization belongs to Phase 10.
- Old executable engines are not archived; saved semantic outputs are authoritative.
- Legacy lab credential/cluster storylines exceed collected evidence and are not
  Phase 7 ground truth. Evidence negative controls define this phase's acceptance.
- A broader repository-wide Ruff scan flags preexisting unused symbols in unrelated
  lab/sample tooling. Phase 7's passing scope covers application and affected files;
  unrelated cosmetic cleanup was excluded.
- Controlled providers/local browser servers were used; no live intelligence/model
  acceptance, public scan or production restart.

## Cross-phase dependency fixes

All are **CROSS-PHASE DEPENDENCY FIX**:

- Phase 2 transaction/migration/model loading persists new provenance; ownership
  fencing, job lifecycle and scanning permission unchanged.
- Phase 3 IDs and captured attribution link evidence; no ownership/review changes.
- Phase 4/5 service and applicability evidence constrains existing graph consumers.
- Existing AI/counterfactual interfaces keep their vocabulary and saved-route
  references. No new AI investigation or remediation algorithm.
- Existing API/canvas host playback is preserved alongside typed ordered steps
  and stable IDs. No dashboard, history, visualization or reporting redesign.
- Old fixtures now retain actual endpoint evidence; tests no longer demand
  credential reuse or generic port MITRE mappings.

## Remaining work

No implementation work remains against the Phase 7 completion gate. Local
activation requires the documented backup/restart procedure; verification did
not migrate the source or restart the application. Later roadmap and deployment
qualification remain separate work. Work is stopped.

## Recommended next phase

Phase 8 — Path Impact & Remediation Prioritization, only with explicit approval.
STOP. Phase 8 has not started.
