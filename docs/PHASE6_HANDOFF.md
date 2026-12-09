# Phase 6 — Risk Scoring Engine

Phase: 6

Status: COMPLETE — 2026-10-12

## Objectives completed

Reviewed the canonical roadmap, Phase 0 audit and Phase 1–5 handoffs, existing
severity/monotonic scoring, Phase 2 provenance, Phase 3 identities, Phase 4
exposure, Phase 5 intelligence, saved history, summaries and remediation consumers.
A short implementation plan was supplied before major changes.

Implemented independent finding risk, asset risk, overall target risk and a
separate inverse Security Score. The engine is deterministic, explainable,
finite, bounded and independent of AI. Context/weights and actual calculation
allocations are retained. Earlier regression gates remain active.

## Finding scoring

Native severity is blended with valid CVSS for CVE findings only, then modified
by observed endpoint exposure, supported exploitability metrics, fresh KEV,
finding confidence, applicability/match grade, provider freshness and configured
importance. Non-CVE findings use existing native severities without fake CVSS.
Unknown/stale/legacy evidence is explicitly reduced and explained. The complete
formula and defaults are in [the scoring model](PHASE6_SCORING_MODEL.md).

## Asset scoring

Findings group by Phase 3 canonical hostname/IP identity. Strongest plus bounded
geometrically diminishing tail avoids unbounded finding counts. Independent
finding scores and their allocated asset contributions remain available.

## Target scoring

The same aggregation form with a smaller tail combines asset risks. Strongest
assets remain visible; clean footprint expansion neither dilutes nor inflates
observed risk. Risky asset count and total modeled footprint are exposed.
Finding, asset and factor contributions reconcile to unrounded overall risk.
Integer rounding is separately explained.

## Security Score

`Security Score = 100 - Overall Target Risk`, a separate stored field and contract
value. Complete-assessment bands: Excellent 90+, Good 80+, Moderate 70+, Elevated
Risk 60+, High Risk below 60. Incomplete assessments are explicitly Unrated,
including numeric 100 when evidence coverage is missing.

## Scoring factors

Network Exposure, Vulnerability Management, Web / Application Exposure,
TLS / Certificate Security, Email Security and Asset Hygiene. Each includes
independent risk/security scores, finding count, top contributors and allocated
overall contribution. Independent factor scores are not averaged to get overall
risk. Unknown issue categories use Asset Hygiene.

## SecurityScorecard inspiration

Public product concepts: issues and severity contribute to posture, footprint
context matters, stable evidence should produce stable scores and stakeholders
need transparent explanations. Primary public sources are linked in the model.

## What was intentionally not copied

No proprietary formula, modified z-score, issue weights, factor calibration,
breach correlation, machine learning, comparative cohort or global dataset.
ReconAI uses its own documented engineering policy, not a vendor rating clone.

## Uncertainty handling

Confidence remains separate from risk. Provider/host/endpoint/technology/TLS
failures, unknown applicability, unassessed DKIM and assessment errors retain
explicit reasons. Unknown/failed checks cannot imply a clean rating. Scores
represent observed evidence rather than inventing a numeric failure penalty.
Limited profiles may remain partial for broad posture coverage.

## Asset importance

Trusted operator configuration supports LOW/NORMAL/HIGH/CRITICAL by canonical
hostname/IP. NORMAL is the default. Bounded multipliers .85/1/1.10/1.20 are
captured with the score. No AI inference or automatic service-based criticality.
No new analyst editor/dashboard workflow; this is a lightweight configuration
mechanism for the existing single-organization deployment.

## Score provenance

Implementation label `v3-phase6` plus content fingerprint over the full validated
policy. Default version: `v3-phase6:f668576e992b92b0`. Config changes automatically
change the policy version; formula changes require an implementation bump.

Persisted calculation timestamp, full finding inputs, asset/service/port/TLS/email/
intelligence/coverage context, policy, finding scores, asset/factor allocations,
raw overall calculation/rounding, risk/security scores, coverage and rating.
Saved configuration is reused for replay and simulations. Duplicate assessment
saves restore the existing authoritative snapshot in the returned object.

Summary/explain APIs read saved components. Historical risk scores, versions and
provenance are unchanged; legacy missing Security Scores/components remain
unavailable. Existing AI fallback posture uses the saved score when present.
An authoritative empty intelligence collection is no longer reconstructed into
legacy candidates during model loading.

## Counterfactual behavior

Removal simulation uses the same captured configuration and current implementation;
legacy history uses the current model with explicit simulation version/basis.
Responses separate historical saved risk and simulated risk/security before/after.
The UI explicitly labels simulations when their model differs from saved history.
No simulation overwrites historical assessment scores. Existing graph/path/remediation
ranking behavior is preserved; final Path Impact ranking is not implemented.

## Future path integration

`score_result(..., path_context=None)` reserves an extension point. Legacy path
arguments are accepted but intentionally ignored; `path_context_used=false`.
No production path weighting, new paths/relationships, centrality or Path Impact.
A later approved phase must introduce validated context and a new model version.

## Files changed

Phase 6 edits within the existing dirty workspace:

- New core: `reconai/core/scoring_config.py`, `scoring_config.json`.
- Core: `risk_engine.py`, `database.py`, `migrations.py`, `models.py`, `analyzer.py`;
  `reconai/version.py`.
- Minimal existing consumer compatibility: `reconai/ai/analysis.py`,
  `reconai/ai/counterfactual.py`, `web/app.py`, `web/static/js/main.js`.
- New regression file: `tests/test_scoring_phase6.py`.
- Existing tests: `test_phase1.py`, `test_resilience_phase2.py`,
  `test_vulnerability_phase5.py`, `test_access_control.py`,
  `tests/browser/test_dashboard.py`.
- Upgrade: `scripts/verify_phase6_upgrade.py`, `docs/PHASE6_UPGRADE_DRILL.json`.
- Documentation: this handoff, `PHASE6_SCORING_MODEL.md`, `RECONAI_ROADMAP.md`,
  `OPERATIONS.md`, `README.md`.

Earlier unrelated work was preserved. No commit, deployment, public scan or model
call was performed.

## Database changes

Only `scans.security_score`, nullable with a 0–100 check. New scores and full
provenance commit in the existing fenced assessment transaction. All original
columns, rows, risk scores and provenance are preserved. Existing JSON snapshot
storage holds the expanded contract; no new graph/AI/reporting tables.

## Migration changes

Migration 6 uses the existing ordered transactional ledger. Migrations 1–5 are
unchanged. Rollback, Phase 5 upgrade, history preservation and repeat initialization
have regressions. There is no historical score backfill or automatic downgrade.

The actual-source backup-copy drill preserves 12 assessments, 32 asset rows,
56 findings, 18 technologies, three cache rows, three jobs and seven AI outcomes,
as well as every other original row/column. Schema versions 1–6, integrity and
foreign-key checks pass; repeat initialization passes. The source is unchanged.
Backup: `D:\ReconAI\backups\phase6-before-upgrade-da5868b87121.sqlite3`.
Evidence: [upgrade drill](PHASE6_UPGRADE_DRILL.json).

Before activation stop server/workers and retain a verified backup. Normal
`.venv\Scripts\python.exe -m web.app` startup migrates before workers. Rollback
needs the pre-upgrade database and matching code. The drill does not activate
or migrate the user's original local deployment.

## Tests added

75 scoring regressions cover exact finding/aggregation formulas; CVSS and separate
fresh KEV; confidence; stale/potential/unknown/not-applicable CVEs; native issues;
open/closed/unknown/error exposure and IP matching; importance; asset/target and
footprint behavior; inverse Security Score/bands; factors; exact contribution
reconciliation; partial/empty/critical/many-low scenarios; ordering/determinism;
randomized monotonic add/remove properties and bounds; duplicate identities;
reserved path inputs; config validation/content addressing/mutation; captured
policy replay; history/AI/explain compatibility; duplicate saves; provider-order
invariance; Phase 5 upgrade and transactional migration rollback.

Three real-identity role cases cover the score read contract. Two browser workflows
cover saved posture/coverage and preserved legacy score with labelled simulation.
Older KEV urgency fixtures now include retained applicability/freshness instead
of treating an unsupported Boolean as a fresh provider check. The Phase 4 upgrade
regression still compares every original column and verifies the new field is null.
Unused imports in changed tests were removed for Ruff.

## Tests passed

- Full backend: **664 passed** in 37.91 seconds, **85.43% coverage**; gate 70%.
  Scoring engine coverage 97%; configuration validation 100%.
- Affected scoring/intelligence/analyzer/platform/history/access group:
  **299 passed** in 17.39 seconds.
- Final full browser: **23 passed** in 71.48 seconds, without retries. Two earlier
  full runs passed all 22 then-existing workflows. The final run adds explicit
  legacy simulation labeling; external-request and page-error guards remain active.
- Ruff E4/E7/E9/F passed on application source, changed tests, browser tests and
  the upgrade script. `npm run check` passed for all five JavaScript modules.
  `git diff --check` found no whitespace errors.
- Actual-data backup-copy upgrade passed with full original-data preservation,
  integrity OK, no foreign-key violations and repeat initialization.

Intermediate gates caught JSON tuple/list replay differences, an outdated broad
`SELECT *` migration assertion, order-dependent primary CVE evidence and an empty
intelligence replay problem. They were fixed; failing runs were not counted as
successes. Windows backup hard-link creation required an approved sandbox
escalation; no source database modification was made.

## Known limitations

- Engineering policy is transparent, not empirically calibrated to breach
  probability or peer organizations. Existing native severity judgments remain.
- Configuration is local single-organization operator configuration; no dedicated
  analyst criticality editor, multitenancy, approval workflow or policy catalog.
- Confidence is conservative heuristic coverage, not a statistical confidence
  interval. Discovery is bounded and cannot prove the entire footprint is known.
- Existing KEV severity escalation is retained in severity inputs in addition to
  the separately visible fresh-KEV term. Legacy candidates are not promoted.
- No age-based urgency or unsupported CVSS metric inference. Scanner/provider
  limitations from Phases 4/5 remain, including curated identities and backports.
- Rounded/saturated scores and duplicate identities can yield zero marginal
  improvement. Allocated contributors are not marginal remediation benefits.
- Exact legacy executable scoring models are not archived. Historical authority
  is retained in storage; current-model simulations are explicitly labelled.
- Existing remediation repeatedly derives graph context and scoring; no new scale
  qualification, performance guarantee or Phase 8 prioritization redesign.
- Verification uses controlled providers and isolated local HTTP/browser servers,
  not live intelligence acceptance, public scans, real AI or production load.

## Cross-phase dependency fixes

All are **CROSS-PHASE DEPENDENCY FIX** limited to Phase 6 compatibility:

- Phase 2 metadata/transaction snapshots and nullable field retain new scores,
  without changing job ownership, lifecycle or scanning permission.
- Phase 3 canonical identities attach scores; attribution/review remain unchanged.
- Phase 5 finding evidence merge sorts deterministically, retaining all endpoints;
  model loading respects an authoritative empty intelligence collection.
- Existing counterfactual responses label the scoring model/security conversion;
  existing AI fallback uses saved historical risk. No new AI or path feature.
- Existing summary/explain endpoints and a small overview score/coverage block
  display saved data and label cross-version simulations. No dashboard/2D/3D
  redesign, historical trend redesign or report feature.

## Remaining work

No implementation work remains against the Phase 6 completion gate. Local
activation follows the documented backup/restart procedure. Later roadmap and
production qualification work remain separate approvals. Work is stopped;
Phase 7 has not started.

## Recommended next phase

Phase 7 — Attack Graph & Attack Path Engine, only after explicit approval.
STOP after completing Phase 6. Do not start Phase 7 automatically.
