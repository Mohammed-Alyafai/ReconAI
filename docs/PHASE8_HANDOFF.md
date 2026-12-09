# Phase 8 — Path Impact & Remediation Prioritization

## Phase

Phase 8 only, under the canonical [ReconAI roadmap](RECONAI_ROADMAP.md).

## Status

COMPLETE — 2026-10-12. All Phase 8 completion gates passed.

The implementation plan was provided before major changes: saved-path effect
analysis; bounded priority using Phase 6 simulations; atomic snapshots/API
compatibility; affected/full/browser/static/upgrade verification and documentation.

## Objectives completed

Deterministic individual fix ranking connects findings to stable AP IDs, route
effects, bounded Path Impact, overall risk and Security Score simulations,
explanations, confidence and completeness. No Phase 9 implementation was added.

## Architecture changes

Pure `core/remediation.py` owns classification, normalization, actions, identity,
priority and snapshot replay. Existing counterfactual removal/rescoring logic is
retained through Phase 6 `score_result` on deep copies without the chosen finding.
Compatibility entry points delegate to the engine rather than maintain a second
ranking algorithm or repeatedly reconstruct graphs. Saved semantic outputs are
authoritative. No new service, provider, scanner or dependency.

## Path Impact model

`W=(path_risk/100)×(.5+.5×path_confidence/100)`. Let T be total retained path weight
and D the weighted risk removed. Raw impact=`100×D/(1+T)`, capped by finding
confidence and conservative intelligence quality. Full formulas, components and
examples: [Path Impact model](PHASE8_PATH_IMPACT_MODEL.md).

Versions: `path-impact-1`, `priority-1`, `remediation-rules-1`. The composite engine
fingerprint includes all labels and the immutable policy. Formula/rule changes
require version changes. Full policy and captured scoring configuration are saved.

## Finding-to-path mapping

Stable `finding_id` → associated AP IDs, path count, high-risk count (>=70),
critical count (>=90) and weighted count. Selected saved routes only; candidates
are not promoted. Duplicate AP/finding IDs cannot multiply impact or priority.
Conflicting AP identities are excluded explicitly; malformed bounds/IDs fail.

## Broken/weakened logic

Supported saved terminal finding removal → BROKEN. Context removal that reduces
the saved maximum associated finding risk → WEAKENED, retaining the opportunity
and count. Unrelated/lower context or insufficient role evidence → UNAFFECTED.
Every retained path carries a reason and before/after modeled risk. Phase 7's
current one-terminal templates remain unchanged. Actual collected exposure,
credentials or successful exploitation are not inferred by this simulation.

## Weighted path analysis

Risk and route confidence determine each weight; partial weakening loses only
the risk difference. High/critical counts remain Phase 7 bands. All components,
lost-weight share/percent, high/critical paths broken and stable AP arrays are saved.
Weights are heuristic engineering measures, not probabilities.

## Centrality/coverage

Associated paths / retained modeled paths and weighted exposure removed make shared
dependency explainable. No PageRank or separate centrality/critical-count bonus.
The unit portfolio floor prevents a tiny sole route from scoring full impact.

## Risk reduction

Phase 6 before/after scoring removes all duplicates of the chosen finding ID,
retains captured policy, and separately exposes stored historical risk/version.
Current executable scoring version and history match are explicit. Historical
scores, scoring provenance and graph snapshots are not overwritten.

## Security Score improvement

Security Score before/after=`100-risk`; improvement equals risk reduction.
Rounded/saturated cases can have zero change. Production Phase 6 policy and
`path_context_used=false` remain unchanged. No old executable model is fabricated.

## Priority model

Priority=`.45×FindingRisk + .40×PathImpact + .15×risk_reduction`, bounded 0–100.
Ties use reduction, finding risk and stable RM identity. Every finding is retained
in the structured output. Existing display `ranking` keeps its compatible top 12.
Severity, Finding Risk, Path Impact and Priority remain distinct.

## Low-CVSS/high-impact behavior

Regression: CVSS 7.5/shared-five-high-path fix outranks CVSS 9.8/isolated fix when
the modeled reduction justifies it. An isolated critical finding retains strong
intrinsic weight and visibility. A separate integration builds real Phase 7 paths
from matching public services, scoped fingerprints and fresh applicable CVEs,
then confirms the same ranking with captured asset importance. No graph semantics
were modified to manufacture this behavior.

## Double-counting handling

Convex bounded formula; raw CVSS, KEV, confidence and importance are already folded
into Finding Risk. No extra additive bonuses for those inputs. Security Score
improvement is not counted again. Counts/critical coverage are explanatory. Signals
overlap and are not claimed independent. AP/finding identities are deduplicated.

## Stable remediation IDs

RM hashes rule version, canonical host, endpoint port, finding identity, category
and action semantics. RG hashes that action identity. Ranking/order/time do not
affect identity. Conservative individual groups are explicit: observations do not
prove a shared deployment/change boundary. Similar action text alone cannot merge
fixes. Joint/combinatorial ranking is intentionally not implemented.

## Completeness

Saved partial/truncated/candidate/bound metadata is retained. Explanations refer
to retained modeled paths. Missing/unavailable/unsupported path semantics cannot
produce claimed route reduction. Legacy history without Phase 8 snapshots is
labelled CURRENT_MODEL_SIMULATION; stored Phase 8 history replays verbatim.
Large theoretical portfolios cannot wash away weak/unknown confidence: an explicit
ceiling applies, with stricter uncertain-CVE caps.

## SecurityScorecard inspiration

Public EASM/rating principles: connect assets, exposure, actionable fixes and
explainable score changes. Independently defined deterministic formulas.

## What was intentionally not copied

No proprietary scoring/remediation algorithm, vendor weights, global dataset,
breach probability, UI or claims of calibrated statistical validity.

## Files changed

- New `reconai/core/remediation.py` — deterministic engine and replay.
- `reconai/ai/counterfactual.py` — existing interface delegates to Phase 8.
- `reconai/core/models.py`, `database.py`, `migrations.py` — optional snapshot,
  atomic capture/load, duplicate restoration and migration 8.
- `web/app.py` — structured API plus existing compatibility projections.
- `web/static/js/main.js` — existing Fixes metrics/explanation/coverage labels
  and accurate CSV priority header.
- New `tests/test_remediation_phase8.py`, `tests/browser/test_remediation_phase8.py`;
  `tests/test_access_control.py` — authenticated remediation reads.
- New `scripts/verify_phase8_upgrade.py`, `docs/PHASE8_UPGRADE_DRILL.json`,
  `docs/PHASE8_PATH_IMPACT_MODEL.md`, this handoff.
- `docs/RECONAI_ROADMAP.md`, `docs/OPERATIONS.md`, `README.md`.

The workspace already held extensive uncommitted/untracked work from previous
phases. Those changes were preserved. No commit, deployment or production restart.

## Database changes

Nullable JSON `scans.remediation_provenance` retains all remediations, stable IDs,
effects, scores, versions, policy, factors, actions, groups, deterministic
explanations and completeness. Captured after Phase 7 graph creation inside the
existing fenced assessment transaction. Engine failure rolls back the assessment;
duplicate commits restore the original snapshot. JSON is loaded without rescoring.

## Migration changes

Additive migration 8; published migrations 1–7 unchanged. No ranking/score/graph
backfill. Schema 7 fixture upgrades twice while preserving every assessment column;
failure rollback is tested. Actual-source backup-copy drill verifies versions 1–8,
integrity, foreign keys and all original rows, including 12 assessments, 32 assets,
56 findings, 18 technologies, three jobs and seven AI outcomes.

Backup: `backups/phase8-before-upgrade-d6ffeeb40c82.sqlite3`.
Upgraded copy: `.test-tmp/phase8-upgrade-drill-d6ffeeb40c82.sqlite3`.
[Upgrade evidence](PHASE8_UPGRADE_DRILL.json). Source unchanged.
Activation/rollback procedure: [operations](OPERATIONS.md).

## Tests added

- Mapping, stable IDs, weighted/high/critical counts, retained coverage.
- Broken/weakened/unaffected routes, missing role evidence and lower context.
- Bounded deterministic impact/priority; empty/single/25/200 path cases.
- One finding/many paths, multiple findings/one route, duplicated observations,
  duplicate finding rows, order invariance and nonmutation.
- Native/CVE/TLS/email/service/configuration/asset/other actions; conservative groups.
- Low-CVSS shared/isolated critical ranking, including real Phase 7 construction.
- Captured importance/confidence/intelligence caps, truncation, selected-only paths,
  invalid inputs, unavailable and unsupported historical path semantics.
- Risk/Security Score arithmetic, historical preservation, saved replay, engine
  versions, duplicate commit, API/summary compatibility and response-copy isolation.
- Migration from 7, repeated initialization, schema/engine failure rollback.
- Real authenticated viewer/analyst/admin reads and anonymous denial.
- Browser Fixes metrics/explanations, saved API/reload equality and explicit legacy
  current-model simulation; all previous browser flows retained.

## Tests passed

Final runs against the completed implementation:

- Affected backend: **229 passed in 14.93s**.
- Full backend: **749 passed in 40.97s**, overall statement coverage **86.33%**.
- New remediation engine: **100% statement coverage**; compatibility counterfactual
  entry points: **100% statement coverage**. Branch/exhaustive coverage is not claimed.
- Full browser: **27 passed in 84.18s**, no retry required.
- Ruff: PASS for `reconai`, `web`, browser and affected backend tests plus the
  Phase 8 upgrade script, correctness rules `E4,E7,E9,F`.
- JavaScript: `npm run check` PASS for all five checked modules.
- `git diff --check`: PASS; only preexisting Windows line-ending notices.
- Backup-copy upgrade: PASS, versions 1–8, preserved original rows, integrity/FK
  checks and repeat initialization. The full backend gate also includes schema 7
  migration/rollback tests.
- Local 100-finding/25-path simulation smoke measurement: 0.73s; informational,
  not a production capacity or performance SLA.

An initial affected run found a test fixture incorrectly constructing a partial
Phase 6 policy. It was corrected to extend the complete validated policy. Initial
and final full runs passed; added final tests cover actual multi-endpoint Phase 7
construction, unsupported path versions, real authenticated role reads and
conflicting duplicate identities whose guidance must match the Phase 6 selected
asset. Final review aligned the duplicate tie-break inputs exactly with Phase 6.

## Known limitations

- Heuristic simulation policy, no empirical calibration, cost/maintenance/business
  ownership optimization or verification that a fix was actually deployed.
- Retained external opportunity templates only; scanner/provider/evidence
  limitations and unknown coverage persist. No exhaustive internal/Internet paths.
- Context weakening follows the supported saved maximum-finding semantics only;
  nonterminal required dependencies need a future explicit versioned contract.
- Conservative individual groups; no inferred cross-asset package/change boundary
  or multi-fix marginal benefit. No combinatorial enumeration.
- Approximately O(F²) individual rescoring plus O(F×P) classification; one local
  100-finding/25-path smoke run took 0.73 seconds. Production scale remains unqualified.
- Old executable models are not archived. Legacy simulations disclose current
  implementation/captured policy; saved Phase 8 outputs remain authoritative.
- Snapshot storage increases with findings×retained paths; production retention
  and storage qualification remain later work.
- Static checks cover application/affected files, matching prior phases. Broader
  legacy lab/sample unused-symbol cleanup remains outside this phase.
- Controlled tests only; no live public scan, real intelligence/model request,
  source migration or production restart.

## Cross-phase dependency fixes

All are **CROSS-PHASE DEPENDENCY FIX**:

- Phase 2 model/migration/fenced transaction compatibility stores new provenance;
  job ownership, authorization and lifecycle are unchanged.
- Phase 6 counterfactual interfaces retain before/after scoring on captured policy;
  authoritative production scoring is unchanged.
- Phase 7 saved selection/typed identity/risk semantics are consumed without graph
  regeneration, candidate promotion or rule changes.
- Existing summary/remediation/explain callers and Fixes panel display structured
  results and legacy aliases. No dashboard, 2D/3D, AI, history or report redesign.

## Remaining work

No implementation work remains against the Phase 8 completion gate. Activation
requires the documented backup/restart procedure; the source was not migrated.
Later roadmap phases and production qualification remain separately authorized
work. Work is stopped; Phase 9 has not started.

## Recommended next phase

Phase 9 — AI Investigation Agent, only after explicit approval.
STOP after Phase 8. Do not start Phase 9 automatically.
