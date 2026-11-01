# Phase 8 — Path Impact and remediation priority

## Purpose and authority

Path Impact measures how much **retained modeled attack-path exposure** a single
fix would remove or reduce. It is a deterministic engineering policy, not CVSS,
breach probability, proof of exploitation, or a promise of operational success.
Implementation: `reconai/core/remediation.py`. Existing counterfactual entry points
delegate to this engine. No network calls or LLM decisions occur in the model.

Severity, independent Phase 6 Finding Risk, Path Impact, and Remediation Priority
are separate fields. Ranking fixes does not modify authoritative assessment risk,
Security Score, attribution, scan permission or Phase 7 graph semantics.

## Inputs and finding-to-path mapping

Only `graph_provenance.paths`, the selected saved Phase 7 paths, are analyzed.
Unselected candidates cannot be promoted. Historical paths are never reconstructed
using current rules. Path rules `paths-1` are supported. Absent, explicitly
unavailable or unsupported path versions receive zero claimed path reduction and
PARTIAL analysis; intrinsic finding risk and a labelled score simulation remain.
Already saved Phase 8 outputs are replayed regardless of current model defaults.

Each finding records stable `affected_path_ids` (also `affected_paths`), path count,
high-risk count (risk >=70), critical count (>=90), and weighted path count. These
are association counts, not claims that every associated route breaks. Every
retained path also has a classified `path_effects` entry with before/after risk,
weighted risk removed and a deterministic reason.

Repeated AP IDs with identical structural/risk/association semantics count once,
even when supporting evidence references differ. Conflicting duplicate AP IDs
are excluded from claimed benefits and reported explicitly as partial analysis.
Invalid AP IDs or nonfinite/out-of-range risk/confidence fail calculation rather
than create plausible-looking outputs. Phase 7 supplies unique typed node IDs.

## BROKEN, WEAKENED and UNAFFECTED

1. **BROKEN:** the finding belongs to `finding_ids` and is the saved final typed
   SECURITY_FINDING node. Removing it removes the modeled terminal opportunity;
   residual path risk is zero. This does not assert that a host becomes secure.
2. **WEAKENED:** the associated finding is context, a different supported terminal
   finding remains, and saved typed finding-node risks establish that removing
   this context lowers the maximum associated risk. Residual route risk is
   `saved_path_risk * max_remaining_saved_finding_risk / max_saved_finding_risk`.
   Connecting-route confidence is held fixed. The path remains in the count.
3. **UNAFFECTED:** no association, lower context that does not lower the maximum,
   or insufficient saved terminal/context risk evidence. No break or reduction
   is assumed from association alone.

Phase 7 currently produces one terminal finding per route, so normal native
routes break when that terminal is remediated. The context rule supports explicit
multi-finding saved routes without inventing future topology. It follows Phase
7's maximum-associated-finding risk definition. Context values come from the
saved graph, never newer rescoring. Nonterminal required capabilities would need
an explicitly versioned path contract before stronger break claims are allowed.

`paths_after = paths_before - paths_removed`. Weakened paths remain. Arrays of
broken/weakened AP IDs, affected high/critical counts, high/critical paths broken
and deterministic retained-objective/asset coverage are included. Protected
objectives/assets mean modeled routes no longer remain; operational verification
is required. No title matching or array position establishes a dependency.

## Weighted path analysis and coverage

For each retained path p with saved risk R and confidence C in 0..100:

```text
W(p) = (R / 100) * (0.5 + 0.5 * C / 100)
weighted_path_count(f) = sum W(p) for associated paths
T = sum W(p) over all unique eligible retained paths
D(f) = sum ((R_before - R_after) / 100) * (0.5 + 0.5 * C / 100)
```

The confidence modifier is a heuristic connecting-evidence discount, not a
probability. Risk 92/confidence 100 contributes .92; risk 35/confidence 20 contributes
.21. Broken paths lose all their weight. Weakened paths lose only their modeled
risk difference. UNAFFECTED paths lose zero.

Coverage is the associated path count divided by total retained path count.
Weighted risk removed share is `D/T` (zero for an empty or zero-risk portfolio),
with an explicit percent field. Both describe retained modeled paths. Shared
dependency is visible through multiple distinct AP IDs and their lost weights.
There is no PageRank, arbitrary centrality term or extra shared-path bonus.

## Bounded Path Impact

```text
raw_path_impact = 100 * D / (1 + T)
confidence_ceiling = finding_confidence * intelligence_quality_cap
PathImpact = min(raw_path_impact, confidence_ceiling)
```

The fixed unit-weight portfolio floor prevents one tiny/uncertain route from
earning 100 merely because it is the only retained route. With one risk 100,
confidence 100 route, fixing its terminal yields 50. With five such routes, fixing
their shared terminal yields 83.3333. A fix affecting only one of those five
yields 16.6667. Meaningful route risk and the remaining portfolio determine impact;
raw counts alone cannot produce these values.

The intelligence cap is 1 for native findings and for CVEs whose Phase 6 inputs
are APPLICABLE, HIGH/MEDIUM match and FRESH (including normalized LIVE/FRESH_CACHE).
It is .25 for other CVE intelligence. Thus an unknown-confidence finding has
ceiling zero; a confidence 10 finding has at most 10; a confidence 100 uncertain
CVE has at most 25 even across a huge theoretical portfolio. The ceiling limits
normalization from concealing uncertainty; it does not claim uncertain CVEs
become supported Phase 7 routes. Phase 7 already excludes those routes.

For valid inputs `0 <= D <= T`, so impact is finite and in 0..100. The breakdown
stores portfolio weight, lost weight, coverage, removed share/percent, raw score,
ceiling and intelligence status. Computation uses canonical IDs and `math.fsum`;
published scores round to six decimals, weighted values to ten.

## Phase 6 counterfactual and Security Score

The existing counterfactual calculation is preserved: deep-copy the assessment,
remove all records with the selected stable finding ID, and call Phase 6
`score_result` before and after using captured configuration. No production
scoring formula, weights or PathContext behavior is changed.

```text
risk_reduction = risk_before - risk_after
security_score_before = 100 - risk_before
security_score_after = 100 - risk_after
security_score_improvement = risk_reduction
```

Monotonic Phase 6 scoring prevents a fix increasing risk under equivalent context.
Rounding, saturation and redundant evidence can yield zero improvement. Saved
historical risk and historical scoring version remain separate fields. The
simulation discloses its actual scoring version and whether it matches history.
Captured configuration is retained; legacy history without configuration uses
current policy and is labelled CURRENT_MODEL_SIMULATION. Old executable scoring
engines are not archived; exact replay of their executable formulas is not claimed.
Saved Phase 8 simulation results are replayed verbatim instead of rescored later.

## Bounded priority and double-counting controls

```text
Priority = .45 * FindingRisk + .40 * PathImpact + .15 * risk_reduction
```

All inputs are bounded 0..100 and weights sum to 1. FindingRisk already includes
exposure, severity/CVSS, supported exploitability, confidence, applicability,
freshness, KEV and configured asset importance. These are retained in the component
breakdown and receive no separate priority bonuses. Security Score improvement
equals risk reduction and is displayed, never added as another priority term.
Path risk also derives from finding risk, so the signals overlap; this is a
normalized policy balance, not a claim of statistical independence. Weighted
coverage, counts and critical bands are explanatory metrics, not extra additive
bonuses. Duplicate finding IDs are scored once using Phase 6's strongest
deterministic record selection; removal eliminates the whole identity.

Ties sort by descending reduction, descending FindingRisk and stable remediation
ID. Every finding remains in the structured result, including isolated critical
findings with zero paths. The legacy display projection retains its existing
top 12 limit. Every item has a deterministic explanation with rank, counts,
before/after scores, formula terms, confidence and completeness.

## Examples

1. Saved native finding risk 80, route risk 80/confidence 100, sole terminal:
   T=.8, D=.8, Path Impact 44.4444. If overall risk 80 becomes 0, Priority 65.7778;
   Security Score 20 becomes 100. A low-confidence ceiling can reduce this impact.
2. A path with context risk 90 and terminal risk 60, saved route risk 81: fixing
   context leaves risk 54 and the path WEAKENED. Fixing terminal breaks it. Removing
   unrelated context or a lower risk supporting finding changes nothing.
3. Regression fixture: isolated CVSS 9.8 critical finding risk 97.075 on one saved
   risk 94/confidence 100 route versus CVSS 7.5 high finding risk 70.125 shared by
   five saved risk 70.125/confidence 100 routes. Total weight4.44625. Shared fix:
   impact 64.379160, priority 57.307914, risk 97→97. Isolated fix: impact 17.259582,
   priority 54.637583, risk 97→70. The shared fix ranks first through route reduction;
   the isolated critical fix remains second with substantial intrinsic weight.
   These fixture risks are explicit retained inputs, not new graph construction.
4. A separate integration regression builds actual Phase 7 routes from retained
   matching services, fingerprints and fresh applicable CVEs on five public
   endpoints plus an isolated endpoint. Captured CRITICAL asset importance yields
   five high-confidence/high-risk shared routes and one isolated critical route.
   The lower-CVSS shared fix ranks first using those generated, then saved paths.
5. Missing historical graph: zero claimed path impact, PARTIAL coverage, current
   labelled intrinsic-risk simulation. A numeric score is not evidence of complete
   coverage or exhaustive discovery.

## Actions, stable IDs and conservative grouping

Rule-based categories: PATCH_OR_UPGRADE, CLOSE_OR_RESTRICT_SERVICE,
CONFIGURATION_CHANGE, TLS_REMEDIATION, EMAIL_SECURITY_REMEDIATION, ASSET_REVIEW,
OTHER. Guidance is concise and deterministic. CVE guidance requires validating
applicability and vendor releases; no fixed patched version or operational command
is invented. TLS expiry and DMARC receive specific safe action templates.

RM IDs hash rule version, canonical host, port, finding ID, category and action
text. They exclude rank, collection time and array position. A changed corrective
action changes its identity; ranking weight changes change the engine version.
RG IDs hash the RM action identity. The group contract deliberately retains
individual action groups: collected observations do not establish shared package
deployment or change boundaries across assets. Similar advice/product names do
not prove one change fixes both. No joint benefits or combinatorial rankings are
fabricated. Every individual finding is ranked.

## Versioning, persistence and API

Path Impact `path-impact-1`, priority `priority-1`, rules `remediation-rules-1`.
Composite `remediation-1-<24 hex>` hashes all three labels plus the full immutable
policy. Changes to executable semantics require a label bump; changing policy
changes the fingerprint. Complete policy and captured Phase 6 policy are saved.

Migration 8 adds nullable `scans.remediation_provenance`, without backfill or score
updates. New assessment commits capture the full Phase 8 snapshot after graph
construction, inside the existing fenced transaction. Failure rolls back the
assessment. Duplicate commits restore original outputs rather than replacing
versions. Model/database loading round-trips the snapshot.

`GET /api/scan/<id>/remediation` returns all `remediations`, individual `groups`,
completeness, engine/component versions, policy and snapshot basis. Existing
`ranking` and `choke_points` remain compatibility projections. Structured confidence
is a grade plus `confidence_value`; legacy ranking keeps numeric confidence.
Summary/finding simulation entry points use the same saved results. Authenticated
viewer/analyst/admin read roles are retained; anonymous reads are denied.

History with no Phase 8 snapshot receives an explicitly labelled current-model
simulation over its saved Phase 7 paths only. It is not persisted retroactively.
History with no paths cannot acquire new historical paths through this endpoint.
`historical_snapshot_absent` and `snapshot_basis` expose this distinction.

## Completeness and limitations

Saved partial/truncated state, candidate count, selected count, bounds and exclusion
reasons are carried through. Metadata says, for example, “retained 25 of 47
candidates”; explanations say “retained modeled attack paths.” No exhaustive
Internet reachability or all-possible-path reduction is claimed.

External opportunity templates and scanner/provider limitations remain from
Phases 4–7. Missing evidence can exclude paths. Confidence and risk are heuristic,
uncalibrated policy measures. Portfolio normalization can change priorities between
assessments; compare saved versions and scope. Modelled removal assumes a successful
fix and does not verify deployment. No fix cost, operational dependency, maintenance
window, business owner approval, rescan or proven resolution is inferred.

Individual risk simulations rescore remaining findings, approximately O(F²), plus
O(F×P) path classification, with saved P normally limited to 25. A local smoke run of
100 findings/25 paths took 0.73 seconds on this workstation before final validation;
this is a reproducible workload shape, not a production throughput qualification.
Large deployments need representative scale/storage testing in the relevant phase.

## EASM inspiration and future Phase 9 integration

The product direction follows public EASM/rating concepts: connect assets,
exposure, meaningful fixes and explainable simulated score changes. These formulas
are independently defined. No proprietary SecurityScorecard weights, algorithm,
dataset, breach probability or UI is copied.

Future Phase 9 may explain saved RM/AP IDs, factors, actions and completeness as
grounded narrative. It must not replace deterministic ranks or treat simulations
as verified remediation. No new AI investigation/ranking, dashboard redesign,
history redesign, scanner, provider or PDF reporting is implemented in Phase 8.
Phase 9 requires explicit approval.
