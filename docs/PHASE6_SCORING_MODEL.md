# Phase 6 — ReconAI native scoring model

## Scope and definitions

Model implementation: `v3-phase6`. Default policy fingerprint:
`v3-phase6:f668576e992b92b0`. Policy: `reconai-native-1`.

- Finding Risk: independent modeled impact of one retained finding, 0–100.
- Asset Risk: bounded aggregation of findings on one canonical hostname/IP, 0–100.
- Overall Target Risk: bounded aggregation of asset scores, rounded to an integer.
  Zero means no observed modeled risk; 100 means the highest modeled risk.
- Security Score: exactly `100 - Overall Target Risk`. This is an inverse display
  of the same observed posture, not an independently measured probability.
- Confidence: separate coverage state and reasons. It is not a probability of
  compromise, a certification or a substitute for the numeric finding confidence.

No LLM supplies scores, weights, criticality or overrides. No exploitation,
compromise inference, breach prediction or proprietary statistical calibration.

## Product inspiration and differences

Public SecurityScorecard documentation describes findings, their severity and
external footprint context as inputs to posture ratings, with transparent issue
explanations and stable scores for stable inputs. These are product concepts only:
[public scoring overview](https://support.securityscorecard.com/hc/en-us/articles/360059301992-How-does-SecurityScorecard-collect-data-and-calculate-security-ratings-),
[public score explanation](https://support.securityscorecard.com/hc/en-us/articles/8366223642651-How-SecurityScorecard-calculates-your-scores),
[data collection and transparency](https://support.securityscorecard.com/hc/en-us/articles/360055956192-How-SecurityScorecard-collects-and-uses-security-data).

ReconAI's weights and formulas below are its own engineering policy. It does not
copy modified z-scores, proprietary issue weights, factor calibration, machine
learning, breach correlation, comparative cohorts or any global statistical data.
Its factors describe independent categories; they are not SecurityScorecard's ten
factors. Larger footprints are handled through bounded contributions, without a
population distribution or a claim to reproduce another vendor's ratings.

## Finding formula

Let B be the stored native severity weight. For a CVE with valid observed CVSS C:

```text
I = 0.75 × B + 0.25 × (10 × C)
```

For non-CVEs or missing CVSS, `I = B`. No CVSS value is invented. Native severities:

| Severity | B |
| --- | ---: |
| Critical | 85 |
| High | 60 |
| Medium | 35 |
| Low | 12 |
| Informational | 0 |

Existing deterministic analyzer rules remain the source of finding severity.
For example: expired/untrusted/weak TLS and missing SPF are medium; missing DMARC
is high; certificate renewal warnings and most header hygiene weaknesses are low;
risky service severities come from existing central service rules. Headers can be
scored if a finding is supplied; Phase 6 adds no new header scanner/rules.
Existing CVE severity logic includes its earlier KEV severity escalation. This is
retained for compatibility and is visible in the stored severity component; the
new fresh-KEV additive term is separately exposed. Neither implies target compromise.

```text
F = clamp((I × E × X + K) × Q × A × M × D × W, 0, 100)
```

| Component | Policy and evidence |
| --- | --- |
| E: exposure | Confirmed open endpoint 1.10; explicitly closed 0.65; missing, filtered, conflicting, unknown/error evidence 0.85. Any confirmed open matching endpoint wins; closed only when every matching observation is closed. |
| X: exploitability | For CVEs, multiply supported vector metrics below. Missing/unsupported complete set: 0.90. Non-CVE: 1.00, using native configuration severity. |
| K: fresh KEV urgency | 15 only for a CVE with `is_kev=true` and retained `kev_status=LISTED`; stale/unknown/inconsistent flags receive no additive bonus. |
| Q: finding confidence | `0.25 + 0.75 × confidence/100`. A heuristic confidence modifier, not probability. |
| A: applicability | APPLICABLE 1; POTENTIALLY_APPLICABLE 0.5; UNKNOWN/unrecognized/legacy unverified 0.4; NOT_APPLICABLE 0. |
| M: match grade | HIGH 1; MEDIUM 0.9; LOW 0.6; UNKNOWN/unrecognized 0.5. |
| D: provider freshness | LIVE/FRESH_CACHE/FRESH 1; STALE_CACHE/STALE 0.7; UNKNOWN/unrecognized 0.8. |
| W: asset importance | LOW 0.85; NORMAL 1; HIGH 1.10; CRITICAL 1.20. |

A/M/D are 1 for non-CVE findings. Confidence applies to the KEV term too: a known
exploited CVE does not validate the product match. New uncertain Phase 5 candidates
remain in intelligence, without becoming strong actionable findings; coverage
reasons expose them. Legacy candidate findings retain reduced impact and their
historical saved scores remain unchanged.

Supported X metrics (CVSS 3/4 subset, not a CVSS calculator): AV N=1, A=.7, L=.45,
P=.2; PR N=1, L=.9, H=.8; UI N=1, R/P=.85, A=.7; AC L=1, H=.8. All four must be
recognized; otherwise X=.9. CVSS v2's different metrics are not invented/converted.
CVSS v4 additional metrics are not incorporated as extra weights. Vulnerability
age is retained evidence, not weighted: age alone does not establish exploitation
or a missing patch, and adding a clock-dependent term would impede replay.

Exposure matches canonical hostname, finding port and retained IPs (including
merged additional endpoints). Phase 4 service observations take precedence over
legacy port observations. No port for a finding means unknown endpoint exposure;
email findings therefore use the documented unknown multiplier, not an invented
TCP endpoint. Open ports do not establish authentication, ownership or compromise.

## Bounded aggregation

For sorted nonnegative scores `s1 ≥ s2 ≥ ...`, define:

```text
T = sum((1-d) × d^(i-2) × si/100, i=2..n)
G = s1 + (100-s1) × t × T
G(empty) = 0
```

Default decay `d=.5`. Asset tail `t=.35`; target tail `t=.20`.

First aggregate findings per canonical asset with the asset tail, then aggregate
asset risks with the target tail. Missing hostname findings attach to the target.
The configured root is included; clean assets have score zero. A single finding
retains its score through both levels. Strongest assets cannot be averaged away.
More risky assets add diminishing impact, bounded by available headroom. Severity
distribution and importance enter through finding scores, not an extra count bonus.

This is ReconAI's footprint normalization: clean footprint expansion changes
neither risk nor the geometric rank of harmful assets; large repeated low-risk
footprints approach a bounded limit. Equal positive risks can raise target risk
modestly as their count grows. No raw sum or arithmetic mean is used. Inventory
size and risky asset count are separately exposed. Findings outside current
asset rows are included rather than silently discarded. Attribution/review state
and active scan permissions are not changed by scoring.

## Explanation and factors

Allocation at each aggregation level is exact: strongest item contributes `s1`;
each remaining item contributes `(100-s1) × t × (1-d) × d^(i-2) × si/100`.
Asset contributions are distributed to their findings in proportion to each
finding's contribution within that asset. Finding, asset and grouped factor
contributions therefore each sum to the same unrounded overall risk.

These are actual terms allocated in the calculation, **not marginal removal
benefits**. Removing the strongest item promotes another item. Counterfactual
risk reduction is calculated separately by removing a finding and rescoring.
Top ten contributors are sorted by allocated points, then stable finding ID.
`other_contribution` and `rounding_adjustment` reconcile the displayed integer.

Factors: Network Exposure; Vulnerability Management; Web / Application Exposure;
TLS / Certificate Security; Email Security; Asset Hygiene (also the fallback for
unknown categories). Each factor has its own independent hierarchical risk and
inverse Security Score, finding count, top contributors and allocated overall
contribution. Independent factor risks must not be summed/averaged to obtain the
overall score. Factor zeros describe observed findings, not certified coverage.

## Completeness and ratings

Observed numeric risk is unchanged by coverage gaps. There is no invented risk
penalty or reward for unavailable checks. Confidence is COMPLETE only when all
required deterministic check states are retained as COMPLETED/PASS/FAIL and no
host, endpoint, technology, TLS, provider or assessment errors/gaps remain.
FAIL can represent a successfully assessed weakness and is not automatically a
coverage failure. NOT_ASSESSED, UNKNOWN and ERROR never imply clean coverage.
AI status is excluded because scores do not depend on AI.

Required check groups: DNS, ports, HTTP, TLS, technology, email, CVE and DKIM.
Uncertain retained CVE applicability, provider failures, unassessed DKIM selectors,
missing assets and assessment errors are explicit reasons. PARTIAL means there
is coverage metadata/service evidence with gaps; UNKNOWN means insufficient
coverage metadata. Failed/cancelled assessment states are included in reasons.
Limited profiles may remain PARTIAL even when their enabled checks succeed; this
is conservative broad posture confidence, not a claim the worker failed.

| Security Score | Complete-assessment rating |
| --- | --- |
| 90–100 | Excellent |
| 80–89 | Good |
| 70–79 | Moderate |
| 60–69 | Elevated Risk |
| 0–59 | High Risk |

Every incomplete/unknown assessment is `Unrated - incomplete assessment`, including
a numeric 100 with no observed findings. Numeric results must be read with their
coverage. Excellent means strongest observed posture within retained bounded
checks, not complete Internet-wide asset discovery or a guarantee of security.

## Configuration and importance

All weights, mappings, rating thresholds, decay and limits live in
`reconai/core/scoring_config.json`; `scoring_config.py` validates finite bounds,
required keys, severity order, neutral defaults, vector metrics and rating bands.
Invalid configuration fails scoring instead of silently replacing policy.
Public scoring functions revalidate nested policy data to prevent mutation from
bypassing validation. There is no model-provider configuration interface.

A trusted operator can configure canonical hostname/IP importance:

```json
"asset_importance": {
  "api.example.com": "HIGH",
  "billing.example.com": "CRITICAL"
}
```

No entry defaults to NORMAL. Names must be canonical lowercase/IDNA or canonical
IP notation. Importance is never inferred from ports or AI. Keys map to Phase 3
canonical asset identities. This is a local, single-organization configuration
mechanism; an analyst editor/criticality workflow is not part of Phase 6.
Changes apply to new calculations, while saved assessments/simulations retain
captured configuration. The policy is captured at calculation/commit time.

## Determinism, monotonicity and versioning

At fixed equivalent context and policy, a retained harmful finding's score is
nonnegative and independent of the finding population. Ordered geometric weights
are fixed, nonnegative and decreasing. Adding a finding cannot lower any sorted
order statistic. G is nondecreasing in each tail item and in s1 because its
slope in s1 is `1-t×T ≥ 0`. Applying G at both levels preserves monotonicity.
Rounding is monotonic. Thus remediation never increases risk or decreases Security
Score; rounding/saturation/duplicates may produce zero measured improvement.
Exact repeated finding IDs are not counted twice; strongest deterministic record
wins. Provider merges sort retained primary evidence deterministically.

Stable canonical keys break score ties. The engine uses sorted contributions and
`math.fsum`; provider, finding, asset and database read ordering cannot affect the
calculation. Calculation timestamps are attached by persistence, not the pure
engine. Scores are bounded and finite by validated inputs and clamps.

Version = implementation label plus first 16 hex characters of SHA-256 over the
canonical complete policy JSON. Any effective policy/importance change changes
the version automatically; JSON key reordering does not. Code formula changes
must bump the implementation label. Cross-version history comparison remains
not comparable rather than displaying a misleading delta.

Persisted provenance includes timestamp, full finding inputs, asset/service/port/
TLS/email/intelligence/coverage context, full policy, independent finding scores,
asset/factor allocations, raw overall calculation, rounding, Security Score,
Risk Score, confidence, rating and version. Migration 6 adds only nullable
`scans.security_score`; old scores/versions/provenance are never rewritten and
legacy Security Scores remain unavailable rather than fabricated inverses.
Summary and finding explanation endpoints use stored calculations. Existing AI
fallback posture uses the saved historical risk when present.

Counterfactual simulations explicitly use the captured policy with current
implementation, or current policy for legacy history. Responses label the
simulation version/basis and separate stored historical risk. They never replace
the authoritative historical assessment. Old executable models are not archived;
exact legacy v1/v2 rescoring is not claimed.

## Worked examples

1. Native critical finding, confidence 100, observed open endpoint, NORMAL:
   `85×1.10=93.5`. One finding/asset: overall risk 94, Security Score 6.
2. High CVE, CVSS 7.5, AV:N/AC:L/PR:N/UI:N, APPLICABLE/HIGH, fresh provider,
   confidence 100, open endpoint: I=63.75; no KEV risk=70.125; fresh KEV adds 15,
   risk=85.125. Security Scores are 30 and 15 after rounding.
3. The same KEV finding with potential applicability, LOW match grade and stale
   provider: `85.125×.5×.6×.7=17.87625`; lower impact is accompanied by explicit
   uncertainty. Newly uncertain candidates are not promoted to strong findings.
4. Scores 80,40,20 on one asset: `80+20×.35×(.5×.4+.25×.2)=81.75`.
   Allocated contributions: 80,1.4,.35. Overall risk 82; Security Score 18.
5. A hundred identical distinct low findings at 13.2 each approach asset risk
   `13.2+86.8×.35×.132=17.21016`, below one critical finding. Adding clean assets
   does not change either result. Adding harmful findings cannot reduce risk.
6. No observed findings and missing provider/DKIM coverage: numeric risk 0,
   Security Score 100, confidence PARTIAL/UNKNOWN, **Unrated**, with reasons.

## API and future path integration

`score_result(result, path_counts=None, *, config=None, path_context=None)` returns
`(risk_integer, structured_breakdown)`. `finding_risk` returns independent risk
and components. `/api/scan/<id>/summary` exposes the stored contract in `scoring`
and keeps existing fields; the overview adds a small saved-score/coverage block.
`/explain/<finding_id>` exposes the stored finding components.

`path_context` is a reserved extension point. Phase 6 does not use paths. Legacy
`path_counts`, `path_count` and `same_band_count` arguments remain accepted but
have no scoring effect; returned `path_context_used=false` makes this explicit.
A future approved phase can validate typed path inputs and introduce a new policy/
engine version. No new graph, paths, centrality, Path Impact, AI analysis, trend,
reporting or dashboard redesign is implemented here.
