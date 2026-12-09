# Phase 11 — Historical Monitoring and Change Analysis

## Scope and authority

Phase 11 is assessment-based historical monitoring. It compares retained evidence
and saved Phase 6–8 outputs on demand. It does not schedule scans, run providers,
invoke AI, replay scoring, generate paths or simulate remediation. Prior assessment
rows are never written by a history read. AI attachment revisions remain separate.

`reconai/core/history.py` owns pure comparison semantics. `history_store.py` reads
assessment and inventory history. The Flask routes authorize reads using the existing
default-deny role policy. `web/static/js/history.js` presents backend results inside
the Phase 10 workspace. The browser filters records, navigates and lays out charts;
it does not classify changes or determine comparable scores.

## Contract and versioning

The contract version is `history-v1`. The response also versions assets,
relationships, exposure, technologies, configuration, vulnerabilities, findings,
scores, attack paths and remediations. Each currently uses `history-v1`; a semantic
change requires an applicable version bump. Comparison results are not persisted.
No new schema, migration, dependency, background service or cache is required.

```json
{
  "version": "history-v1",
  "versions": {"assets": "history-v1", "scores": "history-v1"},
  "baseline": {"id": 1, "assessment_uid": "saved", "domain": "example.test"},
  "current": {"id": 2, "assessment_uid": "saved", "domain": "example.test"},
  "comparability": {"state": "PARTIAL", "reasons": ["Current coverage incomplete"]},
  "policy_differences": [],
  "summary": {"exposure": {"RESOLVED": 1, "NOT_REASSESSED": 2}},
  "exposure": {"version": "history-v1", "available": true, "counts": {}, "records": []}
}
```

This abbreviated example illustrates the shape; production output contains every
comparison section. Each record retains `identity`, `state`, `reason`,
`changed_fields`, `differences` and arrays of full baseline/current rows. Duplicate
observations are grouped rather than overwritten. Unavailable capabilities have
`available=false`, `state=NOT_AVAILABLE`, a reason and no fabricated records.

## Identity

| Object | Continuity identity |
| --- | --- |
| Target | Phase 3 canonical DNS/IP value; DNS case/trailing-dot normalization |
| Asset | Persistent Phase 3 asset UUID; canonical name/IP fallback for legacy assessment rows |
| Relationship | Saved Phase 3 relationship ID |
| Service/port | Hostname, IP, port and protocol; preserve individual observation UUIDs as evidence |
| Technology | Endpoint plus case-folded technology name; version is a compared field |
| TLS | Host/IP/port/protocol; certificate renewal can preserve endpoint continuity |
| Email | Domain plus protocol: SPF, DMARC, MX or DKIM |
| CVE | CVE ID, endpoint and normalized product/technology; version is a compared field |
| Finding | Saved finding ID; existing legacy category/title/host/port/CVE identity algorithm if absent |
| Attack path | Saved AP ID |
| Remediation | Saved RM ID |

Sighting UUIDs and assessment asset observation UUIDs are not assumed stable
across assessments. A display title alone or array position never establishes
continuity. Ambiguous legacy endpoint context is handled conservatively.

## States

| State | Meaning |
| --- | --- |
| NEW | Present only in the current retained evidence; not proof of first existence |
| PERSISTENT | Same stable identity and material saved values |
| CHANGED | Same identity with material saved differences |
| RESOLVED | Supported affirmative reassessment establishes the specific prior issue's resolution |
| NOT_REASSESSED | No adequate current evidence for the relevant object/check |
| UNKNOWN | A retained current attempt or semantic mismatch cannot establish the result |
| REMOVED | A previous modeled AP is no longer retained with adequate compatible reassessment |
| NO_LONGER_NEEDED | A missing saved RM has affirmatively resolved supporting findings and adequate graph coverage |
| CHANGED_PRIORITY | Same RM, comparable semantics and changed saved rank |
| NOT_AVAILABLE | A historical capability/snapshot was not retained |

No lifecycle state retires an asset, deletes a finding or applies remediation.
`REMOVED` describes a modeled route, not a verified broken real-world attack chain.

## Coverage-aware resolution

Missing rows alone never produce `RESOLVED`, `REMOVED` or `NO_LONGER_NEEDED`.

| Evidence | Rule |
| --- | --- |
| Open endpoint | Resolve only when all matching current endpoint observations explicitly say CLOSED without errors |
| Conflicting open/closed endpoints | Retain CHANGED; uncertainty/errors produce UNKNOWN |
| Missing or timed-out port | NOT_REASSESSED or UNKNOWN, never inferred closure |
| TLS issue | Current matching endpoint must explicitly PASS, certificate VALID, with no retained problems |
| DMARC absence | Successful EXISTS plus a retained DMARC record resolves absence; policy strength remains a separate concern |
| Other SPF/DMARC/MX findings | Successful relevant queries and affirmative clean protocol configuration; generic issues require all relevant evidence |
| DNS timeout/error | UNKNOWN; missing DNS metadata cannot prove improvement |
| CVE | Same CVE/product/endpoint explicitly NOT_APPLICABLE with SUCCESS/CACHE_HIT and LIVE/FRESH_CACHE/FRESH evidence |
| Missing CVE/provider results | NOT_REASSESSED; retained failed/unknown/stale candidate results are UNKNOWN |
| Missing technology | Resolve “no longer detected” only with successful host technology coverage and an explicit successful endpoint technology check |
| Other missing findings | NOT_REASSESSED when no supported affirmative category-specific rule exists |

A successful scoped check may resolve its specific prior issue even if unrelated
checks made the assessment partial. This does not certify the whole host or target.
Rules never rerun the analyzer against historical evidence. Legacy email protocol
labels can identify the relevant check when protocol keys were absent; identity
still uses the full stable finding ID contract.

## Asset and relationship history

Inventory observations are selected by assessment ID. First/last sightings are
read from retained observations up to that assessment's chronological position.
Saved graph attribution is preferred where present. Historical confidence events
provide recorded fallback values. Neither value is recalculated by attribution rules.

Review decisions are replayed from retained REVIEW events up to the assessment's
finish/start cutoff. Today's mutable membership review state is not borrowed for
an older assessment. Review events preserve actor, reason, timestamp and before/
after state. They do not grant ownership, scan authorization or change old risk.
Timeline asset counts describe observed inventory assets, including the explicit
root, with retained assessment rows as a legacy fallback; they can differ from
the Phase 10 header's raw assessment asset-row count.

Relationships are those with evidence attached to the selected assessment.
DNS/CNAME/IP association differences are observation changes, not ownership
changes. Missing assets/relationships remain NOT_REASSESSED with before evidence;
there is no automatic removal or retirement. A review decision after both selected
assessments belongs to inventory's event history, not either assessment snapshot.

## Exposure, technology and configuration history

Services compare state, service identity, version, banner, confidence and saved
exposure class. Multiple IPs and ports stay distinct. Closed and unknown outcomes
take precedence over any legacy open-only list when structured services exist.

Technology identity excludes version, allowing Apache 2.4.57 → 2.4.58 to be CHANGED.
TLS comparison retains certificate/check state, expiry, hostname validity, chain
validity and problems. Email comparison retains each protocol's state and saved
configuration, including DKIM selectors. Missing DKIM selectors and “not observed”
do not become a successful negative check.

The finding evidence comparison projection excludes sighting timestamps and
assessment/observation/provider-record bookkeeping IDs. It preserves substantive
evidence fields; raw before/after rows remain available. Noisy new sighting IDs do
not alone turn a persistent finding into CHANGED. Textual technology evidence is
compared as text rather than discarded when it is not JSON.

## Vulnerability and finding history

Structured Phase 5 candidate applicability, observed/normalized version,
match confidence, CVSS/version and KEV status remain saved facts. Missing provider
results cannot resolve a vulnerability, even if another scanner succeeded.

Findings compare saved severity, confidence, substantive evidence, asset/service
context and captured Phase 6 Finding Risk. The repository joins Finding Risk from
the saved breakdown by finding ID. No current scoring rule is consulted.

## Score comparability and explanation

The stored risk engine version must be present and match, and saved provenance
versions must match. Legacy Overall Risk can remain available while Security Score
is absent. A retained Security Score column is still shown when its breakdown is
missing; no contributor/rating is reconstructed. Missing values remain null, not zero. Different versions show both
saved values and `NOT DIRECTLY COMPARABLE`, with null numeric deltas.

When versions match and both values exist, the backend subtracts saved values.
These are **observed snapshot movements**, not coverage-adjusted improvement or
causal attribution. Policy differences or incomplete score confidence set
`coverage_limited=true`; the UI explicitly warns against interpreting movement
as verified improvement and uses an uncertainty treatment for deltas.

Saved contributor allocations are compared by finding ID, including contribution
and risk changes. The interface exposes the retained values and material
differences; it does not attribute all score movement to a guessed single cause,
add up contributors under a new model or ask AI to explain it authoritatively.

## Attack paths and remediation

Only saved AP/RM collections are used. Missing snapshots and a
CURRENT_MODEL_SIMULATION are NOT_AVAILABLE. Matching engine/graph/MITRE versions
are required for AP semantic comparison. RM engine, priority, Path Impact, rules
and scoring versions must match. Different or missing versions produce UNKNOWN
records and explicit limited comparability.

APs compare saved risk, confidence, terminal/supporting findings, MITRE mappings
and ordered node/edge IDs. Changed AP IDs are distinct routes; their retained
before/after node/edge lists explain the difference without rebuilding history.
An absent AP can be REMOVED only under a complete, non-truncated, non-depth-limited
current graph with no uncertain-CVE omissions, matching policy/versions, and
affirmatively resolved supporting findings or a successful explicit scoped
endpoint reassessment. This is absence from the retained modeled route set.

Missing RMs require affirmatively resolved supporting findings and comparable
complete graph coverage before NO_LONGER_NEEDED. Priority movement exposes saved
rank, Priority, Path Impact, path effects and risk reduction. Reasons list rank
movement and added/missing saved path-effect IDs; they describe deterministic
differences, not AI-generated causal claims or deployed changes.

## Policy and comparison confidence

Compare saved profile, enabled checks, options/ports/host limits, scope,
configuration and scanner options/timeouts. Missing policy is unknown. Material
differences limit comparability and cannot substitute for object-specific evidence.

Overall comparison confidence is separate from either assessment's confidence:

- UNKNOWN: both saved scan policies absent.
- LIMITED: policy missing/different or score versions not comparable.
- PARTIAL: otherwise incomplete assessment/provider/graph coverage, missing
  capabilities, semantic differences or UNKNOWN/NOT_REASSESSED objects.
- COMPLETE: no such limitations in the retained comparison.

Reasons are supplied by the backend and are expandable in every History view.
COMPLETE means complete under these retained comparison rules, not exhaustive
Internet discovery or proof of security.

## Summary and important changes

Summary counts come from backend record states. Important changes are deterministically
ordered, placing saved KEV/critical/high findings, management exposure and paths
with saved risk ≥70 first. Management endpoints include saved MANAGEMENT classes
and ports 22/3389/5900/2375/6379. Comparable Security Score decreases of at least
10 and confidence deterioration from COMPLETE also qualify. This rule selects
review items; it is not another risk score. At most 20 review items are returned;
`major_change_count` retains the full important count.

## Timeline, baseline and trends

`GET /api/scan/<id>/history?limit=50&offset=0` returns target-specific assessments
no later than current, newest first by `started_at`, then integer ID. Page size
is clamped to 1–100. `next_offset` supports older history. Each entry includes
saved scores/version/coverage, status, time, counts and important-change count
against the immediately preceding retained assessment. The first available
assessment has no invented change count.

Default baseline is the most recent target assessment in the loaded window with
matching score versions and policy; partial coverage is still disclosed. If none
qualifies, use the most recent relevant assessment with limited comparability.
Users can load older pages and choose another baseline. The comparison endpoint
rejects unrelated targets and baselines that do not precede current.

Trend points retain saved Overall Risk/Security Score, asset/open-service/strong-CVE/
path/high-risk-path/remediation counts. Missing later-phase capabilities are null.
Strong CVEs require saved APPLICABLE, HIGH/MEDIUM match and successful fresh
provider evidence. High-risk paths use a documented display threshold of 70.

The backend permits a score segment only when adjacent points have matching score
versions/policy, complete score confidence and present Security Scores. Other
points remain separate, including page boundaries. No missing value is interpolated.
The UI draws a simple Security Score assessment-sequence chart and a labeled table
for all metrics, dates, coverage, versions and boundaries. Equal point spacing
represents assessment sequence, not elapsed time.

## UI, access and security

The secondary History tab exposes Overview, Changes, Trends and Compare. Baseline
and current timestamps/IDs remain explicit. Filters cover section, state and text;
details show before/after evidence and material differences. Investigation links
open the appropriate saved assessment and its finding, CVE, service, AP, RM or asset.
Raw historical configuration/relationship evidence remains available even when a
Phase 10 object-specific drill-down is unavailable.

History reads are allowed to authenticated viewer/analyst/admin roles. No mutation
endpoint or CSRF bypass is added. Evidence and labels are escaped; fixed chart
markup uses only presentation coordinates. Requests are fenced by assessment
selection sequence and local request epoch so late reads cannot replace another
comparison. Loading, errors/retry and single-assessment empty states are explicit.

## Examples

- OPEN 3389 → explicit CLOSED: RESOLVED exposure.
- OPEN 3389 → timeout: UNKNOWN; missing endpoint: NOT_REASSESSED.
- Same product/CVE endpoint upgraded → explicit fresh NOT_APPLICABLE: RESOLVED.
- NVD failed and previous CVE absent: NOT_REASSESSED.
- Security Score 61 → 74, matching versions: observed delta +13, with coverage
  limitations disclosed independently.
- Different score fingerprints: show 61 and 74, no delta and no connected trend.
- Previous AP absent in a truncated graph: NOT_REASSESSED.
- Same RM #5 → #1: CHANGED_PRIORITY with saved metric/path-effect differences.

## Public inspiration and intentional exclusions

Public [SecurityScorecard History documentation](https://support.securityscorecard.com/hc/en-us/articles/360055958812-History-tab-and-event-log)
informed transparent score history, issue changes and investigation links.
[Issue lifecycle documentation](https://support.securityscorecard.com/hc/en-us/articles/9880120251547-Learn-about-decayed-issue-findings)
provided context for distinguishing lifecycle semantics. These are design
interpretations, not copied layouts or algorithms.

ReconAI intentionally does not copy vendor decay/removal rules, grade algorithms,
industry benchmarks, global scanning or proprietary event feeds. There is no
automatic scheduling, continuous event-stream platform, new AI engine, scanner,
provider, scoring/path model, deployment overhaul or Phase 12 PDF reporting.

## Limitations

- Conservative unsupported finding categories remain NOT_REASSESSED even where a
  human could infer improvement. Unknown historical evidence cannot be recovered.
- A different legacy name/product or missing IP can prevent continuity; no fuzzy
  ownership, product-alias or route-similarity merge is attempted.
- Historical review uses recorded events and assessment cutoffs; it cannot know
  an unrecorded decision or distinguish events within the same stored second.
  Existing canonical timestamp ordering is retained.
- Timeline pagination is offset-based over immutable assessment evidence. New
  imports/backdated records can shift page positions; refresh reloads the window.
- Comparisons retain full before/after rows and are not record-paginated. Very large
  snapshots can be expensive; documented local measurements are not capacity promises.
- No real provider/scanner acceptance, external organization deployment, hardware
  matrix, assistive-technology certification or continuous-monitoring claim.
