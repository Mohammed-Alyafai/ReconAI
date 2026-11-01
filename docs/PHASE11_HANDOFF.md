# Phase 11 Handoff — Historical Monitoring and Change Analysis

**Phase:** 11 only, canonical ReconAI roadmap.  
**Status:** COMPLETE — 2026-10-13. Final release gates and review passed.

## Objectives and implementation plan

Reviewed the prior handoffs, saved score/graph/remediation contracts, Phase 1 A06,
existing comparison/CLI, scan history, inventory/events, service/provider coverage,
Phase 10 navigation and tests. Reused SQLite evidence, authenticated read APIs,
existing finding identity, graph snapshots and the investigation context pattern.

Plan: introduce a pure versioned saved-evidence comparator; add read-only repository,
timeline/trends/baseline APIs; connect a secondary History workspace; then verify
resolution, identity, versions, permissions, UI and performance. No schema change
or scheduling infrastructure was needed. See [history model](PHASE11_HISTORY_MODEL.md).

| Objective | Implemented result |
| --- | --- |
| Comparison model | `history-v1`, on-demand; grouped stable identities, raw before/after rows and material differences |
| Assets | Persistent UUIDs, observation snapshots, as-of first/last sightings, captured attribution and separate review events |
| Relationships | Saved relationship IDs and assessment-linked evidence; absence does not imply ownership loss |
| Exposure | Endpoint continuity, explicit closure, service/version/banner changes, conflicts and unknown attempts |
| Technology/configuration | Version continuity, scoped detection coverage, TLS and per-protocol SPF/DMARC/MX/DKIM history |
| Vulnerabilities | CVE/product/endpoint identity, saved applicability/version/KEV/CVSS and fresh provider resolution requirements |
| Findings | Stable IDs, retained risk/severity/confidence/evidence/context; no current analyzer replay |
| Scores | Stored values/versions, null missing values, compatible deltas and saved contributor differences |
| Attack paths | Saved AP IDs, ordered nodes/edges, risk/confidence/MITRE, incomplete/missing/version-aware states |
| Remediation | Saved RM IDs, priority movement, Path Impact, risk reduction and retained path-effect differences |
| Resolution | Positive scoped evidence required; missing/failed checks never become improvement |
| Scan policy | Profile/checks/scope/ports/limits/config/timeouts affect comparison confidence |
| Confidence | COMPLETE/PARTIAL/LIMITED/UNKNOWN with deterministic reasons, separate from assessment confidence |
| Summary | Counts per section/state, important saved changes, score decrease and coverage deterioration notices |
| Timeline | Target-specific paginated newest-first assessment entries and preceding-assessment change counts |
| Trends | Saved points/counts, score chart/table, explicit missing values and coverage/version/policy boundaries |
| Baseline | Latest compatible assessment in the loaded window, limited fallback and explicit historical selection |
| History UI | Overview/Changes/Trends/Compare, filters, retry/empty/loading, before/after context and saved-object links |
| Security | Default-deny classification, authenticated read-only roles, escaped historical data, stale-request fences |

## Authority and compatibility

No comparison calls scanners, providers, scoring, path generation, remediation
simulation or AI. No saved assessment is changed. AI revisions stay within Phase 9.
History frontend renders backend change semantics; chart coordinates and filters
are presentation only. Legacy CLI/API finding fields remain available, using the
same conservative comparator. “Removed assets” legacy keys mean no longer observed;
the CLI labels that meaning explicitly.

## Files changed

- New `reconai/core/history.py`, `reconai/core/history_store.py`.
- `reconai/core/database.py`: legacy comparison adapter delegates to Phase 11.
- `reconai/cli.py`: no-longer-observed label and comparison-confidence output.
- `web/app.py`: history routes and frontend asset-version inclusion.
- `web/access.py`: explicit authenticated read classification for new endpoints.
- New `web/static/js/history.js`; integration in `main.js`/`investigation.js`.
- `web/templates/index.html`, `web/static/css/investigation.css`: secondary History
  navigation, evidence layouts, responsive controls and simple trend visualization.
- `package.json`: syntax check for the new module; no dependency changes.
- New `tests/test_history_phase11.py`, `tests/test_history_api_phase11.py`,
  `tests/browser/test_history_phase11.py`; additional legacy CLI labeling regression
  in `tests/test_cli.py`.
- `docs/RECONAI_ROADMAP.md`, this handoff, `PHASE11_HISTORY_MODEL.md` and
  `PHASE11_PERFORMANCE_REVIEW.json`.

The checkout contains substantial preexisting Phase 0–10 uncommitted work. This
list identifies Phase 11 edits; it does not claim every dirty repository file.

## API changes

- `GET /api/scan/<current>/history?limit=50&offset=0`: timeline, saved trend points,
  default baseline selection, pagination and window metadata. Maximum page size 100.
- `GET /api/scan/<current>/history/compare/<baseline>`: structured versioned comparison.
  400 for unrelated targets/nonpreceding baseline/invalid input; 404 for missing
  assessments; sanitized 500 for internal failures.
- Existing `GET /api/scan/<current>/compare/<baseline>` retains legacy fields and
  adds the structured contract through the shared comparator. Legacy ordering
  semantics remain for existing CLI consumers; the new endpoint enforces chronology.

All new endpoints are authenticated reads for viewer, analyst and admin. No new
mutation, background worker or CSRF exemption.

## Database and migration changes

None. Schema remains 9. Comparison output is derived on demand; no duplicate
comparison history or score cache. Historical inventory reads batch lifecycle and
event queries rather than performing a query for each asset. Existing migration/
backup regressions are part of the backend suite; no Phase 11 upgrade is required.
Verification uses isolated databases. The original local database was not migrated.

## Tests added and verification

Added tests cover target/endpoint/asset/finding identity, duplicate conflicts,
new/persistent/changed/resolved/not-reassessed/unknown states, TLS/email/provider
failures, version changes, captured score contributions, missing capabilities,
partial/truncated graphs, RM priority movement, summaries, immutable snapshots,
historical review/lifecycle, timeline/baseline/trend boundaries, API errors and roles.
Canonical inventory target lookup also unifies IDNA spelling variants in the timeline.
Browser tests cover real History APIs, filters/detail navigation, loading/error/
retry/empty, late responses, XSS, keyboard/responsive behavior and five review cases.

Added **71 backend regression cases** and **11 browser cases**.

Final release gates:

- Full backend: **855 passed**, 41.60 seconds; overall coverage **87.34%** against
  the configured 70% gate. `history.py` and `history_store.py`: **97%** each.
- Full browser: **57 passed**, 157.96 seconds, without retries.
- Affected backend/history/Phase 1/CLI group: **184 passed**, 6.36 seconds.
- Explicit baseline-selection browser regression: **passed**, 4.30 seconds;
  subsequently included in the final full browser suite.
- Ruff configured CI scope (`--isolated --select E4,E7,E9,F reconai web`) plus new
  Phase 11 test files: **PASS**.
- `npm run check`: **PASS**, seven JavaScript modules.
- `git diff --check`: **PASS**; preexisting CRLF conversion notices only.
- No schema changes: Phase 11 upgrade-specific gate **not applicable**. Existing
  migration/backup regression cases passed in the full backend suite.
- Original source SQLite SHA-256 remains
  `18aad1b1c490bb45a9999b0c277b18ff9c3321399f6b1e8f147919f41aa90478`.


No automatic retries hide failures. Local socket/process permissions are used for
the Windows HTTP/Chromium and asyncio fixtures. All provider/scan inputs are offline
fixtures; no public target scan or real LLM request was performed.

## Manual review and screenshots

Reviewed Chromium screenshots from scripted interactions and direct image
inspection. Representative inputs were constructed using the same pure backend
comparator: improved posture, worsened posture, partial reassessment, different
score versions and historical missing graph/remediation capability. A separate
browser case exercises real saved fixture history/repository/API/detail navigation.
These are synthetic UI acceptance examples, not claims about production findings.

Captures under `test-artifacts/phase11/`: each of `improved`, `worsened`, `partial`,
`versions`, `legacy` has `-overview.png`, `-compare.png`, `-changes.png`, `-trends.png`.
Also `responsive-1024.png` and `responsive-640.png`. The capture scrolls the reading
pane to the relevant evidence/chart rather than showing only the top header.

Review corrected excessive expanded limitation text, unlabelled trend points and
overly positive delta styling for coverage-limited movement. Explicit CLOSED and
fresh NOT_APPLICABLE resolve their specific records; UNKNOWN and missing/provider
data remain uncertain. Different score versions show no delta/connected trend.
Keyboard controls, focus/Escape and narrow layouts were exercised; no WCAG/device
matrix certification is claimed.

## On-demand performance

An isolated offline SQLite observation used 5, 20 and 50 assessments, each with
25 synthetic names plus the root. Results are in `test-artifacts/phase11/performance.json`.
Timeline history is paginated and comparison results are not persisted. Single-run
warm-process timings are observations, not enterprise capacity guarantees.

| Assessments | Observed assets per assessment | Timeline ms | Pair comparison ms | Timeline bytes | Comparison bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 5 | 26 | 52.12 | 20.54 | 15,035 | 87,073 |
| 20 | 26 | 258.56 | 23.95 | 60,359 | 87,129 |
| 50 | 26 | 1002.60 | 39.88 | 151,019 | 87,129 |

Measured against the final implementation. These are warm-process observations
from one synthetic dataset, not load/concurrency acceptance. See the retained
[machine-readable evidence](PHASE11_PERFORMANCE_REVIEW.json).

## Known limitations

- Missing original evidence/versions cannot be recovered. Unsupported legacy
  findings remain uncertain; no fuzzy identity or product/route merge is invented.
- Score deltas describe saved observed movement, not verified improvement or
  causal proof. Coverage limitations remain explicit; trend continuity is stricter.
- AP REMOVED describes the retained modeled route set, not exhaustive real-world
  reachability. NO_LONGER_NEEDED does not apply a fix.
- Baseline compatibility search operates on the loaded history window; older
  pages remain selectable. Offset pagination can shift after backdated imports.
- Before/after records are not individually paginated. Large evidence sets can
  require scrolling and consume memory; no enterprise-scale acceptance is claimed.
- Recorded review cutoffs cannot represent unrecorded decisions or decisions made
  after both selected assessments. Existing timestamp ordering is retained.
- No new AI explanation, live provider acceptance, continuous event stream,
  scheduler, PDF report or Phase 12 functionality.
- As recorded in Phase 10, an optional whole-workspace Ruff run has preexisting
  unused-import/variable findings in lab/sample/evaluation files outside configured
  CI scope. Those unrelated files were not changed in Phase 11.

## Cross-phase dependency fixes

- **CROSS-PHASE DEPENDENCY FIX:** existing comparison API/CLI now use Phase 11
  affirmative resolution rules, retaining compatible keys and clearer asset labels.
- **CROSS-PHASE DEPENDENCY FIX:** shell asset version and JS syntax checks include
  `history.js`; Phase 10 navigation/context patterns remain the integration surface.

## Remaining work and recommended next phase

No Phase 11 implementation work remains against the documented completion gate.
Final regression/static checks, representative screenshot review and roadmap update
are complete. Normal application activation uses the existing backup/startup/restart
procedure; this phase has no deployment or source database migration action.

Recommended next phase after separate authorization: Phase 12 — Reporting.

**STOP after Phase 11. Do not start Phase 12.**
