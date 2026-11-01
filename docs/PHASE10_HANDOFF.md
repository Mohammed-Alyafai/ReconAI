# Phase 10 Handoff — Dashboard and Visualization

**Phase:** 10 only, canonical roadmap.  
**Status:** COMPLETE — 2026-10-13.

## Objectives completed and design

Reused the existing renderers, session transport, assessment/job workflow and
evidence records. Added a posture-first reading workspace with five primary groups
and connected investigation details. The design is a restrained neutral security
workspace with the existing ReconAI brand. See [dashboard design](PHASE10_DASHBOARD_DESIGN.md)
for public research sources, original decisions, contracts and the demo workflow.

| Area | Implemented result |
| --- | --- |
| Overview | Saved Security Score, Overall Risk, rating/confidence/version, factors, contributors, Asset Risk, next fix and coverage |
| Digital Footprint | Root inventory, independent attribution/review filters, source evidence/lifecycle and unchanged review actions |
| Assets | Typed identities, persistent membership metadata, shared context and retained historical observations |
| Services | Multiple endpoints, explicit open/closed/unknown/error/unassessed states, technology/HTTP/TLS and email/DKIM coverage |
| Vulnerabilities | Saved applicability, match, CVSS, KEV, normalized identity, freshness/provider/query states and evidence |
| Attack Paths | AP IDs, entry, saved risk/confidence, terminal finding, MITRE, ordered saved nodes/edges and coverage |
| 3D Attack Surface | Saved typed graph, entity icons, selection, edge context, camera/search/filter controls |
| 3D Attack Path | Exact ID membership, route highlighting, context dimming, fit and existing playback/navigation |
| 3D Remediation Impact | Saved RM effects, distinct BROKEN/WEAKENED/UNAFFECTED and shared-effect labels |
| 2D | Same data/selections/effects with bounded fit, dense analytical fallback and WebGL failure message |
| Fixes | Saved priority/order, separate Finding Risk/Path Impact/Priority, actions and modeled before/after values |
| AI Investigation | Saved source/provider/model/boundary/revision/time/status, explanations, exact deterministic projection and revision browsing |
| Search/filtering | Typed saved-object search; scoped record, graph and inventory filters with clear/reset actions |
| Cross-navigation/context | Asset/service/CVE/finding/path/fix detail, exact-ID links and explicit graph focus |
| Coverage/states | Saved gaps, visible loading, independent read errors/retry, honest empty and historical-missing messages |
| Security | Escaped evidence/AI, existing backend role/CSRF enforcement, no automatic AI generation on assessment open |
| Accessibility/responsiveness | Semantic controls, keyboard tabs/focus/Escape, text statuses, graph alternatives, desktop/laptop/stacked narrow layouts |

The existing explicit comparison of saved assessments remains a secondary utility.
No monitoring, trending, scheduling or other Phase 11 implementation was added.

## Architecture and authority

`investigation.js` separates saved projections and investigation rendering from
camera/renderer wiring in `main.js`. Saved Phase 6–9 outputs remain authoritative.
The client formats, searches, sorts for display, filters, navigates and highlights;
it does not score, classify applicability, calculate Path Impact/priority, generate
paths/MITRE or ground AI. Missing history is not regenerated.

The saved typed graph replaces the collapsed host visualization in the new
explorer. The existing graph API compatibility envelope is preserved. Context
joins use saved IDs and evidence references. Assessment switches clear stale
content and reject late responses. AI revision requests have their own sequence
and assessment fence.

Geometries/textures and node groups are reused; filters change visibility, not
topology. Simulation is bounded; hidden/idle views rest, with explicit interaction
wake-up. Search avoids serialization of live renderer objects.

## Files changed

- `web/templates/index.html`, `web/templates/footprint.html`.
- `web/static/js/main.js`, new `web/static/js/investigation.js`,
  `web/static/js/node-icons.js`, `web/static/js/footprint.js`.
- New `web/static/css/investigation.css`, `web/static/css/governance.css`.
- `web/app.py`: include new frontend files in shell asset-version calculation.
- `package.json`: syntax-check the new investigation module; no dependency added.
- New `tests/test_ui_phase10.py`, `tests/browser/test_investigation_phase10.py`,
  `tests/browser/test_graph_performance_phase10.py`.
- Existing browser tests in `test_dashboard.py`, `test_attack_graph_phase7.py`,
  `test_remediation_phase8.py`, `test_identity.py`: preserve behavioral assertions
  through the new navigation and explicit generation flow.
- `docs/RECONAI_ROADMAP.md`, this handoff, the dashboard design document and
  `docs/PHASE10_PERFORMANCE_REVIEW.json`.

## API, database and migration

No endpoint or response schema was added. Existing assessment, graph, summary,
remediation, inventory, revision and explicit comparison reads are reused. Existing
mutation endpoints and server authorization/CSRF remain unchanged.

No database schema/migration change. Schema remains 9. No assessment snapshot,
score or source database was rewritten by verification. Upgrade-specific work is
not required for this frontend phase; existing migration/backup regressions remain
part of backend verification.

## Tests and verification

New tests cover exact saved values/IDs/order, filtered finding-ID CSV consistency, Unrated versus high numeric score,
factors, no automatic generation, typed projection, shared remediation effects,
scene reuse, visibility filtering, selection, search/back navigation, exposure/CVE
states, malicious evidence/AI, local/cloud provenance and revisions, missing
history/errors/loading, keyboard/responsive behavior and footprint filters.
Regressions also protect missing historical AI provider/model metadata,
immediate inventory-error rendering and saved revisions against late poll failures.

Final gates passed:

- Full backend: **784 passed**, 23.93 seconds.
- Full browser: **46 passed**, 140.61 seconds, without retries.
- Affected frontend-projection/API/access/migration backend group: **66 passed**, 9.86 seconds.
- Ruff CI scope (`--isolated --select E4,E7,E9,F reconai web`): **PASS**.
- `npm run check`: **PASS**, six JavaScript modules.
- `git diff --check`: **PASS**; existing CRLF conversion notices only.
- No schema changes: upgrade-specific gate **not applicable**; existing migration
  regressions passed in the backend suites.
- Source SQLite SHA-256 unchanged:
  `18aad1b1c490bb45a9999b0c277b18ff9c3321399f6b1e8f147919f41aa90478`.

Tests use isolated databases
and fake providers; no live scans or model requests are required. Browser gates run
with local socket/process permission because the restricted Windows runner cannot
start the local HTTP/Chromium fixture reliably. No automatic retries mask failures.

## Visual UI review and screenshots

An isolated loopback server used complete, partial and empty synthetic assessment
fixtures, with an intentionally offline AI provider. The complete-state fixture
explicitly supplies presentation metadata and is not a scanner accuracy claim.
The source database was not used for fixture writes.

Review used scripted local browser interactions plus direct visual inspection of
the resulting captures. The in-app browser tool could not initialize (`failed to
write kernel assets`), so it was not used as evidence of a successful live review.

Material issues found and corrected: assessment drawer covered by reading pane;
compressed path-list scroll area; unrelated icons not dimmed; excessive 2D route
zoom/off-screen framing; crowded path controls; incomplete posture styled too
positively; expensive renderer-object search serialization; unnecessary settled
rendering and filter topology updates.

Captures under `test-artifacts/phase10/` include `manual-overview.png`,
`manual-footprint.png`, `manual-assets.png`, `manual-services.png`,
`manual-vulnerabilities.png`, `manual-3d-surface.png`, `manual-3d-path.png`,
`manual-3d-impact.png`, `manual-2d.png`, `manual-fixes.png`, `manual-ai.png`,
`manual-tablet.png`, `manual-complete.png` and `manual-empty.png`.

## 3D performance review

Small/medium/large synthetic tests record retained nodes/edges, initial-view time,
frame observations, selection response, settling, scene reuse and filtering.
Machine-readable records: `test-artifacts/phase10/performance-small.json`,
`performance-medium.json`, `performance-large.json`.

All reviewed sizes settle; path selection retains scene node objects and does not
resubmit topology. Visibility filters also avoid topology submission. Measurements
use Chromium SwiftShader at 1440×1000 and are observations, not capacity promises.

| Size | Nodes / edges | Initial view ms | Selection ms | Filter action ms* | Mean / max page-frame interval ms** |
| --- | --- | ---: | ---: | ---: | ---: |
| Small | 15 / 19 | 575.46 | 43.50 | 446.46 | 35.81 / 66.70 |
| Medium | 315 / 319 | 1190.40 | 154.40 | 445.53 | 124.33 / 166.80 |
| Large | 1215 / 1219 | 3391.15 | 286.00 | 480.52 | 76.36 / 533.40 |

*Includes a fixed 300ms observation and browser control interaction.
**Page RAF samples may include renderer rest; they are not sustained interactive
graph FPS. Large full scenes showed visible interaction stutter, including a
533.4ms maximum sampled frame interval in this run. Resting/filtered views were
responsive. All three tests confirmed settled positions, no selection scene
replacement and no selection/filter topology resubmission. These observations do
not establish enterprise-scale capacity.

See [machine-readable review](PHASE10_PERFORMANCE_REVIEW.json).


## Known limitations

- Large full software-rendered scenes still stutter during interaction. Filtering
  and 2D remain practical alternatives; hardware GPU/enterprise-scale capacity is
  not certified.
- No screen-reader/device matrix or WCAG certification; reviewed controls provide
  semantic labels, keyboard focus/navigation and non-graph alternatives.
- Existing inventory APIs are not paginated. Large data and context can require
  scrolling; missing original evidence cannot be recovered by presentation.
- No live Ollama/DeepSeek inference quality/performance acceptance was performed.
- The configured Ruff CI scope passes. An additional whole-workspace Ruff run
  reports four existing unused-variable/import issues in `lab/scenarios.py`,
  `scripts/make_sample_scan.py` and `tests/test_evaluation_lab.py`; these
  unrelated files were not changed in Phase 10.
- The review server and artifacts use synthetic evidence, not production findings.

## Cross-phase dependency fixes

- **CROSS-PHASE DEPENDENCY FIX:** frontend opening an assessment now reads saved AI
  state without automatically generating/transmitting context; explicit actions
  preserve the Phase 9 trust boundary and revision semantics.
- **CROSS-PHASE DEPENDENCY FIX:** shell asset-version calculation includes the new
  JS/CSS files, reducing stale-shell problems without a deployment redesign.
- **CROSS-PHASE DEPENDENCY FIX:** earlier browser workflows target the equivalent
  new controls and maintain saved authority, roles, CSRF and evidence assertions.

## Remaining work and next phase

No Phase 10 implementation work remains against the completion gate. Final
test/static gates and screenshot review passed. Normal application activation
remains the documented backup/restart procedure; the source database was not
migrated by this work. Open the HTTP application, not the raw Jinja template file. Phase 11 requires separate explicit approval.
**STOP after Phase 10.**
