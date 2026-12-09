# ReconAI v1.0 UI simplification review

This is a post-v1.0 presentation polish pass. It does not introduce another roadmap phase or new engine functionality.

## What was confusing

The workspace displayed five investigation buttons alongside eleven competing tabs. Attack Surface overlapped with Assets, Services and Vulnerabilities; Attack Graph overlapped with Paths and Explorer; Remediation and Fixes appeared unrelated. AI Investigation and LLM response named the same destination differently. A separate header link made Digital Footprint feel disconnected. Repeated metric strips and expanded technical records obscured the first useful decision. Historical assessments gave missing Security Scores the same oversized treatment as valid scores.

## Navigation and labels

| Primary section | Contextual views |
| --- | --- |
| Overview | Five headline metrics, Top Risk, Top Remediation, Coverage / Assessment Confidence |
| Attack Surface | Digital Footprint, Assets, Services, Vulnerabilities, Findings |
| Attack Paths | Paths, 3D Explorer, 2D Explorer |
| Remediation | Prioritized Fixes, Path Impact |
| AI Analysis | Saved explanation, generation/provider actions, expandable provenance and revisions |

Only the current section's subviews are visible. Overview and AI Analysis have no competing tab strip. History and Reports are secondary utility buttons; Administration and Account remain separate header controls. The redundant Review button and standalone Digital Footprint header link were removed. Existing section keys and legacy deep links remain supported, including `explorer`, `fixes`, `ai`, `history`, `reports` and `changes`. Explorer links retain their dimension; new Path Impact navigation retains the selected saved RM ID. Search suggestions adapt their placement to keep graph toolbar controls reachable after the header simplification.

Digital Footprint now renders inside Attack Surface using the existing inventory API. Search, attribution and analyst review filters, confirmation/exclusion/restoration, evidence, discovery history and relationships remain available. The existing inventory target picker remains reachable under **Other target inventories**, and `/footprint` remains supported.

## Overview and progressive disclosure

The initial Overview shows Security Score, Overall Risk, Assets, Findings and Attack Paths, then the first saved risk contributor, first saved remediation and assessment confidence. The repeated global KPI strip is hidden. Historical missing Security Scores read **Unavailable**, followed by “Historical assessment does not contain a saved scoring snapshot.” They have no `/100` suffix and no invented replacement score.

Risk factors, additional contributors, scoring versions, detailed coverage reasons, raw records, remediation effect details and AI provider/model/version/revision records are expandable. The AI source and interpretation boundary remain explained in the main section; provider provenance and authoritative saved results are available on demand. AI provider and revision disclosures stay open when that section refreshes.

## Preserved behavior and authority

- No backend, database schema, API, scoring, attack-path, remediation ranking, history, AI generation or report logic was changed.
- Saved Finding Risk, Security Score, Overall Risk, AP IDs, RM IDs, Path Impact, Priority and completeness remain authoritative. The presentation does not regenerate or replace them. Existing precision is retained.
- AP selection, ordered path evidence, graph filters, camera controls, playback, node inspection, layouts, fullscreen, 3D/2D switching and saved remediation effects use the existing renderers and handlers.
- Selecting a saved remediation opens Path Impact under Remediation. Selecting an AP returns to Attack Paths. Graph modes remain available in the explorer.
- Global search, evidence inspection, CSV export, assessments, scanning, history comparisons/trends/timeline, PDF reports, administration and account controls remain reachable.
- Existing role and CSRF enforcement remain authoritative. The embedded inventory uses the same session transport and review endpoints; viewers receive no review forms. Late inventory responses cannot replace a different assessment's inventory.
- ReconAI branding, dark palette, typography, node icons and graph design were preserved. The frozen v1.0 release archive was not rebuilt.

## Verification and visual review

Verification results:

| Check | Result |
| --- | --- |
| Full backend suite, run separately | 956 passed |
| Full browser suite | 66 passed |
| Focused UI regressions after the final visual refinements | 3 passed |
| JavaScript syntax (`npm run check`) | Passed across all eight modules |
| Ruff (`--isolated --select E4,E7,E9,F .`) | Passed |
| `git diff --check` | Passed |
| Additional whitespace review of the four UI files against the release archive | Clean |
| Backend/config comparison against the frozen release | All 55 compared files unchanged |
| Frozen release archive SHA-256 | `65a640ddb5f8bb2bd85b43d5d16309416780b194337430fd4bdab1b77160893e` (unchanged) |

The complete browser suite was run with `.venv\Scripts\python.exe -u -m pytest tests/browser -q`. The complete backend command is `.venv\Scripts\python.exe -u -m pytest tests --ignore=tests/browser -q`. JUnit results and the release scope comparison are saved in `test-artifacts/ui-simplification/`.

The initial browser runs exposed and resolved an inventory-card click-handler collision, obsolete navigation test selectors and a search popup overlapping the graph's Fit control. A repeated backend run concurrent with the synthetic graph suite encountered an existing one-second startup health-check timeout. The final complete backend run was executed separately and passed without modifying backend code or its tests. The local release server was restarted for the updated templates, and `/health/ready` returned `ready` with the database check `ok`.

Browser tests now navigate through the actual primary sections and contextual tabs. Additional regressions cover the five-section hierarchy, each subview group, dimension selection/deep links, remediation impact routing, History/Reports access, missing-score treatment, progressive disclosure, mobile overflow and unchanged saved scoring/graph/remediation snapshots after the demo journey. Existing inventory review and role tests exercise the embedded view; the legacy inventory page remains covered.

Local Chromium screenshots of Overview, Attack Surface, Attack Paths, Remediation and AI Analysis were inspected. They use isolated synthetic assessment data, rather than altering the user's assessment records. Baseline screenshots were retained in `test-artifacts/ui-simplification/before`; current captures are in `test-artifacts/ui-simplification/after`. The review checked section clarity, contextual choices, duplicate labels, the reading hierarchy and the Overview → Attack Surface → Attack Paths → Remediation → AI Analysis demo flow.

## Remaining UX limitations

- The primary navigation scrolls horizontally on narrow phones. Desktop remains the most comfortable layout for graph investigation.
- Paths and Path Impact retain dimension controls inside the map. Explorer tabs and camera controls operate the same saved scene; no renderer redesign was attempted.
- Cross-target inventory selection still opens the existing dedicated inventory page. The embedded view follows the selected assessment's root target.
- Long IDs, exact stored numeric precision and detailed raw evidence remain technical by nature. Their inspection is intentionally available to power users.
- Large graphs retain existing layout settling time and hardware-dependent rendering performance. Synthetic browser review is not a usability study or an enterprise-scale performance qualification.
- Missing historical snapshots remain unavailable. This pass does not backfill data or generate AI explanations automatically.

The polish pass stops here; the canonical roadmap and engine contracts are unchanged.
