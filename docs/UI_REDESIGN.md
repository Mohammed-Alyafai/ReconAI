# ReconAI analyst workspace redesign

Implemented October 17, 2026. This document describes the frontend changes and their evidence boundaries. For the broader system architecture, see [OVERVIEW.md](../OVERVIEW.md).

## Navigation

- [Experience changes](#experience-changes)
- [Design system](#design-system)
- [Implementation map](#implementation-map)
- [Data and interaction contracts](#data-and-interaction-contracts)
- [Validation](#validation)
- [Known limits and next decisions](#known-limits-and-next-decisions)

## Experience changes

### Workspace and overview

The desktop workspace uses a persistent left navigation rail and an assessment header. Five primary sections retain their existing names, URLs, and contextual tabs. History and Reports remain directly accessible. On narrow screens, navigation becomes a horizontally scrollable strip.

The overview makes the saved Security Score visually prominent while keeping Overall Risk, assets, findings, and retained attack paths distinct. Rating and assessment confidence remain visible. A severity distribution links to an exact severity filter in Findings. The filtered CSV follows both severity and text filters.

Top risk and top remediation occupy parallel action cards. Remediation metrics are arranged horizontally, and compact summaries format long decimal values for readability. Exact saved numbers remain available in detailed metrics; rounded values also expose their original value in a title attribute.

### Attack surface and evidence

Assets use a table with a sticky header, search, type filter, saved order or alphabetical order, and a matched-record count. Columns show identity, assessment attribution, observed IPs, service/technology observations, saved Asset Risk, paths associated with that asset, and persistent last-seen/review information where recorded. Array and legacy serialized IP formats are both supported.

Selecting an identity opens the existing evidence panel. It retains relationships, saved facts, source evidence, contextual navigation, and explorer focus. Missing graph snapshots still expose retained assessment observations.

Services and vulnerabilities use compact observation rows with expandable full evidence. Service state, exposure classification, CVSS, CVE severity, applicability, KEV state, and saved path relevance remain independent facts. CVE-to-path links require matching saved record evidence; matching a CVE identifier alone does not create an asset association.

Finding severity uses a word label, a symbol, and a restrained color treatment. Unknown severity remains explicit. Search, evidence inspection, and CSV export continue to use saved findings.

### Paths and remediation

The graph and evidence column have separate, stable layouts. Essential mode and entity-type controls remain visible. Additional evidence-search, path-membership, and severity filters sit in a disclosure. The stage shows how many saved nodes remain visible and a clear message when filters match none.

Selected nodes and their immediate context remain visible under filtering. Path and remediation modes preserve their existing contextual membership rules. Filtering changes renderer visibility without rebuilding the scene or altering saved graph records. Evidence-search text is indexed once per loaded snapshot.

Selected paths show an ordered route with saved entity types and evidence links. Every step comes from saved node IDs. No compromise, lateral movement, or business impact is inferred from layout.

Remediation cards show saved priority rank, Finding Risk, Path Impact, and Priority Score separately. A visible impact band shows retained paths modeled as broken/weakened and the saved modeled Security Score before/after. Detailed effects and uncertainty remain inspectable.

### AI, history, and reporting

The existing nine-section analyst report keeps its structured evidence workflow and now shares the workspace typography, surfaces, and interaction styles. Provider health, saved provenance, explicit generation, fallback labeling, and revision selection remain separate.

History uses paired baseline/current cards, a dedicated saved-score movement panel, consistent change cards, and readable comparison tables. Existing coverage limitations and unknown/not-reassessed distinctions remain intact.

Reports add explicit Executive briefing and Technical assessment choices, synchronized with the existing report-type select. The download action names the selected audience. Classification, saved AI revision selection, and historical baseline controls retain their existing backend behavior.

### Scans and supporting pages

The scan dialog has a larger reading area, clearer fields, keyboard focus containment, Escape dismissal, and focus restoration to New scan.

Per-target progress displays the worker's reported percentage and observed stage messages. Recognized stages are discovery/DNS, service/TLS checks, vulnerability matching, email security, and findings/analysis. Previously observed stages remain listed without claiming that unreported checks completed. Time since queueing uses saved job timestamps. The overall bar describes completed targets, not an invented elapsed-time estimate.

Authentication, account, administration, and standalone footprint pages share the same typography, accent, form treatment, and table styling.

## Design system

| Element | Standard |
| --- | --- |
| Typography | Local Segoe UI Variable / Segoe UI for interface text; Cascadia Code / Consolas for compact identifiers |
| Canvas | `#0c111b` |
| Surface | `#121b28`; raised surface `#182332` |
| Main text | `#edf2f8` |
| Secondary text | `#adbbce` |
| Border | `#2b394c` |
| Action accent | `#72d8be`, with dark text for filled primary actions |
| Cards | Solid surfaces, 1px borders, generally 4–5px radii |
| Spacing | 4px basis; 12–24px component spacing; 24–48px content gutters |
| Headings | Compact hierarchy; approximately 29px page title, 18–22px section title, 12–14px interface text |
| Tables | Semantic header/caption cells, sticky inventory headers, row hover, local horizontal scrolling |
| Severity | Explicit Critical/High/Medium/Low/Informational/Unknown labels; color and symbol are supplementary |
| Focus | Visible 2px accent outline; visible search-container focus |
| Motion | Short color transitions; existing graph movement only where meaningful; reduced-motion preference honored |
| Icons | Small inline SVG navigation symbols with adjacent text labels |

## Implementation map

| File | Responsibility |
| --- | --- |
| `web/templates/index.html` | Navigation icons/identity, graph result status, accessible scan progress, stylesheet inclusion |
| `web/static/css/workspace.css` | Product design layer: tokens, layout, tables, panels, graph controls, responsive behavior |
| `web/static/css/investigation.css` | Existing investigation-view styles retained underneath the product layer |
| `web/static/css/governance.css` | Shared identity for authentication and administration |
| `web/static/js/investigation.js` | Severity triage, inventory table, compact observations, route steps, visible remediation effects, graph-filter controls |
| `web/static/js/main.js` | Visibility filtering, evidence index, filtered CSV agreement, scan stages and dialog focus |
| `web/static/js/reports.js` | Report-audience choices synchronized with existing report controls |
| `web/app.py` | Adds the new stylesheet to the existing modification-time cache-version list |
| `tests/browser/test_workspace_redesign.py` | Nine additional interaction and responsive cases |
| `tests/test_startup_phase13.py` | Readiness polling tolerates request timeouts during initialization, within the existing 15-second deadline |

```mermaid
flowchart LR
    Saved[Saved assessment and provenance] --> Views[Investigation views]
    Saved --> Graph[Existing 2D and 3D scene]
    Views --> Filters[Local presentation filters]
    Filters --> Evidence[Saved record detail panel]
    Filters --> Visibility[Renderer visibility]
    Views --> ReportChoice[Executive or technical report]
    ReportChoice --> ReportAPI[Existing PDF endpoint]
    Worker[Existing worker job messages] --> Progress[Observed stages and progress]
```

## Data and interaction contracts

1. Scoring, ranking, attack paths, remediation simulation, history semantics, and report generation remain backend-owned.
2. No API contract, database schema, collector, or scoring engine was changed.
3. Screens use actual saved records. Demonstration observations exist only in isolated test databases.
4. No model generation or scan starts as a result of changing views.
5. Missing observations remain unknown/unavailable. No missing CVE link becomes proof of low priority or safety.
6. Remediation effects remain simulated. There is no new deployed/resolved workflow.
7. Report generation still requires an explicit selected saved AI revision when that attachment is included.
8. Filtering and ordering operate on presentation data. The saved remediation ranking is retained.

## Validation

Validation uses the existing temporary SQLite fixtures, an offline model provider, and local-only browser requests. Production assessments and secrets are not used.

The new browser cases cover:

- Severity triage and matching exported CSV rows; saved assessment equality before/after.
- Inventory ordering, type filtering, no-match state, and master/detail navigation.
- Graph membership and evidence filters, clear/reset behavior, and saved graph equality.
- Report audience/select synchronization.
- Scan dialog keyboard focus and actual reported stage/percentage/timestamp display.
- Overview, assets, services, vulnerabilities, findings, paths, both explorers, fixes, impact, AI, history, and reports at **1920×1080**, **1366×768**, **1440×900**, and **1536×864**.

Existing browser suites also cover missing/error/loading states, escaped evidence, fallback AI, revision isolation, history, PDF downloads, small-screen overflow, and graph scene reuse.

Execution results:

| Check | Result |
| --- | --- |
| `npm run check` | All nine frontend modules passed syntax checks |
| Ruff correctness checks (`E9,F63,F7,F82`) across `reconai`, `web`, `tests`, and `scripts` | Passed |
| Ruff on the new browser test module | Passed |
| Backend suite | 981 passed initially; the single readiness timeout passed after the bounded polling correction (982 cases verified across these runs) |
| Existing full browser suite, before final regression corrections | 85 passed; four failed and two teardown errors exposed the IP-format and exact-value regressions |
| Final affected browser suites plus new workspace cases | **32 passed**; includes every previously failing/erroring case and all nine new tests |
| Manual screenshot review | Overview, inventory/detail, services, vulnerabilities, findings, path selection, reports, history, offline AI, scan dialog, administration, account, footprint, desktop and narrow layouts |

The first browser run surfaced two frontend regressions: legacy serialized IPs did not support array operations, and compact decimal formatting had also reached exact evidence fields. Both were corrected. The final rerun includes the complete investigation-phase-10 and patch-release-v101 browser suites plus the new workspace suite. The full backend suite was not repeated after the test-only readiness change.

Screenshots produced by the desktop checks are available under `test-artifacts/workspace-redesign/`, including `overview-1440.png`, `assets-1440.png`, `paths-1440.png`, and `reports-1440.png`. These contain synthetic test observations.

## Known limits and next decisions

- Large inventories still use the existing in-memory assessment payload. The local table scrolls, but server pagination or virtualization would require a separate scale-focused change.
- Asset service/path association uses saved identity relationships. Legacy or incomplete records can lack links even when a person recognizes a related hostname.
- A saved CVE severity can be unknown even when a CVSS value exists. The UI does not recalculate severity from CVSS.
- The worker does not currently provide a complete per-check stage ledger. Progress therefore lists stages actually observed while polling, rather than displaying a fictional ten-stage pipeline.
- Closed scan dialogs preserve active polling while the page remains open. A persistent cross-session scan-stage ledger would require backend support.
- No live public scan, external AI request, or production-data migration was part of validation.
- Graph labels and relationships retain the existing renderer semantics; the new layer improves visibility controls and evidence navigation.

Useful next product decisions: expected maximum inventory size, whether analysts need persistent task ownership/remediation status, and which verified asset-to-business-impact metadata should appear in reports. These require explicit product/data contracts rather than presentation-only assumptions.
