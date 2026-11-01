# Phase 12 Handoff — Reporting

**Phase:** 12 only, canonical roadmap.  
**Status:** COMPLETE — implementation, PDF review and release gates passed.

## Objectives and implementation

Reviewed the saved Phase 3–11 contracts, current export/UI/CLI, existing dependency
and authentication code, branding and tests. ReportLab was installed; no PDF
endpoint, report template or CLI report command existed. Reused the Phase 11
repository/comparator, saved snapshots, current session transport and frontend patterns.

Plan: frozen read-only capture; distinct executive/technical layouts; authenticated
API/CLI/UI downloads; PDF validity/render review; bounded performance observations
and full regression gates. See [reporting model](PHASE12_REPORTING_MODEL.md).

| Area | Implemented result |
| --- | --- |
| Executive | Posture/coverage, highest saved Asset Risk, saved key risks, surface counts, selected paths/fixes and optional history/explanation |
| Technical | Inventory/relationships, endpoints, technologies, TLS/email, CVEs, findings, score components, paths/MITRE, remediation, history and evidence appendix |
| Authority | Saved values only; no scanners, providers, scoring, path generation, Path Impact/ranking or AI generation |
| Metadata | ID/UUID/target/times/profile, saved versions, explicit AI revision/baseline, classification and captured bundle digest |
| Security Score | Stored score/rating/confidence/factors; Unrated preserved; no recomputation or factor averaging |
| Digital Footprint | Assessment-linked inventory, persistent IDs, as-of attribution/review/lifecycle, exact relationship/source evidence |
| Exposure | Distinct endpoint states, identity/version/confidence, HTTP/TLS/technology and errors |
| Vulnerabilities | Saved applicability/confidence, product/version, CVSS/version/vector, KEV, provider/query/freshness |
| Findings | Captured Finding Risk, evidence, IDs and exact saved AP/RM joins |
| Attack Paths | Saved AP IDs, ordered routes, risk/confidence/objectives/evidence, readable static diagrams and conditional language |
| MITRE | Saved Phase 7 IDs/names/reasons/references only |
| Remediation | Saved RM/rank/action, separate Finding Risk/Path Impact/Priority, affected/broken/weakened routes and modeled before/after values |
| AI Investigation | Explicit revision only; source/provider/model/boundary/time/status; LLM versus fallback/unknown labels; no generation |
| History | Explicit baseline; Phase 11 states/confidence/version boundaries; no false delta or resolution |
| Limitations | Coverage near the beginning, missing capabilities, explicit text/object omission counts and hard output bounds |
| Branding/layout | Own ReconAI R mark, navy/sage, portable fonts, wrapped/repeating tables, headers/footers/Page X of Y |
| API/UI/CLI | Authenticated on-demand downloads, Reports tab, type/classification/context controls and exclusive-create CLI export |

## Snapshot consistency and safety

Capture pins one SQLite query-only read view, validates linked assessment identities,
and copies data before layout. Context/query-only state is restored on exceptions.
Historical AI uses the explicit immutable revision; mutable latest-AI observations
are excluded. Report capture remains stable after unselected newer AI is saved.

Input markup is escaped, PDF actions/remote resources are not created, filenames
are sanitized and downloads use the existing no-store policy. Reports are reads
for authenticated viewer/analyst/admin roles; no public access or privilege escalation.
No saved assessment/snapshot is mutated. A digest identifies capture, not a signed PDF.

## Files changed

- New `reconai/reports/__init__.py`, `snapshot.py`, `pdf.py`.
- `reconai/core/database.py`: context-local query-only snapshot helper/getter reuse.
- `reconai/cli.py`: report command, explicit context selection, exclusive output and actionable database errors.
- `web/app.py`, `web/access.py`: report routes, read classifications, asset version.
- New `web/static/js/reports.js`; integration in `main.js`/`investigation.js`.
- `web/templates/index.html`, `web/static/css/investigation.css`: Reports tab/form.
- `package.json`: eight JavaScript syntax checks, no new JS dependency.
- `requirements-dev.txt`: pinned pypdf validator; existing production ReportLab retained.
- New `tests/test_reports_phase12.py`, `tests/test_report_api_phase12.py`,
  `tests/browser/test_reports_phase12.py`.
- `tests/browser/conftest.py`: reserve a safe dynamic listener before Chromium startup.
- New `scripts/verify_phase12_reports.py`: offline synthetic PDF/performance evidence.
- `.gitignore`: generated Phase 12 QA PDFs excluded.
- Roadmap, this handoff, reporting model and retained PDF review metadata.

Substantial preexisting Phase 0–11 changes remain in the checkout. This identifies
Phase 12 edits rather than claiming all dirty files as new work.

## API, database and migration

New authenticated reads:

```text
GET /api/scan/<id>/report-options
GET /api/scan/<id>/report?type=executive|technical
```

Optional classification, include_ai/ai_revision and include_history/baseline parameters
are validated. Unrelated/nonpreceding baselines are rejected. No server-side report
file persistence, retention table, job queue or mutation endpoint was added.

No schema or migration change; schema remains 9. Report creation does not initialize/
migrate the source database. Existing backup/migration regressions remain part of
full verification. Normal application startup remains the activation prerequisite.

## Tests and release gates

Added tests cover both layouts, source identity, metrics/rating/factors/Asset Risk,
inventory/exposure/CVE uncertainty, AP/RM/MITRE/objective/native field mappings,
modeled values, AI/fallback/absence/stability, history comparability/states,
escaping/Unicode/long rows, PDF actions/page bounds, read-only concurrency/context
cleanup, safe filenames, permissions/invalid options and CLI preservation.
Browser tests exercise actual downloads, history selection, errors/retry, safe
labels and form state through dashboard renders.

Added **57 backend cases and 4 browser cases**. Release evidence:

| Gate | Result |
| --- | --- |
| Affected report/Phase 11/database-pool backend checks | 128 passed, 7.29 s |
| Full backend after final PDF spacing correction | 912 passed, 76.83 s |
| Coverage (`reconai` + `web`) | 88.03%; PDF renderer 99%, capture 95% |
| Full browser after final PDF spacing correction | 61 passed, 164.61 s; no test retries |
| Ruff CI rules (E4/E7/E9/F) for core/web and touched Phase 12 tests/utilities | Passed |
| JavaScript syntax checks | All 8 modules passed |
| `git diff --check` | Passed; existing LF/CRLF notices only |
| Upgrade checks | No schema change; existing migration/backup tests passed in full suite |
| Source database SHA-256 | Unchanged: `18aad1b1c490bb45a9999b0c277b18ff9c3321399f6b1e8f147919f41aa90478` |

The affected gate preceded the final spacing-only correction; the full backend
and browser gates cover the final renderer. Ruff scope matches existing CI rules;
this is not a claim that unrelated legacy sample/lab files pass all Ruff rules.

Testing is offline with isolated databases and fake providers. No live public scan,
new model request, actual-source migration or production deployment was performed.

## PDF validation and manual review

Reopened generated PDFs using pypdf: PDF signature, nonzero page counts, expected
type/target, saved scores/IDs, literal malicious markup and Page X of Y. Poppler
rendered representative pages, which were inspected directly as images.

Five review artifacts under `output/pdf/phase12/`:

- `ReconAI_Executive_Complete.pdf`
- `ReconAI_Executive_Partial.pdf`
- `ReconAI_Technical_Complete.pdf`
- `ReconAI_Technical_Partial.pdf`
- `ReconAI_Technical_History.pdf`

Synthetic fixtures include Unrated/high numeric score, incomplete checks and a
different-version historical comparison. They are acceptance evidence, not actual
scanner accuracy or organization findings. Real saved fixture/API downloads are
covered separately by browser tests. Sample renders are under
`test-artifacts/phase12/previews/`; UI screenshot: `reports-ui.png`.

Review corrected native objective/broken/weakened fields, long-label diagram box
height, compact executive missing-context sections, explicit summary priorities,
font markers, entry IDs and footer target/date. A final visual review caught a
single path-detail line spilling onto an otherwise empty page; reducing paragraph
after-spacing from 7 to 5 points kept the sample route together without shrinking
text. All five samples were regenerated and the path page re-inspected. History prints both saved values
without a delta across score versions. Tables/evidence/empty states remain readable.

## Performance

`scripts/verify_phase12_reports.py` records layout time, bytes and pages. Measurements
use captured offline synthetic bundles; they exclude database capture, network and
production concurrency. Bounded larger inputs explicitly omit records rather than
produce an unbounded report. No enterprise capacity claim is made.

| Sample | Generation ms | Bytes | Pages |
| --- | ---: | ---: | ---: |
| Executive_Complete | 41.44 | 51,257 | 6 |
| Executive_Partial | 23.81 | 51,336 | 6 |
| Technical_Complete | 37.23 | 58,945 | 12 |
| Technical_Partial | 37.77 | 58,999 | 12 |
| Technical_History | 55.9 | 64,149 | 14 |

| Synthetic size | Services/findings/CVEs each | Layout ms | Bytes | Pages |
| --- | ---: | ---: | ---: | ---: |
| small | 1 | 41.43 | 58,873 | 12 |
| medium | 15 | 125.94 | 74,770 | 25 |
| large | 100 | 399.02 | 113,850 | 56 |

Additional long-evidence pagination: 80 technology records (60 displayed), 35 pages,
88,275 bytes, 283.10 ms. Repeated headers, escaped literal markup and explicit
clipping were inspected on continuation page 5. Measurements and review notes
are retained in [PDF review metadata](PHASE12_PDF_REVIEW.json).

## Known limitations

- Text/object bounds and a 120-page/30 MB maximum are deliberate; full evidence is
  retained in the application. Extremely large technical combinations can be refused.
- Portable fonts have limited Unicode/RTL coverage; unsupported glyphs use explicit
  codepoint markers. No tagged-PDF accessibility, PDF/A, signature or encryption claim.
- Existing legacy evidence gaps and second-precision inventory event cutoffs remain.
- Reports are synchronous/on demand; large captures use memory/CPU. No production
  load/concurrency or hardware/device certification was performed.
- UI context pickers use the most recent 100 AI revisions and first history page;
  older explicit IDs can be supplied through API/CLI.
- Classification is a user-selected handling label, not a legal certification.
- No automatic distribution, public report links, translations or retained report service.

## Cross-phase dependency fixes and test infrastructure

- **CROSS-PHASE DEPENDENCY FIX:** Phase 2 database getter can reuse a context-local
  query-only snapshot so report reads cannot mix changing assessment/context data.
- **CROSS-PHASE DEPENDENCY FIX:** Phase 10/11 shell/context patterns include the
  Reports action and cache/syntax coverage for its module.
- **CROSS-PHASE DEPENDENCY FIX:** a full browser run exposed an OS-assigned port
  6669 rejected by Chromium. The fixture now reserves a dynamic-range listener
  before browser startup. This allocates a port; it never retries a failed test.
  The full suite was rerun after the fixture fix rather than masking the failure.

## Remaining work and recommended next phase

No Phase 12 implementation work remains. Final release verification, refreshed PDF
renders and documentation review are complete. Known limitations are recorded above.
No Phase 13 work has started.

Recommended next phase after separate authorization: Phase 13 — Final Testing,
Hardening, Documentation and Deployment.

**STOP after Phase 12. Phase 13 requires explicit approval.**
