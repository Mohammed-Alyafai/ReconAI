# Phase 12 — Reporting Model

## Scope and authority

ReconAI generates executive and technical PDFs from one saved assessment. Reports
are read-only presentations of Phase 3–11 evidence. They do not scan, call providers,
generate AI, score findings, rebuild graphs/paths, simulate remediation or change
priorities. There is no Phase 13 deployment work.

The reporting contract is `reports-v1`:

- `reconai/reports/snapshot.py`: options, frozen capture, provenance digest and filenames.
- `reconai/reports/pdf.py`: ReportLab layout, diagrams, pagination and output bounds.
- `web/app.py`: authenticated options/download routes.
- `web/static/js/reports.js`: saved-context selection and downloads in the existing workspace.
- `reconai/cli.py report`: exclusive-create PDF export.

ReportLab 5.0.1 was already a production dependency. Portable Vera fonts are loaded
from that dependency. `pypdf==6.10.0` is a development dependency for validation;
Poppler from the local bundled runtime is used for visual QA, not application execution.

## Snapshot consistency and historical stability

Capture runs inside `database.read_snapshot()`, a context-local SQLite transaction
with `query_only=ON`. Nested existing repository reads reuse the same connection.
The read is pinned before loading assessment, inventory evidence, optional AI and
baseline data. Cross-database nested reads are rejected. On success or failure,
the context and query-only state are restored. Layout runs after the read closes.

The assessment ID/UUID and linked graph/remediation assessment UUIDs are checked.
A mismatched snapshot is rejected. An included AI attachment must belong to the
assessment when its input UUID is retained, and match the explicitly requested
revision. A comparison baseline must precede current and have compatible target
identity under the existing Phase 11 contract.

The report bundle includes saved score, assessment/inventory records, graph,
remediation, optional AI/history, options, a generation timestamp and SHA-256
digest. The digest covers captured content/options/model, excluding generation
time. It is provenance, not a security score or cryptographic signature.

The mutable legacy “latest AI” observation is excluded from assessment capture.
Only the explicitly selected immutable attachment revision can enter the report.
Adding an unselected AI revision does not alter the captured report digest.
Generation time/PDF metadata can change on regeneration; byte-identical PDFs are
not promised. Saved facts, IDs and selected revisions remain historical.

## Executive report

The management report provides:

1. ReconAI cover with report type, target, assessment/generation dates and classification.
2. Executive summary: saved Security Score, Overall Risk, rating/confidence,
   retained path count, first saved remediation priority and highest saved Asset Risk.
3. Prominent coverage/limitations and saved score factors.
4. Retained attack-surface counts and up to five key findings.
5. Up to three saved paths with readable static diagrams.
6. Up to three saved remediation priorities and modeled before/after values.
7. Optional selected history summary and optional saved explanatory prose.
8. Compact provenance/methodology notes.

Key risks follow retained Phase 6 top-contributor order where available; remaining
rows retain their existing order. Highest assets are display-sorted by their stored
Asset Risk. No score/ranking model is applied. Executive reports omit technical
inventory/provider/evidence-detail chapters. The reviewed small examples are six
pages including the cover; larger selected evidence can require more pages.

## Technical report

The technical report adds distinct, detailed sections:

- Asset inventory, persistent IDs, attribution, separate analyst review and lifecycle.
- Assessment-linked relationships and source evidence appendix.
- Individual service endpoints, state, confidence, classification, HTTP/TLS and technologies.
- Technology, certificate and SPF/DMARC/DKIM/MX observations and failures.
- Structured CVEs, version/applicability/confidence, CVSS/version/vector, KEV,
  provider freshness and query/completeness.
- Finding IDs, captured Finding Risk, evidence and exact saved AP/RM links.
- Saved score policy, contributor/factor data and Asset Risk.
- Typed graph counts, saved entry-point node IDs, paths, evidence IDs and MITRE mappings.
- Remediation effects, rank, action, priority metrics and supporting findings.
- Optional before/after historical change evidence and saved AI explanation.
- Assessment/report metadata, versions and bundle digest.

It does not blindly print the dense interactive graph. Long evidence and object
collections use disclosed bounds described below.

## Security Score, factors and coverage

Overall Risk comes from the stored assessment. Security Score, rating, confidence,
factors, asset/finding scores and contributors come from retained Phase 6 data.
A retained Security Score column can supply its saved value when a breakdown is
missing; absent components remain unavailable. The report never derives
Security Score as `100-risk`, averages factors or changes an Unrated rating.

`Unrated - incomplete assessment` is preserved even with a high numeric score.
Coverage is near the beginning of both report types, including assessment status,
scan profile/checks, provider coverage, graph truncation, remediation capability
and optional-context availability. Technical reports include bounded host/check
details; executive reports emphasize aggregate saved checks.

## Digital Footprint and exposure

The existing Phase 11 repository supplies assessment-specific inventory observations,
as-of first/last sightings, captured attribution and review events. Today's mutable
membership review is not substituted for old decisions. Inventory and graph evidence
are selected by assessment identity. UUIDs, relationship IDs and evidence sources
remain separate from ownership assertions.

Service records preserve host/IP/port/protocol, source UUID, saved state, identity,
version, confidence, exposure class, banner/error and nested HTTP/TLS/technology.
OPEN/CLOSED/UNKNOWN/ERROR/NOT_ASSESSED semantics remain explicit. TLS VALID is
shown together with check state and trust; it never alone establishes security.
Email includes recorded query/check states, records and selectors. DKIM selector
absence and DNS failures do not become a successful negative assessment.

Counts summarize retained records only. Review-required exposure counts use the
saved `REVIEW_REQUIRED` class. Strong fresh CVE counts require retained APPLICABLE,
HIGH/MEDIUM match, successful query and fresh evidence states, matching Phase 11's
count convention. Counts are not new security classifications or complete discovery.

## Vulnerabilities and findings

CVEs retain APPLICABLE, POTENTIALLY_APPLICABLE, UNKNOWN and NOT_APPLICABLE, observed
product/version, confidence, CVSS/version/vector, KEV, provider/query state and
freshness. No vulnerability provider or applicability evaluator is called.

Findings retain source severity, category, confidence, evidence and captured Phase 6
Finding Risk. Related AP/RM IDs are joined through exact saved finding references.
Missing references remain missing. Displayed evidence is escaped text, not executable
HTML. The report does not rewrite old findings under today's analyzer.

## Saved paths, diagrams and MITRE

Only the selected saved Phase 7 `paths` collection is used. A missing/unavailable
graph is NOT_AVAILABLE; candidates are never promoted by current selection rules.
Report diagrams follow saved ordered node IDs and exact edge IDs. Labels/types
come from those saved nodes/edges. A missing or mismatched link is explicitly
identified. No Internet pivot, extra node, credential access or compromise is invented.

Each path exposes AP ID, entry, saved risk/confidence, supporting/terminal findings,
conditional objectives, MITRE mappings and, in technical reports, ordered IDs,
evidence references and validation prerequisites. Native `objectives` and terminal
node finding references are supported. MITRE IDs/names/reasons come only from saved
Phase 7 mappings; AI prose cannot introduce authoritative techniques.

The static diagram displays at most six nodes with an explicit bound notice.
Boxes grow to contain wrapped labels. Exact retained route identifiers remain
available in technical detail, subject to the disclosed text bound.

## Remediation

Saved Phase 8 collection order and priority ranks remain unchanged. Finding Risk,
Path Impact and Priority Score have separate labels. RM ID, action, affected/broken/
weakened AP lists, path effects, confidence/completeness, Risk before/after and
Security Score before/after are retained. Native `broken_paths`/`weakened_paths`
fields are supported without recomputation.

Every simulation is labeled **MODELED REMEDIATION EFFECT - not deployed or verified**.
Independent simulated benefits are not added together. Missing Phase 8 history and
CURRENT_MODEL_SIMULATION envelopes are unavailable for authoritative reporting.

## Optional AI explanation

AI is off by default. Select an explicit positive `ai_revision`; no “latest”
revision is silently selected. Missing selected attachments do not block a report:
the report states that the revision is unavailable and uses its saved deterministic
summary. Without a selected revision, no attachment is included.

Source, provider, model, processing boundary, revision, saved time, analysis version,
status and fallback flag are shown exactly where retained. LLM prose is labeled
AI-assisted/non-authoritative; fallback is labeled not an LLM response. Missing/
unsupported source metadata is not relabeled as fallback or borrowed from current
configuration. Executive prose is selected from the saved executive summary;
technical reports can include additional saved summaries, path/remediation
explanations, coverage notes and analyst next steps.

## Optional historical comparison

History is off by default and requires an explicit baseline ID when enabled.
Capture compares that saved baseline against the same captured report assessment
using Phase 11 `history-v1`. No current scoring/graph/remediation/AI engine is called.

The report includes both IDs/timestamps, comparison confidence/reasons, saved values,
state counts and technical change evidence. Different score versions show both
values and **NOT DIRECTLY COMPARABLE**, with no numeric delta. Coverage-limited
movement remains explicitly qualified. NOT_REASSESSED, UNKNOWN and NOT_AVAILABLE
are preserved and never printed as resolved.

## Layout, safety and pagination

ReconAI uses its own R mark, navy/sage palette, portable Vera fonts, heading hierarchy,
wrapped fact paragraphs and repeating table headers. Body text is 9 pt; table text
and diagram labels are 8 pt. Headers/footers are subtle, with target/date, assessment,
classification and Page X of Y. There is no embedded interactive Three.js scene.

ReportLab Paragraph input is XML-escaped. Titles, banners, DNS/certificate strings,
evidence and AI markup render as literal text; no untrusted images, links, JavaScript
actions or remote resources are created. Unsupported font glyphs become explicit
`[U+XXXX]` markers instead of black squares. This is not full multilingual/RTL shaping.

Tables wrap long words, repeat headers and support row/in-row page splitting.
Paragraphs split across pages; route diagrams remain intact. Text bounds are:

- General paragraph/fact value: 1,400 original characters.
- Table cell: 500 original characters.
- Smaller heading/diagram-label bounds are applied where appropriate.
- Every clipped value carries a TRUNCATED marker and omitted-character count.

Technical section bounds are 80 assets/relationships, 60 services/technologies/TLS/
CVEs, 40 findings/fixes, 15 paths, 50 inventory/graph evidence rows per evidence
section and 60 changed history records. Executive bounds are five findings and
three paths/fixes. Each bounded section reports retained/displayed/omitted counts.
The full saved assessment remains the evidence source for omitted detail.

A report exceeding 120 pages or 30 MB is rejected with a clear error rather than
returned as a huge or broken document. Generation is on demand in memory. Very
large technical combinations can exceed these bounds even after section selection.

## Options, API and UI

Authenticated viewer, analyst and admin roles can read/download reports:

```text
GET /api/scan/<id>/report-options
GET /api/scan/<id>/report?type=executive
GET /api/scan/<id>/report?type=technical&include_history=1&baseline=<id>
GET /api/scan/<id>/report?type=technical&include_ai=1&ai_revision=<revision>
```

`classification` accepts CONFIDENTIAL or INTERNAL USE. Boolean options accept 0/1.
Invalid types/classifications/IDs/baselines are rejected; unrelated or nonpreceding
baselines are blocked. Missing assessments return 404. Unexpected internal errors
use the existing sanitized API error response.

Downloads use application/pdf, attachment disposition, version/assessment headers
and the existing HTTP no-store policy. No anonymous static report endpoint exists.
No mutation or CSRF exemption was added. Safe filenames use a sanitized canonical
target, type, assessment date/ID and bundle digest prefix; traversal/control
characters cannot select a filesystem path.

The secondary Reports tab reuses Phase 10/11 styling. Select type, classification,
optional explicit AI revision and an optional earlier baseline. Options show the
most recent 100 revisions and the existing first history page; older IDs remain
usable through API/CLI. Form state survives unrelated dashboard re-renders.
Errors, disabled controls and status messages are visible. Assessment selection
sequences fence metadata/download responses.

```powershell
.venv\Scripts\python.exe -m reconai.cli report 2 --type executive --output executive.pdf
.venv\Scripts\python.exe -m reconai.cli report 2 --type technical --baseline 1 --ai-revision 1 --output technical.pdf
```

CLI output uses exclusive creation: existing files are not overwritten. Reports
require the application's initialized database schema; CLI database errors point
to the existing normal startup procedure. Report generation itself never migrates
or modifies the database. HTTP downloads are not persisted by the server.

## Validation, performance and limitations

Regression tests reopen PDFs, validate signature/page count/title/target, inspect
saved metrics/AP/RM/MITRE and verify uncertainty, escaping, Unicode markers, long
tables, page bounds, roles, filenames, explicit revisions, immutable capture and
download behaviour. Five representative PDFs are generated and rendered with
Poppler for cover/posture/path/remediation/history/evidence review.

`scripts/verify_phase12_reports.py` regenerates offline fixtures and records render
time, bytes and pages for small/medium/larger synthetic inputs. These timings
measure PDF layout from captured fixture bundles, not database/network/production
concurrency. The handoff and retained review JSON contain measurements, not
enterprise capacity claims.

Limitations include bounded output, font/RTL coverage, conservative legacy gaps,
existing second-precision inventory review cutoffs and on-demand memory/CPU use.
There is no signed PDF, PDF/A claim, encryption, accessible tagged-PDF certification,
translation, persistent report-retention service, automatic sharing or scheduler.

## Public enterprise inspiration

Public [SecurityScorecard reporting documentation](https://support.securityscorecard.com/hc/en-us/articles/4406234535451-Manage-your-reports-and-analysis-in-the-Reporting-Center)
informed separate summary/detail audiences and explicit report scope.
[Company Trends documentation](https://support.securityscorecard.com/hc/en-us/articles/4403014788379-Track-security-progress-with-Company-Trends-Report)
provided context for communicating posture changes to stakeholders. ReconAI's
interpretation is evidence-backed management summaries plus technical provenance.

No vendor PDF design, branding, wording, grade algorithm, industry benchmark,
proprietary score explanation, prediction or global intelligence feed was copied.
No Phase 13 production packaging, reverse proxy, deployment TLS, system service,
secret rotation or production monitoring was implemented.
