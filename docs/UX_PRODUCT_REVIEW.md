# Final UX and product-quality review

Review date: 2026-10-14. Base: ReconAI 1.0.1. This is a source UX pass, not a new
security feature phase or a replacement release archive.

## Initial UX problems

The first-time analyst could inspect individual objects, but the investigation
sequence was implicit. Navigation hid the evidence drawer without retaining a
visible return point. Search mixed entity types and lacked arrow-key navigation.
AP context could show only a hostname. Missing confidence rendered as `null%`.
Evidence mixed observations, applicability, inference and advanced records.
Overview had no direct retained-path action. The initial Security Score accent
could look positive regardless of the saved value.

The manager view had a weak action hierarchy. Technical provenance was already
expandable, but AI completeness prose could display a large JSON block directly.
The AI screen also conflated the currently configured provider with the provider
that produced a historical attachment.

## Changes implemented

- Optional, collapsible Posture → Exposure → Attack Path → Remediate → Report
  guide. Every action uses an existing section; no completion flags or wizard.
- Persistent, assessment-scoped context strip with a reopen action and explicit
  clear control. It retains the selected asset, service, CVE, finding, AP or RM
  across section changes and clears when another assessment is selected.
- Contextual breadcrumbs in the existing right evidence drawer. Services identify
  the host and protocol/port; AP and RM context retains the saved ID.
- Connected finding → AP/RM, path → finding/remediation, and service/CVE → graph
  relationships. These use saved IDs, evidence references and memberships only.
- Short “Why this matters” sections for findings, selected paths and remediations.
  The prose copies saved severity, risk, confidence, priority and modeled effects.
  Relationship counts describe retained memberships, not exhaustive reachability.
- Overview exposes a retained-path action alongside Top Risk and Top Remediation.
  The path is the first retained saved entry; no new ranking is calculated.
- Grouped search across assets, services, CVEs, findings, AP IDs, RM IDs and graph
  entities. Up to five results per group prevents graph entities starving other
  categories. Arrow keys, Home/End, Enter and Escape work; result selection opens
  the appropriate existing section and saved context.
- Consistent evidence summary vocabulary: Assessment, Source, Confidence,
  Observed state and Observed at. Persistent inventory retains first/last seen.
  Absent values remain “Not saved.” Nested raw records are expandable.
- Unknown confidence has explicit text and no numeric progress bar. Unknown,
  partial and limited state chips use dashed outlines; scores use neutral ink.
- Quieter card surfaces, clearer action hierarchy, visible keyboard focus,
  responsive wrapping and reduced-motion support. Closing the drawer returns
  focus to its persistent context action.
- AI connection health is visible separately from the saved response source.
  Queued/running states explain local inference delays. Validation details are
  expandable. Coverage prose remains intact behind disclosure.

## Guided investigation and navigation

Five primary choices remain: Overview, Attack Surface, Attack Paths, Remediation,
AI Analysis. History and Reports remain utility actions. They are useful across
the investigation and do not justify two more primary destinations. The guide
offers a discoverable report step without restoring the old ten-choice menu.

AI Analysis and History are supporting views, so the five-step guide does not
pretend either is a completed investigation milestone. Collapsing the guide
persists across renders within the page. It is not an authorization mechanism.

## Context preservation

Context is transient browser state, scoped to the current assessment. Navigation
closes the large drawer while retaining a compact reopen point. Explicit object
selection replaces the context. Assessment selection invalidates it. It is not
persisted in the database, synced between devices, or restored after reload.
Existing AP/RM/dimension deep links retain their original behavior.

## Overview and investigation story

Read the saved score, risk and confidence. Open Top Risk evidence; inspect the
saved host, applicability and observation source. Follow a saved AP link, then
switch between 3D and 2D without changing its identity. Reopen AP context to find
its saved remediation; inspect the RM and show its modeled impact. Open AI
Analysis for a separately labeled explanation, History for reassessment-aware
changes, then Reports for a PDF.

The demonstration uses actual synthetic values. The illustrative 61 → 74 example
is not substituted into the application. Modeled score improvement is never
presented as a deployed fix or evidence that the environment is secure.

## Search and evidence presentation

Search is local to the selected saved assessment. It is not a cross-target search
engine or a command executor. Group caps are disclosed. Search positioning and
outside-click dismissal continue to keep map controls reachable.

Evidence is escaped before rendering. “Inference” labels the kind of claim;
observed state instead comes from saved state/applicability. Related-object
actions require saved relationships. Missing direct evidence is not manufactured
from matching hostnames. Sources from persistent inventory are identified as
attribution evidence, separate from assessment findings.

## Empty states and status language

Missing graph snapshots and available graphs with no retained paths have distinct
messages. Both direct the analyst to findings and coverage rather than implying
safety. Existing no-history, load failure, missing score, no-AI-revision and report
availability handling is retained. Empty search suggests useful saved identifiers.
UNKNOWN is visibly uncertain; absence and NOT_REASSESSED are not RESOLVED.

## Executive / Analyst concept

A separate mode toggle is deferred. Overview already provides the manager-facing
posture and decisions; technical controls remain on demand in existing sections
and disclosures. A second mode would multiply state and permission/visibility
combinations without changing the security data. No technical capability is removed.

## Demo experience

No separate presentation mode is introduced. Use the synthetic assessments,
collapse advanced provenance, follow the guide, and keep History/Reports as the
final supporting views. The guide may be collapsed during map explanation.
Administration and account permissions remain intact. No fake success state,
score, finding or model response is added.

## Accessibility and readability

Native buttons and details controls remain keyboard-operable. The guide uses
`aria-current="step"`; search reports expansion and control association. Focus
outlines do not rely on color alone. Long IDs and evidence wrap; the compact
context label can truncate, with full identity in its reopened drawer. Animation
is subtle and respects reduced-motion preferences. This is not a formal
accessibility certification or a completed screen-reader audit.

## Browser findings and screenshots

Manual browser review uses a separate synthetic database at localhost:5001.
Reviewed as a first-time analyst (risk → evidence → AP), technical analyst
(3D/2D, saved metrics and relationships), and manager (Overview, impact, History,
Reports). Screenshots are under `test-artifacts/ux-product/`:

- `evidence-drawer.png`
- `attack-path-3d.png`, `attack-path-2d.png`
- `remediation-context.png`
- `grouped-search.png`
- `ai-analysis.png`, `history.png`

Final screenshots and test results are recorded below after final verification.

The final design also has `overview-final.png`, `overview-laptop.png`,
`ai-polished.png`, `ai-mobile.png` and `llama-validated.png`. These were captured
and visually reviewed in the real browser. The narrow AI view was checked at
390px: document width and viewport width both measured 390px. Laptop review used
1024×768; the viewport override was reset afterward. Native desktop screenshots
retain the surrounding navigation. Long pages intentionally scroll vertically.

## Tests and preserved backend authority

The initial backend run passed 959 tests. The initial eight new UX tests passed.
The first full browser run reported 78 passed and three failures: one expected
the old empty-state wording; two incorrectly tried to check an AI report option
in a fixture with no saved AI revision. The wording assertion now checks the
new message, and checkbox coverage asserts unavailable context remains disabled
and unchecked while still checking enabled options. No permission was relaxed.

Saved scoring, AP IDs/order/risk, RM IDs/priority, Path Impact, completeness and
history semantics remain authoritative. The connected-journey regression compares
the complete saved assessment before/after and checks there are no generation
POSTs from navigation. Existing report and role regressions remain in the suite.
The real database and frozen 1.0.1 archive hashes were verified unchanged.

Final regression results: **963 backend tests passed** (56.79s), **82 browser tests
passed** (323.18s). The focused Ollama/UX run passed 32 tests (133.44s). All eight
JavaScript modules passed syntax checks; repository-wide Ruff E4/E7/E9/F and
`git -c core.safecrlf=false diff --check` passed. JUnit and live-check evidence are
under `test-artifacts/ux-product/`. No tests were retried to hide failures.

Final live acceptance at localhost:5000: **PASS**. The complete authenticated
synthetic flow covered Overview → Attack Surface → asset/services/CVEs/findings
→ AP → 3D/2D → RM → Path Impact → AI revision selection → History → Reports.
Rotate, pan, wheel zoom, node selection, Fit/Home, filters and search were exercised.
Executive (8 pages) and Technical (21 pages) PDFs downloaded with the saved score,
AP/RM identifiers, modeled-effect label and PARTIAL completeness preserved.
The complete saved assessment and latest AI revision were unchanged by the
journey. There were no automatic AI-generation POSTs, external browser requests,
application console errors or failed HTTP responses. Existing PDF and authorization
logic was not edited.

Eight final journey screenshots and `acceptance.json` are in
`test-artifacts/ux-product/final-journey/`. The automated impact screenshot caught
the camera's transition frame; live browser review confirmed the settled graph
is visible and saved `path-impact-reviewed.png` separately. This is not evidence
of an absent graph. The reviewer also inspected the 3D route and report form.

The later user request to diagnose Ollama authorizes a separate transport fix:
an explicit configurable context budget prevents the observed 4k-default prompt
truncation on the synthetic fixture. It changes no scoring, graph, remediation,
AI schema, grounding/validation rule, provider selection or deterministic output.
See the local AI diagnosis section added after live verification.

## Future UX ideas

- Cross-session investigation bookmarks, with a separately reviewed persistence
  contract and assessment access checks.
- Executive/Analyst display modes after user research establishes a need.
- Presentation mode with reliable explicit synthetic-assessment identification.
- Search pagination and a dedicated full results view for large inventories.
- Formal accessibility audit, screen-reader testing and measured contrast review.
- Model progress telemetry: show measured tokens/stages only if a future API
  contract supplies them. Do not invent percentages or completion estimates.

Stop after this pass; no new security phase, version bump or repackaging.

## Local AI diagnosis and correction

The subsequent user request explicitly included diagnosing Ollama/Llama. The
installed `llama3.1:8b` model was reachable at the local Ollama endpoint. The
runtime log showed `truncating input prompt`, reducing a 5,071-token prompt to
2,050 tokens while the model's allocated context was 4,096. The provider adapter
previously omitted `num_ctx`, allowing that runtime default to drop evidence.
Ollama was CPU-only (`size_vram: 0`) and the machine had approximately 638 MiB
free physical memory during the diagnosis. Those observations explain the long
waits; installing the model alone cannot ensure fast full-assessment inference.

The adapter now explicitly sends `options.num_ctx` from a validated
`OLLAMA_CONTEXT_LENGTH` setting, default 16,384, allowed range 4,096–32,768.
The JSON schema, prompt, validator, exact-value slots, retry bound, output token
limit, response-size bound and provider selection remain unchanged. Larger
contexts consume more memory; this is not a promise that every large assessment
fits, that every response validates, or that CPU inference becomes fast.

Live checks confirmed a valid `{ "status": "ok" }` structured response and
allocated context 16,384. The already-running full synthetic assessment request
completed as revision 2, source `llm`, provider `ollama`, model `llama3.1:8b`,
status `COMPLETED`, with its first attempt accepted by the saved-reference and
value-slot validator. It completed before the context-setting server restart;
the new budget was independently verified by the small live transport check.
No full regenerated-assessment timing claim is made for the new budget.

The memory/context tradeoff is documented in the [Ollama context-length
documentation](https://docs.ollama.com/context-length); the request uses Ollama's
[generate API](https://docs.ollama.com/api/generate). Local runtime observations,
rather than model capability assumptions, determined this diagnosis.

The polished AI screen separates live configured-provider health from recorded
attachment provenance, exposes generation/validation details, and explains queued
versus running status. Polling now refreshes the UI when the saved task status
changes. The earlier seeded fallback revision remains available for explicit
selection and reports. No old attachment is silently replaced or relabeled.

After live verification the source server moved to localhost:5000, still using
only `.test-tmp/ux-product.sqlite3`. The source changes are not included in the
frozen `dist/ReconAI-1.0.1.zip`. The real `data/reconai.db` remains untouched.
Raw saved score, AP, RM, completeness and policy snapshots for both synthetic
assessments were compared to the original demo database and remained equal.
