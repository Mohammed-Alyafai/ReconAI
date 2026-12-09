# ReconAI 1.0.1

UI polish / patch release based on the frozen 1.0.0 release. No new roadmap phase.

## User-facing changes

- Five primary investigation sections: Overview, Attack Surface, Attack Paths,
  Remediation and AI Analysis. Contextual subviews show only relevant choices.
- Digital Footprint is integrated into Attack Surface, including existing inventory
  filters, attribution, review decisions, evidence and discovery history.
- Overview emphasizes five headline metrics, Top Risk, Top Remediation and
  assessment confidence. Historical missing scores read Unavailable without a
  misleading `/100` suffix or invented replacement value.
- Advanced scoring, coverage, remediation and AI provenance/revision records are
  expandable. History and Reports are secondary utility actions.
- Existing dark branding, typography, node icons and graph design are retained.

## Browser-discovered fixes

- Primary and contextual navigation now have distinct DOM IDs, so accessible
  panel labels refer to exactly one control.
- Layout feedback uses readable labels matching the layout selector, replacing
  corrupted arrow/dash text.
- The existing graph simulation starts on the first visible use of each renderer
  for an assessment. This prevents crowded seed positions when a user reads
  Overview longer than the initial layout budget. Layout changes clear stale
  settled flags. No renderer, graph algorithm or saved topology was replaced.
- The simplification pass's search-popup/Fit fix is included and regression tested.
- The map key stays above the saved-path playback panel instead of being covered
  by it when a route is selected.
- Report context checkboxes use visible native controls. This removes inherited
  hidden/oversized checkbox styling that obscured selection and scrolled the form
  sideways when focused.

## Compatibility and packaging

Application version is 1.0.1. Risk engine, pipeline and analysis versions remain
unchanged. There are no backend/security-engine, scoring, AP/RM, history, AI,
reporting, API or database-schema semantic changes. Saved deterministic outputs
remain authoritative. Reports continue to use explicit saved AI revisions and
history baselines and never automatically regenerate AI.

The allowlisted package includes local frontend assets and installation utilities.
Normal serving needs Python production requirements; Node, pytest and development
pypdf are unnecessary. Local data, credentials, logs, backups, browser profiles and
QA captures are excluded. The builder writes a portable SHA-256 sidecar and UTC
release metadata with the patch type and base release, refusing existing archive
or metadata destinations. SHA-256 is an integrity check, not a signature.

The three frozen 1.0.0 artifacts remain unchanged. Verification results, clean
installation and remaining limitations are in [V1.0.1_RELEASE_REVIEW.md](V1.0.1_RELEASE_REVIEW.md).

## Verification

959 backend tests and 73 browser tests pass, without browser retry masking.
JavaScript syntax, whole-source Ruff correctness checks and whitespace checks pass.
Production-only clean installation, the complete synthetic browser demo, graph
pointer controls, saved AI/history context and both PDFs are qualified. Synthetic
acceptance is separate from live scanner/model accuracy and enterprise capacity.
