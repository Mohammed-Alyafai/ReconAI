> Historical document. Phase definitions and status here are superseded by [RECONAI_ROADMAP.md](RECONAI_ROADMAP.md), frozen on 2026-10-11.

# ReconAI enterprise engineering roadmap

Date: 2026-10-10. Target: private deployment for one organization, with multiple
team members. The user accepted this recommendation. Multi-customer SaaS is a
later product decision, with explicit tenant-isolation requirements.

## Delivery rules

Deliver one phase at a time. Each phase ends with implemented changes,
regression results, known limitations, and updated status here. Keep existing
scan evidence and workflows usable. Do not declare enterprise readiness until
the final release gate passes. Phase boundaries are review points; they are
not claims that later capabilities already exist.

## Starting point

The application has a working Flask dashboard, bounded in-process scan queue,
SQLite history, deterministic analysis, local-model integration, offline graph
assets, backup/restore tooling and browser regression coverage. The New scan
workflow was exercised against the authorized Scanme host and preserved open
ports 22/80 in assessment 12. Authentication, durable worker ownership,
centralized monitoring and deployment qualification remain incomplete.

## Phases and completion gates

| Phase | Deliverables | Completion gate |
|---|---|---|
| 1. Operational foundations | Request correlation, structured HTTP logs, bounded process metrics, consistent JSON HTTP errors, database schema readiness, architecture decision record | Existing workflows pass; error cases have request IDs; HTTP telemetry excludes bodies/query strings; empty database fails readiness |
| 2. Identity and governance | Local accounts with first-run administrator setup; optional organization identity provider through OIDC; viewer/analyst/admin roles; server-side authorization on every operation; approved target scopes; durable audit events; session expiry/CSRF controls | Role matrix and denied-action tests pass; no unauthenticated scan controls; audit actions cannot be changed through normal application APIs |
| 3. Durable execution and persistence | Separate scan worker from HTTP requests; transactional job claims and leases; persistent cancellation; bounded retries; idempotent submissions; PostgreSQL migration with versioned migrations and rollback procedure | Worker kill/restart and duplicate-delivery tests preserve evidence, prevent concurrent ownership and recover jobs; migration/restore drill passes |
| 4. Webapp architecture and team workflows | Creative dashboard redesign with clear enterprise workflows; application factory and route/service boundaries; frontend modules for API, navigation, findings, AI and graph; stable API contracts; saved filters; explicit service/evidence navigation; keyboard/mobile accessibility | Browser journeys pass for all roles; stale-response, reconnect, error-state and accessibility checks pass; graphs remain responsive on agreed fixture sizes |
| 5. Evidence and AI qualification | Provenance and scan-profile records; versioned assessment contracts; controlled lab ground truth and negative controls; model timeouts/retries/cancellation; local-model acceptance; reviewable narrative sources | Publish measured precision/recall and limitations on representative fixtures; fabricated identifiers rejected; model outages preserve deterministic results; real configured model accepted |
| 6. Deployment and release qualification | Pinned build/deployment artifacts; production HTTP server; TLS and secret handling; backup retention/restore drill; aggregate metrics/alerts; load/soak tests; dependency and migration release checks | Tested installation and upgrade on selected host; documented capacity/SLO measurements and restore objectives met; all previous phase gates pass |

## Architecture decisions

See [ADR 001](adr/001-private-enterprise-platform.md). Use a modular application
with a separate worker before considering additional services. Keep risk
decisions deterministic and model interpretation explicitly labeled. PostgreSQL
is planned for shared deployment; SQLite stays supported for the local edition.

## Deployment inputs to resolve at the appropriate phase

- Phase 2 decision: the user does not have access to an organizational identity
  provider. Local accounts are the working default; optional OIDC stays available
  for a later administrator-configured integration. First-run setup provisions
  the initial administrator on loopback. Administrators provision other accounts
  and approve target ownership references and expiration dates.
- Phase 3: host infrastructure, expected queue size and concurrency, database
  destination and evidence retention rules.
- Phase 6: expected users/asset sizes, latency and availability objectives,
  backup recovery time/data-loss objectives, and operators receiving alerts.

Until these are established and tested, do not claim an SLA, arbitrary scale,
compliance certification or tenant isolation.

## Status

- Phase 1: complete. Added correlated API diagnostics, bounded process-local
  counters, JSON HTTP errors and schema-aware readiness, with 11 new regression
  cases. Verification: 298 backend tests and 11 Chromium workflow tests passed;
  CI-configured Ruff checks passed. The restarted local server returned 200 for
  the dashboard and both health probes, JSON for an unknown API route, and
  retained assessment 12 with its SSH/HTTP observations. These checks do not
  establish production capacity, aggregate monitoring or enterprise readiness.
- Phase 2: complete for the local-account deployment. Added first-run admin
  setup, scrypt passwords, roles on every application endpoint, server sessions,
  CSRF, login throttling, account/password lifecycle, optional OIDC, expiring
  target approvals and an append-only audit journal. Added 54 backend cases and
  four real-identity Chromium journeys. Verification: 352 backend tests and 15
  browser tests passed; measured backend coverage 79.25%; Ruff/JavaScript checks
  passed; pinned production dependency audit reported no known vulnerabilities.
  Live readiness returned 200, anonymous assessment access returned 401, first-run
  setup is available and assessment 12 retains ports 22/80. A verified local
  SQLite snapshot was created after upgrading. Real organizational OIDC acceptance,
  MFA, shared HTTPS deployment and production capacity remain unqualified.
- Phases 3–6: planned, not started.

Stop after Phase 2 for a concise handoff identifying Phase 3 as the next unit
of work. Later phases will be implemented as separate, reviewable increments.

## Phase 4 dashboard design brief

The user explicitly requested a creative dashboard that functions at an
enterprise level (2026-10-10). Rebuild the information architecture around
assessment progress, actionable findings, evidence, AI interpretation and clear
2D/3D maps. Keep identity, permissions, approvals and audit history accessible.
Visual changes must pass real workflow checks; decoration alone is not a
completion gate. Phase 2 adds dedicated sign-in and administration screens;
the main dashboard redesign belongs to Phase 4.
