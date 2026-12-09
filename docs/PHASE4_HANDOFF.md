# Phase 4 — Reconnaissance & Exposure Analysis

Phase: 4

Status: COMPLETE — 2026-10-12

## Objectives completed

Existing TCP, HTTP fingerprint, TLS and DNS email collectors were extended rather
than replaced. Endpoint observations retain IP/port identity, evidence, confidence
and uncertainty through collection, assessment persistence, authenticated reads
and the existing Services panel. No Phase 5 or later capability was implemented.

The implementation plan was provided before major changes: preserve every TCP
outcome; inspect every eligible open endpoint independently; make TLS and DKIM
uncertainty explicit; attach observations to inventory in the fenced assessment
transaction; then run regressions, browser gates and a backup-copy upgrade drill.

## Port model

`PortFinding` adds IP, collection timestamp, source, confidence and error.
Production scanning supplies an observation sink for all attempted endpoints;
the existing return list remains open-only for compatible finding consumers.

- Successful TCP connection: `open`.
- Explicit connection refusal: `closed`.
- Connection timeout: `unknown`, never closed.
- Other socket or unexpected probe failure: `error`.

Observations are keyed by hostname/IP/port/protocol. Open endpoints on different
IPs no longer collapse. Closed/unknown/error rows are persisted as service
observations; they do not enter the legacy open-only findings list.
No UDP, raw packets, credential attempts or exploitation were added.

## Service model

`ServiceObservation` contains an observation UUID, hostname, IP, TCP port,
protocol, outcome, service name, observed banner/version, confidence, source,
timestamp, error, deterministic exposure class, technologies and HTTP/TLS evidence.

Port-number service names remain hints at confidence 30. A recognized compatible
banner/version raises collector confidence to 85 and records `service-banner` as
source. An unrelated product banner cannot supply a version for a fixed service
hint. Initial greetings are read without speculative protocol commands; SSH
greetings are now collected. OpenSSH and MariaDB product hints are retained
separately from SSH/MySQL transport labels. Confidence is a heuristic score, not
a measured probability, ownership proof or verification that a banner is truthful.

Each open IP/port is inspected independently. HTTP ports 80/443/8443 and other
existing eligible candidates no longer stop after the first responding service.
Passing an explicit empty port list triggers no HTTP fallback; the legacy
unspecified-list helper still supports its standard candidates.

## Technology model

`Technology` retains hostname, IP, port, protocol, collection source, timestamp,
name, observed version, confidence and evidence. Header, generator, asset marker
and existing bounded path fingerprints remain in use; service banners contribute
product observations. No new CPE/CVE matching or intelligence provider was added.

HTTP observations retain status (including 401/404), bounded headers, cookie
names, page title, source, timestamp and outcome. Cookie values and `Set-Cookie`
values are excluded from retained HTTP evidence. Successful HTTP collection is
`PASS`; this does not assert that the endpoint is secure. Path query failures are
retained as technology errors and degrade technology completeness even when the
main HTTP response succeeds. Response/body limits, pinned resolution and disabled
redirects remain in force. HTTPS response collection can inspect an untrusted
certificate; trust is reported separately by TLS inspection.

## TLS behavior

Each eligible endpoint retains subject, issuer, SANs, validity dates, hostname
match, negotiated protocol/cipher, check state, certificate state and chain trust.
Certificate states are `VALID`, `EXPIRED`, `NOT_YET_VALID`,
`HOSTNAME_MISMATCH`, `UNKNOWN`, or `ERROR`. Multiple simultaneous problems remain
in the problems list even when one primary state takes precedence.

The first handshake collects certificate evidence, including invalid certificates.
A second handshake uses the default system trust context against the same pinned
IP and original hostname. Trust becomes true only if verification succeeds and
the certificate bytes match the inspected certificate. Overall `PASS` requires
valid dates/name, verified trust and no detected problems. Trust rejection is
`FAIL`; timeouts/transport failures or a changed certificate cannot produce PASS.
Handshake timeout is UNKNOWN; other initial handshake/parse failures are ERROR.
Standalone certificate inspection cannot establish chain trust.

`VALID` describes the inspected dates/name; read it together with `check_state`
and `chain_valid`. The Services panel shows certificate state, check outcome and
trust together. Near-expiry/weak-protocol/cipher warnings remain existing policy
failures. Only the negotiated protocol/cipher is inspected; no suite enumeration
or STARTTLS was added. Default Python trust behavior is documented in the
[Python SSL reference](https://docs.python.org/3/library/ssl.html).

## Email security behavior

SPF/DMARC/MX preserve `EXISTS`, `ABSENT`, `TIMEOUT`, `ERROR`, and `UNKNOWN`,
with record evidence and query errors. Failed resolution never becomes an asserted
missing policy. Explicit per-check PASS/FAIL/UNKNOWN/ERROR outcomes accompany the
existing policy diagnostics. Email source and timestamp are retained.

## DKIM design

`RECON_DKIM_SELECTORS` is an explicit comma-separated selector list. Queued scan
policy snapshots retain the list; older policies default to no selectors rather
than silently adopting later configuration. The collector accepts at most ten
unique selectors, at most 100 safe characters each with bounded DNS labels.
Only those selector TXT records are queried, using the existing resolver/timeouts
and scan deadline. No generic selector brute force or foreign-domain lookup occurs.

- No selectors: `DKIM_SELECTOR_REQUIRED`, check NOT_ASSESSED.
- One key-shaped non-revoked record with supported tags: `DKIM_PRESENT`.
- No suitable publication at checked selectors: `DKIM_NOT_OBSERVED`.
- Timeout/unknown query: UNKNOWN; resolver failure: ERROR.

Per-selector outcomes and raw records are retained, including mixed results.
An inconclusive selector keeps the aggregate inconclusive rather than claiming
complete coverage. Publication detection checks tag structure and base64-shaped
key content; it does **not** cryptographically parse keys, validate key strength,
verify a signed message or establish outbound signing coverage. Neither absent
selectors nor revoked/malformed publications produce a global "DKIM missing"
finding. Selectors and message verification are distinct in
[RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html).

## Risky service handling

Exposure classes use the existing centralized risky-port configuration:
open listed endpoint → `REVIEW_REQUIRED`; other open endpoint → `OBSERVED_OPEN`;
closed → `NOT_EXPOSED`; unknown/error → `UNKNOWN`.
SSH is currently outside that configured risky-port set and remains observed
open, not automatically risky. No final risk model, weights or attack paths changed.

## Digital Footprint integration

Service observations link to the persistent Phase 3 hostname asset, the assessment
footprint observation and the assessment asset UID where available. IP and port
are retained within the endpoint evidence. Collection and inventory writes occur
inside the existing fenced assessment/job transaction. Exposure cannot promote
association confidence, confirm ownership, grant authorization or expand scope.
Passive discovery remains separate from permission to probe.

Completeness retains per-host and aggregate ports/HTTP/TLS/email/technology states,
plus explicit DKIM assessment state. Unresolved, failed, cancelled and truncated
work remains partial/unknown. Service evidence and TLS uncertainty retain source,
timestamp and status in normalized provenance. Evidence timestamps take precedence
over the final assessment timestamp when available.

## Files changed

Phase 4 changes in this already modified workspace are limited to:

- `reconai/core/models.py`, `exposure.py`, `database.py`, `migrations.py`.
- `reconai/core/orchestrator.py`, `provenance.py`, `config.py`, `policy.py`.
- `reconai/scanners/ports.py`, `tech.py`, `tls.py`, `email_security.py`.
- `reconai/version.py`, `.env.example`.
- `web/access.py`, `web/app.py`, `web/static/js/main.js`.
- `tests/test_exposure_phase4.py`, `test_access_control.py`, `test_phase1.py`,
  `test_orchestrator.py`, `test_scan_workflow.py`, `tests/browser/test_dashboard.py`.
- `scripts/verify_phase4_upgrade.py`, `docs/PHASE4_UPGRADE_DRILL.json`, this handoff,
  `docs/RECONAI_ROADMAP.md`, `docs/OPERATIONS.md`, `README.md`.

Other existing modifications/untracked files belong to earlier work and were
preserved. No commit or deployment was performed.

## Database changes

Additive `exposure_services` table stores endpoint payloads plus indexed scan and
asset associations, source, timestamp, outcome and confidence. Foreign keys attach
the scan and available Phase 3 asset/assessment observations. Existing technologies
gain nullable IP/port/timestamp and source/protocol metadata. Existing assessment
snapshots and legacy API fields remain readable. The authenticated endpoint
`GET /api/scan/<id>/exposure` returns services, email and completeness, with linked
asset identifiers; all read roles can access it, anonymous requests are denied.

## Migration changes

Migration 4 is transactional and additive; published migrations 1–3 are unchanged.
It backfills only retained raw port snapshots with deterministic observation IDs.
Unknown legacy IPs stay null, source is labeled legacy, and collection time falls
back to the recorded assessment time when needed. Missing HTTP/TLS-to-port evidence
is not invented. Reinitialization is idempotent. Corrupt required history fails
the upgrade transaction rather than silently dropping rows; failure rollback is tested.

The actual-source drill creates a new verified online backup and upgrades only a
copy twice. It preserves original columns/rows, verifies SQLite integrity/foreign
keys and records versions 1–4. This source retained 12 assessments, 32 assessment
assets, 56 findings, 18 technologies, three jobs and seven AI outcomes. Only one
raw snapshot exists, so the conservative backfill creates two endpoint rows.
See [upgrade evidence](PHASE4_UPGRADE_DRILL.json). The source database was not migrated.

Before activation, stop server/workers and retain a verified backup. Start
`.venv\Scripts\python.exe -m web.app` from `D:\ReconAI` to migrate before workers.
Restore a pre-upgrade database with matching code for rollback; no automatic
downgrade is supplied. See [operations](OPERATIONS.md).

## Tests added

- Phase 4 backend regressions: TCP mixed outcomes, multiple IPs, separate services,
  compatible banner/version confidence, product technologies, per-port HTTP/TLS,
  response/header/cookie provenance, deterministic exposure classes, failure
  isolation, certificate dates/name, trust rejection/timeouts/changed certificate,
  SPF/DMARC/MX DNS outcomes, honest bounded DKIM, asset links, persisted round trips,
  partial completeness/provenance, technology path failures, revoked/public-IP
  boundaries, legacy backfill, idempotency and migration rollback.
- Three real-identity role cases for exposure reads and unauthenticated denial.
- Browser workflow verifies multiple services/IPs, TLS uncertainty, selector-required
  DKIM, safe banner rendering and API agreement. Existing browser regressions remain.
- Existing success fixtures explicitly declare technology completeness; the empty
  selected HTTP port list test now requires no unrequested fallback probes.

## Tests passed

- Final full backend: **518 passed** in 23.11 seconds; **83.50% coverage**
  (existing gate: 70%). Includes 43 Phase 4 cases and three added identity cases.
- Final full browser: **20 passed** in 57.43 seconds, without retries. The earlier
  full 20-test run also passed. Local-only request guards and browser error checks
  remained enabled.
- Final affected scanner/orchestrator/persistence/upgrade group: **76 passed**.
- Ruff E4/E7/E9/F passed on application source, changed identity/browser tests,
  the Phase 4 regressions and upgrade script.
- `npm run check` passed for all five existing JavaScript modules.
- Actual-database backup-copy upgrade drill passed with schema versions 1–4,
  all original rows preserved, integrity OK, zero foreign-key violations and
  repeat initialization successful. Backup:
  `D:\ReconAI\backups\phase4-before-upgrade-e75c5609815b.sqlite3`.
- Browser Services screenshot inspected:
  `D:\ReconAI\test-artifacts\browser\phase4-services.png`.

Earlier integration runs caught the former HTTP empty-list fallback expectation
and success fixtures missing technology completeness. They were corrected to the
explicit new contracts; no failures were hidden through retries or weaker gates.

## Known limitations

- Bounded curated TCP scans are observations at collection time, not proof of
  ongoing reachability or full port/protocol coverage. Filtered traffic is unknown.
- Existing active address cap is four per host. Exceeding it now explicitly marks
  the assessment partial; retained DNS evidence can contain additional answers.
- Unknown legacy endpoint IPs, missing raw snapshots and old incomplete checks
  cannot be recovered by migration. No active re-probing occurs during upgrade.
- A host pipeline cancelled mid-flight may lose its unfinished local observations;
  completed host results are preserved, and unfinished coverage remains unknown.
- TLS uses two bounded handshakes and the machine's trust store. No revocation
  service, certificate transparency validation, cipher enumeration or STARTTLS
  coverage is claimed. Load-balanced certificate changes remain inconclusive.
- Header/banner/technology hints can be spoofed. No exploit verification is done.
  Response headers may contain sensitive application metadata; evidence storage
  retains existing access controls. Cookie values are deliberately excluded.
- Email checks do not recursively evaluate SPF includes, verify signed mail, or
  enumerate selectors. A published key-shaped record is publication evidence only.
- Existing assessment/detail APIs return retained observations together; no new
  pagination, enterprise scale qualification or dashboard redesign was performed.
- Verification uses isolated mocks and local browser servers. No live external
  scan, public target traffic, real model call or production qualification is claimed.

## Cross-phase dependency fixes

Each item is a **CROSS-PHASE DEPENDENCY FIX**, restricted to Phase 4 compatibility:

- Phase 2 persistence/provenance/policy add endpoint evidence, selectors and
  completeness while retaining fenced commits, job contracts and old APIs.
- Phase 3 integration links exposure to canonical inventory without changing
  attribution/review/authorization rules.
- Existing web access classification/read API and Services rendering display
  endpoint states, trust and email uncertainty. No Phase 10 dashboard/2D/3D redesign.
- Pipeline provenance label becomes `v4-exposure`; existing risk and AI validation
  versions are unchanged. No CVE, NVD, CPE matching, risk or AI feature expansion.

## Remaining work

No implementation work remains against the Phase 4 completion gate. Activate
locally with the normal restart/backup procedure when ready. Later-phase
intelligence, risk, dashboard and production qualification remain separate work.

## Recommended next phase

Phase 5 — Vulnerability Intelligence requires explicit approval. STOP after Phase 4.
