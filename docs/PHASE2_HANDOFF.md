# Phase 2 handoff — 2026-10-12

## Phase

Phase 2 — Core Platform & Data Model, from [the canonical roadmap](RECONAI_ROADMAP.md). The Phase 0 audit and Phase 1 handoff were reviewed before implementation. No Phase 3 work was started.

## Status

COMPLETE. The canonical roadmap records completion. Work is stopped; Phase 3 has not started and requires explicit approval.

## Objectives completed

1. Replaced unversioned additive initialization with ordered SQLite migrations recorded in `schema_migrations`.
2. Preserved existing integer scan, asset, finding and job keys. Added assessment UUIDs, job UUIDs, execution identity, asset observation UUIDs and observation UUIDs. Existing deterministic finding IDs remain compatible.
3. Persisted profile, host limit, enabled checks, port list, scope snapshot, non-secret configuration, feature flags, scanner timeouts, resolver settings and pipeline version. Context-local execution settings let queued work use its captured tuning without changing another scan's configuration.
4. Persisted aggregate and per-host completeness for DNS, ports, HTTP, TLS, email, CVE and AI. Unknown or failed coverage cannot imply a clean assessment. A successful IPv4 lookup does not hide a failed IPv6 lookup.
5. Added observation provenance with source, target, timestamp, provider, explicit state and retained evidence. Existing confidence fields remain in the observation/finding inputs.
6. Stored risk score, engine version, calculation timestamp, full finding inputs, path inputs and score breakdown together. Historical summaries use the stored score; legacy missing breakdowns stay unavailable rather than being reconstructed under current code.
7. Defined job, scan and check state enums and guarded state transitions.
8. Added transactional claims, worker identity, fresh claim tokens, claim timestamps, lease expiry and renewal. A stale token cannot start, report progress or commit evidence for an active claim.
9. Preserved valid queued work across restart. Expired claims before execution enter bounded recovery; interrupted running work fails explicitly and is not automatically rescanned.
10. Limited automatic retries to side-effect-free preparation before execution. Maximum three claims with bounded exponential backoff. Errors after scanning starts cannot enter automatic retry.
11. Added optional submission idempotency keys with request fingerprints. Concurrent duplicate submissions return the same jobs; reusing a key for different settings is rejected. Assessment and execution uniqueness prevent duplicate result rows.
12. Persisted cancellation intent and checked it from the worker. Cooperative cancellation can retain a partial assessment while finishing the job as CANCELLED.
13. Removed scan-thread creation from web import. Added explicit startup/shutdown controls and a standalone worker entry point.
14. Made assessment commit and terminal job publication one fenced transaction. AI attachments likewise update their completeness and provenance atomically; failed replacement saves retain the previous committed attachment and report failure.

## Files changed

Paths are relative to `D:\ReconAI`. The checkout contained substantial pre-existing uncommitted work; this list identifies this phase's edits only.

- New core modules: `reconai/core/migrations.py`, `reconai/core/execution.py`, `reconai/core/provenance.py`, `reconai/core/worker.py`.
- Existing core: `reconai/core/database.py`, `reconai/core/jobs.py`, `reconai/core/models.py`, `reconai/core/policy.py`, `reconai/core/config.py`, `reconai/core/orchestrator.py`, `reconai/version.py`.
- Scanner configuration consumers: `reconai/scanners/cve.py`, `reconai/scanners/email_security.py`, `reconai/scanners/ports.py`, `reconai/scanners/subdomains.py`, `reconai/scanners/tech.py`, `reconai/scanners/tls.py`.
- Existing web integration: `web/app.py`, `web/static/js/main.js`.
- New regressions: `tests/test_platform_phase2.py`.
- Existing test compatibility: `tests/test_correctness_phase1.py`, `tests/test_jobs.py`, `tests/test_orchestrator.py`, `tests/test_resilience_phase2.py`, `tests/test_scan_workflow.py`, `tests/test_web_api.py`, `tests/test_web_errors.py`, `tests/test_access_control.py`, `tests/browser/conftest.py`, `tests/browser/test_dashboard.py`.
- Documentation and generated verification evidence: `README.md`, `.gitignore`, `docs/OPERATIONS.md`, `docs/RECONAI_ROADMAP.md`, `docs/PHASE2_HANDOFF.md`, `docs/PHASE2_UPGRADE_DRILL.json`, `docs/PHASE2_VERIFICATION.md` (historical banner only).

## Architecture changes

- SQLite remains the durable queue and assessment store; no broker, new framework or external dependency was added.
- Migration, execution contracts, observation metadata and worker lifecycle have separate small modules.
- Claim tokens fence writes. Running jobs with expired leases cannot commit. Recovery never starts another scan attempt for an interrupted RUNNING job, so an old process cannot race an automatic replacement scan.
- Assessment evidence, metadata, provenance and job result publication commit together. Cancellation intent is read from SQLite rather than a process-local flag.
- Pipeline version is now `v2-platform`. Risk engine remains `v2-monotonic`; analysis validation remains `v3-references`. No scoring model or AI capability was added.
- Public job APIs exclude request payloads, claim tokens and submission fingerprints. Existing response fields and numeric IDs remain available.

## Database changes

Schema version 1 establishes the legacy schema and its previous additive columns. Version 2 adds:

- `scans`: assessment UUID, execution ID, policy JSON, completeness JSON and scoring provenance JSON; unique assessment/execution indexes.
- `assets`: persistent UUID for each assessment's asset observation. This is not the Phase 3 cross-scan inventory identity or attribution model.
- `jobs`: job UUID, immutable execution request, submission identity/hash, owner/token, claim and lease times, attempts/limit, backoff availability and cancellation intent; unique job/submission indexes.
- `observations`: assessment-linked evidence provenance with persistent observation IDs and an assessment index.
- `schema_migrations`: ordered applied versions and timestamps.

Old evidence and integer keys are preserved. Missing old policy, coverage and score provenance remain unknown. Migration does not invent successful historical checks or rewrite historical risk scores.

## Migration design

- Acquire `BEGIN IMMEDIATE`, validate contiguous known versions, then run each missing migration in order. Bootstrap tables, DDL, backfills and version records commit together.
- Avoid `executescript` because its implicit transaction handling can break migration atomicity. Execute complete SQL statements individually, including triggers.
- Any failure rolls back the upgrade, including schema edits and version rows. A newer unknown schema is refused rather than modified.
- Initialization is repeatable. Normal local startup upgrades before the worker starts. The original local database was not altered by the verification drill.
- No automatic downgrade is provided. Stop all HTTP and worker processes before upgrading or restoring. Do not mix old and new application binaries against one database. Take a verified online backup before upgrading. On failure, retain the old database, resolve the cause and rerun initialization; if reverting releases, restore the verified pre-upgrade snapshot together with the matching application version. See [operations](OPERATIONS.md).

The upgrade drill used a backup of the actual local database, upgraded the copy twice, compared every original column and row, and passed SQLite integrity and foreign-key checks. Preserved: 12 assessments, 32 assets, 56 findings, 18 technologies, 3 jobs, 1 observation blob, 7 AI outcomes, 3 cache entries and 3 audit events. See [machine-readable drill evidence](PHASE2_UPGRADE_DRILL.json). The verified backup is `D:\ReconAI\backups\phase2-before-upgrade-4f6e7c2d23.sqlite3`.

## Worker lifecycle changes

- Importing `web.app` starts no scan thread. A subprocess regression checks this.
- `python -m web.app` calls `initialize_application()` to migrate and start the local embedded worker, then calls `stop_worker()` on normal exit.
- Embedders can call `initialize_application(with_worker=False)` for HTTP only and run `python -m reconai.core.worker` separately against the same configured SQLite database.
- The default embedded HTTP integration can lazily start the worker on submission for compatibility. Explicit initialization is necessary to resume queued work at server startup without waiting for a submission.
- Worker shutdown stops claiming jobs, lets cancellation-aware work unwind, then cancels remaining tasks after a bounded wait. Queued jobs stay queued. Interrupted execution fails or retains a committed partial assessment. Abrupt process termination is handled through lease recovery.
- Each worker defaults to two concurrent scans, 30-second leases and renewal every 10 seconds. Concurrency is per worker, not a global deployment capacity guarantee.

### Allowed transitions

| From | To | Condition |
| --- | --- | --- |
| QUEUED / RECOVERABLE | CLAIMED | Atomic claim, available backoff, attempts below three, no cancellation |
| CLAIMED | RUNNING | Current unexpired token, authorization still valid |
| CLAIMED | RECOVERABLE / FAILED | Retryable preparation failure; limit determines outcome |
| RUNNING | COMPLETED / PARTIAL | Matching durable assessment committed under the current token |
| Active state | CANCEL_REQUESTED | Durable cancellation request |
| CANCEL_REQUESTED | CANCELLED | Cooperative completion or lease recovery |
| CLAIMED / RUNNING | FAILED | Non-retryable failure or interrupted running execution |
| Terminal state | No revival | Late progress, completion, failure and cancellation cannot revive work |

Legacy unconfigured job methods remain compatible for old internal consumers; persisted durable jobs require the claim path and execution linkage.

## Recovery behavior

| Situation | Recovery |
| --- | --- |
| Valid queued request after restart | Preserved and claimed with its original settings |
| Live claim or running lease | Left with its owner |
| Expired CLAIMED lease before execution | RECOVERABLE with backoff, or FAILED after three attempts |
| Expired RUNNING lease | FAILED with an interruption reason; explicit authorized resubmission required |
| Persisted cancellation after restart | CANCELLED once the owner cooperates or the lease expires |
| Crash during assessment commit | SQLite rollback leaves no partial assessment/completion pair |
| Crash after assessment commit | Assessment and terminal job result are already committed together |
| Duplicate submission key | Existing job IDs returned; conflicting settings rejected |
| Legacy queued row without execution settings | Row is preserved; execution fails safely because its original policy cannot be reconstructed |

## Tests added

- 37 new backend regression cases in `tests/test_platform_phase2.py` covering migration order/idempotency/failure/newer-version refusal, claims, leases, recovery, cancellation, backoff/retry limits, submission/execution idempotency, invalid transitions, commit fencing/rollback, policy/completeness/provenance, score history and AI attachment transactions.
- Recovery includes a subprocess that exits without cleanup after starting a job, plus two simultaneous workers contending for one persistent queued job.
- Added one browser workflow proving CLAIMED and RECOVERABLE jobs remain visible as active work.
- Updated existing worker fixtures to exercise the new ownership boundary. Positive coverage fixtures explicitly declare successful checks; the Phase 1 regression suite remains active.

## Tests passed

- Affected suites: 116, 134 and 91-test groups passed during integration; final AI persistence/compatibility group passed 79 tests.
- Final full backend gate: **435 passed** in 32.06 seconds, **81.29% coverage**, above the existing 70% gate.
- Final full browser gate: **17 passed** in 67.26 seconds, without retries. Earlier full 17-test runs also passed without retries.
- Ruff correctness checks and JavaScript syntax checks passed on final application source.
- Actual local database backup/upgrade/data-preservation drill passed.
- Earlier full browser runs passed all 17 workflows without retries. Failures during implementation were fixed, not counted as passing. C: filled during an early run; subsequent runs use D: temporary storage.

## Known limitations

- This qualifies Phase 2 foundations, not production deployment or real-world scanner accuracy. No external scan, real-model acceptance test or deployment load test was performed.
- SQLite is retained for a local deployment. Per-process concurrency, filesystem durability, backup protection, process supervision and mixed-host deployment require later qualification. Remote/shared filesystems are not supported by these results.
- Active network requests cannot be rolled back. Lease fencing prevents stale assessment writes; interrupted running scans are never automatically repeated. An operator should verify an old worker has stopped before manually submitting replacement work.
- Automatic retries cover preparation only. Scanner/dependency failures retain explicit partial/unknown coverage or fail; a new scan requires an explicit submission. Submission deduplication applies when callers provide an `Idempotency-Key`.
- Historical records cannot acquire missing policy or score inputs retroactively. Completeness is conservative, including HTTP/TLS operations whose adapters return no usable observation. Existing history comparison remains conservative; full lifecycle comparison is Phase 11.
- Observation timestamps record evidence collection/assessment completion; this is not a packet-level timestamp or full provider response archive. Attribution relationships and a cross-scan asset inventory remain Phase 3.
- On-demand AI generation keeps its existing process-local admission/queue behavior. Completed attachments, completeness and provenance are durable; in-flight model generation may need explicit regeneration after restart. No new AI job platform or investigation feature was introduced.
- The existing counterfactual/path features still compute under their current engines; this phase preserves historical authoritative scores and does not redesign later-phase analysis.
- C: was full during verification. Test temporary files were moved to ignored `D:\ReconAI\.test-tmp`; user files were not deleted.

## Cross-phase dependency fixes

All items below are **CROSS-PHASE DEPENDENCY FIX** changes required by Phase 2:

- **Existing scanners:** consume captured context-local settings and expose existing check outcomes so persistence can retain actual configuration and uncertainty. No scanner, discovery source, attribution algorithm or detection capability was added.
- **Existing dashboard:** recognize CLAIMED/RECOVERABLE as active queue states. Historical summaries use the saved authoritative score and mark missing legacy breakdowns unavailable. No dashboard redesign or frontend business logic was added.
- **Existing AI attachment storage:** atomically retain outcome provenance/completeness, preserve the previous attachment during refresh and surface persistence failures. No new provider, model capability or narrative feature was added.
- **Existing test fixtures:** replace process-local loop hooks with the durable worker contract and declare successful evidence explicitly. These preserve working previous workflows under the new core platform.

## Remaining work

No Phase 2 work remains against its completion gate. The final gates passed, the canonical roadmap is updated and work is stopped. No later-phase implementation is authorized. Production qualification and remaining audit items stay assigned to their canonical phases.

## Recommended next phase

Phase 3 — Digital Footprint & Asset Discovery, only after explicit approval. Review its canonical scope against these identity, policy, coverage and provenance foundations before implementation.
