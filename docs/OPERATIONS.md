# ReconAI v1.0 operations

Supported serving: [one Waitress process](DEPLOYMENT.md), local SQLite, optional
Ollama/explicit DeepSeek, browser clients. Use the same protected environment and
database path on every restart. Do not mix application versions or run multiple
web instances. See [admin guide](ADMIN_GUIDE.md) for settings/roles.

## Start, stop, restart

```powershell
.venv\Scripts\python.exe -m web.serve --check
.venv\Scripts\python.exe -m web.serve
```

`--check` is read-free configuration validation. Startup binds the listener,
initializes/migrates the database, then starts the embedded worker; readiness
follows initialization. Port conflicts cannot start scans. Log events include
`startup_ready`, initialization and `shutdown`; failures prevent serving.
Ctrl+C requests normal shutdown, stops admission and drains bounded HTTP/worker
work. Long-running AI threads are not durably resumed. Avoid forced termination.
After exit, restart the same command and verify `/health/ready` and job states.

The CLI report command requires an initialized schema. To initialize without a
listener/worker: `python -m web.serve --init-only`. Plain web import performs no
migration or scan-thread startup. Direct Flask development startup is explicit
and is not the supported shared release deployment.

## Durable jobs and AI receipts

Two concurrent scans per supported worker; queue limit 100, batches up to 20.
Valid queued requests retain settings. Claims use a 30-second lease/10-second
renewal. Expired pre-execution claims have at most three preparation attempts;
interrupted RUNNING work fails rather than automatically rescanning. Cancellation
is durable/cooperative; partial evidence can remain. Check authorization and
confirm the prior worker is stopped before explicit resubmission.

API submission may use `Idempotency-Key` for the same settings; conflicting reuse
returns 409. AI generation is independent, explicit and bounded: eight active
receipts, one process-local model generation lock. Completed revisions survive;
in-flight inference is not replayed. Four-hour stale receipts fail on inspection
or admission. Explicit retry never overwrites an earlier committed revision.

## Database, backup and restore

`RECON_DB_PATH` should be an absolute protected local-disk file. The parent must
permit WAL/SHM creation. Schema ledger is **1–9**. Do not edit migration rows,
delete old snapshots or enable mixed-code access. Verify on a copy, not by
initializing the source merely for a test.

Use unique destinations in a restricted, existing backup directory:

```powershell
New-Item -ItemType Directory -Force backups | Out-Null
.venv\Scripts\python.exe -m reconai.core.backup --source data/reconai.db --output backups/pre-upgrade-unique.sqlite3
```

Substitute your configured source path. Online SQLite backup includes committed
WAL data, validates integrity, uses a 120-second deadline and refuses overwrite.
Publication uses hard links, or same-directory no-overwrite rename on Windows
when hard links are denied. Backups contain sensitive evidence and account data.
Protect a copy on a separate device/service; choose retention/RPO/RTO with the
operator. No automatic backup schedule or off-host service is installed.

Restore procedure:

1. Stop every HTTP/worker process. Preserve the current DB and its `-wal`/`-shm`
   together in a private recovery directory. Do not discard them.
2. Choose matching application code and a verified backup. Restore to a **new**
   path first using the same backup command (`--source backup --output restored`).
3. Point `RECON_DB_PATH` to the restored copy; run initialization/startup and
   verify integrity/schema/readiness, expected assessment counts/evidence and users.
4. Review queued/interrupted work; accept recovery before resuming submissions.
5. If unsuccessful, stop the restored instance and return to the preserved
   original code/database environment. Never copy a lone main DB over active WAL.

Canonical verification on a source backup/copy:

```powershell
.venv\Scripts\python.exe scripts/verify_phase13_release.py --source data/reconai.db --output .test-tmp/recovery-review.json
```

This uses development pypdf for PDF acceptance, restores/upgrades a separate copy
twice, compares all original rows/columns and checks integrity/foreign keys. No
source migration; private copies remain under `.test-tmp`. Use the actual backup
and host procedure before relying on operational recovery.

## Upgrade and rollback

Stop all processes, retain a verified backup plus the matching release/checksum
and private configuration, then initialize/start the new release. Migrations
1–9 are ordered/transactional; unknown/newer or inconsistent schemas are refused.
An upgrade failure rolls back. Fix the cause before retry; do not mark versions
applied manually. No automatic downgrade: rollback needs the matching earlier
code and pre-upgrade backup. Historical scores/AP/RM/AI outputs are not backfilled.

## Health, logs and metrics

`GET /health/live`: process only. `GET /health/ready`: required tables/latest schema
and database readability. Anonymous probes contain generic status, no paths or
credentials. Readiness does not certify model/provider availability, disk capacity,
worker liveness or assessment correctness. Monitor disk/WAL growth externally.

Foreground release logs go to stderr. Capture them using your supervisor into
restricted, rotated storage. HTTP completion records use JSON with timestamp,
server-generated request ID, endpoint, status and duration; no body/query/cookie
or Authorization header is recorded. Release/root logs are text with context;
operator exceptions retain stack detail. Configured NVD/DeepSeek/session/OIDC
secrets and bearer-shaped authorization text are redacted by formatters. Unknown
secrets or sensitive target evidence cannot be guaranteed absent; restrict logs.

`X-Request-ID` correlates failures. Process counters at
`app.extensions['request_metrics'].snapshot()` reset on restart; no public metrics
endpoint or cluster aggregation is introduced. Configure alerts externally if needed.

## AI and reports

Restart after provider/model changes. `python -m reconai.cli ai status` probes the
selected endpoint; explicit generation is a separate analyst action. Ollama may
be remote. DeepSeek requires explicit selection/key and HTTPS; never run a cloud
acceptance using sensitive evidence without authorization. Fallback is labeled.
See [admin acceptance steps](ADMIN_GUIDE.md).

Reports are authenticated read-only, synchronous and on demand; no retained server
PDFs. Explicit saved AI revision/history baseline only. Long content is bounded;
over-120-page/30-MB reports fail safely. Protect downloaded/CLI PDFs and avoid
shared caches. Never regenerate historical security models to fix a report error.

Common failures and recovery actions: [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
Deployment/release acceptance: [DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md),
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md). Limits: [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).
