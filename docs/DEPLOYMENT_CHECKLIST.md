# Deployment checklist — operator acceptance

These are per-host tasks, not claims that this repository has configured your host.

## Before deployment

- [ ] Read known limitations/security/architecture and approve authorized use.
- [ ] Verify release archive checksum/manifest; install in a private directory.
- [ ] Confirm supported Python, browser and local-disk capacity.
- [ ] Decide one-process owner, supervisor, backup retention/RPO/RTO and recovery contact.
- [ ] Preserve any old release/config/database; create a verified pre-upgrade backup.

## Configuration, secrets and data

- [ ] Copy placeholder `.env.example`; store private values with restrictive ACLs.
- [ ] Set absolute restricted RECON_DB_PATH; parent allows SQLite WAL/SHM.
- [ ] Generate stable random session secret for shared use; no test/demo passwords.
- [ ] Run `python -m web.serve --check`; no debug or wildcard proxy trust.
- [ ] Initialize/upgrade only after backup; inspect schema/readiness and expected history.
- [ ] Restore a backup to a separate path and verify original rows and integrity.
- [ ] Keep databases/backups/config/logs/PDFs outside public web storage.

## Network and accounts

- [ ] Bootstrap first admin locally before sharing; create least-privilege users.
- [ ] Keep backend loopback; block direct external backend access.
- [ ] Configure the documented HTTPS proxy with controlled hostname/certificate.
- [ ] Set exact public HTTPS origin and one trusted proxy IP; verify headers replaced.
- [ ] Verify Secure/HttpOnly/SameSite cookies, Host rejection, login/logout and CSRF.
- [ ] Approve only permitted scopes with expiry; verify viewer cannot mutate.

## Startup and smoke test

- [ ] Start one `python -m web.serve` process; inspect startup_ready log.
- [ ] Check live/ready; confirm anonymous assessment access is denied.
- [ ] Check normal shutdown/restart, port release and interrupted-job behavior.
- [ ] Use an authorized fixture/lab workflow; inspect coverage, saved scores/AP/RM.
- [ ] Exercise 3D surface/path/impact and 2D fallback/search/context drawer.
- [ ] Compare two assessments; preserve NOT_REASSESSED/version boundaries.
- [ ] Download/open Executive and Technical PDFs, verify IDs/values/baseline.
- [ ] Confirm logs are private/rotated and backups leave the host safely if required.

## Optional AI acceptance

- [ ] If Ollama is used: exact model installed, status ready, one explicit accepted
      analysis, revision/provenance and saved metric equality checked.
- [ ] If DeepSeek is used: explicit cloud approval/provider/key/HTTPS boundary and
      one controlled synthetic analysis; no automatic local-to-cloud failover.
- [ ] If AI is unavailable: verify clearly labeled fallback and usable reports.

## Rollback

- [ ] Stop all application/worker processes before restoring.
- [ ] Preserve current DB/WAL/SHM and logs privately.
- [ ] Restore verified backup to new path with matching application/config.
- [ ] Verify integrity/readiness/history/accounts before resuming submissions.
- [ ] Record host acceptance results and remaining deployment assumptions.
