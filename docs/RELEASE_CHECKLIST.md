# v1.0.0 frozen release checklist

Repository qualification results are in [PHASE13_HANDOFF.md](PHASE13_HANDOFF.md).
Host-specific tasks remain in [DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md).

## Required release gates

- [x] Final backend suite passes, coverage recorded and critical gaps reviewed.
- [x] Full browser suite passes without retry masking.
- [x] Whole-source configured Ruff correctness profile and JS checks pass.
- [x] Locked graph assets rebuild consistently; dependency audits pass.
- [x] Secrets/private-key review and release-content/privacy review completed.
- [x] Source DB integrity/FK passes; source hash unchanged by drills.
- [x] Backup/restore/upgrade copy preserves rows; migrations 1–9 unchanged.
- [x] Actual Waitress startup/clean exit/restart/readiness on restored copy passes.
- [x] Offline real pipeline/queue workflow passes; no public/cloud calls.
- [x] 3D modes/2D/search/filter/drawer reviewed; limitations recorded.
- [x] AI source/boundary/revision/fallback checked; optional live acceptance separate.
- [x] History uncertainty/version handling and both PDF audiences accepted.
- [x] README, installation, operations, admin/user/security/architecture/demo/
      troubleshooting/checklists and authoritative limitations reviewed.
- [x] Application version source is 1.0.0; semantic engine versions unchanged.
- [x] Source archive allowlist/manifest/checksum validated; clean installation works.
- [x] No `.env`, real database, backup, browser profile, logs or QA artifacts packaged.
- [x] Final handoff states READY/NOT READY and exact assumptions/blockers.
- [x] Roadmap completion matches actual gates; STOP after Phase 13.

## Reproduce core gates

```powershell
.venv\Scripts\python.exe -m pytest tests --ignore=tests/browser --cov=reconai --cov=web
.venv\Scripts\python.exe -m pytest tests/browser
.venv\Scripts\python.exe -m ruff check --isolated --select E4,E7,E9,F .
npm run build
npm run check
.venv\Scripts\python.exe -m pip_audit -r requirements.txt
.venv\Scripts\python.exe -m pip_audit --local
npm audit --audit-level=high
.venv\Scripts\python.exe scripts/verify_phase13_release.py --source data/reconai.db --output .test-tmp/recovery-review.json
git diff --check
```

Install development dependencies/Chromium first. In restricted Windows runners,
local socket/process permissions are needed for asyncio/HTTP/browser/startup tests.
Tests must not migrate the user's database or transmit evidence to cloud providers.

## Package process

`python scripts/build_release.py --output dist/ReconAI-1.0.1.zip --release-type "UI polish / patch release" --base-release 1.0.0` uses an
explicit source allowlist and refuses overwrite. It includes application/assets,
locked dependencies, docs/tests/lab, sample config, deployment example and build/
demo/recovery utilities. It excludes local data/config/backups/cache/QA/agent state.
`RELEASE_MANIFEST.json` lists content hashes. Inspect/test the archive and retain
its SHA-256 outside the archive; checksum is integrity metadata, not a signature.

Extract into a fresh directory, create a new venv, install production requirements,
copy sample config, validate, initialize and start/readiness-check a new database.
No Node or dev packages should be needed for normal serving. Keep secrets and
existing evidence outside the extracted package. Never assume a clean Git state:
the allowlist deliberately includes necessary untracked Phase 0–13 source.

## Post-v1.0 UI patch release

The historical gates above describe the frozen 1.0.0 release. Version 1.0.1
qualification is recorded in [V1.0.1_RELEASE_REVIEW.md](V1.0.1_RELEASE_REVIEW.md),
with changes in [RELEASE_NOTES_1.0.1.md](RELEASE_NOTES_1.0.1.md).
The packaging command writes a new archive, SHA-256 sidecar and release JSON,
and refuses to overwrite any of these destinations. Keep all 1.0.0 artifacts
unchanged. The checksum verifies integrity; it is not a cryptographic signature.
