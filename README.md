# ReconAI v1.0.1

ReconAI is an AI-powered external attack-surface intelligence platform for
authorized defensive assessment. It connects external footprint, exposure,
vulnerability intelligence, transparent risk, evidence-backed modeled attack
paths, remediation Path Impact, AI explanation, visual investigation, history and
reporting. It is not a penetration-testing framework or proof of compromise.

## Start here

- [Phase 16 evidence-quality evaluation](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 16 - Evidence Quality Results and Remaining Limits.md>) — scoped ground truth, real loopback checks, uncertainty counts and exclusions.

- [Phase 15 product journeys and verification](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 15 - Product Journey Improvements and Test Results.md>) — first use, session-scoped context, recovery guidance and remaining human acceptance.

- [Current product and architecture index](docs/product/ARCHITECTURE_AND_DOCUMENT_INDEX.md) — current capabilities, evidence and historical-document boundaries.
- [Phase 14 baseline acceptance](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 14 - Verification Results and Remaining Work.md>) — full local validation and remaining qualification gates.

- [Installation](docs/INSTALLATION.md) — Python 3.12, setup and first login.
- [User guide](docs/USER_GUIDE.md) — assessment to evidence, 3D/2D, AI and reports.
- [Admin guide](docs/ADMIN_GUIDE.md) and [operations](docs/OPERATIONS.md).
- [Deployment checklist](docs/DEPLOYMENT_CHECKLIST.md) and [release checklist](docs/RELEASE_CHECKLIST.md).
- [Known limitations](docs/KNOWN_LIMITATIONS.md), [troubleshooting](docs/TROUBLESHOOTING.md), [demo](docs/DEMO_GUIDE.md).
- [Architecture](docs/ARCHITECTURE.md), [security](docs/SECURITY.md), [canonical roadmap](docs/RECONAI_ROADMAP.md).

## Quick start — Windows PowerShell

Run from the extracted project directory. Do not open `web/templates/index.html`
directly; the server supplies its assets and authenticated APIs.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env; no API key or model is required to read saved assessments.
.venv\Scripts\python.exe -m web.serve --check
.venv\Scripts\python.exe -m web.serve
```

Open [the local application](http://127.0.0.1:5000/). On the server machine,
create the first administrator with your own strong password. In Administration,
create accounts and approve authorized target scopes with expiry dates. Confirm
[readiness](http://127.0.0.1:5000/health/ready). Stop with Ctrl+C before changing
database/release configuration. Linux uses `.venv/bin/python`.

Waitress is the supported release server: one process, four HTTP threads by
default, an embedded two-scan worker and SQLite on local disk. It binds loopback
by default. Shared access requires the documented HTTPS reverse proxy pattern;
`python -m web.app` is an explicit Flask development alternative.

## What you can investigate

| Area | What it provides |
| --- | --- |
| Digital Footprint | Persistent names/IPs, evidence relationships, attribution and separate analyst review |
| Exposure | Per-endpoint TCP outcomes, observed technologies, HTTP/TLS/email evidence and coverage |
| Vulnerabilities | NVD/CISA context, conservative applicability, confidence and freshness |
| Posture | Saved Finding/Asset/Overall Risk, inverse Security Score, factors, contributors and completeness |
| Attack Paths | Saved typed relationships, AP IDs, conditional external opportunity paths and supported MITRE mappings |
| Remediation | RM IDs and saved priority, Finding Risk, Path Impact, independent modeled before/after effects |
| AI Analysis | Explicit Ollama or DeepSeek explanation; deterministic fallback and saved revision provenance |
| History | Evidence-aware comparison and trends; missing checks never become resolution |
| Reports | Distinct Executive and Technical PDFs with explicit optional AI revision/history baseline |

## Authorized assessments

Use **New scan** for an administrator-approved target and a permission reference
that names it. Up to 20 targets can be queued per batch; profiles and host counts
are bounded. Private/loopback/link-local/metadata targets remain blocked. Scope
approval and an authorization string do not establish legal permission.
Only scan targets you own or have explicit permission to assess.

```powershell
.venv\Scripts\python.exe -m reconai.cli --version
# Only after setting a target-scoped SCAN_AUTHORIZATION_REF:
.venv\Scripts\python.exe -m reconai.cli scan your-authorized-domain.example --limit 5 --no-bruteforce
.venv\Scripts\python.exe -m reconai.cli history
.venv\Scripts\python.exe -m reconai.cli report 1 --type executive --output executive.pdf
```

CLI is a trusted local operator tool protected by OS permissions, not web roles.
Nmap is not required: collection uses bounded TCP-connect, HTTP, TLS and DNS
adapters. No raw sockets, exploit execution or credential attacks are added.

## AI, history and reports

Ollama is the default (`llama3.1:8b`). Install/pull it separately, then run
`python -m reconai.cli ai status`. Opening an assessment never generates AI.
DeepSeek must be explicitly selected with a key; context leaves the workstation.
Remote Ollama also crosses a network boundary. See the admin/privacy guides.

Use **History** to select an earlier assessment of the same target. Different
score versions do not produce a numeric delta. Use **Reports** to choose the
audience and optional explicit saved AI revision/baseline. Reports never scan,
call providers, regenerate AI, rescore or rewrite saved snapshots.

## Offline demo and tests

```powershell
.venv\Scripts\python.exe scripts/create_demo.py --output demo-data/clp.sqlite3
$env:RECON_DB_PATH="$PWD/demo-data/clp.sqlite3"
.venv\Scripts\python.exe -m web.serve
```

This is **SYNTHETIC DEMO DATA**, not real scan evidence; no provider is contacted.
Use a new filename. See the demo guide for the presentation and fallback paths.

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest tests --ignore=tests/browser --cov=reconai --cov=web
$env:PLAYWRIGHT_BROWSERS_PATH="$PWD/.cache/ms-playwright"
.venv\Scripts\python.exe -m playwright install chromium
.venv\Scripts\python.exe -m pytest tests/browser
npm ci --ignore-scripts
npm run build
npm run check
.venv\Scripts\python.exe -m ruff check --isolated --select E4,E7,E9,F .
```

Node is needed for frontend rebuilds/tests, not normal operation; local graph
assets are included. Python dependencies are pinned. Dependency audits and
coverage results are recorded in the final handoff; tests use isolated fixtures.

## Storage and project structure

Set `RECON_DB_PATH` to a protected absolute local-disk path for deployment.
Default: `data/reconai.db` under the checkout. Back up before upgrades; restore
with matching code. Never publish `.env`, databases, backups, logs or evidence PDFs.

`reconai/core/` owns pipeline, persistence and deterministic engines;
`reconai/scanners/` collects bounded observations; `reconai/ai/` explains saved
facts; `reconai/reports/` renders saved evidence; `web/` serves the dashboard;
`scripts/` provides build/demo/recovery verification; `tests/` contains regressions.
`reconai/version.py` is the authoritative application version.

Risk is heuristic, not breach probability. Unknown coverage stays unknown;
modeled paths/fixes are not exploitation or deployed remediation. SQLite,
large 3D scenes and PDF outputs have practical bounds. No enterprise capacity,
accessibility or security certification is claimed. See the authoritative
[limitations](docs/KNOWN_LIMITATIONS.md) before evaluation or deployment.

### Phase 17 evidence case

[Open the generated case report](test-artifacts/phase17/delivered/case.html) or read [the case study, verification results and remaining gate](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 17 - Path Evidence Case Study and Verification Results.md>). This is a synthetic path model plus a separate measured loopback HTTP change; full public-endpoint reassessment remains open. Reproduce with `python -m lab.phase17_case --output test-artifacts/phase17/new-run`.

### Phase 18 AI qualification

Live Llama remains **unqualified**: the new local smoke request timed out and returned a labeled fallback. A twenty-case offline corpus passes, and the legacy uncertainty wording is corrected in `ai-fallback-3`. See [the evaluation card and remaining qualification](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 18 - AI Evaluation Card and Remaining Qualification.md>).

### Phase 19 team workflow

Open **Team Work** (`/team`) to assign saved recommendations, set due dates, record handoffs, save target views and inspect durable job events. Workflow state never changes saved detection evidence. Schema 10 is additive and loads through normal application initialization; back up before deployment. Recurring scans and external notifications are not shipped. See [the workflow guide](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 19 - Team Handoff and Daily Workflow Guide.md>) and [implementation/verification results](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 19 - Team Workflow Implementation and Verification Results.md>).

## Phase 20: local operations and measured limits

Completed AI responses now have bounded in-memory retention; saved AI revisions remain authoritative. Read-only operational diagnostics are available through `scripts/inspect_operations.py --database <explicit-path>`. The offline `scripts/qualify_phase20.py --output <new-project-directory>` experiment measures synthetic persistence, reads, reports, queue admission and restore. It performs no scanning or model generation.

See [capacity results and open deployment gates](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 20 - Capacity Results and Deployment Qualification.md>) and the [operator/backup runbook](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 20 - Deployment Backup and Operator Runbook.md>). Larger-workload failures are retained; this is not a production capacity certification. Phase 21 review materials are available; production acceptance remains open.

## Phase 21: examiner review build

The dated review archive has its own SHA256, REVIEW_MANIFEST.json and REVIEW_STATUS.json. It retains application version 1.0.1 but is not the earlier 1.0.1 release and is not approved for production. Start with REVIEW_GUIDE.html in the archive. Current handoffs are rendered there as portable HTML; historical local paths remain plain text.

The local examiner pack is at `output/phase21/START-HERE.html`. It contains slides, a poster, synthetic report examples and automated fallback recordings. See the [Phase 21 handoff](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 21 - Review Build Delivery and Remaining Acceptance.md>) for checks and remaining gates.
