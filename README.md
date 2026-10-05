# ReconAI

AI-powered external attack surface intelligence. Give it a domain; it discovers
the organisation's internet-facing assets from public sources only, analyses
them, and produces prioritised findings — the same view an external attacker
would build before an intrusion.

**Status: Phase 1 complete.** The full recon pipeline, deterministic analysis,
persistence and scan history are working. The AI layer and web UI come next.

---

## Quick start

```bash
# One-time setup
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
copy .env.example .env          # then edit .env — see "Configuration"

# Scan a domain
.venv/Scripts/python.exe -m reconai.cli scan example.com

# Review
.venv/Scripts/python.exe -m reconai.cli history
.venv/Scripts/python.exe -m reconai.cli show 1
.venv/Scripts/python.exe -m reconai.cli diff 1 2      # remediation progress
```

On Windows PowerShell use `.venv\Scripts\python.exe`.

---

## ⚠️ Authorisation — read before scanning anything

Scanning infrastructure you do not own is a criminal offence in most
jurisdictions — for example the Computer Crime Act 1997 in the UK, the
Computer Fraud and Abuse Act in the US, or equivalent legislation elsewhere.

The scanner **refuses to run** unless either:

- `SCAN_AUTHORIZATION_REF` is set in `.env` to your written permission
  reference, or
- `RECON_REQUIRE_AUTH=false`, which you should only do for a lab target you
  personally control.

Prefer a domain you own. A third-party domain you have written permission to
test is the fallback. Discovery-only, single source, no exploitation.

---

## Architecture

```
                       ┌──────────────────────────────┐
   domain name  ──────▶│  Certificate Transparency    │
                       │  crt.sh + Cert Spotter       │──┐
                       └──────────────────────────────┘  │
                       ┌──────────────────────────────┐  │   ┌─────────────┐
                       │  DNS brute-force (opt-in)    │──┤──▶│  Asset list  │
                       └──────────────────────────────┘  │   └──────┬──────┘
                                                              │ per host, concurrent
                       ┌───────────────────────────────────────┘
                       ▼
      ┌────────────┬─────────────┬──────────────┐
      │ TCP port   │ HTTP tech   │ TLS/cert     │
      │ scan       │ fingerprint │ analysis     │
      └────────────┴─────────────┴──────────────┘
                       │
                       ▼
      ┌──────────────────────────────────────────┐
      │  CVE matching (NVD + CISA KEV)           │
      │  Email security (SPF/DMARC/MX)           │
      └──────────────────┬───────────────────────┘
                         ▼
      ┌──────────────────────────────────────────┐
      │  Deterministic analysis → findings       │
      │  severity + CVSS + KEV + MITRE mapping   │
      └──────────────────┬───────────────────────┘
                         ▼
                   SQLite (scan history)
                         ▼
              [Phase 3]  AI attack-path analysis
```

The analysis stage is **deliberately rule-based, not AI**. A missing DMARC
record must be reported whether or not an LLM is available — and this is what
lets the demo survive a model failure. The LLM in Phase 3 reasons over this
output; it never decides whether a finding exists.

---

## What each module does

| Module | Purpose |
|---|---|
| `core/models.py` | Pydantic schema — the single definition of every finding |
| `core/config.py` | Env/.env config, no secrets in code, authorisation gate |
| `core/analyzer.py` | Rule sets that turn raw data into prioritised findings |
| `core/database.py` | SQLite schema, scan persistence, history diffing |
| `core/orchestrator.py` | Staged pipeline; every stage fails soft |
| `scanners/subdomains.py` | CT-log enumeration (crt.sh, Cert Spotter) + DNS brute-force |
| `scanners/ports.py` | Concurrent TCP connect scan, banner grabs, version parsing |
| `scanners/tech.py` | HTTP header/meta/path fingerprinting (replaces WhatWeb) |
| `scanners/tls.py` | Certificate expiry, self-signing, SAN coverage, weak protocols |
| `scanners/email_security.py` | SPF / DMARC / MX posture |
| `scanners/cve.py` | CPE generation, NVD client, CISA KEV catalogue |

### Tool substitutions

This replaces the conventional recon toolchain with dependency-free equivalents:

| Conventional | Used here | Why |
|---|---|---|
| Amass + Sublist3r | crt.sh + Cert Spotter | No binaries, no API keys, surfaces forgotten assets |
| WhatWeb (Ruby) | Header/meta/path fingerprinting | Pure Python, records evidence for each detection |
| Python-Nmap | asyncio TCP connect scan | No raw sockets, deploys anywhere |
| Shodan free tier | (not needed) | CT logs already give the host list |

---

## Phase roadmap

- [x] **Phase 1 — Recon pipeline** (this build)
  Discovery, port scan, fingerprinting, TLS, email security, CVE/KEV,
  deterministic findings, SQLite persistence, scan history + diff, CLI
- [ ] **Phase 2 — Web UI** (Flask + Three.js 3D map + Chart.js)
- [ ] **Phase 3 — AI layer** (Ollama local / DeepSeek API, attack paths,
  attacker narrative, MITRE mapping, remediation plan)
- [ ] **Phase 4 — Reporting** (ReportLab technical + executive PDFs)
- [ ] **Phase 5 — Hardening** (rate limits, scan cancellation, deployment)

---

## Configuration

Copy `.env.example` to `.env`. The values that matter:

| Variable | Default | Notes |
|---|---|---|
| `SCAN_AUTHORIZATION_REF` | *(empty)* | Required. Your written permission reference. |
| `RECON_REQUIRE_AUTH` | `true` | Set `false` only for your own lab target. |
| `NVD_API_KEY` | *(empty)* | **Get a free key.** Without it NVD allows 5 req/30s, which cannot complete matching live. With it: 50 req/30s. |
| `RECON_CONNECT_TIMEOUT` | `1.5` | Per-port timeout; lower = faster scan, more misses |
| `RECON_MAX_CONCURRENCY` | `50` | Concurrent connections per host |
| `OLLAMA_HOST` / `OLLAMA_MODEL` | localhost / qwen3:8b | Phase 3 local model |
| `DEEPSEEK_API_KEY` / `DEEPSEEK_MODEL` | — / deepseek-chat | Phase 3 demo model |

---

## Testing

```bash
.venv/Scripts/python.exe -m pytest tests/ -q
```

22 tests, no network required. They cover the logic that decides whether a
finding is raised — the part that must be correct without any LLM.

---

## Risk scoring

0–100, weighted so that confirmed exploitation dominates raw volume:

- Critical finding: 22, High: 11, Medium: 4, Low: 1
- CISA KEV (actively exploited): **+15 each**
- Capped at 100

A single confirmed-exploitation CVE outranks a hundred low-severity port
findings, which is the correct priority for a real attacker.

---

## Troubleshooting

**"crt.sh failed after 3 attempts"** — crt.sh is a free volunteer-run service
and is frequently down (HTTP 502). Cert Spotter backs it up automatically; the
scan continues and the error is recorded in the scan notes.

**"NVD live lookup skipped"** — no `NVD_API_KEY` set. This is expected and
non-fatal; CVE matching needs a key to be practical. Get one at
https://nvd.nist.gov/developers/request-an-api-key

**"No hosts discovered"** — the domain may have no Certificate Transparency
history. Try `--no-bruteforce` off (default is on) or a domain with a
certificate history.

**Scan is slow** — reduce `--limit`, raise `--no-bruteforce`, or lower
`RECON_CONNECT_TIMEOUT`.

---

## Ethics and legal

This tool performs reconnaissance against infrastructure you must be
authorised to test. It is built for defensive assessment: discovering your own
organisation's exposure before someone else does. Use it only where you have
written permission, and within the scope of that permission.