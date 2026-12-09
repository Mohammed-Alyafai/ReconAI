> Historical document. Phase definitions and status here are superseded by [RECONAI_ROADMAP.md](RECONAI_ROADMAP.md), frozen on 2026-10-11.

# ReconAI — Session Handoff

> **Historical snapshot (5 October 2026).** This handoff predates the Flask
> dashboard, scan queue, AI analysis, evaluation lab, and later engine changes.
> Its phase table, machine paths, and deferred-issue list are not current. Use
> the repository root `README.md` for current setup and project status.

**Last updated:** 5 October 2026
**Project root:** `C:\Users\mooda\Desktop\CLP\ReconAI\`
**Resume this project:** open a new Hermes session and say *"continue ReconAI"* or *"where did we leave off with ReconAI"*.

---

## Where the project stands

Phase 1 is complete and hardened after a three-agent code review. The recon
pipeline works end to end and is verified against live data.

| Phase | Status |
|---|---|
| **Phase 1 — recon pipeline** | ✅ Complete + hardened |
| Phase 2 — web UI (Flask + 3D map) | ⬜ Not started |
| Phase 3 — AI attack-path layer | ⬜ Not started (config ready) |
| Phase 4 — PDF reports | ⬜ Not started |
| Phase 5 — hardening & deployment | ⬜ Not started |

## What's working

`python -m reconai.cli scan <domain>` performs:
subdomain discovery → port scan → tech fingerprinting → TLS analysis →
email security → CVE matching (NVD live + CISA KEV) → prioritised findings →
SQLite history.

Subcommands: `scan`, `history`, `show <id>`, `diff <id1> <id2>`.

**Verified live:** 37 unit tests passing, NVD API key active (50 req/30s),
1,734 CISA KEV entries cached, CVE matching confirmed returning real CVEs with
correct CVSS scoring and KEV escalation.

## Test commands

```bash
cd C:/Users/mooda/Desktop/CLP/ReconAI
.venv/Scripts/python.exe -m pytest tests/ -q
.venv/Scripts/python.exe -m reconai.cli history
```

## Configuration

`.env` holds `NVD_API_KEY` (active) and `RECON_REQUIRE_AUTH=false` (dev only).
`.env` is gitignored — never commit it.

**Authorisation now requires the target domain to appear in
`SCAN_AUTHORIZATION_REF`** (e.g. `contract-114: example.com`), and refuses
private/loopback/link-local/metadata addresses outright. Update `.env` before
real scans.

## Review round 1 — fixed

Three review agents (architecture, security correctness, examiner) found real
bugs. All critical ones are fixed, each with a regression test:

**False positives (worst — these destroyed credibility):**
- Path fingerprinting trusted HTTP status alone, so any site behind a login
  redirect was reported as running 13 technologies including a CRITICAL
  "exposed .env file". Now requires a 200 **plus** a technology-specific
  content marker.
- Versions were scraped from arbitrary page prose, so a sentence reading
  "we migrated to WordPress 3.9" produced a confidence-95 CPE and a decade of
  inapplicable CVEs. Version extraction is now confined to the `<meta
  generator>` tag.
- An unrelated TXT record (`google-site-verification`) at `_dmarc.<domain>`
  silently masked a missing DMARC record. Now requires a real `v=DMARC1`.
- DMARC tags were parsed case-sensitively, so a valid `P=reject` record
  produced zero findings on a strongly-protected domain.

**Correctness:**
- Two hosts exposing the same port collapsed into one unattributable finding.
- Five MITRE technique IDs were semantically wrong (T1553.002 = Code Signing,
  T1562.002 = Disable Event Log, T1593.002 = Search Engines).
- Weak-TLS detection was dead code — `SECLEVEL` alone doesn't lower
  `minimum_version`, so legacy-TLS hosts were silently dropped.
- SPF checked token count instead of the RFC's 10-mechanism limit.
- Pydantic `Field` constraints were decorative; now enforced on assignment.

**Legal — the gate did not hold:**
- `SCAN_AUTHORIZATION_REF` accepted any non-empty string (`"x"`, `"TODO"`) and
  authorised *every* domain forever. Now must name the target domain.
- IP literals including cloud metadata `169.254.169.254` were accepted.
  Now refused unconditionally.

**Reliability:**
- Cancelling a scan leaked all in-flight host pipelines.
- Per-host errors were collected then silently discarded — a total scan failure
  looked like a clean scan.
- No global deadline; a hung host could hang the demo. Added a 180s budget.
- CLI `severity` line had an operator-precedence bug making "none" unreachable.

## What the reviewers flagged that is NOT yet fixed

Deferred — decide whether each is worth doing before the demo:

| Item | Note |
|---|---|
| `run_scan(resolve_dns=True)` | Parameter accepted but never used. Either implement or delete. |
| Blocking `time.sleep` in NVD throttle | Freezes the event loop during CVE matching; matters once a UI exists. |
| `asyncio.gather` in `scan_host` | No `return_exceptions`; one bad probe discards all results for that host. |
| Risk score saturation | ~5 criticals = 100/100, so scan-diff deltas read as flat. Not normalised by asset count. |
| No cipher-strength check | Cipher is captured and stored but no rule consumes it. |
| `not_before` never validated | A not-yet-valid certificate reports clean. |
| 7 scanned ports have no rule | 3000/5000/8000/8008/8443/9000/9090 — includes Grafana on 3000. |
| No security-header checks | HSTS, CSP, X-Frame-Options all unexamined. |
| 3 SPF/DMARC problems dropped | Analyzer suppresses problems whose text starts with "DMARC"/"SPF". |
| CVE severity ignores CVSS vector | A local PR:H 9.8 is graded CRITICAL. |

## Highest-priority finding (from the examiner review)

**There is no evaluation or validation.** Nothing measures accuracy — no test
corpus, no ground truth, no precision/recall. "How do you know the attack paths
are realistic?" currently has no answer. The examiner's view: this is worth
more marks than the 3D visualisation, and it is cheap to fix — build a planted
lab (exposed `.env`, open Redis, expired self-signed cert, no DMARC, one
deliberate pivot) with known ground truth.

Also noted: `data/kev_cache.json` is gitignored but KEV needs no key — commit
it, or a fresh clone silently loses the KEV prioritisation that justifies the
"intelligent" in the project name.

## Scope advice

Two reviewers independently recommended cutting the 3D map (all the wow, fewest
marks, most demo-fragile — a 2D SVG graph serves the same purpose) and the
executive PDF (one strong technical report instead). Phases 2–4 are roughly
3–4× the size of Phase 1.

## Notes for next session

- Ollama is **not** installed on this machine (stale PATH entry pointing at a
  non-existent folder). Needs installing before Phase 3 local-model work.
- `crt.sh` was returning HTTP 502 throughout. Cert Spotter is wired as a
  fallback, and both are queried — this redundancy is worth keeping.
- DeepWiki MCP was installed for library docs; needs a session restart to load.
