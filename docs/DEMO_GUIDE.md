# CLP demonstration — reproducible offline workflow

Target 8–10 minutes. Present ReconAI as an AI-powered external attack-surface
intelligence platform, not penetration testing. The distinguishing flow is
footprint → exposure → vulnerability intelligence → transparent risk → conditional
paths → remediation Path Impact → AI explanation → visual investigation → history
→ reporting. Separate observed facts, heuristics, simulations and model prose.

## Preparation

```powershell
.venv\Scripts\python.exe scripts/create_demo.py --output demo-data/clp-new.sqlite3
$env:RECON_DB_PATH="$PWD/demo-data/clp-new.sqlite3"
.venv\Scripts\python.exe -m web.serve --check
.venv\Scripts\python.exe -m web.serve
```

Use a **new** filename; existing files are refused. This creates two saved
assessments and labeled fallback revisions with real current persistence/engine
contracts. **SYNTHETIC DEMO DATA**: fabricated `demo.example.test`, service/IP/CVE
labels and evidence; no network request, public scan, provider lookup or actual
model generation. Public-shaped IP labels exist only to exercise entry rules and
must never be represented as findings about those addresses. No preset account is
created; provision your own local administrator at first login.

Choose assessment #2. Keep an Executive PDF ready and verify 2D beforehand.
Do not scan a live audience/organization target as a demo substitute. If a live
scan is appropriate, get explicit authorization and test in the approved lab;
fixture demo acceptance is separate from real scanner accuracy.

## Presentation sequence

1. **Overview:** identify target/assessment/time. Show saved Security Score and
   Overall Risk; explain the inverse relationship and heuristic policy.
2. **Completeness:** highlight Unrated/incomplete checks. A high score cannot
   prove security when TLS/email/provider evidence is missing.
3. **Attack Surface → Digital Footprint → Assets:** persistent names/IPs and evidence relationships; select an asset;
   distinguish attribution from analyst review and scan permission.
4. **Services:** inspect the HTTPS endpoint and Redis open→closed fixture change.
   Socket state is evidence; authentication and compromise are unverified.
5. **Vulnerabilities:** inspect the synthetic applicable CVE/product/version and
   confidence/freshness; clearly say applicability is planted fixture data.
6. **Attack Paths → Paths:** select saved AP ID, ordered service/technology/CVE/finding
   route, conditional objective and saved MITRE mapping.
7. **3D investigation:** orbit/pan/zoom, select evidence drawer, focus path and
   switch to 2D. Icons and saved relationships matter; layout does not create facts.
8. **Remediation → Prioritized Fixes → Path Impact:** select saved RM ID, show affected path effect and rank.
9. **Modeled improvement:** separate Finding Risk, Path Impact, Priority and
   before/after Risk/Security Score. No fix is deployed; benefits are independent.
10. **AI Analysis:** read saved Engine summary/fallback revision and boundary.
    If a previously accepted live local-model revision exists, label it accurately.
    Do not imply the synthetic fallback came from Llama.
11. **History:** compare #1/#2; inspect coverage/confidence and service change.
    Explain NOT_REASSESSED/UNKNOWN and score-version boundaries. Browser tests
    separately cover mixed-version and missing-capability states.
12. **Reports:** Executive with explicit baseline #1 and saved AI revision #1;
    download/open PDF, identify scope/coverage and modeled-priority labels.
    Show Technical briefly for traceability/evidence detail.

## Failure fallbacks

- AI unavailable: use saved Engine summary; deterministic evidence still works.
- WebGL slow: use 2D, selected route and exact lists/context drawer.
- Live scan inappropriate/network unavailable: retain the labeled synthetic demo;
  do not claim it is freshly collected production evidence.
- Report issue: use the prechecked fixture PDF, state that it is pre-generated
  and record the failing request/version for investigation.

## Evidence and acceptance

`tests/browser/test_release_phase13.py` runs the real queue/pipeline/save flow
with offline substituted collectors, then UI, AI fallback, history and reports.
This is distinct from demo seeding, which saves predefined observations directly.
Phase 10/11 browser cases exercise surface/path/impact, filters/search/drawer,
2D fallback and history uncertainty. Phase 13 startup tests exercise actual Waitress
and restored database copies. See final handoff for measured gates/limitations.

Stop the demo server and remove RECON_DB_PATH from the current shell when finished
(`Remove-Item Env:RECON_DB_PATH`), or explicitly set the intended real path before
next startup. Demo data is ignored and excluded from release archives.
