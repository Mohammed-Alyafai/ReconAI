# ReconAI - notes for Claude Code

ReconAI is Mohammed Alyafai's senior (CLP) project at Bahrain Polytechnic: an
AI-powered external attack-surface platform. Single user, runs locally on a
Windows laptop. Supervisor: Dr. Yusuf Husain.

## Deadlines
- Thesis: 19 December 2026. New code stops about 16 December so results are final.
- Demo, demo PPT and poster: 27-31 December 2026.
- Thesis and AI (updated 10 Dec 2026): Dr. Yusuf confirmed by email, after checking
  with the Academic Integrity Office, that Claude may be used for the thesis.
  Condition: Mohammed must understand and be able to explain every detail, Claude is
  a tool to refine writing and structure ideas, NOT a replacement for his own
  technical analysis, and every reference must be verified. So: Mohammed supplies
  the analysis, judgements and design reasons; Claude drafts and refines; every
  page is reviewed together; never invent references or results.
- Results in the thesis come only from real scans of approved targets. The
  mtt-demo.gov.example scans (#17/#18, scripts/make_ministry_demo.py) are
  SYNTHETIC: demo and labelled illustration only.

## How Mohammed wants to work
- Simple, clear English. Explain what each change does and why.
- Keep the project simple but really working, not only visual.
- Never claim something works without testing it. Say clearly what is done,
  partial or not started.
- Make small, tested changes. Run the tests after every change.
- No permission prompts in the scan flow (he is the only user). Keep the
  engine's block on private, loopback, link-local and metadata addresses.

## Architecture (short)
- `web/serve.py` starts Waitress on 127.0.0.1:5000. `web/app.py` = Flask API.
- Scan pipeline: `reconai/core/orchestrator.py` -> scanners in `reconai/scanners/`
  -> NVD/KEV (`core/intelligence.py`) -> `core/analyzer.py` -> `core/database.py`
  (SQLite, also saves risk score, attack graph and remediation snapshots).
- AI (`reconai/ai/`) only explains saved results. Providers: local Ollama and
  cloud NVIDIA Nemotron (both kept on purpose: privacy/cost vs. quality/speed).
  DeepSeek may be added later. Default is now Nemotron (AI_PROVIDER=nvidia in .env, 10 Dec).
- AI features (10 Dec): AI briefing on Overview (auto-generated the first time a scan is
  opened), "Ask ReconAI" question box, and "Explain simply" on each issue card
  (`reconai/ai/ask.py`). The model gets a size-limited evidence pack (issues, routes, fixes);
  every answer is checked (IDs, CVEs, hosts, numbers, claim_guard) before it is shown.
- Frontend: `web/templates/index.html` + plain JS in `web/static/js/`.

## Reliability design: two tools per scan step
ReconAI's own collector plus one public tool; disagreements are shown, never hidden.
- Ports: own TCP-connect scanner + Nmap (`scanners/nmap_check.py`). Done 9 Dec.
  Nmap is at C:\Program Files (x86)\Nmap.
- Subdomains: CT logs/brute force + subfinder (`scanners/subfinder_check.py`).
  Done 9 Dec. Binary: tools/subfinder.exe (git-ignored).
- TLS: own checks + SSLyze. Email: own checks + checkdmarc. Already existed.
- Technologies: httpx comparison planned only if time allows.
- CVE matching: single source (NVD); explain as a limitation.

## Testing
- Unit tests: `.venv\Scripts\python.exe -m pytest tests --ignore=tests/browser`
- `tests/conftest.py` stops tests from ever launching a real Nmap or subfinder.
  Keep it that way.
- Known older failures (not caused by the 9 Dec work): some browser tests in
  test_dashboard.py and test_identity.py.

## Allowed live test targets (scan lightly, a few times a day)
- scanme.nmap.org (Nmap project allows port scanning)
- testphp / testhtml5 / testasp.vulnweb.com and testinvicti.com (Invicti test sites)
- self-signed / expired / wrong.host.badssl.com (HTTPS only)

## Next steps
1. First live scan of scanme.nmap.org; check ports, Nmap agreement, subfinder line.
2. Scan the vulnweb sites and compare detected technologies with their published stacks.
3. Record found / missed / wrong numbers for the thesis testing chapter.
4. Demo preparation: test a smaller local Ollama model, save AI results as fallback.

Full report and progress log: the "ReconAI Codebase Understanding Report" doc in claude.ai.
