> Historical document. Phase definitions and status here are superseded by [RECONAI_ROADMAP.md](RECONAI_ROADMAP.md), frozen on 2026-10-11.

# ReconAI — Full Project Plan & Status

> **Historical snapshot (5 October 2026).** This plan predates the web
> workspace, persistent scan queue, later AI/graph work, and current engine
> hardening. Its counts, status, and remaining-work list are not current; use
> the repository root `README.md` for current project status.

**Project root:** `C:\Users\mooda\Desktop\CLP\ReconAI\`
**Prepared:** 5 October 2026
**Status:** Core engine complete and measured. Presentation and deployment remain.

---

## 1. What this project is

An external attack surface intelligence tool. You give it a domain; it discovers
the organisation's internet-facing assets from public sources only, analyses
them, chains what it finds into realistic multi-step attack paths, and produces a
prioritised remediation plan — all without access to the target's internal
network.

It is a defensive assessment tool: it shows you what an attacker sees, so you can
close it first.

---

## 2. Current state at a glance

| Metric | Value |
|---|---|
| Modules | 30 Python files |
| Lines of code | 6,796 |
| Tests | **110 passing** |
| Git commits | 9, working tree clean |
| Planted weaknesses detected | **13 / 13** |
| Macro recall | **100%** (target 95%) |
| Macro precision | **100%** (target 95%) |
| False positives | **0** |
| Attack paths reaching their objective | all scenarios |
| Works with no LLM / no network | **yes** |

---

## 3. Architecture — the load-bearing decision

The system is split so that **deterministic logic decides and the model only
describes.** This is the single most important structural choice in the project.

```
   domain name
        │
        ▼
┌─────────────────────────────────────────────────────────┐
│ STAGE 1 — RECON (reconai/scanners/)                     │
│                                                          │
│  Certificate Transparency  crt.sh + Cert Spotter         │
│  DNS brute-force          DNSPython (opt-in)            │
│  TCP port scan            asyncio connect scan          │
│  Tech fingerprint         headers / meta / path probes   │
│  TLS analysis             cryptography                   │
│  Email security           SPF / DMARC / MX               │
│  CVE matching             CPE → NVD + CISA KEV           │
└────────────────────────────┬────────────────────────────┘
                             ▼
┌─────────────────────────────────────────────────────────┐
│ STAGE 2 — ANALYSIS (reconai/core/analyzer.py)            │
│                                                          │
│  Deterministic rule sets → prioritised findings          │
│  Severity from the CVSS *vector*, not just the score     │
│  MITRE technique mapping                                  │
│  Risk score 0-100, log-damped so it never saturates      │
└────────────────────────────┬────────────────────────────┘
                             ▼
┌─────────────────────────────────────────────────────────┐
│ LAYER A — ATTACK GRAPH (reconai/ai/graph.py)             │
│                                                          │
│  DECIDES which paths exist.  Monotone forward search      │
│  (Ammann et al. 2002).  No LLM.  No network.             │
│  Every edge carries the finding that justifies it.       │
└────────────────────────────┬────────────────────────────┘
                             ▼
┌─────────────────────────────────────────────────────────┐
│ LAYER B — NARRATIVE (reconai/ai/analysis.py)             │
│                                                          │
│  DESCRIBES those paths.  Writes the attacker narrative,  │
│  selects techniques, drafts remediation.                  │
│  Every claim is GROUNDED against Layer A facts.          │
│  Deterministic fallback if no model / bad model.         │
└────────────────────────────┬────────────────────────────┘
                             ▼
                    SQLite (scan history) + CLI
```

**Why this matters.** An examiner asking *"is the path-finding the LLM, or graph
search?"* gets a precise, defensible answer: graph search, and here is the
measured accuracy of it. A pure-LLM design could not answer that question at all.

---

## 4. What has been built

### Phase 1 — Recon pipeline (complete, hardened)

| Module | Lines | Purpose |
|---|---|---|
| `core/models.py` | 173 | Pydantic schema — one definition of every finding |
| `core/config.py` | 190 | Env config, no secrets in code, authorisation gate |
| `core/analyzer.py` | 429 | Rule sets → prioritised findings |
| `core/database.py` | 295 | SQLite, scan history, cross-scan diffing |
| `core/orchestrator.py` | 387 | Staged async pipeline, every stage fails soft |
| `scanners/subdomains.py` | 235 | CT-log enumeration + DNS brute-force |
| `scanners/ports.py` | 187 | Concurrent TCP connect scan, banner grabs |
| `scanners/tech.py` | 270 | Header/meta/path fingerprinting |
| `scanners/tls.py` | 192 | Expiry, self-signing, SAN coverage, ciphers |
| `scanners/email_security.py` | 179 | SPF / DMARC / MX |
| `scanners/cve.py` | 217 | CPE generation, NVD client, CISA KEV |
| `cli.py` | 322 | `scan` / `history` / `show` / `diff` / `ai` |

**Tool substitutions** — the conventional recon toolchain replaced with
dependency-free equivalents, because the original plan's tools need system
binaries or paid keys:

| Conventional | Used here | Why |
|---|---|---|
| Amass + Sublist3r | crt.sh + Cert Spotter | No binaries, no keys, finds forgotten assets |
| WhatWeb (Ruby gem) | Header/meta/path fingerprinting | Pure Python, records evidence |
| Python-Nmap | asyncio TCP connect scan | No raw sockets, deploys anywhere |
| Shodan free tier | *(not needed)* | CT logs already give the host list |

### Phase 3a — Evaluation lab (complete)

| Module | Lines | Purpose |
|---|---|---|
| `lab/scenarios.py` | 385 | Three scenarios with declared ground truth |
| `lab/evaluator.py` | 313 | Recall, precision, FP rate, chain recovery |
| `lab/evaluate.py` | 154 | Human + JSON report, exit code gates the target |

This answers the question the project previously could not: *how do you know your
findings are accurate?* — with numbers.

### Phase 3b — AI layer (complete)

| Module | Lines | Purpose |
|---|---|---|
| `ai/graph.py` | 445 | Layer A — attack graph, path enumeration |
| `ai/analysis.py` | 539 | Layer B — narrative + grounding enforcement |
| `ai/llm.py` | 259 | Provider abstraction (Ollama / DeepSeek) |

---

## 5. Grounding enforcement — the integrity mechanism

After every LLM generation, the **entire response** is scanned for three
identifier classes that must already exist in the scan:

1. **Hostnames** — must appear in the asset list, or be a subdomain of one
2. **CVE IDs** — must appear in the NVD results
3. **MITRE technique IDs** — must be in the graph or a constrained allowlist

A response containing a fabricated identifier is **rejected**, retried once, then
replaced by the deterministic fallback. Checking the whole response rather than
individual fields matters: a fabricated host in a narrative sentence is as
damaging as one in a structured field.

Every attempt is logged with its verdict, so `acceptance_rate` and
`rejected_responses` are **measurable numbers** rather than assertions.

---

## 6. Model configuration — one value switches everything

```bash
AI_PROVIDER=ollama      # local, no API key
AI_PROVIDER=deepseek    # hosted
```

`AI_MODEL` is optional and provider-aware:

| Value | Effect |
|---|---|
| *(blank)* | provider default — `qwen3:8b` / `deepseek-chat` |
| `qwen3:14b` | that model on whichever provider is selected |
| `ollama/qwen3:14b` | pins provider *and* model |

Verify with `python -m reconai.cli ai status`.

Ollama receives the JSON schema through its `format` parameter, which
*constrains* generation rather than prompting for JSON — small local models are
markedly less reliable at unconstrained JSON.

---

## 7. Bugs found and fixed

Nine commits, each fixing real defects found by testing rather than by reading.

### Round 1 — three-agent review (architecture, security, examiner)

**False positives — the class that destroys credibility:**
- Path fingerprinting trusted HTTP status alone → any site behind a login redirect
  was reported as running 13 technologies including a CRITICAL "exposed .env".
- Versions scraped from page prose → a blog sentence produced a confidence-95 CPE
  and a decade of inapplicable CVEs.
- An unrelated TXT record masked a missing DMARC record entirely.
- Case-sensitive DMARC tags made a valid `P=reject` record produce zero findings
  on a well-protected domain.

**Correctness:**
- Two exposed hosts collapsed into one unattributable finding
- Five MITRE technique IDs were semantically wrong (verified against attack.mitre.org)
- Weak-TLS detection was dead code — `SECLEVEL` does not lower `minimum_version`
- Pydantic `Field` constraints were decorative, now enforced on assignment

**Legal — the authorisation gate did not hold:**
- `SCAN_AUTHORIZATION_REF` accepted `"x"` or `"TODO"` and authorised every domain
  forever; it must now name the target
- Private/loopback/link-local/metadata addresses (incl. `169.254.169.254`) refused

### Round 2 — deferred correctness items

- CVE severity now derives from the **CVSS vector**; a local privilege escalation
  with a 9.8 score was being graded CRITICAL
- Risk score replaced: it saturated at 100/100 on five criticals, so scan-diffs
  read as flat
- Weak ciphers and not-yet-valid certificates now detected
- Seven previously unhandled ports given rules (Grafana on 3000, Kubernetes API,
  Kubelet, etcd, Kibana, RabbitMQ)
- Email permerror problems no longer silently discarded
- NVD throttling moved off the event loop

### Round 3 — attack graph

- **CVE findings never carried a hostname**, so every CVE silently failed to
  become an attack-graph entry point
- Shared-IP edges drowned out real chains with four near-identical paths
- Entry edges originate from a pseudo-node, so the first hop was skipped entirely
- Credential reuse excluded same-host pairs, so the classic exposed-`.env`-beside-
  open-database chain was never modelled
- The provider switch required a process restart

### Also caught in my own work

- The depth metric counted nodes instead of pivots, reporting **22 hops where the
  truth was 2**. Fixed, and the real figures are now reported honestly.

---

## 8. What is left

Ordered by value per unit of effort.

### Priority 1 — Make the AI layer provably trustworthy (1–2 days)

The grounding mechanism is built and unit-tested with a deliberately
hallucinating fake provider, but **it has never been run against a real model.**
That is the gap between "we enforce provenance" and "we have measured it."

- [ ] Install Ollama, pull an 8B-class model (`ollama pull qwen3:8b`)
- [ ] Add `DEEPSEEK_API_KEY` for the demo environment
- [ ] Run 5–10 real generations across the lab scenarios
- [ ] **Record the acceptance rate and rejection count** — this is the single
      most valuable number in the project, and it is currently unmeasured
- [ ] Report latency, so the demo can be timed realistically

### Priority 2 — Counterfactual prioritisation (2–3 days)

The strongest available differentiation. The fallback already records which path
each remediation severs (`breaks_path`), so the data exists.

Rank fixes by **how many attack paths each one eliminates** rather than by
severity. This is a different objective function from severity-sorting, it is
computable from what you already have, and no vendor in the surveyed landscape
offers it. It also directly strengthens the evaluation, since it makes
"remediation progress" a measurable claim.

### Priority 3 — Presentation layer (3–5 days)

`reconai/web/` is an empty package. The engine produces everything a view needs.

**Recommendation: build a 2D SVG graph, not 3D.** Two independent reviews advised
cutting the 3D map — it carries all the visual impact but fewest marks, and it is
the most demo-fragile component. A 2D force-directed graph communicates the same
attack paths and cannot fail on a projector.

- [ ] Flask app: `scan` form → progress → results
- [ ] 2D force-directed graph, nodes coloured by severity, attack paths as red edges
- [ ] Findings table with MITRE technique and remediation
- [ ] Scan history and diff view (data already exists — only the view is missing)

### Priority 4 — Technical report (1–2 days)

One ReportLab PDF for a technical audience, generated from the existing
`ScanResult`. A separate executive PDF is not recommended — one strong report
plus the dashboard's plain-language summary covers both audiences.

### Priority 5 — Live lab (2–3 days, optional but high-value)

The evaluation lab currently feeds the analyzer pre-built data, so it scores the
**rules, not the scanners**. A deliberately vulnerable Docker host would make
recall a claim about the whole tool.

- [ ] Container with known-vulnerable services
- [ ] Scan it, compare against known ground truth
- [ ] This is also the most persuasive demo artefact you could have

### Not recommended

| Item | Reason |
|---|---|
| 3D visualisation | All wow, fewest marks, most fragile. Use 2D SVG. |
| Executive PDF (separate) | One technical report plus the dashboard summary suffices. |
| PostgreSQL | A paragraph in the write-up covers the design decision. |
| Deployed worker/web split | Sound architecture, but run both on one machine for the demo. |
| More MCP integrations | Not relevant to this project's scope. |

---

## 9. Known limitations — state these honestly

| Limitation | Detail |
|---|---|
| **Chain coverage 50% / 25%** | The path finder reliably finds the entry point and the objective, but not every intermediate narrative hop. The missing techniques (`T1610`, `T1021.004`) would need capability rules the evidence cannot justify. Reported rather than overstated. |
| **No live LLM validation** | Grounding is enforced and unit-tested, but never measured against a real model. |
| **Scanners unmeasured** | The lab scores the analysis layer against pre-built data. Scanner accuracy needs the live lab (Priority 5). |
| **Single-IP surfaces** | Many CDNs put every hostname on one IP, so shared-IP reasoning is less discriminating there. |
| **No UDP scanning** | TCP connect only. UDP services are invisible. |
| **NVD lag** | NVD data trails reality by roughly 7 days. Inherent to the source, and worth a line in the report. |
| **Version-free software** | A stack hiding its version yields no CPE and therefore no CVEs. The scan reports this explicitly rather than implying "clean". |

---

## 10. Recommended sequence

```
Week 1   Install Ollama + DeepSeek key
         Run real generations, record acceptance rate and latency
         ─────────────────────────────────────────────
Week 2   Counterfactual prioritisation (rank fixes by paths eliminated)
         Add evaluation coverage for it
         ─────────────────────────────────────────────
Week 3   Flask app + 2D attack-path graph + findings table
         ─────────────────────────────────────────────
Week 4   ReportLab technical report
         Live lab container (if time allows)
         ─────────────────────────────────────────────
Week 5   Record a backup demo video
         Rehearse the live demo end to end
         Finalise documentation
```

**Demo structure (5 minutes):** cold open on the target screen → discovery in
motion → *the pivot*: the AI narrative showing two "medium" findings that chain
into something critical → prioritised remediation → scan history showing a real
delta. The pivot at minute two is the whole demo; everything else is framing.

**Demo reliability:** pre-seed a complete scan dataset so demo mode never
depends on the network. Assume live scanning will fail at least once.

---

## 11. Commands reference

```bash
cd C:/Users/mooda/Desktop/CLP/ReconAI

# Scan (requires authorisation in .env)
.venv/Scripts/python.exe -m reconai.cli scan <domain>

# Review
.venv/Scripts/python.exe -m reconai.cli history
.venv/Scripts/python.exe -m reconai.cli show <id>
.venv/Scripts/python.exe -m reconai.cli diff <old_id> <new_id>

# AI layer
.venv/Scripts/python.exe -m reconai.cli ai status
.venv/Scripts/python.exe -m reconai.cli ai analyse <id>
.venv/Scripts/python.exe -m reconai.cli ai analyse <id> --json

# Evaluation
.venv/Scripts/python.exe -m lab.evaluate
.venv/Scripts/python.exe -m lab.evaluate --json

# Tests
.venv/Scripts/python.exe -m pytest tests/ -q
```

---

## 12. Documentation map

| File | Contents |
|---|---|
| `README.md` | Setup, architecture, tool substitutions, troubleshooting |
| `ReconAI_Research_Plan.md` | Market research, prior art, feasibility findings |
| `docs/EXAMINER_REVIEW.md` | Full third-party review, gaps and scope advice |
| `docs/SESSION_HANDOFF.md` | Resume instructions and current state |
| `lab/README.md` | Evaluation methodology and how to extend it |
| `reconai/ai/README.md` | Layer separation, provider switch, grounding |

---

## 13. Safety

The scanner **refuses to run** without either a written authorisation reference
in `.env` (which must name the target domain) or an explicit lab-only override.
Private, loopback, link-local and cloud-metadata addresses are refused
unconditionally. This is enforced in code, not merely documented.

Prefer a domain you own. Discovery only — no exploitation.
