> Historical document. Phase definitions and status here are superseded by [RECONAI_ROADMAP.md](RECONAI_ROADMAP.md), frozen on 2026-10-11.

# ReconAI — Examiner's Review & Prioritised Gap List

> **Historical review.** This review covers the Phase 1 state only and predates
> the evaluation lab, attack graph, AI analysis, web dashboard, and later
> hardening. Its priorities and claims are not a current project assessment.

Reviewed as a final-year project panel member and as a hostile demo audience.
Scope of review: `README.md`, `ReconAI_Research_Plan.md`, and the whole
Phase-1 tree (23 Python files, ~2.6k lines, 22 passing tests verified).

**Verdict up front:** the engineering quality of Phase 1 is genuinely above
average — clean module boundaries, fail-soft staging, evidence recorded on
every detection, and a proper authorisation gate. The project is *not* at risk
on code. It is at risk on **three things**: (1) every headline claim in the
brief is currently unbacked by code, (2) there is no evaluation methodology at
all, and (3) the remaining four phases are larger than the one you finished.
Fix (2) first — it is worth more marks than the 3D map.

---

## Tier 0 — Do these first

### 0.1 There is no evaluation, validation, or ground truth. (Biggest mark risk.)
Nothing in the repo demonstrates *accuracy*. There is no test corpus, no
precision/recall figure, no expert review, no ablation. An examiner's question
— "how do you know these attack paths are realistic?" — currently has no answer
in the project at all. This is the difference between a good final-year project
and a third-year one.

**Concrete fix, cheap and high value: build a planted lab.** Stand up hosts you
control with *known* conditions: exposed `.env`, open Redis, expired
self-signed cert, no DMARC, a WordPress with a known-vulnerable plugin, plus one
deliberate pivot (an unauthenticated service that "leads to" an internal
target). You now have documented ground truth, and every claim becomes
measurable: detection recall, false-positive rate per category, and whether the
plausible chain was found. This one artefact fixes the largest methodological
hole in the project and costs a weekend.

Second, run against 10–20 domains you own or are authorised for, hand-audit a
random sample of findings, and report **precision per category** in the thesis.
Fingerprinting false positives are what will embarrass you: `/api/` is emitted at
confidence 40 for almost every site with an API, `React` at 60 from a generic
marker, and `fingerprint_paths` treats 401/403 as proof a stack exists.

### 0.2 Four of the five headline claims have no code behind them.
Audited against the brief:

| Brief promises | Reality today |
|---|---|
| Multi-step attack paths | **Absent.** No graph, no edges, no path enumeration anywhere. |
| Attacker-perspective narrative | **Absent.** `reconai/ai/__init__.py` is empty. |
| MITRE ATT&CK mapping | **Cosmetic.** `analyse_cves` hardcodes `T1190` for *every* CVE; `analyse_ports` gives `T1190` to 6 ports and `None` to the other 16. One technique for all CVEs is not mapping, it is a label. |
| 3D map | **Absent.** `reconai/web/` is empty; no Flask app, no template, no JS file in the repo. |
| Two PDF reports | **Absent.** ReportLab is in `requirements.txt`, imported nowhere. |
| Scan history | **Real and working.** This is your one fully delivered headline feature. |

An examiner will open the repo, see `reconai/web/__init__.py` and
`reconai/ai/__init__.py` as empty files, and know in thirty seconds that the
"AI-powered" and "3D map" claims are aspirational. Do not let the README's
architecture diagram imply otherwise — right now it ends in `[Phase 3]`, which
is honest. Keep that honesty and make the remaining phases land.

### 0.3 The differentiation argument is currently weak, and the plan knows it.
The research plan correctly states that "attack paths, not just CVEs" is table
stakes in 2026, then lists five differentiators, four of which are commodity:
live discovery (Amass/Subfinder do it), change tracking (Assetnote/Shodan do
it), attacker narrative (a vendor brochure), and local LLM (a *deployment
property*, not a research contribution — and it costs you output quality, since
the plan itself notes 8B models degrade on messy real scan output).

ThreatGraph already does ATT&CK graph + CPE→NVD + CVSS + KEV + interactive
visualisation. What genuinely survives examiner scrutiny is **none of the
above**. The defensible claims, none of which are built yet:

1. **Provenance-carrying attack graph.** Every edge is licensed by a specific
   observation — a detected CVE on host A, a shared resolved IP, a technique
   precondition satisfied by a named finding — and each edge carries its
   provenance and a confidence. You can *audit the derivation of a path*. No
   commercial tool shows this; they show the conclusion. This is the thesis.
2. **Refutation-oriented output.** For each path, what evidence would falsify it,
   and what single remediation breaks the most paths. Uncertainty is published,
   not hidden.
3. **Counterfactual prioritisation.** Rank remediation by *number of attack paths
   eliminated*, not by severity. This is a genuinely different objective
   function from every vendor's severity-sorted list, it is computable, and it
   is measurable — which makes it evaluable, satisfying 0.1 at the same time.
4. **Empirical comparison as the contribution.** The academic novelty in your
   niche is not a tool, it is the *measurement*: LLM-only vs deterministic-rules
   vs graph-search, human-graded for path plausibility, on real external
   surfaces. That is a publishable-shaped result and it doubles as your
   evaluation section.

Have a one-slide answer ready to "couldn't this be 200 lines of NetworkX plus a
prompt?" — the answer is the provenance model plus the ablation, and it only
counts if you build both.

### 0.4 Demo-failure bugs that exist in the repo right now
Two are concrete and would bite on a fresh clone:

- **KEV cache is gitignored.** `.gitignore` excludes `data/kev_cache.json`, but
  the KEV catalogue is a plain JSON download needing **no key**. On any fresh
  clone with no network, KEV load fails → the +15 exploitation boost disappears
  → "intelligent prioritisation" degrades to a severity sum. **Commit the KEV
  file.**
- **The CVE cache is empty and keyed by CPE.** The whole CVE/KEV/AI-path story
  depends on `NVD_API_KEY`. Without it the orchestrator only appends a note to
  `result.errors` and the demo continues looking fine while silently having
  zero CVE data. **Seed `data/reconai.db`'s `cve_cache` table with a committed
  fixture and commit a pre-populated demo DB.**
- **The sample-scan generator cannot carry the demo.** Its own docstring says
  the data is synthetic and must not be presented as real output. That kills the
  "forgotten asset from a 3-year-old certificate" moment, which the plan itself
  calls the single best demo beat. You need a **real authorised scan committed
  as JSON**, with a `--demo` flag that loads it directly.
- crt.sh 502s are common and the 3-attempt retry can burn 30–90s alone. There is
  **no global scan deadline** — only per-connection timeouts. Add an overall
  budget (90s) after which the pipeline stops and returns partial results.
- Ollama at 27B is a 15–20GB download and slow first-token. Ship **three**
  layers: pre-warmed local model, cached AI output keyed by scan hash (instant
  replay), DeepSeek remote, and the deterministic fallback you already designed
  for. The fallback is the highest-value reliability work in the project.

---

## Tier 1 — Methodological and correctness weaknesses an examiner will find

1. **Every CVE is mapped to T1190, and version correctness is unverified.**
   Banner-derived versions are frequently wrong, there is no version-range
   check against the CPE, no EPSS, no CWE, no vendor-advisory confirmation.
   Banner CPE matching will produce CVEs for nginx modules, PHP extensions and
   WordPress plugins that are not installed. Either add EPSS + a confidence
   floor, or scope the claim honestly to "candidate CVEs requiring validation".
   As written, one false CVE on a flagship host costs you more credibility than
   the whole demo wins.

2. **`confidence` is decorative.** `Technology.confidence` is stored, shown, and
   then ignored: `analyse_technologies` keys off `tech.name` only. Nothing
   filters on confidence anywhere. Apply a stated threshold (e.g. ≥70) and
   report the effect.

3. **MITRE mapping has no data source.** `attack-stix-lookup` is recommended in
   the plan and is **not in `requirements.txt`**. You are emitting technique IDs
   from hardcoded literals with no ATT&CK dataset and no validation that the IDs
   even exist. Add the package and report mapping coverage as a metric.

4. **The risk score is uncalibrated, unjustified, and surface-size dependent.**
   Linear sum, magic weights (22/11/4/1, +15 KEV), hard cap 100, no citation.
   Two consequences an examiner will spot: one Critical finding yields "22/100
   risk", which is not credible to an executive audience; and because score is
   not normalised by asset count, **a domain that grew in size always scores
   higher**, so the cross-scan delta conflates "we improved" with "they added
   hosts". Either move `compute_risk_score` out of `database.py` into
   `analyzer.py` (persistence should not own domain logic), document the
   weights, add normalisation — or drop the number and rank by KEV-then-CVSS.

5. **`run_scan(resolve_dns=True)` is accepted and never used.** CT-discovered
   hosts are never resolved, so `Asset.ip_addresses` is empty for most assets and
   **you have no shared-infrastructure edges**. Shared IP / co-hosting is the
   single most useful edge type for "a path between two specific live hosts", and
   you currently cannot compute it. This is both a bug and the missing input to
   your core contribution.

6. **Scan diffing is untrustworthy.** Assets are keyed by hostname with no
   stable identity, and a port-scan timeout or a CT-log flap is indistinguishable
   from a real change. Your demo beat 5 (re-scan, show remediation progress) can
   easily show "asset removed" that is really a timeout. Filter by `is_live`,
   surface the confidence of each delta, and prefer diffing *findings* over
   assets.

7. **`analyse_tls` branches on English prose.** `if "expired" in problem.lower()`,
   `elif "weak tls" in problem.lower()` — control flow driven by human-readable
   strings. Refactor to typed problem codes. It works, but it reads as fragile
   and an examiner reading `analyzer.py` will notice immediately.

8. **Scope limits are not stated.** Connect-scan only, 39 TCP ports, no UDP, no
   zone-transfer test, banner-only versions, CT-only discovery (misses hosts
   with no certificate). A one-paragraph "what this tool does not do" section
   converts a weakness into a professional limitation statement.

9. **No ethics artefact exists.** The authorisation gate is a free-text env var
   and `RECON_REQUIRE_AUTH=false` disables it globally. There is no per-domain
   allowlist, no consent document, no audit log of who scanned what when (the
   `authorization` column just stores the same string). For a security project
   this is the first thing a panel probes. Ship: per-domain authorisation
   records, a persisted audit log, rate limiting, and an authorisation prompt
   **in the UI** — the plan calls for it and it is the cheapest maturity signal
   you have.

---

## Tier 2 — Scope: what to cut from 12 weeks

Phase 1 took three commits and is the smallest of the five phases. Phases 2–4
(web UI + 3D + AI layer + two PDFs + deployment) are comfortably 3–4× its size.

**Cut:**
- **The 3D map.** Do 2D. Better still: compute the layout with `networkx` and
  render SVG server-side. 3D is 100% of the wow factor and ~0% of the marks,
  it is the most demo-fragile component you would build, and it is the first
  thing to break on the projector laptop. Ship the D3 2D fallback as the *only*
  graph.
- **The executive PDF.** One excellent technical PDF. Two registers is a
  writing task, not engineering, and the second one is where the time goes.
- **Chart.js** beyond a single risk-distribution chart.
- **PostgreSQL migration.** Keep it as a design-section paragraph.
- **The worker/web split as deployed infrastructure.** Keep it as architecture
  *reasoning* in the thesis — it is a genuinely good analysis and you have
  already written it — but run both halves on one laptop.

**Keep and prioritise, in this order:** Flask UI + `--demo` mode → graph engine
with provenance and counterfactual path-break analysis → AI layer with output
validator and deterministic fallback → evaluation harness and ablation →
one PDF → hardening.

---

## Tier 3 — LLM integrity: the design to defend

The plan already asks the right question ("is the path-finding the LLM, or
graph search?"). Here is the design that answers it honestly, and the answer is
**"neither — the LLM explains, it does not reach"**.

**Layer A — Deterministic collectors.** Every fact carries
`{value, provenance, confidence, timestamp}`. No interpretation. Already
essentially built; add provenance.

**Layer B — Deterministic graph engine.** Typed nodes (host, service, software,
CVE, technique, credential) and typed edges, where **edge generation is code,
not prompts**. Path enumeration in `networkx`, path scoring by a published
formula. Justify in the thesis with Ammann et al. (2002) on monotonicity — this
is exactly why reachability stays deterministic and outside the LLM.

**Layer C — LLM, restricted to three jobs.** (i) Technique *selection* for an
already-enumerated path, constrained to IDs retrieved from real ATT&CK data;
(ii) narrative generation from a fixed template with validated slot-filling;
(iii) remediation prose. Nothing else.

**Enforcement, which is the part that makes it defensible rather than
aspirational:** a Pydantic validator that rejects any LLM output containing a
hostname, CVE ID or ATT&CK ID not present in the Layer-A facts; on rejection,
retry once, then fall back to the deterministic output. Log every call — prompt,
raw response, validation verdict — to disk. Then **report the numbers in your
thesis**: acceptance rate, rejection reasons, hallucination count.

Those numbers are what turn "we used an LLM" into a measured claim. An examiner
who sees "the LLM proposed 412 technique assignments; 37 were rejected by the
provenance validator and re-derived deterministically; hallucinated hostnames: 0"
has nothing left to attack. Write the claim precisely: *the LLM contributes
technique grounding and explanation; it does not contribute reachability.*

---

## Tier 4 — Repo hygiene (cheap, visible, an examiner looks)

- `requirements.txt` pins 26 packages of which **Flask, ReportLab, python-nmap,
  BeautifulSoup and pytest-asyncio are imported nowhere**. Either remove them or
  use them; an unused `python-nmap` next to a README section explaining you
  replaced Nmap is an invitation to a question you don't want.
- No CI, no Dockerfile, no lint/format config, no `LICENSE`, no `Makefile`.
- `docs/` contains only `.gitkeep` — no thesis chapters, no literature review,
  no evaluation design. The plan says literature review is "the long pole"; it
  has not started, and ThreatGraph is not yet cited in any document.
- Git history is three commits with all of Phase 1 in one. Commit-per-stage
  shows process, which is assessed.

---

## What to say in the demo, in order

1. Lead with the planted-lab validation, not the 3D map. "I built a target with
   seven known conditions; here is what the tool found and what it missed." That
   is a first-class final-year result and nobody else in the room will have one.
2. Show the graph with **provenance visible** — click an edge, see the finding
   that justifies it. This is the differentiator, and it is cheap to build.
3. Show the counterfactual: "closing this one finding breaks 3 of 4 paths."
4. Show the diff and the PDF last. They are table stakes.
5. Have the fallback one keystroke away and never mention it until asked.
