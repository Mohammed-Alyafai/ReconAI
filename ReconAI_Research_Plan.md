# ReconAI — Research Brief & Demo Build Plan

**Prepared:** 3 October 2026
**Context:** Final-year cybersecurity project (Bahrain Polytechnic CLP). Developed as a general-purpose, domain-agnostic attack surface platform: an operator supplies any domain they are authorised to assess.

---

## Part 1 — Market & Prior-Art Research

### 1.1 The problem is real and well-funded

External Attack Surface Management (EASM/ASM) is a mature commercial category. The 2026 vendor landscape:

| Vendor | Positioning | Core capability |
|---|---|---|
| **Tenable One** | "AI-powered exposure management" | Broad asset inventory, industry benchmarks |
| **Rapid7** | ASM + vulnerability management | Exposure + vulnerability correlation |
| **Black Kite** | Cyber risk rating | Standardised risk score, supply-chain (4th/5th party) view |
| **Pentera** | ASM + *validation* | Automated breach-and-simulate, not just discovery |
| **Bitdefender BreachPath** | Attack-path correlation | Chains multi-source findings into breach sequences |
| **Synack** | Agentic AI pentesting | Human-validated findings, not raw scanner noise |

### 1.2 The consensus thesis — and your differentiation

Every serious vendor now makes the **same argument**: a vulnerability list is worthless without chaining. The canonical framing (BreachPath) is:

> "A vulnerability scanner finds isolated issues. [We] show how weaknesses, identities, processes and controls get *chained* from initial access to business impact."

**This validates your core thesis** — holistic AI analysis over isolated findings is genuinely the industry's direction. **But it is no longer differentiating.** By 2026, "we find attack paths, not just CVEs" is table stakes.

### 1.3 ⚠️ Prior-art risk: ThreatGraph

A project called **ThreatGraph** (fcistud/ThreatGraph) is architecturally very close to ReconAI:

- MITRE ATT&CK knowledge graph (1,854 nodes / 20,377 edges, STIX 2.1)
- Asset inventory layer linked to software versions → CPE → NVD API → CVEs with CVSS + CISA KEV flags
- Attack path discovery: `asset → software → CVE → technique → threat group`
- Exposure scoring with CVSS severity + criticality multipliers + KEV bonus
- ATT&CK kill-chain matrix and coverage-gap analysis
- Interactive graph visualisation, Streamlit dashboard

**What this means for you:**

1. **You must cite it.** An external examiner who finds this independently and thinks you didn't is far worse than one you raise yourself. Put it in your literature review, and position it explicitly: *"ThreatGraph models threat intel in depth; ReconAI's contribution is automated discovery-to-attack-path inference against live external assets with no prior knowledge graph."*
2. **Your real differentiators** are the ones ThreatGraph lacks:
   - **Live autonomous discovery** — ThreatGraph expects an asset inventory you supply. ReconAI *discovers* assets from a bare domain.
   - **Attack-path inference between specific live hosts**, not asset→CVE→technique lookups.
   - **Attacker-perspective narrative** as a first-class output.
   - **Change tracking** between scans (ThreatGraph has no history module).
   - **Local LLM** (no scan data leaves the operator's environment) — a genuine privacy/sovereignty angle that matters for organisations in regulated sectors.

### 1.4 Academic contribution available to you

The literature is thin in exactly your niche: *LLM-driven inference of realistic multi-step attack paths over passively-discovered external assets*. That gap is your thesis. Anchor it in:
- MITRE ATT&CK for technique grounding (use it as a *taxonomy*, not a data source you built)
- Attack Graph theory — Noel & Jajodia (2004), then Ammann et al. (2002) on attack-graph monotonicity assumptions
- MulVAL (Ou, Boyer, McQueen 2006) — the classical logical attack-graph engine
- LLM-for-security work: AutoAttacker, PentestGPT, and the 2025–26 wave of agentic pentesting papers

**Be honest in the thesis about what the LLM contributes.** A reviewer will ask: is the path-finding the LLM, or graph search over your findings? The defensible answer is that the LLM does *semantic reasoning and narrative* over a deterministic finding set — hybrid is more credible than pure-LLM, and easier to defend.

---

## Part 2 — Technical Feasibility Findings

### 2.1 🔴 BLOCKER: Your stated hosting plan will not work

You plan to deploy the demo on **PythonAnywhere**. Their published plan comparison shows:

| Plan | Outbound Internet | CPU/day | SSH |
|---|---|---|---|
| **Beginner (free)** | **Allowlisted sites only** | **100 seconds** | ❌ |
| Developer | Unrestricted | 5,000 seconds | ✅ |
| Professional | Unrestricted | 100,000 seconds | ✅ |

This breaks three parts of your design at once on the free tier:

- **`python-nmap` / Nmap** — needs raw sockets and a system binary. Cannot run.
- **Amass / Sublist3r / WhatWeb** — compiled binaries (WhatWeb is a Ruby gem) requiring install and outbound access to their own data sources.
- **Ollama** — cannot host an LLM inference server.
- **100 CPU-seconds/day** — a single subdomain scan across a few hundred hosts exceeds this.

**Recommendation:** split the architecture.

```
┌─────────────────────────┐        ┌──────────────────────────┐
│  SCANNER WORKER          │  HTTP  │  FLASK WEB APP           │
│  VPS / your laptop       │───────▶│  PythonAnywhere (paid)   │
│  nmap, amass, whatweb    │        │  UI, AI, reports, DB     │
│  Ollama (localhost)      │        │                          │
└─────────────────────────┘        └──────────────────────────┘
```

This is better architecture anyway: scanning is long-running and failure-prone, and must never share a process with the web request that a user is waiting on. In production this split maps naturally to an internal scanner host + internal web server.

**If budget is zero:** run everything on a single free-tier host (Oracle Cloud Always Free VPS is the standard student choice — 4 ARM cores, 4 GB RAM, permanently free) and skip PythonAnywhere.

### 2.2 🟡 Substitution: free, no-key recon sources

Your stack names tools that need paid API keys or local binaries. These replacements need **neither**:

| Your choice | Problem | Use instead | Cost |
|---|---|---|---|
| **Shodan free tier** | Needs API key; heavily rate-limited (1 req/sec) | **Shodan InternetDB** (`internetdb.shodan.io/<ip>`) for IPs you already resolved; **crt.sh** `?output=json` for subdomain discovery | Free, no key |
| **Amass + Sublist3r** | Compiled binaries, many API keys for full coverage | **crt.sh** (Certificate Transparency — catches certs for hosts you forgot existed, exactly the "forgotten asset" story) + optional **subfinder** if installed | Free |
| **WhatWeb** | Ruby gem, needs install | Pure-Python fingerprinting: HTTP headers, `Server`, `X-Powered-By`, `<meta>` generator, known fingerprint paths (`/wp-login.php`, `/admin`, `/actuator/health`), TLS cert issuer/subject | Free, no deps |
| **Python-Nmap** | Raw sockets, blocked on PA | `asyncio`/`concurrent.futures` TCP connect scan with short timeout, or `httpx` for service probing | Free, pure Python |

**crt.sh is your single best asset here.** It needs no key, has no rate limit, and discovering a subdomain from a 3-year-old certificate that nobody remembers owning is a *fantastic demo moment*.

### 2.3 🟡 NVD API rate limits will slow you down

- Without API key: **5 requests per rolling 30 seconds**
- With free API key: **50 requests per 30 seconds**

At 5/30s, matching CVEs across hundreds of discovered software versions is not viable in a demo. Three mitigations, all of which you need anyway:

1. **Get the free NVD API key** — trivial to register, immediately 10× throughput.
2. **Cache aggressively** — persist CVE lookups in SQLite keyed by CPE. Repeat scans are then near-instant, which also makes your scan-history feature cheap.
3. **Query smartly** — go straight to the `cpeMatch` criteria rather than keyword search, and only look up versions you actually detected.

Also: enrich with **CISA KEV** (known exploited vulnerabilities). A CVE in KEV is worth an order of magnitude more in a prioritised plan than the same CVSS score without it — and it's a free JSON download. This single addition will make your remediation output look genuinely intelligent.

### 2.4 ✅ Local LLM: use Ollama structured outputs properly

Ollama supports a **`format` parameter accepting a JSON schema**, which constrains generation to your schema. Do not prompt-and-hope for JSON — pass the schema.

For model choice, current guidance (2026) favours **Qwen 3.6-27B or 35B-A3B** for reliable structured output on consumer hardware; Llama 3.1 8B performs comparably on *clean* input but degrades on messy real-world scan output. Since scan results are messy, budget for a 27B-class model on GPU, or use the DeepSeek API as you planned.

**Design the AI step defensively:**
- Cap input size (truncate per-asset detail, pass summaries) — long scan dumps blow the context and degrade reasoning
- Always validate returned JSON against a Pydantic schema; retry once on failure, then fall back to a deterministic rule-based path
- **Have a deterministic fallback anyway.** If the LLM fails mid-demo, the system should degrade to severity-sorted findings rather than show an error. This is the single highest-value reliability decision in the project.

### 2.5 ✅ 3D visualisation is feasible

A single domain scan yields roughly 20–300 hosts — trivial for WebGL. Use **`vasturiano/3d-force-graph`** (Three.js + d3-force-3d) rather than hand-rolling physics; it handles layout, labels, and picking out of the box. Keep your **D3.js 2D fallback** — it is essential for screenshots, projectors, and low-end machines, and reviewers always ask about it.

---

## Part 3 — How to Build the Demo

### 3.1 The demo is not the product — the *moment* is

Your examiner has seen forty CRUD web apps. What makes this land is a **narrative**: type a domain, watch the map materialise asset by asset, then see the AI draw a red path between two hosts that are individually "medium risk" but together critical.

**Structure the 5-minute demo:**

1. **0:00–0:30 — Cold open.** Type the domain. Show the target screen *before* clicking.
2. **0:30–2:00 — Discovery in motion.** Live progress: subdomains appearing, ports filling in, tech fingerprints landing. Show the forgotten-asset moment live.
3. **2:00–3:30 — The pivot.** Full map, then the AI narrative. *This is the core.* Individual findings are boring; the chain is the payoff.
4. **3:30–4:15 — Prioritisation.** Jump from a path to the remediation plan to the executive PDF. Show the two audiences are served by one analysis.
5. **4:15–5:00 — Scan history.** Re-scan, show delta and remediation progress. Proves it's a *system*, not a one-shot script.

### 3.2 Build order (12 weeks, demo-safe)

**Weeks 1–3 — Foundation (de-risk the unknowns FIRST)**
- Stand up Flask + SQLite + the scanner-worker split
- **Prove crt.sh enumeration works against your target today.** If it doesn't, everything downstream changes.
- Prove the NVD lookup + cache works end-to-end
- Get the NVD API key, set up Ollama, validate structured output against your actual schema

Do *not* start with the 3D map. Build the pipeline flat first — plain JSON, plain HTML. You can make it beautiful in week 9; you cannot debug a rendering bug during a scan.

**Weeks 4–6 — Recon pipeline**
- Subdomain enumeration (crt.sh primary, DNS resolution via DNSPython)
- Concurrent TCP port scan + service probing
- Tech fingerprinting + TLS/cert analysis (Python `cryptography`)
- Email security (SPF/DMARC/DKIM via DNSPython) — this is a differentiator most student projects skip entirely
- Wire into SQLite with scan-history tables from day one (migrating history later is painful)

**Weeks 7–8 — CVE matching + AI layer**
- CPE generation from detected versions → NVD (cached) → KEV enrichment
- Ollama structured-output analysis: attack paths, narrative, MITRE mapping, remediation, exec summary
- Deterministic fallback path
- MITRE technique lookup — use the **`attack-stix-lookup`** PyPI package (compact ATT&CK STIX 2.1 data, no graph DB needed). Do *not* build your own STIX pipeline.

**Weeks 9–10 — Visualisation + reports**
- 2D D3 graph first (fast, screenshot-friendly), then 3D force graph
- Chart.js for risk distribution and scan-over-time
- ReportLab: technical report + executive summary from one data structure

**Weeks 11–12 — Hardening, deploy, thesis**
- Rate limiting, timeouts, scan cancellation
- Deploy the worker + web split
- Record a backup demo video (assume live network fails on the day)
- Thesis writing runs *parallel* from week 1, not week 11

### 3.3 Demo reliability — non-negotiable

Live network scanning in front of examiners will fail at least once. Build for it:

- **Pre-seed a complete scan dataset** for your primary target. Demo mode loads it instantly; live mode is one button away. You look confident either way.
- Aggressive per-request timeouts; the whole scan must finish in <2 minutes or you've lost the room.
- **Scan your target in advance** so you know the result and can narrate it.
- Screenshot everything. Paper screenshots are your floor.

### 3.4 Legal and ethical — handle this early

You will be scanning infrastructure you do not own. This is governed by computer-misuse legislation in most jurisdictions (for example the UK Computer Crime Act 1997, the US Computer Fraud and Abuse Act, or equivalent local law). Non-negotiables:

- **Written authorisation from the asset owner** before scanning any system you do not own, on letterhead
- Prefer your **own domain or a lab you control** for the demo; a sanctioned third-party domain is the fallback
- Rate limits, single-source scanning, no exploitation — discovery only
- Passive sources (CT logs, Shodan InternetDB) are lower-risk than active scanning; lead with those
- Put an authorisation check in the UI itself. Examiners will notice, and it demonstrates professional maturity.

### 3.5 Success criteria for the demo

- [ ] Domain in → complete 3D map + AI analysis in under 2 minutes
- [ ] Finds at least one asset the target likely forgot about
- [ ] Identifies ≥1 multi-step path across two or more hosts
- [ ] Every finding maps to a real MITRE technique ID
- [ ] Remediation plan is prioritised and cites CVSS + KEV
- [ ] Both PDFs generate and are visibly different in register
- [ ] Scan history shows a real delta
- [ ] Zero unhandled exceptions in the live run

---

## Part 4 — Key Recommendations

1. **Split scanner from web app.** Mandatory, not optional — PythonAnywhere's free tier cannot run your stack.
2. **Swap Amass/WhatWeb/Shodan for crt.sh + pure-Python scanning.** Removes every binary dependency and every API key.
3. **Get the free NVD API key today.** 10× throughput, and it takes five minutes.
4. **Add CISA KEV enrichment.** Cheapest possible upgrade to output quality.
5. **Cite ThreatGraph explicitly and differentiate in writing.** Do not let an examiner find it first.
6. **Ship a deterministic AI fallback.** The demo must not die on an LLM hiccup.
7. **Build flat first, pretty second.** Data pipeline before 3D.
8. **Pre-seed the demo dataset.** Professional demo engineering, not a shortcut.
9. **Get written authorisation before scanning anything.** Non-negotiable, and a strong thesis artefact in itself.
10. **Start the literature review now.** It is the long pole in the write-up, and the prior-art work needs to be mature.

---

### Sources
- PythonAnywhere plan comparison — https://www.pythonanywhere.com/pricing/
- NVD API 2.0 developers guide — https://nvd.nist.gov/developers/start-here
- ThreatGraph — https://github.com/fcistud/ThreatGraph
- BreachPath attack path library — https://breachpath.org/attack-paths/
- Bitdefender BreachPath — https://www.bitdefender.com/business/support/en/77211-1476441-breach-path.html
- OASIS ASM Tools Comparison 2026 — https://www.paloaltonetworks.com/cyberpedia/asm-tools-comparison
- Synack ASM ranking 2026 — https://www.synack.com/blog/best-attack-surface-management-tools/
- Ollama structured outputs — https://docs.ollama.com/capabilities/structured-outputs
- MITRE ATT&CK data & tools — https://attack.mitre.org/resources/attack-data-and-tools/
- attack-stix-lookup (PyPI) — https://pypi.org/project/attack-stix-lookup/
- vasturiano/3d-force-graph — https://github.com/vasturiano/3d-force-graph
- crt.sh CT log search — https://crt.sh/