# ReconAI — Phase 0 repository audit

Date: 2026-10-11. Scope: the current `D:\ReconAI` checkout, including existing uncommitted and untracked application files. This report uses the **0–13 product phases in the latest request**, not the older six-phase enterprise roadmap.

## 1. Architecture summary

**Judgment: a substantial local security assessment workbench, with useful separation between observation, deterministic analysis and AI interpretation. It is not yet a production-qualified enterprise product.** Preserve this foundation and repair correctness before expanding features.

The execution flow is:

```text
Browser / CLI
  -> Flask routes, identity, roles, CSRF and approved web scan scopes
  -> persistent job admission -> process-local asyncio scan worker
  -> certificate-transparency discovery / optional DNS name enumeration
  -> DNS resolution and public-address checks
  -> concurrent TCP, HTTP fingerprints, certificate inspection
  -> CPE / NVD / KEV enrichment and SPF / DMARC / MX
  -> deterministic findings, stable finding IDs and risk calculation
  -> SQLite snapshots of observations and findings
  -> deterministic host graph, modeled paths and remediation simulations
  -> optional Ollama / DeepSeek interpretation with deterministic fallback
  -> vanilla JavaScript dashboard, offline Three.js / force-graph maps
```

### Architectural strengths

- Shared Pydantic observation/finding models with assignment validation.
- Scanner modules are separate from findings analysis and model-provider adapters.
- Findings carry evidence, confidence, source, fact/inference labels and deterministic IDs.
- Risk and graph construction run without an LLM. The model does not create scanner findings.
- Public address pinning and disabled HTTP redirects reduce DNS-rebinding and redirect SSRF exposure on the orchestrated scan path.
- SQLite WAL, transactional batch admission, bounded scan/AI admission and snapshot tooling already exist.
- Default-deny web authorization, local accounts, optional OIDC, audit records and expiring target scopes are implemented.

### Architectural limits

- `web/app.py:31` starts an asyncio daemon thread during import. HTTP and scan execution share process lifetime. There is no worker claim/lease protocol, durable execution context, retry policy or idempotent submission contract.
- `web/app.py:777` fails unfinished jobs on normal script startup. This is explicit failure handling, not restart recovery; importing the app through another server does not execute that startup block.
- SQLite schema changes are additive startup statements (`core/database.py:205`), without a versioned migration ledger or a tested production upgrade/rollback workflow.
- `web/app.py`, `core/orchestrator.py`, `core/database.py` and the approximately 2,000-line `main.js` hold multiple responsibilities. Routes directly orchestrate storage, analysis, presentation and background threads.
- The domain model is scan-centered and hostname-centered. It lacks the requested persistent organization/asset relationship inventory and analyst ownership decisions.

## 2. Repository structure

| Location | Actual responsibility |
|---|---|
| `reconai/core/models.py` | Scan, asset, port, technology, certificate, email, CVE and finding contracts |
| `reconai/core/config.py`, `policy.py` | Environment configuration, target/reference checks and scan profiles |
| `reconai/core/orchestrator.py` | Discovery, host probing, enrichment, cancellation, deadlines and evidence assembly |
| `reconai/core/analyzer.py`, `risk_engine.py` | Rules, evidence grading, severity and deterministic risk contributions |
| `reconai/core/database.py`, `jobs.py` | SQLite schema, observation persistence, history, caches and job state |
| `reconai/core/governance.py`, `backup.py` | Accounts/sessions/scopes/audit and consistent online SQLite snapshots |
| `reconai/scanners/` | CT, TCP, HTTP, TLS, email policy and vulnerability-feed adapters |
| `reconai/ai/graph.py`, `counterfactual.py` | Evidence-backed modeled paths and finding-removal simulations |
| `reconai/ai/analysis.py`, `llm.py` | Narrative schema, identifier checks, fallback and Ollama/DeepSeek adapters |
| `reconai/cli.py` | Scan/history/show/diff and AI commands |
| `web/app.py`, `access.py`, `accounts.py`, `telemetry.py` | HTTP APIs, identity/authorization, operator recovery and diagnostics |
| `web/templates/`, `web/static/` | Dashboard, account/admin screens, evidence views and 2D/3D rendering |
| `frontend/vendor-entry.js`, `scripts/build-frontend.mjs` | Reproducible offline graph dependency bundle and license notices; this is not a second dashboard application |
| `lab/` | Synthetic analysis evaluation with planted weaknesses and negative controls |
| `tests/`, `tests/browser/` | Backend/component regressions and isolated Chromium workflows |
| `.github/` | Windows/Linux Python CI, browser/build/advisory checks and Dependabot |
| `docs/`, `README.md`, `.env.example` | Mixed current operating instructions and older planning/review documents |
| `reconai/web/__init__.py` | Empty package placeholder; the running web application is top-level `web/` |
| `agent/`, `.agents/`, `.claude/` | Development assistant material, not runtime product modules |
| `data/` | Runtime evidence database and KEV cache; not application source |

No applicable `AGENTS.md` was found in the workspace file search. The worktree contains many existing modified/untracked files, including the web application, tests and CI configuration. An audit of this checkout does not establish that these files are present in a committed release.

## 3. Existing features and verification

### Implemented capabilities

- Batch web submission of up to 20 approved targets, persistent queue display, two simultaneous scans and cancellation controls.
- Explicit single-host, safe, normal and extended policies with bounded web host counts.
- CT discovery through two sources, optional DNS name enumeration, IPv4/IPv6 resolution, raw TCP connect scanning and banner-based service guesses.
- HTTP header/cookie/meta/path fingerprinting with content-marker checks; TLS expiry, validity dates, SAN checks and negotiated protocol/cipher assessment.
- SPF/DMARC/MX assessment; version-dependent CPE mapping, NVD lookups and KEV enrichment.
- Deterministic findings/risk, confidence/provenance, modeled attack paths, finding explanations and remediation simulations.
- Saved assessments and observations, basic asset/finding differences, AI outcome persistence and local snapshots.
- Local sign-in, roles, session expiry/revocation, CSRF, password lifecycle, target approval/expiry/revocation and audit pages. OIDC exists as an optional adapter.
- Dashboard sections for overview, findings, observed services, LLM response, paths, fixes and changes; evidence inspection, shared semantic icons, map filters/search, camera presets, path focus/playback and 2D fallback.
- CSV findings/remediation exports and a Markdown scan briefing.

### Checks run during this audit

| Check | Observed result | Interpretation |
|---|---|---|
| Existing backend suite, excluding browser tests | **352 passed**, 20.45 seconds | Current regression baseline passes |
| Backend statement coverage | **79.25%**, 4,279 statements, 888 missed | Above the configured 70% gate; not a correctness or security guarantee |
| Existing browser suite | **14 passed, 1 failed**, 56.68 seconds | Full browser baseline is not reliably green |
| Retry of the failed viewer LLM navigation test | **1 passed**, 2.76 seconds | Intermittent failure remains unresolved |
| CI Ruff profile: E4/E7/E9/F | Passed | Import/name/basic syntax checks; not a comprehensive lint policy |
| `npm run check` | Passed | JavaScript syntax checks only |
| `pip check` | Passed | Installed Python requirements are consistent |
| `pip_audit -r requirements.txt` | No known vulnerabilities found | Advisory snapshot for pinned production requirements |
| `npm audit --audit-level=high` | Found 0 vulnerabilities | Advisory snapshot for the dependency lock |
| `python -m lab.evaluate --json` | 13/13 planted weaknesses, macro precision/recall 1.0, no false positives | Three synthetic analyzer scenarios; not live scanner accuracy |
| Read-only existing SQLite `PRAGMA quick_check` | `ok` | Basic current database integrity |
| Existing database counts | 12 scans, 3 jobs, 0 users, 0 approved scopes | Evidence exists; first administrator and target approvals have not been provisioned |
| Existing server at `127.0.0.1:5000` | Connection refused on health, login and scans routes | No reachable application listener at audit time |
| `python -m reconai.cli ai status` | Ollama unavailable; `localhost:11434` refused connection; configured model `llama3.1:8b` | Installed model files alone do not establish an available inference service |

The project did run through isolated local Flask HTTP servers in the Chromium suite. The existing deployment was not started or reconfigured, and its database was not migrated by this audit. No public scan or hosted-model generation was launched.

Most component tests replace web identity with an administrator fixture (`tests/conftest.py:7`). Dedicated `real_identity` suites separately exercise the actual guard and sessions. Browser scanner/model dependencies are controlled fixtures. These boundaries are useful but must remain visible when interpreting the numbers.

Lower backend coverage includes TLS 58%, ports 60%, CVE 68%, orchestrator 73%, providers 78% and CLI 48%. No representative load/soak capacity qualification or real configured-model acceptance was established.

## 4. Broken or incomplete features

Priority definitions: **P1** = wrong assessment/data integrity or a release blocker; **P2** = meaningful completeness, maintainability or operational limitation. These are audit priorities, not CVSS ratings.

### A01 — P1: fixing a finding can increase risk

Evidence: `reconai/core/risk_engine.py:73`, `:105`; `reconai/ai/counterfactual.py:25`.

The severity-band denominator uses the number of findings in that band. Removing a weak contribution reduces the damping of every remaining contribution. An offline fixture with two critical findings—one high-confidence remote finding and one low-confidence physical-access finding—returned:

```text
risk before: 42
risk after fixing the weaker finding: 43
counterfactual risk_reduction: -1
```

This undermines remediation ranking and makes “risk reduction” misleading. Acceptance should include monotonicity properties across valid findings, not just deterministic repeatability. Current risk is high=bad; a future high=good security score must have a distinct name and documented conversion.

### A02 — P1: the path limit can hide the highest-risk path

Evidence: `reconai/ai/graph.py:421`, especially `:443`, `:461`, `:488`.

Enumeration stops recording at 25 paths before sorting by risk. A fixture with 25 medium exposed-service paths followed by a critical remote-CVE host returned 25 paths with maximum risk 45; the critical host was an entry point but absent from the returned paths. This affects “highest risk path,” path counts and every downstream impact calculation. Bound computation while selecting the actual highest-priority candidates, and report truncation/completeness explicitly.

### A03 — P1: DNS failures become asserted missing email policies

Evidence: `reconai/scanners/email_security.py:143`, `:158`, `:166`.

TXT/MX lookup helpers collapse timeout, resolver failure and authoritative absence into empty lists. With a resolver that raises a timeout for every query, the real email analysis returned “No SPF record published,” “No DMARC record published” and “No MX records.” These are unsupported facts when DNS could not be checked. Preserve query outcome separately from record content, and mark failed checks unknown/degraded.

### A04 — P1: persistence failure can still publish a completed job

Evidence: `reconai/core/orchestrator.py:723`, `:738`; `web/app.py:419`; `reconai/core/jobs.py:94`.

`scan_and_save` catches a save exception and returns a result with an error and `health['db']='down'`, potentially with `scan_id=None`. The web worker uses the result's scan status and calls `mark_completed` without requiring a valid saved result ID. The job result column permits null. Therefore the completion path can report success without a retrievable assessment. This is confirmed by control-flow inspection; a live disk failure was not induced. Completion must require committed evidence, with an explicit failed-save/recovery state.

The metadata update in `database.save_scan` also catches every exception and continues (`database.py:310`), risking default status/version/health fields on otherwise saved evidence.

### A05 — P1: AI reference validation is incomplete

Evidence: `reconai/ai/analysis.py:89`, `:193`, `:665`.

Grounding checks recognize hostnames, CVEs and MITRE identifiers, and narrative path indexes are range checked. Remediation finding IDs, titles and `severs_path_ids` are not matched to the actual assessment. An offline fake provider was accepted with `source='llm'`, nonexistent finding `F-deadbeef0000` and path reference `[999]`. Provider schema constraints and Pydantic constraints also differ. Validate every structured reference against the supplied evidence, recompute impact fields deterministically, and treat prose grounding as a separate limitation. Identifier validation does not establish that every narrative claim is true.

### A06 — P1: scan comparison can misstate persistence and resolution

Evidence: `reconai/core/database.py:555`; `reconai/cli.py:165`.

Finding comparison uses category/title/hostname, omitting stable finding ID, port and CVE identity. A fixture changing the port and finding ID while retaining the title produced one persistent finding and no new/resolved entries. Comparison also lacks scan-profile/completeness checks: a partial or narrower follow-up can make an unobserved finding look resolved. The web route rejects different domains, but the shared comparison function used by CLI does not. Use stable observation identity and distinguish resolved from not reassessed/unknown.

### A07 — P2: vulnerability intelligence can be stale or incomplete

Evidence: `reconai/scanners/cve.py:74`, `:147`, `:152`, `:205`; `reconai/core/database.py:588`.

- NVD requests one page of 20 results without iterating `totalResults`/`startIndex`.
- SQLite stores `fetched_at` but cache reads do not expire records; the disk KEV cache is also reused without an automatic age policy.
- Parsing handles CVSS 3.1/3.0; records carrying only other metric versions have no parsed score/vector.
- A small hardcoded CPE product map needs catalog validation, particularly aliases such as Spring Boot versus Spring Framework.
- Anonymous live NVD enrichment is deliberately skipped; absence of a key must remain visible as incomplete coverage.

These are source-level findings. External feed contracts and real product applicability were not independently requalified here.

### A08 — P2: risk/path-impact features are only partially connected

Evidence: `risk_engine.py:107`, `database.py:288`, `web/app.py:500`, `counterfactual.py:55`.

The risk API accepts `path_counts`, but normal save/summary calls omit it, so the optional path multiplier is not part of the ordinary scan score. Asset importance, finding age and persistent asset-level scores are absent. Remediation repeatedly rebuilds the graph per finding; summary and remediation endpoints duplicate that work. `assets_protected` counts removed objective strings, not distinct assets. No graph centrality or critical-asset weighting is implemented. Path IDs are positional indexes, and graph paths chiefly represent direct/same-host hypotheses rather than a general organization-wide trust/capability model.

### A09 — P2: discovery is not the requested digital-footprint inventory

Evidence: `models.py:46`, `subdomains.py:150`, `orchestrator.py:299`.

Assets retain hostname, IP list and a source string. There is no organization model, relationship observation table, DNS/CNAME/certificate relationship history, attribution classification, asset confirm/exclude workflow or stable cross-scan inventory identity. Combining sources can discard provenance. Cert Spotter fetches a single response without a pagination loop. DNS enumeration lacks wildcard filtering. Web scan limits are explicit, but the lower-level/CLI default does not itself apply the same 100-host policy when `limit_hosts=None`.

### A10 — P2: exposure assessment has important visibility limits

DKIM is not implemented. SPF is parsed rather than fully recursively evaluated. TLS inspects one selected TLS port and a negotiated handshake; it does not enumerate all accepted protocols/ciphers or perform complete trust-chain validation. HTTP fingerprints return the first usable candidate service, so a host with different applications on several ports is not fully represented. IP-specific port results are merged into host-level observations. DNS/TLS/HTTP failure classification should distinguish unavailable checks from a clean result.

### A11 — P2: dashboard has an intermittent early-navigation failure

Evidence: `tests/browser/test_identity.py:50`; `main.js:1718`, `:2016`.

The full suite failed after a viewer clicked “LLM response”: the panel remained on overview and never showed “No saved LLM response.” The isolated retry passed. This does not prove the precise cause; initialization/event readiness and render timing need a deterministic reproduction. Keep this failure visible instead of treating a retry as a fix.

Additional UI gaps: role icons are inferred from findings rather than complete service observations (`web/app.py:104`), so an otherwise healthy service can receive a generic host icon. Changing assessments can temporarily leave prior assessment content visible while new data loads. There is no large-graph performance qualification, comprehensive accessibility audit, persistent saved filters or reliable deep linking. Shared 2D/3D icon vocabulary and camera controls are real and worth preserving.

### A12 — P2: reporting and monitoring are incomplete

PDF technical/executive reports do not exist. `reportlab` is installed but unused; available exports are CSV and Markdown (`main.js:1321`). History does not compare full port/TLS/email/path observations or provide scheduled reassessment and meaningful score trends. HTTP metrics are process-local counters without an exporter, aggregation, dashboards or alerts. Readiness checks database tables, not worker ownership, write capacity or upstream coverage. There is no production process supervisor, deployment manifest or tested shared HTTPS release configuration.

## 5. Phase status table

Statuses reflect the latest requested deliverables, not whether a directory or an earlier milestone exists. A phase can contain useful code and still need rework when its central output is wrong.

| Phase | Status | Repository evidence / remaining work |
|---|---|---|
| 0 — Repository audit | COMPLETE | Inspection, baseline checks, targeted reproductions and this report completed |
| 1 — Core platform/data model | MOSTLY COMPLETE | Shared models, SQLite, APIs/config/errors/logging exist; repair persistence and add explicit migrations/contracts/worker lifecycle |
| 2 — External asset discovery | PARTIAL | CT/DNS inventory exists; attribution, relationship provenance and confirm/exclude workflow are missing |
| 3 — Recon/exposure | PARTIAL | TCP/HTTP/TLS/SPF/DMARC/MX exist; DNS failure semantics, DKIM and multi-service visibility remain |
| 4 — Vulnerability intelligence | PARTIAL | CPE/NVD/KEV/cache/dedup exist; pagination, freshness, metric coverage and mapping qualification remain |
| 5 — Risk scoring | BROKEN / NEEDS REWORK | Deterministic scoring exists but fixing an issue can increase risk; asset/context/path factors incomplete |
| 6 — Attack graph/path engine | BROKEN / NEEDS REWORK | Useful evidence-backed hypotheses exist; early truncation can omit the highest-risk path; stable path identity/general relationship model missing |
| 7 — Path impact/remediation | PARTIAL | Finding-removal simulation/ranking exists; inherits scoring/path defects and mislabels objective count as assets protected |
| 8 — AI investigation | PARTIAL | Ollama/DeepSeek/schema/fallback exist; fabricated remediation references accepted; real Ollama unavailable during audit |
| 9 — Dashboard/visualization | MOSTLY COMPLETE | Working evidence/AI/service navigation and 2D/3D workflows; intermittent navigation failure, semantic role gaps and enterprise redesign/qualification remain |
| 10 — Historical monitoring | PARTIAL | Scan snapshots and basic differences exist; comparison semantics, rich deltas, scheduling and trends remain |
| 11 — Reporting | PARTIAL | CSV/Markdown exports exist; requested technical/executive PDFs and report qualification are not implemented |
| 12 — Testing/hardening/performance | PARTIAL | Extensive regressions/CI/negative controls exist; browser baseline intermittent, newly found defects uncovered, live accuracy/load/recovery qualification missing |
| 13 — Documentation/deployment | PARTIAL | Useful README/operations/identity/ADR documents exist; stale phase claims and production installation/upgrade/deployment qualification remain |

## 6. Technical debt

1. **Release reproducibility:** substantial application code is untracked in the current worktree. Establish a reviewed source snapshot before claiming a reproducible deployment or hosted CI result.
2. **Application lifecycle:** app import has thread/config/global-state side effects. Add an app factory and separate services incrementally; preserve route contracts and existing evidence.
3. **Duplicated/unused material:** `services_config.json` is loaded, while the neighboring YAML has conflicting older rules and no runtime reader. `python-nmap` and `reportlab` have no runtime import in the audited product. `reconai/web` is an empty alternate package. `MAIL_SPOOFING` has graph rule metadata but no construction branch. Remove or clarify after proving no consumer relies on each item.
4. **Dependency boundaries:** production requirements include pytest/coverage tooling and many frozen transitive dependencies. Separate runtime/test inputs while retaining reproducible locks and advisory checks.
5. **Broad exception suppression:** some resilience handlers are appropriate, but metadata persistence, model reconstruction and feed/DNS errors can silently hide failure. Define typed outcomes and record degraded evidence explicitly.
6. **Database/model evolution:** store scan policy, observation provenance and full scoring inputs/breakdowns. Current summaries recompute risk using current code while history stores earlier scores, risking inconsistent version interpretation after future changes.
7. **Expensive derived work:** cache/reuse immutable graph and counterfactual results by assessment and engine version. Measure representative sizes before optimizing or selecting a deployment capacity.
8. **Documentation drift:** `SESSION_HANDOFF.md` still calls the AI phase not started; README diagrams and multiple phase schemes disagree with actual code. Risk-engine docstrings reference a nonexistent standalone `tests/test_risk_engine.py`; tests are in other suites. The conversion docstring says observations are not persisted although they now are.
9. **Frontend boundaries:** split API/state/navigation/evidence/graph modules, define readiness explicitly, and give partial/error states a consistent contract. Keep source labels and uncertainty visible.

## 7. Security concerns

### Controls that are present

- Local-only default server binding, trusted Host names and no Flask debugger.
- Server-side default-deny endpoint role classification, opaque hashed session tokens, scrypt passwords, expiry/revocation and CSRF checks.
- First-run local administrator setup; no shipped default account/password.
- Persistent login throttling, expiring admin-approved scopes, queued-target rechecks and append-only audit triggers.
- Parameterized application SQL, bounded request body, escaped evidence presentation and CSV formula neutralization.
- Orchestrated public-IP pinning, no target-controlled HTTP redirects and bounded response reads on several network adapters.
- Pinned dependencies, offline graph assets, license notices and dependency advisory CI.

### Risks and limits

1. **Incorrect evidence is a security product risk.** A03 and A05 can make a report state facts or reference evidence that was never observed. Risk/path defects can misprioritize work.
2. **Public-address classification is incomplete.** `config.is_publicly_routable` relies on `ipaddress.is_global`. In the installed Python, both `224.0.0.1` and `ff02::1` returned true through this function. Explicit multicast/reserved/scope exclusions are needed; no packets were sent in this reproduction. This finding does not establish a private-address SSRF bypass.
3. **Development deployment only.** Password-mode cookies are not marked Secure because the default transport is loopback HTTP. TLS, proxy trust and process supervision must be engineered together before shared deployment. OIDC signing/claim protections have controlled tests, not acceptance against a real organizational provider. MFA is not implemented locally.
4. **Single organization/workspace boundary.** All permitted users can read shared assessments. There is no tenant/project-level isolation. CLI operators bypass web identity/scopes by design and require trusted filesystem access.
5. **Audit durability limits.** SQL append-only triggers do not protect against a privileged database owner. Cross-origin rejections occur before the normal access-denial journal. No immutable off-host audit sink or retention policy exists.
6. **Operational sensitivity.** Database/snapshots contain assessment evidence, password hashes and session records. Protect filesystem access, backup retention and restored sessions; a local snapshot is not disaster recovery.
7. **Resource/recovery limits.** Cancellation and scan/AI ownership are process-local. Blocking SQLite operations and expensive derivation can compete with HTTP requests. Streaming provider read timeouts are not an overall generation deadline. The AI cache is not bounded by an eviction policy. These require measured resource budgets and recovery testing.
8. **Model trust boundaries.** Scanner-derived text enters prompts; existing identifier checks do not establish resistance to all prompt injection or fabricated prose. Hosted-provider use also needs an explicit data-handling policy before sensitive team evidence is sent externally.

No exploit, credential attack, malware, persistence technique or destructive test was performed. No claim of compliance certification or completed penetration test is made.

## 8. Recommended next phase

**Next: a bounded Phase 1 correctness and lifecycle hardening increment. Do not begin with another visual rewrite or additional scanners.**

Proposed reviewable order after approval:

1. Add regression cases for A01–A06 and multicast classification; make finding removal monotonic, select bounded paths correctly, preserve DNS unknowns, require committed results and validate all AI references.
2. Fix the intermittent viewer navigation failure with controlled early-click/delayed-load journeys. Require the full browser suite to pass without retrying away failures.
3. Persist scan policy/completeness and scoring provenance; implement versioned schema migration tests and honest history resolution semantics.
4. Separate HTTP lifecycle from worker ownership, persist the full job execution contract/cancellation, then add transactional claims/leases, bounded retries and idempotency. Prove worker kill/restart and duplicate delivery preserve evidence.
5. Qualify PostgreSQL/shared deployment only when its migration/restore path is ready. Keep local SQLite usable. Then return to the requested attribution, intelligence, dashboard and reporting phases.

Completion gates for the first increment: all newly reproduced defects have failing-before/passing-after regressions; existing backend tests remain green; the full browser suite is stable; failed checks cannot become clean or missing-policy facts; completed jobs always link to durable evidence; no existing assessment is lost. Publish the limitations and measured results at the phase boundary.

## 9. Exact point where development stopped

- **Before this audit:** the older enterprise roadmap stopped after Phase 2, local identity and governance. Its Phase 3, durable execution/persistence, was planned and not implemented. Main dashboard redesign was reserved for its Phase 4.
- **Under the latest 0–13 product roadmap:** implementation already spans discovery through AI/UI/history. It is inaccurate to call everything through a single numbered phase finished. Use the table above as the current baseline.
- **This turn stops at completed Phase 0.** Only this audit report was added. No application source, schema, dependencies or deployment configuration was changed, and no next-phase fix was implemented. Tests generated their normal coverage/cache/browser artifacts.
- **Current local environment:** no reachable listener on port 5000; Ollama port 11434 unavailable; first administrator and scopes absent in the existing database. Browser fixtures ran independently and do not change that deployment state.

The next authorized implementation should start with the correctness/lifecycle increment above, with a separate reviewable handoff before broader feature expansion.
