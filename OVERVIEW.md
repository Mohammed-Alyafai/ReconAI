# ReconAI — Codebase Overview

Review date: 2026-10-16. Repository reviewed: `D:\ReconAI`.

This document explains the current source from software architecture, development, and product perspectives. It complements [README.md](README.md) and the detailed models in [docs/](docs/). It records observations and recommendations; it does not authorize implementation or changes to frozen contracts.

## Contents

- [1. Executive assessment](#1-executive-assessment)
- [2. Review scope and evidence](#2-review-scope-and-evidence)
- [3. Current version and documentation precedence](#3-current-version-and-documentation-precedence)
- [4. Architecture and runtime](#4-architecture-and-runtime)
- [5. Assessment workflow and recovery](#5-assessment-workflow-and-recovery)
- [6. Data model and historical authority](#6-data-model-and-historical-authority)
- [7. Deterministic security engines](#7-deterministic-security-engines)
- [8. Current AI analyst implementation](#8-current-ai-analyst-implementation)
- [9. Developer guide and maintainability](#9-developer-guide-and-maintainability)
- [10. Product experience and business fit](#10-product-experience-and-business-fit)
- [11. Security and operational boundaries](#11-security-and-operational-boundaries)
- [12. Scalability assessment](#12-scalability-assessment)
- [13. Quality and verification](#13-quality-and-verification)
- [14. Actionable findings and decisions](#14-actionable-findings-and-decisions)
- [15. Running and navigating the project](#15-running-and-navigating-the-project)
- [16. Questions before further development](#16-questions-before-further-development)

## 1. Executive assessment

ReconAI is a private, single-organization external attack-surface assessment workbench. It connects authorized reconnaissance to retained evidence, findings, explainable risk, conditional attack opportunities, individual remediation priorities, AI explanation, historical comparison, and executive/technical PDF reports.

Its strongest architectural decision is separating collected evidence and deterministic security calculations from explanatory prose and visual presentation. A saved assessment is the principal unit of authority. Stable identities, captured policy, explicit completeness, and versioned snapshots make later investigation possible without silently reinterpreting historical evidence.

The implementation is a modular monolith: Flask and Waitress serve HTTP, an embedded asyncio worker executes durable scan jobs, and SQLite stores both queue state and assessment data. This is a coherent fit for controlled local/team evaluation. It is not an established multi-tenant, highly available, or horizontally scalable platform.

The current source extends beyond the supplied 1.0.0 handoffs. The application reports **1.0.1**, but later UX and AI analyst work also exists under that application version. The latest AI review explicitly records **unmet live Llama narrative acceptance**. Deterministic fallback and passing fixture tests must not be presented as successful live-model interpretation.

Primary development opportunities are clearer source/release provenance, a measured performance envelope, smaller application/UI boundaries, and product acceptance based on an analyst's ability to reach a defensible decision. Preserve the existing evidence and historical contracts while addressing these.

## 2. Review scope and evidence

The review inventoried application, scanner, AI, reporting, frontend, test, lab, build, deployment, CI, and documentation areas. It traced startup, access enforcement, scan admission, claims/recovery, collection, persistence, deterministic calculations, AI generation, UI state, history, and report capture through source and tests. This is repository-wide static exploration with focused implementation reads, not a claim that every dependency or generated file was manually audited line by line.

Included source evidence:

- Runtime: `web/serve.py`, `web/app.py`, `web/access.py`, `web/telemetry.py`, `reconai/cli.py`.
- Core: models/config/policy, jobs/execution/worker, orchestrator/provenance, database/migrations, footprint/exposure/intelligence, scoring, graph, remediation, history, governance, backup.
- Consumers: `reconai/ai/`, `reconai/reports/`, first-party browser modules/templates, test fixtures, CI, release/frontend builders.
- Documentation: Phase 0–13 handoffs and detailed models, current README/architecture/limitations, patch notes, UX review, and AI analyst experience review.

Excluded from content inspection: `.env`, private assessment databases, backups, runtime evidence, browser profiles, and dependency internals. Test/QA result statements below are attributed to retained documentation unless explicitly listed as fresh checks. No server, scan, model request, migration, package build, or database inspection was performed for this review.

Git status returned `fatal: this operation must be run in a work tree` from the inspection environment. Consequently, this review does not assert a clean checkout, a verified commit identity, or which source files are uncommitted. No Git configuration was changed.

## 3. Current version and documentation precedence

| Contract | Observed current source |
| --- | --- |
| Application | `1.0.1` in `reconai/version.py` |
| Pipeline | `v5-intelligence` |
| Risk implementation | `v3-phase6`, plus validated policy fingerprint |
| Graph / paths / MITRE | `graph-1` / `paths-1` / `mitre-rules-1` |
| Remediation components | `path-impact-1` / `priority-1` / `remediation-rules-1` |
| AI analysis | `v5-analyst` |
| AI input / prompt / schema / validation / fallback | Revision 2 in `reconai/ai/investigation.py` |
| AI interpretation wire contract | `analyst-interpretation-1` |
| History / reporting | `history-v1` / `reports-v1` |
| Ordered assessment migrations | 1–9 |

Read historical documents chronologically. The Phase 0 defects describe the starting point; later phases supersede many of them. Phase 13 establishes the 1.0.0 qualification scope. The 1.0.1 release review describes the packaged UI patch. Subsequent [UX review](docs/UX_PRODUCT_REVIEW.md) and [AI analyst review](docs/AI_ANALYST_EXPERIENCE_REVIEW.md) describe additional source work, including changes absent from the frozen 1.0.1 archive.

In particular, the original [Phase 9 architecture](docs/PHASE9_AI_ARCHITECTURE.md) describes revision-1 slot narration. Current source adds qualitative interpretation, server-assembled saved fact anchors, a richer context projection, and a nine-section reading experience. The older architecture remains useful history, not a complete specification of today's AI code.

**Release implication:** `1.0.1` alone does not identify the exact source behavior. A future review should record commit/content identity and AI contract versions alongside application version before promoting another artifact.

## 4. Architecture and runtime

```mermaid
flowchart TB
    Browser[Authenticated browser] --> WSGI[Waitress and Flask]
    CLI[Trusted local CLI] --> Pipeline[Async assessment pipeline]
    WSGI --> Access[Roles, CSRF, approved target scopes]
    Access --> Jobs[Durable job admission]
    Jobs --> DB[(Local SQLite WAL)]
    DB --> Worker[Embedded scan worker]
    Worker --> Pipeline
    Pipeline --> Collectors[TCP, HTTP, TLS, DNS and CT collectors]
    Collectors --> Evidence[Typed observations and findings]
    Pipeline --> Intel[NVD and CISA enrichment]
    Intel --> Evidence
    Evidence --> Engines[Risk, graph and remediation engines]
    Engines --> Commit[Atomic assessment publication]
    Commit --> DB
    DB --> Reads[Saved assessment read services]
    Reads --> UI[Evidence views and 2D or 3D graph]
    Reads --> History[Coverage-aware history]
    Reads --> Reports[Read-only PDF capture and layout]
    Reads --> AI[Explicit AI task and validation]
    AI --> Provider[Configured Ollama or explicit DeepSeek]
    AI --> Revisions[Saved explanation revisions]
    Revisions --> DB
    UI --> Browser
    History --> Browser
    Reports --> Browser
```

### Patterns in use

| Pattern | Implementation and implication |
| --- | --- |
| Modular monolith | Python packages provide subsystem boundaries without a broker or service fleet. Deployment is simple; shared resources and failures remain coupled. |
| Typed evidence pipeline | Pydantic models carry observations with assignment validation and forbidden extra fields. Many richer snapshots still use dictionaries/JSON. |
| Durable local queue | SQLite claims, lease tokens, captured execution policy, cancellation intent, and terminal publication coordinate workers. |
| Pure deterministic domain engines | Risk, typed graph, remediation, and history logic can be exercised against fixtures independently of collectors. |
| Snapshot authority | Saved outputs and versions remain authoritative even when current executable logic changes. |
| Compatibility adapters | `ai/graph.py`, `ai/counterfactual.py`, and existing API envelopes preserve older consumers over newer core contracts. |
| Read-oriented consumers | UI and PDF/report/history paths primarily consume retained facts. Operational session/audit/task bookkeeping can still write. |

### Startup

`python -m web.serve` validates configuration, configures Waitress, binds the listener before admitting work, initializes schema, then starts the worker. Binding first prevents a failed listener from starting scans. Shutdown closes serving and stops the worker with bounded waits.

Importing `web.app` does not start workers or migrations, but the module still constructs a global Flask app and installs configuration/hooks. This is less isolated than an application-factory design. The code supports HTTP-only initialization and a standalone worker entry point; this does not expand the documented single-process deployment qualification.

Default runtime is one Waitress process with four HTTP threads and two concurrent scans. `web/app.py` caps active/pending scan admission at 100 and batch size at 20. Host and adapter concurrency introduce further nested limits. These are resource controls, not measured throughput promises.

## 5. Assessment workflow and recovery

```mermaid
sequenceDiagram
    participant U as Analyst
    participant H as Flask and access guards
    participant Q as SQLite jobs
    participant W as Worker
    participant P as Collectors and analyzers
    participant S as Assessment store
    U->>H: Submit targets, profile, authorization reference
    H->>H: Validate role, CSRF, targets and approved scope
    H->>Q: Capture policy and admit batch atomically
    H-->>U: Durable job identifiers
    W->>Q: Claim job with owner, token and lease
    W->>W: Recheck active account and scope
    W->>Q: Start and periodically renew lease
    W->>P: Execute captured settings with cancellation checks
    P-->>W: Observations, findings, coverage and errors
    W->>S: Score and request fenced persistence
    S->>S: Store evidence, inventory, graph and remediation
    S->>Q: Publish terminal job and assessment in one transaction
    U->>H: Read saved assessment
    H-->>U: Retained values and explicit limitations
```

The orchestrator performs CT discovery and optional bounded DNS name enumeration, resolves/pins public addresses, processes host endpoints, enriches observed technologies with intelligence, checks email configuration, builds findings, and finalizes coverage/provenance. Completed host work can survive cancellation as partial evidence. Unfinished host-local work may be lost and remains unknown.

`ScanPolicy.from_mode()` defines these defaults:

| Profile | Hosts | Collection characteristics |
| --- | ---: | --- |
| `host` | 1 | Explicit host; ports 22/80/443; no HTTP path probing or CVE enrichment |
| `safe` | 20 | CT discovery, ports 80/443/8080/8443, no DNS name enumeration |
| `normal` | 50 | Discovery, DNS name enumeration, configured curated port list |
| `full` | 100 | Larger host bound with the existing collection family |

These are profile defaults and maxima for the mode factory; lower-level custom/CLI paths require separate inspection when reasoning about effective limits. The standalone `ScanPolicy` dataclass default is not identical to the web safe-mode factory default.

```mermaid
stateDiagram-v2
    [*] --> QUEUED
    QUEUED --> CLAIMED: Atomic claim
    CLAIMED --> RUNNING: Current token and valid permission
    CLAIMED --> RECOVERABLE: Expired claim or eligible preparation failure
    RECOVERABLE --> CLAIMED: Backoff and attempts remain
    CLAIMED --> FAILED: Attempts exhausted or fatal failure
    RUNNING --> COMPLETED: Durable evidence published
    RUNNING --> PARTIAL: Partial evidence published
    RUNNING --> FAILED: Interrupted or failed execution
    QUEUED --> CANCEL_REQUESTED
    CLAIMED --> CANCEL_REQUESTED
    RUNNING --> CANCEL_REQUESTED
    CANCEL_REQUESTED --> CANCELLED: Cooperation or recovery
```

Claims default to 30-second leases with renewal every third of the lease. Expired pre-execution claims may recover within a three-claim limit. Expired running work fails explicitly rather than automatically rescanning. Late/stale workers cannot publish under an expired token. Idempotency keys deduplicate matching submissions; conflicting reuse is rejected. No software rollback can undo network requests already sent.

## 6. Data model and historical authority

The database combines relational identity/indexing with JSON evidence and versioned output snapshots. It is not a full event-sourced system: selected inventory/review events coexist with mutable operational rows, latest pointers, and retained snapshots.

```mermaid
erDiagram
    SCANS ||--o{ ASSETS : records
    SCANS ||--o{ FINDINGS : records
    SCANS ||--o{ TECHNOLOGIES : records
    SCANS ||--o{ OBSERVATIONS : retains
    SCANS ||--o{ EXPOSURE_SERVICES : retains
    SCANS ||--o{ VULNERABILITY_INTELLIGENCE : retains
    SCANS ||--o{ AI_ANALYSIS_VERSIONS : explains
    SCANS ||--o{ AI_ANALYSIS_TASKS : requests
    SCANS ||--o{ FOOTPRINT_OBSERVATIONS : captures
    FOOTPRINT_ASSETS ||--o{ FOOTPRINT_MEMBERSHIPS : belongs
    FOOTPRINT_TARGETS ||--o{ FOOTPRINT_MEMBERSHIPS : includes
    FOOTPRINT_MEMBERSHIPS ||--o{ FOOTPRINT_OBSERVATIONS : observed
    FOOTPRINT_OBSERVATIONS ||--o{ FOOTPRINT_EVIDENCE : supports
    FOOTPRINT_RELATIONSHIPS ||--o{ FOOTPRINT_EVIDENCE : supported
    USERS ||--o{ USER_SESSIONS : authenticates
```

The diagram is a conceptual subset; it omits caches, several governance/event tables, and JSON-internal references. Successful jobs carry a result reference to a saved scan; not every saved assessment originates from a web job.

Important distinctions:

- `assets` are assessment observations. `footprint_assets` are persistent canonical names/IPs. Membership owns target-specific attribution, review, and lifecycle.
- Assessment UUID, execution identity, observation UUID, finding ID, AP ID, and RM ID serve different continuity purposes. Array position is not identity.
- `scoring_provenance`, `graph_provenance`, and `remediation_provenance` preserve model inputs/results and versions. Graph candidates and selected paths are distinct.
- Assessment evidence, inventory/exposure/intelligence, graph/remediation, and job terminal state share a fenced transaction. A graph/remediation failure rolls back publication.
- AI saves append a revision and update the latest pointer/task receipt atomically. This is application-level revision preservation, not storage tamper resistance.
- Migrations are contiguous, transactional, repeatable, and refuse unknown/newer schema ledgers. Missing historical model outputs are generally not fabricated.

History compares stable saved identities and demands affirmative scoped reassessment for resolution. A timeout is unknown; an absent row is generally not reassessed. Different model versions suppress misleading deltas. Report capture pins one query-only SQLite view and explicitly selected AI revision/history baseline before PDF layout.

**Exception worth remembering:** the remediation API can produce a labeled current-model simulation for legacy history lacking a saved remediation snapshot. History/reporting do not treat that simulation as authoritative historical output.

## 7. Deterministic security engines

### Collection and vulnerability intelligence

Collectors use bounded TCP connections, HTTP fingerprints, TLS inspection, and DNS/CT evidence. They do not perform exploitation or credential validation. Endpoint identity preserves host, IP, port, and protocol. Connection refusal, timeout, and socket errors remain distinct. HTTP success means collection succeeded; certificate `VALID` must be read with check state and chain trust.

TLS uses an inspection handshake followed by a verified handshake against the same pinned address. It does not enumerate all suites or implement STARTTLS/revocation coverage. DKIM checks only configured selectors and key-shaped publication; it does not verify signed mail.

`core/vulnerability.py` curates product aliases/CPE identities and evaluates supported version constraints conservatively. `core/intelligence.py` groups identical CPE queries and runs up to five concurrent lookup tasks. `scanners/cve.py` provides typed NVD pagination/rate/failure outcomes and KEV cache behavior. Missing keys, unsupported versions, stale caches, and uncertain prerequisites remain visible. Fresh applicable HIGH/MEDIUM matches support stronger findings; KEV is CVE-level exploitation context, not evidence of compromise at this target.

### Risk

The current finding calculation is:

```text
I = 0.75 × native severity + 0.25 × (10 × observed CVSS)  [eligible CVEs]
F = clamp((I × exposure × exploitability + fresh KEV bonus)
          × confidence × applicability × match × freshness × importance, 0, 100)
```

Native non-CVE findings do not receive invented CVSS/applicability metrics. Findings aggregate per canonical asset, then assets aggregate to overall risk, using the strongest item plus a bounded geometric tail. Clean assets cannot dilute risky assets. Security Score is calculated as `100 - Overall Risk` for new calculations; readers preserve missing historical values instead of inventing inverses.

Risk, confidence, and coverage are different concepts. Incomplete coverage produces an Unrated assessment even if the numerical Security Score is 100. Factor scores are independently informative; averaging them does not reproduce overall risk. Allocated contributor points are different from counterfactual removal benefit. Paths do not change Phase 6 scoring (`path_context_used=false`).

### Graph and paths

`core/attack_graph.py` builds typed evidence relationships and a finite set of conditional external opportunity templates. Public entry requires an observed open TCP service with retained public IP, positive confidence, and no observation error. Shared IP/DNS membership is context, not an attacker pivot.

Routes cover supported risky services, specified TLS failures, endpoint-scoped dotenv/git observations, and qualified fresh applicable unaided network CVEs. They do not infer credential validity, lateral movement, or successful compromise. T1190 mapping is conservative and deterministic.

```text
Path risk = maximum associated Finding Risk × (0.5 + 0.5 × route confidence / 100)
```

All eligible candidates are considered before deterministic selection; defaults retain 25 paths with at most four typed route edges. Selected historical paths are replayed without promoting omitted candidates under newer display defaults.

### Remediation

`core/remediation.py` models individual finding removal. Terminal removal can break a saved modeled route; supported context removal can weaken it; association alone does not prove reduction.

```text
W(path) = path risk / 100 × (0.5 + 0.5 × path confidence / 100)
T = total retained path weight
D = modeled path weight removed
Path Impact = min(100 × D / (1 + T), finding-confidence/intelligence ceiling)
Priority = 0.45 × Finding Risk + 0.40 × Path Impact + 0.15 × Overall Risk reduction
```

Captured scoring policy is used for counterfactual calculations with the current executable implementation, and version differences are disclosed. Saved remediation outputs replay verbatim. Independent fix benefits must not be added, and similar advice does not establish a shared deployment/change boundary. This is decision support, not fix execution or verified remediation.

## 8. Current AI analyst implementation

```mermaid
flowchart LR
    Saved[Saved assessment and model snapshots] --> Context[Build and enrich reading context]
    Context --> Budget[Bound, redact and disclose omissions]
    Budget --> Provider[Explicit configured provider]
    Provider --> Validate[Interpretation or legacy narration validation]
    Validate -->|Accepted| Assemble[Server assembles saved fact anchors]
    Validate -->|One bounded repair| Provider
    Validate -->|Exhausted or unavailable| Fallback[Deterministic labeled fallback]
    Assemble --> Final[Canonical reference and value validation]
    Final --> Revision[Append saved attachment revision]
    Fallback --> Revision
    Revision --> View[Nine-section analyst report]
```

The diagram abbreviates the validation control flow: interpretation assembly and canonical checks occur within the acceptance path; any rejection consumes the same bounded attempt budget.

- `ai/analyst_context.py` joins saved observations/snapshots and applies deterministic context budgeting. It does not rerun engines or fetch an implicit historical baseline.
- `ai/investigation.py` owns revision-2 contracts, grounding, interpretation assembly, legacy compatibility, repair, fallback, and provenance.
- `ai/llm.py` implements Ollama and DeepSeek transport/readiness. Ollama sends an explicit `num_ctx`; the validated default is 16,384 tokens. The byte budget is an estimate, not exact tokenization.
- The current interpretation contract asks the model for qualitative explanation without literal numeric facts or value placeholders. The server supplies exact saved facts and runs independent reference/value/order/uncertainty checks. Legacy slot narration retains a separate validation path.
- DeepSeek requires explicit selection. There is no automatic cloud failover. Remote Ollama can also transmit context off-host. Redaction/minimization is bounded and not anonymization.
- Web execution uses eight-slot admission, durable receipts, daemon threads, and a process-local serial generation lock. Receipts expire after four hours; interrupted inference is not automatically replayed.
- `analyst-report.js` presents nine sections, from Executive Assessment through Analyst Conclusion, with saved-object drill-down and disclosure of provider, revision, validation, coverage, and fallback status.

**Current acceptance gap:** the latest AI analyst review reports 982 backend tests and 89 browser tests passing, while both final live Llama attempts were rejected. The saved demo result is fallback. These are recorded historical results, not new executions in this review. Earlier successful model checks used different behavior/context and do not establish acceptance of the current interpretation contract.

## 9. Developer guide and maintainability

### Source map

| Area | Responsibility / starting points |
| --- | --- |
| `reconai/core/models.py` | Shared Pydantic observation, finding, and assessment contracts |
| `core/config.py`, `policy.py`, `execution.py` | Validated operator settings, captured policy, context-local execution, state enums |
| `core/orchestrator.py`, `provenance.py` | Collection stages, cancellation/deadlines, evidence assembly and coverage |
| `core/jobs.py`, `worker.py` | Durable admission, claims/leases, recovery, execution and permission rechecks |
| `core/database.py`, `migrations.py` | SQL/JSON persistence, loading, fenced publication, report read snapshots, AI revisions |
| `core/footprint.py`, `exposure.py` | Persistent inventory, attribution/review events, service storage |
| `core/vulnerability.py`, `intelligence.py`, `intelligence_cache.py` | Product/version semantics, enrichment coordination, provider cache |
| `core/analyzer.py`, `risk_engine.py`, `scoring_config.py` | Finding rules, risk calculation, validated policy and fingerprint |
| `core/attack_graph.py`, `remediation.py` | Authoritative graph/path and remediation snapshots |
| `core/history.py`, `history_store.py` | Pure comparison rules and historical repository reads |
| `core/governance.py`, `backup.py`, `logging.py` | Accounts/sessions/scopes/audit, verified snapshots, secret-aware logging |
| `reconai/scanners/` | CT/DNS, TCP, HTTP technology, TLS, email, NVD/KEV adapters |
| `reconai/ai/` | Saved-evidence interpretation, provider transports, compatibility adapters |
| `reconai/reports/` | Frozen bundle capture and bounded ReportLab layout |
| `web/` | Flask routes/access/accounts, templates, browser views and static assets |
| `frontend/` | Dependency bundle entry and license support; not a separate SPA |
| `scripts/` | Build, demo creation, release, recovery/upgrade and report verification utilities |
| `tests/`, `tests/browser/`, `lab/` | Component/contracts, real-browser journeys, synthetic analyzer evaluation |
| `deploy/`, `.github/` | Caddy example, CI matrix and dependency automation |

`reconai/web/__init__.py` is a placeholder; top-level `web/` owns the running application. Assistant-related directories are development material rather than product runtime.

### Strengths

- Pure calculations and explicit evidence models make deterministic tests practical.
- Captured configuration and semantic versions expose changes that otherwise silently alter history.
- Transactional publication, duplicate identities, and stale-token fencing address real data-integrity failure modes.
- The frontend already separates investigation, history, reporting, session transport, graph icons, and analyst-report presentation.
- Offline graph assets, pinned dependencies, package manifests, and retained license notices reduce runtime/build surprises.
- Dedicated identity tests complement component tests that intentionally bypass authentication.

### Maintainability pressure

Physical line counts observed in this checkout include `main.js` 2,302, `reports/pdf.py` 1,136, `web/app.py` 966, `history.py` 927, `ai/investigation.py` 872, `database.py` 770, and `orchestrator.py` 725. Size alone is not a defect, but these files concentrate state, compatibility, serialization, and policy decisions.

`web/app.py` combines routes, serialization, summary projections, caches, worker integration, and AI thread coordination. `main.js` combines renderer lifecycle, camera controls, navigation, assessment loading, polling, and UI state. Dictionary-shaped snapshots and duplicated legacy/current representations add implicit coupling despite typed collection models.

Prefer incremental extraction behind existing APIs: application service boundaries, explicit snapshot serializers, renderer lifecycle modules, and shared presentation helpers. Preserve regression tests around absent history, selected IDs, late responses, and saved authority. A framework migration is not necessary to obtain these benefits.

Some comments and documents retain earlier phase assumptions. Examples include old AI phases in model docstrings, shared-IP machine language in orchestrator commentary, and early speculative lab storylines. Align their wording with current source contracts without modifying model behavior.

## 10. Product experience and business fit

### Intended users and value

| User | Job to accomplish | Product support |
| --- | --- | --- |
| Administrator | Provision private access and authorize bounded assessment | Bootstrap, roles, target scopes/expiry, audit, operator settings |
| Analyst | Explain external exposure and choose a defensible first action | Linked observations, applicability, AP/RM evidence, modeled effects, comparison |
| Manager/evaluator | Understand posture, uncertainty and priorities | Overview, top risk/fix, coverage, executive PDF |

The product promise is evidence-backed prioritization and explanation. The source does not establish customer-market validation, adoption, conversion, or willingness to pay. Business fit is an inference from implemented workflows and stated deployment assumptions.

### Primary journey

```mermaid
flowchart LR
    Setup[Admin creates account and approves scope] --> Submit[Analyst submits bounded assessment]
    Submit --> Queue[Observe durable job and coverage]
    Queue --> Overview[Read posture and top risk]
    Overview --> Surface[Inspect service, CVE and finding evidence]
    Surface --> Paths[Follow saved AP in list or graph]
    Paths --> Fix[Inspect saved RM and modeled effect]
    Fix --> Action[Deploy change outside ReconAI]
    Action --> Reassess[Explicit authorized reassessment]
    Reassess --> History[Compare affirmative evidence]
    History --> Report[Export selected saved context]
```

Current navigation has five primary groups: **Overview, Attack Surface, Attack Paths, Remediation, AI Analysis**. History and Reports are utility destinations. A guided posture/exposure/path/remediation/report flow, grouped search, transient investigation context, expandable provenance, and graph alternatives reduce the need to understand every technical identifier at once.

AI is optional explanatory support along this journey. Opening or navigating an assessment must not automatically generate/transmit context. Review/exclusion decisions do not authorize scanning or remove historical risk. Actual remediation happens outside the application; reassessment supplies evidence for subsequent comparison.

### Product strengths and friction

- Exact saved-object links support a traceable story from risk to evidence to fix.
- Explicit uncertainty, Unrated states, and modeled labels protect the credibility of the product's conclusions.
- 2D and record lists provide practical alternatives to demanding 3D interaction.
- Technical IDs, dense evidence, heuristic scores, and three remediation metrics can still impose substantial learning cost.
- Current live AI interpretation reliability and CPU latency limit any promise of an immediate AI analyst.
- Context/bookmarks are primarily transient; cross-session investigation continuity is limited.
- Report revision/history pickers have bounded windows, and PDF layout does not reproduce the complete new nine-section AI page.
- Desktop/laptop analyst use is the strongest documented target. Narrow-screen support is not evidence of a completed accessibility/device qualification.

Suggested product measures, to collect only through a separately agreed evaluation plan: time to first defensible action, evidence-link completion rate, correct interpretation of UNKNOWN versus RESOLVED, rate of comparing incompatible assessments, accepted model response rate, fallback frequency, and report success at representative evidence sizes. These are proposals, not existing telemetry claims.

## 11. Security and operational boundaries

Observed safeguards include default-deny endpoint classification, viewer/analyst/admin roles, CSRF and cross-origin mutation checks, hashed opaque sessions, scrypt passwords, login throttling, target scope expiry/rechecks, public-address pinning, disabled target redirects, escaped evidence, bounded requests, and deployment CSP/Host/proxy controls.

Important boundaries:

1. Scope association, analyst review, legal ownership, and permission to scan are distinct. Discovery does not grant active probing permission.
2. CLI/local scripts rely on trusted OS access; they are outside web-role enforcement.
3. Shared deployment uses documented HTTPS termination with one exact trusted proxy and a stable session secret. Defaults are loopback; no service/firewall/certificate installation is automatic.
4. Provider endpoints are operator trust boundaries. Explicit cloud selection still transmits selected target/security context.
5. Audit triggers and AI revision conventions do not defend against a privileged filesystem/database administrator. Digests/checksums are not signatures.
6. Assessment reads can accompany operational writes: session last-seen, audit entries, and AI receipt expiration are separate from immutable assessment authority.
7. Readiness is not live provider acceptance, worker-capacity qualification, disk-retention assurance, or evidence accuracy.

No new security vulnerability is asserted solely from this static review. Performance and consistency concerns below are source-grounded follow-up items requiring focused acceptance work.

## 12. Scalability assessment

| Resource | Source observation | Consequence and next measurement |
| --- | --- | --- |
| SQLite writer | `save_scan()` holds `BEGIN IMMEDIATE` while ingesting evidence and building graph/remediation | O(F²)-style individual rescoring can lengthen writer occupancy and contend with queue heartbeat/session/audit writes. Measure commit duration, busy waits, lease renewal and cancellation under representative load. |
| Event loop | Synchronous database/engine work is invoked from the async scan path | CPU/SQL finalization can delay other tasks/heartbeats. Establish worst-case finalization latency relative to lease duration before changing concurrency. |
| Database connections | Default pool has five connections and blocking acquisition | Long reads or transactions can queue HTTP/worker operations; measure contention and define operational limits before raising pool size. |
| History/inventory | Timeline is paginated; inventory and full before/after collections are not uniformly paginated | Memory, serialization, and response latency grow with evidence. Add measured budgets and contract-preserving pagination where needed. |
| Model execution | Serial process-local lock, eight active receipts/slots, bounded wait/deadline | AI queue latency can be long. Multiple processes do not share one serial inference lock or global provider quota. |
| Caches | Graph LRU is bounded at 128; AI response dictionary lacks an eviction bound | Long sessions over many assessments can retain data. Measure memory and define cache ownership/expiration. |
| Browser graph | Typed snapshots, reusable scene objects, bounded settling, visibility filtering | Dense scenes can still stutter. Measure real analyst datasets and hardware; keep lists/2D first-class. |
| PDF | Synchronous capture/layout, in-memory bytes, section limits, 120-page/30 MB ceiling | Large downloads consume an HTTP thread and memory. Measure concurrency and refusal behavior. |
| Storage | Evidence and multiple JSON snapshots duplicate useful context | Growth needs retention/export/restore policy. No automatic evidence-retention service is established. |

Do not equate adding workers with safe horizontal scaling. A future distributed design must specify lease/transaction timing, shared inference admission, provider quotas, data isolation, migration coordination, and backup/recovery acceptance. First establish the supported envelope of the current deployment.

## 13. Quality and verification

Fresh checks performed for this review:

| Check | Result |
| --- | --- |
| AST parsing across first-party Python in application/web/scripts/tests/lab | No syntax errors |
| Ruff `E4,E7,E9,F`, no cache, across `reconai web scripts lab tests` | Passed |
| `npm run check` | Passed; all nine configured browser modules |

The static inventory counted 612 backend and 73 browser test functions. These are function definitions, not parameter-expanded pytest case counts. The latest retained AI review reports 982 backend and 89 browser cases; the patch release review reports older counts. The full test suites were **not rerun** for this documentation-only review, so neither number is a fresh pass claim.

CI defines Python 3.12 on Windows/Linux, backend coverage with a 70% gate, correctness lint, dependency audits, frontend bundle reproducibility, and isolated browser workflows. Configured CI does not prove the latest hosted run succeeded.

Component tests normally replace access enforcement with an administrator fixture. Suites marked `real_identity` exercise actual identity controls. Browser fixtures use isolated persistence and controlled scanner/provider inputs. Synthetic lab precision/recall is evidence for planted analyzer scenarios, not public scanner accuracy or current path ground truth. The latest live-model acceptance failure remains distinct from fixture success.

No dependency audit, full runtime suite, UI visual acceptance, live scan, model generation, migration/restore drill, or release artifact verification was repeated here. Source is unchanged apart from this overview.

## 14. Actionable findings and decisions

The following are recommended work items, not authorized changes or claims of reproduced runtime defects.

| Priority | Finding / evidence | Actionable next step | Acceptance evidence |
| --- | --- | --- | --- |
| High | Current `1.0.1` source contains AI contract-2 work beyond frozen patch documentation | Establish source-to-release identity and update the current AI architecture index; choose release/version policy before packaging | Manifest/commit and contract versions unambiguously identify the candidate; packaged behavior matches its docs |
| High | Latest `AI_ANALYST_EXPERIENCE_REVIEW.md` records failed live interpretation acceptance | Define model-quality/latency criteria and assess a fixed synthetic/authorized corpus; retain honest fallback | Accepted narrative rate, semantic review, latency and failure breakdown reported separately from fallback success |
| High | Graph/remediation work occurs inside the write transaction and async worker path | Profile large finalization alongside heartbeat/queue/session operations; consider a reviewed precompute/fenced-commit design only after measurements | Bounded writer occupancy; no stale claims, duplicate evidence or partial terminal publication |
| Medium | `main.js`, Flask routes, AI validation, and persistence concentrate responsibilities | Extract narrow services/serializers and renderer state boundaries behind existing contracts | Existing identity, snapshot, navigation and compatibility regressions remain green |
| Medium | Historical Phase 9 docs describe older contracts; lab comments retain speculative claims | Create a concise current-vs-historical document map and correct stale explanatory comments | Readers can identify current authority and no longer mistake lab narratives for supported routes |
| Medium | Full inventory/comparison payloads and unbounded AI cache have growth risks | Measure payload/memory growth, agree limits and explicit omission/pagination semantics | Representative history/inventory stays within agreed latency/memory budgets without hiding evidence |
| Medium | 3D, long IDs, and evidence density can slow new analysts | Run task-based usability and keyboard/screen-reader review with analysts and managers | Users choose the first action and explain its evidence/uncertainty correctly without coaching |
| Medium | No deployed-fix workflow, ownership/cost ranking, or joint benefit model | Decide whether the product remains investigation-only or needs explicit integrations | Requirements name the boundary; no simulated action is presented as deployed |
| Low | Root release builder allowlists selected files and currently excludes `OVERVIEW.md` | If this guide should ship later, explicitly review adding it to `scripts/build_release.py` | Next candidate manifest contains the intended guide; existing frozen archives remain untouched |

Preserve scoring, AP/RM identities/semantics, attribution/review separation, AI provider/validation boundaries, historical resolution rules, and report authority. Any semantic change needs explicit approval and appropriate independent contract versioning. Infrastructure or UI refactoring must not silently alter those behaviors.

## 15. Running and navigating the project

Use [installation](docs/INSTALLATION.md), [administration](docs/ADMIN_GUIDE.md), [deployment](docs/DEPLOYMENT.md), and [operations](docs/OPERATIONS.md) for the full procedure. The following commands describe the workflow; they were not executed during this review.

```powershell
# From the project directory, for a new installation:
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
# Copy sample configuration only when preparing a new private .env.
.venv\Scripts\python.exe -m web.serve --check
# Normal startup initializes/migrates the configured database before workers.
.venv\Scripts\python.exe -m web.serve
```

Back up an existing database before upgrades. Open the HTTP application, not raw templates. Create the first administrator locally; add users and expiring scopes before assessment. Node is required for rebuilding assets, not ordinary serving. NVD keys and model providers are optional; their absence affects applicable coverage/features.

For safe onboarding, create a new isolated database with `scripts/create_demo.py` following [the demo guide](docs/DEMO_GUIDE.md), then configure `RECON_DB_PATH` explicitly before startup. Synthetic evidence must remain labeled.

Recommended reading order for developers:

1. `models.py`, `policy.py`, `execution.py` for contracts.
2. `web/serve.py`, `web/access.py`, `jobs.py`, `worker.py` for lifecycle and authority.
3. `orchestrator.py`, scanner adapters, `analyzer.py`, `provenance.py` for evidence production.
4. `database.save_scan()`, `footprint.py`, `risk_engine.py`, `attack_graph.py`, `remediation.py` for publication and security outputs.
5. `history.py`, `reports/snapshot.py`, current AI modules for saved-evidence consumers.
6. `main.js`, `investigation.js`, `analyst-report.js`, `history.js`, `reports.js` for user flows.
7. Corresponding tests, then historical handoffs to understand why boundaries exist.

## 16. Questions before further development

1. Which artifact is the next baseline: frozen 1.0.1 or the later working source with AI revision-2 behavior?
2. What dataset, hardware, evidence size, concurrent-user count, and scan frequency define a supported deployment?
3. What minimum accepted-response rate, semantic quality, and maximum latency make AI interpretation useful? Is fallback-first presentation sufficient for the primary use case?
4. Is the core buyer/user a student evaluator, a small internal security team, or an operational exposure-management team? Which completed decision defines success?
5. Should remediation remain modeled guidance, or eventually connect to a separately authorized ticket/change/reassessment workflow?
6. What retention, restore-time, privacy, and audit requirements apply to real assessment evidence and AI revisions?
7. Which usability investment has priority: onboarding/terminology, large-evidence navigation, persistent bookmarks, accessibility, or graph performance?
8. If future work needs internal targets, tenants, shared deployment, or new path semantics, what new authorization and evidence contracts must be approved first?

These questions identify decisions the source cannot answer. They should guide scoped refinements rather than trigger an automatic new feature phase.
