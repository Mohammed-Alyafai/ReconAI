# ReconAI product brief

Current baseline: 17 October 2026. Application version **1.0.1**; exact source and verification are recorded in [Phase 14 acceptance](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 14 - Verification Results and Remaining Work.md>). This is a private, single-organization product baseline, not a public SaaS release.

## Audience and problem

ReconAI serves security analysts investigating an organization's authorized external attack surface. Administrators manage accounts and approved scope; technical owners and managers consume investigation results and reports. Academic evaluators need reproducible evidence of how observations become priorities, including uncertainty and limitations.

An exposure list alone does not explain which observations belong together, why a finding deserves attention, or whether a later assessment actually confirms improvement. ReconAI connects saved observations to explainable risk, conditional paths, independent modeled remediation effects, and evidence-aware history.

## Value and central journey

**See the exposure, trace the evidence, justify an action, and verify what changed.**

1. An administrator creates accounts and approves target scope. The analyst supplies authorization and chooses bounded collection settings.
2. The worker collects observations and records failed or incomplete checks alongside successful evidence.
3. Deterministic engines save risk, supported paths and remediation priorities with their provenance.
4. The analyst investigates assets, services, vulnerabilities and linked evidence using tables or 2D/3D views.
5. Optional, explicitly requested AI explains saved facts; rejected or unavailable output has a labeled fallback.
6. A later assessment supports comparison. Affirmative reassessment, not disappearance alone, supports resolution.
7. Executive and technical PDFs present the selected saved assessment, optional AI revision and history baseline.

Assignment, due dates and recurring review are proposed Phase 19 work, not part of this completed journey today. Applying a remediation is an operator action outside ReconAI.

## Current capability matrix

| Capability | Current behavior | Qualification boundary |
| --- | --- | --- |
| Identity and scope | Local accounts, role checks, CSRF, approved targets, audit | Operator must configure deployment access correctly; not tenant isolation |
| Collection | Bounded discovery and TCP/HTTP/TLS/DNS/email observations | Selected external checks, not exhaustive discovery or exploitation |
| Vulnerability context | Applicability, confidence, freshness and KEV distinctions | Missing versions/backports/provider failures can prevent conclusions |
| Scoring | Saved heuristic risk and completeness | Not breach probability or independently calibrated accuracy |
| Paths | Evidence-backed, conditional external opportunity templates | Not observed compromise or arbitrary lateral movement |
| Remediation | Saved independent modeled effects and priority | Does not apply fixes; independent benefits cannot be summed |
| Investigation UI | Tables, evidence detail, severity filtering, 2D/3D graph, report audience selection | Large scene and accessibility qualification remain bounded |
| AI | Explicit generation, validation, revisions, labeled fallback | Live narrative acceptance remains unqualified; passing mocks is not model quality |
| History | Coverage/version-aware comparison and trends | Unobserved is not resolved; missing legacy information is not reconstructed |
| Reporting | Saved-data executive/technical PDFs | Bounded output, limited Unicode/RTL, not signed/certified evidence |
| Operations | Waitress, durable scan jobs, SQLite, backup/recovery utilities | One supported web process and organization; capacity/SLA not established |
| Team follow-up | Shared assessments and roles | Assignment, scheduling and durable stage ledger remain planned |

## Product boundaries and success measures

The supported design is a modular Flask application, local SQLite, vanilla JavaScript and locally bundled graphs. No billing, multi-tenancy, distributed workers or managed cloud operation is claimed.

Phase 14 measures reproducibility, tests and same-host installation/recovery. Later phases must measure first-user task completion, per-category detection quality, path/fix case validity, model acceptance and latency, team handoff, and deployment capacity. None of those future targets is a current achieved metric.

The academic contribution should be evaluated as traceable exposure modeling, independent Path Impact, uncertainty-aware comparison and grounded explanation. Superiority over another method requires an explicit experiment; the architecture alone does not prove novelty.

## Next decisions

- Confirm the demonstration deadline, presentation hardware and supported deployment host before promising dates or capacity.
- Recruit an independent installer and first-time reviewers for acceptance outside the developer's environment.
- Select an authorized controlled-lab case and fixed evaluation corpus before tuning quality targets.
- Keep the AI claim bounded until Phase 18 provides accepted live-model evidence.

See [claims and evidence](CLAIMS_AND_EVIDENCE.md), [current architecture/index](ARCHITECTURE_AND_DOCUMENT_INDEX.md), and [the continuation plan](../../PRODUCT_READINESS_PLAN.md).
