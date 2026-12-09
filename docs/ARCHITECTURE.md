# ReconAI v1.0 architecture — frozen contracts

One private organization, one supported Waitress web process, local SQLite and an
embedded durable scan worker. No broker, distributed scheduler, tenant service,
new scanner or production scoring algorithm is introduced by release hardening.
Application version lives in `reconai/version.py`; semantic engine versions remain
independent. The canonical roadmap is [RECONAI_ROADMAP.md](RECONAI_ROADMAP.md).

```mermaid
flowchart TD
  A[Approved target and captured scan policy] --> B[Discovery and Digital Footprint]
  B --> C[Endpoint exposure and technology evidence]
  C --> D[Vulnerability intelligence and applicability]
  D --> E[Deterministic risk and completeness]
  E --> F[Evidence graph and selected conditional paths]
  F --> G[Path Impact and remediation priority simulations]
  G --> H[(Atomic saved assessment snapshots in SQLite)]
  H --> I[Explicit AI explanation and revision]
  H --> J[2D/3D investigation and evidence UI]
  H --> K[Coverage-aware saved history comparison]
  H --> L[Executive and Technical PDF reports]
  I --> J
  I --> L
  K --> L
```

## Layers and contracts

| Layer | Owner / authoritative model |
| --- | --- |
| Accounts/scopes/session/audit | `core/governance.py`, `web/access.py`; default-deny HTTP and CSRF |
| Queue/execution | `core/jobs.py`, `worker.py`, `execution.py`; SQLite claims/leases, fenced commit |
| Footprint | `core/footprint.py`; stable assets/relationships and separate review/attribution — [Phase 3](PHASE3_HANDOFF.md) |
| Exposure | scanner adapters + `core/exposure.py`; typed endpoint/error evidence — [Phase 4](PHASE4_HANDOFF.md) |
| Intelligence | `core/vulnerability.py`, `intelligence.py`, cache/provider adapter — [Phase 5](PHASE5_HANDOFF.md) |
| Risk | `core/risk_engine.py`, validated captured scoring policy — [model](PHASE6_SCORING_MODEL.md) |
| Graph | `core/attack_graph.py`; graph-1 / paths-1 / mitre-rules-1 — [model](PHASE7_ATTACK_GRAPH_MODEL.md) |
| Remediation | `core/remediation.py`; path-impact-1 / priority-1 / remediation-rules-1 — [model](PHASE8_PATH_IMPACT_MODEL.md) |
| AI explanation | `ai/investigation.py`, provider abstraction and append-only revisions — [architecture](PHASE9_AI_ARCHITECTURE.md) |
| UI | server-authorized reads/mutations, local graph assets and shared evidence drawer — [design](PHASE10_DASHBOARD_DESIGN.md) |
| History | `core/history.py`, `history_store.py`; history-v1 — [model](PHASE11_HISTORY_MODEL.md) |
| Reporting | `reports/snapshot.py`, `pdf.py`; reports-v1 — [model](PHASE12_REPORTING_MODEL.md) |

## Persistence and authority

Schema migrations 1–9 run transactionally. Assessment rows, raw observations,
footprint/exposure/intelligence, score/graph/remediation snapshots and fenced job
completion commit together. Duplicate execution/assessment identities cannot
silently replace completed evidence. Historical absence is retained, not backfilled.
AI attachments append revisions; latest pointer and receipt completion are atomic.
Database administrators can still modify storage; this is not signed evidence.

Saved Phase 6–8 values determine findings/risks/AP/RM/Path Impact/Priority and
completeness. AI explains them; frontend lays them out; history compares them;
reports present them. None of those consumers may silently replace authority.
Legacy current-model remediation simulation remains explicitly labeled; reports
exclude it as saved historical authority. Application generation version metadata
does not change historical engine versions.

Report capture pins a query-only SQLite view and explicit AI revision/baseline
before layout. History uses existing saved comparison semantics. Identity session
last-seen and audit writes are operational records, separate from assessment reads.

## Lifecycle and deployment boundary

`web.serve` validates current settings, binds Waitress, initializes schema and
starts the worker explicitly. Importing `web.app` alone starts no worker/migration.
Normal exit closes serving, drains bounded HTTP work and stops the worker. Queue
settings are captured; running crash recovery does not automatically repeat scans.
AI inference is a bounded daemon task with durable receipts, not replayable jobs.

HTTPS terminates at one explicitly trusted reverse proxy; Waitress clears untrusted
forwarded headers. Database/config/backups are local protected operator resources.
Browser code cannot read keys or directly call model/intelligence providers.
See [deployment](DEPLOYMENT.md), [security](SECURITY.md) and [limits](KNOWN_LIMITATIONS.md).

## v1.0 freeze

Phase 13 changes deployment/configuration/logging/version metadata/docs/testing,
not scoring formulas, opportunity semantics, Path Impact, priority order, AI
validation logic, history states or reporting meaning. Changes to these contracts
require a future reviewed version. Engine-source hashes are retained in
`PHASE13_CONTRACT_FREEZE.json`; hashes are reproducibility markers, not signatures.
Post-v1.0 work requires explicit approval.
