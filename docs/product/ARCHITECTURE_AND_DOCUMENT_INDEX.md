# Current architecture and document index

Reviewed 17 October 2026 for the Phase 14 baseline. Application **1.0.1** includes changes beyond the historical packaged release. Use the [acceptance report and content manifest](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 14 - Verification Results and Remaining Work.md>) to identify it; the version string alone is insufficient.

```mermaid
flowchart TD
    U[Administrator / analyst / viewer] --> W[Flask UI and authorized APIs]
    W --> A[Identity, CSRF, audit and approved scope]
    A --> Q[SQLite durable job admission]
    Q --> X[Embedded worker and bounded collectors]
    X --> E[Observations, uncertainty and intelligence]
    E --> D[Deterministic risk, paths and independent remediation]
    D --> S[(Atomic saved assessment snapshots)]
    S --> I[Evidence tables and 2D/3D investigation]
    S --> H[Coverage-aware history]
    S --> P[Executive / technical PDF]
    S --> AI[Explicit AI request and validation]
    AI --> R[Saved accepted revision or labeled fallback]
    R --> I
    R --> P
    H --> P
```

## Architecture decisions

- **Modular monolith:** Python modules separate collection, intelligence, deterministic engines, persistence, AI and reporting. Flask/Waitress serves one supported process; no broker or distributed platform is implied.
- **Saved authority:** consumers render or compare snapshots. UI changes, graph layout and model prose do not replace scores, path identities or historical evidence.
- **Operational persistence:** SQLite jobs, identities, scope and audit coexist with assessment storage. AI revisions are appended; inference itself is not a durable replayable job.
- **Frontend:** vanilla JavaScript and local Three.js/force-graph bundles, with `workspace.css` as the latest product styling layer. Node is needed for rebuilding assets, not serving the shipped bundle.
- **Growth constraints:** retained full snapshots, graph layout, synchronous PDF generation and independent remediation rescoring need measured bounds. Phase 20 decides optimization from measurements.

## Version interpretation

| Identity | Current source value | Meaning |
| --- | --- | --- |
| Application | `1.0.1` | Distribution label; pair with the source manifest |
| Risk engine | `v3-phase6` | Saved heuristic engine identity |
| Pipeline | `v5-intelligence` | Collection/intelligence pipeline identity |
| Analysis | `v5-analyst` | AI analysis identity |
| AI input/prompt/schema/validation/fallback | revision `2` | Values in `reconai/ai/investigation.py` |
| AI interpretation wire contract | `analyst-interpretation-1` | Structured narrative transport |
| Paths / graph | `paths-1` / `graph-1` | Saved conditional path and graph contracts |
| Remediation | `path-impact-1` / `priority-1` | Independent modeled impact and saved priority |
| History / reporting | `history-v1` / `reports-v1` | Comparison and saved-report contracts |

See `reconai/version.py` and the hashed source for exact provenance. Preserving a version label is not itself proof that every source byte matches a frozen artifact.

## Which documents to use

| Document | Status and purpose |
| --- | --- |
| [Product brief](PRODUCT_BRIEF.md), [claims register](CLAIMS_AND_EVIDENCE.md), [acceptance](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 14 - Verification Results and Remaining Work.md>) | Current Phase 14 scope, allowed claims and local evidence |
| [Repository overview](../../OVERVIEW.md) | Broad source review and maintainability/product findings |
| [Product readiness plan](../../PRODUCT_READINESS_PLAN.md) | Continuation phases 14–21; status must follow evidence |
| [UI redesign](../UI_REDESIGN.md) | Recent UI implementation and its focused verification |
| [README](../../README.md), [installation](../INSTALLATION.md), [operations](../OPERATIONS.md) | Runtime entry points and operator instructions; qualify on the chosen host |
| [Known limitations](../KNOWN_LIMITATIONS.md) | Authoritative boundaries; use alongside current acceptance |
| [AI experience review](../AI_ANALYST_EXPERIENCE_REVIEW.md) | Current live-model quality caveat, distinct from automated fixtures |
| [Canonical roadmap](../RECONAI_ROADMAP.md) and Phase 1–13 handoffs/model documents | Historical completion and frozen semantics; not automatically renewed release gates |
| [Architecture](../ARCHITECTURE.md), [Phase 13 checklist](../RELEASE_CHECKLIST.md) | Frozen release architecture/contracts and historical qualification; this index adds current-source context |
| [v1.0.1 release review](../V1.0.1_RELEASE_REVIEW.md) | Earlier patch release evidence, not proof for every later working-tree change |
| [Enterprise roadmap](../ENTERPRISE_ROADMAP.md), [project plan](../PROJECT_PLAN.md), [examiner review](../EXAMINER_REVIEW.md) | Historical planning/review context; recheck old missing-feature claims against source |

The historical release documents remain unchanged so their original claims can be attributed correctly. Begin a current review with this index, then follow the applicable model and acceptance evidence.
