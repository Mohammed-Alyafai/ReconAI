# Claims and evidence register

Reviewed 17 October 2026. Use with [Phase 14 acceptance](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 14 - Verification Results and Remaining Work.md>), which identifies the exact candidate and retained logs. Test success establishes the tested conditions; it does not establish general real-world accuracy or capacity.

| Claim / allowed presentation wording | Implementation | Verification | Limit and prohibited inference |
| --- | --- | --- | --- |
| “Authenticated roles and approved scopes govern web assessment admission.” | `web/access.py`, `reconai/core/governance.py`, `reconai/core/config.py` | `tests/test_access_control.py`, `test_scope_engine.py`, browser `test_identity.py`; fresh-install setup drill | OS/CLI access remains trusted; approval records are not legal permission or tenant isolation |
| “Jobs have persisted lifecycle and fenced ownership.” | `reconai/core/jobs.py`, `worker.py`, `execution.py` | `test_jobs.py`, `test_resilience_phase2.py`, `test_platform_phase2.py` | Not distributed scheduling, automatic safe replay of every failure, or a complete durable stage timeline |
| “Collection preserves observation and failure context.” | `reconai/scanners/`, `reconai/core/exposure.py` | `test_exposure_phase4.py`, `test_http_diagnostics.py`, `test_evidence_accuracy.py` | Fixture success is not a published detection-accuracy measurement; checks are bounded |
| “Vulnerability applicability is qualified by evidence and freshness.” | `reconai/core/vulnerability.py`, `intelligence.py` | `test_vulnerability_phase5.py`, `test_cve.py` | KEV does not prove exploitation on this target; missing version/backports remain uncertain |
| “Scores are saved and explainable under a versioned heuristic policy.” | `reconai/core/risk_engine.py` | `test_scoring_phase6.py`, `test_policy.py` | Not calibrated breach probability; coverage is separate from risk |
| “Paths represent supported conditional relationships grounded in saved observations.” | `reconai/core/attack_graph.py` | `test_attack_graph_phase7.py`; browser `test_attack_graph_phase7.py` | Not observed compromise, credential validity, exhaustive reachability or arbitrary pivots |
| “Path Impact helps explain independent modeled remediation priority.” | `reconai/core/remediation.py` | `test_remediation_phase8.py`; browser `test_remediation_phase8.py` | Not applied/verified mitigation; do not add independent benefits or claim causal real-world effectiveness |
| “The UI provides evidence-linked investigation and 2D/3D views.” | `web/static/js/investigation.js`, `main.js`, `workspace.css` | Full browser suite, including `test_workspace_redesign.py` | Browser fixtures/four desktop sizes do not prove all-device accessibility or unlimited inventory performance |
| “AI generation is explicit, validated and recorded with revision/fallback provenance.” | `reconai/ai/investigation.py`, `llm.py`, `web/app.py` | `test_investigation_phase9.py`, `test_ai_analyst_experience.py`; browser AI tests | Live Llama narrative acceptance is still unmet in the retained review. Do not say 'qualified live AI' or treat mocked responses as live acceptance |
| “History distinguishes resolution from missing reassessment evidence.” | `reconai/core/history.py`, `history_store.py` | `test_history_phase11.py`, `test_history_api_phase11.py`; browser history tests | Legacy omissions cannot be reconstructed; version/policy differences can prevent numeric comparison |
| “Reports render selected saved facts for different audiences.” | `reconai/reports/snapshot.py`, `pdf.py` | `test_reports_phase12.py`, `test_report_api_phase12.py`; fresh-install HTTP PDF checks and recovery drill | Reports do not rescan or rescore; limited text/glyph support; not cryptographically signed or PDF/A certified |
| “This candidate passes the recorded local regression gates.” | Source manifest plus pinned requirement files and npm lock | Backend/browser logs, correctness lint and JavaScript checks | A scoped baseline, not certification, public release, model acceptance or a capacity guarantee |
| “An extracted candidate installs in a fresh production environment on the review host.” | `scripts/build_release.py`, `requirements.txt`, `web/serve.py` | Installation logs, `pip check`, real HTTP setup/restart/recovery drill | Same Windows host; a separate clean machine and independent operator remain an open acceptance gate |

## Presentation examples

Use: “The saved model ranks this action because of these findings and affected routes.” Avoid: “This fix prevents a breach.”

Use: “This is synthetic test data, exercising the real persistence and reporting contracts.” Avoid: “This is a real assessment” for seeded fixtures.

Use: “The provider failed acceptance, so the application displays a labeled deterministic fallback.” Avoid: presenting fallback as a successful live-model response.

Use: “All recorded automated checks passed on this candidate” only when the linked acceptance report says so. Keep measured counts, date, source identity and limitations beside any numerical claim.

## Evidence ownership and upkeep

The project maintainer owns this register; an independent evaluator should review headline research claims. When runtime code changes, the previous manifest remains historical and affected claims need fresh verification. Preserve old logs rather than overwrite them. New semantic changes require their own contract/version decision.

The [AI experience review](../AI_ANALYST_EXPERIENCE_REVIEW.md) and [known limitations](../KNOWN_LIMITATIONS.md) remain required context. The [defect and qualification register](BASELINE_DEFECTS.md) records unresolved gates and their intended owners.
