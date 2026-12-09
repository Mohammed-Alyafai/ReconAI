# ReconAI: product completion and examiner demonstration plan

Planning date: **17 October 2026**. Target: a polished, defensible product for one organization's external attack-surface investigation, supported by a convincing academic demonstration.

**Status: Phases 14–19 have the scoped engineering/evaluation deliverables described below. Phase 20 local operational tooling and qualification work is delivered, with capacity failures and deployment acceptance gates explicitly open. Phase 21 local review-build and showcase deliverables are available; production release and human rehearsal acceptance remain open. Independent installation, human usability, real-world accuracy, live AI and production operating acceptance are not implied by these deliveries.** See [Phase 14 acceptance](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 14 - Verification Results and Remaining Work.md>). This document does not mark features implemented or revise the completed Phase 0–13 status in [the canonical roadmap](docs/RECONAI_ROADMAP.md). Phase numbers 14–21 identify a proposed continuation. The recent UI work is documented in [UI_REDESIGN.md](docs/UI_REDESIGN.md).

## Contents

1. [What “WOW” and “full product” mean](#1-what-wow-and-full-product-mean)
2. [Current strengths and remaining gaps](#2-current-strengths-and-remaining-gaps)
3. [Delivery sequence](#3-delivery-sequence)
4. [Phase 14: reproducible baseline](#phase-14--establish-a-reproducible-baseline)
5. [Phase 15: coherent product journeys](#phase-15--complete-the-product-journeys)
6. [Phase 16: measured evidence quality](#phase-16--prove-evidence-and-detection-quality)
7. [Phase 17: path and remediation proof](#phase-17--make-paths-and-remediation-the-demonstration-centerpiece)
8. [Phase 18: useful and qualified AI](#phase-18--qualify-the-live-ai-investigator)
9. [Phase 19: daily team workflows](#phase-19--complete-the-daily-team-workflow)
10. [Phase 20: operational product qualification](#phase-20--qualify-the-supported-deployment)
11. [Phase 21: release and academic showcase](#phase-21--release-and-rehearse-the-complete-product)
12. [Execution backlog](#4-first-execution-backlog)
13. [Demonstration script](#5-the-demonstration-story)
14. [Completion checklist and scope decisions](#6-definition-of-done)

## 1. What “WOW” and “full product” mean

The desired impression is: **“I can see the problem, trace the evidence, understand why this fix matters, and verify what changed.”**

Three outcomes define readiness:

| Outcome | What the evaluator sees | What must exist behind it |
| --- | --- | --- |
| Immediate clarity | A clear exposure summary and an obvious next action | Saved scores, visible confidence and coverage, readable priorities |
| Technical depth | A path connected to its exact observations, assumptions and remediation | Stable identities, explainable rules, preserved provenance and tests |
| Product completeness | A user can install, investigate, assign work, reassess and report | Reliable deployment, team workflow, usable documentation and measured limits |

The academic contribution should be framed precisely: **traceable external exposure modeling, independent remediation Path Impact, uncertainty-aware comparison, and grounded AI explanation.** Discovery, a graph, and an LLM integration alone do not establish research novelty. Any comparison with other methods needs a documented experiment and evidence.

“Full product” here means a qualified private deployment for one organization. Multi-tenant SaaS, billing, distributed scanning, arbitrary scale and compliance certification are separate product programs.

## 2. Current strengths and remaining gaps

These observations come from the repository review and recent UI implementation. Historical reviews describe earlier states; do not treat their defect lists as current facts.

| Area | Already present | Work still needed for this plan |
| --- | --- | --- |
| Platform | Flask/Waitress, SQLite, local accounts, roles, target approvals, audit events, durable jobs | Qualify the final combined source and selected deployment on a clean machine |
| Collection | Bounded discovery and TCP/HTTP/TLS/DNS/email observations | Publish current measured collector accuracy and behavior under failure |
| Intelligence | CVE applicability/confidence/freshness and KEV distinctions | Expand the reviewed ground-truth corpus and document unsupported cases |
| Risk | Saved, versioned heuristic scoring and contributor explanations | Show understandable worked examples and sensitivity checks; do not call it breach probability |
| Paths/remediation | Saved conditional routes, evidence links, Path Impact and independent modeled effects | Demonstrate rule soundness, negative controls and measured reassessment after a real lab change |
| AI | Structured reports, grounding, saved revisions, explicit generation, labeled fallback | Latest retained review records **unmet live Llama narrative acceptance**; resolve or narrow the live-AI claim |
| Interface | Persistent navigation, asset table, compact observations, severity triage, evidence drawers, graph filters, report audience choices | Task-based usability evidence, saved working context and consistent presentation with realistic data sizes |
| History/reports | Coverage-aware comparison, timelines, executive and technical PDFs | A reviewed end-to-end before/after case and evaluator-ready report samples |
| Operations | Health checks, backup/restore tools, release checks and documentation | Measured capacity, complete job-stage history, operational ownership and current-source packaging |
| Team use | Viewer/analyst/admin roles and shared assessment history | Explicit action ownership, workflow state and handoff history; keep workflow state separate from evidence resolution |

The recent UI verification covered four desktop resolutions and 32 final affected/new browser cases. It does not establish live scanner accuracy, live AI quality, production capacity, or a newly packaged release. See [OVERVIEW.md](OVERVIEW.md), [known limitations](docs/KNOWN_LIMITATIONS.md), and [AI review](docs/AI_ANALYST_EXPERIENCE_REVIEW.md).

## 3. Delivery sequence

Each phase delivers working changes, written explanation, verification evidence, known limits, and a short demonstration. Move to the next phase after its exit criteria pass. Failed gates become tracked defects; a visually complete screen does not close a phase by itself.

```mermaid
flowchart LR
    P14[14: Reproducible baseline] --> P15[15: Product journeys]
    P15 --> P16[16: Evidence quality]
    P16 --> P17[17: Path and fix proof]
    P17 --> P18[18: Live AI qualification]
    P18 --> P19[19: Team workflow]
    P19 --> P20[20: Deployment qualification]
    P20 --> P21[21: Release and showcase]
    P16 -. reusable evidence .-> P21
    P17 -. case study .-> P21
```

| Phase | Main result | Priority | Relative effort* |
| --- | --- | --- | --- |
| 14 | One identifiable, fully tested source baseline | Essential | Small |
| 15 | Clear first-use and investigation journeys | Essential | Medium |
| 16 | Measured evidence and detection quality | Essential | Large |
| 17 | A defensible path → fix → reassessment case | Essential | Medium–large |
| 18 | Qualified live AI with an honest failure path | Essential for the live-AI claim | Large / experimental |
| 19 | Ownership, durable progress and recurring review | Required for daily team use | Large |
| 20 | Supported, measured private deployment | Required for product release | Large |
| 21 | Installable release and rehearsed academic pack | Essential | Medium |

*Effort is a planning comparison, not a delivery-date promise. Set dates after Phase 14 establishes the release baseline, target hardware, evaluation deadline and available development capacity. Early written deliverables can be drafted alongside engineering; finalize them against the implemented release.

### Phase 14 — Establish a reproducible baseline

**Goal:** every claim and screenshot belongs to an identifiable version of the product.

**Engineering work**

- Record source identity, application version, engine/AI contract versions, dependency locks, build instructions and artifact checksums. If Git identity is unavailable, use a reviewed content manifest rather than asserting a clean commit.
- Run the complete backend and browser suites against the final combined source. The recent targeted rerun is useful evidence, but the release needs one final full-suite result.
- Verify clean installation, local administrator setup, upgrade on a database copy, restart and restore. Retain test logs and fixture identities.
- Inventory current versus historical documents and correct the current architecture index. Keep frozen release artifacts identifiable.
- Capture a baseline defect list with severity, reproduction steps, owner and release-blocking status.

**Words and presentation**

- Create `docs/product/PRODUCT_BRIEF.md`: audience, problem, value, scope and the primary workflow.
- Create `docs/product/CLAIMS_AND_EVIDENCE.md`: each headline claim, source implementation, verification, limitation and allowed presentation wording.
- Produce a one-page architecture diagram and an accurate current capability matrix.

**Exit criteria**

- A clean machine can install the candidate using the documented process.
- Full-suite results identify the exact candidate; no unresolved release-blocking failures.
- A reviewer can distinguish the application version, frozen engine contracts and current source additions.
- No documented capability is labeled “complete” solely because its screen exists.

**Demonstration:** launch from the documented installation and open a saved assessment without developer intervention.

### Phase 15 — Complete the product journeys

**18 October 2026: engineering delivered; 982 backend and 115 browser tests passed. Human usability acceptance remains open.** See [Phase 15 handoff](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 15 - Product Journey Improvements and Test Results.md>).

**Goal:** a new analyst understands the product and reaches a defensible action quickly.

**Engineering work**

- Complete first-use guidance: create administrator → create analyst → approve a target → choose scan scope → inspect results. Reuse existing governance rather than creating parallel controls.
- Make no-assessment, partial, stale-provider, denied-access and failed-job states explain the next valid action.
- Improve scan selection and working context so an analyst can return to a target, selected record and filters without losing their place. Version saved preferences and keep assessment-specific references scoped correctly.
- Add concise product explanations for attribution versus ownership, severity versus priority, graph hypothesis versus verification, and modeled versus observed improvement.
- Review realistic inventory density, long identifiers, keyboard navigation and screen-reader labeling across the supported desktop sizes. Preserve 2D/list access when WebGL is unavailable.
- Run task-based usability sessions; fix recurring failures before adding more visual decoration.

**Words and presentation**

- Update the quick-start and analyst guide with screenshots from the actual release.
- Write a two-minute introduction and a glossary of the concepts an examiner will see.
- Produce a small design-system reference and an interaction map; build on `workspace.css` and the existing redesign.

**Exit criteria — proposed acceptance targets**

- At least five first-time reviewers complete the core investigation tasks; record roles and familiarity.
- At least four of five identify the top saved action and its supporting evidence within 90 seconds, without coaching.
- All reviewers can distinguish an unknown check from a verified clean result after the walkthrough.
- No blocking navigation or overflow defect at 1920×1080, 1366×768, 1440×900 and 1536×864.

**Demonstration:** the evaluator finds a risky asset, opens its evidence, and reaches the linked action through normal navigation.

### Phase 16 — Prove evidence and detection quality

**19 October 2026: scoped evaluation delivered. 39/39 cases passed twice; 996 backend tests passed. Unmeasured rules and real-world accuracy remain explicitly excluded.** See [Phase 16 handoff](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 16 - Evidence Quality Results and Remaining Limits.md>).

**Goal:** answer “How do you know the findings are correct?” with reproducible measurements.

**Engineering work**

- Expand the existing controlled lab with documented positive and negative cases for supported ports/services, HTTP evidence, TLS, DNS/email states, product/version applicability and provider freshness.
- Separate collector integration tests from seeded-observation tests. Clearly identify which cases contact a controlled service and which inject saved observations.
- Include timeouts, refusal, DNS failures, wildcard ambiguity, missing versions, backport uncertainty, stale intelligence and incomplete checks.
- Create a ground-truth manifest, expected outcomes and a repeatable evaluator that emits per-category confusion counts and a machine-readable result artifact.
- Review a fixed sample of permitted real observations when available. Keep permissions and private evidence out of distributable fixtures.
- Fix measured defects behind existing contracts; propose separately versioned changes where rule or scoring semantics need to change.

**Words and presentation**

- Write `docs/evaluation/METHODOLOGY.md`, dataset documentation, per-category results and limitations.
- Explain TP/FP/FN/TN, abstentions/unknowns, sample sizes, and the difference between fixture success and real collection accuracy.
- Prepare a worked example of a correct detection and a correct abstention.

**Exit criteria**

- Every released detection category has documented ground truth and negative controls, or is explicitly excluded from the measured claim.
- Results publish raw counts and precision/recall where defined; unknown cases are not silently scored as clean.
- All intended failure cases preserve uncertainty and source diagnostics.
- The evaluation is repeatable from a clean environment with fixed fixtures and documented external dependencies.
- Choose quality thresholds before the final evaluation; report failed thresholds instead of changing them after seeing results.

**Demonstration:** show an observed weakness beside a timeout/missing-version case and explain why the latter does not become a confirmed vulnerability.

### Phase 17 — Make paths and remediation the demonstration centerpiece

**Goal:** show why ReconAI helps decide what to fix first.

**Engineering work**

- Build a labeled case study containing multiple independently justified findings and retained routes, where supported by current path rules. Do not manufacture pivots or compromise steps to make the graph longer.
- For each displayed route, expose the saved entry, ordered observations, finding, assumptions, confidence, MITRE mapping where justified, and a verification/refutation checklist.
- Make remediation → affected routes → saved evidence → modeled outcome a continuous interaction.
- Add a comparison view or report section for severity ordering versus the saved priority ordering. Explain differences using existing saved metrics; do not replace the ranking formula.
- In the authorized lab, apply one real configuration change outside ReconAI, rescan, and compare the observed outcome with the earlier independent modeled effect.
- Test unsupported relationships, shared infrastructure, truncated graphs and missing historical snapshots. Missing paths must not become “no exposure.”

**Words and presentation**

- Write a complete case study: before evidence → rule derivation → priority rationale → modeled effect → applied change → reassessment → limitations.
- Prepare a comparison experiment using fixed inputs. Potential baselines are severity-only ordering and finding-risk ordering; define the evaluation objective before measuring.
- Include the difference between paths disrupted in a saved model and actual exploit prevention.

**Exit criteria**

- Every route step and selected action links to a valid saved record.
- A negative-control case rejects an unsupported route.
- The selected lab change has affirmative reassessment evidence; disappeared or unassessed records are not declared resolved.
- Independent remediation benefits are never added together as a joint prediction.
- Any claimed advantage over a baseline is supported by the defined experiment, with sample size and limitations.

**Demonstration:** “This action affects these saved routes. Here is why. Here is what we predicted, and here is what the controlled reassessment actually observed.”

### Phase 18 — Qualify the live AI investigator

**Goal:** the model produces useful, grounded interpretation within an acceptable time on the chosen hardware.

**Engineering work**

- Treat the failed live Llama narrative acceptance in the current review as an open qualification item.
- Build a fixed evaluation set spanning complete, partial, no-path, contradictory, stale-intelligence, long-evidence and legacy assessments.
- Record the chosen provider/model/version, hardware, prompt/schema/validator versions, input bounds, accepted-response rate, latency, repair attempts and rejection reasons.
- Diagnose whether failures come from evidence projection, prompt demands, model capability, context size, latency or overly restrictive validation. Preserve the grounding and saved-authority boundaries.
- Improve the weakest measured stage and rerun the fixed corpus. Version changed AI contracts and retain previous revisions.
- Add useful source links and uncertainty language where needed. Keep explicit generation, cancellation/retry bounds, provider health and labeled fallback.
- Evaluate added decision value: can a reviewer understand the evidence and next action more accurately or quickly than with the deterministic summary alone?

**Words and presentation**

- Publish an AI evaluation card with accepted model outputs, rejected examples, human-review rubric, latency and failure analysis.
- Explain exactly which decisions belong to deterministic engines and which statements the model contributes.
- Prepare two clearly labeled demo paths: accepted saved live-model revision and deterministic fallback.

**Exit criteria — proposed targets to agree before evaluation**

- Use at least 20 fixed representative cases and a documented review rubric; include two reviewers on a sample where practical.
- Target at least 90% accepted responses on that corpus, reporting repair/fallback separately.
- Target p95 accepted-response time at or below 60 seconds on named hardware; if unmet, define and demonstrate an asynchronous experience with an explicit measured bound.
- No unsupported material security claim in the final reviewed demonstration set.
- Model/provider failure leaves deterministic investigation usable and visibly labels fallback.

**Demonstration:** an accepted explanation connects exact findings, paths and actions; clicking a reference opens its saved evidence. A disconnected provider shows the honest fallback state.

### Phase 19 — Complete the daily team workflow

**Goal:** an organization can use ReconAI repeatedly and hand work between people.

**Engineering work**

- Add persistent action tracking: owner, due date, notes and workflow history. Define states such as Open, Assigned, In progress and Ready for reassessment.
- Keep human workflow state separate from saved detection state. Only qualifying reassessment can support an evidence-resolution claim.
- Persist a job-stage/event ledger with timestamps, typed outcomes, warnings and cancellation/recovery state. A restarted browser must recover progress from stored events.
- Add saved target views and a review queue for newly observed or materially changed exposures, using the current history model.
- If recurring assessment is included, implement a durable schedule with timezone, next run, overlap policy, pause state and run history. Revalidate account permission and approved scope at execution; use the existing admission and claim model.
- Add an in-product activity center. Make external email/webhook delivery a separately configured option with delivery audit and retry bounds.
- Specify additive migrations, authorization rules and retention for each new record type.

**Words and presentation**

- Document the analyst/owner/admin handoff and a small “day in the life” scenario.
- Publish the workflow-state definition and its relationship to observed, modeled and verified states.
- Update the operations guide with schedule ownership and failure recovery.

**Exit criteria**

- Two authorized accounts can assign and update work with an attributable audit trail.
- Marking an action “in progress” or “ready for reassessment” does not alter risk or historical findings.
- Job progress survives browser reload and server restart within the documented recovery contract.
- If scheduling ships, revoked/expired scope prevents execution; duplicate/overlapping delivery obeys the configured policy.
- Migration/restore and access-control tests cover the new workflow data.

**Demonstration:** an analyst assigns an action, another user reviews the evidence, a subsequent assessment records the observed change, and history preserves the full story.

### Phase 20 — Qualify the supported deployment

**Goal:** demonstrate that the product is installable, recoverable and usable within a measured operating envelope.

**Engineering work**

- Choose and document the supported host, OS, hardware, organization size, concurrent users, scan concurrency and retention policy.
- Benchmark representative small/medium/large inventories, long histories, graph views, finalization transactions, PDF generation and AI queue behavior.
- Profile database writer occupancy and worker heartbeat interactions before deciding whether to restructure finalization. Preserve fenced ownership and atomic publication.
- Bound cache/payload growth. Introduce pagination or virtualization where measurements justify it, with explicit counts and omission behavior.
- Complete selected-host service supervision, configuration validation, HTTPS/proxy acceptance where deployed, disk/log retention and operator diagnostics.
- Run a backup/restore drill and agree recovery time/data-loss objectives before evaluating them.
- Use the existing modular-monolith/SQLite architecture within its measured scope. Move to another database or distributed workers only when a measured need and migration design justify it.

**Words and presentation**

- Publish a capacity report with hardware, dataset sizes, p50/p95 latency, memory, failure behavior and known limits.
- Provide installation, upgrade, rollback and recovery runbooks tested by someone other than the author where possible.
- Produce a concise operator checklist with an owner for each ongoing task.

**Exit criteria**

- Agreed user-facing latency and resource budgets pass on the supported host; results include the actual dataset sizes.
- No duplicate scan ownership, lost committed assessment or misleading terminal job state in restart/failure drills.
- Restore produces a readable, internally consistent assessment history within the agreed objectives.
- An independent installer can follow the release documentation without undocumented fixes.
- Capacity and availability claims match the measured private-deployment scope.

**Demonstration:** show successful readiness, recover a saved assessment from a test backup, and present measured capacity rather than an unsupported scale claim.

### Phase 21 — Release and rehearse the complete product

**Goal:** the evaluator sees one coherent story backed by an installable artifact and reproducible evidence.

**Engineering work**

- Freeze a release candidate after all required gates close. Package the actual current UI, runtime assets and intended documentation; verify release allowlists.
- Run final full backend/browser checks, build reproducibility checks, dependency review, clean install, upgrade and restore against the candidate.
- Prepare a separate demo database with visible provenance. Distinguish seeded synthetic data, recorded controlled-lab evidence and live data.
- Pre-generate reviewed executive/technical PDFs and an accepted AI revision where available. Label saved/pre-generated output honestly.
- Rehearse on the actual presentation laptop, projector resolution and available network. Exercise 2D and offline paths.
- Record a fallback video and preserve the exact released artifact, manifest, logs and evaluation results.

**Words and presentation**

- Final README/product tour and architecture/data-flow diagram.
- Dissertation/report sections: problem, related work, design, implementation, evaluation, ethics/scope, limitations and future work.
- Executive and technical sample reports with matching source assessment IDs.
- An 8–10 minute live script, a 90-second overview, slides, poster and a concise demonstration video.
- An examiner question bank with evidence-backed answers and references.

**Exit criteria**

- Two consecutive rehearsals complete the core story within ten minutes.
- The presenter can recover from unavailable AI, network or WebGL without misrepresenting the result.
- Every numerical claim in the slides/report points to an identifiable measurement or saved assessment.
- The release can be installed and its central journey reproduced from the handoff.
- All release-blocking issues are closed; remaining limitations are visible and accurately scoped.

**Demonstration:** the full product story below, followed by evidence-backed answers to technical questions.

## 4. First execution backlog

These are concrete work packages. **14.1 and 14.2 have local deliverables and passing automated evidence; full Phase 14 closure is pending independent clean-machine gate B14-01. Phase 15 packages 15.1 and 15.2 have locally verified engineering deliverables; human usability sign-off remains pending. Phase 16 packages have a verified scoped evaluation and explicit exclusions; independent-host and real-target qualification remain open. Phase 17 now has a verified three-route evidence report and controlled loopback change; the full public-endpoint reassessment gate remains open. Phase 18 has a twenty-case offline evaluation, a measured live timeout and a versioned fallback fix; live-model and human acceptance remain open. Phase 19 manual team workflow and durable event history are delivered; recurring assessment (19.3) remains deferred and unshipped. Phase 20 has local capacity/recovery evidence and bounded-cache/operator-tooling deliverables; larger workloads and independent deployment acceptance remain open. Phase 21 has a review-only source package and presentation materials; independent acceptance and production release remain open.** See [acceptance](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 14 - Verification Results and Remaining Work.md>) and [open gates](docs/product/BASELINE_DEFECTS.md). The user requires an explicit prompt before the next phase.

| ID | Work package | Expected repository areas | Proof of completion |
| --- | --- | --- | --- |
| 14.1 | Source/release identity and full validation record | `reconai/version.py`, release scripts, CI, docs | Identified candidate and retained full-suite logs |
| 14.2 | Product brief and claims/evidence register | `docs/product/` | Every headline claim has evidence and scope |
| 15.1 | First-use and empty/error-state journey | templates, `governance.js`, `main.js` | Fresh-user browser journey and usability notes |
| 15.2 | Persistent investigation preferences | frontend state, approved preference storage | Scoped restore, stale-reference and privacy checks |
| 16.1 | Current ground-truth matrix | `lab/`, collector tests, evaluation scripts | Positive/negative cases and repeatable results |
| 16.2 | Per-category accuracy report | evaluation output and docs | Raw counts, unknowns and reviewed limitations |
| 17.1 | Path assumptions and evidence workflow | `investigation.js`, graph presentation, reports | Every route step traceable; invalid route rejected |
| 17.2 | Real controlled before/after case | lab, history and remediation tests | Modeled prediction versus affirmative reassessment |
| 18.1 | Live-AI evaluation runner and corpus | `reconai/ai/`, evaluation scripts | Accepted/rejected/fallback/latency breakdown |
| 18.2 | Evidence-led AI quality improvements | AI projection, prompts, validation, report view | Fixed-corpus acceptance and human review |
| 19.1 | Assignment/notes/workflow persistence | models, migrations, access, frontend | Two-user handoff with audit; scores unchanged |
| 19.2 | Durable scan-stage/event history | jobs, worker, API, progress UI | Reload/restart recovery with truthful stages |
| 19.3 | Recurring assessment and change review | durable scheduler, existing admission, history | Execution-time approval and overlap checks |
| 20.1 | Capacity benchmarks and growth bounds | benchmark scripts, API/cache/UI hot spots | Named-hardware performance report |
| 20.2 | Deployment and restore qualification | `deploy/`, operations scripts and docs | Clean installation and recovery drill |
| 21.1 | Release candidate and distribution manifest | release builder/checklist | Artifact identity and final qualification |
| 21.2 | Evaluator pack and rehearsed story | docs, presentation artifacts | Two successful timed rehearsals and claim references |

For each package, record the problem, implemented behavior, affected contracts, test result, screenshot or measurement, remaining limitation and next step. Prefer focused changes to large rewrites.

## 5. The demonstration story

Use one authorized controlled-lab case throughout so the audience follows a consistent target and assessment history.

| Time | Screen/action | What to say | Proof to show |
| --- | --- | --- | --- |
| 0:00–0:45 | Overview | “Which exposure should this organization investigate first?” | Saved assessment identity, scope, score and confidence |
| 0:45–1:45 | Asset → service → finding | “This is the observation behind the warning.” | Host/endpoint, source, time and limitations |
| 1:45–3:00 | Selected attack path | “These saved relationships form this conditional opportunity.” | Ordered steps, evidence, assumptions and justified mapping |
| 3:00–4:15 | Remediation / Path Impact | “This is why this action has this saved priority.” | Finding Risk, Path Impact, Priority and affected route IDs |
| 4:15–5:15 | AI Analysis | “The model explains the evidence; these links let us check it.” | Accepted saved model revision, or visibly labeled fallback |
| 5:15–6:45 | Reassessment / History | “We changed this lab configuration. Here is the observed result.” | Comparable before/after checks, unknowns and resolution evidence |
| 6:45–7:45 | Team workflow | “An analyst can hand this action to an owner and track follow-up.” | Real workflow/audit records once Phase 19 ships |
| 7:45–8:45 | Reports | “Management and engineers receive the evidence at the right depth.” | Matching executive/technical PDFs and selected baseline |
| 8:45–10:00 | Evaluation / architecture | “Here is what we measured and what the product cannot establish.” | Ground-truth results, AI evaluation, capacity and limitations |

If a planned capability is unfinished at presentation time, remove that beat or state its status. Do not simulate interaction results in the production UI.

Questions to prepare for:

- How does this differ from a scanner plus a prompt?
- Which facts license each graph edge, and which assumptions could refute the route?
- What did the model contribute, and how often was its output rejected?
- How were false positives, unknown cases and provider failures evaluated?
- Why does this action rank above another? Can independent modeled benefits be combined?
- What proves remediation worked rather than the next check failing?
- What happens after a crash, an expired target approval or a failed provider?
- What size deployment has actually been measured?
- Which observations are synthetic, controlled-lab, recorded or live?

## 6. Definition of done

### Ready for an academic demonstration

- [ ] The candidate has a reproducible identity and successful final full-suite results.
- [ ] A new user can understand the main journey and find the supporting evidence.
- [ ] Detection and path claims have documented ground truth, negative controls and measured limitations.
- [ ] One controlled before/after case connects observation, path, priority, actual change and reassessment.
- [ ] Any live-AI claim meets the predefined evaluation criteria; fallback is distinctly labeled.
- [ ] The actual laptop/projector supports the normal and fallback presentation paths.
- [ ] Slides, thesis claims, screenshots and sample reports refer to the same identified candidate.

### Ready for daily private-product use

- [ ] The demonstration criteria pass.
- [ ] Team ownership and workflow state are useful and separate from security evidence.
- [ ] Progress, recovery and recurring review behave predictably across restarts.
- [ ] Installation, upgrades, access controls, backup/restore and operator responsibilities are accepted on the selected host.
- [ ] Retention, supported workload and measured capacity limits are documented.
- [ ] A user other than the author completes an installation and a full investigation/report workflow.

### Scope discipline

Preserve frozen score, path, Path Impact, history and reporting semantics during UX and operational work. When a phase needs a semantic change, identify the changed contract and its version before implementation. The roadmap proposes future work; it does not silently redefine historical assessments.

Avoid spending the critical path on billing, multi-tenancy, Kubernetes, many new scanners, an unrestricted chatbot, unsupported multi-hop attack chains or another visual redesign. Prioritize a complete, measured workflow and convincing evidence of its value.

**Current stop point: Phase 21 review-build and examiner-pack handoff.** Production release approval, independent installation, human rehearsals and prior qualification gates remain open. Await the user before further work.

Phase 17 delivery: [Path Evidence Case Study and Verification Results](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 17 - Path Evidence Case Study and Verification Results.md>). The local experiment does not close the public-endpoint before/after gate.

Phase 18 delivery: [AI Evaluation Card and Remaining Qualification](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 18 - AI Evaluation Card and Remaining Qualification.md>). Live Llama is not qualified; no accepted live revision is claimed.

Phase 19 delivery: [Team Workflow Implementation and Verification Results](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 19 - Team Workflow Implementation and Verification Results.md>). Packages 19.1 and 19.2 have local deliverables; 19.3 is deferred. External notification delivery is not included. Workflow state is separate from observed resolution.

Phase 20 delivery: [Capacity Results and Deployment Qualification](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 20 - Capacity Results and Deployment Qualification.md>) and [Deployment Backup and Operator Runbook](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 20 - Deployment Backup and Operator Runbook.md>). Local measurements do not establish an independently accepted production service.

Phase 21 delivery: [Review Build Delivery and Remaining Acceptance](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 21 - Review Build Delivery and Remaining Acceptance.md>). The package is explicitly unqualified for production; automated walkthroughs are not human rehearsals.
