# Baseline defects and qualification gates

Reviewed 17 October 2026. Owners below are proposed roles, not assignments to named people. P1 = blocks the associated readiness claim; P2 = material follow-up. Historical defects are not treated as current failures without reproduction. Full test results appear in [acceptance](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 14 - Verification Results and Remaining Work.md>).

| ID | Type / severity | Reproduction or evidence | Owner | Release-blocking scope | Resolution / next action |
| --- | --- | --- | --- | --- | --- |
| B14-01 | Environment gate / P1 | Repeat installation on a separate clean Windows machine; this review used a fresh extraction and production venv on the existing host | Maintainer + independent installer | Strict Phase 14 clean-machine exit and final release acceptance | OPEN: retain independent installation/readiness/setup/report/restart evidence on named hardware |
| B14-02 | AI quality / P1 | Latest `AI_ANALYST_EXPERIENCE_REVIEW.md` records failed live Llama narrative acceptance; Phase 14 did not request model inference | AI owner / evaluator | Any qualified-live-AI claim | OPEN for Phase 18: evaluate fixed cases, accepted responses and latency; use labeled fallback until then |
| B14-03 | Capacity gate / P2 | No current-source deployment workload/capacity benchmark was performed here | Operations owner | Capacity/SLA and general daily-product readiness claims | OPEN for Phase 20: define workload/hardware/retention, measure and report limits |
| B14-04 | Packaging documentation / P2 | `scripts/build_release.py:ROOT_FILES` omits root `OVERVIEW.md` and `PRODUCT_READINESS_PLAN.md`; `.log` evidence is excluded while new local documentation links to it | Release maintainer | Complete final documentation distribution, not local baseline runtime | OPEN for Phase 21 (or earlier release preparation): define distributable documentation/evidence, extend the reviewed allowlist where appropriate, omit local-only helpers, test links in extracted release, build a new artifact |
| B14-05 | Version ambiguity / P2 | `reconai/version.py` still says 1.0.1 although current UI/AI source differs from earlier release records | Release maintainer | Presenting current working source as byte-identical to an earlier packaged 1.0.1 | MITIGATED for this baseline by source manifest/archive hash; choose new release identity before distribution |
| B14-06 | Documentation ambiguity / P2 | Earlier roadmap/review documents describe different historical states | Documentation owner | Unqualified claims copied from older reviews | ADDRESSED locally: current index, product brief, claims register and acceptance explicitly separate historical and current evidence |

No frozen scoring, path, remediation, history or reporting semantics were changed to close this phase. Open qualification gates are not permission to begin the next phase automatically.

## Independent-machine checklist for B14-01

1. Use a separate supported Windows/Python 3.12 host and record OS/interpreter/hardware.
2. Verify the candidate ZIP checksum before extraction; create a fresh venv and install pinned production requirements.
3. Run `pip check`, `web.serve --check`, initialize an isolated database and start the server using the documented commands.
4. Create the first administrator locally; confirm anonymous assessment API access is denied.
5. Load a clearly labeled synthetic assessment, inspect evidence and produce both report audiences.
6. Stop, back up, restore to a new path, restart and verify saved assessment preservation.
7. Record results and any undocumented intervention. Close the gate only with passing evidence; a second run in the same development environment does not substitute for this check.
