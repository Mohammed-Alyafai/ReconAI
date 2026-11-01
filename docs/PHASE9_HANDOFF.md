# Phase 9 Handoff — AI Investigation Agent

**Phase:** 9 — AI Investigation Agent  
**Status:** COMPLETE — 2026-10-13

## Objectives completed

- Added a structured AI investigation contract for executive and analyst summaries,
  finding/path/MITRE/remediation explanations, completeness and safe next steps.
- AI and fallback read only the saved Phase 6 scoring, Phase 7 graph and Phase 8
  remediation snapshots. A missing snapshot is reported as missing, never rebuilt.
- Exact Finding Risk, Overall Risk, Security Score, AP/RM IDs, saved path risk and
  confidence, remediation Priority/Path Impact and completeness are enforced as
  saved-value slots or copied verbatim into the deterministic response projection.
- Provider output is schema, reference, order, numeric-claim and safety validated;
  invalid output receives one bounded repair attempt then deterministic fallback.
- Ollama remains local/default; DeepSeek is optional and explicit. No automatic
  local-to-cloud switch is allowed. Cloud input omits raw scanned text, explicit endpoint IP fields,
  assessment UUID, node/edge IDs and internal engine-version inventory. Necessary
  target/hostname labels may contain IP addresses for IP-based assessments.
- AI task execution is asynchronous and durably bounded; scan completion remains
  independent. AI response history is append-only and regeneration creates another
  attachment revision.

## Architecture and provider behavior

See [Phase 9 AI architecture](PHASE9_AI_ARCHITECTURE.md). Ollama uses the
configured local endpoint/model with schema-constrained output and bounded request
deadlines. DeepSeek uses an explicit API key from environment/configuration; the
key is not persisted or returned. Provider errors are sanitized. Fallback is
clearly labeled and uses saved deterministic facts only.

## API and UI compatibility

`GET` and `POST /api/scan/<id>/ai-analysis` preserve the existing API envelope,
provide explicit analysis/task statuses and support historical revisions through
`?revision=N`. The existing LLM panel now displays the full saved Phase 6–8 values
beside the model explanation. This is a minimal compatibility fix; no dashboard,
2D/3D, reporting or history redesign was performed.

The CLI `ai analyse` also appends immutable attachment revisions. Its JSON mode
returns a parseable attachment, and displayed remediation order is copied as saved.

## Investigation outputs and validation

The input contract copies saved footprint/service/technology/CVE context, scoring,
AP/MITRE relationships, RM priorities and completeness. Discussion is bounded
separately from the complete deterministic API projection. Executive and technical
summaries, top finding explanations, conditional attacker-perspective path
narratives, saved MITRE explanations, priority rationale, exact coverage and safe
analyst next-step enums are available in the existing AI panel. The model receives
a valid narration template with required saved-value slots.

Strict schema, length, enum, reference, duplicate, relationship, order, slot and
numeric checks reject fabricated evidence and changed metrics. Potential CVEs
require uncertainty language. Scanned titles/banners/DNS are segregated untrusted
JSON; cloud context excludes those strings. One repair attempt is permitted, then
the clearly labeled fallback narrates saved facts. No exploit procedures are accepted.

## Persistence and migration

Migration 9 adds `ai_analysis_versions` and `ai_analysis_tasks`. Existing
`analysis_outcomes` JSON is copied byte-for-byte to revision one; snapshots and
scoring/graph/remediation columns are not backfilled or recomputed. Each successful
new generation appends an attachment and updates the current pointer in one
transaction. Queue receipts have bounded expiration; interrupted work is marked
failed and is never silently retransmitted.

Legacy provider, model and timestamp metadata is retained alongside the unchanged
payload. Current and historical reads expose revision/attachment metadata without
rewriting old JSON. AI saves do not alter saved assessment completeness. Input,
prompt, schema, validation and fallback contracts are version 1; analysis version
is `v4-investigation`.

## Files changed

- `reconai/ai/investigation.py`, `reconai/ai/analysis.py`, `reconai/ai/llm.py`
- `reconai/core/ai_tasks.py`, `reconai/core/database.py`,
  `reconai/core/migrations.py`
- `web/app.py`, `web/static/js/main.js`, `web/static/css/style.css`
- `reconai/cli.py`, `reconai/core/config.py`, `reconai/core/backup.py`
- AI/provider/API/evidence/migration tests and `scripts/verify_phase9_upgrade.py`
- `.env.example`, `reconai/ai/README.md`, `docs/RECONAI_ROADMAP.md`, Phase 9 docs

## Tests added

- Authoritative snapshot immutability; no scorer/graph/remediation builders during
  AI generation; explicit missing history; saved exact metric projection.
- Prompt-injection strings in titles, banners and DNS data; cloud payload
  minimization; provider/fallback/provenance behavior; bounded durable task queue.
- Legacy AI attachment byte-preserving migration and immutable revision behavior.
- Provider fakes for Ollama/DeepSeek; no live provider or network is required.
- CLI JSON/history preservation, secret-error redaction, saved completeness
  persistence and Windows backup publication when hard links are denied.

## Verification

Final verification results are recorded below. Automated provider tests use fakes;
no live model/API generation or source database migration was performed.

- Focused investigation/provider/analysis/migration/backup suites: **66 passed**.
- Full backend (`tests --ignore=tests/browser`): **779 passed**, 35.89 seconds.
- Full browser (`tests/browser`): **27 passed**, 85.16 seconds, without retries.
- Ruff application plus affected tests/scripts using repository CI rules
  `--isolated --select E4,E7,E9,F`: **PASS**.
- `npm run check`: **PASS**, all five JavaScript modules.
- `git diff --check`: **PASS** (existing CRLF conversion notices only).
- Backup-copy upgrade: **PASS**, schema 1–9, all original rows preserved, all seven
  legacy AI payloads and metadata retained, integrity `ok`, no foreign-key
  violations, repeated initialization safe. See [upgrade report](PHASE9_UPGRADE_DRILL.json).
- Source database bytes unchanged, SHA-256
  `18aad1b1c490bb45a9999b0c277b18ff9c3321399f6b1e8f147919f41aa90478`.

Backend and browser gates run outside the restricted runner because Windows
asyncio event-loop construction and local HTTP/browser servers need local
sockets. Sandbox-only attempts stalled before test application code; the
unrestricted local regression runs completed normally.

## Known limitations

- Model prose can still be semantically wrong despite structural grounding; it is
  never evidence or authority. Review source evidence before acting.
- Provider discussion is bounded. The full deterministic snapshot is still
  returned, and omissions are described as discussion scope rather than missing
  assessment coverage.
- Local inference performance depends on hardware. Provider timeout/failure yields
  a deterministic attachment, not a failed scan.
- Interrupted tasks are not automatically replayed after restart. Four-hour stale
  receipts expire on inspection/submission before explicit retry.
- The source database is not migrated by the verification drill; activation needs
  the existing documented backup/restart procedure.

## Cross-phase dependency fixes

- **CROSS-PHASE DEPENDENCY FIX:** minimal AI panel display exposes the saved values
  alongside the LLM explanation.
- **CROSS-PHASE DEPENDENCY FIX:** task and attachment persistence extends Phase 2
  durable job patterns without coupling AI availability to scan completion.
- **CROSS-PHASE DEPENDENCY FIX:** APIs consume saved Phase 6–8 snapshots only.
- **CROSS-PHASE DEPENDENCY FIX:** Windows backup publication uses same-directory
  atomic rename when hard links are unavailable, retaining no-overwrite behavior.

## Remaining work

No Phase 9 implementation work remains. Operator activation uses the documented
backup/restart procedure; optional live-model acceptance steps and environment
variables are in the architecture document. Live performance is not certified by
mock-provider tests.

## Recommended next phase

Phase 10 requires separate explicit approval. **STOP after Phase 9.**
