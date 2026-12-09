# ReconAI AI Investigation Layer

The AI is an explainer. Deterministic saved evidence remains authoritative:

- Phase 6 saved scoring provenance supplies Finding Risk, Overall Risk and Security
  Score.
- Phase 7 saved graph provenance supplies AP IDs, path order/risk/confidence and
  MITRE mappings.
- Phase 8 saved remediation provenance supplies RM IDs, priority, Path Impact and
  before/after values.

`reconai/ai/investigation.py` reads those snapshots without importing the scoring,
graph or remediation builders. A missing historical snapshot is returned as
unavailable, never recomputed. The output schema validates IDs, relationships,
saved-value slots, list order, numeric claims, uncertainty and defensive language.
One repair attempt is allowed; invalid output uses a labeled deterministic
fallback. The response includes a full copy of saved deterministic values so an
analyst can compare the prose with the original metrics.

## Providers

Ollama is the local default, using `llama3.1:8b` and the configured `OLLAMA_HOST`.
DeepSeek is optional and requires both `AI_PROVIDER=deepseek` and
`DEEPSEEK_API_KEY`. `AI_FALLBACK_PROVIDER=none` prevents silent provider changes.
Provider keys are never written to output/provenance. Assessment context is sent
only when an analyst explicitly requests an AI attachment; readiness checks may
contact the configured endpoint without assessment context.

DeepSeek processes context outside the workstation. Its minimized payload excludes
raw HTTP titles, banners, DNS text, explicit endpoint IP fields, assessment UUID,
graph node/edge IDs and engine-version inventory. Necessary target/hostname labels
may contain IP addresses for IP-based assessments. Stable IDs and host context
remain for grounded explanations. See [Phase 9 AI architecture](../../docs/PHASE9_AI_ARCHITECTURE.md)
for the complete boundary, schemas, validation and failure behavior.

## API and persistence

`GET`/`POST /api/scan/<id>/ai-analysis` read and explicitly create an attachment.
Background task state is durable and bounded; it does not affect scan completion.
Historical revisions can be read with `?revision=N`. Refresh appends a revision;
it does not overwrite the prior attachment. Migration 9 preserves existing AI JSON
verbatim as revision one without a model call.

## Verification

Run `pytest tests/test_investigation_phase9.py tests/test_ai_analysis.py
tests/test_llm_providers.py` for the focused no-network contract tests. The full
Phase 9 test/upgrade results are in [handoff](../../docs/PHASE9_HANDOFF.md).
