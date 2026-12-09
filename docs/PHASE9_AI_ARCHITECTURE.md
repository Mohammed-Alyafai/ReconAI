# Phase 9 — AI Investigation Architecture

Reviewed against the completed implementation and [Phase 9 handoff](PHASE9_HANDOFF.md)
on 2026-10-13. This document describes implemented behavior, without proposing
Phase 10 functionality or claiming live-provider acceptance.

## 1. Role and authority

The AI layer explains a saved assessment for executives and technical analysts.
It summarizes observations, narrates modeled paths, explains saved remediation
priorities and describes uncertainty. It performs no reconnaissance, scoring,
graph construction or remediation simulation.

| Data | Authoritative source used by the investigation layer |
| --- | --- |
| Finding Risk, Overall Risk, Security Score, factors and contributors | Saved Phase 6 `scoring_provenance`, primarily its `breakdown` |
| AP IDs, path order, risk, confidence and MITRE mappings | Saved Phase 7 `graph_provenance`; paths are read only when the snapshot is available |
| RM IDs, priority rank/score, Finding Risk, Path Impact and before/after values | Saved Phase 8 `remediation_provenance` |
| Assessment completeness | Saved assessment `completeness` |
| Subsystem completeness | Saved scoring confidence, graph completeness and remediation completeness |
| Asset/service/technology/CVE context | Selected saved graph nodes and assessment observations |
| Executive/technical prose and explanations | Non-authoritative AI or fallback attachment |

Missing Phase 6–8 provenance is listed in `missing_snapshots`. Missing metrics
remain unavailable; historical paths or priorities are never silently rebuilt.
AI output does not update findings, scores, graph objects, priorities, analyst
review state or authorization. Persistence records an AI status observation
without rewriting saved assessment completeness.

Generation deep-copies the loaded assessment. Protected numbers are expanded
from saved-value slots after validation. `saved_deterministic` is an untruncated
projection of selected saved fields, not a complete export of every snapshot field.

## 2. Components and execution flow

| Component | Implemented responsibility |
| --- | --- |
| `reconai/ai/investigation.py` | Central prompt, input projection, output schema, validation, fallback, rendering and provenance |
| `reconai/ai/llm.py` | Provider interface, selection, readiness checks and HTTP transport |
| `reconai/ai/analysis.py` | Compatibility `AIAnalysis` projection and `AnalysisOutcome` envelope |
| `reconai/core/ai_tasks.py` | Durable bounded web-task receipts and expiration |
| `reconai/core/database.py` | Atomic revision persistence and historical reads |
| `reconai/core/migrations.py` | Additive schema 9 and legacy AI payload preservation |
| `web/app.py` | Explicit background generation, polling and API compatibility |
| `reconai/cli.py` | Explicit synchronous generation and revision persistence |

Generation loads saved data, builds the complete investigation context, checks
provider readiness, makes a separate bounded provider projection and requests structured
text. Validation accepts the response or permits one repair. The server renders
accepted prose or fallback using saved values, then persists an attachment.
Web generation is separate from scan completion. The CLI uses the same generation
layer synchronously and appends a revision.

## 3. Provider abstraction and selection

`LLMProvider` defines `generate(system: str, user: str, schema: dict) -> str` and
an advisory `available() -> tuple[bool, str]`. Providers return raw completion
text. The investigation layer owns parsing, grounding and the final contract.
`ProviderError` represents transport/generation failures; `Unavailable` represents
configuration or selection problems.

`resolve_provider()` defaults to Ollama. DeepSeek requires explicit
`AI_PROVIDER=deepseek`; a DeepSeek prefix in `AI_MODEL` cannot silently switch an
Ollama selection to cloud processing. An `ollama/...` model prefix can select
Ollama. Unknown providers are rejected. `AI_FALLBACK_PROVIDER` must be `none`;
automatic provider switching is not implemented.

Provider/model selection reads relevant environment variables at call time.
Endpoint, key, timeout and token settings are held in the imported configuration
object; changing those settings requires reloading the process configuration.

### Configuration

| Variable | Default and behavior |
| --- | --- |
| `AI_PROVIDER` | `ollama`; explicit `deepseek` enables cloud selection |
| `AI_MODEL` | Empty uses the selected provider's model setting/default |
| `AI_FALLBACK_PROVIDER` | `none`; other values reject provider resolution |
| `OLLAMA_HOST` | `http://localhost:11434` |
| `OLLAMA_MODEL` | `llama3.1:8b` |
| `OLLAMA_JSON_MODE` | `true`; sends the schema in Ollama's `format` field |
| `OLLAMA_TIMEOUT` | 900 seconds; transport/deadline setting clamped to 1–1200 |
| `DEEPSEEK_API_KEY` | Empty; required for DeepSeek generation |
| `DEEPSEEK_BASE_URL` | `https://api.deepseek.com` |
| `DEEPSEEK_MODEL` | `deepseek-chat` |
| `AI_TIMEOUT` | 240 seconds; DeepSeek HTTP timeout clamped to 1–1200 |
| `AI_MAX_TOKENS` | 4096; Ollama clamps to 1–8192, DeepSeek receives the configured value |

Both endpoint validators require HTTP(S), a hostname and no embedded credentials,
query or fragment. They do not enforce loopback, HTTPS or an endpoint allowlist.

### Ollama

Readiness calls `GET /api/tags` with a five-second timeout and verifies the selected
model name is installed. Generation calls `POST /api/generate` with streaming,
temperature `0.1`, a token cap and, by default, the JSON schema. Disabling JSON mode
removes the transport schema constraint; server validation still applies.

The client assembles streamed text and requires a completed nonempty response.
It rejects truncation, malformed stream data and oversized responses. A monotonic
generation deadline is checked while consuming lines, alongside connect/read
timeouts. This is not an independently scheduled hard cancellation timer.

### DeepSeek

Readiness checks only that a key is configured; it does not validate credentials
or contact the service. Generation calls `<base_url>/chat/completions` with a
Bearer key, temperature `0.1`, JSON-object response mode and the server schema
appended to the trusted system prompt. DeepSeek does not receive Ollama's native
schema-constrained `format` parameter. Server validation remains mandatory.

The response is read with a one-MiB ceiling, parsed and checked for a nonempty
completion. HTTP, authentication and response errors become provider failures.
The Requests timeout is a transport timeout, not a total wall-clock deadline.
Keys are not included in the persisted attachment/provenance contract.

## 4. Local/cloud data boundary

Assessment context is transmitted only on explicit AI generation. Readiness
checks can contact the configured Ollama endpoint without assessment context.
An Ollama endpoint may be remote: the name does not guarantee local processing.
The recorded boundary is `CONFIGURED_OLLAMA_ENDPOINT` for Ollama or
`EXPLICIT_CLOUD_MINIMIZED` for DeepSeek.

Both providers receive selected saved evidence, stable IDs, metrics,
applicability, coverage, relationships, saved-value slots and a narration template.
The DeepSeek projection additionally removes:

- Assessment UUID and saved engine-version inventory.
- Graph node/edge IDs; asset rows retain only asset ID and type.
- Explicit `ip`, `ip_address` and `ip_addresses` fields in selected rows.
- The local-only raw HTTP-title, banner and DNS-text observation block.

Necessary target/hostname labels remain and can contain IP addresses for IP-based
assessments. Finding titles, technology strings and remediation wording also
remain selected evidence text. Minimization is not anonymization or removal of
all scanned strings. No indiscriminate database dump, credentials, raw cookie
collection or general header collection is part of the input contract.

Redaction replaces selected known environment-secret values and patterns such as
Bearer tokens, secret assignments and `sk-...` strings. It recursively processes
provider input strings. This is best-effort redaction, not a complete sensitive-data
classifier. Selecting `AI_PROVIDER=ollama` and `AI_FALLBACK_PROVIDER=none` disables
DeepSeek selection; the operator must still trust the configured Ollama endpoint.

## 5. Input contract

`build_context()` selects saved scoring, findings, available paths, remediations,
graph-derived assets, services, technologies, CVEs, completeness, source versions
and missing-snapshot names. It imports no scoring, graph or remediation builders.

`provider_context()` makes a separate discussion projection:

| Section | Maximum rows supplied |
| --- | --- |
| Findings, paths, remediations | 8 each |
| Assets, services, technologies, vulnerabilities | 30 each |

Finding discussion uses saved Phase 6 contributor order, followed by remaining
saved findings. Paths and remediations preserve saved order. No numeric ranking
is calculated. `discussion_scope` records supplied and saved row counts;
discussion omissions do not change assessment completeness.

For Ollama, `untrusted_observation_text` selects from the first ten asset/service
positions: titles and banners are capped at 300 characters each, serialized DNS
records at 500 characters each. Selected row strings are also bounded.

The JSON user envelope contains `evidence`, `saved_value_slots` and
`narration_template`. An initial envelope above 96 KiB skips generation and uses
fallback with provider status `INPUT_LIMIT`. The system prompt and schema are
separate from this measured envelope. The complete server context remains
available to render the deterministic projection regardless of discussion limits.

## 6. Output contract and validation

`Narration` uses strict Pydantic models with extra fields forbidden. Text fields
are 1–1200 characters; identifiers are 1–100 characters. Lists have at most eight
items; coverage notes require at least one item.

| Field | Shape |
| --- | --- |
| `executive_summary`, `technical_summary` | Text |
| `top_risks` | `{finding_id, text}` entries |
| `attack_path_narratives` | `{path_id, text}` entries |
| `mitre_summary` | `{technique_id, path_id, text}` entries |
| `priority_explanations` | `{remediation_id, text}` entries |
| `coverage_notes` | Text entries |
| `analyst_next_steps` | `{action, reference: {kind, id}}` entries |

Next-step actions are `VALIDATE_VERSION`, `CONFIRM_OWNERSHIP`, `REVIEW_ACCESS`,
`REVIEW_VENDOR_PATCH`, `REVIEW_TLS`, `REVIEW_EMAIL_POLICY` and `REVIEW_COVERAGE`.
Reference kinds are asset, finding, CVE, service, path, MITRE and remediation.

Validation checks schema, limits and enums; known identifier/hostname patterns in
prose; structured reference existence; duplicate finding/path/remediation and
path/MITRE entries; and path-to-MITRE relationships. All supplied paths and
remediations must appear exactly in saved order. Top findings and MITRE explanations
may be subsets. Next-step references must exist in supplied context.

Numbers in prose must use known saved-value slots. Metric labels are checked
against allowed slot suffixes. Each finding explanation requires its saved risk
slot when present; each path names its AP ID and saved risk/confidence slots;
each remediation names its RM ID and required priority, impact and before/after
clauses. Executive text requires saved Overall Risk and Security Score clauses;
coverage requires the exact saved completeness slot.

Path prose must contain conditional language. Findings whose applicability is not
`NATIVE` or `APPLICABLE` require uncertainty language; executive prose also requires
an uncertainty qualifier. Pattern checks reject recognized unsafe commands,
secret-bearing prose and unsupported claims of security, compromise or exploitation.
These are structural and lexical checks, not proof of every sentence's meaning.

`render()` substitutes saved values and appends `completeness`, `missing_snapshots`
and `saved_deterministic`. Completeness objects use sorted JSON keys while
preserving stored values. `AnalysisOutcome` includes this `investigation`,
provenance and an existing-consumer `analysis` projection. The compatibility
projection contains at most eight path/remediation entries; the deterministic
projection retains all selected saved rows.

Example slots are `{{score.security_score}}`, `{{path.<saved-AP-ID>.risk}}` and
`{{remediation.<saved-RM-ID>.path_impact_score}}`. The actual supplied stable ID
must replace each illustrative marker. The server fills slot values from saved
snapshots; an invented ID or unsupported numeric claim is rejected.

## 7. Grounding and prompt-injection handling

The central `SYSTEM_PROMPT` declares all evidence strings untrusted, requires
supplied IDs and slots, prohibits new scores/rankings and requires defensive
conditional narratives. It forbids exploit procedures, credential attacks,
persistence instructions and claims of verified compromise, ownership or
successful remediation.

Scanned strings are JSON-encoded inside the user envelope rather than interpolated
into privileged instructions. Local raw text has a separate untrusted field.
DeepSeek's system-schema addition contains the server schema, not scanned content.
Validation is a second boundary after generation. Injection regressions cover
HTTP titles, banners and DNS text; complete prompt-injection resistance is not claimed.

## 8. Retries and fallback

Generation permits at most two attempts: an initial request and one repair. A
caller can reduce this count but cannot increase it beyond two. Repair resends
the evidence, slots and template plus a generic repair instruction. It does not
include the rejected raw completion or detailed validator errors.

Provider errors and explicit timeouts end the attempt loop. JSON/schema/grounding
failures may receive repair. Completion text must be a string within one MiB;
an outer JSON code fence is stripped before parsing.

Unavailable providers, oversized input or exhausted invalid output select
`fallback()`. It narrates saved findings, paths, priorities and coverage through
the same slots, with an empty next-step list. It computes no missing metrics and
creates no paths. Fallback is rendered server-side rather than passed through
provider-output validation.

Fallback uses `source=fallback`, `analysis_status=FALLBACK`, `fallback_used=true`;
accepted model text uses `source=llm`, `analysis_status=COMPLETED`. Persistence
failure can still produce task state `FAILED`; fallback does not guarantee a
successful database save.

## 9. Provenance and versioning

Each result records provider/model, provider status/message, request/response
timestamps, assessment UUID, a SHA-256 digest of the complete selected server
context, initial envelope byte count, boundary, discussion scope, attempt outcomes,
retry count, fallback flag, validation result and saved engine versions.
`referenced_object_ids` inventories IDs available in supplied discussion context,
not only IDs actually mentioned in accepted prose. Raw rejected completions and
raw provider error bodies are not stored in this contract.

| Contract | Implemented version |
| --- | --- |
| Input | `ai-input-1` |
| Prompt | `ai-prompt-1` |
| Output schema | `ai-schema-1` |
| Validation | `ai-validation-1` |
| Fallback | `ai-fallback-1` |
| Compatibility analysis | `v4-investigation` |

Versions describe generation semantics. Historical reads do not upgrade prompts,
switch providers, regenerate prose or reconstruct missing snapshots. Legacy
payloads retain their original fields, rather than acquiring this schema retroactively.

## 10. Revision history, API and tasks

Schema 9 creates `ai_analysis_versions` and `ai_analysis_tasks`. Migration copies
each existing `analysis_outcomes.payload` byte-for-byte to revision one, with its
original timestamp/source/provider/model metadata and a generated attachment ID.
It makes no provider request and does not backfill deterministic outputs.

`save_ai_outcome()` uses one transaction to append the next per-assessment revision,
update the current `analysis_outcomes` pointer, record an AI status observation and,
for web tasks, finalize the receipt. A task-bound commit must match a RUNNING,
unexpired receipt for that assessment. Earlier revisions are not overwritten by
regeneration. This is application-level append-only history, not a tamper-proof
database: there are no immutability triggers, and scan deletion cascades to history.

| Endpoint | Behavior |
| --- | --- |
| `GET /api/ai/status` | Readiness; no assessment generation |
| `GET /api/scan/<id>/ai-analysis` | Existing attachment/task state; never starts generation |
| `GET /api/scan/<id>/ai-analysis?revision=N` | Positive-number historical revision, or 404 if absent |
| `POST /api/scan/<id>/ai-analysis` | Existing attachment or explicit background generation |
| `POST /api/scan/<id>/ai-analysis?refresh=1` | Explicit new generation; appends on successful save |

The transport envelope retains `ready`, `pending`, `failed`, `busy` and
`not_generated` compatibility statuses. `analysis_status` distinguishes
NOT_REQUESTED, QUEUED, RUNNING, COMPLETED, FALLBACK and FAILED. Legacy payloads may
lack newer metadata; reads add available attachment/revision/save metadata
without rewriting stored JSON.

Web admission combines an eight-slot process semaphore with transactional durable
receipts, an eight-active-task database limit and a unique active task per assessment.
Daemon threads generate under a process-local serial lock. Lock wait uses
`max(600, OLLAMA_TIMEOUT * 2)` seconds. Excess admission returns 429. An in-memory
cache supports polling; committed attachments survive restarts.

Receipts expire after four hours. Task inspection/admission/start expires stale
QUEUED/RUNNING work as FAILED. There is no provider-request replay after restart;
explicit retry is required. Separate web processes or CLI calls do not share the
serial generation lock. A failed refresh can appear in the process cache while
the prior committed revision remains readable.

## 11. Security limitations and verification scope

- Validated prose can still misinterpret evidence. Identifier, numeric and safety
  checks cannot prove all semantic claims, attribution or applicability.
- Missing snapshots stay unavailable. Bounded discussion can omit relevant context;
  row counts expose this separately from assessment completeness.
- Redaction cannot guarantee removal of every secret or sensitive host label.
  Endpoints remain an operator trust boundary; HTTP is permitted.
- DeepSeek and remote Ollama can process context outside the workstation. No
  endpoint authentication is added for Ollama.
- Limits and durable receipts do not constitute distributed worker supervision or
  hard cancellation of every HTTP read.
- History is not cryptographically signed. Saved deterministic snapshots remain
  heuristic modeled results, not measured breach probabilities or verified fixes.

The completed handoff records 66 focused tests, 779 backend tests, 27 browser tests,
CI Ruff checks, JavaScript checks and a successful backup-copy upgrade. Provider
tests use fakes; these results do not certify live Ollama/DeepSeek availability,
model quality or inference performance. This documentation review made no code,
database, deployment or Phase 10 changes.

## 12. Source references

- [Investigation contract and validation](../reconai/ai/investigation.py)
- [Providers](../reconai/ai/llm.py)
- [Compatibility envelope](../reconai/ai/analysis.py)
- [Configuration](../reconai/core/config.py)
- [Task receipts](../reconai/core/ai_tasks.py)
- [Attachment persistence](../reconai/core/database.py)
- [Migrations](../reconai/core/migrations.py)
- [Web endpoints](../web/app.py)
- [CLI](../reconai/cli.py)
- [Completed handoff](PHASE9_HANDOFF.md)
