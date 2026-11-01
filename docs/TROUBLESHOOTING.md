# Troubleshooting

Start with application version, startup log, `/health/live`, `/health/ready`,
assessment/job ID and response `X-Request-ID`. Never paste keys/cookies/raw sensitive
findings. Restart after configuration edits. Consult [operations](OPERATIONS.md).

| Symptom | Action |
| --- | --- |
| 127.0.0.1 refused connection | Start `python -m web.serve` from the project; keep it running. Read startup error/port setting. Do not open the HTML template as a file. |
| Configuration error | Run `python -m web.serve --check`; correct the named setting/bounds. Typos are intentionally rejected. Check environment overrides to `.env`. |
| Database unavailable/locked | Confirm RECON_DB_PATH and local-directory ACL/free space; stop duplicate processes. Preserve DB/WAL/SHM; do not delete a locked file. |
| Migration/startup failure | Stop workers, take/preserve backup, inspect sanitized operator error. Restore/repair a copy and rerun init. Never manually mark schema versions applied. |
| Unknown newer schema | Use matching/newer application code or verified matching backup; no downgrade by deleting migration rows. |
| Backup fails | Use existing writable protected directory and a new filename; check source, space, filesystem publication permissions and 120-second deadline. Test on a copy; no overwrite. |
| Login lost after restart | Configure stable random session secret for shared deployment; local per-restart secret intentionally invalidates cookies. |
| CSRF/form expired | Reload and sign in again. Check cookie Secure mode/origin and exact HTTPS proxy settings. Do not disable CSRF. |
| First administrator setup unavailable | Provision on the server machine before proxy exposure; existing users disable setup. Use trusted local password recovery if needed. |
| Target rejected | Enter domain/IP without URL/path; verify current scope and matching permission reference. Private/metadata targets are intentionally blocked. |
| Job interrupted | Confirm old worker stopped and review partial evidence. Running work is not automatically rescanned; explicit authorized resubmission only. |
| DNS/CT failure | Review retained timeout/error/coverage; source outage is not absence. Retry only if appropriate and still authorized. |
| Nmap unavailable | Current engine does not use Nmap; no installation is required. Confirm you are running this release, not old scripts. |
| NVD unavailable/skipped | Check optional key, query state, network/rate/cache freshness. Missing key can use fresh cache; failures remain uncertain. Do not relabel unknown CVEs as clean. |
| Ollama unreachable | Start service, check configured host/port/firewall, `ollama list`, then `python -m reconai.cli ai status`. Remote host is a privacy boundary. |
| Model missing | Pull the exact configured name (`ollama pull llama3.1:8b`), restart app after config change; inspect status. |
| AI timeout/fallback | Use retained Engine summary; check hardware/model/input/deadline. Fallback is not LLM success. Explicit retry appends a revision; never silently switch cloud provider. |
| DeepSeek key/auth problem | Confirm explicit provider, private key and HTTPS endpoint; rotate invalid/leaked credentials privately. Do not put key in URL or logs. |
| AI pending after crash | In-flight inference is not replayed. Four-hour receipts expire on inspection/admission; then explicitly retry. Earlier saved revision remains available. |
| WebGL blank/slow graph | Use 2D or lists, reduce filters/focus saved path, reset Fit/Home, check browser GPU support. Large software-rendered scenes can stutter. |
| Different UI after update | Restart the intended checkout and reload server URL. Shell assets are versioned; direct file URLs and another older server are incorrect. |
| History shows unavailable/no delta | Inspect retained coverage/model versions; absence and NOT_REASSESSED are not resolution. Select a valid earlier same-target baseline. |
| Report fails | Choose valid type/explicit revision/baseline; inspect coverage and bounds. Very large reports can exceed 120 pages/30 MB. Try Executive or consult source evidence; do not rescore history. |
| CLI report DB error | Initialize/migrate through normal startup after backup; point CLI to same RECON_DB_PATH. Read export never initializes by itself. |
| HTTPS login/origin failure | Verify public origin, Secure cookies, Host allowlist and exact one-hop forwarding. Backend direct HTTP is not the shared URL. |

For persistent issues, reproduce on isolated synthetic data with matching code,
preserve logs privately and report the exact failing step. A retry is not a fix
for missing evidence or deployment misconfiguration.

## Local Ollama is installed but AI analysis is slow or falls back

Check the AI Analysis connection card first. It shows current configured-provider
health separately from the source of the saved attachment. An old engine summary
remains an engine summary even after Ollama becomes available. Use explicit
Generate/Regenerate only when you want a new explanatory revision.

For the installed Llama model, configuration should identify the exact model tag:

```dotenv
AI_PROVIDER=ollama
AI_MODEL=
OLLAMA_HOST=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.1:8b
OLLAMA_JSON_MODE=true
OLLAMA_CONTEXT_LENGTH=16384
```

Restart ReconAI after changing configuration. `OLLAMA_CONTEXT_LENGTH` controls
`options.num_ctx` per request and must be 4096–32768. The default 16384 leaves room
for the demo evidence envelope and structured answer; it is not a guarantee that
all inventories fit. Reducing it can truncate evidence; increasing it uses more
RAM/VRAM. Keep structured output and grounding validation enabled.

`ollama ps` reports the loaded model and CPU/GPU allocation. CPU-only Llama 8B can
take many minutes, especially when physical RAM is nearly exhausted. Avoid queuing
several assessments repeatedly. The application serializes its model generations;
other Ollama clients may also compete for the same resources. ReconAI shows a
queued/running message without inventing a progress percentage.

Expand Generation & validation details for recorded rejection reasons, and
Provider, model & response provenance for the recorded source and revision. A
connected provider proves reachability/model availability, not that a particular
analysis has finished or passed validation. Fallback summaries remain explicitly
labeled and never replace deterministic findings, scores, AP IDs, or RM IDs.
