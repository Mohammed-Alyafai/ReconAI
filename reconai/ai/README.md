# ReconAI AI Layer

Two layers, and the separation between them is the point.

```
Layer A  reconai/ai/graph.py      DECIDES which attack paths exist
         deterministic, monotone graph search, no LLM, no network

Layer B  reconai/ai/analysis.py   DESCRIBES those paths
         LLM writes narrative + remediation, under enforced grounding

         reconai/ai/llm.py        provider abstraction (Ollama / DeepSeek)
```

An examiner asking *"is the path-finding the LLM, or graph search?"* gets a
precise answer: graph search. Layer A enumerates paths by monotone forward
search (Ammann et al. 2002) over facts the scanners produced, and every edge
carries the finding that justifies it. Layer B cannot invent a path — and
cannot invent a host, CVE or technique either.

## Switching between local and hosted

One value:

```
AI_PROVIDER=ollama      # local, no API key
AI_PROVIDER=deepseek    # hosted
```

`AI_MODEL` is optional and provider-aware:

| AI_MODEL | Effect |
|---|---|
| *(blank)* | provider's default — `qwen3:8b` / `deepseek-chat` |
| `qwen3:14b` | that model on whichever provider is selected |
| `ollama/qwen3:14b` | pins the provider as well as the model |

Check what is actually usable:

```bash
python -m reconai.cli ai status
python -m reconai.cli ai analyse <scan_id>
python -m reconai.cli ai analyse <scan_id> --json
```

## Grounding enforcement

After each generation the **whole response** is scanned for three identifier
classes that must already exist in the Layer A facts:

1. **Hostnames** — must appear in the scan's asset list (or be a subdomain of one)
2. **CVE IDs** — must appear in the NVD results
3. **MITRE technique IDs** — must be in the graph, or in a constrained allowlist

A response containing a fabricated identifier is **rejected**, retried once, and
then the deterministic fallback runs. Checking the entire response rather than
individual fields matters: a fabricated host in a narrative sentence is exactly
as damaging as one in a structured field.

Every attempt is recorded with its verdict, so `acceptance_rate` and
`rejected_responses` are measurable numbers in the `--json` output.

## The fallback is a feature, not an error handler

`deterministic_analysis()` produces a complete analysis with no model involved —
executive summary, path narratives, technique mappings, and a prioritised
remediation plan that names which path each fix severs. It is less fluent than
the LLM version and entirely factual.

This is what makes the demo survivable: no model installed, no API key, no
network, or a model mid-hallucination all degrade to a working report rather
than an exception. A clean target skips the model entirely rather than paying
for inference on nothing.

## Structured output

Ollama receives the JSON schema through its `format` parameter, which
*constrains* generation rather than asking nicely — small local models are much
less reliable at unconstrained JSON. DeepSeek does not support schema
constraints, so it gets the schema in the prompt, `response_format:
json_object`, and the same local validation.

## Verified behaviour

`tests/test_ai_analysis.py` (22 tests) asserts the guarantees rather than
assuming them:

- a provider that invents a host, a CVE and a technique is **rejected and
  retried**, and none of it reaches the output
- a grounded response inside a ```json fence is accepted
- an unavailable provider is never called at all
- a provider error does not retry (it will not fix itself)
- no provider configured still yields a full analysis
- the fallback mentions only real hosts, and prioritises KEV first

## Not yet done

Layer B currently narrates and prioritises. It does not yet:

- rank fixes by *how many attack paths each one eliminates* (the
  counterfactual prioritisation the research plan identifies as the strongest
  differentiator) — the fallback already computes `breaks_path`, so the data is
  there
- emit a refutation for each path ("this chain assumes X; evidence that would
  falsify it is Y")
- reach either provider for real — Ollama is not installed on this machine and
  no DeepSeek key is set, so both paths are exercised via fakes in tests and via
  the fallback live
