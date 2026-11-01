# AI analyst experience review

Date: 2026-10-15. Scope: explanation, saved-evidence input, strict narration
validation, and investigation presentation. No new scanner, CVE provider, risk
model, attack-path algorithm, remediation engine, database migration or release
package is introduced.

## Role

AI Analysis is the assessment's reading layer. An analyst should understand the
exposure, vulnerability, retained path, saved priority, modeled improvement and
uncertainty here before opening an evidence view. Evidence views remain the
verification layer. Llama supplies non-authoritative prose; scanners and saved
Phase 6/7/8 snapshots remain the source of every security fact and metric.

Previously, the provider received a limited projection and a complete generic
fallback template. A model could copy that template, pass validation and add very
little explanation. The input now has a fuller, bounded saved-evidence projection.
The provider receives saved evidence and a bounded interpretation task, without a ready-written report.

## Actual architecture

- `reconai/ai/analyst_context.py` joins saved model observations and snapshots by
  stable identities, projects useful fields, and applies the byte budget.
- `reconai/ai/investigation.py` owns the report schema, canonical slots, compact
  transport handles, grounding validation, bounded repair and labeled fallback.
- `reconai/ai/analysis.py` retains the existing API/CLI/PDF compatibility projection.
- `web/static/js/analyst-report.js` renders one report with nine sections and
  saved-object drill-down. Existing older attachments retain their original
  presentation and receive an earlier-format notice.
- Existing Ollama/DeepSeek abstraction and AI attachment persistence are reused.

AI contracts are versioned independently: input/prompt/schema/validation/fallback
are revision 2, and analysis is `v5-analyst`. Application version remains 1.0.1.
Risk, pipeline, AP and RM engine versions are unchanged. Saved old revisions are
not rewritten, silently regenerated or relabeled.

## Input evidence

| Category | Included saved fields |
| --- | --- |
| Assessment | Target, start/finish date, status, saved scan-policy profile |
| Posture | Security Score, Overall Risk, rating, confidence, factor scores, top contributors, Asset Risk |
| Footprint | Saved graph identities, hostname/IP observations, DNS outcomes, attribution/review state when actually retained in that snapshot |
| Exposure | Stable observation ID, host, IP, protocol/port, observed state, service/version, confidence, exposure class, relevant HTTP/TLS states |
| Legacy exposure | Retained port observations when normalized service observations are absent; no service identity is invented |
| Web/TLS/email | HTTP/check states; TLS certificate/trust/problem states; SPF/DMARC/MX/DKIM observations and query/check states; absent email data remains NOT_SAVED |
| Vulnerabilities | CVE and endpoint identity, product/version, applicability, match confidence, CVSS, KEV state, provider outcome/freshness and explanation |
| Findings | Saved finding ID/title/category/severity/confidence, affected asset/port, evidence excerpt, saved Finding Risk, related CVE, saved AP/RM memberships |
| Paths | Saved AP ID/order, entry, ordered retained node labels, findings, risk/confidence, MITRE mappings, objective/prerequisites, graph completeness |
| Remediation | Saved RM ID/order/rank/action, Finding Risk, Path Impact, Priority Score, affected/broken/weakened APs, before/after values, confidence/completeness |
| Coverage | Saved assessment/scoring/graph/remediation completeness and specific missing/error reasons |

An association is included only when saved IDs or an unambiguous saved CVE/host/
endpoint match support it. Reading a snapshot does not build a fresh graph,
re-evaluate applicability, re-score a finding or simulate a fix.

Persistent inventory review state is not fetched as if it existed in an older
assessment. Missing snapshot review metadata is disclosed. History is explicitly
NOT_SELECTED because the current AI request contains no explicit saved comparison.
The AI does not fetch a new baseline or fabricate NEW/RESOLVED claims. Supporting
explicit comparison attachment is a future integration, not an implemented claim.

## Prioritization and context management

Discussion selection uses the saved Phase 6 contributor order for findings and
the existing saved order for AP/RM lists. Other observations associated with those
finding hosts/CVEs are presented first; source indices keep their value slots
stable. This discussion selection does not change saved priorities or ranks.

Caps: up to eight findings, paths and remediations; twenty assets, services,
technologies, vulnerabilities and legacy ports; fifteen asset observations, TLS
observations and Asset Risk rows. Large arrays are trimmed deterministically from
their tails. Scope records include saved/provided/omitted counts and the reason.
Lower-priority context is removed before the minimum risk/path/fix story. This is
a bounded reading projection, not proof that omitted evidence was reassessed.

The configurable `OLLAMA_CONTEXT_LENGTH=16384` is preserved. The prompt byte
budget reserves half the configured context plus system/repair headroom, using
three UTF-8 bytes per estimated token, with the existing 96 KiB ceiling. This is
an estimate, not a tokenizer or a guarantee for every language/model. If the
minimum useful context cannot fit, no provider request is made; provenance
records INPUT_LIMIT and a labeled deterministic explanation remains available.
The full protected snapshot projection is retained independently of discussion
truncation.

Free text and evidence excerpts are bounded and redacted. Finding descriptions
are capped at 500 characters, selected evidence summaries at 600, ordinary scalar
provider text at 500, and local observation excerpts at 300/500. Raw response
bodies, cookies, full headers, credentials and certificate blobs are not added.

The initial generic synthetic prompt was 14,380 bytes. The first expanded
candidate was 20,633 bytes with all synthetic evidence categories included.
Ollama reported 7,532 prompt tokens in a 16,384 context, with no truncation.
Compact slot handles reduced the next candidate to 19,097 bytes while preserving
the same canonical saved values. A further transport projection removed repeated
scalar slot values, duplicated confidence/completeness, engine bookkeeping and
opaque path node/edge IDs. Canonical slot handles remain server-side for exact fact assembly and legacy
validation. The model does not receive a slot catalog or repeated numeric formula;
it supplies qualitative interpretation without numbers or value placeholders.
Selected evidence categories, actions, relationships, ordered route labels and
exact protected values remain available. The canonical full context, including
path identities and effects, remains unchanged for validation and the report.
This reduced the later synthetic request to 13,734 bytes / 5,085 prompt tokens,
without omitting a synthetic evidence row. Exact final measurements and live results are
recorded in the verification section.

The interpretation transport removes the repeated required-clause block and
priority formula. Server-authored questions explicitly guide all nine sections.
They distinguish unknown check states from configuration failures, provider
associations from verified exploitability, and remediation effects from attacker
impact. They appear after the saved evidence in the request; evidence remains
untrusted data. Precise final measurements are recorded with the live run.

The local output setting was 2,000 tokens. It is now 4,096 (the application default)
to leave room for the complete structured report. This is an output ceiling, not
a target length; the prompt asks for concise paragraphs. CPU-only inference is
still slow. A response cut off at its output limit is rejected, never accepted as
a complete investigation.

On this CPU-only machine, the expanded live run exceeded the default 900-second
provider deadline. Local `.env` now sets `OLLAMA_TIMEOUT=1200`, within the existing
validated maximum. The configured context remains 16,384 and the application
default timeout is unchanged. Generation stays bounded and asynchronous; this
local tuning is not a claim of interactive inference performance.

## Output and presentation

The report is a continuous reading surface with optional contents navigation:

1. Executive Assessment
2. Attack Surface Findings
3. Primary Security Risks
4. Attack Path Analysis
5. Attacker Perspective
6. Remediation Priorities
7. Expected Modeled Impact
8. Coverage and Uncertainty
9. Analyst Conclusion

The saved rating and coverage confidence are visible in the executive section.
Narrative is accompanied by compact copied evidence where useful: endpoint and
asset tables, CVE applicability/CVSS/KEV facts, saved entry/MITRE mappings and
modeled before/after values. This makes exact facts readable without forcing the
model to reproduce every record as prose. Provider/model/revision/validation and
raw completeness stay expandable. Fallback reports are labeled engine-generated;
model reports are labeled AI-assisted. Original collection limitations are
separate from the later AI generation event.

## Exact-value and reference validation

The interpretation provider cannot supply security metrics. It supplies qualitative
prose; the server assembles exact saved fact anchors using its own allowlisted slots.
Legacy slot-narration compatibility still resolves short handles such as
`{{r0.priority_rank}}` to canonical `remediation.<saved-RM-ID>.priority_rank`.
These are not new identities. Every canonical numeric, label/slot, reference,
order, uncertainty and safety check still runs after assembly or resolution.

The wire schema is an explicit `analyst-interpretation-1` wrapper containing
bounded narrative sections and selected finding/AP/RM IDs. Prose paragraphs are
40–700 characters, enforced by the server; selected arrays have exact counts and
allowed ID enums. A compact empty JSON shape makes the required response keys
visible to the model without supplying a canned answer. Character-length
constraints are omitted from the generation grammar after the local model padded
paragraphs to the boundary; independent server length validation is unchanged.
Literal numbers and value placeholders are forbidden in this interpretation
contract. Exact facts come from the server. Known saved identifiers remain
allowed. Repeated sentences/sections and explanations consisting solely of copied
finding titles, path objectives or remediation actions are rejected. The model does not generate new mapping or
next-step entries: saved mappings/actions are displayed independently.

An internal allowlist retains IDs and hostnames from the complete saved
assessment even when discussion is bounded. It is not transmitted to a provider.
Selected narrative entries still must cover only the supplied ordered lists;
known omitted references do not become fabricated IDs, and invented IDs fail.

The server supplies exact saved fact anchors and retains every model paragraph
without editing or replacing its claims. It then runs the canonical full-report
validator over the assembled report. Literal numeric claims, unknown IDs/slots,
wrong metric slots (including CVSS/CVE confusion), unsafe statements, incorrect
selected ordering and unsupported references still fail. Source facts cannot be
changed by model prose. Human-readable saved limitations and exact completeness
are appended from the snapshot independently of what the model remembers.

Legacy slot-narration responses still follow their original strict validation
path; the new wrapper does not silently repair or accept a malformed legacy
response. Provenance records the wire contract and assembly mode. Both model
interpretation and server-provided facts are disclosed, rather than attributing
engine calculations to Llama.

Exploratory long prose-pattern grammars were removed after real responses repeated
phrases and misbound facts. The final generation schema constrains structure and
array size, while the server owns prose-size bounds, fact assembly and independent
grounding validation.
The model is responsible for meaningful interpretation, not copying score clauses.

At most two attempts are permitted. Repair receives an allowlisted rule name
where available; provider error bodies and secret-bearing details are withheld.
Response-size limits, structured generation, secret redaction and prompt-injection
handling remain in force. The model's input is explicitly untrusted evidence,
not instructions. These guards do not constitute a proof of semantic correctness;
specific prose still needs review against its references.

Ollama schema use follows its [structured-output documentation](https://docs.ollama.com/capabilities/structured-outputs).
The configured context/memory tradeoff is described in the [context documentation](https://docs.ollama.com/context-length).

## Local/cloud boundary

Only explicitly configured Ollama is used for the live synthetic test. DeepSeek
still requires explicit selection. The cloud projection recursively removes IP
fields, DNS/raw observation text, descriptions and evidence excerpts introduced
by the expanded input. It keeps the original minimized boundary; no cloud
failover or new provider is added. Redacted cloud discussion is not described as
an unrestricted complete local input.

Field minimization and secret redaction are not a general data-loss-prevention
system: saved hostnames and selected security facts are still cloud input when
DeepSeek is explicitly selected. Operators must review that boundary before use.

## Drill-down and compatibility

Finding, asset, service, CVE, AP and RM actions use existing saved IDs and existing
navigation/drawer/map handlers. A label is plain text when a saved identity is not
available. No synthetic relationship is created to make a link work.

Existing APIs and saved attachment rows remain usable. Old v4 revisions keep
their original content and presentation. New report fields live in the existing
JSON attachment; no database migration is needed. Existing PDF/CLI projections
remain compatible; this pass does not redesign PDF export to reproduce the new
page's entire nine-section layout.

## Live Llama test and acceptance review

Implementation checks pass; live narrative acceptance remains open. Earlier real
Llama candidates failed because of repeated paragraphs, copied evidence instead
of interpretation, literal numeric claims, or provider timeouts. Manual review also
identified unsupported implications about configuration, outdated software and
access to other systems. Those candidates were rejected; none was saved as a
valid LLM attachment. The seventh candidate ended in fallback after 1,945.31
seconds: repeated interpretation sections, then a provider failure on repair.

The eighth candidate removes character-count generation constraints and supplies
an empty response shape. Its actual request was 10,941 UTF-8 bytes; Ollama reported
3,918 prompt tokens within the preserved 16,384 context. It completed both attempts
in 603.24 seconds. Repetition and length improved, but both attempts supplied
literal numeric facts and failed the contract. Manual review of the second attempt
also found that it confused upgrading software with an attacker's conditional
objective and with the retained attack path. Neither attempt is acceptable.
Raw attempts and validation results are retained under
`test-artifacts/ai-analyst/candidate8/`.

The resulting **fallback**, not the rejected Llama prose, was appended as synthetic
assessment 2's revision 4 on the local demo database. Revision 3 remains available.
The source server on port 5000 was restarted with that same isolated demo database.
Its final visible report is explicitly labeled engine-generated. It must not be
described as a successful local-model narrative. Passing JSON shape alone is not
acceptance. **The requested live Llama acceptance criterion remains unmet.**

### Blind report-only review

A separate automated reviewer read only the rendered report text, without code,
other assessment views or project context. This is not a human attestation. It
identified confusing-looking source/coverage metadata; the page now explains
synthetic SUCCESS/LIVE labels, separates collection completeness from individual
match confidence, shows saved finding/applicability context, and limits modeled
effects to retained findings and paths. The reviewer then reread the report alone.

| Question | Answer available in the report |
| --- | --- |
| Main problem | Retained CVE/software association on an open HTTPS endpoint; exploitation unverified |
| Affected service | api.demo.example.test, 8.8.8.8:443, HTTPS, nginx 1.24 |
| Vulnerability | CVE-2026-1111; saved applicability APPLICABLE, CVSS 9.8; technical mechanism not supplied by this synthetic evidence |
| Why it matters | Potential external exploitation opportunity; specific technical/business consequences are unverified and cannot be invented |
| Modeled route | HTTPS → nginx 1.24 → CVE-2026-1111 → retained finding, AP-18bfb9b4daaff89b90166b96 |
| First action | RM-7e68331c615148055b7040fa: validate applicability/vendor guidance and upgrade to an unaffected release |
| Priority rationale | Saved Priority 1 addresses the high-risk retained finding and is modeled to break its retained path; no alternative ranking is generated |
| Modeled improvement | Risk 90 → 0, Security Score 10 → 100; one retained path broken, none weakened; deployment/reassessment still required |
| Uncertainty | Applicability/deployment/access controls/exploitability and actual remediation success; incomplete collection and no selected history |

The reviewer judged the refreshed report understandable within those evidence
limits. Vulnerability mechanics and specific consequences were only partially
answerable because they are not available in the saved synthetic evidence.
Dense paragraphs, repeated limitations and long exact identifiers remain
readability limitations. This fallback readability result does not satisfy the
separate real-Llama narrative requirement.
Saved score precision and stable IDs are intentionally retained rather than
rounded or renamed to improve appearance.

## Limitations

- Slow CPU-only Llama inference and finite output/context budgets remain real.
- Input text excerpts and bounded discussion are disclosed, not exhaustive review.
- No hidden reassessment, inventory-review refresh or history comparison occurs.
- A saved applicable match does not prove deployment conditions or exploitation.
- Modeled score improvement requires deployment, reassessment and new saved evidence.
- Machine validation cannot prove every natural-language implication is correct.
- This is not a new security phase or a packaged replacement for frozen 1.0.1.

## Verification

| Check | Observed result |
| --- | --- |
| Full backend after final request adjustment | 982 passed, 65.11 seconds |
| Affected AI suites | 79 passed, 4.71 seconds |
| Final full browser suite after UI clarifications | 89 passed, 236.58 seconds |
| JavaScript syntax | All nine configured modules passed |
| Repository Ruff gate | Passed (`--isolated --select E4,E7,E9,F`) |
| Tracked whitespace diff | `git diff --check` passed |
| Browser visual proof | Nine sections, five saved-object drawers, 1440px desktop and 390px mobile, no unhandled JS errors or horizontal overflow |
| Real Llama narrative acceptance | Failed; both final candidate attempts rejected |

The browser suite uses an explicitly unavailable fixture provider. The separate
initial visual proof uses the isolated `ai-analyst-preview.sqlite3` database on port 5002
and is clearly labeled **Engine-generated investigation · fallback**. These
results establish report behavior, not successful Llama generation. The same proof
passed on the restarted demo server on port 5000. Its screenshots and report-only
text are in `test-artifacts/ai-analyst/final-preview/`.

An intermediate browser run had nine failures while an active UI edit introduced
a malformed quote in the synthetic-data notice. The quote was corrected; the
visual proof and the complete 89-test browser suite were rerun against unchanged
final UI files and passed. The final results above supersede that failed run.

The synthetic assessment's saved completeness, scoring provenance, graph
provenance, remediation provenance, risk/security scores and scan policy match
the original snapshot. Its older AI revision 3 is retained unchanged. The frozen
1.0.1 ZIP still matches its original SHA-256. The real database file's binary hash
differs from the baseline captured on October 14; byte-for-byte preservation of
that separate file cannot be attested from this check. It was not restored or
overwritten to conceal that discrepancy. Observed hashes and the exact protected
synthetic fields are recorded in `test-artifacts/ai-analyst/authority-proof.json`.

## Phase 18 follow-up — 2026-10-19

The historical results above remain unchanged. Phase 18 adds a twenty-case synthetic offline evaluation and corrects legacy fallback uncertainty wording, versioned as `ai-fallback-3`. Input, prompt, schema and validation remain revision 2. A new local Llama smoke request ended in provider failure after 420.151 seconds, returning labeled fallback; live narrative acceptance remains unmet. See [the current evaluation card](<C:/Users/mooda/Desktop/CLP/RECONAI HANDOFF/Codex auto/Phase 18 - AI Evaluation Card and Remaining Qualification.md>) for source identity, hardware, tests and remaining qualification.
