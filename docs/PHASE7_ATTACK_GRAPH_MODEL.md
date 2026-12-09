# Phase 7 — Evidence graph and external opportunity paths

## Scope and versions

Graph rules: `graph-1`. Path semantics: `paths-1`. MITRE rules: `mitre-rules-1`.
Implementation: `reconai/core/attack_graph.py`; compatibility projection:
`reconai/ai/graph.py`. All construction is local and deterministic. There is no
network request, exploitation, payload, credential test or LLM decision.

The graph describes retained relationships. Selected paths describe supported
external opportunities through those relationships. DNS, target membership and
shared addresses do not grant access and are never traversed as attacker pivots.
No credential reuse, internal escalation, lateral movement or compromise is
inferred. These rules replace earlier speculative same-host credential chains.

## Nodes

| Type | Meaning and stable semantic key |
| --- | --- |
| TARGET | Canonical configured root; Phase 3 target identity |
| DOMAIN / SUBDOMAIN | Canonical inventory name; Phase 3 global asset identity |
| IP_ADDRESS | Observed IP; Phase 3 global IP identity |
| PORT | Asset identity + observed IP + protocol + port |
| SERVICE | Same endpoint, separate service node; unknown identity stays unidentified |
| TECHNOLOGY | Endpoint + normalized name + observed version |
| VULNERABILITY | Endpoint + CVE ID; uncertainty retained as context |
| SECURITY_FINDING | Existing stable finding ID; includes native misconfigurations |
| MITRE_TECHNIQUE | Deterministically supported technique ID |

Nodes carry `node_id`, type, label, assessment UID, evidence references,
confidence grade/value and asset/service linkage where applicable. Finding nodes
carry Phase 6 independent finding risk. No decorative compromise/impact nodes
are created. A separate MISCONFIGURATION type would duplicate existing finding
identities, so native configuration weaknesses use SECURITY_FINDING.

Phase 3 UUIDs remain unchanged. Creating a path never updates attribution, analyst
review, ownership or scan permission. When saving, the engine captures the current
persistent membership confidence. Pure fixture construction derives a conservative
current-observation attribution. Attribution evidence identifies which basis was
used; association is not independently verified ownership.

## Relationships and evidence

| Edge | Deterministic supporting rule |
| --- | --- |
| RELATED_TO | Assessment association, non-open observation or uncertain CVE context |
| SUBDOMAIN_OF | Canonical name is beneath the configured root |
| RESOLVES_TO | Retained A/AAAA query outcome EXISTS and actual DNS answer |
| HOSTS | Endpoint observation explicitly names the host |
| EXPOSES | Retained open endpoint without an observation error |
| RUNS | Service observation at that protocol/port |
| USES | Endpoint-scoped technology fingerprint |
| HAS_FINDING | Retained finding explicitly linked to asset, service, fingerprint or CVE |
| AFFECTED_BY | Fresh, applicable HIGH/MEDIUM Phase 5 intelligence |
| MAPS_TO_TECHNIQUE | Supported deterministic mapping rule, never a supplied finding tag |

Every edge retains ID, source, target, relationship, reason, rule version,
confidence and supporting evidence references. Evidence rows retain the source
model payload, including observation identifiers, timestamps and provider/query
details. Their content-addressed EV IDs include the assessment identity. No array
index is an evidence, graph or path identity.

Legacy reported IP lists do not establish DNS success. A named endpoint can
still have direct public scan evidence when DNS collection was unavailable.
Phase 4 service observations take precedence over legacy ports for a matching
hostname/protocol/port, including UNKNOWN or closed outcomes. Legacy open port
rows need their own retained public IP; IPs are not borrowed from asset lists.
Global technologies with no hostname cannot attach to arbitrary services.
Nested service technologies can inherit their explicit parent endpoint scope.
Findings with retained IP evidence cannot be joined to a different IP.

## Entry and route rules

A service entry requires all of:

- Actual retained `state=open`, without error and with positive confidence.
- A public global IP, excluding multicast, loopback, private and documentation
  ranges. Missing IP is insufficient. TCP only in this release.
- Explicit asset/hostname and protocol/port linkage.

A clean public service is an entry **without** a selected attack path. Failed,
filtered, closed and unknown observations do not become entries. EXPOSES describes
an observed open socket; public-entry eligibility is a separate stricter rule.

Selected routes start at the observed public SERVICE node. Inventory/DNS/port
context remains in the full graph and in the entry's evidence; it does not inflate
attack progression depth. Supported route templates are:

1. SERVICE → SECURITY_FINDING: risky/management/legacy exposed service from the
   existing central risky-port rules. Authentication is unverified.
2. SERVICE → SECURITY_FINDING: explicitly observed failed TLS configuration
   with expiry or weak protocol. Interception or control bypass is not asserted.
3. SERVICE → TECHNOLOGY → SECURITY_FINDING: endpoint-scoped exposed dotenv/git
   fingerprint, retained detection evidence and confidence at least 70. Potential
   sensitive material disclosure; contents, secrets and usable credentials remain
   unverified. Legacy host-level findings may link through their explicitly scoped
   technology; their Phase 6 finding identity/score is unchanged.
4. SERVICE → TECHNOLOGY → VULNERABILITY → SECURITY_FINDING: matching observed
   product/version and fresh Phase 5 APPLICABLE HIGH/MEDIUM intelligence, with
   AV:N/PR:N/UI:N. Supplied assessment/asset/service/IP identifiers must agree.
   Conditional exploitation opportunity; required configuration and impact still
   require validation. Published vectors alone cannot prove applicability.

Every route ends in a supported weakness and an explicit conditional objective.
Potential, unknown, not-applicable, stale and unversioned CVEs are excluded from
attack routes. They can remain RELATED_TO graph context. Local/adjacent vectors,
required privileges, interaction and missing vectors do not qualify as unaided
external CVE routes. KEV cannot override any prerequisite. Email findings remain
asset context, without invented TCP exposure or a new email attack simulation.

## Confidence

Confidence is a deterministic heuristic, **not probability**. Numeric component
values are capped by their weakest retained observation/relationship:

- Phase 3 CONFIRMED=100, LIKELY=80, POSSIBLE=40, UNKNOWN=0.
- Actual service, technology and finding confidence are retained, not invented.
- Applicable fresh CVE HIGH=90, MEDIUM=65; uncertain context=0 for applicability.
- Final route confidence is the minimum of attribution, service, finding,
  applicability and all route node/edge confidence values.

Grades: HIGH ≥80, MEDIUM ≥50, LOW >0, UNKNOWN=0. Duplicate supporting
observations are merged conservatively. No credential or successful-compromise
confidence is produced. UNKNOWN attribution can coexist with an observed public
endpoint, but is visible as UNKNOWN path confidence.

## Bounded path risk

```text
P = round(clamp(maximum associated Phase 6 finding risk, 0, 100)
          × (0.5 + 0.5 × path confidence / 100), 4)
```

Current templates have one terminal finding; the maximum definition preserves a
clear contract without adding a quantity/length bonus. Phase 6 finding risk already
contains exposure, native severity/CVSS, supported exploitability, fresh KEV,
applicability, confidence, provider freshness and configured asset importance.
Those inputs are not added a second time as separate path bonuses. The extra
modifier conservatively reflects uncertainty in the connecting route.

Risk is finite, deterministic and bounded 0–100. It is an engineering policy,
not breach likelihood. `risk_components` stores the underlying finding risk,
modifier, formula and scoring engine version. No centrality, Path Impact or
remediation ranking is introduced.

## IDs, deduplication and selection

N IDs are SHA-256 prefixes (24 hex characters) over node type and semantic key.
E IDs include graph version, ordered endpoints and relationship. AP IDs include
path version, ordered N/E identities and opportunity semantics. They exclude
collection order, timestamps and provider/query array positions. Same semantic
routes remain stable across read order and merge repeated provider evidence.
Cryptographic prefix collisions are theoretically possible; no statistical
uniqueness guarantee is claimed.

Candidates are finite supported templates, not unrestricted graph walks. Every
deduplicated candidate is considered before selection. Eligible candidates sort
by descending risk, descending confidence, then stable AP ID. The default depth
limit is four **typed route edges**, and the default selected-path limit is 25.
This retains Phase 1's guarantee: a high-risk late candidate cannot be hidden by
insertion or traversal order. Complete candidate snapshots are retained so bounds
can be inspected without a newer semantic graph rebuild.

Metadata: paths returned, candidates considered, selected depth/path limits,
depth-limited count, truncation, graph completeness/partial state, excluded uncertain
vulnerability count and explicit retained-evidence/template scope. Truncation
counts all candidates omitted by either bound. Graph completeness reflects existing
assessment/scoring coverage; it never means every possible Internet attack path
has been discovered. No wall-clock freshness recalculation alters saved routes.

## MITRE mapping

`applicable-public-network-cve` / `mitre-rules-1` maps a qualified fresh applicable
network CVE opportunity to T1190, Exploit Public-Facing Application. Each mapping
retains technique ID/name, reason, rule ID/version, official source URL, finding
ID and related typed edge ID. It represents a possible opportunity, not observed
ATT&CK execution.

Source: [MITRE T1190](https://attack.mitre.org/techniques/T1190/), consulted
2026-10-12. MITRE describes exploitation of weaknesses in Internet-facing systems;
ReconAI's stricter applicability/exposure prerequisites are its own inference rule.
Generic open ports, TLS expiry, missing email policy and exposed files do not
automatically receive this technique. Exposed material does not establish actual
credentials and therefore receives no authoritative T1552.001 mapping. Existing
finding tags/AI vocabulary are separate from the authoritative snapshot mappings.

## Persistence and API

Migration 7 adds nullable `scans.graph_provenance`. No historical backfill, score
rewrite or attribution/review migration. Saving an assessment captures graph,
evidence, all candidates, selected paths, confidence/risk/MITRE/components,
completeness, PathContext and versions inside the existing fenced transaction.
Graph failure rolls back the assessment; duplicate commits restore the existing
snapshot instead of replacing its version.

Loaded history uses the saved selected routes. Omitted candidates cannot be
promoted by current defaults or a larger display limit, and current depth
semantics do not reinterpret saved selections. Historical absence returns `available=false`,
empty graph/paths and explicit absence metadata, without calling the current
builder. Old executable engines are not archived; saved semantic outputs are.

`GET /api/scan/<id>/graph` exposes:

```json
{
  "available": true,
  "assessment_uid": "…",
  "engine_version": "paths-1",
  "graph_version": "graph-1",
  "mitre_version": "mitre-rules-1",
  "graph": {"nodes": [], "edges": []},
  "paths": [],
  "completeness": {},
  "evidence": [],
  "path_context": {}
}
```

**CROSS-PHASE DEPENDENCY FIX:** top-level `nodes`/`links` retain the host-based
canvas projection, including successful-DNS shared-IP context. Existing path
`nodes` and browser `steps` retain that projection; authoritative `node_ids`,
`edge_ids` and browser `ordered_steps` preserve the typed route. Compatibility
positions in existing AI narratives are not persistent AP identities. The
deterministic Python path dictionary has typed `steps` and separate `legacy_steps`.
No dashboard, AI investigation, history or report redesign is included.

Existing counterfactual removal filters saved candidate routes for the removed
finding rather than rebuilding historical paths. Its preexisting ranking logic
is retained solely for compatibility; this is not Phase 8 implementation.

## Examples

1. A successful api.example.test DNS A answer links to its IP. Public TCP/443
   links to HTTPS and an endpoint-scoped nginx version. A fresh applicable
   unaided network CVE supports one service→technology→CVE→finding route. With
   Phase 6 finding risk 80 and route confidence 80: path risk 72. A matching
   qualified CVE may receive the documented T1190 opportunity mapping.
2. Public TCP/6379 with a central risky-service finding supports a conditional
   access-control review route, with no generic MITRE technique or proof of
   unauthenticated Redis access.
3. UNKNOWN TCP/443, a stale candidate CVE or a hostname-only dotenv marker with
   no endpoint evidence creates no attack route. A retained uncertain CVE can
   remain graph context, and the coverage gap stays visible.

## Future Phase 8 contract and limitations

Validated `PathContext`: selected path_count, high_risk_path_count (risk ≥70),
critical_path_count (risk ≥90), max_path_risk, and finding_to_path_map containing
stable AP IDs. Counts/maps describe selected paths under the accompanying bounds,
not every theoretical route. Count ordering, finite risk bounds and stable-ID
reference shape are validated. Phase 6 `path_context_used=false` and production
scores remain unchanged, even when this context is supplied.

Supported templates are deliberately external and conservative. No internal
topology, valid credentials, dependency trust, code execution, authenticated
access or successful impact is collected. Service identity and backport/provider
limitations remain from Phases 4/5. Missing legacy evidence excludes some paths
that an analyst might later validate. No IPv6 notation-equivalence policy beyond
the canonical inventory IP identity is added for raw endpoint observations.
Candidate construction/retention scales with observed findings/relationships;
selection sorts all candidates. Representative production load qualification,
storage retention and richer provenance query UI remain future work. Legacy lab
storylines about credential reuse are not Phase 7 ground truth; current evidence
negative controls and typed-engine tests define this phase's acceptance.

Product inspiration is the public EASM concept of assets, relationships and
external exposure chains, consistent with the earlier SecurityScorecard notes.
No proprietary attack-path algorithm, statistical model, global dataset, breach
probability or vendor scoring method is copied.
