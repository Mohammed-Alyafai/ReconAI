# Authoritative v1.0 known limitations

This document consolidates limitations; detailed phase-model documents explain
their evidence contracts. A passed release test is not certification.

- **Visibility:** external observations only, bounded discovery and configured
  public targets. No proof of ownership, exhaustive Internet inventory, internal
  topology, lateral movement, authentication validity or successful exploitation.
- **Scanners:** TCP-connect and selected HTTP/TLS/DNS checks; no UDP/full protocol
  enumeration/STARTTLS or exploit/credential testing. DNS wildcard controls and
  CT sources are bounded. Collector/provider errors preserve uncertainty.
- **Intelligence:** curated product identities and narrow version comparison.
  Backports, prerequisites, missing versions, provider outages/stale cache and
  pagination can prevent applicability. KEV describes a CVE in the wild, not this
  target. No detection-accuracy or exploitability certification.
- **Risk:** transparent heuristic policy, not breach probability, vendor rating
  replication or calibrated peer benchmark. Unknown coverage is not a numeric
  risk penalty/reward; incomplete assessments stay Unrated even with high scores.
- **Paths:** selected supported external opportunity templates, default 25 routes
  and four typed edges. Partial/truncated graphs are not exhaustive reachability.
  Missing historical paths are never regenerated.
- **Remediation:** independent modeled finding removal, not deployed/verified
  changes or joint remediation optimization. O(F²) rescoring; saturation/rounding
  can yield zero modeled improvement. Benefits must not be added together.
- **AI:** structured grounding cannot prove all prose semantics. Always review
  evidence. Remote Ollama/DeepSeek move context outside the host; redaction is not
  a guarantee against every secret. No cloud failover. In-flight daemon work is
  not durable inference: stale receipts expire after four hours and need explicit retry.
- **History:** absent legacy policy/evidence/versions cannot be recovered. Resolution
  needs affirmative reassessment. Versions/policies/coverage limit comparability.
  Baseline selection uses a paginated window; before/after evidence is not paginated.
  Inventory review timestamps retain existing second-level ambiguity.
- **Visualization:** large complete scenes can stutter, particularly with software
  WebGL. Use filters, selected paths, 2D and lists. No GPU/device/accessibility
  matrix qualification. Graph positions are presentation, never evidence.
- **Storage:** SQLite local disk, one organization/single supported web process,
  no tenant isolation, HA, distributed quota or automated retention. Inventory
  APIs and some full snapshot reads grow with retained data. Protect backups.
- **Reports:** bounded section/text selection, maximum 120 pages/30 MB, synchronous
  memory/CPU use. Explicit omitted counts. Limited Unicode/RTL fonts; unsupported
  glyph markers. No tagged-PDF, PDF/A, signature, encryption or legal classification
  certification. Older AI/history IDs may need API/CLI selection.
- **Operations:** readiness verifies database/schema, not provider/model health,
  worker capacity, evidence accuracy or disk retention. Logs/metrics are local;
  no managed alerting/scheduler. Public HTTPS, OS ACLs, service supervision,
  organization OIDC, live provider keys and host backup destinations require
  operator acceptance. No enterprise load/capacity/SLA certification.
- **Integrity:** append-only AI history is an application contract; an OS/database
  administrator can modify data. Saved snapshots/digests are not signed evidence.
  CLI/local scripts rely on trusted OS access, not web roles.

Future changes to frozen score/path/Path Impact/history/report semantics require
an explicit future version and approval. No automatic post-v1.0 feature work.
