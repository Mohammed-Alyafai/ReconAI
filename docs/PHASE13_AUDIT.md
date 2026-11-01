# Phase 13 initial release audit — 2026-10-13

Scope: canonical Phase 13 only. Extensive uncommitted Phase 0–12 work is preserved.
Phase 0 is `REPOSITORY_AUDIT_2026-10-11.md`; no separate PHASE0_HANDOFF.md exists.

| Severity | Confirmed finding | Release action |
| --- | --- | --- |
| High | Only Flask development startup, no supported WSGI lifecycle | Single-process Waitress, explicit startup/shutdown and request bounds |
| High | Invalid numeric configuration silently defaults; malformed booleans become false, including authorization | Reject malformed values and validate deployment/scanner/provider limits |
| High | Password-mode shared deployment lacks HTTPS cookie/proxy/host configuration | Require HTTPS origin, stable secret and exact trusted proxy; loopback default |
| Medium | Dashboard lacks CSP; account pages already have one | Same-origin script policy without unsafe-eval; existing inline style compatibility |
| Medium | Logs/tracebacks do not redact configured credentials | Redact configured key/secret values in release/HTTP logging |
| Medium | README/operations contain old score/schema/phase/reporting claims | Replace with v1.0 guides and canonical model references |
| Medium | No source release boundary; checkout contains real databases/backups/QA files | Allowlist package, manifest/checksum, clean-install and archive inspection |
| Medium | Audit finds pypdf 6.10.0 advisories in test tooling | Upgrade validator to 6.19.0; repeat audit and PDF regressions |
| Low | Test tools and unused Nmap wrapper in production requirements | Move pytest/coverage to dev; remove unused python-nmap; retain other pins |
| Low | Application/package/user-agent versions disagree; CLI has no version | Single `reconai/version.py` source; CLI/footer/report generation metadata |
| Low | Whole-source CI Ruff profile finds four unused symbols | Remove unused bindings/imports without changing behavior |

## Reviewed boundaries

Every endpoint has explicit public/read/analyst/admin classification and role-matrix
tests. Session-bound CSRF protects mutations. Reports/history remain assessment
reads; identity last-seen/audit rows are separate operational writes. Login
throttling, password policy, rotation/revocation and scope expiry are retained.

Public-IP validation, literal-IP pinning, disabled scanner redirects and finite
host/port/provider/AI/report limits remain. No active capability is added. Phase
6–8 outputs, AI revisions and history/report semantics stay frozen. Migrations
1–9 are not edited. Backup/upgrade testing acts on copies.

Output escaping remains in Jinja/frontend/PDF. CSP supplements escaping. No live
cloud request, third-party scan, organization OIDC or public HTTPS deployment is
qualified. [Known limitations](KNOWN_LIMITATIONS.md) remain explicit. Secret review
covers release candidates and reachable tracked Git content using configured
credential values/private-key patterns; it cannot prove absence of every unknown
credential or sensitive statement. Sensitive databases are outside the allowlist.
