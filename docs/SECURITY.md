# ReconAI security model

ReconAI performs authorized defensive external assessment. It does not execute
exploits, test credentials, install persistence or prove compromise. Operators
must hold permission and stay within approved scope. No certification is claimed.

## Trust boundaries

1. **Browser → web:** authenticated session, default-deny role classification,
   session-bound CSRF and same-origin mutation checks. Public health/sign-in/static
   endpoints reveal minimal information. Assessment/report/history APIs require login.
2. **Web → local storage/worker:** captured policy and expiring approved scopes,
   transactional claims/lease ownership, fenced publication and bounded admission.
3. **Collector → external target:** public-address checks, literal-IP pinning,
   bounded ports/hosts/timeouts and disabled HTTP redirects. Responses are untrusted.
4. **Intelligence → provider:** product/CPE/version queries, cache/freshness and
   typed failures. Keys are configuration, never query evidence.
5. **AI → provider:** explicit local/remote/cloud endpoint selection. Saved facts
   are authoritative; generated prose is not. Cloud context is minimized, not
   guaranteed anonymous. No automatic cloud fallback.
6. **Operator → filesystem:** code/config/database/backups/logs/PDFs require
   restricted OS access. CLI is a trusted operator interface, not web authorization.

## Authentication/session/authorization

Local scrypt password hashes, login throttling, first-admin loopback setup,
server-side sessions and optional configured OIDC. Session identifiers rotate on
login, expire after idle/absolute bounds and are revoked on logout/password/account
changes. Cookies are HttpOnly/SameSite=Lax; Secure in supported HTTPS deployment.
Stable random signing secret required for shared mode. OIDC requires trusted
HTTPS issuer, client credentials, nonce/state/PKCE and approved identities.

Viewer reads; analyst mutations; admin account/scope/audit management. Every route
is classified server-side. Target approvals/expiry are rechecked during execution.
Attribution or an analyst confirmation never grants scan scope or legal permission.

## CSRF, XSS and error behavior

All authenticated mutations require a session-bound token; setup/login also use
form CSRF. Cross-origin Origin/Fetch Metadata are rejected. GET report/history/AI
reads do not trigger provider generation or rewrite assessment snapshots.

Jinja/frontend/PDF escape evidence and AI text; code-owned icons are fixed markup.
Dashboard CSP restricts scripts to same origin without unsafe-eval; inline styles
remain for existing layout/renderer compatibility. No untrusted PDF resources or
JavaScript actions. Host allowlists, no-frame/no-sniff headers, HTTPS HSTS and
no-store assessment responses supplement escaping/authorization.

Unexpected client errors are sanitized; stack detail stays in restricted operator
logs. Logs do not intentionally record request bodies, cookies, Authorization
headers or query strings. Release and HTTP formatters redact configured NVD,
DeepSeek, session and OIDC secrets plus bearer-shaped text. Unknown secrets and
arbitrary sensitive external evidence cannot be exhaustively identified.

## Configuration and secrets

Environment/private `.env`, never frontend, source release, Git or screenshots.
`.env.example` has blank key/secret placeholders. Malformed configuration and
unbounded/out-of-range current deployment settings fail. Release mode rejects
debug; loopback default avoids accidental network exposure. HTTPS deployment
requires a stable secret, explicit origin and exact one-hop proxy IP. Never trust
wildcard forwarding headers or expose backend HTTP directly to clients.

## Data, backup and reports

SQLite local-disk evidence is sensitive. Protect its directory including WAL/SHM;
use verified online backups and restore into new paths first. No encryption at rest
or tamper-proof snapshot/signature is provided. Audit triggers prevent normal
application updates/deletes; OS/database administrators remain trusted.

AI history is application-level append-only. A model cannot override deterministic
values, but grounded prose can still be wrong. Reports pin saved context, sanitize
filenames, escape values and disclose bounds. PDF classification is a handling
label; downloads have no encryption/signature/access revocation after download.

## Verification and reporting a problem

Role/CSRF/XSS/input/SSRF/provider/frozen-snapshot/report/backup/migration tests and
dependency/static audits are recorded in the Phase 13 handoff. Offline acceptance
does not certify live providers, organization OIDC, HTTPS issuance, host ACLs,
large-scene GPUs or enterprise scale. See [known limitations](KNOWN_LIMITATIONS.md).

Report issues privately to the project owner with version, request/job/assessment
ID, time and minimal reproduction. Do not include secrets or sensitive evidence
in a public issue. Preserve source data/logs privately; do not delete evidence or
silently regenerate historical snapshots as remediation.
