# Administrator guide

## Roles and trust

One organization, no tenant boundary. Anonymous users can access sign-in/static
assets and minimal health probes. Viewers can read saved evidence/history/reports.
Analysts can additionally start/cancel approved scans, review footprint and request
AI. Admins manage users/scopes/audit. Every API enforces roles server-side; hiding
controls is not security. CLI/database access is trusted OS operator access.

Bootstrap the first administrator on the server machine before sharing access.
Use unique strong passwords; no demo administrator is created by scripts. Local
accounts need no external organization services. OIDC is optional and requires
trusted issuer/client configuration, HTTPS and explicit provisioning. See [IDENTITY.md](IDENTITY.md).
Sessions have 30-minute idle and eight-hour absolute expiry; logout/password/account
changes revoke server-side sessions. Changing signing secret invalidates browser
cookies. Without a stable secret, local restart ends sessions. Shared HTTPS requires
a stable random secret, Secure/HttpOnly/SameSite=Lax cookies and exact proxy trust.

## Important configuration

Copy `.env.example` and keep it private. Process environment overrides `.env`.
Restart after edits. `python -m web.serve --check` validates without network/DB
side effects. Values outside these bounds are refused by release startup.

| Setting | Default / supported bound |
| --- | --- |
| RECON_DB_PATH | checkout/data/reconai.db; use absolute restricted local path for deployment |
| RECON_HOST / RECON_PORT | 127.0.0.1 / 5000; literal bind IP, port 1–65535 |
| RECON_WSGI_THREADS | 4; 1–16, one supported process |
| RECON_PUBLIC_URL / RECON_TRUSTED_PROXY | empty local HTTP; shared mode requires HTTPS origin and exact one-hop proxy IP |
| RECON_SESSION_SECRET | local random per restart; HTTPS requires at least 32 random characters |
| RECON_HTTP_TIMEOUT / RECON_CONNECT_TIMEOUT | 15 s / 1.5 s; 1–300 / .1–120 |
| RECON_MAX_CONCURRENCY / RECON_SCAN_DEADLINE | 50 / 180 s; 1–200 / 1–3600 |
| RECON_DKIM_SELECTORS | empty = not assessed; at most ten valid labels |
| RECON_NVD_CACHE_TTL / RECON_KEV_CACHE_TTL | 86400 / 21600 s; 1–2592000 |
| RECON_NVD_MAX_PAGES / RECON_NVD_PAGE_SIZE | 10 / 200; 1–50 / 1–2000 |
| OLLAMA_TIMEOUT / AI_TIMEOUT / AI_MAX_TOKENS | 900 s / 240 s / 4096; 1–1200 / 1–1200 / 1–8192 |
| Report limits | fixed reports-v1 bounds, 120 pages / 30 MB; no environment override |

Boolean settings accept true/false, 1/0, yes/no, on/off; typos fail. An empty sample
setting uses the documented default where supported. Never set debug on the release
server. Nonloopback/proxy mode requires explicit secure configuration. See [deployment](DEPLOYMENT.md).

## Scope and provider administration

Approve only authorized targets, choose whether subdomains are covered and set
expiry/reference. Review decisions do not grant scope. Revocation/expiry is checked
at submission and execution. CLI uses target-scoped SCAN_AUTHORIZATION_REF; disabling
that reference prompt never permits private/metadata targets or grants real permission.

NVD key enables live queries; missing keys preserve cache/unassessed states. CISA
KEV is public. Product/CPE queries go to the provider, not raw assessment evidence.
Protect keys; refresh/revoke a leaked key outside this repository. No credential is
shipped, shown in the browser or needed to read existing results.

## Ollama acceptance — optional manual procedure

1. Start the configured Ollama service, install `llama3.1:8b` with `ollama pull`.
2. Set AI_PROVIDER=ollama, OLLAMA_HOST and OLLAMA_MODEL (or explicit AI_MODEL).
3. Restart; run `python -m reconai.cli ai status` or inspect AI status in the app.
4. Open a synthetic/authorized saved assessment; explicitly Generate explanation.
5. Confirm LLM source, provider/model/boundary/time, saved revision and exact saved
   scores/AP/RM/Path Impact/Priority. Review prose against evidence.
6. If unavailable/timeout/invalid response: confirm labeled Engine summary fallback
   and usable deterministic evidence. A ready tag list alone is not model acceptance.

Ollama defaults to loopback but may be remote; HTTP is permitted for private trusted
configuration. No Ollama authentication is added; network access/privacy is the
operator's responsibility. Endpoint URLs must exclude credentials/query/fragment.

## DeepSeek acceptance — explicit opt-in only

Use only synthetic or authorized data. Store DEEPSEEK_API_KEY privately, select
AI_PROVIDER=deepseek (or explicit deepseek/model), HTTPS endpoint/model and restart.
Confirm the cloud boundary before explicitly generating **one** explanation.
Inspect revision/provider/model/source/validation and saved values. No automated
test sends data to DeepSeek. No automatic local-to-cloud switch is allowed;
AI_FALLBACK_PROVIDER must be none. Provider failure yields deterministic fallback.

## Operations and troubleshooting

Follow [OPERATIONS.md](OPERATIONS.md) for backup/restore/upgrades, logs and health.
Restrict code/data/config/log/PDF directories. Preserve application version with
backups. CLI password recovery uses `python -m web.accounts --help`; it prompts
privately and revokes sessions, preserving role/activation. Do not edit password
hashes or audit rows by hand. See [SECURITY.md](SECURITY.md) and [limitations](KNOWN_LIMITATIONS.md).
