# Supported v1.0 deployment

## Qualified shape

One ReconAI process on a private Windows/Python 3.12 host, Waitress, a local-disk
SQLite database and browser clients. Four HTTP threads by default (1–16 allowed),
100 connections, 60-second idle channel timeout, 64 KiB request bodies and 16 KiB
headers. Embedded worker: two scans, bounded queue/leases. AI admission is
process-local. Do not run multiple web instances or add workers as a scaling shortcut.
Linux is a documented/CI target, not a locally certified host in this handoff.

```powershell
.venv\Scripts\python.exe -m web.serve --check
.venv\Scripts\python.exe -m web.serve
```

Defaults: `RECON_HOST=127.0.0.1`, `RECON_PORT=5000`, `RECON_WSGI_THREADS=4`.
No debugger/reloader; debug requests in environment fail release configuration.
The Flask development command is for explicit development only. Normal serving
must use `web.serve`; plain `waitress-serve web.app:app` omits required lifecycle.

## One HTTPS pattern: same-host Caddy

Provision a controlled DNS hostname and a certificate appropriate to your network.
Install/configure Caddy using your organization's approved process. The example
`deploy/Caddyfile.example` uses a reserved placeholder and cannot obtain a real
public certificate as supplied. Caddy's certificate/account material is private.

1. Bootstrap the administrator over loopback before shared access.
2. Generate a stable random session secret of at least 32 characters, and store
   it privately in environment/`.env`. Do not reuse the test/demo secrets.
3. Set `RECON_PUBLIC_URL=https://your-controlled-hostname` (origin only),
   `RECON_TRUSTED_PROXY=127.0.0.1`; keep `RECON_HOST=127.0.0.1`.
4. Replace the example hostname; proxy to `127.0.0.1:5000`.
5. Restrict inbound traffic to HTTPS; do not expose the backend port. Restrict
   local users too: a process on the trusted proxy host can impersonate it.
6. Start ReconAI, then the proxy. Verify sign-in, Secure/HttpOnly/SameSite cookies,
   origin/CSRF protection, Host rejection and a report download through HTTPS.

Waitress trusts only the configured peer IP and one proxy hop for forwarded
for/proto/host/port headers. Other forwarded headers are cleared. No unconditional
ProxyFix is installed. The proxy must replace client-supplied forwarding headers;
do not trust a wildcard or an uncontrolled intermediate proxy. Direct app binding
is not TLS termination. Intentional nonloopback binding requires the same HTTPS
origin/secret/proxy settings plus firewall controls and is not the preferred pattern.

HTTPS mode enables Secure cookies and HSTS on secure responses. Returning to
local HTTP requires restoring loopback configuration and clearing the browser's
Secure session cookie/re-authenticating. Never silently weaken a shared deployment.

## Files and permissions

Use an unprivileged dedicated operator/service account. It needs read access to
code/assets, write/create/delete in the database directory (SQLite WAL/SHM), and
write access only to selected backup/log/report directories. Other users must not
read `.env`, database, backups, logs or generated evidence PDFs. Keep storage on
local disk, not a web-served directory, temp directory or shared network drive.
Choose restrictive ACLs on Windows/permissions on Linux using host policy.
OS ACLs/service supervision/TLS issuance were not installed or certified here.

Supervise one foreground command using the host's approved service manager if
unattended operation is needed. Preserve working directory and environment. Allow
normal shutdown; forced kills can fail active scans and leave stale AI receipts.
Back up and test restore on this host before relying on deployment.

## Acceptance and rollback

Use [DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md). Test readiness, login/roles,
explicit authorized test scope, saved outputs, history and both PDF audiences.
Use live AI only after explicit selection/approval. Restore the pre-upgrade backup
with matching binaries for rollback; no database downgrade is supported.

Primary references: [Waitress settings](https://docs.pylonsproject.org/projects/waitress/en/latest/arguments.html),
[Flask production deployment](https://flask.palletsprojects.com/en/stable/deploying/),
[Flask proxy trust warning](https://flask.palletsprojects.com/en/stable/deploying/proxy_fix/).
This is a controlled single-organization deployment, not HA or enterprise capacity certification.
