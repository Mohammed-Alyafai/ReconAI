# Installation — ReconAI v1.0.1

## Requirements

- Python 3.12 (the qualified interpreter series), Windows or Linux local disk.
- A modern browser with WebGL for 3D; 2D and evidence lists are alternatives.
- Internet access for installation and optional live discovery/intelligence.
- Node 24 only for rebuilding graph assets; shipped assets run without a CDN.
- Ollama/model and NVD/DeepSeek keys are optional. Nmap is not used or required.

Windows/Python 3.12 is locally qualified. Linux is covered by the configured CI
matrix; do not claim that an unexecuted hosted CI run has passed.

## Install

Extract the source archive into a private application directory, then:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pip check
Copy-Item .env.example .env
.venv\Scripts\python.exe -m reconai.cli --version
```

Linux equivalents: `python3.12 -m venv .venv`, `.venv/bin/python -m pip install
-r requirements.txt`, `cp .env.example .env`. Set environment variables with
`export NAME=value`; other Python module commands are the same.

The environment overrides `.env`; changing `.env` requires process restart.
Edit values before starting. Keep `.env` private; never put keys in shell arguments,
screenshots, chat, Git or report output. See [admin settings](ADMIN_GUIDE.md).

## Initialize and start

Back up an existing database before initializing/upgrading it. Default new database:
`data/reconai.db` under the application directory. Shared deployment should use a
protected absolute `RECON_DB_PATH` outside the release directory.

```powershell
.venv\Scripts\python.exe -m web.serve --check
.venv\Scripts\python.exe -m web.serve --init-only
.venv\Scripts\python.exe -m web.serve
```

`--check` performs no database open/migration or model request. `--init-only`
applies migrations without serving or starting workers. Normal startup also
initializes before starting the worker. Invalid configuration or failed migration
prevents startup. `--version` prints the authoritative application version.

Open [localhost](http://127.0.0.1:5000/), not an HTML file. Before exposing the
service, create the first administrator from the server machine with a unique
password (at least 12 characters). No preset account/password is shipped.
Administration creates team users and expiring authorized scopes. Local passwords
work without organization SSO. OIDC is optional; see [IDENTITY.md](IDENTITY.md).

## Verify

```powershell
Invoke-RestMethod http://127.0.0.1:5000/health/live
Invoke-RestMethod http://127.0.0.1:5000/health/ready
```

Readiness must say `ready`. Anonymous assessment API requests must be denied;
sign in and inspect the empty workspace or your saved history. Ctrl+C stops the
foreground release server. Restart using the same configuration/database.

Use [DEMO_GUIDE.md](DEMO_GUIDE.md) for a reproducible offline synthetic demo.
For shared access, follow the HTTPS pattern in [DEPLOYMENT.md](DEPLOYMENT.md).
No service, firewall, reverse proxy or OS account is installed automatically.

## Optional AI

Install Ollama separately; `ollama pull llama3.1:8b`. Configure `OLLAMA_HOST`,
`OLLAMA_MODEL` and `AI_PROVIDER=ollama`, then run `python -m reconai.cli ai status`.
Readiness is advisory; perform the manual acceptance in the admin guide before
claiming a model works. Reports and saved evidence work without it.

## Rebuild/test tools

Install `requirements-dev.txt`, then Playwright Chromium into the cache described
in README. `npm ci --ignore-scripts`, `npm run build`, `npm run check` rebuild and
validate the locked graph bundle. `pip-audit -r requirements.txt`, `pip-audit
--local` and `npm audit --audit-level=high` query public package metadata.
