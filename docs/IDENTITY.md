# Identity and governance

Phase 2 supports one organization's shared assessment history. It is not a
multi-tenant service: every signed-in viewer can read this workspace's assessments.

## Start without an organization identity provider

1. Run `.venv\Scripts\python.exe -m web.app` from the repository root.
2. Open `http://127.0.0.1:5000/` on the server machine. The app redirects to
   **Create your administrator** if there are no accounts.
3. Choose a username and a unique password of at least 12 characters. First-run
   provisioning is restricted to loopback, requires a session-bound form token,
   and creates only one initial account under a database transaction.
4. Open **Administration**. Create local accounts and assign roles. Deliver
   initial credentials through your own secure channel. Users can change their
   passwords under **Account**; changing a password ends their sessions.
5. Approve each target, choose exact host or host plus subdomains, record written
   permission, and set an expiry within 366 days. No targets are auto-approved,
   including historical assessments or Scanme. Existing evidence is retained.

This setup trusts the server machine's local users. Provision the first account
before any future network deployment. The current launcher stays on loopback.
Do not expose this development server on a shared network.

## Role matrix

| Operation | Viewer | Analyst | Administrator |
|---|---|---|---|
| Read assessments, evidence, graphs, saved AI responses, queue and approvals | Yes | Yes | Yes |
| Start scans and cancel jobs | No | Yes | Yes |
| Generate or refresh model responses | No | Yes | Yes |
| Change own local password and sign out | Yes | Yes | Yes |
| Create/change/disable accounts, approve/revoke scopes, read audit journal | No | No | Yes |

Server authorization uses an explicit endpoint registry. Unclassified routes
fail closed. Every browser mutation requires a token belonging to the current
session. AI generation uses **POST** `/api/scan/<id>/ai-analysis`; GET reads only
existing output. Update API clients to authenticate and send `X-CSRF-Token`
from `/api/auth/me` on mutations. There are no API keys or machine accounts yet.

## Sessions and credentials

- Passwords use Werkzeug scrypt hashes; plain passwords are never stored.
- Browser cookies are signed, HttpOnly and SameSite=Lax. The app stores only an
  opaque random session identifier in the signed cookie. Database session
  identifiers are SHA-256 hashes. OIDC access/ID tokens are not persisted.
- Sessions expire after 30 minutes without an authenticated request and after
  eight hours in total. Dashboard polling counts as activity. Role/activation
  changes are checked against the database and revoke that user's sessions.
- Local mode generates a new cookie-signing secret at every HTTP startup unless
  `RECON_SESSION_SECRET` is configured. Use at least 32 random characters from a
  secret manager for stable sessions; never commit it. Rotating it invalidates
  all cookies. HTTP loopback cookies are not Secure; OIDC requires HTTPS and sets
  Secure cookies. Shared local-account HTTPS deployment is Phase 6 work.
- Failed sign-ins are limited by account and peer address with a 15-minute
  cooldown after 10 account failures or 50 peer failures. Limits persist across
  restarts. A blocked account can still be denied its login by repeated attempts;
  organization MFA and deployment-level abuse controls belong to later hosting
  decisions. No password recovery email or MFA service is configured.

## Target approvals and execution

Approvals belong to the workspace. Matching uses normalized exact hosts or
domain-label boundaries; `notexample.com` and `example.com.attacker.test` do not
match `example.com`. IP approvals must be exact; private/metadata targets remain
prohibited by the existing scanner controls. A free-text permission reference
does not bypass administrator approval. The reference submitted with the scan
must still name the target as required by the existing authorization gate.

All targets in a batch must be approved before any job is reserved. Each queue
insert and its actor/target audit event commit in one transaction. Before a job
starts, the worker rechecks the submitting user's active analyst/admin role and
the target approval. Discovery results are filtered before resolution. DNS
brute-force guesses and host workers check approval before work; host workers
recheck after waiting for a concurrency slot. Email checks also recheck approval.
Revocation does not undo network operations already in flight. Durable worker
ownership and persistent cancellation remain Phase 3 work.

The CLI is an operator tool with filesystem/database privileges, not a web user
session. Its existing written-permission and public-target controls remain; web
account approvals do not restrict a machine administrator's CLI. Restrict shell
and database access in any shared deployment.

## Optional OIDC setup

No organizational provider is required for local accounts. When an operator has
an OIDC registration, configure:

```dotenv
RECON_AUTH_MODE=oidc
RECON_SESSION_SECRET=<at least 32 random characters from your secret manager>
RECON_PUBLIC_URL=https://reconai.example.com
RECON_OIDC_ISSUER=https://your-provider.example.com/your-organization
RECON_OIDC_CLIENT_ID=<registered client id>
RECON_OIDC_CLIENT_SECRET=<registered secret>
RECON_OIDC_ADMIN_SUBJECT=<exact subject of initial administrator>
```

Register the exact callback `https://reconai.example.com/auth/oidc/callback`.
Use an organization-specific issuer, not a generic multi-organization endpoint.
The integration uses Authlib authorization code flow with S256 PKCE, state and
nonce validation. Only RS256/ES256 signatures are enabled. Signature, issuer,
audience, expiry and nonce are validated; metadata issuer and endpoint HTTPS
are checked. The initial admin subject can provision only an empty users table.
Further subjects must be explicitly provisioned by an administrator. Provider
role/email claims cannot grant local permissions. Remove the bootstrap subject
after provisioning. Sign-out revokes the ReconAI session; it does not sign the
user out of their provider or other applications.

Switching an existing password workspace to OIDC needs an operator migration of
the initial administrator identity; an existing local user cannot gain OIDC
access based on matching email. Keep a verified backup and test provider access
before changing modes. An actual organizational OIDC acceptance run remains
unverified because no organization provider is available here. Automated tests
use real RSA-signed tokens with controlled provider transport.

Protocol reference: [Authlib Flask OIDC client](https://docs.authlib.org/en/latest/oauth2/client/web/flask.html).

## Audit journal and recovery boundary

The journal records account changes, login results, approvals, denied access,
authorized mutation intent, completion status and queued scan actor/target.
Request IDs connect HTTP records to journal events. Intents are persisted before
mutations; account/scope changes and their domain events commit together.
Completion journaling failure is logged; it cannot undo a successful operation,
whose prior intent remains recorded. The admin API reads at most 100 events per
page with `before=<event id>`. SQL triggers prohibit normal UPDATE/DELETE, and
there are no HTTP edit/delete routes. The journal is not cryptographically
tamper-evident: a database owner can drop triggers or modify a backup. External
log retention and immutable storage are future deployment work.

Backups now contain credential hashes, session records, accounts, approvals and
audit history in addition to evidence. Protect them accordingly. Restoring a
backup can also restore sessions and older account permissions; rotate the
signing secret and invalidate session rows during a controlled recovery. Lost
administrator credentials can be reset by an authorized server operator:

```powershell
.venv\Scripts\python.exe -m web.accounts reset-password your-username
```

The command prompts without echoing the new password, revokes that account's
sessions and journals the recovery. It preserves role/activation state and does
not create accounts. There is no HTTP recovery bypass or default password.
