# Phase 2 verification — 2026-10-10

> Historical identity/governance milestone under the older phase sequence. Current phase definitions and status are in [RECONAI_ROADMAP.md](RECONAI_ROADMAP.md); the canonical Phase 2 platform handoff is [PHASE2_HANDOFF.md](PHASE2_HANDOFF.md).

## Implemented

- Default local sign-in, first administrator setup on loopback, optional OIDC.
- Viewer/analyst/admin endpoint policy with unclassified endpoints denied.
- Server sessions, idle/absolute expiry, CSRF and durable sign-in throttling.
- Account activation/role changes, own-password change and operator recovery;
  these revoke affected sessions and preserve the last active administrator.
- Administrator-approved exact-host/domain scopes with references and expiry.
- Atomic scan job/actor audit writes and approval rechecking in queued workers,
  discovery filtering, DNS brute force, host execution and email checks.
- Append-only audit records with paginated admin access and visible event facts.
- Separate read-only AI GET and analyst/admin-only, CSRF-protected generation POST.
- Dedicated setup, sign-in, account and administration screens.
- Browser transport handles CSRF and expired sessions. New scan waits for its
  handler to be ready. Delayed assessment loading preserves the chosen section.

## Automated results

| Check | Result |
|---|---|
| `python -m pytest tests --ignore=tests/browser -q` | 352 passed |
| Backend coverage (`--cov=reconai --cov=web`, threshold 70%) | 79.25% |
| `python -m pytest tests/browser -q` | 15 passed |
| CI Ruff profile (`--isolated --select E4,E7,E9,F`) | Passed |
| `npm run check` (all four JavaScript modules) | Passed |
| `python -m pip_audit -r requirements.txt` | No known vulnerabilities found |

Existing component suites isolate identity at the dependency boundary. The new
access suites exercise the real guard and enumerate every registered endpoint's
role policy. Four Chromium journeys exercise real login/setup, administration,
viewer restrictions, approved scan submission and navigation during delayed
assessment loading. All browser persistence is isolated; engine execution uses a
controlled fixture and does not send scans to public hosts.

OIDC tests use real RSA signatures and Authlib state/PKCE/token validation with
controlled provider transport. Wrong signature, issuer, audience, nonce, expiry,
state, unapproved subjects and replay are rejected; provider role claims cannot
promote locally provisioned users. These tests do not certify an actual identity
provider registration or organizational MFA policy.

Two repeat-run browser failures exposed genuine startup/navigation races. Fixes
were verified by the passing full browser run, including a test that deliberately
holds an assessment response while the user chooses the LLM section.
An existing cancellation fixture was also made independent of host completion
order: only its planted API host reports technologies, so the explicitly scanned
root cannot add an unrelated cached CVE to that test's expected result.

## Live local checks

- `/health/ready`: HTTP 200 after additive schema upgrade.
- Anonymous `/api/scans`: HTTP 401.
- `/`: redirects to the first-run setup/login screen.
- No default account or password was created by the agent.
- Existing assessment 12 (`scanme.nmap.org`) still has open ports 22 and 80.
- No new public scan was initiated for Phase 2 verification.
- Verified snapshot: `.tmp/reconai-phase2-20261010.sqlite3`. This is local recovery
  material; off-device backup and a deployment restore drill remain Phase 6 work.

See [identity setup](IDENTITY.md) for operational instructions and limitations,
and [the enterprise roadmap](ENTERPRISE_ROADMAP.md) for subsequent phases.
