# New scan verification — 2026-10-10

## Fault found

The original `scanme.nmap.org` job finished with zero assets because the engine
only scanned hosts returned by certificate discovery. A target with no indexed
certificate records was never actively checked. The run still produced email
findings and was labeled completed, making the missing host hard to notice.

Raw open ports were also omitted from persistence unless they produced a risk
finding. Ordinary SSH and HTTP exposure could therefore disappear after saving.

## Changes

- Always include the explicit target, retain it under the host limit, and handle
  literal IP targets without DNS lookups.
- Add a single-host profile: ports 22, 80, 443; TLS where available; passive
  email checks; no certificate expansion, brute-force discovery, web path
  probes or CVE enrichment.
- Preserve ports, TLS, email results and diagnostic notes in SQLite. Existing
  scans without raw observations are explicitly identified in the Services UI.
- Show persistent start errors, failed job details, partial-run notes, recent
  scan activity, and Open results buttons. Keep findings separate from services.

## Actual verification

The New scan modal submitted a real, unmocked request to the local application
using Nmap's published scanning permission at http://scanme.nmap.org/.
The final run was job 3, assessment 12, completed at
2026-10-10T17:54:43+00:00 with one host and no pipeline errors.

The saved result contains open SSH/22 and HTTP/80 observations, resolved IPv4
and IPv6 addresses, and three email-configuration findings. The browser opened
Services and confirmed that port 80 was displayed. These findings do not prove
exploitation. The limited profile does not certify every port or check.

At this checkpoint, 287 Python regressions and 11 isolated Chromium workflows
passed, along with Python static checks and JavaScript syntax checks. Live
scanning is kept out of CI; automated tests use controlled external dependencies.
