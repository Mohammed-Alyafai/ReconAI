# Evaluation Lab

This is the answer to *"how do you know your findings are accurate?"* — the
question an examiner will ask, and the one the project previously had no
answer to.

The lab defines **planted ground truth**: scenarios containing deliberately
planted weaknesses, plus correctly-configured components that must *not* be
flagged. The analyzer is run against them and scored on recall, precision, and
false positives.

## Running it

```bash
.venv/Scripts/python.exe -m lab.evaluate          # human-readable
.venv/Scripts/python.exe -m lab.evaluate --json   # machine-readable
```

## Current result

```
planted weaknesses   13/13 detected
macro recall         100.0%  PASS (target 95%)
macro precision      100.0%  PASS (target 95%)
false positives      0
```

## The three scenarios

| Scenario | Purpose |
|---|---|
| `retail-legacy` | 5 hosts, a forgotten legacy box leaking secrets. 9 planted weaknesses, 4-hop chain. The demo beat. |
| `well-run` | **False-positive control.** Correctly configured throughout — any finding here is an analyzer defect. |
| `cloud-native` | Kubernetes control plane exposed; two hostnames on one IP. Tests shared-host reasoning and remote-exploitability grading. |

## Why the negative control matters

Precision is measured, not assumed. `well-run` contains only healthy components:
enforced DMARC with `rua`, a wildcard SAN that validly covers its hosts, no
version detected, only 80/443 open. If the analyzer raises anything there, the
score drops.

This is the control that would have caught the two worst defects from review
round 1 — the login-redirect false positive and the prose-scraped version — both
of which produced a CRITICAL "exposed .env" against healthy hosts.

## Proving the harness can fail

A green evaluation is meaningless unless a broken analyzer turns it red. Three
tests in `tests/test_evaluation_lab.py` deliberately break the analyzer and
assert the evaluation notices:

- suppressing all technology findings must register as a **miss**
- injecting a bogus CRITICAL must register as a **false positive**
- over-grading a real finding must register as a **severity mismatch**

Verified manually: injecting the round-1 bug drops macro precision from 100% to
**60%** and flags the healthy hosts.

## How detection is matched

By **marker substring**, not exact-title equality. An auditor confirms a finding
by its substance, and marker matching survives cosmetic title rewording that an
exact-match harness would break on.

A planted item is matched on the correct host when ground truth names one, so
two hosts exposing the same port are not conflated.

## Severity as ground truth

Each planted weakness declares its expected severity, so a correctly-*detected*
but wrongly-*graded* finding is reported separately from a clean miss. The local
privile-escalation CVE in `retail-legacy` is the sharpest case: it is genuinely
present, so silence would be wrong, but it is not internet-reachable, so CRITICAL
would also be wrong. INFO is the only correct answer.

`Clean.expected_severity` covers the mirror case — an item that genuinely should
appear, but only downgraded. Without it the harness reported that correct
behaviour as a false positive, which is the failure mode that would discredit
the evaluation itself.

## Extending it

Add a factory to `SCENARIOS` in `lab/scenarios.py` returning a `Scenario`.
Declare every planted weakness. If you add a weakness to a scenario and forget
to declare it, the evaluator reports your *correct* finding as a false positive —
which is the intended behaviour, and a useful reminder that ground truth must be
complete.

## What this does not yet measure

Path *finding* accuracy. The lab feeds the analyzer pre-built `ScanResult`
objects, so it scores the analysis layer, not the scanners that produce the data.
Measuring those needs a live lab host (Docker or a VM) with known-vulnerable
services — the natural next step, and the part that makes recall a claim about
the scanners rather than about the rules.