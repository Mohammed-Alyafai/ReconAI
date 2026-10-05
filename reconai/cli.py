"""ReconAI command-line interface.

    python -m reconai.cli scan example.com
    python -m reconai.cli history example.com
    python -m reconai.cli diff 1 2
    python -m reconai.cli show 1
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys

from reconai.core import database
from reconai.core.config import CONFIG
from reconai.core.orchestrator import run_scan

# ANSI colours, disabled when not a TTY.
_TTY = sys.stdout.isatty()
def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text

_SEVERITY_COLOUR = {
    "critical": "1;97;41", "high": "1;31", "medium": "1;33",
    "low": "36", "info": "90",
}

# Stored severities are strings; rebuilding a Finding needs the enum.
from reconai.core.models import Severity as _Severity

_SEVERITY_ORDER = {s.value: s for s in _Severity}


def _print_finding(f: dict, index: int | None = None) -> None:
    colour = _SEVERITY_COLOUR.get(f["severity"], "0")
    prefix = f"{index}. " if index is not None else ""
    kev = _c(" [KEV]", "1;97;41") if f.get("is_kev") else ""
    cve = f" CVSS {f['cvss_score']}" if f.get("cvss_score") else ""
    mitre = f" ({f['mitre_technique']})" if f.get("mitre_technique") else ""
    print(f"{prefix}{_c(f['severity'].upper(), colour)}{kev}{cve} {f['title']}{_c(mitre, '90')}")
    if f.get("hostname"):
        print(f"    host: {f['hostname']}")
    if f.get("description"):
        text = f["description"]
        print(f"    {text[:200]}{'...' if len(text) > 200 else ''}")
    if f.get("remediation"):
        print(f"    {_c('fix:', '32')} {f['remediation'][:180]}")


async def _cmd_scan(args: argparse.Namespace) -> int:
    stages = {"discover": "Discovering", "scan": "Scanning", "cve": "Matching CVEs",
              "email": "Checking email security", "analyse": "Analysing"}

    def on_progress(stage: str, detail: str) -> None:
        label = stages.get(stage, stage)
        print(f"  {_c('->', '36')} {_c(label, '1')} {detail}", file=sys.stderr)

    print(f"{_c('ReconAI', '1;36')} scanning {args.domain}")
    if CONFIG.authorization_ref:
        print(f"  authorisation: {CONFIG.authorization_ref}")
    print()

    try:
        result = await run_scan(
            args.domain,
            use_bruteforce=not args.no_bruteforce,
            enrich_cves=not args.no_cves,
            limit_hosts=args.limit,
            on_progress=on_progress,
        )
    except RuntimeError as exc:
        print(_c(f"Refused: {exc}", "1;31"), file=sys.stderr)
        return 2

    database.init_db()
    result.scan_id = database.save_scan(result, CONFIG.authorization_ref)
    risk = database.compute_risk_score(result)

    print()
    print(_c(f"Scan #{result.scan_id} complete in {result.duration_seconds}s", "1;32"))
    print(f"  hosts       {len(result.assets)}")
    print(f"  open ports  {len(result.ports)}")
    print(f"  findings    {len(result.findings)}")
    print(f"  risk score  {_c(str(risk), '1;33')}/100")

    summary = result.risk_summary
    populated = [f"{name}={count}" for name, count in summary.items() if count]
    # Parenthesised: `+` binds tighter than `or`, so without this the "none"
    # branch is unreachable dead code.
    print("  severity    " + ("  ".join(populated) if populated else "none"))

    if result.errors:
        print()
        print(_c("Notes during scan:", "1;33"))
        for error in result.errors:
            print(f"  - {error}")

    if result.findings:
        print()
        print(_c("Findings", "1"))
        for index, finding in enumerate(result.findings[:25], start=1):
            print()
            _print_finding(finding.model_dump(), index)
        if len(result.findings) > 25:
            print(f"\n  ... and {len(result.findings) - 25} more (run `show {result.scan_id}`)")

    print()
    print(_c(f"Risk score {risk}/100", "1;33"))
    if args.json:
        print(json.dumps(result.model_dump(), indent=2, default=str))
    return 0


def _cmd_history(args: argparse.Namespace) -> int:
    database.init_db()
    scans = database.list_scans(args.domain, args.limit)
    if not scans:
        print("No scans recorded yet.")
        return 0
    print(f"{_c('SCAN', '1')} {'DOMAIN':28s} {'WHEN':22s} {'RISK':>6s} {'ASSETS':>7s} {'FINDINGS':>9s}")
    for scan in scans:
        colour = "1;31" if (scan["risk_score"] or 0) >= 70 else \
                 "1;33" if (scan["risk_score"] or 0) >= 40 else "32"
        print(f"{scan['id']:<4d} {scan['domain'][:28]:28s} {scan['started_at'][:19]:22s} "
              f"{_c(str(scan['risk_score']), colour):>13s} {scan['asset_count']:>7d} {scan['finding_count']:>9d}")
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    database.init_db()
    scan = database.get_scan(args.scan_id)
    if scan is None:
        print(f"Scan {args.scan_id} not found.", file=sys.stderr)
        return 1
    print(f"{_c('Scan', '1')} #{scan['id']} — {scan['domain']}")
    print(f"  started     {scan['started_at']}")
    print(f"  duration    {scan['duration_seconds']}s")
    print(f"  risk score  {scan['risk_score']}/100")
    print(f"  assets      {scan['asset_count']}   findings {scan['finding_count']}")
    print()
    for index, finding in enumerate(scan["findings"], start=1):
        print()
        _print_finding(finding, index)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    database.init_db()
    delta = database.compare_scans(args.old_id, args.new_id)
    if "error" in delta:
        print(delta["error"], file=sys.stderr)
        return 1
    print(f"{_c('Change between', '1')} scan #{delta['old_scan_id']} and #{delta['new_scan_id']} — {delta['domain']}")
    print(f"  risk score  {delta['risk_score_delta']:+d}")
    print(f"  assets      {delta['asset_count']['old']} -> {delta['asset_count']['new']}")
    print(f"  new assets  {len(delta['new_assets'])}")
    for asset in delta["new_assets"]:
        print(f"    + {asset}")
    print(f"  removed     {len(delta['removed_assets'])}")
    for asset in delta["removed_assets"]:
        print(f"    - {asset}")
    print(f"  new findings    {len(delta['new_findings'])}")
    print(f"  resolved        {len(delta['resolved_findings'])}")
    print(f"  still present   {delta['persistent_findings']}")
    return 0


def _cmd_ai_status(args: argparse.Namespace) -> int:
    """Report which LLM provider is configured and whether it is usable."""
    from reconai.ai.llm import provider_status

    status = provider_status()
    if not status.get("provider"):
        print(_c("No AI provider configured.", "1;31"))
        print(f"  {status.get('reason', '')}")
        print("\n  Set AI_PROVIDER=ollama or AI_PROVIDER=deepseek in .env")
        return 1
    colour = "1;32" if status["usable"] else "1;33"
    print(f"{_c('AI provider', '1')}  {status['provider']}")
    print(f"  model        {status.get('model')}")
    print(f"  status       {_c('usable', colour) if status['usable'] else _c('unavailable', '1;33')}")
    if not status["usable"]:
        print(f"  reason       {status.get('reason')}")
        print("\n  ReconAI still works: analysis falls back to the deterministic path.")
    return 0 if status["usable"] else 1


def _cmd_ai_analyse(args: argparse.Namespace) -> int:
    """Run Layer B over a stored scan, showing the provenance trail."""
    import json as _json

    from reconai.ai.analysis import generate_analysis
    from reconai.core.analyzer import build_findings
    from reconai.core.models import (
        Asset, EmailSecurity, Finding, PortFinding, ScanResult, TLSFinding,
    )

    database.init_db()
    record = database.get_scan(args.scan_id)
    if record is None:
        print(f"Scan {args.scan_id} not found.", file=sys.stderr)
        return 1

    # Rebuild the ScanResult from the stored rows.
    result = ScanResult(domain=record["domain"], started_at=record["started_at"])
    for row in record["assets"]:
        result.assets.append(Asset(
            hostname=row["hostname"], source=row.get("source") or "unknown",
            is_live=bool(row.get("is_live")), http_status=row.get("http_status"),
            title=row.get("title"), server=row.get("server"),
        ))
    for row in record["findings"]:
        result.findings.append(Finding(
            category=row["category"], title=row["title"],
            severity=_SEVERITY_ORDER.get(row["severity"], row["severity"]),
            description=row.get("description") or "", hostname=row.get("hostname"),
            port=row.get("port"), cve_id=row.get("cve_id"),
            cvss_score=row.get("cvss_score"), is_kev=bool(row.get("is_kev")),
            mitre_technique=row.get("mitre_technique"),
            remediation=row.get("remediation"),
        ))

    print(f"{_c('AI analysis', '1')} for scan #{args.scan_id} ({record['domain']})")
    outcome = generate_analysis(result)
    analysis = outcome.analysis

    if args.json:
        print(_json.dumps(outcome.as_dict(), indent=2, default=str))
        return 0

    print(f"  source       {outcome.source}"
          + (f"  ({outcome.provider}/{outcome.model})" if outcome.provider else ""))
    if outcome.attempts:
        verdict = "accepted" if outcome.source == "llm" else "fell back"
        print(f"  attempts     {len(outcome.attempts)} ({verdict})")
        for attempt in outcome.attempts:
            mark = _c("ok", "1;32") if attempt.get("accepted") else _c("rejected", "1;31")
            print(f"    attempt {attempt['attempt']}: {mark} — {attempt.get('reason', '')}")

    print()
    print(_c("Executive summary", "1"))
    print(f"  {analysis.executive_summary}")
    print(f"  overall risk: {_c(analysis.overall_risk.upper(), '1;31')}")

    if analysis.path_narratives:
        print()
        print(_c("Attack paths", "1"))
        for narrative in analysis.path_narratives:
            print(f"  [{narrative.likelihood:6s}] {narrative.headline}")
            print(f"      {narrative.attacker_narrative[:240]}")

    if analysis.remediation_plan:
        print()
        print(_c("Remediation plan", "1"))
        for item in sorted(analysis.remediation_plan, key=lambda i: i.priority):
            breaks = f"  [{item.breaks_path}]" if item.breaks_path else ""
            print(f"  P{item.priority}  {item.finding_title[:74]}{breaks}")
            print(f"      {item.action[:150]}")

    if analysis.attack_chain_summary:
        print()
        print(_c("Chain summary", "1"))
        print(f"  {analysis.attack_chain_summary}")
    print()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="reconai", description="ReconAI attack-surface scanner")
    parser.add_argument("--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a domain")
    scan.add_argument("domain")
    scan.add_argument("--no-bruteforce", action="store_true", help="skip DNS brute-force")
    scan.add_argument("--no-cves", action="store_true", help="skip CVE matching")
    scan.add_argument("--limit", type=int, help="cap the number of hosts")
    scan.add_argument("--json", action="store_true", help="also dump raw JSON")
    scan.set_defaults(func=_cmd_scan)

    history = sub.add_parser("history", help="list past scans")
    history.add_argument("domain", nargs="?")
    history.add_argument("--limit", type=int, default=25)
    history.set_defaults(func=_cmd_history)

    show = sub.add_parser("show", help="show one scan in full")
    show.add_argument("scan_id", type=int)
    show.set_defaults(func=_cmd_show)

    diff = sub.add_parser("diff", help="compare two scans")
    diff.add_argument("old_id", type=int)
    diff.add_argument("new_id", type=int)
    diff.set_defaults(func=_cmd_diff)


    ai = sub.add_parser("ai", help="AI layer status and analysis")
    ai_sub = ai.add_subparsers(dest="ai_command", required=True)

    ai_status = ai_sub.add_parser("status", help="show the configured LLM provider")
    ai_status.set_defaults(func=_cmd_ai_status)

    ai_analyse = ai_sub.add_parser("analyse", help="run AI analysis on a stored scan")
    ai_analyse.add_argument("scan_id", type=int)
    ai_analyse.add_argument("--json", action="store_true")
    ai_analyse.set_defaults(func=_cmd_ai_analyse)

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    # Only `scan` is async; the read-only subcommands are plain sync functions.
    handler = args.func(args)
    if asyncio.iscoroutine(handler):
        return asyncio.run(handler)
    return handler


if __name__ == "__main__":
    raise SystemExit(main())