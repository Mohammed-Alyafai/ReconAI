#!/usr/bin/env python3
"""Regenerate a bundled sample scan for offline demo use.

A live scan against a real domain in front of examiners is a liability: network
fails, crt.sh is down, a rate limit bites. This builds a small, realistic
ScanResult from a fixed dataset so demo mode always has something to show.

The dataset below is synthetic sample data built to exercise every finding
rule. Do NOT present these hostnames as real scan output to an audience —
regenerate from a genuine authorised scan before the real demo.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconai.core import database
from reconai.core.models import (
    Asset,
    CVEMatch,
    EmailSecurity,
    Finding,
    PortFinding,
    ScanResult,
    Severity,
    Technology,
    TLSFinding,
    utcnow,
)


def build_sample(domain: str = "example-target.com") -> ScanResult:
    """A synthetic scan exercising every rule in the analyzer."""
    result = ScanResult(domain=domain)
    result.started_at = utcnow()
    result.duration_seconds = 41.3
    result.finished_at = utcnow()

    hosts = [
        "example-target.com", "www.example-target.com", "api.example-target.com",
        "mail.example-target.com", "dev.example-target.com", "admin.example-target.com",
        "legacy.example-target.com", "portal.example-target.com", "vpn.example-target.com",
        "shop.example-target.com",
    ]
    for host in hosts:
        result.assets.append(Asset(
            hostname=host,
            ip_addresses=["203.0.113.10"],
            source="crtsh",
            is_live=True,
            http_status=200,
        ))

    result.ports = [
        PortFinding(host="legacy.example-target.com", port=21, service="ftp", version="vsftpd 3.0.3"),
        PortFinding(host="vpn.example-target.com", port=443, service="https"),
        PortFinding(host="api.example-target.com", port=6379, service="redis"),
        PortFinding(host="portal.example-target.com", port=3389, service="rdp"),
        PortFinding(host="api.example-target.com", port=9200, service="elasticsearch"),
        PortFinding(host="legacy.example-target.com", port=3306, service="mysql", version="5.7.33"),
        PortFinding(host="mail.example-target.com", port=25, service="smtp"),
        PortFinding(host="dev.example-target.com", port=8080, service="http"),
    ]

    result.technologies = [
        Technology(hostname="shop.example-target.com", name="wordpress", version="6.4.2",
                   confidence=95, evidence="meta/generator marker: WordPress 6.4.2"),
        Technology(hostname="legacy.example-target.com", name="exposed-dotenv",
                   confidence=95, evidence="/.env -> HTTP 200"),
        Technology(hostname="api.example-target.com", name="exposed-git",
                   confidence=95, evidence="/.git/config -> HTTP 200"),
        Technology(hostname="portal.example-target.com", name="spring-boot", version="2.7.14",
                   confidence=90, evidence="/actuator/env -> HTTP 200"),
        Technology(hostname="dev.example-target.com", name="php", version="7.4.33",
                   confidence=90, evidence="X-Powered-By: PHP/7.4.33"),
        Technology(hostname="example-target.com", name="nginx", version="1.18.0",
                   confidence=90, evidence="Server: nginx/1.18.0"),
    ]

    result.tls = [
        TLSFinding(hostname="legacy.example-target.com", subject="CN=legacy.example-target.com",
                   issuer="CN=legacy.example-target.com", days_remaining=180,
                   is_self_signed=True, san=["legacy.example-target.com"],
                   tls_version="TLSv1.1 / DES-CBC3-SHA", weak_protocol=True,
                   problems=["Self-signed certificate — clients cannot verify trust.",
                             "Weak TLS protocol in use: TLSv1."]),
        TLSFinding(hostname="dev.example-target.com", subject="CN=*.example-target.com",
                   issuer="CN=Expired Test CA", days_remaining=-12, is_expired=True,
                   san=["*.example-target.com"], tls_version="TLSv1.2 / AES128-SHA",
                   problems=["Certificate expired 12 days ago (2026-09-23)."]),
    ]

    result.email_security = EmailSecurity(
        domain=domain,
        spf_record="v=spf1 include:_spf.google.com ~all",
        spf_valid=True, spf_all_mechanism=True,
        dmarc_record="v=DMARC1; p=none; rua=mailto:dmarc@example-target.com",
        dmarc_policy="none",
        mx_records=["mx1.example-target.com", "mx2.example-target.com"],
        problems=["DMARC policy is 'none' — monitoring only, no enforcement.",
                  "No 'sp' subdomain policy — subdomains inherit 'p' implicitly."],
    )

    result.cves = [
        CVEMatch(cve_id="CVE-2024-4577", cvss_score=9.8, severity="CRITICAL", is_kev=True,
                 description="PHP-CGI argument injection allows remote code execution.",
                 published="2024-06-06T00:00:00", matched_cpe="cpe:2.3:a:php:php:7.4.33:*:*:*:*:*:*:*"),
        CVEMatch(cve_id="CVE-2021-41773", cvss_score=7.5, severity="HIGH", is_kev=True,
                 description="Apache HTTP Server path traversal and file disclosure.",
                 published="2021-10-07T00:00:00", matched_cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
        CVEMatch(cve_id="CVE-2022-22965", cvss_score=9.8, severity="CRITICAL", is_kev=True,
                 description="Spring Cloud Gateway RCE via actuator.",
                 published="2022-04-01T00:00:00", matched_cpe="cpe:2.3:a:vmware:spring_framework:2.7.14:*:*:*:*:*:*:*"),
    ]

    from reconai.core.analyzer import build_findings

    result.findings = build_findings(result)
    return result


def main() -> int:
    database.init_db()
    result = build_sample()
    scan_id = database.save_scan(result, "DEMO DATA - synthetic, not a real scan")
    risk = database.compute_risk_score(result)
    summary = result.risk_summary
    print(f"Sample scan #{scan_id} created for {result.domain}")
    print(f"  assets   {len(result.assets)}")
    print(f"  findings {len(result.findings)}  " +
          "  ".join(f"{k}={v}" for k, v in summary.items() if v))
    print(f"  risk     {risk}/100")
    print("\nView with:  python -m reconai.cli show %d" % scan_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())