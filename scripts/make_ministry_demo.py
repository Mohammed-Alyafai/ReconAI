"""Create the SYNTHETIC "Ministry of Transport (fictional)" demo pair: mtt-demo.gov.example.

No network I/O and no scanning. Only the *observations* below are invented (hosts, ports,
software versions, certificates, DNS email records). Everything else - findings, risk and
security scores, the attack graph and paths, the fix plan, history comparison and reports -
is computed by ReconAI's real analyzer, scoring, graph and remediation code, exactly as for a
live scan. Every record is labelled SYNTHETIC DEMO DATA.

Scan A ("before", 24 Nov 2026) and scan B ("after", 8 Dec 2026, top fixes applied) let the
Changes tab show resolved and remaining issues.

    .venv\\Scripts\\python.exe scripts\\make_ministry_demo.py            # adds both scans
    .venv\\Scripts\\python.exe scripts\\make_ministry_demo.py --dry-run  # prints, saves nothing

`.example` is reserved (RFC 2606) and can never be a real domain. Addresses are placeholders
from the block beside IANA's example.com servers; they are labels only and nothing contacts them.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconai.core import analyzer, database  # noqa: E402
from reconai.core.models import (  # noqa: E402
    Asset, CVEMatch, EmailSecurity, PortFinding, ScanResult, ServiceObservation, Technology, TLSFinding,
)
from reconai.core.policy import ScanPolicy  # noqa: E402
from reconai.core.provenance import finalize  # noqa: E402

ROOT = "mtt-demo.gov.example"
TAG = "SYNTHETIC DEMO DATA"
NOTE = f"{TAG} - fictional organisation 'Ministry of Transport (fictional)'. No real system was scanned."
NET = "93.184.215."  # placeholder labels only


def h(name):
    return ROOT if name == "@" else f"{name}.{ROOT}"


# host: (ip suffix, [(port, service)], [(port, tech, version)], tls)
# tls: None (no TLS port) | "good" | "expired" | "self-signed" | "mismatch"
BEFORE = {
    "@":             (10, [(80, "http"), (443, "https")], [(443, "nginx", "1.24.0")], "good"),
    "www":           (10, [(443, "https")], [(443, "nginx", "1.24.0")], "good"),
    "eservices":     (11, [(443, "https")], [(443, "iis", "10.0"), (443, "asp.net", None)], "good"),
    "payments":      (12, [(443, "https")], [(443, "nginx", "1.26.2")], "good"),
    "api":           (13, [(443, "https"), (8443, "https-alt")], [(443, "express", None)], "good"),
    "mail":          (14, [(25, "smtp"), (587, "submission"), (993, "imaps")], [], None),
    "webmail":       (15, [(443, "https")], [(443, "roundcube", "1.4.11"), (443, "nginx", "1.24.0")], "mismatch"),
    "vpn":           (16, [(443, "https"), (3389, "ms-wbt-server")], [], "good"),
    "legacy-portal": (20, [(80, "http"), (443, "https")], [(80, "apache", "2.4.49"), (80, "php", "5.6.40")], "expired"),
    "staging":       (20, [(443, "https"), (5432, "postgresql"), (9200, "elasticsearch")], [(9200, "elasticsearch", "7.10.0")], "self-signed"),
    "gis":           (21, [(443, "https"), (8080, "http-proxy")], [(8080, "geoserver", "2.23.1")], "good"),
    "cms":           (22, [(443, "https")], [(443, "wordpress", "6.4.2"), (443, "php", "8.1.2")], "good"),
    "traffic-cams":  (23, [(80, "http"), (23, "telnet")], [], None),
    "jobs":          (24, [(443, "https")], [(443, "nginx", "1.24.0")], "good"),
    "ftp":           (25, [(21, "ftp")], [], None),
    "ci":            (26, [(8080, "http-proxy")], [(8080, "jenkins", "2.441")], None),
}
# (host, port, product, version, cve, cvss, kev, short description)
CVES_BEFORE = [
    ("legacy-portal", 80, "apache", "2.4.49", "CVE-2021-41773", 7.5, True, "Path traversal and remote code execution in Apache HTTP Server 2.4.49."),
    ("gis", 8080, "geoserver", "2.23.1", "CVE-2024-36401", 9.8, True, "Remote code execution through OGC request parameters in GeoServer."),
    ("ci", 8080, "jenkins", "2.441", "CVE-2024-23897", 9.8, True, "Arbitrary file read through the Jenkins CLI argument parser."),
    ("webmail", 443, "roundcube", "1.4.11", "CVE-2020-35730", 6.1, True, "Stored cross-site scripting in Roundcube Webmail."),
    ("legacy-portal", 80, "php", "5.6.40", "CVE-2019-11043", 9.8, True, "Remote code execution in PHP-FPM with certain nginx configurations."),
    ("staging", 9200, "elasticsearch", "7.10.0", "CVE-2021-22145", 6.5, False, "Information disclosure in Elasticsearch error reporting."),
    ("cms", 443, "wordpress", "6.4.2", "CVE-2024-31210", 7.2, False, "Administrator-level code execution through plugin upload in WordPress."),
]

# Scan B: the team followed ReconAI's fix plan for two weeks.
AFTER = dict(BEFORE)
AFTER.pop("legacy-portal")                                           # forgotten site decommissioned
AFTER["staging"] = (20, [(443, "https"), (5432, "postgresql:closed"), (9200, "elasticsearch:closed")], [], "self-signed")
AFTER["gis"] = (21, [(443, "https"), (8080, "http-proxy")], [(8080, "geoserver", "2.25.2")], "good")   # patched
AFTER["vpn"] = (16, [(443, "https"), (3389, "ms-wbt-server:closed")], [], "good")                     # RDP closed
AFTER["webmail"] = (15, [(443, "https")], [(443, "roundcube", "1.6.9"), (443, "nginx", "1.24.0")], "good")
AFTER["ci"] = (26, [(8080, "http-proxy")], [(8080, "jenkins", "2.480")], None)                       # upgraded
AFTER["cms"] = (22, [(443, "https")], [(443, "wordpress", "6.7.1"), (443, "php", "8.3.14")], "good")  # upgraded
AFTER["traffic-cams"] = (23, [(80, "http"), (23, "telnet:closed")], [], None)                         # Telnet closed
CVES_AFTER = []  # still open on purpose: FTP, self-signed staging certificate, extra web ports


def tls_for(host, ip, kind):
    base = dict(hostname=host, ip=ip, port=443, issuer="CN=Synthetic Demo CA", subject=f"CN={host}", san=[host])
    if kind == "good":
        return TLSFinding(**base, days_remaining=210, tls_version="TLSv1.3", check_state="PASS", certificate_state="VALID", hostname_valid=True, chain_valid=True)
    if kind == "expired":
        return TLSFinding(**base, days_remaining=-63, is_expired=True, tls_version="TLSv1.2", check_state="FAIL", certificate_state="EXPIRED",
                          hostname_valid=True, chain_valid=True, problems=["Certificate expired 63 days ago"])
    if kind == "self-signed":
        return TLSFinding(**{**base, "issuer": f"CN={host}"}, days_remaining=300, is_self_signed=True, tls_version="TLSv1.2", check_state="FAIL",
                          certificate_state="VALID", hostname_valid=True, chain_valid=False, problems=["Self-signed certificate"])
    if kind == "mismatch":
        return TLSFinding(**{**base, "san": [f"mail.{ROOT}"]}, days_remaining=150, tls_version="TLSv1.2", check_state="FAIL",
                          certificate_state="HOSTNAME_MISMATCH", hostname_valid=False, chain_valid=True,
                          problems=[f"Certificate SANs do not cover {host}."])
    return None


def build(layout, cves, *, started, finished, dmarc):
    assets, services, ports, tech, tls, matches = [], [], [], [], [], []
    for name, (suffix, svc, techs, tls_kind) in layout.items():
        host, ip = h(name), NET + str(suffix)
        assets.append(Asset(hostname=host, ip_addresses=[ip], source="crtsh", is_live=True,
                            dns_outcomes={"A": "EXISTS"}, dns_records={"A": [ip]},
                            discovery_evidence=[{"source": "crtsh", "note": TAG}]))
        for port, label in svc:
            name_, _, state = label.partition(":")
            state = state or "open"
            s = ServiceObservation(hostname=host, ip=ip, port=port, state=state, service_name=name_, confidence=90,
                                   nmap_check={"state": state, "comparison": "Agreement", "observed_at": finished})
            services.append(s)
            ports.append(PortFinding(host=host, ip=ip, port=port, state=state, service=name_, confidence=90))
        for port, product, version in techs:
            tech.append(Technology(hostname=host, ip=ip, port=port, name=product, version=version, confidence=95,
                                   evidence=f"{TAG}: fixture response header"))
        if tls_kind:
            tls.append(tls_for(host, ip, tls_kind))
    by_key = {(s.hostname, s.port): s for s in services}
    for name, port, product, version, cve, score, kev, text in cves:
        host = h(name)
        matches.append(CVEMatch(cve_id=cve, hostname=host, ip=by_key[(host, port)].ip, port=port,
                                service_observation_id=by_key[(host, port)].observation_id, technology=product,
                                observed_version=version, intelligence_version="phase5", applicability="APPLICABLE",
                                match_confidence="HIGH", freshness="LIVE", query_state="SUCCESS", is_kev=kev,
                                kev_status="LISTED" if kev else "NOT_LISTED", cvss_score=score,
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                description=f"{TAG}: {text}", explanation="Synthetic fixture: observed version is in the affected range."))
    email = EmailSecurity(domain=ROOT, spf_record="v=spf1 mx include:_spf.mtt-demo.gov.example -all", spf_valid=True,
                          spf_all_mechanism=True, mx_records=[f"mail.{ROOT}"],
                          dmarc_record="v=DMARC1; p=quarantine; rua=mailto:dmarc@mtt-demo.gov.example" if dmarc else None,
                          dmarc_policy="quarantine" if dmarc else None, problems=[] if dmarc else ["No DMARC record"],
                          query_outcomes={"spf": "EXISTS", "mx": "EXISTS", "dmarc": "EXISTS" if dmarc else "ABSENT"})
    hosts = len(layout)
    open_count = sum(1 for s in services if s.state == "open")
    result = ScanResult(
        domain=ROOT, started_at=started, finished_at=finished, duration_seconds=138,
        assets=assets, ports=ports, services=services, technologies=tech, cves=matches, tls=tls, email_security=email,
        intelligence_completeness="COMPLETE",
        health={"ct": "ok", "dns": "ok", "nvd": "ok", "kev": "ok", "email": "ok",
                "nmap": f"completed: {len(services)} agree, 0 disagree, 0 incomplete across {hosts} host(s)",
                "subfinder": f"completed: {hosts - 2} found by both, 1 only ReconAI, 1 only subfinder"},
        errors=[])  # the label is saved as the authorization note and on every finding
    if hasattr(result, "notes"):
        result.notes = NOTE
    # Record that every check finished on every host, as a completed real scan would.
    tls_hosts = {t.hostname for t in tls}
    result.completeness = {a.hostname: {"ports": "COMPLETED", "http": "COMPLETED", "technology": "COMPLETED",
                                        "tls": "COMPLETED" if a.hostname in tls_hosts else "NOT_ASSESSED"} for a in assets}
    result.findings = analyzer.build_findings(result)
    for finding in result.findings:
        finding.description = f"{TAG}: " + (finding.description or "")
    return finalize(result, ScanPolicy.from_mode("normal").snapshot(target=ROOT))


def scans():
    before = build(BEFORE, CVES_BEFORE, started="2026-11-24T09:00:00+00:00", finished="2026-11-24T09:02:18+00:00", dmarc=False)
    after = build(AFTER, CVES_AFTER, started="2026-12-08T09:00:00+00:00", finished="2026-12-08T09:02:18+00:00", dmarc=True)
    return before, after


def describe(label, r):
    from collections import Counter
    g = r.graph_provenance or {}
    sev = Counter(f.severity.value for f in r.findings)
    print(f"{label}: {len(r.assets)} hosts, {sum(s.state == 'open' for s in r.services)} open services, "
          f"{len(r.findings)} findings {dict(sev)}, graph {len(g.get('graph', {}).get('nodes', []))} nodes / "
          f"{len(g.get('paths', []))} paths")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="build and print, save nothing")
    args = parser.parse_args(argv)
    before, after = scans()
    if args.dry_run:
        import tempfile
        path = Path(tempfile.mkdtemp()) / "dry.db"
        database.init_db(path)
        for label, r in (("A (before)", before), ("B (after)", after)):
            database.save_scan(r, TAG, db_path=path)
            describe(label, r)
        return 0
    database.init_db()
    ids = []
    for label, r in (("A (before)", before), ("B (after)", after)):
        ids.append(database.save_scan(r, TAG))
        describe(label, r)
    print(f"{TAG}: saved assessments {ids} for {ROOT}. No network requests were made.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
