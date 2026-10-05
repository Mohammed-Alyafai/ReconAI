"""Turning raw scan data into prioritised findings.

This is where "medium risk on its own" becomes "critical in combination" — and
it is deliberately deterministic, not AI. The LLM in Phase 3 reasons over this
output; it must never be the thing that decides whether a missing DMARC record
is reported. A rule-based analyser is also what makes the demo survive an LLM
failure.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from reconai.core.models import (
    CVEMatch,
    Finding,
    PortFinding,
    ScanResult,
    Severity,
    Technology,
    TLSFinding,
)

logger = logging.getLogger(__name__)

# Ports that materially increase external exposure when left open.
RISKY_PORTS: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "medium", "Unencrypted FTP transmits credentials in cleartext. Use SFTP (22) instead."),
    23: ("Telnet", "high", "Telnet is unencrypted and obsolete. Disable and use SSH."),
    25: ("SMTP", "low", "SMTP open to the internet; confirm it cannot be abused as an open relay."),
    53: ("DNS", "medium", "Public DNS may allow zone transfer or amplification. Restrict recursion."),
    111: ("rpcbind", "high", "rpcbind exposed publicly enables enumeration and is rarely needed externally."),
    135: ("MSRPC", "high", "MSRPC exposed; a standard lateral-movement and enumeration target."),
    139: ("NetBIOS", "high", "NetBIOS should never be internet-facing; it enables credential relay attacks."),
    445: ("SMB", "critical", "SMB exposed to the internet is a top ransomware entry point. Block at the firewall."),
    1433: ("MSSQL", "high", "SQL Server reachable from the internet. Restrict to application subnets."),
    1521: ("Oracle", "high", "Oracle listener publicly reachable; restrict source addresses."),
    2049: ("NFS", "high", "NFS export open; allows mount and often information disclosure."),
    2375: ("Docker API", "critical", "Unauthenticated Docker API allows full host takeover by any internet client."),
    3306: ("MySQL", "high", "MySQL directly exposed. Restrict to application servers."),
    3389: ("RDP", "critical", "RDP exposed to the internet is heavily brute-forced and is a common ransomware vector."),
    5432: ("PostgreSQL", "high", "PostgreSQL directly exposed. Restrict to application servers."),
    5900: ("VNC", "critical", "VNC exposed; often weakly authenticated or unauthenticated. Remove from the internet."),
    6379: ("Redis", "critical", "Redis is unauthenticated by default and exposed publicly — trivial remote code execution."),
    9200: ("Elasticsearch", "critical", "Elasticsearch exposed without authentication leaks indexed data."),
    27017: ("MongoDB", "critical", "MongoDB exposed without authentication has led to mass data leaks."),
    # Admin/observability panels — Grafana on 3000 is one of the most commonly
    # internet-exposed CVE targets and was scanned but had no rule at all.
    3000: ("Grafana or app admin", "high", "An admin or observability panel is exposed publicly. Grafana in particular has a long CVE history. Restrict to internal networks or behind SSO."),
    5601: ("Kibana", "high", "Kibana grants access to Elasticsearch data. Restrict to internal networks."),
    15672: ("RabbitMQ management", "high", "RabbitMQ management UI exposed; allows queue manipulation. Restrict internally."),
    6443: ("Kubernetes API", "critical", "The Kubernetes API server is exposed. Full cluster compromise is possible if unauthenticated. Must never be internet-facing."),
    10250: ("Kubelet API", "critical", "The Kubelet API is exposed, allowing node-level command execution. Must never be internet-facing."),
    2379: ("etcd", "critical", "etcd stores all cluster secrets. Exposed etcd means full cluster compromise."),
    1883: ("MQTT", "medium", "MQTT broker exposed; verify authentication and topic ACLs are enforced."),
    5000: ("Flask/app server", "medium", "A development or app server port is publicly reachable. Verify it is intended to be exposed."),
    8081: ("app server", "medium", "A non-standard application port is publicly reachable. Verify it is intended to be exposed."),
    8000: ("HTTP alternate", "low", "Non-standard HTTP port; verify it is intended to be public."),
    8080: ("HTTP alternate", "low", "Non-standard HTTP port; verify it is intended to be public."),
    8008: ("HTTP alternate", "low", "Non-standard HTTP port; verify it is intended to be public."),
    8443: ("HTTPS alternate", "low", "Non-standard HTTPS port; verify it is intended to be public."),
    8888: ("HTTP alternate", "low", "Non-standard HTTP port; verify it is intended to be public."),
    9000: ("HTTP alternate", "low", "Non-standard HTTP port; verify it is intended to be public."),
    9090: ("HTTP alternate", "low", "Non-standard HTTP port; verify it is intended to be public."),
}

# Technologies that are findings in their own right when publicly reachable.
EXPOSED_RISK: dict[str, tuple[Severity, str, str, str]] = {
    "exposed-dotenv": (Severity.CRITICAL, "Exposed .env file", "T1552.001",
                       "A .env file is reachable over HTTP. It commonly contains database credentials, API keys and secrets. Rotate every exposed credential immediately and block the file at the web server."),
    "exposed-git": (Severity.HIGH, "Exposed .git directory", "T1213",
                    "A .git directory is publicly reachable, exposing full source history — including deleted secrets. Remove it from the document root."),
    "phpmyadmin": (Severity.HIGH, "phpMyAdmin publicly reachable", "T1190",
                   "phpMyAdmin exposed to the internet invites credential brute-forcing. Restrict by IP or place behind SSO."),
    "spring-boot": (Severity.MEDIUM, "Spring Boot actuator exposed", "T1190",
                    "Spring Boot actuators can leak configuration and environment values. Restrict /actuator to internal networks."),
    "apache-status": (Severity.LOW, "Apache server-status exposed", "T1082",
                      "server-status reveals request details and connected IPs. Restrict access."),
    "graphql": (Severity.LOW, "GraphQL endpoint exposed", "T1190",
                "An open GraphQL endpoint may allow introspection and schema enumeration."),
}

# How exposed a CVE actually is, derived from the CVSS v3 vector. Using the
# base score alone graded a local, privilege-escalation CVE (AV:L/PR:H) as
# CRITICAL — misleading, because an external attacker cannot reach it directly.
_EXPOSURE_BY_VECTOR = {
    # network reachable, low complexity, no privileges, no interaction
    ("N", "L", "N", "N"): Severity.CRITICAL,
    # network reachable but needing privileges or user interaction
    ("N", "L", "H", "N"): Severity.HIGH,
    ("N", "L", "N", "R"): Severity.HIGH,
    ("N", "L", "H", "R"): Severity.HIGH,
    # network reachable but high complexity
    ("N", "H", "N", "N"): Severity.HIGH,
    ("N", "H", "H", "N"): Severity.MEDIUM,
    ("N", "H", "N", "R"): Severity.MEDIUM,
    ("N", "H", "H", "R"): Severity.MEDIUM,
    # adjacent-network or local only
    ("A", "L", "N", "N"): Severity.HIGH,
    ("A", "L", "H", "N"): Severity.MEDIUM,
    ("A", "H", "N", "N"): Severity.MEDIUM,
    ("A", "H", "H", "N"): Severity.LOW,
    ("A", "L", "N", "R"): Severity.MEDIUM,
    ("A", "L", "H", "R"): Severity.LOW,
    # Local: an external attacker cannot reach this at all without a foothold,
    # so even a 9.8 base score is not a directly exploitable internet finding.
    ("L", "L", "N", "N"): Severity.LOW,
    ("L", "L", "H", "N"): Severity.LOW,
    ("L", "H", "N", "N"): Severity.LOW,
    ("L", "H", "H", "N"): Severity.INFO,
    ("L", "L", "N", "R"): Severity.LOW,
    ("L", "L", "H", "R"): Severity.INFO,
    # Physical access only.
    ("P", "L", "N", "N"): Severity.INFO,
    ("P", "L", "H", "N"): Severity.INFO,
}


def _severity_from_vector(vector: str | None, score: float | None) -> Severity | None:
    """Severity from the CVSS v3 base vector, or None if it can't be parsed."""
    if not vector or "/" not in vector:
        return None
    parts = {}
    for component in vector.split("/"):
        key, _, value = component.partition(":")
        if value:
            parts[key.strip().upper()] = value.strip().upper()
    try:
        key = (parts["AV"], parts["AC"], parts["PR"], parts["UI"])
    except KeyError:
        return None
    # Scope change raises the effective severity by one band at most.
    severity = _EXPOSURE_BY_VECTOR.get(key)
    if severity is None:
        return None
    if parts.get("S") == "C" and severity is not Severity.INFO:
        # A scope change means the flaw crosses a trust boundary, which is a
        # genuine aggravating factor — but only one band, and never beyond
        # HIGH. It must not turn a LOCAL, already-privileged issue into a
        # top-severity internet-facing finding.
        ladder = [Severity.LOW, Severity.MEDIUM, Severity.HIGH]
        index = ladder.index(severity) if severity in ladder else -1
        promoted = ladder[min(index + 1, len(ladder) - 1)]
        severity = promoted
    return severity


def _cve_severity(score: float | None, is_kev: bool, vector: str | None = None) -> Severity:
    """Band a CVE, preferring the vector's exposure over the bare base score.

    A KEV listing forces CRITICAL regardless: it is being exploited in the wild,
    which outranks any reachability consideration.
    """
    if is_kev:
        return Severity.CRITICAL
    if score is None:
        # Awaiting Analysis at NVD — unknown is not the same as dangerous.
        return Severity.INFO
    from_vector = _severity_from_vector(vector, score)
    if from_vector is not None:
        return from_vector
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


def analyse_ports(ports: list[PortFinding]) -> list[Finding]:
    findings: list[Finding] = []
    for entry in ports:
        spec = RISKY_PORTS.get(entry.port)
        if spec is None:
            continue
        name, severity, remediation = spec
        findings.append(Finding(
            category="port",
            title=f"{name} (port {entry.port}) open to the internet",
            severity=Severity(severity),
            description=(
                f"{entry.host or 'A discovered host'} is reachable on "
                f"port {entry.port} ({name}) from the public internet. Exposure of this service is a "
                f"common precursor to lateral movement and ransomware activity."
            ),
            port=entry.port,
            # Without this, two hosts exposing the same port collapse into one
            # unattributable finding during dedup.
            hostname=entry.host,
            evidence={"service": entry.service, "version": entry.version, "banner": entry.banner},
            mitre_technique="T1190" if entry.port in (445, 3389, 6379, 9200, 27017, 2375) else None,
            remediation=remediation,
        ))
    return findings


def analyse_technologies(technologies: list[Technology]) -> list[Finding]:
    findings: list[Finding] = []
    for tech in technologies:
        spec = EXPOSED_RISK.get(tech.name.lower())
        if spec is None:
            continue
        severity, title, technique, remediation = spec
        findings.append(Finding(
            category="technology",
            title=f"{title}: {tech.name}",
            severity=severity,
            description=f"{tech.name} was detected on {tech.hostname or 'a discovered host'} ({tech.evidence}).",
            hostname=tech.hostname,
            evidence={"technology": tech.name, "version": tech.version,
                      "confidence": tech.confidence, "detection": tech.evidence},
            mitre_technique=technique,
            remediation=remediation,
        ))
    return findings


def analyse_tls(records: list[TLSFinding]) -> list[Finding]:
    findings: list[Finding] = []
    for record in records:
        for problem in record.problems:
            # Technique IDs verified against attack.mitre.org. The previous set
            # (T1553.002 Code Signing, T1562.002 Disable Event Log, T1587.003
            # Digital Certificates, T1593.002 Search Engines) described entirely
            # unrelated behaviours.
            if "expired" in problem.lower():
                severity, technique = Severity.MEDIUM, "T1587.003"   # rogue cert for MITM/C2
                remediation = "Renew and deploy a certificate from a trusted CA. An expired certificate breaks clients and invites downgrade to unauthenticated sessions."
            elif "not valid yet" in problem.lower():
                severity, technique = Severity.MEDIUM, "T1587.003"
                remediation = "Check the server's system clock and reissue the certificate so its validity window includes the present."
            elif "weak cipher" in problem.lower():
                severity, technique = Severity.MEDIUM, "T1562.002"   # impair defensive controls
                remediation = ("Restrict the server to TLS 1.2+ with AEAD ciphers only "
                               "(ECDHE-RSA/ECDHE-ECDSA with AES-GCM or ChaCha20-Poly1305).")
            elif "self-signed" in problem.lower():
                severity, technique = Severity.MEDIUM, "T1587.003"
                remediation = "Replace with a certificate from a publicly trusted CA so clients can verify the server's identity."
            elif "weak tls" in problem.lower():
                severity, technique = Severity.MEDIUM, "T1562.002"   # impair defensive controls
                remediation = "Disable SSLv3, TLS 1.0 and 1.1; require TLS 1.2 or higher."
            elif "do not cover" in problem.lower():
                severity, technique = Severity.LOW, "T1580.001"      # cloud instance / cert mismatch
                remediation = "Reissue the certificate with a Subject Alternative Name covering every hostname it serves."
            elif "expires" in problem.lower():
                severity, technique = Severity.LOW, "T1587.003"
                remediation = "Renew the certificate before it expires and automate renewal to avoid outages."
            elif "no subject alternative name" in problem.lower():
                severity, technique = Severity.LOW, "T1580.001"
                remediation = "Reissue with a Subject Alternative Name extension; CN-only certificates are no longer accepted by modern clients."
            else:
                severity, technique = Severity.LOW, "T1587.003"
                remediation = "Review and renew the certificate configuration."
            findings.append(Finding(
                category="tls",
                title=f"TLS issue on {record.hostname}: {problem.split('(')[0].strip()}",
                severity=severity,
                description=f"{record.hostname}: {problem} Certificate subject: {record.subject or 'unknown'}. "
                           f"Issuer: {record.issuer or 'unknown'}. TLS: {record.tls_version or 'unknown'}.",
                hostname=record.hostname,
                evidence={
                    "not_after": record.not_after,
                    "days_remaining": record.days_remaining,
                    "issuer": record.issuer,
                    "tls_version": record.tls_version,
                    "san_count": len(record.san),
                },
                mitre_technique=technique,
                remediation=remediation,
            ))
    return findings


def analyse_email(email) -> list[Finding]:  # noqa: ANN001 - EmailSecurity, avoids circular import cost
    findings: list[Finding] = []
    domain = email.domain

    if not email.dmarc_record:
        findings.append(Finding(
            category="email", title=f"No DMARC record for {domain}",
            severity=Severity.HIGH,
            description=(
                f"{domain} publishes no DMARC policy. An attacker can send email appearing to come "
                f"from this domain with no authentication failure. This is the single most common "
                f"email security gap found in external assessments."
            ),
            hostname=domain,
            evidence={"dmarc": None},
            mitre_technique="T1566.001",
            remediation='Publish a DMARC record, e.g. "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com; sp=reject". Start at p=none to monitor, then move to quarantine and reject.',
        ))
    elif email.dmarc_policy == "none":
        findings.append(Finding(
            category="email", title=f"DMARC policy for {domain} is 'none' (monitor-only)",
            severity=Severity.MEDIUM,
            description=f"DMARC is published for {domain} but p=none means reports are generated and no action is taken.",
            hostname=domain,
            evidence={"dmarc": email.dmarc_record, "policy": email.dmarc_policy},
            mitre_technique="T1566.001",
            remediation="Progress the policy to p=quarantine then p=reject once legitimate senders are validated.",
        ))

    if not email.spf_record:
        findings.append(Finding(
            category="email", title=f"No SPF record for {domain}",
            severity=Severity.MEDIUM,
            description=f"{domain} publishes no SPF record, so any host may send email claiming to be from this domain.",
            hostname=domain,
            evidence={"spf": None},
            mitre_technique="T1566.001",
            remediation='Publish an SPF record authorising only your sending hosts, ending in "-all".',
        ))
    elif not email.spf_all_mechanism:
        findings.append(Finding(
            category="email", title=f"SPF record for {domain} lacks an -all/~all policy",
            severity=Severity.LOW,
            description=f"The SPF record for {domain} does not end in ~all or -all, weakening anti-spoofing.",
            hostname=domain,
            evidence={"spf": email.spf_record},
            mitre_technique="T1566.001",
            remediation="Terminate the SPF record with -all (hard fail) once all legitimate senders are enumerated.",
        ))

    # Problems already reported above with fuller context. The previous blanket
    # startswith(("No DMARC", "DMARC", "No SPF", "SPF", ...)) filter silently
    # discarded genuine defects — "exceeds the 10-lookup limit",
    # "include-heavy" and "does not start with 'v=spf1'" were all dropped.
    # Match only the exact phrasings raised above.
    already_reported = {
        "No DMARC record published — domain is spoofable.",
        "DMARC policy is 'none' — monitoring only, no enforcement.",
        "No SPF record published.",
        "SPF record has no '~all' or '-all' policy — spoofing is permitted.",
    }
    for problem in email.problems:
        if problem in already_reported:
            continue
        if problem.startswith("DMARC policy '") or problem.startswith("DMARC record missing"):
            continue
        # A permerror-class SPF defect breaks the record outright, so it is not
        # merely "low".
        if "mechanism" in problem or "v=spf1" in problem:
            severity = Severity.MEDIUM
            remediation = (
                "Correct the SPF record: RFC 7208 permits at most 10 DNS-resolving "
                "mechanisms and requires the version token to be v=spf1."
            )
        elif "pct" in problem:
            severity = Severity.MEDIUM
            remediation = "Set DMARC pct=100 so the published policy is actually enforced."
        elif "rua" in problem:
            severity = Severity.LOW
            remediation = "Add a rua tag so aggregate DMARC reports are sent somewhere you read."
        else:
            severity = Severity.LOW
            remediation = "Review the domain's mail configuration and align it with current best practice."
        findings.append(Finding(
            category="email", title=f"Email configuration issue on {domain}: {problem[:70]}",
            severity=severity,
            description=problem,
            hostname=domain,
            evidence={"mx": email.mx_records, "spf": email.spf_record,
                      "dmarc": email.dmarc_record},
            mitre_technique="T1566",
            remediation=remediation,
        ))
    return findings


def analyse_cves(cves: list[CVEMatch]) -> list[Finding]:
    findings: list[Finding] = []
    for cve in cves:
        severity = _cve_severity(cve.cvss_score, cve.is_kev, cve.cvss_vector)
        exposure = ""
        if cve.cvss_vector:
            parts = dict(
                component.partition(":")[::2] for component in cve.cvss_vector.split("/") if ":" in component
            )
            attack_vector = parts.get("AV", "").upper()
            privileges = parts.get("PR", "").upper()
            if attack_vector == "L":
                exposure = " Requires local access."
            elif attack_vector == "A":
                exposure = " Requires adjacent-network access."
            if privileges == "H":
                exposure += " Requires existing privileges."
        kev_note = (
            " This vulnerability is in CISA's Known Exploited Vulnerabilities catalogue, "
            "meaning it is being actively exploited in the wild."
        ) if cve.is_kev else ""
        findings.append(Finding(
            category="cve",
            title=f"{cve.cve_id} affecting {cve.matched_cpe or 'detected software'}",
            severity=severity,
            hostname=cve.hostname,
            description=(cve.description or "No description available from the NVD.") + kev_note + exposure,
            cve_id=cve.cve_id,
            cvss_score=cve.cvss_score,
            is_kev=cve.is_kev,
            evidence={"cpe": cve.matched_cpe, "vector": cve.cvss_vector,
                      "published": cve.published, "kev": cve.is_kev},
            mitre_technique="T1190",
            remediation="Apply the vendor patch or upgrade to a fixed version. Verify against the NVD reference for this CVE.",
        ))
    return findings


def build_findings(result: ScanResult) -> list[Finding]:
    """Run every rule set and return findings sorted by urgency."""
    findings: list[Finding] = []
    findings += analyse_ports(result.ports)
    findings += analyse_technologies(result.technologies)
    findings += analyse_tls(result.tls)
    findings += analyse_cves(result.cves)
    if result.email_security is not None:
        findings += analyse_email(result.email_security)
    # Deduplicate identical findings that different rule sets produced.
    unique: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.category, finding.title, finding.hostname or "")
        existing = unique.get(key)
        if existing is None or finding.sort_key > existing.sort_key:
            unique[key] = finding
    ordered = sorted(unique.values(), key=lambda f: f.sort_key, reverse=True)
    logger.info("Analysis produced %d findings", len(ordered))
    return ordered