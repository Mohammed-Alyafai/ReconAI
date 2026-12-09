"""Turning raw scan data into prioritised findings.

This is where "medium risk on its own" becomes "critical in combination" — and
it is deliberately deterministic, not AI. The LLM in Phase 3 reasons over this
output; it must never be the thing that decides whether a missing DMARC record
is reported. A rule-based analyser is also what makes the demo survive an LLM
failure.
"""

from __future__ import annotations

import logging
from pathlib import Path
import json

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

# Load rules from config
CONFIG_PATH = Path(__file__).parent / "services_config.json"
# The rules ship with the code. Falling back to empty rules used to hide a
# broken install: risky-port findings silently disappeared and scans looked
# cleaner than they were. Fail at startup with a clear message instead.
try:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        SERVICES_CONFIG = json.load(f)
except (OSError, ValueError) as exc:
    raise RuntimeError(f"Analyzer rules could not be loaded from {CONFIG_PATH}: {exc}") from exc
if not isinstance(SERVICES_CONFIG, dict) or not SERVICES_CONFIG.get("RISKY_PORTS"):
    raise RuntimeError(f"Analyzer rules in {CONFIG_PATH} contain no RISKY_PORTS entries")

RISKY_PORTS = {int(k): v for k, v in SERVICES_CONFIG.get("RISKY_PORTS", {}).items()}
EXPOSED_RISK = SERVICES_CONFIG.get("EXPOSED_RISK", {})
_EXPOSED_TECH_CONFIDENCE_FLOOR = 70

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
        if entry.state != "open":
            continue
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
                f"potential risk requiring review. Service identity, authentication and "
                f"authorization have not been verified; an open port does not prove compromise."
            ),
            port=entry.port,
            # Without this, two hosts exposing the same port collapse into one
            # unattributable finding during dedup.
            hostname=entry.host,
            evidence={"service": entry.service, "version": entry.version, "banner": entry.banner, "ip": entry.ip,
                      "assessment": "exposure_only", "authentication": "not_checked"},
            mitre_technique="T1190" if entry.port in (445, 3389, 6379, 9200, 27017, 2375) else None,
            remediation=remediation,
            confidence=80,
            evidence_source="ports",
            fact_kind="fact",
        ))
    return findings


def analyse_technologies(technologies: list[Technology]) -> list[Finding]:
    findings: list[Finding] = []
    for tech in technologies:
        # Low-confidence asset markers are useful context but are too weak to
        # assert a security exposure. Exact response markers/path checks score
        # at or above this floor; generic page keywords remain visible as tech
        # metadata without becoming risk findings.
        if tech.confidence < _EXPOSED_TECH_CONFIDENCE_FLOOR:
            continue
        spec = EXPOSED_RISK.get(tech.name.lower())
        if spec is None:
            continue
        severity, title, technique, remediation = spec
        # services_config.json stores these as "CRITICAL"/"HIGH"; normalize
        # to the lowercase Severity enum (Pydantic rejects uppercase).
        severity = Severity(str(severity).lower())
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
            confidence=tech.confidence,
            evidence_source="tech",
            fact_kind="fact",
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
                severity, technique = Severity.MEDIUM, "T1580.001"
                remediation = "Reissue the certificate with a DNS-ID or IP-ID Subject Alternative Name matching the hostname clients use."
            elif "expires" in problem.lower():
                severity, technique = Severity.LOW, "T1587.003"
                remediation = "Renew the certificate before it expires and automate renewal to avoid outages."
            elif "no subject alternative name" in problem.lower():
                severity, technique = Severity.MEDIUM, "T1580.001"
                remediation = "Reissue with a DNS-ID or IP-ID Subject Alternative Name; the Common Name is not a valid service identity."
            else:
                severity, technique = Severity.LOW, "T1587.003"
                remediation = "Review and renew the certificate configuration."
            findings.append(Finding(
                category="tls",
                port=record.port,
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
                confidence=85,
                evidence_source="tls",
                fact_kind="fact",
            ))
    return findings


def analyse_email(email) -> list[Finding]:  # noqa: ANN001 - EmailSecurity, avoids circular import cost
    findings: list[Finding] = []
    domain = email.domain
    # A legacy observation without query metadata does not prove absence.
    known = {"EXISTS", "ABSENT"}

    multiple_dmarc = any("multiple dmarc" in problem.lower() for problem in email.problems)
    if not email.dmarc_record and not multiple_dmarc and email.query_outcomes.get("dmarc", "UNKNOWN") in known:
        findings.append(Finding(
            category="email", title=f"No DMARC record for {domain}",
            severity=Severity.HIGH,
            description=(
                f"No applicable DMARC policy was discovered for {domain}. "
                "This is a DNS policy observation, not proof that spoofed mail will be delivered. "
                "Receiver controls and aligned SPF/DKIM authentication require separate validation."
            ),
            hostname=domain,
            evidence={"dmarc": None, "policy_domain": email.dmarc_policy_domain, "discovery": email.dmarc_discovery},
            mitre_technique="T1566.001",
            remediation='Publish a DMARC record, e.g. "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com; sp=reject". Start at p=none to monitor, then move to quarantine and reject.',
            confidence=90,
            evidence_source="email",
            fact_kind="fact",
        ))
    elif email.query_outcomes.get("dmarc", "UNKNOWN") in known and (email.dmarc_effective_policy or email.dmarc_policy) == "none":
        findings.append(Finding(
            category="email", title=f"DMARC policy for {domain} is 'none' (monitor-only)",
            severity=Severity.MEDIUM,
            description=(
                f"DMARC is published for {domain}, but the effective policy is p=none, "
                f"so no action is requested for failing mail. Published p={email.dmarc_policy or 'none'}."
            ),
            hostname=domain,
            evidence={"dmarc": email.dmarc_record, "policy": email.dmarc_policy,
                      "effective_policy": email.dmarc_effective_policy or email.dmarc_policy},
            mitre_technique="T1566.001",
            remediation="Progress the policy to p=quarantine then p=reject once legitimate senders are validated.",
            confidence=90,
            evidence_source="email",
            fact_kind="fact",
        ))

    if not email.spf_record and email.query_outcomes.get("spf", "UNKNOWN") in known:
        findings.append(Finding(
            category="email", title=f"No SPF record for {domain}",
            severity=Severity.MEDIUM,
            description=f"No SPF record was observed at {domain}. Sending authorization and receiver handling require validation; this alone does not prove successful spoofing.",
            hostname=domain,
            evidence={"spf": None},
            mitre_technique="T1566.001",
            remediation='Publish an SPF record authorising only your sending hosts, ending in "-all".',
            confidence=90,
            evidence_source="email",
            fact_kind="fact",
        ))
    elif email.spf_record and not email.spf_all_mechanism:
        permits = (email.published_spf_all_check or {}).get("reconai_policy") == "pass"
        findings.append(Finding(
            category="email", title=(f"SPF permits unmatched senders for {domain}" if permits else
                                     f"SPF record for {domain} lacks an -all/~all policy"),
            severity=Severity.LOW,
            description=("Senders reaching the first all mechanism receive SPF pass. Later mechanisms cannot override it."
                         if permits else "The published SPF fallback does not specify softfail or fail."),
            hostname=domain,
            evidence={"spf": email.spf_record},
            mitre_technique="T1566.001",
            remediation="After validating legitimate senders, place their authorizations before the first all mechanism and set that fallback to -all.",
            confidence=85,
            evidence_source="email",
            fact_kind="fact",
        ))

    # Problems already reported above with fuller context. The previous blanket
    # startswith(("No DMARC", "DMARC", "No SPF", "SPF", ...)) filter silently
    # discarded genuine defects — "exceeds the 10-lookup limit",
    # "include-heavy" and "does not start with 'v=spf1'" were all dropped.
    # Match only the exact phrasings raised above.
    already_reported = {
        "No applicable DMARC record discovered; receiver handling requires validation.",
        "DMARC policy is 'none' — monitoring only, no enforcement.",
        "No SPF record published.",
        "SPF record has no '~all' or '-all' policy; sending authorization requires validation.",
    }
    for problem in email.problems:
        if problem in already_reported:
            continue
        # A permerror-class SPF defect breaks the record outright, so it is not
        # merely "low".
        if "multiple spf" in problem.lower():
            severity = Severity.MEDIUM
            remediation = "Publish exactly one SPF TXT record for the domain, combining authorized senders into that record."
        elif "mechanism" in problem or "v=spf1" in problem:
            severity = Severity.MEDIUM
            remediation = (
                "Correct the SPF record: RFC 7208 permits at most 10 DNS-resolving "
                "mechanisms and requires the version token to be v=spf1."
            )
        elif "test mode" in problem.lower():
            severity = Severity.MEDIUM
            remediation = "Review the DMARC test-mode setting with mail-flow owners and disable it only after legitimate senders have been validated."
        elif "multiple dmarc" in problem.lower():
            severity = Severity.MEDIUM
            remediation = "Publish exactly one valid DMARC TXT record at _dmarc for the domain."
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
            confidence=75,
            evidence_source="email",
            fact_kind="fact",
        ))
    return findings


def analyse_cves(cves: list[CVEMatch]) -> list[Finding]:
    findings: list[Finding] = []
    for cve in cves:
        if cve.applicability == 'NOT_APPLICABLE':
            continue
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
        # A CVSS vector describes the published vulnerability, not whether
        # the fingerprint/CPE match is correct for this deployment.
        strong = cve.applicability == 'APPLICABLE' and cve.match_confidence in {'HIGH', 'MEDIUM'}
        # Legacy candidates retain their earlier identity; new uncertain records
        # stay in the intelligence collection, without becoming strong findings.
        if cve.intelligence_version is not None or cve.supporting_evidence:
            if not strong:
                continue
        cve_confidence = 90 if strong and cve.match_confidence == 'HIGH' else 80 if strong else 60 if cve.matched_cpe else 40
        findings.append(Finding(
            category="cve",
            title=f"{cve.cve_id} affecting {cve.matched_cpe or 'detected software'}",
            severity=severity,
            hostname=cve.hostname,
            port=cve.port,
            description=("Observed product/version matches provider applicability; deployment conditions and exploitability still require validation. " if strong else
                         "Potential CVE match; target applicability and exploitability have not been verified. ")
            + (cve.description or "No description available from the NVD.") + kev_note + exposure,
            cve_id=cve.cve_id,
            cvss_score=cve.cvss_score,
            is_kev=cve.is_kev,
            evidence={"cpe": cve.matched_cpe, "vector": cve.cvss_vector,
                      "published": cve.published, "kev": cve.is_kev,
                      "applicability": cve.applicability if strong else "not_verified", "exploitation": "not_tested",
                      "ip": cve.ip, "port": cve.port, "service_observation_id": cve.service_observation_id,
                      "match_confidence": cve.match_confidence, "explanation": cve.explanation,
                      "freshness": cve.freshness, "cvss_version": cve.cvss_version,
                      "supporting_evidence": cve.supporting_evidence, "kev_status": cve.kev_status},
            mitre_technique="T1190",
            remediation="Apply the vendor patch or upgrade to a fixed version. Verify against the NVD reference for this CVE.",
            confidence=cve_confidence,
            evidence_source="cve",
            fact_kind="inference",
        ))
    # CROSS-PHASE DEPENDENCY FIX: the primary evidence used by scoring cannot
    # depend on provider/endpoint completion order. Retain every extra endpoint.
    findings.sort(key=lambda f: (f.ensure_id(), -f.severity.rank, -f.confidence,
                                -(f.cvss_score or 0), json.dumps(f.evidence, sort_keys=True, default=str)))
    unique = {}
    for finding in findings:
        finding.ensure_id()
        if finding.finding_id in unique:
            existing = unique[finding.finding_id]
            existing.evidence.setdefault('additional_endpoints', []).append(finding.evidence)
        else:
            unique[finding.finding_id] = finding
    return list(unique.values())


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
    unique: dict[str, Finding] = {}
    for finding in findings:
        key = finding.ensure_id()
        existing = unique.get(key)
        if existing is None or finding.sort_key > existing.sort_key:
            unique[key] = finding
    ordered = sorted(unique.values(), key=lambda f: f.sort_key, reverse=True)
    for finding in ordered:
        finding.ensure_id()
    logger.info("Analysis produced %d findings", len(ordered))
    return ordered
