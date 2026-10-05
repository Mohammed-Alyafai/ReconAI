"""Ground-truth scenarios for evaluating ReconAI's analysis layer.

A scenario pairs two things:

* **planted** — weaknesses deliberately present in the synthetic scan, each with
  a distinctive `marker` string that must appear in a finding for it to count as
  detected.
* **clean** — components that are correctly configured. They exist to measure
  *false positives*: a scanner that flags a healthy component is as wrong as one
  that misses a real weakness.

The marker-based match is deliberate: it mirrors how a human auditor confirms a
finding, and it survives cosmetic title rewording that an exact-match harness
would break on.

Every scenario also carries a realistic **attack chain**: an ordered set of hosts
where each weakness is a pivot into the next. Phase 3's path finder is evaluated
against these, so the ground truth is written once and reused.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from reconai.core.models import (
    Asset,
    CVEMatch,
    EmailSecurity,
    PortFinding,
    ScanResult,
    Technology,
    TLSFinding,
)


@dataclass(frozen=True)
class Planted:
    """A weakness known to be present. Detection is expected."""

    key: str
    category: str
    marker: str
    severity: str
    description: str
    host: str | None = None


@dataclass(frozen=True)
class Clean:
    """A correctly configured component, with the severity it should attract.

    `expected_severity` distinguishes two very different outcomes:

    * ``None`` — nothing at all should be raised (a healthy cert, an enforced
      DMARC policy). Any finding is a false positive.
    * ``"info"`` — the item genuinely exists and is genuinely reported, but only
      as informational (a real CVE that is not externally reachable). Raising it
      is *correct*; raising it as CRITICAL would be the defect.
    """

    key: str
    category: str
    marker: str
    description: str
    expected_severity: str | None = None


@dataclass(frozen=True)
class ChainHop:
    """One step of a multi-host attack path, with the pivot that enables it."""

    host: str
    technique: str
    note: str


@dataclass
class Scenario:
    slug: str
    title: str
    summary: str
    result: ScanResult
    planted: list[Planted]
    clean: list[Clean] = field(default_factory=list)
    chain: list[ChainHop] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Scenario 1 — a small business site with a forgotten legacy box
# ---------------------------------------------------------------------------
def _retail_scenario() -> Scenario:
    domain = "retail-demo.com"
    hosts = ["retail-demo.com", "www.retail-demo.com", "shop.retail-demo.com",
             "legacy.retail-demo.com", "mail.retail-demo.com"]

    result = ScanResult(domain=domain)
    result.assets = [
        Asset(hostname=h, ip_addresses=["203.0.113.10"], source="crtsh",
              is_live=True, http_status=200)
        for h in hosts
    ]

    result.ports = [
        PortFinding(host="retail-demo.com", port=443, service="https"),
        PortFinding(host="shop.retail-demo.com", port=443, service="https"),
        # Legacy box: FTP + old PHP. FTP is the pivot onto the internal network.
        PortFinding(host="legacy.retail-demo.com", port=21, service="ftp", version="vsftpd 3.0.3"),
        PortFinding(host="legacy.retail-demo.com", port=80, service="http"),
        PortFinding(host="legacy.retail-demo.com", port=3306, service="mysql", version="5.7.33"),
        PortFinding(host="mail.retail-demo.com", port=25, service="smtp"),
    ]

    result.technologies = [
        Technology(hostname="shop.retail-demo.com", name="wordpress", version="6.4.2",
                   confidence=95, evidence='<meta name="generator" content="WordPress 6.4.2">'),
        Technology(hostname="legacy.retail-demo.com", name="php", version="7.4.33",
                   confidence=90, evidence="X-Powered-By: PHP/7.4.33"),
        Technology(hostname="retail-demo.com", name="nginx", version="1.18.0",
                   confidence=90, evidence="Server: nginx/1.18.0"),
        # Exposed secrets on the legacy box — the critical finding.
        Technology(hostname="legacy.retail-demo.com", name="exposed-dotenv",
                   confidence=95, evidence="/.env -> HTTP 200 + content marker"),
    ]

    result.tls = [
        TLSFinding(hostname="legacy.retail-demo.com", subject="CN=legacy.retail-demo.com",
                   issuer="CN=legacy.retail-demo.com", days_remaining=210,
                   is_self_signed=True, san=["legacy.retail-demo.com"],
                   tls_version="TLSv1.2 / AES256-SHA",
                   problems=["Self-signed certificate — clients cannot verify trust."]),
    ]

    # No SPF, no DMARC, no rua — a realistic small-business mail setup.
    result.email_security = EmailSecurity(
        domain=domain,
        spf_record=None, spf_valid=False, spf_all_mechanism=False,
        dmarc_record=None, dmarc_policy=None, dmarc_subdomain_policy=None,
        mx_records=["mx.retail-demo.com"],
        problems=["No SPF record published.", "No DMARC record published — domain is spoofable."],
    )

    result.cves = [
        CVEMatch(cve_id="CVE-2024-4577", hostname="legacy.retail-demo.com", cvss_score=9.8, severity="CRITICAL", is_kev=True,
                 cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                 description="PHP-CGI argument injection allows remote code execution.",
                 matched_cpe="cpe:2.3:a:php:php:7.4.33:*:*:*:*:*:*:*"),
        CVEMatch(cve_id="CVE-2023-44487", hostname="retail-demo.com", cvss_score=7.5, severity="HIGH", is_kev=True,
                 cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                 description="HTTP/2 Rapid Reset denial of service.",
                 matched_cpe="cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"),
        # Local-only high score: present, but must NOT be graded CRITICAL.
        CVEMatch(cve_id="CVE-2024-0001-LOCAL", hostname="legacy.retail-demo.com", cvss_score=9.8, severity="CRITICAL",
                 is_kev=False,
                 cvss_vector="CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:C/C:H/I:H/A:H",
                 description="Local privilege escalation requiring existing access.",
                 matched_cpe="cpe:2.3:a:mysql:mysql:5.7.33:*:*:*:*:*:*:*"),
    ]

    planted = [
        Planted("ftp-open", "port", "FTP (port 21)", "medium",
                "Cleartext FTP on the legacy host.", host="legacy.retail-demo.com"),
        Planted("mysql-open", "port", "MySQL (port 3306)", "high",
                "MySQL reachable from the internet.", host="legacy.retail-demo.com"),
        Planted("env-exposed", "technology", "Exposed .env", "critical",
                "Secrets file readable over HTTP on the legacy host.",
                host="legacy.retail-demo.com"),
        Planted("self-signed", "tls", "Self-signed", "medium",
                "Legacy host serves a self-signed certificate.", host="legacy.retail-demo.com"),
        Planted("no-spf", "email", "No SPF record", "medium",
                "Domain publishes no SPF record."),
        Planted("no-dmarc", "email", "No DMARC record", "high",
                "Domain publishes no DMARC policy."),
        Planted("php-rce-kev", "cve", "CVE-2024-4577", "critical",
                "PHP-CGI RCE, confirmed exploited."),
        Planted("nginx-dos-kev", "cve", "CVE-2023-44487", "critical",
                "HTTP/2 Rapid Reset, confirmed exploited."),
        # SMTP exposure: a low-severity finding, but still a real one. Declaring
        # it matters — ground truth that omits a correct finding reports the
        # analyzer as wrong, which is worse than having no evaluator at all.
        Planted("smtp-open", "port", "SMTP (port 25)", "low",
                "SMTP reachable from the internet; open-relay risk to verify."),
    ]

    clean = [
        # A correctly configured host must not attract port findings.
        Clean("https-only", "port", "retail-demo.com is reachable on port 443",
              "Main site serves HTTPS only, which is correct."),
        # The local privilege-escalation CVE is genuinely present, but it is not
        # externally reachable, so INFO is the correct grading. A CRITICAL here
        # would mean the reachability logic had regressed.
        Clean("local-cve-not-critical", "cve", "CVE-2024-0001-LOCAL",
              "Local privilege escalation is not internet-reachable; INFO is correct.",
              expected_severity="info"),
    ]

    chain = [
        ChainHop("legacy.retail-demo.com", "T1190",
                 "Exposed .env leaks DB credentials, giving initial access."),
        ChainHop("legacy.retail-demo.com", "T1021.004",
                 "Cleartext FTP exposes a credential-reuse path on the same host."),
        ChainHop("legacy.retail-demo.com", "T1213",
                 "Retrieved credentials reach the MySQL instance on port 3306."),
        ChainHop("mail.retail-demo.com", "T1566",
                 "No SPF or DMARC lets the attacker spoof mail from the domain."),
    ]

    return Scenario(
        slug="retail-legacy",
        title="Small retail site with a forgotten legacy host",
        summary=(
            "A four-host surface where an unmaintained legacy box leaks secrets "
            "over HTTP. Every weakness is individually medium-to-high; chained, "
            "they give unauthenticated access to the database."
        ),
        result=result, planted=planted, clean=clean, chain=chain,
    )


# ---------------------------------------------------------------------------
# Scenario 2 — a well-run company that must NOT be flagged
# ---------------------------------------------------------------------------
def _well_run_scenario() -> Scenario:
    """Adversarial scenario for the false-positive side.

    Everything here is correctly configured. A scanner that raises findings on
    this scenario is producing noise, and noise destroys trust in the whole
    report. This is the scenario that would have caught the login-redirect and
    prose-scraping bugs from review round 1.
    """
    domain = "wellrun-demo.com"
    hosts = ["wellrun-demo.com", "www.wellrun-demo.com", "api.wellrun-demo.com",
             "mail.wellrun-demo.com"]

    result = ScanResult(domain=domain)
    result.assets = [
        Asset(hostname=h, ip_addresses=["203.0.113.20"], source="crtsh",
              is_live=True, http_status=200)
        for h in hosts
    ]
    result.ports = [
        PortFinding(host="wellrun-demo.com", port=443, service="https"),
        PortFinding(host="api.wellrun-demo.com", port=443, service="https"),
        PortFinding(host="mail.wellrun-demo.com", port=443, service="https"),
        PortFinding(host="wellrun-demo.com", port=80, service="http"),
    ]
    result.technologies = [
        # High-confidence but version-free: must NOT generate a CPE, and must
        # not produce a CVE finding.
        Technology(hostname="wellrun-demo.com", name="nginx", confidence=90,
                   evidence="Server: nginx", version=None),
        # Low-confidence framework asset marker: below the CPE confidence floor.
        Technology(hostname="api.wellrun-demo.com", name="react", confidence=60,
                   evidence="asset marker: react"),
    ]
    # A certificate whose SANs DO cover the host it serves, and a long validity.
    result.tls = [
        TLSFinding(hostname="wellrun-demo.com", subject="CN=wellrun-demo.com",
                   issuer="CN=Let's Encrypt E1", days_remaining=240,
                   is_self_signed=False, san=["wellrun-demo.com", "*.wellrun-demo.com"],
                   tls_version="TLSv1.3 / TLS_AES_256_GCM_SHA384", cipher="TLS_AES_256_GCM_SHA384",
                   problems=[]),
    ]
    # Fully enforced mail security, including the rua tag.
    result.email_security = EmailSecurity(
        domain=domain,
        spf_record="v=spf1 include:_spf.google.com ~all",
        spf_valid=True, spf_all_mechanism=True,
        dmarc_record="v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@wellrun-demo.com",
        dmarc_policy="reject", dmarc_subdomain_policy="reject",
        mx_records=["mx1.wellrun-demo.com"],
        problems=[],
    )
    result.cves = []

    clean = [
        Clean("wildcard-san-covers", "tls", "do not cover",
              "A *.wellrun-demo.com SAN validly covers www — must not be flagged."),
        Clean("enforced-dmarc", "email", "No DMARC",
              "p=reject with rua and sp — fully configured."),
        Clean("valid-spf", "email", "No SPF",
              "SPF with ~all is present and valid."),
        Clean("no-exposure-ports", "port", "open to the internet",
              "Only 80/443 are open, which is correct for a public web server."),
        Clean("no-version-no-cve", "cve", "CVE-",
              "No version was detected, so no CVE may be claimed."),
    ]

    return Scenario(
        slug="well-run",
        title="Well-run company with correctly configured security",
        summary=(
            "The false-positive control. Nothing here should be reported. Any "
            "finding raised against this scenario is a defect in the analyzer, "
            "not a weakness in the target."
        ),
        result=result, planted=[], clean=clean,
    )


# ---------------------------------------------------------------------------
# Scenario 3 — a cloud-native host with orchestration exposed
# ---------------------------------------------------------------------------
def _cloud_scenario() -> Scenario:
    domain = "cloud-demo.com"
    hosts = ["cloud-demo.com", "grafana.cloud-demo.com", "k8s.cloud-demo.com"]

    result = ScanResult(domain=domain)
    result.assets = [
        # Two names on one IP: this is the evidence that they are the same
        # machine, which later attack-path reasoning depends on.
        Asset(hostname="cloud-demo.com", ip_addresses=["203.0.113.30"],
              source="crtsh", is_live=True, http_status=200),
        Asset(hostname="grafana.cloud-demo.com", ip_addresses=["203.0.113.30"],
              source="crtsh", is_live=True, http_status=200),
        Asset(hostname="k8s.cloud-demo.com", ip_addresses=["203.0.113.31"],
              source="crtsh", is_live=True, http_status=200),
    ]
    result.ports = [
        PortFinding(host="cloud-demo.com", port=443, service="https"),
        # Grafana's dashboard API — reachable, so it is worth fingerprinted.
        PortFinding(host="grafana.cloud-demo.com", port=3000, service="http"),
        # Orchestration control plane exposed to the internet.
        PortFinding(host="k8s.cloud-demo.com", port=6443, service="https"),
        PortFinding(host="k8s.cloud-demo.com", port=2379, service="etcd"),
    ]
    result.technologies = [
        Technology(hostname="grafana.cloud-demo.com", name="grafana", version="9.5.2",
                   confidence=90, evidence='<meta name="generator" content="Grafana 9.5.2">'),
    ]
    result.tls = []
    result.email_security = EmailSecurity(
        domain=domain, spf_record="v=spf1 -all", spf_valid=True, spf_all_mechanism=True,
        dmarc_record="v=DMARC1; p=reject; rua=mailto:dmarc@cloud-demo.com; pct=100",
        dmarc_policy="reject", dmarc_subdomain_policy="reject",
        mx_records=["mx.cloud-demo.com"], problems=[],
    )
    # Remote and unauthenticated -> must be graded CRITICAL.
    result.cves = [
        CVEMatch(cve_id="CVE-2023-6152", hostname="grafana.cloud-demo.com", cvss_score=9.8, severity="CRITICAL", is_kev=True,
                 cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                 description="Grafana path traversal leading to RCE as an unauthenticated user.",
                 matched_cpe="cpe:2.3:a:grafana:grafana:9.5.2:*:*:*:*:*:*:*"),
    ]

    planted = [
        Planted("k8s-api", "port", "Kubernetes API", "critical",
                "Cluster API server exposed publicly.", host="k8s.cloud-demo.com"),
        Planted("etcd", "port", "etcd", "critical",
                "etcd exposed — holds all cluster secrets.", host="k8s.cloud-demo.com"),
        Planted("grafana-3000", "port", "Grafana", "high",
                "Grafana dashboard reachable from the internet.",
                host="grafana.cloud-demo.com"),
        Planted("grafana-rce", "cve", "CVE-2023-6152", "critical",
                "Unauthenticated Grafana RCE, confirmed exploited."),
    ]

    chain = [
            ChainHop("grafana.cloud-demo.com", "T1190",
                     "Unauthenticated Grafana RCE gives code execution on that pod."),
            ChainHop("grafana.cloud-demo.com", "T1552.001",
                     "Code execution inside the pod yields the mounted service-account token."),
            ChainHop("k8s.cloud-demo.com", "T1610",
                     "The stolen service-account token reaches the API server on the same cluster."),
            ChainHop("k8s.cloud-demo.com", "T1552.001",
                     "Exposed etcd then yields every cluster secret."),
        ]

    return Scenario(
        slug="cloud-native",
        title="Cloud-native host with orchestration control plane exposed",
        summary=(
            "Two hostnames resolve to one IP, and the management plane of a "
            "Kubernetes cluster is reachable from the internet. Tests shared-IP "
            "reasoning and remote-exploitability grading."
        ),
        result=result, planted=planted, clean=[], chain=chain,
    )


SCENARIOS = [_retail_scenario, _well_run_scenario, _cloud_scenario]


def all_scenarios() -> list[Scenario]:
    """Build every scenario. The ScanResult is mutated by the analyzer, so
    scenarios are constructed fresh on each call."""
    return [factory() for factory in SCENARIOS]