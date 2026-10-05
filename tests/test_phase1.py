"""Unit tests for the deterministic parts — no network access required.

These cover the logic that decides whether a finding is raised, which must be
correct without any LLM involvement.
"""

from __future__ import annotations

import pytest

from reconai.core import analyzer, database
from reconai.core.models import (
    CVEMatch,
    EmailSecurity,
    Finding,
    PortFinding,
    ScanResult,
    Severity,
    Technology,
    TLSFinding,
)


# --------------------------------------------------------------------------
# Subdomain parsing
# --------------------------------------------------------------------------
def test_crtsh_parser_strips_wildcards_and_filters_scope():
    from reconai.scanners.subdomains import parse_crtsh

    payload = [
        {"name_value": "*.example.com\nwww.example.com"},
        {"name_value": "api.example.com"},
        {"name_value": "evil.other.com"},          # out of scope — must be dropped
        {"name_value": "www.example.com"},          # duplicate
        {"name_value": "bad_host!.example.com"},    # invalid label
    ]
    assets = parse_crtsh(payload, "example.com")
    hosts = sorted(a.hostname for a in assets)
    assert hosts == ["api.example.com", "example.com", "www.example.com"]


def test_merge_assets_prefers_live_source_and_unions_ips():
    from reconai.scanners.subdomains import merge_assets
    from reconai.core.models import Asset

    ct = [Asset(hostname="a.example.com", source="crtsh")]
    bf = [Asset(hostname="a.example.com", source="bruteforce",
                ip_addresses=["1.2.3.4"], is_live=True)]
    merged = merge_assets(ct, bf)
    assert len(merged) == 1
    assert merged[0].is_live is True
    assert merged[0].ip_addresses == ["1.2.3.4"]


# --------------------------------------------------------------------------
# Service identification
# --------------------------------------------------------------------------
def test_guess_service_uses_port_then_banner():
    from reconai.scanners.ports import guess_service

    assert guess_service(6379)[0] == "redis"
    assert guess_service(443)[0] == "https"
    name, version = guess_service(80, "Server: nginx/1.24.0")
    assert name == "nginx" and version == "1.24.0"
    name, version = guess_service(22, "SSH-2.0-OpenSSH_9.6p1")
    assert name == "ssh" and version == "9.6p1"


# --------------------------------------------------------------------------
# Email security parsing
# --------------------------------------------------------------------------
def test_missing_dmarc_is_high_severity():
    result = analyzer.analyse_email(EmailSecurity(domain="example.com"))
    dmarc = [f for f in result if "DMARC" in f.title]
    assert dmarc, "missing DMARC must be reported"
    assert dmarc[0].severity == Severity.HIGH


def test_spf_without_all_is_low_not_high():
    result = analyzer.analyse_email(EmailSecurity(
        domain="example.com", spf_record="v=spf1 include:_spf.google.com", spf_valid=True,
        dmarc_record="v=DMARC1; p=reject; rua=mailto:a@b.com; sp=reject",
        dmarc_policy="reject", dmarc_subdomain_policy="reject",
    ))
    titles = [f.title for f in result]
    assert any("lacks an -all" in t for t in titles)
    assert not any("No DMARC" in t for t in titles)


def test_dmarc_reject_produces_no_policy_finding():
    result = analyzer.analyse_email(EmailSecurity(
        domain="example.com", spf_record="v=spf1 -all", spf_valid=True, spf_all_mechanism=True,
        dmarc_record="v=DMARC1; p=reject; rua=mailto:a@b.com; sp=reject",
        dmarc_policy="reject", dmarc_subdomain_policy="reject",
        mx_records=["mx.example.com"],
    ))
    assert [f for f in result if f.severity in (Severity.HIGH, Severity.MEDIUM)] == []


# --------------------------------------------------------------------------
# Port risk rules
# --------------------------------------------------------------------------
def test_exposed_redis_and_rdp_are_critical():
    findings = analyzer.analyse_ports([PortFinding(port=6379), PortFinding(port=3389)])
    by_port = {f.port: f for f in findings}
    assert by_port[6379].severity == Severity.CRITICAL
    assert by_port[3389].severity == Severity.CRITICAL


def test_common_web_ports_produce_no_findings():
    findings = analyzer.analyse_ports([PortFinding(port=80), PortFinding(port=443)])
    assert findings == []


# --------------------------------------------------------------------------
# CVE severity banding, including the KEV override
# --------------------------------------------------------------------------
def test_kev_overrides_cvss_severity():
    low_but_exploited = analyzer.analyse_cves([CVEMatch(cve_id="CVE-2020-0001", cvss_score=5.3)])
    assert low_but_exploited[0].severity == Severity.MEDIUM
    kev = analyzer.analyse_cves([CVEMatch(cve_id="CVE-2020-0001", cvss_score=5.3, is_kev=True)])
    assert kev[0].severity == Severity.CRITICAL
    assert "actively exploited" in kev[0].description


# --------------------------------------------------------------------------
# Risk scoring
# --------------------------------------------------------------------------
def test_risk_score_is_capped_and_kev_dominates():
    noisy = ScanResult(domain="x.com")
    noisy.findings = [Finding(category="port", title="t", severity=Severity.LOW,
                              description="") for _ in range(500)]
    assert database.compute_risk_score(noisy) == 100

    kev_heavy = ScanResult(domain="x.com")
    kev_heavy.findings = [Finding(category="cve", title="t", severity=Severity.HIGH,
                                  description="", is_kev=True) for _ in range(3)]
    mild = ScanResult(domain="x.com")
    mild.findings = [Finding(category="port", title="t", severity=Severity.MEDIUM,
                             description="") for _ in range(3)]
    assert database.compute_risk_score(kev_heavy) > database.compute_risk_score(mild)


# --------------------------------------------------------------------------
# Technology exposure rules
# --------------------------------------------------------------------------
def test_exposed_dotenv_is_critical_with_credential_rotation_advice():
    findings = analyzer.analyse_technologies([
        Technology(name="exposed-dotenv", confidence=95, evidence="/.env -> HTTP 200", hostname="a.example.com")
    ])
    assert findings[0].severity == Severity.CRITICAL
    assert "rotate" in findings[0].remediation.lower()


def test_ordinary_technology_is_not_a_finding():
    assert analyzer.analyse_technologies([Technology(name="nginx", version="1.24.0")]) == []


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------
def test_expired_certificate_is_high_severity():
    findings = analyzer.analyse_tls([TLSFinding(
        hostname="a.example.com", subject="CN=a.example.com", issuer="CN=a.example.com",
        is_expired=True, days_remaining=-30, problems=["Certificate expired 30 days ago (2020-01-01)."],
    )])
    assert findings and findings[0].severity == Severity.HIGH


# --------------------------------------------------------------------------
# Ordering and dedup
# --------------------------------------------------------------------------
def test_build_findings_sorts_by_urgency_and_dedups():
    result = ScanResult(domain="example.com")
    result.ports = [PortFinding(port=6379), PortFinding(port=3389)]
    result.technologies = [Technology(name="exposed-dotenv", evidence="/.env -> 200")]
    result.email_security = EmailSecurity(domain="example.com")
    findings = analyzer.build_findings(result)
    assert [f.severity.rank for f in findings] == sorted(
        [f.severity.rank for f in findings], reverse=True)
    assert len({(f.category, f.title) for f in findings}) == len(findings)


# --------------------------------------------------------------------------
# CPE generation
# --------------------------------------------------------------------------
def test_cpe_requires_a_known_product_and_a_version():
    from reconai.scanners.cve import build_cpe

    assert build_cpe("nginx", "1.24.0") == "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
    assert build_cpe("nginx", None) is None       # no version -> no CPE
    assert build_cpe("some-unknown-thing", "1.0") is None


# --------------------------------------------------------------------------
# Authorisation gate
# --------------------------------------------------------------------------
def test_scan_is_refused_without_authorization(monkeypatch):
    """Config is frozen, so patch the env and re-invoke the gate directly."""
    import reconai.core.config as config_module

    monkeypatch.setenv("SCAN_AUTHORIZATION_REF", "")
    monkeypatch.setenv("RECON_REQUIRE_AUTH", "true")
    assert config_module.authorisation_error("example.com") is not None

    monkeypatch.setenv("SCAN_AUTHORIZATION_REF", "written-permission-2026-114")
    assert config_module.authorisation_error("example.com") is None

    # Domain validation still applies even with authorisation on record.
    assert config_module.authorisation_error("not-a-domain") is not None


def test_authorization_gate_can_be_disabled_for_lab_targets(monkeypatch):
    import reconai.core.config as config_module

    monkeypatch.setenv("SCAN_AUTHORIZATION_REF", "")
    monkeypatch.setenv("RECON_REQUIRE_AUTH", "false")
    assert config_module.authorisation_error("example.com") is None


# --------------------------------------------------------------------------
# Persistence and history diffing
# --------------------------------------------------------------------------
@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "test.db"
    database.init_db(path)
    return path


def test_scan_roundtrip_and_diff(db):
    first = ScanResult(domain="example.com", assets=[], findings=[
        Finding(category="port", title="Redis open", severity=Severity.CRITICAL, description=""),
        Finding(category="email", title="No DMARC", severity=Severity.HIGH, description=""),
    ])
    first_id = database.save_scan(first, "ref-1", db)

    second = ScanResult(domain="example.com", assets=[], findings=[
        Finding(category="port", title="Redis open", severity=Severity.CRITICAL, description=""),
    ])
    second_id = database.save_scan(second, "ref-1", db)

    assert database.get_scan(first_id, db)["finding_count"] == 2
    delta = database.compare_scans(first_id, second_id, db)
    assert len(delta["resolved_findings"]) == 1      # DMARC fixed
    assert delta["persistent_findings"] == 1          # Redis still there
    assert delta["risk_score_delta"] < 0              # risk went down


def test_missing_scan_returns_none(db):
    assert database.get_scan(9999, db) is None

# --------------------------------------------------------------------------
# TLS wildcard SAN coverage (regression: *.example.com DOES cover www)
# --------------------------------------------------------------------------
def test_wildcard_san_covers_single_label_subdomain():
    from reconai.scanners.tls import _san_covers_host

    assert _san_covers_host(["*.example.com"], "www.example.com", None) is True
    assert _san_covers_host(["*.example.com"], "example.com", None) is False
    # A wildcard covers exactly one label, not two.
    assert _san_covers_host(["*.example.com"], "a.b.example.com", None) is False


def test_exact_san_and_cn_fallback():
    from reconai.scanners.tls import _san_covers_host

    assert _san_covers_host(["example.com", "www.example.com"], "www.example.com", None) is True
    assert _san_covers_host([], "a.example.com", "CN=a.example.com") is True
    assert _san_covers_host(["other.com"], "a.example.com", "CN=other.com") is False


def test_certspotter_parser_filters_scope():
    from reconai.scanners.subdomains import parse_certspotter

    payload = [
        {"dns_names": ["*.example.com", "example.com"]},
        {"dns_names": ["api.example.com"]},
        {"dns_names": ["unrelated.org"]},
    ]
    hosts = sorted(a.hostname for a in parse_certspotter(payload, "example.com"))
    assert hosts == ["api.example.com", "example.com"]
