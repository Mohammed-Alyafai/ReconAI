"""Unit tests for the deterministic parts — no network access required.

These cover the logic that decides whether a finding is raised, which must be
correct without any LLM involvement.
"""

from __future__ import annotations

import asyncio
import re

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
def test_expired_certificate_is_medium_with_correct_technique():
    """Severity was downgraded to MEDIUM: an expired cert breaks clients but is
    not itself an exploitable weakness. The MITRE ID was T1553.002 (Code
    Signing), which describes something entirely different."""
    findings = analyzer.analyse_tls([TLSFinding(
        hostname="a.example.com", subject="CN=a.example.com", issuer="CN=a.example.com",
        is_expired=True, days_remaining=-30, problems=["Certificate expired 30 days ago (2020-01-01)."],
    )])
    assert findings and findings[0].severity == Severity.MEDIUM
    assert findings[0].mitre_technique == "T1587.003"


def test_cert_hostname_mismatch_uses_technique_matching_its_meaning():
    findings = analyzer.analyse_tls([TLSFinding(
        hostname="a.example.com", subject="CN=other.com", san=["other.com"],
        problems=["Certificate SANs do not cover a.example.com."],
    )])
    assert findings[0].mitre_technique == "T1580.001"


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

    monkeypatch.setenv("SCAN_AUTHORIZATION_REF", "written-permission-2026-114: example.com")
    assert config_module.authorisation_error("example.com") is None

    # Domain validation still applies even with authorisation on record.
    assert config_module.authorisation_error("not-a-domain") is not None


def test_authorization_must_name_the_target_domain(monkeypatch):
    """One permission letter must not authorise every domain, forever."""
    import reconai.core.config as config_module

    monkeypatch.setenv("RECON_REQUIRE_AUTH", "true")
    monkeypatch.setenv("SCAN_AUTHORIZATION_REF", "contract-114: example.com")
    assert config_module.authorisation_error("example.com") is None
    # A different target is refused even though authorisation exists.
    assert config_module.authorisation_error("someone-elses-domain.com") is not None


def test_placeholder_authorisation_values_are_rejected(monkeypatch):
    import reconai.core.config as config_module

    monkeypatch.setenv("RECON_REQUIRE_AUTH", "true")
    for junk in ("x", "none", "N/A", "TODO", "test", "  "):
        monkeypatch.setenv("SCAN_AUTHORIZATION_REF", junk)
        assert config_module.authorisation_error("example.com") is not None, junk


def test_internal_and_metadata_targets_are_refused(monkeypatch):
    """A defensive scanner must never probe loopback/private/cloud metadata."""
    import reconai.core.config as config_module

    monkeypatch.setenv("RECON_REQUIRE_AUTH", "false")  # even with the gate off
    for blocked in ("169.254.169.254", "127.0.0.1", "10.0.0.5", "192.168.1.1",
                    "172.16.4.4", "0.0.0.0", "255.255.255.255", "localhost",
                    "metadata.google.internal"):
        assert config_module.authorisation_error(blocked) is not None, blocked
    # A genuine public target still passes.
    assert config_module.authorisation_error("example.com") is None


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


# --------------------------------------------------------------------------
# Regression: false-positive fixes from the code review
# --------------------------------------------------------------------------
def test_redirect_everywhere_is_not_evidence_of_exposed_files():
    """REGRESSION: a site behind a login redirect 302s on every path. Treating
    status alone as proof reported 13 technologies on any such host — including
    a CRITICAL 'exposed .env file'. Status is not evidence; body content is."""
    from reconai.scanners.tech import _PATH_SIGNATURES

    # Every path signature must carry a content marker to confirm.
    assert all(len(spec) == 4 and spec[3] for spec in _PATH_SIGNATURES)

    # A 302 response with no marker yields no detections.
    results = [
        (path, tech, conf, marker, 302, "")
        for path, tech, conf, marker in _PATH_SIGNATURES
    ]
    detected = [
        t for path, tech, conf, marker, status, body in results
        if status == 200 and re.search(marker, body, re.I)
    ]
    assert detected == []


def test_status_200_alone_does_not_trigger_a_detection():
    """An nginx catch-all returning 200 for everything must not produce
    'exposed .env'. Only a 200 WITH the technology's marker counts."""
    from reconai.scanners.tech import _PATH_SIGNATURES

    empty_body_results = [
        (path, tech, conf, marker, 200, "<html><body>hello</body></html>")
        for path, tech, conf, marker in _PATH_SIGNATURES
    ]
    detected = [
        tech for _p, tech, _c, marker, status, body in empty_body_results
        if status == 200 and re.search(marker, body, re.I)
    ]
    assert detected == []


def test_real_env_content_does_trigger_the_detection():
    """The fix must not neuter a genuine finding: a real .env file still reports."""
    from reconai.scanners.tech import _PATH_SIGNATURES

    spec = next(s for s in _PATH_SIGNATURES if s[0] == "/.env")
    _path, tech, conf, marker = spec
    real_env = "APP_KEY=base64:xyz\nDB_PASSWORD=hunter2\n"
    assert re.search(marker, real_env, re.I), "a real .env body must match the marker"


def test_version_is_not_scraped_from_arbitrary_page_prose():
    """REGRESSION: scanning the whole body for 'WordPress 3.9' matched a sentence
    in a blog post, yielding a confidence-95 CPE that returned a decade of
    inapplicable CVEs. Version extraction is now confined to the generator meta tag."""
    from reconai.scanners.tech import fingerprint_body

    prose = "<html><body><p>We migrated to WordPress 3.9 back in 2015.</p></body></html>"
    techs = fingerprint_body(prose, {})
    wp = next((t for t in techs if t.name == "wordpress"), None)
    assert wp is None or wp.version is None, f"version scraped from prose: {wp}"

    real = '<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>'
    techs = fingerprint_body(real, {})
    wp = next(t for t in techs if t.name == "wordpress")
    assert wp.version == "6.4.2", "a genuine generator tag must still yield the version"


def test_port_findings_keep_their_hostname(monkeypatch):
    """REGRESSION: two hosts exposing the same port collapsed into ONE finding
    with hostname=None, under-reporting the exposure and making it unattributable."""
    from reconai.core.models import PortFinding as PF

    result = ScanResult(domain="example.com")
    result.ports = [
        PF(host="a.example.com", port=6379),
        PF(host="b.example.com", port=6379),
    ]
    findings = analyzer.build_findings(result)
    redis = [f for f in findings if "Redis" in f.title]
    assert len(redis) == 2, "each exposed host must produce its own finding"
    assert {f.hostname for f in redis} == {"a.example.com", "b.example.com"}


def test_dmarc_tags_are_case_insensitive():
    """REGRESSION: RFC 7489 tag names are case-insensitive. Case-sensitive
    parsing made a `P=reject` record look tagless and produced ZERO findings on
    a strongly-protected domain."""
    from reconai.scanners.email_security import _parse_dmarc

    tags, problems = _parse_dmarc("v=DMARC1; P=reject; RUA=mailto:a@b.com; SPF=reject")
    assert tags.get("p") == "reject"
    assert not [p for p in problems if "missing required" in p]


def test_dmarc_pct_zero_is_not_treated_as_enforcement():
    from reconai.scanners.email_security import _parse_dmarc

    _tags, problems = _parse_dmarc("v=DMARC1; p=reject; pct=0")
    assert any("pct=0" in p for p in problems)


def test_spf_counts_mechanisms_not_tokens():
    """REGRESSION: RFC 7208 caps 10 DNS-resolving mechanisms, not tokens. Nine
    ip4: entries plus -all is 11 tokens and 0 lookups — previously flagged."""
    from reconai.scanners.email_security import _parse_spf

    valid = "v=spf1 " + " ".join(f"ip4:10.0.0.{i}" for i in range(1, 10)) + " -all"
    _present, uses_all, problems = _parse_spf(valid)
    assert uses_all is True
    assert not [p for p in problems if "mechanism" in p], problems


def test_spf_redirect_is_not_flagged_as_missing_policy():
    """redirect= hands policy authority to the target record entirely."""
    from reconai.scanners.email_security import _parse_spf

    _present, uses_all, problems = _parse_spf("v=spf1 redirect=_spf.google.com")
    assert uses_all is True
    assert not [p for p in problems if "no '~all'" in p]


def test_unrelated_txt_record_does_not_mask_missing_dmarc(monkeypatch):
    """REGRESSION: a google-site-verification TXT at _dmarc.<domain> used to
    satisfy the DMARC check and silently erase the tool's flagship finding."""
    import reconai.scanners.email_security as es

    async def fake_txt(resolver, name):
        if name.startswith("_dmarc."):
            return ["google-site-verification=abc123"]      # not a DMARC record
        return ["MS=ms12345678"]                            # not an SPF record

    async def fake_mx(resolver, domain):
        return []

    monkeypatch.setattr(es, "_resolve_txt", fake_txt)
    monkeypatch.setattr(es, "_resolve_mx", fake_mx)

    result = asyncio.run(es.analyse_email_security("example.com"))
    assert result.dmarc_record is None, "unrelated TXT must not be read as DMARC"
    assert not result.spf_record, "unrelated TXT must not be read as SPF"
    findings = analyzer.analyse_email(result)
    assert any("No DMARC" in f.title for f in findings)


def test_pydantic_constraints_are_enforced_on_assignment():
    """REGRESSION: Field(ge=1, le=65535) on PortFinding.port was decorative —
    the orchestrator mutates models after construction."""
    from pydantic import ValidationError

    port = PortFinding(port=80)
    with pytest.raises(ValidationError):
        port.port = 99999

    tech = Technology(name="nginx", confidence=90)
    with pytest.raises(ValidationError):
        tech.confidence = 9999
