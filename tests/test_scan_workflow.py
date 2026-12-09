"""Explicit targets and raw observations must survive the full scan lifecycle."""

import asyncio

from reconai.core import database, orchestrator as orch
from reconai.core.models import Asset, EmailSecurity, PortFinding, ScanResult
from reconai.core.policy import ScanPolicy


def test_no_certificate_records_still_probes_explicit_target(monkeypatch):
    probed = []

    async def discover(_domain):
        return [], []

    async def resolve(hosts):
        return {host: ["8.8.8.8"] for host in hosts}

    async def scan(host, *_args):
        probed.append(host)
        return orch.HostScanResult(hostname=host, ports=[PortFinding(host=host, port=80)],
                                   checks={"ports": "COMPLETED", "http": "COMPLETED", "tls": "NOT_ASSESSED", "technology": "COMPLETED"})

    async def email(domain):
        return EmailSecurity(domain=domain, query_outcomes={"spf": "ABSENT", "dmarc": "ABSENT", "mx": "ABSENT"})

    monkeypatch.setattr(orch, "authorisation_error", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(orch.subdomains, "enumerate_subdomains", discover)
    monkeypatch.setattr(orch, "_resolve_hosts", resolve)
    monkeypatch.setattr(orch, "_run_host_pipeline", scan)
    monkeypatch.setattr(orch.email_security, "analyse_email_security", email)
    result = asyncio.run(orch.run_scan("target.test", use_bruteforce=False, enrich_cves=False))
    assert probed == ["target.test"]
    assert result.assets[0].source == "target"
    assert result.ports[0].port == 80
    assert result.status == "COMPLETED"


def test_single_host_profile_never_expands_scope_or_probes_http_paths():
    policy = ScanPolicy.from_mode("host")
    assert policy.max_hosts == 1
    assert policy.ports == (22, 80, 443)
    assert not policy.use_bruteforce
    assert not policy.discover_subdomains
    assert not policy.probe_http
    assert not policy.enrich_cves


def test_literal_ip_resolution_does_not_perform_dns(monkeypatch):
    async def forbidden_dns(*_args):
        raise AssertionError("IP targets must not need DNS records")

    monkeypatch.setattr(orch.RESOLVER, "resolve", forbidden_dns)
    assert asyncio.run(orch._resolve_hosts(["8.8.8.8"])) == {"8.8.8.8": ["8.8.8.8"]}


def test_raw_services_and_diagnostics_survive_restart_without_risk_findings(tmp_path):
    path = tmp_path / "observations.sqlite3"
    database.init_db(path)
    scan = ScanResult(domain="target.test", assets=[Asset(hostname="target.test")],
                      ports=[PortFinding(host="target.test", port=80, service="http")],
                      email_security=EmailSecurity(domain="target.test"),
                      errors=["CT unavailable; target scan preserved"], status="PARTIAL")
    identifier = database.save_scan(scan, db_path=path)
    database.init_db(path)
    stored = database.get_scan(identifier, db_path=path)
    restored = database.dict_to_result(stored)
    assert stored["observations_available"]
    assert stored["errors"] == scan.errors
    assert not stored["findings"]
    assert restored.ports == scan.ports
    assert restored.email_security == scan.email_security
    assert restored.errors == scan.errors


def test_single_host_worker_skips_web_fingerprinting(monkeypatch):
    async def ports(host, **_kwargs):
        return [PortFinding(host=host, port=80)]

    async def forbidden_fingerprint(*_args, **_kwargs):
        raise AssertionError("Single host profile must not probe HTTP paths")

    monkeypatch.setattr(orch.ports_mod, "scan_host", ports)
    monkeypatch.setattr(orch.tech, "fingerprint_host", forbidden_fingerprint)
    result = asyncio.run(orch._run_host_pipeline(
        "target.test", asyncio.Semaphore(1), (22, 80, 443), ["8.8.8.8"], probe_http=False,
    ))
    assert result.ports[0].port == 80
    assert not result.errors
