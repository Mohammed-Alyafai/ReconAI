"""End-to-end pipeline behavior with all external services replaced."""

import asyncio
import threading

from reconai.core.models import Asset, CVEMatch, EmailSecurity
from reconai.core.orchestrator import HostScanResult
from reconai.core import orchestrator as orch


def _stub_discovery(monkeypatch, assets):
    async def discover(_domain):
        return assets, []

    async def email_check(domain):
        return EmailSecurity(domain=domain, query_outcomes={"spf": "ABSENT", "dmarc": "ABSENT", "mx": "ABSENT"})

    monkeypatch.setattr(orch.subdomains, "enumerate_subdomains", discover)
    monkeypatch.setattr(orch.email_security, "analyse_email_security", email_check)
    monkeypatch.setattr(orch, "authorisation_error", lambda *_args, **_kwargs: None)


def test_successful_dns_resolution_is_reported_as_healthy(monkeypatch):
    asset = Asset(hostname="api.example.test")
    _stub_discovery(monkeypatch, [asset])

    async def resolve(_hosts):
        return {host: ["8.8.8.8"] for host in _hosts}

    async def scan(hostname, _semaphore, _ports=None, _addresses=None):
        return HostScanResult(hostname=hostname, checks={"ports": "COMPLETED", "http": "COMPLETED", "tls": "NOT_ASSESSED", "technology": "COMPLETED"})

    monkeypatch.setattr(orch, "_resolve_hosts", resolve)
    monkeypatch.setattr(orch, "_run_host_pipeline", scan)

    result = asyncio.run(orch.run_scan(
        "example.test", use_bruteforce=False, enrich_cves=False,
    ))

    assert result.assets[0].ip_addresses == ["8.8.8.8"]
    assert result.health["dns"] == "ok"
    assert result.status == "COMPLETED"


def test_private_dns_answer_is_never_probed_and_makes_result_partial(monkeypatch):
    _stub_discovery(monkeypatch, [Asset(hostname="redirected.example.test")])

    async def resolve(_hosts):
        return {"redirected.example.test": ["127.0.0.1"]}

    async def forbidden_scan(*_args, **_kwargs):
        raise AssertionError("non-public DNS answers must not reach active scanners")

    monkeypatch.setattr(orch, "_resolve_hosts", resolve)
    monkeypatch.setattr(orch, "_run_host_pipeline", forbidden_scan)

    result = asyncio.run(orch.run_scan(
        "example.test", use_bruteforce=False, enrich_cves=False,
    ))

    assert [asset.hostname for asset in result.assets] == ["example.test"]
    assert result.health["dns"] == "blocked"
    assert result.status == "PARTIAL"
    assert any("non-public IP" in error for error in result.errors)


def test_failed_host_is_reported_without_discarding_scan(monkeypatch):
    _stub_discovery(monkeypatch, [Asset(hostname="api.example.test")])

    async def fail(_hostname, _semaphore):
        raise RuntimeError("test probe failure")

    monkeypatch.setattr(orch, "_run_host_pipeline", fail)

    result = asyncio.run(orch.run_scan(
        "example.test", use_bruteforce=False, resolve_dns=False, enrich_cves=False,
    ))

    assert result.status == "PARTIAL"
    assert any("api.example.test: host pipeline failed" in error for error in result.errors)
    assert result.email_security is not None


def test_host_pipeline_surfaces_per_port_probe_errors(monkeypatch):
    async def port_scan(_host, **kwargs):
        kwargs["errors"].append("Port 443 probe failed unexpectedly")
        return []

    async def fingerprint(*_args, **_kwargs):
        return [], None, None, None

    monkeypatch.setattr(orch.ports_mod, "scan_host", port_scan)
    monkeypatch.setattr(orch.tech, "fingerprint_host", fingerprint)

    result = asyncio.run(orch._run_host_pipeline(
        "api.example.test", asyncio.Semaphore(1), addresses=["8.8.8.8"],
    ))

    assert result.errors == ["Port 443 probe failed unexpectedly"]


def test_cve_dedupe_handles_missing_hosts():
    matches = [
        CVEMatch(cve_id="CVE-2025-1234"),
        CVEMatch(cve_id="cve-2025-1234"),
        CVEMatch(cve_id="CVE-2025-1234", hostname="api.example.test"),
    ]

    unique = orch._dedupe_cve_matches(matches)

    assert [(item.cve_id, item.hostname) for item in unique] == [
        ("CVE-2025-1234", None),
        ("CVE-2025-1234", "api.example.test"),
    ]


def test_cancellation_interrupts_stalled_discovery(monkeypatch):
    started = asyncio.Event()
    cancelled_cleanup = asyncio.Event()
    state = {"cancel": False}

    async def stalled_discovery(_domain):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled_cleanup.set()

    monkeypatch.setattr(orch.subdomains, "enumerate_subdomains", stalled_discovery)
    monkeypatch.setattr(orch, "authorisation_error", lambda *_args, **_kwargs: None)

    async def run():
        task = asyncio.create_task(orch.run_scan(
            "example.test", use_bruteforce=False, enrich_cves=False,
            is_cancelled=lambda: state["cancel"],
        ))
        await started.wait()
        began = asyncio.get_running_loop().time()
        state["cancel"] = True
        result = await asyncio.wait_for(task, timeout=0.5)
        return result, asyncio.get_running_loop().time() - began

    result, elapsed = asyncio.run(run())

    assert cancelled_cleanup.is_set()
    assert elapsed < 0.4
    assert result.status == "PARTIAL"
    assert result.health["ct"] == "cancelled"
    assert result.health["dns"] == "cancelled"


def test_cancellation_interrupts_stalled_email_stage(monkeypatch):
    started = asyncio.Event()
    cancelled_cleanup = asyncio.Event()
    state = {"cancel": False}
    _stub_discovery(monkeypatch, [])

    async def stalled_email(_domain):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled_cleanup.set()

    monkeypatch.setattr(orch.email_security, "analyse_email_security", stalled_email)

    async def run():
        task = asyncio.create_task(orch.run_scan(
            "example.test", use_bruteforce=False, resolve_dns=False, enrich_cves=False,
            is_cancelled=lambda: state["cancel"],
        ))
        await started.wait()
        began = asyncio.get_running_loop().time()
        state["cancel"] = True
        result = await asyncio.wait_for(task, timeout=0.5)
        return result, asyncio.get_running_loop().time() - began

    result, elapsed = asyncio.run(run())

    assert cancelled_cleanup.is_set()
    assert elapsed < 0.4
    assert result.status == "PARTIAL"
    assert result.health["email"] == "cancelled"
    assert any("Email security checks cancelled" in error for error in result.errors)


def test_cancellation_interrupts_stalled_cve_enrichment(monkeypatch):
    lookup_started = threading.Event()
    state = {"cancel": False}
    _stub_discovery(monkeypatch, [Asset(hostname="api.example.test")])

    async def host_scan(hostname, _semaphore):
        from reconai.core.models import Technology
        if hostname != "api.example.test":
            # The explicit root is also scanned. Give only the planted API host
            # these technologies so cache preservation is independent of task order.
            return HostScanResult(hostname=hostname)
        return HostScanResult(hostname=hostname, technologies=[
            Technology(hostname=hostname, name="wordpress", version="6.5", confidence=95),
            Technology(hostname=hostname, name="nginx", version="1.25", confidence=95),
        ])

    class KEV:
        loaded = True
        freshness = 'FRESH_CACHE'
        fetched_at = '2026-10-12T00:00:00+00:00'
        source = 'fixture'
        catalog_version = 'fixture'
        note = ''
        def load(self):
            return True

        def is_kev(self, _cve_id):
            return False

        def lookup(self, _cve_id):
            return None

    class NVD:
        viable = True
        note = None
        rate_limited = False

        def query(self, cpe, **kwargs):
            if ':wordpress:' in cpe:
                return dict(provider='NVD', state='CACHE_HIT', freshness='FRESH_CACHE', query_key=cpe,
                    records=[{'cve_id': 'CVE-2025-1234', 'cvss_score': 8.1, 'severity': 'high',
                              'description': 'cached regression evidence'}])
            lookup_started.set()
            # Simulate a synchronous third-party request that has not returned.
            threading.Event().wait(0.35)
            return dict(provider='NVD', state='SUCCESS', freshness='LIVE', records=[])

    monkeypatch.setattr(orch, "_run_host_pipeline", host_scan)
    monkeypatch.setattr(orch.cve_mod, "KEVCache", KEV)
    monkeypatch.setattr(orch.cve_mod, "NVDClient", NVD)

    def get_cached_cves(cpe):
        if ":wordpress:" in cpe:
            return [{
                "cve_id": "CVE-2025-1234", "cvss_score": 8.1,
                "severity": "high", "description": "cached regression evidence",
            }]
        return None

    monkeypatch.setattr(orch.database, "get_cve_cache", get_cached_cves)

    async def run():
        task = asyncio.create_task(orch.run_scan(
            "example.test", use_bruteforce=False, resolve_dns=False,
            enrich_cves=True, is_cancelled=lambda: state["cancel"],
        ))
        for _ in range(100):
            if lookup_started.is_set():
                break
            await asyncio.sleep(0.005)
        assert lookup_started.is_set(), "scan must reach the NVD lookup"
        began = asyncio.get_running_loop().time()
        state["cancel"] = True
        result = await asyncio.wait_for(task, timeout=0.3)
        return result, asyncio.get_running_loop().time() - began

    result, elapsed = asyncio.run(run())

    assert elapsed < 0.25
    assert result.status == "PARTIAL"
    assert result.health["nvd"] == "cancelled"
    assert any("CVE lookup cancelled" in error for error in result.errors)
    assert [match.cve_id for match in result.cves] == ["CVE-2025-1234"]
