"""Offline fresh-scan, persistence and PDF checks for TCP corroboration."""
import asyncio
import ipaddress
import pytest
from reconai.core import database, orchestrator
from reconai.core.models import Asset, ServiceObservation
from reconai.scanners import nmap_check
from tests.test_orchestrator import _stub_discovery
from tests.test_reports_phase12 import pdf_text
from reconai.reports.pdf import render
from reconai.reports.snapshot import Options, capture


@pytest.mark.parametrize("external,expected", [
    ("open", "Agreement"), ("closed", "Disagreement"), ("filtered", "Incomplete coverage"),
    (None, "Incomplete coverage"),
])
def test_fresh_scan_matches_then_saves_and_exports(monkeypatch, tmp_path, external, expected):
    domain = "inventory.example.test"
    ip = "8.8.8.8"  # fixture only: DNS, native checks and the Nmap process are replaced
    _stub_discovery(monkeypatch, [Asset(hostname=domain)])
    async def resolve(hosts):
        return {domain: [ip]}
    async def inspect(host, *args, **kwargs):
        row = ServiceObservation(hostname=host, ip=ip, port=443, state="open")
        return orchestrator.HostScanResult(hostname=host, services=[row])
    calls = []
    async def observed(program, address, ports):
        calls.append((address, ports))
        return {443: external}
    monkeypatch.setattr(orchestrator, "_resolve_hosts", resolve)
    monkeypatch.setattr(orchestrator, "_run_host_pipeline", inspect)
    monkeypatch.setattr(nmap_check, "observe", observed)
    monkeypatch.setattr(nmap_check, "executable", lambda: "fixture")
    result = asyncio.run(orchestrator.run_scan(domain, target_guard=lambda d: d == domain,
        use_bruteforce=False, enrich_cves=False))
    assert calls == [(ipaddress.ip_address(ip), {443})]
    path = tmp_path / "assessment.db"
    database.init_db(path)
    scan_id = database.save_scan(result, db_path=path)
    saved = database.get_scan(scan_id, path)
    assert len(saved["services"]) == 1
    row = saved["services"][0]
    assert row["state"] == "open" and row["nmap_check"]["comparison"] == expected
    assert row["nmap_check"]["observed_at"]
    report = render(capture(scan_id, Options(report_type="technical"), db_path=path))
    text = pdf_text(report)[0]
    assert expected in text
    assert f"Nmap TCP check: {result.health['nmap']}" in text


def test_unavailable_and_unauthorized_do_not_launch(monkeypatch):
    from reconai.core.models import ScanResult
    result = ScanResult(domain="inventory.example.test")
    monkeypatch.setattr(nmap_check, "executable", lambda: "fixture")
    assert "not authorized" in asyncio.run(nmap_check.compare(result, {}, lambda d: False, lambda: False, print))
    monkeypatch.setattr(nmap_check, "executable", lambda: None)
    assert asyncio.run(nmap_check.compare(result, {}, lambda d: True, lambda: False, print)) == "unavailable"

def test_xml_summary_applies_only_to_matching_ip_and_ports():
    address = ipaddress.ip_address("192.0.2.1")
    xml = b"""<nmaprun><host><address addr="192.0.2.1"/><ports>
      <port portid="443" protocol="tcp"><state state="open"/></port>
      <extraports state="closed" count="1"/></ports></host></nmaprun>"""
    assert nmap_check.parse_states(xml, address, {80, 443}) == {80: "closed", 443: "open"}
    assert nmap_check.parse_states(xml, address, {80, 443, 8443}) == {443: "open"}
    assert nmap_check.parse_states(xml, ipaddress.ip_address("192.0.2.2"), {80, 443}) == {}

def test_output_limit_stops_before_end_of_stream():
    class Stream:
        consumed = 0
        async def read(self, n):
            self.consumed += n
            return bytes(n)
    from types import SimpleNamespace
    stream = Stream()
    with pytest.raises(ValueError, match="size limit"):
        asyncio.run(nmap_check._read_output(SimpleNamespace(stdout=stream)))
    assert stream.consumed == 256 * 1024 + 1


def test_cancelled_observation_reaps_the_child(monkeypatch):
    import sys
    launch = asyncio.create_subprocess_exec

    async def run():
        started = asyncio.Event()
        children = []
        async def local_child(*args, **kwargs):
            child = await launch(sys.executable, "-c", "import time; time.sleep(30)", **kwargs)
            children.append(child)
            started.set()
            return child
        monkeypatch.setattr(asyncio, "create_subprocess_exec", local_child)
        operation = asyncio.create_task(nmap_check.observe("fixture", ipaddress.ip_address("127.0.0.1"), {443}))
        await asyncio.wait_for(started.wait(), 5)
        operation.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(operation, 5)
        assert children[0].returncode is not None

    asyncio.run(run())


def test_revocation_during_observation_discards_result(monkeypatch):
    from reconai.core.models import ScanResult
    domain, ip = "inventory.example.test", "8.8.8.8"
    row = ServiceObservation(hostname=domain, ip=ip, port=443, state="open")
    result = ScanResult(domain=domain, services=[row])
    asset = Asset(hostname=domain, ip_addresses=[ip])
    valid = True
    async def simulate(*args):
        nonlocal valid
        valid = False
        return {443: "open"}
    monkeypatch.setattr(nmap_check, "executable", lambda: "fixture")
    monkeypatch.setattr(nmap_check, "observe", simulate)
    status = asyncio.run(nmap_check.compare(result, {domain: asset}, lambda _: valid, lambda: False, print))
    assert status == "interrupted" and result.services[0].nmap_check is None
