"""Nmap comparison across every approved host (December 2026 hardening)."""
import asyncio
import ipaddress
import time

import pytest

from reconai.core.models import Asset, ScanResult, ServiceObservation
from reconai.scanners import nmap_check

ROOT = "inventory.example.test"


def _scan():
    rows = [
        ServiceObservation(hostname=ROOT, ip="8.8.8.8", port=443, state="open"),
        ServiceObservation(hostname=ROOT, ip="8.8.8.8", port=22, state="closed"),
        ServiceObservation(hostname="www." + ROOT, ip="8.8.8.8", port=80, state="open"),
        ServiceObservation(hostname="api." + ROOT, ip="1.1.1.1", port=443, state="unknown"),
        ServiceObservation(hostname="other.example.org", ip="9.9.9.9", port=443, state="open"),
    ]
    assets = {
        ROOT: Asset(hostname=ROOT, ip_addresses=["8.8.8.8"]),
        "www." + ROOT: Asset(hostname="www." + ROOT, ip_addresses=["8.8.8.8"]),
        "api." + ROOT: Asset(hostname="api." + ROOT, ip_addresses=["1.1.1.1"]),
        "other.example.org": Asset(hostname="other.example.org", ip_addresses=["9.9.9.9"]),
    }
    return ScanResult(domain=ROOT, services=rows), assets


def _guard(name):
    return name == ROOT or name.endswith("." + ROOT)


@pytest.fixture
def fixture_nmap(monkeypatch):
    monkeypatch.setattr(nmap_check, "executable", lambda: "fixture")
    calls = []
    answers = {"8.8.8.8": {443: "open", 22: "open", 80: "open"}, "1.1.1.1": {443: "open"}}

    async def observed(program, address, ports):
        calls.append((str(address), set(ports)))
        return {port: answers[str(address)].get(port) for port in ports}

    monkeypatch.setattr(nmap_check, "observe", observed)
    return calls


def test_every_approved_host_is_checked_once_per_ip(fixture_nmap):
    result, assets = _scan()
    status = asyncio.run(nmap_check.compare(result, assets, _guard, lambda: False, lambda *a: None))
    # One Nmap run per IP, with the union of ports measured on that IP.
    assert sorted(fixture_nmap) == [("1.1.1.1", {443}), ("8.8.8.8", {22, 80, 443})]
    by_key = {(r.hostname, r.port): r.nmap_check for r in result.services}
    assert by_key[(ROOT, 443)]["comparison"] == "Agreement"
    assert by_key[(ROOT, 22)]["comparison"] == "Disagreement"  # ReconAI closed, Nmap open
    assert by_key[("www." + ROOT, 80)]["comparison"] == "Agreement"
    assert by_key[("api." + ROOT, 443)]["comparison"] == "Incomplete coverage"  # ReconAI unknown
    # A host outside the approved scope is never sent to Nmap.
    assert by_key[("other.example.org", 443)] is None
    assert status.startswith("partial")
    assert "2 agree, 1 disagree, 1 incomplete across 3 host(s)" in status


def test_address_limit_marks_rest_not_checked(fixture_nmap, monkeypatch):
    monkeypatch.setattr(nmap_check, "MAX_ADDRESSES", 1)
    result, assets = _scan()
    asyncio.run(nmap_check.compare(result, assets, _guard, lambda: False, lambda *a: None))
    assert len(fixture_nmap) == 1
    skipped = [r.nmap_check for r in result.services if r.nmap_check and r.nmap_check["state"] == "not checked"]
    assert skipped and all("address limit" in c["note"] for c in skipped)


def test_time_budget_marks_unstarted_addresses(fixture_nmap):
    result, assets = _scan()
    status = asyncio.run(nmap_check.compare(result, assets, _guard, lambda: False, lambda *a: None,
                                            deadline=time.monotonic() - 1))
    assert fixture_nmap == []
    checked = [r.nmap_check for r in result.services if r.nmap_check]
    assert checked and all(c["note"] == "Nmap time budget reached" for c in checked)
    assert status.startswith("partial")


def test_cancellation_discards_all_labels(fixture_nmap):
    result, assets = _scan()
    status = asyncio.run(nmap_check.compare(result, assets, _guard, lambda: True, lambda *a: None))
    assert status == "interrupted"
    assert all(r.nmap_check is None for r in result.services)


def test_nmap_failure_is_incomplete_not_disagreement(monkeypatch):
    monkeypatch.setattr(nmap_check, "executable", lambda: "fixture")

    async def broken(*args):
        raise ValueError("Nmap did not return a usable result")

    monkeypatch.setattr(nmap_check, "observe", broken)
    result, assets = _scan()
    status = asyncio.run(nmap_check.compare(result, assets, _guard, lambda: False, lambda *a: None))
    labels = {r.nmap_check["comparison"] for r in result.services if r.nmap_check}
    assert labels == {"Incomplete coverage"}
    assert status.startswith("partial")


@pytest.mark.parametrize("native,nmap,expected", [
    ("open", "open", "Agreement"), ("closed", "closed", "Agreement"),
    ("open", "closed", "Disagreement"), ("open", "filtered", "Incomplete coverage"),
    ("unknown", "open", "Incomplete coverage"), ("open", None, "Incomplete coverage"),
    ("open", "weird", "Incomplete coverage"),
])
def test_decision_rules(native, nmap, expected):
    assert nmap_check.decide(native, nmap)[1] == expected


def test_observe_uses_connect_scan_with_one_retry(monkeypatch):
    seen = {}

    async def fake_exec(*args, **kwargs):
        seen["args"] = args
        raise OSError("stop before running")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(OSError):
        asyncio.run(nmap_check.observe("nmap", ipaddress.ip_address("8.8.8.8"), {80, 443}))
    args = seen["args"]
    assert "-sT" in args and "--unprivileged" in args
    assert args[args.index("--max-retries") + 1] == "1"
    assert "-sV" not in args and "--script" not in args
