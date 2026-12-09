"""subfinder as the second subdomain source (December 2026 hardening)."""
import asyncio
import sys
import time

import pytest

from reconai.core import orchestrator
from reconai.core.models import Asset
from reconai.scanners import subfinder_check
from tests.test_orchestrator import _stub_discovery

ROOT = "example.test"


def test_parse_names_keeps_only_valid_in_scope_hosts():
    output = (b"www.example.test\nAPI.Example.Test.\n*.example.test\nevil.com\n"
              b"example.test.evil.com\nbad_name.example.test\n\nwww.example.test\n")
    assert subfinder_check.parse_names(output, ROOT) == ["api.example.test", "www.example.test"]


def _fake_child(monkeypatch, script):
    """Replace the subfinder process with a small Python child (works on Windows too)."""
    seen = {}
    launch = asyncio.create_subprocess_exec

    async def child(*args, **kwargs):
        seen["args"] = args
        return await launch(sys.executable, "-c", script, **kwargs)

    monkeypatch.setattr(subfinder_check, "executable", lambda: "subfinder")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", child)
    return seen


def test_run_uses_passive_flags_and_parses_output(monkeypatch):
    seen = _fake_child(monkeypatch, "print('a.example.test'); print('b.example.test'); print('x.other.org')")
    names, complete = asyncio.run(subfinder_check.run(ROOT, 20))
    assert names == ["a.example.test", "b.example.test"] and complete
    args = seen["args"]
    assert args[1:3] == ("-d", ROOT) and "-silent" in args and "-duc" in args
    assert "-nW" not in args and "-active" not in args  # passive only, never resolves or probes


def test_run_keeps_names_found_before_the_budget_ends(monkeypatch):
    _fake_child(monkeypatch, "import sys,time; print('early.example.test'); sys.stdout.flush(); time.sleep(30)")
    started = time.monotonic()
    names, complete = asyncio.run(subfinder_check.run(ROOT, 5))
    assert names == ["early.example.test"] and not complete
    assert time.monotonic() - started < 15


def test_run_failure_without_output_raises(monkeypatch):
    _fake_child(monkeypatch, "import sys; sys.exit(2)")
    with pytest.raises(ValueError):
        asyncio.run(subfinder_check.run(ROOT, 10))


def test_status_text_counts():
    counts = subfinder_check.summarize({"a", "b"}, {"b", "c", "d"})
    assert counts == {"both": 1, "only_reconai": 1, "only_subfinder": 2}
    assert subfinder_check.status_text(counts, True) == "completed: 1 found by both, 1 only ReconAI, 2 only subfinder"


def _pipeline(monkeypatch, subfinder_result=None, subfinder_error=None):
    _stub_discovery(monkeypatch, [Asset(hostname="a." + ROOT, source="crtsh"),
                                  Asset(hostname="b." + ROOT, source="crtsh")])

    async def resolve(hosts):
        return {host: ["8.8.8.8"] for host in hosts}

    probed = []

    async def pipeline(host, *args, **kwargs):
        probed.append(host)
        return orchestrator.HostScanResult(hostname=host)

    async def fake_run(domain, budget):
        if subfinder_error:
            raise subfinder_error
        return subfinder_result

    monkeypatch.setattr(orchestrator, "_resolve_hosts", resolve)
    monkeypatch.setattr(orchestrator, "_run_host_pipeline", pipeline)
    monkeypatch.setattr(subfinder_check, "executable", lambda: "fixture")
    monkeypatch.setattr(subfinder_check, "run", fake_run)
    return probed


def test_subfinder_names_join_discovery_but_respect_scope(monkeypatch):
    probed = _pipeline(monkeypatch, (["b." + ROOT, "c." + ROOT, "secret." + ROOT], True))
    guard = lambda name: name != "secret." + ROOT  # noqa: E731 - one out-of-scope name
    result = asyncio.run(orchestrator.run_scan(ROOT, target_guard=guard, use_bruteforce=False, enrich_cves=False))
    assets = {a.hostname: a for a in result.assets}
    assert "c." + ROOT in assets and assets["c." + ROOT].source == "subfinder"
    sources_b = {e["source"] for e in assets["b." + ROOT].discovery_evidence}
    assert {"crtsh", "subfinder"} <= sources_b  # found by both tools
    assert "secret." + ROOT not in assets and "secret." + ROOT not in probed
    assert "secret." + ROOT in {a.hostname for a in result.footprint_candidates}
    assert result.health["subfinder"] == "completed: 1 found by both, 1 only ReconAI, 2 only subfinder"


def test_subfinder_failure_never_breaks_discovery(monkeypatch):
    _pipeline(monkeypatch, subfinder_error=ValueError("broken"))
    result = asyncio.run(orchestrator.run_scan(ROOT, target_guard=lambda _: True,
                                               use_bruteforce=False, enrich_cves=False))
    assert {"a." + ROOT, "b." + ROOT} <= {a.hostname for a in result.assets}
    assert result.health["subfinder"] == "failed"


def test_missing_subfinder_is_reported_not_hidden(monkeypatch):
    _pipeline(monkeypatch, ([], True))
    monkeypatch.setattr(subfinder_check, "executable", lambda: None)
    result = asyncio.run(orchestrator.run_scan(ROOT, target_guard=lambda _: True,
                                               use_bruteforce=False, enrich_cves=False))
    assert result.health["subfinder"] == "unavailable"


def test_budget_leaves_subfinder_time_to_stop_itself_and_print():
    # subfinder prints only at the end, so its own -max-time must end first.
    assert subfinder_check.budget_for(180) == 70          # default deadline
    assert subfinder_check.budget_for(20) == 15           # floor
    assert subfinder_check.budget_for(3600) == 70         # cap
    budget = subfinder_check.budget_for(180)
    assert subfinder_check.max_time_minutes(budget) * 60 + subfinder_check.GRACE_SECONDS <= budget


def test_run_passes_max_time_below_the_budget(monkeypatch):
    seen = _fake_child(monkeypatch, "print('a.example.test')")
    asyncio.run(subfinder_check.run(ROOT, 70))
    args = seen["args"]
    assert args[args.index("-max-time") + 1] == "1"
