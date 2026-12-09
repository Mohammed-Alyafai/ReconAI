"""Approved target policy is applied inside the engine, including discovery."""

import asyncio

import pytest

from reconai.core import orchestrator as engine
from reconai.core.models import Asset, EmailSecurity


def test_engine_filters_discovered_hosts_before_dns_and_probes(monkeypatch):
    resolved, probed = [], []

    async def discovery(_domain):
        return [Asset(hostname="api.example.test"), Asset(hostname="foreign.test")], []

    async def resolve(hosts):
        resolved.extend(hosts)
        return {host: ["8.8.8.8"] for host in hosts}

    async def probe(host, *_args, **_kwargs):
        probed.append(host)
        return engine.HostScanResult(hostname=host)

    async def email(domain):
        return EmailSecurity(domain=domain)

    monkeypatch.setattr(engine, "authorisation_error", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(engine.subdomains, "enumerate_subdomains", discovery)
    monkeypatch.setattr(engine, "_resolve_hosts", resolve)
    monkeypatch.setattr(engine, "_run_host_pipeline", probe)
    monkeypatch.setattr(engine.email_security, "analyse_email_security", email)
    result = asyncio.run(engine.run_scan("example.test", use_bruteforce=False, enrich_cves=False,
                                        target_guard=lambda host: host == "example.test"))
    assert resolved == probed == ["example.test"]
    assert [asset.hostname for asset in result.assets] == ["example.test"]


def test_engine_rejects_revoked_root_before_any_discovery(monkeypatch):
    monkeypatch.setattr(engine, "authorisation_error", lambda *_args, **_kwargs: None)
    with pytest.raises(RuntimeError, match="revoked"):
        asyncio.run(engine.run_scan("example.test", target_guard=lambda _host: False))


def test_host_rechecks_approval_after_waiting_for_concurrency_slot(monkeypatch):
    async def forbidden(*_args, **_kwargs):
        pytest.fail("Revoked host must not be probed")

    monkeypatch.setattr(engine.ports_mod, "scan_host", forbidden)
    result = asyncio.run(engine._run_host_pipeline("example.test", asyncio.Semaphore(1), addresses=["8.8.8.8"], target_guard=lambda _host: False))
    assert "revoked" in result.errors[0]


def test_dns_bruteforce_never_resolves_unapproved_guesses(monkeypatch):
    resolved = []

    async def resolve(_self, host, _record):
        resolved.append(host)
        return []

    monkeypatch.setattr("dns.asyncresolver.Resolver.resolve", resolve)
    asyncio.run(engine.subdomains.bruteforce_subdomains("example.test", words=["api", "admin"],
                target_guard=lambda host: host == "api.example.test"))
    # A single-host approval cannot authorize sibling wildcard controls.
    # Skip speculative enumeration rather than query outside the scope.
    assert resolved == []
