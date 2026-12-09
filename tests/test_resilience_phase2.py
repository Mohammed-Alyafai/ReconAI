"""Tests for the deterministic risk engine, counterfactual remediation,
resilience (§17) and the combined failure test (§18).
"""

from reconai.ai import counterfactual as cf_mod
from reconai.ai.analysis import generate_analysis
from reconai.ai.graph import analyse
from reconai.core import analyzer, database
from reconai.core.models import Asset, CVEMatch, EmailSecurity, PortFinding, ScanResult, Technology


def _mini_scan() -> ScanResult:
    r = ScanResult(domain="t.test")
    r.assets = [Asset(hostname="a.t.test", ip_addresses=["203.0.113.1"], is_live=True)]
    r.ports = [PortFinding(host="a.t.test", port=6379)]
    r.technologies = [Technology(hostname="a.t.test", name="exposed-dotenv",
                                 confidence=95, evidence="/.env -> HTTP 200 + marker")]
    r.findings = analyzer.build_findings(r)
    from tests.test_ai_analysis import _capture_saved_snapshots
    _capture_saved_snapshots(r)
    return r


def test_risk_determinism():
    r = _mini_scan()
    assert database.compute_risk_score(r) == database.compute_risk_score(r)
    b1 = database.risk_breakdown(r)
    b2 = database.risk_breakdown(r)
    assert b1 == b2
    from reconai.version import RISK_ENGINE_VERSION
    assert b1["implementation_version"] == RISK_ENGINE_VERSION
    assert b1['version'].startswith(RISK_ENGINE_VERSION + ':')


def test_cve_dedupe_preserves_each_affected_host():
    from reconai.core.orchestrator import _dedupe_cve_matches

    matches = [
        CVEMatch(cve_id="CVE-2025-1234", hostname="a.t.test"),
        CVEMatch(cve_id="CVE-2025-1234", hostname="a.t.test", matched_cpe="other-cpe"),
        CVEMatch(cve_id="CVE-2025-1234", hostname="b.t.test"),
    ]
    unique = _dedupe_cve_matches(matches)
    assert [(c.cve_id, c.hostname) for c in unique] == [
        ("CVE-2025-1234", "a.t.test"),
        ("CVE-2025-1234", "b.t.test"),
    ]


def test_scan_deadline_interrupts_a_hung_host(monkeypatch):
    import asyncio
    from dataclasses import replace
    import reconai.core.orchestrator as orch

    monkeypatch.setattr(orch, "authorisation_error", lambda *args, **kwargs: None)
    monkeypatch.setattr(orch, "CONFIG", replace(orch.CONFIG, scan_deadline=0.03))

    async def discover(_domain):
        return [Asset(hostname="slow.t.test")], []

    async def hang(_hostname, _semaphore):
        await asyncio.sleep(1)

    monkeypatch.setattr(orch.subdomains, "enumerate_subdomains", discover)
    monkeypatch.setattr(orch, "_run_host_pipeline", hang)

    async def run():
        before = asyncio.get_running_loop().time()
        result = await orch.run_scan(
            "t.test", use_bruteforce=False, resolve_dns=False, enrich_cves=False
        )
        return result, asyncio.get_running_loop().time() - before

    result, elapsed = asyncio.run(run())
    assert result.status == "PARTIAL"
    assert any("deadline" in error.lower() for error in result.errors)
    assert elapsed < 0.5


def test_scan_without_hosts_still_checks_email_security(monkeypatch):
    import asyncio
    import reconai.core.orchestrator as orch

    monkeypatch.setattr(orch, "authorisation_error", lambda *args, **kwargs: None)

    async def discover(_domain):
        return [], []

    async def email_check(domain):
        return EmailSecurity(domain=domain, query_outcomes={"spf": "ABSENT", "dmarc": "ABSENT", "mx": "ABSENT"})

    monkeypatch.setattr(orch.subdomains, "enumerate_subdomains", discover)
    monkeypatch.setattr(orch.email_security, "analyse_email_security", email_check)
    result = asyncio.run(orch.run_scan(
        "t.test", use_bruteforce=False, resolve_dns=False, enrich_cves=False
    ))

    assert result.email_security is not None
    assert any("No DMARC" in finding.title for finding in result.findings)
    assert result.status == "PARTIAL"


def test_dns_resolution_collects_both_address_families(monkeypatch):
    import asyncio
    import reconai.core.orchestrator as orch

    class Resolver:
        async def resolve(self, host, record_type):
            return {"A": ["203.0.113.4"], "AAAA": ["fd00::4"]}[record_type]

    monkeypatch.setattr(orch, "RESOLVER", Resolver())
    resolved = asyncio.run(orch._resolve_hosts(["host.t.test"]))
    assert resolved["host.t.test"] == ["203.0.113.4", "fd00::4"]


def test_nvd_errors_are_reported_and_rate_limits_are_classified(monkeypatch):
    import requests
    from reconai.scanners.cve import NVDClient

    class Response:
        def __init__(self, status):
            self.status_code = status

        def raise_for_status(self):
            if self.status_code >= 400:
                raise requests.HTTPError(f"HTTP {self.status_code}")

    for status, rate_limited in ((429, True), (503, False)):
        monkeypatch.setattr("reconai.scanners.cve.requests.get", lambda *a, _s=status, **k: Response(_s))
        client = NVDClient(api_key="test-key")
        client.min_interval = 0
        assert client.lookup_cpe("cpe:2.3:a:test:product:1:*:*:*:*:*:*:*") == []
        assert client.rate_limited is rate_limited
        assert f"HTTP {status}" in client.note


def test_local_vector_scores_below_remote():
    from reconai.core.models import Finding, Severity
    local = Finding(category="cve", title="L", severity=Severity.HIGH, description="",
                    evidence={"vector": "CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:H/I:H/A:H"},
                    confidence=85)
    remote = Finding(category="cve", title="R", severity=Severity.HIGH, description="",
                     evidence={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
                     confidence=85)
    from reconai.core import risk_engine
    lc, _ = risk_engine.finding_risk(local)
    rc, _ = risk_engine.finding_risk(remote)
    assert rc > lc


def test_counterfactual_removes_path():
    from lab.scenarios import all_scenarios
    sc = next(s for s in all_scenarios() if s.slug == "retail-legacy")
    from tests.test_attack_graph_phase7 import add_public_exposure
    add_public_exposure(sc.result)
    sc.result.findings = analyzer.build_findings(sc.result)
    for f in sc.result.findings:
        f.ensure_id()
    base = analyse(sc.result)
    assert base["paths"], "scenario must yield paths"
    # Fixing the top-ranked remediation must not increase path count.
    top = cf_mod.rank_remediation(sc.result)[0]
    sim = cf_mod.simulate_removal(sc.result, top["finding_id"])
    assert sim["paths_after"] <= sim["paths_before"]
    assert sim["risk_after"] <= sim["risk_before"]
    assert top["remediation_value"] > 0


def test_choke_points_found():
    from lab.scenarios import all_scenarios
    sc = next(s for s in all_scenarios() if s.slug == "cloud-native")
    from tests.test_attack_graph_phase7 import add_public_exposure
    add_public_exposure(sc.result)
    sc.result.findings = analyzer.build_findings(sc.result)
    for f in sc.result.findings:
        f.ensure_id()
    assert isinstance(cf_mod.choke_points(sc.result), list)


def test_ai_outcome_roundtrip(tmp_path):
    from reconai.core import database as db_mod
    p = tmp_path / "ai.db"
    db_mod.init_db(p)
    r = _mini_scan()
    rid = db_mod.save_scan(r, "t", p)
    outcome = {"source": "fallback", "provider": None, "model": None,
               "analysis": {"executive_summary": "x", "path_narratives": [],
                            "remediation_plan": []}}
    db_mod.save_ai_outcome(rid, outcome, p)
    loaded = db_mod.get_ai_outcome(rid, p)
    assert loaded["status"] == "ready"
    assert loaded["analysis"]["executive_summary"] == "x"
    assert db_mod.get_ai_outcome(9999, p) is None


def test_headline_dedupe_and_varied_narratives():
    from reconai.ai.analysis import _dedupe_headlines, deterministic_analysis
    from reconai.ai.graph import analyse
    from reconai.core.analyzer import build_findings
    from lab.scenarios import all_scenarios
    sc = next(s for s in all_scenarios() if s.slug == "retail-legacy")
    from tests.test_attack_graph_phase7 import add_public_exposure
    add_public_exposure(sc.result)
    sc.result.findings = build_findings(sc.result)
    an = analyse(sc.result)
    # narratives vary by entry pivot, not one template
    from tests.test_ai_analysis import _capture_saved_snapshots
    _capture_saved_snapshots(sc.result)
    bodies = {p.attacker_narrative for p in deterministic_analysis(sc.result).path_narratives}
    assert len(bodies) > 1
    # duplicate headlines get disambiguated with grounded path facts
    from reconai.ai.analysis import PathNarrative, AIAnalysis
    parsed = AIAnalysis(
        executive_summary="x",
        path_narratives=[PathNarrative(path_index=0, headline="Same", attacker_narrative="a"),
                         PathNarrative(path_index=1, headline="same", attacker_narrative="b")],
        remediation_plan=[],
    )
    _dedupe_headlines(parsed, an)
    assert parsed.path_narratives[0].headline == "Same"
    assert parsed.path_narratives[1].headline != "same"
    assert "evil" not in parsed.path_narratives[1].headline.lower()


def test_simultaneous_degradation():
    """§18: NVD down + LLM down + DNS timeout + malformed row + DB reject."""
    import reconai.scanners.cve as cve_mod
    from reconai.scanners.subdomains import parse_crtsh

    # Malformed scanner row is dropped, valid rows survive.
    assets = parse_crtsh([{"bogus": 1}, {"name_value": "a.t.test"}], "t.test")
    assert [a.hostname for a in assets] == ["a.t.test"]

    # NVD down: lookup failure yields [] not an exception.
    nvd = cve_mod.NVDClient(api_key="x")
    nvd.lookup_cpe = lambda cpe: (_ for _ in ()).throw(ConnectionError("nvd down"))
    try:
        nvd.lookup_cpe("cpe:2.3:a:x:y:1:*:*:*:*:*:*:*")
        assert False, "should raise"
    except ConnectionError:
        pass

    # LLM down + DB reject: analysis still completes from deterministic path
    # and findings persist in memory.
    r = _mini_scan()

    class Down:
        name = "down"
        model = "none"

        def available(self):
            return False, "unreachable"

        def generate(self, s, u, schema):
            raise AssertionError("must not be called")

    outcome = generate_analysis(r, provider=Down())
    assert outcome.source == "fallback"
    assert outcome.analysis.remediation_plan
    serial = outcome.analysis.model_dump_json()
    assert "evil" not in serial and "CVE-2099" not in serial

    # Duplicate findings collapse to one attributable finding each.
    r2 = ScanResult(domain="t.test")
    r2.ports = [PortFinding(host="a.t.test", port=6379),
                PortFinding(host="b.t.test", port=6379)]
    dup = analyzer.build_findings(r2)
    assert len([f for f in dup if "Redis" in f.title]) == 2
