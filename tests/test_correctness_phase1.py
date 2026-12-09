"""Frozen-roadmap Phase 1 regressions. All evidence and providers are local fixtures."""

import asyncio
import copy
import json
import random

import dns.resolver
import pytest

from reconai.ai import analysis, graph
from reconai.core import analyzer, config, database, orchestrator, risk_engine
from reconai.core.jobs import JobManager
from reconai.core.models import Asset, EmailSecurity, Finding, PortFinding, ScanResult, Severity
from reconai.core.policy import ScanPolicy
from reconai.scanners import email_security, ports


def finding(title="Exposure", **kwargs):
    defaults = dict(category="cve", title=title, severity=Severity.CRITICAL,
                    description="Fixture", hostname="example.test", confidence=100,
                    evidence={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N"})
    defaults.update(kwargs)
    value = Finding(**defaults)
    value.ensure_id()
    return value


def test_a01_removing_weak_finding_never_increases_risk():
    strong = finding("Strong")
    weak = finding("Weak", confidence=0,
                   evidence={"vector": "CVSS:3.1/AV:P/AC:H/PR:H/UI:R"})
    before = ScanResult(domain="example.test", findings=[strong, weak])
    after = before.model_copy(update={"findings": [strong]})
    assert risk_engine.score_result(after)[0] <= risk_engine.score_result(before)[0]


def test_a01_monotonicity_across_mixed_findings_and_order():
    rng = random.Random(731)
    vectors = ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R", ""]
    for sample in range(35):
        findings = [finding(f"{sample}-{i}", severity=rng.choice(list(Severity)),
                            confidence=rng.randrange(101), is_kev=rng.choice([True, False]),
                            evidence={"vector": rng.choice(vectors)}) for i in range(15)]
        result = ScanResult(domain="example.test", findings=findings)
        before = risk_engine.score_result(result)[0]
        weighted = risk_engine.score_result(result)[1]["weighted"]
        rng.shuffle(findings)
        assert risk_engine.score_result(result.model_copy(update={"findings": findings}))[0] == before
        for i in range(len(findings)):
            after = result.model_copy(update={"findings": findings[:i] + findings[i + 1:]})
            assert risk_engine.score_result(after)[0] <= before
            assert risk_engine.score_result(after)[1]["weighted"] <= weighted


def test_a02_bounded_paths_include_highest_risk_independent_of_insertion_order():
    assets = [Asset(hostname=f"h{i}.example.test") for i in range(26)]
    findings = [finding(str(i), category="port", severity=Severity.MEDIUM,
                        hostname=a.hostname, port=6379) for i, a in enumerate(assets[:-1])]
    findings.append(finding("Critical", category="port", port=6379, hostname=assets[-1].hostname))
    for rows in (findings, findings[::-1]):
        result = ScanResult(domain="example.test", assets=assets, findings=rows, ports=[PortFinding(host=a.hostname, port=6379, ip="8.8.8.8", confidence=90) for a in assets])
        ag = graph.build_graph(result)
        bounded = graph.enumerate_paths(ag, limit=25)
        all_paths = graph.enumerate_paths(ag, limit=100)
        assert len(bounded) == 25
        assert bounded[0].risk == max(p.risk for p in all_paths)
        assert any(assets[-1].hostname in p.nodes for p in bounded)


@pytest.mark.parametrize("error", [TimeoutError(), dns.resolver.NoNameservers(), RuntimeError("unknown")])
def test_a03_dns_failure_never_asserts_missing_email_records(monkeypatch, error):
    class Resolver:
        async def resolve(self, *_args, **_kwargs):
            raise error
    monkeypatch.setattr(email_security.dns.asyncresolver, "Resolver", Resolver)
    observed = asyncio.run(email_security.analyse_email_security("example.test"))
    assert analyzer.analyse_email(observed) == []
    assert observed.query_outcomes
    assert not any("No SPF" in p or "No DMARC" in p or "No MX" in p for p in observed.problems)


@pytest.mark.parametrize("error", [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()])
def test_a03_authoritative_absence_still_reports_missing_policies(monkeypatch, error):
    class Resolver:
        async def resolve(self, *_args, **_kwargs):
            raise error
    monkeypatch.setattr(email_security.dns.asyncresolver, "Resolver", Resolver)
    observed = asyncio.run(email_security.analyse_email_security("example.test"))
    titles = [f.title for f in analyzer.analyse_email(observed)]
    assert any("No SPF" in title for title in titles)
    assert any("No DMARC" in title for title in titles)


def test_a04_save_failure_propagates_instead_of_returning_success(monkeypatch):
    async def scanned(*_args, **_kwargs):
        return ScanResult(domain="example.test")
    monkeypatch.setattr(orchestrator, "run_scan", scanned)
    monkeypatch.setattr(database, "init_db", lambda: None)
    def failed_save(*_args):
        raise OSError("fixture disk failure")
    monkeypatch.setattr(database, "save_scan", failed_save)
    with pytest.raises(OSError, match="fixture disk failure"):
        asyncio.run(orchestrator.scan_and_save("example.test"))


@pytest.mark.parametrize("result_id", [None, True, -1, 999])
def test_a04_jobs_reject_unretrievable_result_ids(tmp_path, result_id):
    path = tmp_path / "jobs.sqlite3"
    database.init_db(path)
    manager = JobManager(path)
    job_id = manager.create_job("example.test")
    with pytest.raises(ValueError):
        manager.mark_completed(job_id, result_id)
    assert manager.get_job(job_id)["status"] == "QUEUED"


def test_a04_completion_rejects_assessment_for_another_target(tmp_path):
    path = tmp_path / "jobs.sqlite3"
    database.init_db(path)
    manager = JobManager(path)
    job_id = manager.create_job("example.test")
    other_id = database.save_scan(ScanResult(domain="other.test"), db_path=path)
    with pytest.raises(ValueError):
        manager.mark_completed(job_id, other_id)


def test_a04_metadata_failure_rolls_back_the_entire_assessment(tmp_path):
    import sqlite3
    path = tmp_path / "rollback.sqlite3"
    database.init_db(path)
    with database.get_conn(path) as conn:
        conn.execute("CREATE TRIGGER reject_metadata BEFORE UPDATE ON scans BEGIN SELECT RAISE(ABORT, 'fixture metadata failure'); END")
    result = ScanResult(domain="example.test", findings=[finding()])
    with pytest.raises(sqlite3.IntegrityError, match="fixture metadata failure"):
        database.save_scan(result, db_path=path)
    assert result.scan_id is None
    assert database.list_scans(db_path=path) == []


def test_a04_completion_cannot_hide_partial_assessment(tmp_path):
    path = tmp_path / "partial.sqlite3"
    database.init_db(path)
    manager = JobManager(path)
    job_id = manager.create_job("example.test")
    scan_id = database.save_scan(ScanResult(domain="example.test", status="PARTIAL"), db_path=path)
    with pytest.raises(ValueError):
        manager.mark_completed(job_id, scan_id, "COMPLETED")
    assert manager.mark_completed(job_id, scan_id, "PARTIAL")
    assert database.get_scan(manager.get_job(job_id)["result_id"], path)["status"] == "PARTIAL"


class Provider:
    name = "fixture"
    model = "none"
    def __init__(self, payload):
        self.payload = payload
    def available(self):
        return True, "fixture"
    def generate(self, *_args):
        return json.dumps(self.payload)


def ai_fixture():
    from tests.test_ai_analysis import GoodProvider, _capture_saved_snapshots
    f = finding("Reachable Redis", category="port", port=6379)
    result = ScanResult(domain="example.test", assets=[Asset(hostname="example.test")], findings=[f], ports=[PortFinding(host="example.test", port=6379, ip="8.8.8.8", confidence=90)])
    _capture_saved_snapshots(result)
    payload = json.loads(GoodProvider().generate("", analysis.build_prompt(result), analysis.OUTPUT_SCHEMA))
    return result, payload


@pytest.mark.parametrize("field,value", [
    ("finding_id", "F-deadbeef0000"), ("finding_title", "Invented finding"),
    ("severs_path_ids", [999]), ("severs_path_ids", [-1]),
    ("cve_id", "CVE-2026-9999"), ("asset_id", "fabricated"),
])
def test_a05_fabricated_structured_references_are_rejected(field, value):
    result, payload = ai_fixture()
    payload["priority_explanations"][0][field] = value
    outcome = analysis.generate_analysis(result, provider=Provider(payload), max_attempts=1)
    assert outcome.source == "fallback", outcome.attempts


def test_a05_valid_references_have_deterministic_impact():
    result, payload = ai_fixture()
    outcome = analysis.generate_analysis(result, provider=Provider(payload), max_attempts=1)
    assert outcome.source == "llm", outcome.attempts
    item = outcome.analysis.remediation_plan[0]
    saved = result.remediation_provenance["remediations"][0]
    assert item.remediation_id == saved["remediation_id"]
    assert item.paths_severed_count == len(saved["broken_paths"])
    assert item.confidence == saved["confidence_value"]
    assert item.priority_score == saved["priority_score"]


@pytest.mark.parametrize("mutation", ["unknown_top_field", "unknown_path_field", "bad_index", "bool_index", "unrelated_technique", "ambiguous_title", "unrelated_path"])
def test_a05_other_structured_identifiers_fail_closed(mutation):
    result, payload = ai_fixture()
    if mutation == "unknown_top_field":
        payload["asset_id"] = "invented"
    elif mutation == "unknown_path_field":
        payload["path_narratives"] = [{"path_index": 0, "headline": "Exposure", "attacker_narrative": "Review exposure", "host_id": "invented"}]
    elif mutation in {"bad_index", "bool_index"}:
        payload["path_narratives"] = [{"path_index": 999 if mutation == "bad_index" else True, "headline": "Exposure", "attacker_narrative": "Review exposure"}]
    elif mutation == "unrelated_technique":
        payload["technique_mappings"] = [{"technique": "T1059", "paths": 1}]
    elif mutation == "ambiguous_title":
        result.findings.append(finding(result.findings[0].title, category="port", port=6379, hostname="other.example.test"))
        payload["top_risks"][0]["finding_id"] = "F-unrelated"
    else:
        payload["attack_path_narratives"][0]["path_id"] = "AP-unrelated"
    assert analysis.generate_analysis(result, provider=Provider(payload), max_attempts=1).source == "fallback"


def test_a05_ai_cannot_supply_technique_counts_or_override_saved_risk():
    result, payload = ai_fixture()
    payload["technique_mappings"] = [{"technique": "T1190", "paths": 999}]
    payload["overall_risk"] = "low"
    outcome = analysis.generate_analysis(result, provider=Provider(payload))
    assert outcome.source == "fallback"
    assert outcome.analysis.overall_risk == result.scoring_provenance["breakdown"]["rating"]


@pytest.mark.parametrize("new_status", ["PARTIAL", "FAILED"])
def test_a06_incomplete_run_does_not_resolve_unobserved_findings(tmp_path, new_status):
    path = tmp_path / "history.sqlite3"
    database.init_db(path)
    old = database.save_scan(ScanResult(domain="example.test", findings=[finding()]), db_path=path)
    new = database.save_scan(ScanResult(domain="example.test", status=new_status), db_path=path)
    delta = database.compare_scans(old, new, path)
    assert delta["resolved_findings"] == []
    assert delta["unknown_findings"]


def test_a06_uses_finding_identity_not_title_and_rejects_cross_domain(monkeypatch):
    old = dict(domain="example.test", risk_score=1, assets=[], status="COMPLETED", findings=[
        dict(category="port", title="Service exposure", hostname="example.test", port=80, finding_id="F-one")])
    new = copy.deepcopy(old)
    new["findings"][0].update(port=443, finding_id="F-two")
    monkeypatch.setattr(database, "get_scan", lambda scan_id, _path=None: old if scan_id == 1 else new)
    delta = database.compare_scans(1, 2)
    assert delta["new_findings"] and delta["unknown_findings"]
    assert delta["persistent_findings"] == 0
    new["domain"] = "other.test"
    assert "error" in database.compare_scans(1, 2)


def test_a06_legacy_identity_includes_port_and_cve(monkeypatch):
    old = dict(domain="example.test", risk_score=1, assets=[], findings=[
        dict(category="cve", title="Exposure", hostname="example.test", port=80, cve_id="CVE-2026-1111")])
    new = copy.deepcopy(old)
    new["findings"][0].update(port=443, cve_id="CVE-2026-2222")
    monkeypatch.setattr(database, "get_scan", lambda scan_id, _path=None: old if scan_id == 1 else new)
    delta = database.compare_scans(1, 2)
    assert delta["persistent_findings"] == 0
    assert delta["new_findings"] and delta["unknown_findings"]


def test_a06_scores_from_different_versions_are_not_compared(tmp_path):
    path = tmp_path / "versions.sqlite3"
    database.init_db(path)
    old = database.save_scan(ScanResult(domain="example.test"), db_path=path)
    new = database.save_scan(ScanResult(domain="example.test"), db_path=path)
    with database.get_conn(path) as conn:
        conn.execute("UPDATE scans SET risk_version='v1' WHERE id=?", (old,))
    delta = database.compare_scans(old, new, path)
    assert not delta["risk_comparable"]
    assert delta["risk_score_delta"] is None


def test_a03_legacy_missing_query_metadata_is_unknown():
    assert analyzer.analyse_email(EmailSecurity(domain="example.test")) == []


def test_a03_mixed_dns_results_preserve_success_and_uncertainty(monkeypatch):
    from types import SimpleNamespace
    class Resolver:
        async def resolve(self, name, record_type, **_kwargs):
            if name.startswith("_dmarc"):
                raise TimeoutError()
            if record_type == "MX":
                raise dns.resolver.NoNameservers()
            return [SimpleNamespace(strings=[b"v=spf1 -all"])]
    monkeypatch.setattr(email_security.dns.asyncresolver, "Resolver", Resolver)
    observed = asyncio.run(email_security.analyse_email_security("example.test"))
    assert observed.query_outcomes == {"spf": "EXISTS", "dmarc": "TIMEOUT", "mx": "ERROR"}
    assert observed.spf_record == "v=spf1 -all"
    assert analyzer.analyse_email(observed) == []
    assert set(observed.query_errors) == {"dmarc", "mx"}


@pytest.mark.parametrize("address", ["224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1"])
def test_multicast_is_not_a_public_scan_target(address):
    assert not config.is_publicly_routable(address)
    assert config.authorisation_error(address, require_auth=False)


def test_port_targets_remain_pinned_to_public_ip_literals(monkeypatch):
    connected = []

    async def connect(host, port):
        connected.append((host, port))
        raise ConnectionRefusedError()

    monkeypatch.setattr(ports.asyncio, "open_connection", connect)
    asyncio.run(ports.scan_host("example.test", ports=[443], addresses=[
        "example.test", "127.0.0.1", "224.0.0.1", "ff0e::1", "8.8.8.8", "8.8.8.8",
    ]))
    assert connected == [("8.8.8.8", 443)]


@pytest.mark.parametrize("failure", ["save_error", "missing_id", "uncommitted_id"])
def test_a04_web_worker_never_completes_without_committed_result(tmp_path, monkeypatch, failure):
    path = tmp_path / "worker.sqlite3"
    database.init_db(path)
    manager = JobManager(path)
    job_id = manager.create_job("example.test")

    async def scan(*_args, **_kwargs):
        if failure == "save_error":
            raise OSError("fixture commit failure")
        return ScanResult(domain="example.test", scan_id=999 if failure == "uncommitted_id" else None)

    from reconai.core.worker import WorkerService
    manager.configure(job_id, {"policy": ScanPolicy.from_mode("host").snapshot(target="example.test"),
                               "authorization": "fixture", "actor_id": None})
    monkeypatch.setattr(orchestrator, "scan_and_save", scan)
    service = WorkerService(manager)
    claim = manager.claim(service.owner)
    asyncio.run(service.run_job(claim))
    job = manager.get_job(job_id)
    assert job["status"] == "FAILED"
    assert job["result_id"] is None
