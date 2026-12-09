"""Negative controls for claims that exposure scanners cannot establish."""

import json

import pytest

from reconai.ai.analysis import deterministic_analysis, generate_analysis
from reconai.ai.graph import Pivot, analyse, build_graph, enumerate_paths
from reconai.core.analyzer import build_findings
from reconai.core.models import Asset, CVEMatch, Finding, PortFinding, ScanResult, Severity, Technology
from tests.test_ai_analysis import GoodProvider, _capture_saved_snapshots


def surface(ports=None, techs=None, cves=None):
    # Synthetic public endpoint evidence, with explicit technology linkage.
    for port in ports or []:
        port.ip = "8.8.8.8"
    for tech in techs or []:
        tech.port = 443
        tech.ip = "8.8.8.8"
        tech.evidence = "HTTP 200 and content marker"
    result = ScanResult(domain="target.test", assets=[
        Asset(hostname="a.target.test", ip_addresses=["203.0.113.1"]),
        Asset(hostname="b.target.test", ip_addresses=["203.0.113.1"]),
    ], ports=ports or [], technologies=techs or [], cves=cves or [])
    result.findings = build_findings(result)
    _capture_saved_snapshots(result)
    return result


@pytest.mark.parametrize("state", ["closed", "filtered"])
def test_non_open_ports_do_not_become_exposure_findings(state):
    result = surface([PortFinding(host="a.target.test", port=6379, state=state)])
    assert not result.findings
    assert not enumerate_paths(build_graph(result))


@pytest.mark.parametrize("port", [6379, 27017, 2375, 3389, 6443, 10250, 9200])
def test_open_ports_never_prove_unauthenticated_access_or_execution(port):
    result = surface([PortFinding(host="a.target.test", port=port)])
    finding = result.findings[0]
    graph = build_graph(result)
    entry = next(edge for edge in graph.edges if edge.source == "internet")
    assert finding.evidence["authentication"] == "not_checked"
    assert entry.capability == "reach_service"
    assert entry.fact_kind == "inference"
    path = enumerate_paths(graph)[0].as_dict()
    assert path["fact_kind"] == "inference"
    assert path["confidence"] <= 50
    assert path["verification_required"]
    assert all("Compromise" not in objective for objective in path["objectives"])


def test_shared_ip_neither_implies_credential_reuse_nor_adds_attack_hops():
    result = surface([
        PortFinding(host="a.target.test", port=443),
        PortFinding(host="b.target.test", port=3306),
    ], [Technology(hostname="a.target.test", name="exposed-dotenv", confidence=95)])
    graph = build_graph(result)
    assert not any(edge.pivot is Pivot.CREDENTIAL_REUSE for edge in graph.edges)
    assert not any(edge.pivot is Pivot.CREDENTIAL_REUSE for edge in graph.edges)
    paths = enumerate_paths(graph)
    assert paths
    assert all(not edge.structural for path in paths for edge in path.edges)
    assert all(len(path.nodes) == 2 for path in paths)  # Each public service is independent.
    assert all("credentials" not in objective for path in paths for objective in path.objectives)


@pytest.mark.parametrize("vector", [
    None,
    "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
])
def test_kev_does_not_bypass_remote_entry_prerequisites(vector):
    result = surface(cves=[CVEMatch(
        cve_id="CVE-2024-1234", hostname="a.target.test", cvss_score=9.8,
        is_kev=True, cvss_vector=vector,
    )])
    assert result.findings[0].severity == Severity.CRITICAL
    assert not build_graph(result).nodes["a.target.test"].is_entry_point


def test_cve_vector_does_not_confirm_target_applicability():
    result = surface(cves=[CVEMatch(
        cve_id="CVE-2024-1234", hostname="a.target.test", cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    )])
    finding = result.findings[0]
    assert finding.fact_kind == "inference"
    assert finding.evidence["applicability"] == "not_verified"
    assert finding.confidence < 80
    # A candidate vector alone cannot establish an observed public service.
    assert not build_graph(result).nodes["a.target.test"].is_entry_point


def test_finding_title_alone_cannot_establish_a_secret_leak():
    result = surface()
    result.findings = [Finding(
        category="technology", hostname="a.target.test", title="Exposed .env file",
        description="Unvalidated title", severity=Severity.CRITICAL,
    )]
    assert not build_graph(result).nodes["a.target.test"].is_entry_point


def test_distinct_exposed_services_on_one_host_are_not_deduplicated():
    result = surface([PortFinding(host="a.target.test", port=p) for p in [6379, 27017]])
    paths = enumerate_paths(build_graph(result))
    assert len(paths) == 2
    assert {path.edges[0].evidence.port for path in paths} == {6379, 27017}
    assert enumerate_paths(build_graph(result), limit=0) == []
    assert enumerate_paths(build_graph(result), max_depth=0) == []


def test_fallback_explains_uncertainty_instead_of_claiming_a_foothold():
    result = surface([PortFinding(host="a.target.test", port=6379)])
    report = deterministic_analysis(result, analyse(result))
    assert "hypotheses" in report.executive_summary
    assert all(path.likelihood == "unverified" for path in report.path_narratives)
    assert "unauthenticated access has not been tested" in report.path_narratives[0].attacker_narrative


def test_ai_cannot_narrate_a_nonexistent_path():
    result = surface([PortFinding(host="a.target.test", port=6379)])
    provider = GoodProvider(json.dumps({
        "executive_summary": "Review exposed services.",
        "path_narratives": [{"path_index": 99, "headline": "Invented chain", "attacker_narrative": "Review."}],
        "remediation_plan": [],
    }))
    outcome = generate_analysis(result, provider=provider)
    assert outcome.source == "fallback"
    assert all(not attempt["accepted"] for attempt in outcome.attempts)
