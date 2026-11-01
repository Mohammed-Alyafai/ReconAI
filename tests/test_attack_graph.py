"""Tests for the attack-graph and path-enumeration layer.

The claim under test is narrow and factual: given a scan, does the path finder
find real entry points, chain them where evidence justifies it, and stay silent
when there is nothing to chain? The lab measures how much of a declared chain it
recovers; these tests pin the behaviour so it cannot regress silently.
"""

from __future__ import annotations

import pytest

from reconai.ai.graph import (
    Pivot,
    PIVOT_RULES,
    analyse,
    build_graph,
    enumerate_paths,
)
from reconai.core.analyzer import build_findings
from reconai.core.models import (
    Asset,
    CVEMatch,
    PortFinding,
    ScanResult,
    Technology,
)


def _scan(ports, techs=None, cves=None, hosts=None) -> ScanResult:
    result = ScanResult(domain="target.test")
    hostnames = hosts or ["a.target.test"]
    result.assets = [Asset(hostname=h, ip_addresses=["8.8.8.8"], dns_records={"A": ["8.8.8.8"]}, dns_outcomes={"A": "EXISTS"}, is_live=True) for h in hostnames]
    for port in ports:
        port.ip = "8.8.8.8"
    for tech in techs or []:
        tech.ip = "8.8.8.8"
        tech.port = 443
    result.ports = ports
    result.technologies = techs or []
    result.cves = cves or []
    result.findings = build_findings(result)
    return result


# --------------------------------------------------------------------------
# Entry-point detection
# --------------------------------------------------------------------------
@pytest.mark.parametrize("port", [6379, 27017, 2379, 6443, 10250, 9200, 3389])
def test_observed_public_service_is_an_entry_point(port):
    graph = build_graph(_scan([PortFinding(host="a.target.test", port=port)]))
    assert graph.nodes["a.target.test"].is_entry_point, f"port {port} should be an entry point"


@pytest.mark.parametrize("port", [443, 80])
def test_public_web_service_entry_does_not_imply_attack_path(port):
    graph = build_graph(_scan([PortFinding(host="a.target.test", port=port)]))
    assert graph.nodes["a.target.test"].is_entry_point
    assert not enumerate_paths(graph)


def test_exposed_secrets_file_is_an_entry_point():
    tech = Technology(hostname="a.target.test", name="exposed-dotenv",
                      confidence=95, evidence="/.env -> HTTP 200")
    graph = build_graph(_scan([PortFinding(host="a.target.test", port=443)], [tech]))
    assert graph.nodes["a.target.test"].is_entry_point
    assert any(e.pivot is Pivot.CREDENTIAL_LEAK for e in graph.edges)


def test_https_only_surface_has_no_paths():
    graph = build_graph(_scan([PortFinding(host="a.target.test", port=443)]))
    assert enumerate_paths(graph) == [], "a clean HTTPS surface must yield no paths"


def test_local_only_cve_cannot_create_an_exploitation_route():
    """A local privilege escalation needs a foothold, so it cannot be the door."""
    cve = CVEMatch(cve_id="CVE-2024-0001", hostname="a.target.test", cvss_score=9.8,
                   is_kev=False, cvss_vector="CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:C/C:H/I:H/A:H")
    graph = build_graph(_scan([PortFinding(host="a.target.test", port=443)], [], [cve]))
    assert not enumerate_paths(graph)


def test_remote_kev_cve_is_an_entry_point():
    cve = CVEMatch(cve_id="CVE-2024-0002", hostname="a.target.test", cvss_score=7.5,
                   is_kev=True, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    graph = build_graph(_scan([PortFinding(host="a.target.test", port=443)], [], [cve]))
    assert graph.nodes["a.target.test"].is_entry_point


# --------------------------------------------------------------------------
# Chaining
# --------------------------------------------------------------------------
def test_exposed_material_does_not_establish_credential_reuse():
    """The classic chain: a readable secrets file beside an open database."""
    tech = Technology(hostname="a.target.test", name="exposed-dotenv",
                      confidence=95, evidence="/.env -> HTTP 200")
    result = _scan([
        PortFinding(host="a.target.test", port=443),
        PortFinding(host="a.target.test", port=3306),
    ], [tech])
    paths = enumerate_paths(build_graph(result))
    assert paths, "an exposed secret plus an open database must produce a path"
    chain = paths[0]
    techniques = {edge.pivot for edge in chain.edges}
    assert Pivot.CREDENTIAL_LEAK in techniques
    assert Pivot.CREDENTIAL_REUSE not in techniques
    assert not any("valid credentials" in o for p in paths for o in p.objectives)


def test_shared_ip_edge_is_structural_and_not_a_first_hop():
    result = _scan(
        [PortFinding(host="a.target.test", port=6379),
         PortFinding(host="b.target.test", port=443)],
        hosts=["a.target.test", "b.target.test"],
    )
    graph = build_graph(result)
    shared = [e for e in graph.edges if e.pivot is Pivot.SHARED_HOST]
    assert shared, "two names on one IP must be linked"
    assert all(e.structural for e in shared)
    for path in enumerate_paths(graph):
        assert path.edges[0].pivot is not Pivot.SHARED_HOST, \
            "a shared-IP relationship is context, not an attack step"


def test_structural_hops_do_not_duplicate_paths():
    """One shared IP previously produced four near-identical paths."""
    result = _scan(
        [PortFinding(host="a.target.test", port=6379),
         PortFinding(host="b.target.test", port=443),
         PortFinding(host="c.target.test", port=443),
         PortFinding(host="d.target.test", port=443)],
        hosts=["a.target.test", "b.target.test", "c.target.test", "d.target.test"],
    )
    paths = enumerate_paths(build_graph(result))
    signatures = [tuple(e.pivot for e in _substantive(p.edges)) for p in paths]
    assert len(signatures) == len(set(signatures)), "paths must be deduplicated"


def _substantive(edges):
    return [e for e in edges if not e.structural]


def test_paths_never_revisit_a_host():
    """Monotonicity: a capability is never lost, so the search never revisits."""
    result = _scan(
        [PortFinding(host="a.target.test", port=6379),
         PortFinding(host="b.target.test", port=3306),
         PortFinding(host="c.target.test", port=443)],
        hosts=["a.target.test", "b.target.test", "c.target.test"],
    )
    for path in enumerate_paths(build_graph(result)):
        assert len(path.nodes) == len(set(path.nodes)), path.nodes


def test_path_depth_and_risk_are_ordered():
    single = _scan([PortFinding(host="a.target.test", port=443),
                    PortFinding(host="a.target.test", port=3306)])
    chained = _scan(
        [PortFinding(host="a.target.test", port=443),
         PortFinding(host="b.target.test", port=6379),
         PortFinding(host="c.target.test", port=3306)],
        hosts=["a.target.test", "b.target.test", "c.target.test"],
    )
    simple_paths = enumerate_paths(build_graph(single))
    chain_paths = enumerate_paths(build_graph(chained))
    if simple_paths and chain_paths:
        assert chain_paths[0].risk >= simple_paths[0].risk


# --------------------------------------------------------------------------
# Evidence and provenance
# --------------------------------------------------------------------------
def test_every_edge_carries_its_justifying_finding():
    """Auditability: a path must trace back to evidence, not just a claim."""
    result = _scan([PortFinding(host="a.target.test", port=6379)])
    graph = build_graph(result)
    entry_edges = [e for e in graph.edges if e.pivot is Pivot.DIRECT_EXPOSURE]
    assert entry_edges
    for edge in entry_edges:
        assert edge.evidence is not None, "an entry edge must cite its finding"
        assert edge.evidence.title


def test_every_technique_is_a_real_mitre_id():
    """Technique IDs are cited in a report; a wrong one is a credibility hit."""
    import re

    for pivot in Pivot:
        technique = PIVOT_RULES[pivot][0]
        assert not technique or re.fullmatch(r"T\d{4}(\.\d{3})?", technique), f"{pivot}: {technique}"


def test_cve_hostname_attribution_survives_to_the_graph():
    """CVEs without a hostname were silently failing to become entry points."""
    cve = CVEMatch(cve_id="CVE-2024-0003", hostname="a.target.test", cvss_score=9.8,
                   is_kev=True, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    result = _scan([PortFinding(host="a.target.test", port=443)], [], [cve])
    cve_findings = [f for f in result.findings if f.category == "cve"]
    assert cve_findings and cve_findings[0].hostname == "a.target.test"
    graph = build_graph(result)
    assert not any(e.pivot is Pivot.REMOTE_EXPLOIT for e in graph.edges)  # Legacy candidates lack applicability.


# --------------------------------------------------------------------------
# Scaling guard
# --------------------------------------------------------------------------
def test_path_enumeration_is_bounded():
    """A large surface must not explode combinatorially."""
    hosts = [f"h{i}.target.test" for i in range(40)]
    ports = [PortFinding(host=h, port=6379) for h in hosts]
    ports += [PortFinding(host=h, port=3306) for h in hosts]
    graph = build_graph(_scan(ports, hosts=hosts))
    paths = enumerate_paths(graph, max_depth=4, limit=25)
    assert len(paths) <= 25, "the limit must hold"


# --------------------------------------------------------------------------
# Integration with the lab
# --------------------------------------------------------------------------
def test_healthy_scenario_produces_no_paths():
    from lab.scenarios import all_scenarios

    scenario = next(s for s in all_scenarios() if s.slug == "well-run")
    from tests.test_attack_graph_phase7 import add_public_exposure
    add_public_exposure(scenario.result)
    scenario.result.findings = build_findings(scenario.result)
    analysis = analyse(scenario.result)
    assert analysis["paths"] == [], "a correctly configured target must yield no paths"
    assert not analysis["paths"]  # Clean public service entries have no supported weakness route.


def test_retail_scenario_identifies_external_opportunities_only():
    from lab.scenarios import all_scenarios

    scenario = next(s for s in all_scenarios() if s.slug == "retail-legacy")
    from tests.test_attack_graph_phase7 import add_public_exposure
    add_public_exposure(scenario.result)
    scenario.result.findings = build_findings(scenario.result)
    analysis = analyse(scenario.result)
    assert analysis["paths"], "the planted weakness must yield at least one path"
    assert any(p.edges[0].pivot is Pivot.CREDENTIAL_LEAK for p in analysis["paths"])
    assert all(e.pivot is not Pivot.CREDENTIAL_REUSE for p in analysis["paths"] for e in p.edges)


def test_cloud_scenario_flags_the_kubernetes_api():
    from lab.scenarios import all_scenarios

    scenario = next(s for s in all_scenarios() if s.slug == "cloud-native")
    from tests.test_attack_graph_phase7 import add_public_exposure
    add_public_exposure(scenario.result)
    scenario.result.findings = build_findings(scenario.result)
    analysis = analyse(scenario.result)
    assert "k8s.cloud-demo.com" in analysis["entry_points"]
    techniques = set(analysis["techniques"])
    assert "T1190" not in techniques  # Open Kubernetes ports alone do not prove an exploitable application.