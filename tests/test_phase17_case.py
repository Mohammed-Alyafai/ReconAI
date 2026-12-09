"""Phase 17 report integrity and bounded case acceptance."""
import asyncio
from copy import deepcopy
from html.parser import HTMLParser

import pytest

from lab.phase17_case import comparison, controlled_change, render, run, validate
from reconai.core.attack_graph import build_snapshot, select, unavailable
from reconai.core.models import Asset
from scripts.create_demo import assessment


@pytest.fixture(scope="module")
def case(tmp_path_factory):
    return run(tmp_path_factory.mktemp("phase17") / "case")


def test_live_change_is_affirmative(case):
    lab = case["lab"]
    assert case["status"] == "PASS"
    assert lab["before"]["config"]["expose_dummy_env"] is True
    assert lab["after"]["config"]["expose_dummy_env"] is False
    assert lab["before"]["direct_response"]["status"] == 200
    assert lab["after"]["direct_response"]["status"] == 404
    assert lab["model_comparison"]["observed_public_paths_removed"] is None
    assert lab["model_comparison"]["observed_security_score_delta"] is None
    assert lab["model_comparison"]["independent_modeled_paths_removed"] == 1


def test_collector_failure_cannot_pass(monkeypatch):
    async def failed(session, base, errors):
        errors.append("deliberate failure")
        return []
    monkeypatch.setattr("lab.phase17_case.tech.fingerprint_paths", failed)
    assert not asyncio.run(controlled_change())["passed"]


def test_report_links_resolve_and_markup_escaped(case):
    class Links(HTMLParser):
        def __init__(self):
            super().__init__()
            self.ids, self.targets = [], []
        def handle_starttag(self, tag, attrs):
            row = dict(attrs)
            if "id" in row:
                self.ids.append(row["id"])
            if row.get("href", "").startswith("#"):
                self.targets.append(row["href"][1:])
    copied = deepcopy(case)
    copied["saved"]["remediation_provenance"]["remediations"][0]["title"] = '<script>alert("fixture")</script>'
    html = render(copied)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    parser = Links()
    parser.feed(html)
    assert len(parser.ids) == len(set(parser.ids))
    assert set(parser.targets) <= set(parser.ids)


@pytest.mark.parametrize("defect", ["evidence", "finding", "edge", "action"])
def test_broken_proof_rejected(case, defect):
    saved = deepcopy(case["saved"])
    graph = saved["graph_provenance"]
    fixes = saved["remediation_provenance"]["remediations"]
    if defect == "evidence":
        graph["evidence"] = []
    elif defect == "finding":
        saved["findings"] = []
    elif defect == "edge":
        graph["graph"]["edges"][0]["target"] = "missing"
    else:
        fixes[0]["affected_path_ids"] = ["missing"]
    with pytest.raises(AssertionError):
        validate(graph, saved["findings"], fixes)


def test_saved_priority_not_recalculated_and_ties_fixed():
    rows = [dict(remediation_id="b", severity="critical", finding_risk=99, priority_rank=2, paths_removed=1),
            dict(remediation_id="a", severity="critical", finding_risk=50, priority_rank=1, paths_removed=2)]
    result = comparison(rows)
    assert result["severity"]["order"] == ["a", "b"]
    assert result["finding_risk"]["order"] == ["b", "a"]
    assert result["saved_priority"]["top_one_paths_broken"] == 2
    assert comparison([])["severity"]["top_one_paths_broken"] is None


def test_shared_ip_does_not_create_cross_host_route():
    result = assessment()
    result.assets.append(Asset(hostname="unrelated.example.test", ip_addresses=["8.8.8.8"],
        dns_outcomes={"A": "EXISTS"}, dns_records={"A": ["8.8.8.8"]}))
    graph = build_snapshot(result)
    assert graph["paths"]
    assert all(p["hostname"] == "api.demo.example.test" for p in graph["paths"])
    assert all(e["type"] != "LEADS_TO" for e in graph["graph"]["edges"])


def test_truncated_and_missing_never_mean_complete():
    graph = select(build_snapshot(assessment()), limit=0)
    assert not graph["paths"] and graph["completeness"]["truncated"]
    absent = unavailable("old-scan")
    assert absent["available"] is False
    assert absent["completeness"]["historical_paths_absent"]
    assert not absent["completeness"]["graph_complete"]


def test_existing_output_refused(tmp_path):
    with pytest.raises(FileExistsError):
        run(tmp_path)
