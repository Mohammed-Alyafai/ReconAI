"""Dashboard route contracts for the evidence graph and remediation APIs."""

import importlib

from reconai.ai import graph as graph_logic
from reconai.core import analyzer, database
from reconai.core.models import Asset, PortFinding, ScanResult

web_module = importlib.import_module("web.app")


def _stored_scan(tmp_path, monkeypatch):
    db_path = tmp_path / "dashboard.sqlite3"
    database.init_db(db_path)
    result = ScanResult(domain="example.test")
    result.assets = [Asset(
        hostname="api.example.test", ip_addresses=["8.8.8.8"], is_live=True,
    )]
    result.ports = [PortFinding(host="api.example.test", port=6379, service="redis", ip="8.8.8.8")]
    result.findings = analyzer.build_findings(result)
    scan_id = database.save_scan(result, db_path=db_path)
    original_get_scan = database.get_scan
    monkeypatch.setattr(
        database, "get_scan",
        lambda requested_id: original_get_scan(requested_id, db_path=db_path),
    )
    return scan_id


def test_graph_api_preserves_visualization_contract_and_evidence(monkeypatch):
    result = ScanResult(domain="example.test")
    result.assets = [Asset(hostname="api.example.test", ip_addresses=["8.8.8.8"])]
    result.ports = [PortFinding(host="api.example.test", port=6379, service="redis", ip="8.8.8.8")]
    result.findings = analyzer.build_findings(result)
    attack_graph = graph_logic.build_graph(result)
    monkeypatch.setattr(web_module, "build_cached_graph", lambda _scan_id: attack_graph)

    response = web_module.app.test_client().get("/api/scan/7/graph")

    assert response.status_code == 200
    payload = response.get_json()
    nodes = {node["id"]: node for node in payload["nodes"]}
    assert nodes["internet"]["name"] == "Internet"
    assert nodes["api.example.test"]["role"] == "database"
    assert nodes["api.example.test"]["finding_id"]
    assert nodes["api.example.test"]["evidence"]
    assert payload["links"] and {"source", "target", "reason"} <= payload["links"][0].keys()
    assert isinstance(payload["paths"], list)


def test_summary_remediation_and_explain_routes_share_persisted_evidence(tmp_path, monkeypatch):
    scan_id = _stored_scan(tmp_path, monkeypatch)
    client = web_module.app.test_client()

    summary_response = client.get(f"/api/scan/{scan_id}/summary")
    remediation_response = client.get(f"/api/scan/{scan_id}/remediation")
    assert summary_response.status_code == 200
    assert remediation_response.status_code == 200
    summary = summary_response.get_json()
    remediation = remediation_response.get_json()
    assert summary["domain"] == "example.test"
    assert summary["most_dangerous_issue"]["evidence"]
    assert summary["risk_breakdown"]["version"]
    assert remediation["ranking"]

    finding_id = summary["most_dangerous_issue"]["finding_id"]
    explain_response = client.get(f"/api/scan/{scan_id}/explain/{finding_id}")
    assert explain_response.status_code == 200
    explanation = explain_response.get_json()
    assert explanation["finding_id"] == finding_id
    assert explanation["evidence"]["source"] == "ports"
    assert "counterfactual" in explanation
