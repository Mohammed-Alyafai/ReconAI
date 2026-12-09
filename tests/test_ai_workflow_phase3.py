"""Phase 3 uses saved history and evidence, never new security-engine decisions."""
import importlib
import json
import threading
from copy import deepcopy

import pytest

from reconai.ai import analysis, investigation
from reconai.ai.workflow import comparison, evidence
from reconai.core import database, history, history_store
from reconai.core.models import ScanResult
from reconai.reports.snapshot import Options, capture
from scripts.create_demo import OfflineProvider, assessment
from tests.test_ai_analysis import GoodProvider
from tests.test_history_phase11 import finding, scan

web = importlib.import_module("web.app")


@pytest.fixture
def pair(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    path = tmp_path / "comparison.sqlite3"
    database.init_db(path)
    original = database.get_conn
    monkeypatch.setattr(database, "get_conn", lambda *_args: original(path))
    baseline = database.save_scan(assessment(False))
    current = database.save_scan(assessment(True))
    other = database.save_scan(ScanResult(domain="other.example.test"))
    monkeypatch.setattr(web, "_ai_cache", {})
    monkeypatch.setattr(web, "_ai_slots", threading.BoundedSemaphore(2))
    return path, baseline, current, other


class CapturingProvider(GoodProvider):
    def __init__(self, name="ollama", bad=False):
        super().__init__()
        self.name = name
        self.inputs = []
        self.bad = bad

    def generate(self, system, user, schema):
        self.inputs.append(json.loads(user))
        response = json.loads(super().generate(system, user, schema))
        if self.bad:
            response["technical_summary"] = "Previously resolved vulnerabilities prove that the system has improved."
        return json.dumps(response)


@pytest.mark.parametrize("name", ["ollama", "deepseek"])
def test_explicit_history_is_bounded_grounded_and_saved_without_mutating_assessment(pair, name):
    _, baseline, current, _ = pair
    result = database.load_result(current)
    before = result.model_dump(mode="json")
    provider = CapturingProvider(name)
    outcome = analysis.generate_analysis(result, provider, baseline_scan_id=baseline)
    assert outcome.source == "llm"
    assert len(provider.inputs) == 1
    selected = outcome.investigation["report_evidence"]["history"]
    authoritative = history_store.compare(baseline, current)
    assert selected["sections"]["findings"]["counts"] == authoritative["findings"]["counts"]
    assert selected["scores"]["deltas"] == authoritative["scores"]["deltas"]
    assert len(selected["records"]) <= comparison.RECORD_LIMIT
    assert outcome.provenance["comparison"]["baseline"]["id"] == baseline
    assert outcome.provenance["comparison"]["current"]["assessment_uid"] == result.assessment_uid
    assert "NOT_REASSESSED" in " ".join(outcome.investigation["coverage_notes"])
    assert "History is not selected" not in " ".join(outcome.investigation["coverage_notes"])
    provider_history = provider.inputs[0]["evidence"]["history"]
    assert "baseline_digest" not in provider_history and "baseline" not in provider_history
    if name == "deepseek":
        assert provider_history["records"] == []
        assert "8.8.8.8" not in json.dumps(provider_history)
    assert result.model_dump(mode="json") == before
    first = database.save_ai_outcome(current, outcome.as_dict())
    bundle = capture(current, Options(include_ai=True, ai_revision=first["revision"],
                                      include_history=True, baseline_id=baseline))
    assert bundle["ai"]["comparison"]["comparison_digest"] == comparison.digest(authoritative)
    again = comparison.load(database.load_result(current), baseline)
    assert again["comparison_digest"] == outcome.provenance["comparison"]["comparison_digest"]
    assert again["current_digest"] == outcome.provenance["comparison"]["current_digest"]


@pytest.mark.parametrize("bad", [True, False])
def test_history_claim_rejection_and_offline_fallback_preserve_summary(pair, bad):
    _, baseline, current, _ = pair
    provider = CapturingProvider(bad=True) if bad else OfflineProvider()
    outcome = analysis.generate_analysis(database.load_result(current), provider, baseline_scan_id=baseline)
    assert outcome.source == "fallback"
    assert outcome.provenance["retry_count"] == (1 if bad else 0)
    assert "prove that the system" not in json.dumps(outcome.as_dict())
    assert outcome.investigation["report_evidence"]["history"]["status"] == "SELECTED"
    assert any("Saved scan comparison" in s for s in outcome.investigation["coverage_notes"])


@pytest.mark.parametrize("selector", ["same", "other", "missing", "zero", "bool", "unsaved"])
def test_invalid_baseline_rejected_before_provider_work(pair, selector):
    _, baseline, current, other = pair
    value = {"same": current, "other": other, "missing": 999999, "zero": 0, "bool": True, "unsaved": baseline}[selector]
    result = database.load_result(current)
    if selector == "unsaved":
        result.scan_id = None
    provider = CapturingProvider()
    with pytest.raises((ValueError, LookupError)):
        analysis.generate_analysis(result, provider, baseline_scan_id=value)
    assert provider.calls == 0


def test_baseline_is_opt_in_and_legacy_cannot_silently_ignore_it(pair, monkeypatch):
    _, baseline, current, _ = pair
    monkeypatch.setenv("AI_WORKFLOW", "legacy")
    with pytest.raises(ValueError, match="requires AI_WORKFLOW=langgraph"):
        analysis.generate_analysis(database.load_result(current), OfflineProvider(), baseline_scan_id=baseline)


@pytest.mark.parametrize("mutation", ["assessment", "finding", "mitre"])
def test_cross_assessment_and_path_reference_mismatches_fail_closed(pair, mutation):
    _, _, current, _ = pair
    result = database.load_result(current)
    if mutation == "assessment":
        result.graph_provenance["assessment_uid"] = "other-assessment"
    elif mutation == "finding":
        result.graph_provenance["paths"][0]["finding_ids"] = ["fabricated-finding"]
    else:
        result.graph_provenance["paths"][0]["mitre_mappings"][0]["finding_id"] = "fabricated-finding"
    provider = CapturingProvider()
    with pytest.raises(ValueError):
        analysis.generate_analysis(result, provider)
    assert provider.calls == 0


def test_modified_current_evidence_cannot_be_compared_as_the_saved_assessment(pair):
    _, baseline, current, _ = pair
    result = database.load_result(current)
    result.services[0].state = "closed"
    with pytest.raises(ValueError, match="does not match"):
        analysis.generate_analysis(result, OfflineProvider(), baseline_scan_id=baseline)


def test_review_stages_keep_saved_uncertainty_and_linked_objects(pair):
    _, _, current, _ = pair
    state = evidence.prepare({"assessment": database.load_result(current)})
    state.update(evidence.review_exposure(state))
    state.update(evidence.review_vulnerabilities(state))
    state.update(evidence.correlate_findings(state))
    state.update(evidence.review_paths(state))
    assert state["vulnerability_review"][0]["applicability"] == "APPLICABLE"
    assert state["exposure_review"]["completeness"] == state["context"]["completeness"]
    fid = state["path_review"][0]["finding_ids"][0]
    assert state["path_review"][0]["path_id"] in state["finding_links"][fid]["path_ids"]
    assert state["path_review"] == state["context"]["paths"]


def test_incompatible_versions_and_unreassessed_findings_keep_history_meaning():
    baseline, current = scan(1), scan(2)
    baseline["findings"] = [finding()]
    current["scoring_provenance"]["engine_version"] = "different-version"
    original = deepcopy((baseline, current))
    selected = comparison.project(history.compare(baseline, current), baseline, current)
    assert selected["scores"]["comparable"] is False
    assert all(value is None for value in selected["scores"]["deltas"].values())
    assert selected["sections"]["findings"]["counts"] == {"NOT_REASSESSED": 1}
    assert "NOT DIRECTLY COMPARABLE" in selected["summary"]
    assert (baseline, current) == original


def test_report_refuses_different_baseline_from_selected_ai_revision(pair):
    _, baseline, current, _ = pair
    third = assessment(True)
    third.started_at = "2026-10-03T10:00:00+00:00"
    latest = database.save_scan(third)
    out = analysis.generate_analysis(database.load_result(latest), OfflineProvider(), baseline_scan_id=baseline)
    saved = database.save_ai_outcome(latest, out.as_dict())
    with pytest.raises(ValueError, match="does not match"):
        capture(latest, Options(include_ai=True, ai_revision=saved["revision"], include_history=True, baseline_id=current))


@pytest.mark.parametrize("query,code", [("baseline=0&refresh=1",400), ("baseline=true&refresh=1",400),
    ("baseline=1",400), ("baseline=1&baseline=2&refresh=1",400), ("baseline=999&refresh=1",404),
    ("baseline=2&refresh=1",400), ("baseline=3&refresh=1",400)])
def test_api_rejects_invalid_explicit_selection_before_task_submission(pair, monkeypatch, query, code):
    def forbidden(*args):
        pytest.fail("Invalid selection submitted an AI task")
    monkeypatch.setattr("reconai.core.ai_tasks.submit", forbidden)
    assert web.app.test_client().post("/api/scan/2/ai-analysis?"+query).status_code == code


def test_api_does_not_reuse_incompatible_cached_or_pending_work(pair, monkeypatch):
    _, baseline, current, _ = pair
    monkeypatch.setattr(web, "_ai_cache", {current: {"status": "pending", "scan_id": current}})
    response = web.app.test_client().post(f"/api/scan/{current}/ai-analysis?baseline={baseline}&refresh=1")
    assert response.status_code == 409


def test_api_generates_and_saves_selected_comparison_using_existing_worker(pair, monkeypatch):
    _, baseline, current, _ = pair
    class InlineThread:
        def __init__(self, *, target, daemon):
            self.target = target
        def start(self):
            self.target()
    monkeypatch.setattr(web.threading, "Thread", InlineThread)
    monkeypatch.setattr(investigation, "resolve_provider", lambda: OfflineProvider())
    monkeypatch.setattr(web, "_ai_cache", {current: {"status": "ready", "source": "old-cache"}})
    client = web.app.test_client()
    response = client.post(f"/api/scan/{current}/ai-analysis?baseline={baseline}&refresh=1")
    assert response.status_code == 202
    saved = client.get(f"/api/scan/{current}/ai-analysis").get_json()
    assert saved["status"] == "ready"
    assert saved["comparison"]["baseline"]["id"] == baseline
    assert database.get_ai_outcome(current)["comparison"] == saved["comparison"]


def test_cli_accepts_explicit_baseline_and_refuses_invalid_selection(pair, monkeypatch, capsys):
    from reconai import cli
    _, baseline, current, _ = pair
    monkeypatch.setattr(investigation, "resolve_provider", lambda: OfflineProvider())
    assert cli.main(["ai", "analyse", str(current), "--baseline", str(baseline), "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["comparison"]["baseline"]["id"] == baseline
    assert cli.main(["ai", "analyse", str(current), "--baseline", str(current), "--json"]) == 1
    assert "Baseline must precede" in capsys.readouterr().err


def test_history_records_omissions_are_disclosed_under_small_context_budget(pair, monkeypatch):
    from dataclasses import replace
    _, baseline, current, _ = pair
    result = database.load_result(current)
    context = investigation.build_context(result)
    context["history"] = comparison.load(result, baseline)
    before = deepcopy(context)
    monkeypatch.setattr(investigation, "CONFIG", replace(investigation.CONFIG, ollama_context_length=4096))
    payload = investigation.provider_context(context, result)
    scope = payload["discussion_scope"]["history_records"]
    assert scope["provided"] == len(payload["history"]["records"])
    assert scope["provided"] + scope["omitted"] == scope["saved"]
    assert scope["omitted"] > 0
    assert payload["history"]["summary"] == context["history"]["summary"]
    assert context == before


def test_comparison_generation_never_rebuilds_scoring_paths_or_remediation(pair, monkeypatch):
    from reconai.core import attack_graph, remediation, risk_engine
    _, baseline, current, _ = pair
    result = database.load_result(current)
    def forbidden(*args, **kwargs):
        pytest.fail("Comparison must use saved contracts")
    monkeypatch.setattr(risk_engine, "score_result", forbidden)
    monkeypatch.setattr(attack_graph, "build_snapshot", forbidden)
    monkeypatch.setattr(remediation, "build_snapshot", forbidden)
    outcome = analysis.generate_analysis(result, OfflineProvider(), baseline_scan_id=baseline)
    assert outcome.provenance["comparison"]["baseline"]["id"] == baseline


@pytest.mark.real_identity
@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_explicit_ai_comparison_preserves_role_and_csrf_boundaries(pair, role):
    from tests.test_access_control import account, signed_in
    _, baseline, current, _ = pair
    user = account(role, username="phase3-"+role)
    client, headers = signed_in(web.app, user)
    url = f"/api/scan/{current}/ai-analysis?baseline={baseline}&refresh=1"
    assert client.post(url).status_code == 403
    if role == "viewer":
        assert client.post(url, headers=headers).status_code == 403
    with database.get_conn() as conn:
        assert conn.execute("SELECT count(*) FROM ai_analysis_tasks").fetchone()[0] == 0
