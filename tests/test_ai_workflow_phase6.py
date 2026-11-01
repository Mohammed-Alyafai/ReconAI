"""Qualification reports must not confuse compatibility with rollout readiness."""
from copy import deepcopy

import pytest

from scripts import evaluate_ai_workflows as evaluation


@pytest.mark.parametrize("repeats", [0, 21, -1, True, 1.5])
def test_invalid_budget_creates_no_output(tmp_path, repeats):
    output = tmp_path / "untouched"
    with pytest.raises(ValueError, match="repetitions"):
        evaluation.run(output, repeats)
    assert not output.exists()


def test_output_guard_rejects_outside_and_existing_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(evaluation, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="test-artifacts"):
        evaluation.new_output(tmp_path / "outside")
    output = evaluation.new_output(tmp_path / "test-artifacts" / "safe")
    marker = output / "preserve.txt"
    marker.write_text("original", encoding="utf-8")
    with pytest.raises(FileExistsError):
        evaluation.new_output(output)
    assert marker.read_text(encoding="utf-8") == "original"


def test_canonical_comparison_does_not_hide_changed_security_facts():
    original = {"analysis": {"risk": 42}, "revision": 1, "attachment_id": "old"}
    changed = deepcopy(original)
    changed.update(revision=2, attachment_id="new")
    assert evaluation.canonical(original) == evaluation.canonical(changed)
    changed["analysis"]["risk"] = 0
    assert evaluation.canonical(original) != evaluation.canonical(changed)


def test_network_guard_refuses_connections():
    with pytest.raises(RuntimeError, match="forbids network"):
        evaluation.forbidden_network("ignored")


def test_evaluation_keeps_live_readiness_unmeasured(tmp_path, monkeypatch):
    monkeypatch.setattr(evaluation, "ROOT", tmp_path)
    report = evaluation.run(tmp_path / "test-artifacts" / "qualification", 1,
                            case_names=["local_slots", "repair"])
    assert report["compatibility_pass"]
    assert len(report["matrix"]) == 8
    assert all(row["one_attachment_per_run"] for row in report["matrix"])
    assert report["live_provider_measurements"] is None
    assert not report["broad_rollout_ready"]
    assert report["adversarial_gate_pass"] == all(r["rejected"] for r in report["adversarial_outputs"])


def test_legacy_switch_after_durable_run_preserves_saved_revision(tmp_path, monkeypatch):
    from reconai.ai.analysis import generate_analysis
    from reconai.ai.workflow import persistence
    from reconai.core import database
    from scripts.create_demo import assessment
    from tests.test_ai_workflow_phase3 import CapturingProvider
    path = tmp_path / "rollback.sqlite3"
    database.init_db(path)
    scan_id = database.save_scan(assessment(True), db_path=path)
    provider = CapturingProvider()
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    run_id = persistence.create(scan_id, provider=provider, db_path=path, review_evidence=True)
    first = persistence.execute(run_id, provider=provider, db_path=path)
    monkeypatch.setenv("AI_WORKFLOW", "legacy")
    result = database.load_result(scan_id, path)
    second = database.save_ai_outcome(scan_id, generate_analysis(result, provider).as_dict(), path)
    assert second["revision"] == first["revision"] + 1
    assert "controlled_review" not in second
    retained = database.get_ai_outcome(scan_id, path, revision=first["revision"])
    assert retained["controlled_review"] == first["controlled_review"]
    with pytest.raises(ValueError, match="AI_WORKFLOW"):
        persistence.execute(run_id, provider=provider, db_path=path)
