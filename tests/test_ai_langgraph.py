"""Opt-in orchestration boundaries; no real model or cloud requests."""
import builtins
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from reconai.ai import investigation
from reconai.ai.analysis import generate_analysis
from reconai.ai.workflow import graph
from reconai.core import config, database
from reconai.reports.snapshot import Options
from reconai.reports.snapshot import capture as capture_report
from tests.test_ai_orchestration_contract import (
    CASES,
    FIXED_TIME,
    capture,
    case_input,
    current_fixture,
)


@pytest.fixture
def saved(monkeypatch):
    monkeypatch.setattr(investigation, "utcnow", lambda: FIXED_TIME)
    monkeypatch.setattr(investigation, "CONFIG", replace(investigation.CONFIG, ollama_context_length=16384))
    return current_fixture()


@pytest.mark.parametrize("selection", [None, "", "legacy", " LEGACY "])
def test_default_and_legacy_never_import_optional_dependencies(selection, saved, monkeypatch):
    if selection is None:
        monkeypatch.delenv("AI_WORKFLOW", raising=False)
    else:
        monkeypatch.setenv("AI_WORKFLOW", selection)
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.startswith(("langgraph", "langsmith")):
            pytest.fail("Legacy workflow must not import the optional stack")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    result, provider, attempts = case_input(saved["scan"], CASES[0])
    assert capture(generate_analysis(result, provider, attempts), provider) == saved["cases"]["local_slots"]


@pytest.mark.parametrize("selection", ["true", "agent", "typo"])
def test_invalid_flag_fails_before_provider_work(selection, saved, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", selection)
    result, provider, attempts = case_input(saved["scan"], CASES[0])
    with pytest.raises(ValueError, match="AI_WORKFLOW must be legacy or langgraph"):
        generate_analysis(result, provider, attempts)
    assert provider.requests == [] and provider.readiness_checks == 0


def test_missing_dependency_has_explicit_recovery_without_provider_call(saved, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    original = builtins.__import__

    def missing(name, *args, **kwargs):
        if name.startswith("langgraph"):
            raise ModuleNotFoundError("synthetic missing dependency")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    result, provider, attempts = case_input(saved["scan"], CASES[0])
    with pytest.raises(RuntimeError, match="Install requirements.txt or set AI_WORKFLOW=legacy"):
        generate_analysis(result, provider, attempts)
    assert provider.requests == [] and provider.readiness_checks == 0


def test_infrastructure_failure_is_not_retried_or_replayed_as_legacy(saved, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    calls = []

    def fail(*args):
        calls.append(args)
        raise RuntimeError("synthetic infrastructure failure")

    monkeypatch.setattr(investigation, "generate", fail)
    result, provider, attempts = case_input(saved["scan"], CASES[0])
    with pytest.raises(RuntimeError, match="synthetic infrastructure failure"):
        generate_analysis(result, provider, attempts)
    assert len(calls) == 1


def test_flag_can_switch_back_without_changing_results(saved, monkeypatch):
    calls = []
    original = graph.generate

    def observe(*args):
        calls.append("graph")
        return original(*args)

    monkeypatch.setattr(graph, "generate", observe)
    for selection in ("legacy", "langgraph", "legacy"):
        monkeypatch.setenv("AI_WORKFLOW", selection)
        result, provider, attempts = case_input(saved["scan"], CASES[0])
        assert capture(generate_analysis(result, provider, attempts), provider) == saved["cases"]["local_slots"]
    assert calls == ["graph"]


def test_dotenv_uses_existing_loader_and_environment_precedence(tmp_path, saved, monkeypatch):
    path = tmp_path / "workflow.env"
    path.write_text("AI_WORKFLOW=langgraph\n", encoding="utf-8")
    monkeypatch.delenv("AI_WORKFLOW", raising=False)
    config.load_dotenv(path)
    result, provider, attempts = case_input(saved["scan"], CASES[0])
    assert capture(generate_analysis(result, provider, attempts), provider) == saved["cases"]["local_slots"]
    monkeypatch.setenv("AI_WORKFLOW", "legacy")
    config.load_dotenv(path)
    import os
    assert os.environ["AI_WORKFLOW"] == "legacy"


def test_ambient_tracing_cannot_export_assessment_state(saved, monkeypatch):
    from langsmith.run_helpers import get_tracing_context
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    monkeypatch.setenv("LANGSMITH_API_KEY", "synthetic-not-a-real-key")
    attempted_network = []

    def forbidden(*args, **kwargs):
        attempted_network.append(True)
        raise AssertionError("Unexpected external tracing/network")

    monkeypatch.setattr("requests.sessions.Session.send", forbidden)
    monkeypatch.setattr("httpx.Client.send", forbidden)
    monkeypatch.setattr("httpx2.Client.send", forbidden)
    monkeypatch.setattr("socket.create_connection", forbidden)
    original = investigation.generate
    observed = []

    def inspect(*args):
        observed.append(get_tracing_context()["enabled"])
        return original(*args)

    monkeypatch.setattr(investigation, "generate", inspect)
    result, provider, attempts = case_input(saved["scan"], CASES[0])
    assert capture(generate_analysis(result, provider, attempts), provider) == saved["cases"]["local_slots"]
    assert observed == [False]
    assert attempted_network == []


def test_concurrent_invocations_keep_provider_and_result_isolated(saved, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")

    def run(case):
        result, provider, attempts = case_input(saved["scan"], case)
        return case[0], capture(generate_analysis(result, provider, attempts), provider)

    selected = [CASES[0], CASES[1], CASES[4], CASES[13]]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for name, actual in pool.map(run, selected):
            assert actual == saved["cases"][name]


@pytest.mark.parametrize("selection", ["legacy", "langgraph"])
def test_saved_revisions_and_report_contract_remain_compatible(selection, saved, monkeypatch, tmp_path):
    monkeypatch.setenv("AI_WORKFLOW", selection)
    path = tmp_path / "revisions.sqlite3"
    database.init_db(path)
    result, provider, attempts = case_input(saved["scan"], CASES[0])
    result.scan_id = None
    scan_id = database.save_scan(result, db_path=path)
    result = database.load_result(scan_id, path)
    before = database.get_scan(scan_id, path)
    first = database.save_ai_outcome(scan_id, generate_analysis(result, provider, attempts).as_dict(), path)
    _, second_provider, _ = case_input(saved["scan"], CASES[13])
    second = database.save_ai_outcome(scan_id, generate_analysis(result, second_provider).as_dict(), path)
    assert [first["revision"], second["revision"]] == [1, 2]
    after = database.get_scan(scan_id, path)
    for key in ("risk_score", "security_score", "scoring_provenance", "graph_provenance",
                "remediation_provenance", "completeness"):
        assert before[key] == after[key]
    bundle = capture_report(scan_id, Options(include_ai=True, ai_revision=1), db_path=path)
    assert bundle["ai"]["revision"] == 1
    assert bundle["ai"]["source"] == "llm"
    assert database.get_ai_outcome(scan_id, path)["source"] == "fallback"
