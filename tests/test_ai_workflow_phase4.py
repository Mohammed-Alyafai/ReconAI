"""Durable workflow safety, recovery and unchanged attachment contracts."""
import json
from unittest.mock import patch

import pytest

from reconai.ai.workflow import evidence
from reconai.ai.workflow import persistence as p
from reconai.core import database
from scripts.create_demo import assessment
from tests.test_ai_workflow_phase3 import CapturingProvider


@pytest.fixture
def durable(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    path = tmp_path / "durable.sqlite3"
    database.init_db(path)
    baseline = database.save_scan(assessment(False), db_path=path)
    scan = database.save_scan(assessment(True), db_path=path)
    provider = CapturingProvider()
    return path, baseline, scan, provider


def new(durable, comparison=False):
    path, baseline, scan, provider = durable
    return p.create(scan, baseline_id=baseline if comparison else None, provider=provider, db_path=path)


def run(durable, run_id):
    return p.execute(run_id, provider=durable[3], db_path=durable[0])


def count(path):
    with database.get_conn(path) as conn:
        return conn.execute("SELECT count(*) FROM ai_analysis_versions").fetchone()[0]


@pytest.mark.parametrize("comparison", [False, True])
def test_completed_run_is_idempotent_and_does_not_rewind_latest(durable, comparison):
    path, _, scan, provider = durable
    run_id = new(durable, comparison)
    saved = run(durable, run_id)
    assert saved["source"] == "llm"
    assert saved["workflow_run_id"] == run_id
    assert len(provider.inputs) == 1
    newer = database.save_ai_outcome(scan, {"source": "fallback"}, path)
    assert run(durable, run_id) == saved
    assert database.get_ai_outcome(scan, path)["revision"] == newer["revision"]
    assert count(path) == 2 and len(provider.inputs) == 1
    assert p.status(run_id, path)["status"] == "COMPLETED"


@pytest.mark.parametrize("node", ["prepare", "review_exposure", "review_vulnerabilities", "correlate_findings", "review_paths"])
def test_restart_before_each_evidence_boundary(durable, node):
    run_id = new(durable)
    with patch.object(evidence, node, side_effect=RuntimeError("simulated interruption")), pytest.raises(RuntimeError):
        run(durable, run_id)
    assert not durable[3].inputs
    assert run(durable, run_id)["source"] == "llm"
    assert len(durable[3].inputs) == 1


def test_interruption_during_provider_is_blocked_without_repeat(durable):
    run_id = new(durable)
    with patch.object(p.investigation, "generate", side_effect=KeyboardInterrupt), pytest.raises(KeyboardInterrupt):
        run(durable, run_id)
    assert p.status(run_id, durable[0])["status"] == "BLOCKED"
    with pytest.raises(p.RecoveryBlocked, match="uncertain"):
        run(durable, run_id)
    assert count(durable[0]) == 0 and not durable[3].inputs


def test_receipt_survives_crash_before_graph_checkpoint(durable):
    run_id = new(durable)
    original = p._update
    def crash(path, rid, token, **values):
        original(path, rid, token, **values)
        if "result_json" in values:
            raise RuntimeError("crash after receipt")
    with patch.object(p, "_update", crash), pytest.raises(RuntimeError):
        run(durable, run_id)
    assert len(durable[3].inputs) == 1
    assert run(durable, run_id)["source"] == "llm"
    assert len(durable[3].inputs) == 1 and count(durable[0]) == 1


def test_ready_result_survives_attachment_failure(durable):
    run_id = new(durable)
    with patch.object(database, "save_ai_outcome", side_effect=RuntimeError("before commit")), pytest.raises(RuntimeError):
        run(durable, run_id)
    assert run(durable, run_id)["source"] == "llm"
    assert len(durable[3].inputs) == 1 and count(durable[0]) == 1


def test_post_commit_interruption_never_duplicates(durable):
    run_id = new(durable)
    original = database.save_ai_outcome
    def crash(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("after commit")
    with patch.object(database, "save_ai_outcome", crash), pytest.raises(RuntimeError):
        run(durable, run_id)
    run(durable, run_id)
    assert count(durable[0]) == 1 and len(durable[3].inputs) == 1


@pytest.mark.parametrize("column", ["version", "input_digest", "provider_digest"])
def test_changed_contract_blocks_resume(durable, column):
    run_id = new(durable)
    with database.get_conn(durable[0]) as conn:
        conn.execute(f"UPDATE ai_investigation_runs SET {column}='changed' WHERE run_id=?", (run_id,))
    with pytest.raises(p.RecoveryBlocked):
        run(durable, run_id)
    assert not durable[3].inputs


def test_process_lock_prevents_competing_delivery(durable):
    run_id = new(durable)
    with p.run_lock(durable[0], run_id), pytest.raises(p.RecoveryBlocked, match="owned"):
        run(durable, run_id)
    assert run(durable, run_id)["source"] == "llm"


def test_stale_owner_cannot_update_or_commit(durable):
    run_id = new(durable)
    with database.get_conn(durable[0]) as conn:
        conn.execute("UPDATE ai_investigation_runs SET claim_token='new',status='READY',outcome_json='{}' WHERE run_id=?", (run_id,))
    with pytest.raises(p.RecoveryBlocked):
        p._update(durable[0], run_id, "old", status="FAILED")
    with pytest.raises(ValueError, match="stale ownership"):
        database.save_ai_outcome(durable[2], {}, durable[0], run_id=run_id, claim_token="old")
    assert count(durable[0]) == 0


def test_checkpoint_serializer_rejects_executable_types():
    serde = p.JsonState()
    with pytest.raises(TypeError):
        serde.dumps_typed(object())
    with pytest.raises(ValueError):
        serde.loads_typed(("pickle", b"ignored"))
    with pytest.raises(ValueError):
        serde.loads_typed((p.VERSION, json.dumps(["module", "os.system"]).encode()))
    value = {"__type__": "arbitrary", "items": (1, None, [True])}
    assert serde.loads_typed(serde.dumps_typed(value)) == value


def test_legacy_flag_refuses_durable(durable, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", "legacy")
    with pytest.raises(ValueError, match="AI_WORKFLOW"):
        new(durable)


@pytest.mark.parametrize("boundary", ["evidence", "provider_started", "result_json", "outcome_json"])
def test_actual_process_death_and_new_process_recovery(durable, boundary):
    import os
    import subprocess
    import sys
    run_id = new(durable)
    script = """
import os, sys
from pathlib import Path
from reconai.ai.workflow import persistence as p, evidence
from tests.test_ai_workflow_phase3 import CapturingProvider
path, run_id, boundary = sys.argv[1:]
if boundary == 'evidence':
    evidence.review_exposure = lambda state: os._exit(73)
else:
    original = p._update
    def stop(path, run_id, token, **values):
        original(path, run_id, token, **values)
        if boundary in values:
            os._exit(73)
    p._update = stop
p.execute(run_id, provider=CapturingProvider(), db_path=Path(path))
"""
    completed = subprocess.run([sys.executable, "-B", "-c", script, str(durable[0]), run_id, boundary],
                               env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, timeout=60,
                               capture_output=True, text=True, check=False)
    assert completed.returncode == 73, completed.stderr
    if boundary == "provider_started":
        with pytest.raises(p.RecoveryBlocked, match="uncertain"):
            run(durable, run_id)
        assert not durable[3].inputs and count(durable[0]) == 0
    else:
        assert run(durable, run_id)["source"] == "llm"
        assert len(durable[3].inputs) == (1 if boundary == "evidence" else 0)
        assert count(durable[0]) == 1


def test_backup_restore_includes_checkpoint_receipts(durable):
    import sqlite3
    run_id = new(durable)
    with patch.object(evidence, "review_paths", side_effect=RuntimeError("stop")), pytest.raises(RuntimeError):
        run(durable, run_id)
    restored = durable[0].with_name("restored.sqlite3")
    with sqlite3.connect(durable[0]) as source, sqlite3.connect(restored) as target:
        source.backup(target)
    saved = p.execute(run_id, provider=durable[3], db_path=restored)
    assert saved["source"] == "llm" and count(restored) == 1
    assert count(durable[0]) == 0


def test_credentials_not_checkpointed_and_deleted_runs_clean_up(durable):
    run_id = new(durable)
    durable[3].api_key = "secret-provider-key-marker"
    run(durable, run_id)
    with database.get_conn(durable[0]) as conn:
        assert conn.execute("SELECT count(*) FROM checkpoints WHERE thread_id=?", (run_id,)).fetchone()[0] > 0
        for table in ("checkpoints", "writes", "ai_investigation_runs"):
            for row in conn.execute("SELECT * FROM " + table):
                assert "secret-provider-key-marker" not in str(tuple(row))
        conn.execute("DELETE FROM ai_investigation_runs WHERE run_id=?", (run_id,))
        assert conn.execute("SELECT count(*) FROM checkpoints WHERE thread_id=?", (run_id,)).fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM writes WHERE thread_id=?", (run_id,)).fetchone()[0] == 0


def test_cli_creates_resumes_and_reads_status(durable, monkeypatch, capsys):
    from reconai import cli
    original = database.get_conn
    monkeypatch.setattr(database, "get_conn", lambda *_: original(durable[0]))
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(p, "resolve_provider", lambda: durable[3])
    assert cli.main(["ai", "run", str(durable[2])]) == 0
    saved = json.loads(capsys.readouterr().out)
    run_id = saved["workflow_run_id"]
    assert cli.main(["ai", "run", "--resume", run_id]) == 0
    assert json.loads(capsys.readouterr().out) == saved
    assert cli.main(["ai", "run", "--status", run_id]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "COMPLETED"
    assert cli.main(["ai", "run", str(durable[2]), "--resume", run_id]) == 1
    assert len(durable[3].inputs) == 1



def test_offline_fallback_is_saved_once(durable):
    run_id = new(durable)
    with patch.object(durable[3], "available", return_value=(False, "offline")):
        saved = run(durable, run_id)
    assert saved["source"] == "fallback" and not durable[3].inputs
    assert run(durable, run_id) == saved and count(durable[0]) == 1


def test_attachment_commit_rejects_wrong_scan(durable):
    run_id = new(durable)
    saved = run(durable, run_id)
    with pytest.raises(ValueError, match="Unknown AI run"):
        database.save_ai_outcome(durable[1], saved, durable[0], run_id=run_id)


def test_deleted_baseline_refuses_recovery(durable):
    run_id = new(durable, comparison=True)
    with patch.object(p.comparison, "load", side_effect=LookupError("Baseline missing")), pytest.raises(LookupError):
        run(durable, run_id)
    assert not durable[3].inputs
