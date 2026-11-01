"""Command-line parsing and user-facing failure paths."""

import pytest
from types import SimpleNamespace

from reconai import cli
from reconai.core import database
from reconai.core.models import ScanResult


@pytest.mark.parametrize("json_output", [False, True])
def test_ai_cli_appends_attachment_without_changing_snapshots(monkeypatch, capsys, tmp_path, json_output):
    import json
    from reconai.ai import analysis

    path = tmp_path / "cli-ai.sqlite3"
    database.init_db(path)
    result = ScanResult(domain="example.test", completeness={"assessment": "PARTIAL"})
    scan_id = database.save_scan(result, db_path=path)
    loaded = database.load_result(scan_id, path)
    before = loaded.model_dump(mode="json", exclude={"observations"})
    outcome = analysis.generate_analysis(loaded, provider=SimpleNamespace(
        name="ollama", model="test", available=lambda: (False, "offline")))
    monkeypatch.setattr(analysis, "generate_analysis", lambda value: outcome)
    monkeypatch.setattr(database, "init_db", lambda: None)
    get_scan, load_result, save = database.get_scan, database.load_result, database.save_ai_outcome
    monkeypatch.setattr(database, "get_scan", lambda value, db_path=None: get_scan(value, path))
    monkeypatch.setattr(database, "load_result", lambda value: load_result(value, path))
    monkeypatch.setattr(database, "save_ai_outcome", lambda value, payload: save(value, payload, path))

    for revision in (1, 2):
        assert cli.main(["ai", "analyse", str(scan_id)] + (["--json"] if json_output else [])) == 0
        output = capsys.readouterr().out
        assert database.get_ai_outcome(scan_id, path)["revision"] == revision
        if json_output:
            assert json.loads(output)["revision"] == revision
    assert load_result(scan_id, path).model_dump(mode="json", exclude={"observations"}) == before
    assert database.get_ai_outcome(scan_id, path, revision=1)["revision"] == 1


def test_cli_rejects_host_limit_outside_safety_bound(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "example.test", "--limit", "101"])

    assert exc.value.code == 2
    assert "between 1 and 100" in capsys.readouterr().err


def test_history_reports_empty_database(monkeypatch, capsys):
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(database, "list_scans", lambda *_args: [])

    assert cli.main(["history"]) == 0
    assert "No scans recorded yet." in capsys.readouterr().out


def test_show_returns_nonzero_for_unknown_scan(monkeypatch, capsys):
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(database, "get_scan", lambda _scan_id: None)

    assert cli.main(["show", "404"]) == 1
    assert "Scan 404 not found." in capsys.readouterr().err


def test_diff_returns_nonzero_for_missing_scan(monkeypatch, capsys):
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(database, "compare_scans", lambda *_args: {"error": "scan missing"})

    assert cli.main(["diff", "1", "2"]) == 1
    assert "scan missing" in capsys.readouterr().err


def test_diff_labels_missing_assets_as_unobserved_not_removed(monkeypatch, capsys):
    from tests.test_history_phase11 import scan
    old,new=scan(),scan(2)
    old['assets']=[{'hostname':'missing.example.test'}]
    monkeypatch.setattr(database,'init_db',lambda:None)
    monkeypatch.setattr(database,'get_scan',lambda i,_path=None:old if i==1 else new)
    assert cli.main(['diff','1','2'])==0
    output=capsys.readouterr().out
    assert 'no longer observed' in output and 'not proof of removal' in output
    assert 'comparison confidence' in output


def test_scan_refusal_is_a_clear_cli_error(monkeypatch, capsys):
    async def refuse(*_args, **_kwargs):
        raise RuntimeError("authorization required")

    monkeypatch.setattr(cli, "run_scan", refuse)

    assert cli.main(["scan", "example.test"]) == 2
    assert "Refused: authorization required" in capsys.readouterr().err


def _stub_completed_scan(monkeypatch, *, status):
    async def scan(domain, **_kwargs):
        return ScanResult(domain=domain, status=status, duration_seconds=0.25)

    monkeypatch.setattr(cli, "run_scan", scan)
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(database, "save_scan", lambda *_args: 42)
    monkeypatch.setattr(database, "compute_risk_score", lambda _result: 0)


def test_scan_json_stdout_is_machine_parseable(monkeypatch, capsys):
    _stub_completed_scan(monkeypatch, status="PARTIAL")

    assert cli.main(["scan", "example.test", "--json"]) == 0
    captured = capsys.readouterr()

    import json
    payload = json.loads(captured.out)
    assert payload["scan_id"] == 42
    assert payload["status"] == "PARTIAL"
    assert "scanning example.test" not in captured.out


def test_scan_human_output_identifies_partial_results(monkeypatch, capsys):
    _stub_completed_scan(monkeypatch, status="PARTIAL")

    assert cli.main(["scan", "example.test"]) == 0
    output = capsys.readouterr().out

    assert "Scan #42 partial in 0.25s" in output
    assert "Scan #42 complete" not in output


def test_scan_human_output_does_not_disclose_authorisation_reference(monkeypatch, capsys):
    _stub_completed_scan(monkeypatch, status="COMPLETED")
    secret_reference = "private-contract-2026-114: example.test"
    monkeypatch.setattr(cli, "CONFIG", SimpleNamespace(authorization_ref=secret_reference))

    assert cli.main(["scan", "example.test"]) == 0
    output = capsys.readouterr().out

    assert "authorisation: configured (target-scoped)" in output
    assert secret_reference not in output
