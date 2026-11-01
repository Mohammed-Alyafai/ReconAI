"""Report download permissions, request validation and CLI preservation."""

import importlib

import pytest

from reconai.core import database, governance
from reconai.core.models import ScanResult
from reconai.reports.snapshot import capture
from tests.test_reports_phase12 import pdf_text

web = importlib.import_module("web.app")


@pytest.fixture
def stored(tmp_path, monkeypatch):
    db = tmp_path / "reports.sqlite3"
    database.init_db(db)
    original = database.get_conn
    monkeypatch.setattr(database, "get_conn", lambda *_args: original(db))
    a = database.save_scan(
        ScanResult(domain="example.test", started_at="2026-10-01T10:00:00+00:00")
    )
    b = database.save_scan(
        ScanResult(domain="example.test", started_at="2026-10-02T10:00:00+00:00")
    )
    other = database.save_scan(ScanResult(domain="other.test"))
    return db, a, b, other


def test_pdf_download_and_safe_headers(stored):
    response = web.app.test_client().get("/api/scan/2/report?type=executive")
    assert response.status_code == 200 and response.mimetype == "application/pdf"
    assert "no-store" in response.headers["Cache-Control"]
    assert (
        "attachment; filename=ReconAI_example.test_Executive_"
        in response.headers["Content-Disposition"]
    )
    assert "Executive Report" in pdf_text(response.data)[0]
    options = web.app.test_client().get("/api/scan/2/report-options").get_json()
    assert options["default_include_ai"] is False and options["ai_revisions"] == []


@pytest.mark.parametrize(
    "suffix,status",
    [
        ("?type=bad", 400),
        ("?classification=PUBLIC", 400),
        ("?include_ai=yes", 400),
        ("?include_ai=1&ai_revision=0", 400),
        ("?ai_revision=1", 400),
        ("?include_history=1", 400),
        ("?include_history=1&baseline=3", 400),
        ("?include_history=1&baseline=2", 400),
        ("?include_history=1&baseline=999", 404),
    ],
)
def test_invalid_report_request(stored, suffix, status):
    assert (
        web.app.test_client().get("/api/scan/2/report" + suffix).status_code == status
    )


def test_history_and_absent_ai_do_not_require_generation(stored):
    response = web.app.test_client().get(
        "/api/scan/2/report?type=technical&include_history=1&baseline=1&include_ai=1&ai_revision=1"
    )
    assert response.status_code == 200
    text, _ = pdf_text(response.data)
    assert (
        "No saved AI attachment included" in text
        and "Selected assessment comparison" in text
    )


@pytest.mark.real_identity
@pytest.mark.parametrize("role", ["viewer", "analyst", "admin"])
def test_report_reads_authenticated_for_all_roles(stored, monkeypatch, role):
    monkeypatch.setitem(web.app.config, "AUTH_MODE", "password")
    client = web.app.test_client()
    assert client.get("/api/scan/2/report").status_code == 401
    user = governance.create_user("report-user", "a-long-report-passphrase", role)
    with client.session_transaction() as cookie:
        cookie["sid"] = governance.new_session(user, 28800)
    assert client.get("/api/scan/2/report").status_code == 200
    assert client.get("/api/scan/2/report-options").status_code == 200


def test_cli_new_file_and_no_overwrite(stored, tmp_path, monkeypatch, capsys):
    from reconai import cli

    output = tmp_path / "report.pdf"
    assert (
        cli.main(["report", "2", "--type", "technical", "--output", str(output)]) == 0
    )
    before = output.read_bytes()
    assert cli.main(["report", "2", "--output", str(output)]) == 1
    assert output.read_bytes() == before
    assert "Report written" in capsys.readouterr().out


def test_missing_snapshot_identity_mismatch_and_history_rejection(stored):
    db, a, b, other = stored
    with database.get_conn() as conn:
        conn.execute(
            "UPDATE scans SET graph_provenance=? WHERE id=?",
            ('{"assessment_uid":"wrong"}', b),
        )
    with pytest.raises(ValueError, match="identity"):
        capture(b, db_path=db)
    assert web.app.test_client().get("/api/scan/999/report").status_code == 404


def test_nested_snapshot_exception_restores_connection(stored):
    db, *_ = stored
    with pytest.raises(RuntimeError):
        with database.read_snapshot():
            with database.read_snapshot() as conn:
                assert conn.execute("PRAGMA query_only").fetchone()[0] == 1
                raise RuntimeError("fixture")
    with database.get_conn() as conn:
        assert conn.execute("PRAGMA query_only").fetchone()[0] == 0


def test_cli_database_precondition_is_actionable(monkeypatch, capsys):
    import sqlite3
    from reconai import cli
    from reconai.reports import snapshot

    def unavailable(*_args, **_kwargs):
        raise sqlite3.OperationalError("missing fixture table")

    monkeypatch.setattr(snapshot, "capture", unavailable)
    assert cli.main(["report", "2"]) == 1
    assert "normal startup procedure" in capsys.readouterr().err
