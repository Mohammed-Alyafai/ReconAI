"""Operational health endpoints report availability without leaking details."""

import sqlite3

from web.app import app, database


def test_liveness_does_not_require_database(monkeypatch):
    def unavailable(*_args, **_kwargs):
        raise AssertionError("liveness must not depend on persistence")

    monkeypatch.setattr(database, "get_conn", unavailable)
    response = app.test_client().get("/health/live")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_readiness_checks_sqlite(tmp_path, monkeypatch):
    original_get_conn = database.get_conn
    database.init_db(tmp_path / "health.sqlite3")

    def isolated_get_conn(_db_path=None):
        return original_get_conn(tmp_path / "health.sqlite3")

    monkeypatch.setattr(database, "get_conn", isolated_get_conn)
    response = app.test_client().get("/health/ready")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ready", "checks": {"database": "ok"}}


def test_readiness_returns_generic_failure_without_database_details(monkeypatch):
    def unavailable(*_args, **_kwargs):
        raise sqlite3.OperationalError("private/path/scan.db is locked")

    monkeypatch.setattr(database, "get_conn", unavailable)
    response = app.test_client().get("/health/ready")

    assert response.status_code == 503
    assert response.get_json() == {
        "status": "not_ready",
        "checks": {"database": "unavailable"},
    }
    assert b"private/path" not in response.data
