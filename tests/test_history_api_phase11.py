"""Authenticated, read-only historical API contracts and failure handling."""

import importlib
from copy import deepcopy

import pytest

from reconai.core import history_store, database, governance
from tests.test_history_phase11 import scan

web = importlib.import_module("web.app")


@pytest.fixture
def snapshots(monkeypatch):
    rows = {1: scan(), 2: scan(2), 3: dict(scan(3), domain="other.test")}

    def load(i, _path=None):
        if i not in rows:
            raise LookupError("Assessment not found")
        return deepcopy(rows[i])

    monkeypatch.setattr(history_store, "load", load)
    return rows


def test_comparison_api_saved_contract(snapshots):
    response = web.app.test_client().get("/api/scan/2/history/compare/1")
    assert response.status_code == 200
    data = response.get_json()
    assert data["baseline"]["id"] == 1 and data["current"]["id"] == 2
    assert data["scores"]["current"]["security_score"] == 40
    assert data["versions"]["findings"] == "history-v1"


@pytest.mark.parametrize(
    "url,status",
    [
        ("/api/scan/2/history/compare/3", 400),
        ("/api/scan/1/history/compare/2", 400),
        ("/api/scan/2/history/compare/999", 404),
        ("/api/scan/999/history", 404),
        ("/api/scan/2/history?limit=oops", 400),
    ],
)
def test_invalid_history_requests(snapshots, url, status):
    assert web.app.test_client().get(url).status_code == status


def test_internal_error_does_not_disclose_detail(monkeypatch):
    def fail(*_args, **_kwargs):
        raise RuntimeError("secret fixture internals")

    monkeypatch.setattr(history_store, "timeline", fail)
    response = web.app.test_client().get("/api/scan/1/history")
    assert response.status_code == 500
    assert "secret" not in response.get_data(as_text=True)


@pytest.mark.real_identity
@pytest.mark.parametrize("role", ["viewer", "analyst", "admin"])
def test_history_is_authenticated_read_only_for_all_roles(
    tmp_path, monkeypatch, snapshots, role
):
    path = tmp_path / "auth-history.sqlite3"
    database.init_db(path)
    original = database.get_conn
    monkeypatch.setattr(database, "get_conn", lambda *_args: original(path))
    monkeypatch.setitem(web.app.config, "AUTH_MODE", "password")
    client = web.app.test_client()
    assert client.get("/api/scan/2/history/compare/1").status_code == 401
    user = governance.create_user("history-user", "a-long-test-passphrase", role)
    with client.session_transaction() as cookie:
        cookie["sid"] = governance.new_session(user, 28800)
    assert client.get("/api/scan/2/history/compare/1").status_code == 200
    assert client.post("/api/scan/2/history/compare/1").status_code in {403, 405}
