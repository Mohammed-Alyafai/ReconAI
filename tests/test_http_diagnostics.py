"""Stable API failure contracts and safe, correlated HTTP diagnostics."""

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor

import pytest
from flask import Flask

from web.app import app, database
from web.telemetry import JsonLogFormatter, RequestMetrics, install_http_diagnostics


@pytest.mark.parametrize("method,path,body,status", [
    ("get", "/api/missing-route", None, 404),
    ("get", "/api/scan/start", None, 405),
    ("post", "/api/scan/start", "{broken", 400),
    ("post", "/api/scan/start", "x" * (64 * 1024 + 1), 413),
], ids=["missing-route", "wrong-method", "malformed-json", "oversized-body"])
def test_api_errors_are_json_and_have_server_generated_request_ids(method, path, body, status):
    response = getattr(app.test_client(), method)(path, data=body, content_type="application/json")
    assert response.status_code == status
    assert response.is_json
    assert response.get_json()["error"]
    assert re.fullmatch(r"[0-9a-f]{32}", response.headers["X-Request-ID"])
    assert response.headers["Cache-Control"] == "no-store"
    if status == 405:
        assert "POST" in response.headers["Allow"]


def test_inbound_request_ids_cannot_impersonate_server_ids():
    client = app.test_client()
    first = client.get("/health/live", headers={"X-Request-ID": "attacker-controlled"})
    second = client.get("/health/live")
    assert first.headers["X-Request-ID"] != "attacker-controlled"
    assert first.headers["X-Request-ID"] != second.headers["X-Request-ID"]


def test_http_logs_correlate_errors_without_recording_query_or_body(caplog):
    with caplog.at_level(logging.INFO, logger=app.logger.name):
        response = app.test_client().post("/api/scan/start?token=private-query", json={
            "authorization_ref": "private-engagement", "domain": "private-target.test",
        }, headers={"Sec-Fetch-Site": "cross-site"})
    record = next(record for record in caplog.records if getattr(record, "event", "") == "http_request")
    encoded = JsonLogFormatter().format(record)
    payload = json.loads(encoded)
    assert payload["request_id"] == response.headers["X-Request-ID"]
    assert payload["status"] == 403
    assert payload["endpoint"] == "start_scan"
    assert payload["duration_ms"] >= 0
    assert "private-query" not in encoded
    assert "private-engagement" not in encoded
    assert "private-target" not in encoded


def test_unmatched_paths_share_one_metric_label():
    isolated = Flask(__name__)
    install_http_diagnostics(isolated)
    client = isolated.test_client()
    for index in range(20):
        assert client.get(f"/api/missing-{index}").status_code == 404
    metrics = isolated.extensions["request_metrics"].snapshot()
    assert metrics["requests"] == 20
    assert metrics["series"] == [{"method": "GET", "endpoint": "unmatched", "status_class": "4xx", "count": 20}]


def test_metrics_updates_are_thread_safe_and_unknown_methods_are_bounded():
    metrics = RequestMetrics()
    with ThreadPoolExecutor(max_workers=8) as workers:
        list(workers.map(lambda number: metrics.record(f"METHOD-{number}", "route", 200, 1.5), range(200)))
    result = metrics.snapshot()
    assert result["requests"] == 200
    assert result["total_duration_ms"] == 300
    assert result["series"][0]["method"] == "OTHER"
    assert len(result["series"]) == 1


def test_diagnostics_installation_is_idempotent():
    isolated = Flask(__name__)
    install_http_diagnostics(isolated)
    metrics = isolated.extensions["request_metrics"]
    install_http_diagnostics(isolated)
    isolated.test_client().get("/api/missing")
    assert isolated.extensions["request_metrics"] is metrics
    assert metrics.snapshot()["requests"] == 1


def test_readiness_rejects_empty_uninitialized_database(tmp_path, monkeypatch):
    original = database.get_conn
    monkeypatch.setattr(database, "get_conn", lambda: original(tmp_path / "uninitialized.sqlite3"))
    response = app.test_client().get("/health/ready")
    assert response.status_code == 503
    assert response.get_json()["checks"]["database"] == "unavailable"


def test_json_formatter_encodes_exception_diagnostics():
    try:
        raise ValueError("operator diagnostic")
    except ValueError:
        import sys
        record = logging.LogRecord("reconai", logging.ERROR, __file__, 1, "Failed", (), sys.exc_info())
    result = json.loads(JsonLogFormatter().format(record))
    assert result["level"] == "ERROR"
    assert "ValueError" in result["exception"]
