"""Unexpected failures must be diagnosable without exposing internals in JSON."""

import asyncio
import importlib
import threading

import pytest

from reconai.ai import analysis, llm
from reconai.core import jobs
from reconai.core import orchestrator
from reconai.core.policy import ScanPolicy

web = importlib.import_module("web.app")
PRIVATE_DETAIL = "private/database/path engagement-secret-token"


def unavailable(*_args, **_kwargs):
    raise RuntimeError(PRIVATE_DETAIL)


@pytest.mark.parametrize("path,owner,method", [
    ("/api/scans", web.database, "list_scans"),
    ("/api/scan/1", web.database, "get_scan"),
    ("/api/scan/1/compare/2", web.database, "get_scan"),
    ("/api/scan/1/graph", web, "build_cached_graph"),
    ("/api/scan/1/summary", web.database, "get_scan"),
    ("/api/scan/1/remediation", web.database, "get_scan"),
    ("/api/scan/1/explain/finding-1", web.database, "get_scan"),
    ("/api/jobs", jobs.manager, "list_jobs"),
    ("/api/jobs/1", jobs.manager, "get_job"),
])
def test_api_failures_are_logged_and_sanitized(path, owner, method, monkeypatch, caplog):
    monkeypatch.setattr(owner, method, unavailable)

    response = web.app.test_client().get(path)

    assert response.status_code == 500
    assert response.is_json
    assert response.get_json()["error"]
    assert PRIVATE_DETAIL not in response.get_data(as_text=True)
    assert any(record.exc_info for record in caplog.records)


def test_uncaught_route_failure_returns_json_without_internal_details(monkeypatch, caplog):
    monkeypatch.setitem(web.app.config, "PROPAGATE_EXCEPTIONS", False)
    monkeypatch.setattr(jobs.manager, "get_job", unavailable)

    response = web.app.test_client().get("/api/scan/progress/1")

    assert response.status_code == 500
    assert response.get_json() == {"error": "The server could not complete this request."}
    assert PRIVATE_DETAIL not in response.get_data(as_text=True)
    assert any(record.exc_info for record in caplog.records)


def test_unexpected_ai_status_failure_keeps_details_in_logs(monkeypatch, caplog):
    monkeypatch.setattr(llm, "provider_status", unavailable)

    response = web.app.test_client().get("/api/ai/status")

    assert response.status_code == 200
    assert response.get_json()["usable"] is False
    assert PRIVATE_DETAIL not in response.get_data(as_text=True)
    assert any(record.exc_info for record in caplog.records)


def test_ai_worker_failure_is_sanitized_and_releases_capacity(monkeypatch, caplog):
    from reconai.core import ai_tasks
    class InlineThread:
        def __init__(self, *, target, daemon):
            self.target = target

        def start(self):
            self.target()

    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(web.threading, "Thread", InlineThread)
    monkeypatch.setattr(web, "_ai_cache", {})
    monkeypatch.setattr(web, "_ai_slots", slots)
    monkeypatch.setattr(web.database, "get_scan", lambda _id: {"id": 1})
    monkeypatch.setattr(web.database, "get_ai_outcome", lambda _id: None)
    monkeypatch.setattr(ai_tasks, "active", lambda _id: None)
    monkeypatch.setattr(ai_tasks, "submit", lambda scan_id, _limit: {"created": True, "task_id": f"task-{scan_id}", "state": "QUEUED"})
    monkeypatch.setattr(ai_tasks, "start", lambda _task_id: None)
    monkeypatch.setattr(ai_tasks, "fail", lambda _task_id: None)
    monkeypatch.setattr(web, "scan_dict_to_result", lambda _scan: object())
    monkeypatch.setattr(analysis, "generate_analysis", unavailable)
    client = web.app.test_client()

    client.post("/api/scan/1/ai-analysis")
    response = client.get("/api/scan/1/ai-analysis")

    assert response.get_json()["status"] == "failed"
    assert PRIVATE_DETAIL not in response.get_data(as_text=True)
    assert any(record.exc_info for record in caplog.records)
    assert slots.acquire(blocking=False)
    slots.release()
    assert web._ai_gen_lock.acquire(blocking=False)
    web._ai_gen_lock.release()


def test_scan_worker_failure_is_sanitized_and_clears_cancel_state(tmp_path, monkeypatch, caplog):
    from reconai.core import database
    from reconai.core.jobs import JobManager
    from reconai.core.worker import WorkerService
    path = tmp_path / "worker.sqlite3"
    database.init_db(path)
    manager = JobManager(path)
    job_id = manager.create_job("example.test", payload={
        "policy": ScanPolicy.from_mode("safe").snapshot(), "authorization": "fixture", "actor_id": None,
    })

    async def failed_scan(*_args, **_kwargs):
        raise RuntimeError(PRIVATE_DETAIL)

    monkeypatch.setattr(orchestrator, "scan_and_save", failed_scan)
    service = WorkerService(manager)
    asyncio.run(service.run_job(manager.claim(service.owner)))
    job = manager.get_job(job_id)
    assert job["status"] == "FAILED"
    assert job["error"] == "Scan failed. Check application logs for details."
    assert PRIVATE_DETAIL not in job["error"]
    assert any(record.exc_info for record in caplog.records)
