"""Flask API input, authorization, and queue-admission contracts."""

import importlib
import threading
from pathlib import Path

from reconai.core import config, jobs
from reconai.core.database import init_db
from reconai.core.jobs import JobManager

web_module = importlib.import_module("web.app")
app = web_module.app
database = web_module.database


def test_web_app_uses_the_current_checkout_core_modules():
    module_path = Path(database.__file__).resolve()

    assert module_path.is_relative_to(web_module.root_path)


def test_batch_scan_validates_every_target_before_reserving_any_job(monkeypatch):
    monkeypatch.setattr(
        config, "authorisation_error",
        lambda target, **_kwargs: "permission does not cover target" if target == "b.example.test" else None,
    )
    monkeypatch.setattr(database, "init_db", lambda: (_ for _ in ()).throw(
        AssertionError("invalid batch must be rejected before touching the queue")
    ))
    monkeypatch.setattr(web_module, "_queue_scan_job", lambda *_args: (_ for _ in ()).throw(
        AssertionError("invalid batch must not start work")
    ))

    response = app.test_client().post("/api/scan/start", json={
        "domains": ["a.example.test", "b.example.test"],
        "authorization_ref": "engagement for example.test",
    })

    assert response.status_code == 403
    assert "b.example.test" in response.get_json()["error"]


def test_batch_scan_reserves_all_normalized_targets_before_scheduling(monkeypatch):
    captured = {}

    class FakeJobs:
        def create_jobs_if_capacity(self, domains, limit, **_kwargs):
            captured["domains"] = domains
            captured["limit"] = limit
            return [21, 22]

    monkeypatch.setattr(config, "authorisation_error", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(config, "normalize_target", lambda domain: domain.strip().lower())
    monkeypatch.setattr(jobs, "manager", FakeJobs())
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(
        web_module, "_queue_scan_job",
        lambda job_id, domain, *_args: {"job_id": job_id, "domain": domain, "status": "QUEUED"},
    )

    response = app.test_client().post("/api/scan/start", json={
        "domains": ["A.Example.test", "b.example.test"],
        "authorization_ref": "approved",
        "mode": "safe",
    })

    assert response.status_code == 200
    assert captured["domains"] == ["a.example.test", "b.example.test"]
    assert captured["limit"] == web_module.MAX_PENDING_SCAN_JOBS
    assert [job["job_id"] for job in response.get_json()["jobs"]] == [21, 22]


def test_queue_full_returns_429_without_starting_jobs(monkeypatch):
    class FullQueue:
        def create_jobs_if_capacity(self, _domains, _limit, **_kwargs):
            return None

        def count_active_jobs(self):
            return web_module.MAX_PENDING_SCAN_JOBS

    monkeypatch.setattr(config, "authorisation_error", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(jobs, "manager", FullQueue())
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(web_module, "_queue_scan_job", lambda *_args: (_ for _ in ()).throw(
        AssertionError("full queue must not start a job")
    ))

    response = app.test_client().post("/api/scan/start", json={"domain": "example.test", "authorization_confirmed": True})

    assert response.status_code == 429
    assert "queue is full" in response.get_json()["error"]


def test_scan_detail_never_returns_authorization_reference(monkeypatch):
    monkeypatch.setattr(database, "get_scan", lambda _scan_id: {
        "id": 1, "domain": "example.test", "authorization": "private engagement reference",
    })

    response = app.test_client().get("/api/scan/1")

    assert response.status_code == 200
    assert "authorization" not in response.get_json()
    assert b"private engagement reference" not in response.data


def test_cross_origin_browser_cannot_cancel_local_scan():
    response = app.test_client().post(
        "/api/jobs/1/cancel",
        headers={
            "Origin": "https://attacker.example",
            "Sec-Fetch-Site": "cross-site",
        },
    )

    assert response.status_code == 403
    assert "Cross-origin" in response.get_json()["error"]


def test_untrusted_host_header_is_rejected():
    response = app.test_client().get(
        "/health/live", headers={"Host": "127.0.0.1.attacker.example"}
    )

    assert response.status_code == 400


def test_cross_site_fetch_metadata_is_rejected_without_origin():
    response = app.test_client().post(
        "/api/scan/start",
        headers={"Sec-Fetch-Site": "cross-site"},
        json={"domain": "example.test"},
    )

    assert response.status_code == 403


def test_same_site_but_cross_origin_browser_request_is_rejected():
    response = app.test_client().post(
        "/api/jobs/1/cancel",
        headers={"Sec-Fetch-Site": "same-site"},
    )

    assert response.status_code == 403


def test_origin_mismatch_is_rejected_even_without_fetch_metadata():
    response = app.test_client().post(
        "/api/jobs/1/cancel",
        headers={"Origin": "http://attacker.example"},
    )

    assert response.status_code == 403


def test_malformed_origin_is_rejected_cleanly():
    response = app.test_client().post(
        "/api/jobs/1/cancel", headers={"Origin": "http://["}
    )

    assert response.status_code == 403


def test_cross_origin_ai_get_cannot_trigger_model_work(monkeypatch):
    monkeypatch.setattr(database, "get_scan", lambda _scan_id: (_ for _ in ()).throw(
        AssertionError("cross-origin requests must be rejected before touching scan data")
    ))

    response = app.test_client().get(
        "/api/scan/1/ai-analysis?refresh=1",
        headers={"Sec-Fetch-Site": "cross-site"},
    )

    assert response.status_code == 403


def test_same_origin_browser_request_can_reach_scan_route(monkeypatch):
    monkeypatch.setattr(
        config, "authorisation_error",
        lambda *_args, **_kwargs: "target is not authorized",
    )
    response = app.test_client().post(
        "/api/scan/start",
        headers={
            "Origin": "http://localhost",
            "Sec-Fetch-Site": "same-origin",
        },
        json={"domain": "example.test", "authorization_confirmed": True},
    )

    # The request passes the browser-origin gate and reaches target validation.
    assert response.status_code == 403
    assert "target is not authorized" in response.get_json()["error"]


def test_ai_analysis_queue_is_bounded_and_refresh_keeps_cached_result(monkeypatch):
    from reconai.core import ai_tasks
    started = []
    queued = {}

    class DeferredThread:
        def __init__(self, *, target, daemon):
            self.target = target
            self.daemon = daemon

        def start(self):
            started.append(self)

    monkeypatch.setattr(web_module.threading, "Thread", DeferredThread)
    monkeypatch.setattr(web_module, "_ai_cache", {
        4: {"status": "ready", "scan_id": 4, "source": "fallback"},
    })
    monkeypatch.setattr(web_module, "_ai_slots", threading.BoundedSemaphore(2))
    monkeypatch.setattr(database, "get_scan", lambda scan_id: {"id": scan_id})
    monkeypatch.setattr(database, "get_ai_outcome", lambda _scan_id: None)
    monkeypatch.setattr(ai_tasks, "active", lambda scan_id: queued.get(scan_id))
    def submit(scan_id, _limit):
        task = {"created": True, "task_id": f"task-{scan_id}", "state": "QUEUED"}
        queued[scan_id] = task
        return task
    monkeypatch.setattr(ai_tasks, "submit", submit)

    client = app.test_client()
    first = client.post("/api/scan/1/ai-analysis")
    duplicate = client.get("/api/scan/1/ai-analysis")
    second = client.post("/api/scan/2/ai-analysis")
    saturated = client.post("/api/scan/3/ai-analysis")
    refresh_saturated = client.post("/api/scan/4/ai-analysis?refresh=1")

    assert first.status_code == duplicate.status_code == second.status_code == 202
    assert duplicate.get_json()["status"] == "pending"
    assert saturated.status_code == refresh_saturated.status_code == 429
    assert len(started) == 2
    assert web_module._ai_cache[4]["source"] == "fallback"


def test_ai_worker_persists_result_and_releases_queue_slot(monkeypatch):
    from reconai.core import ai_tasks
    class InlineThread:
        def __init__(self, *, target, daemon):
            self.target = target
            self.daemon = daemon

        def start(self):
            self.target()

    class Outcome:
        def as_dict(self):
            return {"source": "fallback", "analysis": {"executive_summary": "ready"}}

    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(web_module.threading, "Thread", InlineThread)
    monkeypatch.setattr(web_module, "_ai_cache", {})
    monkeypatch.setattr(web_module, "_ai_slots", slots)
    monkeypatch.setattr(database, "get_scan", lambda scan_id: {
        "id": scan_id, "domain": "example.test",
    })
    monkeypatch.setattr(database, "get_ai_outcome", lambda _scan_id: None)
    monkeypatch.setattr(ai_tasks, "active", lambda _scan_id: None)
    monkeypatch.setattr(ai_tasks, "submit", lambda scan_id, _limit: {"created": True, "task_id": f"task-{scan_id}", "state": "QUEUED"})
    monkeypatch.setattr(ai_tasks, "start", lambda _task_id: None)
    monkeypatch.setattr(ai_tasks, "fail", lambda _task_id: None)
    monkeypatch.setattr(web_module, "scan_dict_to_result", lambda _scan: object())
    monkeypatch.setattr("reconai.ai.analysis.generate_analysis", lambda _result: Outcome())
    persisted = []
    monkeypatch.setattr(
        database, "save_ai_outcome", lambda scan_id, outcome: persisted.append((scan_id, outcome))
    )

    response = app.test_client().post("/api/scan/91/ai-analysis")
    cached = app.test_client().get("/api/scan/91/ai-analysis")

    assert response.status_code == 202
    assert cached.status_code == 200
    assert cached.get_json()["analysis"]["executive_summary"] == "ready"
    assert persisted[0][0] == 91
    assert slots.acquire(blocking=False)
    slots.release()


def test_job_cancel_endpoint_persists_request_and_poll_state(tmp_path, monkeypatch):
    manager = JobManager(tmp_path / "api-jobs.db")
    init_db(tmp_path / "api-jobs.db")
    job_id = manager.create_job("example.test")
    monkeypatch.setattr(jobs, "manager", manager)
    client = app.test_client()

    cancelled = client.post(f"/api/jobs/{job_id}/cancel")
    polled = client.get(f"/api/jobs/{job_id}")

    assert cancelled.status_code == 200
    assert cancelled.get_json()["status"] == "cancellation requested"
    assert manager.get_job(job_id)["cancel_requested"] == 1
    assert polled.status_code == 200
    assert polled.get_json()["status"] == "CANCEL_REQUESTED"


def test_job_cancel_endpoint_rejects_finished_work(tmp_path, monkeypatch):
    manager = JobManager(tmp_path / "api-jobs.db")
    init_db(tmp_path / "api-jobs.db")
    job_id = manager.create_job("example.test")
    manager.mark_cancelled(job_id)
    monkeypatch.setattr(jobs, "manager", manager)

    response = app.test_client().post(f"/api/jobs/{job_id}/cancel")

    assert response.status_code == 409
    assert "already CANCELLED" in response.get_json()["error"]
