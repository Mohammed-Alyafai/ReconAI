"""Phase 2 durability regressions; all targets and providers are local fixtures."""

import asyncio
import json
import sqlite3
import subprocess
import sys
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from reconai.core import config, database, migrations, orchestrator, risk_engine
from reconai.core.execution import LostOwnership, RetryablePreparationError
from reconai.core.jobs import JobManager
from reconai.core.models import Asset, EmailSecurity, Finding, ScanResult
from reconai.core.policy import ScanPolicy
from reconai.core.worker import WorkerService


@pytest.fixture
def manager(tmp_path):
    path = tmp_path / "platform.sqlite3"
    database.init_db(path)
    return JobManager(path)


def submit(manager, **kwargs):
    return manager.create_job("example.test", payload={
        "policy": ScanPolicy.from_mode("host").snapshot(target="example.test"),
        "actor_id": None, "authorization": "fixture",
    }, **kwargs)


def test_migrations_are_ordered_and_repeatable(manager):
    database.init_db(manager.db_path)
    with database.get_conn(manager.db_path) as conn:
        assert [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")] == [v for v, _ in migrations.MIGRATIONS]


def test_failed_upgrade_rolls_back_schema_data_and_version(manager):
    scan = database.save_scan(ScanResult(domain="example.test"), db_path=manager.db_path)

    def broken(conn):
        conn.execute("ALTER TABLE scans ADD COLUMN doomed TEXT")
        conn.execute("UPDATE scans SET domain='corrupted'")
        raise RuntimeError("migration fixture")

    with database.get_conn(manager.db_path) as conn:
        with pytest.raises(RuntimeError, match="migration fixture"):
            migrations.migrate(conn, migrations.MIGRATIONS + ((len(migrations.MIGRATIONS) + 1, broken),))
        assert "doomed" not in {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
        assert conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == len(migrations.MIGRATIONS)
    assert database.get_scan(scan, manager.db_path)["domain"] == "example.test"


def test_failed_fresh_migration_leaves_no_partial_tables(tmp_path):
    path = tmp_path / "failed.sqlite3"
    with sqlite3.connect(path) as conn:
        def broken(connection):
            connection.execute("CREATE TABLE half_created(id INTEGER)")
            raise RuntimeError("fixture")
        with pytest.raises(RuntimeError):
            migrations.migrate(conn, ((1, broken),))
        assert conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == []


def test_future_schema_is_refused_without_changing_data(manager):
    with database.get_conn(manager.db_path) as conn:
        conn.execute("INSERT INTO schema_migrations VALUES (?,'future')", (len(migrations.MIGRATIONS) + 1,))
    with pytest.raises(RuntimeError, match="Unsupported"):
        database.init_db(manager.db_path)
    with database.get_conn(manager.db_path) as conn:
        assert conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == len(migrations.MIGRATIONS) + 1


def test_concurrent_claims_are_exclusive(manager):
    job = submit(manager)
    with ThreadPoolExecutor(max_workers=8) as pool:
        claims = list(pool.map(lambda i: manager.claim(f"worker-{i}"), range(8)))
    assert sum(claim is not None for claim in claims) == 1
    assert manager.get_job(job)["attempts"] == 1


def test_expired_claim_retries_but_stale_owner_cannot_start(manager):
    job = submit(manager)
    first = manager.claim("old", now=100, lease_seconds=10)
    assert manager.recover(now=109) == 0
    assert manager.recover(now=111) == 1
    assert manager.get_job(job)["status"] == "RECOVERABLE"
    assert manager.claim("new", now=112) is None
    second = manager.claim("new", now=114)
    assert not manager.start(job, first["claim_token"], now=114)
    assert manager.start(job, second["claim_token"], now=114)


def test_running_expiration_fails_safely_without_rescan(manager):
    job = submit(manager)
    claim = manager.claim("old", now=100, lease_seconds=10)
    assert manager.start(job, claim["claim_token"], now=101)
    assert manager.recover(now=111) == 1
    assert manager.get_job(job)["status"] == "FAILED"
    assert manager.claim("new", now=200) is None
    assert not manager.renew(job, claim["claim_token"], now=200)


def test_restart_preserves_queue_and_live_lease(manager):
    queued = submit(manager)
    live = submit(manager)
    manager.claim("live", job_id=live, lease_seconds=60)
    restarted = JobManager(manager.db_path)
    assert restarted.recover() == 0
    assert restarted.get_job(queued)["status"] == "QUEUED"
    assert restarted.get_job(live)["status"] == "CLAIMED"


@pytest.mark.parametrize("state", ["QUEUED", "CLAIMED", "RUNNING"])
def test_cancellation_survives_restart(manager, state):
    job = submit(manager)
    claim = None
    if state != "QUEUED":
        claim = manager.claim("worker", now=100)
        if state == "RUNNING":
            manager.start(job, claim["claim_token"], now=101)
    manager.request_cancel(job)
    restarted = JobManager(manager.db_path)
    assert restarted.get_job(job)["cancel_requested"] == 1
    restarted.recover(now=200)
    assert restarted.get_job(job)["status"] == "CANCELLED"
    assert restarted.claim("new", now=201) is None


def test_preparation_retries_are_bounded_and_backed_off(manager):
    job = submit(manager)
    for attempt in range(1, 4):
        claim = manager.claim("worker", now=100 * attempt)
        assert claim["attempts"] == attempt
        assert manager.retry_preparation(job, claim["claim_token"], "fixture", now=100 * attempt + 1)
        assert manager.claim("early", now=100 * attempt + 2) is None
    assert manager.get_job(job)["status"] == "FAILED"
    assert manager.claim("fourth", now=1000) is None


def test_retry_is_not_allowed_after_execution_starts(manager):
    job = submit(manager)
    claim = manager.claim("worker")
    manager.start(job, claim["claim_token"])
    assert not manager.retry_preparation(job, claim["claim_token"], "late failure")


def test_idempotent_batch_replays_existing_ids_and_rejects_conflicts(manager):
    first = manager.create_jobs_if_capacity(["a.test", "b.test"], 2, payload={"x": 1}, submission_key="request")
    assert manager.create_jobs_if_capacity(["a.test", "b.test"], 0, payload={"x": 1}, submission_key="request") == first
    with pytest.raises(ValueError, match="different"):
        manager.create_jobs_if_capacity(["a.test"], 2, payload={"x": 2}, submission_key="request")
    assert len(manager.list_jobs()) == 2


def test_invalid_transitions_and_stale_progress_are_rejected(manager):
    job = submit(manager)
    claim = manager.claim("owner")
    assert not manager.update_status(job, "RUNNING", token="wrong")
    assert not manager.mark_failed(job, "unowned writer")
    assert manager.start(job, claim["claim_token"])
    assert not manager.update_status(job, "QUEUED", token=claim["claim_token"])
    with pytest.raises(ValueError):
        manager.update_status(job, "COMPLETED")


def test_fenced_commit_is_atomic_and_replay_does_not_duplicate(manager):
    job = submit(manager)
    claim = manager.claim("owner")
    manager.start(job, claim["claim_token"])
    result = ScanResult(domain="example.test", execution_id=claim["job_uid"])
    with pytest.raises(LostOwnership):
        database.save_scan(result, db_path=manager.db_path, job_id=job, claim_token="wrong")
    assert database.list_scans(db_path=manager.db_path) == []
    scan = database.save_scan(result, db_path=manager.db_path, job_id=job, claim_token=claim["claim_token"])
    assert manager.get_job(job)["result_id"] == scan
    assert manager.get_job(job)["status"] == "COMPLETED"
    assert database.save_scan(result, db_path=manager.db_path) == scan
    assert len(database.list_scans(db_path=manager.db_path)) == 1


def test_expired_worker_cannot_commit(manager):
    job = submit(manager)
    claim = manager.claim("owner", now=100)
    manager.start(job, claim["claim_token"], now=101)
    with pytest.raises(LostOwnership):
        database.save_scan(ScanResult(domain="example.test", execution_id=claim["job_uid"]),
                           db_path=manager.db_path, job_id=job, claim_token=claim["claim_token"])


def test_cancelled_execution_retains_partial_evidence_without_completing(manager):
    job = submit(manager)
    claim = manager.claim("owner")
    manager.start(job, claim["claim_token"])
    manager.request_cancel(job)
    scan = database.save_scan(ScanResult(domain="example.test", execution_id=claim["job_uid"], status="PARTIAL"),
                             db_path=manager.db_path, job_id=job, claim_token=claim["claim_token"])
    assert manager.get_job(job)["status"] == "CANCELLED"
    assert database.get_scan(scan, manager.db_path)["status"] == "PARTIAL"


def test_policy_coverage_observations_and_scores_round_trip(manager, monkeypatch):
    from reconai.core.provenance import finalize
    snapshot = ScanPolicy.from_mode("safe", 3).snapshot(target="example.test")
    result = ScanResult(domain="example.test", assets=[Asset(hostname="example.test", ip_addresses=["8.8.8.8"])],
        findings=[Finding(category="port", title="Fixture", severity="high", description="fixture", hostname="example.test", port=22)],
        completeness={"example.test": {"ports": "COMPLETED", "http": "UNKNOWN", "tls": "NOT_ASSESSED"}},
        email_security=EmailSecurity(domain="example.test", query_outcomes={"spf": "TIMEOUT", "mx": "ABSENT", "dmarc": "ABSENT"}))
    finalize(result, snapshot)
    scan = database.save_scan(result, db_path=manager.db_path)
    monkeypatch.setattr(risk_engine, "score_result", lambda *_args: (_ for _ in ()).throw(AssertionError("must not recompute history")))
    loaded = database.load_result(scan, manager.db_path)
    assert loaded.scan_policy["options"]["max_hosts"] == 3
    assert loaded.completeness["checks"]["email"] == "UNKNOWN"
    assert loaded.status == "PARTIAL"
    assert loaded.observations[0]["observation_id"]
    assert loaded.observations[0]["source"] == "discovery"
    assert loaded.observations[0]["observed_at"]
    assert loaded.scoring_provenance["inputs"][0]["finding_id"]
    assert loaded.scoring_provenance["breakdown"]["version"] == loaded.scoring_provenance["engine_version"]
    assert loaded.assessment_uid == result.assessment_uid
    assert database.get_scan(scan, manager.db_path)["assets"][0]["asset_uid"]


def test_execution_config_snapshot_is_isolated_and_secret_free(monkeypatch):
    snapshot = ScanPolicy.from_mode("safe").snapshot()
    assert "api_key" not in json.dumps(snapshot)
    snapshot["configuration"]["http_timeout"] = 7
    monkeypatch.setattr(config, "CONFIG", replace(config.CONFIG, http_timeout=99))
    with config.execution_settings(snapshot):
        assert config.scan_config().http_timeout == 7
    assert config.scan_config(config.CONFIG).http_timeout == 99


def test_importing_web_app_starts_no_threads():
    completed = subprocess.run([sys.executable, "-c",
        "import threading; import web.app; assert len(threading.enumerate()) == 1"], capture_output=True, text=True, timeout=15)
    assert completed.returncode == 0, completed.stderr


def test_restarted_worker_executes_persisted_queue_once(manager, monkeypatch):
    job = submit(manager)
    calls = []

    async def scanned(domain, **kwargs):
        calls.append(domain)
        context = kwargs["execution_context"]
        result = ScanResult(domain=domain, execution_id=context["execution_id"])
        database.save_scan(result, db_path=manager.db_path, job_id=context["job_id"], claim_token=context["claim_token"])
        return result

    monkeypatch.setattr(orchestrator, "scan_and_save", scanned)
    workers = [WorkerService(JobManager(manager.db_path), poll_seconds=.01) for _ in range(2)]
    try:
        for worker in workers:
            worker.start()
        deadline = time.monotonic() + 5
        while manager.get_job(job)["status"] != "COMPLETED" and time.monotonic() < deadline:
            time.sleep(.02)
        assert manager.get_job(job)["status"] == "COMPLETED"
        assert calls == ["example.test"]
        assert len(database.list_scans(db_path=manager.db_path)) == 1
    finally:
        for worker in workers:
            worker.stop()


def test_worker_preparation_retry_does_not_execute_scanner(manager, monkeypatch):
    from reconai.core import worker as module
    job = submit(manager)
    monkeypatch.setattr(module, "target_guard", lambda *_args: (_ for _ in ()).throw(RetryablePreparationError("fixture")))
    monkeypatch.setattr(orchestrator, "scan_and_save", lambda *_args, **_kwargs: pytest.fail("scanner must not run"))
    service = WorkerService(manager)
    asyncio.run(service.run_job(manager.claim(service.owner)))
    assert manager.get_job(job)["status"] == "RECOVERABLE"


def test_crashed_process_running_job_is_detected_without_retry(manager):
    job = submit(manager)
    script = """
import sys
from pathlib import Path
from reconai.core.jobs import JobManager
manager = JobManager(Path(sys.argv[1]))
claim = manager.claim('crash-fixture', now=100, lease_seconds=10)
assert manager.start(claim['id'], claim['claim_token'], now=101)
import os
os._exit(0)
"""
    completed = subprocess.run([sys.executable, "-c", script, str(manager.db_path)], timeout=15)
    assert completed.returncode == 0
    restarted = JobManager(manager.db_path)
    assert restarted.recover(now=111) == 1
    assert restarted.get_job(job)["status"] == "FAILED"
    assert restarted.claim("replacement", now=1000) is None


def test_shutdown_preserves_queue_and_fences_running_work(manager, monkeypatch):
    started = threading.Event()

    async def scan(_domain, **kwargs):
        started.set()
        while not kwargs["is_cancelled"]():
            await asyncio.sleep(.01)
        raise RuntimeError("worker stopping")

    monkeypatch.setattr(orchestrator, "scan_and_save", scan)
    running = submit(manager)
    queued = submit(manager)
    service = WorkerService(manager, concurrency=1, poll_seconds=.01).start()
    assert started.wait(5)
    service.stop()
    assert not service.thread.is_alive()
    assert manager.get_job(running)["status"] == "FAILED"
    assert manager.get_job(queued)["status"] == "QUEUED"


def test_heartbeats_prevent_live_job_recovery(manager):
    job = submit(manager)
    claim = manager.claim("owner", now=100, lease_seconds=10)
    manager.start(job, claim["claim_token"], now=101)
    assert manager.renew(job, claim["claim_token"], now=109, lease_seconds=10)
    assert manager.recover(now=111) == 0
    assert not manager.renew(job, "stale", now=112)
    assert manager.recover(now=120) == 1


def test_concurrent_duplicate_submissions_reserve_once(manager):
    with ThreadPoolExecutor(max_workers=6) as pool:
        ids = list(pool.map(lambda _: manager.create_jobs_if_capacity(
            ["example.test"], 1, payload={"x": 1}, submission_key="same-request"), range(6)))
    assert all(value == ids[0] for value in ids)
    assert len(manager.list_jobs()) == 1


def test_real_pipeline_worker_persists_snapshot_and_atomic_result(manager, monkeypatch):
    from reconai.core import policy as policy_module
    snapshot = ScanPolicy.from_mode("host").snapshot(target="example.test")
    original_timeout = snapshot["configuration"]["connect_timeout"]
    job = manager.create_job("example.test", payload={"policy": snapshot, "authorization": "fixture", "actor_id": None})
    monkeypatch.setattr(policy_module, "CONFIG", replace(config.CONFIG, connect_timeout=99))
    monkeypatch.setattr(orchestrator, "authorisation_error", lambda *_args, **_kwargs: None)
    original_init = database.init_db
    monkeypatch.setattr(database, "init_db", lambda *_args: original_init(manager.db_path))

    async def resolve(hosts):
        return {host: ["8.8.8.8"] for host in hosts}

    async def ports(_host, **kwargs):
        assert tuple(kwargs["ports"]) == (22, 80, 443)
        assert config.scan_config().connect_timeout == original_timeout
        return []

    async def email(domain):
        return EmailSecurity(domain=domain, query_outcomes={"spf": "ABSENT", "dmarc": "ABSENT", "mx": "ABSENT"})

    monkeypatch.setattr(orchestrator, "_resolve_hosts", resolve)
    monkeypatch.setattr(orchestrator.ports_mod, "scan_host", ports)
    monkeypatch.setattr(orchestrator.email_security, "analyse_email_security", email)
    service = WorkerService(manager)
    asyncio.run(service.run_job(manager.claim(service.owner)))
    completed = manager.get_job(job)
    assert completed["status"] == "COMPLETED", completed
    saved = database.get_scan(completed["result_id"], manager.db_path)
    assert saved["execution_id"] == completed["job_uid"]
    assert saved["scan_policy"]["configuration"]["connect_timeout"] == original_timeout
    assert saved["completeness"]["checks"]["ports"] == "COMPLETED"
    assert saved["completeness"]["checks"]["http"] == "NOT_ASSESSED"
    assert saved["scoring_provenance"]["score"] == saved["risk_score"]


def test_mixed_address_queries_do_not_claim_complete_dns_coverage(manager, monkeypatch):
    import dns.resolver

    async def resolve(_host, record_type):
        if record_type == "AAAA":
            raise dns.resolver.NoNameservers()
        return ["8.8.8.8"]

    monkeypatch.setattr(orchestrator.RESOLVER, "resolve", resolve)
    resolved = asyncio.run(orchestrator._resolve_hosts(["example.test"]))
    assert resolved["example.test"] == ["8.8.8.8"]
    assert resolved.outcomes["example.test"] == {"A": "EXISTS", "AAAA": "ERROR", "CNAME": "EXISTS"}
    from reconai.core.provenance import finalize
    result = ScanResult(domain="example.test", assets=[Asset(hostname="example.test", ip_addresses=resolved["example.test"])],
        completeness={"example.test": {"dns": "DEGRADED", "dns_outcomes": resolved.outcomes["example.test"]}})
    finalize(result, ScanPolicy.from_mode("host").snapshot())
    assert result.completeness["checks"]["dns"] == "DEGRADED"
    assert result.status == "PARTIAL"


def test_durable_job_cannot_be_advanced_without_a_claim(manager):
    job = submit(manager)
    assert not manager.update_status(job, "RUNNING")
    assessment = database.save_scan(ScanResult(domain="example.test"), db_path=manager.db_path)
    with pytest.raises(ValueError, match="durable execution"):
        manager.mark_completed(job, assessment)


def test_atomic_result_failure_rolls_back_job_and_assessment(manager):
    job = submit(manager)
    claim = manager.claim("owner")
    manager.start(job, claim["claim_token"])
    with database.get_conn(manager.db_path) as conn:
        conn.execute("CREATE TRIGGER reject_completion BEFORE UPDATE ON jobs WHEN NEW.status='COMPLETED' BEGIN SELECT RAISE(ABORT,'fixture'); END")
    with pytest.raises(sqlite3.IntegrityError):
        database.save_scan(ScanResult(domain="example.test", execution_id=claim["job_uid"]),
                           db_path=manager.db_path, job_id=job, claim_token=claim["claim_token"])
    assert manager.get_job(job)["status"] == "RUNNING"
    assert manager.get_job(job)["result_id"] is None
    assert database.list_scans(db_path=manager.db_path) == []


def test_api_idempotency_and_private_worker_fields(manager, monkeypatch):
    import importlib
    from reconai.core import jobs
    web = importlib.import_module("web.app")
    monkeypatch.setattr(jobs, "manager", manager)
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(config, "authorisation_error", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(web, "start_worker", lambda *_args: None)
    client = web.app.test_client()
    body = {"domain": "example.test", "authorization_ref": "fixture", "mode": "host"}
    headers = {"Idempotency-Key": "fixture-request"}
    first = client.post("/api/scan/start", json=body, headers=headers)
    second = client.post("/api/scan/start", json=body, headers=headers)
    assert first.status_code == second.status_code == 200
    job_id = first.get_json()["job_id"]
    assert second.get_json()["job_id"] == job_id
    assert len(manager.list_jobs()) == 1
    conflict = client.post("/api/scan/start", json={**body, "mode": "safe"}, headers=headers)
    assert conflict.status_code == 409
    manager.claim("fixture")
    public = client.get(f"/api/jobs/{job_id}").get_json()
    assert public["status"] == "CLAIMED"
    assert not {"request_payload", "claim_token", "submission_key", "submission_hash"} & public.keys()


def test_summary_uses_stored_score_and_legacy_breakdown_is_unknown(manager, monkeypatch):
    import importlib
    web = importlib.import_module("web.app")
    scan = database.save_scan(ScanResult(domain="example.test"), db_path=manager.db_path)
    with database.get_conn(manager.db_path) as conn:
        conn.execute("UPDATE scans SET risk_score=17,risk_version='v1',scoring_provenance='{}' WHERE id=?", (scan,))
    load = database.get_scan
    monkeypatch.setattr(database, "get_scan", lambda scan_id: load(scan_id, manager.db_path))
    response = web.app.test_client().get(f"/api/scan/{scan}/summary")
    assert response.status_code == 200
    assert response.get_json()["risk_score"] == 17
    assert response.get_json()["risk_breakdown"]["version"] == "v1"
    assert response.get_json()["risk_breakdown"]["unavailable"]


def test_retryable_exception_after_start_fails_without_retry(manager, monkeypatch):
    job = submit(manager)

    async def scan(*_args, **_kwargs):
        raise RetryablePreparationError("Too late to retry")

    monkeypatch.setattr(orchestrator, "scan_and_save", scan)
    service = WorkerService(manager)
    asyncio.run(service.run_job(manager.claim(service.owner)))
    assert manager.get_job(job)["status"] == "FAILED"
    assert manager.get_job(job)["attempts"] == 1
    assert manager.claim("retry") is None


@pytest.mark.parametrize("source,state", [("llm", "COMPLETED"), ("fallback", "FALLBACK")])
def test_ai_attachment_preserves_assessment_completeness_and_records_ai_provenance(manager, source, state):
    scan = database.save_scan(ScanResult(domain="example.test"), db_path=manager.db_path)
    database.save_ai_outcome(scan, {"source": source, "provider": "fixture", "model": "none", "analysis_version": "fixture"}, manager.db_path)
    saved = database.get_scan(scan, manager.db_path)
    assert saved["completeness"] == {}
    assert saved["observations"][0]["status"] == state
    assert saved["observations"][0]["source"] == "ai"
    assert saved["observations"][0]["provider"] == "fixture"
    assert saved["observations"][0]["observed_at"]


def test_failed_ai_attachment_commit_leaves_previous_evidence_intact(manager):
    scan = database.save_scan(ScanResult(domain="example.test"), db_path=manager.db_path)
    with database.get_conn(manager.db_path) as conn:
        conn.execute("CREATE TRIGGER reject_ai BEFORE INSERT ON observations BEGIN SELECT RAISE(ABORT,'fixture'); END")
    with pytest.raises(sqlite3.IntegrityError):
        database.save_ai_outcome(scan, {"source": "llm"}, manager.db_path)
    assert database.get_ai_outcome(scan, manager.db_path) is None
    assert database.get_scan(scan, manager.db_path)["completeness"] == {}
