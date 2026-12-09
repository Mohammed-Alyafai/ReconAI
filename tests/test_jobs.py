"""Regression coverage for persistent scan job state transitions."""

from reconai.core.database import init_db, save_scan
from reconai.core.jobs import JobManager
from reconai.core.models import ScanResult
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier


def _manager(tmp_path):
    path = tmp_path / "jobs.db"
    init_db(path)
    return JobManager(path)


def test_progress_cannot_overwrite_cancel_request(tmp_path):
    jobs = _manager(tmp_path)
    job_id = jobs.create_job("example.test")

    assert jobs.update_status(job_id, "RUNNING", 20, "Scanning")
    assert jobs.request_cancel(job_id) == "CANCEL_REQUESTED"
    assert not jobs.update_status(job_id, "RUNNING", 55, "Late progress")

    job = jobs.get_job(job_id)
    assert job["status"] == "CANCEL_REQUESTED"
    assert job["message"] == "Cancellation requested"
    assert job["progress"] == 20


def test_terminal_job_cannot_be_revived_or_overwritten(tmp_path):
    jobs = _manager(tmp_path)
    job_id = jobs.create_job("example.test")
    result_id = save_scan(ScanResult(domain="example.test"), db_path=tmp_path / "jobs.db")
    assert jobs.mark_completed(job_id, result_id=result_id)

    assert not jobs.update_status(job_id, "RUNNING", 30, "Stale worker")
    assert not jobs.mark_failed(job_id, "late exception")
    assert not jobs.mark_cancelled(job_id)

    job = jobs.get_job(job_id)
    assert job["status"] == "COMPLETED"
    assert job["result_id"] == result_id
    assert job["progress"] == 100


def test_cancellation_wins_completion_race_and_can_finish_cancelled(tmp_path):
    jobs = _manager(tmp_path)
    job_id = jobs.create_job("example.test")
    result_id = save_scan(ScanResult(domain="example.test"), db_path=tmp_path / "jobs.db")
    jobs.update_status(job_id, "RUNNING", 50, "Scanning")

    assert jobs.request_cancel(job_id) == "CANCEL_REQUESTED"
    assert not jobs.mark_completed(job_id, result_id=result_id)
    assert jobs.mark_cancelled(job_id)
    assert jobs.get_job(job_id)["status"] == "CANCELLED"


def test_job_progress_is_bounded(tmp_path):
    jobs = _manager(tmp_path)
    job_id = jobs.create_job("example.test")

    jobs.update_status(job_id, "RUNNING", 140, "Scanning")
    assert jobs.get_job(job_id)["progress"] == 100


def test_job_progress_never_moves_backwards(tmp_path):
    jobs = _manager(tmp_path)
    job_id = jobs.create_job("example.test")

    jobs.update_status(job_id, "RUNNING", 70, "Later stage")
    jobs.update_status(job_id, "RUNNING", 35, "Late callback")
    assert jobs.get_job(job_id)["progress"] == 70


def test_batch_reservation_is_all_or_nothing(tmp_path):
    jobs = _manager(tmp_path)
    assert jobs.create_jobs_if_capacity(["a.test", "b.test"], max_active=1) is None
    assert jobs.count_active_jobs() == 0

    ids = jobs.create_jobs_if_capacity(["a.test", "b.test"], max_active=2)
    assert len(ids) == 2
    assert jobs.count_active_jobs() == 2


def test_concurrent_batch_reservations_cannot_overbook(tmp_path):
    jobs = _manager(tmp_path)
    barrier = Barrier(2)

    def reserve(domain):
        barrier.wait()
        return jobs.create_jobs_if_capacity([domain], max_active=1)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(reserve, ["a.test", "b.test"]))

    assert sum(result is not None for result in results) == 1
    assert jobs.count_active_jobs() == 1


def test_restart_recovery_closes_only_unfinished_jobs(tmp_path):
    jobs = _manager(tmp_path)
    queued = jobs.create_job("queued.test")
    running = jobs.create_job("running.test")
    cancelled = jobs.create_job("cancelling.test")
    finished = jobs.create_job("finished.test")
    jobs.update_status(running, "RUNNING", 40, "Scanning")
    jobs.request_cancel(cancelled)
    result_id = save_scan(ScanResult(domain="finished.test"), db_path=tmp_path / "jobs.db")
    jobs.mark_completed(finished, result_id)

    assert jobs.fail_abandoned_jobs() == 2
    assert jobs.count_active_jobs() == 1
    assert jobs.get_job(queued)["status"] == "QUEUED"
    assert jobs.get_job(cancelled)["status"] == "CANCELLED"
    for job_id in (running,):
        job = jobs.get_job(job_id)
        assert job["status"] == "FAILED"
        assert job["error"] == "Interrupted execution; not automatically rescanned"
    assert jobs.get_job(finished)["status"] == "COMPLETED"
