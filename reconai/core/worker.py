"""Explicitly started local worker; SQLite owns queue state and execution claims."""

import asyncio
import json
import logging
import threading
import uuid

from reconai.core import database, orchestrator
from reconai.core.execution import RetryablePreparationError
from reconai.core.policy import ScanPolicy

logger = logging.getLogger(__name__)
STAGES = {"discover": 15, "scan": 55, "cve": 75, "email": 88, "analyse": 95}


def target_guard(actor_id, target, db_path=None):
    if actor_id is None:
        return True  # Trusted local/CLI submission, still subject to scanner authorization.
    from reconai.core import governance
    with database.get_conn(db_path) as conn:
        actor = conn.execute("SELECT role,active FROM users WHERE id=?", (actor_id,)).fetchone()
        scopes = [dict(row) for row in conn.execute("SELECT * FROM approved_scopes ORDER BY target")]
    return bool(actor and actor["active"] and actor["role"] in ("analyst", "admin")
                and (actor["role"] == "admin" or governance.target_allowed(target, scopes)))


class WorkerService:
    def __init__(self, manager, *, concurrency=2, lease_seconds=30, poll_seconds=.2):
        self.manager = manager
        self.owner = uuid.uuid4().hex
        self.concurrency = concurrency
        self.lease_seconds = lease_seconds
        self.poll_seconds = poll_seconds
        self.stopping = threading.Event()
        self.thread = None
        self.loop = None
        self.ready = threading.Event()
        self._lock = threading.Lock()
        self.tasks = set()

    def start(self):
        with self._lock:
            if self.thread and self.thread.is_alive():
                return self
            database.init_db(self.manager.db_path)
            self.stopping.clear()
            self.ready.clear()
            self.thread = threading.Thread(target=self._thread_main, name=f"reconai-worker-{self.owner[:8]}", daemon=True)
            self.thread.start()
        if not self.ready.wait(5):
            raise RuntimeError("Worker did not start")
        return self

    def _thread_main(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.ready.set()
        try:
            self.loop.run_until_complete(self.serve())
        finally:
            self.loop.run_until_complete(self.loop.shutdown_asyncgens())
            self.loop.close()

    def stop(self, timeout=5):
        self.stopping.set()
        if self.thread:
            self.thread.join(timeout)
            if self.thread.is_alive():
                if self.loop and not self.loop.is_closed():
                    self.loop.call_soon_threadsafe(self._cancel_tasks)
                self.thread.join(timeout)
            if self.thread.is_alive():
                raise RuntimeError("Worker shutdown did not finish; running claims will expire")

    def _cancel_tasks(self):
        for task in list(self.tasks):
            task.cancel()

    async def serve(self):
        while not self.stopping.is_set():
            try:
                self.manager.recover()
                while len(self.tasks) < self.concurrency:
                    claim = self.manager.claim(self.owner, lease_seconds=self.lease_seconds)
                    if not claim:
                        break
                    task = asyncio.create_task(self.run_job(claim))
                    self.tasks.add(task)
                    task.add_done_callback(self._finished)
            except Exception:
                logger.exception("Queue polling failed; durable jobs remain available")
            await asyncio.sleep(self.poll_seconds)
        if self.tasks:
            await asyncio.gather(*list(self.tasks), return_exceptions=True)

    def _finished(self, task):
        self.tasks.discard(task)
        if not task.cancelled() and task.exception():
            error = task.exception()
            logger.error("Worker task failed outside job handling", exc_info=(type(error), error, error.__traceback__))

    async def run_job(self, claim):
        job_id, token = claim["id"], claim["claim_token"]
        heartbeat = None
        lost = threading.Event()

        async def renew():
            while True:
                await asyncio.sleep(self.lease_seconds / 3)
                try:
                    if not self.manager.renew(job_id, token, lease_seconds=self.lease_seconds):
                        lost.set()
                        return
                except Exception:
                    lost.set()
                    logger.exception("Job %s heartbeat failed", job_id)
                    return

        def cancelled():
            return self.stopping.is_set() or lost.is_set() or not self.manager.owns(job_id, token)

        try:
            if self.stopping.is_set():
                raise RetryablePreparationError("Worker stopped before execution")
            payload = json.loads(claim["request_payload"])
            policy = ScanPolicy.from_snapshot(payload["policy"])
            if not target_guard(payload.get("actor_id"), claim["domain"], self.manager.db_path):
                raise PermissionError("Account or target approval was revoked or expired while queued")
            if not self.manager.start(job_id, token):
                self.manager.mark_cancelled(job_id, token=token)
                return
            heartbeat = asyncio.create_task(renew())

            def progress(stage, detail):
                self.manager.update_status(job_id, "RUNNING", STAGES.get(stage, 50),
                                           f"[{stage}] {detail}", token=token)

            result = await orchestrator.scan_and_save(
                claim["domain"], authorization=payload.get("authorization", ""),
                policy_snapshot=payload["policy"], on_progress=progress, is_cancelled=cancelled,
                target_guard=lambda target: target_guard(payload.get("actor_id"), target, self.manager.db_path),
                execution_context={"job_id": job_id, "claim_token": token,
                                   "execution_id": claim["job_uid"], "db_path": self.manager.db_path},
                **policy.as_scan_kwargs(),
            )
            job = self.manager.get_job(job_id)
            if job["status"] in ("COMPLETED", "PARTIAL"):
                return  # Assessment and completion were committed atomically.
            if job["cancel_requested"]:
                self.manager.mark_cancelled(job_id, token=token)
            elif self.stopping.is_set():
                self.manager.mark_failed(job_id, "Execution interrupted by worker shutdown", token=token)
            else:
                self.manager.mark_completed(job_id, result.scan_id, result.status, token=token)
        except RetryablePreparationError:
            logger.exception("Job %s preparation interrupted", job_id)
            if not self.manager.retry_preparation(job_id, token, "Transient preparation failure"):
                job = self.manager.get_job(job_id)
                if job and job["cancel_requested"]:
                    self.manager.mark_cancelled(job_id, token=token)
                else:
                    self.manager.mark_failed(job_id, "Execution failed; retry is unsafe after scanning starts", token=token)
        except asyncio.CancelledError:
            self.manager.mark_failed(job_id, "Execution interrupted by worker shutdown", token=token)
            raise
        except Exception:
            logger.exception("Scan job %s failed", job_id)
            job = self.manager.get_job(job_id)
            if job and job["cancel_requested"]:
                self.manager.mark_cancelled(job_id, token=token)
            else:
                self.manager.mark_failed(job_id, "Scan failed. Check application logs for details.", token=token)
        finally:
            if heartbeat:
                heartbeat.cancel()
                await asyncio.gather(heartbeat, return_exceptions=True)


def main():
    from reconai.core.jobs import manager
    logging.basicConfig(level=logging.INFO)
    service = WorkerService(manager).start()
    try:
        while service.thread.is_alive():
            service.stopping.wait(1)
    except KeyboardInterrupt:
        logger.info("Worker shutdown requested")
    finally:
        service.stop()


if __name__ == "__main__":
    main()
