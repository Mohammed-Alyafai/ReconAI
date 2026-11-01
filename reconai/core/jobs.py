"""Durable SQLite queue: explicit transitions, leases and cancellation intent."""
from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from pathlib import Path

from reconai.core.database import get_conn
from reconai.core.execution import JobState
from reconai.core.models import utcnow

logger = logging.getLogger(__name__)
ACTIVE = ('QUEUED', 'CLAIMED', 'RUNNING', 'CANCEL_REQUESTED', 'RECOVERABLE')
TERMINAL = ('COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')


class JobManager:
    def __init__(self, db_path: Path | None = None):
        self.db_path = db_path

    def create_job(self, domain, *, payload=None):
        return self.create_jobs_if_capacity([domain], 1000000, payload=payload)[0]

    def create_jobs_if_capacity(self, domains, max_active, *, actor_id=None, request_id=None,
                                payload=None, submission_key=None):
        if not domains:
            return []
        if max_active < 0:
            raise ValueError('max_active must be non-negative')
        body = json.dumps({'domains': domains, 'payload': payload or {}}, sort_keys=True)
        digest = hashlib.sha256(body.encode()).hexdigest()
        with get_conn(self.db_path) as conn:
            conn.execute('BEGIN IMMEDIATE')
            if submission_key:
                rows = conn.execute('SELECT id,submission_hash FROM jobs WHERE substr(submission_key,1,?)=? ORDER BY id',
                                    (len(submission_key) + 1, submission_key + ':')).fetchall()
                if rows:
                    if any(row['submission_hash'] != digest for row in rows):
                        raise ValueError('Idempotency key was already used with different scan settings')
                    return [r['id'] for r in rows]
            count = conn.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('QUEUED','CLAIMED','RUNNING','CANCEL_REQUESTED','RECOVERABLE')").fetchone()[0]
            if count + len(domains) > max_active:
                return None
            ids = []
            for index, domain in enumerate(domains):
                cursor = conn.execute('''INSERT INTO jobs
                    (domain,status,progress,message,created_at,updated_at,job_uid,request_payload,submission_key,submission_hash)
                    VALUES (?,'QUEUED',0,'Waiting in queue',?,?,?,?,?,?)''',
                    (domain, utcnow(), utcnow(), uuid.uuid4().hex, json.dumps(payload or {}),
                     f'{submission_key}:{index}' if submission_key else None, digest))
                ids.append(int(cursor.lastrowid))
                if actor_id is not None:
                    from reconai.core.governance import audit
                    audit(conn, actor_id, 'scan.queued', cursor.lastrowid, request_id, target=domain)
            return ids

    def configure(self, job_id, payload):
        encoded = json.dumps(payload, sort_keys=True)
        with get_conn(self.db_path) as conn:
            conn.execute('BEGIN IMMEDIATE')
            row = conn.execute('SELECT request_payload FROM jobs WHERE id=?', (job_id,)).fetchone()
            if not row:
                raise ValueError('Job not found')
            existing = json.loads(row[0])
            if existing and existing != payload:
                raise ValueError('Queued execution settings are immutable')
            conn.execute("UPDATE jobs SET request_payload=? WHERE id=? AND status='QUEUED'", (encoded, job_id))

    def claim(self, owner, *, lease_seconds=30, now=None, job_id=None):
        now = time.time() if now is None else now
        if not owner or lease_seconds <= 0:
            raise ValueError('Owner and positive lease are required')
        with get_conn(self.db_path) as conn:
            conn.execute('BEGIN IMMEDIATE')
            row = conn.execute("""SELECT * FROM jobs WHERE status IN ('QUEUED','RECOVERABLE')
                AND cancel_requested=0 AND available_at<=? AND attempts<max_attempts
                AND (? IS NULL OR id=?) ORDER BY id LIMIT 1""", (now, job_id, job_id)).fetchone()
            if not row:
                return None
            token = uuid.uuid4().hex
            conn.execute("""UPDATE jobs SET status='CLAIMED',owner=?,claim_token=?,claimed_at=?,lease_until=?,
                attempts=attempts+1,updated_at=? WHERE id=?""", (owner, token, now, now + lease_seconds, utcnow(), row['id']))
            return dict(conn.execute('SELECT * FROM jobs WHERE id=?', (row['id'],)).fetchone())

    def start(self, job_id, token, *, now=None):
        now = time.time() if now is None else now
        with get_conn(self.db_path) as conn:
            cursor = conn.execute("""UPDATE jobs SET status='RUNNING',progress=5,message='Scan started',updated_at=?
                WHERE id=? AND status='CLAIMED' AND claim_token=? AND lease_until>? AND cancel_requested=0""",
                (utcnow(), job_id, token, now))
            return cursor.rowcount > 0

    def renew(self, job_id, token, *, lease_seconds=30, now=None):
        now = time.time() if now is None else now
        with get_conn(self.db_path) as conn:
            cursor = conn.execute("""UPDATE jobs SET lease_until=?,updated_at=? WHERE id=? AND claim_token=?
                AND status IN ('CLAIMED','RUNNING','CANCEL_REQUESTED') AND lease_until>?""",
                (now + lease_seconds, utcnow(), job_id, token, now))
            return cursor.rowcount > 0

    def owns(self, job_id, token):
        row = self.get_job(job_id)
        return bool(row and row['claim_token'] == token and row['status'] in ('CLAIMED', 'RUNNING')
                    and not row['cancel_requested'] and (row['lease_until'] or 0) > time.time())

    def update_status(self, job_id, status, progress=0, message=None, error=None, *, token=None):
        status = JobState(status).value
        if status not in ('QUEUED', 'RUNNING'):
            raise ValueError('Use explicit transition methods')
        with get_conn(self.db_path) as conn:
            cursor = conn.execute("""UPDATE jobs SET status=?,progress=MAX(progress,?),message=COALESCE(?,message),
                updated_at=?,error=? WHERE id=? AND status IN ('QUEUED','RUNNING')
                AND cancel_requested=0 AND ((claim_token IS NULL AND ? IS NULL AND request_payload='{}') OR
                (claim_token=? AND lease_until>? AND status='RUNNING'))
                AND NOT (status='RUNNING' AND ?='QUEUED')""",
                (status, max(0, min(100, int(progress))), message, utcnow(), error, job_id,
                 token, token, time.time(), status))
            return cursor.rowcount > 0

    def mark_completed(self, job_id, result_id, status='COMPLETED', message='Scan finished', *, token=None):
        if status not in ('COMPLETED', 'PARTIAL') or type(result_id) is not int or result_id < 1:
            raise ValueError('Completion requires a committed assessment and valid status')
        with get_conn(self.db_path) as conn:
            conn.execute('BEGIN IMMEDIATE')
            assessment = conn.execute('SELECT domain,status,execution_id FROM scans WHERE id=?', (result_id,)).fetchone()
            job = conn.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
            if not assessment or not job or assessment['domain'] != job['domain'] or assessment['status'] != status:
                raise ValueError('Completion requires a retrievable matching assessment and status')
            if job['request_payload'] != '{}' and assessment['execution_id'] != job['job_uid']:
                raise ValueError('Assessment must belong to this durable execution')
            cursor = conn.execute("""UPDATE jobs SET status=?,progress=100,message=?,updated_at=?,result_id=?,owner=NULL,lease_until=NULL
                WHERE id=? AND status IN ('QUEUED','RUNNING') AND cancel_requested=0
                AND ((claim_token IS NULL AND ? IS NULL AND request_payload='{}') OR (claim_token=? AND lease_until>?))""",
                (status, message, utcnow(), result_id, job_id, token, token, time.time()))
            return cursor.rowcount > 0

    def _terminal(self, job_id, status, message, token=None):
        with get_conn(self.db_path) as conn:
            cursor = conn.execute("""UPDATE jobs SET status=?,message=?,error=?,updated_at=?,owner=NULL,lease_until=NULL
                WHERE id=? AND status IN ('QUEUED','CLAIMED','RUNNING','CANCEL_REQUESTED','RECOVERABLE')
                AND ((claim_token IS NULL AND ? IS NULL) OR (claim_token=? AND lease_until>?))
                AND (?='CANCELLED' OR cancel_requested=0)""",
                (status, message, message if status == 'FAILED' else None, utcnow(), job_id,
                 token, token, time.time(), status))
            return cursor.rowcount > 0

    def mark_failed(self, job_id, error, *, token=None):
        return self._terminal(job_id, 'FAILED', error, token)

    def mark_cancelled(self, job_id, message='Scan cancelled', *, token=None):
        return self._terminal(job_id, 'CANCELLED', message, token)

    def request_cancel(self, job_id):
        with get_conn(self.db_path) as conn:
            conn.execute("""UPDATE jobs SET status='CANCEL_REQUESTED',cancel_requested=1,
                message='Cancellation requested',updated_at=? WHERE id=?
                AND status IN ('QUEUED','CLAIMED','RUNNING','RECOVERABLE')""", (utcnow(), job_id))
            row = conn.execute('SELECT status FROM jobs WHERE id=?', (job_id,)).fetchone()
            return row[0] if row else None

    def retry_preparation(self, job_id, token, error, *, now=None):
        now = time.time() if now is None else now
        with get_conn(self.db_path) as conn:
            conn.execute('BEGIN IMMEDIATE')
            row = conn.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
            if not row or row['status'] != 'CLAIMED' or row['claim_token'] != token or row['cancel_requested'] or row['lease_until'] <= now:
                return False
            status = 'RECOVERABLE' if row['attempts'] < row['max_attempts'] else 'FAILED'
            conn.execute('''UPDATE jobs SET status=?,error=?,message=?,available_at=?,owner=NULL,claim_token=NULL,lease_until=NULL,
                updated_at=? WHERE id=?''', (status, error, 'Preparation interrupted', now + min(60, 2 ** row['attempts']), utcnow(), job_id))
            return True

    def recover(self, *, now=None):
        now = time.time() if now is None else now
        changed = 0
        with get_conn(self.db_path) as conn:
            conn.execute('BEGIN IMMEDIATE')
            rows = conn.execute("""SELECT * FROM jobs WHERE
                (status IN ('CLAIMED','RUNNING','CANCEL_REQUESTED') AND (lease_until IS NULL OR lease_until<=?))""", (now,)).fetchall()
            for row in rows:
                if row['cancel_requested'] or row['status'] == 'CANCEL_REQUESTED':
                    status, reason = 'CANCELLED', 'Durable cancellation recovered'
                elif row['status'] == 'CLAIMED' and row['attempts'] < row['max_attempts']:
                    status, reason = 'RECOVERABLE', 'Expired claim before execution; preparation may retry'
                else:
                    status, reason = 'FAILED', 'Interrupted execution; not automatically rescanned'
                conn.execute('''UPDATE jobs SET status=?,message=?,error=?,owner=NULL,claim_token=NULL,lease_until=NULL,
                    available_at=?,updated_at=? WHERE id=?''',
                    (status, reason, reason, now + 2, utcnow(), row['id']))
                changed += 1
        return changed

    def fail_abandoned_jobs(self, message=None):
        """Compatibility entry point; queued work is preserved, active leases respected."""
        return self.recover()

    def get_job(self, job_id):
        with get_conn(self.db_path) as conn:
            row = conn.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
            return dict(row) if row else None

    def list_jobs(self, limit=50):
        with get_conn(self.db_path) as conn:
            return [dict(r) for r in conn.execute('SELECT * FROM jobs ORDER BY id DESC LIMIT ?', (max(1, min(int(limit), 200)),))]

    def count_active_jobs(self):
        with get_conn(self.db_path) as conn:
            return conn.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('QUEUED','CLAIMED','RUNNING','CANCEL_REQUESTED','RECOVERABLE')").fetchone()[0]


manager = JobManager()
