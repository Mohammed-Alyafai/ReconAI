"""Durable bounded AI attachment receipts; interruptions never retransmit data."""
import time
import uuid

from reconai.core import database
from reconai.core.models import utcnow


def _expire(conn):
    conn.execute("UPDATE ai_analysis_tasks SET state='FAILED',updated_at=?,error='Generation interrupted or deadline exceeded; explicit retry required.' WHERE state IN ('QUEUED','RUNNING') AND expires_at<=?",
                 (utcnow(), time.time()))


def active(scan_id):
    with database.get_conn() as conn:
        conn.execute('BEGIN IMMEDIATE')
        _expire(conn)
        row = conn.execute("SELECT * FROM ai_analysis_tasks WHERE scan_id=? AND state IN ('QUEUED','RUNNING')", (scan_id,)).fetchone()
    return dict(row) if row else None


def latest(scan_id):
    with database.get_conn() as conn:
        conn.execute('BEGIN IMMEDIATE')
        _expire(conn)
        row = conn.execute('SELECT * FROM ai_analysis_tasks WHERE scan_id=? ORDER BY requested_at DESC,rowid DESC LIMIT 1', (scan_id,)).fetchone()
    return dict(row) if row else None


def submit(scan_id, limit=8):
    with database.get_conn() as conn:
        conn.execute('BEGIN IMMEDIATE')
        _expire(conn)
        row = conn.execute("SELECT * FROM ai_analysis_tasks WHERE scan_id=? AND state IN ('QUEUED','RUNNING')", (scan_id,)).fetchone()
        if row:
            return dict(row) | {'created': False}
        if conn.execute("SELECT count(*) FROM ai_analysis_tasks WHERE state IN ('QUEUED','RUNNING')").fetchone()[0] >= limit:
            raise ValueError('AI attachment queue is full')
        task_id, now = uuid.uuid4().hex, utcnow()
        conn.execute('INSERT INTO ai_analysis_tasks(task_id,scan_id,state,requested_at,updated_at,expires_at) VALUES (?,?,?,?,?,?)',
                     (task_id, scan_id, 'QUEUED', now, now, time.time()+14400))
        return dict(conn.execute('SELECT * FROM ai_analysis_tasks WHERE task_id=?', (task_id,)).fetchone()) | {'created': True}


def start(task_id):
    with database.get_conn() as conn:
        _expire(conn)
        changed = conn.execute("UPDATE ai_analysis_tasks SET state='RUNNING',updated_at=? WHERE task_id=? AND state='QUEUED'", (utcnow(), task_id)).rowcount
        if not changed:
            raise ValueError('AI task is no longer eligible')


def fail(task_id):
    with database.get_conn() as conn:
        conn.execute("UPDATE ai_analysis_tasks SET state='FAILED',updated_at=?,error='AI generation failed; explicit retry required.' WHERE task_id=? AND state IN ('QUEUED','RUNNING')", (utcnow(), task_id))
