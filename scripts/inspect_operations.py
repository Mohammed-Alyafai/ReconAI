"""Read-only operational snapshot. Explicit database required; never migrate or purge."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sqlite3
import time


def inspect_database(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise ValueError('Database must be an existing file')
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True, timeout=5)) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.execute('BEGIN')
        schema = conn.execute('SELECT max(version) FROM schema_migrations').fetchone()[0]
        counts = {}
        for table in ('scans', 'jobs', 'job_events', 'team_actions', 'team_action_events', 'ai_analysis_tasks'):
            counts[table] = conn.execute(f'SELECT count(*) FROM {table}').fetchone()[0]
        integrity = conn.execute('PRAGMA quick_check').fetchall() == [('ok',)]
        foreign_keys = not conn.execute('PRAGMA foreign_key_check').fetchall()
        states = dict(conn.execute('SELECT status,count(*) FROM jobs GROUP BY status'))
        now = time.time()
        expired_jobs = conn.execute("SELECT count(*) FROM jobs WHERE status IN ('CLAIMED','RUNNING','CANCEL_REQUESTED') AND lease_until<=?", (now,)).fetchone()[0]
        expired_ai = conn.execute("SELECT count(*) FROM ai_analysis_tasks WHERE state IN ('QUEUED','RUNNING') AND expires_at<=?", (now,)).fetchone()[0]
    disk = shutil.disk_usage(path.parent)
    return {'checked_utc': datetime.now(timezone.utc).isoformat(), 'schema_version': schema,
        'quick_check_ok': integrity, 'foreign_keys_ok': foreign_keys, 'counts': counts,
        'job_states': states, 'expired_job_leases': expired_jobs, 'expired_ai_receipts': expired_ai,
        'database_bytes': path.stat().st_size,
        'wal_bytes': Path(str(path)+'-wal').stat().st_size if Path(str(path)+'-wal').exists() else 0,
        'disk_free_bytes': disk.free, 'disk_total_bytes': disk.total,
        'disk_warning': disk.free < max(5*1024**3, disk.total*.1),
        'scope': 'Read-only snapshot; no evidence, account names, credentials, migration, recovery or deletion. Readiness is not worker health.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = inspect_database(args.database)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(2, f'Operational inspection failed ({type(error).__name__}); check path, schema and permissions.\n')
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['quick_check_ok'] and result['foreign_keys_ok'] else 1)
