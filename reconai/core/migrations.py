"""Small ordered SQLite migrations, executed in a single explicit transaction."""

import sqlite3
import uuid


def statements(script):
    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            yield pending
            pending = ""
    if pending.strip():
        raise ValueError("Incomplete migration SQL")


def add_column(conn, table, name, definition):
    if name not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def baseline(conn):
    from reconai.core.database import SCHEMA
    from reconai.core.governance import SCHEMA as GOVERNANCE_SCHEMA
    for statement in statements(SCHEMA + GOVERNANCE_SCHEMA):
        conn.execute(statement)
    for table, name, definition in (
        ("findings", "finding_id", "TEXT DEFAULT ''"),
        ("findings", "confidence", "INTEGER DEFAULT 50"),
        ("findings", "evidence_source", "TEXT DEFAULT 'scanner'"),
        ("findings", "fact_kind", "TEXT DEFAULT 'fact'"),
        ("scans", "status", "TEXT DEFAULT 'COMPLETED'"),
        ("scans", "pipeline_version", "TEXT DEFAULT 'v1'"),
        ("scans", "risk_version", "TEXT DEFAULT 'v1'"),
        ("scans", "timings", "TEXT DEFAULT '{}'"),
        ("scans", "health", "TEXT DEFAULT '{}'"),
    ):
        add_column(conn, table, name, definition)


def platform(conn):
    import uuid
    for name, definition in (
        ("assessment_uid", "TEXT"), ("execution_id", "TEXT"),
        ("scan_policy", "TEXT DEFAULT '{}'"), ("completeness", "TEXT DEFAULT '{}'"),
        ("scoring_provenance", "TEXT DEFAULT '{}'"),
    ):
        add_column(conn, "scans", name, definition)
    for row in conn.execute("SELECT id,domain,started_at FROM scans WHERE assessment_uid IS NULL").fetchall():
        uid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"reconai:assessment:{row[0]}:{row[1]}:{row[2]}"))
        conn.execute("UPDATE scans SET assessment_uid=? WHERE id=?", (uid, row[0]))
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_assessment_uid ON scans(assessment_uid)")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_execution_id ON scans(execution_id)")
    add_column(conn, "assets", "asset_uid", "TEXT")
    for row in conn.execute("SELECT id,scan_id,hostname FROM assets WHERE asset_uid IS NULL").fetchall():
        uid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"reconai:asset-observation:{row[1]}:{row[2]}"))
        conn.execute("UPDATE assets SET asset_uid=? WHERE id=?", (uid, row[0]))
    for name, definition in (
        ("job_uid", "TEXT"), ("request_payload", "TEXT DEFAULT '{}'"),
        ("submission_key", "TEXT"), ("submission_hash", "TEXT"),
        ("owner", "TEXT"), ("claim_token", "TEXT"),
        ("claimed_at", "REAL"), ("lease_until", "REAL"),
        ("attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("max_attempts", "INTEGER NOT NULL DEFAULT 3"),
        ("available_at", "REAL NOT NULL DEFAULT 0"),
        ("cancel_requested", "INTEGER NOT NULL DEFAULT 0"),
    ):
        add_column(conn, "jobs", name, definition)
    for row in conn.execute("SELECT id FROM jobs WHERE job_uid IS NULL").fetchall():
        conn.execute("UPDATE jobs SET job_uid=? WHERE id=?", (str(uuid.uuid4()), row[0]))
    conn.execute("UPDATE jobs SET cancel_requested=1 WHERE status='CANCEL_REQUESTED'")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_job_uid ON jobs(job_uid)")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_submission_key ON jobs(submission_key) WHERE submission_key IS NOT NULL")
    conn.execute("""CREATE TABLE IF NOT EXISTS observations (
        observation_id TEXT PRIMARY KEY,
        scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        source TEXT NOT NULL, target TEXT NOT NULL, observed_at TEXT NOT NULL,
        status TEXT NOT NULL, payload TEXT NOT NULL
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_observations_scan ON observations(scan_id)")


def digital_footprint(conn):
    from reconai.core.footprint import upgrade
    upgrade(conn)


def exposure_observations(conn):
    from reconai.core.exposure import upgrade
    upgrade(conn)


def vulnerability_intelligence(conn):
    from reconai.core.vulnerability import upgrade
    upgrade(conn)


def scoring_contract(conn):
    # Historical scores remain unchanged; no inverse is fabricated for old models.
    add_column(conn, 'scans', 'security_score', 'INTEGER CHECK(security_score BETWEEN 0 AND 100)')


def attack_graph_contract(conn):
    # No backfill: missing historical paths must remain absent.
    add_column(conn, 'scans', 'graph_provenance', 'TEXT')


def remediation_contract(conn):
    # CROSS-PHASE DEPENDENCY FIX: preserve history; never backfill rankings.
    add_column(conn, 'scans', 'remediation_provenance', 'TEXT')


def ai_investigation_contract(conn):
    # CROSS-PHASE DEPENDENCY FIX: copy existing attachments verbatim, no AI call.
    conn.execute('''CREATE TABLE ai_analysis_versions (
        attachment_id TEXT PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL,
        source TEXT, provider TEXT, model TEXT,
        UNIQUE(scan_id,revision))''')
    for row in conn.execute('SELECT scan_id,payload,created_at,source,provider,model FROM analysis_outcomes').fetchall():
        conn.execute('INSERT INTO ai_analysis_versions VALUES (?,?,?,?,?,?,?,?)',
                     (str(uuid.uuid5(uuid.NAMESPACE_URL, f'reconai:legacy-ai:{row[0]}')), row[0], 1, row[1], row[2], row[3], row[4], row[5]))
    conn.execute('''CREATE TABLE ai_analysis_tasks (
        task_id TEXT PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        state TEXT NOT NULL CHECK(state IN ('QUEUED','RUNNING','COMPLETED','FALLBACK','FAILED')),
        requested_at TEXT NOT NULL, updated_at TEXT NOT NULL, expires_at REAL NOT NULL,
        attachment_id TEXT, error TEXT)''')
    conn.execute("CREATE UNIQUE INDEX ai_active_scan ON ai_analysis_tasks(scan_id) WHERE state IN ('QUEUED','RUNNING')")


def team_workflow(conn):
    from reconai.core.team import upgrade
    upgrade(conn)


def durable_ai_runs(conn):
    conn.execute("""CREATE TABLE ai_investigation_runs (
        run_id TEXT PRIMARY KEY,
        scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        baseline_id INTEGER,
        version TEXT NOT NULL, input_digest TEXT NOT NULL, provider_digest TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('QUEUED','RUNNING','INTERRUPTED','BLOCKED','READY','COMPLETED')),
        claim_token TEXT, provider_started INTEGER NOT NULL DEFAULT 0 CHECK(provider_started IN (0,1)),
        result_json TEXT, outcome_json TEXT, attachment_id TEXT,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE checkpoints (
        thread_id TEXT NOT NULL, checkpoint_ns TEXT NOT NULL DEFAULT '',
        checkpoint_id TEXT NOT NULL, parent_checkpoint_id TEXT, type TEXT,
        checkpoint BLOB, metadata BLOB,
        PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id))""")
    conn.execute("""CREATE TABLE writes (
        thread_id TEXT NOT NULL, checkpoint_ns TEXT NOT NULL DEFAULT '',
        checkpoint_id TEXT NOT NULL, task_id TEXT NOT NULL,
        task_path TEXT NOT NULL DEFAULT '', idx INTEGER NOT NULL,
        channel TEXT NOT NULL, type TEXT, value BLOB,
        PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx))""")
    conn.execute("""CREATE TRIGGER delete_ai_run_checkpoints AFTER DELETE ON ai_investigation_runs
        BEGIN
            DELETE FROM writes WHERE thread_id=OLD.run_id;
            DELETE FROM checkpoints WHERE thread_id=OLD.run_id;
        END""")


MIGRATIONS = ((1, baseline), (2, platform), (3, digital_footprint), (4, exposure_observations), (5, vulnerability_intelligence), (6, scoring_contract), (7, attack_graph_contract), (8, remediation_contract), (9, ai_investigation_contract), (10, team_workflow), (11, durable_ai_runs))


def migrate(conn, migrations=None):
    migrations = MIGRATIONS if migrations is None else migrations
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
        versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
        if versions != list(range(1, len(versions) + 1)) or len(versions) > len(migrations):
            raise RuntimeError("Unsupported or inconsistent database schema version")
        if [v for v, _ in migrations] != list(range(1, len(migrations) + 1)):
            raise ValueError("Migration versions must be contiguous and ordered")
        for version, upgrade in migrations:
            if version not in versions:
                upgrade(conn)
                conn.execute("INSERT INTO schema_migrations VALUES (?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", (version,))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
