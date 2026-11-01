"""SQLite schema upgrades remain repeatable and preserve old scan records."""

import sqlite3

from reconai.core.database import init_db


def test_phase8_ai_attachment_is_preserved_verbatim_and_versioned(tmp_path):
    from reconai.core.migrations import MIGRATIONS, migrate
    from reconai.core import database

    path = tmp_path / "phase8.sqlite3"
    with database._connect(path) as conn:
        migrate(conn, MIGRATIONS[:8])
        conn.execute("INSERT INTO scans(domain,started_at) VALUES('saved.example.test','2026-01-01')")
        legacy = '{"analysis":{"executive_summary":"saved","risk":17},"provider":"ollama"}'
        conn.execute("INSERT INTO analysis_outcomes(scan_id,source,provider,model,payload,created_at) VALUES(1,'llm','ollama','llama3.1:8b',?,'2026-01-02')", (legacy,))

    init_db(path)
    init_db(path)

    with database.get_conn(path) as conn:
        assert conn.execute("SELECT payload FROM ai_analysis_versions WHERE scan_id=1 AND revision=1").fetchone()[0] == legacy
        assert conn.execute("SELECT count(*) FROM ai_analysis_versions").fetchone()[0] == 1
        assert [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")] == list(range(1, 12))

    saved = database.get_ai_outcome(1, path, revision=1)
    assert saved["analysis"]["risk"] == 17
    assert saved["provider"] == "ollama"
    assert saved['model'] == 'llama3.1:8b'
    assert saved['saved_at'] == '2026-01-02'
    assert saved['revision'] == 1


def test_ai_regeneration_appends_attachment_revision(tmp_path):
    from reconai.core import database
    from reconai.core.models import ScanResult

    path = tmp_path / "ai-revisions.sqlite3"
    database.init_db(path)
    scan_id = database.save_scan(ScanResult(domain="versioned.example.test"), db_path=path)
    first = database.save_ai_outcome(scan_id, {"source": "fallback", "analysis_version": "v4"}, db_path=path)
    second = database.save_ai_outcome(scan_id, {"source": "llm", "analysis_version": "v5"}, db_path=path)

    assert first["revision"] == 1 and second["revision"] == 2
    assert database.get_ai_outcome(scan_id, path, revision=1)["analysis_version"] == "v4"
    assert database.get_ai_outcome(scan_id, path, revision=2)["analysis_version"] == "v5"
    assert database.get_ai_outcome(scan_id, path)["revision"] == 2


def test_legacy_database_migrates_idempotently_without_losing_findings(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.executescript("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                duration_seconds REAL,
                risk_score INTEGER DEFAULT 0,
                asset_count INTEGER DEFAULT 0,
                finding_count INTEGER DEFAULT 0,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                authorization TEXT,
                notes TEXT
            );
            CREATE TABLE findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                hostname TEXT,
                port INTEGER,
                evidence TEXT,
                cve_id TEXT,
                cvss_score REAL,
                is_kev INTEGER DEFAULT 0,
                mitre_technique TEXT,
                remediation TEXT,
                detected_at TEXT
            );
            INSERT INTO scans (domain, started_at) VALUES ('example.test', '2026-01-01');
            INSERT INTO findings (scan_id, category, title, severity)
                VALUES (1, 'tls', 'Expired certificate', 'high');
        """)

    init_db(path)
    init_db(path)

    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        scan = conn.execute("SELECT status, pipeline_version, risk_version FROM scans WHERE id=1").fetchone()
        finding = conn.execute(
            "SELECT finding_id, confidence, evidence_source, fact_kind FROM findings WHERE id=1"
        ).fetchone()

    assert tuple(scan) == ("COMPLETED", "v1", "v1")
    assert tuple(finding) == ("", 50, "scanner", "fact")
