"""SQLite persistence — scans, assets, findings, and CVE cache.

Scan-history support is deliberately built in now rather than retrofitted: the
"measure remediation progress between scans" feature depends on a stable schema
from the first migration, and back-filling history later is painful.
"""

from __future__ import annotations

import json
import logging
import math
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from reconai.core.config import CONFIG
from reconai.core.models import Asset, Finding, ScanResult, Severity

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain          TEXT    NOT NULL,
    started_at      TEXT    NOT NULL,
    finished_at     TEXT,
    duration_seconds REAL,
    risk_score      INTEGER DEFAULT 0,
    asset_count     INTEGER DEFAULT 0,
    finding_count   INTEGER DEFAULT 0,
    critical_count  INTEGER DEFAULT 0,
    high_count      INTEGER DEFAULT 0,
    authorization   TEXT,
    notes           TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(domain, started_at DESC);

CREATE TABLE IF NOT EXISTS assets (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    hostname      TEXT    NOT NULL,
    ip_addresses  TEXT,
    source        TEXT,
    is_live       INTEGER DEFAULT 0,
    http_status   INTEGER,
    title         TEXT,
    server        TEXT,
    first_seen    TEXT
);
CREATE INDEX IF NOT EXISTS idx_assets_scan ON assets(scan_id);
CREATE INDEX IF NOT EXISTS idx_assets_host ON assets(hostname);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    category      TEXT    NOT NULL,
    title         TEXT    NOT NULL,
    severity      TEXT    NOT NULL,
    description   TEXT,
    hostname      TEXT,
    port          INTEGER,
    evidence      TEXT,
    cve_id        TEXT,
    cvss_score    REAL,
    is_kev        INTEGER DEFAULT 0,
    mitre_technique TEXT,
    remediation   TEXT,
    detected_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(scan_id, severity);

CREATE TABLE IF NOT EXISTS technologies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    hostname    TEXT,
    name        TEXT    NOT NULL,
    version     TEXT,
    confidence  INTEGER,
    evidence    TEXT,
    cpe         TEXT
);
CREATE INDEX IF NOT EXISTS idx_tech_scan ON technologies(scan_id);

CREATE TABLE IF NOT EXISTS cve_cache (
    cpe         TEXT PRIMARY KEY,
    payload     TEXT NOT NULL,
    fetched_at  TEXT NOT NULL
);
"""


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    path = Path(db_path or CONFIG.db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def get_conn(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    conn = _connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    """Create tables if absent. Safe to call repeatedly."""
    with get_conn(db_path) as conn:
        conn.executescript(SCHEMA)
    logger.info("Database initialised at %s", db_path or CONFIG.db_path)


# Per-severity weights. Deliberately sub-linear in count: the previous linear
# scheme reached 100/100 on five criticals, so every non-trivial scan saturated
# and the advertised before/after-remediation delta read as "no change".
_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
_KEV_BONUS = 15
# Damp the tail with a log so each additional finding matters less than the
# first few, while the ordering is preserved.
_AGGREGATION = 12.0


def compute_risk_score(result: ScanResult) -> int:
    """A 0-100 risk score that stays discriminating on a large surface.

    Weighted sum of findings, damped logarithmically. Confirmed exploitation
    (CISA KEV) gets a flat bonus because being attacked in the wild is a
    categorically different signal from a theoretical high score.

    The old linear version saturated immediately: 5 critical findings scored
    100/100, so `reconai diff` compared two saturated numbers and reported no
    change across a major remediation.
    """
    weighted = 0.0
    for finding in result.findings:
        weight = _SEVERITY_WEIGHT.get(finding.severity, 0)
        if weight:
            # Diminishing returns within a severity band: the 20th critical is
            # not worth twice the 10th, but it is still worth more than the 1st.
            same_band = sum(
                1 for f in result.findings if f.severity == finding.severity
            )
            weighted += weight / (1.0 + 0.15 * (same_band - 1))
        if finding.is_kev:
            weighted += _KEV_BONUS
    if weighted <= 0:
        return 0
    # Normalise: log1p keeps the curve readable and always inside 0-100.
    score = 100.0 * (math.log1p(weighted) / math.log1p(100.0 * _AGGREGATION))
    return max(0, min(100, int(round(score))))


def save_scan(result: ScanResult, authorization: str = "", db_path: Path | None = None) -> int:
    """Persist a completed scan and return its scan_id."""
    summary = result.risk_summary
    risk = compute_risk_score(result)

    with get_conn(db_path) as conn:
        cursor = conn.execute(
            """INSERT INTO scans (domain, started_at, finished_at, duration_seconds,
                                  risk_score, asset_count, finding_count, critical_count,
                                  high_count, authorization)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (result.domain, result.started_at, result.finished_at, result.duration_seconds,
             risk, len(result.assets), len(result.findings),
             summary.get("critical", 0), summary.get("high", 0), authorization),
        )
        scan_id = int(cursor.lastrowid)

        conn.executemany(
            """INSERT INTO assets (scan_id, hostname, ip_addresses, source, is_live,
                                    http_status, title, server, first_seen)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            [(scan_id, a.hostname, json.dumps(a.ip_addresses), a.source, int(a.is_live),
              a.http_status, a.title, a.server, a.first_seen) for a in result.assets],
        )
        conn.executemany(
            """INSERT INTO findings (scan_id, category, title, severity, description, hostname,
                                    port, evidence, cve_id, cvss_score, is_kev,
                                    mitre_technique, remediation, detected_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [(scan_id, f.category, f.title, f.severity.value, f.description, f.hostname,
              f.port, json.dumps(f.evidence, default=str), f.cve_id, f.cvss_score,
              int(f.is_kev), f.mitre_technique, f.remediation, f.detected_at) for f in result.findings],
        )
        conn.executemany(
            """INSERT INTO technologies (scan_id, hostname, name, version, confidence, evidence, cpe)
               VALUES (?,?,?,?,?,?,?)""",
            [(scan_id, t.hostname, t.name, t.version, t.confidence, t.evidence, t.cpe)
             for t in result.technologies],
        )
    result.scan_id = scan_id
    logger.info("Scan %d saved: %d assets, %d findings, risk %d", scan_id,
                len(result.assets), len(result.findings), risk)
    return scan_id


def get_scan(scan_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    """Load one scan with its assets and findings."""
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        scan = dict(row)
        scan["assets"] = [dict(r) for r in conn.execute(
            "SELECT * FROM assets WHERE scan_id = ? ORDER BY hostname", (scan_id,))]
        scan["findings"] = [dict(r) for r in conn.execute(
            """SELECT * FROM findings WHERE scan_id = ?
               ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                        WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                        cvss_score DESC""", (scan_id,))]
        scan["technologies"] = [dict(r) for r in conn.execute(
            "SELECT * FROM technologies WHERE scan_id = ?", (scan_id,))]
    return scan


def list_scans(domain: str | None = None, limit: int = 25, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Scan history, newest first — powers the change-tracking view."""
    with get_conn(db_path) as conn:
        if domain:
            rows = conn.execute(
                "SELECT * FROM scans WHERE domain = ? ORDER BY started_at DESC LIMIT ?",
                (domain, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
    return [dict(r) for r in rows]


def compare_scans(old_id: int, new_id: int, db_path: Path | None = None) -> dict[str, Any]:
    """Diff two scans of the same domain: what appeared, cleared, or persists."""
    old = get_scan(old_id, db_path)
    new = get_scan(new_id, db_path)
    if not old or not new:
        return {"error": "one or both scans not found"}

    def keys(scan: dict[str, Any], field: str) -> set[str]:
        out = set()
        for row in scan[field]:
            if field == "findings":
                out.add(f"{row['category']}|{row['title']}|{row.get('hostname') or ''}")
            else:
                out.add(str(row.get("hostname")))
        return out

    old_assets, new_assets = keys(old, "assets"), keys(new, "assets")
    old_findings, new_findings = keys(old, "findings"), keys(new, "findings")

    return {
        "old_scan_id": old_id,
        "new_scan_id": new_id,
        "domain": new["domain"],
        "risk_score_delta": (new["risk_score"] or 0) - (old["risk_score"] or 0),
        "new_assets": sorted(new_assets - old_assets),
        "removed_assets": sorted(old_assets - new_assets),
        "new_findings": sorted(new_findings - old_findings),
        "resolved_findings": sorted(old_findings - new_findings),
        "persistent_findings": len(old_findings & new_findings),
        "asset_count": {"old": len(old_assets), "new": len(new_assets)},
    }


def get_cve_cache(cpe: str, db_path: Path | None = None) -> list[dict] | None:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT payload FROM cve_cache WHERE cpe = ?", (cpe,)).fetchone()
    return json.loads(row["payload"]) if row else None


def put_cve_cache(cpe: str, records: list[dict], db_path: Path | None = None) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """INSERT INTO cve_cache (cpe, payload, fetched_at) VALUES (?,?,?)
               ON CONFLICT(cpe) DO UPDATE SET payload=excluded.payload, fetched_at=excluded.fetched_at""",
            (cpe, json.dumps(records), datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )