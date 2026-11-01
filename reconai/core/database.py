"""SQLite persistence — scans, assets, findings, and CVE cache.

Scan-history support is deliberately built in now rather than retrofitted: the
"measure remediation progress between scans" feature depends on a stable schema
from the first migration, and back-filling history later is painful.
"""

from __future__ import annotations

import json
import logging
import math
import queue
import sqlite3
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from reconai.core.config import CONFIG, scan_config
from reconai.core.models import Asset, Finding, ScanResult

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
    notes           TEXT,
    status          TEXT DEFAULT 'COMPLETED',
    pipeline_version TEXT DEFAULT 'v1',
    risk_version    TEXT DEFAULT 'v1',
    timings         TEXT DEFAULT '{}',
    health          TEXT DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(domain, started_at DESC);

CREATE TABLE IF NOT EXISTS scan_observations (
    scan_id INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain          TEXT    NOT NULL,
    status          TEXT    NOT NULL, -- QUEUED, RUNNING, CANCEL_REQUESTED, terminal state
    progress        INTEGER DEFAULT 0, -- 0-100
    message         TEXT,
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL,
    result_id       INTEGER REFERENCES scans(id),
    error           TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);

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
    detected_at   TEXT,
    finding_id    TEXT DEFAULT '',
    confidence    INTEGER DEFAULT 50,
    evidence_source TEXT DEFAULT 'scanner',
    fact_kind     TEXT DEFAULT 'fact'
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

CREATE TABLE IF NOT EXISTS analysis_outcomes (
    scan_id     INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    source      TEXT,
    provider    TEXT,
    model       TEXT,
    payload     TEXT    NOT NULL,
    created_at  TEXT    NOT NULL
);
"""


class ConnectionPool:
    def __init__(self, db_path: Path, max_connections: int = 5):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.pool = queue.Queue(maxsize=max_connections)
        for _ in range(max_connections):
            self.pool.put(self._create_connection())

    def _create_connection(self):
        conn = sqlite3.connect(self.db_path, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def get_connection(self):
        return self.pool.get()

    def return_connection(self, conn):
        self.pool.put(conn)


_POOL = None
_POOL_LOCK = threading.Lock()
_READ_VIEW = ContextVar('reconai_read_snapshot', default=None)


def _get_pool():
    global _POOL
    if _POOL is not None:
        return _POOL
    with _POOL_LOCK:
        if _POOL is None:
            _POOL = ConnectionPool(Path(CONFIG.db_path))
        return _POOL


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
    view = _READ_VIEW.get()
    if view is not None:
        conn, path = view
        if db_path is not None and Path(db_path).resolve() != path:
            raise ValueError('Cannot mix databases in a read snapshot')
        yield conn
        return
    if db_path is not None:
        conn = _connect(db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        pool = _get_pool()
        conn = pool.get_connection()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            pool.return_connection(conn)


@contextmanager
def read_snapshot(db_path: Path | None = None):
    """CROSS-PHASE DEPENDENCY FIX: pin report reads to one SQLite read-only view."""
    with get_conn(db_path) as conn:
        if _READ_VIEW.get() is not None:
            yield conn
            return
        path = Path(conn.execute('PRAGMA database_list').fetchone()[2]).resolve()
        previous = conn.execute('PRAGMA query_only').fetchone()[0]
        conn.execute('PRAGMA query_only=ON')
        token = None
        try:
            conn.execute('BEGIN')
            conn.execute('SELECT count(*) FROM sqlite_master').fetchone()
            token = _READ_VIEW.set((conn, path))
            yield conn
        finally:
            if token is not None:
                _READ_VIEW.reset(token)
            conn.rollback()
            conn.execute(f'PRAGMA query_only={int(previous)}')


def init_db(db_path: Path | None = None) -> None:
    """Upgrade atomically; failed migrations leave the previous version intact."""
    from reconai.core.migrations import migrate
    with get_conn(db_path) as conn:
        migrate(conn)
    logger.info("Database initialised at %s", db_path or CONFIG.db_path)


def compute_risk_score(result: ScanResult, path_counts: dict[str, int] | None = None) -> int:
    """A 0-100 risk score that stays discriminating on a large surface.

    Delegates to the versioned deterministic engine (core/risk_engine.py).
    The LLM never sets this value; it may only explain the stored breakdown.
    """
    from reconai.core import risk_engine

    for f in result.findings:
        try:
            f.ensure_id()
        except Exception:
            pass
    score, _ = risk_engine.score_result(result, path_counts)
    return score


def risk_breakdown(result: ScanResult, path_counts: dict[str, int] | None = None) -> dict:
    """Explainable per-finding components behind compute_risk_score."""
    from reconai.core import risk_engine

    for f in result.findings:
        try:
            f.ensure_id()
        except Exception:
            pass
    _, breakdown = risk_engine.score_result(result, path_counts)
    return breakdown


def save_scan(result: ScanResult, authorization: str = "", db_path: Path | None = None,
              *, job_id: int | None = None, claim_token: str | None = None) -> int:
    """Persist a completed scan and return its scan_id."""
    from reconai.version import PIPELINE_VERSION

    summary = result.risk_summary
    from reconai.core import risk_engine
    from reconai.core.models import utcnow
    import time
    import uuid
    for finding in result.findings:
        finding.ensure_id()
    risk, breakdown = risk_engine.score_result(result)
    result.scoring_provenance = {
        "engine_version": breakdown['engine_version'], "calculated_at": utcnow(), "score": risk,
        "risk_score": risk, "security_score": breakdown['security_score'],
        "configuration": breakdown['configuration'],
        "inputs": sorted([f.model_dump(mode="json") for f in result.findings], key=lambda f: f['finding_id']),
        "input_context": {"assets": [a.model_dump(mode='json') for a in result.assets],
                          "services": [s.model_dump(mode='json') for s in result.services],
                          "ports": [p.model_dump(mode='json') for p in result.ports],
                          "completeness": result.completeness, "errors": result.errors,
                          "status": result.status, "intelligence_completeness": result.intelligence_completeness,
                          "intelligence_queries": result.intelligence_queries,
                          "cves": [c.model_dump(mode='json') for c in result.cves],
                          "tls": [t.model_dump(mode='json') for t in result.tls],
                          "email_security": result.email_security.model_dump(mode='json') if result.email_security else None},
        "path_counts": {}, "breakdown": breakdown,
    }
    with get_conn(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        if job_id is not None:
            from reconai.core.execution import LostOwnership
            job = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            if (not job or job["status"] not in {"RUNNING", "CANCEL_REQUESTED"} or job["claim_token"] != claim_token
                    or (job["lease_until"] or 0) <= time.time()
                    or job["domain"] != result.domain or job["job_uid"] != result.execution_id):
                raise LostOwnership("Assessment commit refused: inactive or cancelled job claim")
        previous = conn.execute("SELECT id,domain,risk_score,scoring_provenance FROM scans WHERE assessment_uid=? OR (execution_id IS NOT NULL AND execution_id=?)",
                                (result.assessment_uid, result.execution_id)).fetchone()
        if previous:
            if previous["domain"] != result.domain:
                raise ValueError("Assessment identity belongs to another target")
            result.scan_id = previous["id"]
            result.stored_risk_score = previous['risk_score']
            result.scoring_provenance = json.loads(previous['scoring_provenance'] or '{}')
            stored_graph = conn.execute('SELECT graph_provenance FROM scans WHERE id=?', (result.scan_id,)).fetchone()[0]
            result.graph_provenance = json.loads(stored_graph) if stored_graph else None
            stored_remediation = conn.execute('SELECT remediation_provenance FROM scans WHERE id=?', (result.scan_id,)).fetchone()[0]
            result.remediation_provenance = json.loads(stored_remediation) if stored_remediation else None
            return result.scan_id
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
        conn.execute("UPDATE scans SET assessment_uid=?,execution_id=?,scan_policy=?,completeness=?,scoring_provenance=? WHERE id=?", (
            result.assessment_uid, result.execution_id, json.dumps(result.scan_policy),
            json.dumps(result.completeness), json.dumps(result.scoring_provenance), scan_id,
        ))
        conn.execute(
            "UPDATE scans SET status=?, pipeline_version=?, risk_version=?, security_score=?,"
            " timings=?, health=?, notes=? WHERE id=?",
            (result.status, PIPELINE_VERSION, breakdown['engine_version'], breakdown['security_score'],
             json.dumps(result.timings), json.dumps(result.health), json.dumps(result.errors), scan_id),
        )

        conn.executemany(
            """INSERT INTO assets (scan_id, hostname, ip_addresses, source, is_live,
                                    http_status, title, server, first_seen, asset_uid)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            [(scan_id, a.hostname, json.dumps(a.ip_addresses), a.source, int(a.is_live),
              a.http_status, a.title, a.server, a.first_seen,
              str(uuid.uuid5(uuid.NAMESPACE_URL, f"{result.assessment_uid}:asset:{a.hostname}"))) for a in result.assets],
        )
        conn.executemany(
            """INSERT INTO findings (scan_id, category, title, severity, description, hostname,
                                    port, evidence, cve_id, cvss_score, is_kev,
                                    mitre_technique, remediation, detected_at,
                                    finding_id, confidence, evidence_source, fact_kind)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [(scan_id, f.category, f.title, f.severity.value, f.description, f.hostname,
              f.port, json.dumps(f.evidence, default=str), f.cve_id, f.cvss_score,
              int(f.is_kev), f.mitre_technique, f.remediation, f.detected_at,
              f.finding_id, f.confidence, f.evidence_source, f.fact_kind) for f in result.findings],
        )
        conn.executemany(
            """INSERT INTO technologies (scan_id, hostname, name, version, confidence, evidence, cpe,ip,port,protocol,source,observed_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            [(scan_id, t.hostname, t.name, t.version, t.confidence, t.evidence, t.cpe,t.ip,t.port,t.protocol,t.source,t.observed_at)
             for t in result.technologies],
        )
        conn.execute("INSERT INTO scan_observations (scan_id, payload) VALUES (?, ?)", (
            scan_id, json.dumps({
                "ports": [port.model_dump(mode="json") for port in result.ports],
                "tls": [item.model_dump(mode="json") for item in result.tls],
                "email_security": result.email_security.model_dump(mode="json") if result.email_security else None,
            }),
        ))
        for index, observation in enumerate(result.observations):
            observation_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{result.assessment_uid}:observation:{index}"))
            conn.execute("INSERT INTO observations VALUES (?,?,?,?,?,?,?)", (
                observation_id, scan_id, observation["source"], observation["target"],
                observation["observed_at"], observation["status"], json.dumps(observation),
            ))
        from reconai.core.footprint import ingest
        ingest(conn, result, scan_id)
        from reconai.core.exposure import persist
        persist(conn, result, scan_id)
        from reconai.core.vulnerability import persist as persist_intelligence
        persist_intelligence(conn, result, scan_id)
        from reconai.core.attack_graph import build_snapshot
        from reconai.core.footprint import canonical
        attribution = {row['asset_id']: row['confidence'] for row in conn.execute(
            'SELECT m.asset_id,m.confidence FROM footprint_memberships m JOIN footprint_targets t ON t.target_id=m.target_id WHERE t.root=?',
            (canonical(result.domain)[1],))}
        graph_snapshot = build_snapshot(result, attribution=attribution)
        conn.execute('UPDATE scans SET graph_provenance=? WHERE id=?', (json.dumps(graph_snapshot), scan_id))
        # CROSS-PHASE DEPENDENCY FIX: capture simulations in the fenced commit.
        from reconai.core.remediation import build_snapshot as build_remediation
        simulation = result.model_copy(deep=True)
        simulation.graph_provenance = graph_snapshot
        simulation.stored_risk_score = risk
        remediation_snapshot = build_remediation(simulation)
        conn.execute('UPDATE scans SET remediation_provenance=? WHERE id=?', (json.dumps(remediation_snapshot), scan_id))
        for asset in result.assets:
            conn.execute('UPDATE assets SET discovery_payload=? WHERE scan_id=? AND hostname=?', (
                json.dumps({key: getattr(asset, key) for key in ('discovery_evidence', 'dns_records', 'dns_outcomes')}), scan_id, asset.hostname))
        conn.execute('UPDATE scan_observations SET payload=json_set(payload,\'$.footprint_candidates\',json(?)) WHERE scan_id=?', (
            json.dumps([a.model_dump(mode='json') for a in result.footprint_candidates]), scan_id))
        if job_id is not None:
            if result.status not in {"COMPLETED", "PARTIAL"}:
                raise ValueError("Only completed or partial assessments can finish a job")
            conn.execute("UPDATE jobs SET status=?,result_id=?,progress=100,message='Assessment committed',owner=NULL,lease_until=NULL,updated_at=? WHERE id=?",
                         ("CANCELLED" if job["cancel_requested"] else result.status, scan_id, utcnow(), job_id))
    result.scan_id = scan_id
    result.graph_provenance = graph_snapshot
    result.remediation_provenance = remediation_snapshot
    result.stored_risk_score = risk
    logger.info("Scan %d saved: %d assets, %d findings, risk %d", scan_id,
                len(result.assets), len(result.findings), risk)
    return scan_id


def _scan_notes(notes: Any) -> list[str]:
    if not notes:
        return []
    if isinstance(notes, str):
        try:
            parsed = json.loads(notes)
        except (ValueError, TypeError):
            return [notes]
    else:
        parsed = notes
    return [str(note) for note in parsed] if isinstance(parsed, list) else [str(parsed)]


def get_scan(scan_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    """Load one scan with its assets and findings."""
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        scan = dict(row)
        scan['graph_provenance'] = json.loads(scan['graph_provenance']) if scan.get('graph_provenance') else None
        scan['remediation_provenance'] = json.loads(scan['remediation_provenance']) if scan.get('remediation_provenance') else None
        for key in ("scan_policy", "completeness", "scoring_provenance"):
            scan[key] = json.loads(scan.get(key) or "{}")
        scan["observations"] = [dict(json.loads(r["payload"]), **{
            key: r[key] for key in ("observation_id", "scan_id", "source", "target", "observed_at", "status")
        }) for r in conn.execute(
            "SELECT * FROM observations WHERE scan_id=? ORDER BY rowid", (scan_id,))]
        scan["errors"] = _scan_notes(scan.get("notes"))
        observation = conn.execute("SELECT payload FROM scan_observations WHERE scan_id = ?", (scan_id,)).fetchone()
        scan["observations_available"] = observation is not None
        if observation:
            scan.update(json.loads(observation["payload"]))
        scan["assets"] = [dict(r) for r in conn.execute(
            "SELECT * FROM assets WHERE scan_id = ? ORDER BY hostname", (scan_id,))]
        scan['services'] = [dict(json.loads(r['payload']), asset_id=r['asset_id'],
            footprint_observation_id=r['footprint_observation_id'], assessment_asset_uid=r['assessment_asset_uid'])
            for r in conn.execute('SELECT * FROM exposure_services WHERE scan_id=? ORDER BY hostname,ip,port', (scan_id,))]
        scan['cves'] = [json.loads(r['payload']) for r in conn.execute(
            'SELECT payload FROM vulnerability_intelligence WHERE scan_id=? ORDER BY rowid', (scan_id,))]
        intelligence = conn.execute('SELECT * FROM intelligence_assessments WHERE scan_id=?', (scan_id,)).fetchone()
        scan['intelligence_available'] = intelligence is not None
        scan['intelligence_completeness'] = intelligence['completeness'] if intelligence else 'UNKNOWN'
        scan['intelligence_queries'] = json.loads(intelligence['queries']) if intelligence else []
        scan["findings"] = [dict(r) for r in conn.execute(
            """SELECT * FROM findings WHERE scan_id = ?
               ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                        WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                        cvss_score DESC""", (scan_id,))]
        scan["technologies"] = [dict(r) for r in conn.execute(
            "SELECT * FROM technologies WHERE scan_id = ?", (scan_id,))]
    return scan


def _safe_cvss_score(value: Any) -> float | None:
    """Discard invalid historic scores before they enter validated models."""
    if isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if math.isfinite(score) and 0 <= score <= 10 else None


def dict_to_result(scan_data: dict[str, Any]) -> ScanResult:
    """Single owner for dict rows -> ScanResult (graph fidelity).

    Owns JSON decoding, finding identity, CVE rebuilding, metadata and retained
    observations. Missing legacy policy and coverage stay unknown. Callers in
    web/cli must delegate here instead of rebuilding.
    """
    assets = []
    for a in scan_data.get("assets", []):
        ip_addresses = a.get("ip_addresses")
        if isinstance(ip_addresses, str):
            try:
                ip_addresses = json.loads(ip_addresses)
            except Exception:
                ip_addresses = [ip_addresses] if ip_addresses else []
        assets.append(Asset(
            hostname=a["hostname"],
            ip_addresses=ip_addresses or [],
            source=a.get("source") or "unknown",
            **json.loads(a.get('discovery_payload') or '{}'),
            is_live=bool(a.get("is_live", 0)),
            http_status=a.get("http_status"),
            title=a.get("title"),
            server=a.get("server"),
            first_seen=a.get("first_seen") or undefined_first_seen(),
        ))

    findings = []
    for f in scan_data.get("findings", []):
        evidence = f.get("evidence")
        if isinstance(evidence, str):
            try:
                evidence = json.loads(evidence)
            except Exception:
                evidence = {"raw": evidence}
        findings.append(Finding(
            category=f["category"],
            title=f["title"],
            severity=f["severity"],
            description=f.get("description") or "",
            hostname=f.get("hostname"),
            port=f.get("port"),
            evidence=evidence or {},
            cve_id=f.get("cve_id"),
            cvss_score=_safe_cvss_score(f.get("cvss_score")),
            is_kev=bool(f.get("is_kev", 0)),
            mitre_technique=f.get("mitre_technique"),
            remediation=f.get("remediation"),
            detected_at=f.get("detected_at") or undefined_first_seen(),
            finding_id=f.get("finding_id") or "",
            confidence=f.get("confidence", 50),
            evidence_source=f.get("evidence_source") or "scanner",
            fact_kind=f.get("fact_kind") or "fact",
        ))

    from reconai.core.models import CVEMatch as _CVEMatch
    from reconai.core.models import Technology as _Technology

    technologies = []
    for t in scan_data.get("technologies", []):
        try:
            technologies.append(_Technology(
                hostname=t.get("hostname"),
                name=t["name"],
                version=t.get("version"),
                confidence=t.get("confidence", 50),
                evidence=t.get("evidence"),
                cpe=t.get("cpe"),
                ip=t.get('ip'), port=t.get('port'), protocol=t.get('protocol') or 'tcp',
                source=t.get('source') or 'legacy-technology',
                observed_at=t.get('observed_at') or scan_data.get('started_at') or undefined_first_seen(),
            ))
        except Exception:
            continue

    cves = []
    for f in findings:
        if f.category == "cve" and f.cve_id:
            try:
                ev = f.evidence or {}
                cves.append(_CVEMatch(
                    cve_id=f.cve_id, hostname=f.hostname,
                    cvss_score=_safe_cvss_score(f.cvss_score),
                    cvss_vector=ev.get("vector"),
                    severity=f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                    is_kev=bool(f.is_kev),
                    description=ev.get("description") or f.description,
                    published=ev.get("published"),
                    matched_cpe=ev.get("cpe"),
                ))
            except Exception:
                continue

    timings = scan_data.get("timings", {})
    if isinstance(timings, str):
        try:
            timings = json.loads(timings)
        except Exception:
            timings = {}
    health = scan_data.get("health", {})
    if isinstance(health, str):
        try:
            health = json.loads(health)
        except Exception:
            health = {}

    result = ScanResult(
        domain=scan_data["domain"],
        scan_id=scan_data.get("id"),
        **({"assessment_uid": scan_data["assessment_uid"]} if scan_data.get("assessment_uid") else {}),
        execution_id=scan_data.get("execution_id"),
        scan_policy=scan_data.get("scan_policy") or {},
        completeness=scan_data.get("completeness") or {},
        scoring_provenance=scan_data.get("scoring_provenance") or {},
        graph_provenance=scan_data.get('graph_provenance'),
        remediation_provenance=scan_data.get('remediation_provenance'),
        stored_risk_score=scan_data.get('risk_score'),
        observations=scan_data.get("observations") or [],
        started_at=scan_data.get("started_at") or undefined_first_seen(),
        finished_at=scan_data.get("finished_at"),
        duration_seconds=scan_data.get("duration_seconds"),
        assets=assets,
        footprint_candidates=scan_data.get('footprint_candidates', []),
        services=[{k: v for k, v in s.items() if k not in {'asset_id', 'footprint_observation_id', 'assessment_asset_uid'}} for s in scan_data.get('services', [])],
        ports=scan_data.get("ports", []),
        tls=scan_data.get("tls", []),
        email_security=scan_data.get("email_security"),
        technologies=technologies,
        findings=findings,
        # A retained empty collection is authoritative. Rebuild only legacy gaps.
        cves=(scan_data.get('cves') or []) if scan_data.get('intelligence_available') else
             scan_data.get('cves') or [c.model_dump() for c in cves],
        intelligence_completeness=scan_data.get('intelligence_completeness', 'UNKNOWN'),
        intelligence_queries=scan_data.get('intelligence_queries', []),
        errors=_scan_notes(scan_data.get("notes")),
        status=scan_data.get("status") or "COMPLETED",
        timings=timings or {},
        health=health or {},
    )
    for finding in result.findings:
        try:
            finding.ensure_id()
        except Exception:
            pass
    return result


def undefined_first_seen() -> str:
    from reconai.core.models import utcnow
    return utcnow()


def load_result(scan_id: int, db_path: Path | None = None) -> ScanResult | None:
    """Load one scan directly as ScanResult, or None if missing."""
    scan_data = get_scan(scan_id, db_path)
    if not scan_data:
        return None
    return dict_to_result(scan_data)


def list_scans(domain: str | None = None, limit: int = 25, db_path: Path | None = None,
               offset: int = 0) -> list[dict[str, Any]]:
    """Scan history, newest first — powers the change-tracking view."""
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    with get_conn(db_path) as conn:
        if domain:
            rows = conn.execute(
                "SELECT * FROM scans WHERE domain = ? ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?",
                (domain, limit, offset),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
    return [dict(r) for r in rows]


def compare_scans(old_id: int, new_id: int, db_path: Path | None = None) -> dict[str, Any]:
    """CROSS-PHASE DEPENDENCY FIX: legacy consumers share Phase 11 resolution rules."""
    from reconai.core.history import compare
    old, new = get_scan(old_id, db_path), get_scan(new_id, db_path)
    if not old or not new:
        return {"error": "one or both scans not found"}
    try:
        report = compare(old, new)
    except ValueError as error:
        return {"error": str(error)}
    def labels(states):
        return sorted("|".join(str(row.get(k) or "") for k in
            ("category", "title", "hostname", "port", "cve_id", "finding_id"))
            for record in report['findings']['records'] if record['state'] in states
            for row in (record['current'] or record['baseline']))
    a, b = {r['hostname'] for r in old.get('assets', [])}, {r['hostname'] for r in new.get('assets', [])}
    report.update(old_scan_id=old_id, new_scan_id=new_id, domain=new['domain'],
        risk_score_delta=report['scores']['deltas']['overall_risk'], risk_comparable=report['scores']['comparable'],
        new_assets=sorted(b-a), removed_assets=sorted(a-b), new_findings=labels({'NEW'}),
        resolved_findings=labels({'RESOLVED'}), unknown_findings=labels({'UNKNOWN','NOT_REASSESSED'}),
        persistent_findings=sum(r['state'] in {'PERSISTENT','CHANGED'} for r in report['findings']['records']),
        asset_count={'old': len(a), 'new': len(b)})
    return report


def get_cve_cache(cpe: str, db_path: Path | None = None) -> list[dict] | None:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT payload,fetched_at FROM cve_cache WHERE cpe = ?", (cpe,)).fetchone()
    from reconai.core.intelligence_cache import fresh
    return json.loads(row['payload']) if row and fresh(dict(row), scan_config(CONFIG).nvd_cache_ttl) else None


def put_cve_cache(cpe: str, records: list[dict], db_path: Path | None = None) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """INSERT INTO cve_cache (cpe, payload, fetched_at) VALUES (?,?,?)
               ON CONFLICT(cpe) DO UPDATE SET payload=excluded.payload, fetched_at=excluded.fetched_at""",
            (cpe, json.dumps(records), datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )


def save_ai_outcome(scan_id: int, outcome: dict, db_path: Path | None = None, *,
                    run_id: str | None = None, claim_token: str | None = None) -> dict:
    """Append an AI attachment without modifying saved assessment completeness."""
    import uuid
    from reconai.core.models import utcnow
    timestamp = utcnow()
    with get_conn(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        scan = conn.execute("SELECT domain,assessment_uid FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not scan:
            raise ValueError(f"no scan row {scan_id}: cannot save AI outcome")
        outcome = dict(outcome)
        if run_id is not None:
            run = conn.execute('SELECT * FROM ai_investigation_runs WHERE run_id=? AND scan_id=?',
                               (run_id, scan_id)).fetchone()
            if run is None:
                raise ValueError('Unknown AI run for this scan')
            if run['attachment_id']:
                saved = conn.execute('SELECT payload FROM ai_analysis_versions WHERE attachment_id=? AND scan_id=?',
                                     (run['attachment_id'], scan_id)).fetchone()
                if saved is None:
                    raise ValueError('AI run attachment is missing')
                return json.loads(saved[0])
            if (run['status'] != 'READY' or not claim_token or run['claim_token'] != claim_token
                    or json.loads(run['outcome_json'] or 'null') != outcome):
                raise ValueError('AI run commit refused: stale ownership or changed result')
            outcome['workflow_run_id'] = run_id
        task_id = outcome.get('task_id')
        if task_id:
            import time
            task = conn.execute('SELECT * FROM ai_analysis_tasks WHERE task_id=? AND scan_id=?', (task_id, scan_id)).fetchone()
            if not task or task['state'] != 'RUNNING' or task['expires_at'] <= time.time():
                raise ValueError('AI attachment commit refused: inactive task')
        revision = conn.execute('SELECT COALESCE(MAX(revision),0)+1 FROM ai_analysis_versions WHERE scan_id=?', (scan_id,)).fetchone()[0]
        outcome.update(attachment_id=uuid.uuid4().hex, revision=revision)
        conn.execute('INSERT INTO ai_analysis_versions VALUES (?,?,?,?,?,?,?,?)',
                     (outcome['attachment_id'], scan_id, revision, json.dumps(outcome), timestamp,
                      outcome.get('source'), outcome.get('provider'), outcome.get('model')))
        conn.execute(
            """INSERT INTO analysis_outcomes (scan_id, source, provider, model, payload, created_at)
               VALUES (?,?,?,?,?,?) ON CONFLICT(scan_id) DO UPDATE SET source=excluded.source,
               provider=excluded.provider, model=excluded.model, payload=excluded.payload,created_at=excluded.created_at""",
            (scan_id, outcome.get("source"), outcome.get("provider"), outcome.get("model"), json.dumps(outcome), timestamp),
        )
        state = "COMPLETED" if outcome.get("source") == "llm" else "FALLBACK"
        record = {key: outcome.get(key) for key in ("source", "provider", "model", "analysis_version")}
        record["analysis_source"] = record.pop("source")
        conn.execute("""INSERT INTO observations VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(observation_id) DO UPDATE SET observed_at=excluded.observed_at,status=excluded.status,payload=excluded.payload""",
            (str(uuid.uuid5(uuid.NAMESPACE_URL, f"{scan['assessment_uid']}:ai")), scan_id, "ai", scan["domain"],
             timestamp, state, json.dumps(record)))
        if run_id is not None:
            conn.execute("UPDATE ai_investigation_runs SET status='COMPLETED',attachment_id=?,updated_at=? WHERE run_id=?",
                         (outcome['attachment_id'], timestamp, run_id))
        if task_id:
            conn.execute('UPDATE ai_analysis_tasks SET state=?,attachment_id=?,updated_at=? WHERE task_id=?',
                         ('COMPLETED' if outcome.get('source') == 'llm' else 'FALLBACK', outcome['attachment_id'], timestamp, task_id))
    return outcome


def get_ai_outcome(scan_id: int, db_path: Path | None = None, *, revision: int | None = None) -> dict | None:
    """Load a persisted AI outcome, or None if never generated."""
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM analysis_outcomes WHERE scan_id = ?", (scan_id,)
        ).fetchone() if revision is None else conn.execute('SELECT * FROM ai_analysis_versions WHERE scan_id=? AND revision=?', (scan_id, revision)).fetchone()
        version = conn.execute('SELECT attachment_id,revision FROM ai_analysis_versions WHERE scan_id=? ORDER BY revision DESC LIMIT 1', (scan_id,)).fetchone() if revision is None else row
    if row is None:
        return None
    try:
        payload = json.loads(row["payload"])
    except (ValueError, TypeError) as exc:
        raise ValueError("Stored AI outcome is corrupt") from exc
    payload["status"] = "ready"
    payload["scan_id"] = scan_id
    payload.setdefault('saved_at', row['created_at'])
    for key in ('source', 'provider', 'model'):
        payload.setdefault(key, row[key])
    if version:
        for key in ('attachment_id', 'revision'):
            payload.setdefault(key, version[key])
    return payload
