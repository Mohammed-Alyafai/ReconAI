from flask import Flask, render_template, jsonify, request, make_response, g, has_request_context
import sys
import threading
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit


# Add project root to sys.path to import reconai
root_path = Path(__file__).resolve().parent.parent
# Prioritize this checkout over any older globally installed `reconai` package.
sys.path.insert(0, str(root_path))

from reconai.ai import graph as attack_graph_logic  # noqa: E402
from reconai.core import database  # noqa: E402
from reconai.core.models import ScanResult, Severity  # noqa: E402
from web.telemetry import install_http_diagnostics  # noqa: E402
from web import access  # noqa: E402
from web.analysis_cache import AnalysisCache  # noqa: E402


# Global state for background scans
active_scans = {} # legacy in-memory tracker (kept for old polls)
MAX_ACTIVE_SCANS = 2
MAX_PENDING_SCAN_JOBS = 100
_worker = None
_worker_lock = threading.Lock()


def start_worker(job_manager=None):
    """Explicit lifecycle entry point; import creates no scan thread."""
    from reconai.core.jobs import manager
    from reconai.core.worker import WorkerService
    global _worker
    selected = job_manager or manager
    with _worker_lock:
        if _worker is not None and _worker.manager is not selected:
            _worker.stop()
            _worker = None
        if _worker is None:
            _worker = WorkerService(selected, concurrency=MAX_ACTIVE_SCANS)
        return _worker.start()


def stop_worker():
    global _worker
    with _worker_lock:
        if _worker:
            _worker.stop()
            _worker = None


def initialize_application(*, with_worker=True):
    """Explicit startup hook for a local server or WSGI integration."""
    from reconai.core.config import CONFIG
    CONFIG.validate()
    database.init_db()
    app.config["EMBEDDED_SCAN_WORKER"] = with_worker
    if with_worker:
        start_worker()
    return app


app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
# This workbench binds to loopback. Reject attacker-controlled Host headers,
# including DNS-rebinding names that happen to resolve to 127.0.0.1.
app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
from reconai.version import __version__  # noqa: E402
app.jinja_env.globals["app_version"] = __version__
install_http_diagnostics(app)


def _internal_error(message):
    """Keep unexpected exception details in server logs, not API responses."""
    app.logger.exception(message)
    return jsonify({"error": message}), 500


@app.errorhandler(500)
def unexpected_server_error(error):
    # Covers routes whose exceptions are handled by Flask itself. Flask logs
    # the original exception before invoking this handler.
    return jsonify({"error": "The server could not complete this request."}), 500


@app.before_request
def reject_cross_origin_mutations():
    """Block browser CSRF against local scan controls and other write routes.

    Non-browser clients may omit these browser metadata headers. If a browser
    supplies Fetch Metadata or Origin, require it to describe this app's origin.
    """
    mutating_method = request.method in {"POST", "PUT", "PATCH", "DELETE"}
    # Also reject cross-origin model polling to limit browser probes of assessment
    # context. Generation itself now requires an authorized, CSRF-protected POST.
    ai_generation_request = request.method == "GET" and request.endpoint == "get_ai_analysis"
    if not mutating_method and not ai_generation_request:
        return None

    fetch_site = request.headers.get("Sec-Fetch-Site", "").strip().lower()
    if fetch_site and fetch_site != "same-origin":
        return jsonify({"error": "Cross-origin mutation requests are not allowed"}), 403

    origin = request.headers.get("Origin")
    if origin:
        try:
            parsed = urlsplit(origin)
        except ValueError:
            return jsonify({"error": "Cross-origin mutation requests are not allowed"}), 403
        if (parsed.scheme != request.scheme
                or parsed.netloc.casefold() != request.host.casefold()
                or parsed.path or parsed.query or parsed.fragment):
            return jsonify({"error": "Cross-origin mutation requests are not allowed"}), 403
    return None


@app.after_request
def set_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


# Register after origin protection so browser mutations are rejected first.
access.install_access_control(app)
from web.team import install as install_team  # noqa: E402
install_team(app)


def _node_role(node) -> tuple[str, str]:
    """Semantic role + emoji icon for a graph node, derived from its findings.

    Lets the visualizer show mail servers, databases and other roles with distinct icons
    instead of identical shapes. Purely presentational - analysis is untouched.
    """
    ports = {f.port for f in (node.findings or []) if getattr(f, "port", None)}
    titles = " ".join(getattr(f, "title", "") for f in (node.findings or [])).lower()
    techs = " ".join(
        str((getattr(f, "evidence", None) or {}).get("technology", ""))
        for f in (node.findings or [])
    ).lower()
    if ports & {25, 465, 587, 993, 995} or "dmarc" in titles or "spf" in titles:
        return ("mail", "\u2709\ufe0f")
    if ports & {3306, 5432, 1433, 1521, 27017, 6379, 9200} or any(
        t in titles for t in ("mysql", "postgres", "mongo", "redis", "elastic", "database")
    ):
        return ("database", "\U0001f5c4\ufe0f")
    if ports & {6443, 10250, 2375, 2379, 3000, 5601, 15672} or "grafana" in techs:
        return ("admin", "\U0001f39b\ufe0f")
    if ports & {80, 443, 8000, 8008, 8080, 8443, 8888, 9000, 9090} or any(
        t in techs for t in ("wordpress", "nginx", "apache", "php")
    ):
        return ("web", "\U0001f30d")
    if ports & {22, 3389, 5900, 21, 23}:
        return ("remote", "\U0001f4bb")
    return ("server", "\U0001f5a5\ufe0f")


def scan_dict_to_result(scan_data: dict) -> ScanResult:
    """Thin adapter - the deep store in core/database owns the conversion."""
    return database.dict_to_result(scan_data)

@app.get("/")
@app.get("/welcome")
def landing():
    # Preserve existing signed-in dashboard URLs, including saved-scan fragments.
    if request.path == "/" and getattr(g, "identity", None):
        return index()
    import secrets
    nonce = secrets.token_urlsafe(24)
    response = make_response(render_template("landing/index.html", landing_nonce=nonce))
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'nonce-" + nonce + "'; "
        "style-src 'self' 'unsafe-inline'; font-src 'self' data:; "
        "media-src https://d8j0ntlcm91z4.cloudfront.net; img-src 'self' data:; "
        "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


@app.route("/workspace")
def index():
    # Never let the browser pin an older dashboard shell after a UI update.
    # Static filenames stay stable, so version them with their modification
    # times and make the HTML entrypoint revalidate on every navigation.
    assets = (
        root_path / "web" / "static" / "css" / "style.css",
        root_path / "web" / "static" / "css" / "investigation.css",
        root_path / "web" / "static" / "css" / "workspace.css",
        root_path / "web" / "static" / "js" / "main.js",
        root_path / "web" / "static" / "js" / "domain-workspace.js",
        root_path / "web" / "static" / "js" / "scan-journey.js",
        root_path / "web" / "static" / "css" / "domain-workspace.css",
        root_path / "web" / "static" / "js" / "preferences.js",
        root_path / "web" / "static" / "js" / "investigation.js",
        root_path / "web" / "static" / "js" / "history.js",
        root_path / "web" / "static" / "js" / "reports.js",
        root_path / "web" / "static" / "js" / "node-icons.js",
        root_path / "web" / "static" / "vendor" / "graphs.js",
    )
    asset_version = "-".join(str(path.stat().st_mtime_ns) for path in assets if path.exists())
    from dataclasses import asdict
    from reconai.core.policy import ScanPolicy
    scan_profiles = {name: asdict(ScanPolicy.from_mode(name)) for name in ("host", "safe", "normal", "full")}
    from reconai.scanners.nmap_check import executable
    from reconai.scanners import subfinder_check
    from reconai.scanners.sslyze_trust import tool_python
    response = make_response(render_template("index.html", asset_version=asset_version,
                                             scan_profiles=scan_profiles, nmap_available=bool(executable()),
                                             subfinder_available=bool(subfinder_check.executable()),
                                             sslyze_present=tool_python().is_file()))
    response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


@app.route("/dashboard")
def dashboard():
    """Redesigned single-stylesheet dashboard; reads the same JSON API as /workspace."""
    folder = root_path / "web" / "static"
    assets = [folder / "css" / "dashboard.css", *sorted((folder / "js" / "dashboard").glob("*.js"))]
    asset_version = "-".join(str(path.stat().st_mtime_ns) for path in assets if path.exists())
    from reconai.scanners.nmap_check import executable
    from reconai.scanners import subfinder_check
    response = make_response(render_template(
        "dashboard.html", asset_version=asset_version,
        nmap_available=bool(executable()), subfinder_available=bool(subfinder_check.executable())))
    response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


@app.route("/health/live")
def health_live():
    """Process liveness probe; deliberately independent of external services."""
    return jsonify({"status": "ok"})


@app.route("/health/ready")
def health_ready():
    """Readiness probe for the local persistence dependency."""
    try:
        with database.get_conn() as conn:
            # Opening an empty SQLite file is not evidence of an initialized app.
            conn.execute("SELECT id FROM scans LIMIT 1").fetchone()
            conn.execute("SELECT id FROM jobs LIMIT 1").fetchone()
            conn.execute("SELECT scan_id FROM scan_observations LIMIT 1").fetchone()
            conn.execute("SELECT id FROM users LIMIT 1").fetchone()
            conn.execute("SELECT token_hash FROM user_sessions LIMIT 1").fetchone()
            conn.execute("SELECT id FROM approved_scopes LIMIT 1").fetchone()
            conn.execute("SELECT id FROM audit_events LIMIT 1").fetchone()
            conn.execute("SELECT observation_id FROM observations LIMIT 1").fetchone()
            from reconai.core.migrations import MIGRATIONS
            if conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] != MIGRATIONS[-1][0]:
                raise RuntimeError("Database migrations are required")
        return jsonify({"status": "ready", "checks": {"database": "ok"}})
    except Exception:
        app.logger.exception("Readiness check failed: database unavailable")
        return jsonify({"status": "not_ready", "checks": {"database": "unavailable"}}), 503

@app.get('/footprint')
def footprint_page():
    from reconai.core import footprint
    with database.get_conn() as conn:
        targets = [dict(r) for r in conn.execute('SELECT * FROM footprint_targets ORDER BY root')]
        target_id = request.args.get('target') or (targets[0]['target_id'] if targets else None)
        inventory = footprint.query(conn, target_id) if target_id else None
    return render_template('footprint.html', targets=targets, inventory=inventory)


@app.get('/api/footprint/targets')
def footprint_targets():
    with database.get_conn() as conn:
        return jsonify([dict(r) for r in conn.execute('SELECT t.*,o.name AS organization_name FROM footprint_targets t JOIN footprint_organizations o USING(organization_id) ORDER BY root')])


@app.get('/api/footprint/<target_id>')
def get_footprint(target_id):
    from reconai.core import footprint
    with database.get_conn() as conn:
        inventory = footprint.query(conn, target_id)
    return jsonify(inventory) if inventory else (jsonify(error='Target not found'), 404)


@app.post('/api/footprint/<target_id>/assets/<asset_id>/review')
def review_footprint_asset(target_id, asset_id):
    from reconai.core import footprint
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Provide a JSON object.'), 400
    try:
        with database.get_conn() as conn:
            result = footprint.review(conn, target_id, asset_id, data.get('action'), g.identity['id'], data.get('reason'))
        return jsonify(result)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except LookupError as exc:
        return jsonify(error=str(exc)), 404


@app.get('/api/scan/<int:scan_id>/exposure')
def get_exposure(scan_id):
    scan = database.get_scan(scan_id)
    if not scan:
        return jsonify(error='Assessment not found'), 404
    return jsonify(version=1, assessment_uid=scan['assessment_uid'], services=scan['services'],
                   email_security=scan.get('email_security'), completeness=scan.get('completeness', {}))


@app.route("/api/scans")
def list_scans():
    try:
        limit = max(1, min(int(request.args.get("limit", 25)), 200))
        offset = max(0, int(request.args.get("offset", 0)))
        scans = database.list_scans(limit=limit, offset=offset)
        for scan in scans:
            # The authorization reference is kept in SQLite for audit history,
            # but the dashboard does not need to expose it in its scan API.
            scan.pop("authorization", None)
        return jsonify(scans)
    except ValueError:
        return jsonify({"error": "limit and offset must be whole numbers"}), 400
    except Exception:
        return _internal_error("Unable to list scans.")

@app.route("/api/scan/<int:scan_id>")
def get_scan(scan_id):
    try:
        scan = database.get_scan(scan_id)
        if not scan:
            return jsonify({"error": "Scan not found"}), 404
        scan.pop("authorization", None)
        # Historical records may predate the evidence classification fix.
        for finding in scan.get("findings", []):
            if finding.get("category") == "cve":
                finding["fact_kind"] = "inference"
        return jsonify(scan)
    except Exception:
        return _internal_error("Unable to retrieve scan.")


@app.route('/api/scan/<int:scan_id>/vulnerabilities')
def get_vulnerabilities(scan_id):
    try:
        scan = database.get_scan(scan_id)
        if not scan:
            return jsonify({'error': 'Scan not found'}), 404
        return jsonify(version=1, assessment_uid=scan['assessment_uid'],
                       records=scan['cves'], queries=scan['intelligence_queries'],
                       completeness=scan['intelligence_completeness'])
    except Exception:
        return _internal_error('Unable to retrieve vulnerability intelligence.')


@app.route("/api/scan/<int:new_id>/compare/<int:old_id>")
def compare_scan_runs(new_id, old_id):
    try:
        newer = database.get_scan(new_id)
        older = database.get_scan(old_id)
        if not newer or not older:
            return jsonify({"error": "One or both scans were not found"}), 404
        from reconai.core.history import target
        if target(newer.get("domain")) != target(older.get("domain")):
            return jsonify({"error": "Only scans of the same target can be compared"}), 400
        return jsonify(database.compare_scans(old_id, new_id))
    except Exception:
        return _internal_error("Unable to compare scans.")


@app.route('/api/scan/<int:scan_id>/history')
def assessment_history(scan_id):
    from reconai.core import history_store
    try:
        return jsonify(history_store.timeline(scan_id, limit=int(request.args.get('limit', 50)),
                                              offset=int(request.args.get('offset', 0))))
    except LookupError as error:
        return jsonify(error=str(error)), 404
    except ValueError as error:
        return jsonify(error=str(error)), 400
    except Exception:
        return _internal_error('Unable to retrieve assessment history.')


@app.route('/api/scan/<int:scan_id>/report-options')
def report_options(scan_id):
    from reconai.reports.snapshot import available_options
    try:
        return jsonify(available_options(scan_id))
    except LookupError as error:
        return jsonify(error=str(error)), 404
    except Exception:
        return _internal_error('Unable to retrieve saved report options.')


@app.route('/api/scan/<int:scan_id>/report')
def download_report(scan_id):
    from io import BytesIO
    from flask import send_file
    from reconai.reports.snapshot import Options, capture, filename
    from reconai.reports.pdf import render
    try:
        def flag(name):
            value=request.args.get(name,'0')
            if value not in {'0','1'}:
                raise ValueError(f'{name} must be 0 or 1')
            return value=='1'
        options=Options(report_type=request.args.get('type','executive'),
            classification=request.args.get('classification','CONFIDENTIAL'),
            include_ai=flag('include_ai'),ai_revision=int(request.args['ai_revision']) if 'ai_revision' in request.args else None,
            include_history=flag('include_history'),baseline_id=int(request.args['baseline']) if 'baseline' in request.args else None)
        bundle=capture(scan_id,options)
        response=send_file(BytesIO(render(bundle)),mimetype='application/pdf',as_attachment=True,download_name=filename(bundle),max_age=0)
        response.headers['Cache-Control']='private, no-store'
        response.headers['X-ReconAI-Report-Version']=bundle['version']
        response.headers['X-ReconAI-Assessment-ID']=str(scan_id)
        return response
    except LookupError as error:
        return jsonify(error=str(error)),404
    except ValueError as error:
        return jsonify(error=str(error)),400
    except Exception:
        return _internal_error('Unable to generate the saved assessment report.')


@app.route('/api/scan/<int:scan_id>/history/compare/<int:baseline_id>')
def historical_comparison(scan_id, baseline_id):
    from reconai.core import history_store
    try:
        return jsonify(history_store.compare(baseline_id, scan_id))
    except LookupError as error:
        return jsonify(error=str(error)), 404
    except ValueError as error:
        return jsonify(error=str(error)), 400
    except Exception:
        return _internal_error('Unable to compare historical assessments.')

@lru_cache(maxsize=128)
def build_cached_graph(scan_id):
    scan_data = database.get_scan(scan_id)
    if not scan_data:
        return None
    result = scan_dict_to_result(scan_data)
    return attack_graph_logic.build_graph(result)

@app.route("/api/scan/<int:scan_id>/graph")
def get_graph(scan_id):
    try:
        ag = build_cached_graph(scan_id)
        if not ag:
            return jsonify({"error": "Scan not found"}), 404

        # Serialize AttackGraph to 3d-force-graph format (nodes and links)
        nodes = []
        # Ensure 'internet' node exists as the root
        nodes.append({
            "id": "internet",
            "name": "Internet",
            "val": 10,
            "group": "root",
            "type": "External Asset",
            "role": "internet",
            "icon": "\U0001f30d",
            "severity": "info"
        })

        for hostname, node in ag.nodes.items():
            # Determine node type based on severity and role
            node_type = "Host"
            if node.max_severity == Severity.CRITICAL:
                node_type = "Critical Asset"

            top = max(node.findings, key=lambda f: (f.severity.rank, f.cvss_score or 0.0),
                      default=None)
            role, icon = _node_role(node)
            nodes.append({
                "id": hostname,
                "name": hostname,
                "val": 5 if node.is_entry_point else 2,
                "group": "host",
                "type": node_type,
                "role": role,
                "icon": icon,
                "severity": node.max_severity.value,
                "findings_count": len(node.findings),
                "ip_addresses": node.ip_addresses,
                "finding_id": top.finding_id if top else "",
                "confidence": top.confidence if top else 50,
                "confidence_level": top.confidence_level if top else "medium",
                "evidence": top.evidence if top else {},
                "remediation": top.remediation if top else "",
                "is_entry_point": node.is_entry_point,
            })

        links = []
        for edge in ag.edges:
            links.append({
                "source": edge.source,
                "target": edge.target,
                "label": edge.pivot.value,
                "reason": edge.reason,
                "severity": edge.severity.value if edge.evidence else "medium",
                "technique": edge.technique,
                "structural": edge.structural,
                "fact_kind": edge.fact_kind,
                "verification_required": edge.verification_required,
            })

        # Enumerate critical attack paths for animation
        paths = attack_graph_logic.enumerate_paths(ag)
        serialized_paths = [dict(p.as_dict(), ordered_steps=p.as_dict()['steps'],
                                steps=p.as_dict()['legacy_steps']) for p in paths]

        return jsonify({
            # CROSS-PHASE DEPENDENCY FIX: preserve host projection for existing
            # canvases while exposing the authoritative stored typed contract.
            **{key: value for key, value in ag.snapshot.items() if key not in {'candidates', 'paths'}},
            "nodes": nodes,
            "links": links,
            "paths": serialized_paths,
            "assessment_basis": "Modeled hypotheses; authentication and exploitation are unverified."
        })
    except Exception:
        return _internal_error("Unable to build attack graph.")


@app.route("/api/scan/start", methods=["POST"])
def start_scan():
    from reconai.core.config import authorisation_error
    from reconai.core.jobs import manager as job_manager
    from reconai.core.policy import ScanPolicy

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    requested = data.get("domains")
    if requested is None:
        requested = [data.get("domain") or ""]
    if not isinstance(requested, list) or any(not isinstance(value, str) for value in requested):
        return jsonify({"error": "domains must be a list of target domain strings"}), 400
    domains = list(dict.fromkeys(value.strip().lower() for value in requested if value.strip()))
    auth_ref = data.get("authorization_ref", "")
    mode = data.get("mode", "safe")

    if not isinstance(auth_ref, str) or len(auth_ref) > 4096:
        return jsonify({"error": "authorization_ref must be text of at most 4096 characters"}), 400
    if not isinstance(mode, str):
        return jsonify({"error": "mode must be safe, normal, or full"}), 400

    if not domains:
        return jsonify({"error": "Enter at least one target domain"}), 400
    if len(domains) > 20:
        return jsonify({"error": "A batch can include at most 20 unique targets"}), 400

    if not auth_ref.strip():
        # Single-operator installation: the signed-in person starting the scan
        # is the authority, so no permission prompt is shown. The saved record
        # still names every target and the operator (audit trail), and the
        # checks below still block private, loopback and metadata targets.
        from reconai.core.config import normalize_target
        operator_targets = [normalize_target(domain) or domain for domain in domains]
        operator = (g.identity or {}).get("display_name") or "local operator"
        auth_ref = f"Operator-initiated scan by {operator}: " + ", ".join(operator_targets)

    # Validate every target before creating any job, so a rejected batch is atomic.
    for domain in domains:
        problem = authorisation_error(domain, authorization_ref=auth_ref or None)
        if problem:
            return jsonify({"error": f"{domain}: {problem}"}), 403
    from reconai.core.config import normalize_target
    domains = list(dict.fromkeys(normalize_target(domain) or domain for domain in domains))

    scope_error = access.validate_scan_targets(domains)
    if scope_error:
        return scope_error

    try:
        policy = ScanPolicy.from_mode(mode, data.get("limit_hosts"))
    except (TypeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    database.init_db()
    actor_id = g.identity["id"]
    import hashlib
    key = request.headers.get("Idempotency-Key")
    if key is not None and (not key.strip() or len(key) > 200):
        return jsonify({"error": "Idempotency-Key must contain 1-200 characters"}), 400
    from reconai.core import governance
    scopes = governance.scope_snapshot() if actor_id is not None else []
    payload = {"policy": policy.snapshot(scopes=scopes), "authorization": auth_ref, "actor_id": actor_id}
    try:
        job_ids = job_manager.create_jobs_if_capacity(domains, MAX_PENDING_SCAN_JOBS,
            payload=payload,
            submission_key=hashlib.sha256(f"{actor_id}:{key}".encode()).hexdigest() if key else None,
            **({"actor_id": actor_id, "request_id": access.request_id()} if actor_id is not None else {}))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 409
    if job_ids is None:
        active_count = job_manager.count_active_jobs()
        return jsonify({"error": f"The scan queue is full ({active_count}/{MAX_PENDING_SCAN_JOBS}). Wait for jobs to finish or cancel queued scans."}), 429
    jobs = [_queue_scan_job(job_id, domain, auth_ref, policy, job_manager)
            for job_id, domain in zip(job_ids, domains)]
    if len(jobs) == 1:
        return jsonify({"job_id": jobs[0]["job_id"], "status": "QUEUED", "mode": policy.mode})
    return jsonify({"jobs": jobs, "status": "QUEUED", "mode": policy.mode,
                    "max_active_scans": MAX_ACTIVE_SCANS})


def _queue_scan_job(job_id, domain, auth_ref, policy, job_manager):
    """Persist execution settings, then wake the local durable worker."""
    identity = getattr(g, "identity", None) if has_request_context() else None
    existing = job_manager.get_job(job_id)
    import json
    payload = json.loads(existing["request_payload"])
    if not payload:
        payload = {"policy": policy.snapshot(target=domain), "authorization": auth_ref,
                   "actor_id": identity["id"] if identity else None}
        job_manager.configure(job_id, payload)
    if app.config.get("EMBEDDED_SCAN_WORKER", True):
        start_worker(job_manager)
    return {"job_id": job_id, "domain": domain, "status": existing["status"]}


def public_job(job):
    return {key: value for key, value in job.items()
            if key not in {"request_payload", "claim_token", "submission_key", "submission_hash"}}


@app.route("/api/jobs")
def list_jobs():
    from reconai.core.jobs import manager as job_manager
    try:
        return jsonify([public_job(job) for job in job_manager.list_jobs(request.args.get("limit", 50))])
    except (TypeError, ValueError):
        return jsonify({"error": "limit must be a number"}), 400
    except Exception:
        return _internal_error("Unable to list jobs.")


@app.route("/api/jobs/<int:job_id>")
def get_job(job_id):
    from reconai.core.jobs import manager as job_manager
    try:
        job = job_manager.get_job(job_id)
    except Exception:
        return _internal_error("Unable to retrieve job.")
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(public_job(job))


@app.route("/api/jobs/<int:job_id>/cancel", methods=["POST"])
@app.route("/jobs/<int:job_id>/cancel", methods=["POST"])
def cancel_job(job_id):
    from reconai.core.jobs import manager as job_manager
    job = job_manager.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    if job.get("status") in ("COMPLETED", "PARTIAL", "FAILED", "CANCELLED"):
        return jsonify({"error": f"Job already {job.get('status')}"}), 409
    status = job_manager.request_cancel(job_id)
    if status != "CANCEL_REQUESTED":
        if status is None:
            return jsonify({"error": "Job not found"}), 404
        return jsonify({"error": f"Job already {status}"}), 409
    return jsonify({"job_id": job_id, "status": "cancellation requested"})


@app.route("/api/scan/progress/<scan_id>")
def get_progress(scan_id):
    # Legacy in-memory tracker kept for old frontend polls.
    scan = active_scans.get(scan_id)
    if scan:
        return jsonify(scan)
    # New path: numeric IDs are persistent jobs.
    try:
        job_id = int(scan_id)
    except (TypeError, ValueError):
        return jsonify({"error": "Scan not found"}), 404
    from reconai.core.jobs import manager as job_manager
    job = job_manager.get_job(job_id)
    if not job:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(public_job(job))


@app.route("/api/scan/<int:scan_id>/summary")
def get_summary(scan_id):
    """Analyst-first answers (section 11): danger, path, asset, fix-first, evidence."""
    try:
        from reconai.ai import counterfactual as cf_mod

        scan_data = database.get_scan(scan_id)
        if not scan_data:
            return jsonify({"error": "Scan not found"}), 404
        result = scan_dict_to_result(scan_data)
        analysis = attack_graph_logic.analyse(result)
        paths = analysis["paths"]
        ranked = cf_mod.rank_remediation(result)
        chokes = cf_mod.choke_points(result)
        risk = scan_data.get("risk_score", 0)
        provenance = result.scoring_provenance
        breakdown = provenance.get("breakdown") or {
            "version": scan_data.get("risk_version"), "findings": [],
            "unavailable": "Historical score breakdown was not retained",
        }

        top_path = paths[0].as_dict() if paths else None
        # Most exposed asset = most findings, tiebreak by severity.
        asset_rows = {}
        for f in result.findings:
            asset_rows.setdefault(f.hostname or "domain", []).append(f)
        most_exposed = None
        if asset_rows:
            best = max(asset_rows.items(),
                       key=lambda kv: (len(kv[1]),
                                       max((x.severity.rank for x in kv[1]), default=0)))
            most_exposed = {"hostname": best[0], "finding_count": len(best[1]),
                            "top_severity": max(best[1], key=lambda x: x.severity.rank).severity.value}
        top_fix = ranked[0] if ranked else None
        top_finding = None
        if top_fix:
            top_finding = next(
                (f for f in result.findings if f.finding_id == top_fix["finding_id"]), None)
        return jsonify({
            "scan_id": scan_id,
            "domain": result.domain,
            "risk_score": risk,
            "security_score": breakdown.get('security_score'),
            "scoring": breakdown,
            "risk_breakdown": breakdown,
            "most_dangerous_issue": (
                {"finding_id": top_finding.finding_id, "title": top_finding.title,
                 "severity": top_finding.severity.value, "hostname": top_finding.hostname,
                 "confidence": top_finding.confidence,
                 "evidence": top_finding.evidence} if top_finding else None),
            "most_dangerous_path": top_path,
            "most_exposed_asset": most_exposed,
            "fix_first": top_fix,
            "choke_points": chokes,
            "path_count": len(paths),
            "finding_count": len(result.findings),
            "health": result.health,
            "timings": result.timings,
        })
    except Exception:
        return _internal_error("Unable to build scan summary.")


@app.route("/api/scan/<int:scan_id>/remediation")
def get_remediation(scan_id):
    try:
        from reconai.core import remediation

        scan_data = database.get_scan(scan_id)
        if not scan_data:
            return jsonify({"error": "Scan not found"}), 404
        result = scan_dict_to_result(scan_data)
        snapshot = remediation.analysis(result)
        return jsonify({
            **snapshot,
            "scan_id": scan_id,
            # CROSS-PHASE DEPENDENCY FIX: existing dashboard field aliases.
            "ranking": remediation.legacy_ranking(snapshot),
            "choke_points": remediation.choke_points(snapshot),
        })
    except Exception:
        return _internal_error("Unable to build remediation guidance.")


@app.route("/api/scan/<int:scan_id>/explain/<finding_id>")
def explain_finding(scan_id, finding_id):
    """Explainability (section 10): why dangerous, evidence, blast radius, fix impact."""
    try:
        from reconai.ai import counterfactual as cf_mod

        scan_data = database.get_scan(scan_id)
        if not scan_data:
            return jsonify({"error": "Scan not found"}), 404
        result = scan_dict_to_result(scan_data)
        target = next((f for f in result.findings if f.finding_id == finding_id), None)
        if target is None:
            # Fallback for old clients holding titles instead of IDs.
            target = next((f for f in result.findings if f.title == finding_id), None)
        if target is None:
            return jsonify({"error": "Finding not found"}), 404
        analysis = attack_graph_logic.analyse(result)
        dependent = [pi for pi, p in enumerate(analysis["paths"])
                     if any(e.evidence is not None and (
                         (target.finding_id
                          and getattr(e.evidence, "finding_id", "") == target.finding_id)
                         or (e.evidence.title == target.title
                             and (e.evidence.hostname or "") == (target.hostname or "")))
                         for e in p.edges)]
        sim = cf_mod.simulate_removal(result, target.finding_id)
        # CROSS-PHASE DEPENDENCY FIX: explain the saved calculation, never rescore history.
        stored = result.scoring_provenance.get('breakdown') or {}
        bd = next((row for row in stored.get('findings', []) if row.get('finding_id') == target.finding_id),
                  {'unavailable': 'Historical finding score breakdown was not retained'})
        return jsonify({
            "finding_id": target.finding_id,
            "title": target.title,
            "severity": target.severity.value,
            "confidence": target.confidence,
            "confidence_level": target.confidence_level,
            "fact_kind": target.fact_kind,
            "why_dangerous": target.description,
            "evidence": {"source": target.evidence_source, "detail": target.evidence,
                         "mitre": target.mitre_technique, "cve": target.cve_id,
                         "cvss": target.cvss_score, "kev": target.is_kev},
            "attacker_capability": (
                "This finding supports an exposure assessment, not verified attacker access. "
                f"Remediation: {target.remediation}"),
            "dependent_paths": dependent,
            "path_count_affected": len(dependent),
            "prioritization": bd,
            "counterfactual": sim,
            "alternatives_remain": sim.get("alternative_paths_remain", True),
        })
    except Exception:
        return _internal_error("Unable to explain finding.")


# AI analysis cache: scan_id -> {status, result|error}. Generation runs in a
# worker thread (local CPU inference takes ~100s) so requests never block.
_ai_cache: dict = AnalysisCache()
_ai_lock = threading.Lock()
# Bound running + queued AI work. A lock serializes model calls but does not
# bound the number of waiting threads; rejecting excess unique requests keeps
# polling or burst traffic from exhausting the process.
MAX_PENDING_AI_ANALYSES = 8
_ai_slots = threading.BoundedSemaphore(MAX_PENDING_AI_ANALYSES)
# Serializes LLM calls: Ollama on CPU serves one request at a time, so two
# concurrent generations slow EACH OTHER past the timeout and both fall back.
# The second waiter simply waits for the first instead of competing with it.
_ai_gen_lock = threading.Lock()


_ask_cache: dict = {}


def _ask_provider(body):
    """Default provider from AI_PROVIDER (.env), or an explicit choice with the usual cloud confirmation."""
    from reconai.ai.llm import resolve_provider, resolve_selection, Unavailable
    selection = body.get("provider")
    try:
        if selection is None:
            return resolve_provider(), None
        if selection not in ("ollama", "deepseek", "nvidia", "nvidia_mistral"):
            return None, "Select ollama, deepseek, nvidia or nvidia_mistral."
        if selection in ("deepseek", "nvidia", "nvidia_mistral") and body.get("cloud_confirmed") is not True:
            return None, "Confirm sending assessment evidence to the configured cloud provider."
        return resolve_selection(selection), None
    except Unavailable as exc:
        return None, str(exc)


@app.route("/api/scan/<int:scan_id>/ask", methods=["POST"])
def ask_scan(scan_id):
    """Ask ReconAI: one question answered only from this saved scan (checked before it is shown)."""
    from reconai.ai import ask as ask_mod
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(error="Send a JSON object with a question."), 400
    scan_data = database.get_scan(scan_id)
    if not scan_data:
        return jsonify(error="Scan not found"), 404
    provider, error = _ask_provider(body)
    if error:
        return jsonify(error=error), 400
    try:
        return jsonify(ask_mod.ask(scan_data, body.get("question"), provider))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        return _internal_error("Unable to answer the question.")


@app.route("/api/scan/<int:scan_id>/explain-issue", methods=["POST"])
def explain_issue(scan_id):
    """Plain-language explanation of one issue card (cached per scan, issue and provider)."""
    from reconai.ai import ask as ask_mod
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("key"), str):
        return jsonify(error="Send a JSON object with the issue key."), 400
    scan_data = database.get_scan(scan_id)
    if not scan_data:
        return jsonify(error="Scan not found"), 404
    provider, error = _ask_provider(body)
    if error:
        return jsonify(error=error), 400
    cache_key = (scan_id, body["key"], provider.name)
    if cache_key in _ask_cache and not body.get("refresh"):
        return jsonify(_ask_cache[cache_key])
    try:
        # The dashboard's grouping key may name a product slightly differently; the title is a second match.
        answer = ask_mod.explain(scan_data, [body["key"], str(body.get("title") or "")], provider)
    except Exception:
        return _internal_error("Unable to explain the issue.")
    if answer.get("status") == "answered":
        _ask_cache[cache_key] = answer
    return jsonify(answer)


@app.route("/api/ai/status")
def get_ai_status():
    """Report configured provider readiness without exposing credentials."""
    try:
        from reconai.ai.llm import provider_status
        selection = request.args.get("provider")
        if selection is None:
            return jsonify(provider_status())
        from reconai.ai.llm import resolve_selection, Unavailable
        if selection not in {"ollama", "deepseek", "nvidia", "nvidia_mistral"}:
            return jsonify(error="Select ollama, deepseek, nvidia or nvidia_mistral."), 400
        try:
            provider = resolve_selection(selection)
            usable, reason = provider.available()
            return jsonify(provider=provider.name, model=provider.model, usable=usable, reason=reason)
        except Unavailable as exc:
            return jsonify(provider=selection, usable=False, reason=str(exc))
    except Exception:
        app.logger.exception("AI provider status check failed")
        return jsonify({"provider": None, "usable": False,
                        "reason": "AI status check failed. Check application logs for details."})


@app.route("/api/scan/<int:scan_id>/ai-analysis")
def get_ai_analysis(scan_id):
    """Read existing model output without starting work from a GET."""
    from reconai.core import ai_tasks
    from flask import request
    revision = request.args.get('revision')
    if revision is not None:
        try:
            revision = int(revision)
            if revision < 1:
                raise ValueError
        except ValueError:
            return jsonify({'error': 'Revision must be a positive integer'}), 400
        if not database.get_scan(scan_id):
            return jsonify({'error': 'Scan not found'}), 404
        stored = database.get_ai_outcome(scan_id, revision=revision)
        return (jsonify(stored), 200) if stored else (jsonify({'error': 'AI attachment not found'}), 404)
    with _ai_lock:
        entry = _ai_cache.get(scan_id)
        if entry is not None:
            if entry.get('status') == 'pending' and not ai_tasks.active(scan_id):
                _ai_cache.pop(scan_id, None)
            else:
                return jsonify(entry), 202 if entry.get("status") == "pending" else 200
    if not database.get_scan(scan_id):
        return jsonify({"error": "Scan not found"}), 404
    task = ai_tasks.latest(scan_id)
    if task and task['state'] in {'QUEUED', 'RUNNING'}:
        return jsonify({'status': 'pending', 'analysis_status': task['state'], 'task_id': task['task_id'], 'scan_id': scan_id}), 202
    stored = database.get_ai_outcome(scan_id)
    if stored:
        return jsonify(stored)
    if task and task['state'] == 'FAILED':
        return jsonify({'status': 'failed', 'analysis_status': 'FAILED', 'scan_id': scan_id, 'error': task['error']})
    return jsonify({"status": "not_generated", "scan_id": scan_id,
                    "analysis_status": "NOT_REQUESTED",
                    "message": "An analyst can generate the LLM response. Existing deterministic findings remain available."})


@app.route("/api/scan/<int:scan_id>/ai-analysis", methods=["POST"])
def generate_ai_analysis(scan_id):
    """LLM analyst narrative for a scan (cached, non-blocking).

    First call spawns background generation and returns 202 pending;
    poll until ready. Deterministic fallback guarantees an answer even when
    the model is down - `source` says which wrote it. `?refresh=1` forces
    regeneration (e.g. after pulling a faster model).
    """
    from flask import request as _req
    from reconai.core import ai_tasks

    refresh = (_req.args.get("refresh") or "").lower() in ("1", "true", "yes")
    selected_provider = None
    body = _req.get_json(silent=True)
    if body is not None and not isinstance(body, dict):
        return jsonify(error="AI request must be a JSON object"), 400
    selection = (body or {}).get("provider")
    if selection is not None:
        if selection not in ("ollama", "deepseek", "nvidia", "nvidia_mistral"):
            return jsonify(error="Select ollama, deepseek, nvidia or nvidia_mistral."), 400
        if selection in ("deepseek", "nvidia", "nvidia_mistral") and body.get("cloud_confirmed") is not True:
            return jsonify(error="Confirm sending assessment evidence to the configured cloud provider."), 400
        from reconai.ai.llm import resolve_selection, Unavailable
        try:
            selected_provider = resolve_selection(selection)
        except Unavailable as exc:
            return jsonify(error=str(exc)), 400
        refresh = True  # Explicit choice never returns another provider's cached attachment.
    baseline_id = None
    if 'baseline' in _req.args:
        import os
        from reconai.ai.workflow.comparison import positive_id, validate_selection
        if (os.environ.get('AI_WORKFLOW', 'legacy').strip().lower() or 'legacy') != 'langgraph':
            return jsonify({'error': 'An AI comparison requires AI_WORKFLOW=langgraph'}), 400
        if not refresh:
            return jsonify({'error': 'An explicit AI baseline requires refresh=1'}), 400
        try:
            values = _req.args.getlist('baseline')
            if len(values) != 1 or not values[0].isascii() or not values[0].isdecimal():
                raise ValueError('Baseline must be a positive scan ID')
            baseline_id = positive_id(int(values[0]))
            validate_selection(scan_id, baseline_id)
        except LookupError as exc:
            return jsonify({'error': str(exc)}), 404
        except ValueError as exc:
            return jsonify({'error': str(exc)}), 400
        except Exception:
            return _internal_error('Unable to read the selected AI comparison.')
    with _ai_lock:
        entry = _ai_cache.get(scan_id)
        if entry is not None and entry.get("status") == "pending":
            if baseline_id is not None or selection is not None:
                return jsonify({'error': 'An AI task is already active; retry the explicit baseline after it finishes.'}), 409
            return jsonify(entry), 202
        if entry is not None and not refresh:
            return jsonify(entry), 200

        scan_data = database.get_scan(scan_id)
        if not scan_data:
            return jsonify({"error": "Scan not found"}), 404

        if not refresh:
            # Disk first: a previous generation survives server restarts.
            try:
                stored = database.get_ai_outcome(scan_id)
            except Exception:
                return _internal_error("Unable to read saved AI analysis.")
            if stored is not None:
                _ai_cache[scan_id] = stored
                return jsonify(stored), 200

        if not _ai_slots.acquire(blocking=False):
            return jsonify({
                "status": "busy", "scan_id": scan_id,
                "error": "AI analysis queue is full. Try again after a current analysis finishes.",
            }), 429

        try:
            task = ai_tasks.active(scan_id)
            if task:
                _ai_slots.release()
                if baseline_id is not None or selection is not None:
                    return jsonify({'error': 'An AI task is already active; retry the explicit baseline after it finishes.'}), 409
                return jsonify({'status': 'pending', 'analysis_status': task['state'], 'task_id': task['task_id'], 'scan_id': scan_id}), 202
            task = ai_tasks.submit(scan_id, MAX_PENDING_AI_ANALYSES)
            if not task['created']:
                _ai_slots.release()
                if baseline_id is not None or selection is not None:
                    return jsonify({'error': 'An AI task is already active; retry the explicit baseline after it finishes.'}), 409
                return jsonify({'status': 'pending', 'analysis_status': task['state'], 'task_id': task['task_id'], 'scan_id': scan_id}), 202
        except Exception:
            _ai_slots.release()
            return jsonify({'status': 'busy', 'error': 'AI task admission failed or queue is full.'}), 429

        if refresh:
            _ai_cache.pop(scan_id, None)
            # Retain the last committed attachment until its replacement commits.

        _ai_cache[scan_id] = {"status": "pending", "scan_id": scan_id,
                              "analysis_status": "QUEUED", "task_id": task['task_id'],
                              "message": "Waiting for the local model queue"}

    def _run():
        payload = {"status": "failed", "scan_id": scan_id,
                   "error": "AI analysis did not complete."}
        acquired = False
        try:
            # One LLM call at a time: a CPU model may take many minutes, so
            # queued work waits without starting competing generations.
            from reconai.core.config import CONFIG as ai_config
            acquired = _ai_gen_lock.acquire(timeout=max(600, ai_config.ollama_timeout * 2))
            if not acquired:
                payload["error"] = (
                    "Local AI queue wait timed out. Retry after the current analysis finishes."
                )
            else:
                from reconai.ai.analysis import generate_analysis
                ai_tasks.start(task['task_id'])

                with _ai_lock:
                    _ai_cache[scan_id] = {"status": "pending", "scan_id": scan_id,
                                          "analysis_status": "RUNNING", "task_id": task['task_id'],
                                          "message": "Generating with the configured model"}
                result = scan_dict_to_result(database.get_scan(scan_id))
                generation_options = {"provider": selected_provider} if selected_provider is not None else {}
                outcome = (generate_analysis(result, **generation_options) if baseline_id is None else
                           generate_analysis(result, baseline_scan_id=baseline_id, **generation_options))
                generated = {**outcome.as_dict(), 'task_id': task['task_id']}
                payload = {"status": "ready", "scan_id": scan_id, **generated}
                try:
                    saved = database.save_ai_outcome(scan_id, generated)
                    if saved:
                        payload.update(saved)
                except Exception:
                    app.logger.exception("Could not persist AI analysis for scan %s", scan_id)
                    payload["status"] = "failed"
                    payload["error"] = "AI output could not be saved. Check application logs before retrying."
        except Exception:
            app.logger.exception("AI analysis failed for scan %s", scan_id)
            payload = {"status": "failed", "scan_id": scan_id,
                       "error": "AI analysis failed. Check application logs for details."}
        finally:
            if payload.get('status') == 'failed':
                try:
                    ai_tasks.fail(task['task_id'])
                except Exception:
                    app.logger.exception('Could not record AI task failure')
                payload['analysis_status'] = 'FAILED'
            if acquired:
                _ai_gen_lock.release()
            with _ai_lock:
                _ai_cache[scan_id] = payload
            _ai_slots.release()

    try:
        threading.Thread(target=_run, daemon=True).start()
    except RuntimeError:
        ai_tasks.fail(task['task_id'])
        with _ai_lock:
            _ai_cache[scan_id] = {"status": "failed", "scan_id": scan_id,
                                  "error": "Could not start the AI worker."}
        _ai_slots.release()
        app.logger.exception("Could not start AI worker for scan %s", scan_id)
        return jsonify(_ai_cache[scan_id]), 503
    with _ai_lock:
        return jsonify(_ai_cache[scan_id]), 202


if __name__ == "__main__":
    # This is a local analyst workbench. Never expose Flask's debugger or scan
    # controls to the LAN by default; production deployments should use a WSGI
    # server with their own explicit network policy.
    initialize_application()
    try:
        app.run(debug=False, use_reloader=False, host="127.0.0.1", port=5000)
    finally:
        stop_worker()
