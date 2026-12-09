"""Real authentication, role matrix, CSRF, durable approvals and account lifecycle."""

import importlib
import json
import re
import sqlite3
import time

import pytest
from flask import jsonify

from reconai.core import database, governance, jobs
from web import access

web = importlib.import_module("web.app")
pytestmark = pytest.mark.real_identity


@pytest.fixture
def secured(monkeypatch, tmp_path):
    path = tmp_path / "access.sqlite3"
    database.init_db(path)
    original = database.get_conn
    monkeypatch.setattr(database, "get_conn", lambda *_args: original(path))
    monkeypatch.setattr(jobs, "manager", jobs.JobManager(path))
    monkeypatch.setitem(web.app.config, "AUTH_MODE", "password")
    monkeypatch.setattr(web, "_ai_cache", {})
    return web.app


def account(role="admin", username="operator"):
    return governance.create_user(username, "a-long-test-passphrase", role)


def signed_in(app, user_id):
    client = app.test_client()
    with client.session_transaction() as cookie:
        cookie["sid"] = governance.new_session(user_id, 28800)
    csrf = client.get("/api/auth/me").get_json()["csrf_token"]
    return client, {"X-CSRF-Token": csrf}


def form_token(client):
    page = client.get("/login")
    return re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]


@pytest.mark.parametrize('role,status', [('viewer', 403), ('analyst', 200), ('admin', 200)])
def test_footprint_review_roles_csrf_actor_and_no_scope_grant(secured, role, status):
    from reconai.core.models import ScanResult, Asset
    from reconai.core import footprint
    user_id = account(role)
    database.save_scan(ScanResult(domain='example.test', assets=[Asset(hostname='api.example.test')]))
    client, headers = signed_in(secured, user_id)
    target = client.get('/api/footprint/targets').get_json()[0]
    tid = target['target_id']
    inventory = client.get('/api/footprint/' + tid).get_json()
    asset = next(a for a in inventory['assets'] if a['value'] == 'api.example.test')
    endpoint = f'/api/footprint/{tid}/assets/{asset["asset_id"]}/review'
    assert client.post(endpoint, json={'action': 'confirm', 'reason': 'Reviewed'}).status_code == 403
    assert client.post(endpoint, headers=headers, json={'action': 'confirm', 'reason': 'Reviewed'}).status_code == status
    if status == 200:
        with database.get_conn() as conn:
            events = footprint.query(conn, tid)['events']
        assert any(e['event_type'] == 'REVIEW_CONFIRM' and e['actor_id'] == user_id and e['reason'] == 'Reviewed' for e in events)
    assert not governance.target_allowed('api.example.test', governance.scope_snapshot())


def test_footprint_endpoints_require_authentication(secured):
    client = secured.test_client()
    assert client.get('/api/footprint/targets').status_code == 401
    assert client.get('/api/footprint/anything').status_code == 401
    assert client.post('/api/footprint/anything/assets/anything/review', json={}).status_code == 401


@pytest.mark.parametrize('role', ['viewer', 'analyst', 'admin'])
def test_exposure_endpoint_requires_identity_and_allows_read_roles(secured, role):
    from reconai.core.models import ScanResult, Asset, ServiceObservation
    scan_id = database.save_scan(ScanResult(domain='example.test', assets=[Asset(hostname='example.test')],
        services=[ServiceObservation(hostname='example.test', ip='8.8.8.8', port=443, state='open')]))
    endpoint = f'/api/scan/{scan_id}/exposure'
    assert secured.test_client().get(endpoint).status_code == 401
    client, _ = signed_in(secured, account(role))
    response = client.get(endpoint)
    assert response.status_code == 200
    assert response.get_json()['services'][0]['asset_id']


@pytest.mark.parametrize('role', ['viewer', 'analyst', 'admin'])
def test_vulnerability_read_api_requires_identity_and_allows_read_roles(secured, role):
    from reconai.core.models import ScanResult, CVEMatch
    scan_id = database.save_scan(ScanResult(domain='example.test', cves=[CVEMatch(cve_id='CVE-2025-1234')],
                                          intelligence_completeness='UNKNOWN'))
    endpoint = f'/api/scan/{scan_id}/vulnerabilities'
    assert secured.test_client().get(endpoint).status_code == 401
    client, _ = signed_in(secured, account(role))
    response = client.get(endpoint)
    assert response.status_code == 200
    assert response.get_json()['records'][0]['applicability'] == 'UNKNOWN'


@pytest.mark.parametrize('role', ['viewer', 'analyst', 'admin'])
def test_scoring_contract_requires_identity_and_allows_read_roles(secured, role):
    from reconai.core.models import ScanResult
    scan_id = database.save_scan(ScanResult(domain='example.test'))
    endpoint = f'/api/scan/{scan_id}/summary'
    assert secured.test_client().get(endpoint).status_code == 401
    client, _ = signed_in(secured, account(role))
    response = client.get(endpoint)
    assert response.status_code == 200
    score = response.get_json()['scoring']
    assert score['risk_score'] == 0 and score['security_score'] == 100
    assert score['rating'].startswith('Unrated') and score['confidence']['state'] == 'UNKNOWN'


@pytest.mark.parametrize('role', ['viewer', 'analyst', 'admin'])
def test_phase8_remediation_requires_identity_and_allows_read_roles(secured, role):
    from tests.test_attack_graph_phase7 import sample
    scan_id = database.save_scan(sample())
    endpoint = f'/api/scan/{scan_id}/remediation'
    assert secured.test_client().get(endpoint).status_code == 401
    client, _ = signed_in(secured, account(role))
    response = client.get(endpoint)
    assert response.status_code == 200
    assert response.get_json()['remediations'][0]['remediation_id'].startswith('RM-')


def test_first_run_setup_is_local_csrf_protected_and_single_use(secured):
    client = secured.test_client()
    token = form_token(client)
    body = {"username": "owner", "password": "first-admin-passphrase", "csrf_token": token}
    assert client.post("/auth/setup", data={**body, "csrf_token": "wrong"}).status_code == 403
    assert client.post("/auth/setup", data=body, environ_overrides={"REMOTE_ADDR": "192.0.2.1"}).status_code == 403
    response = client.post("/auth/setup", data=body)
    assert response.status_code == 302
    assert client.get("/api/auth/me").get_json()["user"]["role"] == "admin"
    fresh = secured.test_client()
    token = form_token(fresh)
    assert fresh.post("/auth/setup", data={**body, "csrf_token": token}).status_code == 400
    assert "Create your administrator" not in fresh.get("/login").get_data(as_text=True)


def test_login_logout_and_sensitive_data_never_in_journal(secured):
    account()
    client = secured.test_client()
    csrf = form_token(client)
    assert client.post("/auth/login", data={"username": "operator", "password": "wrong", "csrf_token": csrf}).status_code == 401
    response = client.post("/auth/login", data={"username": "operator", "password": "a-long-test-passphrase", "csrf_token": csrf})
    assert response.status_code == 302
    assert "HttpOnly" in response.headers["Set-Cookie"] and "SameSite=Lax" in response.headers["Set-Cookie"]
    me = client.get("/api/auth/me").get_json()
    assert "password_hash" not in json.dumps(me)
    assert client.post("/auth/logout", headers={"X-CSRF-Token": me["csrf_token"]}).status_code == 302
    assert client.get("/api/scans").status_code == 401
    with governance.connection() as conn:
        events = [dict(row) for row in conn.execute("SELECT * FROM audit_events")]
    assert "a-long-test-passphrase" not in json.dumps(events)
    assert {"login.failed", "login.succeeded", "logout"} <= {e["action"] for e in events}


@pytest.mark.parametrize("path,method", [
    ("/workspace", "GET"), ("/api/scans", "GET"), ("/api/scan/start", "POST"),
    ("/api/jobs/1/cancel", "POST"), ("/jobs/1/cancel", "POST"),
    ("/api/scan/1/ai-analysis", "GET"), ("/api/scan/1/ai-analysis", "POST"),
    ("/admin", "GET"), ("/api/admin/audit", "GET"),
])
def test_anonymous_cannot_reach_workspace_operations(secured, path, method):
    response = secured.test_client().open(path, method=method)
    assert response.status_code == (302 if path in {"/workspace", "/admin"} else 401)


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin"])
def test_every_registered_endpoint_has_a_role_classification_and_enforces_it(secured, monkeypatch, role):
    client, headers = signed_in(secured, account(role))
    classified = access.PUBLIC_ENDPOINTS | access.READ_ENDPOINTS | access.WRITE_ENDPOINTS | access.ADMIN_ENDPOINTS | {"logout", "change_password"}
    for rule in secured.url_map.iter_rules():
        assert rule.endpoint in classified, rule.endpoint
        if rule.endpoint in access.PUBLIC_ENDPOINTS:
            continue
        monkeypatch.setitem(secured.view_functions, rule.endpoint, lambda **_kwargs: jsonify({"reached": True}))
        values = {key: "finding" if key == "finding_id" else 1 for key in rule.arguments}
        path = rule.build(values)[1]
        method = "GET" if "GET" in rule.methods else next(m for m in ("POST", "PUT", "PATCH", "DELETE") if m in rule.methods)
        response = client.open(path, method=method, headers=headers)
        allowed = (rule.endpoint not in access.ADMIN_ENDPOINTS or role == "admin") and (rule.endpoint not in access.WRITE_ENDPOINTS or role != "viewer")
        assert response.status_code == (200 if allowed else 403), (role, rule.endpoint, response.get_data(as_text=True))


@pytest.mark.parametrize("bad_token", [None, "incorrect", "非ASCII"])
def test_mutations_require_session_bound_csrf(secured, bad_token):
    client, _headers = signed_in(secured, account())
    headers = {} if bad_token is None else {"X-CSRF-Token": bad_token}
    assert client.post("/api/admin/users", json={"username": "other", "password": "a-long-test-passphrase", "role": "viewer"}, headers=headers).status_code == 403
    with governance.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


def test_csrf_from_another_session_is_rejected(secured):
    user_id = account()
    first, first_headers = signed_in(secured, user_id)
    _second, second_headers = signed_in(secured, user_id)
    assert first_headers != second_headers
    assert first.post("/api/admin/users", headers=second_headers, json={}).status_code == 403


def test_access_changes_revoke_sessions_and_preserve_last_admin(secured):
    admin = account()
    analyst = account("analyst", "analyst")
    client, headers = signed_in(secured, admin)
    other, _ = signed_in(secured, analyst)
    assert client.put(f"/api/admin/users/{admin}", headers=headers, json={"role": "viewer", "active": True}).status_code == 400
    assert client.put(f"/api/admin/users/{analyst}", headers=headers, json={"role": "viewer", "active": True}).status_code == 200
    assert other.get("/api/scans").status_code == 401
    other, other_headers = signed_in(secured, analyst)
    assert other.post("/api/scan/start", headers=other_headers, json={}).status_code == 403


@pytest.mark.parametrize("expired", ["absolute", "idle"])
def test_sessions_expire_in_server_database(secured, expired):
    client, _ = signed_in(secured, account())
    field = "expires_at" if expired == "absolute" else "last_seen"
    with governance.connection() as conn:
        conn.execute(f"UPDATE user_sessions SET {field}=0")
    assert client.get("/api/auth/me").status_code == 401


def test_password_change_revokes_all_sessions(secured):
    user_id = account()
    first, headers = signed_in(secured, user_id)
    second, _ = signed_in(secured, user_id)
    response = first.post("/api/auth/password", headers=headers, json={"current_password": "a-long-test-passphrase", "password": "new-long-test-passphrase"})
    assert response.status_code == 200
    assert first.get("/api/auth/me").status_code == second.get("/api/auth/me").status_code == 401
    assert governance.login_password("operator", "new-long-test-passphrase", "127.0.0.1")[0]


def test_failed_login_throttle_persists_and_returns_generic_error(secured):
    account()
    client = secured.test_client()
    token = form_token(client)
    body = {"username": "operator", "password": "bad", "csrf_token": token}
    for _ in range(10):
        assert client.post("/auth/login", data=body).status_code == 401
    assert client.post("/auth/login", data=body).status_code == 429
    assert governance.login_password("operator", "a-long-test-passphrase", "127.0.0.1") == (None, True)


def test_scopes_match_exact_boundaries_and_expire(secured):
    user_id = account()
    governance.save_scope("example.test", True, "engagement 123", time.time() + 3600, user_id)
    scopes = governance.scope_snapshot()
    assert governance.target_allowed("EXAMPLE.test", scopes)
    assert governance.target_allowed("api.example.test", scopes)
    assert not governance.target_allowed("notexample.test", scopes)
    assert not governance.target_allowed("example.test.attacker.test", scopes)
    assert not governance.target_allowed("example.test", scopes, now=time.time() + 7200)
    governance.revoke_scope(scopes[0]["id"], user_id)
    assert not governance.target_allowed("example.test", governance.scope_snapshot())


@pytest.mark.parametrize("target,subdomains,expiry", [
    ("127.0.0.1", False, 3600), ("169.254.169.254", False, 3600),
    ("*.example.test", True, 3600), ("8.8.8.8", True, 3600),
    ("example.test", False, -10), ("example.test", False, float("nan")),
])
def test_invalid_scope_approvals_rejected(secured, target, subdomains, expiry):
    with pytest.raises(ValueError):
        governance.save_scope(target, subdomains, "permission", time.time() + expiry, account())


def test_batch_scope_validation_is_atomic_and_permission_text_cannot_bypass(secured, monkeypatch):
    user_id = account("analyst")
    client, headers = signed_in(secured, user_id)
    governance.save_scope("example.test", False, "permission", time.time() + 3600, user_id)
    monkeypatch.setattr(web, "_queue_scan_job", lambda *_args: pytest.fail("Rejected batch must not queue"))
    response = client.post("/api/scan/start", headers=headers, json={"domains": ["example.test", "api.example.test"], "authorization_ref": "engagement: example.test"})
    assert response.status_code == 403
    assert "approved scope" in response.get_json()["error"]
    assert jobs.manager.list_jobs() == []


def test_approved_scan_records_actor_and_passes_worker_scope_guard(secured, monkeypatch):
    user_id = account("analyst")
    client, headers = signed_in(secured, user_id)
    governance.save_scope("example.test", False, "permission", time.time() + 3600, user_id)
    captured = []
    monkeypatch.setattr(web, "_queue_scan_job", lambda job_id, domain, *_args: captured.append(domain) or {"job_id": job_id})
    response = client.post("/api/scan/start", headers=headers, json={"domain": "example.test", "authorization_ref": "permission: example.test", "mode": "host"})
    assert response.status_code == 200 and captured == ["example.test"]
    with governance.connection() as conn:
        events = [dict(row) for row in conn.execute("SELECT * FROM audit_events WHERE request_id=?", (response.headers["X-Request-ID"],))]
    assert {e["action"] for e in events} >= {"operation.authorized", "operation.completed"}
    assert all(e["actor_id"] == user_id for e in events)


def test_viewer_ai_get_never_starts_work(secured, monkeypatch):
    client, headers = signed_in(secured, account("viewer"))
    monkeypatch.setattr(database, "get_scan", lambda _id: {"id": 1})
    monkeypatch.setattr(database, "get_ai_outcome", lambda _id: None)
    monkeypatch.setattr(web.threading, "Thread", lambda **_kw: pytest.fail("GET must not start AI"))
    assert client.get("/api/scan/1/ai-analysis").get_json()["status"] == "not_generated"
    assert client.get("/api/scan/1/ai-analysis?refresh=1").status_code == 405
    assert client.post("/api/scan/1/ai-analysis", headers=headers).status_code == 403


def test_audit_is_append_only_and_not_mutable_by_http(secured):
    client, headers = signed_in(secured, account())
    events = client.get("/api/admin/audit").get_json()["events"]
    assert events
    for sql in ("UPDATE audit_events SET action='erased'", "DELETE FROM audit_events"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            with governance.connection() as conn:
                conn.execute(sql)
    assert client.delete("/api/admin/audit", headers=headers).status_code == 405
    assert client.get("/api/admin/audit?before=garbage").status_code == 400


def test_access_storage_failure_fails_closed(secured, monkeypatch):
    monkeypatch.setattr(governance, "current_session", lambda *_: (_ for _ in ()).throw(sqlite3.OperationalError("offline")))
    response = secured.test_client().post("/api/scan/start", json={"domain": "example.test"})
    assert response.status_code == 503
    assert "offline" not in response.get_data(as_text=True)
    assert secured.test_client().get("/health/live").status_code == 200


def test_ui_renders_role_and_local_setup_routes_have_no_oidc_requirement(secured):
    client, _ = signed_in(secured, account("viewer"))
    page = client.get("/").get_data(as_text=True)
    assert 'data-user-role="viewer"' in page
    assert 'disabled title="Analyst access' in page
    assert 'href="/admin"' not in page
    assert client.get("/account").status_code == 200
    assert client.get("/auth/oidc/login").status_code == 404
    assert "script-src 'self'" in client.get("/account").headers["Content-Security-Policy"]


def test_queued_scan_rechecks_revocation_before_engine_starts(secured, monkeypatch):
    import asyncio
    user_id = account("analyst")
    client, headers = signed_in(secured, user_id)
    governance.save_scope("example.test", False, "permission", time.time() + 3600, user_id)
    from reconai.core.worker import WorkerService
    monkeypatch.setattr(web, "start_worker", lambda *_args: None)
    response = client.post("/api/scan/start", headers=headers, json={"domain": "example.test", "authorization_ref": "permission: example.test", "mode": "host"})
    assert response.status_code == 200
    scope = governance.scope_snapshot()[0]
    governance.revoke_scope(scope["id"], user_id)
    service = WorkerService(jobs.manager)
    asyncio.run(service.run_job(jobs.manager.claim(service.owner)))
    job = jobs.manager.get_job(response.get_json()["job_id"])
    assert job["status"] == "FAILED"
    assert job["error"] == "Scan failed. Check application logs for details."


def test_operator_password_recovery_revokes_sessions_and_is_audited(secured, monkeypatch, capsys):
    from web import accounts
    user_id = account()
    client, _ = signed_in(secured, user_id)
    monkeypatch.setattr(accounts.getpass, "getpass", lambda _prompt: "recovered-test-passphrase")
    accounts.main(["reset-password", "operator"])
    assert client.get("/api/auth/me").status_code == 401
    assert governance.login_password("operator", "recovered-test-passphrase", "127.0.0.1")[0]
    assert "recovered-test-passphrase" not in capsys.readouterr().out
    with governance.connection() as conn:
        assert conn.execute("SELECT 1 FROM audit_events WHERE action='operator.password_reset'").fetchone()


@pytest.mark.parametrize("password", ["short", "            "])
def test_local_accounts_reject_unusable_passwords(secured, password):
    with pytest.raises(ValueError):
        governance.create_user("operator", password, "admin")


def test_admin_scan_needs_no_permission_prompt_but_records_operator(secured, monkeypatch):
    client, headers = signed_in(secured, account())
    monkeypatch.setattr(web, "_queue_scan_job", lambda job_id, *_args: {"job_id": job_id})
    response = client.post("/api/scan/start", headers=headers, json={"domain": "example.test"})
    assert response.status_code == 200
    queued = jobs.manager.list_jobs()
    assert len(queued) == 1
    payload = json.loads(jobs.manager.get_job(queued[0]["id"])["request_payload"])
    assert payload["authorization"].startswith("Operator-initiated scan by ")
    assert "example.test" in payload["authorization"]


def test_direct_admin_scan_without_scope_preserves_worker_authorization(secured, monkeypatch):
    from reconai.core.worker import target_guard
    user_id = account()
    client, headers = signed_in(secured, user_id)
    monkeypatch.setattr(web, "_queue_scan_job", lambda job_id, *_args: {"job_id": job_id})
    response = client.post("/api/scan/start", headers=headers, json={
        "domains": ["example.test", "other.test"], "authorization_confirmed": True, "mode": "host"})
    assert response.status_code == 200
    assert governance.scope_snapshot() == []
    queued = jobs.manager.list_jobs()
    assert len(queued) == 2
    for job in queued:
        payload = json.loads(jobs.manager.get_job(job["id"])["request_payload"])
        assert payload["actor_id"] == user_id
        assert "example.test" in payload["authorization"] and "other.test" in payload["authorization"]
    assert target_guard(user_id, "example.test")
    with database.get_conn() as conn:
        conn.execute("UPDATE users SET role='analyst' WHERE id=?", (user_id,))
    assert not target_guard(user_id, "example.test")
    with database.get_conn() as conn:
        conn.execute("UPDATE users SET role='admin',active=0 WHERE id=?", (user_id,))
    assert not target_guard(user_id, "example.test")


@pytest.mark.parametrize("target", ["127.0.0.1", "169.254.169.254", "10.0.0.1", "not a domain"])
def test_direct_admin_confirmation_does_not_bypass_target_validation(secured, target):
    client, headers = signed_in(secured, account())
    response = client.post("/api/scan/start", headers=headers,
                           json={"domains": ["example.test", target], "authorization_confirmed": True})
    assert response.status_code == 403
    assert jobs.manager.list_jobs() == []


def test_analyst_confirmation_does_not_replace_scope_approval(secured):
    client, headers = signed_in(secured, account("analyst"))
    response = client.post("/api/scan/start", headers=headers, json={
        "domain": "example.test", "authorization_confirmed": True,
        "authorization_ref": "Permission for example.test"})
    assert response.status_code == 403
    assert "approved scope" in response.get_json()["error"]


def test_new_scan_form_has_no_permission_fields(secured):
    client, _ = signed_in(secured, account())
    html = client.get("/").get_data(as_text=True)
    assert 'id="modal-permission"' not in html
    assert 'id="modal-auth"' not in html
    assert "always blocked by the engine" in html


def test_public_landing_does_not_expose_workspace(secured):
    client = secured.test_client()
    for path in ("/", "/welcome"):
        response = client.get(path)
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert "SEE WHAT" in html
        assert 'href="/login"' in html
        assert 'js/main.js' not in html
        assert "script-src 'nonce-" in response.headers['Content-Security-Policy']
        assert 'no-store' in response.headers['Cache-Control']
    assert client.get('/api/scans').status_code == 401
    assert client.get('/workspace').location.endswith('/login')


def test_signed_in_root_still_renders_dashboard(secured):
    client, _ = signed_in(secured, account())
    assert 'js/main.js' in client.get('/').get_data(as_text=True)
    assert 'js/main.js' in client.get('/workspace').get_data(as_text=True)
    assert 'SEE WHAT' in client.get('/welcome').get_data(as_text=True)


def test_landing_nonce_is_unique_per_response(secured):
    client = secured.test_client()
    first = client.get('/')
    second = client.get('/')
    assert first.headers['Content-Security-Policy'] != second.headers['Content-Security-Policy']
    nonce = re.search(r"script-src 'nonce-([^']+)'", first.headers['Content-Security-Policy'])[1]
    scripts = re.findall(r"<script\b[^>]*>", first.get_data(as_text=True))
    assert len(scripts) >= 2
    assert all('nonce="' + nonce + '"' in script for script in scripts)
    assert any('src="/static/js/landing-hero.bundle.js"' in script for script in scripts)


def test_password_session_issue_rolls_back_on_audit_failure(secured, monkeypatch):
    account()
    original = governance.audit
    def journal(conn, actor, action, *args, **kwargs):
        if action == "login.succeeded":
            raise sqlite3.OperationalError("simulated journal failure")
        return original(conn, actor, action, *args, **kwargs)
    monkeypatch.setattr(governance, "audit", journal)
    with pytest.raises(sqlite3.OperationalError):
        governance.password_session("operator", "a-long-test-passphrase", "localhost", 60)
    with governance.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0] == 0


def test_password_change_respects_concurrent_reset(secured, monkeypatch):
    from werkzeug import security
    user_id = account()
    client, headers = signed_in(secured, user_id)
    generate = security.generate_password_hash
    reset_hash = generate("separately-reset-test-password", method="scrypt")

    def reset_during_change(password, **kwargs):
        with governance.connection() as conn:
            conn.execute("UPDATE users SET password_hash=? WHERE id=?", (reset_hash, user_id))
        return generate(password, **kwargs)

    monkeypatch.setattr(security, "generate_password_hash", reset_during_change)
    response = client.post("/api/auth/password", headers=headers, json={
        "current_password": "a-long-test-passphrase", "password": "requested-test-password",
    })
    assert response.status_code == 400
    with governance.connection() as conn:
        assert conn.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0] == reset_hash
