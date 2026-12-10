"""Default-deny HTTP authorization and local / OIDC authentication."""

from __future__ import annotations

import os
import secrets
import sqlite3
import time
from urllib.parse import urlsplit

from flask import g, jsonify, redirect, render_template, request, session

from reconai.core import governance as store

# Every application endpoint is explicitly classified. New endpoints fail closed.
READ_ENDPOINTS = {
    "index", "dashboard", "list_scans", "get_scan", "compare_scan_runs", "get_graph", "list_jobs",
    "get_job", "get_progress", "get_summary", "get_remediation", "explain_finding",
    "get_ai_status", "get_ai_analysis", "identity", "get_scopes", "account_page",
    "footprint_page", "footprint_targets", "get_footprint",
    "get_exposure",
    "get_vulnerabilities",
    "assessment_history", "historical_comparison",
    "download_report", "report_options",
}
WRITE_ENDPOINTS = {"start_scan", "cancel_job", "generate_ai_analysis", "review_footprint_asset", "ask_scan", "explain_issue"}
ADMIN_ENDPOINTS = {"admin_page", "get_users", "add_user", "edit_user", "add_scope", "disable_scope", "get_audit", "add_oidc_user"}
PUBLIC_ENDPOINTS = {"landing", "static", "health_live", "health_ready", "login_page", "password_login", "oidc_login", "oidc_callback", "setup_admin"}


def request_id():
    return getattr(g, "request_id", None)


def csrf_token():
    identity = getattr(g, "identity", None)
    if identity:
        return identity["csrf_token"]
    if "form_csrf" not in session:
        session["form_csrf"] = secrets.token_urlsafe(32)
    return session["form_csrf"]


def csrf_valid():
    supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    return bool(supplied) and secrets.compare_digest(csrf_token().encode(), supplied.encode())


def denied(app, status, message, action="access.denied"):
    identity = getattr(g, "identity", None)
    store.record_audit(identity["id"] if identity else None, action, request.endpoint or "unmatched", request_id(), status=status)
    if request.path.startswith("/api/") or request.method != "GET":
        return jsonify({"error": message}), status
    if status == 401:
        return redirect("/login")
    return render_template("auth.html", error=message, screen="denied"), status


def enforce_access(app):
    """Called dynamically by the installed hook to allow isolated dependency tests."""
    endpoint = request.endpoint
    g.identity = store.current_session(session.get("sid"), app.config["SESSION_IDLE_SECONDS"])
    if endpoint in PUBLIC_ENDPOINTS or endpoint is None:
        return None
    if not g.identity:
        return denied(app, 401, "Sign in to continue.")
    role = g.identity["role"]
    if endpoint in ADMIN_ENDPOINTS:
        allowed = role == "admin"
    elif endpoint in WRITE_ENDPOINTS:
        allowed = role in {"admin", "analyst"}
    elif endpoint in READ_ENDPOINTS or endpoint in {"logout", "change_password"}:
        allowed = True
    else:
        allowed = False
    if not allowed:
        return denied(app, 403, "Your role does not allow this operation.")
    mutation = request.method in {"POST", "PUT", "PATCH", "DELETE"}
    if endpoint == "get_ai_analysis" and request.args.get("refresh"):
        return jsonify({"error": "Use POST to request AI generation."}), 405
    if mutation and not csrf_valid():
        return denied(app, 403, "The form expired. Reload the page and try again.", "csrf.denied")
    if mutation:
        # Persist intent before a side effect; audit storage failure stops admission.
        store.record_audit(g.identity["id"], "operation.authorized", endpoint, request_id(), method=request.method)
        g.audit_operation = True
    return None


def finish_login(app, user_id):
    return install_session(store.new_session(user_id, app.config["SESSION_ABSOLUTE_SECONDS"], request_id()))


def install_session(token):
    previous = session.get("sid")
    if previous:
        identity = getattr(g, "identity", None)
        store.revoke_session(previous, identity["id"] if identity else None, request_id())
    session.clear()
    session["sid"] = token
    return redirect("/dashboard")


def validate_scan_targets(domains):
    # Administrators attest permission at submission; analysts retain managed scopes.
    if g.identity["role"] == "admin":
        return None
    scopes = store.scope_snapshot()
    for domain in domains:
        if not store.target_allowed(domain, scopes):
            store.record_audit(g.identity["id"], "scope.denied", domain, request_id())
            return jsonify({"error": f"{domain}: no active administrator-approved scope covers this target. Open Administration to approve its scope."}), 403
    return None


def install_access_control(app):
    mode = os.environ.get("RECON_AUTH_MODE", "password").strip().lower()
    if mode not in {"password", "oidc"}:
        raise ValueError("RECON_AUTH_MODE must be password or oidc; authentication cannot be disabled.")
    if os.environ.get("RECON_SESSION_SECRET") and len(os.environ["RECON_SESSION_SECRET"]) < 32:
        raise ValueError("RECON_SESSION_SECRET must contain at least 32 characters.")
    app.config.update(
        AUTH_MODE=mode, SECRET_KEY=os.environ.get("RECON_SESSION_SECRET") or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_NAME="reconai_session", SESSION_IDLE_SECONDS=1800, SESSION_ABSOLUTE_SECONDS=28800,
        SESSION_COOKIE_SECURE=False,
    )
    if mode == "oidc":
        configure_oidc(app)
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def protect_application():
        # Static assets and process probes must not depend on the account database.
        if request.endpoint in {"static", "health_live", "health_ready"}:
            return None
        try:
            return enforce_access(app)
        except sqlite3.Error:
            app.logger.exception("Access control storage unavailable")
            return jsonify({"error": "Access control is temporarily unavailable."}), 503

    @app.after_request
    def audit_result(response):
        if getattr(g, "audit_operation", False):
            try:
                store.record_audit(g.identity["id"], "operation.completed", request.endpoint, request_id(), status=response.status_code)
            except sqlite3.Error:
                app.logger.exception("Could not journal operation completion; intent is persisted")
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        if request.endpoint in {"login_page", "password_login", "setup_admin", "oidc_callback", "oidc_login", "admin_page", "account_page", "footprint_page"}:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
            )
        return response

    @app.get("/login")
    def login_page():
        setup = app.config["AUTH_MODE"] == "password" and not store.has_users()
        return render_template("auth.html", screen="setup" if setup else "login", auth_mode=app.config["AUTH_MODE"])

    @app.post("/auth/setup")
    def setup_admin():
        # First account must be provisioned on the server machine, before exposure.
        if app.config["AUTH_MODE"] != "password" or request.remote_addr not in {"127.0.0.1", "::1"} or not csrf_valid():
            return denied(app, 403, "Local setup is unavailable.")
        try:
            user_id = store.create_user(request.form.get("username"), request.form.get("password"), "admin", bootstrap=True, request_id=request_id())
        except ValueError as error:
            return render_template("auth.html", screen="setup", error=str(error)), 400
        return finish_login(app, user_id)

    @app.post("/auth/login")
    def password_login():
        if app.config["AUTH_MODE"] != "password" or not csrf_valid():
            return denied(app, 403, "Sign-in form expired. Reload and try again.")
        token, throttled = store.password_session(
            request.form.get("username"), request.form.get("password"), request.remote_addr,
            app.config["SESSION_ABSOLUTE_SECONDS"], request_id(),
        )
        if not token:
            return render_template("auth.html", screen="login", auth_mode="password", error="Too many attempts. Try again in 15 minutes." if throttled else "Username or password is incorrect."), 429 if throttled else 401
        return install_session(token)

    @app.post("/auth/logout")
    def logout():
        store.revoke_session(session["sid"], g.identity["id"], request_id())
        session.clear()
        return redirect("/login")

    @app.get("/api/auth/me")
    def identity():
        return jsonify({"user": {k: v for k, v in g.identity.items() if k != "csrf_token"},
                        "csrf_token": csrf_token(), "auth_mode": app.config["AUTH_MODE"]})

    @app.get("/account")
    def account_page():
        return render_template("account.html", auth_mode=app.config["AUTH_MODE"])

    @app.post("/api/auth/password")
    def change_password():
        from werkzeug.security import check_password_hash, generate_password_hash
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return jsonify({"error": "Provide a JSON object."}), 400
        try:
            store.validate_password(data.get("password"))
            current = data.get("current_password")
            if not isinstance(current, str) or len(current) > 256:
                raise ValueError("Current password is required.")
            with store.connection() as conn:
                row = conn.execute("SELECT password_hash FROM users WHERE id=?", (g.identity["id"],)).fetchone()
                if not row[0] or not check_password_hash(row[0], current):
                    raise ValueError("Current password is incorrect.")
                changed = conn.execute(
                    "UPDATE users SET password_hash=? WHERE id=? AND password_hash=? AND active=1",
                    (generate_password_hash(data["password"], method="scrypt"), g.identity["id"], row[0]),
                )
                if changed.rowcount != 1:
                    raise ValueError("Account credentials changed. Sign in again.")
                conn.execute("DELETE FROM user_sessions WHERE user_id=?", (g.identity["id"],))
                store.audit(conn, g.identity["id"], "password.changed", g.identity["id"], request_id())
            session.clear()
            return jsonify({"status": "Password changed. Sign in again."})
        except ValueError as error:
            return jsonify({"error": str(error)}), 400

    @app.get("/admin")
    def admin_page():
        return render_template("admin.html", auth_mode=app.config["AUTH_MODE"])

    @app.get("/api/admin/users")
    def get_users():
        with store.connection() as conn:
            return jsonify([store.public_user(row) for row in conn.execute("SELECT * FROM users ORDER BY id")])

    @app.post("/api/admin/users")
    def add_user():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Provide a JSON object."}), 400
        if app.config["AUTH_MODE"] != "password":
            return jsonify({"error": "Provision an OIDC subject in this deployment."}), 400
        try:
            user_id = store.create_user(data.get("username"), data.get("password"), data.get("role"), actor_id=g.identity["id"], request_id=request_id())
            return jsonify({"id": user_id}), 201
        except ValueError as error:
            return jsonify({"error": str(error)}), 400

    @app.put("/api/admin/users/<int:user_id>")
    def edit_user(user_id):
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Provide a JSON object."}), 400
        try:
            store.update_user(user_id, data.get("role"), data.get("active"), g.identity["id"], request_id())
            return jsonify({"status": "updated"})
        except ValueError as error:
            return jsonify({"error": str(error)}), 400

    @app.get("/api/scopes")
    def get_scopes():
        return jsonify(store.scope_snapshot())

    @app.post("/api/admin/scopes")
    def add_scope():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Provide a JSON object."}), 400
        try:
            store.save_scope(data.get("target"), data.get("include_subdomains"), data.get("reference"), data.get("expires_at"), g.identity["id"], request_id())
            return jsonify({"status": "approved"}), 201
        except ValueError as error:
            return jsonify({"error": str(error)}), 400

    @app.post("/api/admin/scopes/<int:scope_id>/revoke")
    def disable_scope(scope_id):
        try:
            store.revoke_scope(scope_id, g.identity["id"], request_id())
            return jsonify({"status": "revoked"})
        except ValueError as error:
            return jsonify({"error": str(error)}), 404

    @app.get("/api/admin/audit")
    def get_audit():
        try:
            before = int(request.args.get("before", 9223372036854775807))
            if not 0 < before <= 9223372036854775807:
                raise ValueError
        except ValueError:
            return jsonify({"error": "before must be a positive event ID."}), 400
        with store.connection() as conn:
            rows = [dict(row) for row in conn.execute("SELECT * FROM audit_events WHERE id<? ORDER BY id DESC LIMIT 100", (before,))]
        return jsonify({"events": rows, "next_before": rows[-1]["id"] if len(rows) == 100 else None})

    install_oidc_routes(app)


def configure_oidc(app):
    from authlib.integrations.flask_client import OAuth
    issuer = os.environ.get("RECON_OIDC_ISSUER", "").rstrip("/")
    public_url = os.environ.get("RECON_PUBLIC_URL", "").rstrip("/")
    secret = os.environ.get("RECON_SESSION_SECRET", "")
    parsed = urlsplit(public_url)
    if (len(secret) < 32 or not issuer.startswith("https://") or not os.environ.get("RECON_OIDC_CLIENT_ID")
            or not os.environ.get("RECON_OIDC_CLIENT_SECRET") or parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment):
        raise ValueError("OIDC requires an HTTPS issuer/public URL, client credentials and a session secret of at least 32 characters.")
    app.config.update(OIDC_ISSUER=issuer, PUBLIC_URL=public_url, SESSION_COOKIE_SECURE=True,
                      TRUSTED_HOSTS=[parsed.hostname, "localhost", "127.0.0.1"])
    oauth = OAuth(app)
    client = oauth.register("organization", client_id=os.environ["RECON_OIDC_CLIENT_ID"],
        client_secret=os.environ["RECON_OIDC_CLIENT_SECRET"], server_metadata_url=issuer + "/.well-known/openid-configuration",
        client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256", "default_timeout": 15})
    app.extensions["organization_oidc"] = client


def install_oidc_routes(app):
    @app.get("/auth/oidc/login")
    def oidc_login():
        if app.config["AUTH_MODE"] != "oidc":
            return jsonify({"error": "Organization sign-in is not configured."}), 404
        client = app.extensions["organization_oidc"]
        try:
            metadata = client.load_server_metadata()
            if metadata.get("issuer") != app.config["OIDC_ISSUER"] or any(not metadata.get(key, "").startswith("https://") for key in ("authorization_endpoint", "token_endpoint", "jwks_uri")):
                raise ValueError("Invalid provider metadata")
            # Only asymmetric signatures from the trusted issuer are accepted.
            client.server_metadata["id_token_signing_alg_values_supported"] = ["RS256", "ES256"]
            session["oidc_nonce"] = secrets.token_urlsafe(32)
            session["oidc_started"] = time.time()
            return client.authorize_redirect(app.config["PUBLIC_URL"] + "/auth/oidc/callback", nonce=session["oidc_nonce"])
        except Exception:
            app.logger.error("Organization sign-in could not start")
            return render_template("auth.html", screen="login", auth_mode="oidc", error="Organization sign-in is unavailable. Contact your administrator."), 503

    @app.get("/auth/oidc/callback")
    def oidc_callback():
        if app.config["AUTH_MODE"] != "oidc":
            return jsonify({"error": "Organization sign-in is not configured."}), 404
        nonce = session.pop("oidc_nonce", None)
        started = session.pop("oidc_started", 0)
        try:
            if not nonce or not 0 <= time.time() - started <= 600:
                raise ValueError("Expired sign-in")
            token = app.extensions["organization_oidc"].authorize_access_token(claims_options={"iss": {"essential": True, "value": app.config["OIDC_ISSUER"]}}, leeway=30)
            claims = token.get("userinfo", {})
            subject = claims.get("sub")
            if claims.get("iss") != app.config["OIDC_ISSUER"] or claims.get("nonce") != nonce or not isinstance(subject, str) or not 1 <= len(subject) <= 255:
                raise ValueError("Invalid identity")
            with store.connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT * FROM users WHERE issuer=? AND subject=?", (app.config["OIDC_ISSUER"], subject)).fetchone()
                bootstrap = os.environ.get("RECON_OIDC_ADMIN_SUBJECT", "")
                if not row and bootstrap and secrets.compare_digest(subject, bootstrap) and not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                    cursor = conn.execute("INSERT INTO users (username,display_name,issuer,subject,role) VALUES ('organization-admin','Organization administrator',?,?,'admin')", (app.config["OIDC_ISSUER"], subject))
                    row = conn.execute("SELECT * FROM users WHERE id=?", (cursor.lastrowid,)).fetchone()
                    store.audit(conn, row["id"], "account.created", row["id"], request_id(), bootstrap=True, role="admin")
                if not row or not row["active"]:
                    raise ValueError("Account not approved")
                user_id = row["id"]
            return finish_login(app, user_id)
        except Exception:
            # Provider exceptions can contain codes/tokens; never serialize them.
            store.record_audit(None, "oidc.login_rejected", request_id=request_id())
            return render_template("auth.html", screen="login", auth_mode="oidc", error="Sign-in was rejected. Try again or ask an administrator to approve your account."), 401

    @app.post("/api/admin/oidc-users")
    def add_oidc_user():
        data = request.get_json(silent=True)
        if app.config["AUTH_MODE"] != "oidc" or not isinstance(data, dict):
            return jsonify({"error": "OIDC account provisioning is unavailable."}), 400
        subject, name, role = data.get("subject"), data.get("display_name"), data.get("role")
        if not isinstance(subject, str) or not 1 <= len(subject) <= 255 or not isinstance(name, str) or not 1 <= len(name) <= 100 or not isinstance(role, str) or role not in store.ROLES:
            return jsonify({"error": "Provide a subject, display name and valid role."}), 400
        try:
            with store.connection() as conn:
                cursor = conn.execute("INSERT INTO users (username,display_name,issuer,subject,role) VALUES (?,?,?,?,?)",
                    ("oidc-" + secrets.token_hex(16), name, app.config["OIDC_ISSUER"], subject, role))
                store.audit(conn, g.identity["id"], "account.created", cursor.lastrowid, request_id(), role=role)
                return jsonify({"id": cursor.lastrowid}), 201
        except sqlite3.IntegrityError:
            return jsonify({"error": "This OIDC subject is already provisioned."}), 400
