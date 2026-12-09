"""Account, session, scope and append-only audit persistence for one organization."""

from __future__ import annotations

import hashlib
import json
import secrets
import time

from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE,
 display_name TEXT NOT NULL,
 password_hash TEXT,
 issuer TEXT,
 subject TEXT,
 role TEXT NOT NULL CHECK(role IN ('viewer','analyst','admin')),
 active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
 UNIQUE(issuer,subject)
);
CREATE TABLE IF NOT EXISTS user_sessions (
 token_hash TEXT PRIMARY KEY,
 user_id INTEGER NOT NULL REFERENCES users(id),
 csrf_token TEXT NOT NULL,
 created_at REAL NOT NULL,
 last_seen REAL NOT NULL,
 expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);
CREATE TABLE IF NOT EXISTS approved_scopes (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 target TEXT NOT NULL UNIQUE,
 include_subdomains INTEGER NOT NULL CHECK(include_subdomains IN (0,1)),
 reference TEXT NOT NULL,
 expires_at REAL NOT NULL,
 active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
);
CREATE TABLE IF NOT EXISTS audit_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 occurred_at REAL NOT NULL,
 actor_id INTEGER,
 action TEXT NOT NULL,
 resource TEXT NOT NULL,
 request_id TEXT,
 details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events(occurred_at,id);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
 BEGIN SELECT RAISE(ABORT,'Audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
 BEGIN SELECT RAISE(ABORT,'Audit events are append-only'); END;
CREATE TABLE IF NOT EXISTS login_limits (
 bucket TEXT PRIMARY KEY,
 failures INTEGER NOT NULL,
 window_start REAL NOT NULL,
 locked_until REAL NOT NULL
);
"""

ROLES = {"viewer", "analyst", "admin"}


def connection():
    from reconai.core.database import get_conn
    return get_conn()


def audit(conn, actor_id, action, resource="", request_id=None, **details):
    """Only fixed event fields and explicitly selected details enter the journal."""
    conn.execute(
        "INSERT INTO audit_events (occurred_at,actor_id,action,resource,request_id,details) VALUES (?,?,?,?,?,?)",
        (time.time(), actor_id, action, str(resource)[:500], request_id, json.dumps(details)),
    )


def record_audit(actor_id, action, resource="", request_id=None, **details):
    with connection() as conn:
        audit(conn, actor_id, action, resource, request_id, **details)


def public_user(row):
    return {key: row[key] for key in ("id", "username", "display_name", "role", "active")}


def validate_password(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 256 or not password.strip():
        raise ValueError("Use a password of 12 to 256 characters.")


def create_user(username, password, role, *, actor_id=None, request_id=None, bootstrap=False):
    import re
    if not isinstance(username, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}", username):
        raise ValueError("Username must be 3–64 letters, numbers, dots, underscores or hyphens.")
    if not isinstance(role, str) or role not in ROLES:
        raise ValueError("Unknown account role.")
    validate_password(password)
    password_hash = generate_password_hash(password, method="scrypt")
    with connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if bootstrap and conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            raise ValueError("Administrator setup is already complete.")
        if conn.execute("SELECT 1 FROM users WHERE username=?", (username.lower(),)).fetchone():
            raise ValueError("This username is already in use.")
        cursor = conn.execute("INSERT INTO users (username,display_name,password_hash,role) VALUES (?,?,?,?)",
                              (username.lower(), username, password_hash, role))
        user_id = cursor.lastrowid
        audit(conn, actor_id or user_id, "account.created", user_id, request_id, role=role, bootstrap=bootstrap)
        return user_id


def has_users():
    with connection() as conn:
        return bool(conn.execute("SELECT 1 FROM users LIMIT 1").fetchone())


def login_password(username, password, peer, request_id=None):
    return _password_login(username, password, peer, request_id, lifetime=None)


def password_session(username, password, peer, lifetime, request_id=None):
    """Issue the session in the same transaction that accepts the password."""
    return _password_login(username, password, peer, request_id, lifetime=lifetime)


def _password_login(username, password, peer, request_id, *, lifetime):
    """Bound guesses by both username and peer, persist across HTTP restarts."""
    now = time.time()
    username = username.lower().strip() if isinstance(username, str) else ""
    if not isinstance(password, str) or len(password) > 256 or len(username) > 64:
        return None, False
    buckets = [hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()
               for kind, value in (("user", username), ("peer", peer))]
    with connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM login_limits WHERE window_start < ? AND locked_until < ?", (now - 900, now))
        for bucket in buckets:
            limit = conn.execute("SELECT * FROM login_limits WHERE bucket=?", (bucket,)).fetchone()
            if limit and limit["locked_until"] > now:
                audit(conn, None, "login.throttled", request_id=request_id)
                return None, True
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        # A real scrypt calculation for unknown users avoids an obvious fast path.
        candidate = row["password_hash"] if row and row["password_hash"] else _DUMMY_HASH
        valid = check_password_hash(candidate, password)
        if valid and row and row["active"]:
            conn.execute("DELETE FROM login_limits WHERE bucket=?", (buckets[0],))
            if lifetime is None:
                return public_user(row), False
            return _insert_session(conn, row["id"], lifetime, request_id), False
        for index, bucket in enumerate(buckets):
            conn.execute("INSERT INTO login_limits VALUES (?,1,?,0) ON CONFLICT(bucket) DO UPDATE SET failures=failures+1",
                         (bucket, now))
            conn.execute("UPDATE login_limits SET locked_until=? WHERE bucket=? AND failures>=?",
                         (now + 900, bucket, 10 if index == 0 else 50))
        audit(conn, None, "login.failed", request_id=request_id)
        return None, False


_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(32), method="scrypt")


def new_session(user_id, lifetime, request_id=None):
    with connection() as conn:
        return _insert_session(conn, user_id, lifetime, request_id)


def _insert_session(conn, user_id, lifetime, request_id):
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    now = time.time()
    conn.execute("DELETE FROM user_sessions WHERE expires_at<=?", (now,))
    conn.execute("INSERT INTO user_sessions VALUES (?,?,?,?,?,?)",
                 (hashlib.sha256(token.encode()).hexdigest(), user_id, csrf, now, now, now + lifetime))
    audit(conn, user_id, "login.succeeded", user_id, request_id)
    return token


def current_session(token, idle_seconds):
    if not isinstance(token, str):
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    now = time.time()
    with connection() as conn:
        row = conn.execute("SELECT u.*,s.csrf_token,s.expires_at,s.last_seen FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
                           (digest,)).fetchone()
        if not row or not row["active"] or row["expires_at"] <= now or row["last_seen"] + idle_seconds <= now:
            conn.execute("DELETE FROM user_sessions WHERE token_hash=?", (digest,))
            return None
        conn.execute("UPDATE user_sessions SET last_seen=? WHERE token_hash=?", (now, digest))
        return {**public_user(row), "csrf_token": row["csrf_token"]}


def revoke_session(token, actor_id, request_id=None):
    with connection() as conn:
        conn.execute("DELETE FROM user_sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
        audit(conn, actor_id, "logout", actor_id, request_id)


def update_user(user_id, role, active, actor_id, request_id=None):
    if not isinstance(role, str) or role not in ROLES or type(active) is not bool:
        raise ValueError("Provide a valid role and boolean active flag.")
    with connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise ValueError("Account not found.")
        if row["role"] == "admin" and row["active"] and (role != "admin" or not active):
            count = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0]
            if count <= 1:
                raise ValueError("Keep at least one active administrator.")
        conn.execute("UPDATE users SET role=?,active=? WHERE id=?", (role, active, user_id))
        conn.execute("DELETE FROM user_sessions WHERE user_id=?", (user_id,))
        audit(conn, actor_id, "account.updated", user_id, request_id, role=role, active=active,
              previous_role=row["role"], previous_active=bool(row["active"]))


def target_allowed(target, scopes, now=None):
    from reconai.core.config import normalize_target
    target = normalize_target(target)
    if not target:
        return False
    now = time.time() if now is None else now
    return any(scope["active"] and scope["expires_at"] > now and
               (target == scope["target"] or (scope["include_subdomains"] and target.endswith("." + scope["target"])))
               for scope in scopes)


def scope_snapshot():
    with connection() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM approved_scopes ORDER BY target")]


def save_scope(target, include_subdomains, reference, expires_at, actor_id, request_id=None):
    import ipaddress
    import math
    from reconai.core.config import is_publicly_routable, normalize_target
    normalized = normalize_target(target) if isinstance(target, str) else None
    if not normalized or not is_publicly_routable(normalized):
        raise ValueError("Use a valid public domain or IP address.")
    if type(include_subdomains) is not bool or not isinstance(reference, str) or not 3 <= len(reference.strip()) <= 500:
        raise ValueError("Provide a scope type and a permission reference of 3–500 characters.")
    if type(expires_at) not in (int, float) or not math.isfinite(expires_at) or not time.time() < expires_at <= time.time() + 366 * 86400:
        raise ValueError("Approval must expire within the next 366 days.")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        if include_subdomains:
            raise ValueError("IP approvals must use exact matching.")
    with connection() as conn:
        conn.execute("INSERT INTO approved_scopes (target,include_subdomains,reference,expires_at) VALUES (?,?,?,?) ON CONFLICT(target) DO UPDATE SET include_subdomains=excluded.include_subdomains,reference=excluded.reference,expires_at=excluded.expires_at,active=1",
                     (normalized, include_subdomains, reference.strip(), expires_at))
        audit(conn, actor_id, "scope.approved", normalized, request_id, include_subdomains=include_subdomains,
              expires_at=expires_at, reference=reference.strip())


def revoke_scope(scope_id, actor_id, request_id=None):
    with connection() as conn:
        cursor = conn.execute("UPDATE approved_scopes SET active=0 WHERE id=?", (scope_id,))
        if not cursor.rowcount:
            raise ValueError("Scope not found.")
        audit(conn, actor_id, "scope.revoked", scope_id, request_id)
