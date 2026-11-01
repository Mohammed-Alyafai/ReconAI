"""OIDC code/state/PKCE and signed ID-token verification without external services."""

import time
from urllib.parse import parse_qs, urlsplit

import pytest
from flask import Flask
from joserfc import jwt
from joserfc.jwk import RSAKey

from reconai.core import database, governance
from web.access import install_access_control
from web.telemetry import install_http_diagnostics

pytestmark = pytest.mark.real_identity
ISSUER = "https://identity.example.test"
BASE = "https://workspace.example.test"


@pytest.fixture
def oidc(monkeypatch, tmp_path):
    database.init_db(tmp_path / "oidc.sqlite3")
    original = database.get_conn
    monkeypatch.setattr(database, "get_conn", lambda *_args: original(tmp_path / "oidc.sqlite3"))
    for name, value in {
        "RECON_AUTH_MODE": "oidc", "RECON_SESSION_SECRET": "test-secret-" * 5,
        "RECON_OIDC_ISSUER": ISSUER, "RECON_PUBLIC_URL": BASE,
        "RECON_OIDC_CLIENT_ID": "reconai-test", "RECON_OIDC_CLIENT_SECRET": "client-secret",
        "RECON_OIDC_ADMIN_SUBJECT": "first-admin-subject",
    }.items():
        monkeypatch.setenv(name, value)
    app = Flask(__name__, template_folder="../web/templates", static_folder="../web/static")
    install_http_diagnostics(app)
    install_access_control(app)
    key = RSAKey.generate_key(2048)
    client = app.extensions["organization_oidc"]
    client.server_metadata.update({"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
        "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/jwks",
        "jwks": {"keys": [key.as_dict(private=False)]}, "id_token_signing_alg_values_supported": ["RS256"]})
    monkeypatch.setattr(client, "load_server_metadata", lambda: client.server_metadata)
    return app, client, key


def begin(app):
    browser = app.test_client()
    response = browser.get("/auth/oidc/login", base_url=BASE)
    assert response.status_code == 302
    query = parse_qs(urlsplit(response.location).query)
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == [BASE + "/auth/oidc/callback"]
    assert "code_challenge" in query and "nonce" in query
    assert "Secure" in response.headers["Set-Cookie"]
    return browser, query


def signed_token(key, nonce, **updates):
    claims = {"iss": ISSUER, "sub": "first-admin-subject", "aud": "reconai-test", "exp": int(time.time() + 300),
              "iat": int(time.time()), "nonce": nonce, "roles": ["admin"]}
    claims.update(updates)
    return {"id_token": jwt.encode({"alg": "RS256"}, claims, key), "access_token": "test-access-token", "token_type": "Bearer"}


def test_oidc_signed_login_uses_state_pkce_and_local_permissions(oidc, monkeypatch):
    app, client, key = oidc
    browser, query = begin(app)
    monkeypatch.setattr(client, "fetch_access_token", lambda **kwargs: signed_token(key, query["nonce"][0]))
    response = browser.get("/auth/oidc/callback", query_string={"state": query["state"][0], "code": "one-time-code"}, base_url=BASE)
    assert response.status_code == 302
    me = browser.get("/api/auth/me", base_url=BASE).get_json()
    assert me["user"]["role"] == "admin"
    assert "test-access-token" not in response.headers.get("Set-Cookie", "")
    # The same authorization state cannot be replayed.
    assert browser.get("/auth/oidc/callback", query_string={"state": query["state"][0], "code": "one-time-code"}, base_url=BASE).status_code == 401


@pytest.mark.parametrize("invalid", ["issuer", "audience", "nonce", "expired", "signature", "state", "unapproved"])
def test_oidc_rejects_invalid_identity_tokens_and_unknown_accounts(oidc, monkeypatch, invalid):
    app, client, key = oidc
    browser, query = begin(app)
    changes = {"issuer": {"iss": "https://other-issuer.test"}, "audience": {"aud": "other-client"},
               "nonce": {"nonce": "replayed-nonce"}, "expired": {"exp": int(time.time()) - 3600},
               "unapproved": {"sub": "unknown-user"}}.get(invalid, {})
    signing_key = RSAKey.generate_key(2048) if invalid == "signature" else key
    monkeypatch.setattr(client, "fetch_access_token", lambda **_kwargs: signed_token(signing_key, query["nonce"][0], **changes))
    state = "forged-state" if invalid == "state" else query["state"][0]
    response = browser.get("/auth/oidc/callback", query_string={"state": state, "code": "secret-code"}, base_url=BASE)
    assert response.status_code == 401
    assert "secret-code" not in response.get_data(as_text=True)
    assert browser.get("/api/auth/me", base_url=BASE).status_code == 401


def test_oidc_provider_role_claim_cannot_promote_locally_provisioned_viewer(oidc, monkeypatch):
    app, client, key = oidc
    with governance.connection() as conn:
        conn.execute("INSERT INTO users (username,display_name,issuer,subject,role) VALUES ('viewer','Viewer',?,?,'viewer')", (ISSUER, "viewer-subject"))
    browser, query = begin(app)
    monkeypatch.setattr(client, "fetch_access_token", lambda **_kwargs: signed_token(key, query["nonce"][0], sub="viewer-subject"))
    assert browser.get("/auth/oidc/callback", query_string={"state": query["state"][0], "code": "valid-code"}, base_url=BASE).status_code == 302
    assert browser.get("/api/auth/me", base_url=BASE).get_json()["user"]["role"] == "viewer"


def test_authentication_cannot_be_disabled_and_oidc_requires_configuration(monkeypatch):
    monkeypatch.setenv("RECON_AUTH_MODE", "none")
    with pytest.raises(ValueError, match="cannot be disabled"):
        install_access_control(Flask(__name__))
    monkeypatch.setenv("RECON_AUTH_MODE", "oidc")
    monkeypatch.delenv("RECON_SESSION_SECRET", raising=False)
    with pytest.raises(ValueError, match="OIDC requires"):
        install_access_control(Flask(__name__))
