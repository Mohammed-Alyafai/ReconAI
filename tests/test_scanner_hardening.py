"""Regression tests for the December 2026 scanner hardening fixes."""
import asyncio
import ssl
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from reconai.core import analyzer
from reconai.scanners import tech


def _self_signed(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.example.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


class _GitConfigOnly(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server naming
        if self.path == "/.git/config":
            body = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
            self.send_response(200)
        else:
            body = b"not found"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_path_checks_work_on_self_signed_https(tmp_path):
    """A self-signed certificate must not hide an exposed .git directory."""
    cert_path, key_path = _self_signed(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _GitConfigOnly)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]

        async def run():
            # A default session verifies certificates, exactly like production.
            async with aiohttp.ClientSession() as session:
                errors = []
                found = await tech.fingerprint_paths(session, f"https://127.0.0.1:{port}", errors=errors)
                return [t.name for t in found], errors

        names, errors = asyncio.run(run())
    finally:
        server.shutdown()
        server.server_close()
    assert "exposed-git" in names
    assert errors == []


def test_every_matching_cookie_is_reported():
    found = tech.fingerprint_headers({}, {"PHPSESSID": "", "wordpress_logged_in_abc": ""})
    names = {t.name for t in found}
    assert {"php", "wordpress"} <= names


def test_analyzer_rules_are_loaded():
    assert analyzer.RISKY_PORTS, "risky-port rules must never be silently empty"
    assert 445 in analyzer.RISKY_PORTS
