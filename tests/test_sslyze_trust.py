"""A real local TLS service; SSLyze never contacts the server."""
import asyncio
import datetime as dt
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from reconai.core import database
from reconai.core.models import Asset, ScanResult, ServiceObservation
from reconai.reports.pdf import render
from reconai.reports.snapshot import Options, capture
from reconai.scanners import sslyze_trust, tls
from tests.test_reports_phase12 import pdf_text


def keypair(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tls.example.test")])
    now = dt.datetime.now(dt.timezone.utc)
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    root = (x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
            .public_key(issuer_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .sign(issuer_key, hashes.SHA256()))
    (tmp_path / "ca.pem").write_bytes(root.public_bytes(serialization.Encoding.PEM))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("tls.example.test")]), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
            .sign(issuer_key, hashes.SHA256()))
    certfile, keyfile = tmp_path / "cert.pem", tmp_path / "key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return certfile, keyfile


@pytest.mark.parametrize("trust_locally,rotate", [(False, False), (True, False), (True, True)])
def test_live_local_certificate_roundtrip(tmp_path, monkeypatch, trust_locally, rotate):
    if not sslyze_trust.tool_python().is_file():
        pytest.skip("isolated SSLyze environment is optional")
    certfile, keyfile = keypair(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    if rotate:
        other = tmp_path / "second"
        other.mkdir()
        replacement = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        replacement.load_cert_chain(*keypair(other))
        handshakes = []
        def select_certificate(connection, hostname, initial):
            handshakes.append(hostname)
            if len(handshakes) == 2:
                connection.context = replacement
        ctx.set_servername_callback(select_certificate)
    if trust_locally:
        original = ssl.create_default_context
        monkeypatch.setattr(ssl, "create_default_context", lambda: original(cafile=str(tmp_path / "ca.pem")))

    async def run():
        async def peer(reader, writer):
            try:
                await reader.read(1)
            finally:
                writer.close()
        async with await asyncio.start_server(peer, "127.0.0.1", 0, ssl=ctx) as server:
            port = server.sockets[0].getsockname()[1]
            return await tls.analyse_tls("tls.example.test", port, address="127.0.0.1", detailed=True)
    result = asyncio.run(run())
    check = result.sslyze_check
    assert check["status"] == "Completed", check
    assert result.chain_valid is (trust_locally and not rotate)
    assert check["live_trusted"] is result.chain_valid
    assert check["local_ca_trusted"] is trust_locally
    if rotate:
        assert handshakes == ["tls.example.test"] * 2
    assert check["trusted"] is False and check["trust_store"] == "Mozilla"
    assert check["comparison"] == ("Disagreement" if trust_locally else "Agreement")
    row = ServiceObservation(hostname="tls.example.test", ip="127.0.0.1", port=result.port, tls=result)
    path = tmp_path / "saved.db"
    database.init_db(path)
    scan = ScanResult(domain="tls.example.test", assets=[Asset(hostname="tls.example.test")],
                      tls=[result], services=[row])
    scan_id = database.save_scan(scan, db_path=path)
    assert database.get_scan(scan_id, path)["services"][0]["tls"]["sslyze_check"] == check
    text = pdf_text(render(capture(scan_id, Options(report_type="technical"), db_path=path)))[0]
    assert check["comparison"] in text and "Mozilla" in text


def test_partially_readable_local_ca_store(monkeypatch, tmp_path):
    leaf, _ = keypair(tmp_path)
    ca = ssl.PEM_cert_to_DER_cert((tmp_path / "ca.pem").read_text())
    class PartialStore:
        def get_ca_certs(self, binary_form):
            return [b"invalid certificate", ca]
    monkeypatch.setattr(ssl, "create_default_context", PartialStore)
    assert sslyze_trust.local_trust("tls.example.test", [leaf.read_text()]) is True
    other = tmp_path / "other"
    other.mkdir()
    unrelated_leaf, _ = keypair(other)
    assert sslyze_trust.local_trust("tls.example.test", [unrelated_leaf.read_text()]) is None


def test_unreadable_local_ca_preserves_mozilla_verdict(monkeypatch, tmp_path):
    if not sslyze_trust.tool_python().is_file():
        pytest.skip("isolated SSLyze environment is optional")
    certfile, _ = keypair(tmp_path)
    leaf = ssl.PEM_cert_to_DER_cert(certfile.read_text())
    class Peer:
        def get_unverified_chain(self):
            return [leaf]
    class BrokenStore:
        def get_ca_certs(self, binary_form):
            return [b"invalid certificate"]
    monkeypatch.setattr(ssl, "create_default_context", BrokenStore)
    result = asyncio.run(sslyze_trust.compare("tls.example.test", Peer(), leaf, True))
    assert result["local_ca_trusted"] is None and result["trusted"] is False
    assert result["comparison"] == "Incomplete coverage"


def test_missing_helper_and_missing_chain(monkeypatch, tmp_path):
    monkeypatch.setattr(sslyze_trust, "tool_python", lambda: tmp_path / "missing")
    check = asyncio.run(sslyze_trust.compare("example.test", object(), b"fixture", None))
    assert (check["status"], check["comparison"]) == ("SSLyze unavailable", "Incomplete coverage")
    helper = tmp_path / "present"
    helper.touch()
    monkeypatch.setattr(sslyze_trust, "tool_python", lambda: helper)
    assert asyncio.run(sslyze_trust.compare("example.test", object(), b"fixture", True))["status"] == "Peer chain unavailable"
