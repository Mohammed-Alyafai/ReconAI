"""Certificate name validation, including IP-address SANs."""

import datetime as dt
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from reconai.scanners.tls import analyse_certificate


def _certificate_with_ip_san(address: str) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # Keep the CN unrelated so the regression proves the IP SAN is used.
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "certificate.invalid")])
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )


def test_ip_address_san_is_retained_and_matches_ip_target():
    certificate = _certificate_with_ip_san("2001:4860:4860::8888")

    finding = analyse_certificate(
        "2001:4860:4860:0:0:0:0:8888", certificate, "TLSv1.3", "TLS_AES_128_GCM_SHA256"
    )

    assert finding.san == ["2001:4860:4860::8888"]
    assert not any("SANs do not cover" in problem for problem in finding.problems)


def test_ip_address_san_does_not_cover_a_different_target():
    certificate = _certificate_with_ip_san("203.0.113.10")

    finding = analyse_certificate(
        "203.0.113.11", certificate, "TLSv1.3", "TLS_AES_128_GCM_SHA256"
    )

    assert any("SANs do not cover 203.0.113.11" in problem for problem in finding.problems)


def test_matching_common_name_cannot_override_mismatching_san():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.example.test")])
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("other.example.test")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    finding = analyse_certificate(
        "api.example.test", certificate, "TLSv1.3", "TLS_AES_128_GCM_SHA256"
    )

    assert any("SANs do not cover api.example.test" in problem for problem in finding.problems)


def test_hostname_mismatch_is_a_medium_severity_finding():
    from reconai.core.analyzer import analyse_tls

    certificate = _certificate_with_ip_san("203.0.113.10")
    record = analyse_certificate(
        "203.0.113.11", certificate, "TLSv1.3", "TLS_AES_128_GCM_SHA256"
    )

    finding = next(f for f in analyse_tls([record]) if "SANs do not cover" in f.description)
    assert finding.severity.value == "medium"
    assert "Subject Alternative Name" in finding.remediation
