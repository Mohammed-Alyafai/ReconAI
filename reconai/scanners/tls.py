"""TLS/SSL certificate analysis via the `cryptography` library.

Checks expiry, self-signing, SAN coverage, weak protocol versions, and — the
part most scanners skip — hostname coverage. A certificate that does not cover
the hostname it serves is a real, demonstrable misconfiguration.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import logging
import ssl

from cryptography import x509
from cryptography.hazmat.backends import default_backend

from reconai.core.models import TLSFinding
from reconai.core.config import scanner_option
from reconai.scanners import sslyze_trust

logger = logging.getLogger(__name__)

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
_EXPIRY_WARN_DAYS = 30

# Broken or export-grade cipher suites. Detecting these is free — the negotiated
# cipher is already captured — and their presence is a real MITM exposure.
WEAK_CIPHER_MARKERS = (
    "NULL", "EXP", "EXPORT", "RC4", "DES", "3DES", "DES-CBC3", "anon", "MD5",
)


def _name_to_str(name: x509.Name) -> str | None:
    try:
        return name.rfc4514_string()
    except Exception:  # noqa: BLE001
        return None


def _san_covers_host(san: list[str], host: str) -> bool:
    """Does a DNS/IP subjectAltName actually identify *host*?

    Wildcards must be handled: a SAN of ``*.example.com`` validly covers
    ``www.example.com`` but not ``a.b.example.com`` (one label only) — treating
    it as a miss produces a false "certificate does not cover this host"
    finding on a correctly configured site.
    """
    host = host.lower().rstrip(".")
    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    names = [s.lower().rstrip(".") for s in san]

    for name in names:
        if name == host:
            return True
        if name.startswith("*."):
            suffix = name[1:]  # ".example.com"
            # A wildcard matches exactly one label to the left of the suffix.
            if host.endswith(suffix) and host[: -len(suffix)].count(".") == 0:
                return True
    return False


def analyse_certificate(host: str, cert: x509.Certificate, tls_version: str | None,
                        cipher: str | None) -> TLSFinding:
    """Turn a parsed certificate into a TLSFinding with problems flagged."""
    problems: list[str] = []
    now = dt.datetime.now(dt.timezone.utc)

    try:
        not_after = cert.not_valid_after_utc
        not_before = cert.not_valid_before_utc
    except AttributeError:  # cryptography < 42 uses naive datetimes
        not_after = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
        not_before = cert.not_valid_before.replace(tzinfo=dt.timezone.utc)

    days_remaining = (not_after - now).days
    expired = now > not_after
    if expired:
        problems.append(f"Certificate expired {abs(days_remaining)} days ago ({not_after.date()}).")
    elif days_remaining < _EXPIRY_WARN_DAYS:
        problems.append(f"Certificate expires in {days_remaining} days ({not_after.date()}).")

    # A certificate that is not yet valid was previously reported clean: only
    # not_after was ever compared. A clock-skewed or pre-issued cert is a real
    # trust failure.
    if not_before > now:
        problems.append(
            f"Certificate is not valid yet — starts {not_before.date()} "
            f"({(not_before - now).days} days in the future)."
        )

    # Self-signed: issuer == subject, and not a legitimate CA-issued self chain.
    issuer = _name_to_str(cert.issuer)
    subject = _name_to_str(cert.subject)
    self_signed = issuer == subject
    if self_signed:
        problems.append("Self-signed certificate — clients cannot verify trust.")

    # SAN coverage: does the cert actually claim to serve this hostname?
    san: list[str] = []
    san_extension_present = False
    try:
        san_extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_extension_present = True
        san = san_extension.value.get_values_for_type(x509.DNSName)
        san.extend(
            str(address)
            for address in san_extension.value.get_values_for_type(x509.IPAddress)
        )
    except x509.ExtensionNotFound:
        pass

    covers_host = _san_covers_host(san, host)
    if san_extension_present and not covers_host:
        problems.append(f"Certificate SANs do not cover {host}.")
    if not san_extension_present and not self_signed:
        problems.append("No Subject Alternative Name extension.")

    version = tls_version.split(" ")[0] if tls_version else None
    weak = version in WEAK_PROTOCOLS if version else False
    if weak:
        problems.append(f"Weak TLS protocol in use: {version}.")

    # The negotiated cipher was captured but never assessed. NULL, EXPORT, RC4,
    # DES and 3DES suites are broken and enable interception.
    if cipher and any(marker in cipher.upper() for marker in WEAK_CIPHER_MARKERS):
        problems.append(f"Weak cipher suite negotiated: {cipher}.")

    return TLSFinding(
        hostname=host,
        subject=subject,
        issuer=issuer,
        not_before=not_before.isoformat(timespec="seconds"),
        not_after=not_after.isoformat(timespec="seconds"),
        days_remaining=days_remaining,
        is_expired=expired,
        is_self_signed=self_signed,
        san=san[:50],
        tls_version=tls_version,
        cipher=cipher,
        weak_protocol=weak,
        problems=problems,
        hostname_valid=covers_host if san_extension_present else None,
        certificate_state=('EXPIRED' if expired else 'NOT_YET_VALID' if not_before > now else
                           'HOSTNAME_MISMATCH' if san_extension_present and not covers_host else
                           'VALID' if covers_host else 'UNKNOWN'),
        check_state='FAIL' if problems else 'UNKNOWN',
    )


async def analyse_tls(
    host: str, port: int = 443, timeout: float | None = None,
    address: str | None = None,
    detailed: bool = False,
) -> TLSFinding | None:
    """Connect over TLS, capture the peer certificate and analyse it."""
    timeout = scanner_option("tls_timeout", 6.0) if timeout is None else timeout
    ctx = ssl.create_default_context()
    # We are auditing, not verifying trust — an invalid cert is a finding, not an error.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # SECLEVEL alone does NOT lower the protocol floor: minimum_version stays
    # TLSv1_2, so a TLS 1.0-only host fails the handshake and the whole host is
    # silently dropped from the report. Both must be lowered to detect legacy TLS.
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ValueError, AttributeError):
        pass
    for ciphers in ("@SECLEVEL=0", "DEFAULT:@SECLEVEL=1", "DEFAULT"):
        try:
            ctx.set_ciphers(ciphers)
            break
        except ssl.SSLError:
            continue
    try:
        raw = await asyncio.wait_for(
            asyncio.open_connection(address or host, port, ssl=ctx, server_hostname=host),
            timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError) as exc:
        logger.debug("TLS probe failed for %s:%s — %s", host, port, exc)
        return TLSFinding(hostname=host, ip=address, port=port, check_state='UNKNOWN' if isinstance(exc, TimeoutError) else 'ERROR',
                          certificate_state='UNKNOWN' if isinstance(exc, TimeoutError) else 'ERROR', error=type(exc).__name__) if detailed else None
    reader, writer = raw
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is None:
            return TLSFinding(hostname=host, ip=address, port=port, error='No TLS session') if detailed else None
        der = ssl_object.getpeercert(binary_form=True)
        cipher = ssl_object.cipher()
        cipher_name = cipher[0] if cipher else None
        if not der:
            return TLSFinding(hostname=host, ip=address, port=port, error='No peer certificate') if detailed else None
        cert = x509.load_der_x509_certificate(der, default_backend())
        version = ssl_object.version()
        finding = analyse_certificate(host, cert, version, cipher_name)
        finding.ip, finding.port = address, port
        # A second, verified handshake distinguishes certificate inspection from
        # trust validation. Both connections use the same pinned literal IP.
        live_trusted = None
        try:
            _, verified = await asyncio.wait_for(asyncio.open_connection(address or host, port,
                ssl=ssl.create_default_context(), server_hostname=host), timeout=timeout)
            live_trusted = True
            verified_ssl = verified.get_extra_info('ssl_object')
            finding.chain_valid = True if verified_ssl and verified_ssl.getpeercert(binary_form=True) == der else None
            if finding.chain_valid is None:
                finding.error = 'Certificate changed or unavailable during trust verification'
            verified.close()
            try:
                await verified.wait_closed()
            except OSError:
                pass
            if finding.chain_valid and finding.certificate_state == 'VALID' and not finding.problems:
                finding.check_state = 'PASS'
        except ssl.SSLCertVerificationError as exc:
            live_trusted = False
            finding.chain_valid = False
            finding.check_state = 'FAIL'
            finding.error = getattr(exc, 'verify_message', None) or 'Certificate trust validation failed'
        except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
            finding.chain_valid = None
            finding.error = f'Trust verification: {type(exc).__name__}'
            if finding.check_state != 'FAIL':
                finding.check_state = 'UNKNOWN'
        if detailed:
            finding.sslyze_check = await sslyze_trust.compare(host, ssl_object, der, live_trusted)
        return finding
    except (ssl.SSLError, ValueError) as exc:
        logger.debug("Certificate parse failed for %s — %s", host, exc)
        return TLSFinding(hostname=host, ip=address, port=port, check_state='ERROR', certificate_state='ERROR', error=type(exc).__name__) if detailed else None
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass
