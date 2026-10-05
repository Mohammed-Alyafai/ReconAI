"""Concurrent TCP port scanning and service identification.

Replaces python-nmap: a raw-socket scanner needs a system binary and privileged
sockets, neither of which works on shared or PaaS hosts. For an external
surface scan, a connect scan over a curated port list is both sufficient and
far easier to deploy.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from typing import Iterable

from reconai.core.config import CONFIG
from reconai.core.models import PortFinding

logger = logging.getLogger(__name__)

# Banner grabs only pay off for services that announce themselves.
_BANNER_PORTS = {21: b"220", 22: None, 25: b"220", 110: b"220", 143: b"220",
                 3306: None, 5432: None, 6379: None}

# Version hints extracted from banners, keyed loosely by service name.
# The trailing `p\d+` matters: OpenSSH ships portable builds like 9.6p1, and
# dropping the suffix reports a version that does not exist.
_VERSION_PATTERNS = (
    ("nginx", r"nginx[/ ]([\d.]+)"),
    ("apache", r"Apache[/ ]([\d.]+)"),
    ("iis", r"Microsoft-IIS[/ ]([\d.]+)"),
    ("openssh", r"OpenSSH[_/]([\d.]+(?:p\d+)?)"),
    ("vsftpd", r"vsFTPd\s?([\d.]+)"),
    ("proftpd", r"ProFTPD\s?([\d.]+)"),
    ("openssh", r"OpenSSH[_/]([\d.]+)"),  # fallback without the pN suffix
    ("mysql", r"([\d.]+)-MariaDB|([\d.]+)-MySQL"),
)

_SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 465: "smtps", 587: "submission", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker-api",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 5000: "http-alt",
    5432: "postgres", 5900: "vnc", 6379: "redis", 8000: "http-alt",
    8008: "http-alt", 8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch", 27017: "mongodb",
}


# Generic ports where the banner/product name is strictly more informative than
# the transport. Everywhere else the port-derived name wins.
_TRANSPORT_PORTS = {80: {"http"}, 443: {"https"}, 8080: {"http-proxy"},
                    8000: {"http-alt"}, 8008: {"http-alt"}, 8443: {"https-alt"},
                    8888: {"http-alt"}, 9000: {"http-alt"}, 9090: {"http-alt"},
                    3000: {"http-alt"}, 5000: {"http-alt"}}


def guess_service(port: int, banner: str | None = None) -> tuple[str | None, str | None]:
    """Return (service, version).

    For generic HTTP ports the banner wins: port 80 is only ever "http" as a
    transport, while "nginx" is the answer a report actually needs. For
    well-defined ports (22, 3306, 6379) the port name is authoritative and the
    banner contributes only a version, so an implementation string such as
    "OpenSSH" never overwrites the service "ssh".
    """
    name = _SERVICE_NAMES.get(port)
    if not banner:
        return name, None

    import re

    banner_product = None
    banner_version = None
    for service, pattern in _VERSION_PATTERNS:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            banner_product = service
            banner_version = next((g for g in match.groups() if g), None)
            break

    if name is None or name in _TRANSPORT_PORTS.get(port, set()):
        if banner_product:
            return banner_product, banner_version
        lowered = banner.lower()
        if "ssh" in lowered:
            return "ssh", None
        if "http" in lowered:
            return "http", None
        return name, None

    return name, banner_version


async def grab_banner(host: str, port: int, timeout: float) -> str | None:
    """Read an initial service banner if the protocol offers one."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        # Some services speak first (SMTP/FTP/POP3); others need a nudge.
        if port in _BANNER_PORTS and _BANNER_PORTS[port]:
            writer.write(_BANNER_PORTS[port] + b"\r\n")
            await writer.drain()
        if port in (22, 80, 443, 3306, 5432):
            # Binary/handshake protocols: don't wait on a banner we'll misparse.
            return None
        data = await asyncio.wait_for(reader.read(256), timeout=timeout)
        return data.decode("utf-8", errors="replace").strip() or None
    except (OSError, asyncio.TimeoutError):
        return None
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass


async def scan_host(
    host: str,
    ports: Iterable[int] | None = None,
    timeout: float | None = None,
    concurrency: int | None = None,
    grab: bool = True,
) -> list[PortFinding]:
    """Connect-scan *host* over *ports*; returns only open ports."""
    ports = tuple(ports or CONFIG.scan_ports)
    timeout = timeout or CONFIG.connect_timeout
    semaphore = asyncio.Semaphore(concurrency or CONFIG.max_concurrency)
    results: list[PortFinding] = []

    async def probe(port: int) -> None:
        async with semaphore:
            try:
                conn = asyncio.open_connection(host, port)
                reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            except (OSError, asyncio.TimeoutError):
                return  # closed or filtered — indistinguishable, and that's fine
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            try:
                banner = await grab_banner(host, port, timeout) if grab and port in _BANNER_PORTS else None
                service, version = guess_service(port, banner)
            except Exception:  # noqa: BLE001 - a banner quirk must not lose the open port
                banner, service, version = None, _SERVICE_NAMES.get(port), None
            results.append(
                PortFinding(host=host, port=port, state="open", service=service,
                            version=version, banner=banner)
            )

    # return_exceptions: without it one unexpected error inside a probe
    # propagates through gather and discards EVERY result for that host, turning
    # a single bad port into a false "no open ports" report.
    await asyncio.gather(*(probe(p) for p in ports), return_exceptions=True)
    return sorted(results, key=lambda f: f.port)


async def probe_https_tls_version(host: str, port: int = 443, timeout: float = 3.0) -> str | None:
    """Best-effort TLS version + cipher for an HTTPS port."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            return None
        cipher = ssl_obj.cipher()
        return f"{ssl_obj.version()} / {cipher[0] if cipher else 'unknown'}"
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass