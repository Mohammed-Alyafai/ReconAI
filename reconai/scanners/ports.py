"""Concurrent TCP port scanning and service identification.

Replaces python-nmap: a raw-socket scanner needs a system binary and privileged
sockets, neither of which works on shared or PaaS hosts. For an external
surface scan, a connect scan over a curated port list is both sufficient and
far easier to deploy.
"""

from __future__ import annotations

from reconai.core.config import scan_config

import asyncio
import ipaddress
import logging
import math
import ssl
from typing import Iterable

from reconai.core.config import CONFIG, is_publicly_routable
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
    ("mariadb", r"([\d.]+)-MariaDB"),
    ("mysql", r"([\d.]+)-MySQL"),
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
    well-known ports (22, 3306, 6379) the port name remains a low-confidence
    hint; a compatible banner contributes a version, so an implementation such as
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

    compatible = {'ssh': {'openssh'}, 'ftp': {'vsftpd', 'proftpd'}, 'mysql': {'mysql', 'mariadb'}}
    return name, banner_version if banner_product in compatible.get(name, {name}) else None


async def grab_banner(host: str, port: int, timeout: float) -> str | None:
    """Read an initial service banner if the protocol offers one."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        # Only read services that speak first; do not send speculative commands.
        if port in (80, 443, 3306, 5432):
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
    addresses: Iterable[str] | None = None,
    errors: list[str] | None = None,
    observations: list[PortFinding] | None = None,
) -> list[PortFinding]:
    """Connect-scan checked public *addresses* while retaining the host label.

    The orchestrator passes the DNS answers it already validated. Connecting
    to those literals prevents a second DNS lookup from being rebound to a
    private address between validation and the active probes.
    """
    raw_ports = scan_config(CONFIG).scan_ports if ports is None else ports
    try:
        ports = tuple(dict.fromkeys(raw_ports))
    except TypeError as exc:
        raise ValueError("ports must be an iterable of TCP port numbers") from exc
    if any(
        isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
        for port in ports
    ):
        raise ValueError("ports must contain whole numbers between 1 and 65535")

    timeout = scan_config(CONFIG).connect_timeout if timeout is None else timeout
    try:
        timeout = float(timeout) if not isinstance(timeout, bool) else math.nan
    except (OverflowError, TypeError, ValueError):
        timeout = math.nan
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")
    concurrency = scan_config(CONFIG).max_concurrency if concurrency is None else concurrency
    if isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency < 1:
        raise ValueError("concurrency must be a positive whole number")
    semaphore = asyncio.Semaphore(concurrency)
    results: list[PortFinding] = []
    # Failed probes are summarised per (address, state, reason): one line per
    # address instead of one per port. Every port is still kept in
    # `observations`, so no evidence is lost, only repeated error text.
    failed: dict[tuple[str, str, str], list[int]] = {}
    if not ports:
        return results
    if addresses is None:
        targets = (host,)
    else:
        public_targets = []
        for address in addresses:
            try:
                literal = str(ipaddress.ip_address(address))
                if is_publicly_routable(literal):
                    public_targets.append(literal)
            except ValueError:
                continue
        targets = tuple(dict.fromkeys(public_targets))
        if not targets:
            return results

    async def probe(connect_host: str, port: int) -> None:
        async with semaphore:
            try:
                conn = asyncio.open_connection(connect_host, port)
                reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            except ConnectionRefusedError:
                if observations is not None:
                    observations.append(PortFinding(host=host, ip=connect_host, port=port, state='closed', confidence=100))
                return
            except (OSError, asyncio.TimeoutError) as exc:
                state = 'unknown' if isinstance(exc, (asyncio.TimeoutError, TimeoutError)) else 'error'
                reason = type(exc).__name__
                # 101/113: Linux; 10051/10065: Winsock; 1231/1232: the Windows
                # ERROR_NETWORK_UNREACHABLE / ERROR_HOST_UNREACHABLE codes that
                # asyncio raises (as errno 22) when there is no route, e.g. no IPv6.
                if getattr(exc, 'errno', None) in {101, 113, 10051, 10065} or getattr(exc, 'winerror', None) in {10051, 10065, 1231, 1232}:
                    family = 'IPv6' if ':' in connect_host else 'IPv4'
                    reason = f'{family} network unreachable from this scanner; coverage incomplete'
                if observations is not None:
                    observations.append(PortFinding(host=host, ip=connect_host, port=port, state=state, confidence=0, error=reason))
                failed.setdefault((connect_host, state, reason), []).append(port)
                return
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            try:
                banner = await grab_banner(connect_host, port, timeout) if grab and port in _BANNER_PORTS else None
                service, version = guess_service(port, banner)
            except Exception:  # noqa: BLE001 - a banner quirk must not lose the open port
                banner, service, version = None, _SERVICE_NAMES.get(port), None
            results.append(
                PortFinding(host=host, port=port, state="open", service=service,
                            version=version, banner=banner, ip=connect_host,
                            confidence=85 if banner and version else 30,
                            source='service-banner' if banner and version else 'tcp-connect')
            )
            if observations is not None:
                observations.append(results[-1])

    # return_exceptions: without it one unexpected error inside a probe
    # propagates through gather and discards EVERY result for that host, turning
    # a single bad port into a false "no open ports" report.
    probe_specs = [(target, port) for target in targets for port in ports]
    outcomes = await asyncio.gather(
        *(probe(target, port) for target, port in probe_specs),
        return_exceptions=True,
    )
    for (target, port), outcome in zip(probe_specs, outcomes):
        if isinstance(outcome, BaseException):
            # Cancellation and process-level exceptions must retain their
            # normal control flow; only isolate ordinary probe failures.
            if not isinstance(outcome, Exception):
                raise outcome
            message = f"Port {port} probe on {target} failed: {outcome}"
            logger.warning(message)
            if errors is not None:
                errors.append(message)
            if observations is not None:
                observations.append(PortFinding(host=host, ip=target, port=port, state='error', confidence=0, error=type(outcome).__name__))
    if errors is not None:
        for (address, state, reason), failed_ports in sorted(failed.items()):
            listed = ', '.join(map(str, sorted(failed_ports)))
            errors.append(f'{address}: {len(failed_ports)} port(s) {state} ({reason}): {listed}')
    unique ={(finding.ip, finding.port, finding.protocol): finding for finding in results}
    return sorted(unique.values(), key=lambda f: f.port)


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
