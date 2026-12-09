"""Technology fingerprinting from HTTP evidence alone.

Replaces WhatWeb, which is a Ruby gem needing a system install. Header and
body-pattern fingerprinting gets you the same high-value detections
(WordPress, Drupal, Joomla, React, nginx, IIS, Spring Boot, PHP, …) with zero
dependencies, and it records *why* each guess was made so a finding can be
audited later.
"""

from __future__ import annotations

from reconai.core.config import scan_config

import asyncio
import ipaddress
import logging
import re
import socket
from typing import Any

import aiohttp

from reconai.core.config import CONFIG, is_publicly_routable
from reconai.core.models import Technology, HTTPObservation

logger = logging.getLogger(__name__)


class _PinnedResolver(aiohttp.abc.AbstractResolver):
    """Resolve one target hostname only to the public addresses pre-checked."""

    def __init__(self, hostname: str, addresses: list[str]):
        self.hostname = hostname.rstrip(".").lower()
        self.addresses = [
            str(ipaddress.ip_address(address))
            for address in addresses
            if is_publicly_routable(address)
        ]
        if not self.addresses:
            raise ValueError("HTTP probing requires at least one checked public address")

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET):
        if host.rstrip(".").lower() != self.hostname:
            raise OSError("refusing to resolve a hostname outside the checked target")
        entries = []
        for address in self.addresses:
            parsed = ipaddress.ip_address(address)
            address_family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
            if family not in (socket.AF_UNSPEC, address_family):
                continue
            entries.append({
                "hostname": host,
                "host": address,
                "port": port,
                "family": address_family,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            })
        if not entries:
            raise OSError("no checked target address matches the requested address family")
        return entries

    async def close(self):
        return None


async def _read_text_limited(response: aiohttp.ClientResponse, limit: int) -> str:
    """Read at most *limit* decoded bytes from an untrusted target response."""
    body = await response.content.read(limit)
    encoding = response.charset or "utf-8"
    try:
        return body.decode(encoding, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")

# (regex, technology, version group, confidence)
_HEADER_SIGNATURES: tuple[tuple[str, str, str, int], ...] = (
    (r"^nginx(?:/([\d.]+))?", "nginx", "1", 90),
    (r"^Apache(?:/([\d.]+))?", "apache", "1", 90),
    (r"^Microsoft-IIS/([\d.]+)", "iis", "1", 95),
    (r"^cloudflare", "cloudflare", "0", 80),
    (r"^LiteSpeed", "litespeed", "0", 85),
    (r"^openresty", "openresty", "0", 85),
)

_X_POWERED = (
    (r"PHP/([\d.]+)", "php", "1", 90),
    (r"ASP\.NET", "asp.net", "0", 85),
    (r"Express", "express", "0", 80),
)

_GENERATOR_META = (
    (r"WordPress\s*([\d.]+)?", "wordpress", "1", 95),
    (r"Drupal\s*([\d.]+)?", "drupal", "1", 90),
    (r"Joomla!?\s*([\d.]+)?", "joomla", "1", 90),
    (r"TYPO3\s*([\d.]+)?", "typo3", "1", 85),
    (r"Next\.js", "next.js", "0", 80),
    (r"React", "react", "0", 60),
    (r"Vue\.js", "vue.js", "0", 70),
    (r"Angular", "angular", "0", 70),
    (r"Bootstrap\s*([\d.]+)?", "bootstrap", "1", 75),
    (r"Gatsby", "gatsby", "0", 75),
    (r"Nuxt", "nuxt", "0", 75),
)

# Cookie names are a strong, cheap signal.
_COOKIE_SIGNATURES = (
    ("wordpress_logged_in", "wordpress", 90),
    ("PHPSESSID", "php", 85),
    ("JSESSIONID", "java", 85),
    ("ASP.NET_SessionId", "asp.net", 90),
    ("laravel_session", "laravel", 90),
    ("csrftoken", "django", 75),
    ("connect.sid", "express", 80),
    ("_cfduid", "cloudflare", 70),
    ("__cfduid", "cloudflare", 70),
    ("__Host-", "modern-web-framework", 50),
)

# Paths that reveal a technology. Each carries (path, tech, confidence, marker).
# `marker` MUST be a string that appears in the response body. Status alone is
# not evidence: a site that 302s everything (any SSO portal) or 200s everything
# (`try_files $uri /index.html`) would otherwise be reported as running all 13.
_PATH_SIGNATURES: tuple[tuple[str, str, int, str], ...] = (
    ("/wp-login.php", "wordpress", 95, r"user_login|wp-login|wordpress"),
    ("/wp-content/", "wordpress", 90, r"wp-content|wp-includes"),
    ("/wp-includes/", "wordpress", 90, r"wp-includes|wp-content"),
    ("/user/login", "drupal", 80, r"drupal|user_login|form_build_id"),
    ("/administrator/", "joomla", 85, r"joomla|com_content|option=com_login"),
    ("/actuator/health", "spring-boot", 90, r'"status"\s*:\s*"(UP|DOWN)"|spring'),
    ("/actuator/env", "spring-boot", 95, r'"propertySources"|activeProfiles|spring'),
    ("/.env", "exposed-dotenv", 95, r"APP_KEY=|DB_PASSWORD=|AWS_SECRET|AZURE_|_SECRET_KEY="),
    ("/phpmyadmin/", "phpmyadmin", 85, r"phpmyadmin|pma_|mysqli"),
    ("/server-status", "apache-status", 80, r"Apache Server Status|server-status"),
    ("/.git/config", "exposed-git", 95, r"\[core\]|repositoryformatversion|filemode"),
    ("/graphql", "graphql", 70, r"__schema|\"data\"\s*:"),
)

_HTTP_PORT_SCHEMES = {
    443: "https", 8443: "https",
    80: "http", 8080: "http", 8000: "http", 8008: "http",
    3000: "http", 5000: "http", 8888: "http", 9000: "http", 9090: "http",
}


def _http_candidates(ports: list[int] | None) -> list[tuple[str, int]]:
    """Return detected web ports in preferred order, with standard fallbacks."""
    if ports is None:
        return [("https", 443), ("http", 80)]
    preferred = (443, 8443, 80, 8080, 8000, 8008, 3000, 5000, 8888, 9000, 9090)
    candidates = [(_HTTP_PORT_SCHEMES[p], p) for p in preferred if p in ports]
    return candidates


def _match_version(pattern: str, text: str) -> str | None:
    match = re.search(pattern, text, re.IGNORECASE)
    if not match:
        return None
    return next((g for g in match.groups() if g), None)


def fingerprint_headers(headers: Any, cookies: dict[str, str] | None = None) -> list[Technology]:
    """Derive technologies from response headers and cookies."""
    out: list[Technology] = []
    seen: set[str] = set()

    def add(name: str, version: str | None, confidence: int, evidence: str) -> None:
        key = name.lower()
        if key in seen:
            return
        seen.add(key)
        out.append(Technology(name=name, version=version, confidence=confidence, evidence=evidence))

    lowered = {k.lower(): v for k, v in dict(headers).items()}

    server = lowered.get("server", "")
    for pattern, name, group, conf in _HEADER_SIGNATURES:
        if re.search(pattern, server, re.IGNORECASE):
            add(name, _match_version(pattern, server), conf, f"Server: {server}")
            break

    powered = lowered.get("x-powered-by", "")
    for pattern, name, group, conf in _X_POWERED:
        if re.search(pattern, powered, re.IGNORECASE):
            add(name, _match_version(pattern, powered), conf, f"X-Powered-By: {powered}")
            break

    # Every matching cookie counts: a PHP site running WordPress sets both
    # PHPSESSID and wordpress_logged_in, and each is independent evidence.
    # add() already ignores a technology that was detected earlier.
    for name, tech, conf in _COOKIE_SIGNATURES:
        if cookies and any(name.lower() in c.lower() for c in cookies):
            add(tech, None, conf, f"Cookie: {name}")

    return out


def fingerprint_body(body: str, headers: Any = None) -> list[Technology]:
    """Derive technologies from the <meta name="generator"> tag and asset paths.

    Version extraction is deliberately restricted to a real generator meta tag.
    Scanning the whole body for "WordPress 3.9" would happily match a sentence in
    a blog post and produce a confident, wrong CPE — which then returns a decade
    of CVEs that do not apply to the site actually running.
    """
    out: list[Technology] = []
    seen: set[str] = set()

    def add(name: str, version: str | None, confidence: int, evidence: str) -> None:
        key = name.lower()
        if key in seen:
            return
        seen.add(key)
        out.append(Technology(name=name, version=version, confidence=confidence, evidence=evidence))

    lowered_headers = {k.lower(): v for k, v in dict(headers or {}).items()}
    server = lowered_headers.get("server", "")

    # The only trustworthy place to read a CMS version from.
    generator = ""
    meta = re.search(
        r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']",
        body, re.IGNORECASE,
    ) or re.search(
        r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']generator[\"']",
        body, re.IGNORECASE,
    )
    if meta:
        generator = meta.group(1)
        for pattern, name, _group, conf in _GENERATOR_META:
            if re.search(pattern, generator, re.IGNORECASE):
                add(name, _match_version(pattern, generator), conf,
                    f'<meta name="generator" content="{generator[:60]}">')
                break

    # Version-free, path-based detection is still reliable evidence.
    if re.search(r"/sites/default/files/", body):
        add("drupal", None, 75, "asset path /sites/default/files/")
    if re.search(r"/media/system/js/", body):
        add("joomla", None, 75, "asset path /media/system/js/")
    if re.search(r"/wp-content/|/wp-includes/", body):
        add("wordpress", None, 85, "asset path /wp-content/ or /wp-includes/")
    # Framework bundles: presence only, never a version.
    haystack = f"{server}\n{body}"
    for pattern, name, _group, conf in _GENERATOR_META:
        if name in seen or name in ("wordpress", "drupal", "joomla", "typo3"):
            continue
        if re.search(pattern, haystack, re.IGNORECASE):
            add(name, None, max(40, conf - 25), f"asset marker: {name}")

    return out


async def _probe_path(session: aiohttp.ClientSession, base: str, spec: tuple) -> tuple:
    """Fetch a candidate path; return (path, tech, conf, marker, status, body).

    Redirects are NOT followed: a 302 to a login page is precisely the false
    positive this guards against, so following it would defeat the check.
    """
    path, tech, conf, marker = spec
    try:
        # ssl=False matches the landing-page request in fingerprint_host. Trust
        # and hostname problems are reported by the TLS collector; verifying
        # here made every path check fail on self-signed or expired HTTPS
        # sites, hiding exposures such as /.git/config on exactly those hosts.
        async with session.get(base + path, allow_redirects=False, ssl=False) as resp:
            body = ""
            if resp.status == 200:
                body = await _read_text_limited(resp, 20_000)
            return path, tech, conf, marker, resp.status, body
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return path, tech, conf, marker, None, ""


async def fingerprint_paths(
    session: aiohttp.ClientSession, base_url: str, errors: list[str] | None = None
) -> list[Technology]:
    """Probe technology-revealing paths concurrently.

    A detection requires BOTH a 200 response AND the technology's own marker in
    the body. Status codes alone are never sufficient — see _PATH_SIGNATURES.
    """
    results = await asyncio.gather(
        *(_probe_path(session, base_url, spec) for spec in _PATH_SIGNATURES)
    )
    out: list[Technology] = []
    for path, tech, conf, marker, status, body in results:
        if status is None and errors is not None:
            errors.append(f'{path}: HTTP response unavailable')
        # 401/403 prove a path exists but reveal nothing about the stack, and a
        # 3xx is an auth bounce. Neither is evidence of anything.
        if status != 200:
            continue
        if not re.search(marker, body, re.IGNORECASE):
            continue
        out.append(
            Technology(name=tech, confidence=conf,
                       evidence=f"{path} -> HTTP 200 + content marker")
        )
    return out


async def fingerprint_host(
    hostname: str, ports: list[int] | None = None,
    addresses: list[str] | None = None,
    observations: list[HTTPObservation] | None = None,
) -> tuple[list[Technology], int | None, str | None, str | None]:
    """Fingerprint one host over HTTP/HTTPS.

    Returns (technologies, http_status, title, server_header).
    """
    candidates = _http_candidates(ports)
    collected = []

    timeout = aiohttp.ClientTimeout(total=scan_config(CONFIG).http_timeout)
    connector = (
        aiohttp.TCPConnector(resolver=_PinnedResolver(hostname, addresses), use_dns_cache=False)
        if addresses is not None else None
    )
    async with aiohttp.ClientSession(
        timeout=timeout, headers={"User-Agent": scan_config(CONFIG).user_agent}, connector=connector
    ) as session:
        for scheme, port in candidates:
            default_port = 443 if scheme == "https" else 80
            base = f"{scheme}://{hostname}" + ("" if port == default_port else f":{port}")
            try:
                # Never follow a target-controlled Location header. A public
                # host can redirect to loopback/private addresses; following
                # it turns a passive fingerprint request into an SSRF probe.
                async with session.get(base, allow_redirects=False, ssl=False) as resp:
                    status = resp.status
                    server = resp.headers.get("Server")
                    body = await _read_text_limited(resp, 200_000)
                    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                    title = title_match.group(1).strip()[:200] if title_match else None
                    # fingerprint_headers inspects cookie *names*. Passing
                    # dict(resp.cookies.keys()) is invalid because keys are
                    # bare strings rather than key/value pairs, and crashes
                    # the whole host probe whenever a server sets a cookie.
                    cookies = dict.fromkeys(resp.cookies.keys(), "")

                    techs = fingerprint_headers(resp.headers, cookies)
                    for t in fingerprint_body(body, resp.headers):
                        if t.name.lower() not in {x.name.lower() for x in techs}:
                            techs.append(t)
                    technology_errors = []
                    for t in await fingerprint_paths(session, base, errors=technology_errors):
                        if t.name.lower() not in {x.name.lower() for x in techs}:
                            techs.append(t)
                    for item in techs:
                        item.hostname, item.port = hostname, port
                        item.ip = addresses[0] if addresses and len(addresses) == 1 else None
                    if observations is not None:
                        observations.append(HTTPObservation(hostname=hostname, ip=addresses[0] if addresses and len(addresses) == 1 else None,
                            port=port, scheme=scheme, status=status, title=title, check_state='PASS',
                            technology_check_state='UNKNOWN' if technology_errors else 'PASS', technology_errors=technology_errors,
                            headers={str(k).lower(): str(v)[:4096] for k, v in list(resp.headers.items())[:128] if k.lower() != 'set-cookie'},
                            cookie_names=list(cookies)))
                    collected.append((techs, status, title, server))
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                if observations is not None:
                    observations.append(HTTPObservation(hostname=hostname, port=port, scheme=scheme,
                        ip=addresses[0] if addresses and len(addresses) == 1 else None,
                        check_state='UNKNOWN' if isinstance(exc, asyncio.TimeoutError) else 'ERROR', error=type(exc).__name__))
                continue
    if collected:
        first = collected[0]
        return [t for entry in collected for t in entry[0]], *first[1:]
    return [], None, None, None
