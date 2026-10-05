"""Technology fingerprinting from HTTP evidence alone.

Replaces WhatWeb, which is a Ruby gem needing a system install. Header and
body-pattern fingerprinting gets you the same high-value detections
(WordPress, Drupal, Joomla, React, nginx, IIS, Spring Boot, PHP, …) with zero
dependencies, and it records *why* each guess was made so a finding can be
audited later.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

import aiohttp

from reconai.core.config import CONFIG
from reconai.core.models import Technology

logger = logging.getLogger(__name__)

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

# Paths that return 200/30x on specific stacks. Probed with HEAD/GET.
_PATH_SIGNATURES: tuple[tuple[str, str, int], ...] = (
    ("/wp-login.php", "wordpress", 95),
    ("/wp-content/", "wordpress", 90),
    ("/wp-includes/", "wordpress", 90),
    ("/user/login", "drupal", 80),
    ("/administrator/", "joomla", 85),
    ("/actuator/health", "spring-boot", 90),
    ("/actuator/env", "spring-boot", 95),
    ("/.env", "exposed-dotenv", 95),
    ("/phpmyadmin/", "phpmyadmin", 85),
    ("/server-status", "apache-status", 80),
    ("/.git/config", "exposed-git", 95),
    ("/api/", "api-endpoint", 40),
    ("/graphql", "graphql", 70),
)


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

    for name, tech, conf in _COOKIE_SIGNATURES:
        if cookies and any(name.lower() in c.lower() for c in cookies):
            add(tech, None, conf, f"Cookie: {name}")
            break

    return out


def fingerprint_body(body: str, headers: Any = None) -> list[Technology]:
    """Derive technologies from <meta generator>, script tags and framework markers."""
    out: list[Technology] = []
    seen: set[str] = set()

    def add(name: str, version: str | None, confidence: int, evidence: str) -> None:
        key = name.lower()
        if key in seen:
            return
        seen.add(key)
        out.append(Technology(name=name, version=version, confidence=confidence, evidence=evidence))

    lowered_headers = {k.lower(): v for k, v in dict(headers or {}).items()}
    haystack = f"{lowered_headers.get('server', '')}\n{body}"

    for pattern, name, group, conf in _GENERATOR_META:
        match = re.search(pattern, body, re.IGNORECASE)
        if match:
            add(name, _match_version(pattern, body), conf, f"meta/generator marker: {match.group(0)[:60]}")
            continue
        # Framework markers often appear only as asset paths.
        if re.search(pattern, haystack, re.IGNORECASE):
            add(name, None, max(40, conf - 25), f"asset marker: {name}")

    # Drupal sets a distinctive generator; Joomla exposes API in script paths.
    if re.search(r"/sites/default/files/", body):
        add("drupal", None, 75, "asset path /sites/default/files/")
    if re.search(r"/media/system/js/", body):
        add("joomla", None, 75, "asset path /media/system/js/")

    return out


async def _probe_path(session: aiohttp.ClientSession, base: str, path: str) -> int | None:
    try:
        async with session.get(base + path, allow_redirects=False) as resp:
            return resp.status
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return None


async def fingerprint_paths(
    session: aiohttp.ClientSession, base_url: str
) -> list[Technology]:
    """Probe technology-revealing paths concurrently."""
    results = await asyncio.gather(
        *(_probe_path(session, base_url, path) for path, _, _ in _PATH_SIGNATURES)
    )
    out: list[Technology] = []
    for (path, tech, conf), status in zip(_PATH_SIGNATURES, results):
        # 401/403 still proves the path exists on that stack.
        if status is not None and (200 <= status < 400 or status in (401, 403)):
            out.append(
                Technology(name=tech, confidence=conf, evidence=f"{path} -> HTTP {status}")
            )
    return out


async def fingerprint_host(
    hostname: str, ports: list[int] | None = None
) -> tuple[list[Technology], int | None, str | None, str | None]:
    """Fingerprint one host over HTTP/HTTPS.

    Returns (technologies, http_status, title, server_header).
    """
    scheme_port = 443 if (ports and 443 in ports) else (80 if ports and 80 in ports else None)
    candidates = []
    if scheme_port == 443:
        candidates = [("https", 443), ("http", 80)]
    elif scheme_port == 80:
        candidates = [("http", 80)]
    else:
        candidates = [("https", 443), ("http", 80)]

    timeout = aiohttp.ClientTimeout(total=CONFIG.http_timeout)
    async with aiohttp.ClientSession(
        timeout=timeout, headers={"User-Agent": CONFIG.user_agent}
    ) as session:
        for scheme, port in candidates:
            base = f"{scheme}://{hostname}" + ("" if port in (80, 443) else f":{port}")
            try:
                async with session.get(base, allow_redirects=True, ssl=False) as resp:
                    status = resp.status
                    server = resp.headers.get("Server")
                    body = await resp.text(errors="replace")
                    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                    title = title_match.group(1).strip()[:200] if title_match else None
                    cookies = resp.cookies.keys()

                    techs = fingerprint_headers(resp.headers, dict(cookies))
                    for t in fingerprint_body(body[:200_000], resp.headers):
                        if t.name.lower() not in {x.name.lower() for x in techs}:
                            techs.append(t)
                    for t in await fingerprint_paths(session, base):
                        if t.name.lower() not in {x.name.lower() for x in techs}:
                            techs.append(t)

                    if 200 <= status < 400:
                        return techs, status, title, server
            except (aiohttp.ClientError, asyncio.TimeoutError):
                continue
    return [], None, None, None