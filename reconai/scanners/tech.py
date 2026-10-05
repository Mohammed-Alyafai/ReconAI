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
        async with session.get(base + path, allow_redirects=False) as resp:
            body = ""
            if resp.status == 200:
                body = (await resp.text(errors="replace"))[:20_000]
            return path, tech, conf, marker, resp.status, body
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return path, tech, conf, marker, None, ""


async def fingerprint_paths(
    session: aiohttp.ClientSession, base_url: str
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