"""Subdomain discovery from Certificate Transparency logs.

crt.sh needs no API key and has no rate limit, which makes it the one source
that works everywhere. Its real value for an attack-surface tool: it surfaces
hosts that were certified years ago and quietly forgotten — exactly the asset
an organisation does not know it has.
"""

from __future__ import annotations

from reconai.core.config import scan_config, scanner_option

import asyncio
import json
import logging
import re
from urllib.parse import quote

import aiohttp

from reconai.core.config import CONFIG
from reconai.core.models import Asset

logger = logging.getLogger(__name__)

_MAX_CT_RESPONSE_BYTES = 16 * 1024 * 1024

# Wildcards ("*.example.com") are not real hosts.
_WILDCARD = re.compile(r"^\*\.")
# crt.sh returns entries for unrelated domains occasionally; keep it strict.
_VALID_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def _clean_name(raw: str) -> str:
    """Normalise one crt.sh name field into a bare hostname."""
    name = raw.strip().lower().rstrip(".")
    name = _WILDCARD.sub("", name)
    # Strip a leading wildcard label that survived, e.g. "www.*.example.com".
    name = re.sub(r"^[^.]+\.\*", "", name)
    return name


def parse_crtsh(payload: list[dict], domain: str) -> list[Asset]:
    """Turn crt.sh JSON rows into deduplicated Asset records."""
    if not isinstance(payload, list):
        return []
    seen: dict[str, Asset] = {}
    for row in payload:
        if not isinstance(row, dict):
            continue
        for field_name in ("name_value", "common_name"):
            value = row.get(field_name)
            if not value:
                continue
            # name_value can hold newline-separated SANs.
            for candidate in str(value).splitlines():
                host = _clean_name(candidate)
                if not host or not _VALID_HOST.match(host):
                    continue
                # Only keep hosts at or under the target domain — a CT entry may
                # reference a completely unrelated organisation.
                if host != domain and not host.endswith("." + domain):
                    continue
                asset = seen.setdefault(host, Asset(hostname=host, source="crtsh"))
                entry = {'source': 'crtsh', 'certificate_id': str(row.get('id', '')), 'name': str(candidate), 'wildcard': '*' in candidate}
                if entry not in asset.discovery_evidence:
                    asset.discovery_evidence.append(entry)
    return list(seen.values())


async def _read_ct_rows(response, source: str) -> list[dict]:
    """Read a bounded decoded JSON response from a CT data provider."""
    content_length = response.content_length
    if content_length is not None and content_length > _MAX_CT_RESPONSE_BYTES:
        raise RuntimeError(f"{source} response exceeds the 16 MiB safety limit")
    body = await response.content.read(_MAX_CT_RESPONSE_BYTES + 1)
    if len(body) > _MAX_CT_RESPONSE_BYTES:
        raise RuntimeError(f"{source} response exceeds the 16 MiB safety limit")
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"{source} returned invalid JSON") from exc
    if not isinstance(payload, list):
        raise RuntimeError(f"{source} returned an unexpected payload shape")
    return payload


async def enumerate_crtsh(
    domain: str, timeout: int | None = None, attempts: int = 3, backoff: float = 2.0
) -> list[Asset]:
    """Query crt.sh for every certificate issued for *domain*.

    crt.sh is a free volunteer-run service and returns 502/503 under load often
    enough that a single attempt is not reliable — hence the retry ladder. An
    empty asset list after every attempt is a legitimate result (a domain with
    no CT history), so only a total failure raises.
    """
    url = f"{scan_config(CONFIG).crtsh_url}?q={quote('%.' + domain)}&output=json"
    timeout = timeout or scan_config(CONFIG).http_timeout * 2  # crt.sh is often slow
    last_error: Exception | None = None

    for attempt in range(1, attempts + 1):
        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=timeout),
                headers={"User-Agent": scan_config(CONFIG).user_agent},
            ) as session:
                async with session.get(url) as resp:
                    if resp.status != 200:
                        raise RuntimeError(f"crt.sh returned HTTP {resp.status}")
                    payload = await _read_ct_rows(resp, "crt.sh")
            logger.info("crt.sh: %d certificate rows for %s", len(payload), domain)
            return parse_crtsh(payload, domain)
        except Exception as exc:  # noqa: BLE001 - retried below
            last_error = exc
            if attempt < attempts:
                wait = backoff * attempt
                logger.info("crt.sh attempt %d/%d failed (%s); retrying in %.1fs",
                            attempt, attempts, exc, wait)
                await asyncio.sleep(wait)

    raise RuntimeError(f"crt.sh failed after {attempts} attempts: {last_error}")


# Cert Spotter (SSLabs) reads the same CT logs. It needs no API key for basic
# use and, unlike crt.sh, is reliably up — so it backs crt.sh up rather than
# the other way round. Both are queried because they index on different
# schedules and each surfaces hosts the other misses.
_CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"


def parse_certspotter(payload: list[dict], domain: str) -> list[Asset]:
    """Turn Cert Spotter issuance rows into deduplicated Asset records."""
    if not isinstance(payload, list):
        return []
    seen: dict[str, Asset] = {}
    for row in payload:
        if not isinstance(row, dict):
            continue
        candidates = row.get("dns_names", [])
        if not isinstance(candidates, list):
            continue
        for candidate in candidates:
            host = _clean_name(str(candidate))
            if not host or not _VALID_HOST.match(host):
                continue
            if host != domain and not host.endswith("." + domain):
                continue
            asset = seen.setdefault(host, Asset(hostname=host, source="certspotter"))
            entry = {'source': 'certspotter', 'certificate_id': str(row.get('id', '')), 'name': str(candidate), 'wildcard': '*' in str(candidate)}
            if entry not in asset.discovery_evidence:
                asset.discovery_evidence.append(entry)
    return list(seen.values())


async def enumerate_certspotter(
    domain: str, timeout: int | None = None, attempts: int = 2
) -> list[Asset]:
    """Query Cert Spotter for certificates issued under *domain*."""
    params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
    query = "&".join(f"{k}={v}" for k, v in params.items())
    url = f"{_CERTSPOTTER_URL}?{query}"
    timeout = timeout or scan_config(CONFIG).http_timeout * 2
    last_error: Exception | None = None

    for attempt in range(1, attempts + 1):
        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=timeout),
                headers={"User-Agent": scan_config(CONFIG).user_agent},
            ) as session:
                async with session.get(url) as resp:
                    if resp.status != 200:
                        raise RuntimeError(f"Cert Spotter returned HTTP {resp.status}")
                    payload = await _read_ct_rows(resp, "Cert Spotter")
            logger.info("certspotter: %d issuance rows for %s", len(payload), domain)
            return parse_certspotter(payload, domain)
        except Exception as exc:  # noqa: BLE001 - retried below
            last_error = exc
            if attempt < attempts:
                await asyncio.sleep(1.5 * attempt)
    raise RuntimeError(f"Cert Spotter failed after {attempts} attempts: {last_error}")


async def enumerate_subdomains(domain: str) -> tuple[list[Asset], list[str]]:
    """Discover subdomains from every CT source that responds.

    Returns (assets, errors). A source being down is recorded, not fatal — the
    remaining sources still produce a usable asset list.
    """
    assets: list[Asset] = []
    errors: list[str] = []

    ct_results = await asyncio.gather(
        enumerate_crtsh(domain), enumerate_certspotter(domain), return_exceptions=True
    )
    for label, outcome in zip(("crt.sh", "Cert Spotter"), ct_results):
        if isinstance(outcome, Exception):
            errors.append(f"{label}: {outcome}")
            logger.warning("%s unavailable: %s", label, outcome)
        else:
            assets.extend(outcome)

    if not assets and errors:
        raise RuntimeError("; ".join(errors))
    return assets, errors


# A small wordlist of common subdomains. Active brute-force is opt-in: it sends
# DNS queries to names that may not exist, which is noisier than CT lookup.
COMMON_WORDS = (
    "www mail ftp dev staging stage test demo api app portal vpn remote ssh git "
    "jenkins ci cd build deploy admin administrator manage cpanel whm autoconfig "
    "autodiscover m imap pop pop3 smtp webmail ns1 ns2 dns dns1 blog shop store "
    "support help docs doc internal intranet extranet beta alpha new old backup "
    "db database mysql postgres redis elastic monitor grafana kibana log logs "
    "auth sso id identity oauth login account accounts billing payment pay secure "
    "gateway proxy firewall mail2 email cloud cdn static assets img image images "
    "media files upload downloads repo registry nexus artifactory"
).split()


class EnumerationResults(list):
    """Keep wildcard coverage even when enumeration produces no names."""
    wildcard_status = 'UNKNOWN'


async def bruteforce_subdomains(
    domain: str, words: list[str] | None = None, max_concurrency: int = 40, target_guard=None
) -> list[Asset]:
    """Resolve common subdomain names; only live ones are returned."""
    import dns.asyncresolver

    words = words or COMMON_WORDS
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = scanner_option("dns_timeout", 3)
    resolver.lifetime = scanner_option("dns_lifetime", 3)
    nameservers = scanner_option("resolver_nameservers", None)
    if nameservers is not None:
        resolver.nameservers = nameservers
    semaphore = asyncio.Semaphore(max_concurrency)
    found = EnumerationResults()

    # Three unpredictable controls, bounded by existing resolver timeouts.
    # Unknown controls stop enumeration rather than asserting absence.
    import uuid
    import dns.resolver
    signatures = []
    for _ in range(3):
        control = f'reconai-{uuid.uuid4().hex}.{domain}'
        if target_guard is not None and not target_guard(control):
            found.wildcard_status = 'BLOCKED'
            return found
        try:
            signatures.append(frozenset(str(r) for r in await resolver.resolve(control, 'A')))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            signatures.append(frozenset())
        except Exception:
            logger.warning('Wildcard DNS controls inconclusive; enumeration skipped for %s', domain)
            found.wildcard_status = 'INCONCLUSIVE'
            return found
    wildcard = set().union(*signatures)
    if wildcard and not (signatures[0] == signatures[1] == signatures[2]):
        logger.warning('Variable wildcard DNS responses; enumeration skipped for %s', domain)
        found.wildcard_status = 'INCONCLUSIVE'
        return found
    found.wildcard_status = 'DETECTED' if wildcard else 'NOT_DETECTED'

    async def probe(word: str) -> None:
        host = f"{word}.{domain}"
        async with semaphore:
            if target_guard is not None and not target_guard(host):
                return
            try:
                answers = await resolver.resolve(host, "A")
                ips = sorted({str(r) for r in answers})
                if ips and not set(ips).issubset(wildcard):
                    found.append(Asset(hostname=host, ip_addresses=ips, source="bruteforce", is_live=True,
                        discovery_evidence=[{'source': 'bruteforce', 'wildcard_controls': 3, 'wildcard_signature': sorted(wildcard)}],
                        dns_records={'A': ips}, dns_outcomes={'A': 'EXISTS'}))
            except Exception:  # NXDOMAIN, timeout, no resolver — all mean "no"
                return

    await asyncio.gather(*(probe(w) for w in words))
    logger.info("bruteforce: %d live hosts for %s", len(found), domain)
    return found


def merge_assets(*groups: list[Asset]) -> list[Asset]:
    """Union assets across sources, keeping richest data per host."""
    merged: dict[str, Asset] = {}
    for group in groups:
        for asset in group:
            existing = merged.get(asset.hostname)
            if existing is None:
                merged[asset.hostname] = asset.model_copy(deep=True)
                if not merged[asset.hostname].discovery_evidence:
                    merged[asset.hostname].discovery_evidence = [{'source': asset.source}]
                continue
            # Prefer a source that actually resolved, then fill gaps.
            for entry in (asset.discovery_evidence or [{'source': asset.source}]):
                if entry not in existing.discovery_evidence:
                    existing.discovery_evidence.append(entry)
            for record_type, values in asset.dns_records.items():
                existing.dns_records[record_type] = sorted(set(existing.dns_records.get(record_type, []) + values))
            existing.dns_outcomes.update(asset.dns_outcomes)
            for ip in asset.ip_addresses:
                if ip not in existing.ip_addresses:
                    existing.ip_addresses.append(ip)
            existing.is_live = existing.is_live or asset.is_live
    return sorted(merged.values(), key=lambda a: a.hostname)
