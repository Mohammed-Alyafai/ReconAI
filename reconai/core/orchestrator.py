"""Scan orchestration — runs the recon pipeline and produces a ScanResult.

The pipeline is deliberately staged and defensive: every stage records its own
failure into `result.errors` rather than aborting. A scan that finds TLS
problems but times out on three hosts is far more useful than no scan, and in
a live demo partial results beat an exception.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable

from reconai.core import analyzer, database
from reconai.core.config import CONFIG, authorisation_error
from reconai.core.models import (
    BaseModel,
    CVEMatch,
    Field,
    PortFinding,
    ScanResult,
    Technology,
    TLSFinding,
)
from reconai.scanners import cve as cve_mod
from reconai.scanners import email_security, ports as ports_mod, subdomains, tech, tls

logger = logging.getLogger(__name__)

# Cap concurrent per-host work so a large surface doesn't exhaust sockets.
_HOST_CONCURRENCY = 12


class ScanCancelled(RuntimeError):
    """Raised when a caller cancels an in-flight scan."""


class HostScanResult(BaseModel):
    """Per-host scan outcome.

    A schema rather than a bare dict: a typo like host_result["port"] used to
    surface only at runtime, and callers had to .get() defensively on keys that
    are always present.
    """

    hostname: str
    ports: list[PortFinding] = Field(default_factory=list)
    technologies: list[Technology] = Field(default_factory=list)
    tls: TLSFinding | None = None
    http_status: int | None = None
    title: str | None = None
    server: str | None = None
    errors: list[str] = Field(default_factory=list)


async def _run_host_pipeline(
    hostname: str, semaphore: asyncio.Semaphore
) -> HostScanResult:
    """Full per-host sequence: ports -> HTTP fingerprint -> TLS.

    Every stage records its own failure into `result.errors` rather than
    aborting, and the caller surfaces those errors — previously they were
    collected and silently dropped, producing a clean-looking asset that was
    actually a total scan failure.
    """
    async with semaphore:
        result = HostScanResult(hostname=hostname)
        try:
            result.ports = await ports_mod.scan_host(hostname)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"port scan failed: {exc}")

        try:
            port_numbers = [p.port for p in result.ports]
            technologies, status, title, server = await tech.fingerprint_host(
                hostname, port_numbers
            )
            result.technologies = technologies
            result.http_status = status
            result.title = title
            result.server = server
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"fingerprinting failed: {exc}")

        # Only probe TLS where something actually speaks TLS.
        open_ports = [p.port for p in result.ports]
        tls_port = next((p for p in (443, 8443, 4443) if p in open_ports), None)
        if tls_port is not None:
            try:
                result.tls = await tls.analyse_tls(hostname, tls_port)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"TLS analysis failed: {exc}")
        return result


async def run_scan(
    domain: str,
    *,
    use_bruteforce: bool = True,
    resolve_dns: bool = True,
    enrich_cves: bool = True,
    limit_hosts: int | None = None,
    on_progress: Callable[[str, str], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> ScanResult:
    """Scan *domain* end to end and return the populated ScanResult.

    *is_cancelled* is polled cooperatively so a UI can abort a long scan.
    """
    problem = authorisation_error(domain)
    if problem:
        raise RuntimeError(problem)

    result = ScanResult(domain=domain)
    cancelled = is_cancelled or (lambda: False)

    def progress(stage: str, detail: str = "") -> None:
        if on_progress is not None:
            try:
                on_progress(stage, detail)
            except Exception as exc:  # noqa: BLE001 - progress is cosmetic
                logger.debug("progress callback failed: %s", exc)

    start = time.monotonic()

    # --- Stage 1: subdomain discovery -------------------------------------
    progress("discover", "certificate transparency")
    try:
        ct_assets, ct_errors = await subdomains.enumerate_subdomains(domain)
        result.errors.extend(ct_errors)
    except Exception as exc:  # noqa: BLE001
        logger.warning("CT enumeration failed: %s", exc)
        result.errors.append(f"Certificate Transparency lookup failed: {exc}")
        ct_assets = []

    bf_assets: list = []
    if use_bruteforce and not cancelled():
        progress("discover", "dns bruteforce")
        try:
            bf_assets = await subdomains.bruteforce_subdomains(domain)
        except Exception as exc:  # noqa: BLE001
            logger.warning("bruteforce failed: %s", exc)
            result.errors.append(f"Brute-force discovery failed: {exc}")

    assets = subdomains.merge_assets(ct_assets, bf_assets)
    if limit_hosts:
        assets = assets[:limit_hosts]
    result.assets = assets
    progress("discover", f"{len(assets)} hosts")
    if not assets:
        from reconai.core.models import utcnow

        result.duration_seconds = round(time.monotonic() - start, 2)
        result.finished_at = utcnow()
        result.errors.append("No hosts discovered — nothing to scan.")
        result.findings = analyzer.build_findings(result)
        return result

    # --- Stage 2: per-host port scan + fingerprint + TLS -------------------
    semaphore = asyncio.Semaphore(_HOST_CONCURRENCY)
    # ensure_future gives us real Tasks we can cancel. Wrapping bare coroutines
    # in as_completed made them untouchable, so raising out of the loop left every
    # remaining host pipeline running to completion — "Cancel" in a UI still
    # burned full port-scan time on every host.
    tasks = [
        asyncio.ensure_future(_run_host_pipeline(a.hostname, semaphore))
        for a in result.assets
    ]
    assets_by_host = {a.hostname: a for a in result.assets}
    all_ports, all_tech, all_tls = [], [], []
    completed = 0
    deadline = start + CONFIG.scan_deadline

    try:
        for future in asyncio.as_completed(tasks):
            # Check BEFORE awaiting: a hung host would otherwise make the
            # cancellation check unreachable.
            if cancelled():
                raise ScanCancelled(f"cancelled after {completed}/{len(tasks)} hosts")
            if time.monotonic() > deadline:
                result.errors.append(
                    f"Scan deadline of {CONFIG.scan_deadline}s exceeded after "
                    f"{completed}/{len(tasks)} hosts; results are partial."
                )
                break

            host_result = await future
            completed += 1

            # Surface every per-host failure. Dropping these produced a
            # clean-looking asset that was actually a total scan failure.
            for message in host_result.errors:
                result.errors.append(f"{host_result.hostname}: {message}")

            hostname = host_result.hostname
            for entry in host_result.ports:
                entry.host = hostname
            all_ports.extend(host_result.ports)

            for t in host_result.technologies:
                t.hostname = hostname
            all_tech.extend(host_result.technologies)

            if host_result.tls is not None:
                all_tls.append(host_result.tls)

            asset = assets_by_host.get(hostname)
            if asset is not None:
                asset.is_live = bool(host_result.ports)
                asset.http_status = host_result.http_status
                asset.title = host_result.title
                asset.server = host_result.server

            progress("scan", f"{completed}/{len(tasks)} {hostname}")
    finally:
        # Always tear down outstanding work, including on cancellation or error.
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    result.ports = all_ports
    result.technologies = all_tech
    result.tls = all_tls

    # --- Stage 3: CVE matching --------------------------------------------
    kev = cve_mod.KEVCache()
    kev_ok = kev.load()
    if not kev_ok:
        result.errors.append("CISA KEV catalogue unavailable; CVE severity not boosted for known exploitation.")

    if enrich_cves:
        progress("cve", "building CPEs")
        cves: list[CVEMatch] = []
        for tech_entry in all_tech:
            cpe = cve_mod.build_cpe(tech_entry.name, tech_entry.version)
            if cpe:
                tech_entry.cpe = cpe
        versioned = [t for t in all_tech if t.cpe]
        progress("cve", f"{len(versioned)} versioned products")

        nvd = cve_mod.NVDClient()
        if not nvd.viable:
            result.errors.append(
                "NVD live lookup skipped: no NVD_API_KEY set. Anonymous access allows only "
                "5 requests/30s, which cannot complete matching inside a scan. Set NVD_API_KEY in .env."
            )
        for entry in versioned:
            if cancelled():
                raise ScanCancelled("cancelled during CVE matching")
            cached = database.get_cve_cache(entry.cpe)
            if cached is None and nvd.viable:
                cached = nvd.lookup_cpe(entry.cpe)
                if cached:
                    database.put_cve_cache(entry.cpe, cached)
            for record in cached or []:
                cve_id = record.get("cve_id")
                if not cve_id:
                    continue
                cves.append(CVEMatch(
                    cve_id=cve_id,
                    cvss_score=record.get("cvss_score"),
                    cvss_vector=record.get("cvss_vector"),
                    severity=record.get("severity"),
                    is_kev=kev.is_kev(cve_id) if kev_ok else False,
                    description=record.get("description"),
                    published=record.get("published"),
                    matched_cpe=entry.cpe,
                ))
            progress("cve", entry.name)
        # Deduplicate: the same CVE can match several detected products.
        seen: set[str] = set()
        unique_cves = []
        for cve in cves:
            if cve.cve_id in seen:
                continue
            seen.add(cve.cve_id)
            unique_cves.append(cve)
        result.cves = unique_cves

    # --- Stage 4: email security ------------------------------------------
    if not cancelled():
        progress("email", "SPF/DMARC/MX")
        try:
            result.email_security = await email_security.analyse_email_security(domain)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Email security check failed: {exc}")

    # --- Stage 5: findings ------------------------------------------------
    progress("analyse", "building findings")
    result.findings = analyzer.build_findings(result)
    result.duration_seconds = round(time.monotonic() - start, 2)
    from reconai.core.models import utcnow

    result.finished_at = utcnow()
    return result


async def scan_and_save(domain: str, **kwargs) -> ScanResult:
    """Convenience wrapper: run a scan and persist it."""
    database.init_db()
    result = await run_scan(domain, **kwargs)
    result.scan_id = database.save_scan(result, CONFIG.authorization_ref)
    return result