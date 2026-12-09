"""Scan orchestration — runs the recon pipeline and produces a ScanResult.

The pipeline is deliberately staged and defensive: every stage records its own
failure into `result.errors` rather than aborting. A scan that finds TLS
problems but times out on three hosts is far more useful than no scan, and in
a live demo partial results beat an exception.
"""

from __future__ import annotations

from reconai.core.config import scan_config, scanner_option
from reconai.core.execution import CheckState

import asyncio
import logging
import ipaddress
import time
from typing import Any, Awaitable, Callable

import dns.asyncresolver
import dns.resolver
import dns.exception
from reconai.core import analyzer, database
from reconai.core.config import CONFIG, authorisation_error, is_publicly_routable, normalize_target
from reconai.core.models import (
    Asset,
    BaseModel,
    CVEMatch,
    Field,
    PortFinding,
    ScanResult,
    Technology,
    TLSFinding,
    ServiceObservation,
)
from reconai.scanners import nmap_check, subfinder_check
from reconai.scanners import cve as cve_mod
from reconai.scanners import email_security, ports as ports_mod, subdomains, tech as tech, tls as tls

logger = logging.getLogger(__name__)

RESOLVER = dns.asyncresolver.Resolver()
RESOLVER.timeout = 3
RESOLVER.lifetime = 3

# Cap concurrent per-host work so a large surface doesn't exhaust sockets.
_HOST_CONCURRENCY = 12

# A CPE is only built from a detection we are confident in. Below this, the
# "version" may be an asset-path coincidence, and every CVE it returns would be
# a guess presented as fact.
_CPE_CONFIDENCE_FLOOR = 70


async def _await_scan_stage(
    awaitable: Awaitable[Any], *, deadline: float, cancelled: Callable[[], bool],
) -> Any | None:
    """Wait for a pipeline stage while polling cancellation and the scan budget.

    ``None`` means the user cancelled. A deadline raises ``TimeoutError`` so
    each stage can report its own partial-result reason. Cancelling an asyncio
    stage also closes its pending sockets/tasks instead of leaving retries
    running after the job has been cancelled.
    """
    task = asyncio.ensure_future(awaitable)
    try:
        while not task.done():
            if cancelled():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                return None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                raise asyncio.TimeoutError
            done, _ = await asyncio.wait({task}, timeout=min(remaining, 0.1))
            if done:
                result = task.result()
                return None if cancelled() else result
        return task.result()
    except BaseException:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        raise


def _dedupe_cve_matches(cves: list[CVEMatch]) -> list[CVEMatch]:
    """Deduplicate repeated product matches without losing affected hosts."""
    from reconai.core.vulnerability import deduplicate
    return deduplicate(cves)


class ResolutionResults(dict):
    def __init__(self, *args, outcomes=None, records=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.outcomes = outcomes or {}
        self.records = records or {}


async def _resolve_hosts(hostnames: list[str], concurrency: int = 40) -> dict[str, list[str]]:
    """Resolve hostnames to A/AAAA records concurrently.

    Passive and cheap, but bounded: a public CT-discovered surface can contain
    hundreds of names, and unbounded parallel resolution looks like a scan.
    """
    import copy
    resolver = copy.copy(RESOLVER)
    resolver.timeout = scanner_option("dns_timeout", getattr(resolver, "timeout", 3))
    resolver.lifetime = scanner_option("dns_lifetime", getattr(resolver, "lifetime", 3))
    resolver.nameservers = scanner_option("resolver_nameservers", getattr(resolver, "nameservers", []))
    outcomes = {}
    records = {}
    semaphore = asyncio.Semaphore(concurrency)

    async def one(host: str) -> tuple[str, list[str]]:
        async with semaphore:
            try:
                return host, [str(ipaddress.ip_address(host))]
            except ValueError:
                pass
            ips: set[str] = set()
            outcomes[host] = {}
            records[host] = {}
            for record_type in ("A", "AAAA", "CNAME"):
                try:
                    answers = await resolver.resolve(host, record_type)
                    values = sorted({str(record).rstrip('.') for record in answers})
                    records[host][record_type] = values
                    if record_type != 'CNAME':
                        ips.update(values)
                    outcomes[host][record_type] = "EXISTS" if answers else "ABSENT"
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    outcomes[host][record_type] = "ABSENT"
                except (dns.exception.Timeout, TimeoutError):
                    outcomes[host][record_type] = "TIMEOUT"
                except dns.exception.DNSException:
                    outcomes[host][record_type] = "ERROR"
                except Exception:  # noqa: BLE001
                    outcomes[host][record_type] = "UNKNOWN"
            return host, sorted(ips)

    pairs = await asyncio.gather(*(one(h) for h in hostnames), return_exceptions=True)
    resolved: dict[str, list[str]] = {}
    for pair in pairs:
        if isinstance(pair, tuple):
            resolved[pair[0]] = pair[1]
    return ResolutionResults(resolved, outcomes=outcomes, records=records)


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
    checks: dict[str, CheckState] = Field(default_factory=dict)
    services: list[ServiceObservation] = Field(default_factory=list)
    tls_records: list[TLSFinding] = Field(default_factory=list)


async def _run_host_pipeline(
    hostname: str,
    semaphore: asyncio.Semaphore,
    scan_ports: tuple[int, ...] | None = None,
    addresses: list[str] | None = None,
    probe_http: bool = True,
    target_guard: Callable[[str], bool] | None = None,
) -> HostScanResult:
    """Full per-host sequence: ports -> HTTP fingerprint -> TLS.

    Every stage records its own failure into `result.errors` rather than
    aborting, and the caller surfaces those errors — previously they were
    collected and silently dropped, producing a clean-looking asset that was
    actually a total scan failure.
    """
    async with semaphore:
        result = HostScanResult(hostname=hostname)
        if target_guard is not None and not target_guard(hostname):
            result.errors.append("Target approval was revoked or expired before probing.")
            return result
        if addresses is None:
            # Even when callers don't want DNS details retained on Asset, the
            # active scanner still needs an address to validate and pin.
            addresses = (await _resolve_hosts([hostname])).get(hostname, [])
        if not addresses or any(not is_publicly_routable(ip) for ip in addresses):
            result.errors.append(
                "active probes skipped because DNS did not resolve exclusively to public IPs"
            )
            return result
        port_observations = []
        try:
            port_errors: list[str] = []
            result.ports = await ports_mod.scan_host(
                hostname, ports=scan_ports, addresses=addresses, errors=port_errors, observations=port_observations
            )
            result.errors.extend(port_errors)
            result.checks["ports"] = "DEGRADED" if port_errors else "COMPLETED"
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"port scan failed: {exc}")
            result.checks["ports"] = "FAILED"

        from reconai.core.exposure import inspect_services
        try:
            # Compatibility adapters that only return open ports still work;
            # production collectors retain every attempted endpoint outcome.
            await inspect_services(hostname, port_observations or result.ports,
                probe_http=probe_http, target_guard=target_guard, services=result.services)
            result.technologies = [t for service in result.services for t in service.technologies]
            responses = [s.http for s in result.services if s.http]
            result.tls_records = [s.tls for s in result.services if s.tls]
            result.tls = result.tls_records[0] if result.tls_records else None
            if responses:
                result.http_status, result.title = responses[0].status, responses[0].title
                result.server = responses[0].headers.get('server')
            for check, records in (('http', responses), ('tls', result.tls_records)):
                state = ('COMPLETED' if all(r.check_state in {'PASS', 'FAIL'} for r in records) else 'DEGRADED') if records else (
                    'NOT_ASSESSED' if result.checks.get('ports') == 'COMPLETED' else 'UNKNOWN')
                result.checks[check] = state if check != 'http' or probe_http else 'NOT_ASSESSED'
            result.checks['technology'] = (
                'COMPLETED' if responses and all(r.technology_check_state == 'PASS' for r in responses) else
                'DEGRADED' if responses else result.checks['http']) if probe_http else 'NOT_ASSESSED'
            for service in result.services:
                if service.error and service.state == 'open':
                    result.errors.append(service.error)
                    for check in ('http', 'tls', 'technology'):
                        result.checks[check] = 'DEGRADED'
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f'Service inspection failed: {exc}')
            for check in ('http', 'tls', 'technology'):
                result.checks[check] = 'FAILED'
        return result


async def _run_scan(
    domain: str,
    *,
    use_bruteforce: bool = True,
    discover_subdomains: bool = True,
    probe_http: bool = True,
    resolve_dns: bool = True,
    enrich_cves: bool = True,
    limit_hosts: int | None = None,
    ports: tuple[int, ...] | None = None,
    on_progress: Callable[[str, str], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    authorization_ref: str | None = None,
    target_guard: Callable[[str], bool] | None = None,
    scope_db_path=None,
) -> ScanResult:
    """Scan *domain* end to end and return the populated ScanResult.

    *is_cancelled* is polled cooperatively so a UI can abort a long scan.
    *authorization_ref* overrides the environment for per-request credentials
    without mutating global CONFIG.
    """
    problem = authorisation_error(domain, authorization_ref=authorization_ref)
    if problem:
        raise RuntimeError(problem)
    domain = normalize_target(domain) or domain
    if target_guard is not None and not target_guard(domain):
        raise RuntimeError("Target approval was revoked or expired before scanning.")

    result = ScanResult(domain=domain)
    cancelled = is_cancelled or (lambda: False)
    timings: dict[str, float] = {}
    health: dict[str, str] = {"ct": "ok", "dns": "ok", "kev": "ok", "nvd": "ok",
                              "email": "ok", "llm": "skipped"}

    def progress(stage: str, detail: str = "") -> None:
        if on_progress is not None:
            try:
                on_progress(stage, detail)
            except Exception as exc:  # noqa: BLE001 - progress is cosmetic
                logger.debug("progress callback failed: %s", exc)

    start = time.monotonic()
    deadline = start + max(0, scan_config(CONFIG).scan_deadline)
    stage_start = time.monotonic()

    # --- Stage 1: subdomain discovery -------------------------------------
    # subfinder (optional second source) runs alongside CT and brute force,
    # with its own budget: about a fifth of the scan deadline, 15-60 seconds.
    subfinder_task = None
    subfinder_budget = max(15.0, min(60.0, scan_config(CONFIG).scan_deadline * 0.2))
    if discover_subdomains:
        if subfinder_check.executable():
            progress("discover", "subfinder (second source)")
            subfinder_task = asyncio.ensure_future(subfinder_check.run(domain, subfinder_budget))
        else:
            health["subfinder"] = "unavailable"

    ct_assets = []
    if discover_subdomains:
        progress("discover", "certificate transparency")
        try:
            discovery = await _await_scan_stage(
                subdomains.enumerate_subdomains(domain), deadline=deadline, cancelled=cancelled,
            )
            if discovery is None:
                ct_assets, ct_errors = [], []
                health["ct"] = "cancelled"
                result.status = "PARTIAL"
            else:
                ct_assets, ct_errors = discovery
            result.errors.extend(ct_errors)
            if ct_errors:
                health["ct"] = "degraded"
        except Exception as exc:  # noqa: BLE001
            logger.warning("CT enumeration failed: %s", exc)
            result.errors.append(f"Certificate Transparency lookup failed: {exc}")
            health["ct"] = "down"
            ct_assets = []

    else:
        health["ct"] = "skipped"

    bf_assets: list = []
    if discover_subdomains and use_bruteforce and not cancelled() and time.monotonic() < deadline:
        progress("discover", "dns bruteforce")
        try:
            discovered = await _await_scan_stage(
                subdomains.bruteforce_subdomains(domain, **({"target_guard": target_guard} if target_guard is not None else {})), deadline=deadline, cancelled=cancelled,
            )
            bf_assets = discovered or []
            wildcard_state = getattr(discovered, 'wildcard_status', 'UNKNOWN')
            health['wildcard_dns'] = wildcard_state
            if wildcard_state in {'INCONCLUSIVE', 'BLOCKED'}:
                result.errors.append(f'Wildcard DNS controls {wildcard_state.lower()}; speculative enumeration skipped.')
                result.status = 'PARTIAL'
        except Exception as exc:  # noqa: BLE001
            logger.warning("bruteforce failed: %s", exc)
            result.errors.append(f"Brute-force discovery failed: {exc}")

    sub_assets: list = []
    if subfinder_task is not None:
        native_names = {asset.hostname for asset in subdomains.merge_assets(ct_assets, bf_assets)}
        try:
            outcome = await _await_scan_stage(
                subfinder_task, deadline=min(deadline, start + subfinder_budget + 5), cancelled=cancelled,
            )
            if outcome is None:
                health["subfinder"] = "cancelled"
            else:
                names, complete = outcome
                sub_assets = [Asset(hostname=name, source="subfinder",
                                    discovery_evidence=[{"source": "subfinder"}]) for name in names]
                health["subfinder"] = subfinder_check.status_text(
                    subfinder_check.summarize(native_names, names), complete)
        except asyncio.TimeoutError:
            health["subfinder"] = "timed out"
        except Exception as exc:  # noqa: BLE001 - the second source must never break discovery
            logger.warning("subfinder failed: %s", exc)
            health["subfinder"] = "failed"
            result.errors.append(f"subfinder comparison failed: {type(exc).__name__}")
        finally:
            if not subfinder_task.done():
                subfinder_task.cancel()
                await asyncio.gather(subfinder_task, return_exceptions=True)

    assets = subdomains.merge_assets(ct_assets, bf_assets, sub_assets)
    # The explicit target is in scope even when it has no CT certificates.
    if not any(asset.hostname == domain for asset in assets):
        assets.append(Asset(hostname=domain, source="target"))
    # Passive inventory candidates never bypass the scope / probe limits below.
    result.footprint_candidates = [a.model_copy(deep=True) for a in assets]
    if target_guard is not None:
        # Apply approval to every discovered name before DNS or active probes.
        assets = [asset for asset in assets if target_guard(asset.hostname)]
    if limit_hosts is not None:
        if isinstance(limit_hosts, bool) or not isinstance(limit_hosts, int) or not 1 <= limit_hosts <= 100:
            raise ValueError("limit_hosts must be a whole number between 1 and 100")
        target = next(asset for asset in assets if asset.hostname == domain)
        assets = [target] + [asset for asset in assets if asset.hostname != domain][:limit_hosts - 1]
    result.assets = assets
    progress("discover", f"{len(assets)} hosts")
    timings["discover"] = round(time.monotonic() - stage_start, 2)
    stage_start = time.monotonic()
    if not assets:
        result.errors.append("No hosts discovered — nothing to scan.")
        if cancelled() or time.monotonic() >= deadline:
            result.status = "PARTIAL"
            if cancelled():
                result.errors.append("Scan cancelled before hosts were scanned; results are partial.")
            else:
                result.errors.append(f"Scan deadline of {scan_config(CONFIG).scan_deadline}s reached during discovery.")
        else:
            result.status = "COMPLETED"

    # --- Stage 1b: resolve every host to an IP ----------------------------
    # Without this, Certificate-Transparency-discovered hosts never got an IP in
    # the report. Shared IPs are also the evidence for "these two hosts are the
    # same machine", which later attack-path work depends on.
    if resolve_dns and not cancelled():
        progress("discover", "resolving DNS")
        try:
            resolved = await _await_scan_stage(
                _resolve_hosts([a.hostname for a in result.assets]),
                deadline=deadline,
                cancelled=cancelled,
            )
            if resolved is None:
                resolved = {}
                health["dns"] = "cancelled"
                result.status = "PARTIAL"
        except Exception as exc:  # noqa: BLE001 - resolver itself failed
            logger.warning("DNS resolution failed: %s", exc)
            result.errors.append(f"DNS resolution failed: {exc}")
            health["dns"] = "down"
            resolved = {}
        if health["dns"] != "cancelled":
            for hostname, outcomes in getattr(resolved, "outcomes", {}).items():
                known = all(state in ("EXISTS", "ABSENT") for state in outcomes.values())
                result.completeness[hostname] = {"dns": "COMPLETED" if known else "DEGRADED",
                                                  "dns_outcomes": outcomes}
                if not known:
                    health["dns"] = "degraded"
                    result.status = "PARTIAL"
                    result.errors.append(f"{hostname}: DNS coverage incomplete ({outcomes})")
            for asset in result.assets:
                asset.dns_outcomes = getattr(resolved, 'outcomes', {}).get(asset.hostname, {})
                asset.dns_records = getattr(resolved, 'records', {}).get(asset.hostname, {})
                ips = resolved.get(asset.hostname) or []
                if ips:
                    asset.ip_addresses = ips
                    asset.is_live = True
            # A public-looking name can resolve to a private or metadata address.
            # Never send it to the active scanners in that case.
            unsafe_assets = [
                asset for asset in result.assets
                if asset.ip_addresses and any(not is_publicly_routable(ip) for ip in asset.ip_addresses)
            ]
            if unsafe_assets:
                result.footprint_candidates.extend(a.model_copy(deep=True) for a in unsafe_assets)
                unsafe_names = {asset.hostname for asset in unsafe_assets}
                result.assets = [asset for asset in result.assets if asset.hostname not in unsafe_names]
                result.errors.append(
                    f"Skipped {len(unsafe_assets)} host(s) resolving to non-public IP addresses."
                )
                health["dns"] = "blocked"
                result.status = "PARTIAL"
            for asset in result.assets:
                if len(asset.ip_addresses) > 4:
                    result.errors.append(f'{asset.hostname}: active address limit (4) reached; additional addresses were not probed.')
                    result.status = 'PARTIAL'
                asset.ip_addresses = asset.ip_addresses[:4]
            unresolved = sum(1 for a in result.assets if not a.ip_addresses)
            if unresolved:
                result.errors.append(
                    f"No address was obtained for {unresolved} of {len(result.assets)} discovered hosts. "
                    "See the DNS outcomes for each host."
                )
                health["dns"] = "degraded" if health["dns"] == "ok" else health["dns"]
                result.status = "PARTIAL"
    elif resolve_dns:
        health["dns"] = "cancelled"
        result.status = "PARTIAL"
    else:
        health["dns"] = "not_retained"
    timings["resolve"] = round(time.monotonic() - stage_start, 2)
    stage_start = time.monotonic()

    # --- Stage 2: per-host port scan + fingerprint + TLS -------------------
    semaphore = asyncio.Semaphore(scanner_option("host_concurrency", _HOST_CONCURRENCY))
    # ensure_future gives us real Tasks we can cancel. Wrapping bare coroutines
    # in as_completed made them untouchable, so raising out of the loop left every
    # remaining host pipeline running to completion — "Cancel" in a UI still
    # burned full port-scan time on every host.
    probe_assets = (
        [a for a in result.assets if a.ip_addresses]
        if resolve_dns else list(result.assets)
    )
    tasks = []
    scheduled_hosts = []
    for asset in probe_assets:
        if target_guard is not None and not target_guard(asset.hostname):
            result.errors.append(f"Approval expired or was revoked before probing {asset.hostname}.")
            result.status = "PARTIAL"
            continue
        if target_guard is not None:
            coroutine = _run_host_pipeline(asset.hostname, semaphore, ports,
                asset.ip_addresses if resolve_dns else None, probe_http=probe_http, target_guard=target_guard)
        elif resolve_dns:
            args = (asset.hostname, semaphore, ports, asset.ip_addresses)
            coroutine = _run_host_pipeline(*args) if probe_http else _run_host_pipeline(*args, probe_http=False)
        else:
            # Preserve the two-argument call shape for callers that replace the
            # host worker; it resolves and pins its own address internally.
            coroutine = (_run_host_pipeline(asset.hostname, semaphore)
                         if ports is None and probe_http else _run_host_pipeline(
                             asset.hostname, semaphore, ports, probe_http=probe_http))
        tasks.append(asyncio.ensure_future(coroutine))
        scheduled_hosts.append(asset.hostname)
    task_hosts = dict(zip(tasks, scheduled_hosts))
    assets_by_host = {a.hostname: a for a in probe_assets}
    all_ports, all_tech, all_tls = [], [], []
    completed = 0
    was_cancelled = False
    deadline_exceeded = time.monotonic() >= deadline
    host_failed = False
    if deadline_exceeded:
        result.errors.append(f"Scan deadline of {scan_config(CONFIG).scan_deadline}s reached before host probing.")
        result.status = "PARTIAL"

    try:
        pending = set(tasks)
        task_order = {task: index for index, task in enumerate(tasks)}
        while pending:
            if cancelled():
                result.errors.append(
                    f"Scan cancelled by user after {completed}/{len(tasks)} hosts; "
                    "results are partial — evidence collected so far is preserved."
                )
                result.status = "PARTIAL"
                was_cancelled = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result.errors.append(
                    f"Scan deadline of {scan_config(CONFIG).scan_deadline}s exceeded after "
                    f"{completed}/{len(tasks)} hosts; results are partial."
                )
                result.status = "PARTIAL"
                deadline_exceeded = True
                break

            # Poll cancellation while hosts are still running, and enforce the
            # deadline while waiting (the former as_completed loop could hang
            # forever inside `await future` after its pre-check).
            done, pending = await asyncio.wait(
                pending,
                timeout=min(remaining, 0.25),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                continue

            for task in sorted(done, key=task_order.__getitem__):
                try:
                    host_result = task.result()
                except asyncio.CancelledError:
                    continue
                except Exception as exc:  # noqa: BLE001 - isolate unexpected host failures
                    host_failed = True
                    completed += 1
                    result.errors.append(f"{task_hosts[task]}: host pipeline failed: {exc}")
                    continue
                completed += 1

                # Surface every per-host failure. Dropping these produced a
                # clean-looking asset that was actually a total scan failure.
                for message in host_result.errors:
                    result.errors.append(f"{host_result.hostname}: {message}")
                    host_failed = True

                hostname = host_result.hostname
                result.completeness.setdefault(hostname, {}).update(host_result.checks)
                for entry in host_result.ports:
                    entry.host = hostname
                all_ports.extend(host_result.ports)

                for t in host_result.technologies:
                    t.hostname = hostname
                all_tech.extend(host_result.technologies)

                result.services.extend(host_result.services)
                if host_result.tls_records:
                    all_tls.extend(host_result.tls_records)
                elif host_result.tls is not None:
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
    if target_guard and not was_cancelled and not deadline_exceeded:
        # Nmap gets its own share of the remaining budget: about a quarter,
        # between 10 and 45 seconds, to start runs. A run already started may
        # need PROCESS_TIMEOUT_SECONDS more, so the outer guard allows for it.
        # CVE and email stages keep most of the time that is left.
        remaining = deadline - time.monotonic()
        start_cutoff = time.monotonic() + max(10.0, min(45.0, remaining * 0.25))
        outer = min(deadline, start_cutoff + nmap_check.PROCESS_TIMEOUT_SECONDS + 2)
        try:
            status = await _await_scan_stage(
                nmap_check.compare(result, assets_by_host, target_guard, cancelled, progress,
                                   scope_db_path, deadline=start_cutoff),
                deadline=outer, cancelled=cancelled,
            )
            health["nmap"] = status or "interrupted"
        except asyncio.TimeoutError:
            health["nmap"] = "timed out"
        except Exception:
            logger.exception("Optional TCP comparison unavailable")
            health["nmap"] = "unavailable"
        deadline_exceeded = time.monotonic() >= deadline
    timings["scan"] = round(time.monotonic() - stage_start, 2)
    stage_start = time.monotonic()

    # The deadline covers the scan pipeline, including enrichment. If host
    # probing consumed the budget, return the evidence already collected
    # instead of starting fresh network calls for KEV, NVD, and email.
    if deadline_exceeded:
        result.errors.append("CVE and email checks skipped because the scan deadline was reached.")
        health["kev"] = "skipped"
        health["nvd"] = "skipped"
        health["email"] = "skipped"
        result.findings = analyzer.build_findings(result)
        timings["analyse"] = round(time.monotonic() - stage_start, 2)
        result.duration_seconds = round(time.monotonic() - start, 2)
        result.timings = timings
        result.health = health
        result.status = "PARTIAL"
        from reconai.core.models import utcnow

        result.finished_at = utcnow()
        return result

    # --- Stage 3: CVE matching --------------------------------------------
    # KEV load and every cache read/write are blocking I/O (requests + sqlite3).
    # Run them in worker threads so the event loop keeps serving progress
    # updates and cancellation while the stage that is slowest by far runs.
    kev = cve_mod.KEVCache()
    kev_ok = False
    if enrich_cves and all_tech and not deadline_exceeded:
        try:
            kev_ok = await _await_scan_stage(
                asyncio.to_thread(kev.load),
                deadline=deadline, cancelled=cancelled,
            )
        except asyncio.TimeoutError:
            deadline_exceeded = True
            result.status = "PARTIAL"
            result.errors.append("Scan deadline reached during KEV lookup.")
        except Exception as exc:  # noqa: BLE001 - catalogue fetch must not abort scan
            logger.warning("KEV load failed: %s", exc)
            kev_ok = False
    if enrich_cves and all_tech and not kev_ok and not deadline_exceeded:
        result.errors.append("CISA KEV catalogue unavailable; CVE severity not boosted for known exploitation.")
        health["kev"] = "down"
    elif deadline_exceeded or not enrich_cves or not all_tech:
        health["kev"] = "skipped"
        health["nvd"] = "skipped"

    if enrich_cves and not deadline_exceeded:
        from reconai.core.intelligence import enrich
        result.health = health
        progress("cve", "normalizing products and evaluating provider evidence")
        await enrich(result, all_tech, kev, client=cve_mod.NVDClient(), deadline=deadline,
                     cancelled=cancelled, await_stage=_await_scan_stage)
        health.update(result.health)
    elif enrich_cves:
        result.intelligence_completeness = 'UNKNOWN'
    timings["cve"] = round(time.monotonic() - stage_start, 2)
    stage_start = time.monotonic()

    # --- Stage 4: email security ------------------------------------------
    approval_active = target_guard is None or target_guard(domain)
    if not cancelled() and time.monotonic() < deadline and approval_active:
        progress("email", "SPF/DMARC/MX")
        try:
            email_result = await _await_scan_stage(
                email_security.analyse_email_security(domain),
                deadline=deadline,
                cancelled=cancelled,
            )
            if email_result is None:
                result.errors.append("Email security checks cancelled; partial results preserved.")
                health["email"] = "cancelled"
                result.status = "PARTIAL"
            else:
                result.email_security = email_result
                if email_result.query_errors:
                    result.errors.extend(f"Email {name.upper()}: {error}" for name, error in email_result.query_errors.items())
                    health["email"] = "degraded"
                    result.status = "PARTIAL"
        except asyncio.TimeoutError:
            result.errors.append("Scan deadline reached during email security checks.")
            health["email"] = "timeout"
            result.status = "PARTIAL"
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Email security check failed: {exc}")
            health["email"] = "down"
    else:
        reason = "approval revoked or expired" if not approval_active else "cancelled" if cancelled() else "deadline reached"
        result.errors.append(f"Email check skipped because the scan was {reason}; partial results preserved.")
        if reason == "deadline reached":
            result.status = "PARTIAL"
            health["email"] = "skipped"
        if result.status == "COMPLETED":
            result.status = "PARTIAL"
    timings["email"] = round(time.monotonic() - stage_start, 2)
    stage_start = time.monotonic()

    # --- Stage 5: findings ------------------------------------------------
    progress("analyse", "building findings")
    result.findings = analyzer.build_findings(result)
    timings["analyse"] = round(time.monotonic() - stage_start, 2)
    result.duration_seconds = round(time.monotonic() - start, 2)
    result.timings = timings
    result.health = health
    if health["ct"] in {"degraded", "down"}:
        result.status = "PARTIAL"
    if host_failed and result.status == "COMPLETED":
        result.status = "PARTIAL"
    if was_cancelled and result.status == "COMPLETED":
        result.status = "PARTIAL"
    from reconai.core.models import utcnow

    result.finished_at = utcnow()
    return result


async def run_scan(domain: str, *, policy_snapshot=None, **kwargs) -> ScanResult:
    from reconai.core.config import execution_settings, POLICY_CONFIG_FIELDS
    from reconai.core.policy import ScanPolicy
    from reconai.core.provenance import finalize
    if policy_snapshot is None:
        options = ScanPolicy(
            mode="custom", discover_subdomains=kwargs.get("discover_subdomains", True),
            probe_http=kwargs.get("probe_http", True), max_hosts=kwargs.get("limit_hosts"),
            use_bruteforce=kwargs.get("use_bruteforce", True), resolve_dns=kwargs.get("resolve_dns", True),
            enrich_cves=kwargs.get("enrich_cves", True), ports=kwargs.get("ports") or CONFIG.scan_ports,
        )
        policy_snapshot = options.snapshot(target=domain)
        # Preserve module-local config overrides used by embedding callers/tests.
        policy_snapshot["configuration"] = {key: getattr(CONFIG, key) for key in POLICY_CONFIG_FIELDS}
    with execution_settings(policy_snapshot):
        result = await _run_scan(domain, **kwargs)
    return finalize(result, policy_snapshot)


async def scan_and_save(
    domain: str,
    authorization: str | None = None,
    execution_context: dict | None = None,
    **kwargs,
) -> ScanResult:
    """Convenience wrapper: run a scan and persist it.

    Persists PARTIAL results too — a cancelled or degraded scan still keeps
    whatever evidence was collected instead of losing it to an exception.
    """
    if execution_context and execution_context.get("db_path") is not None:
        kwargs["scope_db_path"] = execution_context["db_path"]
        database.init_db(execution_context["db_path"])
    else:
        database.init_db()
    result = await run_scan(domain, authorization_ref=authorization, **kwargs)
    if execution_context:
        result.execution_id = execution_context["execution_id"]
    auth_label = authorization if authorization is not None else scan_config(CONFIG).authorization_ref
    try:
        result.scan_id = database.save_scan(result, auth_label, **(
            {"db_path": execution_context.get("db_path"), "job_id": execution_context["job_id"],
             "claim_token": execution_context["claim_token"]} if execution_context else {}
        ))
    except Exception as exc:  # noqa: BLE001 - DB failure must not lose evidence
        logger.error("save_scan failed for %s: %s", domain, exc)
        result.errors.append(f"Persistence failed ({exc}); evidence kept in memory only.")
        result.health["db"] = "down"
        # The caller must publish FAILED, never a completed job with no result.
        raise
    return result
