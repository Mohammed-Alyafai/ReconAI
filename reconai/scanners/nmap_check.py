"""Independent Nmap TCP check of every endpoint ReconAI measured.

ReconAI's own collector (``ports.py``) decides which ports are open. Nmap is
the second, public tool: it scans the same ports on the same pinned IPs, and
each saved endpoint is labelled Agreement, Disagreement or Incomplete
coverage. Nmap never adds or removes an endpoint, so a disagreement stays
visible instead of one tool silently overruling the other.

Safety rules:
- it runs only inside an authorized scan, and every hostname must still pass
  that scan's target guard (the same permission that allowed ReconAI to
  probe it). Nmap therefore never reaches a host the scan could not reach;
- only public IPs that ReconAI already resolved and probed are checked;
- TCP connect scan only (``-sT --unprivileged``), no service or script probes.
"""
import asyncio
import ipaddress
import os
from pathlib import Path
import shutil
import time
from xml.etree import ElementTree

from reconai.core.config import is_publicly_routable
from reconai.core.models import utcnow

# Bounds keep the check polite and predictable inside the scan deadline.
MAX_ADDRESSES = 20          # distinct IPs checked per assessment
ADDRESS_CONCURRENCY = 3     # Nmap processes running at the same time
HOST_TIMEOUT_SECONDS = 10   # Nmap's own --host-timeout per IP
PROCESS_TIMEOUT_SECONDS = 15
NOT_CHECKED = "not checked"


def executable():
    path = shutil.which("nmap")
    if path:
        return path
    for variable in ("ProgramFiles", "ProgramFiles(x86)"):
        root = os.environ.get(variable)
        if root:
            candidate = Path(root) / "Nmap" / "nmap.exe"
            if candidate.is_file():
                return str(candidate)
    return None


async def _read_output(process):
    body = bytearray()
    limit = 256 * 1024
    while True:
        remaining = limit - len(body)
        chunk = await process.stdout.read(min(65536, remaining + 1))
        if not chunk:
            break
        if len(chunk) > remaining:
            raise ValueError("Nmap output exceeded its size limit")
        body.extend(chunk)
    await process.wait()
    return body


async def observe(program, address, ports):
    """Read TCP states only; the caller supplies one pinned IP and recorded ports."""
    # One retry: with zero retries a single dropped packet was reported as
    # "filtered", which looked like a disagreement that was really noise.
    args = [program, "--unprivileged", "-sT", "-Pn", "-n", "--max-retries", "1",
            "--host-timeout", f"{HOST_TIMEOUT_SECONDS}s", "-oX", "-",
            "-p", ",".join(map(str, sorted(ports)))]
    if address.version == 6:
        args.append("-6")
    process = await asyncio.create_subprocess_exec(*args, str(address),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        output = await asyncio.wait_for(_read_output(process), PROCESS_TIMEOUT_SECONDS)
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            # Drain buffered pipe bytes after termination so transport shutdown can finish.
            await process.communicate()
    if process.returncode:
        raise ValueError("Nmap did not return a usable result")
    return parse_states(output, address, ports)


def parse_states(output, address, ports):
    report = ElementTree.fromstring(output)
    states = {}
    for host in report.findall("host"):
        if not any(item.get("addr") == str(address) for item in host.findall("address")):
            continue
        for item in host.findall("ports/port"):
            port = int(item.attrib["portid"])
            state = item.find("state")
            if port in ports and item.get("protocol") == "tcp" and state is not None:
                states[port] = state.get("state")
        # Nmap may summarize all remaining requested ports in one state bucket.
        summary = host.findall("ports/extraports")
        missing = ports - states.keys()
        if len(summary) == 1 and int(summary[0].get("count", 0)) == len(missing):
            states.update(dict.fromkeys(missing, summary[0].get("state")))
    return states


def decide(native_state, nmap_state):
    """Compare one endpoint. Only open/closed on both sides can agree or disagree."""
    if nmap_state not in ("open", "closed", "filtered"):
        nmap_state = "unknown"
    if nmap_state in ("open", "closed") and native_state in ("open", "closed"):
        return nmap_state, "Agreement" if nmap_state == native_state else "Disagreement"
    return nmap_state, "Incomplete coverage"


def _mark(rows, nmap_state, comparison, note=None):
    stamp = utcnow()
    for row in rows:
        row.nmap_check = {"state": nmap_state, "comparison": comparison, "observed_at": stamp,
                          **({"note": note} if note else {})}


def _summary(result):
    counts = {"Agreement": 0, "Disagreement": 0, "Incomplete coverage": 0}
    hosts = set()
    for row in result.services:
        if row.nmap_check:
            counts[row.nmap_check["comparison"]] = counts.get(row.nmap_check["comparison"], 0) + 1
            hosts.add(row.hostname)
    return (f"{counts['Agreement']} agree, {counts['Disagreement']} disagree, "
            f"{counts['Incomplete coverage']} incomplete across {len(hosts)} host(s)")


def endpoint_groups(result, assets, target_guard):
    """Group measured TCP endpoints by pinned public IP: one Nmap run per IP."""
    groups = {}
    for row in result.services:
        if row.protocol != "tcp" or not row.ip or row.state not in ("open", "closed", "unknown", "error", "filtered"):
            continue
        asset = assets.get(row.hostname)
        if asset is None or row.ip not in asset.ip_addresses or not target_guard(row.hostname):
            continue
        try:
            address = ipaddress.ip_address(row.ip)
        except ValueError:
            continue
        if is_publicly_routable(str(address)):
            groups.setdefault(address, []).append(row)
    return groups


async def compare(result, assets, target_guard, cancelled, progress, db_path=None, deadline=None):
    """Check every measured endpoint with Nmap and label each saved row.

    *deadline* is a ``time.monotonic()`` start cutoff. An address whose Nmap
    run has not started by then is marked "not checked", so the report shows
    what Nmap did not cover. A run already started may take up to
    PROCESS_TIMEOUT_SECONDS more; the caller allows for that.
    """
    if not target_guard or not target_guard(result.domain):
        return "not assessed: target not authorized"
    program = executable()
    if not program:
        return "unavailable"
    groups = endpoint_groups(result, assets, target_guard)
    if not groups:
        return "no matching endpoint"

    def still_allowed():
        return not cancelled() and target_guard(result.domain)

    addresses = list(groups)
    skipped = addresses[MAX_ADDRESSES:]
    for address in skipped:
        _mark(groups[address], NOT_CHECKED, "Incomplete coverage", f"address limit ({MAX_ADDRESSES}) reached")
    addresses = addresses[:MAX_ADDRESSES]
    progress("scan", f"Nmap: checking {len(addresses)} address(es) measured by ReconAI")

    semaphore = asyncio.Semaphore(ADDRESS_CONCURRENCY)
    observed = {}
    interrupted = False

    async def one(address):
        nonlocal interrupted
        async with semaphore:
            if interrupted or not still_allowed():
                interrupted = True
                return
            if deadline is not None and time.monotonic() >= deadline:
                _mark(groups[address], NOT_CHECKED, "Incomplete coverage", "Nmap time budget reached")
                return
            rows = groups[address]
            try:
                states = await observe(program, address, {row.port for row in rows})
            except (OSError, ValueError, ElementTree.ParseError, asyncio.TimeoutError, NotImplementedError):
                states = {}
            observed[address] = states

    await asyncio.gather(*(one(address) for address in addresses))
    # Approval may be revoked while Nmap runs; then nothing it saw is kept.
    if interrupted or not still_allowed():
        for rows in groups.values():
            for row in rows:
                row.nmap_check = None
        return "interrupted"
    for address, states in observed.items():
        for row in groups[address]:
            nmap_state, comparison = decide(row.state, states.get(row.port))
            _mark([row], nmap_state, comparison)
    complete = all(row.nmap_check and row.nmap_check["comparison"] != "Incomplete coverage"
                   for rows in groups.values() for row in rows)
    return f"{'completed' if complete else 'partial'}: {_summary(result)}"
