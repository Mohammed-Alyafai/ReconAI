"""Second, public source for subdomain discovery: ProjectDiscovery subfinder.

ReconAI's own discovery (``subdomains.py``) reads Certificate Transparency
logs and, in normal/full mode, tries a small DNS word list. subfinder is the
independent public tool: it queries its own set of passive sources. The two
name lists are compared, and names found only by subfinder are added as
candidates so that the normal scope check and host limit decide whether they
are probed. subfinder never probes anything itself (passive mode only).

The tool is optional. When it is not installed the scan runs exactly as
before and the comparison is reported as "unavailable".
"""
import asyncio
import os
import shutil
from pathlib import Path

from reconai.scanners.subdomains import _VALID_HOST

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_NAMES = 2000
SOURCE_TIMEOUT_SECONDS = 20   # subfinder -timeout: per passive source
# subfinder prints its names only when it finishes (measured 10 Dec 2026:
# every name arrived at the very end, after 43-77 s for nmap.org). If ReconAI
# kills it first, the comparison gets nothing. So subfinder's own -max-time
# (whole minutes) is kept GRACE_SECONDS below ReconAI's budget: subfinder then
# stops itself and still prints what it found.
GRACE_SECONDS = 10
MAX_BUDGET_SECONDS = 70


def budget_for(scan_deadline):
    """Seconds ReconAI waits for subfinder: 40% of the deadline, 15-70 s."""
    return max(15.0, min(float(MAX_BUDGET_SECONDS), float(scan_deadline) * 0.4))


def max_time_minutes(budget_seconds):
    """subfinder -max-time in whole minutes, leaving GRACE_SECONDS to print."""
    return max(1, int((float(budget_seconds) - GRACE_SECONDS) // 60))


def executable():
    """Find subfinder: RECON_SUBFINDER_PATH, then PATH, then common folders."""
    configured = os.environ.get("RECON_SUBFINDER_PATH", "").strip()
    if configured and Path(configured).is_file():
        return configured
    found = shutil.which("subfinder")
    if found:
        return found
    project = Path(__file__).resolve().parents[2]
    for candidate in (Path.home() / "go" / "bin" / "subfinder.exe",
                      Path.home() / "go" / "bin" / "subfinder",
                      project / "tools" / "subfinder.exe",
                      project / "tools" / "subfinder"):
        if candidate.is_file():
            return str(candidate)
    return None


def parse_names(output, domain):
    """Keep only valid hostnames inside *domain*; wildcards are never hosts."""
    names = set()
    text = output.decode("utf-8", errors="replace") if isinstance(output, (bytes, bytearray)) else str(output)
    for line in text.splitlines():
        name = line.strip().lower().rstrip(".")
        if not name or name.startswith("*."):
            continue
        if _VALID_HOST.fullmatch(name) and (name == domain or name.endswith("." + domain)):
            names.add(name)
            if len(names) >= MAX_NAMES:
                break
    return sorted(names)


async def run(domain, budget_seconds):
    """Run subfinder passively. Returns (names, complete).

    Output read before the budget ends is kept, so a slow source cannot throw
    away the names other sources already returned.
    """
    program = executable()
    if not program:
        raise FileNotFoundError("subfinder is not installed")
    budget_seconds = max(5.0, float(budget_seconds))
    args = [program, "-d", domain, "-silent", "-duc",
            "-timeout", str(SOURCE_TIMEOUT_SECONDS),
            "-max-time", str(max_time_minutes(budget_seconds))]
    process = await asyncio.create_subprocess_exec(
        *args, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    body = bytearray()

    async def read_all():
        while True:
            chunk = await process.stdout.read(65536)
            if not chunk:
                break
            if len(body) + len(chunk) > MAX_OUTPUT_BYTES:
                raise ValueError("subfinder output exceeded its size limit")
            body.extend(chunk)
        await process.wait()

    complete = True
    try:
        await asyncio.wait_for(read_all(), budget_seconds)
    except asyncio.TimeoutError:
        complete = False
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.communicate()
    names = parse_names(bytes(body), domain)
    if complete and process.returncode and not names:
        raise ValueError("subfinder did not return a usable result")
    return names, complete


def summarize(native_names, subfinder_names):
    native, external = set(native_names), set(subfinder_names)
    return {"both": len(native & external), "only_reconai": len(native - external),
            "only_subfinder": len(external - native)}


def status_text(counts, complete):
    word = "completed" if complete else "partial (time budget reached)"
    return (f"{word}: {counts['both']} found by both, {counts['only_reconai']} only ReconAI, "
            f"{counts['only_subfinder']} only subfinder")
