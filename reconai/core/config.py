"""Configuration loaded from environment / .env — never hardcode secrets here.

Phase 1 uses only free, no-key sources. AI and NVD keys are read here so the
rest of the codebase is already wired for them when you fill in .env later.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV_PATH = ROOT / ".env"


def load_dotenv(path: Path = ENV_PATH) -> None:
    """Minimal .env loader — avoids a python-dotenv dependency."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        # Don't clobber a real environment variable.
        os.environ.setdefault(key, value)


load_dotenv()


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name) or default)
    except ValueError:
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = _env(name).lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    # --- storage -------------------------------------------------------
    db_path: Path = field(default_factory=lambda: ROOT / "data" / "reconai.db")

    # --- recon tuning --------------------------------------------------
    http_timeout: int = field(default_factory=lambda: _env_int("RECON_HTTP_TIMEOUT", 15))
    connect_timeout: float = field(default_factory=lambda: float(_env("RECON_CONNECT_TIMEOUT", "1.5") or 1.5))
    max_concurrency: int = field(default_factory=lambda: _env_int("RECON_MAX_CONCURRENCY", 50))
    # Overall budget for the per-host stage. Without it a single hung host (or a
    # slow crt.sh retry) can blow a demo; the scan returns partial results and
    # says so rather than hanging.
    scan_deadline: int = field(default_factory=lambda: _env_int("RECON_SCAN_DEADLINE", 180))
    user_agent: str = field(
        default_factory=lambda: _env("RECON_USER_AGENT", "ReconAI/0.1 (academic research project)")
    )
    crtsh_url: str = "https://crt.sh/"

    # Ports worth probing on an external surface. Full-TCP (65535) is far too
    # slow for a demo; these are the ports that actually carry risk.
    scan_ports: tuple[int, ...] = (
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
        993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900,
        6379, 8000, 8008, 8080, 8443, 8888, 9000, 9090, 9200, 27017,
    )

    # --- CVE intelligence (optional in Phase 1) -------------------------
    nvd_api_key: str = field(default_factory=lambda: _env("NVD_API_KEY"))
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    # --- AI layer -------------------------------------------------------
    # Switching between a local model and a hosted API is ONE value:
    # AI_PROVIDER = ollama | deepseek. Everything else is resolved per
    # provider, so you never edit four variables to test the demo path.
    #
    #   AI_PROVIDER=ollama    -> uses AI_MODEL with OLLAMA_HOST, no key needed
    #   AI_PROVIDER=deepseek  -> uses DEEPSEEK_API_KEY + DEEPSEEK_BASE_URL
    #
    # AI_MODEL is provider-aware: a bare name resolves to that provider's
    # default, while "provider/model" pins it explicitly (e.g. "ollama/qwen3:8b").
    ai_provider: str = field(default_factory=lambda: _env("AI_PROVIDER", "ollama"))
    ai_model: str = field(default_factory=lambda: _env("AI_MODEL", ""))

    ollama_host: str = field(default_factory=lambda: _env("OLLAMA_HOST", "http://localhost:11434"))
    ollama_model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "qwen3:8b"))
    deepseek_api_key: str = field(default_factory=lambda: _env("DEEPSEEK_API_KEY"))
    deepseek_base_url: str = field(
        default_factory=lambda: _env("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
    )
    deepseek_model: str = field(default_factory=lambda: _env("DEEPSEEK_MODEL", "deepseek-chat"))
    # Ollama's structured-output mode enforces a JSON schema on generation,
    # which is far more reliable than prompting a model to return JSON.
    ollama_json_mode: bool = field(default_factory=lambda: _env_bool("OLLAMA_JSON_MODE", True))
    # Hard cap on generation so a slow model cannot stall the whole analysis.
    ai_timeout: int = field(default_factory=lambda: _env_int("AI_TIMEOUT", 120))
    ai_max_tokens: int = field(default_factory=lambda: _env_int("AI_MAX_TOKENS", 2000))

    # --- safety --------------------------------------------------------
    # Active scanning of infrastructure you don't own is unlawful in most
    # jurisdictions (e.g. the Computer Crime Act in the UK, or equivalents in
    # most other countries). This gate is enforced in code, not just documented.
    authorization_ref: str = field(default_factory=lambda: _env("SCAN_AUTHORIZATION_REF", ""))
    require_authorization: bool = field(default_factory=lambda: _env_bool("RECON_REQUIRE_AUTH", True))

    @property
    def nvd_rate_limit_per_30s(self) -> int:
        """NVD allows 5 requests/30s anonymously, 50 with a free key."""
        return 50 if self.nvd_api_key else 5


CONFIG = Config()


# Link-local and cloud metadata ranges are refused unconditionally: these are
# not internet-facing targets, and 169.254.169.254 in particular is the classic
# SSRF credential-theft endpoint. A defensive scanner has no business probing
# it regardless of what authorisation is claimed.
_BLOCKED_HOST_PREFIXES = ("127.", "10.", "192.168.", "0.", "169.254.", "255.")
_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "ip6-localhost", "metadata.google.internal"}


def is_publicly_routable(host: str) -> bool:
    """True when *host* is an ordinary public domain or IP, not internal."""
    host = (host or "").strip().lower().rstrip(".")
    if not host or host in _BLOCKED_HOSTS:
        return False
    if host.startswith(_BLOCKED_HOST_PREFIXES):
        return False
    # 172.16.0.0/12 is private too.
    if re.match(r"^172\.(1[6-9]|2\d|3[01])\.", host):
        return False
    return True


def authorisation_error(domain: str) -> str | None:
    """Return a human-readable reason the scan may not proceed, or None if OK.

    Two independent checks, both enforced in code:

    1. Authorisation must exist AND be bound to this target. A blanket reference
       string used to authorise every domain ever scanned.
    2. The target must be publicly routable. Private, loopback, link-local and
       cloud-metadata addresses are refused regardless of authorisation.

    Reads the environment at call time so a .env edit takes effect without a
    restart and the gate stays testable.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain or "." not in domain.strip("."):
        return f"'{domain}' is not a valid domain name."
    if not is_publicly_routable(domain):
        return (
            f"Refusing to scan '{domain}': it is not a publicly routable target. "
            "Loopback, private, link-local and cloud-metadata addresses are excluded."
        )

    if not _env_bool("RECON_REQUIRE_AUTH", True):
        return None

    reference = _env("SCAN_AUTHORIZATION_REF")
    # Reject placeholder values that would otherwise pass a non-empty check.
    if not reference or reference.strip().lower() in {"x", "none", "n/a", "na", "todo", "tbd", "test"}:
        return (
            "Refusing to scan: no usable authorisation on record. Set "
            "SCAN_AUTHORIZATION_REF in .env to your written permission reference, "
            "including the domain it covers (e.g. 'contract-2026-114: example.com')."
        )

    # The reference must name this domain, so one permission letter cannot be
    # reused to scan an arbitrary third party.
    if domain not in reference.lower():
        return (
            f"'{domain}' is not covered by SCAN_AUTHORIZATION_REF. The reference "
            f"('{reference}') must name the target domain, so a single authorisation "
            "cannot be reused against other hosts."
        )
    return None