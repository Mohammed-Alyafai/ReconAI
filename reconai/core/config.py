"""Configuration loaded from environment / .env — never hardcode secrets here.

Phase 1 uses only free, no-key sources. AI and NVD keys are read here so the
rest of the codebase is already wired for them when you fill in .env later.
"""

from __future__ import annotations

import os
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

    # --- AI layer (Phase 3 — wire up later) ----------------------------
    ollama_host: str = field(default_factory=lambda: _env("OLLAMA_HOST", "http://localhost:11434"))
    ollama_model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "qwen3:8b"))
    deepseek_api_key: str = field(default_factory=lambda: _env("DEEPSEEK_API_KEY"))
    deepseek_base_url: str = field(
        default_factory=lambda: _env("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
    )
    deepseek_model: str = field(default_factory=lambda: _env("DEEPSEEK_MODEL", "deepseek-chat"))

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


def authorisation_error(domain: str) -> str | None:
    """Return a human-readable reason the scan may not proceed, or None if OK.

    Reads the environment at call time rather than the module-level CONFIG, so
    a .env edit takes effect without a restart and the gate stays testable.
    """
    require_auth = _env_bool("RECON_REQUIRE_AUTH", True)
    if require_auth and not _env("SCAN_AUTHORIZATION_REF"):
        return (
            "Refusing to scan: no authorisation on record. Set SCAN_AUTHORIZATION_REF "
            "in .env to your written permission reference, or set RECON_REQUIRE_AUTH=false "
            "for an explicitly lab-only target you own."
        )
    if not domain or "." not in domain.strip().strip("."):
        return f"'{domain}' is not a valid domain name."
    return None