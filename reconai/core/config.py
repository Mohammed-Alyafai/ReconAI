"""Configuration loaded from environment / .env — never hardcode secrets here.

Phase 1 uses only free, no-key sources. AI and NVD keys are read here so the
rest of the codebase is already wired for them when you fill in .env later.
"""

from __future__ import annotations

import os
import json
import math
import ipaddress
import re
from contextvars import ContextVar
from contextlib import contextmanager
from dataclasses import replace
from dataclasses import dataclass, field
from pathlib import Path
from reconai.version import __version__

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
        raise ValueError(f"{name} must be an integer") from None


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env(name) or default)
    except ValueError:
        raise ValueError(f"{name} must be a number") from None


def _env_bool(name: str, default: bool = False) -> bool:
    raw = _env(name).lower()
    if not raw:
        return default
    if raw not in {"1", "true", "yes", "on", "0", "false", "no", "off"}:
        raise ValueError(f"{name} must be true or false")
    return raw in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    # --- storage -------------------------------------------------------
    db_path: Path = field(default_factory=lambda: Path(_env("RECON_DB_PATH") or ROOT / "data" / "reconai.db").expanduser())

    # --- recon tuning --------------------------------------------------
    http_timeout: int = field(default_factory=lambda: _env_int("RECON_HTTP_TIMEOUT", 15))
    connect_timeout: float = field(default_factory=lambda: _env_float("RECON_CONNECT_TIMEOUT", 1.5))
    max_concurrency: int = field(default_factory=lambda: _env_int("RECON_MAX_CONCURRENCY", 50))
    dkim_selectors: tuple[str, ...] = field(default_factory=lambda: tuple(s.strip() for s in _env('RECON_DKIM_SELECTORS').split(',') if s.strip()))
    # Overall budget for the per-host stage. Without it a single hung host (or a
    # slow crt.sh retry) can blow a demo; the scan returns partial results and
    # says so rather than hanging.
    scan_deadline: int = field(default_factory=lambda: _env_int("RECON_SCAN_DEADLINE", 180))
    user_agent: str = field(
        default_factory=lambda: _env("RECON_USER_AGENT") or f"ReconAI/{__version__} (authorized assessment)"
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
    nvd_api_key: str = field(default_factory=lambda: _env("NVD_API_KEY"), repr=False)
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    nvd_cache_ttl: int = field(default_factory=lambda: _env_int('RECON_NVD_CACHE_TTL', 86400))
    kev_cache_ttl: int = field(default_factory=lambda: _env_int('RECON_KEV_CACHE_TTL', 21600))
    nvd_max_pages: int = field(default_factory=lambda: _env_int('RECON_NVD_MAX_PAGES', 10))
    nvd_page_size: int = field(default_factory=lambda: _env_int('RECON_NVD_PAGE_SIZE', 200))

    # --- AI layer -------------------------------------------------------
    # Switching between a local model and a hosted API is ONE value:
    # AI_PROVIDER = ollama | deepseek. Everything else is resolved per
    # provider, so you never edit four variables to test the demo path.
    #
    #   AI_PROVIDER=ollama    -> uses AI_MODEL with OLLAMA_HOST, no key needed
    #   AI_PROVIDER=deepseek  -> uses DEEPSEEK_API_KEY + DEEPSEEK_BASE_URL
    #
    # AI_MODEL is provider-aware: a bare name resolves to that provider's
    # default, while "provider/model" pins it explicitly (e.g. "ollama/llama3.1:8b").
    ai_provider: str = field(default_factory=lambda: _env("AI_PROVIDER", "ollama"))
    ai_model: str = field(default_factory=lambda: _env("AI_MODEL", ""))

    ollama_host: str = field(default_factory=lambda: _env("OLLAMA_HOST", "http://localhost:11434"))
    ollama_model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "llama3.1:8b"))
    nvidia_api_key: str = field(default_factory=lambda: _env("NVIDIA_API_KEY"), repr=False)
    nvidia_model: str = field(default_factory=lambda: _env("NVIDIA_MODEL", "nvidia/nemotron-3-ultra-550b-a55b"))
    nvidia_mistral_model: str = field(default_factory=lambda: _env("NVIDIA_MISTRAL_MODEL", "mistralai/mistral-large-4-1t-a52b"))
    deepseek_api_key: str = field(default_factory=lambda: _env("DEEPSEEK_API_KEY"), repr=False)
    deepseek_base_url: str = field(
        default_factory=lambda: _env("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
    )
    deepseek_model: str = field(default_factory=lambda: _env("DEEPSEEK_MODEL", "deepseek-chat"))
    # Ollama's structured-output mode enforces a JSON schema on generation,
    # which is far more reliable than prompting a model to return JSON.
    ollama_json_mode: bool = field(default_factory=lambda: _env_bool("OLLAMA_JSON_MODE", True))
    # Local CPU inference can take several minutes; keep its timeout separate
    # from the shorter hosted-provider timeout below.
    ollama_timeout: int = field(default_factory=lambda: _env_int("OLLAMA_TIMEOUT", 900))
    # The evidence envelope exceeds Ollama's default 4k context even for the demo.
    # Reserve room for both saved evidence and the structured narration response.
    ai_model_context_limits: dict = field(default_factory=lambda: json.loads(_env("AI_MODEL_CONTEXT_LIMITS", "{}") or "{}"))
    ollama_context_length: int = field(default_factory=lambda: _env_int("OLLAMA_CONTEXT_LENGTH", 16384))
    ai_timeout: int = field(default_factory=lambda: _env_int("AI_TIMEOUT", 240))
    ai_max_tokens: int = field(default_factory=lambda: _env_int("AI_MAX_TOKENS", 4096))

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

    def model_context_limit(self, provider, model):
        local = provider == "ollama"
        default = self.ollama_context_length if local else 16384
        limit = self.ai_model_context_limits.get(f"{provider}/{model}", default)
        return min(limit, default) if local else limit

    def validate(self):
        """Fail startup clearly rather than silently clamping operator mistakes.

        Historical execution policies keep their own replay contract; this checks
        the current deployment configuration without rewriting saved policies.
        """
        from urllib.parse import urlsplit
        for name, low, high in (
            ("http_timeout", 1, 300), ("connect_timeout", .1, 120),
            ("max_concurrency", 1, 200), ("scan_deadline", 1, 3600),
            ("nvd_cache_ttl", 1, 2592000), ("kev_cache_ttl", 1, 2592000),
            ("nvd_max_pages", 1, 50), ("nvd_page_size", 1, 2000),
            ("ollama_timeout", 1, 1200), ("ai_timeout", 1, 1200),
            ("ollama_context_length", 4096, 32768),
            ("ai_max_tokens", 1, 8192),
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not low <= value <= high:
                raise ValueError(f"{name} must be between {low} and {high}")
        if not isinstance(self.ai_model_context_limits, dict) or any(
            not isinstance(k, str) or "/" not in k or type(v) is not int or not 4096 <= v <= 1048576
            for k, v in self.ai_model_context_limits.items()
        ):
            raise ValueError("AI_MODEL_CONTEXT_LIMITS requires provider/model keys and integer token ceilings between 4096 and 1048576")
        if len(self.dkim_selectors) > 10 or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", s) for s in self.dkim_selectors):
            raise ValueError("RECON_DKIM_SELECTORS allows at most ten valid selector labels")
        if not self.user_agent or len(self.user_agent) > 256 or any(ord(c) < 32 for c in self.user_agent):
            raise ValueError("RECON_USER_AGENT must be a nonempty single-line value of at most 256 characters")
        provider = self.ai_model.split("/", 1)[0] if "/" in self.ai_model else self.ai_provider
        if provider not in {"ollama", "deepseek", "nvidia", "nvidia_mistral"} or self.ai_provider not in {"ollama", "deepseek", "nvidia", "nvidia_mistral"}:
            raise ValueError("AI_PROVIDER / AI_MODEL provider must be ollama, deepseek, nvidia or nvidia_mistral")
        if _env("AI_FALLBACK_PROVIDER", "none").lower() != "none":
            raise ValueError("AI_FALLBACK_PROVIDER must be none; cloud switching is explicit")
        for name in ("ollama_host", "deepseek_base_url"):
            try:
                parsed = urlsplit(getattr(self, name))
                port = parsed.port
                valid = parsed.scheme in {"http", "https"} and parsed.hostname and not (parsed.username or parsed.password or parsed.query or parsed.fragment) and port != 0
            except ValueError:
                valid = False
            if not valid:
                raise ValueError(f"{name} must be an HTTP(S) endpoint without credentials, query or fragment")
        if provider in {"nvidia", "nvidia_mistral"} and not self.nvidia_api_key:
            raise ValueError("NVIDIA_API_KEY is required when NVIDIA is selected")
        if provider == "deepseek" and not self.deepseek_api_key:
            raise ValueError("DEEPSEEK_API_KEY is required when DeepSeek is selected")
        if provider == "deepseek" and not self.deepseek_base_url.startswith("https://"):
            raise ValueError("DeepSeek requires an HTTPS endpoint")
        for name, model in (("OLLAMA_MODEL", self.ollama_model), ("DEEPSEEK_MODEL", self.deepseek_model), ("NVIDIA_MODEL", self.nvidia_model), ("NVIDIA_MISTRAL_MODEL", self.nvidia_mistral_model), ("AI_MODEL", self.ai_model)):
            if (name != "AI_MODEL" and not model) or model.endswith('/') or len(model) > 200 or any(c.isspace() or ord(c) < 32 for c in model):
                raise ValueError(f"{name} must be a valid single model identifier")
        if self.db_path.exists() and not self.db_path.is_file():
            raise ValueError("RECON_DB_PATH must name a database file")


CONFIG = Config()
_EXECUTION_CONFIG = ContextVar("reconai_execution_config", default=None)
_EXECUTION_OPTIONS = ContextVar("reconai_execution_options", default={})
POLICY_CONFIG_FIELDS = (
    "http_timeout", "connect_timeout", "max_concurrency", "scan_deadline",
    "user_agent", "crtsh_url", "nvd_base_url", "kev_url",
    "nvd_cache_ttl", "kev_cache_ttl", "nvd_max_pages", "nvd_page_size",
)


def scan_config(default=CONFIG):
    return _EXECUTION_CONFIG.get() or default


def scanner_option(name, default):
    return _EXECUTION_OPTIONS.get().get(name, default)


@contextmanager
def execution_settings(snapshot):
    values = snapshot.get("configuration", {})
    overrides = {
        key: values[key] for key in POLICY_CONFIG_FIELDS if key in values
    }
    if snapshot.get("feature_flags", {}).get("nvd_live_enabled") is False:
        overrides["nvd_api_key"] = ""
    token = _EXECUTION_CONFIG.set(replace(CONFIG, **overrides))
    options_token = _EXECUTION_OPTIONS.set({'dkim_selectors': [], **snapshot.get("scanner_options", {})})
    try:
        yield
    finally:
        _EXECUTION_CONFIG.reset(token)
        _EXECUTION_OPTIONS.reset(options_token)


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
    try:
        # `ip.is_global` covers IPv4/IPv6 private, loopback, link-local,
        # documentation, multicast, reserved, and mapped-address ranges.
        address = ipaddress.ip_address(host)
        return (address.is_global and not address.is_multicast
                and not address.is_reserved and not address.is_unspecified)
    except ValueError:
        pass
    if host.startswith(_BLOCKED_HOST_PREFIXES):
        return False
    # 172.16.0.0/12 is private too.
    if re.match(r"^172\.(1[6-9]|2\d|3[01])\.", host):
        return False
    return True


def normalize_target(value: str) -> str | None:
    """Return a canonical IP/domain, rejecting URLs and malformed hostnames."""
    host = (value or "").strip().lower().rstrip(".")
    if not host or any(char in host for char in "/\\@?#") or "%" in host:
        return None
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    if len(ascii_host) > 253:
        return None
    labels = ascii_host.split(".")
    if len(labels) < 2 or any(
        len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        return None
    return ascii_host


def _authorization_covers(target: str, reference: str) -> bool:
    """Match explicit domain tokens; allow a named parent to cover subdomains."""
    text = (reference or "").lower()
    # References commonly contain prose or URLs. Extract domain tokens so
    # `notexample.com` and `example.com.attacker.test` cannot authorize a target.
    scopes = re.findall(
        r"(?<![a-z0-9-])(?:[a-z0-9-]+\.)+[a-z0-9-]+(?![a-z0-9-])", text
    )
    if target in scopes or any(target.endswith("." + scope) for scope in scopes):
        return True
    # Public IP targets are also accepted. Delimiters prevent a partial-IP hit.
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return False
    return bool(re.search(
        rf"(?<![a-f0-9:.]){re.escape(target)}(?![a-f0-9:.])", text
    ))


def authorisation_error(
    domain: str,
    authorization_ref: str | None = None,
    require_auth: bool | None = None,
) -> str | None:
    """Return a human-readable reason the scan may not proceed, or None if OK.

    Two independent checks, both enforced in code:

    1. Authorisation must exist AND be bound to this target. A blanket reference
       string used to authorise every domain ever scanned.
    2. The target must be publicly routable. Private, loopback, link-local and
       cloud-metadata addresses are refused regardless of authorisation.

    Reads the environment at call time so a .env edit takes effect without a
    restart and the gate stays testable.

    *authorization_ref* / *require_auth* override the environment for callers
    (e.g. the web UI) that carry a per-request credential. Passing them avoids
    mutating the global CONFIG, which races under concurrent scans.
    """
    normalized = normalize_target(domain) if isinstance(domain, str) else None
    if normalized is None:
        return f"'{domain}' is not a valid domain name or IP address."
    domain = normalized
    if not is_publicly_routable(domain):
        return (
            f"Refusing to scan '{domain}': it is not a publicly routable target. "
            "Loopback, private, link-local and cloud-metadata addresses are excluded."
        )

    if require_auth is None:
        require_auth = _env_bool("RECON_REQUIRE_AUTH", True)
    if not require_auth:
        return None

    reference = authorization_ref if authorization_ref is not None else _env("SCAN_AUTHORIZATION_REF")
    # Reject placeholder values that would otherwise pass a non-empty check.
    if not isinstance(reference, str) or not reference.strip() or reference.strip().lower() in {"x", "none", "n/a", "na", "todo", "tbd", "test"}:
        return (
            "Refusing to scan: no usable authorisation on record. Set "
            "SCAN_AUTHORIZATION_REF in .env to your written permission reference, "
            "including the domain it covers (e.g. 'contract-2026-114: example.com')."
        )

    # The reference must name this domain, so one permission letter cannot be
    # reused to scan an arbitrary third party.
    if not _authorization_covers(domain, reference):
        return (
            f"'{domain}' is not covered by SCAN_AUTHORIZATION_REF. The reference "
            f"('{reference}') must name the target domain, so a single authorisation "
            "cannot be reused against other hosts."
        )
    return None
