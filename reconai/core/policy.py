"""Scan policy — explicit scope, mode and limits so accidental scans are hard.

Safe (default): CT discovery + top web ports only, no bruteforce.
Single host: explicit target only, ports 22/80/443 and TLS, no HTTP path probes.
Normal: safe + DNS bruteforce + full curated port list.
Extended: normal + a larger host cap (still bounded, still discovery-only).
"""

from __future__ import annotations

from dataclasses import dataclass
from dataclasses import asdict

from reconai.core.config import CONFIG


FOCUSED_PORTS = (80, 443, 8080, 8443)
MAX_HOSTS = 100

@dataclass(frozen=True)
class ScanPolicy:
    mode: str = "safe"  # host | safe | normal | full
    discover_subdomains: bool = True
    probe_http: bool = True
    max_hosts: int = 50
    use_bruteforce: bool = False
    resolve_dns: bool = True
    enrich_cves: bool = True
    ports: tuple[int, ...] = FOCUSED_PORTS

    @classmethod
    def from_mode(cls, mode: str, limit_hosts: int | None = None) -> "ScanPolicy":
        if mode is None:
            mode = "safe"
        if not isinstance(mode, str):
            raise ValueError("mode must be host, safe, normal, or full")
        mode = mode.strip().lower()
        if mode not in ("host", "safe", "normal", "full"):
            raise ValueError("mode must be host, safe, normal, or full")
        mode_limits = {"host": 1, "safe": 20, "normal": 50, "full": MAX_HOSTS}
        default_hosts = mode_limits[mode]
        if limit_hosts is not None:
            if isinstance(limit_hosts, bool) or not isinstance(limit_hosts, int):
                raise ValueError("limit_hosts must be a whole number")
            if not 1 <= limit_hosts <= mode_limits[mode]:
                raise ValueError(
                    f"limit_hosts must be between 1 and {mode_limits[mode]} for {mode} mode"
                )
        return cls(
            mode=mode,
            discover_subdomains=(mode != "host"),
            probe_http=(mode != "host"),
            max_hosts=limit_hosts if limit_hosts is not None else default_hosts,
            use_bruteforce=(mode in ("normal", "full")),
            resolve_dns=True,
            enrich_cves=(mode != "host"),
            ports=(22, 80, 443) if mode == "host" else FOCUSED_PORTS if mode == "safe" else CONFIG.scan_ports,
        )

    def as_scan_kwargs(self) -> dict:
        return {
            "discover_subdomains": self.discover_subdomains,
            "probe_http": self.probe_http,
            "use_bruteforce": self.use_bruteforce,
            "resolve_dns": self.resolve_dns,
            "enrich_cves": self.enrich_cves,
            "limit_hosts": self.max_hosts,
            "ports": self.ports,
        }

    def snapshot(self, *, target=None, scopes=None):
        from reconai.core.config import POLICY_CONFIG_FIELDS
        from reconai.version import PIPELINE_VERSION
        import dns.resolver
        return {
            "version": 1, "profile": self.mode, "options": asdict(self),
            "scope": {"target": target, "approved_scopes": scopes or []},
            "configuration": {key: getattr(CONFIG, key) for key in POLICY_CONFIG_FIELDS},
            "pipeline_version": PIPELINE_VERSION,
            "feature_flags": {"nvd_live_enabled": bool(CONFIG.nvd_api_key),
                              "authorization_required_at_submission": CONFIG.require_authorization},
            "scanner_options": {"dns_timeout": 3, "dns_lifetime": 3, "email_timeout": 5,
                                "tls_timeout": 6, "host_concurrency": 12,
                                "dkim_selectors": list(CONFIG.dkim_selectors),
                                "resolver_nameservers": list(dns.resolver.Resolver().nameservers)},
            "checks": {"dns": self.resolve_dns, "ports": True, "http": self.probe_http,
                       "tls": True, "email": True, "cve": self.enrich_cves, "ai": False},
        }

    @classmethod
    def from_snapshot(cls, snapshot):
        if snapshot.get("version") != 1:
            raise ValueError("Unknown persisted scan policy version")
        options = dict(snapshot["options"])
        options["ports"] = tuple(options["ports"])
        return cls(**options)
