"""CVE matching: detect a version, look up the NVD, enrich with CISA KEV.

Phase 1 implements the CPE generation, the KEV catalogue, and a cached NVD
client. The NVD lookup degrades gracefully: with no API key the anonymous rate
limit (5 requests / 30s) makes live matching impractical inside a demo, so the
client reports why rather than hanging.
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path

import requests

from reconai.core.config import CONFIG

logger = logging.getLogger(__name__)

# Product name -> CPE vendor:product, for the stacks we can actually fingerprint
# from headers alone. Deliberately conservative: a wrong CPE produces CVEs that
# do not apply, which is worse than no CVE data.
_CPE_MAP: dict[str, tuple[str, str]] = {
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla"),
    "typo3": ("typo3", "typo3"),
    "nginx": ("f5", "nginx"),
    "apache": ("apache", "http_server"),
    "iis": ("microsoft", "internet_information_services"),
    "php": ("php", "php"),
    "laravel": ("laravel", "laravel"),
    "django": ("django", "django"),
    "spring-boot": ("vmware", "spring_framework"),
    "phpmyadmin": ("phpmyadmin", "phpmyadmin"),
    "moodle": ("moodle", "moodle"),
    "next.js": ("vercel", "next.js"),
    "grafana": ("grafana", "grafana"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "redis": ("redis", "redis"),
    "mongodb": ("mongodb", "mongodb"),
}


def build_cpe(technology: str, version: str | None) -> str | None:
    """Build a CPE 2.3 match string for a fingerprinted technology."""
    key = technology.lower().strip()
    entry = _CPE_MAP.get(key)
    if not entry:
        return None
    vendor, product = entry
    if not version:
        return None  # NVD needs an exact version to be meaningful
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


class KEVCache:
    """CISA Known Exploited Vulnerabilities — a flat JSON catalogue.

    A KEV-listed CVE is being exploited in the wild right now. It is worth far
    more than its CVSS score suggests, so it dominates our prioritisation.
    """

    def __init__(self, cache_path: Path | None = None) -> None:
        self.cache_path = cache_path or (CONFIG.db_path.parent / "kev_cache.json")
        self._by_cve: dict[str, dict] = {}
        self.loaded = False

    def load(self, refresh: bool = False) -> bool:
        if self.loaded and not refresh:
            return True
        if self.cache_path.is_file() and not refresh:
            try:
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                self._by_cve = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
                self.loaded = True
                logger.info("KEV cache: %d entries from disk", len(self._by_cve))
                return True
            except (OSError, ValueError, KeyError) as exc:
                logger.warning("KEV cache unreadable (%s); refreshing", exc)

        try:
            resp = requests.get(CONFIG.kev_url, timeout=30, headers={"User-Agent": CONFIG.user_agent})
            resp.raise_for_status()
            data = resp.json()
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(data), encoding="utf-8")
            self._by_cve = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
            self.loaded = True
            logger.info("KEV catalogue: %d entries downloaded", len(self._by_cve))
            return True
        except Exception as exc:  # noqa: BLE001 - enrichment is optional
            logger.warning("Could not fetch KEV catalogue: %s", exc)
            return False

    def lookup(self, cve_id: str) -> dict | None:
        return self._by_cve.get(cve_id.upper())

    def is_kev(self, cve_id: str) -> bool:
        return cve_id.upper() in self._by_cve

    @property
    def count(self) -> int:
        return len(self._by_cve)


class NVDClient:
    """Minimal, rate-limit-aware NVD 2.0 client.

    NVD allows 5 requests / 30s without a key and 50 with one. That difference
    decides whether live matching is viable, so it is enforced here rather than
    left to chance.
    """

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key or CONFIG.nvd_api_key or ""
        self.min_interval = 30.0 / (50 if self.api_key else 5)
        self._last_call = 0.0
        self._cache: dict[str, list[dict]] = {}
        self.rate_limited = False
        self.note = ""

    @property
    def viable(self) -> bool:
        """Live matching is only practical with an API key."""
        return bool(self.api_key)

    def _throttle(self) -> None:
        """Sleep to respect the rate limit. Blocking.

        Only safe off the event loop — call it from a worker thread via
        ``asyncio.to_thread``. Calling it directly froze the whole pipeline for
        the full interval during CVE matching, which is precisely when progress
        feedback and cancellation matter most.
        """
        elapsed = time.monotonic() - self._last_call
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last_call = time.monotonic()

    def lookup_cpe(self, cpe: str) -> list[dict]:
        """Return raw CVE records affecting *cpe* (empty list on any failure)."""
        if cpe in self._cache:
            return self._cache[cpe]

        params = {"cpeName": cpe, "resultsPerPage": 20}
        headers = {"User-Agent": CONFIG.user_agent}
        if self.api_key:
            headers["apiKey"] = self.api_key

        self._throttle()
        try:
            resp = requests.get(CONFIG.nvd_base_url, params=params, headers=headers, timeout=30)
        except requests.RequestException as exc:
            self.note = f"NVD request failed: {exc}"
            logger.warning(self.note)
            return []

        if resp.status_code == 403:
            self.rate_limited = True
            self.note = (
                "NVD rate limit hit. Anonymous access allows 5 requests/30s; "
                "set NVD_API_KEY in .env for 50/30s."
            )
            logger.warning(self.note)
            return []

        try:
            data = resp.json()
        except ValueError:
            self.note = "NVD returned a non-JSON response."
            return []

        records = []
        for vuln in data.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            metrics = cve.get("metrics", {})
            cvss_data = (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or [])
            score, vector, severity = None, None, None
            if cvss_data:
                primary = cvss_data[0].get("cvssData", {})
                score = primary.get("baseScore")
                vector = primary.get("vectorString")
                severity = primary.get("baseSeverity")
            descriptions = cve.get("descriptions", [])
            description = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"), None
            )
            records.append({
                "cve_id": cve.get("id"),
                "cvss_score": score,
                "cvss_vector": vector,
                "severity": severity,
                "description": (description or "")[:600],
                "published": cve.get("published"),
                "matched_cpe": cpe,
            })

        self._cache[cpe] = records
        return records


def severity_from_cvss(score: float | None) -> str:
    """Map a CVSS base score to a severity band."""
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"