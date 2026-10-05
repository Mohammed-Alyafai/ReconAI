"""Pydantic models — the single definition of what a finding looks like.

Every scanner returns these; the database stores them; the AI layer will
consume them as its structured input in Phase 3. Keeping one schema means the
LLM never has to parse prose.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel as _BaseModel
from pydantic import ConfigDict, Field


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class BaseModel(_BaseModel):
    """Shared base for every scan model.

    `validate_assignment=True` makes the `Field(...)` constraints real. The
    orchestrator mutates models after construction (host, cpe, is_live), and
    without this, `PortFinding(port=80).port = 99999` was silently accepted —
    the constraints were documentation rather than enforcement.
    """

    model_config = ConfigDict(validate_assignment=True, extra="forbid")


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}[self.value]


class Asset(BaseModel):
    """A hostname discovered on the external surface."""

    hostname: str
    ip_addresses: list[str] = Field(default_factory=list)
    source: str = "unknown"  # crtsh | dns | bruteforce
    is_live: bool = False
    http_status: int | None = None
    title: str | None = None
    server: str | None = None
    first_seen: str = Field(default_factory=utcnow)


class PortFinding(BaseModel):
    host: str | None = None  # which host the port belongs to
    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    state: str = "open"  # open | closed | filtered
    service: str | None = None
    version: str | None = None
    banner: str | None = None

    @property
    def label(self) -> str:
        return f"{self.service or 'unknown'}:{self.port}"


class Technology(BaseModel):
    """A fingerprinted technology, with the evidence that proves it."""

    hostname: str | None = None  # which host it was found on
    name: str
    version: str | None = None
    confidence: int = Field(default=50, ge=0, le=100)
    evidence: str | None = None
    cpe: str | None = None  # later matched against NVD


class TLSFinding(BaseModel):
    hostname: str
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    is_expired: bool = False
    is_self_signed: bool = False
    san: list[str] = Field(default_factory=list)
    tls_version: str | None = None
    cipher: str | None = None
    weak_protocol: bool = False
    problems: list[str] = Field(default_factory=list)


class EmailSecurity(BaseModel):
    """SPF / DMARC / MX posture for the registrable domain."""

    domain: str
    spf_record: str | None = None
    spf_valid: bool = False
    spf_all_mechanism: bool = False  # ~all is a DMARC best practice
    dmarc_record: str | None = None
    dmarc_policy: str | None = None
    dmarc_subdomain_policy: str | None = None
    mx_records: list[str] = Field(default_factory=list)
    problems: list[str] = Field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(1 for p in self.problems)


class CVEMatch(BaseModel):
    cve_id: str
    hostname: str | None = None  # which host the vulnerable product was found on
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity: str | None = None
    is_kev: bool = False  # CISA Known Exploited — a large real-world risk multiplier
    description: str | None = None
    published: str | None = None
    matched_cpe: str | None = None


class Finding(BaseModel):
    """One actionable item. This is the unit the remediation plan is built from."""

    category: str  # tls | email | cve | port | technology | dns
    title: str
    severity: Severity
    description: str
    hostname: str | None = None
    port: int | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    cve_id: str | None = None
    cvss_score: float | None = None
    is_kev: bool = False
    mitre_technique: str | None = None  # e.g. T1190
    remediation: str | None = None
    detected_at: str = Field(default_factory=utcnow)

    @property
    def sort_key(self) -> tuple[int, float]:
        return (self.severity.rank, self.cvss_score or 0.0)


class ScanResult(BaseModel):
    """Everything one scan produced — the single JSON blob handed to the AI."""

    domain: str
    scan_id: int | None = None
    started_at: str = Field(default_factory=utcnow)
    finished_at: str | None = None
    duration_seconds: float | None = None
    assets: list[Asset] = Field(default_factory=list)
    ports: list[PortFinding] = Field(default_factory=list)
    technologies: list[Technology] = Field(default_factory=list)
    tls: list[TLSFinding] = Field(default_factory=list)
    email_security: EmailSecurity | None = None
    cves: list[CVEMatch] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    @property
    def risk_summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts