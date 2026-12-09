"""Pydantic models — the single definition of what a finding looks like.

Every scanner returns these; the database stores them; the AI layer will
consume them as its structured input in Phase 3. Keeping one schema means the
LLM never has to parse prose.
"""

from __future__ import annotations

import uuid
from reconai.core.execution import ScanState

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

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
    discovery_evidence: list[dict[str, Any]] = Field(default_factory=list)
    dns_records: dict[str, list[str]] = Field(default_factory=dict)
    dns_outcomes: dict[str, str] = Field(default_factory=dict)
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
    ip: str | None = None
    observed_at: str = Field(default_factory=utcnow)
    source: str = 'tcp-connect'
    confidence: int = Field(default=30, ge=0, le=100)
    error: str | None = None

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
    ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str = 'tcp'
    source: str = 'http-fingerprint'
    observed_at: str = Field(default_factory=utcnow)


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
    ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    observed_at: str = Field(default_factory=utcnow)
    source: str = 'tls-handshake'
    check_state: Literal['PASS', 'FAIL', 'UNKNOWN', 'ERROR', 'NOT_ASSESSED'] = 'UNKNOWN'
    certificate_state: Literal['VALID', 'EXPIRED', 'NOT_YET_VALID', 'HOSTNAME_MISMATCH', 'UNKNOWN', 'ERROR'] = 'UNKNOWN'
    hostname_valid: bool | None = None
    chain_valid: bool | None = None
    sslyze_check: dict[str, Any] | None = None
    error: str | None = None


class DNSQueryOutcome(str, Enum):
    EXISTS = "EXISTS"
    ABSENT = "ABSENT"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    UNKNOWN = "UNKNOWN"


class EmailSecurity(BaseModel):
    """SPF / DMARC / MX posture for the registrable domain."""

    domain: str
    spf_record: str | None = None
    spf_valid: bool = False
    spf_all_mechanism: bool = False  # ~all is a DMARC best practice
    dmarc_policy_domain: str | None = None
    dmarc_discovery: list[dict[str, Any]] = Field(default_factory=list)
    published_spf_all_check: dict[str, Any] | None = None
    published_policy_check: dict[str, Any] | None = None
    dmarc_record: str | None = None
    dmarc_policy: str | None = None
    dmarc_effective_policy: str | None = None
    dmarc_subdomain_policy: str | None = None
    dmarc_nonexistent_policy: str | None = None
    mx_check: dict[str, Any] | None = None
    mx_records: list[str] = Field(default_factory=list)
    problems: list[str] = Field(default_factory=list)
    # Missing legacy metadata means UNKNOWN, never authoritative absence.
    query_outcomes: dict[str, DNSQueryOutcome] = Field(default_factory=dict)
    query_errors: dict[str, str] = Field(default_factory=dict)
    dkim_state: str = 'DKIM_SELECTOR_REQUIRED'
    dkim_selectors: dict[str, dict[str, Any]] = Field(default_factory=dict)
    check_states: dict[str, str] = Field(default_factory=dict)
    observed_at: str = Field(default_factory=utcnow)
    source: str = 'dns-email'

    @property
    def score(self) -> int:
        return len(self.problems)


class HTTPObservation(BaseModel):
    hostname: str
    ip: str | None = None
    port: int = Field(ge=1, le=65535)
    scheme: str
    status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    cookie_names: list[str] = Field(default_factory=list)
    title: str | None = None
    source: str = 'http-fingerprint'
    observed_at: str = Field(default_factory=utcnow)
    check_state: Literal['PASS', 'FAIL', 'UNKNOWN', 'ERROR', 'NOT_ASSESSED'] = 'UNKNOWN'
    error: str | None = None
    technology_check_state: Literal['PASS', 'FAIL', 'UNKNOWN', 'ERROR', 'NOT_ASSESSED'] = 'NOT_ASSESSED'
    technology_errors: list[str] = Field(default_factory=list)


class ServiceObservation(BaseModel):
    observation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    hostname: str
    ip: str | None = None
    port: int = Field(ge=1, le=65535)
    protocol: str = 'tcp'
    state: Literal['open', 'closed', 'unknown', 'error', 'filtered'] = 'unknown'
    service_name: str | None = None
    version: str | None = None
    banner: str | None = None
    confidence: int = Field(default=30, ge=0, le=100)
    source: str = 'tcp-connect'
    observed_at: str = Field(default_factory=utcnow)
    error: str | None = None
    nmap_check: dict[str, str] | None = None
    exposure_class: str = 'NOT_ASSESSED'
    technologies: list[Technology] = Field(default_factory=list)
    http: HTTPObservation | None = None
    tls: TLSFinding | None = None

class CVEMatch(BaseModel):
    cve_id: str
    hostname: str | None = None  # which host the vulnerable product was found on
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = None
    severity: str | None = None
    is_kev: bool = False  # CISA Known Exploited — a large real-world risk multiplier
    description: str | None = None
    published: str | None = None
    matched_cpe: str | None = None
    record_id: str | None = None
    intelligence_version: str | None = None
    asset_id: str | None = None
    assessment_uid: str | None = None
    service_observation_id: str | None = None
    ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str = 'tcp'
    service: str | None = None
    technology: str | None = None
    observed_version: str | None = None
    normalized_product: str | None = None
    normalized_version: str | None = None
    normalization: dict[str, Any] = Field(default_factory=dict)
    applicability: Literal['APPLICABLE', 'POTENTIALLY_APPLICABLE', 'NOT_APPLICABLE', 'UNKNOWN'] = 'UNKNOWN'
    match_confidence: Literal['HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] = 'UNKNOWN'
    explanation: str = 'Legacy candidate; version applicability was not evaluated.'
    cvss_version: str | None = None
    cvss_source: str | None = None
    cvss_metrics: dict[str, Any] = Field(default_factory=dict)
    kev_status: str = 'UNKNOWN'
    kev: dict[str, Any] = Field(default_factory=dict)
    provider: str = 'NVD'
    retrieved_at: str | None = None
    freshness: str = 'UNKNOWN'
    query_state: str = 'UNKNOWN'
    source_url: str | None = None
    last_modified: str | None = None
    supporting_evidence: list[dict[str, Any]] = Field(default_factory=list)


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
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    is_kev: bool = False
    mitre_technique: str | None = None  # e.g. T1190
    remediation: str | None = None
    detected_at: str = Field(default_factory=utcnow)
    # --- evidence integrity (§2) --------------------------------------
    # Stable ID so graph edges, remediation ranking and DB rows can reference
    # a finding without relying on object identity (which breaks across a
    # DB round-trip). Assigned in `build_findings`; never hand-written.
    finding_id: str = ""
    # 0-100 confidence in the observation. High = confirmed version + mapping;
    # low = inferred relationship requiring validation. Defaults per category
    # in the analyzer; AI hypotheses must use low.
    confidence: int = Field(default=50, ge=0, le=100)
    # Which scanner produced this (ports | tech | tls | email | cve | graph).
    evidence_source: str = "scanner"
    # FACT = directly observed; INFERENCE = reasonably inferred from evidence.
    # AI output is always a recommendation, never a fact — see ai/analysis.py.
    fact_kind: str = "fact"

    def ensure_id(self) -> str:
        """Assign a deterministic ID from category/title/host/port/cve."""
        if not self.finding_id:
            import hashlib

            raw = "|".join([
                self.category, self.title, self.hostname or "",
                str(self.port or ""), self.cve_id or "",
            ])
            self.finding_id = "F-" + hashlib.sha1(
                raw.encode("utf-8")).hexdigest()[:12]
        return self.finding_id

    @property
    def confidence_level(self) -> str:
        if self.confidence >= 80:
            return "high"
        if self.confidence >= 50:
            return "medium"
        return "low"

    @property
    def sort_key(self) -> tuple[int, float]:
        return (self.severity.rank, self.cvss_score or 0.0)


class ScanResult(BaseModel):
    """Everything one scan produced — the single JSON blob handed to the AI."""

    domain: str
    scan_id: int | None = None
    assessment_uid: str = Field(default_factory=lambda: uuid.uuid4().hex)
    execution_id: str | None = None
    scan_policy: dict[str, Any] = Field(default_factory=dict)
    completeness: dict[str, Any] = Field(default_factory=dict)
    observations: list[dict[str, Any]] = Field(default_factory=list)
    scoring_provenance: dict[str, Any] = Field(default_factory=dict)
    graph_provenance: dict[str, Any] | None = None
    remediation_provenance: dict[str, Any] | None = None
    stored_risk_score: int | None = Field(default=None, ge=0, le=100)
    started_at: str = Field(default_factory=utcnow)
    finished_at: str | None = None
    duration_seconds: float | None = None
    assets: list[Asset] = Field(default_factory=list)
    footprint_candidates: list[Asset] = Field(default_factory=list)
    services: list[ServiceObservation] = Field(default_factory=list)
    ports: list[PortFinding] = Field(default_factory=list)
    technologies: list[Technology] = Field(default_factory=list)
    tls: list[TLSFinding] = Field(default_factory=list)
    email_security: EmailSecurity | None = None
    cves: list[CVEMatch] = Field(default_factory=list)
    intelligence_queries: list[dict[str, Any]] = Field(default_factory=list)
    intelligence_completeness: Literal['COMPLETE', 'PARTIAL', 'UNKNOWN', 'ERROR', 'NOT_ASSESSED'] = 'NOT_ASSESSED'
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    # --- pipeline reliability (§1, §3, §12, §16) -----------------------
    # COMPLETED = full pipeline; PARTIAL = deadline/cancel/component failure
    # but evidence preserved; FAILED = nothing usable.
    status: ScanState = ScanState.COMPLETED
    # Per-stage elapsed seconds, e.g. {"discover": 4.2, "cve": 31.0}.
    timings: dict[str, float] = Field(default_factory=dict)
    # Per-dependency health, e.g. {"nvd": "ok", "kev": "down", "llm": "down"}.
    health: dict[str, str] = Field(default_factory=dict)

    @property
    def risk_summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
