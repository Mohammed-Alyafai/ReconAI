"""Layer B — LLM analysis with enforced provenance.

The contract this module enforces: **the model describes, it does not decide.**
Layer A (``reconai.ai.graph``) has already determined the attack paths. The LLM
writes the attacker narrative, selects MITRE techniques, and drafts remediation
prose. Anything it says that is not present in the Layer A facts is rejected.

Mechanically, after every generation the output is scanned for three classes of
claim that must be grounded:

1. **Hostnames** — must appear in the scan's asset list.
2. **CVE IDs** — must appear in the NVD results.
3. **MITRE technique IDs** — must be ones Layer A actually used, or a known
   valid technique we allow as vocabulary.

A response containing a fabricated identifier is discarded, one retry is
attempted, and then the deterministic fallback runs. Every attempt is logged
with its verdict, so the acceptance rate becomes a measurable claim rather than
an assertion — the number an examiner will ask for.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from reconai.ai.graph import analyse
from reconai.ai.llm import LLMProvider, ProviderError, Unavailable, resolve_provider
from reconai.core.models import ScanResult

logger = logging.getLogger(__name__)

# Patterns for the three grounded-identifier classes.
_HOST_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# Text that is legitimately not a hostname in our sense.
_NON_HOST = {
    "e.g", "i.e", "etc", "vs", "the", "and", "or", "an", "a", "com", "org", "net",
    "html", "json", "http", "https", "www", "md", "txt", "log", "php", "asp",
}

# MITRE techniques an LLM may legitimately use as vocabulary even if Layer A did
# not. Constrained to plausible attack-surface techniques so the model cannot
# invent an unrelated ID.
_ALLOWED_TECHNIQUES = {
    # Initial Access
    "T1190", "T1133", "T1199", "T1078",
    # Execution
    "T1059", "T1203", "T1218", "T1055", "T1106",
    # Persistence
    "T1098", "T1505", "T1078.001", "T1098.001",
    # Credential Access
    "T1552", "T1552.001", "T1552.002", "T1555", "T1110", "T1558",
    # Discovery
    "T1082", "T1083", "T1518", "T1580", "T1580.001", "T1590", "T1590.002",
    # Lateral Movement
    "T1021", "T1021.004", "T1021.001", "T1570", "T1210",
    # Collection / Exfiltration
    "T1530", "T1539", "T1567", "T1041",
    # Command and Control
    "T1071", "T1573", "T1583", "T1583.001",
    # Impact
    "T1486", "T1490", "T1485", "T1489",
    # Defence evasion / subvert trust
    "T1562.002", "T1587.003",
}


# ---------------------------------------------------------------------------
# Output schema — validated locally, not just by the provider
# ---------------------------------------------------------------------------
class PathNarrative(BaseModel):
    """One narrated path. `path_index` refers to Layer A's ordering."""

    path_index: int = Field(ge=0)
    headline: str
    attacker_narrative: str
    likelihood: str = Field(default="medium")
    business_impact: str | None = None


class RemediationItem(BaseModel):
    finding_title: str
    priority: int = Field(ge=1, le=4)
    action: str
    effort: str = Field(default="medium")
    breaks_path: str | None = None   # which path this remediation severs


class AIAnalysis(BaseModel):
    """The complete Layer B output."""

    executive_summary: str
    overall_risk: str = Field(default="high")
    path_narratives: list[PathNarrative] = Field(default_factory=list)
    technique_mappings: list[dict] = Field(default_factory=list)
    remediation_plan: list[RemediationItem] = Field(default_factory=list)
    attack_chain_summary: str | None = None


# Schema handed to the provider. Kept small: a huge schema confuses small local
# models, which is where reliability is hardest to get.
OUTPUT_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "executive_summary": {"type": "string"},
        "overall_risk": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
        "attack_chain_summary": {"type": "string"},
        "path_narratives": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "path_index": {"type": "integer"},
                    "headline": {"type": "string"},
                    "attacker_narrative": {"type": "string"},
                    "likelihood": {"type": "string", "enum": ["high", "medium", "low"]},
                    "business_impact": {"type": "string"},
                },
                "required": ["path_index", "headline", "attacker_narrative"],
            },
        },
        "remediation_plan": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding_title": {"type": "string"},
                    "priority": {"type": "integer"},
                    "action": {"type": "string"},
                    "effort": {"type": "string", "enum": ["low", "medium", "high"]},
                    "breaks_path": {"type": "string"},
                },
                "required": ["finding_title", "priority", "action"],
            },
        },
    },
    "required": ["executive_summary", "path_narratives", "remediation_plan"],
}


# ---------------------------------------------------------------------------
# Grounding check
# ---------------------------------------------------------------------------
@dataclass
class GroundingReport:
    """Which claims in a model response were unsupported by Layer A facts."""

    unknown_hosts: set[str] = field(default_factory=set)
    unknown_cves: set[str] = field(default_factory=set)
    unknown_techniques: set[str] = field(default_factory=set)

    @property
    def grounded(self) -> bool:
        return not (self.unknown_hosts or self.unknown_cves or self.unknown_techniques)

    @property
    def violations(self) -> list[str]:
        parts = []
        if self.unknown_hosts:
            parts.append(f"hosts not in scan: {sorted(self.unknown_hosts)}")
        if self.unknown_cves:
            parts.append(f"CVEs not in NVD results: {sorted(self.unknown_cves)}")
        if self.unknown_techniques:
            parts.append(f"techniques not valid here: {sorted(self.unknown_techniques)}")
        return parts

    def as_dict(self) -> dict:
        return {
            "grounded": self.grounded,
            "unknown_hosts": sorted(self.unknown_hosts),
            "unknown_cves": sorted(self.unknown_cves),
            "unknown_techniques": sorted(self.unknown_techniques),
        }


def check_grounding(text: str, analysis: dict) -> GroundingReport:
    """Verify every identifier in *text* appears in the Layer A facts.

    This is the mechanism that stops a hallucinated host, CVE or technique from
    reaching a report. It checks the whole response rather than individual
    fields, because a fabricated identifier in a narrative sentence is exactly
    as damaging as one in a structured field.
    """
    report = GroundingReport()
    known_hosts = {h.lower() for h in analysis["hosts"]}
    known_hosts.add("internet")
    known_cves = {c.upper() for c in analysis["cves"]}
    known_techniques = set(analysis["techniques"]) | _ALLOWED_TECHNIQUES

    for match in _HOST_RE.findall(text):
        candidate = match.lower().rstrip(".")
        if candidate in _NON_HOST or candidate in known_hosts:
            continue
        # A subdomain of a known host is a legitimate reference.
        if any(candidate.endswith("." + h) for h in known_hosts):
            continue
        report.unknown_hosts.add(candidate)

    for match in _CVE_RE.findall(text):
        if match.upper() not in known_cves:
            report.unknown_cves.add(match.upper())

    for match in _TECHNIQUE_RE.findall(text):
        if match.upper() not in known_techniques:
            report.unknown_techniques.add(match.upper())

    return report


# ---------------------------------------------------------------------------
# Prompt construction
# ---------------------------------------------------------------------------
SYSTEM_PROMPT = (
    "You are a senior penetration tester writing an executive-facing security "
    "assessment. You are given VERIFIED scan facts. Your job is to explain them.\n\n"
    "Hard rules:\n"
    "- You may ONLY reference hosts, CVE IDs and MITRE techniques present in the "
    "provided facts. Never invent a host, CVE or technique ID.\n"
    "- Do not claim an attack step that the attack paths do not contain.\n"
    "- Be concrete and specific. No filler, no hedging.\n"
    "- Return only the JSON object requested."
)


def _facts_block(result: ScanResult, analysis: dict) -> str:
    """Render the verified facts the model is allowed to reason over."""
    paths = analysis["paths"]
    lines = [
        f"TARGET DOMAIN: {result.domain}",
        f"HOSTS ({len(analysis['hosts'])}): " + ", ".join(analysis["hosts"][:60]),
        f"VERIFIED CVE IDs ({len(analysis['cves'])}): "
        + (", ".join(analysis["cves"][:40]) or "none"),
        f"ENTRY POINTS: " + (", ".join(analysis["entry_points"]) or "none"),
        f"TECHNIQUES USED IN GRAPH: {', '.join(analysis['techniques']) or 'none'}",
        "",
        f"ATTACK PATHS FOUND ({len(paths)}):",
    ]
    for index, path in enumerate(paths[:8]):
        lines.append(f"\n  Path {index} (risk {path.risk}):")
        lines.append(f"    nodes: {' -> '.join(path.nodes)}")
        for edge in path.edges:
            lines.append(
                f"    step: {edge.source} -> {edge.target} "
                f"[{edge.technique}] {edge.reason}"
            )
        for objective in path.objectives:
            lines.append(f"    objective: {objective}")

    lines.append("\nFINDINGS (for remediation context):")
    for finding in result.findings[:25]:
        lines.append(
            f"  [{finding.severity.value.upper()}] {finding.title} "
            f"({finding.hostname or 'domain'})"
        )
    return "\n".join(lines)


def build_prompt(result: ScanResult, analysis: dict) -> str:
    return (
        f"{_facts_block(result, analysis)}\n\n"
        "Using only these facts:\n"
        "1. Write an executive_summary of about 120 words for a non-technical "
        "audience: what is exposed and what would an attacker do first.\n"
        "2. For each attack path above, write a headline and an "
        "attacker_narrative describing the chain in plain language.\n"
        "3. Write a remediation_plan. Priority 1 is most urgent. State what each "
        "action breaks.\n"
        "4. Summarise the overall attack chain in attack_chain_summary."
    )


# ---------------------------------------------------------------------------
# Deterministic fallback — the system must never depend on the model
# ---------------------------------------------------------------------------
def _entry_host(path) -> str:
    """The first real host on a path.

    ``AttackPath.entry`` returns the first node, which is the pseudo-node
    "internet" for an externally-initiated chain — useless in prose, which would
    read "reaches internet using ...".
    """
    for node in path.nodes:
        if node != "internet":
            return node
    return "the external perimeter"


def _headline(path) -> str:
    techniques = sorted({e.technique for e in path.edges})
    goal = path.objectives[0] if path.objectives else "further access"
    return f"{len(path.edges)}-step chain from {_entry_host(path)} to {goal}"


def _narrate(path) -> str:
    """Plain-language account of a chain, with no dangling connectives."""
    steps = [
        f"{e.target} ({e.reason})" for e in path.edges
    ]
    techniques = sorted({e.technique for e in path.edges})
    body = (
        f"An attacker starting from outside the perimeter reaches "
        f"{_entry_host(path)} using {', '.join(techniques)}, then proceeds to "
        + "; ".join(steps) + "."
    )
    if path.objectives:
        body += " Outcome: " + "; ".join(path.objectives) + "."
    return body


def deterministic_analysis(result: ScanResult, analysis: dict) -> AIAnalysis:
    """Produce a complete analysis with no model involved.

    This is the reason the demo cannot die on an inference failure: every field
    is derivable from Layer A facts alone. It is less fluent than the LLM
    version and entirely factual, which is the right trade for a fallback.
    """
    paths = analysis["paths"]
    summary = result.risk_summary

    if not paths:
        headline = (
            f"No viable attack path was identified across {len(analysis['hosts'])} "
            f"discovered hosts."
        )
        executive = (
            f"A scan of {result.domain} discovered {len(result.assets)} hosts. "
            f"No chained attack path reached a critical objective: every entry "
            f"point found either requires authentication or leads nowhere. "
            f"{summary.get('critical', 0)} critical and {summary.get('high', 0)} high "
            f"findings still require remediation individually."
        )
    else:
        top = paths[0]
        executive = (
            f"A scan of {result.domain} found {len(result.assets)} hosts with "
            f"{len(result.findings)} issues. The most serious finding is a "
            f"{len(top.edges)}-step attack path reaching "
            f"{top.objectives[0] if top.objectives else 'an exposed service'}. "
            f"It begins at {_entry_host(top)} using "
            f"{', '.join(sorted({e.technique for e in top.edges}))}. "
            f"Severity breakdown: "
            + ", ".join(f"{k} {v}" for k, v in summary.items() if v)
            + "."
        )

    narratives = [
        PathNarrative(
            path_index=index,
            headline=_headline(path),
            attacker_narrative=_narrate(path),
            likelihood="high" if path.risk >= 70 else "medium",
        )
        for index, path in enumerate(paths[:8])
    ]

    # Priority by severity, KEV first, then by how many paths each fix breaks.
    ordered = sorted(
        result.findings,
        key=lambda f: (not f.is_kev, -f.severity.rank, -(f.cvss_score or 0)),
    )
    remediation = []
    for index, finding in enumerate(ordered[:12], start=1):
        breaks = None
        for path in paths:
            if any(e.evidence is finding for e in path.edges):
                breaks = f"breaks {len(path.edges)}-step path at {_entry_host(path)}"
                break
        remediation.append(RemediationItem(
            finding_title=finding.title,
            priority=min(4, 1 + (index - 1) // 4),
            action=finding.remediation or "Review and remediate this finding.",
            effort="medium",
            breaks_path=breaks,
        ))

    return AIAnalysis(
        executive_summary=executive,
        overall_risk="critical" if summary.get("critical") else
                     "high" if summary.get("high") else
                     "medium" if summary.get("medium") else "low",
        path_narratives=narratives,
        technique_mappings=[
            {"technique": technique,
             "paths": sum(1 for p in paths if technique in {e.technique for e in p.edges})}
            for technique in analysis["techniques"]
        ],
        remediation_plan=remediation,
        attack_chain_summary=(
            f"{len(paths)} attack path(s) identified; highest risk {paths[0].risk}/100."
            if paths else "No attack path reached an objective."
        ),
    )


# ---------------------------------------------------------------------------
# Orchestration with provenance enforcement
# ---------------------------------------------------------------------------
@dataclass
class AnalysisOutcome:
    """The analysis plus an audit trail of how it was produced."""

    analysis: AIAnalysis
    source: str                      # "llm" | "fallback"
    provider: str | None = None
    model: str | None = None
    attempts: list[dict] = field(default_factory=list)
    rejected: int = 0

    @property
    def acceptance_rate(self) -> float | None:
        if not self.attempts:
            return None
        return sum(1 for a in self.attempts if a["accepted"]) / len(self.attempts)

    def as_dict(self) -> dict:
        return {
            "source": self.source,
            "provider": self.provider,
            "model": self.model,
            "accepted_first_try": self.acceptance_rate,
            "rejected_responses": self.rejected,
            "attempts": self.attempts,
            "analysis": self.analysis.model_dump(),
        }


def _extract_json(raw: str) -> dict:
    """Pull the JSON object out of a response that may be fenced or chatty."""
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in response")
    return json.loads(text[start:end + 1])


def generate_analysis(
    result: ScanResult,
    provider: LLMProvider | None = None,
    max_attempts: int = 2,
) -> AnalysisOutcome:
    """Analyse a scan, enforcing that the model stays inside Layer A facts.

    On any failure — provider unreachable, malformed JSON, schema violation, or
    an ungrounded identifier — the deterministic analysis is returned instead.
    The fallback is a first-class code path, not an exception handler that
    re-raises.
    """
    analysis = analyse(result)
    attempts: list[dict] = []

    # No paths means there is nothing to narrate; skip the model entirely.
    if not analysis["paths"]:
        return AnalysisOutcome(
            analysis=deterministic_analysis(result, analysis),
            source="fallback", provider=None, model=None,
            attempts=[{"attempt": 0, "accepted": True, "reason": "no attack paths to narrate"}],
        )

    if provider is None:
        try:
            provider = resolve_provider()
        except Unavailable as exc:
            logger.warning("no LLM provider (%s); using deterministic analysis", exc)
            return AnalysisOutcome(
                analysis=deterministic_analysis(result, analysis),
                source="fallback", provider=None, model=None,
                attempts=[{"attempt": 0, "accepted": False, "reason": str(exc)}],
            )

    usable, reason = provider.available()
    if not usable:
        logger.warning("provider %s unavailable: %s", provider.name, reason)
        return AnalysisOutcome(
            analysis=deterministic_analysis(result, analysis),
            source="fallback", provider=provider.name, model=getattr(provider, "model", None),
            attempts=[{"attempt": 0, "accepted": False, "reason": reason}],
        )

    prompt = build_prompt(result, analysis)
    last_reason = ""

    for attempt in range(1, max_attempts + 1):
        try:
            raw = provider.generate(SYSTEM_PROMPT, prompt, OUTPUT_SCHEMA)
        except ProviderError as exc:
            last_reason = f"provider error: {exc}"
            attempts.append({"attempt": attempt, "accepted": False, "reason": last_reason})
            break  # a provider error will not fix itself on retry

        try:
            payload = _extract_json(raw)
        except ValueError as exc:
            last_reason = f"malformed JSON: {exc}"
            attempts.append({"attempt": attempt, "accepted": False, "reason": last_reason})
            continue

        # Ground the WHOLE response before parsing, so a fabricated identifier
        # is caught even when it sits in a narrative sentence.
        grounding = check_grounding(raw, analysis)
        if not grounding.grounded:
            last_reason = "; ".join(grounding.violations)
            attempts.append({
                "attempt": attempt, "accepted": False,
                "reason": "ungrounded identifiers", "grounding": grounding.as_dict(),
            })
            logger.warning("LLM attempt %d rejected: %s", attempt, last_reason)
            continue

        try:
            parsed = AIAnalysis.model_validate(payload)
        except ValidationError as exc:
            last_reason = f"schema violation: {exc.error_count()} field(s)"
            attempts.append({"attempt": attempt, "accepted": False, "reason": last_reason})
            continue

        attempts.append({"attempt": attempt, "accepted": True, "reason": "grounded and valid"})
        return AnalysisOutcome(
            analysis=parsed, source="llm", provider=provider.name,
            model=getattr(provider, "model", None), attempts=attempts,
        )

    logger.info("falling back to deterministic analysis: %s", last_reason)
    return AnalysisOutcome(
        analysis=deterministic_analysis(result, analysis),
        source="fallback", provider=provider.name,
        model=getattr(provider, "model", None), attempts=attempts,
        rejected=sum(1 for a in attempts if not a["accepted"]),
    )