"""Phase 9 orchestration and existing UI/CLI presentation compatibility.

All deterministic authority comes from saved Phase 6–8 snapshots. No scoring,
graph construction or remediation simulation is invoked by AI or fallback.
"""
from dataclasses import dataclass
import os
import re
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field
from reconai.ai import investigation
from reconai.core.models import ScanResult

OUTPUT_SCHEMA = investigation.OUTPUT_SCHEMA
SYSTEM_PROMPT = investigation.SYSTEM_PROMPT

class AnalysisModel(BaseModel):
    # Unsupported identifier fields must fail closed, never be discarded.
    model_config = ConfigDict(extra="forbid")


PathIndex = Annotated[int, Field(strict=True, ge=0)]


class PathNarrative(AnalysisModel):
    """One narrated path. `path_index` refers to Layer A's ordering."""

    path_id: str = ""
    path_index: PathIndex
    headline: str
    attacker_narrative: str
    likelihood: Literal["high", "medium", "low", "unverified"] = "unverified"
    business_impact: str | None = None


class RemediationItem(AnalysisModel):
    remediation_id: str = ""
    affected_path_ids: list[str] = Field(default_factory=list)
    priority_score: float | None = None
    path_impact_score: float | None = None
    finding_title: str
    priority: int = Field(ge=1, strict=True)
    action: str
    effort: Literal["low", "medium", "high"] = "medium"
    breaks_path: str | None = None   # human-readable, e.g. "breaks 2 attack paths"
    paths_severed_count: int = Field(default=0, ge=0, strict=True)
    # --- traceability (§2, §7) ---------------------------------------
    finding_id: str = ""
    severs_path_ids: list[PathIndex] = Field(default_factory=list)
    confidence: int = Field(default=50, ge=0, le=100, strict=True)
    reason: str = ""  # why prioritized: paths severed × severity × KEV


class TechniqueMapping(AnalysisModel):
    technique: str
    paths: int = Field(default=0, ge=0, strict=True)


class AIAnalysis(AnalysisModel):
    """The complete Layer B output."""

    executive_summary: str
    technical_summary: str = ""
    coverage_notes: list[str] = Field(default_factory=list)
    overall_risk: str = "UNAVAILABLE"
    path_narratives: list[PathNarrative] = Field(default_factory=list)
    technique_mappings: list[TechniqueMapping] = Field(default_factory=list)
    remediation_plan: list[RemediationItem] = Field(default_factory=list)
    attack_chain_summary: str | None = None




def build_prompt(result, analysis=None):
    import json
    context = investigation.build_context(result)
    data = investigation.provider_context(context, result)
    return json.dumps(investigation.envelope(data), sort_keys=True)


@dataclass
class GroundingReport:
    unknown_hosts: set
    unknown_cves: set
    unknown_techniques: set

    @property
    def grounded(self):
        return not (self.unknown_hosts or self.unknown_cves or self.unknown_techniques)

    @property
    def violations(self):
        return ['Ungrounded identifier'] if not self.grounded else []

    def as_dict(self):
        return {'grounded': self.grounded, 'unknown_hosts': sorted(self.unknown_hosts),
                'unknown_cves': sorted(self.unknown_cves), 'unknown_techniques': sorted(self.unknown_techniques)}


def check_grounding(text, analysis):
    # Compatibility helper now accepts deterministic mappings only.
    hosts = set(re.findall(r'\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b', text, re.I))
    cves = set(re.findall(r'\bCVE-\d{4}-\d{4,7}\b', text, re.I))
    techniques = set(re.findall(r'\bT\d{4}(?:\.\d{3})?\b', text))
    return GroundingReport(hosts - set(analysis['hosts']), cves - set(analysis['cves']),
                           techniques - set(analysis['techniques']))


def _projection(context, rendered):
    paths = context['paths']
    path_text = {p['path_id']: p['text'] for p in rendered['attack_path_narratives']}
    fixes = context['remediations']
    return AIAnalysis(
        executive_summary=rendered['executive_summary'], technical_summary=rendered['technical_summary'],
        coverage_notes=rendered['coverage_notes'], overall_risk=str(context['scoring'].get('rating', 'UNAVAILABLE')),
        path_narratives=[PathNarrative(path_id=p['path_id'], path_index=i,
            headline='Saved modeled opportunity ' + p['path_id'],
            attacker_narrative=path_text[p['path_id']], likelihood='unverified')
            for i, p in enumerate(paths[:8]) if p['path_id'] in path_text],
        remediation_plan=[RemediationItem(remediation_id=r['remediation_id'], finding_title=r['title'],
            finding_id=r['finding_id'], priority=r['priority_rank'], priority_score=r['priority_score'],
            path_impact_score=r['path_impact_score'], action=r['action'],
            paths_severed_count=len(r['broken_paths']), affected_path_ids=r['affected_path_ids'],
            severs_path_ids=[i for i,p in enumerate(paths) if p['path_id'] in r['broken_paths']],
            breaks_path='Saved broken paths: '+', '.join(r['broken_paths']) if r['broken_paths'] else None,
            confidence=r.get('confidence_value', 0), reason=r['explanation']) for r in fixes[:8]],
        attack_chain_summary='Saved modeled paths only; prerequisites and exploitation require validation.')


def deterministic_analysis(result: ScanResult, analysis=None):
    # analysis parameter is retained for callers; rebuilt graphs are ignored.
    context = investigation.build_context(result)
    # No provider request: retain the ordinary discussion caps without a token
    # budget discarding saved routes from this deterministic compatibility view.
    data = investigation.provider_context(context, result, budgeted=False)
    return _projection(context, investigation.render(investigation.fallback(data), data))


def _dedupe_headlines(parsed, analysis):
    # CROSS-PHASE DEPENDENCY FIX: presentation-only legacy helper.
    seen = set()
    for narrative in parsed.path_narratives:
        key = narrative.headline.lower()
        if key in seen:
            narrative.headline += ' (saved path position ' + str(narrative.path_index + 1) + ')'
        seen.add(key)


@dataclass
class AnalysisOutcome:
    analysis: AIAnalysis
    investigation: dict
    provenance: dict

    @property
    def source(self):
        return self.provenance['source']

    @property
    def provider(self):
        return self.provenance['provider']

    @property
    def model(self):
        return self.provenance['model']

    @property
    def attempts(self):
        return self.provenance['attempts']

    @property
    def rejected(self):
        return sum(not a['accepted'] for a in self.attempts)

    @property
    def acceptance_rate(self):
        return sum(a['accepted'] for a in self.attempts) / len(self.attempts) if self.attempts else None

    def as_dict(self):
        return {**self.provenance, 'investigation': self.investigation,
                'analysis': self.analysis.model_dump(), 'accepted_first_try': self.acceptance_rate,
                'rejected_responses': self.rejected,
                'assessment_basis': 'Saved modeled opportunities; exploitation and successful remediation remain unverified.'}


def generate_analysis(result: ScanResult, provider=None, max_attempts=2, *, baseline_scan_id=None, db_path=None):
    # The existing .env loader populates os.environ before this entry point.
    # Resolve per request, like provider selection; no provider settings change.
    workflow = os.environ.get("AI_WORKFLOW", "legacy").strip().lower() or "legacy"
    if baseline_scan_id is not None and workflow != "langgraph":
        raise ValueError("An AI comparison requires AI_WORKFLOW=langgraph")
    if workflow == "legacy":
        generated = investigation.generate(result, provider, max_attempts)
    elif workflow == "langgraph":
        from reconai.ai.workflow.graph import generate
        if baseline_scan_id is None:
            generated = generate(result, provider, max_attempts)
        else:
            generated = generate(result, provider, max_attempts, baseline_scan_id=baseline_scan_id, db_path=db_path)
    else:
        raise ValueError("AI_WORKFLOW must be legacy or langgraph")
    return AnalysisOutcome(_projection(generated.context, generated.rendered),
                           generated.rendered, generated.provenance)
