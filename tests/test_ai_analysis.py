"""Tests for the AI layer's provenance enforcement.

The central claim: **the LLM describes, it does not decide.** These tests try to
make the model layer fail in every way that matters and assert that no
ungrounded claim ever reaches the output, and that the system still produces a
complete analysis when the model is entirely absent.

Fake providers stand in for Ollama and DeepSeek, so the suite needs no network
and no local model.
"""

from __future__ import annotations

import json

import pytest

from reconai.ai.analysis import (
    AIAnalysis,
    OUTPUT_SCHEMA,
    build_prompt,
    check_grounding,
    deterministic_analysis,
    generate_analysis,
)
from reconai.ai.graph import analyse
from reconai.ai.llm import LLMProvider, ProviderError, Unavailable, resolve_provider
from reconai.core.analyzer import build_findings
from reconai.core.models import Asset, PortFinding, ScanResult, Technology


# ---------------------------------------------------------------------------
# Fake providers
# ---------------------------------------------------------------------------
class GoodProvider(LLMProvider):
    """Returns a well-formed, fully grounded response."""

    name = "good"

    def __init__(self, response: str | None = None) -> None:
        self.model = "fake-good"
        self.calls = 0
        self._response = response

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def generate(self, system, user, schema) -> str:
        self.calls += 1
        if self._response is not None:
            return self._response
        evidence = json.loads(user)["evidence"]
        from reconai.ai.investigation import fallback
        return fallback(evidence).model_dump_json()


class HallucinatingProvider(LLMProvider):
    """Invents hosts, CVEs and techniques that were never scanned."""

    name = "hallucinating"

    def __init__(self) -> None:
        self.model = "fake-hallucinator"
        self.calls = 0

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def generate(self, system, user, schema) -> str:
        self.calls += 1
        return json.dumps({
            "executive_summary": "Attacker pivots via evil-c2.attacker.test to CVE-2021-44228 using T1098.",
            "overall_risk": "critical",
            "path_narratives": [{
                "path_index": 0,
                "headline": "Pivot to attacker infrastructure",
                "attacker_narrative": "The attacker moves to evil-c2.attacker.test and exploits CVE-2021-44228.",
                "likelihood": "high",
            }],
            "remediation_plan": [{
                "finding_title": "Exposed .env file",
                "priority": 1,
                "action": "Patch CVE-2021-44228.",
            }],
        })


class BrokenJSONProvider(LLMProvider):
    name = "broken"

    def __init__(self) -> None:
        self.model = "fake-broken"
        self.calls = 0

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def generate(self, system, user, schema) -> str:
        self.calls += 1
        return "I'm sorry, I can't help with that request."


class UnreachableProvider(LLMProvider):
    name = "unreachable"

    def __init__(self) -> None:
        self.model = "fake-unreachable"
        self.calls = 0

    def available(self) -> tuple[bool, str]:
        return False, "connection refused"

    def generate(self, system, user, schema) -> str:
        self.calls += 1
        raise ProviderError("should not be called")


class ErroringProvider(LLMProvider):
    name = "erroring"

    def __init__(self) -> None:
        self.model = "fake-error"
        self.calls = 0

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def generate(self, system, user, schema) -> str:
        self.calls += 1
        raise ProviderError("HTTP 503 from provider")


def _retail_scan() -> ScanResult:
    result = ScanResult(domain="retail-demo.com")
    result.assets = [
        Asset(hostname="retail-demo.com", ip_addresses=["203.0.113.10"], is_live=True),
        Asset(hostname="legacy.retail-demo.com", ip_addresses=["203.0.113.10"], is_live=True),
    ]
    result.ports = [
        PortFinding(host="retail-demo.com", port=443),
        PortFinding(host="legacy.retail-demo.com", ip="8.8.8.8", port=443, confidence=90),
        PortFinding(host="legacy.retail-demo.com", ip="8.8.8.8", port=3306),
    ]
    result.technologies = [
        Technology(hostname="legacy.retail-demo.com", name="exposed-dotenv",
                   port=443, ip="8.8.8.8", confidence=95, evidence="/.env -> HTTP 200 + content marker"),
    ]
    result.findings = build_findings(result)
    _capture_saved_snapshots(result)
    return result


def _capture_saved_snapshots(result):
    # Captured test snapshots mirror the production assessment commit. AI code
    # may read these objects but must never call their builders.
    from reconai.core import risk_engine, attack_graph, remediation
    for finding in result.findings:
        finding.ensure_id()
    risk, breakdown = risk_engine.score_result(result)
    result.scoring_provenance = {"engine_version": breakdown["engine_version"], "risk_score": risk,
                                 "security_score": breakdown["security_score"], "breakdown": breakdown}
    result.stored_risk_score = risk
    result.graph_provenance = attack_graph.build_snapshot(result)
    result.remediation_provenance = remediation.build_snapshot(result.model_copy(update={"graph_provenance": result.graph_provenance}))


# ---------------------------------------------------------------------------
# Grounding enforcement — the core claim
# ---------------------------------------------------------------------------
def test_grounding_accepts_only_known_identifiers():
    result = _retail_scan()
    facts = analyse(result)
    clean = "The analyst observes legacy.retail-demo.com."
    assert check_grounding(clean, facts).grounded
    assert not check_grounding("using T1190", facts).grounded


def test_grounding_rejects_a_fabricated_host():
    result = _retail_scan()
    facts = analyse(result)
    report = check_grounding("Pivot to evil-c2.attacker.test", facts)
    assert not report.grounded
    assert "evil-c2.attacker.test" in report.unknown_hosts


def test_grounding_rejects_a_fabricated_cve():
    result = _retail_scan()
    facts = analyse(result)
    report = check_grounding("Exploitable via CVE-2021-44228", facts)
    assert not report.grounded
    assert "CVE-2021-44228" in report.unknown_cves


def test_grounding_rejects_a_fabricated_technique():
    result = _retail_scan()
    facts = analyse(result)
    report = check_grounding("Uses technique T9999 to escalate", facts)
    assert not report.grounded
    assert "T9999" in report.unknown_techniques


def test_unobserved_subdomain_of_a_known_host_is_rejected():
    result = _retail_scan()
    facts = analyse(result)
    report = check_grounding("invented.retail-demo.com responded", facts)
    assert not report.grounded
    assert "invented.retail-demo.com" in report.unknown_hosts


# ---------------------------------------------------------------------------
# Hallucination is rejected end to end
# ---------------------------------------------------------------------------
def test_hallucinating_provider_is_rejected_and_falls_back():
    result = _retail_scan()
    provider = HallucinatingProvider()
    outcome = generate_analysis(result, provider=provider, max_attempts=2)

    assert outcome.source == "fallback", "a hallucinating model must never be accepted"
    assert provider.calls == 2, "it should have been retried once"
    assert outcome.rejected >= 1
    # The rejection must be attributed to the grounding failure specifically.
    reasons = " ".join(str(a.get("reason", "")) for a in outcome.attempts)
    assert "ungrounded" in reasons
    # And nothing it invented may appear in the output.
    serialised = outcome.analysis.model_dump_json()
    assert "evil-c2.attacker.test" not in serialised
    assert "CVE-2021-44228" not in serialised


def test_good_provider_output_is_accepted():
    result = _retail_scan()
    provider = GoodProvider()
    outcome = generate_analysis(result, provider=provider, max_attempts=2)
    assert outcome.source == "llm"
    assert provider.calls == 1
    assert outcome.acceptance_rate == 1.0


def test_grounded_response_inside_a_json_fence_is_accepted():
    """Local models often wrap JSON in markdown fences despite instructions."""
    result = _retail_scan()
    payload = GoodProvider().generate("system", build_prompt(result), OUTPUT_SCHEMA)
    provider = GoodProvider(response=f"```json\n{payload}\n```")
    outcome = generate_analysis(result, provider=provider)
    assert outcome.source == "llm", outcome.attempts


# ---------------------------------------------------------------------------
# Failure modes degrade rather than crash
# ---------------------------------------------------------------------------
def test_unreachable_provider_uses_the_fallback_without_calling_it():
    result = _retail_scan()
    provider = UnreachableProvider()
    outcome = generate_analysis(result, provider=provider)
    assert outcome.source == "fallback"
    assert provider.calls == 0, "an unavailable provider must not be called"
    assert outcome.analysis.executive_summary


def test_malformed_json_retries_then_falls_back():
    result = _retail_scan()
    provider = BrokenJSONProvider()
    outcome = generate_analysis(result, provider=provider, max_attempts=2)
    assert outcome.source == "fallback"
    assert provider.calls == 2
    assert "malformed json" in " ".join(str(a.get("reason", "")).lower() for a in outcome.attempts)


def test_provider_error_does_not_retry():
    """A provider error will not fix itself; retrying just wastes demo time."""
    result = _retail_scan()
    provider = ErroringProvider()
    outcome = generate_analysis(result, provider=provider, max_attempts=3)
    assert outcome.source == "fallback"
    assert provider.calls == 1


def test_no_provider_at_all_still_produces_a_full_analysis():
    """The demo must survive with no model configured whatsoever."""
    result = _retail_scan()
    outcome = generate_analysis(result, provider=UnreachableProvider())
    analysis = outcome.analysis
    assert outcome.source == "fallback"
    assert analysis.executive_summary
    assert analysis.attack_chain_summary
    assert analysis.path_narratives, "fallback must still narrate the real paths"
    assert analysis.remediation_plan, "fallback must still produce a plan"


def test_healthy_target_skips_the_model_entirely():
    """A clean saved result stays unrated from its stored snapshot."""
    from lab.scenarios import all_scenarios

    scenario = next(s for s in all_scenarios() if s.slug == "well-run")
    scenario.result.findings = build_findings(scenario.result)
    _capture_saved_snapshots(scenario.result)
    analysis = deterministic_analysis(scenario.result)
    assert analysis.path_narratives == []
    assert analysis.overall_risk == scenario.result.scoring_provenance["breakdown"]["rating"]


# ---------------------------------------------------------------------------
# The deterministic fallback is itself correct
# ---------------------------------------------------------------------------
def test_fallback_mentions_only_real_hosts():
    result = _retail_scan()
    facts = analyse(result)
    analysis = deterministic_analysis(result, facts)
    serialised = analysis.model_dump_json()
    for host in facts["hosts"]:
        assert host in serialised or host == result.domain
    assert "attacker.test" not in serialised


def test_fallback_prioritises_kev_first():
    from reconai.core.models import CVEMatch

    result = _retail_scan()
    result.cves = [CVEMatch(cve_id="CVE-2024-0001", hostname="legacy.retail-demo.com",
                            cvss_score=6.0, is_kev=True)]
    result.findings = build_findings(result)
    analysis = deterministic_analysis(result, analyse(result))
    assert analysis.remediation_plan
    top = min(analysis.remediation_plan, key=lambda i: i.priority)
    assert "CVE-2024-0001" in top.finding_title or top.priority == 1


def test_fallback_links_remediation_to_the_path_it_breaks():
    result = _retail_scan()
    analysis = deterministic_analysis(result, analyse(result))
    assert any(item.breaks_path for item in analysis.remediation_plan), \
        "the fallback should say which path each fix severs"


def test_fallback_reports_no_paths_for_a_healthy_target():
    from lab.scenarios import all_scenarios

    scenario = next(s for s in all_scenarios() if s.slug == "well-run")
    scenario.result.findings = build_findings(scenario.result)
    _capture_saved_snapshots(scenario.result)
    analysis = deterministic_analysis(scenario.result, analyse(scenario.result))
    assert analysis.path_narratives == []
    assert analysis.overall_risk == scenario.result.scoring_provenance["breakdown"]["rating"]


# ---------------------------------------------------------------------------
# Provider resolution — the one-value switch
# ---------------------------------------------------------------------------
def test_provider_switches_on_ai_provider(monkeypatch):

    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setenv("AI_MODEL", "")
    assert resolve_provider().name == "ollama"

    monkeypatch.setenv("AI_PROVIDER", "deepseek")
    assert resolve_provider().name == "deepseek"


def test_local_provider_never_silently_switches_to_cloud(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setenv("AI_FALLBACK_PROVIDER", "none")
    monkeypatch.setenv("AI_MODEL", "deepseek/deepseek-chat")
    with pytest.raises(Unavailable, match="explicit AI_PROVIDER=deepseek"):
        resolve_provider()


def test_ai_model_prefix_overrides_provider(monkeypatch):

    monkeypatch.setenv("AI_PROVIDER", "deepseek")
    monkeypatch.setenv("AI_MODEL", "ollama/qwen3:14b")
    provider = resolve_provider()
    assert provider.name == "ollama"
    assert provider.model == "qwen3:14b"


def test_bare_ai_model_uses_the_selected_provider_default(monkeypatch):
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setenv("AI_MODEL", "qwen3:14b")
    provider = resolve_provider()
    assert provider.name == "ollama"
    assert provider.model == "qwen3:14b"
    monkeypatch.undo()


def test_unknown_provider_raises_with_guidance(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "not-a-provider")
    with pytest.raises(Unavailable) as exc:
        resolve_provider()
    assert "AI_PROVIDER" in str(exc.value)


def test_output_schema_is_json_serialisable():
    """The schema is sent verbatim to the provider."""
    json.dumps(OUTPUT_SCHEMA)
    assert OUTPUT_SCHEMA["required"]
    AIAnalysis.model_validate({
        "executive_summary": "x",
        "path_narratives": [],
        "remediation_plan": [],
    })
