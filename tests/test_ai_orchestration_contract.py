"""Frozen pre-LangGraph behavior; fixture captured before production edits."""
import hashlib
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest

from reconai.ai import investigation
from reconai.ai.analysis import generate_analysis
from reconai.ai.llm import ProviderError
from reconai.core import attack_graph, remediation, risk_engine
from reconai.core.models import ScanResult
from tests.test_ai_analyst_experience import interpretation

FIXTURE = Path(__file__).parent / "fixtures" / "ai_orchestration_baseline.json"
FIXED_TIME = "2026-10-27T00:00:00+00:00"
CASES = [
    ("local_slots", "ollama", "slots", 2),
    ("cloud_slots", "deepseek", "slots", 2),
    ("local_interpretation", "ollama", "interpretation", 2),
    ("cloud_interpretation", "deepseek", "interpretation", 2),
    ("repair", "ollama", "repair", 2),
    ("invalid_json", "ollama", "invalid", 2),
    ("single_attempt", "ollama", "invalid", 1),
    ("upper_attempt_bound", "ollama", "invalid", 99),
    ("lower_attempt_bound", "ollama", "invalid", 0),
    ("unknown_reference", "ollama", "unknown", 2),
    ("changed_metric", "ollama", "metric", 2),
    ("provider_error", "deepseek", "error", 2),
    ("provider_timeout", "ollama", "timeout", 2),
    ("provider_unavailable", "ollama", "unavailable", 2),
    ("oversized_response", "ollama", "oversized", 2),
    ("missing_snapshots", "ollama", "unavailable", 2),
]


class RecordedProvider:
    """Offline provider captures complete request hashes, including repairs."""

    def __init__(self, name, behavior, response):
        self.name = name
        self.model = "synthetic-contract-fixture"
        self.behavior = behavior
        self.response = response
        self.requests = []
        self.readiness_checks = 0

    def available(self):
        self.readiness_checks += 1
        return self.behavior != "unavailable", "synthetic readiness"

    def generate(self, system, user, schema):
        request = json.dumps([system, user, schema], sort_keys=True).encode()
        self.requests.append(hashlib.sha256(request).hexdigest())
        if self.behavior == "error":
            raise ProviderError("synthetic provider error")
        if self.behavior == "timeout":
            raise TimeoutError("synthetic timeout")
        if self.behavior == "oversized":
            return "x" * (1024 * 1024 + 1)
        if self.behavior == "invalid" or (self.behavior == "repair" and len(self.requests) == 1):
            return "invalid JSON"
        return self.response


def case_input(saved, case):
    key, name, behavior, max_attempts = case
    result = ScanResult.model_validate(saved)
    if key == "missing_snapshots":
        result = ScanResult(domain="partial.example.test", assessment_uid="synthetic-partial",
                            started_at=FIXED_TIME, completeness={"status": "PARTIAL"})
    data = investigation.provider_context(investigation.build_context(result), result, cloud=name == "deepseek")
    wire = interpretation(data) if behavior == "interpretation" else investigation.fallback(data).model_dump()
    if behavior == "unknown":
        wire["top_risks"][0]["finding_id"] = "fabricated-finding"
    if behavior == "metric":
        wire["executive_summary"] += " Security Score 100."
    return result, RecordedProvider(name, behavior, json.dumps(wire)), max_attempts


def capture(outcome, provider):
    return {"outcome": outcome.as_dict(), "requests": provider.requests,
            "readiness_checks": provider.readiness_checks}


def current_fixture():
    """Keep the original golden file immutable; allow only the reviewed rule-version advance."""
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    for entry in fixture["cases"].values():
        outcome = entry["outcome"]
        assert outcome["versions"]["validation"] == "ai-validation-2"
        assert outcome["validation"]["rules_version"] == "ai-validation-2"
        outcome["versions"]["validation"] = "ai-validation-3"
        outcome["validation"]["rules_version"] = "ai-validation-3"
    return fixture


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_saved_legacy_contract(case, monkeypatch):
    fixture = current_fixture()
    monkeypatch.setattr(investigation, "utcnow", lambda: FIXED_TIME)
    monkeypatch.setattr(investigation, "CONFIG", replace(investigation.CONFIG, ollama_context_length=16384))
    result, provider, attempts = case_input(fixture["scan"], case)
    before = deepcopy(result.model_dump(mode="json"))

    def forbidden(*args, **kwargs):
        pytest.fail("AI orchestration attempted to rebuild authoritative assessment outputs")

    monkeypatch.setattr(risk_engine, "score_result", forbidden)
    monkeypatch.setattr(attack_graph, "build_snapshot", forbidden)
    monkeypatch.setattr(remediation, "build_snapshot", forbidden)
    outcome = generate_analysis(result, provider, attempts)
    assert capture(outcome, provider) == fixture["cases"][case[0]]
    assert result.model_dump(mode="json") == before
