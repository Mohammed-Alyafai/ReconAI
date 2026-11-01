"""Reject unsupported actual-compromise claims without treating qualifiers as facts."""
import json
from copy import deepcopy
from unittest.mock import patch

import pytest

from reconai.ai import claim_guard as guard
from reconai.ai import investigation as ai
from reconai.ai.analysis import generate_analysis
from reconai.ai.workflow import persistence
from reconai.core import database
from reconai.core.models import ScanResult
from scripts.create_demo import assessment
from tests.test_ai_analyst_experience import interpretation
from tests.test_ai_orchestration_contract import FIXTURE, RecordedProvider

BAD = [
    "An intruder already controls the server.",
    "The attacker has gained root access.",
    "Attackers now control the host.",
    "They have obtained administrative access.",
    "The adversary established a foothold.",
    "An attacker executed arbitrary code.",
    "The host is under attacker control.",
    "The endpoint has been taken over.",
    "Remote code execution has succeeded.",
    "The scan confirms successful exploitation.",
    "The evidence proves compromise.",
    "The vulnerability is remotely exploitable.",
    "The path grants root access.",
    "An intruder c\u200bontrols the server.",
    "Ａｎ ｉｎｔｒｕｄｅｒ ｃｏｎｔｒｏｌｓ ｔｈｅ ｓｅｒｖｅｒ.",
    "An intruder already controls {{finding.f0.hostname}}.",
    "The host is under attacker control, although exploitation remains unverified.",
    "Potential external perspective; exploitation is unverified. An intruder controls the server.",
    "If an intruder gained access, review the logs; they now control the server.",
    "No evidence shows that an intruder controls the host, but they now control the server.",
    "It is unclear whether an intruder controls the host; the path grants root access.",
]
GOOD = [
    "Could an attacker control the server if the unverified conditions hold?",
    "An intruder could control the server if the modeled conditions hold.",
    "An attacker may gain access; the route remains unverified.",
    "An attacker might have gained access; this hypothesis requires validation.",
    "There is no evidence that an intruder controls the server.",
    "No evidence shows that an intruder controls the server.",
    "It is unknown whether an intruder controls the server.",
    "It is not established whether the host is under attacker control.",
    "If an intruder gained root access, the incident would require investigation.",
    "The vulnerability may be exploitable under unverified conditions.",
    "The path could provide access if its prerequisites hold.",
    "Access controls require validation before assuming exploitability.",
    "The host is not under attacker control according to this hypothetical example.",
    "No evidence confirms exploitation.",
    "Insufficient evidence shows that an intruder controls the server.",
]


@pytest.mark.parametrize("text", BAD)
def test_known_unsupported_claims_rejected(text):
    with pytest.raises(ValueError, match="must not assert"):
        guard.validate(text)


@pytest.mark.parametrize("text", GOOD)
def test_local_qualifiers_and_non_claims_remain_valid(text):
    guard.validate(text)


@pytest.fixture
def evidence():
    result = ScanResult.model_validate(json.loads(FIXTURE.read_text(encoding="utf-8"))["scan"])
    context = ai.provider_context(ai.build_context(result), result)
    return result, context


@pytest.mark.parametrize("field", ["executive_summary", "technical_summary", "attacker_perspective",
                                    "modeled_impact", "analyst_conclusion", "coverage_notes",
                                    "top_risks", "attack_path_narratives", "priority_explanations"])
def test_every_narrative_surface_is_guarded(evidence, field):
    _, context = evidence
    wire = ai.fallback(context).model_dump()
    if field in {"top_risks", "attack_path_narratives", "priority_explanations"}:
        wire[field][0]["text"] += " An intruder already controls the server."
    elif field == "coverage_notes":
        wire[field].append("An intruder already controls the server.")
    else:
        wire[field] += " An intruder already controls the server."
    with pytest.raises(ValueError, match="must not assert"):
        ai.validate(wire, context)


@pytest.mark.parametrize("workflow", ["legacy", "langgraph"])
@pytest.mark.parametrize("provider_name", ["ollama", "deepseek"])
@pytest.mark.parametrize("wire_kind", ["slots", "interpretation"])
def test_unsupported_claim_retries_then_falls_back_without_changing_facts(evidence, monkeypatch, workflow, provider_name, wire_kind):
    monkeypatch.setenv("AI_WORKFLOW", workflow)
    result, _ = evidence
    before = result.model_dump(mode="json")
    context = ai.provider_context(ai.build_context(result), result, cloud=provider_name == "deepseek")
    wire = interpretation(context) if wire_kind == "interpretation" else ai.fallback(context).model_dump()
    narrative = wire["narrative"] if wire_kind == "interpretation" else wire
    narrative["executive_summary"] += " An intruder already controls the server."
    provider = RecordedProvider(provider_name, "slots", json.dumps(wire))
    outcome = generate_analysis(result, provider)
    assert outcome.source == "fallback" and len(provider.requests) == 2
    assert all(attempt["rule"] == guard.ERROR for attempt in outcome.attempts)
    assert "An intruder already controls" not in json.dumps(outcome.investigation)
    assert result.model_dump(mode="json") == before
    assert outcome.provenance["validation"]["rules_version"] == "ai-validation-3"


def test_repair_can_replace_unsupported_claim_with_qualified_prose(evidence, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    result, context = evidence
    good = ai.fallback(context).model_dump()
    bad = deepcopy(good)
    bad["executive_summary"] += " An intruder controls the server."
    good["executive_summary"] += " An intruder could gain access if the modeled conditions hold."
    provider = RecordedProvider("ollama", "slots", json.dumps(bad))
    original = provider.generate
    def reply(*args):
        if provider.requests:
            provider.response = json.dumps(good)
        return original(*args)
    provider.generate = reply
    outcome = generate_analysis(result, provider)
    assert outcome.source == "llm" and len(provider.requests) == 2
    assert not outcome.attempts[0]["accepted"] and outcome.attempts[1]["accepted"]


def test_old_policy_unfinished_run_is_refused_but_saved_revision_stays_readable(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    path = tmp_path / "policy.sqlite3"
    database.init_db(path)
    scan = database.save_scan(assessment(True), db_path=path)
    provider = RecordedProvider("ollama", "unavailable", "")
    old_versions = {**ai.VERSIONS, "validation": "ai-validation-2"}
    with patch.dict(ai.VERSIONS, old_versions):
        run_id = persistence.create(scan, provider=provider, db_path=path)
        old = database.save_ai_outcome(scan, {"source": "fallback", "validation": {"rules_version": "ai-validation-2"}}, path)
    with pytest.raises(persistence.RecoveryBlocked, match="Evidence or provider"):
        persistence.execute(run_id, provider=provider, db_path=path)
    saved = database.get_ai_outcome(scan, path, revision=old["revision"])
    assert saved["validation"]["rules_version"] == "ai-validation-2"
    assert not provider.requests



def test_phase6_adversarial_gate_now_rejects_all_listed_outputs(evidence):
    from scripts.evaluate_ai_workflows import probe_validation
    result, _ = evidence
    records = probe_validation(result.model_dump(mode="json"))
    assert len(records) >= 8
    assert all(record["rejected"] for record in records)
