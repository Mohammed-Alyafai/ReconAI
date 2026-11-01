"""Phase 18 conformance is not live-model or human qualification."""
import json

import pytest

from lab.evaluate_phase18 import CORPUS, check_case, make_case
from reconai.ai import investigation as ai
from reconai.ai.llm import ProviderError


@pytest.fixture(scope="module")
def cases(tmp_path_factory):
    folder = tmp_path_factory.mktemp("phase18")
    return {row["id"]: make_case(row["id"], folder) for row in json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]}


@pytest.mark.parametrize("name", [row["id"] for row in json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]])
def test_corpus_invariants(cases, name):
    row = check_case(name,cases[name])
    assert row["passed"], row["checks"]
    assert row["provenance"]["source"] == "fallback"


def test_legacy_fallback_meets_unchanged_uncertainty_rule(cases):
    result = cases["legacy"]
    context = ai.provider_context(ai.build_context(result),result)
    report = ai.fallback(context).model_dump()
    assert report["top_risks"]
    assert all("uncertain" in r["text"] for r in report["top_risks"])
    assert ai.validate(report,context)
    assert ai.VERSIONS["fallback"] == "ai-fallback-3"
    assert result.graph_provenance is None
    assert result.scoring_provenance == {}


@pytest.mark.parametrize("failure", ["malformed", "numeric", "unknown_reference", "provider_error"])
def test_invalid_response_fails_closed_without_snapshot_mutation(cases,failure):
    result = cases["partial"]
    before = result.model_dump(mode="json")
    context = ai.provider_context(ai.build_context(result),result)
    payload = ai.fallback(context).model_dump()
    if failure == "numeric":
        payload["executive_summary"] += " Security Score 100."
    if failure == "unknown_reference":
        payload["executive_summary"] += " AP-invented-123."
    class FixtureProvider:
        name, model = "fixture", "not-a-live-model"
        def available(self):
            return True, "ok"
        def generate(self,*args):
            if failure == "provider_error":
                raise ProviderError("Deliberate fixture failure")
            return "not JSON" if failure == "malformed" else json.dumps(payload)
    out = ai.generate(result,provider=FixtureProvider())
    assert out.provenance["source"] == "fallback"
    assert out.provenance["retry_count"] == (0 if failure == "provider_error" else 1)
    assert result.model_dump(mode="json") == before


def test_fixture_acceptance_is_only_transport_proof(cases):
    result = cases["partial"]
    context = ai.provider_context(ai.build_context(result),result)
    class FixtureProvider:
        name, model = "fixture", "not-a-live-model"
        def available(self):
            return True,"ok"
        def generate(self,*args):
            return json.dumps(ai.fallback(context).model_dump())
    out = ai.generate(result,provider=FixtureProvider())
    assert out.provenance["source"] == "llm"
    assert out.provenance["provider"] == "fixture"
    assert out.provenance["validation"]["wire_contract"] == "saved-slot-narration"
