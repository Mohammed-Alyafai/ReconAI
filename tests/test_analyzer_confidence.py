"""Weak technology hints do not become high-impact exposure claims."""

import pytest
from pydantic import ValidationError

from reconai.core.analyzer import analyse_technologies
from reconai.core.models import CVEMatch, Finding, Technology


@pytest.mark.parametrize("confidence", [0, 39, 69])
def test_low_confidence_exposure_hint_does_not_create_finding(confidence):
    technology = Technology(
        hostname="api.example.test", name="exposed-dotenv", confidence=confidence,
        evidence="generic page keyword only",
    )

    assert analyse_technologies([technology]) == []


def test_confidence_at_floor_keeps_a_supported_exposure_finding():
    technology = Technology(
        hostname="api.example.test", name="exposed-dotenv", confidence=70,
        evidence="/.env -> HTTP 200 + DB_PASSWORD marker",
    )

    findings = analyse_technologies([technology])

    assert len(findings) == 1
    assert findings[0].severity.value == "critical"
    assert findings[0].confidence == 70


@pytest.mark.parametrize("score", [-0.1, 10.1, float("nan"), float("inf")])
def test_cve_and_finding_models_reject_invalid_cvss_scores(score):
    with pytest.raises(ValidationError):
        CVEMatch(cve_id="CVE-2025-1234", cvss_score=score)
    with pytest.raises(ValidationError):
        Finding(category="cve", title="Invalid score", severity="high",
                description="test", cvss_score=score)
