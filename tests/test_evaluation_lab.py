"""Tests for the evaluation lab itself.

Two jobs:

1. Guard the current accuracy numbers, so a refactor that quietly degrades the
   analyzer fails CI rather than being discovered before a demo.
2. Prove the harness can actually *detect* problems. A green evaluation is only
   meaningful if a deliberately broken analyzer turns it red — otherwise the
   100% score could just mean the harness matches nothing.
"""

from __future__ import annotations

import pytest

from lab.evaluator import evaluate_all, evaluate_scenario
from lab.scenarios import all_scenarios

# Thresholds. These are the project's accuracy contract: below them the analyzer
# is not trustworthy, and that is a demo-day risk as much as a grade risk.
RECALL_FLOOR = 0.95
PRECISION_FLOOR = 0.95


@pytest.fixture(scope="module")
def report():
    return evaluate_all()


def test_macro_recall_meets_target(report):
    assert report.macro_recall >= RECALL_FLOOR, (
        f"recall {report.macro_recall:.1%} below {RECALL_FLOOR:.0%}"
    )


def test_macro_precision_meets_target(report):
    assert report.macro_precision >= PRECISION_FLOOR, (
        f"precision {report.macro_precision:.1%} below {PRECISION_FLOOR:.0%}"
    )


def test_no_false_positives_against_the_clean_scenario(report):
    """The false-positive control must produce nothing at all."""
    control = next(s for s in report.scenarios if s.slug == "well-run")
    assert control.false_positives == [], [
        (fp.title, fp.reason) for fp in control.false_positives
    ]
    assert control.total_findings == 0, [
        f.title for f in control.false_positives
    ] or control.total_findings


def test_every_scenario_is_represented(report):
    slugs = {s.slug for s in report.scenarios}
    assert slugs == {"retail-legacy", "well-run", "cloud-native"}


def test_scenarios_with_ground_truth_have_no_misses(report):
    for scenario in report.scenarios:
        missed = [d.key for d in scenario.detections if not d.detected]
        assert not missed, f"{scenario.slug} missed {missed}"


def test_severity_grading_matches_ground_truth(report):
    """A planted weakness graded at the wrong severity is a reporting defect."""
    for scenario in report.scenarios:
        mismatches = [
            (d.key, d.severity, d.actual_severity) for d in scenario.severity_mismatches
        ]
        assert not mismatches, f"{scenario.slug} severity mismatch: {mismatches}"


def test_local_only_cve_is_not_critical():
    """The reachability regression guard.

    A local privilege escalation with a 9.8 base score must not be CRITICAL.
    This is the check that would have caught the review-round-1 defect where the
    CVSS vector was ignored.
    """
    scenario = next(s for s in all_scenarios() if s.slug == "retail-legacy")
    report = evaluate_scenario(scenario)
    local = [d for d in report.detections if d.key == "local-cve-not-critical"]
    # It is a clean item, not a planted one, so check the analyzer directly.
    from reconai.core.analyzer import build_findings

    findings = build_findings(scenario.result)
    graded = next(
        (f for f in findings if "CVE-2024-0001-LOCAL" in f.title), None
    )
    assert graded is not None, "the local CVE should still be reported"
    assert graded.severity.value == "info", graded.severity
    assert local == [] or local[0].detected is False


def test_exposed_secret_is_graded_critical():
    """The headline finding must stay top-severity — this is the demo beat."""
    from reconai.core.analyzer import build_findings

    scenario = next(s for s in all_scenarios() if s.slug == "retail-legacy")
    findings = build_findings(scenario.result)
    env = next((f for f in findings if "Exposed .env" in f.title), None)
    assert env is not None, "exposed .env must be reported"
    assert env.severity.value == "critical"
    assert "rotate" in env.remediation.lower(), env.remediation


def test_kev_escalation_holds_against_a_non_kev_cve():
    """KEV outranks a higher-scoring CVE that is not known-exploited."""
    from reconai.core.analyzer import build_findings

    scenario = next(s for s in all_scenarios() if s.slug == "retail-legacy")
    findings = build_findings(scenario.result)
    kev = next((f for f in findings if f.cve_id == "CVE-2024-4577"), None)
    assert kev is not None and kev.is_kev and kev.severity.value == "critical"


# ---------------------------------------------------------------------------
# The harness must be able to detect failure, not just report success
# ---------------------------------------------------------------------------
def test_evaluator_detects_a_missing_planted_weakness(monkeypatch):
    """Break the analyzer: a planted weakness must then show as a miss."""
    from reconai.core import analyzer

    original = analyzer.analyse_technologies
    monkeypatch.setattr(
        analyzer, "analyse_technologies",
        lambda technologies: [],           # suppress every technology finding
    )
    report = evaluate_scenario(next(s for s in all_scenarios() if s.slug == "retail-legacy"))
    missed = {d.key for d in report.detections if not d.detected}
    assert "env-exposed" in missed, "suppressed findings must register as misses"


def test_evaluator_detects_a_false_positive(monkeypatch):
    """Add a bogus finding: the clean scenario must turn red."""
    from reconai.core import analyzer
    from reconai.core.models import Finding, Severity

    def noisy(technologies):
        return [Finding(
            category="technology", title="Bogus critical exposure on a healthy host",
            severity=Severity.CRITICAL, description="injected for test",
        )]

    monkeypatch.setattr(analyzer, "analyse_technologies", noisy)
    report = evaluate_scenario(next(s for s in all_scenarios() if s.slug == "well-run"))
    assert report.false_positives, "an injected finding must be caught"
    assert report.precision < 1.0


def test_evaluator_flags_a_severity_regression(monkeypatch):
    """Over-grading a real weakness must be caught, not passed as correct.

    Patches `analyse_ports`, which is what produces the LOW SMTP finding. The
    KEV CVEs are already CRITICAL, so grading everything CRITICAL would be
    invisible against them — a low finding promoted to critical is the case that
    actually discriminates.
    """
    from reconai.core import analyzer

    original = analyzer.analyse_ports
    monkeypatch.setattr(
        analyzer, "analyse_ports",
        lambda ports: [
            type(f)(**{**f.model_dump(), "severity": analyzer.Severity.CRITICAL})
            for f in original(ports)
        ],
    )
    report = evaluate_scenario(next(s for s in all_scenarios() if s.slug == "retail-legacy"))
    assert report.severity_mismatches, "an over-graded finding must be reported"
    mismatched = {d.key for d in report.severity_mismatches}
    assert "smtp-open" in mismatched, mismatched


def test_json_contract_has_the_metrics_a_report_needs():
    import json
    import io
    from contextlib import redirect_stdout

    from lab.evaluate import main

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        main(["--json"])
    payload = json.loads(buffer.getvalue())
    for key in ("macro_recall", "macro_precision", "planted_total",
                "detected_total", "false_positives", "scenarios"):
        assert key in payload, key
    assert isinstance(payload["scenarios"], list) and payload["scenarios"]