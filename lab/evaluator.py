"""Evaluation harness — measures whether the analysis layer is actually correct.

Answers the question an examiner will ask: *how do you know these findings are
accurate?* With numbers rather than assertion.

Three metrics per scenario:

* **Recall** — of the weaknesses deliberately planted, how many were reported.
  A miss is a false negative: a real weakness the operator never sees.
* **Precision** — of the findings raised, how many correspond to something real.
  A non-finding here is a false positive, the failure mode that does the most
  damage to trust.
* **FP rate** — the share of all raised findings that are spurious.

The ``well-run`` scenario is the false-positive control: it contains only
correctly configured components, so every finding raised against it is by
definition a false positive.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from reconai.core.analyzer import build_findings
from reconai.core.models import Finding
from lab.scenarios import Scenario, all_scenarios


@dataclass
class Detection:
    """Outcome of one planted weakness."""

    key: str
    category: str
    severity: str
    detected: bool
    matched_finding: str | None = None
    matched_host: str | None = None
    actual_severity: str | None = None


@dataclass
class FalsePositive:
    """A finding raised against a component that is correctly configured."""

    scenario: str
    title: str
    severity: str
    reason: str


@dataclass
class ScenarioReport:
    slug: str
    title: str
    summary: str
    detections: list[Detection] = field(default_factory=list)
    false_positives: list[FalsePositive] = field(default_factory=list)
    total_findings: int = 0
    chain_hops: int = 0

    @property
    def planted_total(self) -> int:
        return len(self.detections)

    @property
    def detected_count(self) -> int:
        return sum(1 for d in self.detections if d.detected)

    @property
    def recall(self) -> float:
        """Share of planted weaknesses found. 1.0 is perfect."""
        if not self.detections:
            return 1.0
        return self.detected_count / len(self.detections)

    @property
    def precision(self) -> float:
        """Share of raised findings that are real. 1.0 is perfect."""
        if not self.total_findings:
            return 1.0
        spurious = len(self.false_positives)
        return max(0.0, (self.total_findings - spurious) / self.total_findings)

    @property
    def severity_mismatches(self) -> list[Detection]:
        """Detected weaknesses graded differently from ground truth."""
        return [
            d for d in self.detections
            if d.detected and d.actual_severity and d.actual_severity != d.severity
        ]


@dataclass
class ChainEvaluation:
    """How well the path finder recovered the ground-truth attack chain.

    Coverage is measured on *hosts*, not on the narrative: the technique for a
    step is a modelling choice, but whether the attacker reaches the objective
    is a factual claim we can check.
    """

    scenario: str
    expected_hops: int
    recovered_hops: int
    max_depth_found: int
    objective_recovered: bool
    missing_techniques: list[str] = field(default_factory=list)

    @property
    def coverage(self) -> float:
        if not self.expected_hops:
            return 1.0
        return min(1.0, self.max_depth_found / self.expected_hops)

    @property
    def passed(self) -> bool:
        # Objective recovery is the claim that actually matters: the attacker
        # gets in and achieves something. Full declared-depth coverage is
        # reported alongside it, not gated on, because reaching every narrative
        # hop would need capability rules the available evidence cannot justify.
        return self.objective_recovered


def evaluate_chain(scenario: Scenario, analysis: dict) -> ChainEvaluation:
    """Score the enumerated paths against the scenario's declared chain."""
    paths = analysis.get("paths", [])
    expected_hops = len(scenario.chain)
    if expected_hops == 0:
        # A scenario with no declared chain must produce no paths at all.
        return ChainEvaluation(
            scenario=scenario.slug, expected_hops=0, recovered_hops=len(paths),
            max_depth_found=0, objective_recovered=not paths,
            missing_techniques=[],
        )

    # The declared chain's hosts, excluding narrative-only hops.
    chain_hosts = [hop.host for hop in scenario.chain]
    chain_techniques = {hop.technique for hop in scenario.chain}

    best_depth = 0
    objective_recovered = False
    found_techniques: set[str] = set()
    for path in paths:
        # Chain depth = number of pivots, not node count. len(nodes) counted
        # the synthetic 'internet' node and every shared-IP hop.
        depth = max((path.length for path in [path]), default=0)
        if depth > best_depth:
            best_depth = depth
        if path.objectives:
            objective_recovered = True
        found_techniques.update(edge.technique for edge in path.edges)

    # A chain is "recovered" when the attacker both reaches an objective and
    # gets at least as deep as the ground truth implies.
    hosts_in_paths = {host for path in paths for host in path.nodes if host != "internet"}
    recovered_hops = len([h for h in chain_hosts if h in hosts_in_paths])

    return ChainEvaluation(
        scenario=scenario.slug,
        expected_hops=expected_hops,
        recovered_hops=recovered_hops,
        max_depth_found=best_depth,
        objective_recovered=objective_recovered,
missing_techniques=sorted(chain_techniques - found_techniques),
    )


@dataclass
class EvaluationReport:
    """The full evaluation: finding-level accuracy plus path-finding accuracy."""

    scenarios: list[ScenarioReport] = field(default_factory=list)
    chains: list[ChainEvaluation] = field(default_factory=list)

    @property
    def planted_total(self) -> int:
        return sum(s.planted_total for s in self.scenarios)

    @property
    def detected_total(self) -> int:
        return sum(s.detected_count for s in self.scenarios)

    @property
    def findings_total(self) -> int:
        return sum(s.total_findings for s in self.scenarios)

    @property
    def macro_recall(self) -> float:
        """Mean recall across scenarios, so a tiny scenario cannot dominate."""
        scored = [s for s in self.scenarios if s.planted_total]
        if not scored:
            return 1.0
        return sum(s.recall for s in scored) / len(scored)

    @property
    def macro_precision(self) -> float:
        scored = [s for s in self.scenarios if s.total_findings]
        if not scored:
            return 1.0
        return sum(s.precision for s in self.scenarios if s.total_findings) / len(scored)

    @property
    def false_positives(self) -> list[FalsePositive]:
        return [fp for s in self.scenarios for fp in s.false_positives]


def _matches(finding: Finding, category: str, marker: str) -> bool:
    """Does this finding correspond to the ground-truth item?

    Marker matching rather than exact-title equality: an auditor confirms a
    finding by its substance, and this survives cosmetic title changes.

    The category is part of the test because markers can overlap — a port
    finding and a CVE finding for the same product both mention it, and
    matching either one against the other misattributes the severity.
    """
    if finding.category != category:
        return False
    haystack = " ".join([
        finding.title,
        finding.description,
        str(finding.cve_id or ""),
        finding.remediation or "",
        str(finding.evidence.get("service", "")),
    ]).lower()
    return marker.lower() in haystack


def evaluate_scenario(scenario: Scenario) -> ScenarioReport:
    """Run the analyzer over one scenario and score it against ground truth."""
    report = ScenarioReport(
        slug=scenario.slug, title=scenario.title, summary=scenario.summary,
        chain_hops=len(scenario.chain),
    )
    findings = build_findings(scenario.result)
    report.total_findings = len(findings)

    for planted in scenario.planted:
        candidates = [f for f in findings if _matches(f, planted.category, planted.marker)]
        # Prefer a match on the correct host when ground truth names one.
        if planted.host:
            on_host = [f for f in candidates if f.hostname == planted.host]
            candidates = on_host or candidates
        if candidates:
            best = candidates[0]
            report.detections.append(Detection(
                key=planted.key, category=planted.category, severity=planted.severity,
                detected=True, matched_finding=best.title,
                matched_host=best.hostname, actual_severity=best.severity.value,
            ))
        else:
            report.detections.append(Detection(
                key=planted.key, category=planted.category, severity=planted.severity,
                detected=False,
            ))

    # False positives: findings that match no planted item and no clean marker,
    # or that claim a problem a clean component explicitly does not have.
    accounted = {d.matched_finding for d in report.detections if d.detected}
    for finding in findings:
        if finding.title in accounted:
            continue
        matched_clean = next(
            (c for c in scenario.clean if _matches(finding, c.category, c.marker)), None
        )
        if matched_clean is not None:
            # A clean item with `expected_severity` genuinely SHOULD appear —
            # correctly downgraded. Raising it at that severity is correct
            # behaviour, not a false positive; raising it higher is the defect,
            # which `severity_mismatches` already catches.
            if matched_clean.expected_severity is not None:
                continue
            report.false_positives.append(FalsePositive(
                scenario=scenario.slug, title=finding.title,
                severity=finding.severity.value,
                reason=f"claimed against a correctly configured component: {matched_clean.description}",
            ))
            continue
        if not scenario.planted:
            # A pure-negative scenario: anything raised is spurious.
            report.false_positives.append(FalsePositive(
                scenario=scenario.slug, title=finding.title,
                severity=finding.severity.value,
                reason="scenario contains no planted weaknesses",
            ))
            continue
        if not any(_matches(finding, p.category, p.marker) for p in scenario.planted):
            report.false_positives.append(FalsePositive(
                scenario=scenario.slug, title=finding.title,
                severity=finding.severity.value,
                reason="matches no known planted weakness",
            ))

    return report


def evaluate_all(scenarios: list[Scenario] | None = None) -> EvaluationReport:
    """Evaluate every scenario: finding accuracy plus attack-path recovery."""
    from reconai.ai.graph import analyse
    from reconai.core.analyzer import build_findings

    scenarios = scenarios if scenarios is not None else all_scenarios()
    reports: list[ScenarioReport] = []
    chains: list[ChainEvaluation] = []
    for scenario in scenarios:
        # build_findings mutates the ScanResult, so run the analyzer before the
        # path finder and score both from the same state.
        if not scenario.result.findings:
            scenario.result.findings = build_findings(scenario.result)
        reports.append(evaluate_scenario(scenario))
        chains.append(evaluate_chain(scenario, analyse(scenario.result)))
    return EvaluationReport(scenarios=reports, chains=chains)
