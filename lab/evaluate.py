"""Run the evaluation and print a report.

    python -m lab.evaluate
    python -m lab.evaluate --json
"""

from __future__ import annotations

import argparse
import json
import sys

from lab.evaluator import EvaluationReport, evaluate_all

_TTY = sys.stdout.isatty()


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text


def _verdict(metric: float, target: float) -> str:
    if metric >= target:
        return _c("PASS", "1;32")
    if metric >= target - 0.15:
        return _c("NEAR", "1;33")
    return _c("FAIL", "1;31")


def _bar(value: float, width: int = 20) -> str:
    filled = int(round(value * width))
    return "#" * filled + "." * (width - filled)


def print_report(report: EvaluationReport, as_json: bool = False) -> int:
    if as_json:
        payload = {
            "macro_recall": round(report.macro_recall, 4),
            "macro_precision": round(report.macro_precision, 4),
            "planted_total": report.planted_total,
            "detected_total": report.detected_total,
            "findings_total": report.findings_total,
            "false_positives": [
                {"scenario": fp.scenario, "title": fp.title, "reason": fp.reason}
                for fp in report.false_positives
            ],
            "scenarios": [
                {
                    "slug": s.slug,
                    "title": s.title,
                    "recall": round(s.recall, 4),
                    "precision": round(s.precision, 4),
                    "detected": s.detected_count,
                    "planted": s.planted_total,
                    "findings": s.total_findings,
                    "chain_hops": s.chain_hops,
                    "missed": [d.key for d in s.detections if not d.detected],
                    "severity_mismatches": [
                        {"key": d.key, "expected": d.severity, "actual": d.actual_severity}
                        for d in s.severity_mismatches
                    ],
                    "false_positives": [
                        {"title": fp.title, "reason": fp.reason}
                        for fp in s.false_positives
                    ],
                }
                for s in report.scenarios
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0

    print()
    print(_c("ReconAI evaluation", "1;36") + _c(" — analysis accuracy against planted ground truth", "0"))
    print("=" * 74)

    for scenario in report.scenarios:
        print()
        print(_c(f"{scenario.title}", "1"))
        print(f"  {scenario.summary}")
        print(f"  {'host chain':<20} {scenario.chain_hops} hops")
        print()
        print(f"  {'recall':<12} {_bar(scenario.recall)} {scenario.recall:5.1%}  "
              f"({scenario.detected_count}/{scenario.planted_total} planted weaknesses found)")
        print(f"  {'precision':<12} {_bar(scenario.precision)} {scenario.precision:5.1%}  "
              f"({scenario.total_findings - len(scenario.false_positives)}/{scenario.total_findings} findings real)")

        missed = [d for d in scenario.detections if not d.detected]
        if missed:
            print()
            print(_c("  missed (false negatives):", "1;31"))
            for detection in missed:
                print(f"    - {detection.key} [{detection.category}] expected {detection.severity}")

        mismatches = scenario.severity_mismatches
        if mismatches:
            print()
            print(_c("  severity differs from ground truth:", "1;33"))
            for detection in mismatches:
                print(f"    - {detection.key}: expected {detection.severity}, got {detection.actual_severity}")

        if scenario.false_positives:
            print()
            print(_c("  false positives:", "1;31"))
            for fp in scenario.false_positives:
                print(f"    - [{fp.severity}] {fp.title}")
                print(f"        {fp.reason}")

    print()
    print("=" * 74)
    print()
    print(_c("Overall", "1"))
    print(f"  planted weaknesses   {report.detected_total}/{report.planted_total} detected")
    print(f"  macro recall         {_bar(report.macro_recall)} {report.macro_recall:5.1%}  "
          f"{_verdict(report.macro_recall, 0.95)} (target 95%)")
    print(f"  macro precision      {_bar(report.macro_precision)} {report.macro_precision:5.1%}  "
          f"{_verdict(report.macro_precision, 0.95)} (target 95%)")
    print(f"  false positives      {len(report.false_positives)}")
    print()

    print(_c("Attack-path recovery", "1"))
    print(f"  {'scenario':<18} {'declared':>9} {'depth':>7} {'coverage':>9} {'objective':>10}")
    for chain in report.chains:
        coverage = f"{chain.coverage:.0%}"
        objective = "yes" if chain.objective_recovered else "NO"
        mark = "" if chain.passed else "   <-- below target"
        print(f"  {chain.scenario:<18} {chain.expected_hops:>9} {chain.max_depth_found:>7} "
              f"{coverage:>9} {objective:>10}{mark}")
        if chain.missing_techniques:
            print(f"      techniques not modelled: {', '.join(chain.missing_techniques)}")
    chains_ok = all(c.passed for c in report.chains)
    print(f"  path-finding        {_verdict(1.0 if chains_ok else 0.0, 1.0)} "
          f"({'all chains recovered' if chains_ok else 'gaps above'})")
    print()

    passing = (report.macro_recall >= 0.95 and report.macro_precision >= 0.95
               and all(c.passed for c in report.chains))
    if passing:
        print(_c("  Evaluation PASSED. The analyzer meets the accuracy target on this lab.", "1;32"))
    else:
        print(_c("  Evaluation FAILED the target. See the gaps above.", "1;31"))
    print()
    return 0 if passing else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate the ReconAI analysis layer.")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    report = evaluate_all()
    return print_report(report, as_json=args.json)


if __name__ == "__main__":
    raise SystemExit(main())