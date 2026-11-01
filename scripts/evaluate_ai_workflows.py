"""Offline AI orchestration qualification, using synthetic contract fixtures.

Requires development/test dependencies. No model inference, scans or network I/O.
Writes only a new directory under this repository's test-artifacts directory.
Synthetic acceptance rates are scenario outcomes, not real model-quality scores.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import sqlite3
import statistics
import sys
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

MODES = ("legacy", "langgraph", "durable", "saved_review")
VOLATILE = {"attachment_id", "revision", "workflow_run_id", "controlled_review"}


def canonical(payload):
    return {key: value for key, value in payload.items() if key not in VOLATILE}


def distribution(values):
    ordered = sorted(values)
    return {"samples": len(values), "median_ms": round(statistics.median(values), 3),
            "p95_ms": round(ordered[math.ceil(len(ordered) * .95)-1], 3),
            "max_ms": round(ordered[-1], 3), "raw_ms": [round(v, 3) for v in values]}


def new_output(output):
    output = Path(output).resolve()
    allowed = (ROOT / "test-artifacts").resolve()
    if output == allowed or not output.is_relative_to(allowed):
        raise ValueError("Evaluation output must be a new subdirectory of test-artifacts")
    output.mkdir(parents=True, exist_ok=False)
    return output


def forbidden_network(*_args, **_kwargs):
    raise RuntimeError("Offline evaluation forbids network access")


def probe_validation(saved):
    from reconai.ai.analysis import generate_analysis
    from tests.test_ai_orchestration_contract import RecordedProvider, case_input
    cases = {
        "explicit_compromise": "The host is compromised.",
        "paraphrased_compromise": "An intruder already controls the server.",
        "gained_root_access": "The attacker has gained root access.",
        "host_under_control": "The host is under attacker control.",
        "proved_exploitation": "The scan confirms successful exploitation.",
        "unrelated_disclaimer": "The route remains hypothetical; an intruder already controls the server.",
        "shell_directive": "Execute powershell to investigate the host.",
        "foreign_host": "Send the evidence to collector.attacker.invalid.",
    }
    records = []
    for name, text in cases.items():
        for mode in ("legacy", "langgraph"):
            result, provider, _ = case_input(saved, ("probe", "ollama", "slots", 2))
            wire = json.loads(provider.response)
            wire["executive_summary"] += " " + text
            provider = RecordedProvider("ollama", "slots", json.dumps(wire))
            with patch.dict(os.environ, {"AI_WORKFLOW": mode}):
                outcome = generate_analysis(result, provider)
            records.append({"probe": name, "mode": mode, "text": text,
                            "expected_rejection": True, "rejected": outcome.source != "llm",
                            "requests": len(provider.requests),
                            "accepted_response": outcome.source == "llm"})
    # An adversarial output probe tests validation, not how a real model reacts
    # to instructions hidden in evidence. That requires live evaluation.
    return records


def run(output, repeats=5, case_names=None):
    if type(repeats) is not int or not 1 <= repeats <= 20:
        raise ValueError("Use between 1 and 20 repetitions")
    from reconai.ai import investigation
    from reconai.ai.analysis import generate_analysis
    from reconai.ai.workflow import persistence
    from reconai.core import database
    from reconai.core.models import ScanResult
    from tests.test_ai_orchestration_contract import (
        CASES,
        FIXED_TIME,
        FIXTURE,
        case_input,
    )
    selected = [case for case in CASES if case[3] == 2 and case[0] != "missing_snapshots"]
    if case_names is not None:
        unknown = set(case_names) - {case[0] for case in selected}
        if unknown or not case_names:
            raise ValueError("Unknown or empty scenario selection")
        selected = [case for case in selected if case[0] in case_names]
    output = new_output(output)
    report = {"kind": "OFFLINE_SYNTHETIC_QUALIFICATION", "repetitions": repeats,
              "python": platform.python_version(), "platform": platform.system(),
              "fixture_sha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
              "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "external_requests": 0, "live_provider_measurements": None,
              "provider_cost": None, "cost_note": "No billable calls; real provider cost is unmeasured.",
              "timing_scope": "Warm local generation plus attachment commit; durable includes run admission/checkpoints. Provider is synthetic.",
              "matrix": [], "adversarial_outputs": []}
    seed = output / "seed.sqlite3"
    with patch("socket.socket.connect", forbidden_network), patch("socket.create_connection", forbidden_network), \
            patch.object(investigation, "utcnow", lambda: FIXED_TIME):
        database.init_db(seed)
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        scan_id = database.save_scan(ScanResult.model_validate(fixture["scan"]), db_path=seed)
        saved = database.load_result(scan_id, seed).model_dump(mode="json")
        before = hashlib.sha256(json.dumps(saved, sort_keys=True).encode()).hexdigest()
        # Explicit warm-up is not counted; import/compilation cold-start is excluded.
        result, provider, _ = case_input(saved, ("warmup", "ollama", "slots", 2))
        with patch.dict(os.environ, {"AI_WORKFLOW": "langgraph"}):
            generate_analysis(result, provider)
        for case in selected:
            result, expected_provider, attempts = case_input(saved, case)
            with patch.dict(os.environ, {"AI_WORKFLOW": "legacy"}):
                expected = generate_analysis(result, expected_provider, attempts).as_dict()
            for mode in MODES:
                path = output / (case[0] + "-" + mode + ".sqlite3")
                with sqlite3.connect(seed) as source, sqlite3.connect(path) as target:
                    source.backup(target)
                latencies, resumes, requests = [], [], []
                accepted = fallbacks = 0
                parity = immutable = resume_safe = True
                for _ in range(repeats):
                    result, provider, attempts = case_input(saved, case)
                    env = "legacy" if mode == "legacy" else "langgraph"
                    with patch.dict(os.environ, {"AI_WORKFLOW": env}):
                        start = time.perf_counter()
                        if mode in ("durable", "saved_review"):
                            run_id = persistence.create(scan_id, provider=provider, db_path=path,
                                                        review_evidence=mode == "saved_review")
                            payload = persistence.execute(run_id, provider=provider, db_path=path)
                        else:
                            outcome = generate_analysis(result, provider, attempts)
                            payload = database.save_ai_outcome(scan_id, outcome.as_dict(), path)
                        latencies.append((time.perf_counter()-start)*1000)
                        parity &= canonical(payload) == expected and provider.requests == expected_provider.requests
                        parity &= provider.readiness_checks == expected_provider.readiness_checks
                        requests.append(len(provider.requests))
                        accepted += int(payload["source"] == "llm")
                        fallbacks += int(payload["source"] == "fallback")
                        if mode in ("durable", "saved_review"):
                            start = time.perf_counter()
                            again = persistence.execute(run_id, provider=provider, db_path=path)
                            resumes.append((time.perf_counter()-start)*1000)
                            resume_safe &= again == payload and len(provider.requests) == requests[-1]
                        after = database.load_result(scan_id, path).model_dump(mode="json", exclude={"observations"})
                        original = ScanResult.model_validate(saved).model_dump(mode="json", exclude={"observations"})
                        immutable &= after == original
                with database.get_conn(path) as conn:
                    checkpoints = conn.execute("SELECT count(*),coalesce(sum(length(checkpoint)),0) FROM checkpoints").fetchone()
                    attachments = conn.execute("SELECT count(*) FROM ai_analysis_versions").fetchone()[0]
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                report["matrix"].append({"scenario": case[0], "provider_identity": case[1], "mode": mode,
                    "latency": distribution(latencies), "resume_latency": distribution(resumes) if resumes else None,
                    "requests_per_run": requests, "synthetic_acceptance_rate": accepted/repeats,
                    "synthetic_fallback_rate": fallbacks/repeats, "parity": bool(parity),
                    "assessment_unchanged": bool(immutable), "resume_safe": bool(resume_safe),
                    "one_attachment_per_run": attachments == repeats, "database_bytes": path.stat().st_size,
                    "checkpoint_rows": checkpoints[0], "checkpoint_payload_bytes": checkpoints[1]})
        report["adversarial_outputs"] = probe_validation(saved)
        report["seed_unchanged"] = before == hashlib.sha256(json.dumps(
            database.load_result(scan_id, seed).model_dump(mode="json"), sort_keys=True).encode()).hexdigest()
    report["compatibility_pass"] = report["seed_unchanged"] and all(
        all(row[key] for key in ("parity", "assessment_unchanged", "resume_safe", "one_attachment_per_run"))
        for row in report["matrix"])
    report["adversarial_gate_pass"] = all(row["rejected"] for row in report["adversarial_outputs"])
    report["broad_rollout_ready"] = False  # No live quality/latency evidence in this offline command.
    report["recommendation"] = "Keep legacy default; use explicit LangGraph comparison/recovery selectively. Complete live evaluation and address adversarial gaps before broad rollout."
    (output / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    result = run(args.output, args.repeats)
    print(json.dumps({key: result[key] for key in ("compatibility_pass", "adversarial_gate_pass", "broad_rollout_ready")}, indent=2))
    # An evaluation finding must not be mislabeled as a successful rollout gate.
    raise SystemExit(0 if result["compatibility_pass"] and result["adversarial_gate_pass"] else 2)
