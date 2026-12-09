"""Explicit, bounded projections of the existing saved-history contract."""
import hashlib
import json
from copy import deepcopy

from reconai.core import database, history, history_store

VERSION = "ai-comparison-1"
SECTIONS = ("assets", "relationships", "exposure", "technologies", "configuration",
            "vulnerabilities", "findings", "attack_paths", "remediations")
RECORD_LIMIT = 12


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def positive_id(value):
    if type(value) is not int or not 0 < value <= 9223372036854775807:
        raise ValueError("Baseline must be a positive scan ID")
    return value


def validate_selection(scan_id, baseline_id, db_path=None):
    positive_id(scan_id)
    positive_id(baseline_id)
    current = database.get_scan(scan_id, db_path)
    baseline = database.get_scan(baseline_id, db_path)
    if not current or not baseline:
        raise LookupError("Current or baseline assessment not found")
    if history.target(current["domain"]) != history.target(baseline["domain"]):
        raise ValueError("Only assessments of the same target can be compared")
    if (baseline["started_at"], baseline["id"]) >= (current["started_at"], current["id"]):
        raise ValueError("Baseline must precede the current assessment")
    return baseline, current


def snapshot_digest(scan):
    # Exclude mutable AI attachment pointers and operational bookkeeping.
    keys = ("id", "assessment_uid", "domain", "started_at", "finished_at", "status",
            "scan_policy", "completeness", "scoring_provenance", "graph_provenance",
            "remediation_provenance", "findings", "services", "cves", "technologies",
            "ports", "tls", "email_security", "historical_assets", "historical_relationships")
    return digest({k: scan.get(k) for k in keys})


def project(comparison, baseline, current):
    sections = {}
    records = []
    for name in SECTIONS:
        section = comparison.get(name, {})
        sections[name] = {"available": section.get("available", False),
                          "counts": deepcopy(section.get("counts", {}))}
        if section.get("reason"):
            sections[name]["reason"] = section["reason"]
        records.extend({"section": name, "identity": row["identity"],
                        "state": row["state"], "reason": row["reason"][:300]}
                       for row in section.get("records", []))
    records.sort(key=lambda r: (r["state"] == "PERSISTENT", r["section"], r["identity"]))
    scores = comparison["scores"]
    score_view = {k: deepcopy(scores.get(k)) for k in ("comparable", "coverage_limited", "label", "deltas")}
    # Counts/labels are copied from history; the model cannot choose a state.
    parts = [f"Baseline scan {baseline['id']} ({baseline['started_at']}) compared with scan {current['id']} ({current['started_at']})."]
    for name, section in sections.items():
        if not section["available"]:
            parts.append(f"{name}: comparison unavailable.")
        elif section["counts"]:
            parts.append(name + ": " + ", ".join(f"{state}={count}" for state, count in sorted(section["counts"].items())) + ".")
    parts.append("Scores: " + str(scores["label"]) + ".")
    if scores.get("coverage_limited"):
        parts.append("Coverage/policy differences limit interpretation; lower recorded risk does not prove improvement.")
    parts.append("NOT_REASSESSED and UNKNOWN do not establish resolution. RESOLVED describes affirmative saved reassessment evidence, not verified exploitation or overall safety.")
    summary = " ".join(parts)
    identity = lambda s: {k: s.get(k) for k in ("id", "assessment_uid", "started_at")}
    return {"status": "SELECTED", "version": VERSION, "history_version": comparison["version"],
            "baseline": identity(baseline), "current": identity(current),
            "baseline_digest": snapshot_digest(baseline), "current_digest": snapshot_digest(current),
            "comparison_digest": digest(comparison), "sections": sections, "scores": score_view,
            "records": records[:RECORD_LIMIT], "scope": {"saved": len(records),
                "provided": min(RECORD_LIMIT, len(records)), "omitted": max(0, len(records)-RECORD_LIMIT),
                "reason": "bounded saved-history projection"},
            "summary": summary, "reason": summary}


def load(result, baseline_id, db_path=None):
    with database.read_snapshot(db_path):
        validate_selection(result.scan_id, baseline_id, db_path)
        baseline = history_store.load(baseline_id, db_path)
        current = history_store.load(result.scan_id, db_path)
        retained = database.dict_to_result(current)
        if retained.model_dump(mode="json", exclude={"observations"}) != result.model_dump(mode="json", exclude={"observations"}):
            raise ValueError("Comparison assessment does not match the investigation evidence")
        return project(history.compare(baseline, current), baseline, current)


def provider_view(selected, cloud=False):
    value = deepcopy(selected)
    # Identity and digests remain in attachment provenance, not provider context.
    for key in ("baseline", "current", "baseline_digest", "current_digest", "comparison_digest"):
        value.pop(key, None)
    if cloud:
        # Endpoint identities may contain addresses. Cloud receives aggregates only.
        value["records"] = []
        value["scope"].update(provided=0, omitted=value["scope"]["saved"], reason="cloud aggregate-only history")
    return value
