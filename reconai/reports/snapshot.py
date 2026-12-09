"""Capture one immutable report bundle before any PDF layout work."""

from dataclasses import asdict, dataclass
from copy import deepcopy
from hashlib import sha256
import json
import re

from reconai.core import database, history, history_store
from reconai.core.models import utcnow

VERSION = "reports-v1"


@dataclass(frozen=True)
class Options:
    report_type: str = "executive"
    classification: str = "CONFIDENTIAL"
    include_ai: bool = False
    ai_revision: int | None = None
    include_history: bool = False
    baseline_id: int | None = None

    def validate(self):
        if self.report_type not in {"executive", "technical"}:
            raise ValueError("Report type must be executive or technical")
        if self.classification not in {"CONFIDENTIAL", "INTERNAL USE"}:
            raise ValueError("Classification must be CONFIDENTIAL or INTERNAL USE")
        for name, value in (
            ("AI revision", self.ai_revision),
            ("Baseline", self.baseline_id),
        ):
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value < 1
            ):
                raise ValueError(f"{name} must be a positive integer")
        if self.ai_revision is not None and not self.include_ai:
            raise ValueError("Enable AI inclusion when selecting an AI revision")
        if self.baseline_id is not None and not self.include_history:
            raise ValueError("Enable history inclusion when selecting a baseline")
        if self.include_history and self.baseline_id is None:
            raise ValueError("Select an explicit saved history baseline")


def filename(bundle):
    try:
        target = history.target(bundle["assessment"]["domain"])
    except (ValueError, UnicodeError):
        target = bundle["assessment"]["domain"]
    target = re.sub(r"[^a-zA-Z0-9._-]+", "_", target).strip("._-")[:80] or "assessment"
    date = (
        re.sub(r"[^0-9-]", "", str(bundle["assessment"].get("started_at", ""))[:10])
        or "undated"
    )
    return f"ReconAI_{target}_{bundle['options']['report_type'].title()}_{date}_{bundle['assessment']['id']}_{bundle['digest'][:8]}.pdf"


def capture(scan_id, options=None, db_path=None):
    options = options or Options()
    options.validate()
    with database.read_snapshot(db_path) as conn:
        scan = history_store.load(scan_id, db_path)
        # The legacy AI observation is a mutable latest-attachment pointer.
        # Only the explicitly selected immutable revision belongs in this bundle.
        scan["observations"] = [
            r for r in scan.get("observations", []) if r.get("source") != "ai"
        ]
        footprint_evidence = [
            dict(r, payload=json.loads(r["payload"]))
            for r in conn.execute(
                """SELECT e.*,o.asset_id,o.observed_at
            FROM footprint_evidence e JOIN footprint_observations o USING(observation_id)
            WHERE o.scan_id=? ORDER BY e.evidence_id""",
                (scan_id,),
            )
        ]
        graph, fixes = scan.get("graph_provenance"), scan.get("remediation_provenance")
        for name, snapshot in (("Graph", graph), ("Remediation", fixes)):
            if (
                snapshot
                and snapshot.get("assessment_uid")
                and snapshot["assessment_uid"] != scan.get("assessment_uid")
            ):
                raise ValueError(f"{name} snapshot assessment identity does not match")
        ai = (
            database.get_ai_outcome(scan_id, db_path, revision=options.ai_revision)
            if options.include_ai and options.ai_revision
            else None
        )
        if (
            ai
            and ai.get("input_assessment_id")
            and ai["input_assessment_id"] != scan.get("assessment_uid")
        ):
            raise ValueError("AI attachment assessment identity does not match")
        if ai and ai.get("revision") != options.ai_revision:
            raise ValueError(
                "AI attachment revision does not match the selected saved revision"
            )
        comparison = None
        if options.include_history:
            ai_baseline = ((ai or {}).get('comparison') or {}).get('baseline', {}).get('id')
            if ai_baseline is not None and ai_baseline != options.baseline_id:
                raise ValueError('Report baseline does not match the selected AI comparison revision')
            baseline = history_store.load(options.baseline_id, db_path)
            if (baseline["started_at"], baseline["id"]) >= (
                scan["started_at"],
                scan["id"],
            ):
                raise ValueError("Baseline must precede the report assessment")
            comparison = history.compare(baseline, scan)
        bundle = {
            "version": VERSION,
            "assessment": scan,
            "options": asdict(options),
            "ai": ai,
            "history": comparison,
            "footprint_evidence": footprint_evidence,
            "score": history.score(scan),
            "generated_at": utcnow(),
            "ai_note": (
                "Explicit saved revision included; explanation is non-authoritative."
                if ai
                else "No saved AI attachment included. No AI generation was requested."
            ),
            "history_note": "Explicit saved baseline included."
            if comparison
            else "Historical comparison not requested; no baseline was silently selected.",
        }
    digest_input = {k: v for k, v in bundle.items() if k != "generated_at"}
    if options.include_ai and ai is None:
        bundle["ai_note"] += (
            f" Requested revision {options.ai_revision} is unavailable."
            if options.ai_revision
            else " No explicit saved revision was selected."
        )
        digest_input["ai_note"] = bundle["ai_note"]
    bundle["digest"] = sha256(
        json.dumps(digest_input, sort_keys=True, default=str).encode()
    ).hexdigest()
    return deepcopy(bundle)


def available_options(scan_id, db_path=None):
    with database.read_snapshot(db_path) as conn:
        scan = database.get_scan(scan_id, db_path)
        if not scan:
            raise LookupError("Assessment not found")
        rows = [
            dict(r)
            for r in conn.execute(
                """SELECT revision,source,provider,model,created_at
            FROM ai_analysis_versions WHERE scan_id=? ORDER BY revision DESC LIMIT 100""",
                (scan_id,),
            )
        ]
    return {
        "version": VERSION,
        "assessment_id": scan_id,
        "assessment_uid": scan["assessment_uid"],
        "target": scan["domain"],
        "types": ["executive", "technical"],
        "classifications": ["CONFIDENTIAL", "INTERNAL USE"],
        "ai_revisions": rows,
        "ai_revision_window": "Most recent 100 saved revisions; an explicit positive revision can be requested.",
        "default_include_ai": False,
        "default_include_history": False,
    }
