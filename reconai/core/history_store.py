"""Read-only repository for Phase 11; comparisons are computed, never persisted."""

import json

from reconai.core import database
from reconai.core import history


def load(scan_id, db_path=None):
    scan = database.get_scan(scan_id, db_path)
    if not scan:
        raise LookupError("Assessment not found")
    # Findings carry their captured Phase 6 risk; no analyzer is invoked.
    risks = {
        r.get("finding_id"): r.get("risk_score")
        for r in (scan.get("scoring_provenance") or {})
        .get("breakdown", {})
        .get("findings", [])
    }
    scan["findings"] = [
        dict(r, finding_risk=risks.get(r.get("finding_id")))
        for r in scan.get("findings", [])
    ]
    with database.get_conn(db_path) as conn:
        observations = conn.execute(
            """SELECT o.*,a.value,a.identity_kind FROM footprint_observations o
            JOIN footprint_assets a USING(asset_id) WHERE o.scan_id=? ORDER BY o.asset_id""",
            (scan_id,),
        ).fetchall()
        assets = []
        cutoff = scan.get("finished_at") or scan["started_at"]
        target_id = observations[0]["target_id"] if observations else None
        sightings = {
            r["asset_id"]: dict(r)
            for r in conn.execute(
                """SELECT o.asset_id,
            min(o.observed_at) AS first_seen,max(o.observed_at) AS last_seen FROM footprint_observations o
            JOIN scans s ON s.id=o.scan_id WHERE o.target_id=?
            AND (s.started_at<? OR (s.started_at=? AND s.id<=?)) GROUP BY o.asset_id""",
                (target_id, scan["started_at"], scan["started_at"], scan_id),
            )
        }
        events = {}
        for event in conn.execute(
            """SELECT * FROM footprint_events WHERE target_id=?
                AND julianday(occurred_at)<=julianday(?) ORDER BY julianday(occurred_at),rowid""",
            (target_id, cutoff),
        ):
            events.setdefault(event["asset_id"], []).append(dict(event))
        saved_nodes = {
            n.get("asset_id"): n
            for n in (scan.get("graph_provenance") or {})
            .get("graph", {})
            .get("nodes", [])
            if n.get("type") in {"TARGET", "DOMAIN", "SUBDOMAIN", "IP_ADDRESS"}
        }
        for obs in observations:
            row = dict(obs)
            row["observation_payload"] = json.loads(row.pop("payload"))
            row.update(
                first_seen=sightings[row["asset_id"]]["first_seen"],
                last_seen=sightings[row["asset_id"]]["last_seen"],
                review_state="UNREVIEWED",
                confidence="UNKNOWN",
            )
            # Events capture actual historical decisions; never read today's membership state.
            row["review_events"] = []
            for event in events.get(row["asset_id"], []):
                payload = json.loads(event["payload"])
                if event["event_type"].startswith("REVIEW_"):
                    row["review_state"] = payload.get("after", "UNKNOWN")
                    row["review_events"].append(dict(event, payload=payload))
                elif event["event_type"] == "CONFIDENCE_CHANGED":
                    row["confidence"] = payload.get("after", "UNKNOWN")
            payload = row["observation_payload"]
            row.update(
                hostname=row["value"],
                ip_addresses=payload.get("ip_addresses"),
                dns_records=payload.get("dns_records"),
            )
            saved_node = saved_nodes.get(row["asset_id"], {})
            row["asset_type"] = saved_node.get("type")
            if saved_node.get("attribution"):
                row["confidence"] = saved_node["attribution"]
            assets.append(row)
        if observations:
            scan["historical_assets"] = assets
        scan["historical_relationships"] = [
            dict(r)
            for r in conn.execute(
                """SELECT DISTINCT
            r.relationship_id,r.from_asset_id,r.to_asset_id,r.relationship_type
            FROM footprint_relationships r JOIN footprint_evidence e USING(relationship_id)
            JOIN footprint_observations o USING(observation_id) WHERE o.scan_id=? ORDER BY r.relationship_id""",
                (scan_id,),
            )
        ]
    return scan


def compare(baseline_id, current_id, db_path=None):
    baseline, current = load(baseline_id, db_path), load(current_id, db_path)
    if (baseline["started_at"], baseline["id"]) >= (
        current["started_at"],
        current["id"],
    ):
        raise ValueError("Baseline must precede the current assessment")
    return history.compare(baseline, current)


def timeline(current_id, db_path=None, limit=50, offset=0):
    current = load(current_id, db_path)
    limit, offset = max(1, min(int(limit), 100)), max(0, int(offset))
    with database.get_conn(db_path) as conn:
        # Chronological ordering plus integer tie-breaker matches saved history contract.
        ids = [
            r["id"]
            for r in conn.execute(
                """SELECT id FROM scans WHERE (lower(rtrim(domain,'.'))=? OR EXISTS (
                SELECT 1 FROM footprint_observations o JOIN footprint_targets t USING(target_id)
                WHERE o.scan_id=scans.id AND t.root=?))
            AND (started_at<? OR (started_at=? AND id<=?)) ORDER BY started_at DESC,id DESC LIMIT ? OFFSET ?""",
                (
                    history.target(current["domain"]),
                    history.target(current["domain"]),
                    current["started_at"],
                    current["started_at"],
                    current_id,
                    limit + 1,
                    offset,
                ),
            )
        ]
    more = len(ids) > limit
    scans = [current if i == current_id else load(i, db_path) for i in ids[:limit]]
    entries = []
    for index, scan in enumerate(scans):
        g, rm = (
            scan.get("graph_provenance") or {},
            scan.get("remediation_provenance") or {},
        )
        scores = history.score(scan)
        older = (
            scans[index + 1]
            if index + 1 < len(scans)
            else load(ids[limit], db_path)
            if more
            else None
        )
        comparison = history.compare(older, scan) if older else None
        entries.append(
            dict(
                history.identity(scan),
                scores=scores,
                asset_count=len(scan.get("historical_assets", scan.get("assets", []))),
                finding_count=len(scan.get("findings", [])),
                open_service_count=sum(
                    s.get("state") == "open" for s in history._services(scan)
                )
                if scan.get("services") or scan.get("observations_available")
                else None,
                strong_vulnerability_count=sum(
                    c.get("applicability") == "APPLICABLE"
                    and c.get("match_confidence") in {"HIGH", "MEDIUM"}
                    and c.get("freshness") in {"LIVE", "FRESH_CACHE", "FRESH"}
                    and c.get("query_state") in {"SUCCESS", "CACHE_HIT"}
                    for c in scan.get("cves", [])
                )
                if scan.get("intelligence_available")
                else None,
                path_count=len(g.get("paths", [])) if g.get("available") else None,
                high_risk_path_count=sum(
                    p.get("risk", 0) >= 70 for p in g.get("paths", [])
                )
                if g.get("available")
                else None,
                remediation_count=len(rm.get("remediations", [])) if rm else None,
                major_change_count=comparison["major_change_count"]
                if comparison
                else None,
                comparison_confidence=comparison["comparability"]
                if comparison
                else None,
            )
        )
    points = []
    previous = None
    for entry in reversed(entries):
        s = entry["scores"]
        complete = (s.get("confidence") or {}).get("state") == "COMPLETE"
        score_link = bool(
            previous
            and complete
            and (previous["scores"].get("confidence") or {}).get("state") == "COMPLETE"
            and s.get("engine_version")
            and s["engine_version"] == previous["scores"].get("engine_version")
            and s.get("provenance_version")
            == previous["scores"].get("provenance_version")
            and s.get("security_score") is not None
            and previous["scores"].get("security_score") is not None
            and not history.policy_difference(previous, entry)
        )
        points.append(
            {
                "assessment_id": entry["id"],
                "started_at": entry["started_at"],
                "security_score": s.get("security_score"),
                "overall_risk": s.get("overall_risk"),
                "engine_version": s.get("engine_version"),
                "coverage": s.get("confidence"),
                "connect_to_previous": score_link,
                "boundary_reason": None
                if score_link
                else "First point, missing value, coverage, policy or score-version boundary",
                **{
                    f: entry[f]
                    for f in (
                        "asset_count",
                        "open_service_count",
                        "strong_vulnerability_count",
                        "path_count",
                        "high_risk_path_count",
                        "remediation_count",
                    )
                },
            }
        )
        previous = entry
    earlier_rows = [e for e in entries if e["id"] != current_id]
    current_scores = history.score(current)
    earlier = next(
        (
            e
            for e in earlier_rows
            if current_scores.get("engine_version")
            and e["scores"].get("engine_version") == current_scores["engine_version"]
            and e["scores"].get("provenance_version")
            == current_scores.get("provenance_version")
            and not history.policy_difference(e, current)
        ),
        None,
    )
    baseline_selection = (
        "MOST_RECENT_COMPATIBLE" if earlier else "MOST_RECENT_RELEVANT_LIMITED"
    )
    earlier = earlier or next(iter(earlier_rows), None)
    return {
        "version": history.VERSION,
        "target": current["domain"],
        "current_id": current_id,
        "default_baseline_id": earlier["id"] if earlier else None,
        "entries": entries,
        "trends": points,
        "baseline_selection": baseline_selection if earlier else "NO_BASELINE",
        "offset": offset,
        "limit": limit,
        "next_offset": offset + limit if more else None,
        "trend_window": "Retained assessment points in this page; no interpolation.",
    }
