"""Phase 11: read-only, versioned comparison of retained assessment evidence.

No scanner, analyzer, risk, graph, remediation or AI engine is called here.
Missing evidence is never a resolution. Contract versions change with semantics.
"""

from collections import Counter
from copy import deepcopy
import json

from reconai.core.footprint import canonical
from reconai.core.models import Finding

VERSION = "history-v1"
VERSIONS = {
    name: VERSION
    for name in (
        "assets",
        "relationships",
        "exposure",
        "technologies",
        "configuration",
        "vulnerabilities",
        "findings",
        "scores",
        "attack_paths",
        "remediations",
    )
}
UNCERTAIN = {
    "UNKNOWN",
    "ERROR",
    "TIMEOUT",
    "FAILED",
    "FILTERED",
    "NOT_ASSESSED",
    "NOT_REASSESSED",
    "DKIM_SELECTOR_REQUIRED",
    "DKIM_NOT_OBSERVED",
}


def target(value):
    return canonical(value)[1]


def decode(value, default=None):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return default
    return value if value is not None else default


def endpoint(row):
    """Observation UUIDs identify a sighting, not continuity across assessments."""
    return (
        str(row.get("hostname") or row.get("host") or "").lower().rstrip("."),
        row.get("ip") or "",
        row.get("port"),
        str(row.get("protocol") or "tcp").lower(),
    )


def key(parts):
    return json.dumps(parts, separators=(",", ":"), ensure_ascii=True)


def finding_id(row):
    return (
        row.get("finding_id")
        or Finding(
            category=row["category"],
            title=row["title"],
            severity=row.get("severity", "info"),
            description="",
            hostname=row.get("hostname"),
            port=row.get("port"),
            cve_id=row.get("cve_id"),
        ).ensure_id()
    )


def score(scan):
    provenance = scan.get("scoring_provenance") or {}
    breakdown = provenance.get("breakdown") or {}
    return {
        "overall_risk": scan.get("risk_score"),
        "security_score": breakdown.get("security_score", scan.get("security_score")),
        "rating": breakdown.get("rating"),
        "confidence": breakdown.get("confidence"),
        "engine_version": scan.get("risk_version") or provenance.get("engine_version"),
        "provenance_version": provenance.get("engine_version"),
        "contributors": breakdown.get("findings", []),
        "factors": breakdown.get("factors", []),
    }


def identity(scan):
    return {
        name: scan.get(name)
        for name in (
            "id",
            "assessment_uid",
            "domain",
            "started_at",
            "finished_at",
            "status",
            "completeness",
            "scan_policy",
        )
    }


def coverage(scan, host, check):
    # Global success cannot prove an individual host was reassessed.
    c = scan.get("completeness") or {}
    return (c.get("hosts", {}).get(host, {}).get(check) or "NOT_REASSESSED").upper()


def policy_difference(before, after):
    a, b = before.get("scan_policy") or {}, after.get("scan_policy") or {}
    if not a or not b:
        return [
            {
                "field": "policy",
                "baseline": bool(a),
                "current": bool(b),
                "reason": "Saved scan policy unavailable",
            }
        ]
    fields = (
        "profile",
        "checks",
        "options",
        "scope",
        "configuration",
        "scanner_options",
    )
    return [
        {
            "field": f,
            "baseline": a.get(f),
            "current": b.get(f),
            "reason": f"Saved scan policy differs: {f}",
        }
        for f in fields
        if a.get(f) != b.get(f)
    ]


def _index(rows, get_id):
    # Retain duplicate observations within one stable identity, never last-row wins.
    groups = {}
    for row in rows:
        groups.setdefault(str(get_id(row)), []).append(row)
    return groups


def _material(rows, fields):
    return sorted(
        {
            json.dumps(
                {
                    f: _evidence(decode(r.get(f), r.get(f)))
                    if f == "evidence"
                    else r.get(f)
                    for f in fields
                },
                sort_keys=True,
                default=str,
            )
            for r in rows
        }
    )


def _evidence(value):
    """Comparison projection ignores new sighting bookkeeping, retaining raw rows."""
    volatile = {
        "observed_at",
        "retrieved_at",
        "detected_at",
        "requested_at",
        "fetched_at",
        "assessment_uid",
        "service_observation_id",
        "record_id",
        "observation_id",
        "evidence_refs",
    }
    if isinstance(value, dict):
        return {k: _evidence(v) for k, v in value.items() if k not in volatile}
    if isinstance(value, list):
        return sorted(
            (_evidence(v) for v in value),
            key=lambda v: json.dumps(v, sort_keys=True, default=str),
        )
    return value


def compare_rows(before, after, get_id, fields, missing=None, uncertain=None):
    a, b = _index(before, get_id), _index(after, get_id)
    output = []
    for rid in sorted(a.keys() | b.keys()):
        left, right = a.get(rid, []), b.get(rid, [])
        reason = "Stable identity and saved material fields match."
        changed_fields = [
            f for f in fields if _material(left, [f]) != _material(right, [f])
        ]
        if right and uncertain and any(uncertain(r) for r in right):
            state, reason = (
                "UNKNOWN",
                "Current observation is uncertain; no resolution can be established.",
            )
        elif not left:
            state, reason = (
                "NEW",
                "First observed between these retained assessments; not proof of first existence.",
            )
        elif not right:
            state, reason = (
                missing(left[0])
                if missing
                else ("NOT_REASSESSED", "No current affirmative reassessment evidence.")
            )
        else:
            state = "CHANGED" if changed_fields else "PERSISTENT"
            if changed_fields:
                reason = "Saved fields changed: " + ", ".join(changed_fields)
        output.append(
            {
                "identity": rid,
                "state": state,
                "reason": reason,
                "changed_fields": changed_fields if left and right else [],
                "differences": {
                    f: {
                        "baseline": [r.get(f) for r in left],
                        "current": [r.get(f) for r in right],
                    }
                    for f in changed_fields
                }
                if left and right
                else {},
                "baseline": deepcopy(left),
                "current": deepcopy(right),
            }
        )
    return {
        "version": VERSION,
        "available": True,
        "records": output,
        "counts": dict(Counter(r["state"] for r in output)),
    }


def _services(scan):
    return scan.get("services") or scan.get("ports") or []


def _unknown_service(row):
    return str(row.get("state", "unknown")).upper() in UNCERTAIN or bool(
        row.get("error")
    )


def _endpoint_match(row, other):
    # An absent IP on a legacy finding is accepted only if all retained endpoints agree.
    host = row.get("hostname") or row.get("host")
    return (
        (other.get("hostname") or other.get("host")) == host
        and other.get("port") == row.get("port")
        and (not row.get("ip") or row.get("ip") == other.get("ip"))
    )


def _finding_absence(row, current):
    ev = decode(row.get("evidence"), {}) or {}
    category, host = row.get("category"), row.get("hostname") or current["domain"]
    if category == "port":
        matches = [
            s
            for s in _services(current)
            if _endpoint_match(dict(row, ip=ev.get("ip")), s)
        ]
        if matches and all(
            s.get("state") == "closed" and not s.get("error") for s in matches
        ):
            return "RESOLVED", "Same endpoint explicitly observed CLOSED."
        if any(_unknown_service(s) for s in matches):
            return "UNKNOWN", "Endpoint attempted but outcome is uncertain."
    if category == "cve":
        matches = [
            c
            for c in current.get("cves", [])
            if c.get("cve_id") == row.get("cve_id")
            and _endpoint_match(dict(row, ip=ev.get("ip")), c)
        ]
        if matches and all(_confirmed_not_applicable(c) for c in matches):
            return (
                "RESOLVED",
                "Saved provider evidence explicitly confirms NOT_APPLICABLE at this endpoint.",
            )
        if matches:
            return "UNKNOWN", "Current applicability does not affirm resolution."
    if category == "tls":
        matches = [
            t
            for t in current.get("tls", [])
            if t.get("hostname") == host
            and (not row.get("port") or t.get("port") == row.get("port"))
        ]
        if matches and all(
            t.get("check_state") == "PASS"
            and t.get("certificate_state") == "VALID"
            and not t.get("problems")
            for t in matches
        ):
            return (
                "RESOLVED",
                "Current explicit TLS PASS/VALID with no retained problems.",
            )
        if matches and any(
            t.get("check_state", "UNKNOWN") in UNCERTAIN for t in matches
        ):
            return "UNKNOWN", "TLS reassessment is uncertain."
    if category == "email":
        email = current.get("email_security") or {}
        # Evidence keys identify the protocol. Generic email findings need all queries.
        checks = [c for c in ("spf", "dmarc", "mx") if c in ev]
        if not checks:
            checks = [
                c for c in ("spf", "dmarc", "mx") if c in row.get("title", "").lower()
            ] or ["spf", "dmarc", "mx"]
        outcomes = email.get("query_outcomes") or {}
        if email.get("domain") == host and all(
            outcomes.get(c) in {"EXISTS", "ABSENT"} for c in checks
        ):
            if (
                checks == ["dmarc"]
                and email.get("dmarc_record")
                and outcomes.get("dmarc") == "EXISTS"
                and (
                    ("dmarc" in ev and ev["dmarc"] is None)
                    or "no dmarc" in row.get("title", "").lower()
                )
            ):
                return (
                    "RESOLVED",
                    "Previously absent DMARC record explicitly observed present; policy strength is a separate configuration concern.",
                )
            if "mx" in checks:
                hosts = email.get("mx_records") or []
                mx = email.get("mx_check") or {}
                if mx.get("comparison") == "Disagreement":
                    return "UNKNOWN", "MX decoders disagree about the published routes."
                if "." in hosts or "" in hosts or mx.get("reconai_status") in {"Null MX (declines mail)", "Invalid null MX"}:
                    return "NOT_REASSESSED", "Null or invalid MX evidence cannot confirm a restored mail route."
            clean = not email.get("problems") and all(
                email.get("spf_record") and email.get("spf_valid")
                if c == "spf"
                else email.get("dmarc_record")
                and (email.get("dmarc_effective_policy") or email.get("dmarc_policy"))
                in {"reject", "quarantine"}
                if c == "dmarc"
                else outcomes.get("mx") == "EXISTS" and bool(email.get("mx_records"))
                for c in checks
            )
            if clean:
                return (
                    "RESOLVED",
                    "Protocol-specific successful DNS reassessment and affirmative configuration evidence.",
                )
        if any(outcomes.get(c) in {"TIMEOUT", "ERROR", "UNKNOWN"} for c in checks):
            return "UNKNOWN", "DNS outcome cannot establish configuration improvement."
    return (
        "NOT_REASSESSED",
        "Missing finding alone does not establish resolution; no supported affirmative check result.",
    )


def _confirmed_not_applicable(c):
    return (
        c.get("applicability") == "NOT_APPLICABLE"
        and c.get("query_state") in {"SUCCESS", "CACHE_HIT"}
        and c.get("freshness") in {"LIVE", "FRESH_CACHE", "FRESH"}
    )


def _graph_complete(scan):
    g = scan.get("graph_provenance") or {}
    c = g.get("completeness") or {}
    return bool(
        g.get("available")
        and c.get("graph_complete")
        and not c.get("partial")
        and not c.get("truncated")
        and not c.get("depth_limited")
        and not c.get("excluded_uncertain_vulnerabilities")
    )


def _unavailable(reason):
    return {
        "version": VERSION,
        "available": False,
        "state": "NOT_AVAILABLE",
        "reason": reason,
        "records": [],
        "counts": {},
    }


def compare(baseline, current):
    """Pure comparison; snapshots are not mutated or rebuilt."""
    if target(baseline["domain"]) != target(current["domain"]):
        raise ValueError("Only assessments of the same target can be compared")
    policies = policy_difference(baseline, current)
    reasons = [d["reason"] for d in policies]
    result = {
        "version": VERSION,
        "versions": VERSIONS.copy(),
        "baseline": identity(baseline),
        "current": identity(current),
        "policy_differences": policies,
    }

    # Inventory snapshots contain stable Phase 3 UUIDs, never mutable live memberships.
    def assets(s):
        return s.get("historical_assets", s.get("assets", []))

    def aid(r):
        return r.get("asset_id") or key(
            ("canonical-legacy", canonical(r.get("hostname") or r.get("value")))
        )

    result["assets"] = compare_rows(
        assets(baseline),
        assets(current),
        aid,
        [
            "hostname",
            "value",
            "asset_type",
            "ip_addresses",
            "confidence",
            "review_state",
            "dns_records",
        ],
    )
    result["relationships"] = compare_rows(
        baseline.get("historical_relationships", []),
        current.get("historical_relationships", []),
        lambda r: r["relationship_id"],
        ["from_asset_id", "to_asset_id", "relationship_type"],
        missing=lambda _: (
            "NOT_REASSESSED",
            "Relationship no longer observed; DNS churn does not prove ownership change.",
        ),
    )
    result["exposure"] = compare_rows(
        _services(baseline),
        _services(current),
        lambda r: key(endpoint(r)),
        [
            "state",
            "service_name",
            "service",
            "version",
            "banner",
            "confidence",
            "exposure_class",
        ],
        uncertain=_unknown_service,
    )
    for r in result["exposure"]["records"]:
        if (
            r["baseline"]
            and r["current"]
            and all(
                s.get("state") == "closed" and not s.get("error") for s in r["current"]
            )
            and any(s.get("state") == "open" for s in r["baseline"])
        ):
            r.update(
                state="RESOLVED",
                reason="Previously OPEN endpoint explicitly observed CLOSED.",
            )
    result["technologies"] = compare_rows(
        baseline.get("technologies", []),
        current.get("technologies", []),
        lambda r: key((*endpoint(r), str(r.get("name", "")).casefold())),
        ["name", "version", "confidence", "evidence"],
        missing=lambda r: (
            (
                "RESOLVED",
                "Successful scoped technology reassessment; technology no longer detected.",
            )
            if coverage(current, r.get("hostname"), "technology") == "COMPLETED"
            and any(
                _endpoint_match(r, s)
                and (s.get("http") or {}).get("technology_check_state") == "PASS"
                for s in _services(current)
            )
            else (
                "NOT_REASSESSED",
                "Technology detection missing or not successfully reassessed.",
            )
        ),
    )

    def configs(s):
        rows = [
            dict(t, kind="TLS", identity=key(("TLS", *endpoint(t))))
            for t in s.get("tls", [])
        ]
        e = s.get("email_security")
        if e:
            for check in ("spf", "dmarc", "mx", "dkim"):
                rows.append(
                    {
                        "identity": key(("email", e.get("domain"), check)),
                        "kind": check.upper(),
                        "hostname": e.get("domain"),
                        "state": e.get("query_outcomes", {}).get(
                            check,
                            e.get("dkim_state", "UNKNOWN")
                            if check == "dkim"
                            else "UNKNOWN",
                        ),
                        "value": {k: v for k, v in e.items() if k.startswith(check)},
                        "problems": e.get("problems"),
                    }
                )
        return rows

    result["configuration"] = compare_rows(
        configs(baseline),
        configs(current),
        lambda r: r["identity"],
        [
            "state",
            "value",
            "check_state",
            "certificate_state",
            "not_after",
            "hostname_valid",
            "chain_valid",
            "problems",
        ],
        uncertain=lambda r: (
            (
                r.get("check_state", "UNKNOWN")
                if r.get("kind") == "TLS"
                else r.get("state", "UNKNOWN")
            )
            in UNCERTAIN
        ),
    )
    for r in result["configuration"]["records"]:
        if not r["baseline"] or not r["current"] or r["state"] == "UNKNOWN":
            continue
        old, new = r["baseline"][0], r["current"][0]
        if (
            old.get("kind") == "TLS"
            and old.get("check_state") == "FAIL"
            and new.get("check_state") == "PASS"
            and new.get("certificate_state") == "VALID"
            and not new.get("problems")
        ):
            r.update(
                state="RESOLVED",
                reason="Explicit TLS FAIL to PASS/VALID; configuration issue resolved in retained evidence.",
            )
        elif (
            old.get("state") == "ABSENT"
            and new.get("state") == "EXISTS"
            and new.get("value")
        ):
            r.update(
                state="RESOLVED",
                reason="Previously absent DNS configuration is now explicitly present; current policy still requires review.",
            )

    def vid(r):
        return key(
            (
                r.get("cve_id"),
                *endpoint(r),
                r.get("normalized_product") or r.get("technology"),
            )
        )

    result["vulnerabilities"] = compare_rows(
        baseline.get("cves", []),
        current.get("cves", []),
        vid,
        [
            "applicability",
            "observed_version",
            "normalized_version",
            "match_confidence",
            "cvss_score",
            "cvss_version",
            "kev_status",
        ],
        uncertain=lambda r: (
            r.get("applicability") == "UNKNOWN"
            or r.get("query_state") not in {"SUCCESS", "CACHE_HIT"}
            or r.get("freshness") not in {"LIVE", "FRESH_CACHE", "FRESH"}
        ),
    )
    for r in result["vulnerabilities"]["records"]:
        if (
            r["baseline"]
            and r["current"]
            and all(_confirmed_not_applicable(c) for c in r["current"])
            and any(
                c.get("applicability") in {"APPLICABLE", "POTENTIALLY_APPLICABLE"}
                for c in r["baseline"]
            )
        ):
            r.update(
                state="RESOLVED",
                reason="Same CVE/product/endpoint explicitly reassessed as NOT_APPLICABLE; saved version evidence retained.",
            )

    def findings(s):
        risks = {
            r.get("finding_id"): r.get("risk_score")
            for r in (s.get("scoring_provenance") or {})
            .get("breakdown", {})
            .get("findings", [])
        }
        return [
            dict(r, finding_risk=risks.get(r.get("finding_id"), r.get("finding_risk")))
            for r in s.get("findings", [])
        ]

    result["findings"] = compare_rows(
        findings(baseline),
        findings(current),
        finding_id,
        [
            "severity",
            "confidence",
            "evidence",
            "hostname",
            "port",
            "cve_id",
            "finding_risk",
        ],
        missing=lambda r: _finding_absence(r, current),
    )
    a, b = score(baseline), score(current)
    comparable = bool(
        a["engine_version"]
        and a["engine_version"] == b["engine_version"]
        and a["provenance_version"] == b["provenance_version"]
    )
    if not comparable:
        reasons.append("Scoring versions missing or different: NOT DIRECTLY COMPARABLE")
    result["scores"] = {
        "version": VERSION,
        "baseline": a,
        "current": b,
        "comparable": comparable,
        "coverage_limited": bool(
            policies
            or (a.get("confidence") or {}).get("state") != "COMPLETE"
            or (b.get("confidence") or {}).get("state") != "COMPLETE"
        ),
        "label": "COMPARABLE" if comparable else "NOT DIRECTLY COMPARABLE",
        "deltas": {
            f: b[f] - a[f]
            if comparable
            and isinstance(a[f], (int, float))
            and isinstance(b[f], (int, float))
            else None
            for f in ("overall_risk", "security_score")
        },
        "contributors": compare_rows(
            a["contributors"],
            b["contributors"],
            lambda r: r.get("finding_id") or r.get("key"),
            ["contribution", "finding_risk", "risk_score", "severity", "confidence"],
        )
        if comparable
        else _unavailable("Score semantics differ."),
    }
    resolved = {
        r["identity"] for r in result["findings"]["records"] if r["state"] == "RESOLVED"
    }
    for section, source, collection, id_field, fields in (
        (
            "attack_paths",
            "graph_provenance",
            "paths",
            "path_id",
            [
                "risk",
                "confidence",
                "terminal_finding_id",
                "finding_ids",
                "mitre_mappings",
                "node_ids",
                "edge_ids",
            ],
        ),
        (
            "remediations",
            "remediation_provenance",
            "remediations",
            "remediation_id",
            [
                "priority_rank",
                "priority_score",
                "path_impact_score",
                "path_effects",
                "risk_reduction",
                "finding_ids",
            ],
        ),
    ):
        left, right = baseline.get(source), current.get(source)
        if (
            not left
            or not right
            or any(
                s.get("historical_snapshot_absent")
                or s.get("snapshot_basis") == "CURRENT_MODEL_SIMULATION"
                for s in (left, right)
            )
            or (
                source == "graph_provenance"
                and not (left.get("available") and right.get("available"))
            )
        ):
            result[section] = _unavailable(
                "Historical or current saved snapshot unavailable; it was not regenerated."
            )
            reasons.append(f"{section}: snapshot missing")
            continue
        versions = (
            ("engine_version", "graph_version", "mitre_version")
            if section == "attack_paths"
            else (
                "engine_version",
                "priority_version",
                "path_impact_version",
                "remediation_rules_version",
                "scoring_engine_version",
            )
        )
        compatible = all(left.get(v) and left.get(v) == right.get(v) for v in versions)

        def missing(row):
            fids = row.get("finding_ids") or [
                row.get("finding_id") or row.get("terminal_finding_id")
            ]
            if (
                compatible
                and _graph_complete(current)
                and not policies
                and fids
                and all(f in resolved for f in fids)
            ):
                return (
                    "REMOVED" if section == "attack_paths" else "NO_LONGER_NEEDED",
                    "Supporting findings affirmatively resolved; saved object is absent.",
                )
            entry = row.get("entry") or {}
            if (
                section == "attack_paths"
                and compatible
                and _graph_complete(current)
                and not policies
                and entry.get("hostname")
                and coverage(current, entry["hostname"], "ports") == "COMPLETED"
                and any(
                    _endpoint_match(entry, s)
                    and s.get("state") in {"open", "closed"}
                    and not s.get("error")
                    for s in _services(current)
                )
            ):
                return (
                    "REMOVED",
                    "Previous modeled route no longer retained after complete comparable endpoint reassessment; not proof of deployed remediation or exhaustive reachability.",
                )
            return (
                "NOT_REASSESSED",
                "Missing saved object is not proof of resolution; current scope/graph may differ.",
            )

        result[section] = compare_rows(
            left.get(collection, []),
            right.get(collection, []),
            lambda r: r[id_field],
            fields,
            missing=missing,
        )
        result[section]["comparable"] = compatible
        if not compatible:
            reasons.append(f"{section}: engine semantics differ")
        for r in result[section]["records"]:
            if not compatible:
                r.update(
                    state="UNKNOWN",
                    reason="NOT DIRECTLY COMPARABLE: saved engine semantics differ.",
                )
            elif (
                section == "remediations"
                and r["state"] == "CHANGED"
                and "priority_rank" in r["changed_fields"]
            ):
                before, after = r["baseline"][0], r["current"][0]
                old_paths = {p["path_id"] for p in before.get("path_effects", [])}
                new_paths = {p["path_id"] for p in after.get("path_effects", [])}
                r.update(
                    state="CHANGED_PRIORITY",
                    reason=f"Saved rank #{before.get('priority_rank')} → #{after.get('priority_rank')}; "
                    f"{len(new_paths - old_paths)} additional and {len(old_paths - new_paths)} no-longer-retained path effects. "
                    "Path Impact and Priority changes are saved differences, not causal proof.",
                    priority_movement={
                        "baseline_rank": before.get("priority_rank"),
                        "current_rank": after.get("priority_rank"),
                        "additional_path_ids": sorted(new_paths - old_paths),
                        "missing_path_ids": sorted(old_paths - new_paths),
                    },
                )
    if not _graph_complete(current):
        reasons.append(
            "Current graph incomplete, truncated, depth-limited or unavailable"
        )
    for side, scan in (("Baseline", baseline), ("Current", current)):
        if (
            scan.get("status") != "COMPLETED"
            or (score(scan)["confidence"] or {}).get("state") != "COMPLETE"
        ):
            reasons.append(f"{side} assessment has incomplete/unknown coverage")
        if scan.get("intelligence_completeness") != "COMPLETE":
            reasons.append(
                f"{side} vulnerability provider coverage is incomplete/unknown"
            )
    for section in VERSIONS:
        group = result.get(section)
        if group and "records" in group:
            group["counts"] = dict(Counter(r["state"] for r in group["records"]))
    uncertain_count = sum(
        r["state"] in {"UNKNOWN", "NOT_REASSESSED"}
        for s in VERSIONS
        for r in result.get(s, {}).get("records", [])
    )
    if uncertain_count:
        reasons.append(
            f"{uncertain_count} object comparisons are unknown or not reassessed"
        )
    state = (
        "UNKNOWN"
        if not baseline.get("scan_policy") and not current.get("scan_policy")
        else "LIMITED"
        if policies or not comparable
        else "PARTIAL"
        if reasons
        else "COMPLETE"
    )
    result["comparability"] = {"state": state, "reasons": sorted(set(reasons))}
    result["summary"] = {
        s: result[s]["counts"]
        for s in VERSIONS
        if s in result and "counts" in result[s]
    }
    important = []
    for section in (
        "exposure",
        "vulnerabilities",
        "findings",
        "attack_paths",
        "remediations",
        "assets",
    ):
        for r in result[section]["records"]:
            if r["state"] in {"PERSISTENT", "NOT_REASSESSED", "UNKNOWN"}:
                continue
            records = r["current"] or r["baseline"]
            urgent = any(
                x.get("is_kev")
                or x.get("kev_status") == "LISTED"
                or x.get("severity") in {"critical", "high"}
                or x.get("risk", 0) >= 70
                or "MANAGEMENT" in str(x.get("exposure_class", "")).upper()
                or x.get("port") in {22, 3389, 5900, 2375, 6379}
                for x in records
            )
            important.append(
                {
                    "section": section,
                    "identity": r["identity"],
                    "state": r["state"],
                    "important": urgent,
                    "reason": r["reason"],
                }
            )
    delta = result["scores"]["deltas"]["security_score"]
    if delta is not None and delta <= -10:
        important.append(
            {
                "section": "scores",
                "identity": "security_score",
                "state": "CHANGED",
                "important": True,
                "reason": f"Saved Security Score decreased by {abs(delta)}; inspect coverage and saved contributors.",
            }
        )
    if (a.get("confidence") or {}).get("state") == "COMPLETE" and (
        b.get("confidence") or {}
    ).get("state") != "COMPLETE":
        important.append(
            {
                "section": "coverage",
                "identity": "assessment-confidence",
                "state": "CHANGED",
                "important": True,
                "reason": "Saved assessment confidence deteriorated from COMPLETE; missing evidence is not improvement.",
            }
        )
    result["important_changes"] = sorted(
        important, key=lambda r: (not r["important"], r["section"], r["identity"])
    )[:20]
    result["major_change_count"] = sum(r["important"] for r in important)
    return result
