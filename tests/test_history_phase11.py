"""Historical evidence cannot turn absence, failed coverage or version churn into improvement."""

from copy import deepcopy
import json

import pytest

from reconai.core import history as h, history_store, database


def scan(i=1):
    return {
        "id": i,
        "assessment_uid": f"assessment-{i}",
        "domain": "example.test",
        "status": "COMPLETED",
        "started_at": f"2026-10-{i:02d}T10:00:00+00:00",
        "risk_score": 60,
        "risk_version": "score-v1",
        "scan_policy": {
            "profile": "full",
            "checks": {"ports": True, "cve": True},
            "options": {"ports": [443, 3389]},
            "scope": {"target": "example.test"},
        },
        "completeness": {
            "hosts": {
                "api.example.test": {
                    "technology": "COMPLETED",
                    "tls": "COMPLETED",
                    "ports": "COMPLETED",
                }
            }
        },
        "scoring_provenance": {
            "engine_version": "score-v1",
            "breakdown": {
                "security_score": 40,
                "rating": "Fair",
                "confidence": {"state": "COMPLETE"},
                "findings": [],
            },
        },
        "intelligence_available": True,
        "intelligence_completeness": "COMPLETE",
        "assets": [],
        "historical_assets": [],
        "historical_relationships": [],
        "services": [],
        "technologies": [],
        "tls": [],
        "findings": [],
        "cves": [],
        "graph_provenance": {
            "available": True,
            "engine_version": "paths-1",
            "graph_version": "graph-1",
            "mitre_version": "mitre-1",
            "completeness": {"graph_complete": True, "partial": False},
            "paths": [],
        },
        "remediation_provenance": {
            "engine_version": "remediation-1",
            "priority_version": "priority-1",
            "path_impact_version": "impact-1",
            "remediation_rules_version": "rules-1",
            "scoring_engine_version": "score-v1",
            "completeness": {"status": "COMPLETE"},
            "remediations": [],
        },
    }


def service(**changes):
    return {
        "hostname": "api.example.test",
        "ip": "8.8.8.8",
        "port": 443,
        "protocol": "tcp",
        "state": "open",
        "observation_id": "random-sighting",
        "service_name": "https",
        "version": "2.4.57",
        **changes,
    }


def cve(**changes):
    return {
        **service(),
        "cve_id": "CVE-2026-1234",
        "normalized_product": "apache:http_server",
        "observed_version": "2.4.57",
        "applicability": "APPLICABLE",
        "match_confidence": "HIGH",
        "freshness": "LIVE",
        "query_state": "SUCCESS",
        **changes,
    }


def finding(**changes):
    return {
        "finding_id": "F-one",
        "category": "port",
        "title": "Exposed service",
        "hostname": "api.example.test",
        "port": 443,
        "severity": "high",
        "confidence": 80,
        "evidence": {"ip": "8.8.8.8"},
        **changes,
    }


def report(section, before, after):
    a, b = scan(), scan(2)
    a[section], b[section] = before, after
    group = {
        "services": "exposure",
        "cves": "vulnerabilities",
        "historical_assets": "assets",
        "graph_provenance": "attack_paths",
        "remediation_provenance": "remediations",
    }.get(section, section)
    return h.compare(a, b)[group]


def test_same_target_canonical_and_reject_other_target():
    a, b = scan(), scan(2)
    b["domain"] = "EXAMPLE.TEST."
    assert h.compare(a, b)["version"] == h.VERSION
    b["domain"] = "other.test"
    with pytest.raises(ValueError, match="same target"):
        h.compare(a, b)


@pytest.mark.parametrize(
    "before,after,state",
    [
        ([], [{"asset_id": "uuid", "hostname": "api.example.test"}], "NEW"),
        ([{"asset_id": "uuid"}], [{"asset_id": "uuid"}], "PERSISTENT"),
        (
            [{"asset_id": "uuid", "confidence": "UNKNOWN"}],
            [{"asset_id": "uuid", "confidence": "LIKELY"}],
            "CHANGED",
        ),
        ([{"asset_id": "uuid"}], [], "NOT_REASSESSED"),
    ],
)
def test_asset_states(before, after, state):
    assert report("historical_assets", before, after)["records"][0]["state"] == state


@pytest.mark.parametrize(
    "state,expected",
    [
        ("open", "PERSISTENT"),
        ("closed", "RESOLVED"),
        ("unknown", "UNKNOWN"),
        ("error", "UNKNOWN"),
        ("filtered", "UNKNOWN"),
    ],
)
def test_endpoint_states_and_new_sighting_identity(state, expected):
    group = report(
        "services",
        [service()],
        [service(state=state, observation_id="different-sighting")],
    )
    assert group["records"][0]["state"] == expected


def test_missing_port_is_not_closed_and_new_port_is_new():
    rows = report("services", [service()], [service(port=3389)])["records"]
    assert {r["state"] for r in rows} == {"NEW", "NOT_REASSESSED"}


def test_conflicting_duplicate_endpoint_outcomes_do_not_resolve():
    assert (
        report("services", [service()], [service(state="closed"), service()])[
            "records"
        ][0]["state"]
        == "CHANGED"
    )
    assert (
        report(
            "services",
            [service()],
            [service(state="closed", error="conflicting retained error")],
        )["records"][0]["state"]
        == "UNKNOWN"
    )


def test_service_and_technology_version_continuity():
    assert report("services", [service()], [service(version="2.4.58")])["records"][0][
        "changed_fields"
    ] == ["version"]
    a, b = (
        dict(service(), name="Apache"),
        dict(service(version="2.4.58"), name="Apache"),
    )
    assert report("technologies", [a], [b])["records"][0]["state"] == "CHANGED"
    assert report("technologies", [a], [])["records"][0]["state"] == "NOT_REASSESSED"
    assert (
        report(
            "technologies",
            [dict(a, evidence="Original header")],
            [dict(a, evidence="Changed header")],
        )["records"][0]["state"]
        == "CHANGED"
    )


@pytest.mark.parametrize(
    "check_state,expected",
    [("PASS", "RESOLVED"), ("UNKNOWN", "UNKNOWN"), ("ERROR", "UNKNOWN")],
)
def test_tls_configuration_and_finding_resolution(check_state, expected):
    a, b = scan(), scan(2)
    a["tls"] = [
        dict(
            service(),
            check_state="FAIL",
            certificate_state="EXPIRED",
            problems=["Expired"],
        )
    ]
    b["tls"] = [
        dict(service(), check_state=check_state, certificate_state="VALID", problems=[])
    ]
    a["findings"] = [finding(category="tls")]
    r = h.compare(a, b)
    assert r["configuration"]["records"][0]["state"] == expected
    assert r["findings"]["records"][0]["state"] == expected


@pytest.mark.parametrize("protocol", ["spf", "dmarc"])
@pytest.mark.parametrize(
    "outcome,expected",
    [("EXISTS", "RESOLVED"), ("TIMEOUT", "UNKNOWN"), ("ERROR", "UNKNOWN")],
)
def test_email_resolution_requires_explicit_protocol_evidence(
    protocol, outcome, expected
):
    a, b = scan(), scan(2)
    a["findings"] = [
        finding(category="email", hostname="example.test", evidence={protocol: None})
    ]
    b["email_security"] = {
        "domain": "example.test",
        "query_outcomes": {protocol: outcome},
        "spf_record": "v=spf1 -all",
        "spf_valid": True,
        "dmarc_record": "v=DMARC1; p=reject",
        "dmarc_policy": "reject",
        "problems": [],
    }
    assert h.compare(a, b)["findings"]["records"][0]["state"] == expected


@pytest.mark.parametrize(
    "before,after,expected",
    [
        ([], [cve()], "NEW"),
        ([cve()], [cve()], "PERSISTENT"),
        (
            [cve()],
            [cve(applicability="NOT_APPLICABLE", observed_version="2.4.58")],
            "RESOLVED",
        ),
        ([cve()], [cve(query_state="ERROR")], "UNKNOWN"),
        ([cve()], [], "NOT_REASSESSED"),
    ],
)
def test_vulnerability_states(before, after, expected):
    assert report("cves", before, after)["records"][0]["state"] == expected


@pytest.mark.parametrize(
    "changes,expected",
    [
        ({}, "PERSISTENT"),
        ({"severity": "critical"}, "CHANGED"),
        ({"confidence": 20}, "CHANGED"),
        ({"finding_risk": 91}, "CHANGED"),
        ({"evidence": {"ip": "8.8.8.8", "banner": "changed"}}, "CHANGED"),
    ],
)
def test_finding_changes(changes, expected):
    assert (
        report("findings", [finding()], [finding(**changes)])["records"][0]["state"]
        == expected
    )


def test_finding_new_missing_and_closed_endpoint():
    assert report("findings", [], [finding()])["records"][0]["state"] == "NEW"
    assert (
        report("findings", [finding()], [])["records"][0]["state"] == "NOT_REASSESSED"
    )
    a, b = scan(), scan(2)
    a["findings"] = [finding()]
    b["services"] = [service(state="closed")]
    assert h.compare(a, b)["findings"]["records"][0]["state"] == "RESOLVED"


@pytest.mark.parametrize(
    "version,security,delta",
    [("score-v1", 74, 34), ("score-v2", 74, None), ("score-v1", None, None)],
)
def test_saved_score_comparability(version, security, delta):
    a, b = scan(), scan(2)
    b["risk_version"] = version
    b["scoring_provenance"]["breakdown"]["security_score"] = security
    r = h.compare(a, b)
    assert r["scores"]["deltas"]["security_score"] == delta
    assert r["scores"]["current"]["security_score"] == security


def test_partial_and_policy_difference_affect_confidence_not_saved_scores():
    a, b = scan(), scan(2)
    b["status"] = "PARTIAL"
    b["scan_policy"]["profile"] = "safe"
    r = h.compare(a, b)
    assert r["comparability"]["state"] == "LIMITED"
    assert r["policy_differences"][0]["field"] == "profile"
    assert r["scores"]["current"]["security_score"] == 40


def path(**changes):
    return {
        "path_id": "AP-one",
        "finding_ids": ["F-one"],
        "risk": 80,
        "confidence": 90,
        "node_ids": ["N-a", "N-b"],
        "edge_ids": ["E-a"],
        **changes,
    }


def test_path_new_persistent_changed_and_missing_snapshot():
    a, b = scan(), scan(2)
    b["graph_provenance"]["paths"] = [path()]
    assert h.compare(a, b)["attack_paths"]["records"][0]["state"] == "NEW"
    a["graph_provenance"]["paths"] = [path()]
    assert h.compare(a, b)["attack_paths"]["records"][0]["state"] == "PERSISTENT"
    b["graph_provenance"]["paths"][0]["risk"] = 20
    assert h.compare(a, b)["attack_paths"]["records"][0]["state"] == "CHANGED"
    a["graph_provenance"] = None
    assert h.compare(a, b)["attack_paths"]["state"] == "NOT_AVAILABLE"


@pytest.mark.parametrize(
    "partial,policies,expected",
    [
        (False, False, "REMOVED"),
        (True, False, "NOT_REASSESSED"),
        (False, True, "NOT_REASSESSED"),
    ],
)
def test_path_removal_requires_supported_resolution_and_complete_comparable_graph(
    partial, policies, expected
):
    a, b = scan(), scan(2)
    a["graph_provenance"]["paths"] = [path()]
    a["findings"] = [finding()]
    b["services"] = [service(state="closed")]
    b["graph_provenance"]["completeness"]["partial"] = partial
    if policies:
        b["scan_policy"]["profile"] = "safe"
    assert h.compare(a, b)["attack_paths"]["records"][0]["state"] == expected


def test_remediation_priority_versions_and_missing_history():
    a, b = scan(), scan(2)
    rm = {
        "remediation_id": "RM-one",
        "finding_ids": ["F-one"],
        "priority_rank": 5,
        "path_impact_score": 20,
        "priority_score": 40,
    }
    a["remediation_provenance"]["remediations"] = [rm]
    b["remediation_provenance"]["remediations"] = [
        dict(rm, priority_rank=1, path_impact_score=60)
    ]
    r = h.compare(a, b)["remediations"]["records"][0]
    assert (
        r["state"] == "CHANGED_PRIORITY" and "path_impact_score" in r["changed_fields"]
    )
    b["remediation_provenance"]["priority_version"] = "different"
    assert h.compare(a, b)["remediations"]["records"][0]["state"] == "UNKNOWN"
    a["remediation_provenance"] = None
    assert h.compare(a, b)["remediations"]["state"] == "NOT_AVAILABLE"


def test_summary_important_changes_and_immutable_inputs():
    a, b = scan(), scan(2)
    b["services"] = [service(port=3389)]
    before = json.dumps([a, b], sort_keys=True)
    r = h.compare(a, b)
    assert r["summary"]["exposure"]["NEW"] == 1
    assert r["important_changes"][0]["important"] and r["major_change_count"] == 1
    assert json.dumps([a, b], sort_keys=True) == before


def test_saved_contributors_explain_movement_without_reconstruction():
    a, b = scan(), scan(2)
    a["scoring_provenance"]["breakdown"]["findings"] = [
        {"finding_id": "F-one", "contribution": 20, "risk_score": 60}
    ]
    b["scoring_provenance"]["breakdown"]["findings"] = [
        {"finding_id": "F-one", "contribution": 5, "risk_score": 20}
    ]
    row = h.compare(a, b)["scores"]["contributors"]["records"][0]
    assert row["differences"]["contribution"] == {"baseline": [20], "current": [5]}
    assert row["state"] == "CHANGED"


def test_sighting_timestamps_and_ids_are_not_material_finding_change():
    a = finding(
        evidence={
            "banner": "Apache",
            "observed_at": "2026-10-01",
            "service_observation_id": "old",
        }
    )
    b = finding(
        evidence={
            "banner": "Apache",
            "observed_at": "2026-10-02",
            "service_observation_id": "new",
        }
    )
    assert report("findings", [a], [b])["records"][0]["state"] == "PERSISTENT"


def test_missing_score_components_are_unavailable_not_zero():
    a, b = scan(), scan(2)
    a["scoring_provenance"] = {}
    r = h.compare(a, b)
    assert r["scores"]["baseline"]["security_score"] is None
    assert r["scores"]["deltas"]["security_score"] is None


def test_retained_security_score_column_is_not_discarded_when_breakdown_missing():
    a = scan()
    a["scoring_provenance"] = {}
    a["security_score"] = 72
    assert h.score(a)["security_score"] == 72


def test_inventory_target_identity_unifies_idna_names_in_timeline(tmp_path):
    from reconai.core.models import ScanResult

    db = tmp_path / "idna.sqlite3"
    database.init_db(db)
    a = database.save_scan(
        ScanResult(domain="täst.example", started_at="2026-10-01T10:00:00+00:00"),
        db_path=db,
    )
    b = database.save_scan(
        ScanResult(
            domain="xn--tst-qla.example", started_at="2026-10-02T10:00:00+00:00"
        ),
        db_path=db,
    )
    t = history_store.timeline(b, db)
    assert [e["id"] for e in t["entries"]] == [b, a]
    assert history_store.compare(a, b, db)["baseline"]["id"] == a


def test_default_baseline_prefers_latest_compatible_score_and_policy(
    monkeypatch, tmp_path
):
    from reconai.core.models import ScanResult

    db = tmp_path / "baselines.sqlite3"
    database.init_db(db)
    for i in range(1, 4):
        database.save_scan(
            ScanResult(
                domain="example.test", started_at=f"2026-10-{i:02d}T10:00:00+00:00"
            ),
            db_path=db,
        )
    snapshots = {i: scan(i) for i in range(1, 4)}
    snapshots[2]["risk_version"] = "incompatible"
    monkeypatch.setattr(
        history_store, "load", lambda i, _db=None: deepcopy(snapshots[i])
    )
    t = history_store.timeline(3, db)
    assert t["default_baseline_id"] == 1
    assert t["baseline_selection"] == "MOST_RECENT_COMPATIBLE"
    assert len(t["entries"]) == 3


def test_historical_review_and_lifecycle_do_not_borrow_current_membership(tmp_path):
    from reconai.core.models import ScanResult, Asset
    from reconai.core.footprint import identity, canonical

    db = tmp_path / "membership.sqlite3"
    database.init_db(db)
    ids = []
    for i in (1, 3):
        ids.append(
            database.save_scan(
                ScanResult(
                    domain="example.test",
                    assets=[Asset(hostname="api.example.test")],
                    started_at=f"2026-10-{i:02d}T10:00:00+00:00",
                    finished_at=f"2026-10-{i:02d}T11:00:00+00:00",
                ),
                db_path=db,
            )
        )
    aid = identity(*canonical("api.example.test"))
    with database.get_conn(db) as conn:
        tid = conn.execute("SELECT target_id FROM footprint_targets").fetchone()[0]
        conn.execute(
            "UPDATE footprint_memberships SET review_state='EXCLUDED' WHERE asset_id=?",
            (aid,),
        )
        conn.execute(
            "INSERT INTO footprint_events VALUES (?,?,?,?,?,?,?,?,?)",
            (
                "review-history",
                tid,
                aid,
                None,
                "2026-10-02T10:00:00+00:00",
                "REVIEW_EXCLUDE",
                None,
                "Synthetic historical decision",
                json.dumps({"before": "UNREVIEWED", "after": "EXCLUDED"}),
            ),
        )
    before, after = history_store.load(ids[0], db), history_store.load(ids[1], db)
    a = next(r for r in before["historical_assets"] if r["asset_id"] == aid)
    b = next(r for r in after["historical_assets"] if r["asset_id"] == aid)
    assert a["review_state"] == "UNREVIEWED" and b["review_state"] == "EXCLUDED"
    assert a["last_seen"] < b["last_seen"] and a["first_seen"] == b["first_seen"]
    row = next(
        r for r in h.compare(before, after)["assets"]["records"] if r["identity"] == aid
    )
    assert "review_state" in row["changed_fields"]


def test_sufficient_endpoint_reassessment_can_remove_a_saved_modeled_route():
    a, b = scan(), scan(2)
    a["graph_provenance"]["paths"] = [path(entry=service())]
    b["services"] = [service(version="2.4.58")]
    assert h.compare(a, b)["attack_paths"]["records"][0]["state"] == "REMOVED"


def test_score_and_coverage_deterioration_are_important_without_an_ai_call():
    a, b = scan(), scan(2)
    b["scoring_provenance"]["breakdown"]["security_score"] = 10
    b["scoring_provenance"]["breakdown"]["confidence"]["state"] = "PARTIAL"
    r = h.compare(a, b)
    assert {"scores", "coverage"} <= {i["section"] for i in r["important_changes"]}


@pytest.mark.parametrize("field", ["truncated", "depth_limited", "partial"])
def test_incomplete_path_set_cannot_establish_removal(field):
    a, b = scan(), scan(2)
    a["graph_provenance"]["paths"] = [path()]
    a["findings"] = [finding()]
    b["services"] = [service(state="closed")]
    b["graph_provenance"]["completeness"][field] = True
    assert h.compare(a, b)["attack_paths"]["records"][0]["state"] == "NOT_REASSESSED"


def test_remediation_new_persistent_and_no_longer_needed():
    a, b = scan(), scan(2)
    rm = {"remediation_id": "RM-one", "finding_ids": ["F-one"], "priority_rank": 1}
    b["remediation_provenance"]["remediations"] = [rm]
    assert h.compare(a, b)["remediations"]["records"][0]["state"] == "NEW"
    a["remediation_provenance"]["remediations"] = [rm]
    assert h.compare(a, b)["remediations"]["records"][0]["state"] == "PERSISTENT"
    a["findings"] = [finding()]
    b["services"] = [service(state="closed")]
    b["remediation_provenance"]["remediations"] = []
    assert h.compare(a, b)["remediations"]["records"][0]["state"] == "NO_LONGER_NEEDED"


def test_relationship_no_longer_observed_is_not_ownership_loss():
    a, b = scan(), scan(2)
    a["historical_relationships"] = [
        {
            "relationship_id": "R-dns",
            "from_asset_id": "uuid-domain",
            "to_asset_id": "uuid-ip",
            "relationship_type": "RESOLVES_TO",
        }
    ]
    r = h.compare(a, b)["relationships"]["records"][0]
    assert r["state"] == "NOT_REASSESSED" and "ownership" in r["reason"]


def test_ap_version_change_is_unknown_even_for_new_saved_id():
    a, b = scan(), scan(2)
    b["graph_provenance"]["engine_version"] = "paths-2"
    b["graph_provenance"]["paths"] = [path()]
    assert h.compare(a, b)["attack_paths"]["records"][0]["state"] == "UNKNOWN"


def test_timeline_order_baseline_and_trend_boundaries(monkeypatch, tmp_path):
    from reconai.core.models import ScanResult

    db = tmp_path / "history.sqlite3"
    database.init_db(db)
    ids = [
        database.save_scan(
            ScanResult(domain="example.test", started_at="2026-10-01T10:00:00+00:00"),
            db_path=db,
        )
        for _ in range(3)
    ]
    snapshots = {i: scan(i) for i in ids}
    snapshots[2]["scoring_provenance"]["breakdown"]["security_score"] = None
    snapshots[3]["risk_version"] = "score-v2"
    monkeypatch.setattr(
        history_store, "load", lambda i, _db=None: deepcopy(snapshots[i])
    )
    timeline = history_store.timeline(3, db, limit=2)
    assert [r["id"] for r in timeline["entries"]] == [3, 2]
    assert timeline["default_baseline_id"] == 2 and timeline["next_offset"] == 2
    assert timeline["baseline_selection"] == "MOST_RECENT_RELEVANT_LIMITED"
    assert all(not p["connect_to_previous"] for p in timeline["trends"])
    assert timeline["trends"][0]["security_score"] is None
    with pytest.raises(ValueError, match="precede"):
        history_store.compare(3, 2, db)


def test_real_repository_does_not_mutate_prior_snapshots(tmp_path):
    from reconai.core.models import ScanResult, Asset

    db = tmp_path / "repository.sqlite3"
    database.init_db(db)
    a = database.save_scan(
        ScanResult(
            domain="example.test",
            assets=[Asset(hostname="api.example.test")],
            started_at="2026-10-01T10:00:00+00:00",
        ),
        db_path=db,
    )
    b = database.save_scan(
        ScanResult(domain="example.test", started_at="2026-10-02T10:00:00+00:00"),
        db_path=db,
    )
    with database.get_conn(db) as conn:
        before = "\n".join(conn.iterdump())
    report = history_store.compare(a, b, db)
    assert report["assets"]["counts"]["NOT_REASSESSED"] >= 1
    assert history_store.timeline(b, db)["default_baseline_id"] == a
    with database.get_conn(db) as conn:
        assert "\n".join(conn.iterdump()) == before


@pytest.mark.parametrize("hosts,expected", [(["."], "NOT_REASSESSED"),
    ([".", "mx.example.test"], "NOT_REASSESSED"), ([""], "NOT_REASSESSED"),
    (["mx.example.test"], "RESOLVED")])
def test_saved_mx_route_resolution(tmp_path, hosts, expected):
    from reconai.core.models import EmailSecurity, Finding, ScanResult
    db = tmp_path / "mx.sqlite3"
    database.init_db(db)
    baseline = ScanResult(domain="example.test", findings=[Finding(
        category="email", hostname="example.test", title="Missing MX record", severity="low",
        description="No mail exchanger published", evidence={"mx": []}, finding_id="mx-1")])
    before = database.save_scan(baseline, db_path=db)
    after = database.save_scan(ScanResult(domain="example.test", email_security=EmailSecurity(
        domain="example.test", query_outcomes={"mx": "EXISTS"}, mx_records=hosts)), db_path=db)
    assert history_store.compare(before, after, db)["findings"]["records"][0]["state"] == expected
