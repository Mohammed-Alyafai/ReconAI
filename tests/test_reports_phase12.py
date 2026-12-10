"""PDF authority, snapshot consistency and layout regression contracts."""

from io import BytesIO
import json
import sqlite3

import pytest
from pypdf import PdfReader

from reconai.core import database, history
from reconai.reports.snapshot import Options, capture, filename
from reconai.reports.pdf import render
from tests.test_history_phase11 import scan, service, finding, cve, path


def bundle(kind="technical", partial=False):
    s = scan(2)
    s["findings"] = [
        finding(
            finding_risk=81.125,
            description="Retained exposure evidence",
            evidence={"banner": "<img src=x onerror=alert(1)> & <b>literal</b>"},
        )
    ]
    s["historical_assets"] = [
        {
            "asset_id": "AS-one",
            "hostname": "api.example.test",
            "asset_type": "SUBDOMAIN",
            "confidence": "LIKELY",
            "review_state": "UNREVIEWED",
            "first_seen": "2026-10-01",
            "last_seen": "2026-10-02",
        }
    ]
    s["services"] = [service(exposure_class="REVIEW_REQUIRED")]
    s["technologies"] = [
        dict(service(), name="Apache", evidence="Server header", confidence=90)
    ]
    s["cves"] = [cve(cvss_score=9.8, cvss_version="3.1", kev_status="LISTED")]
    g = s["graph_provenance"]
    g["graph"] = {
        "nodes": [
            {"node_id": f"N-{i}", "type": kind, "label": label}
            for i, (kind, label) in enumerate(
                [
                    ("SERVICE", "https / api.example.test:443"),
                    ("TECHNOLOGY", "Apache 2.4.57"),
                    ("VULNERABILITY", "CVE-2026-1234"),
                    ("SECURITY_FINDING", "Saved finding"),
                ]
            )
        ],
        "edges": [
            {
                "edge_id": f"E-{i}",
                "source": f"N-{i}",
                "target": f"N-{i + 1}",
                "type": label,
            }
            for i, label in enumerate(["USES", "AFFECTED_BY", "HAS_FINDING"])
        ],
    }
    g["paths"] = [
        path(
            node_ids=[f"N-{i}" for i in range(4)],
            edge_ids=[f"E-{i}" for i in range(3)],
            terminal_finding_id="F-one",
            entry=service(),
            objective="Potential opportunity requiring validation.",
            mitre_mappings=[
                {
                    "technique_id": "T1190",
                    "technique_name": "Exploit Public-Facing Application",
                    "finding_id": "F-one",
                    "reason": "Saved qualified mapping",
                }
            ],
        )
    ]
    s["remediation_provenance"]["remediations"] = [
        {
            "remediation_id": "RM-one",
            "title": "Restrict exposure",
            "action": "Restrict the saved endpoint",
            "finding_id": "F-one",
            "finding_ids": ["F-one"],
            "priority_rank": 1,
            "finding_risk": 81.125,
            "path_impact_score": 31.25,
            "priority_score": 55.75,
            "risk_before": 60,
            "risk_after": 20,
            "security_score_before": 40,
            "security_score_after": 80,
            "confidence": "HIGH",
            "completeness": {"status": "COMPLETE"},
            "path_effects": [{"path_id": "AP-one", "status": "BROKEN"}],
        }
    ]
    score = s["scoring_provenance"]["breakdown"]
    score.update(
        factors=[
            {
                "name": "Network Exposure",
                "risk_score": 60,
                "security_score": 40,
                "finding_count": 1,
            }
        ],
        assets=[
            {
                "hostname": "api.example.test",
                "risk_score": 81.125,
                "security_score": 18.875,
                "finding_count": 1,
            }
        ],
    )
    if partial:
        score.update(
            security_score=94,
            rating="Unrated - incomplete assessment",
            confidence={"state": "PARTIAL"},
        )
        s["status"] = "PARTIAL"
        s["completeness"] = {
            "checks": {"dns": "UNKNOWN", "tls": "ERROR", "dkim": "NOT_ASSESSED"}
        }
        g["completeness"].update(partial=True, graph_complete=False, truncated=True)
    return {
        "version": "reports-v1",
        "assessment": s,
        "options": {
            "report_type": kind,
            "classification": "CONFIDENTIAL",
            "ai_revision": None,
            "baseline_id": None,
        },
        "score": history.score(s),
        "generated_at": "2026-10-13T12:00:00+00:00",
        "digest": "a" * 64,
        "ai": None,
        "history": None,
        "ai_note": "No saved AI attachment included. No AI generation was requested.",
        "history_note": "Historical comparison not requested.",
        "footprint_evidence": [
            {
                "evidence_id": "EV-inventory",
                "observation_id": "OBS-one",
                "source": "dns",
                "confidence": "CONFIRMED",
                "asset_id": "AS-one",
                "payload": {"A": ["8.8.8.8"]},
            }
        ],
    }


def pdf_text(data):
    reader = PdfReader(BytesIO(data))
    assert data.startswith(b"%PDF-") and len(reader.pages) > 0
    return "\n".join(p.extract_text() for p in reader.pages), reader


@pytest.mark.parametrize("kind", ["executive", "technical"])
@pytest.mark.parametrize("partial", [False, True])
def test_report_smoke_authority_and_no_mutation(kind, partial):
    b = bundle(kind, partial)
    before = json.dumps(b, sort_keys=True)
    text, reader = pdf_text(render(b))
    assert f"{kind.title()} Report" in text and "example.test" in text
    for expected in (
        "AP-one",
        "RM-one",
        "81.125",
        "31.25",
        "55.75",
        "MODELED REMEDIATION EFFECT",
        "T1190",
        "Network Exposure",
        "CONFIDENTIAL",
    ):
        if kind == "technical" or expected == "CONFIDENTIAL":
            assert expected in text
    if partial:
        assert "Unrated - incomplete assessment" in text
        if kind == "technical":
            assert "94" in text
        assert "Excellent" not in text
    if kind == "technical":
        assert "<img src=x onerror=alert(1)>" in text and "AS-one" in text
        assert "Technical evidence appendix" in text
    assert f"Page 1 of {len(reader.pages)}" in reader.pages[0].extract_text()
    assert json.dumps(b, sort_keys=True) == before


@pytest.mark.parametrize(
    "options",
    [
        Options(report_type="bad"),
        Options(classification="PUBLIC"),
        Options(ai_revision=0, include_ai=True),
        Options(ai_revision=1),
        Options(include_history=True),
        Options(include_history=True, baseline_id=-1),
    ],
)
def test_invalid_options(options):
    with pytest.raises(ValueError):
        options.validate()


def test_pdf_types_are_distinct():
    executive, _ = pdf_text(render(bundle("executive")))
    technical, _ = pdf_text(render(bundle("technical")))
    assert "Technical evidence appendix" not in executive
    assert "Vulnerability intelligence" in technical
    assert len(technical) > len(executive)


def test_concise_saved_assessment_reports_put_decisions_on_page_one(tmp_path):
    from scripts.create_demo import create

    db = tmp_path / "synthetic.sqlite"
    sid = create(db)[-1]
    for kind, page_budget in (("executive", 3), ("technical", 11)):
        saved = capture(sid, Options(report_type=kind), db)
        body, reader = pdf_text(render(saved))
        first = reader.pages[0].extract_text()
        assert len(reader.pages) <= page_budget
        assert saved["assessment"]["domain"] in first
        # Page one is the plain-language summary: numbers, the issues to fix first and the top product.
        for phrase in ("Classroom example", "At a glance", "Security score", "What to fix first", "nginx 1.24"):
            assert phrase in first
        assert "How to read this report" in body and "supplier's notice" in body
        assert "candidate_paths_considered" not in body
        if kind == "technical":
            assert "Technical evidence appendix" in body and "Port checks" in body
        else:
            assert len(reader.pages) <= 2
            assert "Priority Score" not in body and "MITRE" not in body


def test_native_saved_objective_and_remediation_path_fields():
    b = bundle()
    p = b["assessment"]["graph_provenance"]["paths"][0]
    p.pop("objective", None)
    p["objectives"] = ["Saved conditional objective from native Phase 7"]
    p.pop("terminal_finding_id", None)
    b["assessment"]["graph_provenance"]["graph"]["nodes"][-1]["finding_id"] = (
        "F-native-terminal"
    )
    r = b["assessment"]["remediation_provenance"]["remediations"][0]
    r.update(broken_paths=["AP-native-broken"], weakened_paths=["AP-native-weakened"])
    text, _ = pdf_text(render(b))
    for expected in (
        "Saved conditional objective from native Phase 7",
        "F-native-terminal",
        "AP-native-broken",
        "AP-native-weakened",
    ):
        assert expected in text


@pytest.mark.parametrize(
    "state", ["open", "closed", "unknown", "error", "NOT_ASSESSED"]
)
def test_service_states_remain_distinct(state):
    b = bundle()
    b["assessment"]["services"] = [service(state=state)]
    assert state in pdf_text(render(b))[0]


@pytest.mark.parametrize(
    "state", ["APPLICABLE", "POTENTIALLY_APPLICABLE", "UNKNOWN", "NOT_APPLICABLE"]
)
def test_cve_states_keV_freshness_preserved(state):
    b = bundle()
    b["assessment"]["cves"] = [
        cve(applicability=state, kev_status="LISTED", freshness="STALE_CACHE")
    ]
    text, _ = pdf_text(render(b))
    assert state in text and "LISTED" in text and "STALE_CACHE" in text


@pytest.mark.parametrize("source", ["llm", "fallback", None])
def test_explicit_saved_ai_content_and_absence(source):
    b = bundle()
    if source:
        b["ai"] = {
            "source": source,
            "provider": "ollama",
            "model": "saved-model",
            "revision": 1,
            "data_boundary": "CONFIGURED_OLLAMA_ENDPOINT",
            "analysis": {
                "executive_summary": "Saved explanation, not evidence.",
                "technical_summary": "Saved technical explanation.",
            },
        }
    text, _ = pdf_text(render(b))
    if source:
        assert "saved-model" in text and "Saved explanation" in text
    else:
        assert "No saved AI attachment" in text
    if source == "fallback":
        assert "not an LLM response" in text


@pytest.mark.parametrize("different", [False, True])
def test_history_values_and_uncertainty(different):
    b = bundle()
    baseline = scan()
    baseline["findings"] = [finding(finding_id="F-missing")]
    current = b["assessment"]
    if different:
        baseline["risk_version"] = "different-version"
    b["history"] = history.compare(baseline, current)
    text, _ = pdf_text(render(b))
    assert "NOT_REASSESSED" in text
    if different:
        assert "NOT DIRECTLY COMPARABLE" in text
    else:
        assert "COMPARABLE" in text


def test_large_rows_long_evidence_safe_pagination_and_unicode():
    b = bundle()
    b["assessment"]["domain"] = "münchen.example"
    b["assessment"]["technologies"] = [
        dict(service(), name="Apache", version=str(i), evidence="LONG" + ("x" * 2000))
        for i in range(80)
    ]
    b["assessment"]["findings"][0]["evidence"] = {
        "long": "<script>" + ("x" * 15000),
        "a_unicode": "中文",
    }
    text, reader = pdf_text(render(b))
    assert "TRUNCATED:" in text and "Omitted from this section: 20" in text
    assert "münchen.example" in text and "[U+4E2D]" in text
    assert len(reader.pages) < 120
    assert filename(b).startswith("ReconAI_xn--mnchen-3ya.example_Technical_")


def test_safe_filename_traversal():
    b = bundle()
    b["assessment"]["domain"] = "../../evil\\name\r\n.pdf"
    name = filename(b)
    assert (
        "/" not in name
        and "\\" not in name
        and "\r" not in name
        and name.endswith(".pdf")
    )


def test_frozen_database_view_rejects_writes_and_recovers(tmp_path):
    from reconai.core.models import ScanResult

    db = tmp_path / "read-view.sqlite3"
    database.init_db(db)
    sid = database.save_scan(ScanResult(domain="example.test"), db_path=db)
    with database.read_snapshot(db):
        original = database.get_scan(sid, db)["risk_score"]
        with sqlite3.connect(db) as writer:
            writer.execute("UPDATE scans SET risk_score=37 WHERE id=?", (sid,))
        assert database.get_scan(sid, db)["risk_score"] == original
        with pytest.raises(sqlite3.OperationalError):
            with database.get_conn(db) as conn:
                conn.execute("UPDATE scans SET risk_score=1")
    assert database.get_scan(sid, db)["risk_score"] == 37
    with database.get_conn(db) as conn:
        conn.execute("UPDATE scans SET risk_score=38")


def test_capture_explicit_ai_revision_and_no_engine_calls(tmp_path, monkeypatch):
    from reconai.core.models import ScanResult
    from reconai.core import risk_engine, attack_graph, remediation

    db = tmp_path / "capture.sqlite3"
    database.init_db(db)
    sid = database.save_scan(ScanResult(domain="example.test"), db_path=db)
    for label in ("Original explanation", "Newer explanation"):
        database.save_ai_outcome(
            sid,
            {
                "source": "fallback",
                "provider": "ollama",
                "model": "saved",
                "analysis": {"executive_summary": label},
            },
            db,
        )

    def forbidden(*_args, **_kwargs):
        raise AssertionError("Report called a security engine")

    for module, name in (
        (risk_engine, "score_result"),
        (attack_graph, "build_snapshot"),
        (remediation, "build_snapshot"),
    ):
        monkeypatch.setattr(module, name, forbidden)
    b = capture(sid, Options(include_ai=True, ai_revision=1), db)
    assert b["ai"]["analysis"]["executive_summary"] == "Original explanation"
    assert capture(sid, db_path=db)["ai"] is None
    assert "Original explanation" in pdf_text(render(b))[0]
    with pytest.raises(LookupError):
        capture(999, db_path=db)


def test_unselected_new_ai_revision_cannot_change_historical_bundle(tmp_path):
    from reconai.core.models import ScanResult

    db = tmp_path / "ai-stability.sqlite3"
    database.init_db(db)
    sid = database.save_scan(ScanResult(domain="example.test"), db_path=db)
    database.save_ai_outcome(sid, {"source": "fallback", "model": "original"}, db)
    before = capture(sid, Options(include_ai=True, ai_revision=1), db)
    without = capture(sid, db_path=db)
    database.save_ai_outcome(sid, {"source": "llm", "model": "newer"}, db)
    assert (
        capture(sid, Options(include_ai=True, ai_revision=1), db)["digest"]
        == before["digest"]
    )
    assert capture(sid, db_path=db)["digest"] == without["digest"]


@pytest.mark.parametrize("state", ["PASS", "FAIL", "UNKNOWN", "ERROR"])
def test_tls_and_email_explicit_outcomes(state):
    b = bundle()
    b["assessment"]["tls"] = [
        {
            "hostname": "api.example.test",
            "port": 443,
            "check_state": state,
            "certificate_state": "UNKNOWN",
            "chain_valid": None,
        }
    ]
    b["assessment"]["email_security"] = {
        "domain": "example.test",
        "dkim_state": "DKIM_SELECTOR_REQUIRED",
        "query_outcomes": {"spf": "TIMEOUT", "dmarc": "ERROR", "mx": "EXISTS"},
    }
    output, _ = pdf_text(render(b))
    assert (
        state in output and "DKIM_SELECTOR_REQUIRED" in output and "TIMEOUT" in output
    )


def test_empty_snapshots_and_incomplete_history_never_rebuilt():
    b = bundle()
    b["assessment"]["graph_provenance"] = None
    b["assessment"]["remediation_provenance"] = None
    b["assessment"]["cves"] = []
    baseline = scan()
    baseline["services"] = [service()]
    b["assessment"]["services"] = [service(state="unknown")]
    b["history"] = history.compare(baseline, b["assessment"])
    output, _ = pdf_text(render(b))
    assert "NOT_AVAILABLE" in output and "UNKNOWN" in output
    assert (
        "No historical paths were rebuilt" in output
        and "No ranking or Path Impact was regenerated" in output
    )


def test_page_bound_and_untrusted_pdf_actions(monkeypatch):
    from reconai.reports import pdf

    data = render(bundle())
    reader = PdfReader(BytesIO(data))
    assert "/OpenAction" not in reader.trailer["/Root"] and "/JavaScript" not in str(
        reader.trailer["/Root"]
    )
    monkeypatch.setattr(pdf, "MAX_PAGES", 1)
    with pytest.raises(ValueError, match="page"):
        render(bundle())


def test_route_boxes_expand_for_long_labels():
    from reconai.reports.pdf import Report, RouteDiagram

    b = bundle()
    g = b["assessment"]["graph_provenance"]
    g["graph"]["nodes"][0]["label"] = "Long label " + ("x" * 2000)
    report = Report(b)
    diagram = RouteDiagram(g["paths"][0], g, report.style["cell"], report.width)
    assert all(box_height >= height + 12 for _, height, box_height in diagram.labels)
    assert pdf_text(render(b))[1].pages


def test_unknown_attachment_source_is_not_mislabeled_as_fallback():
    b = bundle()
    b["ai"] = {
        "source": None,
        "model": None,
        "analysis": {"executive_summary": "Retained legacy explanation"},
    }
    text, _ = pdf_text(render(b))
    assert "source not recorded" in text
    assert "Deterministic fallback explanation" not in text
