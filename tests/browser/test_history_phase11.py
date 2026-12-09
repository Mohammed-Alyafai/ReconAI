"""History presentation is driven by the read-only backend comparison contract."""

from tests.browser.navigation import open_view

from pathlib import Path

import pytest
from playwright.sync_api import expect

from reconai.core import history
from tests.test_history_phase11 import scan, finding, service, cve, path

ARTIFACTS = Path(__file__).resolve().parents[2] / "test-artifacts" / "phase11"


def open_history(page, live_app):
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=overview")
    expect(page.locator("#scoring-summary")).to_be_visible()
    open_view(page, "History")


def capture(page, name):
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    if name.endswith("-trends"):
        page.locator(".history-trends svg").scroll_into_view_if_needed()
    elif name.endswith(("-compare", "-changes")):
        page.locator(".history-record").first.scroll_into_view_if_needed()
    elif name.endswith("-overview"):
        page.locator(".history-score-pair").scroll_into_view_if_needed()
    page.screenshot(path=str(ARTIFACTS / f"{name}.png"))


def synthetic_routes(page, live_app, case="improved"):
    a, b = scan(), scan(live_app.scan_id)
    a["findings"] = [finding()]
    a["services"] = [service()]
    a["cves"] = [cve()]
    a["graph_provenance"]["paths"] = [path()]
    b["services"] = [service(state="closed")]
    b["cves"] = [cve(applicability="NOT_APPLICABLE", observed_version="2.4.58")]
    b["risk_score"] = 26
    b["scoring_provenance"]["breakdown"]["security_score"] = 74
    if case == "worsened":
        a, b = scan(), scan(live_app.scan_id)
        b["findings"] = [
            finding(
                severity="critical",
                title='<img src=x onerror="window.__historyXss=true">',
            )
        ]
        b["services"] = [service(port=3389)]
        b["cves"] = [cve(is_kev=True)]
        b["graph_provenance"]["paths"] = [path()]
        b["risk_score"] = 90
        b["scoring_provenance"]["breakdown"]["security_score"] = 10
    if case == "partial":
        b["status"] = "PARTIAL"
        b["services"] = [service(state="unknown")]
        b["cves"] = []
        b["graph_provenance"]["completeness"].update(partial=True, graph_complete=False)
        b["scoring_provenance"]["breakdown"]["confidence"]["state"] = "PARTIAL"
    if case == "versions":
        b["risk_version"] = "different-score-version"
        b["scoring_provenance"]["engine_version"] = "different-score-version"
    if case == "legacy":
        a["graph_provenance"] = None
        a["remediation_provenance"] = None
        a["scoring_provenance"] = {}
    report = history.compare(a, b)
    entries = [
        dict(
            history.identity(s),
            scores=history.score(s),
            asset_count=1,
            finding_count=len(s["findings"]),
            path_count=len((s.get("graph_provenance") or {}).get("paths", []))
            if s.get("graph_provenance")
            else None,
            major_change_count=report["major_change_count"],
        )
        for s in (b, a)
    ]
    points = [
        {
            "assessment_id": s["id"],
            "started_at": s["started_at"],
            "security_score": history.score(s)["security_score"],
            "overall_risk": s["risk_score"],
            "engine_version": s["risk_version"],
            "coverage": history.score(s)["confidence"],
            "connect_to_previous": case not in {"partial", "versions", "legacy"}
            and index == 1,
            "boundary_reason": "Version or coverage boundary"
            if case in {"partial", "versions", "legacy"} or index == 0
            else None,
            "asset_count": 1,
            "open_service_count": sum(x["state"] == "open" for x in s["services"]),
            "strong_vulnerability_count": len(s["cves"]),
            "path_count": len((s.get("graph_provenance") or {}).get("paths", [])),
            "high_risk_path_count": 0,
            "remediation_count": 0,
        }
        for index, s in enumerate((a, b))
    ]
    page.route(
        "**/api/scan/*/history",
        lambda r: r.fulfill(
            json={
                "version": "history-v1",
                "entries": entries,
                "trends": points,
                "default_baseline_id": 1,
                "current_id": b["id"],
                "next_offset": None,
                "trend_window": "Synthetic saved assessment review",
            }
        ),
    )
    page.route("**/api/scan/*/history/compare/*", lambda r: r.fulfill(json=report))
    return report


def test_real_history_api_timeline_baseline_and_detail(page, live_app):
    open_history(page, live_app)
    expect(page.locator("#dashboard-content")).to_contain_text("Comparison confidence:")
    expect(page.locator("#history-baseline")).to_have_value("1")
    with page.expect_response(
        f"**/api/scan/{live_app.scan_id}/history/compare/1"
    ) as selected:
        page.locator("#history-baseline").select_option("1")
    assert selected.value.json()["baseline"]["id"] == 1
    expect(page.locator(".history-periods")).to_contain_text("Assessment #1")
    expect(page.locator(".history-timeline li")).to_have_count(2)
    page.get_by_role("button", name="Changes", exact=True).click()
    page.locator("#history-group").select_option("findings")
    expect(page.locator(".history-record")).not_to_have_count(0)
    page.locator("[data-history-detail]").first.click()
    expect(page.locator("#details-panel")).to_contain_text("Baseline · Assessment #1")
    expect(page.locator("#details-panel")).to_contain_text("Current · Assessment #2")
    page.locator("#details-panel").get_by_role(
        "button", name="Investigate current saved object", exact=True
    ).click()
    expect(page.get_by_role("tab", name="Findings", exact=True)).to_have_attribute(
        "aria-selected", "true"
    )
    expect(page.locator("#details-panel")).to_be_visible()


def test_history_loading_error_retry_and_empty(page, live_app):
    held = []
    page.route("**/api/scan/*/history", lambda r: held.append(r))
    open_history(page, live_app)
    expect(page.locator("#dashboard-content")).to_contain_text(
        "Loading saved assessment history"
    )
    held.pop().fulfill(status=503, json={"error": "Synthetic history unavailable"})
    expect(page.locator('#dashboard-content [role="alert"]')).to_contain_text(
        "Synthetic history unavailable"
    )
    page.locator("#history-retry").click()
    expect(page.locator("#dashboard-content")).to_contain_text(
        "Loading saved assessment history"
    )
    page.wait_for_timeout(100)
    held.pop().fulfill(
        json={
            "entries": [],
            "trends": [],
            "default_baseline_id": None,
            "next_offset": None,
        }
    )
    expect(page.locator("#dashboard-content")).to_contain_text(
        "No earlier saved assessment"
    )


def test_history_authoritative_filter_trend_boundaries_and_xss(page, live_app):
    synthetic_routes(page, live_app, "worsened")
    open_history(page, live_app)
    expect(page.locator(".history-score-pair")).to_contain_text("40 → 10")
    expect(page.locator(".history-score-pair")).to_contain_text("-30")
    page.get_by_role("button", name="Changes", exact=True).click()
    page.locator("#history-group").select_option("findings")
    page.locator("#history-state").select_option("NEW")
    expect(page.locator(".history-record")).to_have_count(1)
    expect(page.locator(".history-record img")).to_have_count(0)
    page.locator("#history-search").fill("no-matching-fixture")
    expect(page.locator(".history-record")).to_have_count(0)
    page.locator("#history-clear").click()
    page.get_by_role("button", name="Trends", exact=True).click()
    expect(page.locator(".history-trends svg circle")).to_have_count(2)
    expect(page.locator(".history-trends svg line")).to_have_count(1)
    assert page.evaluate("window.__historyXss") is None


def test_history_late_response_does_not_replace_another_assessment(page, live_app):
    held = []
    page.route("**/api/scan/2/history", lambda r: held.append(r))
    open_history(page, live_app)
    expect(page.locator("#dashboard-content")).to_contain_text(
        "Loading saved assessment history"
    )
    page.locator("#btn-open-assessments").click()
    page.locator("#scan-list .scan-item").last.click()
    page.locator("#drawer-close-assessments").click()
    expect(page.locator("#dashboard-content")).to_contain_text(
        "No earlier saved assessment"
    )
    assert held
    held[0].fulfill(
        json={
            "entries": [],
            "trends": [],
            "default_baseline_id": None,
            "next_offset": None,
        }
    )
    expect(page.locator("#history-baseline option")).to_have_count(1)


@pytest.mark.parametrize("width", [1024, 640])
def test_history_responsive_and_keyboard_controls(page, live_app, width):
    page.set_viewport_size({"width": width, "height": 900})
    synthetic_routes(page, live_app, "partial")
    open_history(page, live_app)
    expect(page.locator("#history-baseline")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.get_by_role("button", name="Changes", exact=True).focus()
    page.keyboard.press("Enter")
    expect(page.locator("#history-state")).to_be_visible()
    page.locator("#history-group").select_option("findings")
    page.locator("[data-history-detail]").first.click()
    expect(page.locator("#details-panel")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#details-panel")).to_be_hidden()
    capture(page, f"responsive-{width}")


@pytest.mark.parametrize(
    "case", ["improved", "worsened", "partial", "versions", "legacy"]
)
def test_representative_history_review_screens(page, live_app, case):
    report = synthetic_routes(page, live_app, case)
    open_history(page, live_app)
    expect(page.locator("#dashboard-content")).to_contain_text(
        "Comparison confidence: " + report["comparability"]["state"]
    )
    capture(page, case + "-overview")
    page.get_by_role("navigation", name="History views").get_by_role("button", name="Compare", exact=True).click()
    if case == "versions":
        expect(page.locator(".history-movement")).to_contain_text(
            "NOT DIRECTLY COMPARABLE"
        )
        expect(page.locator(".history-movement")).to_contain_text("Delta unavailable")
    page.locator("#history-group").select_option("exposure")
    if case == "partial":
        expect(page.locator(".history-records")).not_to_contain_text("RESOLVED")
    capture(page, case + "-compare")
    page.get_by_role("button", name="Changes", exact=True).click()
    capture(page, case + "-changes")
    page.get_by_role("button", name="Trends", exact=True).click()
    if case in {"partial", "versions", "legacy"}:
        expect(page.locator(".history-trends svg line")).to_have_count(0)
    capture(page, case + "-trends")
