"""Post-v1.0 information architecture without changing saved engine contracts."""

from pathlib import Path

from playwright.sync_api import expect

from tests.browser.navigation import open_view

ARTIFACTS = Path(__file__).resolve().parents[2] / "test-artifacts/ui-simplification/after"


def start(page, live_app):
    page.goto(live_app.url)
    expect(page.locator("#scoring-summary")).to_be_visible()


def tabs(page):
    return page.get_by_role("tab").all_text_contents()


def test_five_primary_sections_and_contextual_subviews(page, live_app):
    start(page, live_app)
    primary = page.locator("[data-primary]")
    assert primary.evaluate_all("els => els.map(el => el.dataset.primary)") == ["overview", "surface", "ai", "paths", "remediation"]
    expect(primary).to_have_count(5)
    expect(page.locator('[data-primary="ai"]')).to_contain_text("AI Analysis")
    assert tabs(page) == []
    expect(page.locator("#dashboard-kpis")).to_be_hidden()
    expect(page.locator(".overview-metric")).to_have_count(5)
    expect(page.locator(".advanced-scoring")).not_to_have_attribute("open", "")
    page.locator('[data-primary="surface"]').click()
    assert tabs(page) == ["Digital Footprint", "Assets", "Services", "Vulnerabilities", "Findings"]
    for view in tabs(page):
        page.get_by_role("tab", name=view, exact=True).click()
        expect(page.locator("#dashboard-content h1")).to_be_visible()
        expect(page.locator('[data-primary="surface"]')).to_have_attribute("aria-pressed", "true")
    page.get_by_role("tab", name="Assets", exact=True).click()
    page.get_by_role("button", name="Open Digital Footprint →", exact=True).click()
    expect(page.get_by_role("tab", name="Digital Footprint", exact=True)).to_have_attribute("aria-selected", "true")
    page.locator('[data-primary="paths"]').click()
    assert tabs(page) == ["Paths", "3D Explorer", "2D Explorer"]
    for label, dimension in [("2D Explorer", "2d"), ("3D Explorer", "3d")]:
        page.get_by_role("tab", name=label, exact=True).click()
        expect(page.locator(f"#graph-{dimension} canvas")).to_be_visible()
        expect(page.get_by_role("tab", name=label, exact=True)).to_have_attribute("aria-selected", "true")
        assert f"dimension={dimension}" in page.url
    page.locator('[data-primary="remediation"]').click()
    assert tabs(page) == ["Prioritized Fixes", "Path Impact"]
    page.get_by_role("tab", name="Path Impact", exact=True).click()
    expect(page.locator("#graph-mode")).to_have_value("impact")
    expect(page.locator('[data-primary="remediation"]')).to_have_attribute("aria-pressed", "true")
    page.locator('[data-primary="ai"]').click()
    assert tabs(page) == []
    expect(page.get_by_role("heading", name="AI Analysis", exact=True)).to_be_visible()
    expect(page.locator(".ai-provenance")).not_to_have_attribute("open", "")
    page.locator(".ai-provenance summary").click()
    expect(page.locator(".ai-source-record")).to_be_visible()
    for name in ("History", "Reports"):
        open_view(page, name)
        assert tabs(page) == []
        expect(page.locator("#dashboard-content h1")).to_be_visible()


def test_missing_score_is_calm_and_saved_outputs_remain_unchanged(page, live_app):
    from reconai.core import database

    with database.get_conn() as conn:
        conn.execute("UPDATE scans SET security_score=NULL,scoring_provenance='{}' WHERE id=?", (live_app.scan_id,))
    saved = page.request.get(f"{live_app.url}/api/scan/{live_app.scan_id}").json()
    start(page, live_app)
    metric = page.locator(".overview-metric").first
    expect(metric).to_have_text("Security Score:Unavailable")
    expect(metric.locator("strong")).to_have_css("font-size", "24px")
    expect(metric.locator("small")).to_have_count(0)
    expect(page.locator(".missing-score")).to_have_text("Historical assessment does not contain a saved scoring snapshot.")
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(ARTIFACTS / "missing-score.png"))
    for name in ("Digital Footprint", "Assets", "Paths", "Fixes", "AI Analysis", "History", "Reports"):
        open_view(page, name)
    after = page.request.get(f"{live_app.url}/api/scan/{live_app.scan_id}").json()
    for key in ("risk_score", "security_score", "scoring_provenance", "graph_provenance", "remediation_provenance"):
        assert after[key] == saved[key]


def test_demo_review_screenshots_and_legacy_deep_links(page, live_app):
    start(page, live_app)
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    for label, image in [("Overview", "overview"), ("Digital Footprint", "attack-surface"), ("Paths", "attack-paths"), ("Fixes", "remediation"), ("AI Analysis", "ai-analysis")]:
        open_view(page, label)
        page.screenshot(path=str(ARTIFACTS / f"{image}.png"))
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=explorer&dimension=2d&mode=surface")
    expect(page.get_by_role("tab", name="2D Explorer", exact=True)).to_have_attribute("aria-selected", "true")
    expect(page.locator("#graph-2d canvas")).to_be_visible()
    page.get_by_role("tab", name="3D Explorer", exact=True).focus()
    page.keyboard.press("ArrowRight")
    expect(page.get_by_role("tab", name="2D Explorer", exact=True)).to_have_attribute("aria-selected", "true")
    page.set_viewport_size({"width": 390, "height": 844})
    open_view(page, "Overview")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.screenshot(path=str(ARTIFACTS / "mobile-overview.png"))
    open_view(page, "Reports")
    expect(page.locator("#report-form")).to_be_visible()
