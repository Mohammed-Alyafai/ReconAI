from tests.browser.navigation import open_view

from pathlib import Path

from pypdf import PdfReader
from playwright.sync_api import expect


def open_reports(page, live_app):
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    open_view(page, "Reports")
    expect(page.locator("#report-form")).to_be_visible()


def test_report_download_executive_and_technical_history(page, live_app):
    open_reports(page, live_app)
    assert page.locator("#report-ai").is_disabled()
    with page.expect_download() as downloaded:
        page.locator("#report-download").click()
    download = downloaded.value
    text = "\n".join(p.extract_text() for p in PdfReader(download.path()).pages)
    assert "Executive Report" in text and "example.test" in text
    page.locator("#report-type").select_option("technical")
    page.locator("#report-history").check()
    expect(page.locator("#report-baseline option")).to_have_count(2)
    page.locator("#report-baseline").select_option("1")
    with page.expect_download() as downloaded:
        page.locator("#report-download").click()
    text = "\n".join(p.extract_text() for p in PdfReader(downloaded.value.path()).pages)
    assert "Technical Report" in text and "Selected assessment comparison" in text
    assert "Technical evidence appendix" in text
    out = Path(__file__).resolve().parents[2] / "test-artifacts/phase12"
    out.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out / "reports-ui.png"))


def test_report_error_and_explicit_baseline_validation(page, live_app):
    open_reports(page, live_app)
    page.locator("#report-history").check()
    page.locator("#report-download").click()
    expect(page.locator("#report-message")).to_contain_text(
        "Select an earlier saved history baseline"
    )
    page.locator("#report-history").uncheck()
    page.route(
        "**/api/scan/*/report?*",
        lambda route: route.fulfill(
            status=500, json={"error": "Synthetic PDF failure"}
        ),
    )
    page.locator("#report-download").click()
    expect(page.locator("#report-message")).to_contain_text("Synthetic PDF failure")
    expect(page.locator("#report-download")).to_be_enabled()


def test_options_error_retry_and_unsafe_label_text(page, live_app):
    page.route(
        "**/api/scan/*/report-options",
        lambda route: route.fulfill(
            status=503, json={"error": "<img src=x onerror=alert(1)>"}
        ),
    )
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    open_view(page, "Reports")
    expect(page.locator('#dashboard-content [role="alert"]')).to_contain_text(
        "<img src=x"
    )
    expect(page.locator("#dashboard-content img")).to_have_count(0)
    page.unroute("**/api/scan/*/report-options")
    page.locator("#report-retry").click()
    expect(page.locator("#report-form")).to_be_visible()


def test_report_form_survives_background_dashboard_render(page, live_app):
    open_reports(page, live_app)
    page.locator("#report-type").select_option("technical")
    page.evaluate(
        """async () => { const {state}=await import(document.querySelector('script[src*="main.js"]').src); document.dispatchEvent(new Event('noop')); }"""
    )
    open_view(page, "Reports")
    expect(page.locator("#report-type")).to_have_value("technical")


def test_returning_to_reports_can_download_comparison(page, live_app):
    open_reports(page, live_app)
    page.locator("#report-history").check()
    expect(page.locator("#report-baseline option")).to_have_count(2)
    open_view(page, "Findings")
    open_view(page, "Reports")
    page.locator("#report-history").check()
    page.locator("#report-baseline").select_option("1", timeout=3000)
    with page.expect_download() as download:
        page.locator("#report-download").click()
    text = " ".join(p.extract_text() for p in PdfReader(download.value.path()).pages)
    assert "Selected assessment comparison" in text


def test_history_response_after_unchecking_does_not_request_a_baseline(page, live_app):
    open_reports(page, live_app)
    with page.expect_request("**/api/scan/*/history"):
        pending = []
        page.route("**/api/scan/*/history", lambda route: pending.append(route))
        page.locator("#report-history").check()
    page.locator("#report-history").uncheck()
    pending[0].fulfill(json={"entries": []})
    expect(page.locator("#report-message")).to_have_text("")
    expect(page.locator("#report-baseline")).to_be_disabled()

def test_reopened_report_pins_earlier_revision_after_fallback(page, live_app):
    from reconai.core import database

    sid = live_app.scan_id
    # Seed historical labels explicitly. This test exercises persistence and export.
    for source, summary in (
        ("llm", "Earlier saved analyst explanation"),
        ("fallback", "Later offline explanation"),
    ):
        database.save_ai_outcome(sid, {
            "provider": "nvidia", "model": "synthetic-test-model", "source": source,
            "analysis": {"executive_summary": summary},
        })
    open_reports(page, live_app)
    page.reload()
    expect(page.locator("#report-form")).to_be_visible()
    endpoint = f"{live_app.url}/api/scan/{sid}/ai-analysis"
    assert page.request.get(endpoint).json()["source"] == "fallback"
    earlier = page.request.get(endpoint + "?revision=1").json()
    assert earlier["source"] == "llm"
    page.locator("#report-type").select_option("technical")
    page.locator("#report-ai").check()
    page.locator("#report-ai-revision").select_option(str(earlier["revision"]))
    with page.expect_download() as download:
        page.locator("#report-download").click()
    text = " ".join(p.extract_text() for p in PdfReader(download.value.path()).pages)
    assert earlier["analysis"]["executive_summary"] in text
    assert "AI-assisted explanation" in text
    assert "Later offline explanation" not in text
