from tests.browser.navigation import open_view

from pathlib import Path

from pypdf import PdfReader
from playwright.sync_api import expect


def open_reports(page, live_app):
    page.goto(live_app.url)
    expect(page.locator("#scoring-summary")).to_be_visible()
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
    page.goto(live_app.url)
    expect(page.locator("#scoring-summary")).to_be_visible()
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
