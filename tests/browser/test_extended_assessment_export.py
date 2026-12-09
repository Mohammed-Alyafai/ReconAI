"""One extended assessment from authenticated submission to a reopened report."""
from pypdf import PdfReader
from playwright.sync_api import expect
import pytest

from reconai.core import database, governance, orchestrator
from reconai.core.orchestrator import scan_and_save
from reconai.core.models import EmailSecurity
from scripts.create_demo import assessment
from tests.browser.navigation import open_view


@pytest.mark.real_identity
@pytest.mark.parametrize("expected_status", ["COMPLETED", "PARTIAL"])
def test_extended_assessment_saved_reopened_and_exported(page, live_app, monkeypatch, expected_status):
    async def recorded_observations(domain, **kwargs):
        result = assessment(second=True)
        assert domain == result.domain
        # Collection supplies per-host check outcomes before run_scan finalizes them.
        result.completeness = result.completeness["hosts"]
        if expected_status == "COMPLETED":
            result.errors.clear()
            result.completeness["api.demo.example.test"].update(tls="COMPLETED", http="COMPLETED")
            result.email_security = EmailSecurity(
                domain=domain, query_outcomes={"spf": "ABSENT", "dmarc": "ABSENT", "mx": "ABSENT"}
            )
        return result

    monkeypatch.setattr(orchestrator, "_run_scan", recorded_observations)
    monkeypatch.setattr(orchestrator, "scan_and_save", scan_and_save)

    governance.create_user("extended-reviewer", "isolated-demo-passphrase", "admin")
    page.goto(live_app.url + "/login")
    page.get_by_label("Username", exact=True).fill("extended-reviewer")
    page.get_by_label("Password", exact=True).fill("isolated-demo-passphrase")
    page.get_by_role("button", name="Sign in", exact=True).click()
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("demo.example.test")
    confirm = page.locator("#btn-confirm-scan")
    confirm.click()
    page.locator("#modal-mode").select_option("full")
    confirm.click()
    expect(page.locator("#scan-scope-review")).to_be_visible()
    confirm.click()

    heading = page.get_by_role("heading", name="Assessment overview", exact=True)
    expect(heading).to_be_visible(timeout=20000)
    job, = live_app.manager.list_jobs()
    assert job["status"] == expected_status
    sid = job["result_id"]
    saved = database.get_scan(sid)
    assert saved["scan_policy"]["profile"] == "full"
    assert saved["findings"] and saved["graph_provenance"]["paths"]
    page.goto(live_app.url)
    page.get_by_role("button", name="demo.example.test", exact=True).click()
    expect(page.locator("#domain-scan-select")).to_have_value(str(sid))
    page.reload()
    expect(page.locator("#domain-scan-select")).to_have_value(str(sid))
    open_view(page, "Findings")
    expect(page.locator(".finding-card").first).to_be_visible()
    open_view(page, "3D Explorer")
    expect(page.locator("#graph-3d canvas")).to_be_visible()
    open_view(page, "Reports")
    with page.expect_download() as download:
        page.locator("#report-download").click()
    first_page = PdfReader(download.value.path()).pages[0].extract_text()
    assert f"Assessment #{sid}" in first_page
    assert "demo.example.test" in first_page and "nginx 1.24" in first_page

