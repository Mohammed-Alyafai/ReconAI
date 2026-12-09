"""First-time reader checks using only saved local evidence."""
from playwright.sync_api import expect

from reconai.core import database
from reconai.core.models import ScanResult


def test_reader_can_open_newer_partial_scan(page, live_app):
    partial = ScanResult(domain="example.test")
    partial.status = "PARTIAL"
    partial_id = database.save_scan(partial)
    page.goto(live_app.url)
    row = page.locator(".domain-row").filter(has_text="example.test")
    expect(row).to_contain_text(f"Completed #{live_app.scan_id}")
    row.get_by_role("button", name=f"Open newer assessment #{partial_id}").click()
    expect(page.locator("#domain-scan-select")).to_have_value(str(partial_id))
    expect(page.get_by_role("heading", name="Assessment overview")).to_be_visible()


def test_unreachable_ai_status_preserves_focused_domain(page, live_app):
    endpoint = f"**/api/scan/{live_app.scan_id}/ai-analysis"
    held = []
    page.route(endpoint, lambda route: held.append(route))
    page.goto(live_app.url, wait_until="domcontentloaded")
    row = page.locator(".domain-row").filter(has_text="example.test")
    domain = row.get_by_role("button", name="example.test", exact=True)
    domain.focus()
    expect(row.locator(".analysis-state")).to_have_text("Checking")
    for route in held:
        route.fulfill(status=503, json={"error": "Status temporarily unavailable"})
    page.unroute(endpoint)
    expect(row.locator(".analysis-state")).to_have_text("AI status unavailable")
    expect(domain).to_be_focused()

def test_overview_reads_measurement_from_stored_finding(page, live_app):
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    observation = page.locator(".decision-grid .overview-observation p").first
    expect(observation).to_contain_text("8.8.8.8")
