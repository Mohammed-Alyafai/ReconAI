from playwright.sync_api import expect
from tests.browser.navigation import open_view


def test_saved_endpoint_shows_both_tcp_observations(page, live_app):
    from reconai.core import database
    from reconai.core.models import Asset, ScanResult, ServiceObservation
    domain = "comparison.example.test"
    observation = ServiceObservation(hostname=domain, ip="192.0.2.1", port=443, state="open",
        nmap_check={"state": "closed", "comparison": "Disagreement", "observed_at": "2026-11-01T08:01:00+00:00"})
    scan_id = database.save_scan(ScanResult(domain=domain, assets=[Asset(hostname=domain)],
        services=[observation], health={"nmap": "completed"}))
    page.goto(f"{live_app.url}/#assessment={scan_id}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview")).to_be_visible()
    open_view(page, "Services")
    expect(page.get_by_text("Nmap TCP check: completed", exact=True)).to_be_visible()
    row = page.locator(".service-record").filter(has_text="Disagreement").first
    expect(row).to_contain_text("ReconAI: open")
    expect(row).to_contain_text("Nmap: closed")
