"""Full first-run setup, administration and role boundaries in Chromium."""

from tests.browser.navigation import open_view

import time
from pathlib import Path

import pytest
from playwright.sync_api import expect

from reconai.core import governance

pytestmark = pytest.mark.real_identity
PASSWORD = "browser-test-passphrase"


def login(page, live_app, username="analyst"):
    page.goto(live_app.url + "/login")
    page.get_by_label("Username", exact=True).fill(username)
    page.get_by_label("Password", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.locator("#btn-start-scan")).to_be_visible()


def test_digital_footprint_confirm_exclude_restore_and_evidence(page, live_app):
    governance.create_user('analyst', PASSWORD, 'analyst')
    login(page, live_app)
    open_view(page, 'Digital Footprint')
    expect(page.get_by_role('heading', name='Digital Footprint', exact=True)).to_be_visible()
    card = page.locator('.footprint-asset').filter(has=page.get_by_role('heading', name='api.example.test', exact=True))
    card.get_by_label('Reason for api.example.test').fill('Reviewed source evidence')
    card.get_by_role('button', name='Save decision').click()
    expect(card.locator('[data-review-state]')).to_have_text('CONFIRMED')
    card.get_by_label('Decision for api.example.test').select_option('exclude')
    card.get_by_label('Reason for api.example.test').fill('Vendor infrastructure')
    card.get_by_role('button', name='Save decision').click()
    expect(card.locator('[data-review-state]')).to_have_text('EXCLUDED')
    card.get_by_label('Decision for api.example.test').select_option('restore')
    card.get_by_label('Reason for api.example.test').fill('Reopened for review')
    card.get_by_role('button', name='Save decision').click()
    expect(card.locator('[data-review-state]')).to_have_text('UNREVIEWED')
    card.get_by_text('Review and discovery history', exact=True).click()
    expect(card).to_contain_text('Vendor infrastructure')
    expect(card).to_contain_text('REVIEW_RESTORE')
    artifacts = Path(__file__).resolve().parents[2] / 'test-artifacts' / 'browser'
    artifacts.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(artifacts / 'phase3-footprint.png'), full_page=True)


def test_digital_footprint_viewer_can_read_but_cannot_review(page, live_app):
    governance.create_user('reader', PASSWORD, 'viewer')
    login(page, live_app, 'reader')
    open_view(page, 'Digital Footprint')
    expect(page.locator('.footprint-review')).to_have_count(0)
    page.goto(live_app.url + '/footprint')
    expect(page.locator('.footprint-asset').first).to_be_visible()
    expect(page.locator('.footprint-review')).to_have_count(0)


def test_first_run_admin_can_provision_team_approve_scope_and_read_audit(page, live_app):
    page.goto(live_app.url)
    expect(page.get_by_role("heading", name="Create your administrator")).to_be_visible()
    artifacts = Path(__file__).resolve().parents[2] / "test-artifacts" / "browser"
    artifacts.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(artifacts / "phase2-setup.png"), full_page=True)
    page.get_by_label("Username", exact=True).fill("owner")
    page.get_by_label("Password", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="Create administrator & open workspace").click()
    page.get_by_role("link", name="Administration", exact=True).click()
    page.get_by_label("Username", exact=True).fill("reviewer")
    page.get_by_label("Initial password", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="Create account", exact=True).click()
    expect(page.locator("#users-list")).to_contain_text("reviewer")
    page.get_by_label("Domain or public IP").fill("example.test")
    page.get_by_label("Written permission reference").fill("Engagement for example.test")
    page.get_by_label("Expires on").fill(time.strftime("%Y-%m-%d", time.localtime(time.time() + 86400)))
    page.get_by_role("button", name="Approve target", exact=True).click()
    expect(page.locator("#scopes-list")).to_contain_text("example.test")
    expect(page.locator("#audit-list")).to_contain_text("scope.approved")
    page.screenshot(path=str(artifacts / "phase2-administration.png"), full_page=True)
    page.get_by_role("button", name="Revoke", exact=True).click()
    expect(page.locator("#scopes-list")).to_contain_text("Revoked")
    page.get_by_role("button", name="Sign out", exact=True).click()
    expect(page.get_by_role("heading", name="Welcome back")).to_be_visible()


def test_viewer_reviews_graph_and_saved_ai_but_cannot_scan_or_administer(page, live_app):
    governance.create_user("reviewer", PASSWORD, "viewer")
    login(page, live_app, "reviewer")
    expect(page.locator("#btn-start-scan")).to_be_disabled()
    expect(page.get_by_role("link", name="Administration", exact=True)).to_have_count(0)
    page.get_by_role("button", name="AI Analysis", exact=False).click()
    expect(page.locator("#dashboard-content")).to_contain_text("No saved AI analysis")
    response = page.request.post(live_app.url + "/api/scan/start", data={"domain": "example.test"})
    assert response.status == 403
    page.goto(live_app.url + "/admin")
    expect(page.get_by_role("heading", name="Access restricted")).to_be_visible()


def test_analyst_new_scan_enforces_approved_scope_and_completes(page, live_app):
    user_id = governance.create_user("analyst", PASSWORD, "analyst")
    login(page, live_app)
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("example.test")
    confirm = page.locator("#btn-confirm-scan")
    confirm.click()
    expect(page.locator("#modal-mode")).to_be_visible()
    confirm.click()
    expect(page.locator("#scan-scope-review")).to_be_visible()
    assert live_app.manager.list_jobs() == []
    confirm.click()
    expect(page.locator("#scan-form-error")).to_contain_text("approved scope")
    assert live_app.manager.list_jobs() == []
    governance.save_scope("example.test", False, "Engagement for example.test", time.time() + 3600, user_id)
    live_app.release.set()
    confirm.click()
    expect(page.locator("#scan-progress-text")).to_contain_text("1 complete", timeout=15000)
    assert live_app.manager.list_jobs()[0]["status"] == "COMPLETED"


def test_section_choice_survives_slow_assessment_loading(page, live_app):
    governance.create_user("reviewer", PASSWORD, "viewer")
    pending = []
    page.route("**/api/scan/*/graph", lambda route: pending.append(route))
    login(page, live_app, "reviewer")
    expect(page.locator('#dashboard-content [role="status"]')).to_contain_text('Loading this assessment')
    page.locator('[data-section="ai"]').click()
    expect(page.locator('[data-primary="ai"]')).to_have_attribute("aria-pressed", "true")
    assert pending
    pending[0].continue_()
    expect(page.locator("#loading-overlay")).to_be_hidden()
    expect(page.locator("#dashboard-content")).to_contain_text("No saved AI analysis")
    expect(page.locator('[data-primary="ai"]')).to_have_attribute("aria-pressed", "true")


def test_navigation_waits_for_handlers_before_accepting_early_clicks(page, live_app):
    """Hold the module: the server-rendered shell must not accept lost clicks."""
    governance.create_user("reviewer", PASSWORD, "viewer")
    pending = []
    page.route("**/js/main.js*", lambda route: pending.append(route))
    page.goto(live_app.url + "/login")
    page.get_by_label("Username", exact=True).fill("reviewer")
    page.get_by_label("Password", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="Sign in", exact=True).click(no_wait_after=True)
    nav = page.locator('[data-section="ai"]')
    expect(nav).to_be_visible()
    expect(nav).to_be_disabled()
    expect(page.locator('[data-primary="ai"]')).to_be_disabled()
    assert pending
    pending[0].continue_()
    nav.click()
    expect(page.locator("#dashboard-content")).to_contain_text("No saved AI analysis")
    expect(page.locator('[data-primary="ai"]')).to_have_attribute("aria-pressed", "true")


@pytest.mark.parametrize("width", [390, 1440])
def test_admin_can_scan_without_preapproved_scope(page, live_app, width):
    page.set_viewport_size({"width": width, "height": 900})
    governance.create_user("directadmin", PASSWORD, "admin")
    login(page, live_app, "directadmin")
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("example.test")
    expect(page.locator("#modal-auth")).to_have_count(0)
    page.screenshot(path=str(Path(__file__).resolve().parents[2] / "test-artifacts/direct-admin-scan/new-scan.png"), full_page=True)
    expect(page.locator("#modal-permission")).to_have_count(0)
    page.locator("#btn-confirm-scan").click()
    expect(page.locator("#modal-mode")).to_be_visible()
    page.locator("#btn-confirm-scan").click()
    expect(page.locator("#scan-scope-review")).to_be_visible()
    assert live_app.manager.list_jobs() == []
    live_app.release.set()
    page.locator("#btn-confirm-scan").click()
    expect(page.locator("#scan-progress-text")).to_contain_text("1 complete", timeout=15000)
    assert live_app.manager.list_jobs()[0]["status"] == "COMPLETED"
    assert governance.scope_snapshot() == []
    result_id = live_app.manager.list_jobs()[0]["result_id"]
    assert result_id != live_app.scan_id
    heading = page.get_by_role("heading", name="Assessment overview", exact=True)
    expect(heading).to_be_visible()
    expect(heading.locator("..")).to_contain_text(f"Assessment #{result_id}")
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    expect(heading.locator("..")).to_contain_text(f"Assessment #{result_id}")
    page.reload()
    expect(heading.locator("..")).to_contain_text(f"Assessment #{result_id}")


@pytest.mark.parametrize("width", [390, 1440])
def test_first_run_and_returning_signin(page, live_app, width):
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(live_app.url + "/login")
    expect(page.get_by_role("heading", name="Create your administrator")).to_be_visible()
    expect(page.get_by_role("button", name="Create administrator & open workspace")).to_be_in_viewport()
    governance.create_user("examiner", PASSWORD, "viewer")
    page.reload()
    expect(page.get_by_role("button", name="Sign in")).to_be_in_viewport()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    login(page, live_app, "examiner")
    page.get_by_role("button", name="example.test", exact=True).click()
    expect(page.get_by_role("heading", name="Assessment overview")).to_be_visible()
