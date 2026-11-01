"""Global destinations and assessment-local navigation preserve working context."""
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('width', [390, 768, 1440])
def test_navigation_context_and_browser_history(page, live_app, width):
    page.set_viewport_size({'width': width, 'height': 1000})
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    before = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    expect(page.locator('.assessment-navigation [data-primary]')).to_have_count(5)
    expect(page.locator('#shell-navigation [data-primary]')).to_have_count(5)
    open_view(page, 'Findings')
    expect(page.locator('#finding-search')).to_be_visible()
    findings_url = page.url
    open_view(page, 'Reports')
    expect(page.locator('[data-utility="reports"]')).to_have_attribute('aria-pressed', 'true')
    page.go_back()
    expect(page.locator('#finding-search')).to_be_visible()
    assert page.url == findings_url
    page.go_forward()
    expect(page.locator('[data-utility="reports"]')).to_have_attribute('aria-pressed', 'true')
    page.reload()
    expect(page.locator('#report-form')).to_be_visible()
    if width <= 950:
        page.locator('#shell-nav-toggle').click()
    page.locator('[data-global="overview"]').click()
    expect(page.locator('#scoring-summary')).to_be_visible()
    expect(page.locator('[data-global="overview"]')).to_have_attribute('aria-current', 'page')
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json() == before
    out = Path(__file__).resolve().parents[2] / 'test-artifacts/ui-redesign-phase5/after'
    out.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out/f'navigation-{width}.png'))

@pytest.mark.parametrize('width', [390, 1440])
def test_global_scan_dialog_focus(page, live_app, width):
    page.set_viewport_size({'width':width,'height':900})
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    if width <= 950:
        page.locator('#shell-nav-toggle').click()
    page.locator('#nav-new-scan').click()
    expect(page.locator('#modal-domains')).to_be_focused()
    page.keyboard.press('Escape')
    expect(page.locator('#scan-modal')).to_be_hidden()
    expect(page.locator('#shell-nav-toggle' if width <= 950 else '#nav-new-scan')).to_be_focused()

@pytest.mark.real_identity
def test_viewer_global_scan_disabled_and_settings_available(page, live_app):
    from reconai.core import governance
    from tests.browser.test_identity import PASSWORD, login
    governance.create_user('navviewer', PASSWORD, 'viewer')
    login(page, live_app, 'navviewer')
    expect(page.locator('#nav-new-scan')).to_be_disabled()
    page.get_by_role('link', name='Settings', exact=True).click()
    assert page.url.endswith('/account')
    expect(page.get_by_role('link', name='Team Work', exact=True)).to_be_visible()
    expect(page.get_by_role('link', name='Administration', exact=True)).to_have_count(0)
