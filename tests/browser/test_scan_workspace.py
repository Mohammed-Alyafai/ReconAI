"""Saved assessment context, grouped navigation, and missing selection behavior."""
from pathlib import Path
import pytest
from playwright.sync_api import expect

@pytest.mark.parametrize('width', [390, 768, 1024, 1440, 1920])
def test_workspace_identity_and_destinations(page, live_app, width):
    page.set_viewport_size({'width':width,'height':1000})
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    expect(page.locator('#workspace-target')).to_have_text('example.test')
    expect(page.locator('#workspace-assessment-id')).to_have_text(f'#{live_app.scan_id}')
    expect(page.locator('#workspace-status')).to_have_text('COMPLETED')
    expect(page.locator('#workspace-risk')).not_to_have_text('Unavailable')
    expect(page.locator('.workspace-nav-group')).to_have_count(3)
    for view in ['assets','findings','explorer','changes','reports']:
        button=page.locator(f'[data-workspace-view="{view}"]')
        if width <= 950:
            page.locator('#shell-nav-toggle').click()
        button.click()
        expect(button).to_have_attribute('aria-current','page')
        expect(page.locator('#dashboard-content h1')).to_be_visible()
        expect(page.locator('#workspace-assessment-id')).to_have_text(f'#{live_app.scan_id}')
    page.locator('.back-to-history').click()
    expect(page.locator('[data-utility="history"]')).to_have_attribute('aria-pressed','true')
    if width <= 950:
        page.locator('#shell-nav-toggle').click()
    page.locator('[data-primary="overview"]').click()
    expect(page.locator('#scoring-summary')).to_be_visible()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.locator('#dashboard-content').evaluate('el => el.clientHeight > 100')
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before
    out=Path(__file__).resolve().parents[2]/'test-artifacts/ui-redesign-phase6/after'
    out.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(out/f'workspace-{width}.png'))

def test_missing_selection_does_not_retain_prior_identity(page, live_app):
    page.goto(live_app.url)
    expect(page.locator('#workspace-target')).to_have_text('example.test')
    page.goto(live_app.url+'/#assessment=999999&section=overview')
    page.reload()
    expect(page.locator('#workspace-status')).to_have_text('UNAVAILABLE')
    expect(page.locator('#workspace-target')).not_to_have_text('example.test')
    expect(page.locator('#workspace-risk')).to_have_text('Unavailable')
    expect(page.locator('#workspace-assessment-id')).to_have_text('Not selected')
