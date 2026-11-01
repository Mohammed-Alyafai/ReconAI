"""Motion remains optional and does not alter evidence interactions."""
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('motion',['reduce','no-preference'])
def test_workspace_motion(page,live_app,motion):
    page.emulate_media(reduced_motion=motion)
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    button=page.locator('.dashboard-next-actions button').first
    button.hover()
    assert set(button.evaluate('el=>getComputedStyle(el).transitionDuration').split(', '))=={'0s' if motion=='reduce' else '0.18s'}
    open_view(page,'Findings')
    page.locator('#finding-search').fill('no-match-motion')
    expect(page.locator('.finding-card')).to_have_count(0)
    page.locator('#finding-clear').click()
    expect(page.locator('#finding-search')).to_be_focused()
    page.locator('.finding-card [data-object]').first.click()
    expect(page.locator('#details-panel')).to_be_visible()
    page.keyboard.press('Escape')
    expect(page.locator('#details-panel')).to_be_hidden()
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before

@pytest.mark.real_identity
@pytest.mark.parametrize('motion',['reduce','no-preference'])
def test_entry_motion(page,live_app,motion):
    page.emulate_media(reduced_motion=motion)
    page.goto(live_app.url)
    card=page.locator('.auth-card')
    expect(card).to_be_visible()
    assert card.evaluate('el=>getComputedStyle(el).animationName')==('none' if motion=='reduce' else 'reconai-arrive')
    expect(page.get_by_label('Username',exact=True)).to_be_focused()
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
