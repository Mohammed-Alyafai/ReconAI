"""Whole-site shell direction, real assessment reference screen."""
import os
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('width',[390,768,1440])
def test_reference_screen_navigation_and_saved_data(page,live_app,width):
    page.set_viewport_size({'width':width,'height':1000})
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    stage=os.environ.get('RECONAI_SHELL_CAPTURE','after')
    out=Path(__file__).resolve().parents[2]/'test-artifacts/website-redesign-r1'/stage
    out.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(out/f'overview-{width}.png'))
    if stage=='before':
        return
    expect(page.locator('#shell-navigation .assessment-navigation')).to_have_count(1)
    expect(page.locator('#inspector .assessment-navigation')).to_have_count(0)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    open_view(page,'Findings')
    expect(page.locator('#finding-search')).to_be_visible()
    open_view(page,'Overview')
    expect(page.locator('#scoring-summary')).to_be_visible()
    page.locator('.decision-grid [data-object="finding"]').first.click()
    expect(page.locator('#details-panel')).to_be_visible()
    page.keyboard.press('Escape')
    expect(page.locator('#details-panel')).to_be_hidden()
    page.locator('#btn-start-scan').click()
    expect(page.locator('#modal-domains')).to_be_focused()
    page.screenshot(path=str(out/f'scan-dialog-{width}.png'))
    page.keyboard.press('Escape')
    expect(page.locator('#scan-modal')).to_be_hidden()
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before
