"""Entry journeys retain saved data and existing scan controls."""
import os
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('width',[390,1440])
def test_entry_journeys(page,live_app,width):
    page.set_viewport_size({'width':width,'height':1000})
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    expect(page.locator('#scoring-summary')).to_be_visible()
    stage=os.environ.get('RECONAI_ENTRY_CAPTURE','after')
    out=Path(__file__).resolve().parents[2]/'test-artifacts/website-redesign-r2'/stage
    out.mkdir(parents=True,exist_ok=True)
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    page.screenshot(path=str(out/f'dashboard-{width}.png'))
    page.locator('#btn-start-scan').click()
    expect(page.locator('#modal-domains')).to_be_focused()
    page.screenshot(path=str(out/f'new-scan-{width}.png'))
    page.keyboard.press('Escape')
    open_view(page,'History')
    expect(page.locator('.history-timeline li')).to_have_count(2)
    page.screenshot(path=str(out/f'history-{width}.png'))
    if stage=='before':
        return
    page.locator('#history-timeline-search').fill('no-match-example')
    expect(page.locator('.history-timeline li')).to_have_count(0)
    expect(page.locator('.timeline-empty')).to_contain_text('No loaded assessments match')
    page.locator('#history-timeline-search').fill('example.test')
    expect(page.locator('.history-timeline li')).to_have_count(2)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    page.locator('[data-history-open]').first.click()
    expect(page.locator('#scoring-summary')).to_be_visible()
    expect(page.locator('.dashboard-next-actions')).to_be_visible()
    for section, selector in [('findings','#finding-search'),('changes','[data-history-view="compare"][aria-pressed="true"]'),('reports','#report-form')]:
        page.locator(f'.dashboard-next-actions [data-nav="{section}"]').click()
        expect(page.locator(selector)).to_be_visible()
        open_view(page,'Overview')
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before
