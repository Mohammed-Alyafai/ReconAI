"""Light evidence screens preserve navigation and saved records."""
import os
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('width',[390,1440])
def test_light_evidence_journey(page,live_app,width):
    page.set_viewport_size({'width':width,'height':1000})
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    stage=os.environ.get('RECONAI_EVIDENCE_CAPTURE','after')
    out=Path(__file__).resolve().parents[2]/'test-artifacts/website-redesign-r3'/stage
    out.mkdir(parents=True,exist_ok=True)
    for view,selector in [('Overview','#scoring-summary'),('Assets','.inventory-table'),('Findings','.finding-card')]:
        open_view(page,view)
        expect(page.locator(selector).first).to_be_visible()
        page.screenshot(path=str(out/f'{view.lower()}-{width}.png'))
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        if stage=='after':
            assert page.locator('body').evaluate("el=>getComputedStyle(el).colorScheme")=='light'
    if stage=='after':
        open_view(page,'Assets')
        total=page.locator('.inventory-table tbody tr').count()
        page.locator('#view-search').fill('no-such-identity-r3')
        expect(page.locator('.inventory-table')).to_contain_text('No assets matched')
        page.locator('[data-action="clear-filter"]').click()
        expect(page.locator('.inventory-table tbody tr')).to_have_count(total)
        page.locator('.inventory-table [data-object="node"]').first.click()
        expect(page.locator('#details-panel')).to_be_visible()
        page.keyboard.press('Escape')
        open_view(page,'Findings')
    page.locator('.finding-card [data-object]').first.click()
    expect(page.locator('#details-panel')).to_be_visible()
    page.screenshot(path=str(out/f'evidence-{width}.png'))
    page.keyboard.press('Escape')
    expect(page.locator('#details-panel')).to_be_hidden()
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before
