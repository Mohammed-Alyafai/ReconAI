"""Finding filters/export agreement and evidence panel continuity."""
import csv
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('width', [390, 768, 1440, 1920])
def test_findings_filters_and_evidence_panel(page, live_app, width):
    page.set_viewport_size({'width':width,'height':1000})
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    expect(page.locator("#domain-scan-select")).to_have_value(str(live_app.scan_id))
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    finding=before['findings'][0]
    open_view(page,'Findings')
    page.locator('#finding-asset').select_option(finding['hostname'])
    page.locator('#finding-category').select_option(finding['category'])
    expected=[f for f in before['findings'] if f['hostname']==finding['hostname'] and f['category']==finding['category']]
    expect(page.locator('.finding-card')).to_have_count(len(expected))
    with page.expect_download() as download:
        page.locator('[data-export="findings"]').click()
    with open(download.value.path(),encoding='utf-8-sig',newline='') as handle:
        rows=list(csv.reader(handle))
    assert len(rows)==len(expected)+1
    open_view(page,'Overview')
    open_view(page,'Findings')
    expect(page.locator('#finding-asset')).to_have_value(finding['hostname'])
    expect(page.locator('#finding-category')).to_have_value(finding['category'])
    opener=page.locator('.finding-card [data-object]').first
    opener.focus()
    page.keyboard.press('Enter')
    expect(page.locator('#details-panel')).to_be_visible()
    expect(page.locator('#close-details')).to_be_focused()
    assert page.locator('#details-content').evaluate("el => el.innerText.indexOf('Evidence details') < el.innerText.indexOf('Why this matters')")
    out=Path(__file__).resolve().parents[2]/'test-artifacts/ui-redesign-phase7/after'
    out.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(out/f'evidence-{width}.png'))
    page.keyboard.press('Escape')
    expect(page.locator('#details-panel')).to_be_hidden()
    expect(page.locator('.finding-card [data-object]').first).to_be_focused()
    expect(page.locator('#finding-asset')).to_have_value(finding['hostname'])
    page.locator('#finding-search').fill('no-such-saved-finding')
    expect(page.locator('.finding-card')).to_have_count(0)
    page.locator('#finding-clear').click()
    expect(page.locator('.finding-card')).to_have_count(len(before['findings']))
    page.screenshot(path=str(out/f'findings-{width}.png'))
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before


def test_finding_panel_preserves_list_scroll(page, live_app):
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    expect(page.locator("#domain-scan-select")).to_have_value(str(live_app.scan_id))
    open_view(page,'Findings')
    opener=page.locator('.finding-card [data-object]').last
    opener.focus()
    before=page.locator('#dashboard-content').evaluate('el=>el.scrollTop')
    page.keyboard.press('Enter')
    expect(page.locator('#close-details')).to_be_focused()
    page.locator('#close-details').click()
    expect(page.locator('.finding-card [data-object]').last).to_be_focused()
    after=page.locator('#dashboard-content').evaluate('el=>({top:el.scrollTop,max:el.scrollHeight-el.clientHeight})')
    assert abs(after['top']-min(before,after['max'])) <= 2
