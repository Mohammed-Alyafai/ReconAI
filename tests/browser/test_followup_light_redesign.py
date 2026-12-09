"""R5 follow-up screens retain account and saved evidence boundaries."""
import os
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.test_team_phase19 import prepare, login

@pytest.mark.real_identity
@pytest.mark.parametrize('width',[390,1440])
def test_followup_screens(page,live_app,width):
    _,_,_,scan,before=prepare()
    page.set_viewport_size({'width':width,'height':1000})
    login(page,live_app.url,'handoff-admin')
    stage=os.environ.get('RECONAI_R5_CAPTURE','after')
    out=Path(__file__).resolve().parents[2]/'test-artifacts/website-redesign-r5'/stage
    out.mkdir(parents=True,exist_ok=True)
    for name,url,selector in [
        ('reports',f'/#assessment={scan}&section=reports','#report-form'),
        ('changes',f'/#assessment={scan}&section=changes','.history-nav'),
        ('account','/account','#change-password'),
        ('admin','/admin','#create-user')]:
        page.goto(live_app.url+url)
        expect(page.locator(selector).first).to_be_visible()
        page.screenshot(path=str(out/f'{name}-{width}.png'))
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
    page.goto(live_app.url+'/team?target=demo.example.test')
    page.wait_for_url(live_app.url+'/#section=overview')
    expect(page.locator('.team-card')).to_have_count(0)
    if stage=='after':
        page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section=changes')
        expect(page.locator('.history-nav')).to_be_visible()
        page.locator('[data-history-view="changes"]').click()
        expect(page.locator('#history-search')).to_be_visible()
        page.screenshot(path=str(out/f'changes-comparison-{width}.png'))
        page.locator('#history-search').fill('no-matching-record-r5')
        expect(page.locator('.history-record')).to_have_count(0)
        page.locator('#history-clear').click()
        expect(page.locator('#history-search')).to_have_value('')
    from reconai.core import database
    assert database.get_scan(scan)==before
