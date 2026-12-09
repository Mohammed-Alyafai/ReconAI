"""R4 visual evidence and saved investigation continuity."""
import os
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view
from tests.browser.test_ai_analyst_experience import seed_report, open_report

@pytest.mark.parametrize('width',[390,1440])
def test_investigation_light_journey(page,live_app,width):
    page.set_viewport_size({'width':width,'height':1000})
    stage=os.environ.get('RECONAI_R4_CAPTURE','after')
    out=Path(__file__).resolve().parents[2]/'test-artifacts/website-redesign-r4'/stage
    out.mkdir(parents=True,exist_ok=True)
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    for view,selector,name in [('Paths','.path-card','paths'),('Fixes','.fix-card','remediation'),('Explorer','#graph-3d canvas','map')]:
        open_view(page,view)
        expect(page.locator(selector).first).to_be_visible()
        page.screenshot(path=str(out/f'{name}-{width}.png'))
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before
    open_view(page,'Overview')
    identifier,_=seed_report()
    status={'provider':'ollama','model':'local-fixture','usable':True,'reason':'ok'}
    page.route('**/api/ai/status',lambda route:route.fulfill(json=dict(status)))
    open_report(page,live_app,identifier)
    card=page.get_by_role('region',name='Configured AI connection')
    expect(card).to_have_attribute('data-provider-mode','local')
    page.screenshot(path=str(out/f'ai-local-{width}.png'))
    status.update(provider='deepseek',model='cloud-fixture')
    card.get_by_role('button',name='Check AI provider').click()
    expect(card).to_have_attribute('data-provider-mode','cloud')
    page.screenshot(path=str(out/f'ai-cloud-{width}.png'))
    if stage=='after':
        page.get_by_role('button',name='Biggest risks',exact=True).click()
        expect(page.locator('#analyst-section-3')).to_be_focused()
        page.screenshot(path=str(out/f'ai-evidence-reading-{width}.png'))
