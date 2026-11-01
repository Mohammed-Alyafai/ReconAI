"""R6 entry page and remaining evidence screens at two viewport sizes."""
import os
from pathlib import Path
import pytest
from playwright.sync_api import expect
from reconai.core import governance
from tests.browser.test_identity import PASSWORD, login
from tests.browser.navigation import open_view

@pytest.mark.real_identity
@pytest.mark.parametrize('width',[390,1440])
def test_entry_and_remaining_views(page,live_app,width):
    page.set_viewport_size({'width':width,'height':1000})
    stage=os.environ.get('RECONAI_R6_CAPTURE','after')
    out=Path(__file__).resolve().parents[2]/'test-artifacts/website-redesign-r6'/stage
    out.mkdir(parents=True,exist_ok=True)
    page.goto(live_app.url)
    expect(page.get_by_role('heading',name='Create your administrator')).to_be_visible()
    page.screenshot(path=str(out/f'setup-{width}.png'),full_page=True)
    governance.create_user('final-admin',PASSWORD,'admin')
    page.goto(live_app.url+'/login')
    expect(page.get_by_role('heading',name='Welcome back')).to_be_visible()
    page.screenshot(path=str(out/f'landing-{width}.png'),full_page=True)
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
    login(page,live_app,'final-admin')
    expect(page.locator('#scoring-summary')).to_be_visible()
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    for view,name in [('Digital Footprint','footprint'),('Services','services'),('Vulnerabilities','vulnerabilities')]:
        open_view(page,view)
        expect(page.locator('#dashboard-content h1')).to_be_visible()
        page.screenshot(path=str(out/f'{name}-{width}.png'))
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before
