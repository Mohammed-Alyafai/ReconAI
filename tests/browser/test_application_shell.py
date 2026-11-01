from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('width', [390, 768, 950, 1024, 1440, 1920])
def test_shell_responsive_navigation(page, live_app, width):
    page.set_viewport_size({'width': width, 'height': 900})
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    nav = page.locator('#shell-navigation')
    toggle = page.locator('#shell-nav-toggle')
    compact = width <= 950
    if compact:
        expect(nav).to_be_hidden()
        toggle.click()
        expect(nav).to_be_visible()
        expect(toggle).to_have_attribute('aria-expanded', 'true')
        page.keyboard.press('Escape')
        expect(nav).to_be_hidden()
        expect(toggle).to_be_focused()
        toggle.click()
        page.locator('#shell-nav-close').click()
        expect(toggle).to_be_focused()
    else:
        expect(toggle).to_be_hidden()
        expect(nav).to_be_visible()
    open_view(page, 'Findings')
    expect(page.locator('#finding-search')).to_be_visible()
    if compact:
        expect(nav).to_be_hidden()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    boxes = page.locator('#top-bar').evaluate('''el => [...el.children].filter(x => getComputedStyle(x).display !== 'none' && !x.classList.contains('search-results')).map(x => {const r=x.getBoundingClientRect(); return {left:r.left,right:r.right,top:r.top,bottom:r.bottom};})''')
    for i, a in enumerate(boxes):
        assert a['left'] >= 0 and a['right'] <= width
        for b in boxes[i+1:]:
            assert a['right'] <= b['left'] + 1 or b['right'] <= a['left'] + 1 or a['bottom'] <= b['top'] + 1 or b['bottom'] <= a['top'] + 1
    out = Path(__file__).resolve().parents[2] / 'test-artifacts/ui-redesign-phase4/after'
    out.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out / f'shell-{width}.png'))
    if compact:
        toggle.click()
        page.screenshot(path=str(out / f'menu-{width}.png'))
        page.set_viewport_size({'width': 1440, 'height': 900})
        expect(nav).to_be_visible()
        expect(toggle).to_be_hidden()
        page.set_viewport_size({'width': width, 'height': 900})
        expect(nav).to_be_hidden()

@pytest.mark.real_identity
@pytest.mark.parametrize('role', ['admin', 'analyst', 'viewer'])
def test_shell_account_and_signout(page, live_app, role):
    from reconai.core import governance
    from tests.browser.test_identity import PASSWORD, login
    governance.create_user('shelluser', PASSWORD, role)
    page.set_viewport_size({'width': 768, 'height': 900})
    login(page, live_app, 'shelluser')
    toggle = page.locator('#shell-nav-toggle')
    toggle.click()
    expect(page.locator('.shell-profile')).to_contain_text(role)
    expect(page.locator('.shell-account a[href="/admin"]')).to_have_count(1 if role == 'admin' else 0)
    page.locator('#graph-search').click()
    expect(page.locator('#shell-navigation')).to_be_hidden()
    toggle.click()
    page.locator('.shell-signout').click()
    expect(page.get_by_role('heading', name='Welcome back')).to_be_visible()
    page.goto(live_app.url)
    expect(page.get_by_role('heading', name='Welcome back')).to_be_visible()
