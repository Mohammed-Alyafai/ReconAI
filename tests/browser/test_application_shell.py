from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('width', [390, 768, 950, 1024, 1440, 1920])
def test_shell_responsive_navigation(page, live_app, width):
    page.set_viewport_size({'width': width, 'height': 900})
    page.goto(live_app.url)
    expect(page.get_by_role("heading", name="Domains", exact=True)).to_be_visible()
    target = page.get_by_role("button", name="example.test", exact=True)
    target.focus()
    page.keyboard.press("Enter")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    nav = page.get_by_role("navigation", name="Domain workspace")
    more = nav.locator("details.domain-more")
    summary = more.locator("summary")
    summary.focus()
    page.keyboard.press("Enter")
    expect(more.get_by_role("button", name="Services")).to_be_visible()
    page.keyboard.press("Enter")
    expect(more.get_by_role("button", name="Services")).to_be_hidden()
    expect(summary).to_be_focused()
    open_view(page, "Findings")
    expect(page.locator("#finding-search")).to_be_visible()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    boxes = page.locator('#top-bar').evaluate('''el => [...el.children].filter(x => getComputedStyle(x).display !== 'none' && !x.classList.contains('search-results')).map(x => {const r=x.getBoundingClientRect(); return {left:r.left,right:r.right,top:r.top,bottom:r.bottom};})''')
    for i, a in enumerate(boxes):
        assert a['left'] >= 0 and a['right'] <= width
        for b in boxes[i+1:]:
            assert a['right'] <= b['left'] + 1 or b['right'] <= a['left'] + 1 or a['bottom'] <= b['top'] + 1 or b['bottom'] <= a['top'] + 1
    out = Path(__file__).resolve().parents[2] / 'test-artifacts/ui-redesign-phase4/after'
    out.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out / f'shell-{width}.png'))
    page.set_viewport_size({"width": 390 if width > 950 else 1440, "height": 900})
    expect(nav.get_by_role("button", name="Findings", exact=True)).to_be_visible()
    expect(page.locator("#finding-search")).to_be_visible()


@pytest.mark.real_identity
@pytest.mark.parametrize('role', ['admin', 'analyst', 'viewer'])
def test_shell_account_and_signout(page, live_app, role):
    from reconai.core import governance
    from tests.browser.test_identity import PASSWORD, login
    governance.create_user('shelluser', PASSWORD, role)
    page.set_viewport_size({'width': 768, 'height': 900})
    login(page, live_app, 'shelluser')
    page.locator("#top-bar").get_by_role("link", name="Settings", exact=True).click()
    account_nav = page.get_by_role("navigation", name="Workspace")
    expect(account_nav.locator('a[href="/account"]')).to_contain_text(role)
    expect(account_nav.get_by_role("link", name="Administration")).to_have_count(1 if role == "admin" else 0)
    account_nav.get_by_role("button", name="Sign out").click()
    expect(page.get_by_role('heading', name='Welcome back')).to_be_visible()
    page.goto(live_app.url + "/workspace")
    expect(page.get_by_role('heading', name='Welcome back')).to_be_visible()
    assert page.request.get(live_app.url + "/api/scans").status == 401
