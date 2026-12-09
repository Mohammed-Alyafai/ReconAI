"""Phase 15 journeys with isolated saved fixtures and no external calls."""
from pathlib import Path

import pytest
from playwright.sync_api import expect

from tests.browser.navigation import open_view


def start(page, live_app):
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()


def stored(page):
    return page.evaluate("Object.entries(sessionStorage).filter(([k])=>k.startsWith('reconai:workspace:v1:')).map(([k,v])=>[k,JSON.parse(v)])")


def test_filters_survive_navigation_reload_and_plain_home(page, live_app):
    start(page, live_app)
    open_view(page, 'Assets')
    page.locator('#view-search').fill('api.example.test')
    page.locator('#view-sort').select_option('name')
    page.locator('.inventory-table td:first-child button').first.click()
    expect(page.locator('#investigation-context')).to_be_visible()
    page.locator('#close-details').click()
    open_view(page, 'Services')
    expect(page.locator('#view-search')).to_have_value('')
    open_view(page, 'Assets')
    expect(page.locator('#view-search')).to_have_value('api.example.test')
    page.reload()
    expect(page.locator('#view-search')).to_have_value('api.example.test')
    expect(page.locator('#view-sort')).to_have_value('name')
    expect(page.locator('#investigation-context')).to_be_visible()
    page.goto(live_app.url)
    expect(page.locator('#view-search')).to_have_value('api.example.test')
    assert len(stored(page)) == 1


def test_explicit_link_and_assessment_scope_win(page, live_app):
    start(page, live_app)
    open_view(page, 'Assets')
    page.locator('#view-search').fill('only-in-this-assessment')
    page.goto(f'{live_app.url}/#assessment=1&section=assets')
    expect(page.locator('#view-search')).to_have_value('')
    expect(page.locator('#investigation-context')).to_be_hidden()
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section=assets')
    expect(page.locator('#view-search')).to_have_value('only-in-this-assessment')


def test_invalid_record_reference_is_not_restored(page, live_app):
    start(page, live_app)
    open_view(page, 'Assets')
    page.locator('#view-search').fill('api')
    page.wait_for_function("Object.keys(sessionStorage).some(k=>k.startsWith('reconai:workspace:v1:'))")
    page.evaluate("""() => {const k=Object.keys(sessionStorage).find(k=>k.startsWith('reconai:workspace:v1:'));const d=JSON.parse(sessionStorage[k]);d.assessments[d.last].context={assessment:Number(d.last),kind:'finding',id:'not-a-saved-record'};sessionStorage[k]=JSON.stringify(d);} """)
    # Reload saves current state on pagehide; mutate before scripts on the next page instead.
    page.add_init_script("""for(const k of Object.keys(sessionStorage)){if(k.startsWith('reconai:workspace:v1:')){const d=JSON.parse(sessionStorage[k]);d.assessments[d.last].context={assessment:Number(d.last),kind:'finding',id:'not-a-saved-record'};sessionStorage[k]=JSON.stringify(d);}}""")
    page.reload()
    expect(page.locator('#view-search')).to_have_value('api')
    expect(page.locator('#investigation-context')).to_be_hidden()


@pytest.mark.parametrize('mode', ['blocked', 'corrupt', 'expired'])
def test_unusable_storage_does_not_break_workspace(page, live_app, mode):
    if mode == 'blocked':
        page.add_init_script("Storage.prototype.getItem=()=>{throw new Error('blocked')};Storage.prototype.setItem=()=>{throw new Error('blocked')}")
    else:
        start(page, live_app)
        open_view(page, 'Assets')
        page.locator('#view-search').fill('discard-this')
        patch = "sessionStorage[k]='{broken'" if mode == 'corrupt' else "const d=JSON.parse(sessionStorage[k]);d.expires=0;sessionStorage[k]=JSON.stringify(d)"
        page.add_init_script("for(const k of Object.keys(sessionStorage)){if(k.startsWith('reconai:workspace:v1:')){"+patch+"}}")
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section=assets')
    page.reload()
    expect(page.locator('#view-search')).to_have_value('')
    expect(page.locator('.inventory-table')).to_be_visible()


def test_empty_admin_journey_and_keyboard_help(page, live_app):
    page.route('**/api/scans?*', lambda route: route.fulfill(json=[]))
    page.goto(live_app.url)
    expect(page.get_by_role('heading', name='Start with an approved target')).to_be_visible()
    expect(page.get_by_role('link', name='Approve a target')).to_have_attribute('href', '/admin#scopes')
    page.keyboard.press('Tab')
    expect(page.locator('.skip-workspace')).to_be_focused()
    page.keyboard.press('Enter')
    expect(page.locator('#dashboard-content')).to_be_focused()
    page.get_by_role('button', name='Choose scan scope').click()
    expect(page.locator('#scan-modal')).to_be_visible()
    page.keyboard.press('Escape')
    page.locator('.workspace-help summary').click()
    expect(page.locator('.workspace-help')).to_contain_text('missing evidence is not resolution')
    artifacts = Path(__file__).resolve().parents[2] / 'test-artifacts/phase15'
    artifacts.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(artifacts / 'first-use.png'), full_page=True)


def test_assessment_list_failure_has_working_retry(page, live_app):
    page.route('**/api/scans?*', lambda route: route.fulfill(status=503,json={'error':'Temporarily unavailable'}))
    page.goto(live_app.url)
    expect(page.get_by_role('heading', name='Return to saved evidence')).to_be_visible()
    page.unroute('**/api/scans?*')
    page.get_by_role('button', name='Retry assessment list').click()
    expect(page.locator('#scoring-summary')).to_be_visible()


def test_clear_preferences_and_session_boundary(page, live_app):
    start(page, live_app)
    open_view(page, 'Assets')
    page.locator('#view-search').fill('private-query')
    page.locator('.workspace-help summary').click()
    page.get_by_role('button', name='Clear saved tab preferences').click()
    expect(page.locator('#view-search')).to_have_value('')
    page.locator('#view-search').fill('previous-session')
    def new_session_document(route):
        response = route.fetch()
        import re
        html = re.sub(r'(<meta name="csrf-token" content=")[^"]+', r'\1different-authenticated-session', response.text())
        route.fulfill(response=response, body=html)
    page.route(live_app.url + '/', new_session_document)
    page.reload()
    expect(page.locator('#view-search')).to_have_value('')


def test_preferences_do_not_change_saved_assessment(page, live_app):
    start(page, live_app)
    before = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    open_view(page, 'Findings')
    page.locator('#finding-severity').select_option('critical')
    page.reload()
    expect(page.locator('#finding-severity')).to_have_value('critical')
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json() == before
    serialized = str(stored(page))
    assert 'scoring_provenance' not in serialized
    assert 'graph_provenance' not in serialized


@pytest.mark.real_identity
def test_empty_viewer_gets_review_guidance_not_scan_action(page, live_app):
    from reconai.core import governance
    from tests.browser.test_identity import login, PASSWORD
    governance.create_user('phase15-viewer', PASSWORD, 'viewer')
    page.route('**/api/scans?*', lambda route: route.fulfill(json=[]))
    login(page, live_app, 'phase15-viewer')
    portfolio = page.get_by_role('region', name='All scanned domains')
    expect(portfolio.get_by_role('heading', name='No saved assessments yet.')).to_be_visible()
    expect(portfolio.get_by_text('Assessments appear here after an analyst saves a scan.')).to_be_visible()
    expect(portfolio.get_by_role('button', name='Refresh', exact=True)).to_be_enabled()
    expect(portfolio.locator('[data-portfolio-new]:enabled')).to_have_count(0)
    expect(page.locator('#btn-start-scan')).to_be_disabled()


@pytest.mark.parametrize('width,height', [(1920,1080),(1366,768),(1440,900),(1536,864)])
def test_first_use_layout_and_expanded_help(page, live_app, width, height):
    page.set_viewport_size({'width':width,'height':height})
    page.route('**/api/scans?*', lambda route: route.fulfill(json=[]))
    page.goto(live_app.url)
    expect(page.locator('.journey-steps')).to_be_visible()
    page.locator('.workspace-help summary').click()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.locator('#dashboard-content').evaluate('(el)=>el.scrollWidth<=el.clientWidth+1')
    page.get_by_role('button', name='Choose scan scope').scroll_into_view_if_needed()
    expect(page.get_by_role('button', name='Choose scan scope')).to_be_in_viewport()
    artifacts=Path(__file__).resolve().parents[2]/'test-artifacts/phase15'
    artifacts.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(artifacts/f'first-use-{width}.png'))



def test_cross_assessment_links_do_not_overwrite_other_section_filters(page, live_app):
    start(page, live_app)
    open_view(page, 'Services')
    page.locator('#view-search').fill('redis')
    open_view(page, 'Assets')
    page.locator('#view-search').fill('api')
    page.goto(f'{live_app.url}/#assessment=1&section=services')
    expect(page.locator('#view-search')).to_have_value('')
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section=services')
    expect(page.locator('#view-search')).to_have_value('redis')


def test_failed_jobs_and_unavailable_queue_explain_next_action(page, live_app):
    page.route('**/api/jobs?*', lambda route: route.fulfill(json=[{'id':991,'domain':'example.test','status':'FAILED','error':'Fixture failure'}]))
    start(page, live_app)
    page.locator('#btn-open-assessments').click()
    expect(page.locator('#job-queue-list')).to_contain_text('Review the failure details and approved scope')
    page.unroute('**/api/jobs?*')
    page.route('**/api/jobs?*', lambda route: route.fulfill(status=503,json={'error':'Queue unavailable'}))
    expect(page.locator('#job-queue-list')).to_contain_text('do not assume an active scan has finished', timeout=15000)
