"""Real accounts and browser persistence for the Phase 19 team workspace."""
from pathlib import Path
import pytest
from playwright.sync_api import expect
from reconai.core import database, governance
from scripts.create_demo import assessment

pytestmark=pytest.mark.real_identity
PASSWORD='synthetic-team-test-password'


@pytest.fixture(autouse=True)
def legacy_template_compatibility_only(monkeypatch):
    """Exercise retained legacy templates privately; production /team stays retired.

    Current public redirect behavior is covered in test_phase2_navigation.py.
    Keep these historical workflow/XSS/persistence assertions executable without
    reintroducing the removed product interface.
    """
    import importlib
    from flask import g, request, render_template
    from reconai.core import team
    application = importlib.import_module('web.app').app
    def legacy_page():
        data = team.workspace(g.identity['id'], request.values.get('target', ''), request.values.get('assessment', type=int))
        return render_template('team.html', **data, error=None)
    monkeypatch.setitem(application.view_functions, 'team_page', legacy_page)



def prepare():
    admin=governance.create_user('handoff-admin',PASSWORD,'admin')
    owner=governance.create_user('handoff-owner',PASSWORD,'analyst')
    viewer=governance.create_user('handoff-viewer',PASSWORD,'viewer')
    scan=database.save_scan(assessment())
    saved=database.get_scan(scan)
    return admin,owner,viewer,scan,saved


def login(page,url,name):
    page.goto(url+'/login')
    page.get_by_label('Username',exact=True).fill(name)
    page.get_by_label('Password',exact=True).fill(PASSWORD)
    page.get_by_role('button',name='Sign in').click()
    page.wait_for_url(url+'/')


def test_two_account_handoff_persists_reload_and_links(page,live_app,browser):
    _,owner,_,scan,before=prepare()
    login(page,live_app.url,'handoff-admin')
    page.goto(live_app.url+'/team?target=demo.example.test')
    expect(page.get_by_role('heading',name='Team Work',exact=True)).to_be_visible()
    card=page.locator('.team-card').first
    card.get_by_label('Owner',exact=True).select_option(str(owner))
    card.get_by_label('Due date',exact=True).fill('2026-11-01')
    card.get_by_label('Work status',exact=True).select_option('ASSIGNED')
    card.get_by_label('Handoff note',exact=True).fill('Please check the deployment before reassessment.')
    card.get_by_role('button',name='Save handoff').click()
    expect(page.locator('.team-success')).to_be_visible()
    page.reload()
    expect(page.locator('.team-card').first.get_by_label('Owner',exact=True)).to_have_value(str(owner))
    page.get_by_label('View name',exact=True).fill('Weekly review')
    page.get_by_role('button',name='Save target view').click()
    page.reload()
    expect(page.get_by_role('link',name='Weekly review',exact=True)).to_be_visible()
    context=browser.new_context()
    context.route('**/*',lambda route:route.continue_() if route.request.url.startswith(live_app.url+'/') else route.abort())
    second=context.new_page()
    try:
        login(second,live_app.url,'handoff-owner')
        second.goto(live_app.url+'/team?target=demo.example.test')
        expect(second.get_by_role('link',name='Weekly review',exact=True)).to_have_count(0)
        card=second.locator('.team-card').first
        card.get_by_label('Work status',exact=True).select_option('READY_FOR_REASSESSMENT')
        card.get_by_label('Handoff note',exact=True).fill('<img src=x onerror="window.injected=true"> Change prepared; evidence not resolved.')
        card.get_by_role('button',name='Save handoff').click()
        expect(second.locator('.team-state').first).to_have_text('Ready For Reassessment')
        assert second.evaluate('window.injected') is None
    finally:
        context.close()
    page.reload()
    expect(page.locator('.team-state').first).to_have_text('Ready For Reassessment')
    page.locator('.team-card').first.get_by_text('Attributable workflow history',exact=False).click()
    expect(page.locator('.team-card').first.get_by_text('handoff-owner',exact=True).last).to_be_visible()
    assert database.get_scan(scan)==before
    page.locator('.team-card').first.get_by_role('link',name='Trace recommendation',exact=False).click()
    expect(page.locator('#dashboard-domain')).to_have_text('demo.example.test')
    expect(page.get_by_role('heading',name='Prioritized fixes',exact=True)).to_be_visible()


@pytest.mark.parametrize('width,height',[(1440,1000),(390,844)])
def test_team_layout_and_durable_job_history(page,live_app,width,height):
    prepare()
    login(page,live_app.url,'handoff-admin')
    job=live_app.manager.create_job('demo.example.test')
    live_app.manager.update_status(job,'RUNNING',20,'[discover] Synthetic observation stage')
    page.set_viewport_size({'width':width,'height':height})
    page.goto(live_app.url+'/team?target=demo.example.test')
    assert not page.evaluate('document.documentElement.scrollWidth > innerWidth')
    directory=Path('test-artifacts/phase19')
    directory.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(directory/f'team-{width}.png'),full_page=True)
    page.locator('.team-card').first.scroll_into_view_if_needed()
    page.screenshot(path=str(directory/f'team-action-{width}.png'))
    page.goto(live_app.url+f'/team/jobs/{job}')
    expect(page.get_by_text('Synthetic observation stage',exact=False)).to_be_visible()
    page.reload()
    expect(page.get_by_text('Synthetic observation stage',exact=False)).to_be_visible()
    assert not page.evaluate('document.documentElement.scrollWidth > innerWidth')


def test_viewer_cannot_edit_work(page,live_app):
    prepare()
    login(page,live_app.url,'handoff-viewer')
    page.goto(live_app.url+'/team?target=demo.example.test')
    expect(page.locator('.team-card')).to_have_count(2)
    expect(page.get_by_role('button',name='Save handoff')).to_have_count(0)
    expect(page.get_by_role('button',name='Save target view')).to_have_count(0)
    expect(page.get_by_text('Viewer access is read-only.',exact=False).first).to_be_visible()
