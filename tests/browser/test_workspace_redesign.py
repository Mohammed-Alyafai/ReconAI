"""Analyst workflow and layout regressions for the workspace redesign."""
import csv
from pathlib import Path

import pytest
from playwright.sync_api import expect

from tests.browser.navigation import open_view


def start(page, live_app):
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    expect(page.locator('#scoring-summary')).to_be_visible()


def test_severity_triage_and_csv_share_the_same_filter(page, live_app):
    start(page, live_app)
    before = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    page.locator('[data-severity-filter="critical"]').click()
    critical = [f for f in before['findings'] if f['severity'] == 'critical']
    expect(page.locator('.finding-card')).to_have_count(len(critical))
    expect(page.locator('#finding-severity')).to_have_value('critical')
    with page.expect_download() as downloaded:
        page.locator('[data-export="findings"]').click()
    with open(downloaded.value.path(), encoding='utf-8-sig', newline='') as handle:
        rows = list(csv.reader(handle))
    assert len(rows) == len(critical) + 1
    assert all('critical' in row for row in rows[1:])
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json() == before


def test_inventory_sort_filter_and_master_detail(page, live_app):
    start(page, live_app)
    open_view(page, 'Assets')
    page.locator('#view-sort').select_option('name')
    names = page.locator('.inventory-table td:first-child button').all_text_contents()
    assert names == sorted(names)
    page.locator('#view-filter').select_option('SUBDOMAIN')
    expect(page.locator('.inventory-table tbody tr')).to_have_count(2)
    page.locator('.inventory-table td:first-child button').first.click()
    expect(page.locator('#details-panel')).to_be_visible()
    expect(page.locator('#details-content')).to_contain_text('Evidence')
    page.locator('#close-details').click()
    page.locator('#view-search').fill('no-such-saved-asset')
    expect(page.locator('.inventory-table')).to_contain_text('No assets matched')
    page.locator('[data-action="clear-filter"]').click()
    expect(page.locator('.inventory-table tbody tr')).to_have_count(len(names))


def test_graph_filters_preserve_renderer_and_saved_graph(page, live_app):
    start(page, live_app)
    before = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}/graph').json()
    open_view(page, '2D Explorer')
    page.locator('.graph-filter-disclosure summary').click()
    page.locator('#graph-membership').select_option('member')
    page.wait_for_function("""async () => {
        const {state}=await import(document.querySelector('script[src*="main.js"]').src);
        const ids = new Set(state.enriched.paths.flatMap(p=>p.node_ids));
        return state.visibleNodeIds.size === ids.size;
    }""")
    page.locator('#graph-evidence-filter').fill('no-such-saved-evidence')
    page.wait_for_function("""async () => {
        const {state}=await import(document.querySelector('script[src*="main.js"]').src);
        return state.visibleNodeIds.size === 0;
    }""")
    page.locator('[data-action="clear-graph"]').click()
    page.wait_for_function("""async () => {
        const {state}=await import(document.querySelector('script[src*="main.js"]').src);
        return state.visibleNodeIds.size === state.enriched.nodes.length;
    }""")
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}/graph').json() == before


def test_report_type_updates_description_and_download(page, live_app):
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    open_view(page, "Reports")
    picker = page.get_by_label('Report type')
    picker.select_option('technical')
    expect(page.locator('#report-download')).to_have_text('Download technical PDF')
    expect(page.locator('#report-description')).to_contain_text('evidence')
    picker.select_option('executive')
    expect(page.locator('#report-download')).to_have_text('Download executive PDF')
    expect(page.locator('#report-description')).to_contain_text('management')


def test_scan_dialog_focus_and_reported_stages(page, live_app):
    start(page, live_app)
    page.locator('#btn-start-scan').click()
    expect(page.locator('#modal-domains')).to_be_focused()
    page.locator('#close-scan-modal').focus()
    page.keyboard.press('Shift+Tab')
    expect(page.locator('#btn-confirm-scan')).to_be_focused()
    page.keyboard.press('Tab')
    expect(page.locator('#close-scan-modal')).to_be_focused()
    page.keyboard.press('Escape')
    expect(page.locator('#scan-modal')).to_be_hidden()
    expect(page.locator('#btn-start-scan')).to_be_focused()
    page.route('**/api/scan/start', lambda route: route.fulfill(json={'jobs':[{'job_id':999,'domain':'example.test'}]}))
    page.route('**/api/jobs/999', lambda route: route.fulfill(json={
        'id':999,'status':'RUNNING','progress':55,'message':'[scan] 1/3 example.test',
        'created_at':'2026-10-16T12:00:00+00:00','updated_at':'2026-10-16T12:01:12+00:00',
    }))
    page.locator('#btn-start-scan').click()
    page.locator('#modal-domains').fill('example.test')
    page.locator('#btn-confirm-scan').click()
    expect(page.locator('.scan-stage-list [aria-current="step"]')).to_have_text('Service & TLS checks', timeout=15000)
    expect(page.locator('.scan-stage-list span')).to_have_count(1)
    expect(page.locator('.scan-job-track')).to_have_attribute('aria-valuenow','55')
    expect(page.locator('.scan-job-timing')).to_contain_text('1m 12s')


@pytest.mark.parametrize('width,height', [(1920,1080),(1366,768),(1440,900),(1536,864)])
def test_major_views_at_supported_desktop_sizes(page, live_app, width, height):
    page.set_viewport_size({'width':width,'height':height})
    start(page, live_app)
    artifacts=Path(__file__).resolve().parents[2]/'test-artifacts'/'workspace-redesign'
    artifacts.mkdir(parents=True,exist_ok=True)
    for view in ['Overview','Assets','Services','Vulnerabilities','Findings','Paths','2D Explorer','3D Explorer','Prioritized Fixes','Path Impact','AI Analysis','History','Reports']:
        open_view(page,view)
        expect(page.locator('#dashboard-content h1')).to_be_visible()
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        assert page.locator('#dashboard-content').evaluate('(el)=>el.scrollWidth <= el.clientWidth+1')
        nav=page.locator('.workspace-nav').bounding_box()
        content=page.locator('#inspector').bounding_box()
        assert nav['x']+nav['width'] <= content['x']+1
        if view in ['Overview','Assets','Paths','Reports']:
            page.screenshot(path=str(artifacts/f'{view.lower()}-{width}.png'))
