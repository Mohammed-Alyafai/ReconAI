"""Saved-scan race, deep-link, reload and failure recovery acceptance."""
import pytest
from playwright.sync_api import expect
from reconai.core import database
from scripts.create_demo import assessment


def test_slow_previous_graph_cannot_replace_new_selection(page, live_app):
    other = database.save_scan(assessment())
    pending=[]
    page.route(f'**/api/scan/{live_app.scan_id}/graph', lambda route: pending.append(route))
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section=explorer')
    expect(page.locator('#scan-list .scan-item')).to_have_count(3)
    page.locator('#btn-open-assessments').click()
    page.locator(f'a[href="#assessment={other}&section=paths"]').click()
    expect(page.locator('#workspace-assessment-id')).to_have_text(f'#{other}')
    expect(page.locator('.path-card').first).to_be_visible()
    assert pending
    pending[0].continue_()
    expect(page.locator('#workspace-assessment-id')).to_have_text(f'#{other}')
    page.reload()
    expect(page.locator('#workspace-assessment-id')).to_have_text(f'#{other}')
    expect(page.locator('.path-card').first).to_be_visible()
    assert page.request.get(f'{live_app.url}/api/scan/{other}').json()['id']==other


def test_graph_request_failure_is_visible_and_retry_recovers(page, live_app):
    url=f'**/api/scan/{live_app.scan_id}/graph'
    page.route(url,lambda route:route.fulfill(status=503,json={"error":"Isolated graph read failure"}))
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section=explorer')
    expect(page.get_by_role('heading',name='Some assessment data could not load')).to_be_visible()
    expect(page.locator('.load-error')).to_contain_text('Isolated graph read failure')
    page.unroute(url)
    page.get_by_role('button',name='Retry assessment',exact=True).click()
    expect(page.locator('#workbench')).to_be_visible()
    expect(page.locator('#graph-3d canvas')).to_be_visible()

@pytest.mark.parametrize("panel", ["graph", "summary", "remediation"])
def test_overview_evidence_opens_while_panel_is_pending(page, live_app, panel):
    held = []
    page.route(f"**/api/scan/{live_app.scan_id}/{panel}", lambda route: held.append(route))
    page.goto(live_app.url)
    with page.expect_response(lambda res: res.url.endswith(f"/api/scan/{live_app.scan_id}")):
        page.get_by_role("button", name="example.test", exact=True).click()
    try:
        evidence = page.get_by_role("button", name="Inspect risk evidence")
        expect(evidence).to_be_visible(timeout=1800)
        assert held
        evidence.click()
        expect(page.locator("#details-panel")).to_be_visible()
        expect(page.locator("#domain-scan-select")).to_have_value(str(live_app.scan_id))
    finally:
        for route in held:
            route.continue_()
    expect(page.locator("#details-panel")).to_be_visible()
