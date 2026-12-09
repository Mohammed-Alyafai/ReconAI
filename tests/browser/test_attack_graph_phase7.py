"""Typed graph API and existing canvas compatibility through real local HTTP."""

from playwright.sync_api import expect

from reconai.core import database
from tests.browser.test_dashboard import insights
from tests.test_attack_graph_phase7 import sample


def test_typed_cve_route_preserves_canvas_and_stable_snapshot(page, live_app):
    result = sample()
    scan_id = database.save_scan(result)
    page.goto(f"{live_app.url}/#assessment={scan_id}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    expect(page.locator("#domain-scan-select")).to_have_value(str(scan_id))
    insights(page, 'Paths')
    page.locator('.path-card [data-action="trace"]').first.click()
    expect(page.locator('#path-detail')).to_contain_text('Hypothesis')
    expect(page.locator('.validation-checklist')).to_be_visible()
    payload = page.request.get(f'{live_app.url}/api/scan/{scan_id}/graph').json()
    route = payload['paths'][0]
    assert payload['engine_version'] == 'paths-1'
    assert len(route['ordered_steps']) == 3
    assert route['steps'][0]['from'] == 'internet'
    assert route['mitre_mappings'][0]['technique_id'] == 'T1190'
    assert route['path_id'] == result.graph_provenance['paths'][0]['path_id']
    page.reload()
    replay = page.request.get(f'{live_app.url}/api/scan/{scan_id}/graph').json()
    assert replay['paths'] == payload['paths']
    scoring = page.request.get(f'{live_app.url}/api/scan/{scan_id}/summary').json()['scoring']
    assert scoring['path_context_used'] is False


def test_missing_historical_paths_remain_explicitly_absent(page, live_app):
    import importlib
    web = importlib.import_module('web.app')
    with database.get_conn() as conn:
        conn.execute('UPDATE scans SET graph_provenance=NULL WHERE id=?', (live_app.scan_id,))
    web.build_cached_graph.cache_clear()
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    expect(page.locator("#domain-scan-select")).to_have_value(str(live_app.scan_id))
    insights(page, 'Paths')
    expect(page.locator('.path-card')).to_have_count(0)
    payload = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}/graph').json()
    assert payload['available'] is False
    assert payload['paths'] == []
    assert payload['completeness']['historical_paths_absent']
