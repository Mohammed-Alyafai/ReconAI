"""Phase 8 saved output, existing Fixes display and historical replay."""
from playwright.sync_api import expect

from reconai.core import database
from tests.browser.test_dashboard import select_assessment, insights


def test_remediation_snapshot_and_existing_fixes_display(page, live_app):
    select_assessment(page, live_app)
    insights(page, 'Fixes')
    cards = page.locator('.fix-card')
    expect(cards.first).to_be_visible()
    expect(cards.first).to_contain_text('Path Impact')
    expect(cards.first).to_contain_text('Priority')
    expect(cards.first).to_contain_text('Retained paths broken')
    expect(cards.first).to_contain_text('Simulation only')
    endpoint = f'{live_app.url}/api/scan/{live_app.scan_id}/remediation'
    response = page.request.get(endpoint).json()
    stored = database.load_result(live_app.scan_id).remediation_provenance
    assert response['remediations'] == stored['remediations']
    assert response['engine_version'] == stored['engine_version']
    assert response['ranking'][0]['priority_score'] == response['remediations'][0]['priority_score']
    assert response['remediations'][0]['broken_paths']
    page.reload()
    assert page.request.get(endpoint).json() == response


def test_legacy_phase7_remediation_simulation_is_explicit(page, live_app):
    with database.get_conn() as conn:
        conn.execute('UPDATE scans SET remediation_provenance=NULL WHERE id=?', (live_app.scan_id,))
    select_assessment(page, live_app)
    payload = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}/remediation').json()
    assert payload['historical_snapshot_absent']
    assert payload['snapshot_basis'] == 'CURRENT_MODEL_SIMULATION'
    assert payload['remediations'][0]['graph_engine_version'] == 'paths-1'
