from pathlib import Path
import pytest
from playwright.sync_api import expect
from reconai.core import database

ROOT=Path(__file__).resolve().parents[2]
SOURCE=ROOT/'test-artifacts/readiness-fixes/final-scan/real-scan.sqlite3'
REAL_RESULT=database.load_result(1,SOURCE) if SOURCE.exists() else None
REAL_AI=database.get_ai_outcome(1,SOURCE) if SOURCE.exists() else None
pytestmark=pytest.mark.skipif(not SOURCE.exists(),reason='Explicit real acceptance artifact required')

def test_real_saved_assessment_maps_and_reports(page,live_app):
    result=REAL_RESULT.model_copy(deep=True)
    ai=REAL_AI
    sid=database.save_scan(result)
    database.save_ai_outcome(sid,ai)
    page.goto(f'{live_app.url}/#assessment={sid}&section=explorer')
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    page.locator('#btn-2d').click()
    expect(page.locator('#graph-2d canvas')).to_be_visible()
    page.locator('#show-domain-paths').click()
    expect(page.locator('.path-card')).to_have_count(0)
    page.screenshot(path=str(ROOT/'test-artifacts/readiness-fixes/final-scan/real-map.png'),full_page=True)
    page.reload()
    stored=page.request.get(f'{live_app.url}/api/scan/{sid}/ai-analysis').json()
    assert stored['source']=='llm' and stored['provider']=='nvidia'
    page.locator('[data-domain-nav="reports"]').click()
    expect(page.locator('#report-download')).to_be_visible()
    page.screenshot(path=str(ROOT/'test-artifacts/readiness-fixes/final-scan/real-reports.png'),full_page=True)
