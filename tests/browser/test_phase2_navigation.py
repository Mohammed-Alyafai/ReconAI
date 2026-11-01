"""Retired Team Work entry and assessment-specific destination journeys."""
import re
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.test_team_phase19 import prepare, login
from reconai.core import database
pytestmark = pytest.mark.real_identity

@pytest.mark.parametrize("username", ["handoff-admin", "handoff-viewer"])
def test_retired_team_redirect_preserves_evidence(page, live_app, username):
    _, _, _, scan, before = prepare()
    login(page, live_app.url, username)
    expect(page.locator('a[href="/team"]')).to_have_count(0)
    page.goto(live_app.url + '/team?target=demo.example.test')
    page.wait_for_url(live_app.url + '/#section=overview')
    expect(page.locator('.team-card')).to_have_count(0)
    assert database.get_scan(scan) == before


def test_assessment_shortcuts_open_correct_saved_views(page, live_app):
    prepare()
    login(page, live_app.url, 'handoff-admin')
    expect(page.locator('#scoring-summary')).to_be_visible()
    for section in ['explorer', 'paths', 'overview']:
        page.locator('#btn-open-assessments').click()
        link = page.locator(f'[data-assessment-view="{section}"]').first
        target = link.get_attribute('href').split('assessment=')[1].split('&')[0]
        link.click()
        expect(page.locator('#workspace-assessment-id')).to_have_text('#' + target)
        expect(page.locator('body')).to_have_attribute('data-section', section)
        expect(page.locator('#sidebar')).not_to_have_class(re.compile('drawer-open'))
    page.reload()
    expect(page.locator('#workspace-assessment-id')).to_have_text('#' + target)
    page.screenshot(path=str(Path(__file__).resolve().parents[2] / 'test-artifacts/phase2-navigation-repair/assessment-shortcuts.png'))
