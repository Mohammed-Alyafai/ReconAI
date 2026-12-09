"""Assessments drawer consistency and readable detail-page layout."""
import os
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize("width", [390, 1440])
def test_assessments_theme_and_page_layout(page, live_app, width):
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    out = Path(__file__).resolve().parents[2] / 'test-artifacts/phase3-theme-repair'
    for view in ['Overview', 'Findings', 'Reports']:
        open_view(page, view)
        expect(page.locator('#dashboard-content h1')).to_be_visible()
        page.locator('#btn-open-assessments').click()
        expect(page.locator('#sidebar')).to_be_visible()
        page.screenshot(path=str(out / f'{os.environ.get("THEME_CAPTURE", "after")}-{view.lower()}-{width}.png'))
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        assert page.locator('#sidebar').evaluate('el => getComputedStyle(el).colorScheme') == 'light'
        assert page.locator('#sidebar .drawer-heading').evaluate('el => getComputedStyle(el).backgroundColor') == 'rgb(251, 250, 247)'
        expect(page.locator('#sidebar .filter-section')).to_be_hidden()
        assert page.locator('#scan-list').evaluate('el => getComputedStyle(el).maxHeight') == 'none'
        page.locator('#drawer-close-assessments').click()
