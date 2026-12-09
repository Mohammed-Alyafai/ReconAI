"""Connected UX over unchanged saved assessment contracts."""
import pytest
from playwright.sync_api import expect

from tests.browser.navigation import open_view
from tests.browser.test_investigation_phase10 import rendering_state


def ready(page, live_app):
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()


def test_optional_guide_preserves_five_primary_areas(page, live_app):
    ready(page, live_app)
    assert page.locator('[data-primary]').count() == 5
    page.locator('#investigation-guide summary').click()
    guide = page.get_by_role('navigation', name='Guided investigation')
    for label, section in [('Exposure', 'findings'), ('Attack Path', 'paths'), ('Remediate', 'fixes'), ('Report', 'reports'), ('Posture', 'overview')]:
        guide.get_by_role('button', name=label, exact=False).click()
        assert rendering_state(page, 'state.dashboardTab') == section
        expect(guide.locator('[aria-current="step"]')).to_contain_text(label)
    page.locator('#investigation-guide summary').click()
    expect(guide).to_be_hidden()
    open_view(page, 'Services')
    expect(guide).to_be_hidden()
    expect(page.locator('.service-record').first).to_be_visible()


def test_context_survives_navigation_but_clears_between_assessments(page, live_app):
    ready(page, live_app)
    page.get_by_role('button', name='Inspect risk evidence', exact=True).click()
    expect(page.locator('#details-panel')).to_contain_text('Why this matters')
    context = page.locator('#investigation-context')
    expect(context).to_be_visible()
    previous = context.inner_text()
    open_view(page, 'AI Analysis')
    expect(page.locator('#details-panel')).to_be_hidden()
    assert context.inner_text() == previous
    context.locator('[data-object]').click()
    expect(page.locator('#details-panel')).to_be_visible()
    page.get_by_role('button', name='Close details', exact=True).click()
    page.locator('#btn-open-assessments').click()
    page.locator('.scan-item[data-id="1"]').click()
    expect(page.locator('#investigation-context')).to_be_hidden()


def test_saved_relationship_journey_and_authority_unchanged(page, live_app):
    ready(page, live_app)
    saved = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    posts = []
    page.on('request', lambda r: posts.append(r.url) if r.method == 'POST' else None)
    page.get_by_role('button', name='Inspect risk evidence', exact=True).click()
    expect(page.locator('#details-panel')).to_contain_text('Assessment')
    ap = page.locator('[data-open-ap]').first.get_attribute('data-open-ap')
    rm = page.locator('[data-open-rm]').first.get_attribute('data-open-rm')
    page.locator('[data-open-ap]').first.click()
    expect(page.locator('#investigation-context')).to_contain_text(ap)
    expect(page.locator('.selected-path-detail')).to_contain_text('Why this matters')
    open_view(page, '2D Explorer')
    expect(page.locator('#investigation-context')).to_contain_text(ap)
    open_view(page, 'Fixes')
    page.locator(f'[data-object="fix"][data-id="{rm}"]').click()
    expect(page.locator('#details-panel')).to_contain_text('Why this matters')
    expect(page.locator('#details-panel')).to_contain_text('Related finding evidence')
    page.locator('#details-content [data-action="impact"]').click()
    expect(page.locator('#investigation-context')).to_contain_text(rm)
    for view in ('AI Analysis', 'History', 'Reports'):
        open_view(page, view)
        expect(page.locator('#investigation-context')).to_contain_text(rm)
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json() == saved
    assert not posts


def test_grouped_search_keyboard_and_escape(page, live_app):
    ready(page, live_app)
    search = page.locator('#graph-search')
    search.fill('api.example.test')
    results = page.locator('#investigation-search-results')
    expect(results.get_by_role('heading', name='Assets', exact=True)).to_be_visible()
    expect(results.get_by_role('heading', name='Vulnerabilities', exact=True)).to_be_visible()
    expect(results.get_by_role('heading', name='Findings', exact=True)).to_be_visible()
    search.press('ArrowDown')
    expect(results.locator('[data-hit]').first).to_be_focused()
    results.locator('[data-hit]').first.press('ArrowDown')
    expect(results.locator('[data-hit]').nth(1)).to_be_focused()
    results.locator('[data-hit]').nth(1).press('Escape')
    expect(results).to_be_hidden()
    expect(search).to_be_focused()
    expect(search).to_have_attribute('aria-expanded', 'false')
    for kind, query in [('path', 'AP-'), ('fix', 'RM-')]:
        search.fill(query)
        expect(results.locator('[data-hit]').first).to_be_visible()
        search.press('ArrowDown')
        results.locator('[data-hit]').first.press('Enter')
        expect(results).to_be_hidden()
        assert rendering_state(page, 'state.investigationContext.kind') == kind


@pytest.mark.parametrize('width', [1440, 1024, 390])
def test_guide_context_focus_and_evidence_fit_viewport(page, live_app, width):
    page.set_viewport_size({'width': width, 'height': 1000})
    ready(page, live_app)
    page.get_by_role('button', name='Inspect risk evidence', exact=True).click()
    panel = page.locator('#details-panel')
    expect(panel.get_by_role('navigation', name='Investigation breadcrumb')).to_be_visible()
    expect(panel).to_contain_text('Assessment')
    assert panel.evaluate('el => el.scrollWidth <= el.clientWidth + 1')
    page.get_by_role('button', name='Close details', exact=True).click()
    context = page.locator('#investigation-context')
    assert context.evaluate('el => el.scrollWidth <= el.clientWidth + 1')
    context.get_by_role('button', name='Clear investigation context').click()
    expect(context).to_be_hidden()


def test_missing_confidence_is_unknown_and_not_a_numeric_bar(page, live_app):
    ready(page, live_app)
    # A presentation-only missing field fixture; no saved data or model changes.
    page.evaluate("""async () => {
      const {state}=await import(document.querySelector('script[src*="main.js"]').src);
      state.scanRecord.findings[0].confidence=null;
    }""")
    open_view(page, 'Findings')
    page.locator('.finding-card [data-object]').first.click()
    expect(page.locator('#details-panel')).to_contain_text('UNKNOWN evidence confidence')
    expect(page.locator('#details-panel')).not_to_contain_text('null%')
    expect(page.locator('#details-panel .confidence-track')).to_have_count(0)



def test_ai_live_connection_is_separate_from_saved_output(page, live_app):
    ready(page, live_app)
    open_view(page, 'AI Analysis')
    connection = page.get_by_role('region', name='Configured AI connection')
    expect(connection).to_contain_text('Unavailable')
    expect(connection).to_contain_text('Model intentionally offline')
    expect(connection.get_by_role('button', name='Check AI provider')).to_be_visible()
    expect(page.locator('.ai-source-badge')).to_contain_text('NO MODEL RESPONSE')
    expect(page.locator('.llm-response')).to_contain_text('No saved AI analysis')
    connection.get_by_role('button', name='Check AI provider').click()
    expect(connection).to_contain_text('Unavailable')
