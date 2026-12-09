"""Browser-observed patch defects; deterministic snapshots remain unchanged."""

import pytest
from playwright.sync_api import expect

from tests.browser.navigation import open_view
from tests.browser.test_investigation_phase10 import rendering_state


def test_context_navigation_ids_are_unique(page, live_app):
    page.goto(live_app.url)
    expect(page.locator("#scoring-summary")).to_be_visible()
    for name in ("Paths", "Assets", "Fixes", "AI Analysis", "History", "Reports"):
        open_view(page, name)
        ids = page.locator("[id]").evaluate_all("elements => elements.map(e => e.id)")
        assert len(ids) == len(set(ids)), "Primary and contextual controls need distinct IDs"
        labelled = page.locator("#dashboard-content").get_attribute("aria-labelledby")
        assert page.locator(f'[id="{labelled}"]').count() == 1


def test_first_graph_activation_after_overview_dwell_runs_layout(page, live_app):
    from reconai.core import database
    from scripts.create_demo import assessment

    scan_id = database.save_scan(assessment(True))
    page.goto(f"{live_app.url}/#assessment={scan_id}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    # The existing layout budget expires while a first-time examiner reads Overview.
    page.wait_for_timeout(7000)
    before = rendering_state(page, "state.enriched.nodes.map(n=>[n.x,n.y,n.z])")
    open_view(page, "3D Explorer")
    page.wait_for_function("""async before => {
        const {state} = await import(document.querySelector('script[src*="main.js"]').src);
        return JSON.stringify(state.enriched.nodes.map(n=>[n.x,n.y,n.z])) !== JSON.stringify(before);
    }""", arg=before, timeout=5000)
    page.wait_for_timeout(6500)
    coordinates = rendering_state(page, "state.enriched.nodes.map(n=>[n.x,n.y,n.z])")
    spans = [max(row[axis] or 0 for row in coordinates) - min(row[axis] or 0 for row in coordinates) for axis in range(3)]
    assert max(spans) > 70, f"Demo nodes remained at their crowded seed positions: {spans}"


def test_layout_feedback_is_readable_and_3d_pan_keeps_saved_scene(page, live_app):
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    open_view(page, "3D Explorer")
    page.locator("#camera-panel summary").click()
    page.locator("#layout-select").select_option("dag-lr")
    expect(page.locator(".toast").last).to_contain_text("left to right")
    page.locator("#layout-select").select_option("force")
    before = rendering_state(page, "({target:state.graph3d.controls().target.toArray(), submissions:state.graph3d.__submissions})")
    box = page.locator("#graph-3d canvas").bounding_box()
    x, y = box["x"] + box["width"] * .7, box["y"] + box["height"] * .45
    page.mouse.move(x, y)
    page.mouse.down(button="right")
    page.mouse.move(x + 70, y + 40, steps=10)
    page.mouse.up(button="right")
    after = rendering_state(page, "({target:state.graph3d.controls().target.toArray(), submissions:state.graph3d.__submissions})")
    assert before["target"] != after["target"]
    assert before["submissions"] == after["submissions"]


@pytest.mark.parametrize('width', [1440, 1024])
def test_path_playback_does_not_cover_map_key(page, live_app, width):
    page.set_viewport_size({'width': width, 'height': 1000})
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    open_view(page, "Paths")
    page.locator('.path-card [data-action="trace"]').first.click()
    expect(page.locator('#path-controls')).to_be_visible()
    key = page.locator('.map-icon-key').bounding_box()
    playback = page.locator('#path-controls').bounding_box()
    assert (key['y'] + key['height'] <= playback['y'] or playback['y'] + playback['height'] <= key['y']
            or key['x'] + key['width'] <= playback['x'] or playback['x'] + playback['width'] <= key['x']), "Map key overlaps playback"
    page.locator('.map-icon-key summary').click()
    expect(page.locator('#map-icon-key-content')).to_be_visible()


@pytest.mark.parametrize('width', [390, 1024, 1440])
def test_report_context_checkboxes_are_visible_without_sideways_scroll(page, live_app, width):
    page.set_viewport_size({'width': width, 'height': 1000})
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    open_view(page, "Reports")
    for selector in ('#report-ai', '#report-history'):
        checkbox = page.locator(selector)
        expect(checkbox).to_have_css('opacity', '1')
        expect(checkbox).to_have_css('position', 'static')
        assert checkbox.bounding_box()['width'] <= 24
        if checkbox.is_enabled():
            checkbox.check()
            expect(checkbox).to_be_checked()
        else:
            # No saved AI revision in this fixture: unavailable context stays disabled.
            expect(checkbox).to_be_disabled()
            expect(checkbox).not_to_be_checked()
    assert page.locator('#dashboard-content').evaluate('element => element.scrollLeft') == 0
    assert page.locator('#dashboard-content h1').bounding_box()['x'] >= 0
