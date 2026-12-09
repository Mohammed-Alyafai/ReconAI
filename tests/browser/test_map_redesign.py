"""Dedicated map layout and preserved local graph interactions."""
import os
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.navigation import open_view

@pytest.mark.parametrize('width', [390, 1440, 1920])
def test_map_workspace_and_controls(page, live_app, width):
    page.set_viewport_size({'width':width,'height':1000})
    page.goto(live_app.url)
    page.get_by_role('button', name='example.test', exact=True).click()
    expect(page.get_by_role('heading', name='Assessment overview', exact=True)).to_be_visible()
    before=page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    open_view(page,'Explorer')
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    stage=os.environ.get('RECONAI_MAP_CAPTURE','after')
    out=Path(__file__).resolve().parents[2]/'test-artifacts/ui-redesign-phase10'/stage
    out.mkdir(parents=True,exist_ok=True)
    page.locator('#btn-fit').click()
    page.wait_for_timeout(1800)
    page.screenshot(path=str(out/f'map-{width}.png'))
    if stage=='before':
        return
    expect(page.locator('#domain-workspace-title')).to_contain_text('example.test')
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.locator('#graph-3d canvas').bounding_box()['width'] >= width * .45
    page.locator('#btn-2d').click()
    expect(page.locator('#graph-2d canvas')).to_be_visible()
    page.locator('#btn-3d').click()
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    page.locator('.map-icon-key summary').click()
    expect(page.locator('#map-icon-key-content')).to_be_visible()
    page.locator('.map-icon-key summary').click()
    if page.locator('button[data-mobile-panel=intelligence]').is_visible():
        page.locator('button[data-mobile-panel=intelligence]').click()
    page.locator('details.investigation-advanced > summary').click()
    page.locator('#graph-node-type').select_option('SERVICE')
    expect(page.locator('#graph-visible-count')).to_contain_text('shown')
    page.get_by_role('button',name='Reset selection & filters',exact=True).click()
    open_view(page,'Paths')
    page.locator('.path-card [data-action="trace"]').first.click()
    expect(page.locator('#path-detail')).to_contain_text('Hypothesis')
    open_view(page,'Overview')
    expect(page.locator('#domain-scan-select')).to_have_value(str(live_app.scan_id))
    expect(page.get_by_role('heading', name='Assessment overview', exact=True)).to_be_visible()
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before


def test_map_camera_fullscreen_and_node_evidence(page, live_app):
    page.goto(live_app.url)
    page.get_by_role('button', name='example.test', exact=True).click()
    expect(page.get_by_role('heading', name='Assessment overview', exact=True)).to_be_visible()
    open_view(page,'Explorer')
    page.locator('#camera-panel summary').click()
    page.locator('[data-camera="top"]').focus()
    page.keyboard.press('Enter')
    expect(page.locator('[data-camera="top"]')).to_have_class('active')
    page.locator('#camera-fullscreen').click()
    page.wait_for_function('() => document.fullscreenElement !== null')
    assert page.locator('#graph-3d').evaluate('el => el.clientWidth') == page.locator('#graph-container').evaluate('el => el.clientWidth')
    page.evaluate('document.exitFullscreen()')
    page.wait_for_function('() => document.fullscreenElement === null')
    page.locator("#camera-panel summary").click()
    # Project a visible saved node to screen coordinates and click the real canvas.
    target = page.wait_for_function("""async () => {
      const {state} = await import(document.querySelector('script[src*="main.js"]').src);
      const graph = state.graph3d, canvas = graph.renderer().domElement;
      const box = canvas.getBoundingClientRect();
      for (const n of graph.graphData().nodes) {
        if (!n.__group?.visible) continue;
        const pt = graph.graph2ScreenCoords(n.x, n.y, n.z);
        const x = box.left + pt.x, y = box.top + pt.y;
        if (document.elementFromPoint(x,y) === canvas) return {x,y};
      }
    }""").json_value()
    page.mouse.click(target["x"], target["y"])
    expect(page.locator(".context-intelligence [data-context-clear]")).to_be_visible()
