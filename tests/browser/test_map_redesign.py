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
    expect(page.locator('#scoring-summary')).to_be_visible()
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
    expect(page.locator('#map-context-header #workspace-target')).to_contain_text('example.test')
    expect(page.locator('.map-introduction')).to_be_visible()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    if width>=1440:
        assert page.locator('#workbench').bounding_box()['width'] > width-240
    page.locator('#btn-2d').click()
    expect(page.locator('#graph-2d canvas')).to_be_visible()
    page.locator('#btn-3d').click()
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    page.locator('.map-icon-key summary').click()
    expect(page.locator('#map-icon-key-content')).to_be_visible()
    page.locator('.map-icon-key summary').click()
    page.locator('#graph-node-type').select_option('SERVICE')
    expect(page.locator('#graph-visible-count')).to_contain_text('shown')
    page.get_by_role('button',name='Reset selection & filters',exact=True).click()
    page.locator('.path-card [data-action="trace"]').first.click()
    expect(page.locator('#path-detail')).to_contain_text('Hypothesis')
    open_view(page,'Overview')
    expect(page.locator('#inspector #workspace-target')).to_contain_text('example.test')
    expect(page.locator('#scoring-summary')).to_be_visible()
    assert page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()==before


def test_map_camera_fullscreen_and_node_evidence(page, live_app):
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    open_view(page,'Explorer')
    page.locator('[data-camera="top"]').focus()
    page.keyboard.press('Enter')
    expect(page.locator('[data-camera="top"]')).to_have_class('active')
    page.get_by_role('button',name='Fullscreen graph',exact=True).click()
    page.wait_for_function('() => document.fullscreenElement !== null')
    assert page.locator('#graph-3d').evaluate('el => el.clientWidth') == page.locator('#graph-container').evaluate('el => el.clientWidth')
    page.evaluate('document.exitFullscreen()')
    page.wait_for_function('() => document.fullscreenElement === null')
    identifier=page.evaluate("""async () => {
      const {state}=await import(document.querySelector('script[src*="main.js"]').src);
      const node=state.enriched.nodes[0];
      state.graph3d.onNodeClick()(node);
      return node.id;
    }""")
    expect(page.locator('#details-panel')).to_be_visible()
    expect(page.locator('#details-content')).to_contain_text(identifier)
    page.keyboard.press('Escape')
    expect(page.locator('#details-panel')).to_be_hidden()
