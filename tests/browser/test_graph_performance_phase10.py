"""Reproducible local synthetic graph review; timings are observations, not SLAs."""

from tests.browser.navigation import open_view
import json
import time
from pathlib import Path

import pytest
from playwright.sync_api import expect

ARTIFACTS = Path(__file__).resolve().parents[2] / 'test-artifacts' / 'phase10'


@pytest.mark.parametrize('extra_nodes', [0, 300, 1200], ids=['small', 'medium', 'large'])
def test_synthetic_graph_review(page, live_app, extra_nodes):
    page.set_default_timeout(30000)
    base = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()
    graph = base['graph_provenance']['graph']
    anchor = graph['nodes'][0]['node_id']
    for index in range(extra_nodes):
        nid=f'N-synthetic-{index}'
        graph['nodes'].append({'node_id':nid,'type':['SERVICE','IP_ADDRESS','TECHNOLOGY'][index%3],
            'label':f'Synthetic {index}', 'confidence':'UNKNOWN','confidence_value':0,'evidence_refs':[]})
        graph['edges'].append({'edge_id':f'E-synthetic-{index}','source':anchor,'target':nid,
            'type':'RELATED_TO','reason':'Synthetic performance fixture only','confidence':'UNKNOWN','evidence_refs':[]})
    page.route(f'**/api/scan/{live_app.scan_id}',lambda route:route.fulfill(json=base))
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    started=time.perf_counter()
    submissions=page.evaluate("""async () => {
        const {state}=await import(document.querySelector('script[src*="main.js"]').src);return state.graph3d.__submissions;
    }""")
    open_view(page, 'Explorer')
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    page.wait_for_function("""async () => {
        const {state}=await import(document.querySelector('script[src*="main.js"]').src);
        return state.enriched.nodes.every(n=>n.__group);
    }""")
    initial_ms=round((time.perf_counter()-started)*1000,2)
    metrics=page.evaluate("""async () => {
        const {state}=await import(document.querySelector('script[src*="main.js"]').src);
        const graph=state.graph3d, submissions=graph.__submissions;
        const frames=[];let previous=performance.now();
        await new Promise(resolve=>{let count=0;function frame(now){frames.push(now-previous);previous=now;if(++count<40)requestAnimationFrame(frame);else resolve();}requestAnimationFrame(frame);});
        const group=state.enriched.nodes[0].__group;
        const start=performance.now();document.querySelector('.path-card [data-action="trace"]').click();
        await new Promise(resolve=>requestAnimationFrame(resolve));
        return {cooldown_ticks:graph.cooldownTicks(),cooldown_time:graph.cooldownTime(),
            selection_ms:performance.now()-start,selection_rebuilt_scene:group!==state.enriched.nodes[0].__group,
            selection_resubmitted_topology:submissions!==graph.__submissions,
            frame_mean_ms:frames.reduce((a,b)=>a+b,0)/frames.length,frame_max_ms:Math.max(...frames)};
    }""")
    assert metrics['cooldown_ticks'] == 150
    assert not metrics['selection_rebuilt_scene']
    assert not metrics['selection_resubmitted_topology']
    # Observe settled simulation without requiring a hardware-dependent frame rate.
    page.wait_for_timeout(6500)
    settled=page.evaluate("""async () => {
        const {state}=await import(document.querySelector('script[src*="main.js"]').src);
        const before=state.enriched.nodes.map(n=>[n.x,n.y,n.z]);
        await new Promise(resolve=>setTimeout(resolve,200));
        return JSON.stringify(before)===JSON.stringify(state.enriched.nodes.map(n=>[n.x,n.y,n.z]));
    }""")
    assert settled
    started=time.perf_counter()
    page.locator('#btn-open-assessments').click()
    page.get_by_label('Entry points only').check()
    page.wait_for_timeout(300)
    filter_ms=round((time.perf_counter()-started)*1000,2)
    page.locator('#drawer-close-assessments').click()
    assert submissions == page.evaluate("""async () => {
        const {state}=await import(document.querySelector('script[src*="main.js"]').src);return state.graph3d.__submissions;
    }""")
    report={'fixture':'synthetic local browser review','nodes':len(graph['nodes']),'edges':len(graph['edges']),
        'initial_view_ms':initial_ms,'filter_action_ms_including_300ms_observation':filter_ms,
        'settled_positions':settled,'filter_resubmitted_topology':False,**metrics,'renderer':'Chromium SwiftShader; not enterprise-scale qualification'}
    ARTIFACTS.mkdir(parents=True,exist_ok=True)
    name={0:'small',300:'medium',1200:'large'}[extra_nodes]
    (ARTIFACTS/f'performance-{name}.json').write_text(json.dumps(report,indent=2))
    page.screenshot(path=str(ARTIFACTS/f'performance-{name}.png'))
