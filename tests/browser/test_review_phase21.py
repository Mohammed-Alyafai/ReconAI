"""Two recorded synthetic browser walkthroughs, not human presenter rehearsals."""
import json
from pathlib import Path
import time
import pytest
from playwright.sync_api import expect
from reconai.core import database, governance
from reconai.ai.analysis import generate_analysis
from scripts.create_demo import assessment, OfflineProvider
from tests.browser.navigation import open_view
from tests.browser.test_team_phase19 import login

pytestmark=pytest.mark.real_identity
OUTPUT=Path(__file__).resolve().parents[2]/'output/phase21'


@pytest.mark.parametrize('take',[1,2])
def test_recorded_review_walkthrough(browser,live_app,take):
    OUTPUT.mkdir(parents=True,exist_ok=True)
    governance.create_user('handoff-admin','synthetic-team-test-password','admin')
    owner=governance.create_user('handoff-owner','synthetic-team-test-password','analyst')
    baseline=database.save_scan(assessment())
    current=database.save_scan(assessment(True))
    outcome=generate_analysis(database.dict_to_result(database.get_scan(current)),provider=OfflineProvider())
    database.save_ai_outcome(current,outcome.as_dict())
    before=database.get_scan(current)
    context=browser.new_context(viewport={'width':1440,'height':900},
        record_video_dir=str(OUTPUT/'video-raw'),record_video_size={'width':1440,'height':900})
    context.route('**/*',lambda route:route.continue_() if route.request.url.startswith(live_app.url+'/') else route.abort())
    page=context.new_page()
    started=time.perf_counter()
    checkpoints=[]
    try:
        page.set_content('<body style="background:#102d32;color:#e7f3ec;font:36px system-ui;padding:90px"><h1>ReconAI review walkthrough</h1><p>Automated browser recording - synthetic assessments</p><p>Saved deterministic fallback. No live scan or model call.</p></body>')
        page.wait_for_timeout(2500)
        login(page,live_app.url,'handoff-admin')
        page.goto(live_app.url+f'/#assessment={current}&section=overview')
        expect(page.locator('#scoring-summary')).to_be_visible()
        for title in ('Overview','Assets','Paths','Fixes','AI Analysis','History','Reports'):
            open_view(page,title)
            page.wait_for_timeout(1800)
            assert page.locator('#dashboard-content').is_visible()
            checkpoints.append({'view':title,'elapsed_seconds':round(time.perf_counter()-started,2)})
            if take==1:
                page.screenshot(path=str(OUTPUT/f'demo-{title.lower().replace(" ","-")}.png'))
        for kind in ('executive','technical'):
            response=page.request.get(live_app.url+f'/api/scan/{current}/report?type={kind}&include_ai=1&ai_revision=1&include_history=1&baseline={baseline}')
            assert response.status==200
            if take==1:
                (OUTPUT/f'Synthetic-Demo-{kind.title()}-Report.pdf').write_bytes(response.body())
        page.goto(live_app.url+f'/team?target=demo.example.test&assessment={current}')
        expect(page.get_by_role('heading',name='Team Work',exact=True)).to_be_visible()
        card=page.locator('.team-card').first
        card.get_by_label('Owner',exact=True).select_option(str(owner))
        card.get_by_label('Work status',exact=True).select_option('ASSIGNED')
        card.get_by_label('Handoff note',exact=True).fill('Synthetic demo: review saved evidence before reassessment.')
        card.get_by_role('button',name='Save handoff').click()
        expect(page.locator('.team-success')).to_be_visible()
        page.wait_for_timeout(2500)
        if take==1:
            page.screenshot(path=str(OUTPUT/'demo-team.png'))
        assert database.get_scan(current)==before
        saved=database.get_ai_outcome(current)
        assert saved['source']=='fallback'
        (OUTPUT/f'automated-walkthrough-{take}.json').write_text(json.dumps({
            'provenance':'Automated synthetic browser walkthrough; not human rehearsal or live scanning.',
            'duration_seconds':round(time.perf_counter()-started,2),'baseline_id':baseline,'assessment_id':current,
            'assessment_uid':before['assessment_uid'],'ai_source':saved['source'],
            'saved_evidence_unchanged':True,'checkpoints':checkpoints},indent=2),encoding='utf-8')
    finally:
        video=page.video
        context.close()
        video.save_as(str(OUTPUT/f'ReconAI-Automated-Synthetic-Walkthrough-{take}.webm'))

