"""Provider status transitions are presentation-only and respect reduced motion."""
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.test_ai_analyst_experience import seed_report, open_report

@pytest.mark.parametrize('width',[390,1440])
@pytest.mark.parametrize('motion',['reduce','no-preference'])
def test_provider_transition_preserves_saved_report(page,live_app,width,motion):
    identifier,_=seed_report()
    page.set_viewport_size({'width':width,'height':1000})
    page.emulate_media(reduced_motion=motion)
    status={'provider':'ollama','model':'local-fixture','usable':True,'reason':'ok'}
    page.route('**/api/ai/status',lambda route:route.fulfill(json=dict(status)))
    before=page.request.get(f'{live_app.url}/api/scan/{identifier}/ai-analysis').json()
    posts=[]
    page.on('request',lambda r:posts.append(r.url) if r.method=='POST' else None)
    open_report(page,live_app,identifier)
    card=page.get_by_role('region',name='Configured AI connection')
    expect(card).to_have_attribute('data-provider-mode','local')
    expect(card).to_contain_text('local-fixture')
    out=Path(__file__).resolve().parents[2]/'test-artifacts/website-polish-ai/after'
    out.mkdir(parents=True,exist_ok=True)
    for name in ['local','cloud','unavailable','unknown']:
        if name!='local':
            status.update(provider='deepseek' if name!='unknown' else None,model='cloud-fixture',usable=name=='cloud',reason='ok' if name=='cloud' else 'Fixture unavailable')
            card.get_by_role('button',name='Check AI provider').click()
            expect(card).to_have_attribute('data-provider-mode','unknown' if name=='unknown' else 'cloud')
            expect(card.locator('.ai-health')).to_have_text('Connected' if name=='cloud' else 'Unavailable')
            expect(card.get_by_role('button',name='Check AI provider')).to_be_focused()
        card.scroll_into_view_if_needed()
        if motion=='reduce':
            assert card.evaluate('el=>getComputedStyle(el).animationName')=='none'
        else:
            assert card.evaluate('el=>getComputedStyle(el).animationDuration')=='0.18s'
            page.wait_for_timeout(200)
        page.screenshot(path=str(out/f'{name}-{width}-{motion}.png'))
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
    assert not posts
    assert page.request.get(f'{live_app.url}/api/scan/{identifier}/ai-analysis').json()==before
