"""Saved AI navigation must not trigger generation or alter evidence."""
from pathlib import Path
import pytest
from playwright.sync_api import expect
from tests.browser.test_ai_analyst_experience import seed_report, open_report

@pytest.mark.parametrize('width',[390,768,1440])
def test_saved_topics_source_and_evidence_focus(page,live_app,width):
    identifier,_=seed_report()
    page.set_viewport_size({'width':width,'height':1000})
    before=page.request.get(f'{live_app.url}/api/scan/{identifier}').json()
    posts=[]
    page.on('request',lambda request:posts.append(request.url) if request.method=='POST' else None)
    open_report(page,live_app,identifier)
    expect(page.locator('.ai-answer-source')).to_have_count(9)
    for label in page.locator('.ai-answer-source').all_text_contents():
        assert 'engine fallback' in label
    expect(page.get_by_role('complementary',name='Saved analysis context')).to_be_visible()
    out=Path(__file__).resolve().parents[2]/'test-artifacts/ui-redesign-phase8/after'
    out.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(out/f'ai-summary-{width}.png'))
    page.get_by_role('button',name='Biggest risks',exact=True).click()
    expect(page.locator('#analyst-section-3')).to_be_focused()
    expect(page.locator('#analyst-section-3')).to_be_in_viewport()
    opener=page.locator('#analyst-section-3 [data-object="finding"]').first
    opener.click()
    expect(page.locator('#close-details')).to_be_focused()
    expect(page.locator('#details-panel')).to_contain_text('CVE-2026-1111')
    page.screenshot(path=str(out/f'ai-evidence-{width}.png'))
    page.keyboard.press('Escape')
    expect(page.locator('#details-panel')).to_be_hidden()
    expect(opener).to_be_focused()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert not posts
    assert page.request.get(f'{live_app.url}/api/scan/{identifier}').json()==before


def test_model_source_labels_are_distinct_from_fallback(page,live_app):
    identifier,_=seed_report()
    def model_fixture(route):
        response=route.fetch()
        payload=response.json()
        payload['source']='llm'
        route.fulfill(response=response,json=payload)
    page.route(f'**/api/scan/{identifier}/ai-analysis',model_fixture)
    open_report(page,live_app,identifier)
    expect(page.locator('.ai-answer-source')).to_have_count(9)
    for label in page.locator('.ai-answer-source').all_text_contents():
        assert 'Saved AI interpretation' in label
        assert 'engine fallback' not in label
    expect(page.locator('.analyst-report .ai-source-badge')).to_contain_text('AI-assisted')
