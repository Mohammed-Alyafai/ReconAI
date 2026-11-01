"""Selection is interactive, read-only until explicit generation."""
from playwright.sync_api import expect
from tests.browser.navigation import open_view

def test_switching_provider_does_not_generate_or_replace_saved_output(page, live_app):
    generated=[]
    def status(route):
        name='deepseek' if 'provider=deepseek' in route.request.url else 'ollama'
        route.fulfill(json={"provider":name,"model":"isolated-test","usable":False,"reason":"Test provider unavailable"})
    page.route('**/api/ai/status*',status)
    page.on('request',lambda request: generated.append(request.url) if request.method=='POST' and 'ai-analysis' in request.url else None)
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    open_view(page,'AI Analysis')
    selector=page.get_by_label('Provider for next generation',exact=True)
    selector.select_option('deepseek')
    expect(page.locator('.provider-studio')).to_have_attribute('data-provider-mode','cloud')
    expect(page.locator('[data-cloud-confirm]')).to_be_visible()
    expect(page.locator('.provider-reason')).to_contain_text('Test provider unavailable')
    selector.select_option('ollama')
    expect(page.locator('.provider-studio')).to_have_attribute('data-provider-mode','local')
    assert generated==[]
