"""AI generation submits once per action and remains retryable after errors."""
import pytest
from playwright.sync_api import expect


@pytest.mark.parametrize('section', ['explorer', 'ai'])
@pytest.mark.parametrize('activation', ['click', 'Enter', 'Space'])
@pytest.mark.parametrize('provider', ['ollama', 'nvidia'])
def test_ai_generation_single_request(page, live_app, section, activation, provider):
    requests = []
    pending = False
    def analysis_route(route):
        if route.request.method == 'POST':
            requests.append(route)
        else:
            route.fulfill(json={'status': 'pending' if pending else 'not_generated', 'scan_id': live_app.scan_id})
    page.route('**/api/scan/*/ai-analysis*', analysis_route)
    page.route('**/api/ai/status*', lambda route: route.fulfill(json={'provider': route.request.url.partition('provider=')[2] or 'ollama', 'usable': True, 'model': 'fixture'}))
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section={section}')
    if section == 'explorer':
        page.locator('.context-provider > summary').click()
    if provider == 'nvidia':
        page.get_by_role('button', name='Cloud', exact=True).click()
        page.get_by_label('Provider for next generation', exact=True).select_option('nvidia')
        page.locator('[data-cloud-confirm]').check()
    button = page.locator('[data-ai-retry]').filter(visible=True).first
    expect(button).to_be_visible()
    if activation == 'click':
        button.click()
    else:
        button.focus()
        page.keyboard.press(activation)
    page.wait_for_timeout(300)
    initial_count = len(requests)
    # Dispatch repeated events even if the native button is disabled: the handler
    # itself must also guard duplicate submissions while the POST is unresolved.
    button.evaluate("b => {b.dispatchEvent(new MouseEvent('click', {bubbles:true})); b.dispatchEvent(new MouseEvent('click', {bubbles:true}));}")
    page.wait_for_timeout(200)
    total_count = len(requests)
    pending = True
    for route in requests:
        route.fulfill(status=202, json={'status': 'pending', 'scan_id': live_app.scan_id})
    assert initial_count == 1, 'One activation submitted duplicate requests'
    assert total_count == 1, 'Repeated activation submitted another in-flight request'
    expect(page.locator('#dashboard-content')).not_to_contain_text('Failed')


@pytest.mark.parametrize('section', ['explorer', 'ai'])
def test_ai_generation_failure_can_retry(page, live_app, section):
    requests = []
    def submit(route):
        requests.append(route)
        route.fulfill(status=503, json={'error': 'Temporary fixture failure'})
    page.route('**/api/scan/*/ai-analysis', lambda route: route.fulfill(json={'status': 'not_generated'}))
    page.route('**/api/scan/*/ai-analysis?refresh=1', submit)
    page.route('**/api/ai/status*', lambda route: route.fulfill(json={'provider': route.request.url.partition('provider=')[2] or 'ollama', 'usable': True, 'model': 'fixture'}))
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section={section}')
    if section == 'explorer':
        page.locator('.context-provider > summary').click()
    button = page.locator('[data-ai-retry]').filter(visible=True).first
    button.click()
    expect(page.locator('#dashboard-content')).to_contain_text('Temporary fixture failure')
    assert len(requests) == 1
    button.click()
    page.wait_for_timeout(200)
    assert len(requests) == 2


