"""One offline assessment through real queue, pipeline, persistence and UI."""

from tests.browser.navigation import open_view

from pathlib import Path
from io import BytesIO
import time

from playwright.sync_api import expect
from pypdf import PdfReader

from reconai.core import orchestrator as orch
from reconai.core.models import EmailSecurity
from scripts.create_demo import assessment

REAL_SCAN_AND_SAVE = orch.scan_and_save


def test_search_suggestions_leave_graph_tools_reachable(page, live_app):
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    open_view(page, 'Explorer')
    search = page.locator('#graph-search')
    search.fill('api.example.test')
    suggestions = page.locator('#investigation-search-results')
    expect(suggestions).to_be_visible()
    assert suggestions.bounding_box()['width'] <= page.locator('.global-search').bounding_box()['width'] + 1
    page.locator('#btn-fit').click()
    expect(suggestions).to_be_hidden()
    search.fill('CVE-')
    expect(suggestions).to_be_visible()
    suggestions.locator('[data-hit]').first.click()
    expect(suggestions).to_be_hidden()
    expect(page.locator('#details-panel')).to_be_visible()


def test_offline_release_workflow(page, live_app, monkeypatch):
    async def discovery(_domain):
        return [], []

    async def resolve(hosts):
        return {host: ['8.8.8.8'] for host in hosts}

    async def collect(hostname, *_args, **_kwargs):
        fixture = assessment()
        for row in fixture.services + fixture.technologies:
            row.hostname = hostname
        for row in fixture.ports:
            row.host = hostname
        return orch.HostScanResult(hostname=hostname, services=fixture.services,
                                   ports=fixture.ports, technologies=fixture.technologies,
                                   checks={'ports': 'COMPLETED', 'http': 'COMPLETED', 'technology': 'COMPLETED', 'tls': 'UNKNOWN'})

    async def enrich(result, technologies, *_args, **_kwargs):
        for technology in technologies:
            row = assessment().cves[0]
            row.hostname = technology.hostname
            row.service_observation_id = next(s.observation_id for s in result.services if s.port == 443)
            result.cves.append(row)
        result.intelligence_completeness = 'COMPLETE'
        result.health['nvd'] = 'ok'

    async def email(domain):
        return EmailSecurity(domain=domain, query_outcomes={'spf': 'TIMEOUT', 'dmarc': 'UNKNOWN', 'mx': 'UNKNOWN'})

    monkeypatch.setattr(orch, 'scan_and_save', REAL_SCAN_AND_SAVE)
    monkeypatch.setattr(orch.subdomains, 'enumerate_subdomains', discovery)
    monkeypatch.setattr(orch, '_resolve_hosts', resolve)
    monkeypatch.setattr(orch, '_run_host_pipeline', collect)
    monkeypatch.setattr(orch.email_security, 'analyse_email_security', email)
    monkeypatch.setattr('reconai.core.intelligence.enrich', enrich)
    monkeypatch.setattr(orch.cve_mod.KEVCache, 'load', lambda *_: True)
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    response = page.request.post(live_app.url + '/api/scan/start', data={'domain': 'example.test', 'mode': 'normal', 'limit_hosts': 1, 'authorization_ref': 'SYNTHETIC offline fixture: example.test'})
    assert response.ok
    payload = response.json()
    job_id = payload['job_id'] if 'job_id' in payload else payload['jobs'][0]['id']
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        job = page.request.get(live_app.url + f'/api/jobs/{job_id}').json()
        if job['status'] in {'COMPLETED', 'PARTIAL', 'FAILED'}:
            break
        time.sleep(.05)
    assert job['status'] in {'COMPLETED', 'PARTIAL'}, job
    current = job['result_id']
    saved = page.request.get(live_app.url + f'/api/scan/{current}').json()
    assert saved['graph_provenance']['paths'] and saved['remediation_provenance']['remediations']
    page.goto(live_app.url + f'/#assessment={current}&section=overview')
    expect(page.locator('#scoring-summary')).to_contain_text(str(saved['security_score']))
    for tab in ('Assets', 'Services', 'Vulnerabilities', 'Findings', 'Paths', 'Fixes'):
        open_view(page, tab)
        expect(page.locator('#dashboard-content')).not_to_be_empty()
    response = page.request.post(live_app.url + f'/api/scan/{current}/ai-analysis')
    assert response.status in {200, 202}
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        ai = page.request.get(live_app.url + f'/api/scan/{current}/ai-analysis').json()
        if ai['status'] in {'ready', 'failed'}:
            break
        time.sleep(.05)
    assert ai['source'] == 'fallback' and ai['revision'] == 1
    comparison = page.request.get(live_app.url + f'/api/scan/{current}/history/compare/{live_app.scan_id}').json()
    assert comparison['version'] == 'history-v1'
    for kind in ('executive', 'technical'):
        response = page.request.get(live_app.url + f'/api/scan/{current}/report?type={kind}&include_ai=1&ai_revision=1')
        assert response.status == 200 and response.headers['content-type'] == 'application/pdf'
        pdf = PdfReader(BytesIO(response.body()))
        text = '\n'.join(p.extract_text() for p in pdf.pages)
        assert kind.title() + ' Report' in text
        assert saved['graph_provenance']['paths'][0]['path_id'] in text
    assert page.request.get(live_app.url + f'/api/scan/{current}').json()['scoring_provenance'] == saved['scoring_provenance']
    open_view(page, 'Reports')
    expect(page.locator('#report-form')).to_be_visible()
    directory = Path(__file__).resolve().parents[2] / 'test-artifacts/phase13'
    directory.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(directory / 'offline-release-workflow.png'))
