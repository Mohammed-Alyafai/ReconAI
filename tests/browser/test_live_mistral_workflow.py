"""Opt-in live NVIDIA journey; synthetic reconnaissance and isolated persistence."""
import asyncio
import json
import os
import time
from pathlib import Path

import pytest
from playwright.sync_api import expect
from reconai.ai import analysis
from reconai.core import database, governance, orchestrator
from scripts.create_demo import assessment

REAL_GENERATE = analysis.generate_analysis
pytestmark = [pytest.mark.real_identity, pytest.mark.skipif(
    os.environ.get('RECONAI_LIVE_NVIDIA_TEST') != '1', reason='Explicit live provider opt-in required')]
OUT = Path(__file__).resolve().parents[2] / 'test-artifacts' / 'live-mistral-workflow'


def test_live_mistral_full_application_journey(page, live_app, monkeypatch):
    monkeypatch.setattr(analysis, 'generate_analysis', REAL_GENERATE)
    # This opt-in test uses synthetic evidence only. Retain redacted failures
    # locally so a generic public error can be diagnosed without weakening it.
    from reconai.ai import investigation, llm
    OUT.mkdir(parents=True, exist_ok=True)
    provider_generate = llm.NvidiaProvider.generate
    validate = investigation.validate_interpretation
    responses = []
    def capture_generate(provider, system, user, schema):
        raw = provider_generate(provider, system, user, schema)
        responses.append(raw)
        (OUT / f'synthetic-response-{len(responses)}.json').write_text(investigation.redact(raw), encoding='utf-8')
        return raw
    def capture_validation(payload, context):
        try:
            return validate(payload, context)
        except Exception as error:
            (OUT / f'synthetic-validation-{len(responses)}.txt').write_text(investigation.redact(str(error)), encoding='utf-8')
            raise
    monkeypatch.setattr(llm.NvidiaProvider, 'generate', capture_generate)
    monkeypatch.setattr(investigation, 'validate_interpretation', capture_validation)
    database.save_scan(assessment(second=True))
    async def fixture_scan(domain, *, is_cancelled, **options):
        execution = options['execution_context']
        result = assessment()
        assert domain == result.domain
        result.execution_id = execution['execution_id']
        result.status = 'COMPLETED'
        result.scan_id = database.save_scan(result, job_id=execution['job_id'], claim_token=execution['claim_token'])
        return result
    monkeypatch.setattr(orchestrator, 'scan_and_save', fixture_scan)
    governance.create_user('live-review', 'isolated-workflow-passphrase', 'admin')
    page.goto(live_app.url + '/login')
    page.get_by_label('Username', exact=True).fill('live-review')
    page.get_by_label('Password', exact=True).fill('isolated-workflow-passphrase')
    page.get_by_role('button', name='Sign in', exact=True).click()
    expect(page.locator('#domain-portfolio')).to_be_visible()
    page.locator('#btn-start-scan').click()
    page.locator('#modal-domains').fill('demo.example.test')
    page.locator('#btn-confirm-scan').click()
    page.locator('#modal-mode').select_option('host')
    page.locator('#btn-confirm-scan').click()
    expect(page.locator('#scan-scope-review')).to_be_visible()
    page.locator('#btn-confirm-scan').click()
    expect(page.locator('#scan-progress-text')).to_contain_text('1 complete', timeout=30000)
    job = live_app.manager.list_jobs()[0]
    assert job['status'] == 'COMPLETED'
    scan_id = job['result_id']
    page.goto(f'{live_app.url}/#assessment={scan_id}&section=explorer')
    page.locator('#btn-3d').click()
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    before = page.request.get(f'{live_app.url}/api/scan/{scan_id}').json()
    page.locator('.context-provider > summary').click()
    page.get_by_role('button', name='Cloud', exact=True).click()
    page.get_by_label('Provider for next generation', exact=True).select_option('nvidia_mistral')
    page.locator('[data-cloud-confirm]').check()
    generation_responses = []
    page.on('response', lambda r: generation_responses.append(r.status) if '/ai-analysis' in r.url and r.request.method == 'POST' else None)
    with page.expect_response(lambda r: '/ai-analysis' in r.url and r.request.method == 'POST' and r.status == 202) as response:
        page.locator('[data-ai-retry]').click()
    assert response.value.status == 202
    started = time.monotonic()
    payload = {}
    while time.monotonic() - started < 570:
        reply = page.request.get(f'{live_app.url}/api/scan/{scan_id}/ai-analysis')
        payload = reply.json()
        if payload.get('status') != 'pending':
            break
        page.wait_for_timeout(2000)
    OUT.mkdir(parents=True, exist_ok=True)
    summary = {k: payload.get(k) for k in ['status', 'source', 'provider', 'model', 'provider_status', 'attempts', 'revision', 'attachment_id', 'error']}
    summary['generation_http_statuses'] = generation_responses
    summary['seconds'] = round(time.monotonic() - started, 1)
    (OUT / 'live-result.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print('LIVE_RESULT', json.dumps(summary), flush=True)
    assert payload.get('status') == 'ready', summary
    assert payload.get('provider') == 'nvidia_mistral', summary
    stored = database.get_ai_outcome(scan_id)
    assert stored and stored['source'] == payload['source']
    # Evict process cache so the API has to read the saved attachment.
    from tests.browser.conftest import web
    web._ai_cache.clear()
    saved = page.request.get(f'{live_app.url}/api/scan/{scan_id}/ai-analysis').json()
    assert saved['attachment_id'] == stored['attachment_id']
    after = page.request.get(f'{live_app.url}/api/scan/{scan_id}').json()
    assert before['graph_provenance'] == after['graph_provenance']
    page.reload()
    page.locator('#btn-3d').click()
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    page.locator('#btn-2d').click()
    expect(page.locator('#graph-2d canvas')).to_be_visible()
    page.locator('#show-domain-paths').click()
    expect(page.locator('.path-card').first).to_be_visible()
    page.locator('.path-card [data-action="trace"]').first.click()
    expect(page.locator('.selected-path-detail')).to_be_visible()
    page.screenshot(path=str(OUT / 'saved-ai-map.png'), full_page=True)
    page.locator('[data-domain-nav="changes"]').click()
    expect(page.locator('#history-baseline')).to_be_visible()
    page.locator('[data-domain-nav="reports"]').click()
    page.locator('#report-ai').check()
    page.locator('#report-ai-revision').select_option(str(payload['revision']))
    for audience in ['executive', 'technical']:
        page.locator('#report-type').select_option(audience)
        with page.expect_download() as download:
            page.locator('#report-download').click()
        data = Path(download.value.path()).read_bytes()
        assert data.startswith(b'%PDF')
        from tests.test_reports_phase12 import pdf_text
        assert 'nvidia' in pdf_text(data)[0].lower()
        download.value.save_as(str(OUT / (audience + '.pdf')))
    page.screenshot(path=str(OUT / 'reports.png'), full_page=True)
    # A fallback is a working safety mechanism, but not a live-model success.
    assert payload['source'] == 'llm', summary
    assert generation_responses == [202], 'A single click must submit exactly one generation request'




