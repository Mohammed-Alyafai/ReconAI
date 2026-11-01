"""Read the investigation without visiting an evidence page first."""
from playwright.sync_api import expect
import pytest

from reconai.ai.analysis import generate_analysis
from reconai.core import database
from scripts.create_demo import assessment, OfflineProvider
from tests.browser.navigation import open_view


def seed_report():
    identifier = database.save_scan(assessment(True))
    saved = database.get_scan(identifier)
    outcome = generate_analysis(database.dict_to_result(saved), OfflineProvider())
    database.save_ai_outcome(identifier, outcome.as_dict())
    return identifier, saved


def open_report(page, live_app, identifier):
    page.goto(live_app.url)
    expect(page.locator('#scoring-summary')).to_be_visible()
    page.locator('#btn-open-assessments').click()
    page.locator(f'.scan-item[data-id="{identifier}"]').click()
    page.locator('#drawer-close-assessments').click()
    expect(page.locator('#dashboard-domain')).to_have_text('demo.example.test')
    open_view(page, 'AI Analysis')


def test_report_alone_explains_the_whole_assessment(page, live_app):
    identifier, saved = seed_report()
    before = page.request.get(f'{live_app.url}/api/scan/{identifier}').json()
    posts = []
    page.on('request', lambda r: posts.append(r.url) if r.method == 'POST' else None)
    open_report(page, live_app, identifier)
    report = page.locator('.analyst-report')
    expect(report).to_be_visible()
    assert report.locator('.analyst-section').count() == 9
    for text in ('Executive Assessment', 'Attack Surface Findings', 'Primary Security Risks',
                 'Attack Path Analysis', 'Attacker Perspective', 'Remediation Priorities',
                 'Expected Modeled Impact', 'Coverage and Uncertainty', 'Analyst Conclusion',
                 'api.demo.example.test', 'nginx', '1.24', '443', 'CVE-2026-1111',
                 'APPLICABLE', 'UNKNOWN', 'MODELED REMEDIATION EFFECT', 'reassess'):
        expect(report).to_contain_text(text)
    path = saved['graph_provenance']['paths'][0]['path_id']
    fix = saved['remediation_provenance']['remediations'][0]['remediation_id']
    expect(report).to_contain_text(path)
    expect(report).to_contain_text(fix)
    expect(report.locator('.ai-source-badge')).to_contain_text('fallback')
    expect(report).to_contain_text('Unrated - incomplete assessment')
    expect(report).to_contain_text('Synthetic assessment: these are test observations')
    expect(report).to_contain_text('Saved finding context')
    expect(report).to_contain_text('Coverage states describe collection completeness')
    expect(report).to_contain_text('Missing checks remain unknown after this simulation')
    expect(report.locator('.ai-provenance')).not_to_have_attribute('open', '')
    assert page.request.get(f'{live_app.url}/api/scan/{identifier}').json() == before
    assert not posts


def test_report_contents_and_saved_drill_down(page, live_app):
    identifier, saved = seed_report()
    open_report(page, live_app, identifier)
    page.locator('.analyst-contents summary').click()
    page.locator('[data-report-section="9"]').click()
    expect(page.locator('#analyst-section-9')).to_be_in_viewport()
    page.locator('.analyst-report [data-object="finding"]').first.click()
    expect(page.locator('#details-panel')).to_contain_text('CVE-2026-1111')
    page.get_by_role('button', name='Close details', exact=True).click()
    page.locator('#analyst-section-4 [data-action="trace"]').first.click()
    expect(page.locator('#path-controls')).to_contain_text(saved['graph_provenance']['paths'][0]['path_id'])


def test_new_report_wraps_without_document_overflow(page, live_app):
    identifier, _ = seed_report()
    page.set_viewport_size({'width': 390, 'height': 844})
    open_report(page, live_app, identifier)
    expect(page.locator('.analyst-report')).to_be_visible()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.locator('#dashboard-content').evaluate('el => el.scrollWidth <= el.clientWidth + 1')
    assert page.locator('.analyst-report img').count() == 0


@pytest.mark.parametrize('kind,expected', [
    ('node', 'api.demo.example.test'), ('service', '443'),
    ('cve', 'CVE-2026-1111'), ('fix', 'RM-'),
])
def test_report_opens_the_saved_evidence_record(page, live_app, kind, expected):
    identifier, _ = seed_report()
    open_report(page, live_app, identifier)
    page.locator(f'.analyst-report [data-object="{kind}"]').first.click()
    expect(page.locator('#details-panel')).to_be_visible()
    expect(page.locator('#details-panel')).to_contain_text(expected)
    page.get_by_role('button', name='Close details', exact=True).click()
    expect(page.locator('.analyst-report')).to_be_visible()
