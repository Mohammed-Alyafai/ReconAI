"""User workflows through actual browser, HTTP API, SQLite and renderers."""

from tests.browser.navigation import open_view

from playwright.sync_api import expect
import json
from pathlib import Path


def select_assessment(page, live_app):
    page.goto(live_app.url)
    page.locator("#btn-open-assessments").click()
    page.locator("#scan-list .scan-item").first.click()
    expect(page.locator("#loading-overlay")).to_be_hidden()
    expect(page.locator("#dashboard-domain")).to_have_text("example.test")
    page.locator("#drawer-close-assessments").click()


def insights(page, tab):
    open_view(page, tab)


def test_saved_scoring_contract_and_coverage_are_visible(page, live_app):
    select_assessment(page, live_app)
    insights(page, 'Overview')
    panel = page.locator('#scoring-summary')
    expect(panel).to_contain_text('Security Score:')
    expect(panel).to_contain_text('Overall Risk:')
    expect(panel).to_contain_text('Unrated - incomplete assessment')
    page.get_by_text('Score explanation and coverage', exact=True).click()
    expect(page.locator('.advanced-scoring')).to_contain_text('DKIM')
    expect(page.locator('.advanced-scoring')).to_contain_text('Main negative contributors')
    contract = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}/summary').json()['scoring']
    assert contract['risk_score'] + contract['security_score'] == 100
    assert contract['engine_version'].startswith('v3-phase6:')
    assert contract['assets'] and contract['factors'] and contract['top_contributors']


def test_legacy_score_stays_authoritative_and_simulation_is_labelled(page, live_app):
    from reconai.core import database
    with database.get_conn() as conn:
        conn.execute("UPDATE scans SET risk_score=17,security_score=NULL,risk_version='v2-monotonic',scoring_provenance='{}' WHERE id=?", (live_app.scan_id,))
    select_assessment(page, live_app)
    insights(page, 'Overview')
    expect(page.locator('#scoring-summary')).to_contain_text('Historical assessment does not contain a saved scoring snapshot.')
    expect(page.locator('#scoring-summary')).to_contain_text('Unavailable')
    summary = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}/summary').json()
    assert summary['risk_score'] == 17 and summary['security_score'] is None
    assert summary['risk_breakdown']['version'] == 'v2-monotonic'


def test_evidence_and_paths_preserve_uncertainty_offline(page, live_app):
    select_assessment(page, live_app)
    insights(page, "Paths")
    expect(page.locator("#dashboard-content .assessment-note")).to_contain_text("not verified compromise")
    page.locator('.path-card [data-action="trace"]').first.click()
    expect(page.locator(".validation-checklist")).to_be_visible()
    expect(page.locator("#path-detail")).to_contain_text("Hypothesis")

    insights(page, "Findings")
    page.locator("#finding-search").fill("CVE-2024-1234")
    page.locator(".finding-card").click()
    expect(page.locator("#details-panel .evidence-kind")).to_have_text("Inference")
    expect(page.locator("#details-panel")).to_contain_text("Candidate vulnerability match")
    page.locator("#close-details").click()
    page.locator("#finding-search").fill("Exposed .env")
    page.locator(".finding-card").click()
    expect(page.locator(".evidence-facts")).to_contain_text("<img src=x")
    assert page.evaluate("window.__evidenceInjected") is None


def test_3d_2d_controls_search_history_and_export(page, live_app):
    select_assessment(page, live_app)
    insights(page, "Explorer")
    expect(page.locator("#graph-3d canvas")).to_be_visible()
    page.locator("#btn-2d").click()
    expect(page.locator("#graph-2d canvas")).to_be_visible()
    wait_for_2d_paint(page)
    expect(page.locator("#btn-2d")).to_have_attribute("aria-pressed", "true")
    page.locator("#graph-search").fill("api.example.test")
    page.locator("#btn-fit").click()
    page.locator("#graph-search").fill("")
    page.locator("#btn-3d").click()
    page.locator('[data-camera="top"]').click()
    page.locator("#btn-reset").click()
    expect(page.locator("#graph-3d canvas")).to_be_visible()
    insights(page, "Findings")
    finding_id = page.request.get(f'{live_app.url}/api/scan/{live_app.scan_id}').json()['findings'][0]['finding_id']
    page.locator('#finding-search').fill(finding_id)
    with page.expect_download() as download:
        page.get_by_role("button", name="Export filtered CSV").click()
    assert download.value.suggested_filename.endswith(".csv")
    import csv
    import io
    rows = list(csv.reader(io.StringIO(Path(download.value.path()).read_text(encoding='utf-8-sig'))))
    assert len(rows) == 2 and rows[1][0] == finding_id


def test_no_webgl_falls_back_to_2d_with_explanation(page, live_app):
    page.add_init_script("""(() => {
        const original = HTMLCanvasElement.prototype.getContext;
        HTMLCanvasElement.prototype.getContext = function(kind, ...args) {
            return kind.includes('webgl') ? null : original.call(this, kind, ...args);
        };
    })();""")
    select_assessment(page, live_app)
    insights(page, "Explorer")
    expect(page.locator("#graph-2d canvas")).to_be_visible()
    expect(page.locator("#renderer-fallback")).to_contain_text("2D graph")


def test_durable_claim_and_recovery_states_remain_visible(page, live_app):
    claimed = live_app.manager.create_job("claimed.example.test")
    recoverable = live_app.manager.create_job("recoverable.example.test")
    live_app.manager.claim("live-fixture", job_id=claimed, lease_seconds=3600)
    live_app.manager.claim("expired-fixture", job_id=recoverable, now=100, lease_seconds=10)
    live_app.manager.recover(now=111)
    page.goto(live_app.url)
    page.locator("#btn-open-assessments").click()
    expect(page.locator(".queue-job")).to_have_count(2)
    expect(page.locator("#job-queue-list")).to_contain_text("claimed.example.test")
    expect(page.locator("#job-queue-list")).to_contain_text("recoverable.example.test")


def test_batch_queue_survives_reload_and_can_be_cancelled(page, live_app):
    page.goto(live_app.url)
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("one.example.test\ntwo.example.test")
    with page.expect_response("**/api/scan/start") as response:
        page.locator("#btn-confirm-scan").click()
    assert response.value.status == 200
    assert len(response.value.json()["jobs"]) == 2
    page.reload()
    page.locator("#btn-open-assessments").click()
    expect(page.locator(".queue-job")).to_have_count(2)
    page.locator(".queue-cancel").first.click()
    expect(page.locator(".queue-job")).to_have_count(1, timeout=15000)
    live_app.release.set()
    expect(page.locator(".queue-job")).to_have_count(0, timeout=15000)
    statuses = {job["status"] for job in live_app.manager.list_jobs()}
    assert statuses == {"CANCELLED", "COMPLETED"}


def test_graph_failure_is_visible_and_does_not_leave_loading_overlay(page, live_app):
    page.route("**/api/scan/*/graph", lambda route: route.fulfill(
        status=503, content_type="application/json", body='{"error":"Graph temporarily unavailable"}'))
    page.goto(live_app.url)
    page.locator("#btn-open-assessments").click()
    page.locator("#scan-list .scan-item").first.click()
    expect(page.locator("#loading-overlay")).to_be_hidden()
    expect(page.locator('.load-error')).to_contain_text("Graph temporarily unavailable")
    expect(page.locator('#scoring-summary')).to_contain_text('Security Score:')


def test_mobile_can_open_evidence_and_close_drawers(page, live_app):
    page.set_viewport_size({"width": 390, "height": 844})
    select_assessment(page, live_app)
    insights(page, "Findings")
    page.locator(".finding-card").first.click()
    expect(page.locator("#details-panel")).to_be_visible()
    page.locator("#close-details").click()
    expect(page.locator("#details-panel")).to_be_hidden()
    open_view(page, 'Overview')
    expect(page.locator('#scoring-summary')).to_be_visible()


def test_permanent_navigation_exposes_full_llm_response_and_evidence(page, live_app):
    page.route("**/api/scan/*/ai-analysis", lambda route: route.fulfill(
        content_type="application/json", body=json.dumps({
            "status": "ready", "source": "llm", "provider": "ollama", "model": "fixture-model",
            "investigation": {"completeness": {"status": "PARTIAL", "checks": {"cve": "UNKNOWN"}},
                "saved_deterministic": {"scoring": {"risk_score": 41, "security_score": 59,
                    "rating": "Moderate"},
                    "findings": [{"finding_id": "F-fixture", "risk_score": 37,
                        "applicability": "POTENTIAL"}],
                    "paths": [{"path_id": "AP-fixture", "risk": 62, "confidence": 45,
                        "finding_ids": ["F-fixture"]}],
                    "remediations": [{"remediation_id": "RM-fixture", "priority_rank": 1,
                        "priority_score": 71.25, "path_impact_score": 44.5, "finding_risk": 37,
                        "security_score_before": 59, "security_score_after": 73}] }},
            "analysis": {"executive_summary": "Fixture interpretation of observed exposure.",
                         "path_narratives": [{"path_index": 0, "headline": "Conditional exposure",
                             "attacker_narrative": "<img src=x onerror=alert(1)>",
                             "business_impact": "Requires verification."}],
                         "remediation_plan": [{"finding_title": "Exposed service", "action": "Verify access controls."}]},
        })))
    select_assessment(page, live_app)
    page.get_by_role("navigation", name="Assessment sections").get_by_role("button", name="AI Analysis", exact=False).click()
    expect(page.locator(".llm-response")).to_contain_text("Fixture interpretation")
    expect(page.locator(".ai-source-record")).to_contain_text("fixture-model")
    expect(page.locator(".saved-deterministic")).to_contain_text("Overall Risk")
    expect(page.locator(".saved-deterministic")).to_contain_text("Security Score")
    expect(page.locator(".saved-deterministic")).to_contain_text("F-fixture")
    expect(page.locator(".saved-deterministic")).to_contain_text("AP-fixture")
    expect(page.locator(".saved-deterministic")).to_contain_text("RM-fixture")
    expect(page.locator(".saved-deterministic")).to_contain_text("Path Impact")
    expect(page.locator(".saved-deterministic")).to_contain_text("PARTIAL")
    expect(page.locator(".ai-response-section").filter(has_text="Conditional exposure")).to_contain_text("<img src=x")
    assert page.locator(".llm-response img").count() == 0
    page.get_by_role("button", name="Show this path on the map").click()
    expect(page.locator("#path-controls")).to_be_visible()
    open_view(page, "Findings")
    expect(page.locator(".finding-card").first).to_be_visible()


def test_engine_summary_is_not_labeled_as_llm_output_and_icons_are_shared(page, live_app):
    select_assessment(page, live_app)
    page.locator('[data-section="ai"]').click()
    page.get_by_role('button', name='Generate AI explanation', exact=True).click()
    expect(page.locator(".analyst-report .ai-source-badge")).to_contain_text("fallback", timeout=10000)
    expect(page.locator(".ai-source-record")).to_contain_text("Deterministic engine")
    insights(page, 'Explorer')
    page.locator(".map-icon-key summary").click()
    expect(page.locator("#map-icon-key-content [data-node-role]")).to_have_count(17)
    expect(page.locator('#map-icon-key-content [data-node-role="database"] svg')).to_be_visible()
    page.locator("#btn-2d").click()
    expect(page.locator("#graph-2d canvas")).to_be_visible()
    for role in ("internet", "database", "web", "mail", "remote", "admin", "server"):
        key = page.locator(f'#map-icon-key-content [data-node-role="{role}"] path').get_attribute("d")
        assert key == page.locator(f'#legend-content [data-node-role="{role}"] path').get_attribute("d")
    wait_for_2d_paint(page)
    artifacts = Path(__file__).resolve().parents[2] / "test-artifacts" / "browser"
    artifacts.mkdir(parents=True, exist_ok=True)
    # Only the preview capture waits for the longest camera transition.
    page.wait_for_timeout(1600)
    page.screenshot(path=str(artifacts / "assessment-review.png"))


def wait_for_2d_paint(page):
    page.wait_for_function("""() => {
        const canvas = document.querySelector('#graph-2d canvas');
        if (!canvas?.width || !canvas.height) return false;
        const pixels = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data;
        let painted = 0;
        for (let i = 3; i < pixels.length; i += 4) if (pixels[i] > 0 && ++painted > 150) return true;
        return false;
    }""")


def test_scan_start_rejection_stays_visible_in_modal(page, live_app):
    page.route("**/api/scan/start", lambda route: route.fulfill(status=403,
        content_type="application/json", body='{"error":"Target permission is missing"}'))
    page.goto(live_app.url)
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("target.example.test")
    page.locator("#btn-confirm-scan").click()
    expect(page.locator("#modal-mode")).to_be_visible()
    page.locator("#btn-confirm-scan").click()
    expect(page.locator("#scan-scope-review")).to_contain_text("target.example.test")
    page.get_by_role("button", name="Start scan", exact=True).click()
    expect(page.locator("#scan-form-error")).to_have_text("Target permission is missing")
    expect(page.locator("#btn-confirm-scan")).to_be_enabled()


def test_service_observations_are_reachable_without_a_risk_finding(page, live_app):
    select_assessment(page, live_app)
    insights(page, 'Services')
    expect(page.locator("#dashboard-content")).to_contain_text("3306")
    expect(page.locator("#dashboard-content")).to_contain_text("6379")


def test_phase4_endpoint_evidence_trust_and_dkim_uncertainty(page, live_app):
    from reconai.core import database
    from reconai.core.models import Asset, ScanResult, ServiceObservation, HTTPObservation, TLSFinding, EmailSecurity
    scan_id = database.save_scan(ScanResult(domain='example.test', assets=[Asset(hostname='api.example.test')], services=[
        ServiceObservation(hostname='api.example.test', ip='8.8.8.8', port=80, state='open',
            http=HTTPObservation(hostname='api.example.test', ip='8.8.8.8', port=80, scheme='http', status=401, check_state='PASS'),
            banner='<img src=x onerror="window.__serviceInjected=true">'),
        ServiceObservation(hostname='api.example.test', ip='8.8.4.4', port=8443, state='open',
            tls=TLSFinding(hostname='api.example.test', ip='8.8.4.4', port=8443, certificate_state='VALID',
                           check_state='UNKNOWN', chain_valid=None, error='TimeoutError')),
        ServiceObservation(hostname='api.example.test', ip='8.8.4.4', port=22, state='unknown'),
    ], email_security=EmailSecurity(domain='example.test', dkim_state='DKIM_SELECTOR_REQUIRED')))
    select_assessment(page, live_app)
    insights(page, 'Services')
    content = page.locator('#dashboard-content')
    expect(content.locator('article')).to_have_count(3)
    expect(content.locator('.service-record').filter(has_text='8.8.8.8')).to_contain_text('401')
    expect(content).to_contain_text('8.8.4.4')
    expect(content).to_contain_text('TLS check')
    expect(content).to_contain_text('UNKNOWN')
    expect(content).to_contain_text('Not saved')
    expect(content).to_contain_text('DKIM_SELECTOR_REQUIRED')
    expect(content.locator('img')).to_have_count(0)
    assert page.evaluate('window.__serviceInjected') is None
    response = page.request.get(f'{live_app.url}/api/scan/{scan_id}/exposure')
    assert response.ok and len(response.json()['services']) == 3
    artifacts = Path(__file__).resolve().parents[2] / 'test-artifacts' / 'browser'
    artifacts.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(artifacts / 'phase4-services.png'))


def test_terminal_job_error_is_rendered_in_modal_and_recent_activity(page, live_app):
    page.route("**/api/scan/start", lambda route: route.fulfill(content_type="application/json",
        body='{"job_id":999,"status":"QUEUED"}'))
    page.route("**/api/jobs/999", lambda route: route.fulfill(content_type="application/json",
        body='{"id":999,"status":"FAILED","progress":15,"error":"Fixture scan failure"}'))
    page.goto(live_app.url)
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("target.example.test")
    page.locator("#btn-confirm-scan").click()
    expect(page.locator("#modal-mode")).to_be_visible()
    page.locator("#btn-confirm-scan").click()
    expect(page.locator("#scan-scope-review")).to_contain_text("target.example.test")
    page.get_by_role("button", name="Start scan", exact=True).click()
    expect(page.locator(".scan-job-row.job-failed")).to_contain_text("Fixture scan failure", timeout=10000)
    expect(page.locator("#scan-progress-text")).to_have_text("1 failed")


def test_phase5_uncertain_intelligence_is_separate_and_escapes_evidence(page, live_app):
    from reconai.core import database
    from reconai.core.models import Asset, CVEMatch, ScanResult
    scan_id = database.save_scan(ScanResult(domain='example.test', assets=[Asset(hostname='api.example.test')],
        intelligence_completeness='PARTIAL', cves=[CVEMatch(cve_id='CVE-2025-1234', hostname='api.example.test',
            ip='8.8.8.8', port=8443, technology='apache', applicability='POTENTIALLY_APPLICABLE',
            match_confidence='LOW', freshness='STALE_CACHE', kev_status='UNKNOWN',
            explanation='Version missing; target applicability is uncertain.',
            supporting_evidence=[{'scanner_evidence': '<img src=x onerror="window.__cveInjected=true">'}])]))
    select_assessment(page, live_app)
    insights(page, 'Vulnerabilities')
    section = page.locator('.cve-record')
    expect(page.locator('#dashboard-content')).to_contain_text('PARTIAL')
    section.locator('summary').click()
    expect(section).to_contain_text('POTENTIALLY_APPLICABLE')
    expect(section).to_contain_text('STALE_CACHE')
    expect(section).to_contain_text('Not saved')
    expect(section).to_contain_text('KEV state')
    expect(section).to_contain_text('UNKNOWN')
    expect(section.locator('img')).to_have_count(0)
    assert section.evaluate('(element) => element.scrollWidth <= element.clientWidth + 1')
    assert page.evaluate('window.__cveInjected') is None
    assert page.request.get(f'{live_app.url}/api/scan/{scan_id}/vulnerabilities').json()['completeness'] == 'PARTIAL'
    page.screenshot(path=str(Path(__file__).resolve().parents[2] / 'test-artifacts' / 'browser' / 'phase5-intelligence.png'))
