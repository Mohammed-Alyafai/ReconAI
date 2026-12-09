"""Supervised review probes, isolated databases and no live scanning/providers."""
from pathlib import Path
import pytest
from playwright.sync_api import expect
from reconai.core import governance
from tests.browser.test_domain_workspace import test_domain_map_context_dimension_compare_and_reports as journey

OUT=Path(__file__).resolve().parents[2]/'test-artifacts'/'supervised-flow-review'

def capture(page,name):
    OUT.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(OUT/(name+'.png')),full_page=True)

@pytest.mark.real_identity
def test_authenticated_full_saved_journey(page,live_app):
    governance.create_user('review-analyst','isolated-review-passphrase','analyst')
    page.goto(live_app.url+'/login')
    page.get_by_label('Username',exact=True).fill('review-analyst')
    page.get_by_label('Password',exact=True).fill('isolated-review-passphrase')
    page.get_by_role('button',name='Sign in',exact=True).click()
    expect(page.locator('#domain-portfolio')).to_be_visible()
    page.locator('.portfolio-heading [data-portfolio-new]').click()
    expect(page.locator('#scan-modal')).to_be_visible()
    page.locator('#close-scan-modal').click()
    journey(page,live_app)
    capture(page,'authenticated-journey-complete')

@pytest.mark.real_identity
def test_viewer_portfolio_new_scan_control_matches_role(page,live_app):
    governance.create_user('review-viewer','isolated-review-passphrase','viewer')
    page.goto(live_app.url+'/login')
    page.get_by_label('Username',exact=True).fill('review-viewer')
    page.get_by_label('Password',exact=True).fill('isolated-review-passphrase')
    page.get_by_role('button',name='Sign in',exact=True).click()
    expect(page.locator('#btn-start-scan')).to_be_disabled()
    expect(page.locator('#domain-rows .domain-row')).to_have_count(1)
    capture(page,'viewer-portfolio')
    expect(page.locator('[data-portfolio-new]')).to_be_disabled()


def test_scan_setup_back_reopen_resets_and_validates(page,live_app):
    submissions=[]
    page.on('request',lambda r:submissions.append(r.url) if r.method=='POST' and '/api/scan/start' in r.url else None)
    page.goto(live_app.url)
    page.locator('#btn-start-scan').click()
    page.locator('#btn-confirm-scan').click()
    expect(page.locator('#scan-form-error')).to_be_visible()
    page.locator('#modal-domains').fill('example.test')
    page.locator('#btn-confirm-scan').click()
    page.locator('#modal-mode').select_option('host')
    page.locator('#btn-confirm-scan').click()
    expect(page.locator('#scan-scope-review')).to_be_visible()
    page.locator('#scan-journey-back').click()
    expect(page.locator('#modal-mode')).to_be_visible()
    page.locator('#scan-journey-back').click()
    expect(page.locator('#modal-domains')).to_be_visible()
    page.locator('#close-scan-modal').click()
    page.locator('[data-portfolio-new]').click()
    expect(page.locator('#modal-domains')).to_be_visible()
    assert not submissions


def test_mobile_selection_updates_pressed_tab_state(page,live_app):
    page.set_viewport_size({'width':390,'height':844})
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section=explorer')
    page.locator('button[data-mobile-panel="intelligence"]').click()
    expect(page.locator('#context-asset-select')).to_be_visible()
    page.locator('button[data-mobile-panel="map"]').click()
    # Choose through the accessible selector while on Intelligence, then inspect auto-switch state.
    page.locator('button[data-mobile-panel="intelligence"]').click()
    page.locator('#context-asset-select').select_option(label='api.example.test')
    expect(page.locator('.context-intelligence h1')).to_have_text('api.example.test')
    expect(page.locator('button[data-mobile-panel="intelligence"]')).to_have_attribute('aria-pressed','true')
    page.locator('button[data-mobile-panel="map"]').click()
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    capture(page,'mobile-map-controls')
    boxes=page.locator('.map-toolbar').bounding_box()
    graph=page.locator('#graph-container').bounding_box()
    assert boxes['x']+boxes['width']<=graph['x']+graph['width']+1


@pytest.mark.parametrize("width", [390, 1440])
def test_findings_filters_evidence_keyboard_and_map_return(page,live_app,width):
    page.set_viewport_size({"width":width,"height":900})
    page.goto(f'{live_app.url}/#assessment={live_app.scan_id}&section=findings')
    expect(page.locator('.finding-card').first).to_be_visible()
    page.locator('#finding-asset').select_option('api.example.test')
    opener=page.locator('.finding-card [data-object]').nth(1)
    opener.focus();page.keyboard.press('Enter')
    expect(page.locator('#details-panel')).to_be_visible()
    expect(page.locator('#close-details')).to_be_focused()
    page.keyboard.press('Escape')
    expect(page.locator('#details-panel')).to_be_hidden()
    expect(opener).to_be_focused()
    expect(page.locator('#finding-asset')).to_have_value('api.example.test')
    title = opener.inner_text()
    opener.click()
    page.locator('#finding-locate-map').click()
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    if width == 390:
        page.locator('[data-mobile-panel="intelligence"]').click()
    expect(page.locator('.context-intelligence h1')).to_have_text('api.example.test')
    expect(page.locator(".context-intelligence .overview-observation button")).to_have_text(title)
    page.get_by_role("button", name="Back to finding").click()
    expect(page.locator('#finding-asset')).to_have_value('api.example.test')
    expect(opener).to_have_attribute('aria-pressed','true')
    expect(opener).to_be_focused()
    expect(page.locator('#domain-scan-select')).to_have_value(str(live_app.scan_id))
    opener.click()
    page.locator('#finding-locate-map').click()
    page.go_back()
    expect(opener).to_be_focused()
    expect(opener).to_have_attribute('aria-pressed','true')


@pytest.mark.parametrize("activation", ["Enter", "Space"])
def test_enter_on_continue_must_not_skip_review(page,live_app,activation):
    submitted=[]
    page.route('**/api/scan/start',lambda route:(submitted.append(route.request.post_data),route.fulfill(status=400,json={'error':'Review probe blocked execution'})))
    page.goto(live_app.url)
    page.locator('#btn-start-scan').click()
    page.locator('#modal-domains').fill('example.test')
    page.locator('#btn-confirm-scan').focus()
    page.keyboard.press(activation)
    expect(page.locator('#modal-mode')).to_be_visible()
    assert not submitted
    page.locator('#btn-confirm-scan').focus()
    page.keyboard.press(activation)
    expect(page.locator('#scan-scope-review')).to_be_visible()
    assert not submitted

    page.locator('#btn-confirm-scan').focus()
    page.keyboard.press(activation)
    expect(page.locator('#scan-form-error')).to_contain_text('Review probe blocked execution')
    assert len(submitted)==1


def test_isolated_scan_submission_progress_completion(page,live_app):
    page.goto(live_app.url)
    page.locator('#btn-start-scan').click()
    page.locator('#modal-domains').fill('example.test')
    page.locator('#btn-confirm-scan').click()
    page.locator('#modal-mode').select_option('host')
    page.locator('#btn-confirm-scan').click()
    expect(page.locator('#scan-scope-review')).to_be_visible()
    page.locator('#btn-confirm-scan').click()
    expect(page.locator('#scan-progress')).to_be_visible()
    live_app.release.set()
    expect(page.get_by_role("heading", name="Assessment overview")).to_be_visible(timeout=20000)
    saved_id = live_app.manager.list_jobs()[0]["result_id"]
    expect(page.locator("#domain-scan-select")).to_have_value(str(saved_id))
    expect(page.locator("#scan-modal")).to_be_hidden()
    assert live_app.manager.list_jobs()[0]['status']=='COMPLETED'
    capture(page,'stub-scan-completed')


@pytest.mark.real_identity
def test_viewer_portfolio_click_cannot_submit(page,live_app):
    governance.create_user('review-reader2','isolated-review-passphrase','viewer')
    page.goto(live_app.url+'/login')
    page.get_by_label('Username',exact=True).fill('review-reader2')
    page.get_by_label('Password',exact=True).fill('isolated-review-passphrase')
    page.get_by_role('button',name='Sign in',exact=True).click()
    expect(page.locator('#btn-start-scan')).to_be_disabled()
    page.route("**/api/scans?**", lambda route: route.fulfill(json=[]))
    page.locator("[data-portfolio-refresh]").first.click()
    first_scan = page.get_by_role("button", name="Start your first scan")
    expect(first_scan).to_be_visible()
    expect(first_scan).to_be_disabled()
    expect(page.locator('.portfolio-heading [data-portfolio-new]')).to_be_disabled()
    expect(page.locator('#portfolio-scan-permission')).to_contain_text("Analyst access")
    requests = []
    page.on("request", lambda req: requests.append(req.url) if req.method == "POST" and "/api/scan/start" in req.url else None)
    first_scan.evaluate("button => button.click()")
    expect(page.locator('#scan-modal')).to_be_hidden()
    assert not requests
    token = page.request.get(live_app.url+'/api/auth/me').json()['csrf_token']
    response=page.request.post(live_app.url+'/api/scan/start',headers={'X-CSRF-Token':token},
                               data={'domains':['example.test'],'authorization_confirmed':True,'mode':'safe'})
    assert response.status==403


@pytest.mark.parametrize("dimension", ["3d", "2d"])
def test_path_play_remains_in_path_mode(page,live_app,dimension):
    from reconai.core import database
    from scripts.create_demo import assessment

    scan_id = database.save_scan(assessment())
    database.save_scan(assessment(second=True))
    page.goto(f'{live_app.url}/#assessment={scan_id}&section=explorer')
    expect(page.locator('#graph-3d canvas')).to_be_visible()
    expect(page.locator('#path-play')).to_be_hidden()
    page.locator('#show-domain-paths').click()
    snapshot = page.request.get(f"{live_app.url}/api/scan/{scan_id}").json()["graph_provenance"]
    longest = max(snapshot["paths"], key=lambda path: len(path["steps"]))
    page.locator(f'.path-card [data-action="trace"][data-id="{longest["path_id"]}"]').click()
    if dimension == "2d":
        page.set_viewport_size({"width":390,"height":844})
        page.locator('button[data-mobile-panel="map"]').click()
        page.locator("#btn-2d").click()
    play = page.locator("#path-play")
    progress = page.locator("#path-progress")
    path_id = page.locator("#path-index").inner_text()
    total = int(progress.inner_text().split()[0])
    assert total >= 2
    play.click()
    expect(progress).to_contain_text(f"Step 1 of {total}")
    page.locator("#path-pause").click()
    expect(play).to_be_visible()
    page.locator("#path-speed").fill("5")
    play.click()
    expect(progress).to_contain_text(f"Step {total} of {total}", timeout=15000)
    expect(play).to_be_visible()
    expect(page.locator('#path-index')).to_have_text(path_id)
    expect(page.locator('body')).to_have_attribute('data-graph-mode','path')
    page.locator("#path-restart").click()
    expect(progress).to_contain_text(f"Step 1 of {total}")
    page.locator("#path-next").click()
    expect(page.locator("#path-index")).not_to_have_text(path_id)
    expect(progress).to_contain_text("saved steps")
    page.locator("#path-prev").click()
    expect(page.locator("#path-index")).to_have_text(path_id)
    play.click()
    scans=page.locator("#domain-scan-select")
    other=next(v for v in scans.locator("option").evaluate_all("els=>els.map(e=>e.value)") if v!=str(scan_id))
    scans.select_option(other)
    expect(play).to_be_hidden()


def test_scan_keyboard_back_close_and_textarea_do_not_submit(page,live_app):
    submitted=[]
    page.route('**/api/scan/start',lambda route:(submitted.append(route.request.post_data),route.fulfill(status=400,json={'error':'Blocked test execution'})))
    page.goto(live_app.url)
    page.locator('#btn-start-scan').click()
    target=page.locator('#modal-domains')
    target.fill('example.test')
    target.press('End')
    target.press('Enter')
    expect(target).to_have_value('example.test\n')
    page.locator('#btn-confirm-scan').click()
    page.locator('#modal-mode').select_option('host')
    page.locator('#scan-journey-back').press('Enter')
    expect(target).to_be_visible()
    page.locator('#close-scan-modal').press('Enter')
    expect(page.locator('#scan-modal')).to_be_hidden()
    assert not submitted


@pytest.mark.parametrize("batch", [False, True], ids=["partial", "mixed-batch"])
def test_review_scan_outcomes(page, live_app, batch):
    from reconai.core import database
    from reconai.core.models import ScanResult

    partial = ScanResult(domain="partial.test", status="PARTIAL")
    partial_id = database.save_scan(partial)
    outcomes = [("partial.test", "PARTIAL", partial_id)]
    if batch:
        outcomes.extend([("example.test", "COMPLETED", live_app.scan_id),
                         ("failed.test", "FAILED", None), ("cancelled.test", "CANCELLED", None)])
    queued = [{"job_id": str(i), "domain": domain} for i, (domain, _, _) in enumerate(outcomes, 1)]
    page.route("**/api/scan/start", lambda route: route.fulfill(json={"jobs": queued}))
    from functools import partial as bind
    def respond(route, *, payload):
        route.fulfill(json=payload)

    for job, (_, status, result_id) in zip(queued, outcomes):
        payload = dict(job, status=status, result_id=result_id, progress=100)
        page.route("**/api/jobs/" + job["job_id"], bind(respond, payload=payload))

    page.goto(live_app.url)
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("\n".join(job["domain"] for job in queued))
    confirm = page.locator("#btn-confirm-scan")
    confirm.click()
    confirm.click()
    confirm.click()
    if batch:
        expect(page.get_by_role("heading", name="Scan results")).to_be_visible()
        expect(page.locator("#scan-progress-text")).to_have_text("1 partial · 1 complete · 1 failed · 1 cancelled")
        expect(page.locator("#scan-job-list button")).to_have_count(2)
        expect(confirm).to_be_hidden()
        expect(page.locator("#domain-portfolio")).to_be_visible()
        page.get_by_role("button", name="View assessment for partial.test").click()
    expect(page.get_by_role("heading", name="Assessment overview")).to_be_visible()
    expect(page.locator("#domain-scan-select")).to_have_value(str(partial_id))
    expect(page.locator(".view-heading .assessment-note")).to_contain_text("Collection was incomplete")
    page.locator("#btn-start-scan").click()
    expect(page.locator("#modal-domains")).to_be_visible()
    expect(confirm).to_have_text("Continue")


def test_finding_explains_missing_map(page, live_app):
    def historical(route):
        record = route.fetch().json()
        record["graph_provenance"] = {"available": False}
        route.fulfill(json=record)
    page.route(f"**/api/scan/{live_app.scan_id}", historical)
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=findings")
    page.locator(".finding-card [data-object]").first.click()
    expect(page.locator("#finding-locate-map")).to_be_disabled()
    expect(page.locator("#finding-map-status")).to_have_text("No map snapshot was saved for this assessment.")


@pytest.mark.parametrize("accepted", [0, 1, 2])
def test_cancel_feedback_matches_server_responses(page, live_app, accepted):
    jobs = [{"job_id": i, "domain": f"sample{i}.test"} for i in (1, 2)]
    page.route("**/api/scan/start", lambda route: route.fulfill(json={"jobs": jobs}))
    page.route("**/api/jobs/*/cancel", lambda route: route.fulfill(
        status=200 if int(route.request.url.split("/")[-2]) <= accepted else 409,
        json={"status": "CANCEL_REQUESTED"} if int(route.request.url.split("/")[-2]) <= accepted
        else {"error": "Job already completed"},
    ))
    page.goto(live_app.url)
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("\n".join(job["domain"] for job in jobs))
    confirm = page.locator("#btn-confirm-scan")
    confirm.click()
    confirm.click()
    confirm.click()
    page.locator("#btn-stop-scan").click()
    expected = [
        "No cancellation requests were confirmed. Check each target's status.",
        "Cancellation requested for 1 of 2 targets.",
        "Cancellation requested for all 2 targets.",
    ]
    expect(page.locator("#scan-progress-text")).to_have_text(expected[accepted])
