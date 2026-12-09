"""Domain-first journeys with isolated persistence and no live scanning or AI."""
from pathlib import Path

import pytest
from playwright.sync_api import expect
from reconai.core import database
from reconai.core.models import ScanResult, Asset

ARTIFACTS=Path(__file__).resolve().parents[2]/"test-artifacts"/"domain-investigation-redesign"

def test_portfolio_groups_all_pages_and_keeps_completed_summary(page,live_app):
    for i in range(27):
        database.save_scan(ScanResult(domain="other.test",assets=[Asset(hostname=f"h{i}.other.test")]))
    partial=ScanResult(domain="example.test",assets=[Asset(hostname="partial.example.test")])
    partial.status="PARTIAL"
    database.save_scan(partial)
    page.goto(live_app.url)
    expect(page.locator(".domain-row")).to_have_count(2)
    row=page.locator(".domain-row").filter(has=page.get_by_role("button",name="example.test",exact=True))
    expect(row).to_contain_text(f"Completed #{live_app.scan_id}")
    expect(row).to_contain_text("PARTIAL")
    expect(page.locator("#workbench")).not_to_be_visible()
    page.locator("#domain-search").fill("other")
    expect(page.locator(".domain-row")).to_have_count(1)
    expect(page.locator(".domain-row")).to_contain_text("other.test")

@pytest.mark.parametrize("width", [390, 1440])
def test_domain_opens_summary_and_keeps_assessment_context(page, live_app, width):
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(live_app.url)
    page.get_by_role("button", name="example.test", exact=True).click()
    heading = page.get_by_role("heading", name="Assessment overview", exact=True)
    expect(heading).to_be_visible()
    expect(heading.locator("..")).to_contain_text(f"Assessment #{live_app.scan_id}")
    page.get_by_role("button", name="Inspect risk evidence").click()
    expect(page.locator("#details-panel")).to_be_visible()
    page.locator("#close-details").click()
    heading.locator("..").get_by_role("button", name="Open map").click()
    expect(page.locator("#domain-scan-select")).to_have_value(str(live_app.scan_id))
    expect(page.locator("#graph-3d canvas")).to_be_visible()


def test_domain_map_context_dimension_compare_and_reports(page,live_app):
    page.goto(live_app.url)
    page.get_by_role("button",name="Open map for example.test",exact=True).click()
    expect(page.locator("#graph-3d canvas")).to_be_visible()
    expect(page.locator(".context-intelligence")).to_be_visible()
    expect(page.locator("#domain-scan-select")).to_have_value(str(live_app.scan_id))
    options=page.locator("#context-asset-select option").evaluate_all("els=>els.map(e=>({value:e.value,text:e.textContent}))")
    asset=next(r for r in options if r["text"]=="api.example.test")
    page.locator("#context-asset-select").select_option(asset["value"])
    expect(page.locator(".context-intelligence h1")).to_have_text("api.example.test")
    ARTIFACTS.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(ARTIFACTS/"domain-map-dark.png"),full_page=True)
    page.locator("#btn-2d").click()
    expect(page.locator("#graph-2d canvas")).to_be_visible()
    expect(page.locator(".context-intelligence h1")).to_have_text("api.example.test")
    page.get_by_role("button", name="What should I fix first?").click()
    expect(page.locator("#context-answer")).to_contain_text("Saved priority")
    page.get_by_role("button", name="View saved remediation").click()
    expect(page.locator("#details-panel")).to_be_visible()
    page.get_by_role("button", name="Close details").click()
    page.get_by_role("button",name="What evidence supports this?",exact=True).click()
    expect(page.locator("#context-answer")).to_contain_text("Supporting records")
    page.locator("[data-context-clear]").click()
    page.locator("#show-domain-paths").click()
    expect(page.locator(".path-card").first).to_be_visible()
    page.locator(".path-card [data-action='trace']").first.click()
    expect(page.locator(".selected-path-detail")).to_be_visible()
    assert page.evaluate("window.__evidenceInjected") is None
    page.locator('[data-domain-nav="changes"]').click()
    expect(page.locator("#history-baseline")).to_be_visible()
    page.locator('[data-domain-nav="reports"]').click()
    expect(page.locator("#dashboard-content")).to_contain_text("Executive")
    for audience in ["executive","technical"]:
        page.locator("#report-type").select_option(audience)
        with page.expect_download() as download:
            page.locator("#report-download").click()
        assert Path(download.value.path()).read_bytes().startswith(b"%PDF")
        expect(page.locator("#report-message")).to_contain_text(f"assessment #{live_app.scan_id}")
    page.locator("#all-domains").click()
    expect(page.locator("#domain-portfolio")).to_be_visible()
    page.reload()
    expect(page.locator("#domain-portfolio")).to_be_visible()
    expect(page.locator(".domain-row")).to_have_count(1)
    ARTIFACTS.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(ARTIFACTS/"portfolio-dark.png"),full_page=True)

def test_mobile_and_webgl_fallback_keep_context_usable(page,live_app):
    page.add_init_script("""const original=HTMLCanvasElement.prototype.getContext;
      HTMLCanvasElement.prototype.getContext=function(kind,...args){return kind.includes('webgl')?null:original.call(this,kind,...args);};""")
    page.set_viewport_size({"width":390,"height":844})
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=explorer")
    expect(page.locator("#graph-2d canvas")).to_be_visible()
    expect(page.locator("#renderer-fallback")).to_contain_text("2D")
    page.locator('[data-mobile-panel="intelligence"]').click()
    expect(page.locator(".context-intelligence")).to_be_visible()
    page.locator("#workspace-theme").click()
    expect(page.locator("html")).to_have_attribute("data-investigation-theme","light")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth") is True
    ARTIFACTS.mkdir(parents=True,exist_ok=True)
    page.screenshot(path=str(ARTIFACTS/"mobile-context-light.png"),full_page=True)

def test_scan_review_does_not_submit_early(page,live_app):
    submitted=[]
    page.on("request",lambda req:submitted.append(req.url) if req.method=="POST" and "/api/scan/start" in req.url else None)
    page.goto(live_app.url)
    page.locator("#btn-start-scan").click()
    page.locator("#modal-domains").fill("authorized.example")
    page.locator("#btn-confirm-scan").click()
    page.locator("#modal-mode").select_option("host")
    page.locator("#btn-confirm-scan").click()
    expect(page.locator("#scan-scope-review")).to_be_visible()
    expect(page.locator("#scan-scope-review")).to_contain_text("22, 80, 443")
    expect(page.locator("#scan-scope-review")).to_contain_text("ReconAI TCP scanner")
    expect(page.locator("#scan-scope-review")).to_contain_text("Only names inside the submitted domains")
    assert not submitted


def test_first_use_and_failed_ai_do_not_fabricate_results(page,live_app):
    page.route("**/api/scans?**",lambda route:route.fulfill(json=[]))
    page.goto(live_app.url)
    expect(page.get_by_role("button",name="Start your first scan")).to_be_visible()
    expect(page.locator(".domain-row")).to_have_count(0)
    page.unroute("**/api/scans?**")
    page.route(f"**/api/scan/{live_app.scan_id}/ai-analysis",lambda route:route.fulfill(status=503,json={"error":"Isolated AI failure"}))
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=explorer")
    expect(page.locator("#graph-3d canvas")).to_be_visible()
    expect(page.locator(".context-intelligence")).to_contain_text("Isolated AI failure")
    expect(page.locator(".context-intelligence .analysis-state")).to_have_text("Failed")

def test_large_synthetic_graph_uses_bounded_overview(page,live_app):
    # Explicit test-only synthetic graph extension; never persisted or used in the product.
    payload=page.request.get(f"{live_app.url}/api/scan/{live_app.scan_id}").json()
    nodes=payload["graph_provenance"]["graph"]["nodes"]
    for i in range(150):
        nodes.append({"node_id":f"synthetic-{i}","label":f"fixture-{i}.example.test","type":"SUBDOMAIN","severity":"unknown","evidence_refs":[]})
    page.route(f"**/api/scan/{live_app.scan_id}",lambda route:route.fulfill(json=payload))
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=explorer")
    expect(page.locator("#graph-3d canvas")).to_be_visible()
    expect(page.locator("#graph-visible-count")).to_contain_text("80 of")
    page.locator("#surface-detail-toggle").click()
    expect(page.locator("#graph-visible-count")).to_have_text(f"{len(nodes)} of {len(nodes)} shown")

def test_comparison_ai_selection_is_explicit_and_bound_to_scan(page,live_app):
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=changes")
    expect(page.locator("#review-comparison-ai")).to_be_visible()
    baseline=page.locator("#history-baseline").input_value()
    requests=[]
    page.route(f"**/api/scan/{live_app.scan_id}/ai-analysis?refresh=1&baseline={baseline}",lambda route:(requests.append(route.request.url),route.fulfill(status=400,json={"error":"Isolated comparison configuration check"})))
    page.locator("#review-comparison-ai").click()
    expect(page.locator("#dashboard-content")).to_contain_text(f"baseline #{baseline}")
    assert not requests
    page.locator("#clear-ai-baseline").click()
    expect(page.locator("#clear-ai-baseline")).to_have_count(0)


@pytest.mark.parametrize("cloud_provider", ["deepseek", "nvidia", "nvidia_mistral"])
def test_context_provider_switch_preserves_explicit_generation(page,live_app,cloud_provider):
    generated=[]
    def status(route):
        name=route.request.url.partition("provider=")[2] or "ollama"
        route.fulfill(json={"provider":name,"model":"isolated-test","usable":False,"reason":"Test provider unavailable"})
    page.route("**/api/ai/status*",status)
    page.on("request",lambda request:generated.append(request.url) if request.method=="POST" and "ai-analysis" in request.url else None)
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=explorer")
    page.locator(".context-provider > summary").click()
    selector=page.get_by_label("Provider for next generation",exact=True)
    page.get_by_role("button",name="Cloud",exact=True).click()
    expect(selector.locator("option")).to_have_text(["DeepSeek", "NVIDIA Nemotron", "Mistral Large 4 (NVIDIA)"])
    selector.select_option(cloud_provider)
    expect(page.locator(".provider-studio")).to_have_attribute("data-provider-mode","cloud")
    expect(page.locator("[data-cloud-confirm]")).to_be_visible()
    expect(page.locator(".provider-reason")).to_contain_text("Test provider unavailable")
    page.get_by_role("button",name="Local",exact=True).click()
    expect(page.locator(".provider-studio")).to_have_attribute("data-provider-mode","local")
    expect(selector.locator("option")).to_have_text(["Ollama"])
    page.get_by_role("button",name="Cloud",exact=True).click()
    expect(selector).to_have_value(cloud_provider)
    expect(page.locator("[data-cloud-confirm]")).not_to_be_checked()
    assert generated==[]



def test_map_focus_connections_preserves_selection_across_dimensions(page,live_app):
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=explorer")
    focus=page.locator("#map-focus-connections")
    expect(focus).to_be_disabled()
    expect(page.locator("#context-asset-select")).to_be_visible()
    options=page.locator("#context-asset-select option").evaluate_all("els=>els.map(e=>({value:e.value,text:e.textContent}))")
    asset=next(r for r in options if r["text"]=="api.example.test")
    page.locator("#context-asset-select").select_option(asset["value"])
    expect(focus).to_be_enabled()
    focus.click()
    expect(focus).to_have_attribute("aria-pressed","true")
    expect(page.locator("#map-connection-count")).to_contain_text("saved connections")
    focused_count=int(page.locator("#graph-visible-count").inner_text().split()[0])
    page.locator("#btn-2d").click()
    expect(page.locator("#graph-2d canvas")).to_be_visible()
    expect(page.locator(".context-intelligence h1")).to_have_text("api.example.test")
    expect(focus).to_have_attribute("aria-pressed","true")
    ARTIFACTS.mkdir(parents=True,exist_ok=True)
    page.locator("#btn-fit").click()
    page.screenshot(path=str(ARTIFACTS/"map-focus-connections.png"),full_page=True)
    focus.click()
    expect(focus).to_have_attribute("aria-pressed","false")
    page.wait_for_function("([minimum])=>parseInt(document.querySelector('#graph-visible-count').textContent)>=minimum",arg=[focused_count])
    page.locator("[data-context-clear]").click()
    expect(focus).to_be_disabled()

@pytest.mark.parametrize("transition", ["other_provider", "same_provider_again", "other_scan"])
def test_late_provider_status_cannot_replace_current_selection(page, live_app, transition):
    # Hold the first explicit cloud check while subsequent checks succeed.
    page.add_init_script("""(() => {
        const original = window.fetch.bind(window);
        window.fetch = function(input, options) {
            const url = new URL(input.url || input, location.href);
            if (url.pathname !== '/api/ai/status') return original(input, options);
            const provider = url.searchParams.get('provider') || 'ollama';
            if (provider === 'deepseek' && !window.releaseOldCheck) {
                return new Promise((resolve, reject) => {
                    window.releaseOldCheck = () => reject(new Error('obsolete cloud error'));
                });
            }
            return Promise.resolve(Response.json({
                provider, usable: true, model: 'fixture', reason: 'Current ' + provider
            }));
        };
    })();""")
    generations = []
    page.on("request", lambda r: generations.append(r.url)
            if r.method == "POST" and "ai-analysis" in r.url else None)
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=explorer")
    panel = page.locator(".context-provider")
    panel.locator(":scope > summary").click()
    status = panel.locator(".provider-reason")
    selector = panel.locator("[data-ai-provider]")
    expect(status).to_have_text("Current ollama")
    page.get_by_role("button",name="Cloud",exact=True).click()
    page.wait_for_function("typeof window.releaseOldCheck === 'function'")
    if transition == "other_scan":
        scans = page.locator("#domain-scan-select")
        other = next(value for value in scans.locator("option").evaluate_all(
            "options => options.map(option => option.value)") if value != str(live_app.scan_id))
        scans.select_option(other)
        expect(scans).to_have_value(other)
    else:
        page.get_by_role("button",name="Local",exact=True).click()
    expect(status).to_have_text("Current ollama")
    current = "ollama"
    if transition == "same_provider_again":
        page.get_by_role("button",name="Cloud",exact=True).click()
        current = "deepseek"
        expect(status).to_have_text("Current deepseek")
    page.evaluate("async () => { window.releaseOldCheck(); await new Promise(r => setTimeout(r, 0)); }")
    expect(selector).to_have_value(current)
    expect(status).to_have_text("Current " + current)
    assert not generations


@pytest.mark.parametrize("width,theme", [(390, "light"), (1440, "dark")])
def test_domains_outage_and_recovery(page, live_app, width, theme):
    page.set_viewport_size({"width": width, "height": 900})
    page.add_init_script(f"localStorage.setItem('reconai:appearance', '{theme}')")
    url = "**/api/scans?limit=200&offset=*"
    def outage(route):
        route.fulfill(status=503, json={"error": "Unavailable"})

    page.route(url, outage)
    page.goto(live_app.url)
    home = page.locator("#domain-portfolio")
    notice = home.get_by_role("alert")
    expect(notice.get_by_role("heading")).to_have_text("Saved assessments unavailable")
    expect(home.locator(".portfolio-metrics, .domain-empty")).to_have_count(0)
    expect(home.get_by_role("button", name="Retry")).to_be_in_viewport()
    assert home.evaluate("el => el.scrollWidth <= el.clientWidth")
    out = ARTIFACTS.parent / "domains-list-recovery"
    out.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out / f"{theme}-{width}.png"))
    page.unroute(url, outage)
    notice.get_by_role("button", name="Retry").click()
    domain = home.get_by_role("button", name="example.test", exact=True)
    expect(domain).to_be_visible()

    page.route(url, outage)
    home.get_by_role("button", name="Refresh").click()
    expect(notice).to_contain_text("Showing the list from")
    expect(domain).to_be_visible()
    expect(home.locator(".portfolio-metrics b").first).to_have_text("1")
    page.unroute(url, outage)
    page.route(url, lambda route: route.fulfill(json=[]))
    notice.get_by_role("button", name="Retry").click()
    expect(notice).to_have_count(0)
    expect(home.get_by_role("button", name="Start your first scan")).to_be_visible()
    expect(home.locator(".portfolio-metrics b").first).to_have_text("0")


@pytest.mark.parametrize("case", ["linked", "independent", "missing"])
def test_overview_uses_saved_evidence_and_fix_links(page, live_app, case):
    def saved_record(route):
        record = route.fetch().json()
        top = record["scoring_provenance"]["breakdown"]["top_contributors"][0]["finding_id"]
        finding = next(f for f in record["findings"] if f["finding_id"] == top)
        other = next(f for f in record["findings"] if f["finding_id"] != top)
        finding["evidence"] = {} if case == "missing" else {"service": "fixture-service"}
        fix = record["remediation_provenance"]["remediations"][0]
        related = [top] if case == "linked" else [other["finding_id"]] if case == "independent" else []
        fix.update(finding_ids=related, finding_id=next(iter(related), None))
        record["remediation_provenance"]["remediations"] = [fix]
        if case == "missing":
            record["status"] = "PARTIAL"
        route.fulfill(json=record)

    page.route(f"**/api/scan/{live_app.scan_id}", saved_record)
    page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section=overview")
    cards = page.locator(".decision-grid > section")
    if case == "missing":
        expect(cards.first).to_contain_text("No observation detail")
        expect(cards.last).to_contain_text("Finding link unavailable")
        expect(page.locator(".view-heading")).to_contain_text("Partial assessment")
    else:
        expect(cards.first).to_contain_text("fixture-service")
        if case == "linked":
            expect(cards.last).to_contain_text("FIX FOR THIS FINDING")
        else:
            expect(cards.last).to_contain_text("Applies to")
            expect(cards.last.locator('[data-object="finding"]')).to_be_visible()
    page.get_by_role("button", name="Compare assessments").click()
    expect(page.locator('[data-history-view="compare"]')).to_have_attribute("aria-pressed","true")
    expect(page.locator("#domain-scan-select")).to_have_value(str(live_app.scan_id))
