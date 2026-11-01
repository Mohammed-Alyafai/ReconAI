"""Offline font delivery, accessible tokens and responsive foundation checks."""
from pathlib import Path

import pytest
from playwright.sync_api import expect

from tests.browser.navigation import open_view


@pytest.mark.parametrize("width,height", [(1440, 900), (1920, 1080), (768, 1024), (390, 844)])
def test_foundations_load_locally_and_preserve_workspace(page, live_app, width, height):
    page.set_viewport_size({"width": width, "height": height})
    failures = []
    page.on("response", lambda response: failures.append(response.url) if response.status >= 400 else None)
    page.goto(live_app.url)
    expect(page.locator("#scoring-summary")).to_be_visible()
    before = page.request.get(f"{live_app.url}/api/scan/{live_app.scan_id}").json()
    page.evaluate("""async () => {
        for (const face of ['400 14px "IBM Plex Sans"', '600 14px "IBM Plex Sans"',
                            '700 14px "IBM Plex Sans"', '400 12px "IBM Plex Mono"']) {
            const loaded = await document.fonts.load(face);
            if (!loaded.length || loaded.some(f => f.status !== 'loaded')) throw Error('Font not loaded: '+face);
        }
        await document.fonts.ready;
    }""")
    assert "IBM Plex Sans" in page.locator("body").evaluate("el => getComputedStyle(el).fontFamily")
    ratios = page.evaluate("""() => {
        const s=getComputedStyle(document.documentElement);
        const luminance=name => {
            const hex=s.getPropertyValue(name).trim().slice(1);
            const rgb=[0,2,4].map(i=>parseInt(hex.slice(i,i+2),16)/255)
                .map(v=>v<=0.04045?v/12.92:((v+0.055)/1.055)**2.4);
            return rgb[0]*0.2126+rgb[1]*0.7152+rgb[2]*0.0722;
        };
        const ratio=(a,b)=> {const x=luminance(a),y=luminance(b); return (Math.max(x,y)+0.05)/(Math.min(x,y)+0.05);};
        return {
            text:ratio('--rc-text','--rc-surface-raised'),
            secondary:ratio('--rc-text-secondary','--rc-surface-raised'),
            action:ratio('--rc-action-ink','--rc-action'),
            boundary:ratio('--rc-control-border','--rc-surface-raised'),
            severity:Math.min(...['critical','high','medium','low','info'].map(k=>ratio('--rc-'+k,'--rc-surface-raised')))
        };
    }""")
    assert all(ratios[key] >= 4.5 for key in ("text", "secondary", "action", "severity")), ratios
    assert ratios["boundary"] >= 3, ratios
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    out = Path(__file__).resolve().parents[2] / "test-artifacts/ui-redesign-phase3/after"
    out.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out / f"overview-{width}.png"))
    if width >= 768:
        open_view(page, "Findings")
        expect(page.locator("#finding-search")).to_be_visible()
        page.locator("#finding-search").focus()
        assert page.locator("#finding-search").evaluate("el=>getComputedStyle(el).outlineStyle") != "none"
        page.locator("#finding-search").fill("no-matching-saved-finding")
        expect(page.locator(".finding-card")).to_have_count(0)
        page.locator("#finding-search").fill("")
        page.screenshot(path=str(out / f"findings-{width}.png"))
    if width >= 768:
        open_view(page, "Reports")
        executive = page.locator('[data-report-audience="executive"]')
        technical = page.locator('[data-report-audience="technical"]')
        expect(executive).to_have_attribute("aria-pressed", "true")
        selected_border = executive.evaluate("el=>getComputedStyle(el).borderTopColor")
        assert selected_border != technical.evaluate("el=>getComputedStyle(el).borderTopColor")
        technical.click()
        expect(technical).to_have_attribute("aria-pressed", "true")
        assert technical.evaluate("el=>getComputedStyle(el).borderTopColor") == selected_border
        assert selected_border != executive.evaluate("el=>getComputedStyle(el).borderTopColor")
        page.screenshot(path=str(out / f"reports-{width}.png"))
    assert page.request.get(f"{live_app.url}/api/scan/{live_app.scan_id}").json() == before
    assert not failures, failures
    assert page.locator("#btn-start-scan").evaluate("el=>getComputedStyle(el).transitionDuration") == "0s"
