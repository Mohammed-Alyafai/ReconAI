"""Saved path presentation preserves evidence and tracing across viewport sizes."""
from pathlib import Path
import pytest
from playwright.sync_api import expect
from reconai.core import database
from tests.browser.test_dashboard import insights, select_assessment
from tests.test_attack_graph_phase7 import sample


@pytest.mark.parametrize("width", [390, 768, 1440])
def test_saved_path_steps_evidence_and_snapshot(page, live_app, width):
    identifier = database.save_scan(sample())
    page.set_viewport_size({"width": width, "height": 1000})
    endpoint = f"{live_app.url}/api/scan/{identifier}/graph"
    before = page.request.get(endpoint).json()
    select_assessment(page, live_app)
    insights(page, "Paths")
    cards = page.locator(".path-summary")
    expect(cards).to_have_count(len(before["paths"]))
    assert cards.evaluate_all("els => els.map(el => el.dataset.pathId)") == [p["path_id"] for p in before["paths"]]
    expect(cards.first).to_contain_text("Saved rank 1")
    expect(cards.first).to_contain_text("Modeled hypothesis")
    trace = cards.first.locator('[data-action="trace"]')
    trace.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#path-detail")).to_contain_text("Hypothesis")
    detail = page.locator(".selected-path-detail")
    expect(detail).to_be_visible()
    expect(detail.locator(".path-step-list > li")).to_have_count(len(before["paths"][0]["ordered_steps"]))
    expect(detail).to_contain_text("Validation required")
    for requirement in before["paths"][0]["verification_required"]:
        expect(detail).to_contain_text(requirement)
    expect(detail).to_contain_text("Remediation effects are modeled")
    out = Path(__file__).resolve().parents[2] / "test-artifacts/ui-redesign-phase9/after"
    out.mkdir(parents=True, exist_ok=True)
    detail.locator(".path-step-list").scroll_into_view_if_needed()
    page.screenshot(path=str(out / f"path-steps-{width}.png"))
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert page.locator("#dashboard-content").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    detail.locator('[data-object="finding"]').first.click()
    expect(page.locator("#details-panel")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#details-panel")).to_be_hidden()
    assert page.request.get(endpoint).json() == before
