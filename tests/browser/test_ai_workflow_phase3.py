"""The unchanged report UI displays an explicitly selected saved comparison."""
import pytest
from playwright.sync_api import expect

from reconai.ai.analysis import generate_analysis
from reconai.core import database
from scripts.create_demo import OfflineProvider, assessment
from tests.browser.test_ai_analyst_experience import open_report


@pytest.mark.parametrize("width", [1440, 390])
def test_selected_baseline_is_visible_without_ui_changes(page, live_app, monkeypatch, width):
    monkeypatch.setenv("AI_WORKFLOW", "langgraph")
    baseline = database.save_scan(assessment(False))
    current = database.save_scan(assessment(True))
    result = database.load_result(current)
    outcome = generate_analysis(result, OfflineProvider(), baseline_scan_id=baseline)
    database.save_ai_outcome(current, outcome.as_dict())
    page.set_viewport_size({"width": width, "height": 1000})
    open_report(page, live_app, current)
    report = page.locator(".analyst-report")
    expect(report).to_contain_text("Saved scan comparison")
    expect(report).to_contain_text(f"Baseline scan {baseline}")
    expect(report).to_contain_text("NOT_REASSESSED and UNKNOWN do not establish resolution")
    expect(report).not_to_contain_text("No explicit comparison selected")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
