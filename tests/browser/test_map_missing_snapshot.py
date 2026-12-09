"""Historical assessments without retained graphs must explain the empty workspace."""
import json
from pathlib import Path
import pytest
from playwright.sync_api import expect

@pytest.mark.parametrize("section", ["explorer", "paths"])
def test_missing_saved_graph_uses_readable_main_area(page, live_app, section):
    def historical(route):
        response = route.fetch()
        record = response.json()
        record["graph_provenance"] = {"available": False}
        route.fulfill(response=response, body=json.dumps(record))
    page.route(f"**/api/scan/{live_app.scan_id}", historical)
    if section == "explorer":
        page.goto(live_app.url)
        page.get_by_role("button", name="Open map for example.test").click()
    else:
        page.goto(f"{live_app.url}/#assessment={live_app.scan_id}&section={section}")
    expect(page.get_by_text("No saved graph snapshot for this assessment", exact=True)).to_be_visible()
    expect(page.locator("body")).to_have_class(__import__("re").compile("graph-unavailable"))
    assert page.locator("#inspector").bounding_box()["width"] > 800
    expect(page.locator("#workbench")).to_be_hidden()
    out = Path(__file__).resolve().parents[2] / "test-artifacts/phase1-map-repair"
    page.screenshot(path=str(out / f"missing-{section}.png"))
    page.get_by_role("button", name="Review saved findings", exact=True).first.click()
    expect(page.locator("#domain-scan-select")).to_have_value(str(live_app.scan_id))
    expect(page.locator("body")).to_have_attribute("data-section", "findings")
