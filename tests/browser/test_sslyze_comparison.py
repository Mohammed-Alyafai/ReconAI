import pytest
from playwright.sync_api import expect
from reconai.core import database
from reconai.core.models import Asset, ScanResult, ServiceObservation, TLSFinding
from tests.browser.navigation import open_view


@pytest.mark.parametrize("captured", [False, True], ids=["legacy", "captured"])
def test_saved_trust_disagreement_visible_in_services(page, live_app, captured):
    domain = "tls.example.test"
    tls = TLSFinding(hostname=domain, ip="192.0.2.1", port=443, chain_valid=True,
        sslyze_check={"status":"Completed", "comparison":"Disagreement", "native_trusted":True, "trusted":False})
    if captured:
        tls.sslyze_check = {"basis": "captured_chain", "status": "Completed", "comparison": "Disagreement",
                            "local_ca_trusted": True, "trusted": False, "live_trusted": False}
    service = ServiceObservation(hostname=domain, ip=tls.ip, port=443, state="open", tls=tls)
    scan = database.save_scan(ScanResult(domain=domain, assets=[Asset(hostname=domain)], tls=[tls], services=[service]))
    page.goto(f"{live_app.url}/#assessment={scan}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview")).to_be_visible()
    open_view(page, "Services")
    row = page.locator(".service-record")
    if captured:
        expect(row).to_contain_text("Captured certificate · Disagreement")
        expect(row).to_contain_text("Local CA store: trusted")
        expect(row).to_contain_text("Live TLS connection: rejected")
    else:
        expect(row).to_contain_text("TLS trust · Disagreement")
        expect(row).to_contain_text("ReconAI (system): trusted")
    expect(row).to_contain_text("SSLyze (Mozilla): rejected")
