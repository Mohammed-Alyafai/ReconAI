import asyncio
from concurrent.futures import ThreadPoolExecutor

from playwright.sync_api import expect
from reconai.core import database
from reconai.core.models import EmailSecurity, ScanResult
from reconai.scanners import dkim_key, dmarc_compare
from tests.browser.navigation import open_view
import pytest


def test_reopen_published_dmarc_comparison(page, live_app):
    if not dmarc_compare.tool_python().is_file():
        pytest.skip("optional checkdmarc environment missing")
    record = "v=DMARC1; p=reject; rua=mailto:reports@example.test"
    with ThreadPoolExecutor(max_workers=1) as executor:
        comparison = executor.submit(asyncio.run, dmarc_compare.compare(record, "reject")).result()
        spf = executor.submit(asyncio.run, dmarc_compare.compare("v=spf1 +all -all", "pass", kind="spf")).result()
    email = EmailSecurity(domain="example.test", dmarc_record=record, dmarc_policy="reject",
                          mx_check={"comparison": "Agreement", "reconai_status": "Mail exchangers published",
                                    "dnslib_status": "Mail exchangers published", "reconai_records": [[5, "mx.example.test"]],
                                    "dnslib_records": [[5, "mx.example.test"]]},
                          dkim_selectors={"mail": {"key_check": dkim_key.compare(["p="])}},
                          spf_record="v=spf1 +all -all", published_policy_check=comparison, published_spf_all_check=spf)
    scan = database.save_scan(ScanResult(domain=email.domain, email_security=email))
    page.goto(f"{live_app.url}/#assessment={scan}&section=overview")
    expect(page.get_by_role("heading", name="Assessment overview", exact=True)).to_be_visible()
    open_view(page, "Services")
    expect(page.get_by_text("Published DMARC policy", exact=False).first).to_contain_text("Agreement")
    page.get_by_text("Published DMARC policy", exact=False).first.click()
    expect(page.get_by_text("ReconAI: reject", exact=False).first).to_contain_text("checkdmarc: reject")
    expect(page.get_by_text("Published SPF all mechanism", exact=False).first).to_contain_text("Agreement")
    expect(page.get_by_text("SPF permits senders", exact=False)).to_be_visible()
    page.get_by_text("Published SPF all mechanism", exact=False).first.click()
    expect(page.get_by_text("ReconAI: pass", exact=False).first).to_contain_text("checkdmarc: pass")
    expect(page.get_by_text("DKIM key", exact=False).first).to_contain_text("Key revoked")
    expect(page.get_by_text("dkimpy: rejected", exact=False).first).to_be_visible()
    expect(page.get_by_text("Published MX routing", exact=False).first).to_contain_text("Agreement")
    expect(page.get_by_text("dnslib: Mail exchangers published 5 mx.example.test", exact=False).first).to_be_visible()
