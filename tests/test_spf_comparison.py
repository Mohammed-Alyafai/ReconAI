import asyncio

import pytest

from reconai.scanners import dmarc_compare, email_security as email


@pytest.mark.parametrize("records,expected", [
    (["v=spf1 include:example.invalid -all"], "fail"),
    (["v=spf1 ~ALL"], "softfail"), (["v=spf1 ?all"], "neutral"),
    (["v=spf1 +all -all"], "pass"), (["v=spf1 all"], "pass"),
    (["v=spf1 redirect=example.invalid"], "absent"),
    (["v=spf1 -all", "v=spf1 ~all"], None), ([], None),
])
def test_collector_compares_only_one_captured_record(monkeypatch, records, expected):
    if expected and not dmarc_compare.tool_python().is_file():
        pytest.skip("optional checkdmarc environment missing")

    async def query(resolver, name, kind):
        values = records if name == "example.test" and kind == "TXT" else []
        state = email.DNSQueryOutcome.EXISTS if values else email.DNSQueryOutcome.ABSENT
        return email.DNSQueryResult(state, values)

    monkeypatch.setattr(email, "_query", query)
    observed = asyncio.run(email.analyse_email_security("example.test"))
    result = observed.published_spf_all_check
    if expected == "pass":
        assert observed.check_states["spf"] == "FAIL"
        assert not observed.spf_all_mechanism
    assert result["reconai_policy"] == result.get("checkdmarc_policy") == expected
    assert result["comparison"] == ("Agreement" if expected else "Incomplete coverage")
