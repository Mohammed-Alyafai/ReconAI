import asyncio

import dns.message
import dns.resolver
import dns.rrset
import pytest

from reconai.scanners import email_security, mx_compare


def reply(rows, alias=False):
    q = dns.message.make_query("example.test.", "MX")
    msg = dns.message.make_response(q)
    owner = "mail.example.test." if alias else "example.test."
    if alias:
        msg.answer.append(dns.rrset.from_text("example.test.", 60, "IN", "CNAME", owner))
    if rows:
        msg.answer.append(dns.rrset.from_text(owner, 60, "IN", "MX", *rows))
    return q.question[0].name, dns.message.from_wire(msg.to_wire())


@pytest.mark.parametrize("rows,status", [
    (["5 mx.example.", "10 mx.example."], "Mail exchangers published"),
    (["0 ."], "Null MX (declines mail)"),
    (["0 .", "10 mail.example."], "Invalid null MX"),
    (["1 ."], "Invalid null MX"),
    ([], "No MX published"),
])
def test_two_parsers(rows, status):
    name, msg = reply(rows, alias=True)
    class Resolver:
        async def resolve(self, *args, **kwargs):
            if not rows:
                raise dns.resolver.NoAnswer(response=msg)
            return dns.resolver.Answer(name, 15, 1, msg)
    result = asyncio.run(email_security._query(Resolver(), "example.test", "MX"))
    check = result.mx_check
    assert check["comparison"] == "Agreement"
    assert check["reconai_status"] == check["dnslib_status"] == status
    if len(rows) == 2 and rows[0].startswith("5 "):
        assert check["dnslib_records"] == [(5, "mx.example"), (10, "mx.example")]


def test_mismatch_and_incomplete():
    _, msg = reply(["10 mx.example."])
    assert mx_compare.compare("example.test", "EXISTS", [(20, "mx.example")], msg.wire)["comparison"] == "Disagreement"
    for state, wire in [("TIMEOUT", None), ("ERROR", None), ("ABSENT", None), ("EXISTS", b"bad")]:
        assert mx_compare.compare("example.test", state, [], wire)["comparison"] == "Incomplete coverage"
