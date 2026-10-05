"""Email security posture: SPF, DMARC, and MX records via DNS.

Almost every student project skips this. It's cheap, it's fully passive (TXT and
MX lookups only — no packets to the target's web stack), and missing DMARC is
one of the most common real findings you can report to a non-technical
audience, which makes it valuable in the executive report.
"""

from __future__ import annotations

import asyncio
import logging
import re

import dns.asyncresolver
import dns.resolver

from reconai.core.models import EmailSecurity

logger = logging.getLogger(__name__)

_SPF_MECHANISMS = ("include:", "a", "mx", "ip4:", "ip6:", "exists:", "redirect=")
_DMARC_TAGS = ("v", "p", "sp", "rua", "ruf", "pct")


def _parse_spf(record: str) -> tuple[bool, bool, list[str]]:
    """Return (present, uses_all, problems) for an SPF record."""
    problems: list[str] = []
    if not record:
        return False, False, ["No SPF record published."]
    if record.startswith("v=spf1"):
        pass
    else:
        problems.append("SPF record does not start with 'v=spf1'.")
    if len(record.split()) > 10:
        problems.append("SPF record exceeds the 10-lookup limit and may be ignored.")
    uses_all = "~all" in record or "-all" in record
    if not uses_all:
        problems.append("SPF record has no '~all' or '-all' policy — soft-fail permits spoofing.")
    if record.count("include:") > 3:
        problems.append("SPF record is include-heavy; multiple DNS lookups slow delivery and risk errors.")
    return True, uses_all, problems


def _parse_dmarc(record: str) -> tuple[dict[str, str], list[str]]:
    """Parse a DMARC record into tags; returns (tags, problems)."""
    problems: list[str] = []
    if not record:
        return {}, ["No DMARC record published — domain is spoofable."]

    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, _, value = part.partition("=")
        tags[key.strip()] = value.strip()

    policy = tags.get("p")
    if not policy:
        problems.append("DMARC record missing required 'p' tag.")
    elif policy == "none":
        problems.append("DMARC policy is 'none' — monitoring only, no enforcement.")
    elif policy not in ("quarantine", "reject"):
        problems.append(f"DMARC policy '{policy}' does not enforce.")

    if "rua" not in tags:
        problems.append("DMARC record has no 'rua' tag — nobody receives aggregate reports.")

    if tags.get("sp") in ("none", None):
        problems.append("No 'sp' subdomain policy — subdomains inherit 'p' implicitly.")

    return tags, problems


async def _resolve_txt(resolver: dns.asyncresolver.Resolver, name: str) -> list[str]:
    try:
        answers = await resolver.resolve(name, "TXT", lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout, Exception):  # noqa: BLE001
        return []
    out: list[str] = []
    for rdata in answers:
        try:
            out.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            out.append(str(rdata).strip('"'))
    return out


async def _resolve_mx(resolver: dns.asyncresolver.Resolver, domain: str) -> list[str]:
    try:
        answers = await resolver.resolve(domain, "MX", lifetime=5)
    except Exception:  # noqa: BLE001
        return []
    return sorted({str(rdata.exchange).rstrip(".") for rdata in answers})


async def analyse_email_security(domain: str) -> EmailSecurity:
    """Collect and assess SPF, DMARC and MX for *domain*."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    spf_records, dmarc_records, mx = await asyncio.gather(
        _resolve_txt(resolver, domain),
        _resolve_txt(resolver, f"_dmarc.{domain}"),
        _resolve_mx(resolver, domain),
    )

    spf = next((r for r in spf_records if r.lower().startswith("v=spf1")), spf_records[0] if spf_records else None)
    dmarc = next((r for r in dmarc_records if r.lower().startswith("v=dmarc1")), dmarc_records[0] if dmarc_records else None)

    spf_present, spf_all, spf_problems = _parse_spf(spf or "")
    dmarc_tags, dmarc_problems = _parse_dmarc(dmarc or "")

    problems = spf_problems + dmarc_problems
    if not mx:
        problems.append("No MX records — domain does not receive email.")

    return EmailSecurity(
        domain=domain,
        spf_record=spf,
        spf_valid=spf_present,
        spf_all_mechanism=spf_all,
        dmarc_record=dmarc,
        dmarc_policy=dmarc_tags.get("p"),
        dmarc_subdomain_policy=dmarc_tags.get("sp"),
        mx_records=mx,
        problems=problems,
    )