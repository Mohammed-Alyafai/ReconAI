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
    """Return (present, uses_all, problems) for an SPF record.

    RFC 7208 caps 10 DNS-resolving *mechanisms* (include/a/mx/ptr/exists/
    redirect), not tokens — counting tokens flags a valid record of nine ip4:
    entries and misses a nested-include blowout.
    """
    problems: list[str] = []
    if not record:
        return False, False, ["No SPF record published."]
    lowered = record.lower()

    if not lowered.startswith("v=spf1"):
        problems.append("SPF record does not start with 'v=spf1'.")

    # redirect= hands policy authority to another record entirely.
    has_redirect = "redirect=" in lowered
    if has_redirect:
        uses_all = True  # policy is governed by the redirect target
    else:
        mechanisms = sum(
            1 for token in record.split()
            if token.lower().startswith(("include:", "a", "mx", "ptr", "exists:"))
            and token.lower() != "all"
        )
        if mechanisms > 10:
            problems.append(
                f"SPF record uses {mechanisms} DNS-resolving mechanisms; the limit is 10 "
                "and receivers may return permerror."
            )
        uses_all = "~all" in lowered or "-all" in lowered
        if not uses_all:
            problems.append("SPF record has no '~all' or '-all' policy — spoofing is permitted.")

    return True, uses_all, problems


def _parse_dmarc(record: str) -> tuple[dict[str, str], list[str]]:
    """Parse a DMARC record into tags; returns (tags, problems).

    Tag names and the `v`/`p` values are case-insensitive per RFC 7489 §6.3, so
    keys are lowercased on parse. Getting this wrong made a `P=reject` record
    look tagless and produced zero findings on a strongly-protected domain.
    """
    problems: list[str] = []
    if not record:
        return {}, ["No DMARC record published — domain is spoofable."]

    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, _, value = part.partition("=")
        tags[key.strip().lower()] = value.strip().lower()

    if tags.get("v") not in (None, "dmarc1"):
        problems.append(f"DMARC record declares an unexpected version '{tags.get('v')}'.")

    policy = tags.get("p")
    if not policy:
        problems.append("DMARC record missing required 'p' tag.")
    elif policy == "none":
        problems.append("DMARC policy is 'none' — monitoring only, no enforcement.")
    elif policy not in ("quarantine", "reject"):
        problems.append(f"DMARC policy '{policy}' does not enforce.")

    # pct=0 means zero messages are actually acted on, whatever p says.
    pct = tags.get("pct")
    if pct is not None:
        try:
            if not 0 <= int(pct) <= 100:
                problems.append(f"DMARC 'pct' value '{pct}' is outside the valid range 0-100.")
            elif int(pct) == 0:
                problems.append("DMARC 'pct=0' means the policy applies to no messages at all.")
            elif policy in ("quarantine", "reject") and int(pct) < 100:
                problems.append(
                    f"DMARC policy '{policy}' applies to only {pct}% of messages; "
                    "use pct=100 for full enforcement."
                )
        except ValueError:
            problems.append(f"DMARC 'pct' value '{pct}' is not a number.")

    # rua and sp are both OPTIONAL in RFC 7489. rua is a reporting convenience;
    # sp inherits p when absent, which is safe when p already enforces.
    if policy in ("quarantine", "reject") and "rua" not in tags:
        problems.append(
            "DMARC enforces but publishes no 'rua' tag — no aggregate reports are collected."
        )
    if policy == "none" and tags.get("sp") in (None, "none"):
        problems.append("No 'sp' subdomain policy and 'p=none' — subdomains are unprotected.")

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

    # Only a genuine v=spf1 / v=DMARC1 record counts. Falling back to "the first
    # TXT record" meant an unrelated google-site-verification string at
    # _dmarc.<domain> satisfied the DMARC check and silently erased the tool's
    # flagship email finding.
    spf = next((r for r in spf_records if r.strip().lower().startswith("v=spf1")), None)
    dmarc = next((r for r in dmarc_records if r.strip().lower().startswith("v=dmarc1")), None)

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