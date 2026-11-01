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
from dataclasses import dataclass
from reconai.core.config import scanner_option, scan_config, CONFIG

import dns.asyncresolver
import dns.resolver

from reconai.core.models import EmailSecurity, DNSQueryOutcome

logger = logging.getLogger(__name__)

_SPF_DNS_MECHANISM = re.compile(r"^(?:include:|exists:|ptr(?=[:/]|$)|a(?=[:/0-9]|$)|mx(?=[:/0-9]|$))", re.I)
_DMARC_POLICY_TAGS = {"p", "sp", "np"}


def _is_spf_record(record: str) -> bool:
    """Whether a TXT string has the exact SPF version section (RFC 7208)."""
    value = record
    return value[:6].lower() == "v=spf1" and (len(value) == 6 or value[6] == " ")


def _is_dmarc_record(record: str) -> bool:
    """DMARC version must be exact, case-sensitive, and the first tag."""
    value = record
    return value == "v=DMARC1" or value.startswith("v=DMARC1;")


def _parse_spf(record: str) -> tuple[bool, bool, list[str]]:
    """Return (present, uses_all, problems) for an SPF record.

    RFC 7208 caps 10 DNS-resolving *mechanisms* (include/a/mx/ptr/exists/
    redirect), not tokens — counting tokens flags a valid record of nine ip4:
    entries and misses a nested-include blowout.
    """
    problems: list[str] = []
    if not record:
        return False, False, ["No SPF record published."]
    if not _is_spf_record(record):
        problems.append("SPF record does not start with 'v=spf1'.")
        return False, False, problems

    tokens = [token.lower() for token in record.split()[1:]]
    mechanisms = 0
    has_redirect = False
    has_all = False
    for token in tokens:
        term = token[1:] if token[:1] in "+-~?" else token
        if term.startswith("redirect="):
            mechanisms += 1
            has_redirect = True
        elif term == "all" and token[:1] in ("-", "~"):
            has_all = True
        elif _SPF_DNS_MECHANISM.match(term):
            mechanisms += 1

    if mechanisms > 10:
        problems.append(
            f"SPF record uses {mechanisms} DNS-resolving mechanisms; the limit is 10 "
            "and receivers may return permerror."
        )
    # redirect= delegates the fallback result; it is part of the lookup limit
    # but is itself a policy when no mechanism matches.
    uses_all = has_all or has_redirect
    if not uses_all:
        problems.append("SPF record has no '~all' or '-all' policy — spoofing is permitted.")

    return True, uses_all, problems


def _parse_dmarc(record: str) -> tuple[dict[str, str], list[str]]:
    """Parse a DMARC record into tags; returns (tags, problems).

    Tag names are case-insensitive, while the RFC 9989 version value is exact
    and must be the first tag. Removed/unknown tags such as `pct` are ignored.
    """
    problems: list[str] = []
    if not record:
        return {}, ["No DMARC record published — domain is spoofable."]

    parts = record.split(";")
    first = parts[0].strip()
    if first != "v=DMARC1":
        return {}, ["DMARC record has an invalid version tag or version is not first."]

    tags: dict[str, str] = {"v": "DMARC1"}
    for part in parts[1:]:
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, _, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if key:
            # Preserve case in addresses/extension values; policy values are
            # case-insensitive and normalized below.
            tags[key] = value.lower() if key in _DMARC_POLICY_TAGS or key == "t" else value

    policy = tags.get("p")
    if not policy:
        # RFC 9989 defines p=none as the default for an otherwise valid record.
        policy = tags["p"] = "none"
    elif policy == "none":
        problems.append("DMARC policy is 'none' — monitoring only, no enforcement.")
    elif policy not in ("quarantine", "reject"):
        problems.append(f"DMARC policy '{policy}' does not enforce.")

    test_mode = tags.get("t", "n")
    if test_mode not in ("y", "n"):
        problems.append(f"DMARC 't' value '{test_mode}' is invalid; expected 'y' or 'n'.")
    elif test_mode == "y" and policy != "none":
        effective = "quarantine" if policy == "reject" else "none"
        problems.append(
            f"DMARC test mode (t=y) softens p={policy} to an effective {effective} policy."
        )

    for tag in ("sp", "np"):
        value = tags.get(tag)
        if value is not None and value not in ("none", "quarantine", "reject"):
            problems.append(f"DMARC '{tag}' policy '{value}' is invalid.")

    # rua and sp are both OPTIONAL in RFC 7489. rua is a reporting convenience;
    # sp inherits p when absent, which is safe when p already enforces.
    if policy in ("quarantine", "reject") and "rua" not in tags:
        problems.append(
            "DMARC enforces but publishes no 'rua' tag — no aggregate reports are collected."
        )
    if policy == "none" and tags.get("sp") in (None, "none"):
        problems.append("No 'sp' subdomain policy and 'p=none' — subdomains are unprotected.")

    return tags, problems


@dataclass(frozen=True)
class DNSQueryResult:
    outcome: DNSQueryOutcome
    records: list[str]
    error: str = ""


async def _query(resolver, name: str, record_type: str) -> DNSQueryResult:
    try:
        answers = await resolver.resolve(name, record_type, lifetime=scanner_option("email_timeout", 5))
        if record_type == "TXT":
            records = [b"".join(r.strings).decode("utf-8", errors="replace") for r in answers]
        else:
            records = sorted({str(r.exchange).rstrip(".") for r in answers})
        return DNSQueryResult(DNSQueryOutcome.EXISTS if records else DNSQueryOutcome.ABSENT, records)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return DNSQueryResult(DNSQueryOutcome.ABSENT, [])
    except (dns.exception.Timeout, TimeoutError):
        return DNSQueryResult(DNSQueryOutcome.TIMEOUT, [], "DNS query timed out")
    except dns.exception.DNSException:
        return DNSQueryResult(DNSQueryOutcome.ERROR, [], "DNS resolver failed")
    except Exception:  # noqa: BLE001 - unknown must not become absence
        return DNSQueryResult(DNSQueryOutcome.UNKNOWN, [], "DNS query could not be assessed")


async def _resolve_txt(resolver: dns.asyncresolver.Resolver, name: str) -> DNSQueryResult:
    return await _query(resolver, name, "TXT")


async def _resolve_mx(resolver: dns.asyncresolver.Resolver, domain: str) -> DNSQueryResult:
    return await _query(resolver, domain, "MX")


async def analyse_email_security(domain: str) -> EmailSecurity:
    """Collect and assess SPF, DMARC and MX for *domain*."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = scanner_option("email_timeout", 5)
    resolver.lifetime = scanner_option("email_timeout", 5)
    nameservers = scanner_option("resolver_nameservers", None)
    if nameservers is not None:
        resolver.nameservers = nameservers

    spf_query, dmarc_query, mx_query = await asyncio.gather(
        _resolve_txt(resolver, domain),
        _resolve_txt(resolver, f"_dmarc.{domain}"),
        _resolve_mx(resolver, domain),
    )
    queries = {"spf": spf_query, "dmarc": dmarc_query, "mx": mx_query}
    assessed = {DNSQueryOutcome.EXISTS, DNSQueryOutcome.ABSENT}
    spf_records, dmarc_records, mx = (q.records for q in (spf_query, dmarc_query, mx_query))

    # Only a genuine v=spf1 / v=DMARC1 record counts. Falling back to "the first
    # TXT record" meant an unrelated google-site-verification string at
    # _dmarc.<domain> satisfied the DMARC check and silently erased the tool's
    # flagship email finding.
    matching_spf = [r for r in spf_records if _is_spf_record(r)]
    matching_dmarc = [r for r in dmarc_records if _is_dmarc_record(r)]
    spf = matching_spf[0] if matching_spf else None
    dmarc = matching_dmarc[0] if len(matching_dmarc) == 1 else None

    spf_present, spf_all, spf_problems = _parse_spf(spf or "")
    if spf_query.outcome not in assessed:
        spf_problems = []
    if len(matching_spf) > 1:
        spf_problems.append(
            f"Multiple SPF records ({len(matching_spf)}) were published; RFC 7208 requires a permerror."
        )
        spf_present = False
    if len(matching_dmarc) > 1:
        dmarc_problems = [
            f"Multiple DMARC records ({len(matching_dmarc)}) were published; receivers discard them."
        ]
        dmarc_tags = {}
    else:
        dmarc_tags, dmarc_problems = _parse_dmarc(dmarc or "")
    if dmarc_query.outcome not in assessed:
        dmarc_problems = []

    problems = spf_problems + dmarc_problems
    if not mx and mx_query.outcome == DNSQueryOutcome.ABSENT:
        problems.append("No MX records published; mail routing requires validation.")

    selectors = list(dict.fromkeys(scanner_option('dkim_selectors', scan_config(CONFIG).dkim_selectors)))
    if len(selectors) > 10 or any(not isinstance(s, str) or len(s) > 100 or
        not re.fullmatch(r'[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*', s) for s in selectors):
        raise ValueError('DKIM requires at most 10 explicit selectors, each at most 100 safe characters.')
    dkim = {}
    for selector in selectors:
        query = await _resolve_txt(resolver, f'{selector}._domainkey.{domain}')
        keys = [record for record in query.records if re.search(r'(?:^|;)\s*p\s*=', record)]
        # Publishing a key is observable. Signing effectiveness needs a message
        # and is deliberately not inferred from DNS presence.
        usable = False
        if len(keys) == 1:
            pairs = [part.strip().split('=', 1) for part in keys[0].split(';') if part.strip()]
            tags = {pair[0].strip(): pair[1].strip() for pair in pairs if len(pair) == 2}
            usable = (len(tags) == len(pairs) and tags.get('v', 'DKIM1') == 'DKIM1' and
                      tags.get('k', 'rsa') in {'rsa', 'ed25519'} and
                      bool(re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', tags.get('p', ''))))
        state = ('DKIM_PRESENT' if usable else 'DKIM_NOT_OBSERVED') if query.outcome in assessed else (
            'ERROR' if query.outcome == DNSQueryOutcome.ERROR else 'UNKNOWN')
        dkim[selector] = {'query_outcome': query.outcome.value, 'state': state, 'records': query.records, 'error': query.error}
    dkim_state = ('DKIM_SELECTOR_REQUIRED' if not selectors else 'UNKNOWN' if any(d['state'] == 'UNKNOWN' for d in dkim.values()) else
                  'ERROR' if any(d['state'] == 'ERROR' for d in dkim.values()) else
                  'DKIM_PRESENT' if any(d['state'] == 'DKIM_PRESENT' for d in dkim.values()) else 'DKIM_NOT_OBSERVED')
    check_states = {}
    for name, query in queries.items():
        if query.outcome not in assessed:
            check_states[name] = 'ERROR' if query.outcome == DNSQueryOutcome.ERROR else 'UNKNOWN'
        elif name == 'spf':
            check_states[name] = 'PASS' if spf_present and not spf_problems else 'FAIL'
        elif name == 'dmarc':
            check_states[name] = 'PASS' if dmarc_tags and not dmarc_problems else 'FAIL'
        else:
            check_states[name] = 'PASS' if mx else 'FAIL'
    check_states['dkim'] = 'NOT_ASSESSED' if not selectors else ('UNKNOWN' if dkim_state == 'UNKNOWN' else 'ERROR' if dkim_state == 'ERROR' else 'PASS' if dkim_state == 'DKIM_PRESENT' else 'UNKNOWN')

    return EmailSecurity(
        domain=domain,
        spf_record=spf,
        spf_valid=spf_present,
        spf_all_mechanism=spf_all,
        dmarc_record=dmarc,
        dmarc_policy=dmarc_tags.get("p"),
        dmarc_effective_policy=(
            ("quarantine" if dmarc_tags.get("p") == "reject" else "none")
            if dmarc_tags.get("t", "n") == "y" and dmarc_tags.get("p") in ("reject", "quarantine")
            else dmarc_tags.get("p")
        ),
        dmarc_subdomain_policy=dmarc_tags.get("sp"),
        dmarc_nonexistent_policy=dmarc_tags.get("np"),
        mx_records=mx,
        problems=problems,
        query_outcomes={name: q.outcome for name, q in queries.items()},
        query_errors={name: q.error for name, q in queries.items() if q.error},
        dkim_state=dkim_state, dkim_selectors=dkim, check_states=check_states,
    )
