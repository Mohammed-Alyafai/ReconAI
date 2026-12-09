"""Compare two decoders of one DNS response, including MX preference values."""
from dnslib import DNSRecord, DNSError, QTYPE, RCODE


def routing(rows, absent):
    if absent:
        return "No MX published"
    if rows == [(0, ".")]:
        return "Null MX (declines mail)"
    if any(host == "." for _, host in rows):
        return "Invalid null MX"
    return "Mail exchangers published" if rows else "Unknown"


def compare(name, outcome, pairs, wire):
    rows = sorted(set(pairs))
    assessed = outcome in ("EXISTS", "ABSENT")
    native = routing(rows, outcome == "ABSENT") if assessed else outcome
    result = {"comparison": "Incomplete coverage", "reconai_status": native, "reconai_records": rows}
    if not assessed or not wire:
        return result
    try:
        msg = DNSRecord.parse(wire)
        owner = name.rstrip(".").encode("idna").decode().lower() + "."
        if (not msg.header.qr or msg.header.tc or len(msg.questions) != 1 or
                msg.q.qtype != QTYPE.MX or msg.q.qclass != 1 or str(msg.q.qname).lower() != owner or
                msg.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN)):
            return result
        seen = set()
        while owner not in seen:
            seen.add(owner)
            answers = [rr for rr in msg.rr if rr.rclass == 1 and str(rr.rname).lower() == owner]
            aliases = {str(rr.rdata.label).lower() for rr in answers if rr.rtype == QTYPE.CNAME}
            secondary = sorted({(rr.rdata.preference, str(rr.rdata.label).lower().rstrip(".") or ".")
                                for rr in answers if rr.rtype == QTYPE.MX})
            if not aliases:
                break
            if len(aliases) != 1 or secondary:
                return result
            owner = aliases.pop()
        else:
            return result
        if msg.header.rcode == RCODE.NXDOMAIN and secondary:
            return result
        status = routing(secondary, not secondary)
        result.update(dnslib_status=status, dnslib_records=secondary,
                      comparison="Agreement" if native == status and rows == secondary else "Disagreement")
    except (DNSError, ValueError, UnicodeError):
        pass
    return result
