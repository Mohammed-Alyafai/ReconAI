"""Assessment snapshots, retaining unknown coverage without inventing facts."""

from reconai.core.models import utcnow
import copy


def finalize(result, policy):
    policy = copy.deepcopy(policy)
    policy["scope"]["target"] = result.domain
    hosts = result.completeness
    coverage = {}
    for host in result.assets:
        recorded = dict(hosts.get(host.hostname, {}))
        recorded["dns"] = recorded.get("dns", "COMPLETED" if host.ip_addresses else "UNKNOWN") if policy["checks"]["dns"] else "NOT_ASSESSED"
        for check in ("ports", "http", "tls", "technology"):
            recorded.setdefault(check, "UNKNOWN" if policy["checks"].get('http' if check == 'technology' else check) else "NOT_ASSESSED")
        coverage[host.hostname] = recorded
    checks = {}
    for check in ("dns", "ports", "http", "tls", "technology"):
        states = [value[check] for value in coverage.values()]
        checks[check] = ("NOT_ASSESSED" if not policy["checks"].get('http' if check == 'technology' else check) else
                         "COMPLETED" if states and all(s in ("COMPLETED", "NOT_ASSESSED") for s in states) and "COMPLETED" in states else
                         "NOT_ASSESSED" if states and all(s == "NOT_ASSESSED" for s in states) else
                         "DEGRADED" if any(s in ("FAILED", "DEGRADED") for s in states) else "UNKNOWN")
    email = result.email_security
    checks["email"] = ("COMPLETED" if email and all(email.query_outcomes.get(k) in ("EXISTS", "ABSENT")
                         for k in ("spf", "dmarc", "mx")) else "UNKNOWN")
    checks["cve"] = ("NOT_ASSESSED" if not policy["checks"]["cve"] or result.health.get("nvd") == "skipped" else
                     "COMPLETED" if result.health.get("nvd") == "ok" and result.health.get("kev") in ("ok", "skipped") else "DEGRADED")
    checks["ai"] = "NOT_ASSESSED"  # On-demand AI outcomes have their own persisted timestamps/source.
    if result.intelligence_queries or result.intelligence_completeness != 'NOT_ASSESSED':
        checks['cve'] = {'COMPLETE': 'COMPLETED', 'PARTIAL': 'DEGRADED', 'ERROR': 'FAILED',
                         'UNKNOWN': 'UNKNOWN', 'NOT_ASSESSED': 'NOT_ASSESSED'}[result.intelligence_completeness]
    checks['dkim'] = ('NOT_ASSESSED' if not email or email.dkim_state == 'DKIM_SELECTOR_REQUIRED' else
                      'COMPLETED' if email.dkim_state == 'DKIM_PRESENT' else 'UNKNOWN')
    result.scan_policy = policy
    result.completeness = {"version": 1, "checks": checks, "hosts": coverage}
    observed_at = result.finished_at or utcnow()
    observations = []

    def append(source, target, status, payload, provider=None):
        observations.append(dict(source=source, target=target, observed_at=payload.get('observed_at') or payload.get('requested_at') or payload.get('retrieved_at') or observed_at,
                                 status=status, provider=provider, payload=payload))

    for asset in result.assets:
        append("discovery", asset.hostname, "COMPLETED", asset.model_dump(mode="json"), asset.source)
        append("dns", asset.hostname, coverage[asset.hostname]["dns"],
               {"ip_addresses": asset.ip_addresses, "query_outcomes": coverage[asset.hostname].get("dns_outcomes", {}),
                "records": asset.dns_records},
               policy.get("scanner_options", {}).get("resolver_nameservers", "system resolver"))
        for check in ("ports", "http", "tls"):
            append(check, asset.hostname, coverage[asset.hostname][check], {"scope": policy["options"].get("ports", [])})
    if 'wildcard_dns' in result.health:
        wildcard = result.health['wildcard_dns']
        append('wildcard_dns', result.domain, 'COMPLETED' if wildcard in {'DETECTED', 'NOT_DETECTED'} else 'UNKNOWN',
               {'outcome': wildcard, 'maximum_control_queries': 3}, 'configured DNS resolver')
    for source, values in (("ports", result.ports), ("http", result.technologies), ("tls", result.tls), ("cve", result.cves)):
        for item in values:
            target = getattr(item, "hostname", None) or getattr(item, "host", None) or result.domain
            state = getattr(item, 'check_state', None)
            status = 'FAILED' if state == 'ERROR' else 'UNKNOWN' if state == 'UNKNOWN' else 'COMPLETED'
            if source == 'cve' and item.applicability in {'UNKNOWN', 'POTENTIALLY_APPLICABLE'}:
                status = 'UNKNOWN'
            append(source, target, status, item.model_dump(mode="json"),
                   policy["configuration"].get("nvd_base_url") if source == "cve" else None)
    if email:
        append("email", email.domain, checks["email"], email.model_dump(mode="json"), "configured DNS resolver")
    for service in result.services:
        append('service', service.hostname, 'COMPLETED' if service.state in {'open', 'closed'} else 'UNKNOWN', service.model_dump(mode='json'), service.source)
    for query in result.intelligence_queries:
        append('vulnerability_query', result.domain, 'COMPLETED' if query['state'] in {'SUCCESS', 'CACHE_HIT'} else 'UNKNOWN', query, query['provider'])
    result.observations = observations
    if any(state in ("DEGRADED", "UNKNOWN", "FAILED") for state in checks.values()) and result.status == "COMPLETED":
        result.status = "PARTIAL"
    return result
