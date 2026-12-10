"""Deterministic native scoring; formulas in docs/PHASE6_SCORING_MODEL.md."""
import json
import math
from functools import lru_cache

from reconai.core.footprint import canonical, identity
from reconai.core.models import Finding, ScanResult
from reconai.core.scoring_config import ScoringConfig, load_config
from reconai.version import RISK_ENGINE_VERSION as VERSION


@lru_cache(maxsize=2048)
def _host(raw):
    return canonical(raw)[1]


def _exploitability(finding, config):
    if finding.category != 'cve':
        return 1.0, 'Native configuration severity; no CVSS vector invented'
    vector = str(finding.evidence.get('vector') or '')
    parts = dict(part.split(':', 1) for part in vector.split('/') if ':' in part)
    if any(parts.get(key) not in choices for key, choices in config.exploitability.items()):
        return config.unknown_exploitability, 'Missing/unsupported exploitability metrics'
    return math.prod(choices[parts[key]] for key, choices in config.exploitability.items()), vector


def finding_risk(finding: Finding, same_band_count=1, path_count=0, *, config=None,
                 exposure='unknown', importance='NORMAL', path_context=None):
    """Independent 0-100 finding risk; legacy rank/path inputs intentionally ignored."""
    config = ScoringConfig.model_validate((config or load_config()).model_dump())
    return _finding_risk(finding, config, exposure, importance)


def _finding_risk(finding, config, exposure, importance):
    if importance not in config.importance or exposure not in config.exposure:
        raise ValueError('Unsupported importance or exposure context')
    ev = finding.evidence
    base = config.severity[finding.severity.value]
    is_cve = finding.category == 'cve'
    cvss = finding.cvss_score if is_cve else None
    if cvss is not None and (isinstance(cvss, bool) or not math.isfinite(cvss) or not 0 <= cvss <= 10):
        cvss = None
    impact = (1 - config.cvss_share) * base + config.cvss_share * cvss * 10 if cvss is not None else base
    exploit, exploit_reason = _exploitability(finding, config)
    confidence_weight = config.confidence_floor + (1 - config.confidence_floor) * finding.confidence / 100
    applicability = str(ev.get('applicability') or 'UNKNOWN') if is_cve else 'NATIVE'
    match = str(ev.get('match_confidence') or 'UNKNOWN') if is_cve else 'NATIVE'
    raw_freshness = str(ev.get('freshness') or 'UNKNOWN') if is_cve else 'NATIVE'
    freshness = {'LIVE': 'FRESH', 'FRESH_CACHE': 'FRESH', 'STALE_CACHE': 'STALE'}.get(raw_freshness, raw_freshness)
    app_weight = config.applicability.get(applicability, config.applicability['UNKNOWN']) if is_cve else 1
    match_weight = config.match_confidence.get(match, config.match_confidence['UNKNOWN']) if is_cve else 1
    fresh_weight = config.freshness.get(freshness, config.freshness['UNKNOWN']) if is_cve else 1
    kev_status = ev.get('kev_status', 'UNKNOWN')
    kev = config.kev_bonus if is_cve and finding.is_kev and kev_status == 'LISTED' else 0
    raw = ((impact * config.exposure[exposure] * exploit) + kev) * confidence_weight * app_weight * match_weight * fresh_weight * config.importance[importance]
    score = min(100.0, max(0.0, raw))
    fid = finding.finding_id or finding.model_copy(deep=True).ensure_id()
    return score, {
        'finding_id': fid, 'title': finding.title, 'hostname': finding.hostname,
        'category': finding.category, 'severity': finding.severity.value,
        'base': base, 'cvss': cvss, 'cvss_share': config.cvss_share if cvss is not None else 0,
        'impact': impact, 'exposure': exposure, 'exposure_modifier': config.exposure[exposure],
        'exploitability': exploit, 'exploitability_reason': exploit_reason,
        'kev_status': kev_status, 'kev_bonus': kev,
        'confidence': finding.confidence, 'confidence_weight': confidence_weight,
        'applicability': applicability, 'applicability_modifier': app_weight,
        'match_confidence': match, 'match_modifier': match_weight,
        'freshness': freshness, 'provider_freshness': raw_freshness, 'freshness_modifier': fresh_weight,
        'importance': importance, 'asset_modifier': config.importance[importance],
        'risk_score': score, 'contribution': score, 'path_count': 0, 'path_multiplier': 1,
    }


def _aggregate(rows, tail, config):
    """Max plus bounded geometric tail; allocations sum to unrounded risk."""
    ordered = sorted(rows, key=lambda row: (-row['risk_score'], row['key']))
    if not ordered:
        return 0.0, {}
    maximum = ordered[0]['risk_score']
    weights = [(1 - config.tail_decay) * config.tail_decay ** i for i in range(len(ordered) - 1)]
    additions = {row['key']: (100 - maximum) * tail * row['risk_score'] * w / 100
                 for row, w in zip(ordered[1:], weights)}
    contributions = {ordered[0]['key']: maximum, **additions}
    return min(100.0, maximum + math.fsum(additions.values())), contributions


def assessment_confidence(result):
    """Coverage independent of observed risk; missing checks cannot imply PASS."""
    reasons = set()
    # Checks that cannot apply are limitations, not gaps: a DKIM lookup needs a selector name that an
    # outside scan cannot know, and a host without the service has nothing to check (NOT_ASSESSED).
    limitations = set()
    checks = result.completeness.get('checks') or {}
    if not isinstance(checks, dict):
        reasons.add('Malformed check coverage; treated as unknown')
        checks = {}
    expected = {'dns', 'ports', 'http', 'tls', 'technology', 'email', 'cve', 'dkim'}
    for name in sorted(expected | (set(checks) - {'ai'})):
        state = str(checks.get(name) or 'UNKNOWN')
        if name == 'dkim' and state == 'NOT_ASSESSED':
            limitations.add('dkim: NOT_ASSESSED')
        elif state not in {'COMPLETED', 'PASS', 'FAIL'}:
            reasons.add(f'{name}: {state}')
    for host, states in result.completeness.get('hosts', {}).items():
        if not isinstance(states, dict):
            reasons.add(f'{host}: malformed coverage; treated as unknown')
            continue
        for check, state in states.items():
            if state == 'NOT_ASSESSED':
                limitations.add(f'{host} / {check}: not applicable')
            elif isinstance(state, str) and state not in {'COMPLETED', 'PASS', 'FAIL'}:
                reasons.add(f'{host} / {check}: {state}')
    for service in result.services:
        if service.state in {'unknown', 'error', 'filtered'}:
            reasons.add(f'{service.hostname}:{service.port}: {service.state}')
        for label, observation in (('HTTP', service.http), ('TLS', service.tls)):
            if observation and observation.check_state in {'UNKNOWN', 'ERROR', 'NOT_ASSESSED'}:
                reasons.add(f'{service.hostname}:{service.port} {label}: {observation.check_state}')
        if service.http and service.http.technology_check_state != 'PASS':
            reasons.add(f'{service.hostname}:{service.port} technology: {service.http.technology_check_state}')
    for tls in result.tls:
        if tls.check_state in {'UNKNOWN', 'ERROR', 'NOT_ASSESSED'}:
            reasons.add(f'{tls.hostname}:{tls.port} TLS: {tls.check_state}')
    for query in result.intelligence_queries:
        if query.get('state') not in {'SUCCESS', 'CACHE_HIT'}:
            reasons.add(f"{query.get('provider', 'Intelligence')}: {query.get('state', 'UNKNOWN')}")
    for record in result.cves:
        if record.applicability in {'UNKNOWN', 'POTENTIALLY_APPLICABLE'}:
            reasons.add(f'{record.cve_id}: {record.applicability} ({record.match_confidence} confidence)')
    if result.intelligence_completeness != 'COMPLETE':
        reasons.add(f'Vulnerability intelligence: {result.intelligence_completeness}')
    if result.email_security is None:
        reasons.add('Email security: NOT_ASSESSED')
    elif result.email_security.dkim_state == 'DKIM_SELECTOR_REQUIRED':
        limitations.add('DKIM: NOT_ASSESSED (explicit selector required)')
    reasons.update(str(error) for error in result.errors)
    if result.status != 'COMPLETED':
        reasons.add(f'Assessment state: {result.status.value if hasattr(result.status, "value") else result.status}')
    if not result.assets:
        reasons.add('No asset coverage retained')
    state = 'COMPLETE' if not reasons else 'PARTIAL' if checks or result.services else 'UNKNOWN'
    # The rating can still be given with partial coverage when the core checks (ports and the
    # vulnerability lookup) produced results; it is then labelled "(partial coverage)".
    core = {name: str(checks.get(name) or 'UNKNOWN') for name in ('ports', 'cve')}
    core_ok = bool(result.assets) and all(v in {'COMPLETED', 'PASS', 'FAIL', 'DEGRADED'} for v in core.values())
    return {'state': state, 'reasons': sorted(reasons), 'limitations': sorted(limitations), 'core_checks': core,
            'core_complete': core_ok, 'basis': 'Observed evidence only; not a guarantee of absence'}


def rating_for(security_score, confidence, config=None, core_complete=False):
    """COMPLETE -> band label; PARTIAL with core checks done -> 'label (partial coverage)'; else unrated."""
    config = config or load_config()
    label = next(label for minimum, label in config.ratings if security_score >= minimum)
    if confidence == 'COMPLETE':
        return label
    if confidence == 'PARTIAL' and core_complete:
        return f'{label} (partial coverage)'
    return 'Unrated - incomplete assessment'



def _exposure_for(finding, result, host):
    endpoints = [(s.ip, s.state) for s in result.services
                 if _host(s.hostname) == host and finding.port is not None and s.port == finding.port]
    if not endpoints:
        endpoints = [(p.ip, p.state) for p in result.ports
                     if p.host and _host(p.host) == host and finding.port is not None and p.port == finding.port]
    evidence = [finding.evidence, *finding.evidence.get('additional_endpoints', [])]
    ips = {item.get('ip') for item in evidence if isinstance(item, dict) and item.get('ip')}
    if ips:
        endpoints = [(address, state) for address, state in endpoints if address in ips]
    states = {state for _, state in endpoints}
    return 'open' if 'open' in states else 'closed' if states == {'closed'} else 'unknown'


def score_result(result: ScanResult, path_counts=None, *, config=None, path_context=None):
    """Current-model calculation; historical authoritative scores stay in storage.

    Captured Phase 6 policy permits replay/simulation. Path inputs are reserved
    compatibility arguments and intentionally do not affect production scoring.
    """
    if config is None:
        captured = result.scoring_provenance.get('configuration')
        config = ScoringConfig.model_validate(captured) if captured else load_config()
    config = ScoringConfig.model_validate(config.model_dump())
    hosts = {_host(a.hostname) for a in result.assets} | {_host(result.domain)}
    finding_rows = {}
    for finding in result.findings:
        host = _host(finding.hostname or result.domain)
        hosts.add(host)
        score, row = _finding_risk(finding, config, _exposure_for(finding, result, host),
                                 config.asset_importance.get(host, 'NORMAL'))
        row.update(key=row['finding_id'], hostname=host, asset_id=identity(*canonical(host)),
                   factor=config.factors.get(finding.category, config.factors['asset']))
        existing = finding_rows.get(row['key'])
        if existing is None or (score, json.dumps(row, sort_keys=True)) > (existing['risk_score'], json.dumps(existing, sort_keys=True)):
            finding_rows[row['key']] = row
    findings = [finding_rows[key] for key in sorted(finding_rows)]

    def hierarchical(rows, include_empty=False):
        assets = []
        for host in sorted(hosts):
            members = [row for row in rows if row['hostname'] == host]
            if not members and not include_empty:
                continue
            risk, contributions = _aggregate(members, config.asset_tail, config)
            assets.append({'key': host, 'hostname': host, 'asset_id': identity(*canonical(host)),
                           'importance': config.asset_importance.get(host, 'NORMAL'),
                           'risk_score': risk, 'security_score': 100 - risk,
                           'finding_count': len(members), 'finding_contributions': contributions})
        risk, contributions = _aggregate(assets, config.target_tail, config)
        allocated = {}
        for asset in assets:
            asset['contribution'] = contributions.get(asset['key'], 0)
            scale = asset['contribution'] / asset['risk_score'] if asset['risk_score'] else 0
            allocated.update({fid: points * scale for fid, points in asset['finding_contributions'].items()})
        return risk, assets, allocated

    raw_risk, assets, contributions = hierarchical(findings, include_empty=True)
    risk = int(round(raw_risk))
    security = 100 - risk
    for row in findings:
        row['contribution'] = contributions[row['key']]
    top = sorted(findings, key=lambda row: (-row['contribution'], row['finding_id']))[:config.top_limit]
    confidence = assessment_confidence(result)
    factors = []
    for name in sorted(set(config.factors.values())):
        members = [row for row in findings if row['factor'] == name]
        factor_risk, _, _ = hierarchical(members)
        factors.append({'name': name, 'risk_score': factor_risk, 'security_score': 100 - factor_risk,
                        'finding_count': len(members), 'contribution': math.fsum(row['contribution'] for row in members),
                        'top_contributors': sorted(members, key=lambda row: (-row['contribution'], row['finding_id']))[:config.top_limit]})
    return risk, {
        'version': config.engine_version, 'engine_version': config.engine_version, 'implementation_version': VERSION,
        'configuration': config.model_dump(mode='json'), 'risk_score': risk, 'security_score': security,
        'rating': rating_for(security, confidence['state'], config, confidence['core_complete']), 'confidence': confidence,
        'weighted': raw_risk, 'rounding_adjustment': risk - raw_risk,
        'overall_calculation': {'method': 'strongest plus bounded geometric tail', 'raw_risk': raw_risk,
                                'asset_tail': config.asset_tail, 'target_tail': config.target_tail,
                                'tail_decay': config.tail_decay},
        'footprint': {'asset_count': len(hosts), 'risky_asset_count': sum(a['risk_score'] > 0 for a in assets),
                      'normalization': 'bounded tail; clean assets neither dilute nor inflate observed risk'},
        'findings': findings, 'assets': assets, 'factors': factors, 'top_contributors': top,
        'other_contribution': math.fsum(row['contribution'] for row in findings if row not in top),
        'path_context_used': False,
    }
