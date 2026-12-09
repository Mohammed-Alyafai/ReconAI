"""Phase 7: pure, evidence-backed external opportunity graph. No network I/O."""

import hashlib
import ipaddress
import json
import re

from pydantic import Field, model_validator

from reconai.core.footprint import canonical, identity
from reconai.core.models import BaseModel, ServiceObservation
from reconai.core.risk_engine import score_result

GRAPH_VERSION = 'graph-1'
PATH_VERSION = 'paths-1'
MITRE_VERSION = 'mitre-rules-1'


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), default=str)


def stable(prefix, *parts):
    return prefix + '-' + hashlib.sha256(packed(parts).encode()).hexdigest()[:24]


def host(value):
    return canonical(value)[1]


def grade(value):
    return 'HIGH' if value >= 80 else 'MEDIUM' if value >= 50 else 'LOW' if value > 0 else 'UNKNOWN'


def public_entry(service):
    try:
        address = ipaddress.ip_address(service.ip or '')
        public = address.is_global and not address.is_multicast
    except ValueError:
        public = False
    return bool(public and service.state == 'open' and not service.error and service.confidence > 0
                and service.protocol.lower() == 'tcp')


class PathContext(BaseModel):
    """Reserved Phase 8 input. Never applied to production Phase 6 scoring."""

    path_count: int = Field(ge=0, strict=True)
    high_risk_path_count: int = Field(ge=0, strict=True)
    critical_path_count: int = Field(ge=0, strict=True)
    max_path_risk: float = Field(ge=0, le=100, allow_inf_nan=False)
    finding_to_path_map: dict[str, list[str]] = Field(default_factory=dict)

    @model_validator(mode='after')
    def consistent(self):
        if not self.critical_path_count <= self.high_risk_path_count <= self.path_count:
            raise ValueError('Invalid path counts')
        ids = {pid for values in self.finding_to_path_map.values() for pid in values}
        if len(ids) > self.path_count or any(not re.fullmatch(r'AP-[a-f0-9]{24}', p) for p in ids):
            raise ValueError('Invalid stable path references')
        if not self.path_count and self.max_path_risk:
            raise ValueError('Empty paths cannot have risk')
        return self


def path_context(paths):
    mapping = {}
    for path in paths:
        for fid in path['finding_ids']:
            mapping.setdefault(fid, set()).add(path['path_id'])
    return PathContext(path_count=len(paths),
        high_risk_path_count=sum(p['risk'] >= 70 for p in paths),
        critical_path_count=sum(p['risk'] >= 90 for p in paths),
        max_path_risk=max((p['risk'] for p in paths), default=0),
        finding_to_path_map={k: sorted(v) for k, v in sorted(mapping.items())}).model_dump()


def select(snapshot, max_depth=4, limit=25):
    """Rank every deduplicated candidate before applying limits; no first-seen cap."""
    candidates = snapshot.get('candidates', snapshot.get('paths', []))
    eligible = [p for p in candidates if len(p['edge_ids']) <= max_depth]
    eligible.sort(key=lambda p: (-p['risk'], -p['confidence'], p['path_id']))
    paths = eligible[:max(0, limit)]
    completeness = dict(snapshot['completeness'], paths_returned=len(paths),
        candidate_paths_considered=len(candidates), depth_limit=max_depth, path_limit=limit,
        depth_limited=len(candidates) - len(eligible),
        truncated=len(paths) < len(candidates))
    return dict(snapshot, paths=paths, completeness=completeness, path_context=path_context(paths))


def unavailable(assessment_uid):
    return {'assessment_uid': assessment_uid, 'available': False, 'engine_version': None,
        'graph': {'nodes': [], 'edges': []}, 'paths': [],
        'completeness': {'graph_complete': False, 'partial': True, 'historical_paths_absent': True,
            'paths_returned': 0, 'candidate_paths_considered': 0, 'truncated': False,
            'depth_limit': None, 'path_limit': None}, 'path_context': path_context([])}


def build_snapshot(result, *, attribution=None, max_depth=4, limit=25):
    """Construct an assessment snapshot from retained observations and scoring context.

    Routes start at an observed public service, then follow its identified
    technology/weakness. DNS and inventory relationships remain contextual.
    No assumption of credentials, lateral trust or successful exploitation.
    """
    from reconai.core.analyzer import RISKY_PORTS

    attribution = attribution or {}
    nodes, edges, evidence, candidates = {}, {}, {}, {}
    assessment = result.assessment_uid
    breakdown = (result.scoring_provenance.get('breakdown') or score_result(result)[1])
    risks = {f['finding_id']: f['risk_score'] for f in breakdown['findings']}
    finding_rows = {}
    for finding in sorted(result.findings, key=lambda f: packed(f.model_dump(mode='json'))):
        finding_rows.setdefault(finding.ensure_id(), finding)
    findings_by_host = {}
    for finding in finding_rows.values():
        findings_by_host.setdefault(host(finding.hostname or result.domain), []).append(finding)
    cves_by_endpoint = {}
    for cve in sorted(result.cves, key=lambda c: packed(c.model_dump(mode='json'))):
        if cve.hostname and (not cve.assessment_uid or cve.assessment_uid == assessment):
            cves_by_endpoint.setdefault((host(cve.hostname), cve.port, cve.protocol.lower()), []).append(cve)
    technologies_by_endpoint = {}
    for tech in result.technologies:
        if tech.hostname:
            technologies_by_endpoint.setdefault((host(tech.hostname), tech.port, tech.protocol.lower()), []).append(tech)

    def ref(kind, payload):
        payload = payload.model_dump(mode='json') if hasattr(payload, 'model_dump') else payload
        eid = stable('EV', assessment, kind, payload)
        evidence[eid] = {'evidence_id': eid, 'kind': kind, 'payload': payload}
        return [eid]

    def node(kind, key, label, refs, confidence=0, **context):
        nid = stable('N', kind, key)
        value = dict(node_id=nid, type=kind, label=label, assessment_uid=assessment,
            evidence_refs=sorted(set(refs)), confidence=grade(confidence), confidence_value=confidence, **context)
        if nid in nodes:
            previous = nodes[nid]
            value['evidence_refs'] = sorted(set(refs + previous['evidence_refs']))
            value['confidence_value'] = min(confidence, previous['confidence_value'])
            value['confidence'] = grade(value['confidence_value'])
            # Semantic identity wins; conflicting observations retain all evidence.
            value = dict(min((previous, value), key=packed), **{
                'evidence_refs': value['evidence_refs'], 'confidence_value': value['confidence_value'],
                'confidence': value['confidence']})
        nodes[nid] = value
        return nid

    def edge(source, relation, target, refs, reason, confidence=0):
        eid = stable('E', GRAPH_VERSION, source, relation, target)
        old = edges.get(eid)
        edges[eid] = dict(edge_id=eid, source=source, target=target, type=relation,
            evidence_refs=sorted(set(refs + (old['evidence_refs'] if old else []))),
            confidence=grade(min(confidence, old['confidence_value']) if old else confidence),
            confidence_value=min(confidence, old['confidence_value']) if old else confidence,
            reason=reason, rule_version=GRAPH_VERSION)
        return eid

    root = host(result.domain)
    rootrefs = ref('target', {'domain': root, 'assessment_uid': assessment})
    target = node('TARGET', identity('target', root), root, rootrefs, 100,
        asset_id=identity(*canonical(root)))
    assets = {}
    attribution_values = {}
    for asset in sorted(result.assets, key=lambda a: packed(a.model_dump(mode='json'))):
        name = host(asset.hostname)
        aid = identity(*canonical(name))
        refs = ref('asset', asset)
        certainty = attribution.get(aid, 'CONFIRMED' if name == root else
            'LIKELY' if name.endswith('.' + root) and 'EXISTS' in asset.dns_outcomes.values() else 'UNKNOWN')
        refs += ref('asset_attribution', {'asset_id': aid, 'confidence': certainty,
            'source': 'phase3-persisted-membership' if aid in attribution else 'current-observation-rule',
            'rule_version': 'footprint-v1', 'ownership_verified': False})
        confidence = {'CONFIRMED': 100, 'LIKELY': 80, 'POSSIBLE': 40, 'UNKNOWN': 0}[certainty]
        attribution_values[name] = min(confidence, attribution_values.get(name, confidence))
        kind = 'IP_ADDRESS' if canonical(name)[0] == 'IP' else 'DOMAIN' if name == root else 'SUBDOMAIN' if name.endswith('.' + root) else 'DOMAIN'
        assets[name] = node(kind, aid, name, refs, confidence, asset_id=aid, hostname=name,
            attribution=certainty)
        edge(assets[name], 'RELATED_TO', target, refs, 'Observed asset associated with the assessment target.', confidence)
        if kind == 'SUBDOMAIN':
            edge(assets[name], 'SUBDOMAIN_OF', target, refs, 'Canonical name is a subdomain of the configured root.', 100)
        for rtype in ('A', 'AAAA'):
            if asset.dns_outcomes.get(rtype) != 'EXISTS':
                continue
            for address in sorted(set(asset.dns_records.get(rtype, []))):
                try:
                    address = str(ipaddress.ip_address(address))
                except ValueError:
                    continue
                ipnode = node('IP_ADDRESS', identity('IP', address), address, refs, 100,
                    asset_id=identity('IP', address))
                edge(assets[name], 'RESOLVES_TO', ipnode, refs, 'Successful retained DNS answer.', 100)

    # Phase 4 takes precedence over legacy port rows, including UNKNOWN/closed.
    services = list(result.services)
    covered = {(host(s.hostname), s.port, s.protocol.lower()) for s in services}
    for port in result.ports:
        if not port.host or (host(port.host), port.port, port.protocol.lower()) in covered:
            continue
        services.append(ServiceObservation(hostname=port.host, ip=port.ip, port=port.port,
            protocol=port.protocol, state=port.state if port.state in {'open', 'closed', 'unknown', 'error', 'filtered'} else 'unknown',
            service_name=port.service, version=port.version, banner=port.banner,
            confidence=port.confidence, source=port.source, observed_at=port.observed_at, error=port.error,
            observation_id=stable('legacy-service', host(port.host), port.ip, port.port, port.protocol)))

    def route(service, snode, ordered_nodes, ordered_edges, finding, pivot, objective, refs, extra_conf=100, mappings=None):
        name = host(service.hostname)
        if not public_entry(service):
            return
        confidence = min(service.confidence, finding.confidence, attribution_values.get(name, 0), extra_conf,
            *(edges[e]['confidence_value'] for e in ordered_edges))
        fid = finding.ensure_id()
        pid = stable('AP', PATH_VERSION, ordered_nodes, ordered_edges, pivot)
        risk = round(min(100, max(0, risks.get(fid, 0))) * (0.5 + 0.5 * confidence / 100), 4)
        value = {'path_id': pid, 'node_ids': ordered_nodes, 'edge_ids': ordered_edges,
            'nodes': ['internet', name], 'hostname': name, 'entry_node_id': snode,
            'entry': {'hostname': name, 'ip': service.ip, 'port': service.port, 'protocol': service.protocol},
            'finding_ids': [fid], 'objectives': [objective], 'pivot': pivot,
            'risk': risk, 'confidence': confidence, 'confidence_level': grade(confidence),
            'risk_components': {'maximum_finding_risk': risks.get(fid, 0), 'confidence_modifier': 0.5 + 0.5 * confidence / 100,
                'formula': 'maximum_finding_risk * (0.5 + 0.5 * confidence/100)', 'scoring_engine_version': breakdown['engine_version']},
            'evidence_refs': sorted(set(refs)), 'mitre_mappings': mappings or [],
            'kev': bool(finding.is_kev and finding.evidence.get('kev_status') == 'LISTED'),
            'fact_kind': 'inference', 'score_kind': 'modeled_risk',
            'verification_required': ['Validate identity, applicability and access controls; no exploitation or credential validity was tested.'],
            'steps': [dict(edges[e], **{'from': edges[e]['source'], 'to': edges[e]['target']}) for e in ordered_edges]}
        if pid in candidates:
            previous = candidates[pid]
            value['evidence_refs'] = sorted(set(refs + previous['evidence_refs']))
            if (previous['confidence'], previous['risk']) < (confidence, risk):
                value = dict(previous, evidence_refs=value['evidence_refs'])
        candidates[pid] = value

    for service in sorted(services, key=lambda s: packed(s.model_dump(mode='json'))):
        name = host(service.hostname)
        if name not in assets:
            continue
        aid = identity(*canonical(name))
        refs = ref('service', service)
        endpoint = [aid, service.ip, service.protocol.lower(), service.port]
        portnode = node('PORT', endpoint, f'{service.protocol.upper()}/{service.port}', refs, service.confidence,
            asset_id=aid, hostname=name, port=service.port, ip=service.ip, state=service.state)
        origin = assets[name]
        try:
            valid_ip = str(ipaddress.ip_address(service.ip or ''))
        except ValueError:
            valid_ip = None
        if valid_ip:
            origin = node('IP_ADDRESS', identity('IP', str(ipaddress.ip_address(service.ip))), service.ip, refs, service.confidence,
                asset_id=identity('IP', str(ipaddress.ip_address(service.ip))))
            edge(assets[name], 'HOSTS', portnode, refs, 'Endpoint was observed using this hostname.', service.confidence)
        edge(origin, 'EXPOSES' if service.state == 'open' and not service.error else 'RELATED_TO', portnode, refs,
            f'Retained endpoint state: {service.state}; exposure does not establish authentication.', service.confidence)
        snode = node('SERVICE', endpoint, service.service_name or f'Unidentified service on {service.port}', refs,
            service.confidence, asset_id=aid, hostname=name, port=service.port, ip=service.ip,
            is_entry_point=public_entry(service))
        edge(portnode, 'RUNS', snode, refs, 'Service observation at this endpoint; identity may be unknown.', service.confidence)
        techs = [t for t in technologies_by_endpoint.get((name, service.port, service.protocol.lower()), []) + service.technologies
            if (not t.hostname or host(t.hostname) == name) and t.port == service.port
            and t.protocol.lower() == service.protocol.lower() and (not t.ip or t.ip == service.ip)]
        technologies = {}
        for tech in sorted(techs, key=lambda t: packed(t.model_dump(mode='json'))):
            tr = ref('technology', tech)
            tn = node('TECHNOLOGY', [endpoint, tech.name.lower(), tech.version], f'{tech.name} {tech.version or ""}'.strip(),
                tr, tech.confidence, asset_id=aid, service_id=snode)
            te = edge(snode, 'USES', tn, refs + tr, 'Endpoint-scoped technology fingerprint.', min(service.confidence, tech.confidence))
            technologies.setdefault(tech.name.lower(), []).append((tech, tn, te, tr))

        scoped_cves = [c for c in cves_by_endpoint.get((name, service.port, service.protocol.lower()), [])
            if (not c.ip or c.ip == service.ip) and (not c.asset_id or c.asset_id == aid)
            and (not c.service_observation_id or any(s.observation_id == c.service_observation_id
                and host(s.hostname) == name and s.ip == service.ip and s.port == service.port
                and s.protocol.lower() == service.protocol.lower() for s in services))]
        # Uncertain records remain visible even when Phase 5 correctly produced
        # no actionable finding. RELATED_TO explicitly does not assert applicability.
        for cve in scoped_cves:
            cr = ref('vulnerability', cve)
            strong = (cve.intelligence_version and cve.applicability == 'APPLICABLE' and
                cve.match_confidence in {'HIGH', 'MEDIUM'} and cve.freshness in {'LIVE', 'FRESH_CACHE', 'FRESH'})
            confidence = (90 if cve.match_confidence == 'HIGH' else 65) if strong else 0
            vn = node('VULNERABILITY', [endpoint, cve.cve_id], cve.cve_id, cr, confidence,
                asset_id=aid, service_id=snode, applicability=cve.applicability, freshness=cve.freshness)
            edge(snode, 'AFFECTED_BY' if strong else 'RELATED_TO', vn, refs + cr,
                cve.explanation, confidence)
            for tech, tn, te, tr in technologies.get((cve.technology or '').lower(), []):
                if cve.observed_version and tech.version == cve.observed_version:
                    edge(tn, 'AFFECTED_BY' if strong else 'RELATED_TO', vn, tr + cr,
                        cve.explanation, min(confidence, tech.confidence))

        for finding in findings_by_host.get(name, []):
            scoped_technology = (finding.category == 'technology' and finding.port is None and
                finding.evidence.get('technology', '') in technologies)
            if finding.port != service.port and not scoped_technology:
                continue
            endpoint_evidence = [finding.evidence] + finding.evidence.get('additional_endpoints', [])
            addresses = {ev.get('ip') for ev in endpoint_evidence if ev.get('ip')}
            if addresses and service.ip not in addresses:
                continue
            fr = ref('finding', finding)
            fn = node('SECURITY_FINDING', finding.ensure_id(), finding.title, fr, finding.confidence,
                asset_id=aid, service_id=snode, finding_id=finding.finding_id, risk_score=risks.get(finding.finding_id, 0))
            fe = edge(snode, 'HAS_FINDING', fn, refs + fr, 'Finding is explicitly scoped to this endpoint.', finding.confidence)
            if finding.category == 'port' and service.port in RISKY_PORTS:
                route(service, snode, [snode, fn], [fe], finding, 'direct_exposure',
                    f'Potential access-control exposure on {name}:{service.port}; authentication is unverified.', refs + fr)
            elif finding.category == 'tls':
                observations = [t for t in result.tls + ([service.tls] if service.tls else [])
                    if host(t.hostname) == name and t.port == service.port and (not t.ip or t.ip == service.ip)
                    and not t.error and t.check_state == 'FAIL' and (t.is_expired or t.weak_protocol)]
                if observations:
                    tlsrefs = [e for t in observations for e in ref('tls', t)]
                    route(service, snode, [snode, fn], [fe], finding, 'direct_exposure',
                        f'Potential transport-security weakness on {name}:{service.port}; interception is not established.', refs + fr + tlsrefs)
            elif finding.category == 'technology':
                marker = finding.evidence.get('technology', '')
                if marker in {'exposed-dotenv', 'exposed-git'} and finding.confidence >= 70:
                    for tech, tn, te, tr in technologies.get(marker, []):
                        if tech.confidence >= 70 and tech.evidence:
                            tfe = edge(tn, 'HAS_FINDING', fn, tr + fr, 'Fingerprint reports exposed material; credentials are unverified.', min(tech.confidence, finding.confidence))
                            route(service, snode, [snode, tn, fn], [te, tfe], finding, 'credential_leak',
                                f'Potential disclosure of sensitive material on {name}; secrets and credential validity are unverified.', refs + tr + fr, tech.confidence)
            elif finding.category == 'cve' and finding.cve_id:
                for cve in scoped_cves:
                    if cve.cve_id != finding.cve_id or not cve.hostname or host(cve.hostname) != name or cve.port != service.port or cve.protocol.lower() != service.protocol.lower():
                        continue
                    if cve.ip and cve.ip != service.ip:
                        continue
                    cr = ref('vulnerability', cve)
                    vn = node('VULNERABILITY', [endpoint, cve.cve_id], cve.cve_id, cr,
                        {'HIGH': 90, 'MEDIUM': 65, 'LOW': 30, 'UNKNOWN': 0}[cve.match_confidence],
                        asset_id=aid, service_id=snode, applicability=cve.applicability, freshness=cve.freshness)
                    strong = (cve.intelligence_version and cve.applicability == 'APPLICABLE' and
                        cve.match_confidence in {'HIGH', 'MEDIUM'} and cve.freshness in {'LIVE', 'FRESH_CACHE', 'FRESH'})
                    edge(snode, 'AFFECTED_BY' if strong else 'RELATED_TO', vn, refs + cr,
                        cve.explanation, 90 if strong and cve.match_confidence == 'HIGH' else 65 if strong else 0)
                    vector = dict(p.split(':', 1) for p in (cve.cvss_vector or '').split('/') if ':' in p)
                    remote = all(vector.get(k) == v for k, v in [('AV', 'N'), ('PR', 'N'), ('UI', 'N')])
                    for tech, tn, te, tr in technologies.get((cve.technology or '').lower(), []):
                        if not cve.observed_version or tech.version != cve.observed_version:
                            continue
                        ve = edge(tn, 'AFFECTED_BY' if strong else 'RELATED_TO', vn, tr + cr,
                            cve.explanation, min(tech.confidence, 90 if cve.match_confidence == 'HIGH' else 65) if strong else 0)
                        vfe = edge(vn, 'HAS_FINDING', fn, cr + fr, 'Vulnerability intelligence supports this endpoint finding.', finding.confidence)
                        if not strong or not remote:
                            continue
                        mapping = {'technique_id': 'T1190', 'technique_name': 'Exploit Public-Facing Application',
                            'reason': 'Applicable fresh vulnerability in the observed public application; network vector requires no privileges or user interaction. Potential opportunity only.',
                            'rule_id': 'applicable-public-network-cve', 'rule_version': MITRE_VERSION,
                            'source_url': 'https://attack.mitre.org/techniques/T1190/', 'finding_id': finding.finding_id, 'edge_id': ve}
                        mitre = node('MITRE_TECHNIQUE', 'T1190', mapping['technique_name'], cr + fr, 65)
                        edge(vn, 'MAPS_TO_TECHNIQUE', mitre, cr + fr, mapping['reason'], 65)
                        route(service, snode, [snode, tn, vn, fn], [te, ve, vfe], finding, 'remote_exploit',
                            f'Potential {cve.cve_id} exploitation opportunity on {name}; required configuration and impact remain unverified.',
                            refs + tr + cr + fr, 90 if cve.match_confidence == 'HIGH' else 65, [mapping])

    # Findings without usable endpoint linkage still belong to the contextual graph.
    for finding in finding_rows.values():
        name = host(finding.hostname or root)
        if name not in assets:
            continue
        fr = ref('finding', finding)
        fn = node('SECURITY_FINDING', finding.ensure_id(), finding.title, fr, finding.confidence,
            asset_id=identity(*canonical(name)), finding_id=finding.finding_id, risk_score=risks.get(finding.finding_id, 0))
        edge(assets[name], 'HAS_FINDING', fn, fr, 'Retained asset finding; this relationship alone grants no attacker capability.', finding.confidence)

    # Reconcile merged observations after construction. Weakest retained
    # relationship wins; all supporting evidence survives deduplication.
    for path in candidates.values():
        path['confidence'] = min(path['confidence'], *(edges[e]['confidence_value'] for e in path['edge_ids']),
            *(nodes[n]['confidence_value'] for n in path['node_ids']))
        path['confidence_level'] = grade(path['confidence'])
        modifier = 0.5 + 0.5 * path['confidence'] / 100
        path['risk_components']['confidence_modifier'] = modifier
        path['risk'] = round(min(100, max(0, path['risk_components']['maximum_finding_risk'])) * modifier, 4)
        path['evidence_refs'] = sorted(set(path['evidence_refs'] + [r for e in path['edge_ids'] for r in edges[e]['evidence_refs']]))
        path['steps'] = [dict(edges[e], **{'from': edges[e]['source'], 'to': edges[e]['target']}) for e in path['edge_ids']]
    partial = (result.status != 'COMPLETED' or bool(result.errors) or breakdown['confidence']['state'] != 'COMPLETE'
        or any(s.state in {'unknown', 'error', 'filtered'} or s.error for s in services))
    snapshot = {'available': True, 'assessment_uid': assessment,
        'engine_version': PATH_VERSION, 'graph_version': GRAPH_VERSION, 'mitre_version': MITRE_VERSION,
        'graph': {'nodes': [nodes[k] for k in sorted(nodes)], 'edges': [edges[k] for k in sorted(edges)]},
        'evidence': [evidence[k] for k in sorted(evidence)],
        'candidates': [candidates[k] for k in sorted(candidates)],
        'completeness': {'graph_complete': not partial, 'partial': partial,
            'excluded_uncertain_vulnerabilities': sum(not (c.intelligence_version and c.applicability == 'APPLICABLE'
                and c.match_confidence in {'HIGH', 'MEDIUM'} and c.freshness in {'LIVE', 'FRESH_CACHE', 'FRESH'}) for c in result.cves),
            'scope': 'Retained external observations and supported route templates only; not exhaustive attacker reachability.'}}
    return select(snapshot, max_depth, limit)
