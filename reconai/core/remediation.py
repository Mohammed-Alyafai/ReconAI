"""Phase 8 deterministic simulations over retained Phase 7 routes.

Policy, assumptions and worked examples: docs/PHASE8_PATH_IMPACT_MODEL.md.
No graph construction, network operations or AI decisions occur here.
"""
from __future__ import annotations

from copy import deepcopy
import json
import math
import re
from types import MappingProxyType

from reconai.core.attack_graph import grade, packed, stable
from reconai.core.footprint import canonical, identity
from reconai.core.risk_engine import score_result, finding_risk, _exposure_for
from reconai.core.scoring_config import ScoringConfig

PATH_IMPACT_VERSION = 'path-impact-1'
PRIORITY_VERSION = 'priority-1'
RULES_VERSION = 'remediation-rules-1'
POLICY = MappingProxyType({
    'finding_weight': .45, 'path_weight': .40, 'reduction_weight': .15,
    'portfolio_floor': 1.0, 'confidence_floor': .5, 'uncertain_cve_cap': .25,
    'high_risk_threshold': 70, 'critical_risk_threshold': 90,
})
ENGINE_VERSION = stable('remediation-1', PATH_IMPACT_VERSION, PRIORITY_VERSION, RULES_VERSION, dict(POLICY))


def _number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 100:
        raise ValueError('Retained path risk/confidence must be finite numbers in 0..100')
    return float(value)


def _weighted(risk, confidence):
    return risk / 100 * (POLICY['confidence_floor'] + (1 - POLICY['confidence_floor']) * confidence / 100)


def _paths(snapshot):
    """Only selected saved routes; identical AP IDs never multiply evidence."""
    paths = {}
    conflicts = set()
    for raw in snapshot.get('paths', []):
        path = deepcopy(raw)
        pid = path.get('path_id', '')
        if not re.fullmatch(r'AP-[a-f0-9]{24}', pid):
            raise ValueError('Retained routes require stable Phase 7 AP IDs')
        path['risk'] = _number(path['risk'])
        path['confidence'] = _number(path['confidence'])
        path['finding_ids'] = sorted(set(path.get('finding_ids', [])))
        if pid in paths:
            old = paths[pid]
            # References may differ; route identity and roles must agree.
            keys = ('node_ids', 'edge_ids', 'finding_ids', 'risk', 'confidence')
            if any(old.get(k) != path.get(k) for k in keys):
                conflicts.add(pid)
            else:
                old['evidence_refs'] = sorted(set(old.get('evidence_refs', [])) | set(path.get('evidence_refs', [])))
        else:
            paths[pid] = path
    # Ambiguous collisions are not eligible for a claimed benefit.
    return [paths[pid] for pid in sorted(paths) if pid not in conflicts], sorted(conflicts)


def _effect(path, finding_id, nodes):
    """Only a supported terminal weakness breaks a route; context can reduce risk."""
    before = path['risk']
    status, after, reason = 'UNAFFECTED', before, 'Finding is not a retained dependency of this route.'
    route_nodes = [nodes[n] for n in path.get('node_ids', []) if n in nodes]
    terminal = nodes.get((path.get('node_ids') or [''])[-1], {})
    terminal_id = terminal.get('finding_id') if terminal.get('type') == 'SECURITY_FINDING' else None
    associated = set(path['finding_ids'])
    if finding_id in associated and terminal_id == finding_id:
        status, after = 'BROKEN', 0.0
        reason = 'Removes the saved route\'s terminal security finding; modeled opportunity no longer exists.'
    elif finding_id in associated and terminal_id in associated:
        # Phase 7 uses maximum associated finding risk. Retain its saved values,
        # not current finding scores, when estimating a context-only reduction.
        risks = {n.get('finding_id'): _number(n['risk_score'])
                 for n in route_nodes if n.get('type') == 'SECURITY_FINDING'
                 and n.get('finding_id') in associated
                 and 'risk_score' in n}
        if associated <= risks.keys() and risks.get(finding_id, 0) > 0:
            maximum = max(risks.values())
            remaining = max((r for fid, r in risks.items() if fid != finding_id), default=0)
            after = before * remaining / maximum
            if after < before:
                status = 'WEAKENED'
                reason = 'Removes a context contribution to maximum saved finding risk; terminal opportunity remains.'
            else:
                reason = 'Associated context does not lower maximum saved finding risk; terminal opportunity remains.'
        else:
            reason = 'Insufficient saved context risk/role evidence to claim a route reduction.'
    elif finding_id in associated:
        reason = 'No supported saved terminal finding identity; no route break is assumed.'
    return {'path_id': path['path_id'], 'status': status, 'risk_before': before,
            'risk_after': round(after, 6), 'reason': reason,
            'weighted_risk_removed': round(_weighted(before - after, path['confidence']), 10)}


def _guidance(finding):
    category = finding.category.lower()
    title = finding.title.lower()
    if category == 'cve':
        return 'PATCH_OR_UPGRADE', f'Validate applicability and upgrade the affected product to a release not affected by {finding.cve_id or "the reported vulnerability"}; verify vendor guidance.'
    if category == 'port':
        return 'CLOSE_OR_RESTRICT_SERVICE', 'Confirm the service is required; close unnecessary exposure or restrict access to approved clients.'
    if category == 'tls':
        action = 'Replace or renew the expired TLS certificate and verify the certificate chain and hostname.' if 'expir' in title else 'Correct the observed TLS configuration and verify certificate trust, hostname and supported protocols.'
        return 'TLS_REMEDIATION', action
    if category == 'email':
        if 'dmarc' in title:
            return 'EMAIL_SECURITY_REMEDIATION', 'Validate legitimate mail sources, then publish or strengthen the DMARC policy and monitor delivery.'
        return 'EMAIL_SECURITY_REMEDIATION', 'Validate legitimate mail sources and correct the reported email authentication policy.'
    if category == 'technology':
        return 'CONFIGURATION_CHANGE', 'Remove public access to the reported sensitive resource; validate exposure and review potentially disclosed material.'
    if category in {'dns', 'asset'}:
        return 'ASSET_REVIEW', 'Verify asset ownership and the reported DNS or asset configuration before applying a corrective change.'
    return 'OTHER', 'Validate the retained finding evidence and agree an appropriate corrective action with the asset owner.'


def _findings(result, configuration):
    """Select exactly the same strongest deterministic record as Phase 6."""
    chosen = {}
    config = ScoringConfig.model_validate(configuration)
    for finding in result.findings:
        fid = finding.ensure_id()
        host = canonical(finding.hostname or result.domain)[1]
        score, row = finding_risk(finding, config=config,
                                 exposure=_exposure_for(finding, result, host),
                                 importance=config.asset_importance.get(host, 'NORMAL'))
        row.update(key=fid, hostname=host, asset_id=identity(*canonical(host)),
                   factor=config.factors.get(finding.category, config.factors['asset']))
        key = (score, json.dumps(row, sort_keys=True), packed(finding.model_dump(mode='json')))
        if fid not in chosen or key > chosen[fid][0]:
            chosen[fid] = (key, finding)
    return [chosen[fid][1] for fid in sorted(chosen)]


def build_snapshot(result):
    """Calculate individual fixes; never mutate inputs or rebuild a saved graph."""
    result = result.model_copy(deep=True)
    for finding in result.findings:
        finding.ensure_id()
    graph = result.graph_provenance or {}
    absent = not graph.get('available', False)
    unsupported = not absent and graph.get('engine_version') != 'paths-1'
    paths, conflicts = _paths(graph) if not absent and not unsupported else ([], [])
    nodes = {n['node_id']: n for n in graph.get('graph', {}).get('nodes', [])}
    before, breakdown = score_result(result)
    rows = {row['finding_id']: row for row in breakdown['findings']}
    total_weight = math.fsum(_weighted(p['risk'], p['confidence']) for p in paths)
    completeness = deepcopy(graph.get('completeness', {}))
    partial = bool(absent or unsupported or completeness.get('partial') or completeness.get('truncated') or conflicts)
    completeness.update(partial=partial, status='PARTIAL' if partial else 'COMPLETE',
                        historical_paths_absent=absent, conflicting_path_ids=conflicts,
                        unsupported_path_engine_version=unsupported,
                        paths_analyzed=len(paths), scope='retained modeled attack paths only')
    retained_count = len(paths)
    reasons = []
    if absent:
        reasons.append('Saved Phase 7 paths are unavailable; no historical paths were regenerated.')
    if unsupported:
        reasons.append('Saved path engine version is unsupported for a new simulation; no route reduction is claimed.')
    if completeness.get('truncated'):
        reasons.append(f"Attack path engine retained {retained_count} of {completeness.get('candidate_paths_considered', 'unknown')} candidates.")
    if completeness.get('partial'):
        reasons.append('Retained assessment/path evidence is partial.')
    if conflicts:
        reasons.append('Conflicting duplicate path identities excluded from claimed benefits.')
    completeness['reasons'] = reasons
    items = []
    for finding in _findings(result, breakdown['configuration']):
        fid = finding.finding_id
        row = rows[fid]
        associated = [p for p in paths if fid in p['finding_ids']]
        effects = [_effect(p, fid, nodes) for p in paths]
        broken = [e['path_id'] for e in effects if e['status'] == 'BROKEN']
        weakened = [e['path_id'] for e in effects if e['status'] == 'WEAKENED']
        removed_weight = math.fsum(e['weighted_risk_removed'] for e in effects)
        raw_impact = 100 * removed_weight / (POLICY['portfolio_floor'] + total_weight)
        # A confidence ceiling prevents a large speculative portfolio from
        # washing away uncertainty through normalization.
        strong = row['category'] != 'cve' or (row['applicability'] == 'APPLICABLE'
                  and row['match_confidence'] in {'HIGH', 'MEDIUM'} and row['freshness'] == 'FRESH')
        ceiling = finding.confidence * (1 if strong else POLICY['uncertain_cve_cap'])
        impact = min(raw_impact, ceiling)
        # score_result is read-only. Share immutable evidence instead of copying
        # the entire saved graph for every candidate fix.
        fixed = result.model_copy(update={"findings": [f for f in result.findings if f.finding_id != fid]})
        after, _ = score_result(fixed)
        reduction = before - after
        priority = POLICY['finding_weight'] * row['risk_score'] + POLICY['path_weight'] * impact + POLICY['reduction_weight'] * reduction
        category, action = _guidance(finding)
        host = canonical(finding.hostname or result.domain)[1]
        # Conservative singleton action groups. Cross-host/product upgrades
        # cannot be assumed to share a change boundary from scanner evidence.
        rid = stable('RM', RULES_VERSION, host, finding.port, fid, category, action)
        components = {'finding_risk': row['risk_score'], 'finding_components': row,
                      'weighted_portfolio': total_weight, 'weighted_risk_removed': removed_weight,
                      'weighted_risk_removed_share': removed_weight / total_weight if total_weight else 0,
                      'weighted_risk_removed_percent': 100 * removed_weight / total_weight if total_weight else 0,
                      'normalization_floor': POLICY['portfolio_floor'], 'raw_path_impact': raw_impact,
                      'confidence_ceiling': ceiling, 'strong_intelligence': strong,
                      'priority_weights': {k: POLICY[k] for k in ('finding_weight', 'path_weight', 'reduction_weight')},
                      'priority_terms': {'finding': POLICY['finding_weight'] * row['risk_score'],
                                         'path': POLICY['path_weight'] * impact,
                                         'reduction': POLICY['reduction_weight'] * reduction},
                      'path_coverage': len(associated) / retained_count if retained_count else 0,
                      'path_context_used_in_authoritative_score': False}
        explanation = (f"Appears in {len(associated)} of {retained_count} retained modeled attack paths; "
                       f"breaks {len(broken)} and weakens {len(weakened)}. "
                       f"Modeled risk {before} → {after}; Security Score {100-before} → {100-after}. "
                       f"Priority = 45% finding risk ({row['risk_score']:.2f}) + 40% Path Impact ({impact:.2f}) "
                       f"+ 15% risk reduction ({reduction}). "
                       f"Confidence {grade(finding.confidence)}; analysis {completeness['status']}. "
                       'Simulation only; operational validation remains required.')
        remaining_objectives = {o for p in paths if p['path_id'] not in broken for o in p.get('objectives', [])}
        protected_objectives = sorted({o for p in paths for o in p.get('objectives', [])} - remaining_objectives)
        items.append({
            'remediation_id': rid, 'group_id': stable('RG', rid), 'finding_id': fid, 'finding_ids': [fid],
            'title': finding.title, 'finding_title': finding.title, 'severity': finding.severity.value,
            'hostname': finding.hostname, 'port': finding.port, 'category': category, 'action': action,
            'is_kev': finding.is_kev, 'confidence': grade(finding.confidence), 'confidence_value': finding.confidence,
            'finding_risk': round(row['risk_score'], 6), 'path_impact_score': round(impact, 6),
            'priority_score': round(priority, 6), 'affected_path_ids': [p['path_id'] for p in associated],
            'affected_paths': [p['path_id'] for p in associated], 'path_count': len(associated),
            'high_risk_path_count': sum(p['risk'] >= POLICY['high_risk_threshold'] for p in associated),
            'critical_path_count': sum(p['risk'] >= POLICY['critical_risk_threshold'] for p in associated),
            'weighted_path_count': round(math.fsum(_weighted(p['risk'], p['confidence']) for p in associated), 10),
            'broken_paths': broken, 'weakened_paths': weakened, 'path_effects': effects,
            'high_risk_paths_broken': sum(p['path_id'] in broken and p['risk'] >= POLICY['high_risk_threshold'] for p in paths),
            'critical_paths_broken': sum(p['path_id'] in broken and p['risk'] >= POLICY['critical_risk_threshold'] for p in paths),
            'objectives_protected': protected_objectives,
            'assets_protected': len({p.get('hostname') for p in paths if p.get('hostname')
                                     and p['path_id'] in broken
                                     and not any(q.get('hostname') == p['hostname'] and q['path_id'] not in broken for q in paths)}),
            'paths_before': retained_count, 'paths_after': retained_count-len(broken),
            'paths_removed': len(broken), 'paths_weakened': len(weakened),
            'risk_before': before, 'risk_after': after, 'residual_risk': after, 'risk_reduction': reduction,
            'security_score_before': 100-before, 'security_score_after': 100-after,
            'security_score_improvement': reduction, 'security_before': 100-before, 'security_after': 100-after,
            'historical_risk': result.stored_risk_score,
            'historical_scoring_engine_version': result.scoring_provenance.get('engine_version'),
            'scoring_engine_version': breakdown['engine_version'],
            'scoring_version_matches_history': result.scoring_provenance.get('engine_version') == breakdown['engine_version'],
            'score_basis': 'Simulation using captured configuration with current Phase 6 implementation; historical score unchanged.',
            'alternatives_remain': retained_count > len(broken),
            'factor_breakdown': components, 'engine_version': ENGINE_VERSION,
            'path_impact_version': PATH_IMPACT_VERSION, 'priority_version': PRIORITY_VERSION,
            'remediation_rules_version': RULES_VERSION, 'graph_engine_version': graph.get('engine_version'),
            'explanation': explanation, 'completeness': deepcopy(completeness),
        })
    items.sort(key=lambda r: (-r['priority_score'], -r['risk_reduction'], -r['finding_risk'], r['remediation_id']))
    for rank, item in enumerate(items, 1):
        item['priority_rank'] = rank
        item['explanation'] = f'Priority #{rank}. ' + item['explanation']
    return {'assessment_uid': result.assessment_uid, 'remediations': items,
            'groups': [{'group_id': r['group_id'], 'remediation_ids': [r['remediation_id']],
                        'finding_ids': r['finding_ids'], 'action': r['action'],
                        'basis': 'Individual action; shared deployment/change identity is not established.'} for r in items],
            'completeness': completeness, 'engine_version': ENGINE_VERSION,
            'path_impact_version': PATH_IMPACT_VERSION, 'priority_version': PRIORITY_VERSION,
            'remediation_rules_version': RULES_VERSION, 'configuration': dict(POLICY),
            'scoring_configuration': breakdown['configuration'], 'scoring_engine_version': breakdown['engine_version'],
            'historical_snapshot_absent': False, 'snapshot_basis': 'ASSESSMENT_CAPTURE'}


def analysis(result):
    """Saved output is authoritative. Legacy simulation is explicitly labelled."""
    if result.remediation_provenance is not None:
        return deepcopy(result.remediation_provenance)
    snapshot = build_snapshot(result)
    snapshot.update(historical_snapshot_absent=True, snapshot_basis='CURRENT_MODEL_SIMULATION')
    return snapshot


def legacy_ranking(snapshot, top=12):
    """CROSS-PHASE DEPENDENCY FIX: existing canvas expects numeric confidence."""
    return [dict(r, confidence=r['confidence_value'], confidence_level=r['confidence'],
                 remediation_value=r['priority_score']) for r in snapshot['remediations'][:max(0, top)]]


def choke_points(snapshot, threshold=.5):
    points = []
    for r in snapshot['remediations']:
        share = r['paths_removed'] / r['paths_before'] if r['paths_before'] else 0
        if r['paths_removed'] and (share >= threshold or r['paths_removed'] >= 2):
            points.append({k: r[k] for k in ('finding_id', 'title', 'hostname', 'severity', 'paths_removed', 'risk_reduction')} | {'share': round(share, 2)})
    return sorted(points, key=lambda r: (-r['paths_removed'], -r['risk_reduction'], r['finding_id']))
