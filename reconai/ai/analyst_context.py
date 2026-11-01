"""Saved-evidence projection for an analyst report; never invokes an engine."""
from copy import deepcopy
import json


def enrich(context, result):
    """Join only stable saved identities; retain absent metadata explicitly."""
    context['assessment'] = {'target': result.domain, 'started_at': result.started_at,
                             'finished_at': result.finished_at, 'status': str(result.status.value),
                             'profile': result.scan_policy.get('profile', 'NOT_SAVED')}
    original = {f.finding_id: f.model_dump(mode='json') for f in result.findings if f.finding_id}
    scored = {f['finding_id']: f for f in context['findings']}
    context['findings'] = [{**deepcopy(original.get(fid, {})), **deepcopy(scored.get(fid, {}))}
                           for fid in dict.fromkeys([*scored, *original])]
    for f in context['findings']:
        raw = f.pop('evidence', {})
        f['evidence_summary'] = json.dumps({k: v for k, v in raw.items() if k in
            {'applicability', 'match_confidence', 'explanation', 'state', 'ip', 'port', 'service_observation_id', 'technology', 'version', 'query_state'}}, ensure_ascii=False)[:600]
        f['description'] = f.get('description', '')[:500]
        f['related_path_ids'] = [p['path_id'] for p in context['paths'] if f['finding_id'] in p.get('finding_ids', [])]
        f['related_remediation_ids'] = [r['remediation_id'] for r in context['remediations']
                                       if f['finding_id'] in r.get('finding_ids', [r.get('finding_id')])]
        # A CVE/endpoint match is retained only when its saved finding fields agree.
        cves = [c.model_dump(mode='json') for c in result.cves if c.cve_id == f.get('cve_id')
                and c.hostname == f.get('hostname') and (f.get('port') is None or c.port == f['port'])]
        if len(cves) == 1:
            f['vulnerability'] = {k: cves[0][k] for k in ('cve_id', 'technology', 'observed_version',
                'applicability', 'match_confidence', 'cvss_score', 'kev_status', 'freshness', 'query_state')}
        f['risk_score'] = scored.get(f['finding_id'], {}).get('risk_score', 'UNAVAILABLE')
    nodes = (result.graph_provenance or {}).get('graph', {}).get('nodes', [])
    by_node = {n['node_id']: n for n in nodes}
    for p in context['paths']:
        p['ordered_route'] = [by_node[n].get('label', n) for n in p.get('node_ids', []) if n in by_node]
    context['assets'] = [{**a, **{k: n[k] for k in ('attribution', 'review_state') if k in n}}
                         for a in context['assets'] for n in [by_node.get(a.get('node_id'), {})]]
    context['asset_observations'] = [{k: a.model_dump(mode='json')[k] for k in
        ('hostname', 'ip_addresses', 'source', 'dns_records', 'dns_outcomes', 'http_status', 'server')}
        for a in result.assets]
    context['services'] = [{k: s.model_dump(mode='json')[k] for k in
        ('observation_id', 'hostname', 'ip', 'port', 'protocol', 'state', 'service_name', 'version',
         'confidence', 'source', 'exposure_class', 'http', 'tls')}
        for s in result.services]
    # No credentials, response bodies, headers, cookies or certificate blobs.
    for s in context['services']:
        if s['http']:
            s['http'] = {k: s['http'][k] for k in ('status', 'check_state', 'technology_check_state')}
        if s['tls']:
            s['tls'] = {k: s['tls'][k] for k in ('check_state', 'certificate_state', 'chain_valid', 'hostname_valid', 'problems')}
    context['legacy_ports'] = [{k: p.model_dump(mode='json')[k] for k in
        ('host', 'ip', 'port', 'protocol', 'state', 'service', 'version', 'confidence', 'source')}
        for p in result.ports] if not result.services else []
    context['vulnerabilities'] = [{k: c.model_dump(mode='json')[k] for k in
        ('record_id', 'cve_id', 'hostname', 'ip', 'port', 'service_observation_id', 'technology',
         'observed_version', 'normalized_product', 'applicability', 'match_confidence', 'cvss_score',
         'cvss_version', 'kev_status', 'freshness', 'query_state', 'provider', 'explanation')}
        for c in result.cves]
    context['tls_observations'] = [{k: t.model_dump(mode='json')[k] for k in
        ('hostname', 'ip', 'port', 'check_state', 'certificate_state', 'chain_valid', 'hostname_valid', 'problems')}
        for t in result.tls]
    email = result.email_security
    context['email_posture'] = {k: email.model_dump(mode='json')[k] for k in
        ('domain', 'spf_record', 'spf_valid', 'dmarc_policy', 'dmarc_effective_policy', 'mx_records',
         'dkim_state', 'query_outcomes', 'check_states', 'problems')} if email else {'status': 'NOT_SAVED'}
    context['asset_risk'] = [{k: deepcopy(v) for k, v in row.items() if k in {'asset_id', 'hostname', 'risk_score', 'confidence'}}
                            for row in (result.scoring_provenance or {}).get('breakdown', {}).get('assets', [])]
    context['history'] = {'status': 'NOT_SELECTED', 'reason': 'No explicit saved comparison is attached to this AI request.'}
    for r in context['remediations']:
        saved = next((x for x in (result.remediation_provenance or {}).get('remediations', [])
                      if x['remediation_id'] == r['remediation_id']), {})
        for key in ('paths_removed', 'paths_weakened', 'path_effects', 'completeness'):
            if key in saved:
                r[key] = deepcopy(saved[key])
    for name in ('services', 'technologies', 'vulnerabilities', 'asset_observations'):
        for i, row in enumerate(context[name]):
            row['_slot_index'] = i
    return context


def budget(payload, envelope, context_length):
    """Conservative byte budget, with disclosed deterministic omission order.

    This estimate is not a tokenizer. Runtime context is configured separately.
    Half the context is reserved by Ollama; allow system/repair headroom, then
    use three UTF-8 bytes per estimated input token, capped at the existing 96 KiB.
    """
    limit = min(96 * 1024, max(2048, (context_length // 2 - 1200) * 3))
    payload['context_budget'] = {'context_tokens': context_length, 'envelope_byte_limit': limit,
                               'method': 'conservative UTF-8 byte estimate; not exact tokenization'}
    collections = ('asset_observations', 'tls_observations', 'asset_risk', 'assets', 'legacy_ports',
                   'technologies', 'services', 'vulnerabilities', 'findings', 'paths', 'remediations')
    while len(json.dumps(envelope(payload), ensure_ascii=False).encode()) > limit:
        history = payload.get('history', {})
        if history.get('status') == 'SELECTED' and history.get('records'):
            history['records'].pop()
            scope = payload['discussion_scope']['history_records']
            scope.update(provided=len(history['records']), omitted=scope['saved']-len(history['records']),
                         reason='context byte budget')
            history['scope'] = deepcopy(scope)
            continue
        name = next((n for n in collections if len(payload.get(n, [])) > (1 if n in {'findings', 'paths', 'remediations', 'services', 'vulnerabilities', 'technologies', 'asset_observations'} else 0)), None)
        if name is None:
            payload['context_budget']['fits'] = False
            break
        payload[name].pop()
        scope = payload['discussion_scope'][name]
        scope.update(provided=len(payload[name]), omitted=scope['saved'] - len(payload[name]), reason='context byte budget')
    else:
        payload['context_budget']['fits'] = True
    return payload
