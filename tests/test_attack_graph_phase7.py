"""Phase 7 evidence, determinism, selection, persistence and safety contracts."""

import json
import random
import sqlite3

import pytest
from pydantic import ValidationError

from reconai.ai.graph import analyse
from reconai.core import database, migrations, risk_engine
from reconai.core.attack_graph import PathContext, build_snapshot, path_context, select
from reconai.core.footprint import canonical, identity
from reconai.core.models import Asset, CVEMatch, Finding, ScanResult, ServiceObservation, Technology, TLSFinding


def add_public_exposure(result):
    """Upgrade old lab fixture observation detail, without changing planted findings."""
    from reconai.core.models import PortFinding
    for port in result.ports:
        port.ip = '8.8.8.8'
    for tech in result.technologies:
        tech.port = 443
        tech.ip = '8.8.8.8'
        result.ports.append(PortFinding(host=tech.hostname, ip='8.8.8.8', port=443, confidence=90))


def sample():
    service = ServiceObservation(observation_id='s1', hostname='api.example.test', ip='8.8.8.8',
        port=443, state='open', service_name='https', confidence=95)
    tech = Technology(hostname=service.hostname, ip=service.ip, port=443, name='nginx', version='1.24', confidence=95)
    cve = CVEMatch(cve_id='CVE-2026-1111', hostname=service.hostname, ip=service.ip, port=443,
        service_observation_id='s1', technology='nginx', observed_version='1.24', intelligence_version='phase5',
        applicability='APPLICABLE', match_confidence='HIGH', freshness='LIVE',
        cvss_vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N', cvss_score=9.8,
        explanation='Observed version is within the applicable range.')
    finding = Finding(category='cve', hostname=service.hostname, port=443, title='Applicable CVE',
        description='Fixture', severity='critical', confidence=95, cve_id=cve.cve_id, cvss_score=9.8,
        evidence={'applicability': 'APPLICABLE', 'match_confidence': 'HIGH', 'provider_freshness': 'LIVE',
                  'vector': cve.cvss_vector})
    return ScanResult(domain='example.test', assessment_uid='phase7-test',
        assets=[Asset(hostname=service.hostname, ip_addresses=[service.ip],
            dns_outcomes={'A': 'EXISTS'}, dns_records={'A': [service.ip]})],
        services=[service], technologies=[tech], cves=[cve], findings=[finding])


def native(result, port=6379, title='Exposed service', severity='high'):
    service = result.services[0].model_copy(deep=True)
    service.port = port
    service.observation_id = str(port)
    service.service_name = 'redis'
    result.services.append(service)
    result.findings.append(Finding(category='port', hostname=service.hostname, port=port,
        title=title, description='Observed exposure', severity=severity, confidence=90))
    return result


def test_typed_graph_identity_and_evidence_chain():
    result = sample()
    snapshot = build_snapshot(result)
    nodes = {n['node_id']: n for n in snapshot['graph']['nodes']}
    kinds = {n['type'] for n in nodes.values()}
    assert {'TARGET', 'SUBDOMAIN', 'IP_ADDRESS', 'PORT', 'SERVICE', 'TECHNOLOGY', 'VULNERABILITY', 'SECURITY_FINDING', 'MITRE_TECHNIQUE'} <= kinds
    types = {e['type'] for e in snapshot['graph']['edges']}
    assert {'SUBDOMAIN_OF', 'RESOLVES_TO', 'EXPOSES', 'RUNS', 'USES', 'AFFECTED_BY', 'HAS_FINDING', 'MAPS_TO_TECHNIQUE'} <= types
    retained = {e['evidence_id'] for e in snapshot['evidence']}
    for element in list(nodes.values()) + snapshot['graph']['edges']:
        assert element['evidence_refs'] and set(element['evidence_refs']) <= retained
    for edge in snapshot['graph']['edges']:
        assert edge['source'] in nodes and edge['target'] in nodes and edge['reason']
    assert next(n for n in nodes.values() if n['type'] == 'SUBDOMAIN')['asset_id'] == identity(*canonical('api.example.test'))
    path = snapshot['paths'][0]
    edges = {e['edge_id']: e for e in snapshot['graph']['edges']}
    for a, b, eid in zip(path['node_ids'], path['node_ids'][1:], path['edge_ids']):
        assert (edges[eid]['source'], edges[eid]['target']) == (a, b)
    assert path['path_id'].startswith('AP-') and path['confidence_level'] == 'HIGH'
    assert 0 <= path['risk'] <= 100
    assert path['mitre_mappings'][0]['technique_id'] == 'T1190'
    assert path['mitre_mappings'][0]['edge_id'] in path['edge_ids']


def test_order_invariance_dedup_and_stable_paths():
    result = native(sample())
    result.cves.append(result.cves[0].model_copy(update={'record_id': 'provider-copy', 'provider': 'second'}))
    result.services.append(result.services[0].model_copy(update={'observation_id': 'duplicate'}))
    expected = build_snapshot(result)
    assert len(expected['paths']) == 2
    assert len(expected['paths'][0]['evidence_refs']) > 1
    for seed in range(10):
        shuffled = result.model_copy(deep=True)
        rng = random.Random(seed)
        for name in ('assets', 'services', 'findings', 'technologies', 'cves'):
            rng.shuffle(getattr(shuffled, name))
        assert build_snapshot(shuffled) == expected


@pytest.mark.parametrize('state', ['unknown', 'error', 'filtered', 'closed'])
def test_failed_unknown_closed_service_cannot_create_entry(state):
    result = sample()
    result.services[0].state = state
    assert not build_snapshot(result)['paths']


@pytest.mark.parametrize('address', [None, '127.0.0.1', '10.0.0.1', '203.0.113.1'])
def test_non_public_or_missing_ip_cannot_create_entry(address):
    result = sample()
    result.services[0].ip = address
    result.technologies[0].ip = address
    result.cves[0].ip = address
    assert not build_snapshot(result)['paths']


@pytest.mark.parametrize('field,value', [('applicability', 'UNKNOWN'), ('applicability', 'POTENTIALLY_APPLICABLE'),
    ('applicability', 'NOT_APPLICABLE'), ('match_confidence', 'LOW'), ('freshness', 'STALE_CACHE'),
    ('freshness', 'UNKNOWN'), ('intelligence_version', None), ('observed_version', None),
    ('cvss_vector', 'CVSS:3.1/AV:L/AC:L/PR:H/UI:N')])
def test_uncertain_cve_or_local_vector_is_not_an_attack_route(field, value):
    result = sample()
    setattr(result.cves[0], field, value)
    result.cves[0].is_kev = True
    result.findings[0].is_kev = True
    assert not build_snapshot(result)['paths']


def test_dns_failure_does_not_create_resolution():
    result = sample()
    result.assets[0].dns_outcomes = {'A': 'TIMEOUT'}
    snapshot = build_snapshot(result)
    assert 'RESOLVES_TO' not in {e['type'] for e in snapshot['graph']['edges']}
    assert snapshot['paths'][0]['confidence_level'] == 'UNKNOWN'


def test_high_risk_retained_after_all_candidates_and_explicit_limits():
    result = ScanResult(domain='example.test')
    for i in range(30):
        name = f'h{i}.example.test'
        result.assets.append(Asset(hostname=name))
        result.services.append(ServiceObservation(hostname=name, port=6379, ip='8.8.8.8', state='open', confidence=90))
        result.findings.append(Finding(category='port', hostname=name, port=6379, title=str(i),
            description='Exposure', severity='critical' if i == 29 else 'medium', confidence=100))
    snapshot = build_snapshot(result, limit=25)
    assert len(snapshot['paths']) == 25 and snapshot['paths'][0]['hostname'] == 'h29.example.test'
    assert snapshot['completeness']['candidate_paths_considered'] == 30
    assert snapshot['completeness']['truncated']
    assert select(snapshot, limit=0)['paths'] == []
    assert select(snapshot, max_depth=0)['completeness']['depth_limited'] == 30
    reversed_result = result.model_copy(deep=True)
    reversed_result.services.reverse()
    reversed_result.findings.reverse()
    assert build_snapshot(reversed_result) == snapshot


def test_confidence_weakest_link_risk_formula_and_score_unchanged():
    result = sample()
    before = risk_engine.score_result(result)
    snapshot = build_snapshot(result)
    p = snapshot['paths'][0]
    assert p['confidence'] == 80  # Likely Phase 3 attribution is the weakest component.
    assert p['risk'] == round(p['risk_components']['maximum_finding_risk'] * .9, 4)
    result.cves[0].match_confidence = 'MEDIUM'
    assert build_snapshot(result)['paths'][0]['confidence'] == 65
    result.cves[0].match_confidence = 'HIGH'
    assert risk_engine.score_result(result, path_context=snapshot['path_context']) == before


def test_non_cve_tls_and_exposure_routes_no_generic_mitre():
    result = native(sample())
    result.findings = result.findings[1:]
    result.tls = [TLSFinding(hostname='api.example.test', port=443, ip='8.8.8.8', check_state='FAIL', is_expired=True)]
    result.findings.append(Finding(category='tls', hostname='api.example.test', port=443,
        title='Expired certificate', description='TLS check', severity='medium', confidence=90))
    snapshot = build_snapshot(result)
    assert len(snapshot['paths']) == 2
    assert all(not p['mitre_mappings'] for p in snapshot['paths'])
    assert all(p['pivot'] != 'credential_reuse' for p in snapshot['paths'])
    assert not any(e['type'] == 'LEADS_TO' for e in snapshot['graph']['edges'])


def test_kev_context_risk_and_multiple_vulnerabilities():
    result = sample()
    result.cves[0].is_kev = True
    result.cves[0].kev_status = 'LISTED'
    result.findings[0].is_kev = True
    result.findings[0].evidence['kev_status'] = 'LISTED'
    snapshot = build_snapshot(result)
    assert snapshot['paths'][0]['kev']
    assert path_context(snapshot['paths'])['finding_to_path_map'] == {
        result.findings[0].ensure_id(): [snapshot['paths'][0]['path_id']]}
    result.cves.append(result.cves[0].model_copy(update={'cve_id': 'CVE-2026-2222'}))
    result.findings.append(result.findings[0].model_copy(update={'cve_id': 'CVE-2026-2222', 'finding_id': '', 'title': 'Second CVE'}))
    assert len(build_snapshot(result)['paths']) == 2


def test_empty_single_asset_partial_and_context_validation():
    result = ScanResult(domain='example.test')
    assert build_snapshot(result)['paths'] == []
    result.assets.append(Asset(hostname=result.domain))
    result.status = 'PARTIAL'
    result.errors = ['Port stage unavailable']
    assert build_snapshot(result)['completeness']['partial']
    assert not build_snapshot(result)['completeness']['graph_complete']
    with pytest.raises(ValidationError):
        PathContext(path_count=0, high_risk_path_count=1, critical_path_count=0, max_path_risk=0)
    with pytest.raises(ValidationError):
        PathContext(path_count=1, high_risk_path_count=0, critical_path_count=0, max_path_risk=10,
                    finding_to_path_map={'F': ['0']})


def test_snapshot_persistence_versions_and_missing_history(tmp_path, monkeypatch):
    path = tmp_path / 'phase7.db'
    database.init_db(path)
    result = sample()
    sid = database.save_scan(result, db_path=path)
    expected = result.graph_provenance
    loaded = database.load_result(sid, path)
    assert loaded.graph_provenance == expected
    monkeypatch.setattr('reconai.core.attack_graph.build_snapshot', lambda *_a, **_k: pytest.fail('Historical graph rebuilt'))
    assert [p.as_dict()['path_id'] for p in analyse(loaded)['paths']] == [p['path_id'] for p in expected['paths']]
    with database.get_conn(path) as conn:
        conn.execute('UPDATE scans SET graph_provenance=NULL WHERE id=?', (sid,))
    legacy = database.load_result(sid, path)
    assert analyse(legacy)['paths'] == []


def test_phase6_upgrade_does_not_backfill_or_modify_scores(tmp_path):
    path = tmp_path / 'upgrade.db'
    with database.get_conn(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:6])
        conn.execute("INSERT INTO scans(domain,started_at,risk_score,risk_version,security_score) VALUES ('example.test','2026-01-01',41,'phase6-stored',59)")
    database.init_db(path)
    database.init_db(path)
    with database.get_conn(path) as conn:
        row = conn.execute('SELECT risk_score,risk_version,security_score,graph_provenance FROM scans').fetchone()
        assert tuple(row) == (41, 'phase6-stored', 59, None)
        assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []


def test_migration_failure_rolls_back(tmp_path):
    conn = sqlite3.connect(tmp_path / 'rollback.db')
    try:
        migrations.migrate(conn, migrations.MIGRATIONS[:6])
        def failing(connection):
            migrations.attack_graph_contract(connection)
            raise RuntimeError('fixture failure')
        with pytest.raises(RuntimeError):
            migrations.migrate(conn, migrations.MIGRATIONS[:6] + ((7, failing),))
        assert 'graph_provenance' not in {r[1] for r in conn.execute('PRAGMA table_info(scans)')}
    finally:
        conn.close()


def test_graph_api_exposes_stored_contract(tmp_path, monkeypatch):
    import importlib
    web = importlib.import_module('web.app')
    path = tmp_path / 'api.db'
    database.init_db(path)
    result = sample()
    sid = database.save_scan(result, db_path=path)
    real_get_scan = database.get_scan
    monkeypatch.setattr(database, 'get_scan', lambda scan_id: real_get_scan(scan_id, path))
    web.build_cached_graph.cache_clear()
    try:
        with web.app.test_client() as client:
            response = client.get(f'/api/scan/{sid}/graph')
        assert response.status_code == 200
        payload = json.loads(response.data)
        assert payload['graph'] == result.graph_provenance['graph']
        assert payload['engine_version'] == result.graph_provenance['engine_version']
        assert payload['paths'][0]['path_id'] == result.graph_provenance['paths'][0]['path_id']
        assert 'ordered_steps' in payload['paths'][0] and 'nodes' in payload and 'links' in payload
    finally:
        web.build_cached_graph.cache_clear()


def test_uncertain_intelligence_is_context_without_finding_or_mitre():
    result = sample()
    result.cves[0].applicability = 'UNKNOWN'
    result.findings = []
    snapshot = build_snapshot(result)
    assert any(n['type'] == 'VULNERABILITY' for n in snapshot['graph']['nodes'])
    assert not snapshot['paths']
    assert snapshot['completeness']['excluded_uncertain_vulnerabilities'] == 1
    assert not any(e['type'] in {'MAPS_TO_TECHNIQUE', 'AFFECTED_BY'} for e in snapshot['graph']['edges'])


@pytest.mark.parametrize('field,value', [('asset_id', 'wrong-asset'), ('assessment_uid', 'other-assessment'),
    ('service_observation_id', 'wrong-service'), ('ip', '1.1.1.1')])
def test_misattributed_intelligence_cannot_create_route(field, value):
    result = sample()
    setattr(result.cves[0], field, value)
    assert not build_snapshot(result)['paths']


def test_unnamed_global_technology_does_not_attach_to_arbitrary_service():
    result = sample()
    result.technologies[0].hostname = None
    assert not build_snapshot(result)['paths']


def test_phase4_unknown_takes_precedence_over_legacy_open():
    from reconai.core.models import PortFinding
    result = native(sample())
    result.services[-1].state = 'unknown'
    result.ports.append(PortFinding(host='api.example.test', ip='8.8.8.8', port=6379))
    assert all(p['entry']['port'] != 6379 for p in build_snapshot(result)['paths'])


def test_finding_for_different_ip_is_not_joined_to_open_endpoint():
    result = native(sample())
    result.findings[-1].evidence['ip'] = '1.1.1.1'
    assert all(p['entry']['port'] != 6379 for p in build_snapshot(result)['paths'])


def test_open_public_service_without_weakness_is_entry_but_not_path():
    result = sample()
    result.findings = []
    snapshot = build_snapshot(result)
    assert any(n.get('is_entry_point') for n in snapshot['graph']['nodes'])
    assert snapshot['paths'] == []


def test_duplicate_commit_cannot_replace_graph_version(tmp_path):
    path = tmp_path / 'duplicate.db'
    database.init_db(path)
    result = sample()
    sid = database.save_scan(result, db_path=path)
    snapshot = result.graph_provenance
    with database.get_conn(path) as conn:
        snapshot['engine_version'] = 'historical-engine'
        conn.execute('UPDATE scans SET graph_provenance=? WHERE id=?', (json.dumps(snapshot), sid))
    result.graph_provenance = None
    result.findings = []
    assert database.save_scan(result, db_path=path) == sid
    assert result.graph_provenance == snapshot


def test_graph_failure_rolls_back_assessment_atomically(tmp_path, monkeypatch):
    path = tmp_path / 'atomic.db'
    database.init_db(path)
    def fail(*_args, **_kwargs):
        raise RuntimeError('graph persistence fixture')
    monkeypatch.setattr('reconai.core.attack_graph.build_snapshot', fail)
    with pytest.raises(RuntimeError):
        database.save_scan(sample(), db_path=path)
    with database.get_conn(path) as conn:
        for table in ('scans', 'findings', 'assets', 'exposure_services', 'footprint_observations'):
            assert conn.execute(f'SELECT count(*) FROM {table}').fetchone()[0] == 0


@pytest.mark.parametrize('update', [{'path_count': True}, {'max_path_risk': float('nan')},
    {'max_path_risk': 101}, {'finding_to_path_map': {'F-test': ['AP-forged']}}])
def test_path_context_rejects_invalid_contract(update):
    values = dict(path_count=1, high_risk_path_count=0, critical_path_count=0, max_path_risk=10)
    values.update(update)
    with pytest.raises(ValidationError):
        PathContext(**values)


def test_historical_selection_cannot_promote_originally_omitted_candidates():
    from reconai.ai.graph import build_graph, enumerate_paths
    result = native(sample())
    result.graph_provenance = build_snapshot(result, limit=1)
    assert len(result.graph_provenance['candidates']) == 2
    assert len(enumerate_paths(build_graph(result), limit=100)) == 1
    result.graph_provenance = build_snapshot(result, max_depth=0)
    assert result.graph_provenance['candidates'] and not analyse(result)['paths']
