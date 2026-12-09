"""Deterministic remediation policy, historical replay and persistence gates."""
from copy import deepcopy
import importlib
import json
import sqlite3

import pytest

from reconai.ai import counterfactual
from reconai.core import database, migrations, remediation as engine
from reconai.core.attack_graph import build_snapshot as graph_snapshot, stable
from reconai.core.models import Asset, Finding, PortFinding, ScanResult
from reconai.core.risk_engine import score_result
from reconai.core.scoring_config import load_config
from tests.test_attack_graph_phase7 import sample


def finding(title='Shared CVE', cvss=7.5, severity='high', category='cve', confidence=100):
    f = Finding(category=category, title=title, severity=severity, description='Retained fixture',
                hostname='example.test', port=443, confidence=confidence,
                cve_id='CVE-2026-1000' if category == 'cve' else None,
                cvss_score=cvss if category == 'cve' else None,
                evidence={'applicability': 'APPLICABLE', 'match_confidence': 'HIGH',
                          'freshness': 'LIVE', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N'})
    f.ensure_id()
    return f


def retained(findings, specs=()):
    """Construct explicit saved semantics, not a claim that Phase 7 invents routes.

    specs=(associated finding indexes, terminal index, saved risk, confidence).
    Distinct service identities model multiple observed endpoints for one finding.
    """
    result = ScanResult(domain='example.test', assessment_uid='phase8-test', findings=findings,
                        assets=[Asset(hostname='example.test')],
                        ports=[PortFinding(host='example.test', port=443, ip='8.8.8.8')])
    _, bd = score_result(result)
    risks = {r['finding_id']: r['risk_score'] for r in bd['findings']}
    nodes = [{'node_id': stable('N', f.finding_id), 'type': 'SECURITY_FINDING',
              'finding_id': f.finding_id, 'risk_score': risks[f.finding_id]} for f in findings]
    paths = []
    for i, (indexes, terminal, risk, confidence) in enumerate(specs):
        ids = [stable('N', findings[j].finding_id) for j in indexes if j != terminal]
        if terminal is not None:
            ids.append(stable('N', findings[terminal].finding_id))
        paths.append({'path_id': stable('AP', 'fixture-observed-endpoint', i),
                      'node_ids': [stable('N', 'service', i)] + ids, 'edge_ids': [stable('E', i)],
                      'finding_ids': [findings[j].finding_id for j in indexes],
                      'risk': risk, 'confidence': confidence, 'evidence_refs': ['EV-fixture']})
    result.graph_provenance = {'available': True, 'engine_version': 'paths-1',
                               'graph': {'nodes': nodes, 'edges': []}, 'paths': paths,
                               'candidates': paths + [{'unselected': True}],
                               'completeness': {'partial': False, 'truncated': False,
                                                'candidate_paths_considered': len(paths)}}
    return result


def item(result, index=0):
    fid = result.findings[index].finding_id
    return next(r for r in engine.build_snapshot(result)['remediations'] if r['finding_id'] == fid)


def test_mapping_counts_weighted_coverage_and_stable_ids():
    result = retained([finding()], [([0], 0, 95, 100), ([0], 0, 75, 80), ([0], 0, 35, 20)])
    r = item(result)
    assert r['path_count'] == 3 and r['high_risk_path_count'] == 2 and r['critical_path_count'] == 1
    assert r['weighted_path_count'] == pytest.approx(.95 + .75*.9 + .35*.6)
    assert len(set(r['affected_path_ids'])) == 3
    assert all(pid.startswith('AP-') for pid in r['affected_path_ids'])
    assert r['paths_removed'] == 3 and r['paths_after'] == 0
    assert r['factor_breakdown']['path_coverage'] == 1
    assert r['remediation_id'].startswith('RM-') and r['group_id'].startswith('RG-')
    assert r['explanation'].startswith('Priority #1.')


def test_break_weak_unaffected_and_context_is_not_a_dependency():
    a = finding('Critical context', 9.8, 'critical')
    b = finding('Terminal opportunity', 7.5)
    c = finding('Unrelated', category='email')
    result = retained([a, b, c], [([0, 1], 1, 90, 100)])
    ra, rb, rc = [item(result, i) for i in range(3)]
    assert ra['path_effects'][0]['status'] == 'WEAKENED'
    assert 0 < ra['path_effects'][0]['risk_after'] < 90
    assert ra['paths_removed'] == 0 and ra['paths_after'] == 1
    assert rb['path_effects'][0]['status'] == 'BROKEN'
    assert rc['path_effects'][0]['status'] == 'UNAFFECTED'
    assert rc['path_impact_score'] == 0
    # Context with lower risk does not lower the maximum and cannot sever it.
    result.graph_provenance['paths'][0]['node_ids'][-2:] = list(reversed(result.graph_provenance['paths'][0]['node_ids'][-2:]))
    assert item(result, 1)['path_effects'][0]['status'] == 'UNAFFECTED'


def test_missing_terminal_or_context_scores_never_assert_a_break():
    result = retained([finding(), finding('Context')], [([0, 1], None, 80, 80)])
    result.graph_provenance['paths'][0]['node_ids'] = ['missing-node']
    assert item(result)['paths_removed'] == 0
    result = retained([finding('Critical context', 9.8, 'critical'), finding()], [([0, 1], 1, 90, 100)])
    del result.graph_provenance['graph']['nodes'][0]['risk_score']
    assert item(result)['path_effects'][0]['status'] == 'UNAFFECTED'


def test_low_cvss_shared_finding_outranks_isolated_critical_without_hiding_it():
    result = retained([finding('Isolated critical', 9.8, 'critical'), finding()],
                      [([0], 0, 94, 100)] + [([1], 1, 70.125, 100)]*5)
    ranked = engine.build_snapshot(result)['remediations']
    assert ranked[0]['finding_id'] == result.findings[1].finding_id
    assert ranked[0]['finding_risk'] < ranked[1]['finding_risk']
    assert ranked[0]['path_impact_score'] > ranked[1]['path_impact_score']
    assert ranked[1]['priority_score'] > 40
    assert ranked[1]['severity'] == 'critical' and ranked[1]['priority_rank'] == 2


@pytest.mark.parametrize('count', [0, 1, 25, 200])
def test_bounds_determinism_order_invariance_no_mutation(count):
    result = retained([finding(), finding('Other')], [([0], 0, 80, 100)]*count)
    original = result.model_dump(mode='json')
    snapshot = engine.build_snapshot(result)
    assert result.model_dump(mode='json') == original
    result.findings.reverse()
    result.graph_provenance['paths'].reverse()
    result.graph_provenance['graph']['nodes'].reverse()
    assert engine.build_snapshot(result) == snapshot
    for r in snapshot['remediations']:
        assert 0 <= r['path_impact_score'] <= 100 and 0 <= r['priority_score'] <= 100
        assert r['risk_after'] <= r['risk_before']
        assert r['security_score_after'] >= r['security_score_before']
        assert r['risk_reduction'] == r['security_score_improvement']


def test_duplicate_evidence_not_counted_and_conflicts_explicitly_excluded():
    result = retained([finding()], [([0], 0, 80, 100)])
    expected = engine.build_snapshot(result)
    duplicate = deepcopy(result.graph_provenance['paths'][0])
    duplicate['evidence_refs'] = ['different-reference']
    result.graph_provenance['paths'].append(duplicate)
    assert engine.build_snapshot(result) == expected
    duplicate['risk'] = 81
    response = engine.build_snapshot(result)
    assert response['completeness']['conflicting_path_ids'] == [duplicate['path_id']]
    assert response['remediations'][0]['path_impact_score'] == 0


def test_duplicate_findings_score_and_order_once():
    f = finding()
    weak = f.model_copy(deep=True)
    weak.confidence = 5
    weak.cvss_score = 1
    result = retained([f, weak], [([0], 0, 80, 100)])
    first = engine.build_snapshot(result)
    result.findings.reverse()
    assert engine.build_snapshot(result) == first
    assert len(first['remediations']) == 1
    assert first['remediations'][0]['confidence_value'] == 100


def test_conflicting_duplicate_identity_guidance_matches_phase6_selected_asset():
    first = finding()
    second = first.model_copy(deep=True)
    first.hostname, second.hostname = 'a.example.test', 'z.example.test'
    result = retained([first, second])
    result.ports = []
    expected_host = score_result(result)[1]['findings'][0]['hostname']
    snapshot = engine.build_snapshot(result)
    assert snapshot['remediations'][0]['hostname'] == expected_host
    result.findings.reverse()
    assert engine.build_snapshot(result) == snapshot


def test_phase6_counterfactual_configuration_and_history_preserved():
    result = retained([finding()], [([0], 0, 80, 100)])
    policy = load_config().model_dump(mode='json')
    policy['asset_importance'] = {'example.test': 'CRITICAL'}
    result.scoring_provenance = {'configuration': policy, 'engine_version': 'old-version', 'risk_score': 11}
    result.stored_risk_score = 11
    before = result.model_dump(mode='json')
    r = item(result)
    assert r['risk_before'] == score_result(result)[0] and r['risk_after'] == 0
    assert r['historical_risk'] == 11 and not r['scoring_version_matches_history']
    assert r['security_score_improvement'] == r['risk_before']
    assert result.model_dump(mode='json') == before
    normal = retained([finding()], [([0], 0, 80, 100)])
    assert r['finding_risk'] > item(normal)['finding_risk']
    assert r['factor_breakdown']['finding_components']['importance'] == 'CRITICAL'
    terms = r['factor_breakdown']['priority_terms']
    assert r['priority_score'] == pytest.approx(sum(terms.values()), abs=1e-6)
    assert set(terms) == {'finding', 'path', 'reduction'}
    assert sum(r['factor_breakdown']['priority_weights'].values()) == 1


@pytest.mark.parametrize('confidence,applicability,match,freshness,cap', [
    (10, 'APPLICABLE', 'HIGH', 'LIVE', 10), (100, 'UNKNOWN', 'UNKNOWN', 'UNKNOWN', 25),
    (100, 'POTENTIAL', 'LOW', 'STALE_CACHE', 25), (100, 'APPLICABLE', 'MEDIUM', 'FRESH_CACHE', 100)])
def test_uncertainty_cannot_be_erased_by_many_theoretical_paths(confidence, applicability, match, freshness, cap):
    f = finding(confidence=confidence)
    f.evidence.update(applicability=applicability, match_confidence=match, freshness=freshness)
    result = retained([f], [([0], 0, 95, 100)]*100)
    r = item(result)
    assert r['path_impact_score'] <= cap
    assert r['confidence_value'] == confidence
    assert r['factor_breakdown']['confidence_ceiling'] == cap


def test_partial_truncated_paths_not_promoted_from_candidates():
    result = retained([finding()], [([0], 0, 80, 100)])
    result.graph_provenance['completeness'].update(truncated=True, candidate_paths_considered=47)
    snapshot = engine.build_snapshot(result)
    assert snapshot['completeness']['status'] == 'PARTIAL'
    assert 'retained 1 of 47' in snapshot['completeness']['reasons'][0]
    assert item(result)['paths_before'] == 1
    assert 'retained modeled attack paths' in item(result)['explanation']


@pytest.mark.parametrize('category,title,expected', [
    ('cve', 'CVE', 'PATCH_OR_UPGRADE'), ('tls', 'Expired certificate', 'TLS_REMEDIATION'),
    ('email', 'Missing DMARC', 'EMAIL_SECURITY_REMEDIATION'), ('email', 'SPF', 'EMAIL_SECURITY_REMEDIATION'),
    ('port', 'Public Redis', 'CLOSE_OR_RESTRICT_SERVICE'), ('technology', 'Exposed git', 'CONFIGURATION_CHANGE'),
    ('dns', 'Review DNS', 'ASSET_REVIEW'), ('other', 'Other', 'OTHER')])
def test_safe_deterministic_guidance(category, title, expected):
    r = item(retained([finding(title, category=category)]))
    assert r['category'] == expected and r['action']
    assert r['path_impact_score'] == 0
    assert 'curl' not in r['action']


def test_groups_do_not_merge_generic_similar_fixes_or_different_targets():
    a = finding('One', category='port')
    b = finding('Two', category='port')
    b.hostname = 'other.example.test'
    snapshot = engine.build_snapshot(retained([a, b]))
    assert len(snapshot['groups']) == 2
    assert len({r['remediation_id'] for r in snapshot['remediations']}) == 2
    assert all(len(g['finding_ids']) == 1 for g in snapshot['groups'])


@pytest.mark.parametrize('field,value', [('risk', -1), ('risk', float('inf')), ('risk', True),
                                         ('confidence', 101), ('path_id', '0')])
def test_invalid_retained_values_fail_instead_of_inventing_metrics(field, value):
    result = retained([finding()], [([0], 0, 80, 100)])
    result.graph_provenance['paths'][0][field] = value
    with pytest.raises(ValueError):
        engine.build_snapshot(result)


def test_legacy_history_never_rebuilt_and_compatibility_aliases(monkeypatch):
    result = retained([finding()])
    result.scan_id = 42
    result.graph_provenance = None
    monkeypatch.setattr('reconai.core.attack_graph.build_snapshot', lambda *_a, **_k: pytest.fail('History rebuilt'))
    snapshot = engine.analysis(result)
    assert snapshot['historical_snapshot_absent']
    assert snapshot['snapshot_basis'] == 'CURRENT_MODEL_SIMULATION'
    assert snapshot['completeness']['historical_paths_absent']
    assert snapshot['remediations'][0]['paths_before'] == 0
    ranking = counterfactual.rank_remediation(result)
    assert ranking[0]['remediation_value'] == ranking[0]['priority_score']
    assert isinstance(ranking[0]['confidence'], int)
    assert counterfactual.simulate_removal(result, 'nonexistent')['error']
    assert engine.legacy_ranking(snapshot, -1) == []


def test_real_phase7_routes_are_classified_broken():
    result = sample()
    result.graph_provenance = graph_snapshot(result)
    r = item(result)
    assert r['paths_removed'] == 1 and r['path_effects'][0]['status'] == 'BROKEN'


@pytest.mark.parametrize('available,version', [(False, 'paths-1'), (True, 'unknown-path-rules')])
def test_unavailable_or_unsupported_snapshot_never_claims_path_reduction(available, version):
    result = retained([finding()], [([0], 0, 80, 100)])
    result.graph_provenance.update(available=available, engine_version=version)
    snapshot = engine.build_snapshot(result)
    assert snapshot['completeness']['partial']
    assert snapshot['remediations'][0]['path_impact_score'] == 0
    assert snapshot['remediations'][0]['paths_removed'] == 0


def test_real_phase7_multi_endpoint_shared_cve_priority():
    result = sample()
    isolated = result.findings[0]
    isolated.port = 8443
    isolated.confidence = 100
    isolated.evidence['freshness'] = 'LIVE'
    isolated.finding_id = ''
    isolated.ensure_id()
    result.services[0].port = 8443
    result.technologies[0].port = 8443
    result.cves[0].port = 8443
    shared = isolated.model_copy(deep=True)
    shared.port = 443
    shared.title = 'Shared lower-CVSS vulnerability'
    shared.cve_id = 'CVE-2026-2222'
    shared.cvss_score = 7.5
    shared.severity = 'high'
    shared.finding_id = ''
    shared.ensure_id()
    result.findings.append(shared)
    for ip in ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9']:
        service = result.services[0].model_copy(deep=True)
        service.port, service.ip, service.observation_id = 443, ip, ip
        tech = result.technologies[0].model_copy(deep=True)
        tech.port, tech.ip = 443, ip
        cve = result.cves[0].model_copy(deep=True)
        cve.port, cve.ip, cve.service_observation_id = 443, ip, ip
        cve.cve_id, cve.cvss_score = shared.cve_id, 7.5
        result.services.append(service)
        result.technologies.append(tech)
        result.cves.append(cve)
    policy = load_config().model_dump(mode='json')
    policy['asset_importance'] = {'api.example.test': 'CRITICAL'}
    result.scoring_provenance = {'configuration': policy}
    result.graph_provenance = graph_snapshot(result)
    snapshot = engine.build_snapshot(result)
    ranked = snapshot['remediations']
    assert ranked[0]['finding_id'] == shared.finding_id
    assert ranked[0]['paths_removed'] == 5 and ranked[0]['high_risk_path_count'] == 5
    assert ranked[1]['paths_removed'] == 1 and ranked[1]['critical_path_count'] == 1
    assert ranked[0]['confidence'] == 'HIGH'


def test_snapshot_persistence_history_versions_duplicate_commit_and_api(tmp_path, monkeypatch):
    path = tmp_path / 'phase8.db'
    database.init_db(path)
    result = sample()
    sid = database.save_scan(result, db_path=path)
    expected = deepcopy(result.remediation_provenance)
    loaded = database.load_result(sid, path)
    assert loaded.remediation_provenance == expected
    with database.get_conn(path) as conn:
        historical = conn.execute('SELECT risk_score,security_score,risk_version FROM scans').fetchone()
    monkeypatch.setattr(engine, 'build_snapshot', lambda *_a, **_k: pytest.fail('Historical remediation recalculated'))
    monkeypatch.setattr('reconai.core.attack_graph.build_snapshot', lambda *_a, **_k: pytest.fail('Historical paths rebuilt'))
    assert engine.analysis(loaded) == expected
    # Returning response data cannot mutate authoritative in-memory history.
    engine.analysis(loaded)['remediations'].clear()
    assert loaded.remediation_provenance == expected
    result.remediation_provenance = {'bad': True}
    assert database.save_scan(result, db_path=path) == sid
    assert result.remediation_provenance == expected
    web = importlib.import_module('web.app')
    original = database.get_scan
    monkeypatch.setattr(database, 'get_scan', lambda requested: original(requested, path))
    client = web.app.test_client()
    response = client.get(f'/api/scan/{sid}/remediation')
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['remediations'] == expected['remediations']
    assert payload['engine_version'] == engine.ENGINE_VERSION
    assert payload['path_impact_version'] == engine.PATH_IMPACT_VERSION
    assert payload['priority_version'] == engine.PRIORITY_VERSION
    assert payload['remediation_rules_version'] == engine.RULES_VERSION
    assert payload['ranking'][0]['confidence_level'] == payload['remediations'][0]['confidence']
    assert client.get(f'/api/scan/{sid}/summary').get_json()['fix_first']['priority_score'] == payload['remediations'][0]['priority_score']
    assert client.get('/api/scan/9999/remediation').status_code == 404
    with database.get_conn(path) as conn:
        assert tuple(conn.execute('SELECT risk_score,security_score,risk_version FROM scans').fetchone()) == tuple(historical)


def test_phase7_upgrade_preserves_all_historical_columns_and_no_backfill(tmp_path):
    path = tmp_path / 'upgrade.db'
    with database.get_conn(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:7])
        saved_graph = json.dumps({'available': True, 'paths': [], 'engine_version': 'saved-paths'})
        conn.execute('INSERT INTO scans(domain,started_at,risk_score,security_score,risk_version,graph_provenance) VALUES (?,?,?,?,?,?)',
                     ('example.test', '2026-01-01', 41, 59, 'stored-phase6', saved_graph))
        columns = [r[1] for r in conn.execute('PRAGMA table_info(scans)')]
        original = tuple(conn.execute('SELECT * FROM scans').fetchone())
    database.init_db(path)
    database.init_db(path)
    with database.get_conn(path) as conn:
        assert tuple(conn.execute('SELECT '+','.join(columns)+' FROM scans').fetchone()) == original
        assert conn.execute('SELECT remediation_provenance FROM scans').fetchone()[0] is None
        assert conn.execute('SELECT MAX(version) FROM schema_migrations').fetchone()[0] == len(migrations.MIGRATIONS)
        assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []


def test_migration_and_assessment_failures_roll_back(tmp_path, monkeypatch):
    path = tmp_path / 'rollback.db'
    conn = sqlite3.connect(path)
    migrations.migrate(conn, migrations.MIGRATIONS[:7])
    def failing(connection):
        migrations.remediation_contract(connection)
        raise RuntimeError('fixture migration failure')
    with pytest.raises(RuntimeError):
        migrations.migrate(conn, migrations.MIGRATIONS[:7] + ((8, failing),))
    assert 'remediation_provenance' not in {r[1] for r in conn.execute('PRAGMA table_info(scans)')}
    conn.close()
    database.init_db(path)
    monkeypatch.setattr(engine, 'build_snapshot', lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError('fixture engine failure')))
    with pytest.raises(RuntimeError):
        database.save_scan(sample(), db_path=path)
    with database.get_conn(path) as conn:
        assert conn.execute('SELECT COUNT(*) FROM scans').fetchone()[0] == 0
        assert conn.execute('SELECT COUNT(*) FROM footprint_targets').fetchone()[0] == 0
