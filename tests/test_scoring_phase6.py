"""Phase 6 scoring contract, invariants, persistence and upgrade regressions."""
import importlib
import math
import random
import sqlite3

import pytest
from pydantic import ValidationError

from reconai.ai import counterfactual, analysis
from reconai.core import database, migrations, risk_engine as engine
from reconai.core.models import Asset, EmailSecurity, Finding, ScanResult, ServiceObservation
from reconai.core.scoring_config import ScoringConfig, load_config


@pytest.fixture
def policy():
    return load_config()


def finding(title='Exposure', **changes):
    fields = dict(category='port', title=title, severity='high', description='Observed fixture',
                  hostname='api.example.test', port=443, confidence=100)
    fields.update(changes)
    value = Finding(**fields)
    value.ensure_id()
    return value


def vulnerability(**changes):
    fields = dict(category='cve', cvss_score=7.5, cve_id='CVE-2025-1234',
                  evidence={'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N',
                            'applicability': 'APPLICABLE', 'match_confidence': 'HIGH',
                            'freshness': 'LIVE', 'kev_status': 'NOT_LISTED'})
    fields.update(changes)
    return finding(**fields)


def result(findings=(), **changes):
    fields = dict(domain='example.test', assets=[Asset(hostname='api.example.test')], findings=list(findings),
                  services=[ServiceObservation(hostname='api.example.test', ip='8.8.8.8', port=443, state='open')])
    fields.update(changes)
    return ScanResult(**fields)


def score(value, policy=None):
    return engine.score_result(value, config=policy)[1]


def complete(value):
    value.completeness = {'checks': {key: 'COMPLETED' for key in ('dns', 'ports', 'http', 'tls', 'technology', 'email', 'dkim', 'cve')}}
    value.intelligence_completeness = 'COMPLETE'
    value.email_security = EmailSecurity(domain=value.domain, dkim_state='DKIM_PRESENT')
    return value


def test_exact_finding_components_and_cvss(policy):
    f = vulnerability()
    raw, bd = engine.finding_risk(f, exposure='open', config=policy)
    assert bd['impact'] == pytest.approx(.75 * 60 + .25 * 75)
    assert raw == pytest.approx(63.75 * 1.1)
    assert bd['confidence'] == 100 and bd['confidence_weight'] == 1
    assert bd['freshness'] == 'FRESH' and bd['provider_freshness'] == 'LIVE'
    low = f.model_copy(update={'cvss_score': 4})
    assert engine.finding_risk(low, config=policy)[0] < engine.finding_risk(f, config=policy)[0]
    assert engine.finding_risk(f.model_copy(update={'cvss_score': None}), config=policy)[1]['impact'] == 60


@pytest.mark.parametrize('status,flag,bonus', [('LISTED', True, 15), ('STALE_LISTED', True, 0), ('UNKNOWN', True, 0), ('NOT_LISTED', False, 0)])
def test_kev_separate_and_fresh(status, flag, bonus, policy):
    f = vulnerability(is_kev=flag)
    f.evidence['kev_status'] = status
    risk, bd = engine.finding_risk(f, exposure='open', config=policy)
    assert bd['kev_bonus'] == bonus
    assert bd['cvss'] == 7.5
    if bonus:
        assert risk > 75


@pytest.mark.parametrize('confidence', [0, 20, 50, 80, 100])
def test_confidence_not_probability(confidence, policy):
    f = vulnerability(confidence=confidence)
    risk, bd = engine.finding_risk(f, config=policy)
    assert bd['confidence_weight'] == .25 + .75 * confidence / 100
    assert risk == pytest.approx(63.75 * .85 * bd['confidence_weight'])


@pytest.mark.parametrize('key,value', [('applicability', 'POTENTIALLY_APPLICABLE'), ('applicability', 'UNKNOWN'),
                                      ('match_confidence', 'LOW'), ('match_confidence', 'UNKNOWN'),
                                      ('freshness', 'STALE_CACHE'), ('freshness', 'UNKNOWN')])
def test_uncertain_cves_are_not_strong(key, value, policy):
    strong = vulnerability()
    weak = strong.model_copy(deep=True)
    weak.evidence[key] = value
    assert engine.finding_risk(weak, config=policy)[0] < engine.finding_risk(strong, config=policy)[0]
    weak.evidence['applicability'] = 'NOT_APPLICABLE'
    assert engine.finding_risk(weak, config=policy)[0] == 0


@pytest.mark.parametrize('category,severity', [('tls', 'medium'), ('email', 'high'), ('port', 'critical'), ('header', 'low'), ('technology', 'high')])
def test_native_issues_never_invent_cvss(category, severity, policy):
    f = finding(category=category, severity=severity, cvss_score=9.9)
    risk, bd = engine.finding_risk(f, config=policy)
    assert bd['cvss'] is None and bd['cvss_share'] == 0
    assert bd['base'] == policy.severity[severity]
    assert risk == pytest.approx(bd['base'] * .85)


@pytest.mark.parametrize('state', ['open', 'closed', 'unknown', 'error'])
def test_exposure_uses_observed_service_state(state, policy):
    r = result([finding()])
    r.services[0].state = state
    bd = score(r, policy)['findings'][0]
    assert bd['exposure'] == ('unknown' if state == 'error' else state)
    assert bd['risk_score'] == pytest.approx(60 * policy.exposure[bd['exposure']])
    if state in {'unknown', 'error'}:
        assert any(state in reason for reason in score(r, policy)['confidence']['reasons'])


def test_endpoint_ip_mismatch_cannot_claim_open(policy):
    f = vulnerability()
    f.evidence['ip'] = '8.8.4.4'
    assert score(result([f]), policy)['findings'][0]['exposure'] == 'unknown'


@pytest.mark.parametrize('importance', ['LOW', 'NORMAL', 'HIGH', 'CRITICAL'])
def test_configured_importance_is_bounded_and_explicit(importance, policy):
    config = ScoringConfig.model_validate({**policy.model_dump(), 'asset_importance': {'api.example.test': importance}})
    scored = score(result([finding()]), config)
    bd = scored['findings'][0]
    assert bd['asset_modifier'] == policy.importance[importance]
    asset = next(a for a in scored['assets'] if a['hostname'] == 'api.example.test')
    assert asset['importance'] == importance and asset['asset_id'] == bd['asset_id']
    assert scored['engine_version'] == config.engine_version
    if importance != 'NORMAL':
        assert config.engine_version != policy.engine_version


def test_single_critical_many_lows_and_footprint(policy):
    critical = finding('Critical', severity='critical')
    lows = [finding(str(i), severity='low') for i in range(100)]
    strongest = score(result([critical]), policy)
    low = score(result(lows), policy)
    mixed = score(result([critical, *lows]), policy)
    assert low['risk_score'] < strongest['risk_score'] <= mixed['risk_score'] < 100
    clean_growth = result([critical], assets=[Asset(hostname=f'h{i}.example.test') for i in range(200)])
    assert score(clean_growth, policy)['risk_score'] == strongest['risk_score']
    distributed = [finding(str(i), hostname=f'h{i}.example.test', severity='low') for i in range(100)]
    assert score(result(distributed), policy)['risk_score'] < strongest['risk_score']


def test_target_preserves_critical_asset_and_diminishing_count(policy):
    rows = [finding('A', severity='critical')]
    previous = 0
    increments = []
    for i in range(12):
        bd = score(result(rows), policy)
        assert bd['risk_score'] >= max(a['risk_score'] for a in bd['assets']) - .5
        increments.append(bd['weighted'] - previous)
        previous = bd['weighted']
        rows.append(finding(str(i), hostname=f'h{i}.example.test', severity='high'))
    assert increments[1:] == sorted(increments[1:], reverse=True)


@pytest.mark.parametrize('security,label', [(100, 'Excellent'), (90, 'Excellent'), (89, 'Good'), (80, 'Good'), (79, 'Moderate'), (70, 'Moderate'), (69, 'Elevated Risk'), (60, 'Elevated Risk'), (59, 'High Risk'), (0, 'High Risk')])
def test_rating_bands(security, label, policy):
    assert engine.rating_for(security, 'COMPLETE', policy) == label
    assert engine.rating_for(security, 'PARTIAL', policy).startswith('Unrated')


def test_security_inverse_and_complete_empty_posture(policy):
    bd = score(complete(result()), policy)
    assert bd['confidence']['state'] == 'COMPLETE'
    assert bd['risk_score'] == 0 and bd['security_score'] == 100 and bd['rating'] == 'Excellent'
    empty = score(ScanResult(domain='example.test'), policy)
    assert empty['risk_score'] == 0 and empty['rating'].startswith('Unrated')
    assert 'No asset coverage retained' in empty['confidence']['reasons']


def test_partial_does_not_manufacture_clean_rating_or_change_observed_risk(policy):
    r = complete(result([finding()]))
    good = score(r, policy)
    r.status = 'PARTIAL'
    r.completeness['hosts'] = {'slow.example.test': {'ports': 'FAILED'}}
    r.completeness['checks']['cve'] = 'UNKNOWN'
    r.email_security.dkim_state = 'DKIM_SELECTOR_REQUIRED'
    r.errors = ['NVD provider unavailable', '2 hosts timed out']
    partial = score(r, policy)
    assert partial['risk_score'] == good['risk_score']
    assert partial['confidence']['state'] == 'PARTIAL' and partial['rating'].startswith('Unrated')
    # DKIM without a known selector cannot apply from outside: a limitation, not a coverage gap.
    assert any('DKIM' in item for item in partial['confidence']['limitations'])
    assert not any('DKIM' in reason for reason in partial['confidence']['reasons'])
    assert '2 hosts timed out' in partial['confidence']['reasons']
    assert partial['security_score'] == 100 - partial['risk_score']


def test_partial_coverage_still_rated_when_core_checks_ran(policy):
    r = complete(result([finding()]))
    good = score(r, policy)
    r.completeness['hosts'] = {'slow.example.test': {'ports': 'DEGRADED'}}
    r.errors = ['2 ports timed out']
    partial = score(r, policy)
    assert partial['confidence']['state'] == 'PARTIAL' and partial['confidence']['core_complete']
    assert partial['rating'] == good['rating'] + ' (partial coverage)'
    assert partial['risk_score'] == good['risk_score']


def test_not_applicable_checks_are_limitations_not_gaps(policy):
    r = complete(result([finding()]))
    r.completeness['hosts'] = {'mail.example.test': {'tls': 'NOT_ASSESSED', 'ports': 'COMPLETED'}}
    r.email_security.dkim_state = 'DKIM_SELECTOR_REQUIRED'
    bd = score(r, policy)
    assert bd['confidence']['state'] == 'COMPLETE' and not bd['rating'].startswith('Unrated')
    assert 'mail.example.test / tls: not applicable' in bd['confidence']['limitations']


@pytest.mark.parametrize('core', ['ports', 'cve'])
def test_missing_core_check_stays_unrated(policy, core):
    r = complete(result([finding()]))
    r.completeness['checks'][core] = 'NOT_ASSESSED'
    assert score(r, policy)['rating'].startswith('Unrated')
    assert engine.rating_for(85, 'PARTIAL', policy, core_complete=True) == 'Good (partial coverage)'


def test_contributions_reconcile_asset_target_and_factors(policy):
    r = result([finding('A', severity='critical'), finding('B', category='tls'), finding('C', category='email', hostname='example.test')])
    bd = score(r, policy)
    assert math.fsum(f['contribution'] for f in bd['findings']) == pytest.approx(bd['weighted'])
    assert math.fsum(a['contribution'] for a in bd['assets']) == pytest.approx(bd['weighted'])
    assert math.fsum(f['contribution'] for f in bd['factors']) == pytest.approx(bd['weighted'])
    assert bd['weighted'] + bd['rounding_adjustment'] == bd['risk_score']
    assert [f['contribution'] for f in bd['top_contributors']] == sorted([f['contribution'] for f in bd['findings']], reverse=True)
    assert {f['name'] for f in bd['factors']} == set(policy.factors.values())
    assert sum(f['finding_count'] for f in bd['factors']) == 3
    for factor in bd['factors']:
        assert factor['risk_score'] + factor['security_score'] == 100


def test_monotonic_properties_ordering_and_bounds(policy):
    rng = random.Random(611)
    for iteration in range(20):
        rows = [finding(f'{iteration}-{i}', hostname=f'h{i % 5}.example.test', category=rng.choice(['cve', 'email', 'port', 'tls']),
                        severity=rng.choice(['critical', 'high', 'medium', 'low', 'info']), confidence=rng.randrange(101)) for i in range(20)]
        r = result(rows)
        original = score(r, policy)
        rng.shuffle(r.findings)
        rng.shuffle(r.assets)
        rng.shuffle(r.services)
        assert score(r, policy) == original
        for i in range(len(rows)):
            reduced = score(r.model_copy(update={'findings': rows[:i] + rows[i+1:]}), policy)
            assert reduced['weighted'] <= original['weighted'] + 1e-10
            assert reduced['risk_score'] <= original['risk_score']
            assert reduced['security_score'] >= original['security_score']
        for item in original['findings'] + original['assets'] + original['factors'] + [original]:
            assert math.isfinite(item['risk_score']) and 0 <= item['risk_score'] <= 100
        assert original['security_score'] == 100 - original['risk_score']


def test_repeated_identity_and_reserved_path_context(policy):
    f = finding()
    r = result([f])
    expected = score(r, policy)
    assert score(result([f, f]), policy) == expected
    assert engine.score_result(r, {f.finding_id: 100}, config=policy, path_context={'reserved': 100})[1] == expected
    assert engine.finding_risk(f, 900, 100, config=policy)[0] == engine.finding_risk(f, config=policy)[0]


@pytest.mark.parametrize('change', [{'asset_tail': float('nan')}, {'target_tail': float('inf')}, {'severity': {'critical': 900}},
                                    {'asset_importance': {'API.EXAMPLE.TEST': 'HIGH'}}, {'asset_importance': {'api.example.test': 'ULTRA'}},
                                    {'ratings': [(30, 'One'), (40, 'Two')]}, {'importance': {'NORMAL': -2}}, {'factors': {}}])
def test_invalid_config_rejected(change, policy):
    with pytest.raises(ValidationError):
        ScoringConfig.model_validate({**policy.model_dump(), **change})


def test_config_hash_independent_of_json_order(policy):
    data = policy.model_dump()
    reversed_keys = dict(reversed(list(data.items())))
    reversed_keys['severity'] = dict(reversed(list(data['severity'].items())))
    assert ScoringConfig.model_validate(reversed_keys).engine_version == policy.engine_version


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / 'phase6.sqlite3'
    conn = database.get_conn
    monkeypatch.setattr(database, 'get_conn', lambda _path=None: conn(path))
    database.init_db()
    return path


def test_snapshot_roundtrip_and_replay_ignore_later_config(db, monkeypatch, policy):
    configured = ScoringConfig.model_validate({**policy.model_dump(), 'asset_importance': {'api.example.test': 'HIGH'}})
    monkeypatch.setattr(engine, 'load_config', lambda: configured)
    r = result([vulnerability()])
    scan_id = database.save_scan(r)
    saved = database.get_scan(scan_id)
    provenance = saved['scoring_provenance']
    assert saved['risk_version'] == provenance['engine_version'] == provenance['breakdown']['engine_version']
    assert saved['security_score'] == 100 - saved['risk_score']
    assert provenance['calculated_at'] and provenance['input_context']['services'] and provenance['inputs']
    assert provenance['configuration']['asset_importance']['api.example.test'] == 'HIGH'
    loaded = database.dict_to_result(saved)
    monkeypatch.setattr(engine, 'load_config', lambda: (_ for _ in ()).throw(AssertionError('must use saved configuration')))
    assert score(loaded) == provenance['breakdown']
    simulated = counterfactual.simulate_removal(loaded, loaded.findings[0].finding_id)
    assert simulated['risk_after'] == 0 and simulated['risk_reduction'] >= 0
    assert simulated['security_after'] >= simulated['security_before']
    assert simulated['scoring_engine_version'] == provenance['engine_version']
    assert database.get_scan(scan_id)['scoring_provenance'] == provenance


def test_legacy_historical_api_explanation_not_recomputed(db, monkeypatch):
    scan_id = database.save_scan(result([finding()]))
    with database.get_conn() as conn:
        conn.execute("UPDATE scans SET risk_score=17,security_score=NULL,risk_version='v2-monotonic',scoring_provenance='{}' WHERE id=?", (scan_id,))
    web = importlib.import_module('web.app')
    client = web.app.test_client()
    summary = client.get(f'/api/scan/{scan_id}/summary').get_json()
    assert summary['risk_score'] == 17 and summary['security_score'] is None
    assert summary['risk_breakdown']['version'] == 'v2-monotonic'
    explained = client.get(f'/api/scan/{scan_id}/explain/{finding().finding_id}').get_json()
    assert explained['prioritization']['unavailable']
    loaded = database.load_result(scan_id)
    monkeypatch.setattr(database, 'compute_risk_score', lambda *_args: (_ for _ in ()).throw(AssertionError('historical AI must use saved score')))
    # Phase 9 does not invent a current rating for an absent Phase 6 snapshot.
    assert analysis.deterministic_analysis(loaded).overall_risk == 'UNAVAILABLE'
    assert loaded.stored_risk_score == 17
    assert database.get_scan(scan_id)['risk_version'] == 'v2-monotonic'


def test_phase5_upgrade_preserves_all_original_scores_and_is_idempotent(tmp_path):
    path = tmp_path / 'phase5.sqlite3'
    with sqlite3.connect(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:5])
        conn.execute("INSERT INTO scans(domain,started_at,risk_score,risk_version,scoring_provenance) VALUES ('example.test','2026-10-01',42,'v2-monotonic','{\"score\":42}')")
        conn.commit()
    database.init_db(path)
    database.init_db(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute('SELECT risk_score,risk_version,scoring_provenance,security_score FROM scans').fetchone() == (42, 'v2-monotonic', '{"score":42}', None)
        assert conn.execute('SELECT max(version) FROM schema_migrations').fetchone()[0] == len(migrations.MIGRATIONS)
        assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        assert not conn.execute('PRAGMA foreign_key_check').fetchall()

def test_exact_aggregation_formula(policy):
    rows = [{'key': 'a', 'risk_score': 80}, {'key': 'b', 'risk_score': 40}, {'key': 'c', 'risk_score': 20}]
    raw, points = engine._aggregate(rows, .35, policy)
    assert raw == pytest.approx(80 + 20 * .35 * (.5 * .4 + .25 * .2))
    assert math.fsum(points.values()) == pytest.approx(raw)
    assert points == pytest.approx({'a': 80, 'b': 1.4, 'c': .35})


def test_top_limit_and_other_points_reconcile(policy):
    bd = score(result([finding(str(i), severity='medium') for i in range(18)]), policy)
    assert len(bd['top_contributors']) == policy.top_limit
    assert math.fsum(row['contribution'] for row in bd['top_contributors']) + bd['other_contribution'] == pytest.approx(bd['weighted'])


@pytest.mark.parametrize('vector,expected', [('CVSS:4.0/AV:N/AC:L/PR:N/UI:P', .85),
                                             ('CVSS:3.1/AV:L/AC:H/PR:H/UI:R', .45*.8*.8*.85),
                                             ('invalid', .9)])
def test_exploitability_vector_families(vector, expected, policy):
    f = vulnerability()
    f.evidence['vector'] = vector
    assert engine.finding_risk(f, config=policy)[1]['exploitability'] == pytest.approx(expected)


def test_duplicate_save_keeps_authoritative_snapshot(db):
    r = result([finding()])
    first = database.save_scan(r)
    original = database.get_scan(first)['scoring_provenance']
    r.findings = []
    assert database.save_scan(r) == first
    assert r.scoring_provenance == original
    assert r.stored_risk_score == original['score']


def test_scoring_migration_failure_rolls_back_new_column(tmp_path):
    path = tmp_path / 'rollback.sqlite3'
    with sqlite3.connect(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:5])
        def failing(connection):
            migrations.scoring_contract(connection)
            raise RuntimeError('fixture rollback')
        with pytest.raises(RuntimeError, match='fixture rollback'):
            migrations.migrate(conn, migrations.MIGRATIONS[:5] + ((6, failing),))
        assert conn.execute('SELECT max(version) FROM schema_migrations').fetchone()[0] == 5
        assert 'security_score' not in {row[1] for row in conn.execute('PRAGMA table_info(scans)')}

@pytest.mark.parametrize('change', [
    {'severity': {'critical': 101, 'high': 60, 'medium': 35, 'low': 12, 'info': 0}},
    {'severity': {'critical': 85, 'high': 60, 'medium': 35, 'low': 12, 'info': 1}},
    {'severity': {'critical': 85, 'high': 10, 'medium': 35, 'low': 12, 'info': 0}},
    {'exploitability': {}},
    {'exploitability': {'AV': {'N': 3}, 'PR': {}, 'UI': {}, 'AC': {}}},
])
def test_policy_semantic_validation(change, policy):
    with pytest.raises(ValidationError):
        ScoringConfig.model_validate({**policy.model_dump(), **change})


def test_mutated_nested_policy_cannot_bypass_validation(policy):
    policy.severity['critical'] = float('inf')
    with pytest.raises(ValidationError):
        score(result([finding()]), policy)
    with pytest.raises(ValidationError):
        engine.finding_risk(finding(), config=policy)


def test_coverage_uses_nested_errors_and_uncertain_intelligence(policy):
    from reconai.core.models import CVEMatch, HTTPObservation, TLSFinding
    r = complete(result())
    r.services[0].http = HTTPObservation(hostname='api.example.test', port=443, scheme='https', check_state='ERROR', technology_check_state='ERROR')
    r.tls = [TLSFinding(hostname='api.example.test', check_state='UNKNOWN')]
    r.intelligence_queries = [{'provider': 'NVD', 'state': 'TIMEOUT'}]
    r.cves = [CVEMatch(cve_id='CVE-2025-1234', applicability='POTENTIALLY_APPLICABLE')]
    bd = score(r, policy)
    assert bd['confidence']['state'] == 'PARTIAL'
    for text in ('HTTP', 'TLS', 'technology', 'TIMEOUT', 'POTENTIALLY_APPLICABLE'):
        assert any(text in reason for reason in bd['confidence']['reasons'])


def test_legacy_ports_and_unknown_category(policy):
    from reconai.core.models import PortFinding
    f = finding(category='custom')
    r = result([f], services=[], ports=[PortFinding(host='api.example.test', port=443, state='open')])
    assert score(r, policy)['findings'][0]['exposure'] == 'open'
    assert score(r, policy)['findings'][0]['factor'] == 'Asset Hygiene'
    with pytest.raises(ValueError):
        engine.finding_risk(f, importance='AUTOMATIC', config=policy)

def test_provider_endpoint_order_does_not_change_scoring(policy):
    from reconai.core import analyzer
    from reconai.core.models import CVEMatch
    high = CVEMatch(cve_id='CVE-2025-1234', hostname='api.example.test', port=443, ip='8.8.8.8',
                    intelligence_version='v1', applicability='APPLICABLE', match_confidence='HIGH',
                    freshness='LIVE', cvss_score=7.5, cvss_vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N')
    medium = high.model_copy(update={'ip': '8.8.4.4', 'match_confidence': 'MEDIUM'})
    a = result()
    a.cves = [high, medium]
    a.services.append(ServiceObservation(hostname='api.example.test', ip='8.8.4.4', port=443, state='unknown'))
    a.findings = analyzer.analyse_cves(a.cves)
    b = a.model_copy(deep=True)
    b.cves.reverse()
    b.services.reverse()
    b.findings = analyzer.analyse_cves(b.cves)
    assert score(a, policy) == score(b, policy)
    assert a.findings[0].model_dump(exclude={'detected_at'}) == b.findings[0].model_dump(exclude={'detected_at'})
