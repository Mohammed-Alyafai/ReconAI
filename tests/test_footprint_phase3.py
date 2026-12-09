"""Phase 3 inventory regressions: local evidence only, no external scans."""

import asyncio
import importlib
import json

import dns.exception
import dns.asyncresolver
import dns.resolver
import pytest

from reconai.core import database, footprint, migrations, orchestrator
from reconai.core.models import Asset, ScanResult, TLSFinding
from reconai.core.policy import ScanPolicy
from reconai.scanners import subdomains


@pytest.fixture
def db(tmp_path):
    path = tmp_path / 'footprint.sqlite3'
    database.init_db(path)
    return path


def result(when='2026-10-10T12:00:00+00:00', **kwargs):
    return ScanResult(domain='example.test', started_at=when, finished_at=when,
        scan_policy=ScanPolicy.from_mode('host').snapshot(target='example.test'), **kwargs)


def host(**kwargs):
    return Asset(hostname='api.example.test', source='crtsh', discovery_evidence=[
        {'source': 'crtsh', 'certificate_id': '1'}, {'source': 'certspotter', 'certificate_id': '2'}], **kwargs)


def inventory(path, root='example.test'):
    with database.get_conn(path) as conn:
        return footprint.query(conn, footprint.identity('target', root))


def by_name(data, name='api.example.test'):
    return next(a for a in data['assets'] if a['value'] == name)


def test_persistent_identity_separate_observations_lifecycle_and_sources(db):
    first = database.save_scan(result(assets=[host()]), db_path=db)
    before = by_name(inventory(db))
    second = database.save_scan(result('2026-10-11T12:00:00+00:00', assets=[host()]), db_path=db)
    after = by_name(inventory(db))
    assert before['asset_id'] == after['asset_id']
    assert len(after['observations']) == 2
    assert len({o['observation_id'] for o in after['observations']}) == 2
    assert [o['scan_id'] for o in after['observations']] == [first, second]
    assert after['first_assessment'] == first and after['last_assessment'] == second
    assert after['first_seen'] < after['last_seen']
    assert {'crtsh', 'certspotter'} <= set(after['sources'])
    assert after['confidence'] == 'POSSIBLE'
    assert by_name(inventory(db), 'example.test')['confidence'] == 'CONFIRMED'
    assert database.get_scan(first, db)['assets'][0]['asset_uid'] != database.get_scan(second, db)['assets'][0]['asset_uid']


def test_dns_relationships_are_explicit_deduplicated_and_provenanced(db):
    asset = host(dns_records={'A': ['8.8.8.8', '8.8.8.8'], 'AAAA': ['2606:4700::1111'], 'CNAME': ['vendor.invalid.']},
                 dns_outcomes={'A': 'EXISTS', 'AAAA': 'EXISTS', 'CNAME': 'EXISTS'})
    first = database.save_scan(result(assets=[asset]), db_path=db)
    data = inventory(db)
    assert by_name(data)['confidence'] == 'LIKELY'
    assert by_name(data, 'vendor.invalid')['asset_type'] == 'DOMAIN'
    assert by_name(data, 'vendor.invalid')['confidence'] == 'POSSIBLE'
    assert by_name(data, '8.8.8.8')['asset_type'] == 'IP_ADDRESS'
    assert by_name(data, '8.8.8.8')['confidence'] == 'POSSIBLE'
    relationships = data['relationships']
    assert len([r for r in relationships if r['relationship_type'] == 'RESOLVES_TO']) == 2
    assert len([r for r in relationships if r['relationship_type'] == 'CNAME_TO']) == 1
    assert any(r['relationship_type'] == 'SUBDOMAIN_OF' for r in relationships)
    assert any(r['relationship_type'] == 'CERTIFICATE_ASSOCIATED_WITH' for r in relationships)
    assert all(r['supporting_observations'] for r in relationships)
    assert all(s['confidence'] == 'CONFIRMED' for r in relationships if r['relationship_type'] == 'RESOLVES_TO' for s in r['supporting_observations'])
    assert all(s['confidence'] == 'POSSIBLE' for r in relationships if r['relationship_type'] == 'CERTIFICATE_ASSOCIATED_WITH' for s in r['supporting_observations'])
    evidence = [e for a in data['assets'] for e in a['evidence']]
    assert all(e['scan_id'] == first and e['source'] and e['observed_at'] for e in evidence)
    assert {e['payload']['record_type'] for e in evidence if e['evidence_type'].startswith('DNS_')} == {'A', 'AAAA', 'CNAME'}
    database.save_scan(result('2026-10-12T12:00:00+00:00', assets=[asset]), db_path=db)
    assert {r['relationship_id'] for r in relationships} == {r['relationship_id'] for r in inventory(db)['relationships']}
    assert all(r['first_seen'] < r['last_seen'] for r in inventory(db)['relationships'])


@pytest.mark.parametrize('state', ['TIMEOUT', 'ERROR', 'UNKNOWN', 'ABSENT'])
def test_uncertain_dns_does_not_create_relationship_or_claim_ownership(db, state):
    database.save_scan(result(assets=[host(dns_records={'A': ['8.8.8.8'], 'CNAME': ['vendor.invalid']},
        dns_outcomes={'A': state, 'CNAME': state})]), db_path=db)
    data = inventory(db)
    assert not any(r['relationship_type'] in {'RESOLVES_TO', 'CNAME_TO'} for r in data['relationships'])
    assert by_name(data)['confidence'] == 'POSSIBLE'
    assert by_name(data)['observations'][0]['payload']['dns_outcomes']['A'] == state


@pytest.mark.parametrize('rtype,value', [('A', 'invalid'), ('AAAA', '8.8.8.8'), ('CNAME', '8.8.8.8')])
def test_invalid_dns_values_do_not_create_edges(db, rtype, value):
    database.save_scan(result(assets=[host(dns_records={rtype: [value]}, dns_outcomes={rtype: 'EXISTS'})]), db_path=db)
    assert not any(r['relationship_type'] in {'RESOLVES_TO', 'CNAME_TO'} for r in inventory(db)['relationships'])


def test_tls_san_association_is_conservative_and_does_not_scan_related_names(db):
    database.save_scan(result(tls=[TLSFinding(hostname='example.test', issuer='fixture', san=['related.invalid', '*.wild.invalid', 'related.invalid'])]), db_path=db)
    data = inventory(db)
    assert by_name(data, 'related.invalid')['confidence'] == 'POSSIBLE'
    assert not any(a['value'] == 'wild.invalid' for a in data['assets'])
    assert len([r for r in data['relationships'] if r['relationship_type'] == 'CERTIFICATE_ASSOCIATED_WITH']) == 1


def test_analyst_confirm_exclude_rediscover_restore_preserves_history(db):
    database.save_scan(result(assets=[host()]), db_path=db)
    data = inventory(db)
    aid, tid = by_name(data)['asset_id'], data['target']['target_id']
    for action, state in [('confirm', 'CONFIRMED'), ('exclude', 'EXCLUDED')]:
        with database.get_conn(db) as conn:
            assert footprint.review(conn, tid, aid, action, None, 'Analyst evidence reviewed')['review_state'] == state
    second = database.save_scan(result('2026-10-11T12:00:00+00:00', assets=[host()]), db_path=db)
    data = inventory(db)
    assert by_name(data)['review_state'] == 'EXCLUDED'
    assert by_name(data)['confidence'] == 'POSSIBLE'
    assert len(by_name(data)['observations']) == 2
    assert any(e['event_type'] == 'EXCLUDED_REDISCOVERED' and e['scan_id'] == second for e in data['events'])
    with database.get_conn(db) as conn:
        footprint.review(conn, tid, aid, 'restore', None, 'Confirmed related infrastructure')
    assert by_name(inventory(db))['review_state'] == 'UNREVIEWED'
    assert {'REVIEW_CONFIRM', 'REVIEW_EXCLUDE', 'REVIEW_RESTORE'} <= {e['event_type'] for e in inventory(db)['events']}


@pytest.mark.parametrize('action,reason', [('other', 'x'), ('confirm', ''), ('exclude', 'x' * 2001), ('restore', 'x'), ([], 'x'), ({}, 'x')])
def test_invalid_review_rejected_without_events(db, action, reason):
    database.save_scan(result(assets=[host()]), db_path=db)
    data = inventory(db)
    with pytest.raises(ValueError), database.get_conn(db) as conn:
        footprint.review(conn, data['target']['target_id'], by_name(data)['asset_id'], action, None, reason)
    assert inventory(db)['events'] == data['events']


def test_identity_normalization_and_target_specific_review(db):
    one = result(assets=[Asset(hostname='API.Example.Test.')])
    database.save_scan(one, db_path=db)
    aid = by_name(inventory(db))['asset_id']
    other = ScanResult(domain='api.example.test', assets=[Asset(hostname='api.example.test')])
    database.save_scan(other, db_path=db)
    data = inventory(db, 'api.example.test')
    assert by_name(data)['asset_id'] == aid
    assert by_name(data)['asset_type'] == 'ROOT_DOMAIN'
    with database.get_conn(db) as conn:
        footprint.review(conn, data['target']['target_id'], aid, 'exclude', None, 'Separate review')
    assert by_name(inventory(db))['review_state'] == 'UNREVIEWED'
    assert footprint.canonical('2001:0db8:0:0::1') == ('IP', '2001:db8::1')


def test_older_assessment_import_does_not_move_last_seen_backwards(db):
    newer = database.save_scan(result('2026-10-12T12:00:00+00:00', assets=[host()]), db_path=db)
    older = database.save_scan(result('2026-10-10T12:00:00+00:00', assets=[host()]), db_path=db)
    asset = by_name(inventory(db))
    assert asset['first_assessment'] == older and asset['last_assessment'] == newer


def test_assessment_inventory_commit_is_atomic(db, monkeypatch):
    def failure(*_):
        raise RuntimeError('inventory failure')
    monkeypatch.setattr(footprint, 'ingest', failure)
    with pytest.raises(RuntimeError):
        database.save_scan(result(assets=[host()]), db_path=db)
    with database.get_conn(db) as conn:
        assert conn.execute('SELECT count(*) FROM scans').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM footprint_assets').fetchone()[0] == 0


def test_repeat_save_is_idempotent_and_assessment_roundtrip_retains_evidence(db):
    scan = result(assets=[host(dns_records={'A': ['8.8.8.8']}, dns_outcomes={'A': 'EXISTS'})], footprint_candidates=[Asset(hostname='passive.example.test', source='certspotter')])
    first = database.save_scan(scan, db_path=db)
    before = inventory(db)
    assert database.save_scan(scan, db_path=db) == first
    assert inventory(db) == before
    loaded = database.load_result(first, db)
    assert loaded.assets[0].dns_records == scan.assets[0].dns_records
    assert loaded.assets[0].discovery_evidence == scan.assets[0].discovery_evidence
    assert loaded.footprint_candidates == scan.footprint_candidates


def test_phase2_upgrade_preserves_data_and_backfills_without_inventing_dns(tmp_path):
    path = tmp_path / 'phase2.sqlite3'
    with database.get_conn(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:2])
        conn.execute("INSERT INTO scans (domain,started_at,assessment_uid) VALUES ('example.test','2026-10-10','fixture')")
        conn.execute("INSERT INTO assets (scan_id,hostname,ip_addresses,source,is_live) VALUES (1,'api.example.test','[\"8.8.8.8\"]','crtsh',1)")
        original = tuple(conn.execute('SELECT * FROM assets').fetchone())
    database.init_db(path)
    database.init_db(path)
    with database.get_conn(path) as conn:
        assert tuple(conn.execute('SELECT * FROM assets').fetchone())[:-1] == original
        assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        assert not conn.execute('PRAGMA foreign_key_check').fetchall()
    assert by_name(inventory(path))['confidence'] == 'POSSIBLE'
    assert by_name(inventory(path), '8.8.8.8')['confidence'] == 'POSSIBLE'
    assert not any(r['relationship_type'] == 'RESOLVES_TO' for r in inventory(path)['relationships'])
    assert database.load_result(1, path).assets[0].hostname == 'api.example.test'


def test_migration_imports_known_phase2_dns_and_legacy_unknown_root(tmp_path):
    path = tmp_path / 'dnsphase2.sqlite3'
    with database.get_conn(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:2])
        conn.execute("INSERT INTO scans (domain,started_at,assessment_uid) VALUES ('example.test','2026-10-10','fixture')")
        conn.execute("INSERT INTO assets (scan_id,hostname,ip_addresses,source) VALUES (1,'api.example.test','[]','unknown')")
        conn.execute('INSERT INTO observations VALUES (?,?,?,?,?,?,?)', ('fixture', 1, 'dns', 'api.example.test', '2026-10-10', 'DEGRADED', json.dumps({'payload': {'ip_addresses': ['8.8.8.8'], 'query_outcomes': {'A': 'EXISTS', 'AAAA': 'TIMEOUT'}}})))
    database.init_db(path)
    data = inventory(path)
    assert by_name(data)['confidence'] == 'LIKELY'
    assert by_name(data, 'example.test')['confidence'] == 'UNKNOWN'
    assert len([r for r in data['relationships'] if r['relationship_type'] == 'RESOLVES_TO']) == 1


def test_phase3_backfill_failure_rolls_back_schema_and_old_data(tmp_path, monkeypatch):
    path = tmp_path / 'rollback.sqlite3'
    with database.get_conn(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:2])
        conn.execute("INSERT INTO scans (domain,started_at,assessment_uid) VALUES ('example.test','2026-10-10','fixture')")
    original = footprint.ingest
    def fail(*_):
        raise RuntimeError('backfill failure')
    monkeypatch.setattr(footprint, 'ingest', fail)
    with pytest.raises(RuntimeError, match='backfill failure'):
        database.init_db(path)
    with database.get_conn(path) as conn:
        assert conn.execute('SELECT max(version) FROM schema_migrations').fetchone()[0] == 2
        assert not conn.execute("SELECT name FROM sqlite_master WHERE name LIKE 'footprint_%'").fetchall()
        assert 'discovery_payload' not in {r[1] for r in conn.execute('PRAGMA table_info(assets)')}
        assert conn.execute('SELECT domain FROM scans').fetchone()[0] == 'example.test'
    monkeypatch.setattr(footprint, 'ingest', original)
    database.init_db(path)
    assert inventory(path)['target']['root'] == 'example.test'


def test_confidence_change_explained_and_outage_does_not_erase_retained_dns(db):
    database.save_scan(result(assets=[host()]), db_path=db)
    database.save_scan(result('2026-10-11T12:00:00+00:00', assets=[host(dns_records={'A': ['8.8.8.8']}, dns_outcomes={'A': 'EXISTS'})]), db_path=db)
    database.save_scan(result('2026-10-12T12:00:00+00:00', assets=[host(dns_outcomes={'A': 'TIMEOUT'})]), db_path=db)
    data = inventory(db)
    asset = by_name(data)
    assert asset['confidence'] == 'LIKELY'
    assert len(asset['observations']) == 3
    events = [e for e in data['events'] if e['asset_id'] == asset['asset_id'] and e['event_type'] == 'CONFIDENCE_CHANGED']
    assert [(e['payload']['before'], e['payload']['after']) for e in events] == [('UNKNOWN', 'POSSIBLE'), ('POSSIBLE', 'LIKELY')]
    assert any(e['evidence_type'] == 'DNS_A' for e in asset['evidence'])


def test_sources_survive_richer_asset_merge_and_ct_certificate_ids():
    a = subdomains.parse_crtsh([{'id': 12, 'name_value': 'api.example.test'}], 'example.test')
    b = subdomains.parse_certspotter([{'id': 'abc', 'dns_names': ['api.example.test']}], 'example.test')
    merged = subdomains.merge_assets(a, b, [Asset(hostname='api.example.test', source='bruteforce', is_live=True)])
    assert {e['source'] for e in merged[0].discovery_evidence} == {'crtsh', 'certspotter', 'bruteforce'}
    assert {e['certificate_id'] for e in merged[0].discovery_evidence if 'certificate_id' in e} == {'12', 'abc'}


@pytest.mark.parametrize('behavior,expected', [('wildcard', ['real.example.test']), ('none', ['fake.example.test', 'real.example.test']), ('variable', []), ('timeout', [])])
def test_bounded_wildcard_controls_filter_false_hosts(monkeypatch, behavior, expected):
    calls = []
    class Resolver:
        async def resolve(self, name, kind):
            calls.append((name, kind))
            if name.startswith('reconai-'):
                if behavior == 'none':
                    raise dns.resolver.NXDOMAIN()
                if behavior == 'timeout':
                    raise dns.exception.Timeout()
                return ['8.8.8.8' if behavior == 'wildcard' or len(calls) % 2 else '1.1.1.1']
            return ['1.1.1.1' if name.startswith('real.') else '8.8.8.8']
    monkeypatch.setattr(dns.asyncresolver, 'Resolver', Resolver)
    assets = asyncio.run(subdomains.bruteforce_subdomains('example.test', words=['fake', 'real']))
    assert sorted(a.hostname for a in assets) == expected
    assert len(calls) <= 5
    assert all(kind == 'A' for _, kind in calls)


def test_dns_collector_keeps_cname_aaaa_and_uncertainty(monkeypatch):
    async def resolve(name, kind):
        if kind == 'A':
            raise dns.exception.Timeout()
        return ['vendor.invalid.'] if kind == 'CNAME' else ['2606:4700::1111']
    monkeypatch.setattr(orchestrator.RESOLVER, 'resolve', resolve)
    resolved = asyncio.run(orchestrator._resolve_hosts(['api.example.test']))
    assert resolved.records['api.example.test'] == {'AAAA': ['2606:4700::1111'], 'CNAME': ['vendor.invalid']}
    assert resolved.outcomes['api.example.test']['A'] == 'TIMEOUT'
    assert resolved['api.example.test'] == ['2606:4700::1111']


def test_discovery_does_not_expand_active_scan_scope(monkeypatch):
    resolved_hosts, probed_hosts = [], []
    async def discover(_):
        return [host(), Asset(hostname='notapproved.example.test', source='crtsh')], []
    async def resolve(names):
        resolved_hosts.extend(names)
        return orchestrator.ResolutionResults({name: ['8.8.8.8'] for name in names})
    async def pipeline(name, *args, **kwargs):
        probed_hosts.append(name)
        return orchestrator.HostScanResult(hostname=name)
    monkeypatch.setattr(subdomains, 'enumerate_subdomains', discover)
    monkeypatch.setattr(orchestrator, '_resolve_hosts', resolve)
    monkeypatch.setattr(orchestrator, '_run_host_pipeline', pipeline)
    async def email(domain):
        return None
    monkeypatch.setattr(orchestrator.email_security, 'analyse_email_security', email)
    scan = asyncio.run(orchestrator.run_scan('example.test', enrich_cves=False,
        target_guard=lambda name: name == 'example.test', use_bruteforce=False,
        authorization_ref='test-lab permission: example.test'))
    assert resolved_hosts == ['example.test']
    assert probed_hosts == ['example.test']
    assert 'notapproved.example.test' in {a.hostname for a in scan.footprint_candidates}


def test_inventory_api_missing_targets_and_review_validation(db, monkeypatch):
    web = importlib.import_module('web.app')
    original = database.get_conn
    monkeypatch.setattr(database, 'get_conn', lambda *_: original(db))
    database.save_scan(result(assets=[host()]))
    client = web.app.test_client()
    targets = client.get('/api/footprint/targets').get_json()
    tid = targets[0]['target_id']
    data = client.get('/api/footprint/' + tid).get_json()
    aid = by_name(data)['asset_id']
    assert client.get('/api/footprint/missing').status_code == 404
    assert client.post(f'/api/footprint/{tid}/assets/{aid}/review', json={'action': 'exclude', 'reason': 'test'}).status_code == 200
    assert client.post(f'/api/footprint/{tid}/assets/{aid}/review', json=[]).status_code == 400
    assert client.post(f'/api/footprint/{tid}/assets/missing/review', json={'action': 'exclude', 'reason': 'test'}).status_code == 404
    assert client.get('/footprint').status_code == 200

def test_ct_wildcard_patterns_and_independent_dns_survive_storage(db):
    first = subdomains.parse_crtsh([{"id": 14, "name_value": "*.dept.example.test\napi.example.test"}], "example.test")
    second = subdomains.parse_certspotter([{"id": "locally-assigned", "dns_names":
        ["*.dept.example.test", "api.example.test", "*.other.invalid"]}], "example.test")
    merged = subdomains.merge_assets(first, second)
    assert {a.hostname for a in merged} == {"example.test", "api.example.test"}
    observed = next(a for a in merged if a.hostname == "api.example.test")
    observed.dns_outcomes = {"A": "TIMEOUT"}
    scan_id = database.save_scan(result(assets=merged), db_path=db)
    loaded = database.dict_to_result(database.get_scan(scan_id, db))
    assert next(a for a in loaded.assets if a.hostname == observed.hostname).dns_outcomes == {"A": "TIMEOUT"}
    data = inventory(db)
    root = by_name(data, "example.test")
    patterns = [e for e in root["evidence"] if e["evidence_type"] == "CT_WILDCARD_PATTERN"]
    assert {(e["source"], e["payload"]["certificate_id"]) for e in patterns} == {
        ("crtsh", "14"), ("certspotter", "locally-assigned")}
    assert all(e["payload"]["name"] == "*.dept.example.test" for e in patterns)
    assert by_name(data)["confidence"] == "POSSIBLE"
    assert not any(r["relationship_type"] == "RESOLVES_TO" for r in data["relationships"])
    observed.dns_records = {"A": ["192.0.2.10"]}
    observed.dns_outcomes = {"A": "EXISTS"}
    database.save_scan(result("2026-10-12T12:00:00+00:00", assets=merged), db_path=db)
    assert by_name(inventory(db))["confidence"] == "LIKELY"
