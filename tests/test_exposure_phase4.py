"""Phase 4 endpoint evidence regressions; no public network scans."""

import asyncio
import datetime as dt
import importlib
import json
import ssl

import dns.exception
import dns.resolver
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from reconai.core import database, exposure, footprint, migrations, provenance
from reconai.core.config import execution_settings
from reconai.core.models import Asset, PortFinding, ScanResult, ServiceObservation, HTTPObservation, TLSFinding, Technology
from reconai.core.policy import ScanPolicy
from reconai.scanners import ports, tls, tech, email_security


class Writer:
    def __init__(self, certificate=None):
        self.certificate = certificate
    def close(self):
        pass
    async def wait_closed(self):
        pass
    def get_extra_info(self, name):
        return self if name == 'ssl_object' and self.certificate else None
    def getpeercert(self, binary_form=False):
        return self.certificate
    def version(self):
        return 'TLSv1.3'
    def cipher(self):
        return ('TLS_AES_128_GCM_SHA256', 'TLSv1.3', 128)


@pytest.fixture
def db(tmp_path):
    path = tmp_path / 'exposure.sqlite3'
    database.init_db(path)
    return path


def scan(**kwargs):
    return ScanResult(domain='example.test', assets=[Asset(hostname='api.example.test', source='crtsh')], **kwargs)


def test_tcp_retains_open_closed_unknown_error_and_multiple_ips(monkeypatch):
    async def connect(ip, port):
        if port == 80:
            raise ConnectionRefusedError()
        if port == 443:
            raise TimeoutError()
        if port == 22:
            raise OSError('route unavailable')
        if port == 25:
            raise RuntimeError('adapter failure')
        return object(), Writer()
    monkeypatch.setattr(ports.asyncio, 'open_connection', connect)
    observations, errors = [], []
    opened = asyncio.run(ports.scan_host('api.example.test', ports=[80, 443, 22, 25, 8080],
        addresses=['8.8.8.8', '1.1.1.1'], grab=False, observations=observations, errors=errors))
    assert len(observations) == 10
    assert {(p.ip, p.port) for p in opened} == {('8.8.8.8', 8080), ('1.1.1.1', 8080)}
    assert {p.port: p.state for p in observations} == {80: 'closed', 443: 'unknown', 22: 'error', 25: 'error', 8080: 'open'}
    assert all(p.source == 'tcp-connect' and p.observed_at for p in observations)
    assert all(p.confidence == 0 for p in observations if p.state in {'unknown', 'error'})


def test_multi_service_technology_and_tls_keep_endpoint_identity(monkeypatch):
    calls = []
    async def http(hostname, selected, addresses, observations):
        port, ip = selected[0], addresses[0]
        calls.append(('http', ip, port))
        observations.append(HTTPObservation(hostname=hostname, ip=ip, port=port, scheme='https' if port != 80 else 'http', status=401, check_state='PASS'))
        return [Technology(hostname=hostname, ip=ip, port=port, name='nginx', version='1.2', confidence=90)], 401, None, 'nginx'
    async def certificate(hostname, port, address, detailed):
        calls.append(('tls', address, port))
        return TLSFinding(hostname=hostname, ip=address, port=port, certificate_state='EXPIRED', check_state='FAIL')
    monkeypatch.setattr(tech, 'fingerprint_host', http)
    monkeypatch.setattr(tls, 'analyse_tls', certificate)
    endpoints = [PortFinding(host='api.example.test', ip=ip, port=port) for ip in ['8.8.8.8', '1.1.1.1'] for port in [80, 443, 8443, 22]]
    services = asyncio.run(exposure.inspect_services('api.example.test', endpoints, probe_http=True))
    assert len(services) == 8
    assert len([s for s in services if s.http]) == 6
    assert len([s for s in services if s.tls]) == 4
    assert all(t.ip == s.ip and t.port == s.port for s in services for t in s.technologies)
    assert all(s.confidence == 30 for s in services)
    assert len(calls) == 10


def test_service_failure_does_not_discard_other_service_evidence(monkeypatch):
    async def fail(*args, **kwargs):
        raise OSError('test failure')
    monkeypatch.setattr(tech, 'fingerprint_host', fail)
    monkeypatch.setattr(tls, 'analyse_tls', fail)
    services = asyncio.run(exposure.inspect_services('api.example.test', [PortFinding(ip='8.8.8.8', port=p) for p in [22, 443, 8443]], probe_http=True))
    assert len(services) == 3
    assert all(s.http.check_state == 'ERROR' and s.tls.check_state == 'ERROR' for s in services[1:])


@pytest.mark.parametrize('port,expected', [(22, 'OBSERVED_OPEN'), (3389, 'REVIEW_REQUIRED'), (23, 'REVIEW_REQUIRED'), (6379, 'REVIEW_REQUIRED'), (80, 'OBSERVED_OPEN')])
def test_risky_service_config_classification(port, expected):
    assert exposure.service_from_port(PortFinding(port=port), 'example.test').exposure_class == expected
    assert exposure.service_from_port(PortFinding(port=port, state='unknown'), 'example.test').exposure_class == 'UNKNOWN'


def test_banner_version_requires_compatible_product_and_confidence_is_honest():
    assert ports.guess_service(22, 'SSH-2.0-OpenSSH_9.6p1') == ('ssh', '9.6p1')
    assert ports.guess_service(22, 'Apache/2.4.0')[1] is None
    assert PortFinding(port=22, service='ssh').confidence == 30
    assert ports.guess_service(0, '10.11.1-MariaDB') == ('mariadb', '10.11.1')


def test_banner_technology_retains_product_and_endpoint():
    service = asyncio.run(exposure.inspect_services('api.example.test', [PortFinding(
        port=22, ip='8.8.8.8', service='ssh', banner='SSH-2.0-OpenSSH_9.6p1', version='9.6p1',
        confidence=85, source='service-banner')], probe_http=False))[0]
    technology = service.technologies[0]
    assert technology.name == 'openssh' and technology.version == '9.6p1'
    assert technology.port == 22 and technology.ip == '8.8.8.8'


@pytest.fixture(scope='module')
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def certificate(key, mode='valid'):
    now = dt.datetime.now(dt.timezone.utc)
    before = now - dt.timedelta(days=10)
    after = now + dt.timedelta(days=90)
    if mode == 'expired':
        after = now - dt.timedelta(days=1)
    if mode == 'future':
        before, after = now + dt.timedelta(days=1), now + dt.timedelta(days=90)
    name = 'other.invalid' if mode == 'mismatch' else 'api.example.test'
    return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Fixture CA')])).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(before).not_valid_after(after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False).sign(key, hashes.SHA256()))


@pytest.mark.parametrize('mode,state', [('valid', 'VALID'), ('expired', 'EXPIRED'), ('future', 'NOT_YET_VALID'), ('mismatch', 'HOSTNAME_MISMATCH')])
def test_tls_certificate_states_are_explicit_and_unverified_is_not_secure(key, mode, state):
    finding = tls.analyse_certificate('api.example.test', certificate(key, mode), 'TLSv1.3', 'TLS_AES_128_GCM_SHA256')
    assert finding.certificate_state == state
    assert finding.check_state == ('UNKNOWN' if mode == 'valid' else 'FAIL')
    assert finding.chain_valid is None
    assert finding.hostname_valid is (mode != 'mismatch')


@pytest.mark.parametrize('failure,state', [(TimeoutError(), 'UNKNOWN'), (OSError(), 'ERROR'), (ssl.SSLError(), 'ERROR')])
def test_tls_failure_is_not_clean(monkeypatch, failure, state):
    async def fail(*args, **kwargs):
        raise failure
    monkeypatch.setattr(tls.asyncio, 'open_connection', fail)
    observed = asyncio.run(tls.analyse_tls('api.example.test', 8443, address='8.8.8.8', detailed=True))
    assert observed.check_state == state and observed.certificate_state == state
    assert observed.ip == '8.8.8.8' and observed.port == 8443
    assert observed.error


@pytest.mark.parametrize('verification,expected', [('pass', 'PASS'), ('untrusted', 'FAIL'), ('timeout', 'UNKNOWN'), ('changed', 'UNKNOWN')])
def test_tls_verified_handshake_pins_same_endpoint_and_certificate(key, monkeypatch, verification, expected):
    der = certificate(key).public_bytes(serialization.Encoding.DER)
    calls = []
    async def connect(ip, port, ssl, server_hostname):
        calls.append((ip, port, server_hostname))
        if len(calls) == 2:
            if verification == 'untrusted':
                raise __import__('ssl').SSLCertVerificationError('untrusted')
            if verification == 'timeout':
                raise TimeoutError()
        return object(), Writer(b'changed' if verification == 'changed' and len(calls) == 2 else der)
    monkeypatch.setattr(tls.asyncio, 'open_connection', connect)
    observed = asyncio.run(tls.analyse_tls('api.example.test', 8443, address='8.8.8.8', detailed=True))
    assert observed.check_state == expected
    assert calls == [('8.8.8.8', 8443, 'api.example.test')] * 2
    assert observed.certificate_state == 'VALID'


@pytest.mark.parametrize('outcome', ['EXISTS', 'ABSENT', 'TIMEOUT', 'ERROR', 'UNKNOWN'])
def test_spf_dmarc_mx_states_and_uncertainty(monkeypatch, outcome):
    async def query(resolver, name, kind):
        records = ['mail.example.test'] if kind == 'MX' else ['v=DMARC1; p=reject; rua=mailto:reports@example.test'] if name.startswith('_dmarc') else ['v=spf1 -all']
        return email_security.DNSQueryResult(email_security.DNSQueryOutcome(outcome), records if outcome == 'EXISTS' else [], 'fixture' if outcome in {'ERROR', 'UNKNOWN', 'TIMEOUT'} else None)
    monkeypatch.setattr(email_security, '_query', query)
    observed = asyncio.run(email_security.analyse_email_security('example.test'))
    assert set(observed.query_outcomes.values()) == {outcome}
    if outcome in {'ERROR', 'UNKNOWN', 'TIMEOUT'}:
        assert not observed.problems
        assert not any(s in {'PASS', 'FAIL'} for k, s in observed.check_states.items() if k != 'dkim')
    assert observed.dkim_state == 'DKIM_SELECTOR_REQUIRED'
    assert observed.check_states['dkim'] == 'NOT_ASSESSED'


@pytest.mark.parametrize('record,state', [('v=DKIM1; k=rsa; p=YWJjZA==', 'DKIM_INVALID'), ('v=DKIM1; p=', 'DKIM_REVOKED'), ('v=WRONG; p=YWJj', 'DKIM_INVALID')])
def test_dkim_only_checks_configured_selectors_and_no_missing_claim(monkeypatch, record, state):
    names = []
    async def query(resolver, name, kind):
        names.append(name)
        return email_security.DNSQueryResult(email_security.DNSQueryOutcome.EXISTS, [record] if '._domainkey.' in name else [])
    monkeypatch.setattr(email_security, '_query', query)
    policy = ScanPolicy().snapshot(target='example.test')
    policy['scanner_options']['dkim_selectors'] = ['selector1']
    with execution_settings(policy):
        observed = asyncio.run(email_security.analyse_email_security('example.test'))
    assert observed.dkim_state == state
    assert names.count('selector1._domainkey.example.test') == 1
    assert len(names) == 5
    assert names.count('_dmarc.test') == 1
    assert [n for n in names if '._domainkey.' in n] == ['selector1._domainkey.example.test']
    assert not any('dkim' in p.lower() for p in observed.problems)
    assert observed.dkim_selectors['selector1']['records'] == [record]


def test_dkim_selector_bounds_fail_before_selector_queries(monkeypatch):
    async def query(*args):
        return email_security.DNSQueryResult(email_security.DNSQueryOutcome.ABSENT, [])
    monkeypatch.setattr(email_security, '_query', query)
    policy = ScanPolicy().snapshot(target='example.test')
    policy['scanner_options']['dkim_selectors'] = [str(i) for i in range(11)]
    with execution_settings(policy), pytest.raises(ValueError, match='at most 10'):
        asyncio.run(email_security.analyse_email_security('example.test'))


def test_service_persistence_links_inventory_and_preserves_attribution(db):
    original = scan()
    database.save_scan(original, db_path=db)
    aid = footprint.identity('NAME', 'api.example.test')
    tid = footprint.identity('target', 'example.test')
    with database.get_conn(db) as conn:
        before = next(a for a in footprint.query(conn, tid)['assets'] if a['asset_id'] == aid)['confidence']
    assessment = scan(technologies=[Technology(hostname='api.example.test', ip='8.8.8.8', port=8443, name='nginx', version='1.2')], services=[ServiceObservation(hostname='api.example.test', ip=ip, port=port, state='open')
        for ip in ['8.8.8.8', '1.1.1.1'] for port in [80, 443]])
    scan_id = database.save_scan(assessment, db_path=db)
    saved = database.get_scan(scan_id, db)
    assert len(saved['services']) == 4
    assert all(s['asset_id'] == aid and s['footprint_observation_id'] and s['assessment_asset_uid'] for s in saved['services'])
    assert database.load_result(scan_id, db).services == sorted(assessment.services, key=lambda s: (s.hostname, s.ip, s.port))
    assert database.load_result(scan_id, db).technologies[0].port == 8443
    assert saved['technologies'][0]['ip'] == '8.8.8.8'
    with database.get_conn(db) as conn:
        assert next(a for a in footprint.query(conn, tid)['assets'] if a['asset_id'] == aid)['confidence'] == before
        assert not conn.execute('PRAGMA foreign_key_check').fetchall()


def test_partial_scan_completeness_and_service_provenance():
    assessment = scan(services=[ServiceObservation(hostname='api.example.test', ip='8.8.8.8', port=443, state='unknown')],
        completeness={'api.example.test': {'ports': 'DEGRADED', 'http': 'UNKNOWN', 'tls': 'UNKNOWN', 'technology': 'UNKNOWN'}})
    finalized = provenance.finalize(assessment, ScanPolicy().snapshot(target='example.test'))
    assert finalized.status == 'PARTIAL'
    assert finalized.completeness['checks']['ports'] == 'DEGRADED'
    assert finalized.completeness['checks']['technology'] == 'UNKNOWN'
    service = next(o for o in finalized.observations if o['source'] == 'service')
    assert service['status'] == 'UNKNOWN' and service['payload']['ip'] == '8.8.8.8'


def test_revoked_or_nonpublic_endpoints_are_not_inspected(monkeypatch):
    async def forbidden(*args, **kwargs):
        pytest.fail('No inspection is allowed')
    monkeypatch.setattr(tech, 'fingerprint_host', forbidden)
    monkeypatch.setattr(tls, 'analyse_tls', forbidden)
    for guard, ip in [(lambda _: False, '8.8.8.8'), (lambda _: True, '127.0.0.1')]:
        services = asyncio.run(exposure.inspect_services('api.example.test', [PortFinding(ip=ip, port=443)], probe_http=True, target_guard=guard))
        assert services[0].http is None and services[0].tls is None


def test_phase3_upgrade_preserves_legacy_ports_without_inventing_ip(tmp_path):
    path = tmp_path / 'phase3.sqlite3'
    with database.get_conn(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:3])
        conn.execute("INSERT INTO scans (domain,started_at,assessment_uid) VALUES ('example.test','2026-10-10','legacy')")
        conn.execute('INSERT INTO scan_observations VALUES (?,?)', (1, json.dumps({'ports': [{'port': 443, 'host': 'example.test', 'state': 'open'}]})))
    database.init_db(path)
    database.init_db(path)
    observed = database.get_scan(1, path)['services'][0]
    assert observed['port'] == 443 and observed['ip'] is None
    assert observed['observed_at'] == '2026-10-10' and observed['source'] == 'legacy-port-snapshot'
    assert observed['http'] is None and observed['tls'] is None


def test_exposure_api_roundtrip(db, monkeypatch):
    web = importlib.import_module('web.app')
    original = database.get_conn
    monkeypatch.setattr(database, 'get_conn', lambda *_: original(db))
    scan_id = database.save_scan(scan(services=[ServiceObservation(hostname='api.example.test', ip='8.8.8.8', port=22, state='open')]))
    response = web.app.test_client().get(f'/api/scan/{scan_id}/exposure')
    assert response.status_code == 200
    assert response.get_json()['services'][0]['asset_id']
    assert web.app.test_client().get('/api/scan/999/exposure').status_code == 404


def test_http_all_candidates_status_headers_cookies_and_technology_provenance(monkeypatch):
    from urllib.parse import urlsplit
    class Body:
        async def read(self, limit):
            return b'<html><title>Service title</title></html>'
    class Response:
        charset = 'utf-8'
        content = Body()
        cookies = {'PHPSESSID': 'secret-not-retained'}
        headers = {'Server': 'nginx/1.22.1', 'X-Frame-Options': 'DENY', 'Set-Cookie': 'secret-not-retained'}
        def __init__(self, status):
            self.status = status
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass
    calls = []
    class Session:
        def __init__(self, **kwargs):
            self.connector = kwargs.get('connector')
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            if self.connector:
                await self.connector.close()
        def get(self, url, **kwargs):
            calls.append((url, kwargs))
            parsed = urlsplit(url)
            return Response(404 if parsed.path else 401 if parsed.scheme == 'http' else 200)
    monkeypatch.setattr(tech.aiohttp, 'ClientSession', Session)
    observed = []
    async def run():
        return await tech.fingerprint_host('api.example.test', [80, 8443], addresses=['8.8.8.8'], observations=observed)
    technologies, *_ = asyncio.run(run())
    assert {r.port: r.status for r in observed} == {80: 401, 8443: 200}
    assert all(r.ip == '8.8.8.8' and r.source == 'http-fingerprint' and r.observed_at for r in observed)
    assert all(r.cookie_names == ['PHPSESSID'] and r.headers['x-frame-options'] == 'DENY' for r in observed)
    assert 'secret-not-retained' not in json.dumps([r.model_dump() for r in observed])
    assert {(t.port, t.name) for t in technologies} >= {(80, 'nginx'), (8443, 'nginx')}
    assert all(kwargs['allow_redirects'] is False for _, kwargs in calls)


@pytest.mark.parametrize('failure,state', [(dns.exception.Timeout(), 'UNKNOWN'), (dns.resolver.NoNameservers(), 'ERROR'), (dns.resolver.NXDOMAIN(), 'DKIM_NOT_OBSERVED')])
def test_dkim_failed_or_absent_selector_never_asserts_global_missing(monkeypatch, failure, state):
    class Resolver:
        async def resolve(self, name, *args, **kwargs):
            raise failure
    monkeypatch.setattr(email_security.dns.asyncresolver, 'Resolver', Resolver)
    policy = ScanPolicy().snapshot(target='example.test')
    policy['scanner_options']['dkim_selectors'] = ['selector1']
    with execution_settings(policy):
        observed = asyncio.run(email_security.analyse_email_security('example.test'))
    assert observed.dkim_state == state
    assert not any('dkim' in p.lower() for p in observed.problems)


def test_phase4_migration_failure_rolls_back_tables_and_technology_columns(tmp_path, monkeypatch):
    path = tmp_path / 'rollback.sqlite3'
    with database.get_conn(path) as conn:
        migrations.migrate(conn, migrations.MIGRATIONS[:3])
        conn.execute("INSERT INTO scans (domain,started_at,assessment_uid) VALUES ('example.test','2026-10-10','legacy')")
        conn.execute('INSERT INTO scan_observations VALUES (?,?)', (1, json.dumps({'ports': [{'port': 80}]})))
    def failure(*args):
        raise RuntimeError('exposure backfill')
    monkeypatch.setattr(exposure, 'persist', failure)
    with pytest.raises(RuntimeError, match='exposure backfill'):
        database.init_db(path)
    with database.get_conn(path) as conn:
        assert conn.execute('SELECT max(version) FROM schema_migrations').fetchone()[0] == 3
        assert 'port' not in {r[1] for r in conn.execute('PRAGMA table_info(technologies)')}
        assert not conn.execute("SELECT name FROM sqlite_master WHERE name='exposure_services'").fetchall()


def test_tls_unknown_provenance_does_not_become_completed():
    result = scan()
    result.tls = [TLSFinding(hostname='api.example.test', ip='8.8.8.8', port=443,
                            check_state='UNKNOWN', error='TimeoutError')]
    provenance.finalize(result, ScanPolicy().snapshot(target='example.test'))
    record = next(o for o in result.observations if o['source'] == 'tls' and 'certificate_state' in o['payload'])
    assert record['status'] == 'UNKNOWN'
    assert record['observed_at'] == result.tls[0].observed_at


def test_technology_path_failure_is_retained_as_unknown(monkeypatch):
    async def failed_path(session, base, spec):
        path, name, confidence, marker = spec
        return path, name, confidence, marker, None, ''
    monkeypatch.setattr(tech, '_probe_path', failed_path)
    errors = []
    assert asyncio.run(tech.fingerprint_paths(None, 'https://api.example.test', errors)) == []
    assert len(errors) == len(tech._PATH_SIGNATURES)


def test_technology_failure_keeps_http_success_and_marks_host_degraded(monkeypatch):
    from reconai.core import orchestrator
    async def port_scan(hostname, **kwargs):
        port = PortFinding(host=hostname, ip='8.8.8.8', port=80)
        kwargs['observations'].append(port)
        return [port]
    async def http_scan(hostname, selected_ports, **kwargs):
        kwargs['observations'].append(HTTPObservation(hostname=hostname, ip='8.8.8.8', port=80,
            scheme='http', status=200, check_state='PASS', technology_check_state='UNKNOWN',
            technology_errors=['/login: HTTP response unavailable']))
        return [], 200, None, None
    monkeypatch.setattr(ports, 'scan_host', port_scan)
    monkeypatch.setattr(tech, 'fingerprint_host', http_scan)
    async def run():
        return await orchestrator._run_host_pipeline('api.example.test', asyncio.Semaphore(1), addresses=['8.8.8.8'])
    result = asyncio.run(run())
    assert result.checks['http'] == 'COMPLETED'
    assert result.checks['technology'] == 'DEGRADED'
    assert result.services[0].http.technology_errors
