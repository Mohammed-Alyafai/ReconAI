"""Finite Phase 16 conformance evaluation. Run: python -m lab.evaluate_phase16 --output PATH.

Loopback collectors are invoked directly with owned endpoints; production scope
admission is neither changed nor exercised. Adapter injection is labeled separately.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import platform
import socket
from types import SimpleNamespace
from unittest.mock import patch

import aiohttp
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import dns.exception
import dns.resolver

from reconai.core import analyzer, vulnerability
from reconai.core.models import EmailSecurity, PortFinding, Technology
from reconai.scanners import email_security, ports, tech, tls

ROOT = Path(__file__).resolve().parents[1]
CORPUS = Path(__file__).with_name('phase16_ground_truth.json')


async def tcp(case):
    state = case['input']['state']
    observations, errors = [], []
    async def invoke(port, host='127.0.0.1', addresses=None):
        await ports.scan_host(host, ports=[port], timeout=3, grab=False,
                              addresses=addresses, observations=observations, errors=errors)
    if case['mode'] == 'loopback':
        if state == 'open':
            async def accept(reader, writer):
                writer.close()
                await writer.wait_closed()
            server = await asyncio.start_server(accept, '127.0.0.1', 0)
            async with server:
                await invoke(server.sockets[0].getsockname()[1])
        else:
            # Keep the port reserved, but deliberately do not listen.
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                await invoke(sock.getsockname()[1])
    else:
        async def failure(*args, **kwargs):
            raise {'closed': ConnectionRefusedError, 'unknown': TimeoutError, 'error': OSError}[state]('synthetic adapter outcome')
        with patch.object(ports.asyncio, 'open_connection', failure):
            await invoke(6379, 'fixture.example.test', ['8.8.8.8'])
    if len(observations) != 1:
        raise AssertionError('Expected exactly one retained TCP observation')
    row = observations[0]
    return row.state, {'state': row.state, 'confidence': row.confidence, 'source': row.source,
                       'diagnostics': errors, 'error': row.error,
                       'observed_at_present': bool(row.observed_at)}


async def http(case):
    fixture = case['input']
    requested = []
    async def handler(request):
        requested.append(request.path)
        if request.path == '/.env':
            return web.Response(status=fixture['status'], text=fixture['body'],
                                headers={'Location': '/must-not-follow'} if fixture['status'] == 302 else {})
        return web.Response(status=404, text='No fixture here')
    app = web.Application()
    app.router.add_route('*', '/{tail:.*}', handler)
    runner = web.AppRunner(app)
    await runner.setup()
    try:
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        errors = []
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3)) as session:
            rows = await tech.fingerprint_paths(session, f'http://127.0.0.1:{port}', errors=errors)
        names = [r.name for r in rows]
        return 'positive' if 'exposed-dotenv' in names else 'unknown' if errors else 'negative', {
            'technologies': names, 'diagnostics': errors,
            'redirect_followed': '/must-not-follow' in requested,
            'requested_paths': sorted(requested),
            'unexpected_findings': [n for n in names if n != 'exposed-dotenv']}
    finally:
        await runner.cleanup()


async def dns_query(case):
    outcome = case['input']['outcome']
    class Resolver:
        async def resolve(self, *args, **kwargs):
            if outcome == 'EXISTS':
                return [SimpleNamespace(strings=[b'v=spf1 -all'])]
            if outcome == 'ABSENT':
                raise dns.resolver.NXDOMAIN()
            if outcome == 'TIMEOUT':
                raise dns.exception.Timeout()
            if outcome == 'ERROR':
                raise dns.exception.DNSException()
            raise RuntimeError('synthetic resolver failure')
    row = await email_security._query(Resolver(), 'fixture.example.test', 'TXT')
    return row.outcome.value, {'records': row.records, 'error': row.error}


def certificate(case):
    values = case['input']
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'lab.example.test')])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic fixture issuer')])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now + timedelta(days=values['before_days']))
            .not_valid_after(now + timedelta(days=values['after_days']))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(values['san'])]), critical=False)
            .sign(key, hashes.SHA256()))
    row = tls.analyse_certificate('lab.example.test', cert, 'TLSv1.3', 'TLS_AES_128_GCM_SHA256')
    return row.certificate_state, {'certificate_state': row.certificate_state,
                                  'hostname_valid': row.hostname_valid, 'problems': row.problems,
                                  'chain_trust_measured': False}


async def observe(case):
    category, value = case['category'], case['input']
    if category == 'tcp-state':
        return await tcp(case)
    if category == 'http-dotenv':
        return await http(case)
    if category == 'dns-query':
        return await dns_query(case)
    if category == 'tls-certificate':
        return certificate(case)
    if category == 'cve-applicability':
        identity = vulnerability.normalize('apache', value['version'], 95)
        expression = [{'nodes': [{'operator': 'OR', 'cpeMatch': [{
            'criteria': 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', 'vulnerable': True,
            'versionStartIncluding': '2.4.0', 'versionEndExcluding': '2.4.58'}]}]}]
        state, _, reason = vulnerability.applicability(identity, expression)
        return state, {'reason': reason, 'normalized_version': identity['normalized_version']}
    if category == 'port-rule':
        row = PortFinding(host='fixture.example.test', ip='203.0.113.10', **value)
        findings = analyzer.analyse_ports([row])
        uncertain = row.state in {'unknown', 'error'}
    elif category == 'technology-rule':
        row = Technology(hostname='fixture.example.test', **value)
        findings = analyzer.analyse_technologies([row])
        uncertain = row.confidence < 70
    elif category == 'email-dmarc':
        state = value['state']
        row = EmailSecurity(domain='fixture.example.test', query_outcomes={'dmarc':state},
            dmarc_record='v=DMARC1; p=reject' if state == 'EXISTS' else None,
            dmarc_policy='reject' if state == 'EXISTS' else None)
        findings = analyzer.analyse_email(row)
        uncertain = state in {'TIMEOUT', 'ERROR', 'UNKNOWN'}
    else:
        raise ValueError('Unsupported category: ' + category)
    return ('positive' if findings else 'unknown' if uncertain else 'negative'), {
        'finding_count': len(findings), 'titles': [f.title for f in findings],
        'retained_uncertainty': uncertain,
        'interpretation': 'Unknown is derived from retained input quality, not an analyzer abstention API.'}


def predicted_label(case, actual):
    positive = {'tcp-state': {'open'}, 'dns-query': {'EXISTS'},
                'tls-certificate': {'EXPIRED','NOT_YET_VALID','HOSTNAME_MISMATCH'},
                'cve-applicability': {'APPLICABLE'}}
    negative = {'tcp-state': {'closed'}, 'dns-query': {'ABSENT'},
                'tls-certificate': {'VALID'}, 'cve-applicability': {'NOT_APPLICABLE'}}
    if actual in positive.get(case['category'], {'positive'}):
        return 'positive'
    if actual in negative.get(case['category'], {'negative'}):
        return 'negative'
    return 'unknown'


def summarize(rows):
    groups = defaultdict(lambda: dict(n=0, TP=0, FP=0, FN=0, TN=0, unknown_expected=0,
                                    unknown_preserved=0, unknown_overclaims=0, binary_abstentions=0, positive_abstentions=0, negative_abstentions=0, errors=0, passed=0))
    for row in rows:
        g = groups[row['category'] + '/' + row['mode']]
        g['n'] += 1
        g['passed'] += bool(row['passed'])
        if row.get('error'):
            g['errors'] += 1
        truth, prediction = row['truth'], row['prediction']
        if truth == 'unknown':
            g['unknown_expected'] += 1
            g['unknown_preserved' if prediction == 'unknown' and not row.get('error') else 'unknown_overclaims'] += 1
        elif prediction == 'unknown':
            g['binary_abstentions'] += 1
            g['positive_abstentions' if truth == 'positive' else 'negative_abstentions'] += 1
        else:
            g[{('positive','positive'):'TP', ('positive','negative'):'FN',
               ('negative','positive'):'FP', ('negative','negative'):'TN'}[(truth,prediction)]] += 1
    for g in groups.values():
        g['precision'] = g['TP']/(g['TP']+g['FP']) if g['TP']+g['FP'] else None
        g['recall'] = g['TP']/(g['TP']+g['FN']+g['positive_abstentions']) if g['TP']+g['FN']+g['positive_abstentions'] else None
        g['binary_decision_coverage'] = (g['TP']+g['TN']+g['FP']+g['FN'])/(g['n']-g['unknown_expected']) if g['n']>g['unknown_expected'] else None
    return dict(groups)


def validate_corpus(corpus):
    cases = corpus['cases']
    if not cases or len({c['id'] for c in cases}) != len(cases):
        raise ValueError('Case identities must be unique and nonempty')
    for case in cases:
        if case['truth'] not in {'positive','negative','unknown'}:
            raise ValueError('Invalid ground-truth class')
        if predicted_label(case, case['expected']) != case['truth']:
            raise ValueError('Expected state and class disagree: ' + case['id'])
    if corpus['thresholds'] != {'exact_case_pass_fraction':1.0,'unknown_overclaims':0,'unexpected_findings':0}:
        raise ValueError('This evaluator implements the predefined strict conformance gates only')


async def evaluate(corpus, observer=observe):
    validate_corpus(corpus)
    rows = []
    for case in corpus['cases']:
        try:
            actual, evidence = await observer(case)
            passed = actual == case['expected'] and not evidence.get('redirect_followed') and not evidence.get('unexpected_findings')
            if case['category'] == 'tcp-state' and case['truth'] == 'unknown':
                passed = passed and evidence.get('confidence') == 0 and bool(evidence.get('diagnostics'))
            rows.append({**case, 'actual':actual, 'prediction':predicted_label(case,actual), 'passed':bool(passed), 'evidence':evidence})
        except Exception as exc:
            rows.append({**case, 'actual':None, 'prediction':'unknown', 'passed':False,
                         'error':type(exc).__name__ + ': ' + str(exc)})
    groups = summarize(rows)
    return {'corpus_version':corpus['version'], 'scope':corpus['scope'], 'thresholds':corpus['thresholds'],
            'case_count':len(rows), 'passed':sum(r['passed'] for r in rows),
            'status':'PASS' if rows and all(r['passed'] for r in rows) else 'FAIL',
            'groups':groups, 'cases':rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    if args.output.exists():
        parser.error('Refusing to overwrite previous evaluation evidence')
    corpus = json.loads(CORPUS.read_text(encoding='utf-8'))
    validate_corpus(corpus)
    report = asyncio.run(evaluate(corpus))
    sources = [CORPUS, Path(__file__)] + sorted((ROOT/'reconai').rglob('*.py')) + [ROOT/'reconai/core/services_config.json']
    report['source_sha256'] = {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    report['run_utc'] = datetime.now(timezone.utc).isoformat()
    report['platform'] = platform.platform()
    report['python'] = platform.python_version()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f"{report['status']}: {report['passed']}/{report['case_count']} fixed cases; {args.output}")
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
