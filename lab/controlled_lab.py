"""Owned loopback lab: run with python -m lab.controlled_lab --output NEW_DIRECTORY."""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from lab.evaluate_phase16 import CORPUS, evaluate
from lab.phase17_case import controlled_change
from reconai.scanners.tls import analyse_tls

ROOT = Path(__file__).resolve().parents[1]


async def tls_check():
    """Inspect an actual owned TLS endpoint; never install a trust root."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'lab.example.test')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('lab.example.test')]), critical=False)
            .sign(key, hashes.SHA256()))

    async def accept(reader, writer):
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass

    with tempfile.TemporaryDirectory(prefix='reconai-owned-tls-') as directory:
        base = Path(directory)
        (base / 'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (base / 'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(base / 'cert.pem', base / 'key.pem')
        server = await asyncio.start_server(accept, '127.0.0.1', 0, ssl=context)
        async with server:
            port = server.sockets[0].getsockname()[1]
            finding = await analyse_tls('lab.example.test', port, timeout=5,
                                        address='127.0.0.1', detailed=True)
        evidence = finding.model_dump(mode='json') if finding else None
    passed = bool(finding and finding.hostname_valid is True and finding.chain_valid is False
                  and finding.check_state == 'FAIL')
    return {'passed': passed, 'mode': 'real-loopback-TLS-handshake', 'evidence': evidence,
            'expected': 'Hostname matches; self-signed certificate is not trusted. Detection of this failure passes the lab.'}


async def run():
    corpus = json.loads(CORPUS.read_text(encoding='utf-8'))
    conformance = await evaluate(corpus)
    change = await controlled_change()
    tls = await tls_check()
    passed = conformance['status'] == 'PASS' and change['passed'] and tls['passed']
    sources = [Path(__file__), CORPUS, *sorted((ROOT / 'lab').glob('*.py')),
               *sorted((ROOT / 'reconai').rglob('*.py'))]
    return {'status': 'PASS' if passed else 'FAIL', 'run_utc': datetime.now(timezone.utc).isoformat(),
            'scope': 'Owned loopback collector checks and explicitly labeled fixed fixtures; no public scanning or live AI.',
            'limitations': ['Not a dashboard-to-worker end-to-end scan.',
                'DNS/email and CVE cases use fixtures; they do not measure external discovery or feed freshness.',
                'HTTP before/after verifies one dummy exposure, not production scan-history resolution.',
                'No exploitability, attack-path execution, or production-readiness claim.'],
            'conformance': conformance, 'http_before_after': change, 'tls_handshake': tls,
            'source_sha256': {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path, help='New evidence directory; existing paths are refused')
    args = parser.parse_args(argv)
    try:
        args.output.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        parser.error('Refusing to overwrite an existing evidence directory')
    try:
        report = asyncio.run(run())
    except Exception as exc:
        report = {'status': 'FAIL', 'error': f'{type(exc).__name__}: {exc}'}
    (args.output / 'results.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f"Controlled lab: {report['status']} — {args.output / 'results.json'}")
    if 'conformance' in report:
        print(f"Conformance: {report['conformance']['passed']}/{report['conformance']['case_count']}; "
              f"HTTP remediation: {report['http_before_after']['passed']}; TLS: {report['tls_handshake']['passed']}")
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
