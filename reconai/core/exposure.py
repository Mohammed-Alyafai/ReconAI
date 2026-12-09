"""Assessment-specific endpoint observations; exposure never changes attribution."""

import json
from types import SimpleNamespace

from reconai.core.models import ServiceObservation, Technology, PortFinding, HTTPObservation, TLSFinding
from reconai.core.config import is_publicly_routable


def service_from_port(port, hostname):
    from reconai.core.analyzer import RISKY_PORTS
    return ServiceObservation(hostname=hostname, ip=port.ip, port=port.port,
        protocol=port.protocol, state=port.state, service_name=port.service,
        version=port.version, banner=port.banner, confidence=port.confidence,
        source=port.source, observed_at=port.observed_at, error=port.error,
        exposure_class='REVIEW_REQUIRED' if port.state == 'open' and port.port in RISKY_PORTS else
                       'OBSERVED_OPEN' if port.state == 'open' else 'NOT_EXPOSED' if port.state == 'closed' else 'UNKNOWN')


async def inspect_services(hostname, port_observations, *, probe_http, target_guard=None, services=None):
    from reconai.scanners import tech, tls
    services = [] if services is None else services
    for port in port_observations:
        service = service_from_port(port, hostname)
        services.append(service)
        if port.state != 'open' or not port.ip or not is_publicly_routable(port.ip):
            continue
        # Approval can expire while another endpoint is inspected.
        if target_guard is not None and not target_guard(hostname):
            service.error = 'Approval expired before service inspection'
            continue
        if port.banner and port.version:
            from reconai.scanners.ports import guess_service
            product, version = guess_service(0, port.banner)
            service.technologies.append(Technology(hostname=hostname, ip=port.ip, port=port.port,
                name=product or port.service or 'unknown', version=version or port.version, confidence=port.confidence,
                source='service-banner', evidence=port.banner))
        if probe_http and port.port in tech._HTTP_PORT_SCHEMES:
            responses = []
            try:
                technologies, *_ = await tech.fingerprint_host(hostname, [port.port], addresses=[port.ip], observations=responses)
                service.technologies.extend(technologies)
                service.http = responses[0] if responses else HTTPObservation(hostname=hostname, ip=port.ip, port=port.port,
                    scheme=tech._HTTP_PORT_SCHEMES[port.port], error='No HTTP observation')
            except Exception as exc:
                service.http = HTTPObservation(hostname=hostname, ip=port.ip, port=port.port,
                    scheme=tech._HTTP_PORT_SCHEMES[port.port], check_state='ERROR', error=type(exc).__name__)
        if port.port in {443, 8443, 4443, 465, 993, 995}:
            if target_guard is not None and not target_guard(hostname):
                service.error = 'Approval expired before TLS inspection'
                continue
            try:
                service.tls = await tls.analyse_tls(hostname, port.port, address=port.ip, detailed=True)
                if service.tls is None:
                    service.tls = TLSFinding(hostname=hostname, ip=port.ip, port=port.port, error='No TLS observation')
            except Exception as exc:
                service.tls = TLSFinding(hostname=hostname, ip=port.ip, port=port.port,
                    check_state='ERROR', certificate_state='ERROR', error=type(exc).__name__)
            if service.tls.sslyze_check is None:
                service.tls.sslyze_check = {"status": "No certificate comparison available",
                                            "comparison": "Incomplete coverage",
                                            "basis": "captured_chain", "local_ca_trusted": None, "live_trusted": None}

    return services


def persist(conn, result, scan_id):
    from reconai.core import footprint
    target = footprint.identity('target', footprint.canonical(result.domain)[1])
    for service in result.services:
        kind, value = footprint.canonical(service.hostname)
        aid = footprint.identity(kind, value)
        linked = conn.execute('SELECT observation_id FROM footprint_observations WHERE target_id=? AND asset_id=? AND scan_id=?',
                              (target, aid, scan_id)).fetchone()
        snapshot = conn.execute('SELECT asset_uid FROM assets WHERE scan_id=? AND hostname=?', (scan_id, service.hostname)).fetchone()
        conn.execute('INSERT INTO exposure_services VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (
            service.observation_id, scan_id, aid if linked else None, linked[0] if linked else None,
            snapshot[0] if snapshot else None, service.hostname, service.ip, service.port, service.protocol,
            service.state, service.confidence, service.source, service.observed_at, service.model_dump_json()))


def upgrade(conn):
    from reconai.core.footprint import identity
    from reconai.core.migrations import add_column
    for name, definition in (('ip', 'TEXT'), ('port', 'INTEGER'), ('protocol', "TEXT DEFAULT 'tcp'"),
                             ('source', "TEXT DEFAULT 'legacy-technology'"), ('observed_at', 'TEXT')):
        add_column(conn, 'technologies', name, definition)
    conn.execute('''CREATE TABLE exposure_services (
        observation_id TEXT PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans,
        asset_id TEXT REFERENCES footprint_assets, footprint_observation_id TEXT REFERENCES footprint_observations,
        assessment_asset_uid TEXT, hostname TEXT NOT NULL, ip TEXT, port INTEGER NOT NULL,
        protocol TEXT NOT NULL, state TEXT NOT NULL, confidence INTEGER NOT NULL,
        source TEXT NOT NULL, observed_at TEXT NOT NULL, payload TEXT NOT NULL
    )''')
    conn.execute('CREATE INDEX idx_exposure_scan ON exposure_services(scan_id)')
    conn.execute('CREATE INDEX idx_exposure_asset ON exposure_services(asset_id,scan_id)')
    # Retain old ports without inventing the IP, service coverage or timestamp.
    for row in conn.execute('SELECT s.*,o.payload FROM scans s JOIN scan_observations o ON o.scan_id=s.id').fetchall():
        services = []
        for index, raw in enumerate(json.loads(row['payload']).get('ports', [])):
            port = PortFinding(**raw)
            port.observed_at = raw.get('observed_at') or row['finished_at'] or row['started_at']
            port.source = raw.get('source') or 'legacy-port-snapshot'
            service = service_from_port(port, port.host or row['domain'])
            service.observation_id = identity('legacy-exposure', row['assessment_uid'], index)
            services.append(service)
        persist(conn, SimpleNamespace(domain=row['domain'], services=services), row['id'])
