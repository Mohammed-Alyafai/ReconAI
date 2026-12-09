"""Create an isolated SYNTHETIC DEMO DATA database. Performs no network I/O."""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconai.ai.analysis import generate_analysis  # noqa: E402
from reconai.core import analyzer, database  # noqa: E402
from reconai.core.models import Asset, CVEMatch, PortFinding, ScanResult, ServiceObservation, Technology  # noqa: E402
from reconai.core.policy import ScanPolicy  # noqa: E402


class OfflineProvider:
    name = "ollama"
    model = "synthetic-offline-fixture"

    def available(self):
        return False, "SYNTHETIC DEMO DATA: model deliberately offline; no provider contacted"


def assessment(second=False):
    """Public-shaped IP is a label only, retained to exercise public-entry rules."""
    host, ip = 'api.demo.example.test', '8.8.8.8'
    services = [ServiceObservation(hostname=host, ip=ip, port=443, state='open',
                                 service_name='https', confidence=95),
                ServiceObservation(hostname=host, ip=ip, port=6379,
                                   state='closed' if second else 'open', service_name='redis', confidence=95)]
    tech = Technology(hostname=host, ip=ip, port=443, name='nginx', version='1.24',
                      confidence=95, evidence='SYNTHETIC DEMO DATA: fixture response header')
    cve = CVEMatch(cve_id='CVE-2026-1111', hostname=host, ip=ip, port=443,
                   service_observation_id=services[0].observation_id, technology='nginx',
                   observed_version='1.24', intelligence_version='phase5',
                   applicability='APPLICABLE', match_confidence='HIGH', freshness='LIVE',
                   query_state='SUCCESS', cvss_vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N',
                   cvss_score=9.8, explanation='SYNTHETIC fixture applicability, not a real vulnerability claim')
    ports = [PortFinding(host=host, ip=ip, port=s.port, state=s.state, service=s.service_name, confidence=95)
             for s in services]
    result = ScanResult(domain='demo.example.test',
                        started_at=f'2026-10-0{2 if second else 1}T10:00:00+00:00',
                        finished_at=f'2026-10-0{2 if second else 1}T10:00:01+00:00',
                        duration_seconds=1,
                        assets=[Asset(hostname=host, ip_addresses=[ip], source='synthetic-fixture',
                                      dns_outcomes={'A': 'EXISTS'}, dns_records={'A': [ip]})],
                        ports=ports, services=services, technologies=[tech], cves=[cve],
                        intelligence_completeness='COMPLETE',
                        completeness={'hosts': {host: {'ports': 'COMPLETED', 'technology': 'COMPLETED', 'tls': 'UNKNOWN'}}},
                        errors=['SYNTHETIC DEMO DATA — no scan, provider lookup or real model request occurred. TLS/email coverage incomplete.'])
    result.scan_policy = ScanPolicy.from_mode('normal').snapshot(target=result.domain)
    result.findings = analyzer.build_findings(result)
    for finding in result.findings:
        finding.description = 'SYNTHETIC DEMO DATA: ' + finding.description
    return result


def create(destination):
    destination = Path(destination).resolve()
    if destination.exists():
        raise FileExistsError('Demo destination must be a new file; existing data is never overwritten')
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive reservation avoids replacing another process's database.
    with destination.open('xb'):
        pass
    database.init_db(destination)
    identifiers = []
    for second in (False, True):
        result = assessment(second)
        scan_id = database.save_scan(result, 'SYNTHETIC DEMO DATA', db_path=destination)
        outcome = generate_analysis(database.dict_to_result(database.get_scan(scan_id, destination)), provider=OfflineProvider())
        database.save_ai_outcome(scan_id, outcome.as_dict(), db_path=destination)
        identifiers.append(scan_id)
    return identifiers


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        identifiers = create(args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f'Demo creation failed: {error}\n')
    print(f'SYNTHETIC DEMO DATA: assessments {identifiers}; no network requests made.')
    print('Start with RECON_DB_PATH set to the created file; provision your own local administrator.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
