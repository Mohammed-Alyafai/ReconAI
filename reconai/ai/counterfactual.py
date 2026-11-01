"""CROSS-PHASE DEPENDENCY FIX: compatible Phase 8 simulation entry points."""
from reconai.core import remediation
from reconai.core.models import ScanResult


def simulate_removal(result: ScanResult, finding_id: str, max_depth: int = 4) -> dict:
    # Historical Phase 7 selection is authoritative; display depth cannot change it.
    snapshot = remediation.analysis(result)
    row = next((r for r in snapshot['remediations'] if r['finding_id'] == finding_id), None)
    if row is None:
        return {'error': f'finding {finding_id} not found'}
    return dict(row, alternative_paths_remain=row['alternatives_remain'])


def rank_remediation(result: ScanResult, max_depth: int = 4, top: int = 12) -> list[dict]:
    return remediation.legacy_ranking(remediation.analysis(result), top)


def choke_points(result: ScanResult, max_depth: int = 4, threshold: float = .5) -> list[dict]:
    return remediation.choke_points(remediation.analysis(result), threshold)
