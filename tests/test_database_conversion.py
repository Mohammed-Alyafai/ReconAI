"""Stored scan conversion preserves evidence and tolerates legacy bad JSON."""

from reconai.core.database import dict_to_result


def test_dict_to_result_restores_evidence_provenance_and_cve_attribution():
    result = dict_to_result({
        "id": 7,
        "domain": "example.test",
        "started_at": "2026-01-01T00:00:00+00:00",
        "status": "PARTIAL",
        "timings": '{"discover": 1.25}',
        "health": '{"nvd": "down"}',
        "assets": [{
            "hostname": "api.example.test", "ip_addresses": '["8.8.8.8"]',
            "is_live": 1, "first_seen": "2026-01-01T00:00:00+00:00",
        }],
        "findings": [{
            "category": "cve", "title": "Known vulnerable service", "severity": "high",
            "hostname": "api.example.test", "cve_id": "CVE-2025-1234",
            "cvss_score": 8.1, "is_kev": 1,
            "evidence": '{"vector": "CVSS:3.1/AV:N", "cpe": "cpe:test"}',
            "finding_id": "F-known", "confidence": 91,
            "evidence_source": "cve", "fact_kind": "inference",
        }],
        "technologies": [{
            "hostname": "api.example.test", "name": "nginx", "version": "1.2",
            "confidence": 90, "evidence": "Server header", "cpe": "cpe:test",
        }],
    })

    assert result.scan_id == 7
    assert result.status == "PARTIAL"
    assert result.assets[0].ip_addresses == ["8.8.8.8"]
    assert result.findings[0].finding_id == "F-known"
    assert result.findings[0].fact_kind == "inference"
    assert result.cves[0].hostname == "api.example.test"
    assert result.cves[0].is_kev is True
    assert result.timings == {"discover": 1.25}
    assert result.health == {"nvd": "down"}


def test_dict_to_result_degrades_gracefully_for_malformed_legacy_json():
    result = dict_to_result({
        "domain": "example.test",
        "assets": [{"hostname": "legacy.example.test", "ip_addresses": "not-json"}],
        "findings": [{
            "category": "tls", "title": "Legacy evidence", "severity": "medium",
            "evidence": "{not-json",
        }],
        "technologies": [{"hostname": "x", "confidence": 90}],
        "timings": "not-json",
        "health": "not-json",
    })

    assert result.assets[0].ip_addresses == ["not-json"]
    assert result.findings[0].evidence == {"raw": "{not-json"}
    assert result.technologies == []
    assert result.timings == {}
    assert result.health == {}


def test_dict_to_result_discards_invalid_legacy_cvss_values():
    result = dict_to_result({
        "domain": "example.test",
        "findings": [{
            "category": "cve", "title": "Bad legacy score", "severity": "high",
            "cve_id": "CVE-2025-1234", "cvss_score": 99,
            "evidence": '{"description": "old record"}',
        }],
    })

    assert result.findings[0].cvss_score is None
    assert result.cves[0].cvss_score is None
