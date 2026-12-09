"""NVD response parsing is defensive against malformed third-party JSON."""

import pytest

from reconai.scanners.cve import NVDClient


class _Response:
    status_code = 200

    def __init__(self, payload):
        self.payload = payload
        if isinstance(payload, dict) and isinstance(payload.get('vulnerabilities'), list):
            self.payload = dict(payload, startIndex=0, resultsPerPage=len(payload['vulnerabilities']), totalResults=len(payload['vulnerabilities']))

    def raise_for_status(self):
        pass

    def json(self):
        return self.payload


@pytest.mark.parametrize(
    "payload",
    [[], None, "invalid shape", {"vulnerabilities": "not a list"}],
)
def test_nvd_client_reports_unexpected_payload_shape(monkeypatch, payload):
    monkeypatch.setattr(
        "reconai.scanners.cve.requests.get",
        lambda *_args, **_kwargs: _Response(payload),
    )
    client = NVDClient(api_key="test-key")
    client.min_interval = 0

    assert client.lookup_cpe("cpe:2.3:a:test:product:1:*:*:*:*:*:*:*") == []
    assert "unexpected JSON payload" in client.note or "unexpected vulnerabilities list" in client.note


def test_nvd_client_skips_malformed_rows_and_keeps_valid_cve(monkeypatch):
    payload = {"vulnerabilities": [
        None,
        {"cve": []},
        {"cve": {
            "id": "CVE-2025-1234",
            "metrics": {"cvssMetricV31": [{"cvssData": {
                "baseScore": 9.8,
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseSeverity": "CRITICAL",
            }}]},
            "descriptions": [None, {"lang": "en", "value": "Remote code execution"}],
            "published": "2025-01-01T00:00:00Z",
        }},
        {"cve": {"id": "", "descriptions": []}},
    ]}
    monkeypatch.setattr(
        "reconai.scanners.cve.requests.get",
        lambda *_args, **_kwargs: _Response(payload),
    )
    client = NVDClient(api_key="test-key")
    client.min_interval = 0

    records = client.lookup_cpe("cpe:2.3:a:test:product:1:*:*:*:*:*:*:*")

    assert [{k: record[k] for k in ('cve_id', 'cvss_score', 'cvss_vector', 'severity', 'description', 'published', 'matched_cpe')} for record in records] == [{
        "cve_id": "CVE-2025-1234",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "CRITICAL",
        "description": "Remote code execution",
        "published": "2025-01-01T00:00:00Z",
        "matched_cpe": "cpe:2.3:a:test:product:1:*:*:*:*:*:*:*",
    }]


def test_nvd_discards_out_of_range_or_non_finite_cvss_scores(monkeypatch):
    payload = {"vulnerabilities": [
        {"cve": {"id": "CVE-2025-0001", "metrics": {"cvssMetricV31": [
            {"cvssData": {"baseScore": 10.1}},
        ]}}},
        {"cve": {"id": "CVE-2025-0002", "metrics": {"cvssMetricV31": [
            {"cvssData": {"baseScore": float("nan")}},
        ]}}},
    ]}
    monkeypatch.setattr(
        "reconai.scanners.cve.requests.get",
        lambda *_args, **_kwargs: _Response(payload),
    )
    client = NVDClient(api_key="test-key")
    client.min_interval = 0

    records = client.lookup_cpe("cpe:2.3:a:test:product:1:*:*:*:*:*:*:*")

    assert [record["cvss_score"] for record in records] == [None, None]
