"""CT provider payloads are size-limited and malformed rows are isolated."""

import asyncio

import pytest

from reconai.scanners.subdomains import (
    _MAX_CT_RESPONSE_BYTES,
    _read_ct_rows,
    parse_certspotter,
    parse_crtsh,
)
from reconai.scanners import subdomains as subdomains_module


class _Content:
    def __init__(self, body):
        self.body = memoryview(body)
        self.offset = 0
        self.chunk_size = len(body)
        self.requested = None

    async def read(self, amount):
        self.requested = amount
        chunk = self.body[self.offset:self.offset + min(amount, self.chunk_size)]
        self.offset += len(chunk)
        return bytes(chunk)


class _Response:
    def __init__(self, body, content_length=None):
        self.content = _Content(body)
        self.content_length = content_length


def test_crtsh_parser_skips_non_object_rows_and_keeps_valid_entries():
    assets = parse_crtsh([
        None,
        "invalid row",
        {"name_value": "*.api.example.test\nother.invalid"},
    ], "example.test")

    assert [asset.hostname for asset in assets] == ["example.test"]


def test_certspotter_parser_ignores_non_list_dns_names_and_bad_rows():
    assets = parse_certspotter([
        None,
        {"dns_names": "api.example.test"},
        {"dns_names": [None, "*.www.example.test", "unrelated.invalid"]},
    ], "example.test")

    assert [asset.hostname for asset in assets] == ["example.test"]


def test_discovery_keeps_successful_provider_results_when_other_source_fails(monkeypatch):
    async def failed_source(_domain):
        raise RuntimeError("provider unavailable")

    async def healthy_source(_domain):
        from reconai.core.models import Asset
        return [Asset(hostname="api.example.test", source="certspotter")]

    monkeypatch.setattr(subdomains_module, "enumerate_crtsh", failed_source)
    monkeypatch.setattr(subdomains_module, "enumerate_certspotter", healthy_source)

    assets, errors = asyncio.run(subdomains_module.enumerate_subdomains("example.test"))

    assert [asset.hostname for asset in assets] == ["api.example.test"]
    assert len(errors) == 1 and "crt.sh" in errors[0]


def test_discovery_reports_when_every_provider_fails(monkeypatch):
    async def failed_source(name):
        raise RuntimeError(f"{name} unavailable")

    monkeypatch.setattr(subdomains_module, "enumerate_crtsh", lambda domain: failed_source("crt.sh"))
    monkeypatch.setattr(
        subdomains_module, "enumerate_certspotter",
        lambda domain: failed_source("Cert Spotter"),
    )

    with pytest.raises(RuntimeError, match="crt.sh.*Cert Spotter"):
        asyncio.run(subdomains_module.enumerate_subdomains("example.test"))


def test_ct_response_rejects_oversize_content_length_before_reading():
    response = _Response(b"[]", content_length=_MAX_CT_RESPONSE_BYTES + 1)

    with pytest.raises(RuntimeError, match="16 MiB"):
        asyncio.run(_read_ct_rows(response, "test provider"))

    assert response.content.requested is None


def test_ct_response_rejects_oversize_decoded_body():
    response = _Response(b" " * (_MAX_CT_RESPONSE_BYTES + 1))

    with pytest.raises(RuntimeError, match="16 MiB"):
        asyncio.run(_read_ct_rows(response, "test provider"))

    assert response.content.offset == _MAX_CT_RESPONSE_BYTES + 1


@pytest.mark.parametrize("body", [b"not-json", b"{}"])
def test_ct_response_rejects_invalid_or_unexpected_json(body):
    with pytest.raises(RuntimeError, match="returned"):
        asyncio.run(_read_ct_rows(_Response(body), "test provider"))

def test_empty_healthy_ct_source_preserves_partial_coverage(monkeypatch):
    async def empty(_domain):
        return []

    async def unavailable(_domain):
        raise RuntimeError("fixture outage")

    monkeypatch.setattr(subdomains_module, "enumerate_crtsh", empty)
    monkeypatch.setattr(subdomains_module, "enumerate_certspotter", unavailable)
    assets, errors = asyncio.run(subdomains_module.enumerate_subdomains("example.test"))
    assert assets == []
    assert errors == ["Cert Spotter: fixture outage"]

def test_fragmented_json_at_size_limit(monkeypatch):
    body = b'[{"id":1}]'
    monkeypatch.setattr(subdomains_module, "_MAX_CT_RESPONSE_BYTES", len(body))
    response = _Response(body)
    response.content.chunk_size = 2
    assert asyncio.run(_read_ct_rows(response, "fixture")) == [{"id": 1}]
