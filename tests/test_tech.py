"""Technology fingerprinting response and address safety regressions."""

import asyncio

import pytest

from reconai.scanners import tech


class _Body:
    async def read(self, limit):
        assert limit > 0
        return b"<html><title>Example</title></html>"


class _Response:
    def __init__(self, status, cookies=None):
        self.status = status
        self.headers = {"Server": "nginx/1.22.1"} if status == 200 else {}
        self.cookies = cookies or {}
        self.content = _Body()
        self.charset = "utf-8"

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False


class _Session:
    def __init__(self, **_kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False

    def get(self, url, **_kwargs):
        if url == "http://example.test":
            return _Response(200, {"PHPSESSID": "redacted"})
        return _Response(404)


def test_fingerprint_host_detects_cookie_without_crashing(monkeypatch):
    monkeypatch.setattr(tech.aiohttp, "ClientSession", _Session)

    technologies, status, title, server = asyncio.run(
        tech.fingerprint_host("example.test", ports=[80])
    )

    assert status == 200
    assert title == "Example"
    assert server == "nginx/1.22.1"
    assert {item.name for item in technologies} == {"nginx", "php"}


def test_pinned_resolver_only_returns_checked_public_addresses():
    resolver = tech._PinnedResolver(
        "example.test", ["8.8.8.8", "127.0.0.1", "10.0.0.2"]
    )

    entries = asyncio.run(resolver.resolve("EXAMPLE.TEST", 80))

    assert [entry["host"] for entry in entries] == ["8.8.8.8"]
    with pytest.raises(OSError, match="outside the checked target"):
        asyncio.run(resolver.resolve("other.test", 80))


def test_pinned_resolver_rejects_private_only_address_set():
    with pytest.raises(ValueError, match="public address"):
        tech._PinnedResolver("internal.test", ["192.168.1.10"])
