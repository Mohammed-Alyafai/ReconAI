"""Port scanner address pinning and partial-result behavior."""

import asyncio

import pytest

from reconai.scanners import ports


class _Writer:
    def close(self):
        pass

    async def wait_closed(self):
        pass


def test_scan_host_connects_only_to_supplied_public_addresses(monkeypatch):
    connected = []

    async def fake_open_connection(host, port):
        connected.append((host, port))
        return object(), _Writer()

    monkeypatch.setattr(ports.asyncio, "open_connection", fake_open_connection)
    findings = asyncio.run(ports.scan_host(
        "api.example.test", ports=[443], grab=False,
        addresses=["127.0.0.1", "10.1.2.3", "8.8.8.8"],
    ))

    assert connected == [("8.8.8.8", 443)]
    assert len(findings) == 1
    assert findings[0].host == "api.example.test"
    assert findings[0].port == 443
    assert findings[0].state == "open"


def test_scan_host_skips_when_every_resolved_address_is_non_public(monkeypatch):
    async def forbidden_connection(*_args, **_kwargs):
        raise AssertionError("non-public resolved addresses must not be probed")

    monkeypatch.setattr(ports.asyncio, "open_connection", forbidden_connection)
    findings = asyncio.run(ports.scan_host(
        "internal.example.test", ports=[22],
        addresses=["127.0.0.1", "192.168.1.5", "169.254.169.254"],
    ))

    assert findings == []


def test_unexpected_probe_error_does_not_discard_an_open_port(monkeypatch):
    async def fake_open_connection(_host, port):
        if port == 443:
            raise RuntimeError("unexpected probe failure")
        return object(), _Writer()

    monkeypatch.setattr(ports.asyncio, "open_connection", fake_open_connection)
    errors = []
    findings = asyncio.run(ports.scan_host(
        "api.example.test", ports=[80, 443], grab=False,
        addresses=["8.8.8.8"], errors=errors,
    ))

    assert [(finding.port, finding.state) for finding in findings] == [(80, "open")]
    assert len(errors) == 1
    assert "443 probe" in errors[0]
    assert "unexpected probe failure" in errors[0]


def test_explicit_empty_port_list_does_not_expand_to_default_ports(monkeypatch):
    async def forbidden_connection(*_args, **_kwargs):
        raise AssertionError("an empty port selection must not trigger a scan")

    monkeypatch.setattr(ports.asyncio, "open_connection", forbidden_connection)
    findings = asyncio.run(ports.scan_host(
        "api.example.test", ports=[], addresses=["8.8.8.8"],
    ))

    assert findings == []


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"ports": [0]}, "ports must contain"),
        ({"ports": [True]}, "ports must contain"),
        ({"timeout": float("nan")}, "timeout must be a positive finite"),
        ({"timeout": 0}, "timeout must be a positive finite"),
        ({"concurrency": 0}, "concurrency must be a positive whole"),
    ],
)
def test_invalid_scan_controls_fail_before_network_io(monkeypatch, kwargs, message):
    async def forbidden_connection(*_args, **_kwargs):
        raise AssertionError("invalid scan controls must be rejected before connecting")

    monkeypatch.setattr(ports.asyncio, "open_connection", forbidden_connection)
    with pytest.raises(ValueError, match=message):
        asyncio.run(ports.scan_host(
            "api.example.test", addresses=["8.8.8.8"], **kwargs,
        ))


class _WindowsNoRoute(OSError):
    """What asyncio raises on Windows when there is no route (e.g. no IPv6)."""
    winerror = 1231


def test_windows_no_route_error_is_recognised_as_unreachable(monkeypatch):
    async def no_route(*args, **kwargs):
        raise _WindowsNoRoute(22, "The network location cannot be reached")

    monkeypatch.setattr(ports.asyncio, "open_connection", no_route)
    observations, errors = [], []
    asyncio.run(ports.scan_host("example.test", ports=(80,), addresses=("2606:4700:4700::1111",),
                                observations=observations, errors=errors))
    assert observations[0].state == "error"
    assert "IPv6 network unreachable" in observations[0].error
    assert "cannot be reached" not in str(errors)


def test_failed_ports_are_summarised_once_per_address(monkeypatch):
    async def timeout(*args, **kwargs):
        raise asyncio.TimeoutError

    monkeypatch.setattr(ports.asyncio, "open_connection", timeout)
    observations, errors = [], []
    asyncio.run(ports.scan_host("example.test", ports=(443, 22, 80), addresses=("8.8.8.8",),
                                observations=observations, errors=errors))
    # Every port is still recorded as evidence...
    assert sorted(o.port for o in observations) == [22, 80, 443]
    assert all(o.state == "unknown" for o in observations)
    # ...but the error list has one readable line for the address.
    assert errors == ["8.8.8.8: 3 port(s) unknown (TimeoutError): 22, 80, 443"]
