"""Core route tests isolate identity; access-control suites exercise the real guard."""

import pytest
from flask import g


@pytest.fixture(autouse=True)
def isolate_identity_for_existing_component_tests(request, monkeypatch):
    if request.node.get_closest_marker("real_identity"):
        return
    from web import access

    def component_identity(_app):
        g.identity = {"id": None, "role": "admin", "display_name": "Component test", "csrf_token": "test-csrf"}
    monkeypatch.setattr(access, "enforce_access", component_identity)
    monkeypatch.setattr(access, "validate_scan_targets", lambda _domains: None)


@pytest.fixture(autouse=True)
def never_launch_real_external_tools(monkeypatch):
    """Tests must never start a real Nmap or subfinder against fixture IPs.

    Nmap is installed on the development laptop, so a scan test with a
    permissive target guard would otherwise send real packets to documentation
    or public fixture addresses. Tests that exercise these tools replace
    ``executable`` (and the run function) with fakes themselves.
    """
    from reconai.scanners import nmap_check
    monkeypatch.setattr(nmap_check, "executable", lambda: None)
    try:
        from reconai.scanners import subfinder_check
    except ImportError:
        return
    monkeypatch.setattr(subfinder_check, "executable", lambda: None)
