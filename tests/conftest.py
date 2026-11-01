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
