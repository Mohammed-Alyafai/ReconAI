"""Scan mode limits are explicit and cannot be widened by malformed input."""

import pytest

from reconai.core.policy import FOCUSED_PORTS, MAX_HOSTS, ScanPolicy


def test_safe_is_the_default_and_uses_a_bounded_web_port_profile():
    policy = ScanPolicy.from_mode(None)

    assert policy.mode == "safe"
    assert policy.max_hosts == 20
    assert policy.use_bruteforce is False
    assert policy.ports == FOCUSED_PORTS
    assert policy.as_scan_kwargs()["limit_hosts"] == 20


@pytest.mark.parametrize(
    ("mode", "expected_hosts", "bruteforce"),
    [("normal", 50, True), ("FULL", MAX_HOSTS, True)],
)
def test_more_comprehensive_modes_remain_bounded(mode, expected_hosts, bruteforce):
    policy = ScanPolicy.from_mode(mode)

    assert policy.max_hosts == expected_hosts
    assert policy.max_hosts <= MAX_HOSTS
    assert policy.use_bruteforce is bruteforce
    assert policy.ports != FOCUSED_PORTS


@pytest.mark.parametrize(
    ("mode", "limit"),
    [("unknown", None), ("safe", 0), ("safe", 21), ("normal", 51), ("full", 101),
     ("safe", True), ("safe", 1.5), ("safe", "10")],
)
def test_invalid_modes_and_host_limits_are_rejected(mode, limit):
    with pytest.raises(ValueError):
        ScanPolicy.from_mode(mode, limit)


def test_mode_must_be_a_string():
    with pytest.raises(ValueError, match="mode must be"):
        ScanPolicy.from_mode(1)
