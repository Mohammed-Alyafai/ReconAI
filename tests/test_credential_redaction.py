"""Regression checks with synthetic credentials only."""
from reconai.ai import investigation
from reconai.core.config import Config
from reconai.core.logging import redact


def test_config_repr_hides_provider_and_intelligence_keys():
    keys = {"nvidia_api_key": "fake-nvidia", "nvd_api_key": "fake-nvd",
            "deepseek_api_key": "fake-deepseek"}
    config = Config(**keys)
    for field, value in keys.items():
        assert getattr(config, field) == value
        assert value not in repr(config)


def test_logs_and_ai_share_configured_and_rotated_key_redaction(monkeypatch):
    monkeypatch.setenv("RECON_SESSION_SECRET", "test-shared-prefix")
    monkeypatch.setenv("RECON_OIDC_CLIENT_SECRET", "test-shared-prefix-longer")
    sample = "test-shared-prefix-longer | test-shared-prefix | nvapi-synthetic_credential_only"
    for scrub in (redact, investigation.redact):
        assert scrub(sample) == "[REDACTED] | [REDACTED] | [REDACTED]"
