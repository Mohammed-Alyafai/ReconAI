import json

from reconai.ai import llm
from tests.test_llm_providers import _Response


def test_mistral_resolves_separately_and_uses_sample_options(monkeypatch):
    monkeypatch.delenv("NVIDIA_MISTRAL_MODEL", raising=False)
    # Never depend on a real key in the developer's .env.
    import dataclasses
    monkeypatch.setattr(llm, "CONFIG", dataclasses.replace(llm.CONFIG, nvidia_api_key="test-key"))
    provider = llm.resolve_selection("nvidia_mistral")
    assert provider.model == "mistralai/mistral-large-4-1t-a52b"
    assert provider.api_key == llm.CONFIG.nvidia_api_key
    response = _Response(chunks=[json.dumps({"choices": [{"message": {"content": '{"ok":true}'}}]}).encode()])
    calls = []
    def post(url, **kwargs):
        calls.append((url, kwargs))
        return response
    monkeypatch.setattr(llm.requests, "post", post)
    assert json.loads(provider.generate("Return JSON", "Synthetic test", {"type": "object"})) == {"ok": True}
    url, args = calls[0]
    assert url == "https://integrate.api.nvidia.com/v1/chat/completions"
    assert args["json"]["reasoning_effort"] == "high"
    assert "chat_template_kwargs" not in args["json"]
    assert "JSON schema" in args["json"]["messages"][0]["content"]
    assert response.closed
    assert llm.resolve_selection("nvidia").name == "nvidia"


def test_mistral_model_override_and_missing_shared_key(monkeypatch):
    monkeypatch.setenv("NVIDIA_MISTRAL_MODEL", "test-model")
    provider = llm.resolve_selection("nvidia_mistral")
    assert provider.model == "test-model"
    provider.api_key = ""
    assert provider.available() == (False, "NVIDIA_API_KEY is not set.")



def test_mistral_timeout_diagnostics_do_not_log_secrets(monkeypatch, caplog):
    import pytest
    import requests
    provider = llm.NvidiaMistralProvider()
    provider.api_key = "synthetic-secret-key"
    def timeout(*args, **kwargs):
        raise requests.Timeout("sensitive transport detail")
    monkeypatch.setattr(llm.requests, "post", timeout)
    with pytest.raises(llm.ProviderError):
        provider.generate("private system text", "private evidence", {})
    assert "category=timeout" in caplog.text
    assert "input_bytes=" in caplog.text
    for secret in ["synthetic-secret-key", "sensitive transport detail", "private system text", "private evidence"]:
        assert secret not in caplog.text


def test_mistral_rejects_truncated_completion_and_closes(monkeypatch, caplog):
    import pytest
    response = _Response(chunks=[json.dumps({"choices": [{"finish_reason": "length", "message": {"content": '{"ok":true}'}}]}).encode()])
    monkeypatch.setattr(llm.requests, "post", lambda *a, **k: response)
    provider = llm.NvidiaMistralProvider()
    provider.api_key = "synthetic-key"
    with pytest.raises(llm.ProviderError, match="output token limit"):
        provider.generate("s", "u", {})
    assert response.closed
    assert "category=output_limit" in caplog.text


def test_mistral_logs_http_category_without_response_body(monkeypatch, caplog):
    import pytest
    response = _Response(status_code=429, chunks=[b"private provider response"])
    monkeypatch.setattr(llm.requests, "post", lambda *a, **k: response)
    provider = llm.NvidiaMistralProvider()
    provider.api_key = "synthetic-key"
    with pytest.raises(llm.ProviderError):
        provider.generate("s", "u", {})
    assert "category=http_429" in caplog.text
    assert "private provider response" not in caplog.text
    assert response.closed
