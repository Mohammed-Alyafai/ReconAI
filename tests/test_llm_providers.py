"""LLM HTTP adapters enforce bounded, validated provider contracts."""

import json

import pytest

from reconai.ai.llm import DeepSeekProvider, OllamaProvider, ProviderError, Unavailable


class _Response:
    def __init__(self, status_code=200, lines=None, chunks=None, headers=None):
        self.status_code = status_code
        self.lines = lines or []
        self.chunks = chunks if chunks is not None else [b"".join(self.lines)]
        self.headers = headers or {}
        self.closed = False

    def iter_lines(self, chunk_size=512):
        yield from self.lines

    def iter_content(self, chunk_size=1024):
        yield from self.chunks

    def close(self):
        self.closed = True

    def json(self):
        return self.payload


def test_ollama_stream_assembles_tokens_and_closes_response(monkeypatch):
    response = _Response(lines=[
        b'{"response":"{\\"summary\\":","done":false}',
        b'{"response":"\\"safe\\"}","done":true,"done_reason":"stop"}',
    ])
    monkeypatch.setattr("reconai.ai.llm.requests.post", lambda *_args, **_kwargs: response)

    output = OllamaProvider(host="http://model", model="llama").generate("s", "u", {})

    assert output == '{"summary":"safe"}'
    assert response.closed


def test_ollama_non_success_response_is_bounded_and_closed(monkeypatch):
    response = _Response(status_code=503, chunks=[b"model unavailable"])
    monkeypatch.setattr("reconai.ai.llm.requests.post", lambda *_args, **_kwargs: response)

    with pytest.raises(ProviderError, match="HTTP 503") as error:
        OllamaProvider(host="http://model", model="llama").generate("s", "u", {})

    assert "model unavailable" not in str(error.value)
    assert response.closed


def test_ollama_rejects_incomplete_or_oversized_stream_and_closes(monkeypatch):
    incomplete = _Response(lines=[b'{"response":"partial","done":false}'])
    monkeypatch.setattr("reconai.ai.llm.requests.post", lambda *_args, **_kwargs: incomplete)
    with pytest.raises(ProviderError, match="before generation completed"):
        OllamaProvider(host="http://model", model="llama").generate("s", "u", {})
    assert incomplete.closed

    oversized = _Response(lines=[b"x" * (1024 * 1024 + 1)])
    monkeypatch.setattr("reconai.ai.llm.requests.post", lambda *_args, **_kwargs: oversized)
    with pytest.raises(ProviderError, match="1 MiB"):
        OllamaProvider(host="http://model", model="llama").generate("s", "u", {})
    assert oversized.closed


def test_deepseek_parses_bounded_json_and_closes_response(monkeypatch):
    response = _Response(chunks=[json.dumps({
        "choices": [{"message": {"content": "{\"summary\":\"ok\"}"}}],
    }).encode()])
    call = {}

    def post(*_args, **kwargs):
        call.update(kwargs)
        return response

    monkeypatch.setattr("reconai.ai.llm.requests.post", post)
    provider = DeepSeekProvider(api_key="secret", base_url="https://model", model="test")

    assert provider.generate("system", "user", {}) == '{"summary":"ok"}'
    assert call["stream"] is True
    assert call["headers"]["Authorization"] == "Bearer secret"
    assert response.closed


def test_deepseek_rejects_oversized_or_malformed_response(monkeypatch):
    oversized = _Response(headers={"Content-Length": str(1024 * 1024 + 1)})
    monkeypatch.setattr("reconai.ai.llm.requests.post", lambda *_args, **_kwargs: oversized)
    with pytest.raises(ProviderError, match="1 MiB"):
        DeepSeekProvider(api_key="secret").generate("s", "u", {})
    assert oversized.closed

    malformed = _Response(chunks=[b'{"choices":[]}'])
    monkeypatch.setattr("reconai.ai.llm.requests.post", lambda *_args, **_kwargs: malformed)
    with pytest.raises(ProviderError, match="completion"):
        DeepSeekProvider(api_key="secret").generate("s", "u", {})
    assert malformed.closed


def test_deepseek_auth_failure_closes_response(monkeypatch):
    response = _Response(status_code=401)
    monkeypatch.setattr("reconai.ai.llm.requests.post", lambda *_args, **_kwargs: response)

    with pytest.raises(ProviderError, match="rejected the API key"):
        DeepSeekProvider(api_key="secret").generate("s", "u", {})

    assert response.closed


def test_ollama_readiness_checks_configured_model(monkeypatch):
    class Tags(_Response):
        payload = {"models": [{"name": "llama3.1:8b"}]}

    monkeypatch.setattr("reconai.ai.llm.requests.get", lambda *_args, **_kwargs: Tags())
    assert OllamaProvider(model="llama3.1:8b").available() == (True, "ok")
    assert OllamaProvider(model="missing:latest").available()[0] is False
    assert "not pulled" in OllamaProvider(model="missing:latest").available()[1]


def test_ollama_readiness_reports_malformed_payload(monkeypatch):
    class Tags(_Response):
        payload = []

    monkeypatch.setattr("reconai.ai.llm.requests.get", lambda *_args, **_kwargs: Tags())

    assert OllamaProvider(model="llama").available()[0] is False


def test_deepseek_readiness_requires_api_key():
    assert DeepSeekProvider(api_key="").available() == (
        False, "DEEPSEEK_API_KEY is not set.",
    )


def test_ollama_generation_timeout_is_sanitized(monkeypatch):
    import requests
    monkeypatch.setattr("reconai.ai.llm.requests.post", lambda *_a, **_k: (_ for _ in ()).throw(requests.Timeout("private endpoint detail")))
    with pytest.raises(ProviderError, match="Ollama timed out") as error:
        OllamaProvider(host="http://model", model="llama").generate("s", "u", {})
    assert "private endpoint detail" not in str(error.value)


def test_invalid_provider_endpoints_reject_embedded_credentials_and_query():
    with pytest.raises(Unavailable, match=r"HTTP\(S\) URL"):
        OllamaProvider(host="http://user:password@localhost:11434")
    with pytest.raises(Unavailable, match=r"HTTP\(S\) URL"):
        DeepSeekProvider(api_key="key", base_url="https://api.example.test?token=secret")

def test_ollama_sets_explicit_evidence_context_and_keeps_json_contract(monkeypatch):
    from reconai.ai.llm import CONFIG
    response = _Response(lines=[b'{"response":"{}","done":true}'])
    captured = {}
    def post(*args, **kwargs):
        captured.update(kwargs)
        return response
    monkeypatch.setattr('reconai.ai.llm.requests.post', post)
    schema = {'type': 'object'}
    assert OllamaProvider(host='http://model', model='llama').generate('s', 'u', schema) == '{}'
    assert captured['json']['options']['num_ctx'] == CONFIG.ollama_context_length
    assert captured['json']['format'] == schema
    assert captured['json']['options']['num_predict'] == min(CONFIG.ai_max_tokens, 8192)
    assert response.closed


@pytest.mark.parametrize('length', [0, 4095, 32769])
def test_invalid_ollama_context_fails_configuration(length):
    from dataclasses import replace
    from reconai.core.config import CONFIG
    with pytest.raises(ValueError, match='ollama_context_length'):
        replace(CONFIG, ollama_context_length=length).validate()


@pytest.mark.parametrize("provider_type", ["OllamaProvider", "DeepSeekProvider", "NvidiaProvider", "NvidiaMistralProvider"])
def test_final_schema_and_output_budget_block_before_http(monkeypatch, provider_type):
    from dataclasses import replace
    from reconai.ai import llm
    provider = getattr(llm, provider_type)(model="budget-test")
    provider.api_key = "fixture"
    monkeypatch.setattr(llm, "CONFIG", replace(llm.CONFIG, ollama_json_mode=True,
        ai_max_tokens=2048, ai_model_context_limits={f"{provider.name}/budget-test": 4096}))
    monkeypatch.setattr(llm.requests, "post", lambda *a, **kw: pytest.fail("Oversized request dispatched"))
    with pytest.raises(llm.InputLimit):
        provider.generate("system", "small input", {"description": "x" * 8000})
