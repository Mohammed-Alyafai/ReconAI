"""Layer B — the LLM client.

Layer A (``reconai.ai.graph``) decides which attack paths exist, deterministically.
This layer may only *describe* them. Its job is narrative, technique selection
and remediation prose — never the facts.

That separation is enforced, not merely intended: :func:`generate_analysis`
validates every hostname, CVE ID and MITRE technique in the model's output
against the Layer A facts, and rejects anything that was not already present.
A model that invents a host does not produce a hallucinated report; it
produces a rejected response and a fallback.

Two providers behind one interface. Switching is a single config value
(``AI_PROVIDER``) so the demo path can be changed without editing code.
"""

from __future__ import annotations

import json
import logging
import os
import time
from urllib.parse import urlsplit
from abc import ABC, abstractmethod

import requests

from reconai.core.config import CONFIG

logger = logging.getLogger(__name__)

_MAX_PROVIDER_RESPONSE_BYTES = 1024 * 1024


def _endpoint(value):
    parsed = urlsplit(value)
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise Unavailable('AI endpoint must be an HTTP(S) URL without credentials, query or fragment.')
    return value.rstrip('/')


def _timeout(value):
    return min(1200, max(1, int(value)))


def _read_limited_body(response, limit: int = _MAX_PROVIDER_RESPONSE_BYTES) -> bytes:
    """Read a streamed provider response with a strict decoded-byte ceiling."""
    raw_length = getattr(response, "headers", {}).get("Content-Length")
    try:
        if raw_length is not None and int(raw_length) > limit:
            raise ProviderError("AI provider response exceeded the 1 MiB safety limit.")
    except (TypeError, ValueError):
        pass

    body = bytearray()
    try:
        for chunk in response.iter_content(chunk_size=min(64 * 1024, limit + 1)):
            if not chunk:
                continue
            body.extend(chunk)
            if len(body) > limit:
                raise ProviderError("AI provider response exceeded the 1 MiB safety limit.")
    except requests.RequestException as exc:
        raise ProviderError("AI provider response could not be read.") from exc
    return bytes(body)


def _response_excerpt(response, limit: int = 200) -> str:
    """Return a small error preview without buffering an untrusted body."""
    try:
        for chunk in response.iter_content(chunk_size=limit):
            if chunk:
                return chunk[:limit].decode("utf-8", errors="replace")
    except requests.RequestException:
        return "response body unavailable"
    return ""


class ProviderError(RuntimeError):
    """Raised when a provider is unreachable, unauthenticated, or times out."""


class InputLimit(ProviderError):
    """The generation request was blocked locally before dispatch."""


def _check_request_budget(provider, payload, output_tokens):
    # Estimate from the final body, including schema, repair instructions and provider options.
    size = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    estimated_tokens = (size + 2) // 3 + 128
    limit = CONFIG.model_context_limit(provider.name, provider.model)
    if size > 96 * 1024 or estimated_tokens + output_tokens > limit:
        raise InputLimit("Final generation request exceeds the configured model budget.")


class Unavailable(RuntimeError):
    """Raised when no provider is configured or reachable."""


# ---------------------------------------------------------------------------
# Provider interface
# ---------------------------------------------------------------------------
class LLMProvider(ABC):
    """Minimal structured-generation interface.

    Deliberately one method: the whole point is that a local model and a hosted
    API are interchangeable, so the analysis code never branches on provider.
    """

    name: str = "base"

    @abstractmethod
    def generate(self, system: str, user: str, schema: dict) -> str:
        """Return raw JSON text matching *schema*, or raise ProviderError."""

    def available(self) -> tuple[bool, str]:
        """(usable, reason). Never raises — callers treat this as advisory."""
        return True, ""


# ---------------------------------------------------------------------------
# Ollama — local, no API key, structured output via JSON schema
# ---------------------------------------------------------------------------
class OllamaProvider(LLMProvider):
    """Local model via Ollama's HTTP API.

    Uses the ``format`` parameter to pass a JSON schema, so the model is
    *constrained* to the shape rather than merely asked for it. Prompt-and-hope
    JSON from a small local model fails often enough to matter.
    """

    name = "ollama"

    def __init__(self, host: str | None = None, model: str | None = None) -> None:
        self.host = _endpoint(host or CONFIG.ollama_host)
        self.model = model or CONFIG.ollama_model

    def available(self) -> tuple[bool, str]:
        response = None
        try:
            response = requests.get(f"{self.host}/api/tags", timeout=5)
            if response.status_code != 200:
                return False, f"Ollama returned HTTP {response.status_code}"
            models = response.json().get("models", [])
        except requests.RequestException:
            return False, "Cannot reach the configured Ollama endpoint."
        except (ValueError, AttributeError):
            return False, "Ollama returned an invalid model list."
        finally:
            if response is not None:
                response.close()
        if not isinstance(models, list):
            return False, "Ollama returned an invalid model list."
        installed = {item.get("name", "") for item in models if isinstance(item, dict)}
        if self.model and self.model not in installed:
            return False, (
                f"Model '{self.model}' is not pulled. Run: ollama pull {self.model}"
            )
        return True, "ok"

    def generate(self, system: str, user: str, schema: dict) -> str:
        deadline = time.monotonic() + _timeout(CONFIG.ollama_timeout)
        # Structured output includes JSON keys and path/fix objects, so a
        # 750-token ceiling can truncate otherwise useful Llama responses.
        # The prompt/schema bound the report; this cap leaves room for its JSON.
        num_predict = min(max(1, CONFIG.ai_max_tokens), 8192)
        payload = {
            "model": self.model,
            "system": system,
            "prompt": user,
            "stream": True,
            "options": {"temperature": 0.1, "num_predict": num_predict,
                        "num_ctx": CONFIG.ollama_context_length},
        }
        if CONFIG.ollama_json_mode:
            payload["format"] = schema
        _check_request_budget(self, payload, num_predict)
        try:
            response = requests.post(
                f"{self.host}/api/generate", json=payload, stream=True,
                timeout=(5, _timeout(CONFIG.ollama_timeout)),
            )
        except requests.Timeout as exc:
            raise ProviderError(f"Ollama timed out after {CONFIG.ollama_timeout}s") from exc
        except requests.RequestException as exc:
            raise ProviderError("Ollama request failed.") from exc
        if response.status_code != 200:
            try:
                _response_excerpt(response)
            finally:
                response.close()
            raise ProviderError(f"Ollama returned HTTP {response.status_code}.")
        chunks: list[str] = []
        done_reason = None
        finished = False
        response_bytes = 0
        try:
            try:
                for line in response.iter_lines(chunk_size=512):
                    if time.monotonic() > deadline:
                        raise ProviderError('Ollama generation deadline exceeded.')
                    if not line:
                        continue
                    if isinstance(line, bytes):
                        response_bytes += len(line)
                        if response_bytes > _MAX_PROVIDER_RESPONSE_BYTES:
                            raise ProviderError("Ollama response exceeded the 1 MiB safety limit.")
                        line = line.decode("utf-8")
                    data = json.loads(line)
                    if not isinstance(data, dict):
                        raise ProviderError("Malformed Ollama stream: expected a JSON object.")
                    if data.get("error"):
                        raise ProviderError("Ollama reported a generation error.")
                    token = data.get("response", "")
                    if token:
                        if not isinstance(token, str):
                            raise ProviderError("Malformed Ollama stream: response token was not text.")
                        chunks.append(token)
                    if data.get("done"):
                        finished = True
                        done_reason = data.get("done_reason")
            except (ValueError, UnicodeDecodeError, AttributeError) as exc:
                raise ProviderError(f"Malformed Ollama stream: {exc}") from exc
        finally:
            response.close()
        if not finished:
            raise ProviderError("Ollama stream ended before generation completed.")
        if done_reason == "length":
            raise ProviderError(
                f"Ollama reached its {num_predict}-token output limit before finishing. "
                "Increase AI_MAX_TOKENS or reduce the analysis output size."
            )
        generated = "".join(chunks)
        if not generated.strip():
            raise ProviderError("Ollama returned an empty response.")
        return generated


# ---------------------------------------------------------------------------
# DeepSeek — hosted API, OpenAI-compatible
# ---------------------------------------------------------------------------
class HostedChatProvider(LLMProvider):
    """Chat completions transport with bounded responses and prompt schema validation."""

    request_options = {"response_format": {"type": "json_object"}}

    def available(self) -> tuple[bool, str]:
        if not self.api_key:
            return False, f"{self.name.upper()}_API_KEY is not set."
        return True, "ok"

    def generate(self, system: str, user: str, schema: dict) -> str:
        if not self.api_key:
            raise ProviderError(f'{self.label} is disabled without an API key.')
        # DeepSeek does not support Ollama's schema-constrained `format`, so the
        # schema is passed in the prompt and validated on the way back out.
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system + _schema_instruction(schema)},
                {"role": "user", "content": user},
            ],
            "temperature": 0.1,
            "max_tokens": CONFIG.ai_max_tokens,
            **self.request_options,
        }
        _check_request_budget(self, payload, payload["max_tokens"])
        try:
            response = requests.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                timeout=_timeout(CONFIG.ai_timeout),
                stream=True,
            )
        except requests.Timeout as exc:
            raise ProviderError(f"{self.label} timed out after {CONFIG.ai_timeout}s") from exc
        except requests.RequestException as exc:
            raise ProviderError(f"{self.label} request failed.") from exc
        try:
            if response.status_code == 401:
                raise ProviderError(f"{self.label} rejected the API key (HTTP 401).")
            if response.status_code != 200:
                _response_excerpt(response)
                raise ProviderError(
                    f"{self.label} returned HTTP {response.status_code}."
                )
            raw = _read_limited_body(response)
            try:
                data = json.loads(raw)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ProviderError(f"{self.label} returned invalid JSON.") from exc
            if self.name == "nvidia_mistral":
                choices = data.get("choices") if isinstance(data, dict) else None
                choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
                finish = choice.get("finish_reason")
                usage = data.get("usage", {}) if isinstance(data, dict) else {}
                usage = usage if isinstance(usage, dict) else {}
                tokens = usage.get("completion_tokens")
                logger.info("Mistral response: finish=%s completion_tokens=%s",
                            finish if finish in ("stop", "length", "tool_calls", "content_filter") else "unknown",
                            tokens if type(tokens) is int and 0 <= tokens <= 262144 else "unknown")
                if finish == "length":
                    raise ProviderError("Mistral completion reached its output token limit.")
            try:
                content = data["choices"][0]["message"]["content"]
            except (TypeError, KeyError, IndexError) as exc:
                raise ProviderError(f"{self.label} response did not contain a completion.") from exc
            if not isinstance(content, str) or not content.strip():
                raise ProviderError(f"{self.label} returned an empty or non-text completion.")
            return content
        finally:
            response.close()


class DeepSeekProvider(HostedChatProvider):
    """DeepSeek's OpenAI-compatible chat completions endpoint."""

    name = "deepseek"
    label = "DeepSeek"

    def __init__(
        self, api_key: str | None = None, base_url: str | None = None, model: str | None = None
    ) -> None:
        self.api_key = api_key or CONFIG.deepseek_api_key
        self.base_url = _endpoint(base_url or CONFIG.deepseek_base_url)
        self.model = model or CONFIG.deepseek_model

class NvidiaProvider(HostedChatProvider):
    name = "nvidia"
    label = "NVIDIA"
    request_options = {"chat_template_kwargs": {"enable_thinking": True, "medium_effort": True}}

    def __init__(self, model: str | None = None) -> None:
        self.api_key = CONFIG.nvidia_api_key
        self.base_url = "https://integrate.api.nvidia.com/v1"
        self.model = model or CONFIG.nvidia_model


class NvidiaMistralProvider(NvidiaProvider):
    """Mistral on NVIDIA, sharing the existing NVIDIA credential."""
    name = "nvidia_mistral"
    label = "Mistral Large 4 (NVIDIA)"
    request_options = {"reasoning_effort": "high"}

    def __init__(self, model: str | None = None) -> None:
        super().__init__(model=model or CONFIG.nvidia_mistral_model)

    def available(self) -> tuple[bool, str]:
        return (True, "ok") if self.api_key else (False, "NVIDIA_API_KEY is not set.")

    def generate(self, system: str, user: str, schema: dict) -> str:
        started = time.monotonic()
        try:
            return super().generate(system, user, schema)
        except ProviderError as exc:
            # Only fixed classifications cross the diagnostic boundary. Never log
            # exception text, prompts, response bodies, headers or credentials.
            cause = exc.__cause__
            if isinstance(cause, requests.Timeout):
                category = "timeout"
            elif isinstance(cause, requests.RequestException):
                category = "transport"
            else:
                category = "provider_response"
                for status in (400, 401, 402, 403, 408, 422, 429, 500, 502, 503, 504):
                    if str(exc) in (f"{self.label} returned HTTP {status}.",
                                    f"{self.label} rejected the API key (HTTP {status})."):
                        category = f"http_{status}"
                        break
                if str(exc) == "Mistral completion reached its output token limit.":
                    category = "output_limit"
            logger.warning(
                "Mistral generation failed: category=%s elapsed_seconds=%.1f input_bytes=%d",
                category, time.monotonic() - started,
                len(system.encode()) + len(user.encode()) + len(json.dumps(schema).encode()),
            )
            raise


def _schema_instruction(schema: dict) -> str:
    return (
        "\n\nRespond with a single JSON object and nothing else. "
        "It must validate against this JSON schema:\n"
        + json.dumps(schema, indent=2)
    )


# ---------------------------------------------------------------------------
# Provider resolution
# ---------------------------------------------------------------------------
_PROVIDERS: dict[str, type[LLMProvider]] = {
    "ollama": OllamaProvider,
    "deepseek": DeepSeekProvider,
    "nvidia": NvidiaProvider,
    "nvidia_mistral": NvidiaMistralProvider,
}

def _ai_setting(name: str, default: str = "") -> str:
    """Read an AI setting from the environment at call time.

    ``CONFIG`` is a frozen snapshot taken at import, so changing ``.env`` or
    ``AI_PROVIDER`` would otherwise have no effect until the process restarted.
    The provider switch has to be live, so it reads the environment directly —
    the same approach the authorisation gate uses.
    """
    return os.environ.get(name, default).strip()


# Defaults used when AI_MODEL is left blank, so switching providers needs no
# second edit.
_DEFAULT_MODELS = {"ollama": "llama3.1:8b", "deepseek": "deepseek-chat", "nvidia": "nvidia/nemotron-3-ultra-550b-a55b", "nvidia_mistral": "mistralai/mistral-large-4-1t-a52b"}


def resolve_provider(name: str | None = None) -> LLMProvider:
    """Build the configured provider, honouring an ``AI_MODEL`` provider prefix.

    ``AI_MODEL=llama3.1:8b``  -> that model on the configured provider.
    ``AI_MODEL=ollama/llama3.1:8b`` -> pins the provider too.
    """
    provider_name = (name or _ai_setting("AI_PROVIDER", "ollama") or "ollama").strip().lower()
    if _ai_setting('AI_FALLBACK_PROVIDER', 'none').lower() != 'none':
        raise Unavailable('Provider fallback is disabled; select AI_PROVIDER explicitly.')
    model_override: str | None = None

    ai_model = _ai_setting("AI_MODEL")
    if "/" in ai_model:
        head, _, tail = ai_model.partition("/")
        if head.lower() in _PROVIDERS:
            if head.lower() in {'deepseek', 'nvidia', 'nvidia_mistral'} and provider_name != head.lower():
                raise Unavailable(f'Cloud processing requires explicit AI_PROVIDER={head.lower()}.')
            provider_name = head.lower()
            model_override = tail or None
        else:
            # A model tag like "library/llama3.1:8b" — not a provider prefix.
            model_override = ai_model
    elif ai_model:
        model_override = ai_model

    provider_cls = _PROVIDERS.get(provider_name)
    if provider_cls is None:
        raise Unavailable(
            f"Unknown AI_PROVIDER '{provider_name}'. Use one of: {', '.join(_PROVIDERS)}"
        )

    if model_override:
        return provider_cls(model=model_override)
    return provider_cls(model=_ai_setting(f"{provider_name.upper()}_MODEL") or _DEFAULT_MODELS[provider_name])


def provider_status() -> dict:
    """Human-readable status of the configured provider, for the CLI and UI."""
    try:
        provider = resolve_provider()
    except Unavailable as exc:
        return {"provider": None, "usable": False, "reason": str(exc)}
    usable, reason = provider.available()
    model = getattr(provider, "model", "?")
    return {"provider": provider.name, "model": model, "usable": usable, "reason": reason}


def resolve_selection(name):
    """Explicit request choice, without changing process settings or legacy resolution."""
    if name not in _PROVIDERS:
        raise Unavailable("Select ollama, deepseek, nvidia or nvidia_mistral.")
    # Provider-specific models avoid applying a global model from the other provider.
    model = _ai_setting(f"{name.upper()}_MODEL") or _DEFAULT_MODELS[name]
    return _PROVIDERS[name](model=model)
