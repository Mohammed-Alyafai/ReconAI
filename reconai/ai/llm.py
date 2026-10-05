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
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

import requests

from reconai.core.config import CONFIG
from reconai.core.models import ScanResult

logger = logging.getLogger(__name__)


class ProviderError(RuntimeError):
    """Raised when a provider is unreachable, unauthenticated, or times out."""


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
        self.host = (host or CONFIG.ollama_host).rstrip("/")
        self.model = model or CONFIG.ollama_model

    def available(self) -> tuple[bool, str]:
        try:
            response = requests.get(f"{self.host}/api/tags", timeout=5)
            if response.status_code != 200:
                return False, f"Ollama returned HTTP {response.status_code}"
        except requests.RequestException as exc:
            return False, f"Cannot reach Ollama at {self.host} ({exc})"
        if self.model and self.model not in self._installed():
            return False, (
                f"Model '{self.model}' is not pulled. Run: ollama pull {self.model}"
            )
        return True, "ok"

    def _installed(self) -> set[str]:
        try:
            data = requests.get(f"{self.host}/api/tags", timeout=5).json()
        except (requests.RequestException, ValueError):
            return set()
        return {m.get("name", "") for m in data.get("models", [])}

    def generate(self, system: str, user: str, schema: dict) -> str:
        payload = {
            "model": self.model,
            "system": system,
            "prompt": user,
            "stream": False,
            "options": {"temperature": 0.1, "num_predict": CONFIG.ai_max_tokens},
        }
        if CONFIG.ollama_json_mode:
            payload["format"] = schema
        try:
            response = requests.post(
                f"{self.host}/api/generate", json=payload, timeout=CONFIG.ai_timeout
            )
        except requests.Timeout as exc:
            raise ProviderError(f"Ollama timed out after {CONFIG.ai_timeout}s") from exc
        except requests.RequestException as exc:
            raise ProviderError(f"Ollama request failed: {exc}") from exc
        if response.status_code != 200:
            raise ProviderError(f"Ollama returned HTTP {response.status_code}: {response.text[:200]}")
        try:
            return response.json()["response"]
        except (ValueError, KeyError) as exc:
            raise ProviderError(f"Malformed Ollama response: {exc}") from exc


# ---------------------------------------------------------------------------
# DeepSeek — hosted API, OpenAI-compatible
# ---------------------------------------------------------------------------
class DeepSeekProvider(LLMProvider):
    """DeepSeek's OpenAI-compatible chat completions endpoint."""

    name = "deepseek"

    def __init__(
        self, api_key: str | None = None, base_url: str | None = None, model: str | None = None
    ) -> None:
        self.api_key = api_key or CONFIG.deepseek_api_key
        self.base_url = (base_url or CONFIG.deepseek_base_url).rstrip("/")
        self.model = model or CONFIG.deepseek_model

    def available(self) -> tuple[bool, str]:
        if not self.api_key:
            return False, "DEEPSEEK_API_KEY is not set."
        return True, "ok"

    def generate(self, system: str, user: str, schema: dict) -> str:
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
            "response_format": {"type": "json_object"},
        }
        try:
            response = requests.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                timeout=CONFIG.ai_timeout,
            )
        except requests.Timeout as exc:
            raise ProviderError(f"DeepSeek timed out after {CONFIG.ai_timeout}s") from exc
        except requests.RequestException as exc:
            raise ProviderError(f"DeepSeek request failed: {exc}") from exc
        if response.status_code == 401:
            raise ProviderError("DeepSeek rejected the API key (HTTP 401).")
        if response.status_code != 200:
            raise ProviderError(
                f"DeepSeek returned HTTP {response.status_code}: {response.text[:200]}"
            )
        try:
            return response.json()["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError) as exc:
            raise ProviderError(f"Malformed DeepSeek response: {exc}") from exc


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
_DEFAULT_MODELS = {"ollama": "qwen3:8b", "deepseek": "deepseek-chat"}


def resolve_provider(name: str | None = None) -> LLMProvider:
    """Build the configured provider, honouring an ``AI_MODEL`` provider prefix.

    ``AI_MODEL=qwen3:14b``  -> that model on the configured provider.
    ``AI_MODEL=ollama/qwen3:14b`` -> pins the provider too.
    """
    provider_name = (name or _ai_setting("AI_PROVIDER", "ollama") or "ollama").strip().lower()
    model_override: str | None = None

    ai_model = _ai_setting("AI_MODEL")
    if "/" in ai_model:
        head, _, tail = ai_model.partition("/")
        if head.lower() in _PROVIDERS:
            provider_name = head.lower()
            model_override = tail or None
        else:
            # A model tag like "library/qwen3:8b" — not a provider prefix.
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
    if provider_cls is OllamaProvider:
        return OllamaProvider(model=_ai_setting("OLLAMA_MODEL") or _DEFAULT_MODELS["ollama"])
    return DeepSeekProvider(model=_ai_setting("DEEPSEEK_MODEL") or _DEFAULT_MODELS["deepseek"])


def provider_status() -> dict:
    """Human-readable status of the configured provider, for the CLI and UI."""
    try:
        provider = resolve_provider()
    except Unavailable as exc:
        return {"provider": None, "usable": False, "reason": str(exc)}
    usable, reason = provider.available()
    model = getattr(provider, "model", "?")
    return {"provider": provider.name, "model": model, "usable": usable, "reason": reason}
