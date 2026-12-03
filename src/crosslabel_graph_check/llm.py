"""Pluggable LLM adapters. Remote adapters share one grounding prompt.

``demo`` returns a string the caller already chose. It does not read the
network and it does not invent a summary of its own.
"""

from __future__ import annotations

import os
from typing import Any, Mapping, Protocol

import httpx

from .errors import ConfigError, LlmError
from .http_retry import request_with_retry

_CONSTRAINT = (
    "You answer strictly from the retrieved source. "
    "Use only facts that appear in the source. "
    "Do not add names, numbers, dates, or claims the source does not state. "
    "If the source does not support an answer, say that the source does not say."
)


class Llm(Protocol):
    name: str

    def complete(self, *, source_text: str, instruction: str) -> str:
        """Return the model text. The workflow treats this string as final."""


def grounded_user_text(source_text: str, instruction: str) -> str:
    return f"Source:\n{source_text.strip()}\n\nTask:\n{instruction.strip()}"


def _sleep_for(explicit: Any) -> Any:
    if explicit is not None:
        return explicit
    import time

    return time.sleep


class DemoLlm:
    """Deterministic offline adapter. ``name`` is ``demo``."""

    name = "demo"

    def __init__(self, output: str) -> None:
        self._output = output

    def complete(self, *, source_text: str, instruction: str) -> str:
        del source_text, instruction
        return self._output


class OpenAiLlm:
    name = "openai"

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        timeout: float = 60.0,
        max_retries: int = 2,
        transport: httpx.BaseTransport | None = None,
        sleep: Any = None,
        azure_endpoint: str | None = None,
        azure_deployment: str | None = None,
        azure_api_version: str = "2024-10-21",
    ) -> None:
        if not api_key:
            raise ConfigError("OPENAI_API_KEY or AZURE_OPENAI_API_KEY is required")
        self.model = model
        self._api_key = api_key
        self._azure_endpoint = azure_endpoint.rstrip("/") if azure_endpoint else None
        self._azure_deployment = azure_deployment
        self._azure_api_version = azure_api_version
        self._max_retries = max_retries
        self._sleep = _sleep_for(sleep)
        self._client = httpx.Client(timeout=timeout, transport=transport, base_url=base_url.rstrip("/"))

    def complete(self, *, source_text: str, instruction: str) -> str:
        body = {
            "messages": [
                {"role": "system", "content": _CONSTRAINT},
                {"role": "user", "content": grounded_user_text(source_text, instruction)},
            ],
            "temperature": 0,
        }
        if self._azure_endpoint:
            if not self._azure_deployment:
                raise ConfigError("AZURE_OPENAI_DEPLOYMENT is required when AZURE_OPENAI_ENDPOINT is set")
            url = (
                f"{self._azure_endpoint}/openai/deployments/{self._azure_deployment}"
                f"/chat/completions?api-version={self._azure_api_version}"
            )
            headers = {"api-key": self._api_key}
        else:
            url = "/chat/completions"
            body["model"] = self.model
            headers = {"Authorization": f"Bearer {self._api_key}"}
        payload = self._post(url, headers, body)
        try:
            return str(payload["choices"][0]["message"]["content"]).strip()
        except (KeyError, IndexError, TypeError) as exc:
            raise LlmError(f"OpenAI response did not include message content: {payload!r}"[:500]) from exc

    def _post(self, url: str, headers: dict[str, str], body: dict[str, Any]) -> dict[str, Any]:
        response = request_with_retry(
            self._client,
            "POST",
            url,
            max_retries=self._max_retries,
            sleep=self._sleep,
            headers=headers,
            json=body,
        )
        if response.status_code >= 400:
            raise LlmError(f"OpenAI HTTP {response.status_code}: {response.text[:300]}")
        return response.json()


class AnthropicLlm:
    name = "anthropic"

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        base_url: str = "https://api.anthropic.com",
        timeout: float = 60.0,
        max_retries: int = 2,
        transport: httpx.BaseTransport | None = None,
        sleep: Any = None,
    ) -> None:
        if not api_key:
            raise ConfigError("ANTHROPIC_API_KEY is required")
        self.model = model
        self._api_key = api_key
        self._max_retries = max_retries
        self._sleep = _sleep_for(sleep)
        self._client = httpx.Client(timeout=timeout, transport=transport, base_url=base_url.rstrip("/"))

    def complete(self, *, source_text: str, instruction: str) -> str:
        body = {
            "model": self.model,
            "max_tokens": 1024,
            "temperature": 0,
            "system": _CONSTRAINT,
            "messages": [{"role": "user", "content": grounded_user_text(source_text, instruction)}],
        }
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
        }
        response = request_with_retry(
            self._client,
            "POST",
            "/v1/messages",
            max_retries=self._max_retries,
            sleep=self._sleep,
            headers=headers,
            json=body,
        )
        if response.status_code >= 400:
            raise LlmError(f"Anthropic HTTP {response.status_code}: {response.text[:300]}")
        payload = response.json()
        try:
            return str(payload["content"][0]["text"]).strip()
        except (KeyError, IndexError, TypeError) as exc:
            raise LlmError(f"Anthropic response did not include text: {payload!r}"[:500]) from exc


class GeminiLlm:
    name = "gemini"

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        timeout: float = 60.0,
        max_retries: int = 2,
        transport: httpx.BaseTransport | None = None,
        sleep: Any = None,
    ) -> None:
        if not api_key:
            raise ConfigError("GEMINI_API_KEY is required")
        self.model = model
        self._api_key = api_key
        self._max_retries = max_retries
        self._sleep = _sleep_for(sleep)
        self._client = httpx.Client(timeout=timeout, transport=transport, base_url=base_url.rstrip("/"))

    def complete(self, *, source_text: str, instruction: str) -> str:
        body = {
            "systemInstruction": {"parts": [{"text": _CONSTRAINT}]},
            "contents": [{"role": "user", "parts": [{"text": grounded_user_text(source_text, instruction)}]}],
            "generationConfig": {"temperature": 0},
        }
        response = request_with_retry(
            self._client,
            "POST",
            f"/models/{self.model}:generateContent",
            max_retries=self._max_retries,
            sleep=self._sleep,
            headers={"x-goog-api-key": self._api_key},
            json=body,
        )
        if response.status_code >= 400:
            raise LlmError(f"Gemini HTTP {response.status_code}: {response.text[:300]}")
        payload = response.json()
        try:
            return str(payload["candidates"][0]["content"]["parts"][0]["text"]).strip()
        except (KeyError, IndexError, TypeError) as exc:
            raise LlmError(f"Gemini response did not include text: {payload!r}"[:500]) from exc


def llm_from_env(provider: str, env: Mapping[str, str] | None = None, **kwargs: Any) -> Llm:
    """Build an adapter from environment variables. ``demo`` needs a ``output=`` kwarg."""
    env = os.environ if env is None else env
    name = provider.strip().lower()
    if name == "demo":
        if "output" not in kwargs:
            raise ConfigError("the demo adapter needs a prepared output string")
        return DemoLlm(kwargs["output"])
    if name == "openai":
        azure = env.get("AZURE_OPENAI_ENDPOINT", "").strip() or None
        key = (env.get("AZURE_OPENAI_API_KEY") or env.get("OPENAI_API_KEY") or "").strip()
        return OpenAiLlm(
            api_key=key,
            model=env.get("OPENAI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini",
            base_url=env.get("OPENAI_BASE_URL", "https://api.openai.com/v1").strip(),
            azure_endpoint=azure,
            azure_deployment=env.get("AZURE_OPENAI_DEPLOYMENT", "").strip() or None,
            azure_api_version=env.get("AZURE_OPENAI_API_VERSION", "2024-10-21").strip(),
            transport=kwargs.get("transport"),
            sleep=kwargs.get("sleep"),
        )
    if name == "anthropic":
        return AnthropicLlm(
            api_key=env.get("ANTHROPIC_API_KEY", "").strip(),
            model=env.get("ANTHROPIC_MODEL", "claude-sonnet-4-5").strip() or "claude-sonnet-4-5",
            base_url=env.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").strip(),
            transport=kwargs.get("transport"),
            sleep=kwargs.get("sleep"),
        )
    if name == "gemini":
        return GeminiLlm(
            api_key=env.get("GEMINI_API_KEY", "").strip(),
            model=env.get("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite",
            base_url=env.get("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta").strip(),
            transport=kwargs.get("transport"),
            sleep=kwargs.get("sleep"),
        )
    raise ConfigError(f"unknown LLM provider {provider!r}; use demo, openai, anthropic, or gemini")
