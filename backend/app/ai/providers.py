"""AI providers: Anthropic (official SDK), OpenAI and Google Gemini (REST via httpx).

Each provider takes a system prompt, a user prompt and a JSON schema, and returns the parsed JSON object.
Structured output is requested from every provider, and the result is still validated by the caller.
Timeouts, bounded retries on 429/5xx/network errors, and refusals are handled here; API keys are never logged.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from typing import Any

import httpx

from app.config import get_settings
from app.services.log_redaction import redact_text

AI_PROVIDERS = ("anthropic", "openai", "gemini")


class AIError(Exception):
    def __init__(self, message: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.retryable = retryable


class AINotConfigured(AIError):
    pass


# --------------------------------------------------------------------------- test hooks

_http_transport: httpx.BaseTransport | None = None
_sleep: Callable[[float], None] = time.sleep


def set_http_transport(transport: httpx.BaseTransport | None) -> None:
    """Tests route OpenAI/Gemini HTTP calls through an ``httpx.MockTransport``."""
    global _http_transport
    _http_transport = transport


def _default_anthropic_client(api_key: str, timeout: float, max_retries: int) -> Any:
    import anthropic

    return anthropic.Anthropic(api_key=api_key, timeout=timeout, max_retries=max_retries)


anthropic_client_factory: Callable[[str, float, int], Any] = _default_anthropic_client


# --------------------------------------------------------------------------- helpers


def parse_json_text(text: str) -> dict[str, Any]:
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AIError("The AI provider returned invalid JSON.") from exc
    if not isinstance(parsed, dict):
        raise AIError("The AI provider returned an unexpected JSON shape.")
    return parsed


def _http_post(url: str, *, headers: dict[str, str], body: dict[str, Any], provider: str) -> dict[str, Any]:
    s = get_settings()
    attempts = max(1, s.ai_max_retries + 1)
    last_error = ""
    with httpx.Client(
        timeout=s.ai_timeout_seconds, transport=_http_transport, follow_redirects=False
    ) as client:
        for attempt in range(attempts):
            try:
                response = client.post(url, headers=headers, json=body)
            except httpx.TimeoutException:
                last_error = "timed out"
            except httpx.HTTPError as exc:
                last_error = type(exc).__name__
            else:
                if response.status_code < 300:
                    try:
                        payload = response.json()
                    except ValueError as exc:
                        raise AIError(f"{provider} returned a non-JSON response.") from exc
                    if not isinstance(payload, dict):
                        raise AIError(f"{provider} returned an unexpected response.")
                    return payload
                if response.status_code in (401, 403):
                    raise AIError(f"{provider} rejected the API key (HTTP {response.status_code}).")
                if response.status_code not in (408, 409, 429) and response.status_code < 500:
                    raise AIError(
                        f"{provider} rejected the request (HTTP {response.status_code}): "
                        + redact_text(response.text[:300])
                    )
                last_error = f"HTTP {response.status_code}"
            if attempt + 1 < attempts:
                _sleep(min(8.0, 1.5 * 2**attempt))
    raise AIError(f"{provider} is unavailable ({last_error}). Try again later.", retryable=True)


# --------------------------------------------------------------------------- providers


class Provider:
    name = "base"
    model = ""

    def complete(self, system: str, user: str, schema: dict[str, Any], schema_name: str) -> dict[str, Any]:
        raise NotImplementedError


class AnthropicProvider(Provider):
    name = "anthropic"

    def __init__(self) -> None:
        self.model = get_settings().anthropic_model

    def complete(self, system: str, user: str, schema: dict[str, Any], schema_name: str) -> dict[str, Any]:
        import anthropic

        s = get_settings()
        client = anthropic_client_factory(s.anthropic_api_key or "", s.ai_timeout_seconds, s.ai_max_retries)
        kwargs: dict[str, Any] = {
            "model": s.anthropic_model,
            "max_tokens": s.ai_max_output_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {"format": {"type": "json_schema", "schema": schema}, "effort": "medium"},
        }
        try:
            if s.anthropic_refusal_fallback:
                # Server-side refusal fallback: if the model declines, the API retries on a fallback model.
                response = client.beta.messages.create(
                    betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs
                )
            else:
                response = client.messages.create(**kwargs)
        except anthropic.AuthenticationError as exc:
            raise AIError("Anthropic rejected the API key.") from exc
        except anthropic.PermissionDeniedError as exc:
            raise AIError("The Anthropic API key is not allowed to use this model.") from exc
        except anthropic.RateLimitError as exc:
            raise AIError("Anthropic rate limit reached. Try again later.", retryable=True) from exc
        except anthropic.BadRequestError as exc:
            raise AIError("Anthropic rejected the request: " + redact_text(str(exc)[:300])) from exc
        except anthropic.APIStatusError as exc:
            raise AIError(
                f"Anthropic API error (HTTP {exc.status_code}).", retryable=exc.status_code >= 500
            ) from exc
        except (anthropic.APITimeoutError, anthropic.APIConnectionError) as exc:
            raise AIError("Could not reach Anthropic (network error or timeout).", retryable=True) from exc
        stop = getattr(response, "stop_reason", None)
        if stop == "refusal":
            raise AIError("Anthropic declined to answer this request.")
        if stop == "max_tokens":
            raise AIError("Anthropic stopped before finishing (output token limit).")
        text = "".join(getattr(b, "text", "") for b in response.content if getattr(b, "type", "") == "text")
        return parse_json_text(text)


class OpenAIProvider(Provider):
    name = "openai"

    def __init__(self) -> None:
        self.model = get_settings().openai_model

    def complete(self, system: str, user: str, schema: dict[str, Any], schema_name: str) -> dict[str, Any]:
        s = get_settings()
        body = {
            "model": s.openai_model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": schema_name, "strict": True, "schema": schema},
            },
            "max_completion_tokens": s.ai_max_output_tokens,
        }
        payload = _http_post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {s.openai_api_key}"},
            body=body,
            provider="OpenAI",
        )
        try:
            choice = payload["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise AIError("OpenAI returned an unexpected response.") from exc
        if message.get("refusal"):
            raise AIError("OpenAI declined to answer this request.")
        if choice.get("finish_reason") == "length":
            raise AIError("OpenAI stopped before finishing (output token limit).")
        return parse_json_text(str(message.get("content") or ""))


def _gemini_schema(schema: Any) -> Any:
    """Gemini's responseSchema is an OpenAPI subset: no additionalProperties."""
    if isinstance(schema, dict):
        return {k: _gemini_schema(v) for k, v in schema.items() if k != "additionalProperties"}
    if isinstance(schema, list):
        return [_gemini_schema(v) for v in schema]
    return schema


class GeminiProvider(Provider):
    name = "gemini"

    def __init__(self) -> None:
        self.model = get_settings().gemini_model

    def complete(self, system: str, user: str, schema: dict[str, Any], schema_name: str) -> dict[str, Any]:
        s = get_settings()
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": _gemini_schema(schema),
                "maxOutputTokens": s.ai_max_output_tokens,
            },
        }
        payload = _http_post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{s.gemini_model}:generateContent",
            headers={"x-goog-api-key": s.gemini_api_key or ""},
            body=body,
            provider="Gemini",
        )
        try:
            candidate = payload["candidates"][0]
        except (KeyError, IndexError, TypeError) as exc:
            if (payload.get("promptFeedback") or {}).get("blockReason"):
                raise AIError("Gemini declined to answer this request.") from exc
            raise AIError("Gemini returned an unexpected response.") from exc
        if candidate.get("finishReason") == "MAX_TOKENS":
            raise AIError("Gemini stopped before finishing (output token limit).")
        if candidate.get("finishReason") in ("SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT"):
            raise AIError("Gemini declined to answer this request.")
        parts = (candidate.get("content") or {}).get("parts") or []
        return parse_json_text("".join(str(p.get("text", "")) for p in parts))


_PROVIDERS: dict[str, type[Provider]] = {
    "anthropic": AnthropicProvider,
    "openai": OpenAIProvider,
    "gemini": GeminiProvider,
}


def configured_providers() -> list[str]:
    s = get_settings()
    keys = {"anthropic": s.anthropic_api_key, "openai": s.openai_api_key, "gemini": s.gemini_api_key}
    return [name for name in AI_PROVIDERS if keys[name]]


def provider_status() -> dict[str, Any]:
    s = get_settings()
    configured = configured_providers()
    active = None
    if s.ai_provider == "auto":
        active = configured[0] if configured else None
    elif s.ai_provider != "none" and s.ai_provider in configured:
        active = s.ai_provider
    models = {"anthropic": s.anthropic_model, "openai": s.openai_model, "gemini": s.gemini_model}
    if active:
        message = f"AI features use {active} ({models[active]})."
    elif s.ai_provider == "none":
        message = "AI is switched off on this server (AI_PROVIDER=none)."
    elif s.ai_provider != "auto":
        message = f"AI_PROVIDER={s.ai_provider} but no API key is configured for it."
    else:
        message = "No AI provider is configured. Set ANTHROPIC_API_KEY, OPENAI_API_KEY or GEMINI_API_KEY."
    return {
        "configured": active is not None,
        "provider": active,
        "model": models.get(active or ""),
        "available_providers": configured,
        "message": message,
    }


def get_provider() -> Provider:
    status = provider_status()
    if not status["configured"]:
        raise AINotConfigured(status["message"])
    return _PROVIDERS[status["provider"]]()
