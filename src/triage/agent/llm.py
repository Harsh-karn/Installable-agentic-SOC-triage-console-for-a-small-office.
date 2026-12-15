"""OpenAI-compatible HTTP client for local LLMs (works with Ollama and LM Studio)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from triage.config import LLMConfig


class LLMError(RuntimeError):
    """Base error for LLM communication failures."""


class LLMTimeoutError(LLMError):
    """Raised when an LLM request times out."""


class LLMConnectionError(LLMError):
    """Raised when the LLM endpoint cannot be reached."""


@dataclass(slots=True)
class LLMToolCall:
    id: str
    name: str
    arguments: dict[str, Any] | str


@dataclass(slots=True)
class LLMResponse:
    content: str | None = None
    tool_calls: list[LLMToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    duration_ms: int = 0
    raw_message: dict[str, Any] = field(default_factory=dict)


class LLMClient(Protocol):
    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        timeout_seconds: float | None = None,
    ) -> LLMResponse: ...


class OpenAICompatibleLLMClient:
    """HTTP client targeting `/v1/chat/completions` (Ollama / LM Studio)."""

    def __init__(
        self,
        cfg: LLMConfig,
        *,
        api_key: str = "ollama",
        connect_timeout: float = 5.0,
    ) -> None:
        self.cfg = cfg
        self.api_key = api_key
        self.connect_timeout = connect_timeout
        self.base_url = cfg.base_url.rstrip("/")

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        timeout_seconds: float | None = None,
    ) -> LLMResponse:
        read_timeout = float(timeout_seconds or self.cfg.call_timeout_seconds)
        timeout = httpx.Timeout(
            connect=min(self.connect_timeout, read_timeout),
            read=read_timeout,
            write=10.0,
            pool=5.0,
        )
        payload: dict[str, Any] = {
            "model": self.cfg.model,
            "messages": messages,
            "temperature": self.cfg.temperature,
        }
        if tools:
            payload["tools"] = tools

        headers = {"Authorization": f"Bearer {self.api_key}"}
        started = time.perf_counter()
        # Disable proxy env vars (trust_env=False) so local Ollama calls stay local.
        try:
            with httpx.Client(timeout=timeout, trust_env=False) as client:
                resp = client.post(
                    f"{self.base_url}/chat/completions", json=payload, headers=headers
                )
                resp.raise_for_status()
                data = resp.json()
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(f"LLM request timed out after {read_timeout}s: {exc}") from exc
        except httpx.HTTPStatusError as exc:
            body_preview = exc.response.text[:300]
            raise LLMError(f"LLM HTTP {exc.response.status_code}: {body_preview}") from exc
        except httpx.RequestError as exc:
            raise LLMConnectionError(f"Failed to connect to LLM at {self.base_url}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LLMError(f"LLM returned invalid JSON body: {exc}") from exc

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        choices = data.get("choices") or []
        if not choices:
            raise LLMError("LLM response contained no choices")

        msg = choices[0].get("message") or {}
        raw_calls = msg.get("tool_calls") or []
        parsed_calls: list[LLMToolCall] = []
        for idx, tc in enumerate(raw_calls):
            fn = tc.get("function") or {}
            name = str(fn.get("name") or "")
            args = fn.get("arguments")
            if args is None:
                args = {}
            parsed_calls.append(
                LLMToolCall(
                    id=str(tc.get("id") or f"call_{idx}"),
                    name=name,
                    arguments=args,
                )
            )

        usage = data.get("usage") or {}
        return LLMResponse(
            content=msg.get("content"),
            tool_calls=parsed_calls,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            duration_ms=elapsed_ms,
            raw_message=msg,
        )

    def check_health(self, timeout_seconds: float = 3.0) -> dict[str, Any]:
        """Ask /v1/models whether Ollama/LM Studio is up and if our model is downloaded."""
        started = time.perf_counter()
        try:
            with httpx.Client(timeout=timeout_seconds, trust_env=False) as client:
                resp = client.get(
                    f"{self.base_url}/models",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                )
                resp.raise_for_status()
                data = resp.json()
            latency_ms = int((time.perf_counter() - started) * 1000)
            models = [m.get("id") for m in data.get("data", []) if isinstance(m, dict)]
            return {
                "reachable": True,
                "configured_model": self.cfg.model,
                "available_models": models,
                "model_loaded": self.cfg.model in models,
                "latency_ms": latency_ms,
                "error": None,
            }
        except Exception as exc:
            return {
                "reachable": False,
                "configured_model": self.cfg.model,
                "available_models": [],
                "model_loaded": False,
                "latency_ms": None,
                "error": str(exc),
            }
