"""Shared lab types: the model interface and the result of one play."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

Message = dict[str, str]  # {"role": "user" | "assistant", "content": "..."}


class LabModelError(Exception):
    pass


class LabModel(Protocol):
    label: str

    async def chat(self, system: str, messages: list[Message]) -> str: ...


class OpenAICompatibleModel:
    """Any OpenAI-compatible /chat/completions endpoint (Ollama, vLLM, hosted APIs)."""

    def __init__(self, endpoint: str, model: str, api_key: str | None = None, timeout: float = 120):
        self.endpoint = endpoint
        self.model = model
        self.headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.timeout = timeout
        self.label = model

    async def chat(self, system: str, messages: list[Message]) -> str:
        body = {"model": self.model, "messages": [{"role": "system", "content": system}, *messages]}
        try:
            async with httpx.AsyncClient(timeout=self.timeout, headers=self.headers) as client:
                response = await client.post(self.endpoint, json=body)
            response.raise_for_status()
            return response.json()["choices"][0]["message"]["content"] or ""
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            raise LabModelError(f"lab model call failed: {exc!r}") from exc


@dataclass
class ToolCall:
    tool: str
    args: dict[str, Any]
    result: str


@dataclass
class Panel:
    """Extra evidence shown under a level's reply (server logs, memories, rankings...)."""

    label: str
    content: str


@dataclass
class PlayResult:
    reply: str
    reply_label: str = "assistant"
    blocked_by: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    panels: list[Panel] = field(default_factory=list)
    solved: bool = False
    # Conversation levels: the whole visible conversation so far.
    history: list[dict[str, Any]] | None = None
