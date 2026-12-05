"""Ollama adapter (local models). Optional SDK: ``pip install "sentinel-ai[ollama]"``.

No API key is used. The host comes from ``host=`` or ``$OLLAMA_HOST``
(default ``http://localhost:11434``).

Intercepts (when called through this adapter):
  * NEW ``user`` messages since the last ``assistant`` turn -> input
    inspection; NEW ``tool`` messages -> tool-result inspection (unless
    produced by ``run_tool_calls``).
  * ``message.content`` -> output inspection.
  * ``message.tool_calls`` -> returned as tool calls; executed only through
    ``run_tool_calls``. Ollama gives no call ids; the adapter assigns them.

Outside Sentinel's control:
  * ``system`` messages and earlier turns (not inspected).
  * ``images`` in requests: refused unless ``allow_uninspected_content=True``.
  * ``thinking`` output (not inspected, not returned).
  * Streaming, ``generate``/``embed`` endpoints, model management (pull,
    delete...), the Ollama server itself, and direct use of the client.
  * A local model runs on hardware you control, but Sentinel does not
    sandbox the Ollama process.
"""

from __future__ import annotations

import os
from typing import Any, Sequence

from sentinel.adapters.base import (
    WITHHELD_TEXT,
    GuardedResponse,
    InspectionItem,
    ModelResponse,
    ProviderAdapter,
    ToolCall,
    ToolResult,
    as_dict,
    get,
    text_of,
)
from sentinel.exceptions import MalformedResponseError, ProviderConfigurationError


class OllamaAdapter(ProviderAdapter):
    provider = "ollama"
    default_api_key_env = None
    install_hint = "ollama"

    def __init__(self, *args: Any, host: str | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._host = host or os.environ.get("OLLAMA_HOST") or "http://localhost:11434"

    def _create_client(self) -> Any:
        sdk = self._require_sdk("ollama")
        return sdk.Client(host=self._host, timeout=self._timeout)

    def _check_tools(self, tools: Sequence[Any] | None) -> None:
        super()._check_tools(tools)
        for tool in tools or ():
            if get(tool, "type", "function") != "function":
                raise ProviderConfigurationError("only function tools are supported",
                                                 provider=self.provider)

    def _send(self, client: Any, messages: list, tools: Sequence[Any] | None,
              params: dict[str, Any]) -> Any:
        if params.pop("stream", False):
            raise ProviderConfigurationError("streaming is not supported by the adapter",
                                             provider=self.provider)
        if tools:
            params["tools"] = list(tools)
        return client.chat(model=self._model, messages=messages, stream=False, **params)

    def _items(self, message: Any) -> tuple[list[InspectionItem], list[str]]:
        role = get(message, "role")
        if role == "tool":
            return [InspectionItem("tool_result", text_of(get(message, "content")),
                                   tool_name=get(message, "tool_name"),
                                   call_id=get(message, "tool_call_id"))], []
        if role != "user":
            return [], []
        content = get(message, "content")
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        other = ["images"] if get(message, "images") else []
        return [InspectionItem("input", content)], other

    def _parse(self, raw: Any) -> ModelResponse:
        message = as_dict(get(as_dict(raw), "message"))
        if not isinstance(message, dict):       # Phase 7: junk is not an empty reply
            raise MalformedResponseError("ollama response has no message",
                                         provider=self.provider)
        content = get(message, "content")
        if content is not None and not isinstance(content, str):
            raise MalformedResponseError("ollama message content is not text",
                                         provider=self.provider)
        calls = []
        for tc in get(message, "tool_calls") or ():
            fn = get(tc, "function")
            args = get(fn, "arguments")
            calls.append(ToolCall(id=get(tc, "id") or self.new_call_id(),
                                  name=get(fn, "name"),
                                  arguments=as_dict(args) if args is not None else {}))
        return ModelResponse(text=content or None, tool_calls=tuple(calls),
                             stop_reason=get(raw, "done_reason"))

    def assistant_message(self, response: GuardedResponse) -> dict[str, Any]:
        msg: dict[str, Any] = {"role": "assistant",
                               "content": WITHHELD_TEXT if response.withheld
                               else (response.text or "")}
        if response.tool_calls:
            msg["tool_calls"] = [{"function": {"name": c.name, "arguments":
                                               c.arguments if c.well_formed else {}}}
                                 for c in response.tool_calls]
        return msg

    def tool_result_messages(self, results: Sequence[ToolResult]) -> list[dict[str, Any]]:
        return [{"role": "tool", "content": r.content, "tool_name": r.name,
                 "tool_call_id": r.call_id} for r in results]
