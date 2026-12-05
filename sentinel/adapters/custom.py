"""Custom provider adapter: supervise any model you can call from Python.

You supply one function, ``call(messages, tools, **params)``, that talks to
your model and returns a response in Sentinel's neutral format::

    {"text": "...",                                    # optional
     "tool_calls": [{"id": "...", "name": "...", "arguments": {...}}]}   # optional

(or a :class:`~sentinel.adapters.base.ModelResponse`). Messages use the same
neutral format: ``{"role": "user"|"assistant"|"tool", "content": "...",
"tool_call_id": ..., "name": ...}``.

Intercepts / outside control: identical to the other adapters (see
SECURITY.md, "Provider adapters"). Sentinel cannot see what your ``call``
function does internally - if it executes tools itself, Sentinel cannot
authorize them. It should only talk to the model.
"""

from __future__ import annotations

from typing import Any, Callable, Sequence

from sentinel.adapters.base import (
    WITHHELD_TEXT,
    GuardedResponse,
    InspectionItem,
    ModelResponse,
    ProviderAdapter,
    ToolCall,
    ToolResult,
    get,
    text_of,
)
from sentinel.exceptions import MalformedResponseError, ProviderConfigurationError


class CustomAdapter(ProviderAdapter):
    provider = "custom"
    default_api_key_env = None

    def __init__(self, sentinel: Any, call: Callable[..., Any], *,
                 model: str = "custom", name: str = "custom", **kwargs: Any) -> None:
        if not callable(call):
            raise ProviderConfigurationError("call must be a function", provider=name)
        self.provider = name
        super().__init__(sentinel, model=model, client=call, **kwargs)

    def _create_client(self) -> Any:  # pragma: no cover - client always supplied
        raise ProviderConfigurationError("no call function", provider=self.provider)

    def _send(self, client: Any, messages: list, tools: Sequence[Any] | None,
              params: dict[str, Any]) -> Any:
        return client(messages, list(tools) if tools else None, **params)

    def _items(self, message: Any) -> tuple[list[InspectionItem], list[str]]:
        role = get(message, "role")
        content = get(message, "content")
        if role == "tool":
            return [InspectionItem("tool_result", text_of(content),
                                   tool_name=get(message, "name"),
                                   call_id=get(message, "tool_call_id"))], []
        if role != "user":
            return [], []
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        return [InspectionItem("input", content)], []

    def _parse(self, raw: Any) -> ModelResponse:
        if isinstance(raw, ModelResponse):
            return raw
        if not isinstance(raw, dict):
            raise MalformedResponseError("custom provider must return a dict or "
                                         "ModelResponse", provider=self.provider)
        unknown = set(raw) - {"text", "tool_calls", "stop_reason"}
        if unknown or not ({"text", "tool_calls"} & set(raw)):
            raise MalformedResponseError(
                "custom provider response must contain 'text' and/or 'tool_calls' "
                "and nothing unknown", provider=self.provider)
        text = raw.get("text")
        calls = []
        tool_calls = raw.get("tool_calls") or []
        if not isinstance(tool_calls, (list, tuple)):
            raise MalformedResponseError("tool_calls must be a list", provider=self.provider)
        for tc in tool_calls:
            if not isinstance(tc, dict):
                raise MalformedResponseError("tool call must be a dict",
                                             provider=self.provider)
            calls.append(ToolCall(id=tc.get("id") or self.new_call_id(),
                                  name=tc.get("name"), arguments=tc.get("arguments")))
        return ModelResponse(text=text, tool_calls=tuple(calls),
                             stop_reason=raw.get("stop_reason"))

    def assistant_message(self, response: GuardedResponse) -> dict[str, Any]:
        return {"role": "assistant",
                "content": WITHHELD_TEXT if response.withheld else (response.text or ""),
                "tool_calls": [{"id": c.id, "name": c.name,
                                "arguments": c.arguments if c.well_formed else {}}
                               for c in response.tool_calls]}

    def tool_result_messages(self, results: Sequence[ToolResult]) -> list[dict[str, Any]]:
        return [{"role": "tool", "tool_call_id": r.call_id, "name": r.name,
                 "content": r.content} for r in results]
