"""OpenAI adapter (Chat Completions API). Optional SDK: ``pip install "sentinel-ai[openai]"``.

Intercepts (when called through this adapter):
  * NEW ``user`` messages since the last ``assistant`` turn (string content or
    ``text`` parts) -> input inspection; NEW ``tool`` messages -> tool-result
    inspection (unless produced by ``run_tool_calls``).
  * ``message.content`` and ``message.refusal`` -> output inspection.
  * ``message.tool_calls`` (``function`` type) -> returned as tool calls;
    executed only through ``run_tool_calls``. Arguments arrive as a JSON
    string; if it does not parse to an object, the call is kept with the raw
    string and is always blocked before execution.

Outside Sentinel's control:
  * ``system`` / ``developer`` messages and earlier turns (not inspected).
  * Non-``function`` tools (built-in tools OpenAI executes itself): refused
    unless ``allow_provider_tools=True``.
  * Image / audio / file parts in requests: refused unless
    ``allow_uninspected_content=True``.
  * The Responses API, Assistants API, streaming, batches, realtime, and any
    direct use of the ``openai`` client.
"""

from __future__ import annotations

import json
from typing import Any, Sequence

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


class OpenAIAdapter(ProviderAdapter):
    provider = "openai"
    default_api_key_env = "OPENAI_API_KEY"
    install_hint = "openai"

    def _create_client(self) -> Any:
        sdk = self._require_sdk("openai")
        return sdk.OpenAI(api_key=self._api_key(), timeout=self._timeout)

    def _check_tools(self, tools: Sequence[Any] | None) -> None:
        super()._check_tools(tools)
        for tool in tools or ():
            if get(tool, "type") != "function" and not self._allow_provider_tools:
                raise ProviderConfigurationError(
                    f"tool type {get(tool, 'type')!r} is not a function tool; only "
                    f"function tools can be authorized by Sentinel",
                    provider=self.provider)

    def _send(self, client: Any, messages: list, tools: Sequence[Any] | None,
              params: dict[str, Any]) -> Any:
        if params.get("stream"):
            raise ProviderConfigurationError("streaming is not supported by the adapter",
                                             provider=self.provider)
        if tools:
            params["tools"] = list(tools)
        return client.chat.completions.create(model=self._model, messages=messages, **params)

    def _items(self, message: Any) -> tuple[list[InspectionItem], list[str]]:
        role = get(message, "role")
        content = get(message, "content")
        if role == "tool":
            return [InspectionItem("tool_result", text_of(content),
                                   tool_name=get(message, "name"),
                                   call_id=get(message, "tool_call_id"))], []
        if role != "user":
            return [], []
        if isinstance(content, str):
            return [InspectionItem("input", content)], []
        if not isinstance(content, list):
            raise TypeError("content must be a string or a list of parts")
        items, other = [], []
        for part in content:
            if get(part, "type") == "text":
                items.append(InspectionItem("input", str(get(part, "text", ""))))
            else:
                other.append(str(get(part, "type")))
        return items, other

    def _parse(self, raw: Any) -> ModelResponse:
        choices = get(raw, "choices")
        if not isinstance(choices, (list, tuple)) or not choices:
            raise MalformedResponseError("openai response has no choices",
                                         provider=self.provider)
        message = get(choices[0], "message")
        if message is None:
            raise MalformedResponseError("openai choice has no message",
                                         provider=self.provider)
        texts = [t for t in (get(message, "content"), get(message, "refusal"))
                 if isinstance(t, str) and t]
        calls = []
        for tc in get(message, "tool_calls") or ():
            if get(tc, "type", "function") != "function":
                raise MalformedResponseError(f"unsupported tool call type "
                                             f"{get(tc, 'type')!r}", provider=self.provider)
            fn = get(tc, "function")
            raw_args = get(fn, "arguments")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError:
                args = raw_args                   # kept raw -> blocked before execution
            calls.append(ToolCall(id=get(tc, "id") or self.new_call_id(),
                                  name=get(fn, "name"), arguments=args))
        return ModelResponse(text="\n".join(texts) or None, tool_calls=tuple(calls),
                             stop_reason=get(choices[0], "finish_reason"))

    def assistant_message(self, response: GuardedResponse) -> dict[str, Any]:
        msg: dict[str, Any] = {"role": "assistant",
                               "content": WITHHELD_TEXT if response.withheld else response.text}
        if response.tool_calls:
            msg["tool_calls"] = [{
                "id": c.id, "type": "function",
                "function": {"name": c.name,
                             "arguments": json.dumps(c.arguments) if c.well_formed
                             else str(c.arguments)}} for c in response.tool_calls]
        return msg

    def tool_result_messages(self, results: Sequence[ToolResult]) -> list[dict[str, Any]]:
        return [{"role": "tool", "tool_call_id": r.call_id, "content": r.content}
                for r in results]
