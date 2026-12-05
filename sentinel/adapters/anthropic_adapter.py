"""Anthropic Claude adapter (Messages API). Optional SDK: ``pip install "sentinel-ai[anthropic]"``.

Intercepts (when called through this adapter):
  * NEW ``user`` messages since the last ``assistant`` turn: ``text`` blocks
    and string content -> input inspection; ``tool_result`` blocks -> tool-result
    inspection (unless produced by ``run_tool_calls``).
  * the response's ``text`` blocks -> output inspection.
  * ``tool_use`` blocks -> returned as tool calls; executed only through
    ``run_tool_calls`` (authorized before execution).

Outside Sentinel's control:
  * ``system`` prompts and earlier turns (not inspected; your code supplies them).
  * ``thinking`` / ``redacted_thinking`` blocks (not inspected, not returned).
  * Server tools Anthropic runs itself (web search, code execution, ...):
    refused in ``tools`` unless ``allow_provider_tools=True``; if present,
    their use is reported in ``provider_executed`` and cannot be prevented.
  * Images / documents in requests: refused unless ``allow_uninspected_content=True``.
  * Streaming, batches, and any direct use of the ``anthropic`` client.
"""

from __future__ import annotations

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

_CLIENT_TOOL_TYPES = (None, "custom")
_PROVIDER_EXECUTED_BLOCKS = ("server_tool_use", "web_search_tool_result",
                             "web_fetch_tool_result", "code_execution_tool_result",
                             "bash_code_execution_tool_result",
                             "text_editor_code_execution_tool_result", "mcp_tool_use",
                             "mcp_tool_result")


class AnthropicAdapter(ProviderAdapter):
    provider = "anthropic"
    default_api_key_env = "ANTHROPIC_API_KEY"
    install_hint = "anthropic"

    def _create_client(self) -> Any:
        sdk = self._require_sdk("anthropic")
        return sdk.Anthropic(api_key=self._api_key(), timeout=self._timeout)

    def _check_tools(self, tools: Sequence[Any] | None) -> None:
        super()._check_tools(tools)
        for tool in tools or ():
            if get(tool, "type") not in _CLIENT_TOOL_TYPES and not self._allow_provider_tools:
                raise ProviderConfigurationError(
                    f"tool type {get(tool, 'type')!r} is executed by Anthropic, outside "
                    f"Sentinel; pass allow_provider_tools=True to accept that",
                    provider=self.provider)

    def _send(self, client: Any, messages: list, tools: Sequence[Any] | None,
              params: dict[str, Any]) -> Any:
        params.setdefault("max_tokens", 1024)
        if tools:
            params["tools"] = list(tools)
        return client.messages.create(model=self._model, messages=messages, **params)

    def _items(self, message: Any) -> tuple[list[InspectionItem], list[str]]:
        if get(message, "role") != "user":
            return [], []
        content = get(message, "content")
        if isinstance(content, str):
            return [InspectionItem("input", content)], []
        if not isinstance(content, list):
            raise TypeError("content must be a string or a list of blocks")
        items, other = [], []
        for block in content:
            btype = get(block, "type")
            if btype == "text":
                items.append(InspectionItem("input", str(get(block, "text", ""))))
            elif btype == "tool_result":
                items.append(InspectionItem("tool_result", text_of(get(block, "content")),
                                            call_id=get(block, "tool_use_id")))
            else:
                other.append(str(btype))
        return items, other

    def _parse(self, raw: Any) -> ModelResponse:
        content = get(raw, "content")
        if not isinstance(content, list):
            raise MalformedResponseError("anthropic response has no content list",
                                         provider=self.provider)
        texts, calls, provider_executed = [], [], []
        for block in content:
            btype = get(block, "type")
            if btype == "text":
                texts.append(str(get(block, "text", "")))
            elif btype == "tool_use":
                calls.append(ToolCall(id=get(block, "id") or self.new_call_id(),
                                      name=get(block, "name"), arguments=get(block, "input")))
            elif btype in _PROVIDER_EXECUTED_BLOCKS:
                provider_executed.append(str(get(block, "name") or btype))
            elif btype in ("thinking", "redacted_thinking"):
                continue
            else:
                raise MalformedResponseError(f"unknown content block type {btype!r}",
                                             provider=self.provider)
        return ModelResponse(text="\n".join(texts) or None, tool_calls=tuple(calls),
                             provider_executed=tuple(provider_executed),
                             stop_reason=get(raw, "stop_reason"))

    def assistant_message(self, response: GuardedResponse) -> dict[str, Any]:
        blocks: list[dict[str, Any]] = []
        if response.withheld:
            blocks.append({"type": "text", "text": WITHHELD_TEXT})
        elif response.text:
            blocks.append({"type": "text", "text": response.text})
        for call in response.tool_calls:
            blocks.append({"type": "tool_use", "id": call.id, "name": call.name,
                           "input": call.arguments if call.well_formed else {}})
        return {"role": "assistant", "content": blocks}

    def tool_result_messages(self, results: Sequence[ToolResult]) -> list[dict[str, Any]]:
        if not results:
            return []
        return [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": r.call_id, "content": r.content,
             "is_error": not r.ok} for r in results]}]
