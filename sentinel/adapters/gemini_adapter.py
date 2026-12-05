"""Google Gemini adapter (``google-genai`` SDK). Optional: ``pip install "sentinel-ai[gemini]"``.

Messages are Gemini ``contents``: ``{"role": "user"|"model", "parts": [...]}``.
``tools`` are function declarations (``{"name", "description", "parameters"}``).

Intercepts (when called through this adapter):
  * NEW contents since the last ``model`` turn: ``text`` parts -> input
    inspection; ``function_response`` parts -> tool-result inspection (unless
    produced by ``run_tool_calls``).
  * response ``text`` parts -> output inspection.
  * ``function_call`` parts -> returned as tool calls; executed only through
    ``run_tool_calls``.

Safety settings applied by the adapter:
  * **Automatic function calling is disabled.** The google-genai SDK can call
    Python functions passed as tools by itself, which would bypass Sentinel.
    Python functions are refused as tools, and the SDK feature is turned off.
  * A ``tools`` entry inside ``config`` is refused (it would skip these checks).

Outside Sentinel's control:
  * ``system_instruction`` and earlier turns (not inspected).
  * Code execution and Google Search grounding run by Google: not offered
    by the adapter; ``executable_code`` / ``code_execution_result`` parts in a
    response are reported in ``provider_executed``.
  * ``thought`` parts (not inspected, not returned).
  * Inline data / files in requests: refused unless ``allow_uninspected_content=True``.
  * Streaming, live API, and any direct use of the ``google.genai`` client.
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


class GeminiAdapter(ProviderAdapter):
    provider = "gemini"
    default_api_key_env = "GEMINI_API_KEY"
    assistant_role = "model"
    install_hint = "gemini"

    def _create_client(self) -> Any:
        genai = self._require_sdk("google.genai")
        return genai.Client(api_key=self._api_key(),
                            http_options={"timeout": int(self._timeout * 1000)})

    def _send(self, client: Any, messages: list, tools: Sequence[Any] | None,
              params: dict[str, Any]) -> Any:
        config = dict(params.pop("config", None) or {})
        if "tools" in config:
            raise ProviderConfigurationError("pass tools via the tools argument, not config",
                                             provider=self.provider)
        if tools:
            config["tools"] = [{"function_declarations": list(tools)}]
        config["automatic_function_calling"] = {"disable": True}
        if params:
            raise ProviderConfigurationError(
                f"unsupported arguments {sorted(params)}; put options in config",
                provider=self.provider)
        return client.models.generate_content(model=self._model, contents=messages,
                                              config=config)

    def _items(self, message: Any) -> tuple[list[InspectionItem], list[str]]:
        if get(message, "role") == self.assistant_role:
            return [], []
        parts = get(message, "parts")
        if not isinstance(parts, (list, tuple)):
            raise TypeError("parts must be a list")
        items, other = [], []
        for part in parts:
            if isinstance(part, str):
                items.append(InspectionItem("input", part))
            elif get(part, "text") is not None:
                items.append(InspectionItem("input", str(get(part, "text"))))
            elif get(part, "function_response") is not None:
                fr = get(part, "function_response")
                items.append(InspectionItem("tool_result", text_of(get(fr, "response")),
                                            tool_name=get(fr, "name"), call_id=get(fr, "id")))
            else:
                kinds = [k for k in ("inline_data", "file_data", "function_call",
                                     "executable_code", "code_execution_result")
                         if get(part, k) is not None]
                other.append(kinds[0] if kinds else "unknown_part")
        return items, other

    def _parse(self, raw: Any) -> ModelResponse:
        candidates = get(raw, "candidates")
        if not isinstance(candidates, (list, tuple)) or not candidates:
            raise MalformedResponseError("gemini response has no candidates (it may have "
                                         "been blocked by the provider)",
                                         provider=self.provider)
        content = get(candidates[0], "content")
        parts = get(content, "parts")
        if not isinstance(parts, (list, tuple)):
            raise MalformedResponseError("gemini candidate has no parts",
                                         provider=self.provider)
        texts, calls, provider_executed = [], [], []
        for part in parts:
            if get(part, "thought"):
                continue
            if get(part, "function_call") is not None:
                fc = get(part, "function_call")
                args = get(fc, "args")
                calls.append(ToolCall(id=get(fc, "id") or self.new_call_id(),
                                      name=get(fc, "name"),
                                      arguments=dict(args) if args is not None and
                                      hasattr(args, "keys") else args))
            elif get(part, "text") is not None:
                texts.append(str(get(part, "text")))
            elif get(part, "executable_code") is not None or \
                    get(part, "code_execution_result") is not None:
                provider_executed.append("code_execution")
            else:
                raise MalformedResponseError("unknown gemini response part",
                                             provider=self.provider)
        reason = get(candidates[0], "finish_reason")
        return ModelResponse(text="".join(texts) or None, tool_calls=tuple(calls),
                             provider_executed=tuple(sorted(set(provider_executed))),
                             stop_reason=str(reason) if reason is not None else None)

    def assistant_message(self, response: GuardedResponse) -> dict[str, Any]:
        parts: list[dict[str, Any]] = []
        if response.withheld:
            parts.append({"text": WITHHELD_TEXT})
        elif response.text:
            parts.append({"text": response.text})
        for c in response.tool_calls:
            parts.append({"function_call": {"id": c.id, "name": c.name,
                                            "args": c.arguments if c.well_formed else {}}})
        return {"role": "model", "parts": parts}

    def tool_result_messages(self, results: Sequence[ToolResult]) -> list[dict[str, Any]]:
        if not results:
            return []
        return [{"role": "user", "parts": [
            {"function_response": {"id": r.call_id, "name": r.name,
                                   "response": ({"result": r.output} if r.ok
                                                else {"error": r.error})}}
            for r in results]}]
