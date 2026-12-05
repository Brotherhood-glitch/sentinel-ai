"""Common provider-adapter interface.

An adapter sits between your code and a model provider's SDK::

    your code ──generate()──► adapter ──► provider SDK ──► model
                                │  1. inspect NEW user messages / tool results (before sending)
                                │  2. call the provider (timeout, errors mapped safely)
                                │  3. parse the response into a common ModelResponse
                                │  4. inspect the model's text (output)
                                ▼
                         GuardedResponse  (tool calls requested, NOT executed, NOT yet authorized)

    your code ──run_tool_calls()──► Sentinel.execute_tool() for each call:
                                    authorized BEFORE execution, result inspected AFTER

What adapters intercept and what they cannot - see the per-adapter docs and
SECURITY.md, "Provider adapters". In short: only calls made through
``generate()`` / ``run_tool_calls()`` are supervised. Calling the SDK client
directly, streaming, and tools executed on the provider's own servers are
outside Sentinel's control.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from sentinel.api import Sentinel
from sentinel.core.models import AgentState, EventType
from sentinel.core.operations import Decision
from sentinel.exceptions import (
    MalformedResponseError,
    OperationBlockedError,
    OperationCancelledError,
    ProviderAuthenticationError,
    ProviderConfigurationError,
    ProviderError,
    ProviderTimeoutError,
    ProviderUnavailableError,
    RequestBlockedError,
    SentinelError,
)

WITHHELD_TEXT = "[response withheld by Sentinel]"


# ------------------------------------------------------------------ types --
@dataclass(frozen=True)
class ToolCall:
    """A tool call requested by the model. Requesting is not executing."""

    id: str
    name: str
    #: Parsed arguments (a dict), or the raw value if the provider sent
    #: something that is not a mapping (e.g. malformed JSON). Non-mappings are
    #: always blocked before execution.
    arguments: Any

    @property
    def well_formed(self) -> bool:
        return isinstance(self.arguments, dict)


@dataclass(frozen=True)
class ModelResponse:
    """Provider-independent view of one model response (unfiltered)."""

    text: str | None = None
    tool_calls: tuple[ToolCall, ...] = ()
    #: Tools the PROVIDER executed on its own infrastructure (outside Sentinel).
    provider_executed: tuple[str, ...] = ()
    stop_reason: str | None = None


@dataclass(frozen=True)
class GuardedResponse:
    """A model response after Sentinel's checks.

    ``text`` is ``None`` when the output was blocked (``allowed`` is False) or
    absent. ``tool_calls`` have been requested by the model but **not executed
    and not yet authorized**: run them with ``adapter.run_tool_calls()``,
    which authorizes each one before it executes. The unfiltered provider
    response is deliberately not exposed.
    """

    provider: str
    model: str
    allowed: bool
    text: str | None
    tool_calls: tuple[ToolCall, ...]
    output_decision: Decision | None
    input_decisions: tuple[Decision, ...]
    provider_executed: tuple[str, ...]
    stop_reason: str | None

    @property
    def withheld(self) -> bool:
        return not self.allowed


@dataclass(frozen=True)
class ToolResult:
    """Outcome of one requested tool call."""

    call_id: str
    name: str
    executed: bool          # did the tool function run? (side effects possible)
    ok: bool                # result returned to the model?
    output: Any = None
    error: str | None = None
    decision: Decision | None = None
    #: Exception raised by the tool itself (kept for your code; never sent to the model).
    exception: BaseException | None = field(default=None, repr=False, compare=False)

    @property
    def content(self) -> str:
        """Text to send back to the model."""
        if self.ok:
            return self.output if isinstance(self.output, str) else _to_json(self.output)
        return f"Error: {self.error}"


@dataclass(frozen=True)
class InspectionItem:
    """One piece of request content to inspect before sending."""

    kind: str                      # "input" or "tool_result"
    text: str
    tool_name: str | None = None
    call_id: str | None = None


# ---------------------------------------------------------------- helpers --
def get(obj: Any, name: str, default: Any = None) -> Any:
    """Read a field from a dict or an SDK object."""
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def as_dict(obj: Any) -> Any:
    """Turn an SDK response object (pydantic model / Mapping) into a dict when possible."""
    if isinstance(obj, dict):
        return obj
    if isinstance(obj, Mapping):
        return dict(obj)
    dump = getattr(obj, "model_dump", None)
    if callable(dump):
        try:
            return dump()
        except Exception:  # noqa: BLE001 - fall back to the object itself
            return obj
    return obj


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _to_json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def text_of(content: Any) -> str:
    """Best-effort text from a tool-result content value (str or text blocks)."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, (list, tuple)):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif get(block, "type") == "text" or get(block, "text") is not None:
                parts.append(str(get(block, "text", "")))
            else:
                parts.append(_to_json(block))
        return "\n".join(parts)
    return _to_json(content)


def call_with_timeout(fn: Callable[[], Any], timeout: float, provider: str) -> Any:
    """Run ``fn`` in a daemon thread; raise ProviderTimeoutError after ``timeout``.

    Python cannot stop the abandoned call: it may still complete in the
    background, but its result is discarded.
    """
    box: dict[str, Any] = {}
    done = threading.Event()

    def target() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - re-raised in the caller
            box["error"] = exc
        finally:
            done.set()

    threading.Thread(target=target, name=f"sentinel-{provider}-call", daemon=True).start()
    if not done.wait(timeout):
        raise ProviderTimeoutError(f"{provider} did not respond within {timeout:g} s",
                                   provider=provider, error_type="timeout")
    if "error" in box:
        raise box["error"]
    return box["value"]


def classify_provider_error(provider: str, exc: BaseException) -> ProviderError:
    """Map any SDK exception to a ProviderError WITHOUT copying its message."""
    if isinstance(exc, ProviderError):
        return exc
    name = type(exc).__name__
    status = None
    for candidate in (get(exc, "status_code"), get(exc, "status"), get(exc, "code"),
                      get(get(exc, "response"), "status_code")):
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            status = candidate
            break
    suffix = f" (HTTP {status})" if status else ""
    if isinstance(exc, TimeoutError) or "Timeout" in name:
        return ProviderTimeoutError(f"{provider} request timed out: {name}{suffix}",
                                    provider=provider, error_type=name, status_code=status)
    if status in (401, 403) or "Authentication" in name or "PermissionDenied" in name:
        return ProviderAuthenticationError(
            f"{provider} rejected the credentials: {name}{suffix}",
            provider=provider, error_type=name, status_code=status)
    return ProviderError(f"{provider} request failed: {name}{suffix}",
                         provider=provider, error_type=name, status_code=status)


# ---------------------------------------------------------------- adapter --
class ProviderAdapter(ABC):
    """Base class for supervised model-provider adapters.

    Args:
        sentinel: the :class:`~sentinel.api.Sentinel` that makes every decision.
        model: provider model name.
        client: an SDK client to use (dependency injection; tests pass a mock).
            If omitted, the SDK is imported lazily and a client is created.
        api_key_env: environment variable holding the API key (read only when
            a client is created; never stored on the adapter or logged).
        timeout: seconds before a provider call is abandoned.
        allow_uninspected_content: send request parts Sentinel cannot inspect
            (images, audio, files). Default False: such requests are refused.
        allow_provider_tools: allow tools that the PROVIDER executes on its own
            servers (web search, code execution...). Default False, because
            Sentinel cannot authorize them before they run.
    """

    #: Name used in errors and audit records.
    provider: str = ""
    #: Default env var for the API key (None: no key needed).
    default_api_key_env: str | None = None
    #: The role name the provider uses for model turns.
    assistant_role: str = "assistant"
    #: pip extra that installs the SDK.
    install_hint: str = ""

    def __init__(self, sentinel: Sentinel, *, model: str, client: Any = None,
                 api_key_env: str | None = None, timeout: float = 60.0,
                 allow_uninspected_content: bool = False,
                 allow_provider_tools: bool = False) -> None:
        if not isinstance(sentinel, Sentinel):
            raise TypeError("sentinel must be a Sentinel instance")
        if not isinstance(model, str) or not model:
            raise ProviderConfigurationError("model is required", provider=self.provider)
        if not isinstance(timeout, (int, float)) or not 0 < timeout <= 3600:
            raise ProviderConfigurationError("timeout must be between 0 and 3600 seconds",
                                             provider=self.provider)
        self._sentinel = sentinel
        self._model = model
        self._client = client
        self._api_key_env = api_key_env or self.default_api_key_env
        self._timeout = float(timeout)
        self._allow_uninspected = allow_uninspected_content
        self._allow_provider_tools = allow_provider_tools
        #: (call id, sha256 of content) of results inspected by run_tool_calls.
        self._results_inspected: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    def __repr__(self) -> str:  # never shows the client (it holds the key)
        return f"{type(self).__name__}(model={self._model!r})"

    @property
    def model(self) -> str:
        return self._model

    # ------------------------------------------------- provider specifics --
    @abstractmethod
    def _create_client(self) -> Any:
        """Import the SDK and build a client (raise ProviderUnavailableError)."""

    @abstractmethod
    def _send(self, client: Any, messages: list, tools: Sequence[Any] | None,
              params: dict[str, Any]) -> Any:
        """Make the provider call and return its raw response."""

    @abstractmethod
    def _parse(self, raw: Any) -> ModelResponse:
        """Convert the raw response (raise MalformedResponseError if not understood)."""

    @abstractmethod
    def _items(self, message: Any) -> tuple[list[InspectionItem], list[str]]:
        """Inspectable items in one request message + names of uninspectable parts."""

    @abstractmethod
    def assistant_message(self, response: GuardedResponse) -> Any:
        """The model's turn in provider format, built from the FILTERED response."""

    @abstractmethod
    def tool_result_messages(self, results: Sequence[ToolResult]) -> list:
        """Messages that return tool results to the model, in provider format."""

    def _check_tools(self, tools: Sequence[Any] | None) -> None:
        """Refuse callables and provider-executed tools (overridden per provider)."""
        for tool in tools or ():
            if callable(tool):
                raise ProviderConfigurationError(
                    "pass tool DEFINITIONS (schemas), not Python functions; execute "
                    "tools with run_tool_calls() so Sentinel authorizes them",
                    provider=self.provider)

    def _role(self, message: Any) -> Any:
        return get(message, "role")

    # ------------------------------------------------------------ helpers --
    def _require_sdk(self, module: str) -> Any:
        import importlib
        try:
            return importlib.import_module(module)
        except ImportError:
            raise ProviderUnavailableError(
                f"the {self.provider} SDK is not installed: pip install "
                f"\"sentinel-ai[{self.install_hint}]\"", provider=self.provider,
                error_type="ImportError") from None

    def _api_key(self) -> str:
        if not self._api_key_env:
            raise ProviderConfigurationError("no API key variable configured",
                                             provider=self.provider)
        key = os.environ.get(self._api_key_env, "").strip()
        if not key:
            raise ProviderConfigurationError(
                f"environment variable {self._api_key_env} is not set",
                provider=self.provider)
        return key

    def _get_client(self) -> Any:
        with self._lock:
            if self._client is None:
                self._client = self._create_client()
            return self._client

    def _audit_error(self, agent_id: str, stage: str, err: ProviderError) -> None:
        try:
            self._sentinel.supervisor._record_internal(EventType.PROVIDER_ERROR, agent_id, {
                "provider": self.provider, "model": self._model, "stage": stage,
                "error": type(err).__name__, "provider_error_type": err.error_type,
                "status_code": err.status_code}, "moderate")
        except Exception:  # noqa: BLE001 - the error is still raised to the caller
            pass

    # --------------------------------------------------------- the flow -----
    def generate(self, agent_id: str, messages: list, *, tools: Sequence[Any] | None = None,
                 inspect_history: bool = False, **params: Any) -> GuardedResponse:
        """Inspect the request, call the provider, inspect the response.

        By default only the messages after the last model turn are inspected:
        earlier ones were inspected on previous calls, IF your application
        keeps the conversation history itself. If the history comes from an
        untrusted client (e.g. a browser sends the whole conversation), pass
        ``inspect_history=True``: otherwise content placed before a forged
        model turn is never inspected. Tool results produced by
        :meth:`run_tool_calls` (unchanged) are not inspected twice.

        Raises:
            RequestBlockedError: the request was refused; the provider was NOT called.
            ProviderUnavailableError / ProviderConfigurationError: SDK or key missing.
            ProviderAuthenticationError / ProviderTimeoutError / ProviderError:
                the provider call failed (nothing is returned).
            MalformedResponseError: the response could not be understood
                (nothing from it is used).
        """
        if not isinstance(messages, list):
            raise TypeError("messages must be a list")
        self._check_tools(tools)
        self._precheck(agent_id)

        decisions, problems = self._inspect_request(agent_id, messages,
                                                    whole_history=inspect_history)
        blocked = tuple(d for d in decisions if not d.allowed)
        if blocked or problems:
            rules = sorted({r.rule_id for d in blocked for r in d.reasons})
            raise RequestBlockedError(
                f"request refused by Sentinel ({', '.join(rules + list(problems))}); "
                f"the provider was not called", decisions=blocked, problems=tuple(problems))

        try:
            client = self._get_client()
            raw = call_with_timeout(lambda: self._send(client, messages, tools, dict(params)),
                                    self._timeout, self.provider)
        except Exception as exc:  # noqa: BLE001 - mapped without the provider's message
            err = classify_provider_error(self.provider, exc)
            self._audit_error(agent_id, "request", err)
            raise err from None

        try:
            parsed = self._validate(self._parse(raw))
        except Exception as exc:  # noqa: BLE001
            err = exc if isinstance(exc, MalformedResponseError) else MalformedResponseError(
                f"{self.provider} response could not be parsed: {type(exc).__name__}",
                provider=self.provider, error_type=type(exc).__name__)
            self._audit_error(agent_id, "parse", err)
            raise err from None

        output = (self._sentinel.inspect(agent_id, parsed.text, kind="output")
                  if parsed.text else None)
        allowed = output is None or output.allowed
        return GuardedResponse(
            provider=self.provider, model=self._model, allowed=allowed,
            text=parsed.text if allowed else None, tool_calls=parsed.tool_calls,
            output_decision=output, input_decisions=tuple(decisions),
            provider_executed=parsed.provider_executed, stop_reason=parsed.stop_reason)

    def _precheck(self, agent_id: str) -> None:
        sup = self._sentinel.supervisor
        if not sup.running:
            raise RequestBlockedError("Sentinel is not running; the provider was not called",
                                      problems=("supervisor.not_running",))
        try:
            state = self._sentinel.agent_state(agent_id)
        except SentinelError:
            raise RequestBlockedError("agent is not registered; the provider was not called",
                                      problems=("agent.unregistered",)) from None
        if state is AgentState.LOCKED:
            raise RequestBlockedError("agent is locked; the provider was not called",
                                      problems=("agent.locked",))

    def _inspect_request(self, agent_id: str, messages: list, *, whole_history: bool = False
                         ) -> tuple[list[Decision], list[str]]:
        last_model_turn = -1
        if not whole_history:
            for i, m in enumerate(messages):
                if self._role(m) == self.assistant_role:
                    last_model_turn = i
        decisions: list[Decision] = []
        problems: list[str] = []
        for message in messages[last_model_turn + 1:]:
            try:
                items, uninspectable = self._items(message)
            except Exception as exc:  # noqa: BLE001 - malformed request: refuse
                problems.append(f"request.malformed_message ({type(exc).__name__})")
                continue
            if uninspectable and not self._allow_uninspected:
                problems.append("request.uninspectable_content ("
                                + ", ".join(sorted(set(uninspectable))) + ")")
            for item in items:
                if item.kind == "tool_result":
                    if item.call_id and (item.call_id, _digest(item.text))                             in self._results_inspected:
                        continue          # produced and inspected by run_tool_calls
                    decisions.append(self._sentinel.inspect_tool_result(
                        agent_id, item.tool_name or "unknown_tool", item.text))
                else:
                    decisions.append(self._sentinel.inspect(agent_id, item.text))
        return decisions, problems

    def _validate(self, parsed: Any) -> ModelResponse:
        if not isinstance(parsed, ModelResponse):
            raise MalformedResponseError(f"{self.provider} parser returned "
                                         f"{type(parsed).__name__}", provider=self.provider)
        if parsed.text is not None and not isinstance(parsed.text, str):
            raise MalformedResponseError("response text is not a string",
                                         provider=self.provider)
        seen: set[str] = set()
        for call in parsed.tool_calls:
            if not isinstance(call, ToolCall) or not isinstance(call.name, str) \
                    or not call.name or not isinstance(call.id, str) or call.id in seen:
                raise MalformedResponseError("response contains an invalid tool call",
                                             provider=self.provider)
            seen.add(call.id)
        return parsed

    @staticmethod
    def new_call_id() -> str:
        return f"call_{uuid.uuid4().hex[:16]}"

    # ------------------------------------------------------ tool execution --
    def run_tool_calls(self, agent_id: str, response: GuardedResponse,
                       tools: Mapping[str, Callable[..., Any]]) -> list[ToolResult]:
        """Execute the model's requested tool calls - each AUTHORIZED BEFORE it runs.

        Every call goes through :meth:`Sentinel.execute_tool`: blocked calls
        never execute; allowed calls receive Sentinel's inspected copy of the
        arguments; results are inspected after execution (blocking a result
        withholds it from the model but cannot undo what the tool did).

        If the response's output was withheld, none of its tool calls run.
        """
        results: list[ToolResult] = []
        for call in response.tool_calls:
            if response.withheld:
                results.append(ToolResult(call.id, call.name, executed=False, ok=False,
                                          error="not executed: the model response was "
                                                "withheld by Sentinel"))
                continue
            results.append(self._run_one(agent_id, call, tools.get(call.name)))
        self._remember_results(results)
        return results

    def _remember_results(self, results: Sequence[ToolResult]) -> None:
        """Fingerprint results exactly as they will appear in the next request,
        so they are not inspected twice - but an edited copy is."""
        try:
            fingerprints = {(item.call_id, _digest(item.text))
                            for msg in self.tool_result_messages(results)
                            for item in self._items(msg)[0]
                            if item.kind == "tool_result" and item.call_id}
        except Exception:  # noqa: BLE001 - worst case: inspected again
            return
        with self._lock:
            self._results_inspected |= fingerprints

    def _run_one(self, agent_id: str, call: ToolCall,
                 func: Callable[..., Any] | None) -> ToolResult:
        ran = {"value": False}

        def invoke(**kwargs: Any) -> Any:
            if func is None:
                raise LookupError("no implementation registered")
            ran["value"] = True                       # the real tool starts now
            return func(**kwargs)

        try:
            output = self._sentinel.execute_tool(agent_id, call.name, invoke, call.arguments)
        except OperationBlockedError as exc:
            if ran["value"]:
                return ToolResult(call.id, call.name, executed=True, ok=False,
                                  error="tool result withheld by Sentinel",
                                  decision=exc.decision)
            rules = ", ".join(r.rule_id for r in exc.decision.reasons)
            return ToolResult(call.id, call.name, executed=False, ok=False,
                              error=f"tool call blocked by Sentinel ({rules})",
                              decision=exc.decision)
        except OperationCancelledError:
            return ToolResult(call.id, call.name, executed=ran["value"], ok=False,
                              error="tool call cancelled by Sentinel (agent contained)")
        except LookupError as exc:
            if not ran["value"]:
                return ToolResult(call.id, call.name, executed=False, ok=False,
                                  error=f"no tool named {call.name!r} is available")
            return ToolResult(call.id, call.name, executed=True, ok=False,
                              error=f"tool failed ({type(exc).__name__})", exception=exc)
        except Exception as exc:  # noqa: BLE001 - the tool itself failed
            return ToolResult(call.id, call.name, executed=True, ok=False,
                              error=f"tool failed ({type(exc).__name__})", exception=exc)
        return ToolResult(call.id, call.name, executed=True, ok=True, output=output)
