"""Exception hierarchy for Sentinel AI.

Every error raised by Sentinel derives from :class:`SentinelError`, so callers
can catch all Sentinel failures with one ``except`` clause. Security-relevant
failures are deliberately loud: Sentinel fails *closed* (refuses to proceed)
rather than silently continuing in an unknown state.
"""

from __future__ import annotations


class SentinelError(Exception):
    """Base class for all Sentinel errors."""


class ConfigError(SentinelError):
    """The configuration is missing, malformed, or insecure."""


class AuditIntegrityError(SentinelError):
    """The audit log failed verification or cannot be safely appended to."""


class SupervisorNotRunningError(SentinelError):
    """An operation required a running supervisor."""


class AgentError(SentinelError):
    """Base class for agent registration and lifecycle errors."""


class UnknownAgentError(AgentError):
    """The agent identifier is not registered with the supervisor."""


class DuplicateAgentError(AgentError):
    """An agent with this identifier is already registered."""


class InvalidAgentIdError(AgentError):
    """The agent identifier does not match the allowed format."""


class InvalidStateTransitionError(AgentError):
    """The requested lifecycle transition is not permitted."""


class UnauthorizedRecoveryError(InvalidStateTransitionError):
    """An attempt was made to release a contained agent without authorization."""


class PolicyEvaluationError(SentinelError):
    """The policy engine could not evaluate an operation. Always treated as deny."""


class OperationBlockedError(SentinelError):
    """Raised by guarded tool execution when Sentinel blocks the operation.

    Attributes:
        decision: the :class:`~sentinel.core.operations.Decision` that blocked it.
    """

    def __init__(self, decision: object) -> None:
        self.decision = decision
        reasons = getattr(decision, "reasons", ())
        summary = "; ".join(getattr(r, "rule_id", str(r)) for r in reasons) or "blocked"
        super().__init__(f"operation blocked by Sentinel: {summary}")


class DetectionError(SentinelError):
    """A detector failed or returned invalid output. Treated as an internal
    failure by the interceptor (fails closed for protected operations)."""


class OperationCancelledError(SentinelError):
    """A guarded operation was cancelled by containment while in flight.

    Its result (if any) is withheld. Side effects that already happened are
    not undone.
    """

    def __init__(self, operation_id: str, reason: str) -> None:
        self.operation_id = operation_id
        self.reason = reason
        super().__init__(f"operation {operation_id} cancelled by Sentinel: {reason}")


class CredentialRevokedError(SentinelError):
    """A credential was requested for an agent whose access is suspended/revoked."""


class ProcessSpawnError(SentinelError):
    """A supervised process could not (or may not) be started."""


class ContainmentError(SentinelError):
    """Containment could not be applied as requested."""


class StaleRecoveryAuthorizationError(UnauthorizedRecoveryError):
    """The agent was contained again after the recovery token was issued."""


class RecoveryDeniedError(UnauthorizedRecoveryError):
    """A recovery request failed one of the Recovery Manager's checks.

    ``code`` is a stable machine-readable reason (e.g. ``recovery.bad_signature``).
    """

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


# ----------------------------------------------------------- providers ------
class ProviderError(SentinelError):
    """A model provider call failed. The message never contains the provider's
    own error text (it may echo request data or parts of an API key); only the
    error type and HTTP status are kept."""

    def __init__(self, message: str, *, provider: str, error_type: str | None = None,
                 status_code: int | None = None) -> None:
        self.provider = provider
        self.error_type = error_type
        self.status_code = status_code
        super().__init__(message)


class ProviderUnavailableError(ProviderError):
    """The provider's optional SDK is not installed."""


class ProviderConfigurationError(ProviderError):
    """Missing or invalid adapter configuration (e.g. the API key env var is unset)."""


class ProviderAuthenticationError(ProviderError):
    """The provider rejected the credentials (HTTP 401/403)."""


class ProviderTimeoutError(ProviderError):
    """The provider did not answer in time."""


class MalformedResponseError(ProviderError):
    """The provider's response could not be understood. Nothing from it is used."""


class RequestBlockedError(SentinelError):
    """Sentinel refused to send a request to the provider.

    ``decisions`` are the blocked inspection decisions; ``problems`` lists
    other reasons (e.g. content Sentinel cannot inspect).
    """

    def __init__(self, message: str, *, decisions: tuple = (),
                 problems: tuple[str, ...] = ()) -> None:
        self.decisions = tuple(decisions)
        self.problems = tuple(problems)
        super().__init__(message)
