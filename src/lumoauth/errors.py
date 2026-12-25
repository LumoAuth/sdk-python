"""LumoAuth SDK error taxonomy.

Mirrors the JS SDK's error hierarchy (same names and codes):

    LumoAuthError
    ├── LumoAuthApiError            (any non-2xx HTTP response)
    │   ├── LumoAuthAuthenticationError   (401 or body code invalid_client, code AUTHENTICATION_ERROR)
    │   ├── LumoAuthPermissionDeniedError (403 or body code unauthorized_client / access_denied,
    │   │                                  code PERMISSION_DENIED; required_scopes)
    │   ├── LumoAuthNotFoundError         (404, code NOT_FOUND)
    │   └── LumoAuthRateLimitError        (429, code RATE_LIMITED)
    │       ├── LumoAuthBudgetExceededError (body code budget_exceeded, code BUDGET_EXCEEDED)
    │       ├── LumoAuthLimitExceededError  (body code limit_exceeded; limit)
    │       └── LumoAuthTooManyPendingApprovalsError (body code too_many_pending_approvals;
    │                                        scope, max_pending, pending)

A body code of sdk-contract/errors.json ``body_code_map`` chooses the class
whatever the HTTP status is; ``status_code`` keeps the status.
    ├── LumoAuthValidationError     (bad input / unexpected response shape)
    │   └── LumoAuthTokenError      (an access token or DPoP proof failed local verification; code names why)
    ├── LumoAuthConfigError         (missing or invalid configuration)
    ├── LumoAuthNetworkError        (transport failure: DNS, timeout, TLS, …)
    ├── LumoAuthApprovalDeniedError
    ├── LumoAuthApprovalTimeoutError
    └── LumoAuthApprovalNotDeliveredError (code APPROVAL_NOT_DELIVERED; reason)

Backwards compatibility: earlier releases of this SDK raised bare
``ValueError`` / ``RuntimeError`` (and let ``requests`` transport errors
propagate).  To keep existing ``except`` clauses working, some classes
multiply-inherit from the builtin they replaced:

- ``LumoAuthApiError`` is also a ``RuntimeError``
- ``LumoAuthConfigError`` and ``LumoAuthValidationError`` are also ``ValueError``
- ``LumoAuthNetworkError`` is also a ``ConnectionError``
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

__all__ = [
    "LumoAuthLimitExceededError",
    "LumoAuthTooManyPendingApprovalsError",
    "LumoAuthError",
    "LumoAuthApiError",
    "LumoAuthAuthenticationError",
    "LumoAuthPermissionDeniedError",
    "LumoAuthNotFoundError",
    "LumoAuthRateLimitError",
    "LumoAuthValidationError",
    "LumoAuthTokenError",
    "LumoAuthConfigError",
    "LumoAuthNetworkError",
    "LumoAuthApprovalDeniedError",
    "LumoAuthApprovalTimeoutError",
    "LumoAuthApprovalNotDeliveredError",
    "LumoAuthBudgetExceededError",
]


class LumoAuthError(Exception):
    """Base class for all LumoAuth SDK errors."""

    def __init__(self, message: str, code: str = "LUMOAUTH_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class LumoAuthApiError(LumoAuthError, RuntimeError):
    """The server returned a non-2xx HTTP response.

    ``retry_after`` holds the seconds of the ``Retry-After`` header of a 429 or
    5xx answer, and ``None`` when LumoAuth sent none.
    """

    retry_after: Optional[float] = None

    def __init__(
        self,
        message: str,
        code: str = "API_ERROR",
        status_code: Optional[int] = None,
        body: Any = None,
    ) -> None:
        super().__init__(message, code)
        self.status_code = status_code
        self.body = body


class LumoAuthAuthenticationError(LumoAuthApiError):
    """401 — the access token / API key is missing, invalid, or expired."""

    def __init__(
        self,
        message: str = "Authentication failed — check your credentials.",
        code: str = "AUTHENTICATION_ERROR",
        status_code: int = 401,
        body: Any = None,
    ) -> None:
        super().__init__(message, code, status_code, body)


class LumoAuthPermissionDeniedError(LumoAuthApiError):
    """403 — the authenticated principal is not allowed to do this.

    When the credential lacks a scope that the route needs, the server answers
    ``{"error": "forbidden", "message": "Insufficient scope: …", "status": 403,
    "details": {"required_scopes": ["authz:read"], "granted_scopes": […]}}``.
    ``required_scopes`` lists the scopes it named; it is empty for a plain
    permission denial.
    """

    def __init__(
        self,
        message: str = "Permission denied.",
        code: str = "PERMISSION_DENIED",
        status_code: int = 403,
        body: Any = None,
    ) -> None:
        super().__init__(message, code, status_code, body)
        self.required_scopes: List[str] = _required_scopes(body)


def _required_scopes(body: Any) -> List[str]:
    if not isinstance(body, dict):
        return []
    details = body.get("details")
    if not isinstance(details, dict):
        return []
    scopes = details.get("required_scopes")
    if not isinstance(scopes, list):
        return []
    return [s for s in scopes if isinstance(s, str) and s]


class LumoAuthNotFoundError(LumoAuthApiError):
    """404 — the requested resource does not exist."""

    def __init__(
        self,
        message: str = "Resource not found.",
        code: str = "NOT_FOUND",
        status_code: int = 404,
        body: Any = None,
    ) -> None:
        super().__init__(message, code, status_code, body)


class LumoAuthRateLimitError(LumoAuthApiError):
    """429 — rate limited.  ``retry_after`` holds the server's hint (seconds)."""

    def __init__(
        self,
        message: str = "Rate limited — retry later.",
        code: str = "RATE_LIMITED",
        status_code: int = 429,
        body: Any = None,
        retry_after: Optional[float] = None,
    ) -> None:
        super().__init__(message, code, status_code, body)
        self.retry_after = retry_after


class LumoAuthValidationError(LumoAuthError, ValueError):
    """Client-side validation failed (bad input or unexpected response shape)."""

    def __init__(self, message: str, issues: Optional[List[Any]] = None) -> None:
        super().__init__(message, "VALIDATION_ERROR")
        self.issues: List[Any] = issues or []


class LumoAuthTokenError(LumoAuthValidationError):
    """An access token or DPoP proof failed local verification.

    Raised by :func:`lumoauth.verify.verify_access_token`. ``code`` is one of
    the stable ``TOKEN_*`` / ``DPOP_*`` values (``TOKEN_EXPIRED``,
    ``TOKEN_WRONG_AUDIENCE``, ``DPOP_REQUIRED``, ``DPOP_REPLAYED``, …), so a
    resource server can log or map it without parsing the message.
    ``www_authenticate`` is a ready-made challenge value for a 401 answer.
    ``TOKEN_KEYS_UNAVAILABLE`` says nothing about the token: LumoAuth's signing
    keys could not be read. Refuse the request with 503, and log the message.
    """

    def __init__(
        self,
        message: str,
        code: str = "TOKEN_INVALID",
        *,
        scheme: str = "Bearer",
        error: str = "invalid_token",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.scheme = scheme
        self.error = error

    @property
    def www_authenticate(self) -> str:
        # The cause of a failed key fetch names LumoAuth's address and the
        # transport error: it is for the log, never for the caller.
        message = (
            "the access token cannot be checked right now"
            if self.code == "TOKEN_KEYS_UNAVAILABLE"
            else self.message
        )
        description = message.replace('"', "'")
        return f'{self.scheme} error="{self.error}", error_description="{description}"'


class LumoAuthConfigError(LumoAuthError, ValueError, RuntimeError):
    """A required configuration option is missing or invalid.

    Also subclasses ``ValueError`` (missing-credential errors used to be
    ``ValueError``) and ``RuntimeError`` (missing-token / missing-task state
    errors used to be ``RuntimeError``) so legacy ``except`` clauses keep
    working.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message, "CONFIG_ERROR")


class LumoAuthNetworkError(LumoAuthError, ConnectionError):
    """A network request failed before an HTTP response was received."""

    def __init__(self, message: str, cause: Any = None) -> None:
        super().__init__(message, "NETWORK_ERROR")
        self.cause = cause


class LumoAuthApprovalDeniedError(LumoAuthError):
    """The action was not approved, so it must not run.

    Raised when a person denied the request, and when the answer has a status
    that this SDK version does not know. ``result`` is the last
    :class:`~lumoauth.ApprovalResult` that ``require`` read, when there is
    one; its ``status`` says which of the two happened.
    """

    def __init__(self, message: str = "Approval denied.", result: Any = None) -> None:
        super().__init__(message, "APPROVAL_DENIED")
        self.result = result


class LumoAuthApprovalTimeoutError(LumoAuthError):
    """No person answered in time, so the action must not run.

    Raised when the request expired, and when the caller's wait ended while
    the request was still pending. ``result`` is the last
    :class:`~lumoauth.ApprovalResult` that ``require`` read, when there is
    one: its ``status`` is ``"expired"`` or ``"pending"``.
    """

    def __init__(self, message: str = "Approval timed out.", result: Any = None) -> None:
        super().__init__(message, "APPROVAL_TIMEOUT")
        self.result = result


class LumoAuthApprovalNotDeliveredError(LumoAuthError):
    """No push prompt reached the user, so the approval cannot happen now.

    ``reason`` says why:

    - ``"email_fallback_sent"``: the server answered 202. The user has no
      enrolled push device, so LumoAuth sent them a plain email notice
      (it holds no approval link). The server gives the same answer when the
      user does not exist. There is no approval token to poll.
    - ``"no_enrolled_device"``: the server answered 428. The user has no
      enrolled push device, and the email notice could not be sent.

    ``task_id`` echoes the task id when the response carries one.
    """

    def __init__(
        self,
        message: str = "The approval request was not delivered to the user.",
        reason: Optional[str] = None,
        task_id: Optional[str] = None,
        status_code: Optional[int] = None,
        body: Any = None,
    ) -> None:
        super().__init__(message, "APPROVAL_NOT_DELIVERED")
        self.reason = reason
        self.task_id = task_id
        self.status_code = status_code
        self.body = body


class LumoAuthBudgetExceededError(LumoAuthRateLimitError):
    """429 with the body code ``budget_exceeded``: the agent's budget is used up.

    LumoAuth answers every metered call of an agent (Ask, token, JIT,
    attestation) this way when a limit of the agent's budget is reached.
    ``retry_after`` holds the seconds until the spent window starts again.
    It is a :class:`LumoAuthRateLimitError`, so code that catches the rate
    limit error keeps working. ``code`` is the body code (``budget_exceeded``)
    for an answer of the server, and ``BUDGET_EXCEEDED`` otherwise.
    """

    def __init__(
        self,
        message: str = "Budget exceeded.",
        code: str = "BUDGET_EXCEEDED",
        status_code: int = 429,
        body: Any = None,
        retry_after: Optional[float] = None,
    ) -> None:
        super().__init__(message, code, status_code, body, retry_after)


class LumoAuthLimitExceededError(LumoAuthRateLimitError):
    """429 with the body code ``limit_exceeded``: a limit rule refused the use.

    An organization sets limit rules for an agent, such as an amount per day
    or a number of uses per hour. LumoAuth answers this way when a request
    for an approval or a redemption would pass such a limit. The message is
    the server's description of the limit.

    ``limit`` is the limit object of the answer, unchanged (for example
    ``limit_id``, ``window``, ``max_amount``, ``used_amount``).
    ``retry_after`` holds the seconds until the window starts again, or
    ``None`` for a limit per task. The SDK never repeats the request.

    It is a :class:`LumoAuthRateLimitError`, so code that catches the rate
    limit error keeps working. ``code`` is ``limit_exceeded``.
    """

    def __init__(
        self,
        message: str = "A limit rule refused the use.",
        code: str = "LIMIT_EXCEEDED",
        status_code: int = 429,
        body: Any = None,
        retry_after: Optional[float] = None,
        limit: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message, code, status_code, body, retry_after)
        self.limit: Optional[Dict[str, Any]] = dict(limit) if isinstance(limit, dict) else None


class LumoAuthTooManyPendingApprovalsError(LumoAuthRateLimitError):
    """429 with the body code ``too_many_pending_approvals``.

    Too many requests of the agent already wait for a person, so LumoAuth
    did not create another one. The message is the server's description.

    ``scope`` says which count is full (for example ``"agent"``),
    ``max_pending`` is the most that may wait, and ``pending`` is the number
    that wait now. ``retry_after`` holds the seconds after which a request
    can succeed. The SDK never repeats the request.

    It is a :class:`LumoAuthRateLimitError`, so code that catches the rate
    limit error keeps working. ``code`` is ``too_many_pending_approvals``.
    """

    def __init__(
        self,
        message: str = "Too many requests already wait for a person.",
        code: str = "TOO_MANY_PENDING_APPROVALS",
        status_code: int = 429,
        body: Any = None,
        retry_after: Optional[float] = None,
        scope: Optional[str] = None,
        max_pending: Optional[int] = None,
        pending: Optional[int] = None,
    ) -> None:
        super().__init__(message, code, status_code, body, retry_after)
        self.scope = scope
        self.max_pending = max_pending
        self.pending = pending
