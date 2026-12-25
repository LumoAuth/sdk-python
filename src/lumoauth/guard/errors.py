"""The errors that the Guard raises when a tool call must not run.

Every one is a :class:`GuardError`. An adapter catches ``GuardError`` and
gives ``error.for_model()`` to the model as the result of the call, so the
model learns that the call was refused and why, and the run goes on.
"""

from __future__ import annotations

from typing import Any, Optional

from lumoauth.errors import LumoAuthError


def _restore(cls: Any, args: Any, state: Any) -> Any:
    """Build a copied or unpickled :class:`GuardError` without its constructor."""
    error = cls.__new__(cls)
    error.args = args
    error.__dict__.update(state)
    return error


class GuardError(LumoAuthError):
    """A tool call was stopped by the Guard. The call did not run.

    Attributes:
        reason: The reason code, such as ``not_granted`` or ``hard_rule``.
        tool: The name of the tool.
        capability: The capability that the call needs.
        risk: The risk tier of the tool.
        decision: The receipt decision: ``blocked``, ``denied``, ``refused`` or ``expired``.
    """

    #: Receipt decision of this kind of stop.
    decision = "blocked"

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        tool: str = "",
        capability: str = "",
        risk: str = "",
        detail: str = "",
    ) -> None:
        super().__init__(message, code="GUARD_" + reason.upper())
        self.reason = reason
        self.tool = tool
        self.capability = capability
        self.risk = risk
        self.detail = detail

    def __reduce__(self) -> Any:
        # The constructor takes keyword arguments, so the default copy of an exception fails.
        # A framework that copies or stores a tool result with its exception needs this.
        return (_restore, (type(self), self.args, dict(self.__dict__)))

    def for_model(self) -> str:
        """The text that an adapter returns to the model in place of the tool's result."""
        return (
            f"LumoAuth Guard stopped this call. {self.message} "
            "The call did not run. Do not try the same call again; tell the user what was stopped and why."
        )


class ToolBlocked(GuardError):
    """A rule blocks the call: a hard rule, a capability that is not granted, a lock, or no set-up."""


class SnapshotUnavailable(ToolBlocked):
    """LumoAuth could not confirm the agent's permissions, or the agent is not active (fail closed)."""


class ApprovalDenied(GuardError):
    """A person refused the call."""

    decision = "refused"


class ApprovalTimeout(GuardError):
    """Nobody answered the approval request in time."""

    decision = "expired"


class ApprovalUnavailable(GuardError):
    """No approval channel could reach a person, or approvals are off."""

    decision = "denied"


class ApprovedCallChanged(GuardError):
    """The call that is about to run is not the call that was approved."""


class BudgetExceeded(GuardError):
    """The run reached ``max_steps`` or ``timeout_seconds`` of the agent's budget policy."""


class ApprovalPending(Exception):
    """Not an error: the call waits for a person, and the framework pauses the run.

    Raised only by :meth:`lumoauth.guard.Guard.begin` users (framework
    adapters that pause a run and resume it later). It carries the pending
    approval; the adapter turns it into the framework's interrupt.
    """

    def __init__(self, pending: Any) -> None:
        super().__init__("the call waits for a person's approval")
        self.pending = pending


def error_for(reason: str, message: str, **fields: Any) -> GuardError:
    """The error class for a reason code."""
    if reason in ("snapshot_unavailable", "agent_inactive", "budget_unreadable"):
        return SnapshotUnavailable(message, reason=reason, **fields)
    if reason in ("budget_steps", "budget_timeout"):
        return BudgetExceeded(message, reason=reason, **fields)
    if reason in ("call_changed", "unbindable"):
        return ApprovedCallChanged(message, reason=reason, **fields)
    if reason in ("approvals_off", "approval_rate", "approval_flood", "approval_unavailable"):
        return ApprovalUnavailable(message, reason=reason, **fields)
    if reason == "approval_refused":
        return ApprovalDenied(message, reason=reason, **fields)
    if reason == "approval_expired":
        return ApprovalTimeout(message, reason=reason, **fields)
    return ToolBlocked(message, reason=reason, **fields)


__all__ = [
    "GuardError",
    "ToolBlocked",
    "SnapshotUnavailable",
    "ApprovalDenied",
    "ApprovalTimeout",
    "ApprovalUnavailable",
    "ApprovedCallChanged",
    "BudgetExceeded",
    "ApprovalPending",
    "error_for",
]
