"""Run budgets and approval limits (SPEC §11.6, §11.7). Pure: the caller supplies counts and times.

``vectors/sdk-guard.json`` is the reference.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Mapping, Optional

#: Reason texts of the blocks that only the host ``sdk`` has (``vectors/sdk-guard.json`` ``reasons``).
REASONS = {
    "budget_steps": "The run reached the step limit of the agent's budget",
    "budget_timeout": "The run reached the time limit of the agent's budget",
    "budget_unreadable": "LumoAuth cannot confirm this agent's budget",
    "approval_rate": "Too many approval requests in one minute",
    "approval_flood": "Too many approval requests were refused or left unanswered",
    "call_changed": "The call is not the call that was approved",
    "unbindable": "The arguments have no canonical form, so the call cannot be approved",
    "tool_name": "LumoAuth cannot authorize a tool with this name",
}

#: Receipt decision of each of those blocks (SPEC §7.4).
RECEIPT_DECISIONS = {
    "budget_steps": "blocked",
    "budget_timeout": "blocked",
    "budget_unreadable": "blocked",
    "approval_rate": "denied",
    "approval_flood": "denied",
    "call_changed": "blocked",
    "unbindable": "blocked",
    "tool_name": "blocked",
}


@dataclass(frozen=True)
class RunLimits:
    """The two budget keys that a Guard enforces for a run. None: no limit."""

    max_steps: Optional[int] = None
    timeout_seconds: Optional[int] = None
    #: False when a key was present and is not a whole number above zero.
    readable: bool = True


def _limit(value: Any) -> Optional[int]:
    """A whole number above zero, or raise ValueError. A JSON number such as 50.0 counts."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("not a number")
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")) or int(value) != value:
            raise ValueError("not a whole number")
        value = int(value)
    if value <= 0:
        raise ValueError("not above zero")
    return value


def limits_from_policy(policy: Any) -> RunLimits:
    """Read ``max_steps`` and ``timeout_seconds`` from the agent's budget policy.

    No policy, and a policy without the two keys, mean "no limit". A key that
    is present with a value that is not a whole number above zero makes the
    budget unreadable, and an unreadable budget blocks (fail closed).
    """
    if policy is None or policy == {} or policy == []:
        return RunLimits()
    if not isinstance(policy, Mapping):
        return RunLimits(readable=False)
    values = {}
    for key in ("max_steps", "timeout_seconds"):
        raw = policy.get(key)
        if raw is None:
            values[key] = None
            continue
        try:
            values[key] = _limit(raw)
        except ValueError:
            return RunLimits(readable=False)
    return RunLimits(values["max_steps"], values["timeout_seconds"])


def check_run(limits: RunLimits, steps_run: int, elapsed_seconds: float) -> Optional[str]:
    """The reason code that blocks the next call of a run, or None.

    ``steps_run`` counts the calls of the run that the Guard let run so far
    (allowed or approved). ``elapsed_seconds`` is the time since the run began.
    """
    if not limits.readable:
        return "budget_unreadable"
    if limits.timeout_seconds is not None and elapsed_seconds >= limits.timeout_seconds:
        return "budget_timeout"
    if limits.max_steps is not None and steps_run >= limits.max_steps:
        return "budget_steps"
    return None


@dataclass(frozen=True)
class ApprovalLimits:
    per_minute: int = 6
    lock_after_refusals: int = 3
    lock_seconds: int = 300


class ApprovalMeter:
    """The approval requests of one session (SPEC §11.7): a rate, and a lock after refusals in a row."""

    def __init__(self, limits: ApprovalLimits = ApprovalLimits()) -> None:
        self.limits = limits
        self._requests: List[float] = []
        self._refusals = 0
        self._locked_until = 0.0

    def check(self, now: float) -> Optional[str]:
        """The reason code that stops a new approval request at time ``now``, or None."""
        if now < self._locked_until:
            return "approval_flood"
        self._requests = [t for t in self._requests if now - t < 60.0]
        if len(self._requests) >= self.limits.per_minute:
            return "approval_rate"
        return None

    def requested(self, now: float) -> None:
        self._requests.append(now)

    def answered(self, approved: bool, now: float) -> None:
        """Record the outcome of a request: an approval ends a row of refusals."""
        if approved:
            self._refusals = 0
            return
        self._refusals += 1
        if self._refusals >= self.limits.lock_after_refusals:
            self._locked_until = now + self.limits.lock_seconds
            self._refusals = 0
