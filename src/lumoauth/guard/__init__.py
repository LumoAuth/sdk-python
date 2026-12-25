"""LumoAuth Guard: one check outside the model for every tool call of your agent.

The Guard decides each tool call before it runs: **allow**, **ask** a person,
or **block**. It decides from the tool's name, its description, your label
and the arguments of the call, and from what LumoAuth grants the agent. It
never decides from what the model says about the call.

Set it up once in a terminal (a person approves a code, no secret is stored
in an environment file)::

    python -m lumoauth.guard setup

Then wrap the tool list of your agent::

    from lumoauth.guard import guard_tools

    tools = guard_tools([get_weather, send_email, delete_customer])

``guard_tools`` takes plain functions and the tools of LangChain and
LangGraph, the OpenAI Agents SDK, CrewAI, Pydantic AI, the Claude Agent SDK,
Google ADK and LlamaIndex. The framework is imported only when one of its
tools is in the list.

What the Guard is not: it is not a sandbox, and it does not detect injected
text. It checks the tool calls that go through the wrapped tools. Code that
calls a tool's function directly, or a tool that was never wrapped, is not
checked.

Suspending the agent in LumoAuth stops its tool calls at the next snapshot
refresh: at most ``refresh_seconds`` later (60 by default, 30 at least).
"""

from __future__ import annotations

import threading
from typing import Any, List, Optional

from ._core.classify import Classification, ToolInfo, ToolLabel
from .approvals import ApprovalAnswer, ApprovalRequest, Approver, CallbackApprover, LumoAuthApprover, TerminalApprover
from ._core.canonical import call_sha256
from .errors import (
    ApprovalDenied,
    ApprovalPending,
    ApprovalTimeout,
    ApprovalUnavailable,
    ApprovedCallChanged,
    BudgetExceeded,
    GuardError,
    SnapshotUnavailable,
    ToolBlocked,
)
from .runtime import Guard, PendingApproval, Ticket, approve, deny
from .settings import GuardSettings

_default: Optional[Guard] = None
_default_lock = threading.Lock()


def default_guard() -> Guard:
    """The Guard of the stored enrollment, made once for the process."""
    global _default
    with _default_lock:
        if _default is None:
            _default = Guard()
        return _default


def guard_tools(tools: Any, *, guard: Optional[Guard] = None, **options: Any) -> List[Any]:
    """Wrap a list of tools so that the Guard checks every call. One call for any framework.

    Args:
        tools: Plain functions, or tools of a supported framework.
        guard: The :class:`Guard`. Default: the Guard of the stored enrollment.
        labels: By tool name, what you state about a tool, for example
            ``{"create_refund": {"capability": "refunds:create", "risk": "external"}}``.
            A label wins over what the Guard reads from the name.
        **options: Options of the adapter.
    """
    return (guard or default_guard()).tools(tools, **options)


def guarded(function: Any = None, *, guard: Optional[Guard] = None, **options: Any) -> Any:
    """Decorator for one plain function: ``@guarded`` or ``@guarded(risk="external")``."""
    if function is not None:
        return (guard or default_guard()).tool(function, **options)

    def decorate(target: Any) -> Any:
        return (guard or default_guard()).tool(target, **options)

    return decorate


__all__ = [
    "Guard",
    "call_sha256",
    "GuardSettings",
    "guard_tools",
    "guarded",
    "default_guard",
    "approve",
    "deny",
    "ToolInfo",
    "ToolLabel",
    "Classification",
    "Ticket",
    "PendingApproval",
    "ApprovalRequest",
    "ApprovalAnswer",
    "Approver",
    "CallbackApprover",
    "TerminalApprover",
    "LumoAuthApprover",
    "GuardError",
    "ToolBlocked",
    "SnapshotUnavailable",
    "ApprovalDenied",
    "ApprovalTimeout",
    "ApprovalUnavailable",
    "ApprovedCallChanged",
    "BudgetExceeded",
    "ApprovalPending",
]
