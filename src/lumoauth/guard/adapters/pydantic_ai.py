"""The Guard for Pydantic AI (``pydantic-ai`` / ``pydantic-ai-slim`` 2.16 or later).

Support level: experimental. The tests of this adapter run only where its
framework is installed. The CI of the SDK does not install it, and no
reference application uses this adapter. Its interface can change in a minor
version of ``lumoauth``. The supported adapter is
:mod:`lumoauth.guard.adapters.langchain`.

Three ways in, from the smallest to the most complete:

``wrap(guard, tool)``
    What ``guard_tools([...])`` calls for a :class:`pydantic_ai.Tool`. It
    returns a ``Tool`` with the same name, description and schema. A plain
    function that is passed to this function becomes a ``Tool`` first. A
    toolset (an MCP server too) becomes a :class:`GuardedToolset`.

``guard_toolset(guard, toolset)`` / ``GuardedToolset(toolset, guard=guard)``
    A ``WrapperToolset``. The Guard checks every call of every tool of the
    toolset, with the arguments as Pydantic AI validated them.

``guard_capability(guard)`` / ``GuardCapability(guard=guard)``
    The complete way. One capability on the agent puts a
    :class:`GuardedToolset` around all tools of the run: ``@agent.tool``
    functions, ``tools=[...]``, ``toolsets=[...]``, MCP toolsets and the
    toolsets that other capabilities add::

        from pydantic_ai import Agent
        from lumoauth.guard.adapters.pydantic_ai import guard_capability

        agent = Agent("openai:gpt-5", tools=[send_email], capabilities=[guard_capability()])

A call that the Guard stops reaches the model as a failed tool result
(``ToolFailed``) with the text of ``error.for_model()``. ``ToolFailed`` does
not ask the model to try again and does not use the tool's retries, so a
refused call is not repeated by the framework.

With ``interrupts=True`` a call that needs a person pauses the run through
Pydantic AI's deferred tool approval: the run ends with a
``DeferredToolRequests`` output, and the Guard's own request text is in its
``metadata``. :func:`pending_approvals` reads it and :func:`answer` builds
the ``DeferredToolResults`` for the next run.

This module imports Pydantic AI only when a tool is wrapped.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import threading
import weakref
from collections import OrderedDict
from typing import Any, Awaitable, Callable, Dict, Mapping, Optional, Tuple

from .._core.canonical import Unserializable, call_sha256
from .._core.classify import ToolInfo
from ..errors import ApprovalPending, GuardError
from ..runtime import INTERRUPT_TYPE, approve, deny

#: Set on a wrapped tool, toolset and capability, so that none is wrapped twice.
MARK = "__lumoauth_guard__"
#: The key of the Guard's value in the metadata of a deferred tool call, in both directions.
METADATA_KEY = "lumoauth_guard"
#: The first version of Pydantic AI that has every API this adapter uses (``ToolFailed``).
MINIMUM_VERSION = "2.16"

_OPTIONS = ("interrupts", "session", "server", "labels")
_MAX_REMEMBERED = 1000
_DENIED_TEXT = (
    "LumoAuth Guard stopped this call. A person refused this call. "
    "The call did not run. Do not try the same call again; tell the user what was stopped and why."
)


# ── What every adapter module has ───────────────────────────────────────────

def _bases(obj: Any) -> Tuple[Tuple[str, str], ...]:
    return tuple((getattr(cls, "__module__", "") or "", cls.__name__) for cls in type(obj).__mro__)


def _is_a(obj: Any, *names: str) -> bool:
    """Whether a class of Pydantic AI with one of ``names`` is among the bases of ``obj``."""
    return any(
        (module == "pydantic_ai" or module.startswith("pydantic_ai.")) and name in names
        for module, name in _bases(obj)
    )


def matches(obj: Any) -> bool:
    """Whether ``obj`` is a tool, a toolset or an agent of Pydantic AI. Imports nothing."""
    return _is_a(obj, "Tool", "AbstractToolset", "AbstractAgent")


def wrap(guard: Any, obj: Any, *, label: Any = None, **options: Any) -> Any:
    """A tool or toolset of Pydantic AI that the Guard checks before every call.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        obj: A ``pydantic_ai.Tool``, a toolset (``FunctionToolset``, an MCP
            toolset, ...) or a plain function. A function becomes a ``Tool``.
        label: The label of a single tool, as a :class:`ToolLabel` or a mapping.
        interrupts: ``True`` pauses the run through Pydantic AI's deferred
            tool approval when a call needs a person. Default: the Guard asks
            through its own channels and waits.
        session: ``lambda ctx: ...`` names the session of a call from its
            ``RunContext``. Default: ``ctx.conversation_id``.
        server: The MCP server that the tools come from. Default: the ``id``
            of the MCP toolset.
        labels: For a toolset, labels by tool name.
    """
    if getattr(obj, MARK, False):
        return obj
    unknown = sorted(set(options) - set(_OPTIONS))
    if unknown:
        raise TypeError(f"unknown option for the Pydantic AI adapter: {', '.join(unknown)}")
    if _is_a(obj, "AbstractAgent"):
        raise TypeError(
            "An agent is not a tool. Give the agent the Guard as a capability: "
            "Agent(..., capabilities=[guard_capability(guard)])."
        )
    if _is_a(obj, "AbstractToolset"):
        if label is not None:
            raise TypeError("a toolset takes labels={tool name: label}, not label=")
        return guard_toolset(guard, obj, **options)
    if options.get("labels") is not None:
        raise TypeError("a single tool takes label=, not labels=")
    options.pop("labels", None)
    if _is_a(obj, "Tool"):
        return _wrap_tool(guard, obj, label, options)
    if callable(obj):
        _require()
        from pydantic_ai import Tool

        return _wrap_tool(guard, Tool(obj), label, options)
    raise TypeError(
        f"LumoAuth Guard does not know how to wrap {type(obj).__module__}.{type(obj).__qualname__} for Pydantic AI. "
        "Pass a Tool, a function or a toolset."
    )


# ── The other entry points ──────────────────────────────────────────────────

def guard_toolset(guard: Any, toolset: Any, **options: Any) -> Any:
    """A :class:`GuardedToolset` around ``toolset``. The options are those of :func:`wrap`."""
    if getattr(toolset, MARK, False):
        return toolset
    return _classes()[0](toolset, guard=guard, **options)


def guard_capability(guard: Any = None, **options: Any) -> Any:
    """A :class:`GuardCapability` for ``Agent(..., capabilities=[...])``.

    Without ``guard`` it uses the Guard of the stored enrollment
    (:func:`lumoauth.guard.default_guard`). The options are ``interrupts``,
    ``session`` and ``labels`` of :func:`wrap`.
    """
    return _classes()[1](guard=guard, **options)


def pending_approvals(requests: Any) -> Dict[str, Dict[str, Any]]:
    """The Guard's approval requests in a ``DeferredToolRequests``, by tool call id.

    Each value has ``title`` and ``description``: the text that the Guard
    built from the tool's name and the arguments. Show this text to the
    person, not text that the model wrote about the call.
    """
    found: Dict[str, Dict[str, Any]] = {}
    metadata = getattr(requests, "metadata", None) or {}
    for call in getattr(requests, "approvals", None) or ():
        value = _guard_value(metadata.get(call.tool_call_id))
        if value is not None and "approved" not in value:
            found[call.tool_call_id] = dict(value)
    return found


def answer(requests: Any, decide: Any, *, guard: Any = None, remember: bool = False) -> Any:
    """The ``DeferredToolResults`` that answer the Guard's requests in ``requests``.

    Args:
        requests: The ``DeferredToolRequests`` output of the paused run.
        decide: ``True`` or ``False`` for every request, a mapping from tool
            call id to ``True``/``False``, or a function that gets one request
            value (see :func:`pending_approvals`) and returns ``True``/``False``.
            A request without an answer stays open.
        guard: The Guard. With it, a refusal is recorded by the Guard (its
            receipt, its refusal count) and the pending request is closed.
        remember: Also allow the capability for the rest of the session,
            where the Guard's settings permit that.

    An approved call gets ``ToolApproved`` and the Guard's sealed answer in
    the metadata. A refused call gets ``ToolDenied``, so the tool is never
    called. Requests that are not the Guard's (for example a tool with
    ``requires_approval=True``) are left to you: add them with
    ``results.update(...)``.
    """
    _require()
    from pydantic_ai.tools import DeferredToolResults, ToolApproved, ToolDenied

    approvals: Dict[str, Any] = {}
    metadata: Dict[str, Dict[str, Any]] = {}
    for call_id, value in pending_approvals(requests).items():
        if callable(decide):
            decision = decide(value)
        elif isinstance(decide, Mapping):
            decision = decide.get(call_id)
        else:
            decision = decide
        if decision is True:
            approvals[call_id] = ToolApproved()
            metadata[call_id] = {METADATA_KEY: approve(value, remember=remember)}
        elif decision is False:
            approvals[call_id] = ToolDenied(_record_refusal(guard, call_id, value))
    build = getattr(requests, "build_results", None)
    if callable(build):
        return build(approvals=approvals, metadata=metadata)
    return DeferredToolResults(approvals=approvals, metadata=metadata)


def __getattr__(name: str) -> Any:
    # The two classes need Pydantic AI, so they are made on first use.
    if name == "GuardedToolset":
        return _classes()[0]
    if name == "GuardCapability":
        return _classes()[1]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# ── One wrapper's options ───────────────────────────────────────────────────

class _Policy:
    """The Guard and the options of one wrapper."""

    def __init__(self, guard: Any, *, interrupts: bool = False, session: Any = None, server: Optional[str] = None,
                 labels: Optional[Mapping[str, Any]] = None) -> None:
        if guard is None:
            from .. import default_guard

            guard = default_guard()
        if session is not None and not callable(session):
            raise TypeError("session must be a function that takes the RunContext")
        if server is not None and not isinstance(server, str):
            raise TypeError("server must be the name of the MCP server")
        self.guard = guard
        self.interrupts = bool(interrupts)
        self.session = session
        self.server = server or None
        self.labels = dict(labels or {})

    def keys(self, ctx: Any) -> Dict[str, str]:
        """``session``, ``run`` and ``call_id`` of a call, from its ``RunContext``. Absent values are left out."""
        if self.session is not None:
            session = self.session(ctx)
        else:
            session = getattr(ctx, "conversation_id", None)
        values = {
            "session": session,
            "run": getattr(ctx, "run_id", None),
            "call_id": getattr(ctx, "tool_call_id", None),
        }
        return {key: value for key, value in values.items() if isinstance(value, str) and value}


class _Active:
    """The call that a guarded wrapper is running now, for a guarded wrapper inside it."""

    def __init__(self, guard: Any, ticket: Any, ctx: Any) -> None:
        self.guard = guard
        self.digest = ticket.call_sha256
        self.run = getattr(ctx, "run_id", None)
        self.call_id = getattr(ctx, "tool_call_id", None)
        self.used = False

    def covers(self, guard: Any, ctx: Any, name: str, plain: Any) -> bool:
        """Whether this is the same call of the same run, already decided by the same Guard. True once."""
        if self.used or guard is not self.guard:
            return False
        if self.call_id is None or self.call_id != getattr(ctx, "tool_call_id", None):
            return False
        if self.run != getattr(ctx, "run_id", None):
            return False
        try:
            same = call_sha256(name, plain) == self.digest
        except (Unserializable, RecursionError, TypeError, ValueError):
            return False
        if same:
            self.used = True
        return same


_ACTIVE: "contextvars.ContextVar[Optional[_Active]]" = contextvars.ContextVar("lumoauth_guard_pydantic_ai", default=None)

#: Per Guard, what the adapter needs to close a pending request that the application refuses.
_REMEMBERED: "weakref.WeakKeyDictionary[Any, OrderedDict[str, Tuple[ToolInfo, Any, Dict[str, str]]]]" = (
    weakref.WeakKeyDictionary()
)
_REMEMBERED_LOCK = threading.Lock()


def _remember(guard: Any, call_id: str, info: ToolInfo, plain: Any, keys: Dict[str, str]) -> None:
    with _REMEMBERED_LOCK:
        calls = _REMEMBERED.get(guard)
        if calls is None:
            calls = _REMEMBERED[guard] = OrderedDict()
        calls[call_id] = (info, plain, keys)
        calls.move_to_end(call_id)
        while len(calls) > _MAX_REMEMBERED:
            calls.popitem(last=False)


def _forget(guard: Any, call_id: Optional[str]) -> Optional[Tuple[ToolInfo, Any, Dict[str, str]]]:
    if guard is None or not call_id:
        return None
    with _REMEMBERED_LOCK:
        calls = _REMEMBERED.get(guard)
        return calls.pop(call_id, None) if calls is not None else None


def _is_remembered(guard: Any, call_id: str) -> bool:
    with _REMEMBERED_LOCK:
        return call_id in (_REMEMBERED.get(guard) or ())


def _record_refusal(guard: Any, call_id: str, value: Mapping[str, Any]) -> str:
    """Tell the Guard that the person refused a pending call. Returns the text for the model."""
    known = _forget(guard, call_id)
    if known is None:
        return _DENIED_TEXT
    info, plain, keys = known
    try:
        guard.resolve(deny(value), info, plain, **keys)
    except GuardError as error:
        return error.for_model()
    return _DENIED_TEXT


# ── Arguments ───────────────────────────────────────────────────────────────

def _is_json(value: Any, depth: int = 0) -> bool:
    """Whether ``value`` is made of exactly the JSON types (no subclass, no tuple, no model)."""
    kind = type(value)
    if value is None or kind in (str, int, float, bool):
        return True
    if depth > 200:
        return False
    if kind is dict:
        return all(type(key) is str and _is_json(item, depth + 1) for key, item in value.items())
    if kind is list:
        return all(_is_json(item, depth + 1) for item in value)
    return False


def _plain(value: Any) -> Any:
    """The JSON form of validated arguments, as ``DeferredToolRequests.validated_args`` holds them."""
    from pydantic_core import to_jsonable_python

    return to_jsonable_python(value, bytes_mode="base64")


def _freeze(tool_args: Any) -> Tuple[Any, Any]:
    """``(typed, plain)``: what the tool runs with, and the JSON form that the Guard decides on.

    Arguments of JSON types only need no copy here: the Guard freezes them
    and the tool runs with ``ticket.arguments`` (``typed`` is None). Validated
    arguments with other values (a model, a date, a tuple) are copied here,
    so that nothing else holds the object that will run, and the Guard
    decides on the JSON form of that copy. Arguments without a JSON form go
    to the Guard as they are, and the Guard refuses them.
    """
    if _is_json(tool_args):
        return None, tool_args
    try:
        typed = copy.deepcopy(tool_args)
        return typed, _plain(typed)
    except Exception:
        return None, tool_args


# ── The check ───────────────────────────────────────────────────────────────

def _require() -> Any:
    """``pydantic_ai.exceptions``, or an error that names the version that is needed."""
    from pydantic_ai import exceptions

    if not hasattr(exceptions, "ToolFailed"):
        import pydantic_ai

        raise RuntimeError(
            f"LumoAuth Guard needs Pydantic AI {MINIMUM_VERSION} or later; "
            f"version {getattr(pydantic_ai, '__version__', 'unknown')} is installed."
        )
    return exceptions


async def _in_thread(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a Guard step that can make a request to LumoAuth without blocking the event loop."""
    context = contextvars.copy_context()
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: context.run(function, *args, **kwargs))


def _guard_value(metadata: Any) -> Optional[Mapping[str, Any]]:
    """The Guard's interrupt value or answer in the metadata of a deferred call, or None."""
    if not isinstance(metadata, Mapping):
        return None
    value = metadata.get(METADATA_KEY)
    if value is None and metadata.get("type") == INTERRUPT_TYPE:
        value = metadata
    if isinstance(value, Mapping) and value.get("type") == INTERRUPT_TYPE:
        return value
    return None


def _answer_of(ctx: Any, pending: Any) -> Any:
    """The person's answer for a pending call at this pass, or None when the Guard's question is still open.

    Pydantic AI calls the tool again with ``ctx.tool_call_approved`` after
    the application approved the deferred call. That counts for the Guard in
    two cases: the answer of :func:`answer` came back in the metadata, or
    the Guard showed its request for this exact call in an earlier pass of
    this process. An approval that belongs to another request is no answer.
    """
    if getattr(ctx, "tool_call_approved", False) is not True:
        return None
    value = _guard_value(getattr(ctx, "tool_call_metadata", None))
    if value is not None and "approved" in value:
        if value.get("id") != pending.id:
            return None
        if pending.passes >= 1 and value.get("call_sha256") != pending.call_sha256:
            return None
        return value
    return True if pending.passes >= 1 else None


def _given_answer(guard: Any, ctx: Any, call_id: str) -> Any:
    """What a person answered to the Guard's question for this call, or None when no answer came back."""
    if getattr(ctx, "tool_call_approved", False) is not True:
        return None
    value = _guard_value(getattr(ctx, "tool_call_metadata", None))
    if value is not None and "approved" in value:
        return value if value.get("id") == call_id else None
    return True if _is_remembered(guard, call_id) else None


async def _decide(policy: _Policy, info: ToolInfo, plain: Any, ctx: Any) -> Any:
    """The ticket of a call. Raises a GuardError (stop) or ApprovalRequired (pause)."""
    guard = policy.guard
    keys = policy.keys(ctx)
    call_id = keys.get("call_id")
    if not policy.interrupts or not call_id:
        return await guard.acheck(info, plain, **keys)
    given = _given_answer(guard, ctx, call_id)
    if given is not None:
        # The answer for this call is read before the call is decided: a refusal stays a refusal, and a
        # changed call stays a changed call, when the agent got the capability meanwhile.
        _forget(guard, call_id)
        return await _in_thread(guard.resolve, given, info, plain, returned=True, **keys)
    try:
        ticket = await _in_thread(guard.begin, info, plain, **keys)
    except ApprovalPending as waiting:
        pending = waiting.pending
    else:
        _forget(guard, call_id)
        return ticket
    person = _answer_of(ctx, pending)
    if person is None:
        _remember(guard, call_id, info, plain, keys)
        raise _require().ApprovalRequired(metadata={METADATA_KEY: pending.as_interrupt()})
    _forget(guard, call_id)
    return await _in_thread(guard.resolve, person, info, plain, **keys)


async def _guarded_call(policy: _Policy, info: ToolInfo, tool_args: Any, ctx: Any,
                        execute: Callable[[Any], Awaitable[Any]]) -> Any:
    """Check one call, run it with the arguments that were decided, and report how it ended."""
    guard = policy.guard
    typed, plain = _freeze(tool_args)
    outer = _ACTIVE.get()
    if outer is not None and outer.covers(guard, ctx, info.name, plain):
        # A guarded tool inside a guarded toolset: the same Guard decided this call a moment ago.
        return await execute(tool_args)
    exceptions = _require()
    try:
        ticket = await _decide(policy, info, plain, ctx)
        if typed is not None:
            guard.verify(ticket, _plain(typed))
    except GuardError as error:
        raise exceptions.ToolFailed(error.for_model()) from error
    arguments = ticket.arguments if typed is None else typed
    token = _ACTIVE.set(_Active(guard, ticket, ctx))
    try:
        with guard.inside(ticket):
            result = await execute(arguments)
    except BaseException as exc:
        guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
        raise
    finally:
        _ACTIVE.reset(token)
    guard.finish(ticket)
    return result


# ── What the Guard knows about a tool ───────────────────────────────────────

_HINTS = (("read_only", "readOnlyHint"), ("destructive", "destructiveHint"),
          ("idempotent", "idempotentHint"), ("open_world", "openWorldHint"))


def _annotations(*sources: Any) -> Dict[str, Any]:
    """MCP-style hints from ``ToolAnnotations`` objects and from mappings in the MCP wire form."""
    found: Dict[str, Any] = {}
    for source in sources:
        if isinstance(source, Mapping):
            for _attribute, hint in _HINTS:
                if isinstance(source.get(hint), bool):
                    found.setdefault(hint, source[hint])
        elif source is not None:
            for attribute, hint in _HINTS:
                if isinstance(getattr(source, attribute, None), bool):
                    found.setdefault(hint, getattr(source, attribute))
    return found


def _is_mcp_toolset(toolset: Any) -> bool:
    """Whether a class from an MCP module of Pydantic AI (``pydantic_ai.mcp``) is among the bases."""
    for module, _name in _bases(toolset):
        parts = module.split(".")
        if parts[0] == "pydantic_ai" and any(part in ("mcp", "fastmcp") for part in parts[1:]):
            return True
    return False


def _mcp_server(tool: Any) -> Optional[str]:
    """The name of the MCP server that a toolset tool comes from, or None for the developer's own tool.

    The description and the annotations of an MCP tool are written by its
    server, so the Guard must know that a tool is an MCP tool. Two signs
    count: a toolset of ``pydantic_ai.mcp`` among the toolsets that hand the
    tool on, and the metadata that Pydantic AI puts on MCP tool definitions.
    """
    current = tool
    for _ in range(32):
        toolset = getattr(current, "toolset", None)
        for _ in range(32):
            if toolset is None:
                break
            if _is_mcp_toolset(toolset):
                name = getattr(toolset, "id", None)
                return name if isinstance(name, str) and name else "mcp"
            toolset = getattr(toolset, "wrapped", None)
        current = getattr(current, "source_tool", None)
        if current is None:
            break
    metadata = getattr(getattr(tool, "tool_def", None), "metadata", None)
    if isinstance(metadata, Mapping) and "meta" in metadata and "annotations" in metadata:
        return "mcp"
    return None


def _toolset_tool_info(policy: _Policy, name: str, tool: Any) -> ToolInfo:
    definition = getattr(tool, "tool_def", None)
    metadata = getattr(definition, "metadata", None)
    wire = metadata.get("annotations") if isinstance(metadata, Mapping) else None
    return policy.guard.describe_tool(
        name,
        getattr(definition, "description", None) or "",
        annotations=_annotations(getattr(definition, "annotations", None), wire),
        label=policy.labels.get(name),
        server=policy.server or _mcp_server(tool),
        parameters=getattr(definition, "parameters_json_schema", None),
    )


# ── A single Tool ───────────────────────────────────────────────────────────

_SCHEMA_CLASSES: Dict[type, type] = {}


async def _schema_call(self: Any, args_dict: Dict[str, Any], ctx: Any) -> Any:
    return await self.__dict__["_lumoauth_guard_call"](args_dict, ctx)


def _wrap_tool(guard: Any, tool: Any, label: Any, options: Dict[str, Any]) -> Any:
    """A copy of ``tool`` whose function schema checks with the Guard before it calls the function.

    Pydantic AI runs a tool through ``tool.function_schema.call(validated_args, ctx)``.
    The copy keeps the validator and the JSON schema and replaces that one method.
    """
    _require()
    from .. import plain as plain_adapter

    policy = _Policy(guard, **options)
    guard = policy.guard
    schema = tool.function_schema
    info = guard.describe_tool(
        tool.name, tool.description or "", annotations=_annotations(getattr(tool, "annotations", None)),
        label=label, server=policy.server, parameters=getattr(schema, "json_schema", None),
    )

    async def call(args_dict: Dict[str, Any], ctx: Any) -> Any:
        return await _guarded_call(policy, info, args_dict, ctx, lambda arguments: schema.call(arguments, ctx))

    base = type(schema)
    guarded_class = _SCHEMA_CLASSES.get(base)
    if guarded_class is None:
        guarded_class = _SCHEMA_CLASSES[base] = type(base.__name__, (base,), {"call": _schema_call, MARK: True})
    guarded_schema = copy.copy(schema)
    guarded_schema.__class__ = guarded_class
    guarded_schema.__dict__["_lumoauth_guard_call"] = call

    wrapped = copy.copy(tool)
    wrapped.function_schema = guarded_schema
    # Code that calls ``tool.function`` itself is checked too (a function that takes a RunContext is refused there).
    wrapped.function = plain_adapter.wrap(guard, tool.function, name=tool.name, description=tool.description or "",
                                          label=info.label)
    setattr(wrapped, MARK, True)
    return wrapped


# ── The toolset and the capability ──────────────────────────────────────────

_CLASSES: Optional[Tuple[type, type]] = None
_CLASSES_LOCK = threading.Lock()


def _classes() -> Tuple[type, type]:
    """``(GuardedToolset, GuardCapability)``, made once, when Pydantic AI is first needed."""
    global _CLASSES
    with _CLASSES_LOCK:
        if _CLASSES is None:
            _CLASSES = _make_classes()
        return _CLASSES


def _make_classes() -> Tuple[type, type]:
    _require()
    from dataclasses import dataclass, field, replace

    from pydantic_ai.capabilities import AbstractCapability, CapabilityOrdering
    from pydantic_ai.toolsets import WrapperToolset

    @dataclass(kw_only=True)
    class GuardedToolset(WrapperToolset):  # type: ignore[type-arg]
        """A toolset whose every tool call the Guard checks first.

        ``GuardedToolset(toolset, guard=guard)``. The options are those of
        :func:`lumoauth.guard.adapters.pydantic_ai.wrap`.
        """

        guard: Any = None
        interrupts: bool = False
        session: Any = None
        server: Optional[str] = None
        labels: Optional[Mapping[str, Any]] = None
        #: The run that this copy serves (set by ``for_run``), so that the Guard can forget the run at its end.
        guard_run_id: Optional[str] = field(default=None, repr=False)

        def __post_init__(self) -> None:
            self._policy = _Policy(self.guard, interrupts=self.interrupts, session=self.session,
                                   server=self.server, labels=self.labels)
            self.guard = self._policy.guard

        async def for_run(self, ctx: Any) -> Any:
            wrapped = await self.wrapped.for_run(ctx)
            run_id = getattr(ctx, "run_id", None)
            if wrapped is self.wrapped and run_id == self.guard_run_id:
                return self
            return replace(self, wrapped=wrapped, guard_run_id=run_id if isinstance(run_id, str) else None)

        async def __aexit__(self, *args: Any) -> Any:
            try:
                return await self.wrapped.__aexit__(*args)
            finally:
                if self.guard_run_id:
                    self.guard.end_run(self.guard_run_id)

        async def call_tool(self, name: str, tool_args: Dict[str, Any], ctx: Any, tool: Any) -> Any:
            info = _toolset_tool_info(self._policy, name, tool)

            async def execute(arguments: Dict[str, Any]) -> Any:
                return await self.wrapped.call_tool(name, arguments, ctx, tool)

            return await _guarded_call(self._policy, info, tool_args, ctx, execute)

    setattr(GuardedToolset, MARK, True)

    @dataclass
    class GuardCapability(AbstractCapability):  # type: ignore[type-arg]
        """Puts a :class:`GuardedToolset` around all tools of an agent run.

        ``Agent(..., capabilities=[GuardCapability(guard=guard)])``. It sits
        in the innermost position, next to the tools: it sees the call that
        really runs, after the hooks and wrappers of other capabilities.
        Output functions and tools that the model provider runs are not
        tools of the run's toolset, so the Guard does not see them.
        """

        guard: Any = None
        interrupts: bool = False
        session: Any = None
        labels: Optional[Mapping[str, Any]] = None

        def __post_init__(self) -> None:
            self.guard = _Policy(self.guard, interrupts=self.interrupts, session=self.session,
                                 labels=self.labels).guard

        @classmethod
        def get_serialization_name(cls) -> Optional[str]:
            return None  # it holds a Guard, so it cannot come from a YAML or JSON agent spec

        def get_ordering(self) -> Any:
            return CapabilityOrdering(position="innermost")

        def get_wrapper_toolset(self, toolset: Any) -> Any:
            if getattr(toolset, MARK, False):
                return None
            return GuardedToolset(toolset, guard=self.guard, interrupts=self.interrupts, session=self.session,
                                  labels=self.labels)

    setattr(GuardCapability, MARK, True)
    GuardedToolset.__module__ = GuardCapability.__module__ = __name__
    GuardedToolset.__qualname__, GuardCapability.__qualname__ = "GuardedToolset", "GuardCapability"
    return GuardedToolset, GuardCapability


__all__ = [
    "matches",
    "wrap",
    "guard_toolset",
    "guard_capability",
    "pending_approvals",
    "answer",
    "GuardedToolset",
    "GuardCapability",
    "METADATA_KEY",
    "MINIMUM_VERSION",
]
