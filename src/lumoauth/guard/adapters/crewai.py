"""The Guard for CrewAI (``crewai`` 1.15.16 or later).

Support level: experimental. The tests of this adapter run only where its
framework is installed. The CI of the SDK does not install it, and no
reference application uses this adapter. Its interface can change in a minor
version of ``lumoauth``. The supported adapter is
:mod:`lumoauth.guard.adapters.langchain`.

Two ways in. Use both for a crew: wrap your own tools, and install the hooks
for every other tool call.

``wrap(guard, tool)``
    What ``guard.tools([...])`` calls for a CrewAI tool (a ``BaseTool``
    subclass or a ``@tool`` function). It returns a tool of the same class
    with the same name, description and schema. The Guard checks each call at
    the last step before the tool's own code runs (``_run``, ``_arun``, or the
    function of a ``@tool``), with the arguments as CrewAI validated them, and
    the code runs with the Guard's own copy of those arguments. A plain
    function that is passed to this function becomes a ``@tool`` first.

``guard_hooks(guard)``
    The complete way for a crew. It registers CrewAI's ``before_tool_call``
    and ``after_tool_call`` hooks, which CrewAI runs for every tool call of
    every agent: your tools, MCP tools, the delegation tools, memory tools::

        from lumoauth.guard import Guard
        from lumoauth.guard.adapters.crewai import guard_hooks

        guard = Guard()
        guard_hooks(guard)
        crew.kickoff()

    The hooks are global: one Guard checks every tool call in the process.
    A tool that is also wrapped by the same Guard is asked about once.

A call that the Guard stops is not run. The model gets ``error.for_model()``
as the result of the call: a wrapped tool returns it as a CrewAI
``ToolFailure``, and the hooks put it in place of the tool's output. Neither
is an exception, so CrewAI does not run the call again.

CrewAI cannot pause one tool call and resume it later, so this adapter has no
``interrupts=True``. The Guard asks through its own channels and the tool call
waits for the answer.

One ``crew.kickoff()`` is one Guard run: the adapter names the run by
CrewAI's execution id (``crewai.execution.get_execution_uuid()``), and ends it
when the kickoff ends. The session is the run, unless you name one with
``session=`` or with ``with guard.run(session=...)`` around the kickoff.

This module imports CrewAI only when a tool is wrapped or the hooks are made.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import functools
import inspect
import re
import threading
import weakref
from collections import OrderedDict
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from .._core.classify import ToolInfo
from ..errors import GuardError
from ..plain import bind_arguments, call_with

#: Set on a wrapped tool, so that it is never wrapped twice.
MARK = "__lumoauth_guard__"
#: The first version of CrewAI that has every API this adapter uses (``crewai.execution``).
MINIMUM_VERSION = "1.15.16"
#: The key of the Guard's facts in ``ToolFailure.details`` of a refused call.
DETAILS_KEY = "lumoauth_guard"

_TOOL_OPTIONS = ("session", "server")
_TOOLS = ("BaseTool", "CrewStructuredTool")
_OWNERS = ("Crew", "BaseAgent", "LiteAgent")
_STATE = "_lumoauth_guard_state"
_MAX_KEPT = 1024
_MAX_RUNS = 10000
#: What CrewAI tells the model when a hook stops a call, before the Guard's hook puts its own text there.
_BLOCKED_BY_HOOK = "Tool execution blocked by hook. Tool: "
_COMPOSITE = re.compile(r"^Tool Name:.*\nTool Arguments:.*\nTool Description:\s*", re.DOTALL)
_STOPPED = (
    "LumoAuth Guard stopped this call. {} "
    "The call did not run. Do not try the same call again; tell the user what was stopped and why."
)
_NO_INTERRUPTS = (
    "The CrewAI adapter has no interrupts=True: CrewAI cannot pause one tool call and resume it later. "
    "The Guard asks through its own approval channels and the tool call waits."
)


# ── What every adapter module has ───────────────────────────────────────────

def _is_a(obj: Any, *names: str) -> bool:
    """Whether a class of CrewAI with one of ``names`` is among the bases of ``obj``."""
    for cls in type(obj).__mro__:
        module = getattr(cls, "__module__", "") or ""
        if (module == "crewai" or module.startswith("crewai.")) and cls.__name__ in names:
            return True
    return False


def matches(obj: Any) -> bool:
    """Whether ``obj`` is a tool, an agent or a crew of CrewAI. Imports nothing."""
    return _is_a(obj, *_TOOLS, *_OWNERS)


def wrap(guard: Any, obj: Any, *, label: Any = None, **options: Any) -> Any:
    """A CrewAI tool that the Guard checks before every call.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        obj: A ``BaseTool`` (a subclass instance, a ``@tool``, an MCP tool of
            CrewAI) or a plain function. A function becomes a ``@tool``.
        label: The label of the tool, as a :class:`ToolLabel` or a mapping.
        session: A function without arguments that returns the session of
            the current call. Default: the run (one ``crew.kickoff()``).
        server: The MCP server that the tool comes from. Default: the
            ``server_name`` of an MCP tool of CrewAI. Give it for an MCP tool
            that another package made.
    """
    if _state_of(obj) is not None:
        return obj
    if options.pop("interrupts", False):
        raise TypeError(_NO_INTERRUPTS)
    unknown = sorted(set(options) - set(_TOOL_OPTIONS))
    if unknown:
        raise TypeError(f"unknown option for the CrewAI adapter: {', '.join(unknown)}")
    if _is_a(obj, *_OWNERS):
        raise TypeError(
            "A crew or an agent is not a tool. Wrap its tools with guard.tools([...]), "
            "and call guard_hooks(guard) once so that every tool call of the crew is checked."
        )
    if _is_a(obj, "BaseTool"):
        return _wrap_tool(_Policy(guard, **options), obj, label)
    if _is_a(obj, "CrewStructuredTool"):
        return _wrap_structured(_Policy(guard, **options), obj, label)
    if callable(obj):
        _require()
        from crewai.tools import tool as make_tool

        return _wrap_tool(_Policy(guard, **options), make_tool(obj), label)
    raise TypeError(
        f"LumoAuth Guard does not know how to wrap {type(obj).__module__}.{type(obj).__qualname__} for CrewAI. "
        "Pass a CrewAI tool or a function."
    )


# ── The other entry points ──────────────────────────────────────────────────

def guard_hooks(guard: Any = None, *, labels: Optional[Mapping[str, Any]] = None,
                session: Optional[Callable[[Any], Any]] = None) -> "GuardHooks":
    """Make the Guard check every tool call that CrewAI makes in this process.

    Registers one ``before_tool_call`` and one ``after_tool_call`` hook.
    Calling it again for the same Guard changes the options and registers
    nothing new. The result removes the hooks with ``remove()``, and works as
    a context manager: ``with guard_hooks(guard): crew.kickoff()``.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`. Default: the Guard of this process.
        labels: Labels by tool name, such as ``{"create_refund": {"risk": "external"}}``.
        session: ``lambda context: ...`` names the session of a call from
            CrewAI's ``ToolCallHookContext`` (``context.crew``,
            ``context.agent``, ``context.task``). Default: the run.
    """
    _require()
    policy = _Policy(guard, labels=labels, session=session)
    with _HOOKS_LOCK:
        hooks = _HOOKS.get(policy.guard)
        if hooks is None:
            hooks = _HOOKS[policy.guard] = GuardHooks(policy)
        else:
            hooks._policy = policy
    hooks.install()
    return hooks


def is_refusal(result: Any) -> bool:
    """Whether ``result`` is what a wrapped tool returns for a call that the Guard stopped."""
    details = getattr(result, "details", None)
    return isinstance(details, Mapping) and DETAILS_KEY in details and _is_a(result, "ToolFailure")


# ── One wrapper's options ───────────────────────────────────────────────────

class _Policy:
    """The Guard and the options of one wrapper. A copy of a guarded tool keeps the same one."""

    def __init__(self, guard: Any, *, session: Any = None, server: Optional[str] = None,
                 labels: Optional[Mapping[str, Any]] = None) -> None:
        if guard is None:
            from .. import default_guard

            guard = default_guard()
        if session is not None and not callable(session):
            raise TypeError("session must be a function")
        if server is not None and not isinstance(server, str):
            raise TypeError("server must be the name of the MCP server")
        self.guard = guard
        self.session = session
        self.server = server or None
        self.labels = {_simple(name): value for name, value in dict(labels or {}).items()}

    def __copy__(self) -> "_Policy":
        return self

    def __deepcopy__(self, memo: Any) -> "_Policy":
        return self

    def keys(self, *context: Any) -> Dict[str, str]:
        """``run`` and ``session`` of a call. Absent values are left out, and the Guard uses its own."""
        values: Dict[str, str] = {}
        run = _execution_id()
        if run is not None:
            values["run"] = run
            _note_run(self.guard, run)
        if self.session is not None:
            session = self.session(*context)
            if session is not None and str(session):
                values["session"] = str(session)
        return values


class _State:
    """What a guarded tool object carries: its policy and what the Guard knows about the tool."""

    def __init__(self, policy: _Policy, info: ToolInfo, schema: Any = None) -> None:
        self.policy = policy
        self.info = info
        #: The tool's ``args_schema``: how CrewAI validates the arguments of a call before the tool gets them.
        self.schema = schema

    def __copy__(self) -> "_State":
        return self

    def __deepcopy__(self, memo: Any) -> "_State":
        return self


def _state_of(obj: Any) -> Optional[_State]:
    """The Guard state of a wrapped tool, or None for a tool that is not wrapped."""
    private = getattr(obj, "__pydantic_private__", None)
    state = private.get(_STATE) if isinstance(private, dict) else None
    if state is None:
        state = getattr(getattr(obj, "func", None), MARK, None)
    return state if isinstance(state, _State) else None


# ── CrewAI, imported late ───────────────────────────────────────────────────

def _require() -> Any:
    """The CrewAI modules that the adapter needs, or an error that names the version that is needed."""
    try:
        from crewai.execution import get_execution_uuid  # noqa: F401
        from crewai.hooks.dispatch import InterceptionPoint
        from crewai.tools import tool_failure

        InterceptionPoint.EXECUTION_END
        tool_failure.ToolFailure
    except (ImportError, AttributeError) as exc:
        try:
            from importlib.metadata import version

            installed = "version " + version("crewai") + " is installed"
        except Exception:
            installed = "it is not installed"
        raise RuntimeError(f"LumoAuth Guard needs CrewAI {MINIMUM_VERSION} or later; {installed}.") from exc
    return tool_failure


def _simple(name: Any) -> str:
    """A tool name as the model sees it (CrewAI's own rule), so that two spellings of a name meet."""
    if not isinstance(name, str):
        return ""
    try:
        from crewai.utilities.string_utils import sanitize_tool_name

        return sanitize_tool_name(name)
    except Exception:
        return name


def _execution_id() -> Optional[str]:
    """CrewAI's id of the kickoff that the current call belongs to, or None outside a kickoff."""
    try:
        from crewai.execution import get_execution_uuid

        value = get_execution_uuid()
    except Exception:
        return None
    return value if isinstance(value, str) and value else None


# ── Runs: one kickoff is one Guard run ──────────────────────────────────────

_RUNS_LOCK = threading.Lock()
#: Kickoffs in progress by execution id: how many crews and flows are open in it.
_DEPTH: "OrderedDict[str, int]" = OrderedDict()
#: The Guards that counted a call in an execution, so that its end can end their runs.
_COUNTED: Dict[str, "weakref.WeakSet[Any]"] = {}


def _note_run(guard: Any, run: str) -> None:
    with _RUNS_LOCK:
        if run in _DEPTH:
            guards = _COUNTED.get(run)
            if guards is None:
                guards = _COUNTED[run] = weakref.WeakSet()
            guards.add(guard)


def _execution_started(context: Any) -> None:
    run = _execution_id()
    if run is not None:
        with _RUNS_LOCK:
            _DEPTH[run] = _DEPTH.get(run, 0) + 1
            while len(_DEPTH) > _MAX_RUNS:
                old, _depth = _DEPTH.popitem(last=False)
                _COUNTED.pop(old, None)


def _execution_ended(context: Any) -> None:
    """End the Guard runs of a kickoff when its outermost crew or flow ends.

    A crew inside a flow shares the execution id of the flow, so an end only
    counts when every start that was seen for the id has ended. An id whose
    start was not seen is left alone: ending a run too early would start its
    budget again.
    """
    run = _execution_id()
    if run is None:
        return
    with _RUNS_LOCK:
        depth = _DEPTH.get(run)
        if depth is None:
            return
        if depth > 1:
            _DEPTH[run] = depth - 1
            return
        del _DEPTH[run]
        guards = list(_COUNTED.pop(run, ()))
    for guard in guards:
        guard.end_run(run)


def _watch_executions() -> None:
    """Register the two hooks that tell the adapter where a kickoff starts and ends (once)."""
    from crewai.hooks.dispatch import InterceptionPoint, get_hooks, register

    with _RUNS_LOCK:
        for point, hook in ((InterceptionPoint.EXECUTION_START, _execution_started),
                            (InterceptionPoint.EXECUTION_END, _execution_ended)):
            if hook not in get_hooks(point):
                register(point, hook)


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
    """The JSON form of validated arguments."""
    from pydantic_core import to_jsonable_python

    return to_jsonable_python(value, bytes_mode="base64")


def _freeze(arguments: Any) -> Tuple[Any, Any]:
    """``(typed, plain)``: what the tool runs with, and the JSON form that the Guard decides on.

    Arguments of JSON types only need no copy here: the Guard freezes them
    and the tool runs with ``ticket.arguments`` (``typed`` is None). Validated
    arguments with other values (a model, a date, a tuple) are copied here,
    so that nothing else holds the object that will run, and the Guard
    decides on the JSON form of that copy. Arguments without a JSON form go
    to the Guard as they are, and the Guard refuses them.
    """
    if _is_json(arguments):
        return None, arguments
    try:
        typed = copy.deepcopy(arguments)
        return typed, _plain(typed)
    except Exception:
        return None, arguments


# ── What the Guard knows about a tool ───────────────────────────────────────

def _mcp_facts(tool: Any) -> Optional[Tuple[str, str]]:
    """``(server, tool name on the server)`` of an MCP tool of CrewAI, or None.

    The description of an MCP tool is written by its server, so the Guard
    must know that a tool is an MCP tool. CrewAI's MCP tools
    (``MCPNativeTool``, ``MCPToolWrapper``) carry both names.
    """
    server = getattr(tool, "server_name", None)
    original = getattr(tool, "original_tool_name", None)
    if isinstance(server, str) and server and isinstance(original, str) and original:
        return server, original
    return None


def _describe(policy: _Policy, tool: Any, called: Optional[str] = None, label: Any = None) -> ToolInfo:
    """The :class:`ToolInfo` of a CrewAI tool. ``called`` is the name of the call when no tool object is known."""
    guard = policy.guard
    written = getattr(tool, "name", None)
    written = written if isinstance(written, str) and written else None
    name = _simple(written) if written else (called or "tool")
    description = getattr(tool, "description", None)
    description = _COMPOSITE.sub("", description) if isinstance(description, str) else ""
    server = policy.server
    facts = _mcp_facts(tool)
    if facts is not None:
        server = server or facts[0]
        name = facts[1]
    if label is None:
        for key in (called, name, written):
            if key and _simple(key) in policy.labels:
                label = policy.labels[_simple(key)]
                break
    if label is None and written:
        # ``Guard(labels=...)`` may name the tool as the developer wrote it ("Send Email").
        label = guard.describe_tool(written).label
    return guard.describe_tool(name, description, label=label, server=server,
                               parameters=getattr(tool, "args_schema", None))


# ── Refusals ────────────────────────────────────────────────────────────────

def _refusal(error: GuardError) -> Any:
    """What a wrapped tool returns for a call that the Guard stopped.

    A ``ToolFailure`` is CrewAI's own way to say that a call did not do what
    it was asked. The model reads ``error.for_model()``. CrewAI records the
    failure on the task output, never stores it in its tool cache, does not
    take it as the final answer of a ``result_as_answer`` tool, and does not
    run the call again.
    """
    return _require().ToolFailure(
        message=error.for_model(),
        retryable=False,
        details={DETAILS_KEY: {"reason": error.reason, "decision": error.decision, "tool": error.tool}},
    )


def _error_code(result: Any) -> Optional[str]:
    """The error code of a ``ToolFailure`` that a tool returned, or None for a result."""
    if not _is_a(result, "ToolFailure"):
        return None
    code = getattr(result, "code", None) or getattr(getattr(result, "reason", None), "value", None) or "tool_failure"
    return str(code)[:64]


# ── The call that the hooks decided, for a wrapped tool inside it ───────────

class _Entry:
    """One tool call that the Guard's ``before_tool_call`` hook decided."""

    __slots__ = ("guard", "name", "real", "ticket", "refusal", "covered", "error", "outer")

    def __init__(self, guard: Any, name: str, real: Any, ticket: Any, refusal: Optional[str]) -> None:
        self.guard = guard
        self.name = name
        #: CrewAI's own argument object: the one that the tool is called with.
        self.real = real
        self.ticket = ticket
        self.refusal = refusal
        #: Set by a wrapped tool of the same Guard that ran under this decision.
        self.covered = False
        #: The class name of the exception that such a tool raised.
        self.error: Optional[str] = None
        #: The Guard's mark that the tool of this call runs, until the ``after_tool_call`` hook.
        self.outer: Any = None


_ACTIVE: "contextvars.ContextVar[Optional[_Entry]]" = contextvars.ContextVar("lumoauth_guard_crewai", default=None)


def _covered(state: _State, arguments: Dict[str, Any]) -> Optional[_Entry]:
    """The decision of the Guard's hook for this very call, made a moment ago. Given once for a call.

    The hook decides on the arguments as the model sent them, and CrewAI
    validates them against the tool's schema before the tool gets them. So
    the arguments here must be the decided arguments, or what the schema
    makes of them, and CrewAI's own argument object must still be the
    decided call. Anything else is a call that the Guard has not seen, and
    the wrapped tool asks for itself.
    """
    entry = _ACTIVE.get()
    if entry is None or entry.covered or entry.ticket is None:
        return None
    if entry.guard is not state.policy.guard or entry.name != state.info.name:
        return None
    guard, ticket = entry.guard, entry.ticket
    try:
        got = _freeze(arguments)[1]
        same = guard.same_call(ticket, got)
        if not same and guard.same_call(ticket, _freeze(entry.real)[1]):
            fields = getattr(state.schema, "model_fields", None)
            if fields:
                validated = _freeze(state.schema.model_validate(entry.real).model_dump())[1]
                same = _same_json(got, validated)
    except Exception:
        return None
    if not same:
        return None
    entry.covered = True
    return entry


def _same_json(left: Any, right: Any) -> bool:
    """Whether two argument values have the same canonical JSON form."""
    from .._core.canonical import canonical_json

    return canonical_json(left) == canonical_json(right)


# ── The check of a wrapped tool ─────────────────────────────────────────────

def _verified(guard: Any, ticket: Any, arguments: Any) -> None:
    """Raise unless ``arguments`` still are the call of the ticket; the ticket's budget step is given back."""
    try:
        guard.verify(ticket, arguments)
    except GuardError:
        guard.release(ticket)
        raise


def _finish(guard: Any, ticket: Any, result: Any) -> None:
    code = _error_code(result)
    if code is None:
        guard.finish(ticket)
    else:
        guard.finish(ticket, outcome="failed", error_code=code)


def _sync_call(state: _State, signature: inspect.Signature, function: Callable[..., Any],
               args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Any:
    """Check one call, run it with the arguments that were decided, and report how it ended."""
    guard = state.policy.guard
    arguments = bind_arguments(signature, args, kwargs)
    entry = _covered(state, arguments)
    if entry is not None:
        try:
            return function(*args, **kwargs)  # the hooks decided this call and report how it ends
        except BaseException as exc:
            entry.error = exc.__class__.__name__[:64]
            raise
    typed, plain = _freeze(arguments)
    try:
        ticket = guard.check(state.info, plain, **state.policy.keys())
        if typed is not None:
            _verified(guard, ticket, _plain(typed))
    except GuardError as error:
        return _refusal(error)
    try:
        with guard.inside(ticket):
            result = call_with(function, signature, ticket.arguments if typed is None else typed)
    except BaseException as exc:
        guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
        raise
    if asyncio.iscoroutine(result):
        return _finish_later(guard, ticket, result)  # a sync ``_run`` that hands back a coroutine
    _finish(guard, ticket, result)
    return result


async def _finish_later(guard: Any, ticket: Any, awaitable: Any) -> Any:
    try:
        with guard.inside(ticket):
            result = await awaitable
    except BaseException as exc:
        guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
        raise
    _finish(guard, ticket, result)
    return result


async def _async_call(state: _State, signature: inspect.Signature, function: Callable[..., Any],
                      args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Any:
    """:func:`_sync_call` for an async tool. The wait for a person does not block the event loop."""
    guard = state.policy.guard
    arguments = bind_arguments(signature, args, kwargs)
    entry = _covered(state, arguments)
    if entry is not None:
        try:
            return await function(*args, **kwargs)
        except BaseException as exc:
            entry.error = exc.__class__.__name__[:64]
            raise
    typed, plain = _freeze(arguments)
    try:
        ticket = await guard.acheck(state.info, plain, **state.policy.keys())
        if typed is not None:
            _verified(guard, ticket, _plain(typed))
    except GuardError as error:
        return _refusal(error)
    return await _finish_later(guard, ticket,
                               call_with(function, signature, ticket.arguments if typed is None else typed))


def _guarded_function(state: _State, function: Callable[..., Any]) -> Callable[..., Any]:
    """A function that the Guard checks first, in place of the function of a ``@tool``.

    The function is made here and keeps its own qualified name, so CrewAI
    cannot save it by name in a checkpoint: a restored tool refuses to run
    and never finds the unguarded function.
    """
    signature = inspect.signature(function)
    if inspect.iscoroutinefunction(function):
        async def guarded(*args: Any, **kwargs: Any) -> Any:
            return await _async_call(state, signature, function, args, kwargs)
    else:
        def guarded(*args: Any, **kwargs: Any) -> Any:
            return _sync_call(state, signature, function, args, kwargs)

    guarded.__name__ = getattr(function, "__name__", "tool")
    guarded.__doc__ = getattr(function, "__doc__", None)
    guarded.__signature__ = signature  # type: ignore[attr-defined]
    setattr(guarded, MARK, state)
    return guarded


# ── A BaseTool ──────────────────────────────────────────────────────────────

_CLASSES: Dict[type, type] = {}
_CLASSES_LOCK = threading.Lock()


def _own_state(tool: Any) -> _State:
    state = _state_of(tool)
    if state is None:
        raise RuntimeError(
            "This tool was guarded by LumoAuth Guard, and this copy has no Guard (it was restored or rebuilt). "
            "It does not run. Wrap the tool again."
        )
    return state


def _without_self(function: Callable[..., Any]) -> inspect.Signature:
    signature = inspect.signature(function)
    return signature.replace(parameters=list(signature.parameters.values())[1:])


def _guarded_class(base: type) -> type:
    """A subclass of a tool class whose ``_run`` and ``_arun`` ask the Guard first. Made once for a class."""
    with _CLASSES_LOCK:
        made = _CLASSES.get(base)
        if made is not None:
            return made
        from crewai.tools.base_tool import BaseTool, Tool

        namespace: Dict[str, Any] = {
            "__module__": __name__,
            "__qualname__": "Guarded_" + f"{base.__module__}.{base.__qualname__}".replace(".", "_"),
            "__doc__": base.__doc__,
            _STATE: None,
            MARK: property(lambda self: _state_of(self) is not None),
        }
        if not issubclass(base, Tool):
            if base.run is not BaseTool.run or base.arun is not BaseTool.arun:
                raise TypeError(
                    f"{base.__module__}.{base.__qualname__} replaces run() or arun() of CrewAI's BaseTool, "
                    "so the Guard cannot tell where its code runs. Put the tool's code in _run() and wrap it again."
                )
            base_run = base._run
            run_signature = _without_self(base_run)
            if inspect.iscoroutinefunction(base_run):
                async def _run(self: Any, *args: Any, **kwargs: Any) -> Any:
                    return await _async_call(_own_state(self), run_signature, functools.partial(base_run, self),
                                             args, kwargs)
            else:
                def _run(self: Any, *args: Any, **kwargs: Any) -> Any:  # type: ignore[misc]
                    return _sync_call(_own_state(self), run_signature, functools.partial(base_run, self),
                                      args, kwargs)
            namespace["_run"] = _run
            base_arun = base._arun
            if base_arun is not BaseTool._arun:
                arun_signature = _without_self(base_arun)

                async def _arun(self: Any, *args: Any, **kwargs: Any) -> Any:
                    return await _async_call(_own_state(self), arun_signature, functools.partial(base_arun, self),
                                             args, kwargs)

                namespace["_arun"] = _arun
        made = _CLASSES[base] = type(base)("Guarded" + base.__name__, (base,), namespace)
        return made


def _wrap_tool(policy: _Policy, tool: Any, label: Any) -> Any:
    """A copy of ``tool``, of a subclass of its class, that asks the Guard before the tool's code runs.

    CrewAI runs a tool through ``run`` (native tool calls), through a
    ``CrewStructuredTool`` made from ``_run`` (text tool calls), or through
    ``arun``. For a ``@tool`` all of them call ``tool.func``, so the copy
    gets a checked function. For a class with its own ``_run`` the subclass
    replaces ``_run`` and ``_arun``.
    """
    _require()
    from crewai.tools.base_tool import Tool

    _watch_executions()
    guarded_class = _guarded_class(type(tool))
    state = _State(policy, _describe(policy, tool, label=label), getattr(tool, "args_schema", None))
    wrapped = tool.model_copy()
    object.__setattr__(wrapped, "__class__", guarded_class)
    private = dict(getattr(wrapped, "__pydantic_private__", None) or {})
    private[_STATE] = state
    object.__setattr__(wrapped, "__pydantic_private__", private)
    if isinstance(tool, Tool):
        object.__setattr__(wrapped, "func", _guarded_function(state, tool.func))
    return wrapped


def _wrap_structured(policy: _Policy, tool: Any, label: Any) -> Any:
    """A copy of a ``CrewStructuredTool`` that was made from a function, with a checked function."""
    _require()
    if getattr(tool, "_original_tool", None) is not None:
        raise TypeError(
            "This CrewStructuredTool was made from a CrewAI tool, and CrewAI can also run that tool itself. "
            "Wrap the tool that it was made from."
        )
    if not callable(getattr(tool, "func", None)):
        raise TypeError("This CrewStructuredTool has no function to guard.")
    _watch_executions()
    state = _State(policy, _describe(policy, tool, label=label), getattr(tool, "args_schema", None))
    return tool.model_copy(update={"func": _guarded_function(state, tool.func)})


# ── The hooks ───────────────────────────────────────────────────────────────

_HOOKS: "weakref.WeakKeyDictionary[Any, GuardHooks]" = weakref.WeakKeyDictionary()
_HOOKS_LOCK = threading.Lock()


class GuardHooks:
    """The Guard's two tool call hooks. Made by :func:`guard_hooks`."""

    def __init__(self, policy: _Policy) -> None:
        self._policy = policy
        self._lock = threading.Lock()
        #: Decided calls that wait for their ``after_tool_call``, by the identity of CrewAI's argument object.
        self._entries: "OrderedDict[int, _Entry]" = OrderedDict()
        self._before = self.before_tool_call
        self._after = self.after_tool_call

    @property
    def installed(self) -> bool:
        from crewai.hooks import get_after_tool_call_hooks, get_before_tool_call_hooks

        return self._before in get_before_tool_call_hooks() and self._after in get_after_tool_call_hooks()

    def install(self) -> "GuardHooks":
        """Register the hooks (once). The Guard's hook should be the last ``before_tool_call`` hook."""
        from crewai.hooks import (get_after_tool_call_hooks, get_before_tool_call_hooks,
                                  register_after_tool_call_hook, register_before_tool_call_hook)

        _watch_executions()
        with _HOOKS_LOCK:
            if self._before not in get_before_tool_call_hooks():
                register_before_tool_call_hook(self._before)
            if self._after not in get_after_tool_call_hooks():
                register_after_tool_call_hook(self._after)
        return self

    def remove(self) -> None:
        """Take the hooks out. Tool calls are no longer checked by them."""
        from crewai.hooks import unregister_after_tool_call_hook, unregister_before_tool_call_hook

        with _HOOKS_LOCK:
            unregister_before_tool_call_hook(self._before)
            unregister_after_tool_call_hook(self._after)
            if _HOOKS.get(self._policy.guard) is self:
                del _HOOKS[self._policy.guard]

    def __enter__(self) -> "GuardHooks":
        return self.install()

    def __exit__(self, *exc_info: Any) -> None:
        self.remove()

    # CrewAI calls the two methods below.

    def before_tool_call(self, context: Any) -> Optional[bool]:
        """Decide one tool call. ``False`` stops it; CrewAI then does not run the tool.

        CrewAI goes on with the call when a hook raises, so nothing leaves
        this method as an ordinary exception: an error here stops the call.
        """
        real = getattr(context, "tool_input", None)
        try:
            return self._decide(context, real)
        except Exception as exc:
            self._keep(real, _Entry(self._policy.guard, "", real, None, _STOPPED.format(
                f"The Guard could not check the call ({exc.__class__.__name__}).")))
            return False

    def _decide(self, context: Any, real: Any) -> Optional[bool]:
        policy = self._policy
        guard = policy.guard
        if not isinstance(real, dict):
            raise TypeError("the arguments of the call are not a mapping")
        structured = getattr(context, "tool", None)
        tool = getattr(structured, "_original_tool", None) or structured
        called = getattr(context, "tool_name", None)
        info = _describe(policy, tool, called if isinstance(called, str) and called else None)
        decoy = copy.deepcopy(real)
        _typed, plain = _freeze(real)
        try:
            ticket = guard.check(info, plain, **policy.keys(context))
            # The wait for a person can be long. The tool runs with CrewAI's object, so it must still be that call.
            _verified(guard, ticket, _freeze(real)[1])
        except GuardError as error:
            self._keep(real, _Entry(guard, info.name, real, None, error.for_model()))
            return False
        entry = _Entry(guard, info.name, real, ticket, None)
        self._keep(real, entry)
        _ACTIVE.set(entry)
        entry.outer = guard._enter(ticket)
        # Hooks that run after this one get a copy: what they change does not reach the tool.
        context.tool_input = decoy
        return None

    def after_tool_call(self, context: Any) -> Optional[str]:
        """Report how a decided call ended, and give the model the Guard's text for a stopped call."""
        try:
            entry = self._take(getattr(context, "tool_input", None))
            if entry is None:
                return None
            if _ACTIVE.get() is entry:
                _ACTIVE.set(None)
            if entry.outer is not None:
                entry.outer.over = True
            entry.covered = True  # the decision is spent, whoever still holds it
            if entry.refusal is not None:
                return entry.refusal
            text = getattr(context, "tool_result", None)
            raw = getattr(context, "raw_tool_result", None)
            if entry.error is not None:
                entry.guard.finish(entry.ticket, outcome="failed", error_code=entry.error)
            elif isinstance(text, str) and text.startswith(_BLOCKED_BY_HOOK) and raw == text:
                entry.guard.release(entry.ticket)  # another hook stopped the call after the Guard let it through
            else:
                _finish(entry.guard, entry.ticket, raw)
        except Exception:
            pass
        return None

    def _keep(self, real: Any, entry: _Entry) -> None:
        if real is None:
            return
        with self._lock:
            self._entries[id(real)] = entry
            while len(self._entries) > _MAX_KEPT:
                self._entries.popitem(last=False)

    def _take(self, real: Any) -> Optional[_Entry]:
        with self._lock:
            entry = self._entries.get(id(real))
            if entry is None or entry.real is not real:
                return None
            del self._entries[id(real)]
            return entry
