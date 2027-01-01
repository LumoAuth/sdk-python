"""The Guard for LangChain tools and LangGraph (``langchain-core``, ``langgraph``, ``langchain``).

Support level: supported. The tests of this adapter run in the CI of the SDK,
and the reference application ``examples/starters/langgraph-agent`` uses it.

``wrap(guard, tool)``
    What ``guard_tools([...])`` calls for a :class:`langchain_core.tools.BaseTool`
    (a ``StructuredTool``, a function with ``@tool``, a tool of
    ``langchain-mcp-adapters``). It returns a tool of the same class with the
    same name, description and schema. The Guard checks every call that goes
    through ``invoke``, ``ainvoke``, ``run`` or ``arun``, so the tool works in
    ``ToolNode``, in ``create_agent`` and when your own code calls it::

        from lumoauth.guard import guard_tools

        tools = guard_tools([get_weather, send_email], interrupts=True)
        agent = create_agent(model, tools, checkpointer=checkpointer)

``guard_middleware(guard)``
    An agent middleware for ``langchain.agents.create_agent``. Its
    ``wrap_tool_call`` hook sees every tool call of the agent, also the calls
    of tools that another middleware adds later. Put it last in the list of
    middleware, so that no other middleware changes a call after the check.

``tool_call_tasks("tools")``
    A routing function for a graph that you build yourself. It gives every
    tool call a task of its own, as ``create_agent`` does.

A call that the Guard stops reaches the model as a ``ToolMessage`` with
``status="error"`` and the text of ``error.for_model()``. The graph does not
raise, whatever ``handle_tool_errors`` is set to. A call without a tool call
id (``tool.invoke({"city": "Oslo"})``) returns the same text.

**The arguments that the Guard decides on** are the arguments of the tool
call as the model wrote them, before LangChain validates them or adds
defaults. The decision, the digest and the approval text leave out what the
framework passes to the tool: the graph state (``InjectedState``), the tool
call id (``InjectedToolCallId``), the ``RunnableConfig``, and every object
under an argument that the tool marks as injected (the ``ToolRuntime``, the
store of ``InjectedStore``, a database session of your own). These reach the
tool as LangChain passed them. Plain data under an injected argument is part
of the decision, because the model may have written it: a tool call can carry
a value for an argument that the model was never shown.

**Approvals.** By default the Guard asks through its own channels and waits.
With ``interrupts=True`` a call that needs a person pauses the graph with
LangGraph's ``interrupt``. The interrupt value is the Guard's own request
text. Resume with the answer for that value::

    from langgraph.types import Command
    from lumoauth.guard import approve, deny

    pause = graph.invoke({"messages": [...]}, config)["__interrupt__"][0]
    graph.invoke(Command(resume=approve(pause.value)), config)

LangGraph runs the tool node again at resume, with the arguments that are in
the thread state at that time. The Guard compares them with the call that
the person saw and refuses a call that changed. In this adapter an answer
releases a call only when it names that call: it must be the mapping of
``approve(value)`` or ``deny(value)``, with the tool call id and the digest
of the call that is about to run. A bare ``True`` is refused, because
LangGraph matches resume values to interrupts by their order, so a bare
value can reach a call that the person never saw.

A graph pauses only where LangGraph can store it: the call needs a tool call
id and a ``thread_id`` of a graph with a checkpointer. Everywhere else
``interrupts=True`` falls back to the Guard's own channels.

LangGraph pauses a whole task and runs the whole task again at resume.
``create_agent`` gives every tool call a task of its own, so several calls
can wait at the same time; resume them with ``Command(resume={pause.id:
approve(pause.value), ...})``. A ``ToolNode`` behind ``tools_condition`` runs
all calls of a message in one task. There the first call that needs a person
pauses the task, and the Guard refuses the other calls of that message that
need a person. ``tool_call_tasks`` gives such a graph one task for each call.

**Session and run.** The session is the ``thread_id`` of the config. The run
is the ``run_id`` that the caller gave to ``invoke`` (LangGraph 1.1.3 and
later pass it to tools as ``ExecutionInfo.run_id``), or
``configurable["run_id"]``. LangGraph gives a tool no other id for one
invocation, so without one the Guard uses ``with guard.run():`` or the
process, as for plain functions. The middleware names a run for each agent
run itself. A resume continues the run of the paused call, so the steps
before the pause still count.

This module imports LangChain only when a tool is wrapped.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import re
import threading
import uuid
import weakref
from collections import OrderedDict
from typing import Any, Callable, Dict, FrozenSet, Generator, Mapping, NamedTuple, Optional, Tuple, get_type_hints

from .._core.budget import REASONS as _REASONS
from ..errors import ApprovalPending, GuardError, error_for
from ..runtime import INTERRUPT_TYPE
from . import module_of

#: Set on the class of a wrapped tool and on the middleware, so that nothing is wrapped twice.
MARK = "__lumoauth_guard__"
#: The oldest releases that this adapter supports. Wrapped tools need ``langchain-core``,
#: ``interrupts=True`` also needs ``langgraph``, and ``guard_middleware`` needs ``langchain``.
MINIMUM_VERSIONS = {"langchain-core": "1.0.0", "langgraph": "1.0.0", "langchain": "1.0.0"}

#: The name of the private attribute that holds the policy of a wrapped tool.
_POLICY = "_lumoauth_guard_policy"
#: The server name of an MCP tool whose server the tool object does not name.
_UNKNOWN_SERVER = "unknown"
#: MCP tool annotations that the Guard reads.
_HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
_MAX_KEPT = 10000

_NO_PROOF = ("the Guard cannot tell which call the person approved; "
             "resume with lumoauth.guard.approve(<the interrupt value>)")
_ONE_PAUSE = ("another call of the same step is waiting for approval, and a step can pause for one call. "
              "Give every tool call a task of its own (create_agent does) to ask about several calls at once")
_NO_PERSON = "This call needs approval, and no person could be asked"


def matches(obj: Any) -> bool:
    """Whether ``obj`` is a LangChain tool. Looks at the class only and imports nothing."""
    return any(name == "langchain_core.tools" or name.startswith("langchain_core.tools.")
               for name in module_of(obj).split())


def wrap(
    guard: Any,
    obj: Any,
    *,
    label: Any = None,
    interrupts: bool = False,
    on_block: str = "return",
    server: Optional[str] = None,
) -> Any:
    """A LangChain tool of the same class that the Guard checks before every call.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        obj: A :class:`langchain_core.tools.BaseTool`.
        label: A :class:`~lumoauth.guard.ToolLabel` or a mapping such as ``{"risk": "external"}``.
        interrupts: Pause the graph with LangGraph's ``interrupt`` when a call needs a person.
        on_block: ``"return"`` (default) gives the refusal to the model as the result of
            the call. ``"raise"`` raises the :class:`~lumoauth.guard.GuardError`.
        server: The name of the MCP server that the tool comes from. Tools of
            ``langchain-mcp-adapters`` name their server themselves.
    """
    if getattr(obj, MARK, False):
        return obj
    from langchain_core.tools import BaseTool

    if not isinstance(obj, BaseTool):
        raise TypeError(
            f"LumoAuth Guard wraps LangChain tools (BaseTool); got {type(obj).__module__}.{type(obj).__qualname__}. "
            "For a toolkit, pass toolkit.get_tools()."
        )
    if on_block not in ("return", "raise"):
        raise ValueError('on_block must be "return" or "raise"')
    policy = _Policy(guard, label=label, interrupts=bool(interrupts), on_block=on_block, server=server,
                     mcp=_mcp_facts(obj))
    policy.info(obj)  # a label that cannot be read fails here, not at the first call
    guarded = obj.model_copy()
    try:
        object.__setattr__(guarded, "__class__", _guarded_class(type(obj)))
    except TypeError as exc:
        raise TypeError(f"LumoAuth Guard cannot wrap a tool of the class {type(obj).__qualname__}: {exc}") from exc
    if getattr(guarded, "__pydantic_private__", None) is None:
        object.__setattr__(guarded, "__pydantic_private__", {})
    setattr(guarded, _POLICY, policy)
    return guarded


def guard_middleware(guard: Any = None, *, interrupts: bool = False, labels: Optional[Mapping[str, Any]] = None,
                     server: Optional[str] = None) -> Any:
    """An agent middleware (``langchain.agents.create_agent``) that checks every tool call of the agent.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`. Default: the Guard of the stored enrollment.
        interrupts: Pause the agent with LangGraph's ``interrupt`` when a call needs a person.
        labels: Labels by tool name, as for ``guard_tools``.
        server: The MCP server of tools that do not name one.

    A tool that ``guard_tools`` wrapped is checked by its own wrapper, once. The
    middleware also names the Guard's run: one agent run, with its resumes, is
    one run for the budget.
    """
    if guard is None:
        from .. import default_guard

        guard = default_guard()
    return _middleware_class()(guard, interrupts=bool(interrupts), labels=labels, server=server)


def tool_call_tasks(node: str = "tools", *, messages_key: str = "messages") -> Callable[[Any], Any]:
    """A routing function that sends every tool call of the last message to ``node`` as a task of its own.

    Use it in place of ``tools_condition`` in a graph that you build yourself::

        builder.add_conditional_edges("agent", tool_call_tasks("tools"), ["tools", END])

    LangGraph runs a whole task again after a pause. With one task for each
    call, a pause of one call does not run the other calls of the message a
    second time, and every call that needs a person can wait at the same time.
    """

    def route(state: Any) -> Any:
        from langgraph.graph import END
        from langgraph.types import Send

        if isinstance(state, list):
            messages = state
        elif isinstance(state, Mapping):
            messages = state.get(messages_key) or []
        else:
            messages = getattr(state, messages_key, None) or []
        calls = getattr(messages[-1], "tool_calls", None) if messages else None
        if not calls:
            return END
        return [Send(node, [call]) for call in calls]

    return route


def __getattr__(name: str) -> Any:
    if name == "GuardMiddleware":
        return _middleware_class()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# ── What the adapter keeps in memory, for each Guard ────────────────────────

def _keep(mapping: "OrderedDict[Any, Any]", key: Any, value: Any) -> list:
    """Store ``key`` as the newest entry. Returns the ``(key, value)`` entries that had to go."""
    mapping[key] = value
    mapping.move_to_end(key)
    gone = []
    while len(mapping) > _MAX_KEPT:
        gone.append(mapping.popitem(last=False))
    return gone


class _Shared:
    """Runs, pauses and steps of one Guard, for all its wrapped tools and its middleware."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        #: (session, step) -> the tool call id that may pause that step.
        self.owners: "OrderedDict[Tuple[Optional[str], str], str]" = OrderedDict()
        #: (session, tool call id) -> the run in which the call paused.
        self.paused: "OrderedDict[Tuple[Optional[str], str], str]" = OrderedDict()
        #: (session, tool call id) of the calls that wait for a person.
        self.waiting: "OrderedDict[Tuple[Optional[str], str], bool]" = OrderedDict()
        #: the run id of a resume -> the run of the call that it resumed.
        self.aliases: "OrderedDict[str, str]" = OrderedDict()
        #: runs that this adapter named, the newest last.
        self.runs: "OrderedDict[str, bool]" = OrderedDict()
        #: session -> the run that the middleware named for the agent run of that thread.
        self.thread_runs: "OrderedDict[str, str]" = OrderedDict()
        #: (session, step, tool call id) -> the ticket of a call whose tool paused the graph itself.
        self.inner: "OrderedDict[Tuple[Optional[str], str, str], Any]" = OrderedDict()

    def run_for(self, guard: Any, session: Optional[str], call_id: Optional[str],
                caller: Optional[str]) -> Optional[str]:
        """The Guard's run of a call, or None when the framework names no run."""
        ended: list = []
        with self.lock:
            run = self.thread_runs.get(session) if session is not None else None
            if run is None and caller is not None:
                earlier = self.paused.get((session, call_id)) if call_id else None
                if earlier is not None and earlier != caller:
                    _keep(self.aliases, caller, earlier)  # a resume goes on with the run that paused
                run = self.aliases.get(caller, caller)
            if run is not None:
                ended = [old for old, _ in _keep(self.runs, run, True)]
        for old in ended:
            guard.end_run(old)
        return run

    def owner(self, step: Tuple[Optional[str], str], call_id: str) -> str:
        """The call that may pause ``step``: the first one that needed a person."""
        with self.lock:
            owner = self.owners.get(step)
            if owner is None:
                owner = call_id
                _keep(self.owners, step, call_id)
            return owner

    def note_pause(self, session: Optional[str], call_id: str, run: Optional[str]) -> None:
        with self.lock:
            _keep(self.waiting, (session, call_id), True)
            if run is not None:
                _keep(self.paused, (session, call_id), run)

    def waits(self, session: Optional[str], call_id: str) -> bool:
        """Whether the Guard paused the graph for this call, and no answer for it was read yet."""
        with self.lock:
            return (session, call_id) in self.waiting

    def note_answer(self, session: Optional[str], call_id: str) -> None:
        with self.lock:
            self.waiting.pop((session, call_id), None)

    def start_thread_run(self, guard: Any, session: str) -> None:
        """A new agent run begins in the thread ``session`` (the middleware's ``before_agent``)."""
        with self.lock:
            ended = [self.thread_runs.pop(session, None)]
            ended += [run for _, run in _keep(self.thread_runs, session, f"{session}:{uuid.uuid4().hex}")]
            ended = [run for run in ended if run]
            for run in ended:
                self.runs.pop(run, None)
        for run in ended:
            guard.end_run(run)

    def end_thread_run(self, guard: Any, session: str) -> None:
        """The agent run of the thread ``session`` is over (the middleware's ``after_agent``)."""
        with self.lock:
            run = self.thread_runs.pop(session, None)
            if run:
                self.runs.pop(run, None)
        if run:
            guard.end_run(run)


_SHARED: "weakref.WeakKeyDictionary[Any, _Shared]" = weakref.WeakKeyDictionary()
_SHARED_LOCK = threading.Lock()


def _shared(guard: Any) -> _Shared:
    with _SHARED_LOCK:
        shared = _SHARED.get(guard)
        if shared is None:
            shared = _SHARED[guard] = _Shared()
        return shared


# ── The tool, as the Guard sees it ──────────────────────────────────────────

def _mcp_facts(tool: Any) -> Optional[Tuple[Optional[str], Optional[str]]]:
    """``(server, MCP tool name)`` of a tool that ``langchain-mcp-adapters`` made, else None.

    That package builds a ``StructuredTool`` around a ``call_tool`` function.
    The server name and the MCP tool are variables of that function. The
    annotations of the MCP tool are in the ``metadata`` of the LangChain tool.
    """
    coroutine = getattr(tool, "coroutine", None)
    if getattr(coroutine, "__module__", None) != "langchain_mcp_adapters.tools":
        return None
    server = original = None
    try:
        variables = inspect.getclosurevars(coroutine).nonlocals
        server = variables.get("server_name")
        original = getattr(variables.get("tool"), "name", None)
    except (TypeError, ValueError):
        pass
    return (server if isinstance(server, str) and server else None,
            original if isinstance(original, str) and original else None)


def _hints(tool: Any) -> Dict[str, Any]:
    metadata = getattr(tool, "metadata", None)
    if not isinstance(metadata, Mapping):
        return {}
    return {key: metadata[key] for key in _HINTS if isinstance(metadata.get(key), bool)}


def _tool_info(guard: Any, tool: Any, name: str, label: Any, server: Optional[str],
               mcp: Optional[Tuple[Optional[str], Optional[str]]]) -> Any:
    """The :class:`ToolInfo` of a tool object. ``tool`` is None for a call of a tool that is not registered."""
    listed = name
    annotations: Dict[str, Any] = {}
    if mcp is not None:
        mcp_server, original = mcp
        # An MCP server wrote the description and the annotations. A server name, even
        # an unknown one, makes the Guard read the name only (SPEC 11.3).
        server = server or mcp_server or _UNKNOWN_SERVER
        if original and mcp_server and name == f"{mcp_server}_{original}":
            name = original  # tool_name_prefix=True of langchain-mcp-adapters
    if server:
        annotations = _hints(tool)
    if label is None:
        label = guard.describe_tool(listed).label
    description = getattr(tool, "description", "") if tool is not None else ""
    return guard.describe_tool(name, description if isinstance(description, str) else "",
                               annotations=annotations, label=label, server=server,
                               parameters=getattr(tool, "args_schema", None))


class _Policy:
    """How one wrapped tool is checked."""

    def __init__(self, guard: Any, *, label: Any, interrupts: bool, on_block: str, server: Optional[str],
                 mcp: Optional[Tuple[Optional[str], Optional[str]]]) -> None:
        self.guard = guard
        self.label = label
        self.interrupts = interrupts
        self.on_block = on_block
        self.server = server
        self.mcp = mcp
        self.shared = _shared(guard)
        self._hidden: Optional[Tuple[Any, _Hidden]] = None

    def __deepcopy__(self, memo: Any) -> "_Policy":
        return self  # a copy of the tool is checked by the same Guard

    def info(self, tool: Any) -> Any:
        return _tool_info(self.guard, tool, tool.name, self.label, self.server, self.mcp)

    def hidden(self, tool: Any) -> "_Hidden":
        schema = getattr(tool, "args_schema", None)
        if self._hidden is None or self._hidden[0] is not schema:
            self._hidden = (schema, _hidden_keys(tool))
        return self._hidden[1]


class _Hidden(NamedTuple):
    """The arguments of a tool that the model does not see in the tool's schema."""

    #: The graph state and the tool call id. ``ToolNode`` and LangChain write them over what the call carried.
    filled: FrozenSet[str]
    #: Every other argument that the tool marks as injected (store, runtime, ``InjectedToolArg``).
    marked: FrozenSet[str]


#: What a model can write in a tool call. A value of another type came from code.
_DATA = (str, int, float, bool, dict, list, tuple, type(None))


def _hidden_keys(tool: Any) -> _Hidden:
    """Read which arguments the tool marks as injected: in its signature, or in its argument schema.

    This is the rule by which LangChain leaves an argument out of the schema
    for the model. An argument that this function does not find stays in the
    Guard's decision, which is the safe side.
    """
    try:
        from langchain_core.tools.base import (
            InjectedToolCallId,
            _is_injected_arg_type,
            get_all_basemodel_annotations,
        )
    except ImportError:
        return _Hidden(frozenset(), frozenset())
    kinds = [InjectedToolCallId]
    try:
        from langgraph.prebuilt import InjectedState

        kinds.append(InjectedState)
    except ImportError:  # no LangGraph, so no tool can ask for the graph state
        pass
    annotations: Dict[str, Any] = {}
    functions = (getattr(type(tool), "_run", None), getattr(type(tool), "_arun", None),
                 getattr(tool, "func", None), getattr(tool, "coroutine", None))
    for function in functions:
        if function is not None:
            try:
                annotations.update(get_type_hints(function, include_extras=True))
            except Exception:  # hints that cannot be read: the arguments stay in the decision
                pass
    if not isinstance(getattr(tool, "args_schema", None), dict):
        try:
            annotations.update(get_all_basemodel_annotations(tool.get_input_schema()))
        except Exception:  # the same: fewer hidden names, never more
            pass
    filled, marked = set(), set()
    for name, annotation in annotations.items():
        try:
            if not _is_injected_arg_type(annotation):
                continue
            is_filled = any(_is_injected_arg_type(annotation, injected_type=kind) for kind in kinds)
        except Exception:
            continue
        (filled if is_filled else marked).add(name)
    return _Hidden(frozenset(filled), frozenset(marked - filled))


def _split(policy: _Policy, tool: Any, tool_input: Any) -> Tuple[Any, Callable[[Any], Any]]:
    """The arguments that the Guard decides on, and how to build the tool's input from the decided ones.

    An argument stays out of the decision in two cases. The tool asks for the
    graph state or the tool call id under that name. Or the tool marks the
    argument as injected and its value is an object, which a model cannot
    write. A hidden argument that holds plain data is part of the decision:
    the model may have written it, so the person sees it and the digest covers it.
    """
    if isinstance(tool_input, dict):
        hidden = policy.hidden(tool)
        held, chosen = {}, {}
        for key, value in tool_input.items():
            if key in hidden.filled or (key in hidden.marked and not isinstance(value, _DATA)):
                held[key] = value
            else:
                chosen[key] = value
        return chosen, lambda decided: {**decided, **held}
    if isinstance(tool_input, str):
        # LangChain passes a string as the one argument of the tool.
        key = next(iter(getattr(tool, "args", None) or ()), "input")
        return {key: tool_input}, lambda decided: decided[key]
    return tool_input, lambda decided: decided  # not an object: the Guard stops the call


# ── Session, run and the place of a call in the graph ───────────────────────

class _Ids(NamedTuple):
    session: Optional[str]
    run: Optional[str]
    #: (session, checkpoint namespace): one task of the graph.
    step: Tuple[Optional[str], str]
    #: Whether LangGraph can pause here and come back to this call.
    pausable: bool


def _scratchpad_key() -> str:
    try:
        from langgraph._internal._constants import CONFIG_KEY_SCRATCHPAD
    except ImportError:
        try:
            from langgraph.constants import CONFIG_KEY_SCRATCHPAD  # type: ignore[no-redef]
        except ImportError:
            return "__pregel_scratchpad"
    return CONFIG_KEY_SCRATCHPAD


def _in_config(config: Mapping[str, Any], function: Callable[..., Any], *args: Any) -> Any:
    """Call a LangGraph function that reads the config of the current task."""
    try:
        from langchain_core.runnables.config import set_config_context
    except ImportError:
        return function(*args)
    with set_config_context(config) as context:  # type: ignore[arg-type]
        return context.run(function, *args)


def _caller_run(config: Mapping[str, Any], configurable: Mapping[str, Any], in_task: bool) -> Optional[str]:
    value = None
    if in_task:
        try:
            from langgraph.runtime import get_runtime

            info = getattr(_in_config(config, get_runtime), "execution_info", None)
            value = getattr(info, "run_id", None)
        except Exception:  # no runtime in this version or in this config: the caller named no run
            value = None
    if value is None:
        value = configurable.get("run_id")
    return str(value) if value else None


def _ids(guard: Any, shared: _Shared, config: Mapping[str, Any], call_id: Optional[str]) -> _Ids:
    configurable = config.get("configurable")
    configurable = configurable if isinstance(configurable, Mapping) else {}
    thread = configurable.get("thread_id")
    session = str(thread) if thread is not None and thread != "" else None
    in_task = _scratchpad_key() in configurable
    run = shared.run_for(guard, session, call_id, _caller_run(config, configurable, in_task))
    step = (session, str(configurable.get("checkpoint_ns") or ""))
    return _Ids(session, run, step, bool(call_id) and session is not None and in_task)


# ── The decision ────────────────────────────────────────────────────────────

def _stop(reason: str, text: str, pending: Any, detail: str) -> GuardError:
    request = pending.request
    return error_for(reason, f"{text}: {detail}.", tool=pending.tool, capability=request.capability,
                     risk=request.risk, detail=detail)


def _answer(guard: Any, shared: _Shared, pending: Any, call_id: str, ids: _Ids, config: Mapping[str, Any]) -> Any:
    """Pause the graph for ``pending`` and return the answer that names this call.

    The first pass raises LangGraph's ``GraphInterrupt``. At resume LangGraph
    runs the task again and ``interrupt`` returns a resume value. LangGraph
    matches resume values to interrupts by their order in the task, so this
    function takes a value only when it carries the id and the digest of this
    call. An answer for another call of the Guard is passed over. Every other
    value releases nothing.
    """
    if shared.owner(ids.step, call_id) != call_id:
        raise _stop("approval_unavailable", _NO_PERSON, pending, _ONE_PAUSE)
    from langgraph.errors import GraphInterrupt
    from langgraph.types import interrupt

    value = pending.as_interrupt()
    while True:
        try:
            answer = _in_config(config, interrupt, value)
        except GraphInterrupt:
            shared.note_pause(ids.session, call_id, ids.run)
            raise
        if answer is False:
            return False  # a refusal needs no proof
        if not _names_a_call(answer):
            return _UNUSABLE
        if answer["id"] == call_id:
            return answer
        # The answer of another call: ask LangGraph for the next value, or pause again.


#: A resume value that names no call. It releases nothing.
_UNUSABLE = object()


def _names_a_call(answer: Any) -> bool:
    return isinstance(answer, Mapping) and answer.get("type") == INTERRUPT_TYPE and isinstance(answer.get("id"), str)


def _values_read(scratchpad: Any) -> int:
    """How many resume values this pass over the task has read already. LangGraph's counter is not moved."""
    counter = getattr(scratchpad, "interrupt_counter", None)
    state = getattr(getattr(counter, "_counter", counter), "__self__", None)
    found = re.fullmatch(r"count\((\d+)\)", repr(state))
    return int(found.group(1)) if found else 0


def _stored_answer(shared: _Shared, call_id: str, ids: _Ids, config: Mapping[str, Any], ran_before: bool) -> Any:
    """The answer that LangGraph already holds for this call, without taking it.

    It is read before the call is decided: a grant or an ended taint window
    can make the call one that needs no approval, and a person may have
    refused it. None when there is no answer, or when the value is for a pause
    of the tool itself. ``ran_before`` states that the tool paused the graph
    in an earlier pass.
    """
    scratchpad: Any = (config.get("configurable") or {}).get(_scratchpad_key())
    resume = getattr(scratchpad, "resume", None)
    values = list(resume[_values_read(scratchpad):]) if isinstance(resume, list) else []
    try:
        values.append(scratchpad.get_null_resume(False))
    except (AttributeError, TypeError):
        pass
    waits = shared.waits(ids.session, call_id)
    for value in values:
        if value is None:
            continue
        if _names_a_call(value):
            if value["id"] == call_id:
                return value
            continue  # the answer of another call
        # A plain value names no call. It is for the Guard when this call waits for a person. After a
        # restart nobody can tell, and a plain no stops the call unless its tool paused the graph itself.
        if value is False:
            return False if waits or not ran_before else None
        return _UNUSABLE if waits else None
    return None


def _take_stored(shared: _Shared, call_id: str, ids: _Ids, config: Mapping[str, Any], ran_before: bool) -> None:
    """Take the stored answer of this call out of LangGraph, so that a pause of the tool does not get it."""
    from langgraph.types import interrupt

    while _stored_answer(shared, call_id, ids, config, ran_before) is not None:
        value = _in_config(config, interrupt, None)
        if not _names_a_call(value) or value["id"] == call_id:
            return


def _options(ids: _Ids, call_id: Optional[str]) -> Dict[str, Any]:
    return {"session": ids.session, "run": ids.run, "call_id": call_id}


def _inner_key(ids: _Ids, call_id: Optional[str]) -> Optional[Tuple[Optional[str], str, str]]:
    return (ids.step[0], ids.step[1], call_id) if call_id and ids.pausable else None


def _take_inner(shared: _Shared, key: Any) -> Any:
    if key is None:
        return None
    with shared.lock:
        return shared.inner.pop(key, None)


def _stands(kept: Any, pending: Any) -> bool:
    """Whether an approval of an earlier pass covers the call that ``begin`` just decided again.

    A tool may pause the graph itself after the Guard's decision. LangGraph
    then runs the same call again from its start. ``begin`` has decided it
    again, so a lock, a suspended agent, a hard rule or the budget still
    stops it. When the call is the same call, the person is not asked twice.
    """
    return kept is not None and kept.decision == "approved" and kept.call_sha256 == pending.call_sha256


def _approves(answer: Any) -> bool:
    return isinstance(answer, Mapping) and answer.get("approved") is True


def _steps(guard: Any, shared: _Shared, interrupts: bool, info: Any, arguments: Any, call_id: Optional[str],
           config: Mapping[str, Any]) -> Generator[Callable[[], Any], Any, Tuple[Any, Any]]:
    """Decide one call. Yields each call of the Guard, which may wait for LumoAuth or for a person, and gets its
    result. Returns ``(ticket, key)``; ``key`` names the call for a pause inside the tool."""
    ids = _ids(guard, shared, config, call_id)
    options = _options(ids, call_id)
    key = _inner_key(ids, call_id)
    kept = _take_inner(shared, key)
    if not (interrupts and ids.pausable):
        if kept is None:
            return (yield lambda: guard.check(info, arguments, **options)), key
        try:
            return (yield lambda: guard.begin(info, arguments, **options)), key
        except ApprovalPending as waiting:
            pending = waiting.pending
        if _stands(kept, pending):
            return kept, key
        return (yield lambda: guard.check(info, arguments, **options)), key

    name, ran_before = call_id or "", kept is not None

    def release(answer: Any, returned: bool) -> Any:
        """Give the answer to the Guard. Every answer that is not an approval of this call ends in a stop."""
        shared.note_answer(ids.session, name)
        if answer is not _UNUSABLE:
            return guard.resolve(answer, info, arguments, returned=returned, require_digest=True, **options)
        # The Guard closes the request and records the stop: an answer that names no call releases nothing.
        none = {"type": INTERRUPT_TYPE, "approved": False, "id": name, "call_sha256": ""}
        try:
            return guard.resolve(none, info, arguments, returned=returned, **options)
        except GuardError as error:
            if error.reason != "call_changed":
                raise
            raise error_for("call_changed", f"{_REASONS['call_changed']}: {_NO_PROOF}.", tool=error.tool,
                            capability=error.capability, risk=error.risk, detail=_NO_PROOF) from None

    stored = _stored_answer(shared, name, ids, config, ran_before)
    approved_before = kept is not None and kept.decision == "approved" and _approves(stored)
    if stored is not None and not approved_before:
        _take_stored(shared, name, ids, config, ran_before)
        return (yield lambda: release(stored, True)), key
    try:
        ticket = yield lambda: guard.begin(info, arguments, **options)
        if stored is not None:
            _take_stored(shared, name, ids, config, ran_before)
        return ticket, key
    except ApprovalPending as waiting:
        pending = waiting.pending
    # LangGraph gives the stored answer again in every pass, so it is read at the same place in every pass.
    answer = _answer(guard, shared, pending, name, ids, config)
    if _stands(kept, pending) and _approves(answer):
        return kept, key
    return (yield lambda: release(answer, False)), key


def _ticket(*args: Any) -> Tuple[Any, Any]:
    """:func:`_steps` for sync code."""
    steps = _steps(*args)
    try:
        work = next(steps)
        while True:
            try:
                result = work()
            except BaseException as exc:
                work = steps.throw(exc)
            else:
                work = steps.send(result)
    except StopIteration as done:
        return done.value


async def _in_thread(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a Guard call that may wait for LumoAuth in a worker thread, with this task's context."""
    context = contextvars.copy_context()
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: context.run(function, *args, **kwargs))


async def _aticket(*args: Any) -> Tuple[Any, Any]:
    """:func:`_steps` for async code. ``interrupt`` itself is called in the task, as LangGraph needs."""
    steps = _steps(*args)
    try:
        work = next(steps)
        while True:
            try:
                result = await _in_thread(work)
            except BaseException as exc:
                work = steps.throw(exc)
            else:
                work = steps.send(result)
    except StopIteration as done:
        return done.value


def _bubbles(exc: BaseException) -> bool:
    """Whether ``exc`` is LangGraph's way to pause the graph or to hand control to a parent graph."""
    return any(cls.__name__ == "GraphBubbleUp" for cls in type(exc).__mro__)


def _raised(guard: Any, shared: _Shared, ticket: Any, key: Any, exc: BaseException) -> None:
    if _bubbles(exc):
        if key is not None:
            with shared.lock:
                _keep(shared.inner, key, ticket)  # the call is not over: LangGraph will run it again
        return
    guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])


def _returned(guard: Any, ticket: Any, result: Any) -> None:
    if getattr(result, "status", None) == "error" and type(result).__name__ == "ToolMessage":
        guard.finish(ticket, outcome="failed", error_code="ToolError")  # LangChain handled the tool's error
    else:
        guard.finish(ticket)


def _refusal(error: GuardError, name: str, call_id: Optional[str], on_block: str = "return") -> Any:
    """What the model gets for a call that the Guard stopped."""
    if on_block == "raise":
        raise error
    if call_id is None:
        return error.for_model()
    from langchain_core.messages import ToolMessage

    return ToolMessage(content=error.for_model(), name=name, tool_call_id=call_id, status="error")


# ── The wrapped tool ────────────────────────────────────────────────────────

def _call_id(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _config(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _guarded_run(tool: Any, execute: Callable[[Any], Any], tool_input: Any, config: Any, call_id: Any) -> Any:
    policy: _Policy = getattr(tool, _POLICY)
    guard, shared, call_id = policy.guard, policy.shared, _call_id(call_id)
    chosen, restore = _split(policy, tool, tool_input)
    try:
        ticket, key = _ticket(guard, shared, policy.interrupts, policy.info(tool), chosen, call_id, _config(config))
    except GuardError as error:
        return _refusal(error, tool.name, call_id, policy.on_block)
    try:
        with guard.inside(ticket):
            result = execute(restore(ticket.arguments))
    except BaseException as exc:
        _raised(guard, shared, ticket, key, exc)
        raise
    _returned(guard, ticket, result)
    return result


async def _guarded_arun(tool: Any, execute: Callable[[Any], Any], tool_input: Any, config: Any, call_id: Any) -> Any:
    policy: _Policy = getattr(tool, _POLICY)
    guard, shared, call_id = policy.guard, policy.shared, _call_id(call_id)
    chosen, restore = _split(policy, tool, tool_input)
    try:
        ticket, key = await _aticket(guard, shared, policy.interrupts, policy.info(tool), chosen, call_id,
                                     _config(config))
    except GuardError as error:
        return _refusal(error, tool.name, call_id, policy.on_block)
    try:
        with guard.inside(ticket):
            result = await execute(restore(ticket.arguments))
    except BaseException as exc:
        _raised(guard, shared, ticket, key, exc)
        raise
    _returned(guard, ticket, result)
    return result


_CLASSES: "weakref.WeakKeyDictionary[type, type]" = weakref.WeakKeyDictionary()
_CLASSES_LOCK = threading.Lock()


def _guarded_class(base: type) -> type:
    """A subclass of the tool's own class whose ``run`` and ``arun`` ask the Guard first.

    ``invoke`` and ``ainvoke`` of every LangChain tool end in ``run`` or
    ``arun``. They get the arguments of the tool call, the config and the
    tool call id, before LangChain validates the arguments and before any
    callback of the tool run.
    """
    with _CLASSES_LOCK:
        guarded = _CLASSES.get(base)
        if guarded is not None:
            return guarded
        from pydantic import PrivateAttr

        def run(self: Any, tool_input: Any, *args: Any, **kwargs: Any) -> Any:
            return _guarded_run(self, lambda decided: base.run(self, decided, *args, **kwargs), tool_input,
                                kwargs.get("config"), kwargs.get("tool_call_id"))

        async def arun(self: Any, tool_input: Any, *args: Any, **kwargs: Any) -> Any:
            return await _guarded_arun(self, lambda decided: base.arun(self, decided, *args, **kwargs), tool_input,
                                       kwargs.get("config"), kwargs.get("tool_call_id"))

        namespace = {
            "__module__": base.__module__, "__qualname__": base.__qualname__, "__doc__": base.__doc__,
            "run": run, "arun": arun, MARK: True, _POLICY: PrivateAttr(default=None),
        }
        guarded = _CLASSES[base] = type(base)(base.__name__, (base,), namespace)
        return guarded


# ── The middleware ──────────────────────────────────────────────────────────

_MIDDLEWARE: Optional[type] = None


def _middleware_class() -> type:
    global _MIDDLEWARE
    if _MIDDLEWARE is None:
        _MIDDLEWARE = _make_middleware()
    return _MIDDLEWARE


def _thread_of_this_node() -> Optional[str]:
    try:
        from langgraph.config import get_config

        thread = (get_config().get("configurable") or {}).get("thread_id")
    except Exception:  # not inside a graph: there is no thread to name a run for
        return None
    return str(thread) if thread is not None and thread != "" else None


def _decided_request(request: Any, ticket: Any) -> Any:
    call = {**request.tool_call, "args": ticket.arguments}
    override = getattr(request, "override", None)
    if callable(override):
        return override(tool_call=call)
    from dataclasses import replace

    return replace(request, tool_call=call)


def _make_middleware() -> type:
    try:
        from langchain.agents.middleware import AgentMiddleware
    except ImportError as exc:
        raise ImportError(
            "guard_middleware needs langchain 1.0 or later (langchain.agents.middleware). "
            "Without it, wrap the tool list: guard_tools([...])."
        ) from exc

    class GuardMiddleware(AgentMiddleware):  # type: ignore[misc, valid-type]
        """Checks every tool call of an agent with the LumoAuth Guard."""

        def __init__(self, guard: Any, *, interrupts: bool = False, labels: Optional[Mapping[str, Any]] = None,
                     server: Optional[str] = None) -> None:
            super().__init__()
            self.tools = []
            self.guard = guard
            self._interrupts = bool(interrupts)
            self._labels = dict(labels or {})
            self._server = server
            self._shared = _shared(guard)

        @property
        def name(self) -> str:
            return "LumoAuthGuard"

        # One agent run, with its resumes, is one run of the Guard. LangGraph does not
        # run before_agent again when it resumes a paused agent.
        def before_agent(self, state: Any, runtime: Any) -> Optional[Dict[str, Any]]:
            session = _thread_of_this_node()
            if session is not None:
                self._shared.start_thread_run(self.guard, session)
            return None

        def after_agent(self, state: Any, runtime: Any) -> Optional[Dict[str, Any]]:
            session = _thread_of_this_node()
            if session is not None:
                self._shared.end_thread_run(self.guard, session)
            return None

        def _facts(self, request: Any) -> Tuple[Any, Any, Optional[str], Mapping[str, Any]]:
            call, tool = request.tool_call, request.tool
            name = call.get("name") or ""
            info = _tool_info(self.guard, tool, name, self._labels.get(name), self._server,
                              _mcp_facts(tool) if tool is not None else None)
            config = _config(getattr(getattr(request, "runtime", None), "config", None))
            return info, call.get("args"), _call_id(call.get("id")), config

        def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
            if getattr(request.tool, MARK, False):
                return handler(request)  # guard_tools wrapped this tool: it is checked there
            info, arguments, call_id, config = self._facts(request)
            try:
                ticket, key = _ticket(self.guard, self._shared, self._interrupts, info, arguments, call_id, config)
            except GuardError as error:
                return _refusal(error, request.tool_call.get("name") or "", call_id or "")
            try:
                with self.guard.inside(ticket):
                    result = handler(_decided_request(request, ticket))
            except BaseException as exc:
                _raised(self.guard, self._shared, ticket, key, exc)
                raise
            _returned(self.guard, ticket, result)
            return result

        async def awrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
            if getattr(request.tool, MARK, False):
                return await handler(request)
            info, arguments, call_id, config = self._facts(request)
            try:
                ticket, key = await _aticket(self.guard, self._shared, self._interrupts, info, arguments, call_id,
                                             config)
            except GuardError as error:
                return _refusal(error, request.tool_call.get("name") or "", call_id or "")
            try:
                with self.guard.inside(ticket):
                    result = await handler(_decided_request(request, ticket))
            except BaseException as exc:
                _raised(self.guard, self._shared, ticket, key, exc)
                raise
            _returned(self.guard, ticket, result)
            return result

    setattr(GuardMiddleware, MARK, True)
    return GuardMiddleware


__all__ = ["matches", "wrap", "guard_middleware", "tool_call_tasks", "MARK", "MINIMUM_VERSIONS"]
