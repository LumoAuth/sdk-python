"""LumoAuth Guard for LlamaIndex (``llama-index-core``, import name ``llama_index.core``).

Support level: experimental. The tests of this adapter run only where its
framework is installed. The CI of the SDK does not install it, and no
reference application uses this adapter. Its interface can change in a minor
version of ``lumoauth``. The supported adapter is
:mod:`lumoauth.guard.adapters.langchain`.

Built and tested against ``llama-index-core`` 0.14.26 with
``llama-index-workflows`` 2.26.1. The tests also pass on ``llama-index-core``
0.14.7 with ``llama-index-workflows`` 2.22.2.

``wrap(guard, tool)``
    What ``guard_tools([...])`` calls for a LlamaIndex tool (a
    ``FunctionTool``, a ``QueryEngineTool``, a tool of a tool spec, or a tool
    class of your own). It returns a tool of the same class with the same
    metadata. The Guard checks every call in ``call`` and ``acall``, the
    methods with which LlamaIndex runs a tool. The tool then runs with the
    Guard's frozen copy of the arguments::

        from llama_index.core.agent.workflow import FunctionAgent
        from llama_index.core.tools import FunctionTool
        from lumoauth.guard import guard_tools

        tools = guard_tools([FunctionTool.from_defaults(get_weather), FunctionTool.from_defaults(send_email)])
        agent = FunctionAgent(tools=tools, llm=llm)

    For the tools of an MCP server (``McpToolSpec.to_tool_list()``) give the
    name of the server, ``guard_tools(tools, server="github")``.

    A ``FunctionTool`` also hands out its function (``tool.fn``,
    ``tool.async_fn``, ``tool.real_fn``). The wrapped tool hands out a
    checked function, which raises the ``GuardError`` for a call that must
    not run. A tool class with a sync call only gets ``call`` and ``acall``
    as well, so that LlamaIndex awaits it and the Guard can decide before
    the tool runs in its thread.

A call that the Guard stops is returned as a ``ToolOutput`` with
``is_error=True`` and the text of ``error.for_model()``, which is the form
that LlamaIndex itself uses for a tool call that failed. The run goes on and
the tool does not run.

**Approvals.** By default the Guard asks through its own channels and the
tool call waits. With ``interrupts=True`` the Guard uses the workflow's own
wait for a person: the run writes an ``InputRequiredEvent`` to the event
stream, whose ``prefix`` is the Guard's own request text, and waits for a
``HumanResponseEvent``. Answer it with :func:`approve` or :func:`deny`::

    from lumoauth.guard.adapters import llamaindex

    handler = agent.run("Send the report to Alex", ctx=ctx)
    async for event in handler.stream_events():
        request = llamaindex.interrupt_value(event)
        if request is not None:
            print(request["title"])
            handler.ctx.send_event(llamaindex.approve(event))
    response = await handler

LlamaIndex runs the tool call again when the answer arrives, with the
arguments that are in the workflow context at that time. The context can be
stored in between (``ctx.to_dict()``) and loaded in another process. The
Guard compares the call with the call that the person saw and refuses a call
that changed. Only an answer of :func:`approve` or :func:`deny` counts: it
carries the Guard's request, so it also works after a restart. A run that
starts from a stored context does not write the request to the stream again:
keep the request (:func:`interrupt_value`) with the stored context. The
first answer to a request counts. LlamaIndex runs the tool step again for
every further answer, and the Guard ends those passes without a result.

The run waits where LlamaIndex awaits the tool in the tool step of an agent
(``FunctionAgent``, ``ReActAgent``, ``AgentWorkflow``). A call anywhere else
(a direct ``tool.call()``, a tool of an agent that another tool started) asks
through the Guard's own channels. ``interrupts=True`` needs
``llama-index-core`` 0.14.7 and ``llama-index-workflows`` 2.22.2 or later.
On a release that cannot tie an answer to one tool call it raises
``ValueError``.

**Session and run.** The run is the workflow run (one ``agent.run()``). The
session is the ``session_id`` of the agent's memory when the memory has one
(``Memory.from_defaults(session_id=...)``). Otherwise it is an id that the
adapter keeps in the workflow ``Context`` under ``lumoauth_guard_session``,
so every run with the same ``Context`` is one session. Pass ``session=`` (a
text, or a function of the ``Context``) to name it yourself. A guarded tool
that runs inside another guarded tool call (an agent that a tool starts)
belongs to the session and the run of the outer call. A tool that is called
outside a workflow step has no session and no run of the framework: use
``guard.run()``.

What this adapter does not see: the ``handoff`` tool of ``AgentWorkflow``;
the tools that a ``tool_retriever`` returns, unless they were wrapped before
they were stored; the ``execute`` tool of ``CodeActAgent`` and the functions
that its code executor runs (wrap those as plain functions); tools that were
given to an agent without ``guard_tools``; and the function of a tool that
was taken out with the private ``_fn``, ``_async_fn`` or ``_real_fn``
attribute. A tool that waits for an event itself (``ctx.wait_for_event``) is
decided again each time LlamaIndex runs it again, so a call that needs
approval asks again. With ``interrupts=True`` the second request of such a
call has the id ``<tool call id>#2``.

This module imports LlamaIndex only when a tool is wrapped.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import functools
import hashlib
import inspect
import threading
import uuid
import weakref
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from ..errors import ApprovalPending, GuardError
from ..runtime import INTERRUPT_TYPE
from . import module_of

#: Set on the class of a wrapped tool, so that nothing is wrapped twice.
MARK = "__lumoauth_guard__"
#: The oldest releases on which the tests of this adapter pass. ``interrupts=True`` is refused on an
#: older one, and ``wrap`` on a workflows package that does not give a tool its workflow step.
MINIMUM_VERSIONS = {"llama-index-core": "0.14.7", "llama-index-workflows": "2.22.2"}
#: The field of an ``InputRequiredEvent`` that holds the Guard's request, and of the answer that holds the reply.
REQUEST_KEY = "lumoauth_guard"
#: The field of both events that holds the tool call id.
ID_KEY = "lumoauth_guard_id"
#: The key under which the adapter keeps the session id in a workflow ``Context``.
SESSION_KEY = "lumoauth_guard_session"

#: The module of LlamaIndex whose classes this adapter answers for.
_TOOL_MODULE = "llama_index.core.tools.types"
_MCP_MODULE = "llama_index.tools.mcp"
#: The name of the attribute that holds the policy of a wrapped tool.
_POLICY = "_lumoauth_guard_policy"
_FUNCTIONS = "_lumoauth_guard_functions"
#: The server name of an MCP tool whose server was not named.
_UNKNOWN_SERVER = "unknown"
#: The instrumentation tag in which LlamaIndex names the workflow run.
_RUN_TAG = "llamaindex.run_id"
_MAX_KEPT = 4096
_NO_INTERRUPTS = (
    "interrupts=True is not offered with the installed LlamaIndex release. It needs llama-index-core "
    "{core} and llama-index-workflows {workflows} or later: a release that tells a workflow step which "
    "tool call it runs, and that passes the wait of a tool on to the workflow. Without that the Guard "
    "cannot tie an answer to one tool call. Leave interrupts out: the Guard then asks through its own channels."
)

#: (session, run) of the guarded tool call that is running now, for the tools that it calls.
_OUTER: "contextvars.ContextVar[Optional[Tuple[Optional[str], Optional[str]]]]" = contextvars.ContextVar(
    "lumoauth_guard_llamaindex_outer", default=None)


def matches(obj: Any) -> bool:
    """Whether ``obj`` is a tool of LlamaIndex. Looks at the class only and imports nothing."""
    return _TOOL_MODULE in module_of(obj).split()


def tool_name(obj: Any) -> Optional[str]:
    """The name of a LlamaIndex tool as the model sees it (``tool.metadata.name``)."""
    name = getattr(getattr(obj, "metadata", None), "name", None)
    return name if isinstance(name, str) and name else None


# ── What the adapter keeps for one Guard ────────────────────────────────────

class _State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        #: runs that this adapter named, the newest last, each with the session that was read for it.
        self.runs: "OrderedDict[str, Optional[str]]" = OrderedDict()
        #: (run, request id) of the calls that an answer released and that have not ended yet.
        self.released: set = set()

    def release(self, key: Tuple[str, str]) -> bool:
        """Note that an answer releases this call now. False when another pass of the step did so already."""
        with self.lock:
            if key in self.released:
                return False
            self.released.add(key)
            return True

    def ended(self, key: Optional[Tuple[str, str]]) -> None:
        with self.lock:
            self.released.discard(key)

    def run_for(self, guard: Any, run: Optional[str]) -> Optional[str]:
        """Note a workflow run. Runs that fall out of the list are ended in the Guard."""
        if not run:
            return None
        ended: List[str] = []
        with self.lock:
            self.runs.setdefault(run, None)
            self.runs.move_to_end(run)
            while len(self.runs) > _MAX_KEPT:
                ended.append(self.runs.popitem(last=False)[0])
        for old in ended:
            guard.end_run(old)
        return run

    def note_session(self, run: Optional[str], session: Optional[str]) -> None:
        with self.lock:
            if run in self.runs and session:
                self.runs[run] = session

    def session_of(self, run: Optional[str]) -> Optional[str]:
        """The session that an awaited call of this run read from the workflow context, if any."""
        with self.lock:
            return self.runs.get(run) if run else None


_STATES: "weakref.WeakKeyDictionary[Any, _State]" = weakref.WeakKeyDictionary()
_STATES_LOCK = threading.Lock()


def _state(guard: Any) -> _State:
    with _STATES_LOCK:
        state = _STATES.get(guard)
        if state is None:
            state = _STATES[guard] = _State()
        return state


async def _in_thread(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a Guard step in a worker thread: it may read the snapshot from LumoAuth."""
    context = contextvars.copy_context()
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: context.run(function, *args, **kwargs))


# ── What LlamaIndex tells a tool about the call ─────────────────────────────

def _step_types() -> Optional[Tuple[Any, type]]:
    """The step record and the "wait for an event" signal of the workflow runtime, or None.

    LlamaIndex itself reads the signal from this module (``BaseWorkflowAgent._call_tool``).
    """
    try:
        from workflows.runtime.types.results import StepWorkerStateContextVar, WaitingForEvent
    except Exception:
        return None
    return StepWorkerStateContextVar, WaitingForEvent


def _can_pause() -> bool:
    """Whether the installed release lets the Guard pause a tool call for a person and find it again."""
    types = _step_types()
    if types is None:
        return False
    try:
        from workflows.runtime.types.results import StepWorkerContext

        from llama_index.core.agent.workflow import base_agent
    except Exception:
        return False
    # The step names the event that it runs (the tool call with its id), and the agent passes the
    # wait signal of a tool on to the workflow where it used to make a failed tool call of it.
    return ("event" in getattr(StepWorkerContext, "__dataclass_fields__", {})
            and hasattr(base_agent, "_get_waiting_for_event_exception"))


def _is_wait(exc: BaseException) -> bool:
    """Whether an exception is the runtime's signal that a step waits for an event (the call did not finish)."""
    types = _step_types()
    if types is not None:
        return isinstance(exc, types[1])
    return type(exc).__name__ == "WaitingForEvent"


def _tool_call_id(name: str) -> Optional[str]:
    """The id of the tool call that the running workflow step is for, when the step runs this tool."""
    types = _step_types()
    if types is None:
        return None
    try:
        event = types[0].get().event
    except Exception:  # not in a step
        return None
    call_id = getattr(event, "tool_id", None)
    if not isinstance(call_id, str) or not call_id or getattr(event, "tool_name", None) != name:
        return None
    return call_id


def _run_id() -> Optional[str]:
    """The id of the workflow run in which this code runs, else None."""
    try:
        from llama_index.core.instrumentation.dispatcher import active_instrument_tags

        run = active_instrument_tags.get().get(_RUN_TAG)
    except Exception:
        return None
    return run if isinstance(run, str) and run else None


def _context_name(tool: Any) -> Optional[str]:
    """The name of the parameter in which LlamaIndex gives a tool the workflow ``Context``."""
    name = getattr(tool, "ctx_param_name", None)
    return name if isinstance(name, str) and name and getattr(tool, "requires_context", False) else None


def _step_context(tool: Any, kwargs: Mapping[str, Any]) -> Any:
    """The workflow ``Context`` of the step that calls the tool, else None."""
    name = _context_name(tool)
    if name is not None and kwargs.get(name) is not None:
        return kwargs[name]
    try:
        from llama_index.core.workflow import Context

        return Context.get_step_context()
    except Exception:  # not in a step
        return None


async def _stored_session(ctx: Any) -> Optional[str]:
    """The session of a workflow ``Context``: the id of the agent's memory, or an id kept in the context."""
    try:
        store = ctx.store
        memory = await store.get("memory", default=None)
        session = getattr(memory, "session_id", None)
        if isinstance(session, str) and session:
            return session
        session = await store.get(SESSION_KEY, default=None)
        if isinstance(session, str) and session:
            return session
        session = uuid.uuid4().hex
        edit = getattr(store, "edit_state", None)
        if edit is None:
            await store.set(SESSION_KEY, session)
            return session
        # Two tool calls of one turn run at the same time: the first one names the session.
        async with edit() as state:
            kept = state.get(SESSION_KEY, None) if hasattr(state, "get") else getattr(state, SESSION_KEY, None)
            if isinstance(kept, str) and kept:
                return kept
            if hasattr(state, "__setitem__"):
                state[SESSION_KEY] = session
            else:
                setattr(state, SESSION_KEY, session)
        return session
    except Exception:  # a state of the application's own type that has no place for the id
        return None


async def _kept_number(ctx: Any, key: str) -> int:
    """A count that the adapter keeps in a workflow ``Context``, 0 when there is none."""
    try:
        value = await ctx.store.get(key, default=0)
    except Exception:
        return 0
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


async def _kept_request(ctx: Any, key: str, asked: str) -> Optional[Dict[str, Any]]:
    """The approval request that a person was shown for this call in an earlier pass, or None."""
    try:
        value = await ctx.store.get(key, None)
    except Exception:
        return None
    return dict(value) if isinstance(value, Mapping) and value.get("id") == asked else None


async def _keep(ctx: Any, key: str, value: Any) -> None:
    try:
        await ctx.store.set(key, value)
    except Exception:  # a state of the application's own type: the next pass finds the used answer and is refused
        pass


async def _wait_again(ctx: Any, event_type: type, wait: Mapping[str, Any], signal: type) -> None:
    """End this pass of a step without a result: the step goes on waiting under the name it waits under.

    Raises the runtime's wait signal. Returns only on a release whose signal has another form.
    """
    try:
        await ctx.wait_for_event(event_type, waiter_id=f"{wait['waiter_id']}_again",
                                 requirements=wait["requirements"], timeout=None)
    except signal as waiting:
        try:
            # The same wait as before, not a new one: it ends with the pass that runs the call.
            again = type(waiting)(waiting.add.model_copy(update={"waiter_id": wait["waiter_id"]}))
        except Exception:
            return
        raise again from None


def _positional_names(tool: Any) -> List[str]:
    """The names of the arguments that a caller may give by position, in order."""
    function = getattr(tool, "_real_fn", None)
    if callable(function):
        try:
            parameters = list(inspect.signature(function).parameters.values())
        except (TypeError, ValueError):
            parameters = []
        names = []
        for parameter in parameters:
            if parameter.kind not in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD):
                break
            names.append(parameter.name)
        return names
    try:
        return list(tool.metadata.get_parameters_dict().get("properties", {}))
    except Exception:
        return []


class _Call:
    """One call of a tool: what the Guard decides on, and how the tool is called with a ticket's arguments."""

    def __init__(self, tool: Any, args: Tuple[Any, ...], kwargs: Mapping[str, Any]) -> None:
        context_name = _context_name(tool)
        #: What LlamaIndex adds itself (the workflow Context). The Guard does not decide on it.
        self.injected = {context_name: kwargs[context_name]} if context_name in kwargs else {}
        named = {key: value for key, value in kwargs.items() if key != context_name}
        self.raw_input = {"args": args, "kwargs": named}
        self.positional: Tuple[str, ...] = ()
        self.arguments: Any = named
        if args:
            names = _positional_names(tool)[:len(args)]
            if len(names) < len(args) or context_name in names or any(name in named for name in names):
                # Not an object: the Guard refuses a call whose arguments it cannot name.
                self.arguments = [list(args), named]
            else:
                self.positional = tuple(names)
                self.arguments = {**dict(zip(names, args)), **named}

    def run(self, target: Callable[..., Any], arguments: Mapping[str, Any]) -> Any:
        """Call ``target`` with a copy of the arguments of a ticket, each in the place it came from."""
        # A copy: the tool may change what it gets, the ticket stays as decided.
        values = copy.deepcopy(dict(arguments))
        positional = [values.pop(name) for name in self.positional]
        return target(*positional, **values, **self.injected)


# ── The policy of one wrapped tool ──────────────────────────────────────────

class _Policy:
    def __init__(self, guard: Any, info: Any, *, interrupts: bool, on_block: str, session: Any) -> None:
        self.guard = guard
        self.info = info
        self.interrupts = interrupts
        self.on_block = on_block
        self.session = session

    def named_session(self, ctx: Any) -> Optional[str]:
        """The session that the developer named with ``session=``, else None."""
        if self.session is None:
            return None
        value = self.session(ctx) if callable(self.session) else self.session
        return str(value) if value else None

    def options(self, session: Optional[str], run: Optional[str], call_id: Optional[str]) -> Dict[str, Any]:
        """Keyword arguments for the Guard. A missing value lets the Guard use ``guard.run()`` or the process."""
        values: Dict[str, Any] = {}
        if session is not None:
            values["session"] = session
        if run is not None:
            values["run"] = run
        if call_id:
            values["call_id"] = call_id
        return values

    def decide_sync(self, arguments: Any, ctx: Any) -> Tuple[Any, Optional[str], Optional[str]]:
        """The ticket of a call that runs without the event loop, with its session and run. Raises GuardError."""
        outer = _OUTER.get()
        if outer is not None:
            session, run = outer
        else:
            state = _state(self.guard)
            run = state.run_for(self.guard, _run_id())
            # The workflow context cannot be read without the event loop. An awaited call of the
            # same run has read the session already, in most cases.
            session = self.named_session(ctx) or state.session_of(run)
        options = self.options(session, run, _tool_call_id(self.info.name))
        return self.guard.check(self.info, arguments, **options), session, run

    async def decide(self, arguments: Any, ctx: Any) -> Tuple[Any, Optional[str], Optional[str], Any]:
        """The ticket of a call that LlamaIndex awaits, with its session and run.

        The last value names the answer of a person that released the call, if one did.
        Raises GuardError, or the runtime's signal that the step waits for a person.
        """
        guard, info = self.guard, self.info
        outer = _OUTER.get()
        if outer is not None:
            session, run = outer
        else:
            session = self.named_session(ctx)
            if session is None and ctx is not None:
                session = await _stored_session(ctx)
            state = _state(guard)
            run = state.run_for(guard, _run_id())
            state.note_session(run, session)
        call_id = _tool_call_id(info.name)
        options = self.options(session, run, call_id)
        types = _step_types() if self.interrupts else None
        if types is None or outer is not None or ctx is None or not call_id:
            # Inside another guarded tool call (an agent that a tool starts) the workflow has an event
            # stream of its own, and a request in that stream reaches nobody. Without a tool call id
            # (a call outside an agent's tool step) an answer cannot be tied to one call. In both
            # cases the Guard asks through its own channels.
            return await guard.acheck(info, arguments, **options), session, run, None

        from llama_index.core.workflow import HumanResponseEvent, InputRequiredEvent

        waiting_for_event = types[1]
        # An answer counts once. A tool that waits for an event of its own after the answer is run
        # again by LlamaIndex, and the Guard then asks again. The new request has a name of its own
        # ("<tool call id>#2"), so that the wait and the seal of the used request cannot answer it.
        # (A digest: a key of the context store is a path, and a tool call id may hold a path separator.)
        used_key = f"{REQUEST_KEY}_used_{hashlib.sha256(call_id.encode('utf-8', 'replace')).hexdigest()[:24]}"
        used = await _kept_number(ctx, used_key)
        asked = call_id if not used else f"{call_id}#{used + 1}"
        options = self.options(session, run, asked)
        wait = {"waiter_id": f"{REQUEST_KEY}_{asked}", "requirements": {ID_KEY: asked}, "timeout": None}
        try:
            # LlamaIndex runs this step again when the answer arrives. Is it there?
            answer = await ctx.wait_for_event(HumanResponseEvent, **wait)
        except waiting_for_event:
            shown_key = f"{used_key}_shown"
            try:
                ticket = await _in_thread(guard.begin, info, arguments, **options)
                request = await _kept_request(ctx, shown_key, asked)
                if request is None:
                    return ticket, session, run, None
                # A stored context was loaded: a person was shown this call and did not answer yet. The
                # call waits for that answer, also when the agent got the capability meanwhile.
                guard.release(ticket)
            except ApprovalPending as waiting:
                request = waiting.pending.as_interrupt()
                await _keep(ctx, shown_key, request)
            if request is not None:
                # Ends this pass of the step: the runtime writes the event to the stream once and waits.
                answer = await ctx.wait_for_event(HumanResponseEvent, waiter_event=InputRequiredEvent(
                    prefix=f"{request['title']}\n{request['description']}",
                    **{REQUEST_KEY: request, ID_KEY: asked}), **wait)
        # LlamaIndex runs the step once for every answer that it gets, also for the same answer sent
        # twice, and at the same time. One pass decides and runs the call. Another pass ends here
        # without a result, so the model gets the one result of the call that ran.
        flying = (run, asked) if run else None
        state = _state(guard)
        if flying is not None and not state.release(flying):
            await _wait_again(ctx, HumanResponseEvent, wait, waiting_for_event)
            flying = None  # this release keeps its waits in another form: the Guard refuses the second answer
        # The whole decision runs again, for the call as it is now. The Guard has not come back to its
        # request before this point, so only an answer that carries the request can release the call:
        # that holds in the process that asked and in a process that loaded a stored context.
        reply = answer.get(REQUEST_KEY, None)
        reply = dict(reply) if isinstance(reply, Mapping) else None
        try:
            ticket = await _in_thread(guard.resolve, reply, info, arguments, **options)
        except BaseException:
            state.ended(flying)
            raise
        return ticket, session, run, (ctx, used_key, used, flying)


# ── The guarded classes ─────────────────────────────────────────────────────

def _refused(tool: Any, call: _Call, error: GuardError) -> Any:
    """LlamaIndex's form of a failed tool call, with the Guard's text for the model."""
    from llama_index.core.tools.types import ToolOutput

    # Text only. The error object is not attached: LlamaIndex copies and stores tool outputs (a
    # stored context, a durable workflow), and an output must stay plain data for that.
    text = error.for_model()
    return ToolOutput(tool_name=getattr(tool, _POLICY).info.name, content=text, raw_input=call.raw_input,
                      raw_output=text, is_error=True)


def _record(guard: Any, ticket: Any, output: Any) -> None:
    if getattr(output, "is_error", False) is True:
        guard.finish(ticket, outcome="failed", error_code="ToolError")  # LlamaIndex's form of a failed call
    else:
        guard.finish(ticket)


def _failed(guard: Any, ticket: Any, exc: BaseException) -> None:
    if _is_wait(exc):
        # The tool waits for an event of its own. LlamaIndex runs the call again later, and the
        # Guard decides it again then.
        guard.release(ticket)
    else:
        guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])


def _run_sync(tool: Any, target: Callable[..., Any], args: Tuple[Any, ...], kwargs: Mapping[str, Any],
              as_tool: bool) -> Any:
    """A sync call of a wrapped tool: the Guard decides, then the tool runs as before."""
    policy: _Policy = getattr(tool, _POLICY)
    guard = policy.guard
    call = _Call(tool, args, kwargs)
    try:
        ticket, session, run = policy.decide_sync(call.arguments, _step_context(tool, kwargs))
    except GuardError as error:
        if not as_tool or policy.on_block == "raise":
            raise
        return _refused(tool, call, error)
    token = _OUTER.set((session, run))
    try:
        with guard.inside(ticket):
            output = call.run(target, ticket.arguments)
    except BaseException as exc:
        _failed(guard, ticket, exc)
        raise
    finally:
        _OUTER.reset(token)
    _record(guard, ticket, output)
    return output


async def _run_async(tool: Any, target: Callable[..., Any], args: Tuple[Any, ...], kwargs: Mapping[str, Any],
                     as_tool: bool) -> Any:
    """An awaited call of a wrapped tool: the Guard decides, then the tool runs as before."""
    policy: _Policy = getattr(tool, _POLICY)
    guard = policy.guard
    call = _Call(tool, args, kwargs)
    try:
        ticket, session, run, answer = await policy.decide(call.arguments, _step_context(tool, kwargs))
    except GuardError as error:
        if not as_tool or policy.on_block == "raise":
            raise
        return _refused(tool, call, error)
    token = _OUTER.set((session, run))
    try:
        with guard.inside(ticket):
            output = await call.run(target, ticket.arguments)
    except BaseException as exc:
        _failed(guard, ticket, exc)
        if answer is not None and _is_wait(exc):
            # The answer is used and the call did not run. The next pass asks under a new name.
            await _keep(answer[0], answer[1], answer[2] + 1)
        raise
    finally:
        _OUTER.reset(token)
        if answer is not None:
            _state(guard).ended(answer[3])
    _record(guard, ticket, output)
    return output


def _guarded_function(tool: Any, kind: str, function: Callable[..., Any]) -> Callable[..., Any]:
    """The function of a wrapped ``FunctionTool`` as code outside the tool gets it: checked like the tool.

    A stop is an exception here, because a function has no failed-call form.
    """
    kept: Dict[str, Any] = tool.__dict__.setdefault(_FUNCTIONS, {})
    cached = kept.get(kind)
    if cached is not None and cached[0] is function:
        return cached[1]
    if inspect.iscoroutinefunction(function):
        @functools.wraps(function)
        async def guarded(*args: Any, **kwargs: Any) -> Any:
            return await _run_async(tool, function, args, kwargs, False)
    else:
        @functools.wraps(function)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            return _run_sync(tool, function, args, kwargs, False)
    setattr(guarded, MARK, True)
    kept[kind] = (function, guarded)
    return guarded


_CLASSES: Dict[type, type] = {}
_CLASSES_LOCK = threading.Lock()


def _guarded_class(base: type) -> type:
    """A subclass of a tool class, with the same name, whose calls the Guard checks first."""
    with _CLASSES_LOCK:
        cached = _CLASSES.get(base)
        if cached is not None:
            return cached
        members: Dict[str, Any] = {MARK: True, "__module__": base.__module__,
                                   "__qualname__": base.__qualname__, "__doc__": base.__doc__}
        bases: Tuple[type, ...] = (base,)
        original_call = getattr(base, "call", None)
        original_acall = getattr(base, "acall", None)
        if callable(original_call) and callable(original_acall):
            def call(self: Any, *args: Any, **kwargs: Any) -> Any:
                return _run_sync(self, functools.partial(original_call, self), args, kwargs, True)

            def __call__(self: Any, *args: Any, **kwargs: Any) -> Any:
                return self.call(*args, **kwargs)

            members.update(call=call, __call__=__call__)
            if base.__name__ != "BaseToolAsyncAdapter":
                # The async adapter of LlamaIndex runs ``call`` in a thread: the check is made there.
                async def acall(self: Any, *args: Any, **kwargs: Any) -> Any:
                    return await _run_async(self, functools.partial(original_acall, self), args, kwargs, True)

                members["acall"] = acall
        else:
            # A tool class with a sync call only. LlamaIndex would run it in a thread, where the Guard
            # could not read the workflow context (the session) or wait for a person. The guarded class
            # is also an async tool, so LlamaIndex awaits it: the Guard decides in the event loop, and
            # the tool itself still runs in a thread.
            from llama_index.core.tools.types import AsyncBaseTool

            original = base.__call__  # type: ignore[operator]

            def call(self: Any, *args: Any, **kwargs: Any) -> Any:  # type: ignore[no-redef]
                return _run_sync(self, functools.partial(original, self), args, kwargs, True)

            async def acall(self: Any, *args: Any, **kwargs: Any) -> Any:  # type: ignore[no-redef]
                async def in_thread(*values: Any, **named: Any) -> Any:
                    return await asyncio.to_thread(original, self, *values, **named)

                return await _run_async(self, in_thread, args, kwargs, True)

            def __call__(self: Any, *args: Any, **kwargs: Any) -> Any:  # type: ignore[no-redef]
                return self.call(*args, **kwargs)

            members.update(call=call, acall=acall, __call__=__call__)
            bases = (base, AsyncBaseTool)
        # A FunctionTool hands out its function (to_langchain_tool, CodeActAgent): that one is checked too.
        for kind, attribute in (("fn", "_fn"), ("async_fn", "_async_fn"), ("real_fn", "_real_fn")):
            if isinstance(getattr(base, kind, None), property):
                members[kind] = _function_property(kind, attribute)
        guarded = type(base.__name__, bases, members)
        _CLASSES[base] = guarded
        return guarded


def _function_property(kind: str, attribute: str) -> property:
    def read(self: Any) -> Any:
        function = getattr(self, attribute, None)
        if not callable(function):
            raise ValueError("Real function is not set!")
        return _guarded_function(self, kind, function)

    return property(read)


# ── wrap ────────────────────────────────────────────────────────────────────

def _frameworks() -> type:
    try:
        from llama_index.core.tools.types import BaseTool
        from llama_index.core.workflow import Context
    except ImportError as exc:  # an object of another package with this module name
        raise TypeError("LumoAuth Guard cannot wrap this object: LlamaIndex (llama-index-core) is not installed."
                        ) from exc
    # An earlier release does not tell a tool the workflow step that calls it, so the session of a
    # call (its untrusted content, its refusals) and its run could not be named.
    if not hasattr(Context, "get_step_context"):
        from importlib import metadata

        try:
            installed = f"version {metadata.version('llama-index-workflows')} is installed"
        except metadata.PackageNotFoundError:
            installed = "the installed version is older"
        raise RuntimeError(
            f"LumoAuth Guard needs llama-index-workflows {MINIMUM_VERSIONS['llama-index-workflows']} or later "
            f"(with llama-index-core {MINIMUM_VERSIONS['llama-index-core']} or later); {installed}.")
    return BaseTool


def _is_mcp(tool: Any) -> bool:
    """Whether ``McpToolSpec`` of ``llama-index-tools-mcp`` made this tool."""
    module = getattr(getattr(tool, "_real_fn", None), "__module__", None)
    return isinstance(module, str) and (module == _MCP_MODULE or module.startswith(_MCP_MODULE + "."))


def wrap(
    guard: Any,
    obj: Any,
    *,
    label: Any = None,
    interrupts: bool = False,
    on_block: str = "return",
    server: Optional[str] = None,
    session: Any = None,
) -> Any:
    """A LlamaIndex tool of the same class that the Guard checks before every call.

    Args:
        label: the label of the tool (risk, capability and so on).
        interrupts: pause the workflow run for an approval (an
            ``InputRequiredEvent`` in the event stream) in place of the
            Guard's own channels. See :func:`approve` and :func:`deny`.
        on_block: ``"return"`` gives the model a failed tool call with the
            Guard's text. ``"raise"`` raises the :class:`~lumoauth.guard.GuardError`;
            a LlamaIndex agent turns it into a failed tool call with the
            text of the exception.
        server: the name of the MCP server that the tool comes from.
        session: the session of a call: a text, or a function that gets the
            workflow ``Context`` (None outside a workflow step).
    """
    if getattr(obj, MARK, False):
        return obj
    base_tool = _frameworks()
    if not isinstance(obj, base_tool):
        raise TypeError(f"LumoAuth Guard cannot wrap {type(obj).__module__}.{type(obj).__qualname__}: "
                        "it is not a LlamaIndex tool.")
    if on_block not in ("return", "raise"):
        raise ValueError('on_block must be "return" or "raise"')
    if interrupts and not _can_pause():
        raise ValueError(_NO_INTERRUPTS.format(core=MINIMUM_VERSIONS["llama-index-core"],
                                               workflows=MINIMUM_VERSIONS["llama-index-workflows"]))
    name = tool_name(obj)
    if name is None:
        raise TypeError("LumoAuth Guard cannot wrap a LlamaIndex tool without a name (tool.metadata.name).")
    if server is None and _is_mcp(obj):
        server = _UNKNOWN_SERVER
    description = getattr(obj.metadata, "description", None)
    try:
        parameters = obj.metadata.get_parameters_dict()
    except Exception:  # only the order of the approval text depends on it
        parameters = None
    info = guard.describe_tool(name, description if isinstance(description, str) else "", label=label, server=server,
                               parameters=parameters)
    wrapped = copy.copy(obj)
    try:
        wrapped.__dict__.pop(_FUNCTIONS, None)
        wrapped.__class__ = _guarded_class(type(obj))
    except (AttributeError, TypeError) as exc:
        raise TypeError(f"LumoAuth Guard cannot wrap {type(obj).__module__}.{type(obj).__qualname__}: "
                        "an object of this class cannot be given a guarded class.") from exc
    setattr(wrapped, _POLICY, _Policy(guard, info, interrupts=bool(interrupts), on_block=on_block, session=session))
    return wrapped


# ── Answers to a paused run ─────────────────────────────────────────────────

def interrupt_value(event: Any) -> Optional[Dict[str, Any]]:
    """The Guard's request in an event of the stream, or None for an event of another kind."""
    try:
        value = event.get(REQUEST_KEY, None)
    except Exception:
        return None
    if isinstance(value, Mapping) and value.get("type") == INTERRUPT_TYPE and "approved" not in value:
        return dict(value)
    return None


def _answer(request: Any, approved: bool, remember: bool) -> Any:
    from llama_index.core.workflow import HumanResponseEvent

    from .. import runtime

    value = request if isinstance(request, Mapping) else interrupt_value(request)
    if value is None:
        raise TypeError("pass the InputRequiredEvent of a LumoAuth Guard approval request, or its request value")
    reply = runtime.approve(value, remember=remember) if approved else runtime.deny(value)
    return HumanResponseEvent(response="approved" if approved else "denied",
                              **{ID_KEY: value.get("id"), REQUEST_KEY: reply})


def approve(request: Any, *, remember: bool = False) -> Any:
    """The ``HumanResponseEvent`` that approves a request: ``handler.ctx.send_event(approve(event))``.

    ``request`` is the ``InputRequiredEvent`` of the stream, or the value of
    :func:`interrupt_value` that you stored.
    """
    return _answer(request, True, remember)


def deny(request: Any) -> Any:
    """The ``HumanResponseEvent`` that refuses a request."""
    return _answer(request, False, False)


__all__ = ["matches", "wrap", "tool_name", "interrupt_value", "approve", "deny",
           "REQUEST_KEY", "ID_KEY", "SESSION_KEY", "MARK", "MINIMUM_VERSIONS"]
