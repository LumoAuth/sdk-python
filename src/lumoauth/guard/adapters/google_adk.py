"""LumoAuth Guard for Google ADK, the Agent Development Kit (``google-adk``, import name ``google.adk``).

Support level: experimental. The tests of this adapter run only where its
framework is installed. The CI of the SDK does not install it, and no
reference application uses this adapter. Its interface can change in a minor
version of ``lumoauth``. The supported adapter is
:mod:`lumoauth.guard.adapters.langchain`.

Built and tested against ``google-adk`` 2.17.1. The tests also pass on 1.16.0,
1.40.0 and 2.0.0; ``wrap`` refuses a release before 1.16.0.

``wrap(guard, tool)``
    What ``guard_tools([...])`` calls for an ADK tool (a ``FunctionTool``, a
    ``LongRunningFunctionTool``, an ``AgentTool``, an ``McpTool`` or a tool
    class of your own). It returns a tool of the same class with the same
    name, description and declaration. The Guard checks every call in
    ``run_async``, the method that ADK calls to run a tool, after the
    ``before_tool_callback`` hooks. ADK releases before 2.10 run a streaming
    tool of ``run_live`` through another method, which is checked too. There
    a call that needs a person asks through the Guard's own channels, also
    with ``interrupts=True``. The tool then runs with the Guard's
    frozen copy of the arguments::

        from google.adk.tools import FunctionTool
        from lumoauth.guard import guard_tools

        tools = guard_tools([FunctionTool(get_weather), FunctionTool(send_email)])
        agent = Agent(name="assistant", model="gemini-flash-latest", tools=tools)

    Pass tool objects. ``guard_tools`` cannot tell that a bare function is
    meant for ADK and wraps it as a plain function, whose refusal is an
    exception that ends an ADK run. :func:`guard_agent` turns bare functions
    into ``FunctionTool`` objects for you.

    A toolset (``McpToolset`` and every other ``BaseToolset``) is wrapped as
    a toolset: each tool that it lists is checked. For an MCP toolset give
    the name of the server, ``guard_tools([toolset], server="github")``.

``guard_agent(agent)``
    Wraps every tool and toolset of an agent and of the agents below it
    (``sub_agents`` and the agents of ``AgentTool``), in place.

A call that the Guard stops is returned to the model as the result
``{"error": <error.for_model()>}``, which is the form that ADK itself uses
for a tool call that failed. The run goes on and the tool does not run.

**Approvals.** By default the Guard asks through its own channels and the
tool call waits. With ``interrupts=True`` the Guard uses ADK's tool
confirmation: the run stops with an ``adk_request_confirmation`` function
call whose hint is the Guard's own request text. Answer it with
:func:`approve` or :func:`deny`::

    from lumoauth.guard.adapters import google_adk

    events = [event async for event in runner.run_async(user_id=user, session_id=session, new_message=message)]
    for request in google_adk.pending_approvals(events):
        print(google_adk.interrupt_value(request)["title"])
        answer = google_adk.approve(request)
        events = [event async for event in runner.run_async(user_id=user, session_id=session, new_message=answer)]

ADK runs the tool again at resume, with the arguments that are in the stored
session at that time. The Guard compares them with the call that the person
saw and refuses a call that changed. A plain ``{"confirmed": true}`` answer
releases a call only in the process that paused it. After a restart the
answer must carry the Guard's request (``approve`` puts it in the payload);
without it the Guard asks again through its own channels.

A tool with a confirmation step of its own (``require_confirmation``) keeps
it. ADK's confirmation is not the Guard's approval. Since ADK 2.13 the
runner asks for the tool's own confirmation first, and the Guard then asks
through its own channels. On an earlier release the Guard decides first.

**Session and run.** The session is the ADK session of the call (application
name, user id and session id). The run is the ADK invocation: one
``Runner.run_async`` call, with the resumes that answer its confirmation
requests. A guarded tool that runs inside another guarded tool call (the
agent behind an ``AgentTool``) belongs to the session and the run of the
outer call.

What this adapter does not see: tools that run at the model provider
(``google_search``, ``url_context``, Vertex AI Search, built-in code
execution), which ``wrap`` refuses; ``transfer_to_agent`` and the tools that
ADK makes itself from ``sub_agents``; tools that were given to an agent
without ``guard_tools`` or ``guard_agent``; the answers of
``before_tool_callback`` hooks, which take the place of a tool call; and
code executors.

This module imports ADK only when a tool is wrapped.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import inspect
import threading
import weakref
from collections import OrderedDict
from typing import Any, AsyncGenerator, Callable, Dict, List, Mapping, Optional, Tuple

from ..errors import ApprovalPending, GuardError
from ..runtime import INTERRUPT_TYPE
from . import module_of

#: Set on the class of a wrapped tool or toolset, so that nothing is wrapped twice.
MARK = "__lumoauth_guard__"
#: The oldest release on which the tests of this adapter pass. ``wrap`` refuses an older one.
MINIMUM_VERSION = "1.16.0"

#: The modules of ADK whose classes this adapter answers for.
_TOOL_MODULE = "google.adk.tools.base_tool"
_TOOLSET_MODULE = "google.adk.tools.base_toolset"
_MCP_TOOL_MODULE = "google.adk.tools.mcp_tool.mcp_tool"
#: The name of the attribute that holds the policy of a wrapped tool or toolset.
_POLICY = "_lumoauth_guard_policy"
#: The server name of an MCP tool whose server was not named.
_UNKNOWN_SERVER = "unknown"
#: The name of the function call with which ADK asks for a tool confirmation.
CONFIRMATION_CALL = "adk_request_confirmation"
#: What ADK itself answers for a call that waits for a confirmation, and for one that a person rejected.
_WAITING = "This tool call requires confirmation, please approve or reject."
_REJECTED = "This tool call is rejected."
_MAX_KEPT = 4096

#: (session, run) of the guarded tool call that is running now, for the tools that it calls.
_OUTER: "contextvars.ContextVar[Optional[Tuple[Optional[str], Optional[str]]]]" = contextvars.ContextVar(
    "lumoauth_guard_google_adk_outer", default=None)


def matches(obj: Any) -> bool:
    """Whether ``obj`` is a tool or a toolset of Google ADK. Looks at the class only and imports nothing."""
    names = module_of(obj).split()
    return _TOOL_MODULE in names or _TOOLSET_MODULE in names


# ── What the adapter keeps for one Guard ────────────────────────────────────

class _State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        #: (session, function call id) -> the run in which the Guard paused that call.
        self.paused: "OrderedDict[Tuple[Optional[str], str], Optional[str]]" = OrderedDict()
        #: an invocation that resumed a paused call -> the run of that call.
        self.aliases: "OrderedDict[str, str]" = OrderedDict()
        #: runs that this adapter named, the newest last.
        self.runs: "OrderedDict[str, bool]" = OrderedDict()

    def run_for(self, guard: Any, invocation: Optional[str]) -> Optional[str]:
        """The Guard's run of an ADK invocation. Runs that fall out of the list are ended in the Guard."""
        if not invocation:
            return None
        ended: List[str] = []
        with self.lock:
            run = self.aliases.get(invocation, invocation)
            self.runs[run] = True
            self.runs.move_to_end(run)
            while len(self.runs) > _MAX_KEPT:
                ended.append(self.runs.popitem(last=False)[0])
        for old in ended:
            guard.end_run(old)
        return run

    def note_pause(self, session: Optional[str], call_id: str, run: Optional[str]) -> None:
        with self.lock:
            self.paused[(session, call_id)] = run
            self.paused.move_to_end((session, call_id))
            while len(self.paused) > _MAX_KEPT:
                self.paused.popitem(last=False)

    def take_pause(self, session: Optional[str], call_id: Optional[str], invocation: Optional[str]
                   ) -> Tuple[bool, Optional[str]]:
        """Whether the Guard paused this call in this process, and the run in which it did."""
        if not call_id:
            return False, None
        with self.lock:
            if (session, call_id) not in self.paused:
                return False, None
            run = self.paused.pop((session, call_id))
            if run and invocation and run != invocation:
                # An ADK version that starts a new invocation for the answer: the run of the paused call goes on.
                self.aliases[invocation] = run
                while len(self.aliases) > _MAX_KEPT:
                    self.aliases.popitem(last=False)
            return True, run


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


# ── The policy of one wrapped tool or toolset ───────────────────────────────

class _Pause(Exception):
    """The call was handed to ADK's confirmation step. Carries what the tool returns meanwhile."""

    def __init__(self, response: Dict[str, Any]) -> None:
        super().__init__("the call waits for a confirmation")
        self.response = response


class _Policy:
    def __init__(self, guard: Any, *, label: Any, interrupts: bool, on_block: str, server: Optional[str],
                 session: Optional[Callable[[Any], Any]], labels: Optional[Mapping[str, Any]] = None) -> None:
        self.guard = guard
        self.label = label
        self.labels = dict(labels or {})
        self.interrupts = interrupts
        self.on_block = on_block
        self.server = server
        self.session = session
        self._infos: Dict[str, Any] = {}

    def info(self, tool: Any) -> Any:
        """The ToolInfo of a tool, by the name that it has now (a toolset prefix renames a copy)."""
        name = str(tool.name)
        cached = self._infos.get(name)
        if cached is not None:
            return cached
        guard = self.guard
        description = getattr(tool, "description", None) or ""
        label = self.label if self.label is not None else self.labels.get(name)
        mcp = _mcp_definition(tool)
        if mcp is not None:
            mcp_name = getattr(mcp, "name", None)
            mcp_name = mcp_name if isinstance(mcp_name, str) and mcp_name else name
            if label is None and mcp_name != name:
                # A label by the name on the server, or one that the Guard holds for the name the model sees.
                label = self.labels.get(mcp_name)
                if label is None:
                    label = guard.describe_tool(name).label
            info = guard.describe_tool(mcp_name, description, annotations=_annotations(getattr(mcp, "annotations", None)),
                                       label=label, server=self.server or _UNKNOWN_SERVER, parameters=_parameters(tool))
        else:
            info = guard.describe_tool(name, description, label=label, server=self.server, parameters=_parameters(tool))
        self._infos[name] = info
        return info

    def keys(self, tool_context: Any) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """(session, run, invocation id) of a call. None lets the Guard use ``guard.run()`` or the process."""
        invocation = _text(_read(tool_context, "invocation_id"))
        outer = _OUTER.get()
        if outer is not None:
            return outer[0], outer[1], invocation
        session = None
        if self.session is not None:
            value = self.session(tool_context)
            session = str(value) if value else None
        if session is None:
            session = _session_key(tool_context)
        return session, _state(self.guard).run_for(self.guard, invocation), invocation

    async def decide(self, tool: Any, arguments: Any, tool_context: Any,
                     can_pause: bool = True) -> Tuple[Any, Optional[str], Optional[str]]:
        """The ticket of a call that ADK is about to run, with its session and run. Raises GuardError or _Pause.

        ``can_pause=False`` states that ADK has no confirmation step for this way of running a tool.
        """
        guard = self.guard
        info = self.info(tool)
        call_id = _text(_read(tool_context, "function_call_id"))
        session, run, invocation = self.keys(tool_context)
        confirmation = _read(tool_context, "tool_confirmation")

        def options() -> Dict[str, Any]:
            values: Dict[str, Any] = {}
            if session is not None:
                values["session"] = session
            if run is not None:
                values["run"] = run
            if call_id:
                values["call_id"] = call_id
            return values

        if not self.interrupts or not can_pause or not call_id or _OUTER.get() is not None:
            # Inside another guarded tool call (the agent behind an AgentTool) ADK runs a session of
            # its own, and a confirmation request of that session reaches nobody.
            return await guard.acheck(info, arguments, **options()), session, run

        state = _state(guard)
        if confirmation is None:
            try:
                return await _in_thread(guard.begin, info, arguments, **options()), session, run
            except ApprovalPending as waiting:
                pending = waiting.pending
                state.note_pause(session, call_id, run)
                tool_context.request_confirmation(
                    hint=f"{pending.request.title}\n{pending.request.description}", payload=pending.as_interrupt())
                # The pause is not a result for the model to work with: without this ADK calls the model again.
                tool_context.actions.skip_summarization = True
                raise _Pause({"error": _WAITING}) from None

        # ADK runs the call again with a person's answer. The arguments are those of the stored session now.
        payload = getattr(confirmation, "payload", None)
        confirmed = getattr(confirmation, "confirmed", None) is True
        sealed = (isinstance(payload, Mapping) and payload.get("type") == INTERRUPT_TYPE
                  and isinstance(payload.get("seal"), str))
        known, paused_run = state.take_pause(session, call_id, invocation)
        if known and paused_run:
            run = paused_run
        if not known and not sealed:
            # The answer is not for a request of this Guard (the tool's own require_confirmation), or the
            # process restarted and the answer does not carry the request. A rejection stays a rejection.
            # An approval of something else approves nothing here: the Guard asks through its own channels.
            if not confirmed:
                raise _Pause({"error": _REJECTED})
            return await guard.acheck(info, arguments, **options()), session, run
        if sealed:
            from .. import runtime

            answer: Any = runtime.approve(payload, remember=bool(payload.get("remember"))) \
                if confirmed and payload.get("approved", True) is True else runtime.deny(payload)
        else:
            answer = confirmed
        # The answer is read before anything else: a refusal stays a refusal when the agent got the
        # capability meanwhile.
        return await _in_thread(guard.resolve, answer, info, arguments, returned=True, **options()), session, run


def _read(obj: Any, name: str) -> Any:
    """An attribute of the tool context. A context that cannot give it (no session yet) gives None."""
    try:
        return getattr(obj, name, None)
    except Exception:
        return None


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _session_key(tool_context: Any) -> Optional[str]:
    """The ADK session of a call. A session id is unique for one application and one user only."""
    session = _read(tool_context, "session")
    session_id = _text(getattr(session, "id", None))
    if session_id is None:
        return None
    app = _text(getattr(session, "app_name", None)) or ""
    user = _text(getattr(session, "user_id", None)) or ""
    return f"{app}/{user}/{session_id}"


def _mcp_definition(tool: Any) -> Any:
    """The MCP tool definition of an ``McpTool``, else None."""
    if _MCP_TOOL_MODULE not in module_of(tool).split():
        return None
    definition = _read(tool, "raw_mcp_tool")
    return definition if definition is not None else getattr(tool, "_mcp_tool", None)


def _parameters(tool: Any) -> Any:
    """The schema of the arguments that the tool declares to the model, or None."""
    try:
        declaration = tool._get_declaration()
        return getattr(declaration, "parameters_json_schema", None) or getattr(declaration, "parameters", None)
    except Exception:  # only the order of the approval text depends on it
        return None


def _annotations(value: Any) -> Dict[str, Any]:
    """MCP annotations with the names of the MCP specification (``readOnlyHint`` ...)."""
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        try:
            dumped = dump(by_alias=True, exclude_none=True)
        except Exception:
            return {}
        return dict(dumped) if isinstance(dumped, Mapping) else {}
    return {}


def _asked_to_wait(tool_context: Any, call_id: Optional[str]) -> bool:
    """Whether the tool asked ADK for a confirmation or a credential of this call, so that it did not run."""
    if not call_id:
        return False
    actions = _read(tool_context, "actions")
    for name in ("requested_tool_confirmations", "requested_auth_configs"):
        requested = getattr(actions, name, None)
        if isinstance(requested, Mapping) and call_id in requested:
            return True
    return False


def _reports_error(result: Any) -> bool:
    """Whether a tool result is ADK's form of a failed call, or an MCP result that reports an error.

    Older ADK releases return the MCP result object itself, newer ones a mapping of its fields.
    """
    if isinstance(result, Mapping):
        return bool(result.get("error")) or result.get("isError") is True
    return getattr(result, "isError", None) is True


# ── The guarded classes ─────────────────────────────────────────────────────

async def _run_tool(tool: Any, run_original: Callable[..., Any], args: Any, tool_context: Any) -> Any:
    """``run_async`` of a wrapped tool: the Guard decides, then the tool runs as before."""
    policy: _Policy = getattr(tool, _POLICY)
    guard = policy.guard
    try:
        ticket, session, run = await policy.decide(tool, {} if args is None else args, tool_context)
    except _Pause as pause:
        return pause.response
    except GuardError as error:
        if policy.on_block == "raise":
            raise
        return {"error": error.for_model()}
    return await _run_decided(guard, ticket, (session, run), tool, run_original, tool_context)


async def _run_decided(guard: Any, ticket: Any, outer: Tuple[Optional[str], Optional[str]], tool: Any,
                       run_original: Callable[..., Any], tool_context: Any) -> Any:
    """Run the tool with the frozen arguments of the ticket, and record how the call ended."""
    call_id = _text(_read(tool_context, "function_call_id"))
    waited_before = _asked_to_wait(tool_context, call_id)
    token = _OUTER.set(outer)
    try:
        # A copy of the frozen arguments: the tool may change what it gets, the ticket stays as decided.
        with guard.inside(ticket):
            result = await run_original(tool, args=copy.deepcopy(ticket.arguments), tool_context=tool_context)
    except BaseException as exc:
        guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
        raise
    finally:
        _OUTER.reset(token)
    if inspect.isasyncgen(result):
        return _streamed(guard, ticket, outer, result)  # a streaming tool of a live run: it runs when ADK reads it
    if not waited_before and _asked_to_wait(tool_context, call_id):
        guard.release(ticket)  # the tool's own confirmation or sign-in step stopped the call
    elif _reports_error(result):
        guard.finish(ticket, outcome="failed", error_code="ToolError")
    else:
        guard.finish(ticket)
    return result


async def _streamed(guard: Any, ticket: Any, outer: Tuple[Optional[str], Optional[str]],
                    items: Any) -> AsyncGenerator[Any, None]:
    """The results of a streaming tool that may run. The call is over when the stream is over.

    The tool runs piece by piece in the task that reads it, so the outer call is named for each piece.
    """
    outcome: Dict[str, Any] = {}
    try:
        while True:
            token = _OUTER.set(outer)
            try:
                with guard.inside(ticket):
                    item = await items.__anext__()
            except StopAsyncIteration:
                return
            finally:
                _OUTER.reset(token)
            yield item
    except (GeneratorExit, asyncio.CancelledError):
        raise  # the reader has enough, or the model stopped the stream
    except BaseException as exc:
        outcome = {"outcome": "failed", "error_code": exc.__class__.__name__[:64]}
        raise
    finally:
        guard.finish(ticket, **outcome)
        await items.aclose()


async def _run_live(tool: Any, call_original: Callable[..., Any], args: Any, tool_context: Any,
                    options: Dict[str, Any]) -> AsyncGenerator[Any, None]:
    """``_call_live`` of a wrapped tool: the way in which older ADK releases run a streaming tool in ``run_live``."""
    policy: _Policy = getattr(tool, _POLICY)
    try:
        ticket, session, run = await policy.decide(tool, {} if args is None else args, tool_context, can_pause=False)
    except GuardError as error:
        if policy.on_block == "raise":
            raise
        yield {"error": error.for_model()}
        return
    items = call_original(tool, args=copy.deepcopy(ticket.arguments), tool_context=tool_context, **options)
    async for item in _streamed(policy.guard, ticket, (session, run), items):
        yield item


def _tool_methods(base: type) -> Dict[str, Any]:
    run_original = base.run_async  # type: ignore[attr-defined]

    async def run_async(self: Any, *, args: Dict[str, Any], tool_context: Any) -> Any:
        return await _run_tool(self, run_original, args, tool_context)

    methods: Dict[str, Any] = {"run_async": run_async}
    live_original = getattr(base, "_call_live", None)
    if live_original is not None:  # ADK before 2.10
        async def _call_live(self: Any, *, args: Dict[str, Any], tool_context: Any, **options: Any) -> Any:
            async for item in _run_live(self, live_original, args, tool_context, options):
                yield item

        methods["_call_live"] = _call_live
    return methods


def _toolset_methods(base: type) -> Dict[str, Any]:
    list_original = base.get_tools  # type: ignore[attr-defined]

    async def get_tools(self: Any, readonly_context: Any = None) -> Any:
        """Every tool that the toolset lists, wrapped."""
        policy: _Policy = getattr(self, _POLICY)
        tools = await list_original(self, readonly_context)
        return [_wrap_tool(policy, tool, member=True) for tool in tools]

    return {"get_tools": get_tools}


_CLASSES: Dict[Tuple[str, type], type] = {}
_CLASSES_LOCK = threading.Lock()


def _guarded_class(kind: str, base: type) -> type:
    """A subclass of ``base`` with the Guard's method. One for each class, with its name and module.

    It has one base and no layout of its own, so that a copy of the tool can take it as its class.
    """
    with _CLASSES_LOCK:
        guarded = _CLASSES.get((kind, base))
        if guarded is None:
            methods = _tool_methods(base) if kind == "tool" else _toolset_methods(base)
            guarded = type(base.__name__, (base,), {
                MARK: True, "__module__": base.__module__, "__qualname__": base.__qualname__,
                "__doc__": base.__doc__, **methods})
            _CLASSES[(kind, base)] = guarded
        return guarded


def _as_guarded(obj: Any, kind: str, policy: _Policy) -> Any:
    guarded = copy.copy(obj)
    try:
        guarded.__class__ = _guarded_class(kind, type(obj))
    except TypeError as exc:
        raise TypeError(f"LumoAuth Guard cannot wrap an object of the class {type(obj).__qualname__}: {exc}") from exc
    setattr(guarded, _POLICY, policy)
    return guarded


def _runs_here(tool: Any) -> bool:
    """Whether ADK runs this tool in this process (its class has a ``run_async`` of its own)."""
    from google.adk.tools.base_tool import BaseTool

    return getattr(type(tool), "run_async", None) is not BaseTool.run_async


def _wrap_tool(policy: _Policy, tool: Any, *, member: bool = False) -> Any:
    if getattr(tool, MARK, False):
        return tool
    if not _runs_here(tool):
        if member:
            return tool  # a toolset may list a tool that only changes the model request
        raise TypeError(
            f"LumoAuth Guard cannot check {type(tool).__name__} ({getattr(tool, 'name', '')}): ADK never runs this "
            "tool in your process. It runs at the model provider, or it only changes the request to the model. "
            "Leave it out of guard_tools(...) and add it to the agent yourself."
        )
    policy.info(tool)  # a label that cannot be read fails here, not at the first call
    return _as_guarded(tool, "tool", policy)


def _frameworks() -> Tuple[type, type]:
    try:
        from google.adk.tools.base_tool import BaseTool
        from google.adk.tools.base_toolset import BaseToolset
    except ImportError as exc:  # an object of another package with these module names
        raise TypeError("LumoAuth Guard cannot wrap this object: Google ADK (google-adk) is not installed.") from exc
    try:
        from google.adk.tools.tool_context import ToolContext
    except ImportError:
        ToolContext = None  # type: ignore[assignment,misc]
    # An earlier release does not tell a tool its session, so one session's untrusted content and
    # refusals would not be kept together, and it has no confirmation request for a tool to make.
    if not (hasattr(ToolContext, "session") and hasattr(ToolContext, "request_confirmation")):
        from importlib import metadata

        try:
            installed = f"version {metadata.version('google-adk')} is installed"
        except metadata.PackageNotFoundError:
            installed = "the installed version is older"
        raise RuntimeError(f"LumoAuth Guard needs Google ADK {MINIMUM_VERSION} or later; {installed}.")
    return BaseTool, BaseToolset


def wrap(
    guard: Any,
    obj: Any,
    *,
    label: Any = None,
    interrupts: bool = False,
    on_block: str = "return",
    server: Optional[str] = None,
    session: Optional[Callable[[Any], Any]] = None,
    labels: Optional[Mapping[str, Any]] = None,
) -> Any:
    """An ADK tool or toolset of the same class that the Guard checks before every call.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        obj: A ``BaseTool`` or a ``BaseToolset`` of ADK.
        label: A :class:`~lumoauth.guard.ToolLabel` or a mapping such as ``{"risk": "external"}``.
        interrupts: Pause the run with ADK's tool confirmation when a call needs a person,
            in place of the Guard's own channels.
        on_block: ``"return"`` (default) gives the refusal to the model as the result of the
            call. ``"raise"`` raises the :class:`~lumoauth.guard.GuardError`; ADK then ends the
            run unless an ``on_tool_error_callback`` answers.
        server: The name of the MCP server of an ``McpToolset`` or an ``McpTool``.
        session: A function that takes the ADK tool context of the call and returns the
            conversation id. Default: application name, user id and session id of ADK.
        labels: For a toolset: labels by tool name.
    """
    if getattr(obj, MARK, False):
        return obj
    base_tool, base_toolset = _frameworks()
    if on_block not in ("return", "raise"):
        raise ValueError('on_block must be "return" or "raise"')
    if session is not None and not callable(session):
        raise TypeError("session must be a function that takes the tool context and returns an id")
    policy = _Policy(guard, label=label, interrupts=bool(interrupts), on_block=on_block, server=server,
                     session=session, labels=labels)
    if isinstance(obj, base_toolset):
        policy.label = None  # a label is for one tool; a toolset takes labels by tool name
        return _as_guarded(obj, "toolset", policy)
    if not isinstance(obj, base_tool):
        raise TypeError(
            f"LumoAuth Guard wraps ADK tools (BaseTool) and toolsets (BaseToolset); got "
            f"{type(obj).__module__}.{type(obj).__qualname__}."
        )
    return _wrap_tool(policy, obj)


def _guard(guard: Any) -> Any:
    if guard is not None:
        return guard
    from .. import default_guard

    return default_guard()


def guard_agent(agent: Any, *, guard: Any = None, labels: Optional[Mapping[str, Any]] = None, **options: Any) -> Any:
    """Wrap every tool and toolset of an agent and of the agents below it. Returns the same agent.

    A bare function in ``agent.tools`` becomes a ``FunctionTool`` first, as
    ADK itself makes one at each step. The agents below are the
    ``sub_agents`` and the agents of ``AgentTool`` objects. A tool that runs
    at the model provider (``google_search`` and the like) stays as it is,
    and the Guard says so once on standard error.

    Args:
        agent: An ``LlmAgent`` (``Agent``), or an agent that holds such agents.
        guard: The :class:`~lumoauth.guard.Guard`. Default: the Guard of the stored enrollment.
        labels: Labels by tool name, as for ``guard_tools``.
        **options: The options of :func:`wrap` (``interrupts``, ``server``, ``session``, ``on_block``).
    """
    guard = _guard(guard)
    base_tool, base_toolset = _frameworks()
    from google.adk.tools.function_tool import FunctionTool

    labels = dict(labels or {})
    seen: set = set()
    unchecked: List[str] = []

    def visit(node: Any) -> None:
        if node is None or id(node) in seen:
            return
        seen.add(id(node))
        tools = getattr(node, "tools", None)
        if isinstance(tools, list):
            guarded = []
            for tool in tools:
                inner = getattr(tool, "agent", None)
                if isinstance(tool, base_toolset):
                    tool = wrap(guard, tool, labels=labels, **options)
                elif isinstance(tool, base_tool):
                    if getattr(tool, MARK, False) or _runs_here(tool):
                        tool = wrap(guard, tool, label=labels.get(tool.name), **options)
                    else:
                        unchecked.append(f"{getattr(tool, 'name', type(tool).__name__)} of {getattr(node, 'name', '')}")
                elif callable(tool) and not _is_node(tool):
                    made = FunctionTool(tool)
                    tool = wrap(guard, made, label=labels.get(made.name), **options)
                guarded.append(tool)
                visit(inner)
            node.tools = guarded
        for child in getattr(node, "sub_agents", None) or ():
            visit(child)

    visit(agent)
    if unchecked:
        notify = getattr(guard, "_notify", None)
        if callable(notify):
            notify("LumoAuth Guard does not check these tools, which do not run in this process: "
                   + ", ".join(unchecked) + ".")
    return agent


def _is_node(obj: Any) -> bool:
    """A workflow node of ADK in a tool list. ADK turns it into a tool itself; the Guard leaves it alone."""
    return any(name.startswith("google.adk.workflow") for name in module_of(obj).split())


# ── Paused runs (interrupts=True) ───────────────────────────────────────────

def _confirmation_calls(events: Any) -> List[Any]:
    found = []
    for event in events if isinstance(events, (list, tuple)) else [events]:
        calls = getattr(event, "get_function_calls", None)
        for call in (calls() if callable(calls) else ()):
            if getattr(call, "name", None) == CONFIRMATION_CALL and getattr(call, "id", None):
                found.append(call)
    return found


def pending_approvals(events: Any) -> List[Any]:
    """The confirmation requests in the events of a run: ADK's ``adk_request_confirmation`` function calls.

    Pass one event or a list of events. A request that the session already
    holds an answer for is still listed when its event is in the list, so
    pass the events of the run that just ended.
    """
    return _confirmation_calls(events)


def interrupt_value(request: Any) -> Optional[Dict[str, Any]]:
    """What the Guard asks for one confirmation request, or None when the request is not the Guard's.

    Returns a mapping with ``title`` and ``description`` (the text to show to
    the person, built by the Guard from the tool name and the arguments),
    ``tool``, ``capability``, ``risk``, and the digest and seal of the call.
    """
    arguments = getattr(request, "args", None)
    confirmation = arguments.get("toolConfirmation") if isinstance(arguments, Mapping) else None
    payload = confirmation.get("payload") if isinstance(confirmation, Mapping) else None
    if isinstance(payload, Mapping) and payload.get("type") == INTERRUPT_TYPE:
        return dict(payload)
    return None


def _answer(requests: Tuple[Any, ...], approved: bool, remember: bool) -> Any:
    from google.genai import types

    from .. import runtime

    if not requests:
        raise TypeError("pass at least one confirmation request (see pending_approvals)")
    parts = []
    for request in requests:
        if getattr(request, "name", None) != CONFIRMATION_CALL or not getattr(request, "id", None):
            raise TypeError("pass the adk_request_confirmation function call of the paused run")
        response: Dict[str, Any] = {"confirmed": approved}
        value = interrupt_value(request)
        if value is not None:
            response["payload"] = runtime.approve(value, remember=remember) if approved else runtime.deny(value)
        parts.append(types.Part(function_response=types.FunctionResponse(
            id=request.id, name=CONFIRMATION_CALL, response=response)))
    return types.Content(role="user", parts=parts)


def approve(*requests: Any, remember: bool = False) -> Any:
    """The message that approves confirmation requests: pass it as ``new_message`` to resume the run.

    The answer carries the Guard's request with its seal, so the Guard can
    check the call at resume even after the process restarted.
    ``remember=True`` keeps the answer for the session, where the Guard allows that.
    """
    return _answer(requests, True, remember)


def deny(*requests: Any) -> Any:
    """The message that refuses confirmation requests: pass it as ``new_message`` to resume the run."""
    return _answer(requests, False, False)


__all__ = ["matches", "wrap", "guard_agent", "pending_approvals", "interrupt_value", "approve", "deny",
           "CONFIRMATION_CALL", "MARK", "MINIMUM_VERSION"]
