"""LumoAuth Guard for the OpenAI Agents SDK (``openai-agents``, import name ``agents``).

Support level: experimental. The tests of this adapter run only where its
framework is installed. The CI of the SDK does not install it, and no
reference application uses this adapter. Its interface can change in a minor
version of ``lumoauth``. The supported adapter is
:mod:`lumoauth.guard.adapters.langchain`.

Built and tested against ``openai-agents`` 0.30.0. The tests of the adapter
also pass on 0.25.0, which is the lowest version that passes all of them.

``wrap(guard, tool)`` takes a ``FunctionTool`` (what ``@function_tool`` and
``Agent.as_tool`` make) and returns a ``FunctionTool`` with the same name,
description and schema. The Guard checks every call in ``on_invoke_tool``,
the one function that the SDK calls to run a function tool. The original
tool then runs with a JSON string made from the Guard's frozen copy of the
arguments, not with the string that the SDK holds.

A call that the Guard stops is returned to the model as the tool's output
(``error.for_model()``). The SDK turns an exception of ``on_invoke_tool``
into the end of the run, so the adapter returns the text and raises nothing.

Approvals. By default the Guard asks through its own channels and the tool
call waits. With ``interrupts=True`` the SDK's own pause is used: the run
stops with ``result.interruptions``, you approve or reject on the
``RunState``, and the run goes on. At resume the Guard compares the call
that is about to run with the call that the person saw. See
:func:`interrupt_value`, :func:`approve` and :func:`reject`.

MCP servers that an agent gets with ``mcp_servers=[...]`` never appear in the
tool list. :func:`guard_mcp_server` makes the Guard check every
``call_tool`` of such a server.

What this adapter does not see: hosted tools (web search, file search, code
interpreter, image generation, hosted MCP, hosted shell and computer), which
run at OpenAI; the local ``ShellTool``, ``LocalShellTool``, ``ComputerTool``,
``ApplyPatchTool`` and ``CustomTool``; and handoffs. ``wrap`` refuses these
objects with an error, so that no tool is left unchecked without notice.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import inspect
import json
import threading
import time
import uuid
import weakref
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from ..errors import ApprovalPending, GuardError
from . import module_of

#: Set on a wrapped tool or server, so that it is never wrapped twice.
MARK = "__lumoauth_guard__"
#: The modules of the SDK whose classes this adapter answers for.
_MODULES = ("agents.tool", "agents.mcp.server")
#: How many decided calls and paused calls are kept per Guard.
_MAX_KEPT = 4096
#: A paused call can be answered this long, in seconds (the Guard's own limit).
_PENDING_SECONDS = 86400

#: What the meta resolver of a guarded MCP server saw: (run context, tool name, server id).
_MCP_CALL: "contextvars.ContextVar[Optional[Tuple[Any, str, int]]]" = contextvars.ContextVar(
    "lumoauth_guard_openai_agents_mcp_call", default=None)


def matches(obj: Any) -> bool:
    """Whether ``obj`` is a tool or an MCP server of the OpenAI Agents SDK."""
    return any(name in _MODULES for name in module_of(obj).split())


# ── What the adapter keeps for one Guard ────────────────────────────────────

@dataclass
class _Paused:
    """A call that the SDK paused because the Guard asks a person."""

    pending: Any
    info: Any
    arguments: Dict[str, Any]
    session: str
    run: str
    created: float


class _State:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        #: id(usage object of a run) -> (weak reference to it, run key).
        self.runs: Dict[int, Tuple[Any, str]] = {}
        #: run key -> session that a resumed run took over from the paused call.
        self.sessions: Dict[str, str] = {}
        #: (run key, call id) -> Ticket or GuardError, decided in ``needs_approval``.
        self.decided: "OrderedDict[Tuple[str, str], Any]" = OrderedDict()
        #: call id -> the paused call.
        self.paused: "OrderedDict[str, _Paused]" = OrderedDict()
        #: call id -> the sealed answer that approve() or reject() recorded.
        self.answers: Dict[str, Any] = {}
        #: call id -> (ticket, time) of an agent tool whose inner run waits for a person.
        self.inner_pauses: "OrderedDict[str, Tuple[Any, float]]" = OrderedDict()

    def keep_decided(self, run: str, call_id: str, value: Any) -> None:
        with self.lock:
            self.decided[(run, call_id)] = value
            while len(self.decided) > _MAX_KEPT:
                self.decided.popitem(last=False)

    def take_decided(self, run: str, call_id: Optional[str]) -> Any:
        if call_id is None:
            return None
        with self.lock:
            return self.decided.pop((run, call_id), None)

    def keep_inner_pause(self, call_id: str, ticket: Any) -> None:
        with self.lock:
            self.inner_pauses[call_id] = (ticket, time.monotonic())
            while len(self.inner_pauses) > _MAX_KEPT:
                self.inner_pauses.popitem(last=False)

    def take_inner_pause(self, call_id: Optional[str]) -> Any:
        if call_id is None:
            return None
        with self.lock:
            kept = self.inner_pauses.pop(call_id, None)
        if kept is None or time.monotonic() - kept[1] > _PENDING_SECONDS:
            return None
        return kept[0]

    def keep_paused(self, call_id: str, paused: _Paused) -> None:
        with self.lock:
            now = time.monotonic()
            for key in [k for k, p in self.paused.items() if now - p.created > _PENDING_SECONDS]:
                del self.paused[key]
                self.answers.pop(key, None)
            self.paused[call_id] = paused
            while len(self.paused) > _MAX_KEPT:
                old, _ = self.paused.popitem(last=False)
                self.answers.pop(old, None)


_STATES: "weakref.WeakKeyDictionary[Any, _State]" = weakref.WeakKeyDictionary()
_STATES_LOCK = threading.Lock()


def _state(guard: Any) -> _State:
    with _STATES_LOCK:
        state = _STATES.get(guard)
        if state is None:
            state = _STATES[guard] = _State()
        return state


def _run_key(guard: Any, state: _State, context: Any) -> Optional[str]:
    """The Guard run of one ``Runner.run``.

    The SDK gives a tool no run id. Every tool context of one ``Runner.run``
    holds the same ``usage`` object, and a resumed run gets a new one, so the
    identity of that object names the run. The key is kept while the object
    lives; runs whose object is gone are ended in the Guard.
    """
    usage = getattr(context, "usage", None)
    if usage is None:
        return None
    ended = []
    with state.lock:
        entry = state.runs.get(id(usage))
        if entry is not None and entry[0]() is usage:
            return entry[1]
        for ident, (reference, key) in list(state.runs.items()):
            if reference() is None:
                del state.runs[ident]
                state.sessions.pop(key, None)
                ended.append(key)
        try:
            reference = weakref.ref(usage)
        except TypeError:
            return None
        key = "openai-agents-" + uuid.uuid4().hex
        state.runs[id(usage)] = (reference, key)
    for old in ended:
        guard.end_run(old)
    return key


def _session_of(state: _State, option: Optional[Callable[[Any], Any]], context: Any, run: Optional[str],
                group: bool) -> Optional[str]:
    """The Guard session of a call. None lets the Guard use ``guard.run(session=...)`` or the run."""
    if option is not None:
        value = option(context)
        if value:
            return str(value)
    if run is not None:
        with state.lock:
            taken_over = state.sessions.get(run)
        if taken_over:
            return taken_over
    if group:
        value = getattr(getattr(context, "run_config", None), "group_id", None)
        if isinstance(value, str) and value:
            return value
    return None


async def _in_thread(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a Guard step in a worker thread: it may read the snapshot from LumoAuth."""
    context = contextvars.copy_context()
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: context.run(function, *args, **kwargs))


def _parse(input_json: Any) -> Any:
    """The arguments of a call as an object. Anything else is returned as it is, and the Guard refuses it."""
    if input_json is None or input_json == "":
        return {}
    if not isinstance(input_json, str):
        return input_json
    try:
        return json.loads(input_json)
    except (ValueError, RecursionError):
        return input_json


def _dump(arguments: Mapping[str, Any]) -> str:
    return json.dumps(arguments, ensure_ascii=False, separators=(",", ":"))


class _Refusal(str):
    """The refusal text of a stopped call, as the output of the tool."""


def _options(session: Optional[str], run: Optional[str], call_id: Optional[str]) -> Dict[str, Any]:
    options: Dict[str, Any] = {}
    if session is not None:
        options["session"] = session
    if run is not None:
        options["run"] = run
    if call_id:
        options["call_id"] = call_id
    return options


# ── Function tools ──────────────────────────────────────────────────────────

def _tool_info(guard: Any, tool: Any, label: Any) -> Any:
    """The ToolInfo of a FunctionTool. A tool that the SDK made from an MCP tool keeps its server and annotations."""
    name = tool.name
    server = None
    annotations: Dict[str, Any] = {}
    origin = None
    try:
        from agents.tool import get_function_tool_origin

        origin = get_function_tool_origin(tool)
    except Exception:
        origin = None
    server_name = getattr(origin, "mcp_server_name", None)
    if isinstance(server_name, str) and server_name:
        server = server_name
        binding = getattr(tool, "_mcp_tool_binding", None)
        if isinstance(binding, tuple) and len(binding) >= 2 and isinstance(binding[1], str) and binding[1]:
            name = binding[1]  # the tool's name on the server, without a prefix that the SDK added
        annotations = _annotations(getattr(tool, "mcp_annotations", None))
    if label is None and name != tool.name:
        label = guard.describe_tool(tool.name).label  # a label that the Guard holds for the name the model sees
    return guard.describe_tool(name, tool.description or "", annotations=annotations, label=label, server=server,
                               parameters=getattr(tool, "params_json_schema", None))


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


def _invoke_context(tool: Any, context: Any) -> Any:
    """The context object that the SDK would hand to the original tool (it narrows it for some wrappers)."""
    try:
        from agents import tool as sdk_tool

        choose = getattr(sdk_tool, "_get_function_tool_invoke_context", None)
        return choose(tool, context) if callable(choose) else context
    except Exception:
        return context


def _own_policy(tool: Any) -> Callable[[Any, Dict[str, Any], str], Any]:
    """The tool's own ``needs_approval``, decided as the SDK decides it for the unwrapped tool.

    For a decorated function the SDK asks for manual approval when validation
    would change the arguments (a default value, a conversion). That rule is
    tied to the SDK's own invoker, so it is applied here for the wrapped tool.
    """

    async def policy(context: Any, arguments: Dict[str, Any], call_id: str) -> bool:
        setting = tool.needs_approval
        if isinstance(setting, bool):
            return setting
        if not callable(setting):
            return True
        prepare = getattr(tool.on_invoke_tool, "prepare_arguments", None)
        if callable(prepare):
            try:
                prepared = prepare(_dump(arguments), tool.name)
            except Exception:
                return True
            if prepared is not None and not getattr(prepared, "unchanged", False):
                return True
        result = setting(context, arguments, call_id)
        if inspect.isawaitable(result):
            result = await result
        return bool(result)

    return policy


def wrap(
    guard: Any,
    tool: Any,
    *,
    label: Any = None,
    interrupts: bool = False,
    session: Optional[Callable[[Any], Any]] = None,
) -> Any:
    """A ``FunctionTool`` that the Guard checks before every call.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        tool: A ``FunctionTool``. An MCP server object is handed to
            :func:`guard_mcp_server`.
        label: A :class:`~lumoauth.guard.ToolLabel` or a mapping such as ``{"risk": "external"}``.
        interrupts: Pause the run with the SDK's tool approval when the
            Guard asks a person, in place of the Guard's own channels.
        session: A function that takes the SDK's context wrapper of the call
            and returns the conversation id, for example
            ``lambda ctx: ctx.context.thread_id``.
    """
    if getattr(tool, MARK, False):
        return tool
    try:
        from agents.tool import FunctionTool
    except ImportError as exc:  # an object of another package named "agents"
        raise TypeError(
            f"LumoAuth Guard cannot wrap {type(tool).__module__}.{type(tool).__qualname__}: "
            "the OpenAI Agents SDK (openai-agents) is not installed."
        ) from exc
    if not isinstance(tool, FunctionTool):
        if "agents.mcp.server" in module_of(tool).split():
            return guard_mcp_server(guard, tool, session=session)
        raise TypeError(
            f"LumoAuth Guard cannot check {type(tool).__name__}: only function tools (FunctionTool) and MCP "
            "servers of the OpenAI Agents SDK run through code that the Guard can stop. Hosted tools run at "
            "OpenAI. Leave this tool out of guard_tools(...) and add it to the agent yourself, or write it as "
            "a function tool."
        )
    if session is not None and not callable(session):
        raise TypeError("session must be a function that takes the tool context and returns an id")

    info = _tool_info(guard, tool, label)
    state = _state(guard)
    original = tool
    own_policy = _own_policy(original)
    has_output_schema = getattr(original, "output_json_schema", None) is not None
    #: What ``Agent.as_tool`` makes. The SDK calls such a tool again when its inner run was paused.
    is_agent_tool = bool(getattr(original, "_is_agent_tool", False))

    def refusal(error: GuardError) -> Any:
        text = error.for_model()
        return _Refusal(text) if has_output_schema else text

    async def decide(context: Any, arguments: Any, call_id: Optional[str]) -> Any:
        """The ticket of a call that the SDK is about to run. Raises GuardError."""
        run = _run_key(guard, state, context)
        decided = state.take_decided(run, call_id) if run is not None else None
        if isinstance(decided, GuardError):
            raise decided
        if decided is not None:
            # Decided in needs_approval. The SDK passes the arguments again now.
            guard.verify(decided, arguments)
            return decided
        if not interrupts:
            return await guard.acheck(
                info, arguments, **_options(_session_of(state, session, context, run, True), run, call_id))
        paused, answer = None, None
        if call_id:
            with state.lock:
                paused = state.paused.pop(call_id, None)
                answer = state.answers.pop(call_id, None)
                if paused is not None and run is not None and session is None:
                    state.sessions.setdefault(run, paused.session)
        options = _options(_session_of(state, session, context, run, False), run, call_id)
        if paused is not None or answer is not None:
            # The SDK runs this call, so it holds an approval for the call id. The Guard takes it only for
            # the call that a person was shown: the same digest. It is read also when the call needs no
            # approval any more.
            return await _in_thread(guard.resolve, True if answer is None else answer, info, arguments,
                                    returned=True, **options)
        try:
            return await _in_thread(guard.begin, info, arguments, **options)
        except ApprovalPending:
            # Nobody was shown this call: an approval that the SDK holds for its id releases nothing.
            return await _in_thread(guard.resolve, True, info, arguments, **options)

    async def on_invoke_tool(context: Any, input_json: str) -> Any:
        call_id = getattr(context, "tool_call_id", None)
        call_id = call_id if isinstance(call_id, str) and call_id else None
        arguments = _parse(input_json)
        ticket = state.take_inner_pause(call_id) if is_agent_tool else None
        going_on = ticket is not None
        try:
            if going_on:
                # The agent behind this tool paused for an approval of its own. The SDK now calls
                # the tool again to go on with the same call, which the Guard has decided.
                guard.verify(ticket, arguments)
            else:
                ticket = await decide(context, arguments, call_id)
        except GuardError as error:
            return refusal(error)
        try:
            with guard.inside(ticket):
                result = await original.on_invoke_tool(_invoke_context(original, context), _dump(ticket.arguments))
        except BaseException as exc:
            if not going_on:
                guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
            raise
        if is_agent_tool and call_id and result is None:
            state.keep_inner_pause(call_id, ticket)  # no output yet: the inner run waits for a person
        if going_on:
            return result
        if getattr(context, "_function_tool_default_failure_handled", False):
            # The tool raised and the SDK turned the error into its fixed message for the model.
            guard.finish(ticket, outcome="failed", error_code="ToolError")
        else:
            guard.finish(ticket)
        return result

    async def needs_approval(context: Any, arguments: Dict[str, Any], call_id: str) -> bool:
        run = _run_key(guard, state, context)
        options = _options(_session_of(state, session, context, run, False), run, call_id)
        try:
            ticket = await _in_thread(guard.begin, info, arguments, **options)
        except ApprovalPending as waiting:
            pending = waiting.pending
            state.keep_paused(call_id, _Paused(pending, info, copy.deepcopy(arguments), pending.session,
                                               pending.run, time.monotonic()))
            return True
        except GuardError as error:
            if run is not None:
                state.keep_decided(run, call_id, error)  # on_invoke_tool gives the refusal to the model
            return False
        if await own_policy(context, arguments, call_id):
            return True  # the tool's own rule pauses the run; the Guard decides again at resume
        if run is not None:
            state.keep_decided(run, call_id, ticket)
        return False

    guarded = copy.copy(original)
    guarded.on_invoke_tool = on_invoke_tool
    if interrupts:
        guarded.needs_approval = needs_approval
    elif callable(original.needs_approval):
        guarded.needs_approval = own_policy
    if has_output_schema:
        guarded.tool_output_guardrails = [_refusal_guardrail()] + list(original.tool_output_guardrails or [])
    setattr(guarded, MARK, True)
    return guarded


def _refusal_guardrail() -> Any:
    """For a tool with an output schema: hand the refusal to the model as text, past the schema check."""
    from agents import ToolGuardrailFunctionOutput, ToolOutputGuardrail

    def lumoauth_guard_refusal(data: Any) -> Any:
        if isinstance(data.output, _Refusal):
            return ToolGuardrailFunctionOutput.reject_content(str(data.output))
        return ToolGuardrailFunctionOutput.allow()

    return ToolOutputGuardrail(guardrail_function=lumoauth_guard_refusal, name="lumoauth_guard_refusal")


# ── Paused runs (interrupts=True) ───────────────────────────────────────────

def _guard(guard: Any) -> Any:
    if guard is not None:
        return guard
    from .. import default_guard

    return default_guard()


def _call_id(interruption: Any) -> Optional[str]:
    raw = getattr(interruption, "raw_item", None)
    value = raw.get("call_id") if isinstance(raw, Mapping) else getattr(raw, "call_id", None)
    return value if isinstance(value, str) and value else None


def interrupt_value(interruption: Any, *, guard: Any = None) -> Optional[Dict[str, Any]]:
    """What the Guard asks for one item of ``result.interruptions``.

    Returns a mapping with ``title`` and ``description`` (the text to show to
    the person, built by the Guard from the tool name and the arguments),
    ``tool``, ``capability``, ``risk``, and the digest and seal of the call.
    It holds only text, so it can be stored next to the ``RunState``.
    Returns None when the Guard did not pause this call (the tool's own
    ``needs_approval`` did).
    """
    call_id = _call_id(interruption)
    state = _state(_guard(guard))
    with state.lock:
        paused = state.paused.get(call_id) if call_id else None
    return paused.pending.as_interrupt() if paused is not None else None


def approve(state: Any, interruption: Any, *, request: Optional[Mapping[str, Any]] = None,
            remember: bool = False, guard: Any = None) -> None:
    """Approve one interruption on a ``RunState`` and tell the Guard which call the person saw.

    In the process that paused the run, ``state.approve(interruption)`` alone
    also works. After a restart, pass ``request``: the value of
    :func:`interrupt_value` that you stored with the state. It carries the
    Guard's seal of the call, and the Guard refuses a call without it.
    ``remember=True`` keeps the answer for the session, where the Guard allows that.
    """
    from .. import runtime

    guard = _guard(guard)
    call_id = _call_id(interruption)
    value = request if request is not None else interrupt_value(interruption, guard=guard)
    if call_id and value is not None:
        adapter = _state(guard)
        with adapter.lock:
            adapter.answers[call_id] = runtime.approve(value, remember=remember)
    state.approve(interruption)


def reject(state: Any, interruption: Any, *, message: Optional[str] = None, guard: Any = None) -> None:
    """Reject one interruption on a ``RunState`` and tell the Guard that a person refused.

    ``state.reject(interruption)`` alone never reaches the tool, so the Guard
    does not learn of it. This function records the refusal (it counts for
    the approval limits of the session) and gives the model the Guard's
    refusal text, or ``message``.
    """
    from .. import runtime

    guard = _guard(guard)
    call_id = _call_id(interruption)
    adapter = _state(guard)
    with adapter.lock:
        paused = adapter.paused.pop(call_id, None) if call_id else None
        adapter.answers.pop(call_id, None)
    text = message
    if paused is not None:
        try:
            guard.resolve(runtime.deny(paused.pending.as_interrupt()), paused.info, paused.arguments,
                          call_id=call_id, session=paused.session, run=paused.run)
        except GuardError as error:
            text = text or error.for_model()
    if text is None:
        state.reject(interruption)
    else:
        state.reject(interruption, rejection_message=text)


# ── MCP servers attached with mcp_servers=[...] ─────────────────────────────

def guard_mcp_server(guard: Any, server: Any, *, labels: Optional[Mapping[str, Any]] = None,
                     session: Optional[Callable[[Any], Any]] = None) -> Any:
    """Make the Guard check every tool call of a local MCP server object. Returns the same object.

    The SDK turns the tools of ``Agent(mcp_servers=[...])`` into function
    tools on each turn, so they never pass ``guard_tools``. Every such call
    ends in ``server.call_tool(name, arguments)``. This function replaces
    that method on the server object: the Guard decides first, and the
    server gets the Guard's frozen copy of the arguments. A stopped call
    returns an MCP error result with the refusal text, which the SDK gives
    to the model.

    The check is on the object, so every agent that uses it is covered.
    Approvals go through the Guard's own channels; the SDK's pause is not
    used here. ``labels`` maps a tool name to its label.
    """
    if getattr(server, MARK, False):
        return server
    if not callable(getattr(server, "call_tool", None)) or not callable(getattr(server, "list_tools", None)):
        raise TypeError("guard_mcp_server takes an MCP server object of the OpenAI Agents SDK")
    state = _state(guard)
    inner_call = server.call_tool
    inner_list = server.list_tools
    inner_resolver = getattr(server, "tool_meta_resolver", None)
    tools: Dict[str, Any] = {}
    identity = id(server)

    def info_for(tool_name: str) -> Any:
        definition = tools.get(tool_name)
        if definition is None:
            for cached in getattr(server, "cached_tools", None) or ():
                if getattr(cached, "name", None) == tool_name:
                    definition = cached
                    break
        return guard.describe_tool(
            tool_name, getattr(definition, "description", None) or "",
            annotations=_annotations(getattr(definition, "annotations", None)),
            label=(labels or {}).get(tool_name), server=str(server.name),
            parameters=getattr(definition, "inputSchema", None),
        )

    async def list_tools(*args: Any, **kwargs: Any) -> Any:
        listed = await inner_list(*args, **kwargs)
        for definition in listed or ():
            name = getattr(definition, "name", None)
            if isinstance(name, str):
                tools[name] = definition
        return listed

    def tool_meta_resolver(context: Any) -> Any:
        # The SDK calls this with the run context right before call_tool, in the same task.
        _MCP_CALL.set((getattr(context, "run_context", None), getattr(context, "tool_name", ""), identity))
        return inner_resolver(context) if inner_resolver is not None else None

    async def call_tool(tool_name: str, arguments: Optional[Dict[str, Any]], *args: Any, **kwargs: Any) -> Any:
        seen = _MCP_CALL.get()
        context = seen[0] if seen is not None and seen[1] == tool_name and seen[2] == identity else None
        call_id = getattr(context, "tool_call_id", None)
        run = _run_key(guard, state, context) if context is not None else None
        options = _options(_session_of(state, session, context, run, True) if context is not None else None,
                           run, call_id if isinstance(call_id, str) else None)
        try:
            ticket = await guard.acheck(info_for(tool_name), {} if arguments is None else arguments, **options)
        except GuardError as error:
            return _mcp_refusal(error.for_model())
        try:
            result = await inner_call(tool_name, ticket.arguments, *args, **kwargs)
        except BaseException as exc:
            guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
            raise
        if getattr(result, "isError", None) is True or getattr(result, "is_error", None) is True:
            guard.finish(ticket, outcome="failed", error_code="McpToolError")
        else:
            guard.finish(ticket)
        return result

    server.call_tool = call_tool
    server.list_tools = list_tools
    server.tool_meta_resolver = tool_meta_resolver
    setattr(server, MARK, True)
    return server


def _mcp_refusal(text: str) -> Any:
    from mcp.types import CallToolResult

    return CallToolResult.model_validate({"content": [{"type": "text", "text": text}], "isError": True})


__all__ = ["matches", "wrap", "guard_mcp_server", "interrupt_value", "approve", "reject", "MARK"]
