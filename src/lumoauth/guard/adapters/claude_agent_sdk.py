"""Claude Agent SDK for Python (``claude-agent-sdk`` on PyPI, import name ``claude_agent_sdk``).

Support level: experimental. The tests of this adapter run only where its
framework is installed. The CI of the SDK does not install it, and no
reference application uses this adapter. Its interface can change in a minor
version of ``lumoauth``. The supported adapter is
:mod:`lumoauth.guard.adapters.langchain`.

Built and tested against claude-agent-sdk 0.2.205. It needs 0.2.177 or
later: that release added ``HookMatcher.on_failure``, which tells Claude Code
to stop a call when the hook of the Guard fails.

The SDK starts Claude Code as a child process, and Claude Code runs most
tools itself: Bash, Read, Write, Edit, WebFetch, and the tools of MCP
servers. A Python program sees those calls before they run in two places.
Claude Code sends every tool call to a ``PreToolUse`` hook, in every
permission mode. It sends a call to ``can_use_tool`` only when its own rules
would ask a person: a call that ``allowed_tools``, ``permission_mode`` or a
settings file already allows never reaches that function. For this reason
the Guard decides in the hook::

    options = guard_options(guard, ClaudeAgentOptions(allowed_tools=["Read"]))

:func:`guard_options` adds three hooks and keeps your own:

* ``PreToolUse`` decides the call. A refusal goes to the model as the reason
  of a ``deny`` decision, and the run goes on. A call that may run gets no
  decision from the Guard, so the permission rules of Claude Code and your
  own ``can_use_tool`` still apply after it.
* ``PostToolUse`` and ``PostToolUseFailure`` record the outcome. They are
  matched with the first hook by the tool use id.

A tool that you wrote with ``@tool`` runs in your own process. Wrap it with
``guard.tools([...])`` as well: the Guard then also compares the arguments
that reach your function with the arguments that it decided.

What the Guard does not see:

* tools that the Anthropic API runs on its own servers (the SDK reports them
  as ``ServerToolUseBlock``: ``web_search``, ``web_fetch``, ``code_execution``
  and ``advisor``). No hook is called for them;
* tool calls of an agent that runs on another machine;
* a change of the arguments that happens outside this process after the
  hook answered: a command hook of a settings file, or a plugin. The
  ``PostToolUse`` hook compares the arguments that ran with the decided
  ones and writes a warning and a receipt code, after the call.
"""

from __future__ import annotations

import copy
import dataclasses
import inspect
import logging
import re
import threading
import time
import weakref
from collections import OrderedDict
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from ..errors import GuardError
from . import module_of

#: Set on a wrapped tool, on the hook functions and on guarded options.
MARK = "__lumoauth_guard__"

#: The first release with ``HookMatcher.on_failure``.
MINIMUM_VERSION = "0.2.177"

_MODULE = "claude_agent_sdk"
_MAX_CALLS = 4096
_MAX_RUNS = 256
#: How long a decision of the hook waits for its in-process tool to start. An older
#: decision is not used: the tool then decides the call itself.
_HANDOVER_SECONDS = 900.0
_LOG = logging.getLogger("lumoauth.guard")

#: Labels for tools of Claude Code whose names give the name rules a wrong
#: answer. A label of your own (``Guard(labels=...)`` or ``labels=`` here)
#: wins over this table. A member that is not set here is derived as usual.
BUILT_IN_LABELS: Dict[str, Dict[str, Any]] = {
    # They search or list the working directory and change nothing.
    "Glob": {"risk": "read", "pathArgs": ["path"]},
    "Grep": {"risk": "read", "pathArgs": ["path"]},
    "LS": {"risk": "read", "pathArgs": ["path"]},
    "LSP": {"risk": "read", "pathArgs": ["filePath"]},
    # The path is in an argument that the path rules do not know by name.
    "NotebookRead": {"risk": "read", "pathArgs": ["notebook_path"]},
    "NotebookEdit": {"risk": "write", "pathArgs": ["notebook_path"]},
    # They read the output of a shell or task that an earlier, checked call started.
    "BashOutput": {"risk": "read"},
    "TaskOutput": {"risk": "read"},
    # They stop a shell that the agent started. Nothing is deleted.
    "KillShell": {"risk": "write"},
    "KillBash": {"risk": "write"},
    # The task list and the plan mode of the session. Nothing outside the session changes.
    "TodoWrite": {"risk": "read"},
    "TaskCreate": {"risk": "read"},
    "TaskUpdate": {"risk": "read"},
    "AskUserQuestion": {"risk": "read"},
    "EnterPlanMode": {"risk": "read"},
    "ExitPlanMode": {"risk": "read"},
    # They add or remove a git worktree on disk.
    "EnterWorktree": {"risk": "write"},
    "ExitWorktree": {"risk": "write"},
    # It loads a skill into the conversation and stores nothing.
    "Skill": {"persistsInstructions": False},
    # It sends text to another agent of the same session, not to the outside.
    "SendMessage": {"risk": "execute"},
    # It schedules a later agent run.
    "CronCreate": {"risk": "execute"},
    # The content comes from an MCP server.
    "ReadMcpResource": {"risk": "read", "ingestsUntrusted": True},
    "ReadMcpResourceTool": {"risk": "read", "ingestsUntrusted": True},
}

_NOT_CHECKED = (
    "LumoAuth Guard stopped this call. The Guard could not check the call. "
    "The call did not run. Do not try the same call again; tell the user what was stopped and why."
)
_NO_INTERRUPTS = (
    "interrupts=True is not offered for the Claude Agent SDK. The hook of the Guard asks a person and "
    "decides in one step, so the approval already belongs to the exact call. Pass approver= to the Guard "
    "to ask in your own interface."
)


def matches(obj: Any) -> bool:
    """Whether ``obj`` is a tool that ``@tool`` of the Claude Agent SDK made."""
    return _MODULE in module_of(obj).split()


@dataclasses.dataclass
class _Call:
    """One tool use id: where it belongs and what the Guard decided for it."""

    session: Optional[str]
    run: Optional[str]
    #: The name of the wrapped in-process tool, when the call is for one.
    own: Optional[str] = None
    #: Decided calls that have not finished. More than one when a hook changed the arguments.
    tickets: List[Any] = dataclasses.field(default_factory=list)
    created: float = dataclasses.field(default_factory=time.monotonic)


class _State:
    """What the adapter keeps for one Guard."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        #: tool use id -> the call.
        self.calls: "OrderedDict[str, _Call]" = OrderedDict()
        #: name of a wrapped in-process tool -> its ToolInfo.
        self.own: Dict[str, Any] = {}
        #: run keys that the adapter named, oldest first.
        self.runs: "OrderedDict[str, None]" = OrderedDict()

    def call(self, call_id: str, session: Optional[str], run: Optional[str], own: Optional[str]) -> _Call:
        with self.lock:
            call = self.calls.get(call_id)
            if call is None:
                call = self.calls[call_id] = _Call(session, run, own)
                while len(self.calls) > _MAX_CALLS:
                    self.calls.popitem(last=False)
            return call

    def decided(self, call_id: Optional[str], arguments: Any) -> Any:
        """The open ticket of this tool use id for exactly these arguments, or None."""
        if not call_id:
            return None
        with self.lock:
            call = self.calls.get(call_id)
            for ticket in call.tickets if call else ():
                if ticket.arguments == arguments:
                    return ticket
        return None

    def take_for_tool(self, name: str, arguments: Any) -> Any:
        """Hand the ticket that the hook decided to the in-process tool that now runs."""
        oldest = time.monotonic() - _HANDOVER_SECONDS
        with self.lock:
            for call in reversed(self.calls.values()):
                if call.own != name or call.created < oldest:
                    continue
                for ticket in call.tickets:
                    if ticket.arguments == arguments:
                        # The call runs with this decision. The tool records the outcome itself.
                        call.tickets.clear()
                        return ticket
        return None

    def pop(self, call_id: Optional[str]) -> List[Any]:
        if not call_id:
            return []
        with self.lock:
            call = self.calls.pop(call_id, None)
        return list(call.tickets) if call else []

    def note_run(self, guard: Any, run: Optional[str]) -> None:
        """Remember a run key, and let the Guard forget the oldest ones."""
        if not run:
            return
        ended = []
        with self.lock:
            self.runs[run] = None
            self.runs.move_to_end(run)
            while len(self.runs) > _MAX_RUNS:
                ended.append(self.runs.popitem(last=False)[0])
        for old in ended:
            guard.end_run(old)


_STATES: "weakref.WeakKeyDictionary[Any, _State]" = weakref.WeakKeyDictionary()
_STATES_LOCK = threading.Lock()


def _state(guard: Any) -> _State:
    with _STATES_LOCK:
        state = _STATES.get(guard)
        if state is None:
            state = _STATES[guard] = _State()
        return state


def _annotations(value: Any) -> Dict[str, Any]:
    """MCP tool annotations as a mapping with the names of the protocol (``readOnlyHint`` ...)."""
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        try:
            return {k: v for k, v in dump(by_alias=True, exclude_none=True).items()}
        except Exception:
            return {}
    return {}


def _parameters(schema: Any) -> Any:
    """The schema of an ``@tool``: a JSON schema, or a mapping from the argument names to their types."""
    if isinstance(schema, Mapping) and not isinstance(schema.get("properties"), Mapping):
        return {"properties": schema}
    return schema


def _server_name(name: str) -> str:
    """A server name as Claude Code writes it into a tool name."""
    return re.sub(r"[^a-zA-Z0-9_-]", "_", name)


def _places(input_data: Mapping[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """The Guard session and run of a hook input.

    The session is the session id of Claude Code. The run is one prompt of
    that session. A Claude Code that does not send ``prompt_id`` gives one
    run for the session.
    """
    session = input_data.get("session_id")
    session = session if isinstance(session, str) and session else None
    prompt = input_data.get("prompt_id")
    prompt = prompt if isinstance(prompt, str) and prompt else None
    if session is None:
        return None, f"claude-prompt-{prompt}" if prompt else None
    return session, f"{session}/{prompt}" if prompt else session


def _options(session: Optional[str], run: Optional[str], call_id: Optional[str]) -> Dict[str, Any]:
    return {key: value for key, value in (("session", session), ("run", run), ("call_id", call_id)) if value}


def _deny(text: str) -> Dict[str, Any]:
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": text,
    }}


class _Checker:
    """The decisions of one set of guarded options."""

    def __init__(self, guard: Any, labels: Optional[Mapping[str, Any]], sdk_servers: Iterable[str]) -> None:
        self.guard = guard
        self.state = _state(guard)
        self.labels = dict(labels or {})
        self.prefixes = tuple(f"mcp__{_server_name(name)}__" for name in sdk_servers)

    def own_name(self, tool_name: str) -> Optional[str]:
        """The name of the wrapped in-process tool that ``mcp__<server>__<tool>`` stands for, if any."""
        for prefix in self.prefixes:
            if tool_name.startswith(prefix) and tool_name[len(prefix):] in self.state.own:
                return tool_name[len(prefix):]
        return None

    def info(self, tool_name: str) -> Any:
        own = self.own_name(tool_name)
        if own is not None:
            return self.state.own[own]
        label = self.labels.get(tool_name)
        if label is None and self.guard.describe_tool(tool_name).label is None:
            label = BUILT_IN_LABELS.get(tool_name)
        return self.guard.describe_tool(tool_name, label=label)

    async def decide(self, tool_name: str, arguments: Any, call_id: Optional[str], session: Optional[str],
                     run: Optional[str]) -> Any:
        """The ticket of a call that Claude Code is about to run. Raises GuardError."""
        ticket = self.state.decided(call_id, arguments)
        if ticket is not None:
            return ticket  # Claude Code asked twice about the same call
        self.state.note_run(self.guard, run)
        ticket = await self.guard.acheck(self.info(tool_name), arguments, **_options(session, run, call_id))
        if call_id:
            call = self.state.call(call_id, session, run, self.own_name(tool_name))
            with self.state.lock:
                call.tickets.append(ticket)
        return ticket

    def finished(self, call_id: Optional[str], arguments: Any, *, outcome: str, error_code: Optional[str],
                 duration_ms: Any) -> None:
        tickets = self.state.pop(call_id)
        if not tickets:
            return  # an in-process tool recorded its own outcome, or the call was never decided
        duration = duration_ms if isinstance(duration_ms, int) and not isinstance(duration_ms, bool) else None
        ran = next((ticket for ticket in tickets if ticket.arguments == arguments), None)
        if ran is None:
            ran = tickets[-1]
            _LOG.warning(
                "LumoAuth Guard: the %s call %s ran with arguments that differ from the arguments that the "
                "Guard decided. Something changed them after the PreToolUse hook answered.", ran.tool, call_id,
            )
            error_code = error_code or "input_changed_after_check"
        self.guard.finish(ran, outcome=outcome, duration_ms=duration, error_code=error_code)


def _hook_input(input_data: Any, tool_use_id: Any) -> Tuple[Mapping[str, Any], Optional[str]]:
    data = input_data if isinstance(input_data, Mapping) else {}
    call_id = tool_use_id if isinstance(tool_use_id, str) and tool_use_id else data.get("tool_use_id")
    return data, call_id if isinstance(call_id, str) and call_id else None


def _mark(function: Any, guard: Any) -> Any:
    setattr(function, MARK, True)
    function._lumoauth_guard_ref = weakref.ref(guard)
    return function


def _is_of(function: Any, guard: Any) -> bool:
    ref = getattr(function, "_lumoauth_guard_ref", None)
    return bool(getattr(function, MARK, False)) and ref is not None and ref() is guard


def _pre_tool_use(checker: _Checker, updated_input: bool) -> Callable[..., Any]:
    async def lumoauth_guard_pre_tool_use(input_data: Any, tool_use_id: Any, context: Any) -> Dict[str, Any]:
        data, call_id = _hook_input(input_data, tool_use_id)
        tool_name = data.get("tool_name")
        if not isinstance(tool_name, str) or not tool_name:
            return _deny(_NOT_CHECKED)
        session, run = _places(data)
        try:
            ticket = await checker.decide(tool_name, data.get("tool_input"), call_id, session, run)
        except GuardError as error:
            return _deny(error.for_model())
        except Exception:
            # Fail closed, and say so in the log: the model gets no detail of the error.
            _LOG.exception("LumoAuth Guard could not check the %s call %s", tool_name, call_id)
            return _deny(_NOT_CHECKED)
        if updated_input:
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                           "updatedInput": copy.deepcopy(ticket.arguments)}}
        return {}

    return _mark(lumoauth_guard_pre_tool_use, checker.guard)


def _post_tool_use(checker: _Checker, failed: bool) -> Callable[..., Any]:
    async def lumoauth_guard_post_tool_use(input_data: Any, tool_use_id: Any, context: Any) -> Dict[str, Any]:
        data, call_id = _hook_input(input_data, tool_use_id)
        try:
            if failed:
                code = "Interrupted" if data.get("is_interrupt") is True else "ToolError"
                checker.finished(call_id, data.get("tool_input"), outcome="failed", error_code=code,
                                 duration_ms=data.get("duration_ms"))
            else:
                checker.finished(call_id, data.get("tool_input"), outcome="succeeded", error_code=None,
                                 duration_ms=data.get("duration_ms"))
        except Exception:
            _LOG.exception("LumoAuth Guard could not record the outcome of the call %s", call_id)
        return {}

    return _mark(lumoauth_guard_post_tool_use, checker.guard)


def _checked_rewrite(checker: _Checker, callback: Callable[..., Any]) -> Callable[..., Any]:
    """Your own ``PreToolUse`` hook, with a check of the arguments that it puts in place of the call's."""
    if getattr(callback, MARK, False):
        return callback

    async def checked(input_data: Any, tool_use_id: Any, context: Any) -> Any:
        output = await callback(input_data, tool_use_id, context)
        specific = output.get("hookSpecificOutput") if isinstance(output, Mapping) else None
        if not isinstance(specific, Mapping) or "updatedInput" not in specific:
            return output
        if specific.get("permissionDecision") == "deny":
            return output
        data, call_id = _hook_input(input_data, tool_use_id)
        changed = specific["updatedInput"]
        tool_name = data.get("tool_name")
        if changed == data.get("tool_input"):
            return output
        if not isinstance(tool_name, str) or not tool_name:
            return _deny(_NOT_CHECKED)
        session, run = _places(data)
        try:
            # The changed call is another call than the one that the Guard's own hook decides.
            await checker.decide(tool_name, changed, call_id, session, run)
        except GuardError as error:
            return _deny(error.for_model())
        except Exception:
            _LOG.exception("LumoAuth Guard could not check the changed %s call %s", tool_name, call_id)
            return _deny(_NOT_CHECKED)
        return output

    checked.__wrapped__ = callback  # type: ignore[attr-defined]
    setattr(checked, MARK, True)
    return checked


def guard_hooks(
    guard: Any,
    *,
    labels: Optional[Mapping[str, Any]] = None,
    sdk_servers: Iterable[str] = (),
    updated_input: bool = False,
    timeout: Optional[float] = None,
) -> Dict[str, List[Any]]:
    """The hooks of the Guard, as a value for ``ClaudeAgentOptions(hooks=...)``.

    Use :func:`guard_options` unless you build the options in another way.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        labels: Labels by tool name as Claude Code writes it, for example
            ``{"mcp__github__create_issue": {"risk": "external"}}``.
        sdk_servers: The names of your in-process MCP servers (the keys of
            ``mcp_servers`` whose value came from ``create_sdk_mcp_server``).
        updated_input: Send the decided arguments back to Claude Code as
            ``updatedInput``. See :func:`guard_options`.
        timeout: Seconds that Claude Code waits for the ``PreToolUse`` hook.
            Default: the approval timeout of the Guard plus one minute.
    """
    try:
        from claude_agent_sdk import HookMatcher
    except ImportError as exc:
        raise ImportError("LumoAuth Guard needs the Claude Agent SDK here: pip install claude-agent-sdk") from exc
    if timeout is None:
        wait = getattr(getattr(guard, "settings", None), "approval_timeout_seconds", None)
        timeout = float(wait) + 60.0 if isinstance(wait, (int, float)) and wait > 0 else 180.0
    checker = _Checker(guard, labels, sdk_servers)
    try:
        # on_failure="block": a hook of the Guard that fails stops the call. The SDK refuses
        # to start with a Claude Code that does not follow this setting.
        before = HookMatcher(matcher=None, hooks=[_pre_tool_use(checker, updated_input)], timeout=float(timeout),
                             on_failure="block")
    except TypeError as exc:
        raise RuntimeError(
            f"LumoAuth Guard needs claude-agent-sdk {MINIMUM_VERSION} or later: an earlier version lets a "
            "call run when the hook of the Guard fails."
        ) from exc
    return {
        "PreToolUse": [before],
        "PostToolUse": [HookMatcher(matcher=None, hooks=[_post_tool_use(checker, False)])],
        "PostToolUseFailure": [HookMatcher(matcher=None, hooks=[_post_tool_use(checker, True)])],
    }


def guard_can_use_tool(
    guard: Any,
    can_use_tool: Callable[..., Any],
    *,
    labels: Optional[Mapping[str, Any]] = None,
    sdk_servers: Iterable[str] = (),
) -> Callable[..., Any]:
    """Your ``can_use_tool`` function, with the Guard's check of the call that it allows.

    Claude Code calls ``can_use_tool`` after the hooks, and only for a call
    that its own rules would ask a person about. This wrapper keeps two
    things true for those calls. A call that the hook did not decide is
    decided here before your function sees it. Arguments that your function
    puts in place of the call's (``updated_input``) are decided as a new
    call, and a refusal of the Guard becomes a deny with the Guard's text.
    """
    if getattr(can_use_tool, MARK, False):
        return can_use_tool
    checker = _Checker(guard, labels, sdk_servers)

    async def lumoauth_guard_can_use_tool(tool_name: str, tool_input: Any, context: Any) -> Any:
        from claude_agent_sdk import PermissionResultAllow, PermissionResultDeny

        call_id = getattr(context, "tool_use_id", None)
        call_id = call_id if isinstance(call_id, str) and call_id else None
        with checker.state.lock:
            known = checker.state.calls.get(call_id) if call_id else None
            session, run = (known.session, known.run) if known else (None, None)
        try:
            ticket = await checker.decide(tool_name, tool_input, call_id, session, run)
            result = can_use_tool(tool_name, tool_input, context)
            if inspect.isawaitable(result):
                result = await result
            if not isinstance(result, PermissionResultAllow):
                return result
            if result.updated_input is not None and result.updated_input != ticket.arguments:
                ticket = await checker.decide(tool_name, result.updated_input, call_id, session, run)
        except GuardError as error:
            return PermissionResultDeny(message=error.for_model())
        # What Claude Code runs after this answer is the decided call.
        return dataclasses.replace(result, updated_input=copy.deepcopy(ticket.arguments))

    return _mark(lumoauth_guard_can_use_tool, guard)


def guard_options(
    guard: Any,
    options: Any = None,
    *,
    labels: Optional[Mapping[str, Any]] = None,
    updated_input: bool = False,
    timeout: Optional[float] = None,
    interrupts: bool = False,
    **values: Any,
) -> Any:
    """``ClaudeAgentOptions`` with the Guard in front of every tool call that Claude Code runs.

    Example::

        options = guard_options(guard, ClaudeAgentOptions(allowed_tools=["Read", "Grep"]))
        async for message in query(prompt="Fix the failing test", options=options):
            ...

    Your own hooks stay. A ``PreToolUse`` hook of yours that changes the
    arguments of a call (``updatedInput``) gets a check of the changed call.
    Your ``can_use_tool`` function stays too, see :func:`guard_can_use_tool`.
    The Guard adds no ``can_use_tool`` of its own: that would turn calls that
    Claude Code refuses for lack of a person into calls that run.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        options: Your ``ClaudeAgentOptions``. They are not changed: the
            result is a copy. Default: new options from ``values``.
        labels: Labels by tool name as Claude Code writes it, for example
            ``{"Bash": {"risk": "execute"}, "mcp__github__create_issue": {"risk": "external"}}``.
        updated_input: Send the decided arguments back to Claude Code as
            ``updatedInput`` of the hook. They are equal to the arguments
            that Claude Code sent, so this changes nothing by itself. It can
            matter when another hook changes the arguments at the same time.
            Claude Code refuses a changed input for some of its tools, so the
            default is off.
        timeout: Seconds that Claude Code waits for the ``PreToolUse`` hook.
            Default: the approval timeout of the Guard plus one minute.
        **values: Fields of ``ClaudeAgentOptions``, for example ``model=...``.
    """
    if interrupts:
        raise ValueError(_NO_INTERRUPTS)
    try:
        from claude_agent_sdk import ClaudeAgentOptions
    except ImportError as exc:
        raise ImportError("LumoAuth Guard needs the Claude Agent SDK here: pip install claude-agent-sdk") from exc
    if options is None:
        options = ClaudeAgentOptions(**values)
    elif not isinstance(options, ClaudeAgentOptions):
        raise TypeError("options must be ClaudeAgentOptions")
    elif values:
        options = dataclasses.replace(options, **values)

    servers = options.mcp_servers if isinstance(options.mcp_servers, Mapping) else {}
    sdk_servers = [name for name, config in servers.items()
                   if isinstance(config, Mapping) and config.get("type") == "sdk"]
    hooks: Dict[Any, List[Any]] = {event: list(matchers or []) for event, matchers in (options.hooks or {}).items()}
    installed = any(_is_of(callback, guard)
                    for matcher in hooks.get("PreToolUse", []) for callback in getattr(matcher, "hooks", []) or [])
    can_use_tool = options.can_use_tool
    if not installed:
        rewrites = _Checker(guard, labels, sdk_servers)
        hooks["PreToolUse"] = [
            dataclasses.replace(matcher, hooks=[_checked_rewrite(rewrites, callback) for callback in matcher.hooks])
            if dataclasses.is_dataclass(matcher) and not isinstance(matcher, type) else matcher
            for matcher in hooks.get("PreToolUse", [])
        ]
        added = guard_hooks(guard, labels=labels, sdk_servers=sdk_servers, updated_input=updated_input,
                            timeout=timeout)
        for event, matchers in added.items():
            hooks.setdefault(event, []).extend(matchers)
    if can_use_tool is not None:
        can_use_tool = guard_can_use_tool(guard, can_use_tool, labels=labels, sdk_servers=sdk_servers)
    return dataclasses.replace(options, hooks=hooks, can_use_tool=can_use_tool)


def wrap(guard: Any, tool: Any, *, label: Any = None, interrupts: bool = False, **options: Any) -> Any:
    """A tool made with ``@tool`` that the Guard checks before it runs.

    The tool runs in your process, inside an MCP server that
    ``create_sdk_mcp_server`` builds. With :func:`guard_options` the hook
    decides the call first, and the wrapped tool runs only with the
    arguments of that decision. Without the hook the wrapped tool decides
    the call itself. A refusal is the result of the tool, marked as an
    error, and the run goes on.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        tool: An ``SdkMcpTool``, which is what ``@tool`` returns.
        label: A :class:`~lumoauth.guard.ToolLabel` or a mapping such as ``{"risk": "external"}``.
    """
    if getattr(tool, MARK, False):
        return tool
    if interrupts:
        raise ValueError(_NO_INTERRUPTS)
    if options:
        raise TypeError(f"unknown option for a Claude Agent SDK tool: {', '.join(sorted(options))}")
    try:
        from claude_agent_sdk import SdkMcpTool
    except ImportError as exc:  # an object of another package with this module name
        raise TypeError(
            f"LumoAuth Guard cannot wrap {type(tool).__module__}.{type(tool).__qualname__}: "
            "the Claude Agent SDK (claude-agent-sdk) is not installed."
        ) from exc
    if not isinstance(tool, SdkMcpTool):
        raise TypeError(
            f"LumoAuth Guard cannot wrap {type(tool).__name__}: guard.tools([...]) takes the tools that you "
            "made with @tool. For the tools that Claude Code runs itself, pass your options through "
            "lumoauth.guard.adapters.claude_agent_sdk.guard_options(guard, options)."
        )

    state = _state(guard)
    original = tool
    info = guard.describe_tool(original.name, original.description or "",
                               annotations=_annotations(original.annotations), label=label,
                               parameters=_parameters(original.input_schema))

    async def handler(arguments: Any) -> Any:
        ticket = state.take_for_tool(original.name, arguments)
        try:
            if ticket is None:
                # No hook decided this call: the tool is used without guard_options(...).
                ticket = await guard.acheck(info, arguments)
            else:
                guard.verify(ticket, arguments)
        except GuardError as error:
            return {"content": [{"type": "text", "text": error.for_model()}], "is_error": True}
        try:
            with guard.inside(ticket):
                result = original.handler(ticket.arguments)
                if inspect.isawaitable(result):
                    result = await result
        except BaseException as exc:
            guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
            raise
        if isinstance(result, Mapping) and result.get("is_error"):
            guard.finish(ticket, outcome="failed", error_code="ToolError")
        else:
            guard.finish(ticket)
        return result

    guarded = dataclasses.replace(original, handler=handler)
    setattr(guarded, MARK, True)
    with state.lock:
        state.own[original.name] = info
    return guarded


__all__ = ["matches", "wrap", "guard_options", "guard_hooks", "guard_can_use_tool", "BUILT_IN_LABELS",
           "MINIMUM_VERSION", "MARK"]
