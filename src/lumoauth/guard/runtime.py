"""The Guard: one check outside the model for every tool call (SPEC §11).

Order of one check (:meth:`Guard.check`):

1. classify the call (label, name, description, annotations);
2. hard rules (protected paths, commands);
3. the run budget (``max_steps``, ``timeout_seconds``);
4. the decision: lock, set-up, snapshot, capability, taint;
5. an approval when the decision asks for one, bound to the digest of the
   exact call;
6. a :class:`Ticket` for the call that may run, or a typed error.

The decision is made on this machine from the capability snapshot. No call
to LumoAuth is made per tool call, apart from the snapshot refresh.
"""

from __future__ import annotations

import atexit
import contextlib
import contextvars
import copy
import hashlib
import hmac
import os
import sys
import threading
import time
import uuid
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, Iterator, List, Mapping, Optional, Tuple

from lumoauth.trace import resolve_traceparent

from . import hooks
from ._core import approval_text, budget as budget_rules, contract, hard_rules
from ._core.budget import ApprovalLimits, ApprovalMeter, RunLimits
from ._core.canonical import Unserializable, arguments_sha256, call_sha256
from ._core.classify import Classification, ToolInfo, ToolLabel, classify, declared_arguments, name_problem
from ._core.decide import ALLOW, APPROVE, REASONS, Decision, SnapshotView, decide
from ._core.environment import Env, current_env
from .approvals import (
    APPROVED,
    EXPIRED,
    REFUSED,
    UNAVAILABLE,
    ApprovalAnswer,
    ApprovalRequest,
    Approver,
    CallbackApprover,
    Channels,
    LumoAuthApprover,
    TerminalApprover,
)
from .backend import Backend, BackendRefused, BackendUnavailable, LumoAuthBackend, Snapshot
from .errors import ApprovalPending, GuardError, error_for
from .settings import GuardSettings, for_preset, load_settings, lock_path, seals_path, settings_path

#: How long a failed snapshot refresh waits before the next try, in seconds.
RETRY_SECONDS = 5.0
MAX_RECEIPTS = 1000
FLUSH_AT = 20
FLUSH_SECONDS = 5.0
#: A pending approval of a paused run can be answered this long, in seconds.
PENDING_SECONDS = 86400
#: How long a person's "yes, for this session" holds, in seconds (SPEC §11.7).
REMEMBER_SECONDS = 8 * 3600
#: The trace of the call that is being decided in this context, for the report of a stop.
_CALL_TRACE: "contextvars.ContextVar[str]" = contextvars.ContextVar("lumoauth_guard_call_trace", default="")
#: Above this number of runs, runs without a call for PENDING_SECONDS are forgotten.
RUNS_KEPT = 2000
#: The ``type`` of the interrupt value and of the resume value.
INTERRUPT_TYPE = "lumoauth_guard_approval"

_SESSION: "contextvars.ContextVar[Optional[str]]" = contextvars.ContextVar("lumoauth_guard_session", default=None)
_RUN: "contextvars.ContextVar[Optional[str]]" = contextvars.ContextVar("lumoauth_guard_run", default=None)


class _Outer:
    """The guarded tool call that is running in this context."""

    __slots__ = ("session", "over", "parent")

    def __init__(self, session: str, parent: "Optional[_Outer]" = None) -> None:
        self.session = session
        #: Set at the end of the call where the context cannot be put back.
        self.over = False
        self.parent = parent


_OUTER: "contextvars.ContextVar[Optional[_Outer]]" = contextvars.ContextVar("lumoauth_guard_outer", default=None)


def _outer_call() -> Optional[_Outer]:
    """The innermost guarded tool call that is still running in this context."""
    outer = _OUTER.get()
    while outer is not None and outer.over:
        outer = outer.parent
    return outer


SETUP_COMMAND = "python -m lumoauth.guard setup"


# ── State kept in memory ────────────────────────────────────────────────────

class _Marks:
    """Sessions with a mark and the time of the mark (taint, private data)."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._marks: Dict[str, float] = {}

    def mark(self, key: str) -> None:
        with self._lock:
            self._marks[key] = self._clock()
            if len(self._marks) > 5000:
                for old in sorted(self._marks, key=self._marks.get)[:1000]:  # type: ignore[arg-type]
                    del self._marks[old]

    def has(self, key: str, window_seconds: float) -> bool:
        with self._lock:
            at = self._marks.get(key)
            return at is not None and self._clock() - at <= window_seconds


@dataclass
class _Run:
    started: float
    steps: int = 0
    #: The last time a call of the run was decided. A run that is idle for a day is forgotten.
    last: float = 0.0


@dataclass
class _Session:
    meter: ApprovalMeter
    #: One approval request at a time for a session (SPEC §11.7).
    gate: threading.Lock = field(default_factory=threading.Lock)
    #: Capabilities that a person allowed for this session (``not_granted`` approvals only), with the
    #: time of that answer. Kept in memory only, and for at most ``REMEMBER_SECONDS``.
    remembered: Dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class Ticket:
    """One call that may run, exactly as it was decided.

    An adapter runs the tool with :attr:`arguments` (a private copy that
    nothing else can change), then calls :meth:`Guard.finish`.
    """

    id: str
    tool: str
    #: The arguments of the call that was decided. Run the tool with these.
    arguments: Dict[str, Any]
    call_sha256: str
    #: ``allowed`` or ``approved``.
    decision: str
    reason: str
    classification: Classification
    session: str
    run: str
    #: The channel that approved, when a person approved.
    approved_on: str = ""
    started: float = 0.0
    arguments_sha256: str = ""
    #: The W3C trace context of the call: every request to LumoAuth for this call carries it.
    traceparent: str = ""
    #: The id of LumoAuth's record of the approval that the call ran under, and the task id of that request.
    action_id: str = ""
    task_id: str = ""


@dataclass
class PendingApproval:
    """A call that waits for a person while the framework pauses the run.

    :meth:`as_interrupt` is what an adapter hands to the framework. It holds
    only text, digests and a seal, so it can be stored in the framework's state.
    """

    id: str
    request: ApprovalRequest
    reason: str
    tool: str
    session: str
    run: str
    may_remember: bool
    created: float
    #: Wall-clock time of the request, in seconds since 1970.
    issued_at: int = 0
    #: HMAC of id, digest and time with a key that only this Guard has.
    seal: str = ""
    #: How often the framework came back to this call after the request was shown.
    passes: int = 0

    @property
    def call_sha256(self) -> str:
        return self.request.call_sha256

    def as_interrupt(self) -> Dict[str, Any]:
        return {
            "type": INTERRUPT_TYPE,
            "id": self.id,
            "title": self.request.title,
            "description": self.request.description,
            "tool": self.tool,
            "capability": self.request.capability,
            "risk": self.request.risk,
            "call_sha256": self.request.call_sha256,
            "issued_at": self.issued_at,
            "seal": self.seal,
        }


def approve(interrupt_value: Mapping[str, Any], *, remember: bool = False) -> Dict[str, Any]:
    """The resume value that approves the call of an interrupt.

    Pass the value that the framework showed for the interrupt (the mapping
    of :meth:`PendingApproval.as_interrupt`). The answer carries the digest
    and the seal of the call that the person saw, so the Guard can check the
    call at resume even after the process restarted.
    """
    return _answer(interrupt_value, True, remember)


def deny(interrupt_value: Mapping[str, Any]) -> Dict[str, Any]:
    """The resume value that refuses the call of an interrupt."""
    return _answer(interrupt_value, False, False)


def _answer(interrupt_value: Mapping[str, Any], approved: bool, remember: bool) -> Dict[str, Any]:
    if not isinstance(interrupt_value, Mapping) or interrupt_value.get("type") != INTERRUPT_TYPE:
        raise TypeError("pass the value of a LumoAuth Guard approval interrupt")
    return {
        "type": INTERRUPT_TYPE,
        "approved": approved,
        "remember": bool(remember) and approved,
        "id": interrupt_value.get("id"),
        "call_sha256": interrupt_value.get("call_sha256"),
        "issued_at": interrupt_value.get("issued_at"),
        "seal": interrupt_value.get("seal"),
    }


class Guard:
    """The decision point for the tool calls of one agent.

    Example::

        from lumoauth.guard import Guard

        guard = Guard()                      # loads the enrollment that set-up stored
        tools = guard.tools([get_weather, send_email, delete_customer])

    Args:
        agent: A :class:`lumoauth.LumoAuthAgent`. Default: the agent of the
            stored enrollment (``LumoAuthAgent()``).
        settings: A :class:`GuardSettings`, or a mapping in the form of the
            settings file. Default: the settings file of the enrollment.
        approver: Your own approval function or :class:`Approver`. It takes
            the place of the terminal prompt as the host's approval.
        labels: Labels by tool name: ``{"create_refund": {"risk": "external"}}``.
        backend: Replaces the LumoAuth client (tests).
        profile: The name of the stored enrollment to load.
        **overrides: Single settings in snake_case, such as ``approvals="lumoauth"``.
    """

    def __init__(
        self,
        agent: Any = None,
        *,
        settings: Any = None,
        approver: Any = None,
        labels: Optional[Mapping[str, Any]] = None,
        backend: Optional[Backend] = None,
        profile: Optional[str] = None,
        env: Optional[Env] = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        notify: Optional[Callable[[str], None]] = None,
        **overrides: Any,
    ) -> None:
        self._clock = clock
        self._sleep = sleep
        self._notify = notify or _stderr
        self._env = env
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._set_up = True
        self._not_set_up_detail = ""
        self._lock_file: Optional[str] = None
        self.agent = agent
        stored_path: Optional[str] = None

        if backend is None:
            if agent is None:
                agent = self._load_agent(profile)
                self.agent = agent
            if agent is not None:
                backend = LumoAuthBackend(agent)
        if agent is not None:
            # The settings file and the lock file are next to the stored enrollment.
            stored = getattr(agent, "enrollment", None)
            stored_path = getattr(stored, "path", None) or None
        self._backend = backend
        if backend is None:
            self._set_up = False

        if isinstance(settings, GuardSettings):
            resolved = settings
        elif isinstance(settings, Mapping):
            from .settings import parse_settings

            name = settings.get("preset")
            known = isinstance(name, str) and name in contract.presets()["presets"]
            resolved = parse_settings(settings, base=for_preset(name) if known else None)
        elif stored_path:
            resolved = load_settings(settings_path(stored_path))
        else:
            resolved = for_preset(contract.default_preset())
        if overrides:
            name = overrides.get("preset")
            if isinstance(name, str) and name in contract.presets()["presets"] and "block_ungranted" not in overrides:
                # A preset given in code brings its own list of blocked tiers.
                overrides = dict(overrides, block_ungranted=for_preset(name).block_ungranted)
            resolved = resolved.with_values(**overrides)
        self.settings = resolved
        #: Where used sealed approvals are recorded, so that a stored answer is used once across restarts.
        self._seal_dir: Optional[str] = None
        self._seals_pruned = 0.0
        self._run_traces: Dict[str, str] = {}
        if stored_path:
            self._lock_file = lock_path(stored_path)
            self._seal_dir = seals_path(stored_path)

        self._labels: Dict[str, ToolLabel] = {}
        for name, raw in (labels or {}).items():
            self._labels[name] = raw if isinstance(raw, ToolLabel) else ToolLabel.from_mapping(raw) or ToolLabel()

        host: Optional[Approver]
        if approver is None:
            host = TerminalApprover()
        elif isinstance(approver, Approver):
            host = approver
        elif callable(approver):
            host = CallbackApprover(approver)
        else:
            raise TypeError("approver must be a function or an Approver")
        lumoauth = None
        if backend is not None:
            # No on_behalf_of: the request goes to the agent's own owner (every plan).
            lumoauth = LumoAuthApprover(
                backend, approval_details=resolved.approval_details, notify=self._notify, sleep=sleep, clock=clock,
            )
        self.channels = Channels(resolved.approvals, host, lumoauth)

        self._snapshot: Optional[Snapshot] = None
        self._snapshot_at = 0.0
        self._last_try: Optional[float] = None
        self._snapshot_problem = ""
        self._tainted = _Marks(clock)
        self._private = _Marks(clock)
        self._runs: Dict[str, _Run] = {}
        #: Ids of tickets whose step was given back (release), oldest first.
        self._released: Dict[str, None] = {}
        self._sessions: Dict[str, _Session] = {}
        self._pending: Dict[str, PendingApproval] = {}
        self._used_seals: Deque[str] = deque(maxlen=10000)
        self._seal_key = self._make_seal_key()
        self._receipts: Deque[Dict[str, Any]] = deque()
        self._receipts_dropped = 0
        self._last_flush = clock()
        self._announced = False
        self._limits = ApprovalLimits(**{
            "per_minute": contract.sdk_catalog()["approvalLimits"]["perMinute"],
            "lock_after_refusals": contract.sdk_catalog()["approvalLimits"]["lockAfterRefusals"],
            "lock_seconds": contract.sdk_catalog()["approvalLimits"]["lockSeconds"],
        })
        atexit.register(self.close)

    # ── Construction helpers ───────────────────────────────────────────────

    def _load_agent(self, profile: Optional[str]) -> Any:
        """The agent of the stored enrollment, or None when nothing is set up."""
        from lumoauth import LumoAuthAgent
        from lumoauth.errors import LumoAuthError

        try:
            agent = LumoAuthAgent(profile=profile) if profile else LumoAuthAgent()
        except (LumoAuthError, TypeError, ValueError) as exc:
            self._not_set_up_detail = str(exc)
            return None
        return agent

    def _make_seal_key(self) -> bytes:
        """The key of the pending-approval seal: from the agent's key file, so it outlives a restart.

        Without a stored enrollment the key is random for this process, and
        an approval that was requested before a restart cannot be used.
        """
        stored = getattr(self.agent, "enrollment", None)
        key_path = getattr(stored, "key_path", None)
        if key_path:
            try:
                from lumoauth import enrollment as _enrollment

                return hmac.new(_enrollment.read_key_file(key_path), b"lumoauth-guard/pending-approval/v1",
                                hashlib.sha256).digest()
            except Exception:
                pass
        return os.urandom(32)

    def _seal(self, pending_id: str, digest: str, issued_at: int) -> str:
        message = f"{pending_id}\n{digest}\n{issued_at}".encode("utf-8")
        return hmac.new(self._seal_key, message, hashlib.sha256).hexdigest()

    # ── Public helpers ─────────────────────────────────────────────────────

    def describe_tool(
        self,
        name: str,
        description: str = "",
        *,
        annotations: Optional[Mapping[str, Any]] = None,
        label: Any = None,
        server: Optional[str] = None,
        parameters: Any = None,
    ) -> ToolInfo:
        """The :class:`ToolInfo` of a tool. A label given here wins over ``labels=`` of the Guard.

        ``parameters`` is the schema of the arguments, as the framework holds
        it: a JSON schema or a Pydantic model class. The Guard reads only the
        names of the arguments in it.
        """
        if label is not None and not isinstance(label, ToolLabel):
            label = ToolLabel.from_mapping(label)
        if label is None:
            label = self._labels.get(name)
        return ToolInfo(name=name, description=description or "", annotations=dict(annotations or {}),
                        label=label, server=server, declared=declared_arguments(parameters))

    def tools(self, tools: Any, *, labels: Optional[Mapping[str, Any]] = None, **options: Any) -> List[Any]:
        """Wrap a list of tools in one call. Every tool keeps its type, name and schema.

        A tool of a supported framework (LangChain, the OpenAI Agents SDK,
        and so on) becomes a tool of the same framework. A plain function
        becomes a plain function. ``labels`` maps a tool name to its label:
        ``{"create_refund": {"capability": "refunds:create", "risk": "external"}}``.
        ``options`` go to the adapter (for example ``interrupts=True`` for LangGraph).
        """
        from . import adapters, plain

        wrapped = []
        for tool in tools:
            adapter = adapters.find(tool)
            name = getattr(tool, "name", None) or getattr(tool, "__name__", None)
            if adapter is not None and hasattr(adapter, "tool_name"):
                # A framework that keeps the name elsewhere (LlamaIndex: tool.metadata.name).
                name = adapter.tool_name(tool)
            label = (labels or {}).get(name) if isinstance(name, str) else None
            if adapter is not None:
                wrapped.append(adapter.wrap(self, tool, label=label, **options))
            elif callable(tool):
                wrapped.append(plain.wrap(self, tool, label=label, **options))
            else:
                raise TypeError(
                    f"LumoAuth Guard does not know how to wrap {type(tool).__module__}.{type(tool).__qualname__}. "
                    "Pass a function or a tool of a supported framework."
                )
        return wrapped

    def tool(self, function: Any = None, **options: Any) -> Any:
        """Decorator for a plain function: ``@guard.tool`` or ``@guard.tool(risk="external")``.

        Label members (``risk``, ``capability``, ``ingests_untrusted``,
        ``egress``, ``public_result``, ``persists_instructions``,
        ``path_args``, ``command_args``) may be given directly. The other
        options are those of :func:`lumoauth.guard.plain.wrap`.
        """
        from . import plain

        label_names = ("risk", "capability", "ingests_untrusted", "egress", "public_result",
                       "persists_instructions", "path_args", "command_args")
        label_values = {k: options.pop(k) for k in label_names if k in options}
        if label_values:
            for key in ("path_args", "command_args"):
                if isinstance(label_values.get(key), list):
                    label_values[key] = tuple(label_values[key])
            options["label"] = ToolLabel(**label_values)

        def decorate(target: Any) -> Any:
            return plain.wrap(self, target, **options)

        return decorate(function) if function is not None else decorate

    def classify(self, tool: ToolInfo, arguments: Any = None) -> Classification:
        """How the Guard classifies one call of ``tool``. Makes no request."""
        return classify(tool, arguments if isinstance(arguments, dict) else {}, self._environment())

    def _environment(self) -> Env:
        return self._env if self._env is not None else current_env()

    @contextmanager
    def run(self, run_id: Optional[str] = None, *, session: Optional[str] = None) -> Iterator[str]:
        """One agent run. The budget (``max_steps``, ``timeout_seconds``) counts inside it.

        ``session`` names the conversation that the run belongs to: taint
        and remembered approvals are kept per session. Default: the run.
        """
        run_key = run_id or uuid.uuid4().hex
        run_token = _RUN.set(run_key)
        session_token = _SESSION.set(session or _SESSION.get() or run_key)
        # A block that names its session itself wins over the tool call around it.
        outer_token = _OUTER.set(None if session else _OUTER.get())
        with self._lock:
            self._runs.setdefault(run_key, _Run(self._clock()))
        try:
            yield run_key
        finally:
            _RUN.reset(run_token)
            _SESSION.reset(session_token)
            _OUTER.reset(outer_token)
            if run_id is None:
                with self._lock:
                    self._runs.pop(run_key, None)
                    self._run_traces.pop(run_key, None)

    @contextlib.contextmanager
    def inside(self, ticket: Ticket) -> Iterator[None]:
        """Run the tool of a ticket in this block. The calls that the tool makes belong to the session of the
        ticket, also those of an agent that the tool runs (SPEC §11.11)."""
        token = _OUTER.set(_Outer(ticket.session))
        try:
            yield
        finally:
            _OUTER.reset(token)

    def _enter(self, ticket: Ticket) -> _Outer:
        """:meth:`inside` for a framework that calls one function before the tool and one after it. The caller sets
        ``over`` on the result at the end."""
        outer = _Outer(ticket.session, _outer_call())
        _OUTER.set(outer)
        return outer

    def end_run(self, run_id: str) -> None:
        """Forget a run that an adapter named itself."""
        with self._lock:
            self._runs.pop(run_id, None)
            self._run_traces.pop(run_id, None)

    def announce(self) -> None:
        """Print once, on standard error, where approvals are asked."""
        if self._announced:
            return
        self._announced = True
        if not self._set_up:
            self._notify(f"LumoAuth Guard is not set up: every tool call is blocked. Run: {SETUP_COMMAND}")
            return
        self._notify(f"LumoAuth Guard: approvals are asked with {self.channels.describe()}.")
        for issue in self.settings.issues:
            self._notify(f"LumoAuth Guard settings: {issue}.")

    # ── Snapshot ───────────────────────────────────────────────────────────

    def refresh(self, force: bool = False) -> Optional[Snapshot]:
        """Read the snapshot again when it is older than ``refreshSeconds`` (or ``force``)."""
        if self._backend is None:
            return None
        now = self._clock()
        with self._lock:
            fresh = self._snapshot is not None and now - self._snapshot_at < self.settings.refresh_seconds
            retry_too_soon = self._last_try is not None and now - self._last_try < RETRY_SECONDS
        if not force and (fresh or (retry_too_soon and self._snapshot_problem)):
            return self._snapshot
        with self._refresh_lock:
            now = self._clock()
            with self._lock:
                if not force and self._snapshot is not None and now - self._snapshot_at < self.settings.refresh_seconds:
                    return self._snapshot
                self._last_try = now
            try:
                snapshot = self._backend.snapshot()
            except BackendRefused as exc:
                with self._lock:
                    self._snapshot = None
                    self._snapshot_problem = str(exc)
                return None
            except BackendUnavailable as exc:
                with self._lock:
                    self._snapshot_problem = str(exc)
                    return self._snapshot
            with self._lock:
                self._snapshot = snapshot
                self._snapshot_at = self._clock()
                self._snapshot_problem = ""
            return snapshot

    def _view(self) -> Tuple[Optional[SnapshotView], Optional[Snapshot]]:
        snapshot = self.refresh()
        with self._lock:
            snapshot = self._snapshot
            if snapshot is None:
                return None, None
            age = self._clock() - self._snapshot_at
            return SnapshotView(snapshot.capabilities, snapshot.status, age), snapshot

    def _locked(self) -> bool:
        return bool(self._lock_file) and os.path.exists(self._lock_file)  # type: ignore[arg-type]

    # ── The check ──────────────────────────────────────────────────────────

    def _keys(self, session: Optional[str], run: Optional[str]) -> Tuple[str, str]:
        run_key = run or _RUN.get() or "process"
        outer = _outer_call()
        if outer is not None:
            # SPEC §11.11: the agent that a tool runs keeps the session of the outer run, whatever the
            # framework names for it. What the inner agent read counts for the outer one.
            return outer.session, run_key
        session_key = session or _SESSION.get() or run_key
        return session_key, run_key

    def _session(self, key: str) -> _Session:
        with self._lock:
            state = self._sessions.get(key)
            if state is None:
                state = self._sessions[key] = _Session(ApprovalMeter(self._limits))
                if len(self._sessions) > 5000:
                    for old in list(self._sessions)[:1000]:
                        if old != key:
                            del self._sessions[old]
            return state

    def _stop(self, reason: str, cls: Classification, text: str, arguments: Any, detail: str = "",
              decision: Optional[str] = None) -> GuardError:
        """Build the error of a stopped call and queue its receipt."""
        message = text + (f": {detail}" if detail else "") + "."
        fields = dict(tool=cls.tool, capability=cls.capability, risk=cls.risk, detail=detail)
        error = error_for(reason, message, **fields)
        if decision:
            error.decision = decision
        self._receipt(cls, error.decision, arguments, outcome="not_run", error_code=reason,
                      traceparent=_CALL_TRACE.get())
        return error

    def _trace(self, run_key: str) -> str:
        """The trace of a call: the trace of its run, or a trace of its own when no run was named."""
        provider = getattr(getattr(self._backend, "agent", None), "traceparent_provider", None)
        try:
            if run_key == "process":
                return resolve_traceparent(None, provider)
            with self._lock:
                known = self._run_traces.get(run_key)
            if known:
                return known
            value = resolve_traceparent(None, provider)
        except Exception:  # a tracing fault never stops a decision
            return ""
        with self._lock:
            value = self._run_traces.setdefault(run_key, value)
            while len(self._run_traces) > 2 * RUNS_KEPT:
                del self._run_traces[next(iter(self._run_traces))]
        return value

    def _remembered(self, session_key: str, capability: str) -> bool:
        """Whether a person allowed this capability for the session, not longer ago than ``REMEMBER_SECONDS``."""
        state = self._session(session_key)
        with self._lock:
            at = state.remembered.get(capability)
            if at is None:
                return False
            if self._clock() - at > REMEMBER_SECONDS:
                del state.remembered[capability]
                return False
            return True

    def _claim_seal(self, seal: str, *, by_seal: bool) -> str:
        """Mark a sealed approval as used. Returns the problem, or "" when this answer is its first use.

        The mark is kept in this process and, with a stored enrollment, as an
        empty file next to it. The file is created with "fail if it exists",
        so two processes on one machine cannot both use one answer, and a
        stored answer does not work again after a restart.
        """
        with self._lock:
            if by_seal and seal in self._used_seals:
                return "the approval was already used"
            self._used_seals.append(seal)
        if not self._seal_dir:
            return ""
        name = hashlib.sha256(seal.encode("utf-8", "replace")).hexdigest()
        used = False
        try:
            os.makedirs(self._seal_dir, mode=0o700, exist_ok=True)
            try:
                os.close(os.open(os.path.join(self._seal_dir, name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            except FileExistsError:
                used = True
        except OSError as exc:
            # In the process that asked, the request that waited is the proof, and the mark in memory holds.
            # An answer that has only its seal is not accepted without a mark that outlives the process.
            return f"the Guard cannot record the use of the approval ({exc.__class__.__name__})" if by_seal else ""
        if used:
            return "the approval was already used"
        self._prune_seals()
        return ""

    def _prune_seals(self) -> None:
        """Remove the marks of approvals that are too old to be accepted anyway. At most once an hour."""
        now = time.time()
        if not self._seal_dir or now - self._seals_pruned < 3600:
            return
        self._seals_pruned = now
        try:
            for entry in os.scandir(self._seal_dir):
                if now - entry.stat().st_mtime > PENDING_SECONDS + 3600:
                    os.unlink(entry.path)
        except OSError:
            pass

    def _decide(self, tool: ToolInfo, arguments: Any, session: Optional[str], run: Optional[str],
                call_id: Optional[str]) -> Tuple[str, Any]:
        """Steps 1 to 4. Returns ``("ticket", Ticket)`` or ``("ask", (request, decision, ...))``; raises a stop."""
        self.announce()
        arguments = {} if arguments is None else arguments
        session_key, run_key = self._keys(session, run)
        env = self._environment()
        cls = classify(tool, arguments if isinstance(arguments, dict) else {}, env)
        settings = self.settings
        traceparent = self._trace(run_key)
        _CALL_TRACE.set(traceparent)

        # Before every other step: a name that LumoAuth cannot authorize is never shortened.
        problem = name_problem(tool.name, tool.server)
        if problem is not None:
            cls.tool = "unknown"  # the receipt names no cut name
            error = self._stop("tool_name", cls, budget_rules.REASONS["tool_name"], None,
                               problem + "; give the tool a shorter or plainer name")
            error.tool = tool.name if isinstance(tool.name, str) else ""
            raise error
        if not isinstance(arguments, dict):
            raise self._stop("unbindable", cls, budget_rules.REASONS["unbindable"], None,
                             "the arguments of a tool call must be an object")
        # The call is frozen here: what is decided is what runs.
        try:
            frozen = copy.deepcopy(arguments)
            digest = call_sha256(tool.name, frozen)
        except (Unserializable, RecursionError, TypeError, ValueError, copy.Error) as exc:
            raise self._stop("unbindable", cls, budget_rules.REASONS["unbindable"], None, str(exc)) from None

        tainted = self._tainted.has(session_key, settings.taint.window_seconds)
        private = self._private.has(session_key, settings.taint.window_seconds)
        rule = hard_rules.evaluate(cls, frozen, env, tainted=tainted, extra_protected=settings.extra_protected_paths)
        cls.hardRule = rule.rule

        # A locked Guard asks LumoAuth nothing: the lock is decided on this machine.
        view, snapshot = (None, None) if not self._set_up or self._locked() else self._view()
        decision = decide(
            capability=cls.capability, risk=cls.risk, tier_capability=cls.tierCapability, egress=cls.egress,
            persists_instructions=cls.persistsInstructions, hard_rule=rule.rule, locked=self._locked(),
            set_up=self._set_up, snapshot=view, tainted=tainted, holds_private_data=private,
            config=settings.decision_config(),
        )
        if decision.outcome not in (ALLOW, APPROVE):
            detail = ""
            if decision.reason == "hard_rule":
                detail = rule.detail
            elif decision.reason == "not_set_up":
                detail = f"run {SETUP_COMMAND}"
            elif decision.reason == "snapshot_unavailable" and self._snapshot_problem:
                detail = "LumoAuth did not answer, or it refused this agent"
            elif decision.reason == "not_granted":
                detail = f"grant {cls.capability}" + (f" or {cls.tierCapability}" if cls.tierCapability else "") + \
                    " to the agent in LumoAuth to allow it"
            raise self._stop(decision.reason, cls, REASONS[decision.reason], frozen, detail,
                             decision=decision.receipt_decision)

        # Budget: only a call that would run counts against the run.
        limits = budget_rules.limits_from_policy(snapshot.budget_policy if snapshot else None)
        with self._lock:
            state = self._runs.get(run_key)
            if state is None:
                state = self._runs[run_key] = _Run(self._clock())
            reason = budget_rules.check_run(limits, state.steps, self._clock() - state.started)
        if reason is not None:
            detail = ""
            if reason == "budget_steps":
                detail = f"max_steps is {limits.max_steps}"
            elif reason == "budget_timeout":
                detail = f"timeout_seconds is {limits.timeout_seconds}"
            raise self._stop(reason, cls, budget_rules.REASONS[reason], frozen, detail)

        ticket = Ticket(
            id=uuid.uuid4().hex, tool=tool.name, arguments=frozen, call_sha256=digest,
            decision="allowed", reason=decision.reason, classification=cls, session=session_key, run=run_key,
            started=self._clock(), arguments_sha256=arguments_sha256(frozen), traceparent=traceparent,
        )
        if decision.outcome == ALLOW:
            return "ticket", ticket

        remember_possible = decision.reason == "not_granted" and settings.remember_approvals
        if remember_possible and self._remembered(session_key, cls.capability):
            return "ticket", _replace(ticket, decision="approved", approved_on="remembered")
        why = REASONS[decision.reason] + (f" ({rule.detail})" if decision.reason == "hard_rule_approve" and rule.detail else "")
        text = approval_text.build(
            tool=tool.name, capability=cls.capability, risk=cls.risk, why=why, args=frozen, server=cls.server,
            mcp_tool=cls.mcpTool, command_args=cls.command_names, command=cls.command,
            declared=tool.declared, hard_rule=decision.reason == "hard_rule_approve",
        )
        request = ApprovalRequest(
            title=text.title, description=text.description, tool=tool.name, capability=cls.capability, risk=cls.risk,
            why=why, impact=text.impact, arg_lines=tuple(text.arg_lines), call_sha256=digest,
            arguments_sha256=ticket.arguments_sha256, server=cls.server, session=session_key, call_id=call_id,
            timeout_seconds=settings.approval_timeout_seconds,
            description_without_arguments="\n".join(text.description.split("\n")[:3]),
            traceparent=traceparent or None,
        )
        return "ask", (request, decision, ticket, remember_possible)

    def _may_ask(self, session_key: str, ticket: Ticket) -> None:
        """The approval limits of the session (SPEC §11.7). Raises a stop."""
        meter = self._session(session_key).meter
        with self._lock:
            reason = meter.check(self._clock())
            if reason is None:
                meter.requested(self._clock())
        if reason is not None:
            raise self._stop(reason, ticket.classification, budget_rules.REASONS[reason], ticket.arguments)

    def _answered(self, ticket: Ticket, answer: ApprovalAnswer, may_remember: bool,
                  shown: Optional[ApprovalRequest] = None,
                  again: Optional[Callable[[], Tuple[str, Any]]] = None) -> Ticket:
        """Turn a person's answer into a ticket, or raise the stop.

        ``shown`` is the request that the person saw. ``again`` decides the
        same call once more: a caller that waited for the person gives it,
        because the machine and the agent can change meanwhile.
        """
        session = self._session(ticket.session)
        with self._lock:
            if answer.status in (APPROVED, REFUSED, EXPIRED):
                session.meter.answered(answer.status == APPROVED, self._clock())
        cls = ticket.classification
        if answer.status == APPROVED:
            if again is not None:
                # SPEC §11.7: a lock, a suspended agent, a hard rule or the budget stops the call after the
                # wait too. The approval is not redeemed for a call that does not run.
                kind, value = again()
                may_remember = may_remember and kind == "ask" and value[3]
                if kind == "ask":
                    self._same_rule(shown, value[0], value[1].reason, ticket)
            record: Dict[str, Any] = {"action_id": answer.action_id}
            if answer.token:
                # A LumoAuth approval is used for this exact call, once.
                problem = hooks.redeem_approved_call(self._backend, answer.token, ticket.call_sha256,
                                                     traceparent=ticket.traceparent or None, record=record)
                if problem:
                    raise self._stop("call_changed", cls, "LumoAuth did not release the approval for this call",
                                     ticket.arguments, problem)
            if may_remember and answer.remember:
                with self._lock:
                    session.remembered[cls.capability] = self._clock()
            return _replace(ticket, decision="approved", approved_on=answer.channel or "host",
                            action_id=str(record.get("action_id") or ""), task_id=answer.task_id)
        if answer.status == REFUSED:
            raise self._stop("approval_refused", cls, "A person refused this call", ticket.arguments, answer.detail)
        if answer.status == EXPIRED:
            raise self._stop("approval_expired", cls, "Nobody approved this call in time", ticket.arguments,
                             answer.detail)
        raise self._stop("approval_unavailable", cls, "This call needs approval, and no person could be asked",
                         ticket.arguments, answer.detail)

    def _same_rule(self, shown: Optional[ApprovalRequest], now: ApprovalRequest, reason: str, ticket: Ticket) -> None:
        """Stop a call that a rule protects now, when the person was shown another reason."""
        if shown is not None and reason == "hard_rule_approve" and now.why != shown.why:
            raise self._stop("call_changed", ticket.classification, budget_rules.REASONS["call_changed"],
                             ticket.arguments, "a rule that the person was not shown protects this call now")

    def check(
        self,
        tool: ToolInfo,
        arguments: Any = None,
        *,
        session: Optional[str] = None,
        run: Optional[str] = None,
        call_id: Optional[str] = None,
    ) -> Ticket:
        """Decide one call, and ask a person when the decision needs one.

        Returns a :class:`Ticket` when the call may run. Run the tool with
        ``ticket.arguments``, then call :meth:`finish`. Raises a
        :class:`GuardError` when the call must not run.
        """
        kind, value = self._decide(tool, arguments, session, run, call_id)
        if kind == "ticket":
            return self._admit(value)
        first: Ticket = value[2]
        state = self._session(first.session)

        def again() -> Tuple[str, Any]:
            """The decision on the same frozen arguments, as the machine and the agent are now."""
            return self._decide(tool, first.arguments, first.session, first.run, call_id)

        waited = not state.gate.acquire(blocking=False)  # one request at a time for a session
        if waited:
            state.gate.acquire()
        try:
            if waited:
                # Another call of the session was asked about meanwhile: its answer or its result can change
                # this decision.
                kind, value = again()
                if kind == "ticket":
                    return self._admit(value)
            request, _decision, ticket, may_remember = value
            self._may_ask(ticket.session, ticket)
            answer = ApprovalAnswer(UNAVAILABLE, "no approval channel is configured")
            for approver in self.channels.order():
                answer = approver.ask(request, may_remember=may_remember)
                if answer.status != UNAVAILABLE:
                    break
            return self._admit(self._answered(ticket, answer, may_remember, request, again))
        finally:
            state.gate.release()

    def _admit(self, ticket: Ticket) -> Ticket:
        """Count the call against its run. The count and the limit test are one step."""
        with self._lock:
            snapshot = self._snapshot
            limits = budget_rules.limits_from_policy(snapshot.budget_policy if snapshot else None)
            state = self._runs.get(ticket.run)
            if state is None:
                state = self._runs[ticket.run] = _Run(self._clock())
            now = self._clock()
            reason = budget_rules.check_run(limits, state.steps, now - state.started)
            if reason is None:
                state.steps += 1
                state.last = now
                self._forget_idle_runs(now)
        if reason is not None:
            raise self._stop(reason, ticket.classification, budget_rules.REASONS[reason], ticket.arguments)
        # The call is released now. Where the tool runs outside this process, finish() may never
        # arrive, so untrusted content and private data count from this moment (and again at finish).
        self._mark(ticket)
        # The reported duration starts here, so that it does not hold the wait for a person.
        return _replace(ticket, started=now)

    def _mark(self, ticket: Ticket) -> None:
        cls = ticket.classification
        if cls.ingestsUntrusted:
            self._tainted.mark(ticket.session)
        if not cls.publicResult:
            self._private.mark(ticket.session)

    def _forget_idle_runs(self, now: float) -> None:
        """Drop runs without a call for a day, so that a long-lived process does not keep every run."""
        if len(self._runs) <= RUNS_KEPT:
            return
        for key in [key for key, state in self._runs.items() if now - (state.last or state.started) > PENDING_SECONDS]:
            del self._runs[key]
            self._run_traces.pop(key, None)

    async def acheck(self, tool: ToolInfo, arguments: Any = None, **options: Any) -> Ticket:
        """:meth:`check` for async code. The wait for a person runs in a worker thread."""
        import asyncio

        context = contextvars.copy_context()
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lambda: context.run(self.check, tool, arguments, **options))

    # ── Two steps, for a framework that pauses the run ─────────────────────

    def begin(
        self,
        tool: ToolInfo,
        arguments: Any = None,
        *,
        session: Optional[str] = None,
        run: Optional[str] = None,
        call_id: Optional[str] = None,
    ) -> Ticket:
        """Decide one call without asking. For adapters that pause the run for the person.

        Returns a :class:`Ticket` when the call may run now. Raises
        :class:`ApprovalPending` (with ``.pending``) when a person must
        approve: the adapter shows ``pending.as_interrupt()`` through the
        framework and calls :meth:`resolve` with the answer. Raises a
        :class:`GuardError` when the call must not run.

        ``call_id`` names the call in the framework (the tool call id). A
        framework that runs its code again at resume calls ``begin`` again
        with the same ``call_id``: the same call gets the same pending
        approval, and a call that changed is refused.
        """
        kind, value = self._decide(tool, arguments, session, run, call_id)
        if kind == "ticket":
            return self._admit(value)
        request, decision, ticket, may_remember = value
        if may_remember and self._remembered(ticket.session, ticket.classification.capability):
            return self._admit(_replace(ticket, decision="approved", approved_on="remembered"))
        pending_id = call_id or ticket.id
        with self._lock:
            existing = self._pending.get(pending_id)
            if existing is not None:
                if existing.call_sha256 == ticket.call_sha256:
                    existing.passes += 1
                    raise ApprovalPending(existing)  # the same call again: one request, not two
                del self._pending[pending_id]
        if existing is not None:
            # A person was asked about another call under this id.
            self._session(ticket.session).meter.answered(False, self._clock())
            raise self._stop("call_changed", ticket.classification, budget_rules.REASONS["call_changed"],
                             ticket.arguments, "the arguments changed while the run waited for approval")
        self._may_ask(ticket.session, ticket)
        issued_at = int(time.time())
        pending = PendingApproval(
            id=pending_id, request=request, reason=decision.reason, tool=tool.name, session=ticket.session,
            run=ticket.run, may_remember=may_remember, created=self._clock(), issued_at=issued_at,
            seal=self._seal(pending_id, ticket.call_sha256, issued_at),
        )
        with self._lock:
            now = self._clock()
            for key in [k for k, p in self._pending.items() if now - p.created > PENDING_SECONDS]:
                del self._pending[key]
            self._pending[pending_id] = pending
        raise ApprovalPending(pending)

    def _approved_digest(self, answer: Any, pending_id: str, stored: Optional[PendingApproval],
                         require_digest: bool = False) -> Tuple[str, str]:
        """The digest that the person saw, and why none can be trusted (one of the two is empty).

        Two proofs count. The first is the pending approval that this process
        kept from an earlier pass over the call. The second is the seal in the
        answer: it shows that this Guard requested approval of that digest.
        A pending approval that was made in this same pass proves nothing: no
        person has seen it yet.
        """
        if require_digest and answer is not False and not (
                isinstance(answer, Mapping) and isinstance(answer.get("id"), str)
                and isinstance(answer.get("call_sha256"), str)):
            return "", "the answer does not name the call that it approves; resume with approve(<the interrupt value>)"
        if stored is not None and stored.passes >= 1:
            if isinstance(answer, Mapping):
                # An answer that names a call must name the call that waits here. Otherwise the
                # approval of an earlier request under this id would release a later, different call.
                named_id, named_digest = answer.get("id"), answer.get("call_sha256")
                if (named_id is not None and named_id != pending_id) or (
                        named_digest is not None and named_digest != stored.call_sha256):
                    return "", "the answer names another call than the one that waits"
                seal, issued_at = answer.get("seal"), answer.get("issued_at")
                if seal is not None and not (
                        isinstance(seal, str) and isinstance(issued_at, int) and not isinstance(issued_at, bool)
                        and hmac.compare_digest(seal, self._seal(pending_id, stored.call_sha256, issued_at))):
                    # An answer that carries a seal must carry a seal of this Guard for this call.
                    return "", "the answer does not carry a seal of this Guard"
            return stored.call_sha256, ""
        if isinstance(answer, Mapping):
            digest, seal, issued_at = answer.get("call_sha256"), answer.get("seal"), answer.get("issued_at")
            sealed_id = answer.get("id")
            if (isinstance(digest, str) and isinstance(seal, str) and isinstance(issued_at, int)
                    and not isinstance(issued_at, bool) and isinstance(sealed_id, str) and sealed_id == pending_id):
                if not hmac.compare_digest(seal, self._seal(sealed_id, digest, issued_at)):
                    return "", "the answer does not carry a seal of this Guard"
                if time.time() - issued_at > PENDING_SECONDS:
                    return "", "the approval request is too old"
                with self._lock:
                    if seal in self._used_seals:
                        return "", "the approval was already used"
                return digest, ""
        return "", ("the Guard cannot tell which call the person approved; "
                    "resume with lumoauth.guard.approve(<the interrupt value>)")

    def resolve(
        self,
        answer: Any,
        tool: ToolInfo,
        arguments: Any,
        *,
        call_id: Optional[str] = None,
        session: Optional[str] = None,
        run: Optional[str] = None,
        channel: str = "interrupt",
        require_digest: bool = False,
        returned: bool = False,
    ) -> Ticket:
        """Finish a paused approval with the person's answer and the call as it is NOW.

        ``require_digest=True`` accepts an approval only as the mapping of
        :func:`approve`, which names the call by id and digest. Use it where
        the framework does not tie an answer to one tool call id.
        ``returned=True`` states that the framework came back to this call,
        for an adapter that has the answer before it calls :meth:`begin` again.

        ``answer`` is the value that the framework resumed with: ``True``,
        ``False``, or the mapping of :func:`approve` / :func:`deny`.
        ``arguments`` are the arguments that the framework is about to run.
        Their digest must equal the digest that the person saw; a call that
        changed while the run was paused is refused
        (:class:`ApprovedCallChanged`). A bare ``True`` works while the
        process that asked is still running. After a restart only the
        mapping of :func:`approve` works, because it carries the seal.

        The whole decision runs again first, so a lock, a suspended agent, a
        hard rule or the budget still stops the call after an approval. The
        answer counts also when the call needs no approval any more: a person
        who was asked and did not approve stops the call, whatever was
        granted meanwhile.
        """
        pending_id = call_id or (str(answer.get("id") or "") if isinstance(answer, Mapping) else "")
        with self._lock:
            # Taken out here, in one step: of two answers for one request only the first has it.
            stored = self._pending.pop(pending_id, None)
            if stored is not None and returned:
                stored.passes += 1
        kind, value = self._decide(tool, arguments, session or (stored.session if stored else None),
                                   run or (stored.run if stored else None), pending_id)
        if kind == "ticket":
            # The call needs no approval any more. The answer is read all the same: a refusal stays a refusal.
            ticket, may_remember, request, reason = value, False, None, value.reason
        else:
            request, decision, ticket, may_remember = value
            reason = decision.reason
        cls = ticket.classification
        expected, problem = self._approved_digest(answer, pending_id, stored, require_digest)
        if expected and expected == ticket.call_sha256:
            in_process = stored is not None and stored.passes >= 1
            seal = answer.get("seal") if isinstance(answer, Mapping) else None
            if not isinstance(seal, str) and in_process:
                # A bare yes or no: the seal of the request that waited here is marked,
                # so that a stored copy of the request cannot be answered again later.
                seal = stored.seal
            if isinstance(seal, str) and seal:
                # Checked and marked in one step, so that one answer releases one call,
                # in this process and (with a stored enrollment) after a restart.
                used = self._claim_seal(seal, by_seal=not in_process)
                if used:
                    expected, problem = "", used
        if not expected or expected != ticket.call_sha256:
            self._session(ticket.session).meter.answered(False, self._clock())
            raise self._stop("call_changed", cls, budget_rules.REASONS["call_changed"], ticket.arguments,
                             problem or "the arguments changed while the run waited for approval")
        if isinstance(answer, Mapping):
            approved, remember = answer.get("approved"), bool(answer.get("remember"))
        else:
            approved, remember = answer, False
        status = APPROVED if approved is True else REFUSED if approved is False else EXPIRED
        if status == APPROVED and stored is not None and request is not None:
            self._same_rule(stored.request, request, reason, ticket)
        return self._admit(self._answered(ticket, ApprovalAnswer(status, "", channel, remember=remember), may_remember))

    # ── After the call ─────────────────────────────────────────────────────

    def verify(self, ticket: Ticket, arguments: Any) -> None:
        """Raise :class:`ApprovedCallChanged` unless ``arguments`` are the arguments of the ticket."""
        try:
            same = call_sha256(ticket.tool, {} if arguments is None else arguments) == ticket.call_sha256
        except Unserializable:
            same = False
        if not same:
            raise self._stop("call_changed", ticket.classification, budget_rules.REASONS["call_changed"],
                             ticket.arguments)

    def same_call(self, ticket: Ticket, arguments: Any) -> bool:
        """True when ``arguments`` are the arguments of the ticket. Records nothing and raises nothing."""
        try:
            return call_sha256(ticket.tool, {} if arguments is None else arguments) == ticket.call_sha256
        except Unserializable:
            return False

    def release(self, ticket: Ticket) -> None:
        """Give back the budget step of a ticket whose call did not run, and record ``not_run``.

        For an adapter whose framework stopped the call after the Guard let
        it through (a guardrail, the framework's own permission step, a pause
        that was given up). Each ticket is released at most once. The marks
        for untrusted content and private data stay.
        """
        with self._lock:
            if ticket.id in self._released:
                return
            self._released[ticket.id] = None
            while len(self._released) > RUNS_KEPT:
                self._released.pop(next(iter(self._released)))
            state = self._runs.get(ticket.run)
            if state is not None and state.steps > 0:
                state.steps -= 1
        self._receipt(ticket.classification, ticket.decision, ticket.arguments, outcome="not_run",
                      traceparent=ticket.traceparent, action_id=ticket.action_id, task_id=ticket.task_id)

    def finish(
        self,
        ticket: Ticket,
        *,
        outcome: str = "succeeded",
        duration_ms: Optional[int] = None,
        error_code: Optional[str] = None,
    ) -> None:
        """Record that the call of a ticket ran: taint marks and, when receipts are on, the receipt."""
        self._mark(ticket)
        if duration_ms is None and ticket.started:
            duration_ms = int(max(self._clock() - ticket.started, 0) * 1000)
        self._receipt(ticket.classification, ticket.decision, ticket.arguments, outcome=outcome,
                      duration_ms=duration_ms, error_code=error_code, traceparent=ticket.traceparent,
                      action_id=ticket.action_id, task_id=ticket.task_id)

    def call(self, tool: ToolInfo, function: Callable[..., Any], arguments: Optional[Dict[str, Any]] = None,
             **options: Any) -> Any:
        """Check, run ``function(**ticket.arguments)`` and finish. Raises :class:`GuardError` for a stop."""
        ticket = self.check(tool, arguments, **options)
        try:
            with self.inside(ticket):
                result = function(**ticket.arguments)
        except BaseException as exc:
            self.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
            raise
        self.finish(ticket)
        return result

    async def acall(self, tool: ToolInfo, function: Callable[..., Any], arguments: Optional[Dict[str, Any]] = None,
                    **options: Any) -> Any:
        """:meth:`call` for an async function."""
        ticket = await self.acheck(tool, arguments, **options)
        try:
            with self.inside(ticket):
                result = await function(**ticket.arguments)
        except BaseException as exc:
            self.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
            raise
        self.finish(ticket)
        return result

    # ── Receipts and usage (both opt-in) ───────────────────────────────────

    def _receipt(self, cls: Classification, decision: str, arguments: Any, *, outcome: Optional[str] = None,
                 duration_ms: Optional[int] = None, error_code: Optional[str] = None,
                 traceparent: Optional[str] = None, action_id: Optional[str] = None,
                 task_id: Optional[str] = None) -> None:
        receipt = hooks.report_outcome(
            self, cls, decision=decision, arguments=arguments, outcome=outcome, duration_ms=duration_ms,
            error_code=error_code, traceparent=traceparent, action_id=action_id, task_id=task_id,
        )
        if receipt is None:
            return
        with self._lock:
            self._receipts.append(receipt)
            while len(self._receipts) > MAX_RECEIPTS:
                self._receipts.popleft()
                self._receipts_dropped += 1
            due = len(self._receipts) >= FLUSH_AT or self._clock() - self._last_flush >= FLUSH_SECONDS
        if due:
            self.flush()

    def flush(self) -> int:
        """Send the queued receipts now. Returns how many LumoAuth recorded."""
        if not self.settings.receipts or self._backend is None:
            with self._lock:
                self._receipts.clear()
            return 0
        with self._lock:
            batch = list(self._receipts)
            self._receipts.clear()
            self._last_flush = self._clock()
        if not batch:
            return 0
        try:
            return self._backend.send_receipts(batch)
        except BackendUnavailable:
            with self._lock:  # keep them for the next flush
                self._receipts.extendleft(reversed(batch))
                while len(self._receipts) > MAX_RECEIPTS:
                    self._receipts.popleft()
                    self._receipts_dropped += 1
            return 0
        except (BackendRefused, Exception):
            return 0

    def report_usage(self, tokens: int) -> bool:
        """Send a model token count, only when ``reportUsage`` is on. Returns whether it was sent."""
        if not self.settings.report_usage or self._backend is None or not isinstance(tokens, int) or tokens <= 0:
            return False
        try:
            self._backend.send_usage(tokens)
        except (BackendRefused, BackendUnavailable):
            return False
        return True

    def close(self) -> None:
        """Send what is queued. Called at interpreter exit."""
        try:
            self.flush()
        except Exception:
            pass

    # ── Status ─────────────────────────────────────────────────────────────

    def status(self) -> Dict[str, Any]:
        """What the Guard knows right now. Makes one snapshot request when the snapshot is old."""
        view, snapshot = (None, None) if not self._set_up else self._view()
        limits: RunLimits = budget_rules.limits_from_policy(snapshot.budget_policy if snapshot else None)
        return {
            "setUp": self._set_up,
            "locked": self._locked(),
            "agentId": snapshot.agent_id if snapshot else None,
            "agentStatus": snapshot.status if snapshot else None,
            "capabilities": list(snapshot.capabilities) if snapshot else [],
            "snapshotAgeSeconds": round(view.age_seconds, 1) if view else None,
            "snapshotProblem": self._snapshot_problem or None,
            "preset": self.settings.preset,
            "approvals": self.settings.approvals,
            "approvalChannel": self.channels.describe(),
            "blockUngranted": list(self.settings.block_ungranted),
            "refreshSeconds": self.settings.refresh_seconds,
            "offlineGraceSeconds": self.settings.offline_grace_seconds,
            "receipts": self.settings.receipts,
            "reportUsage": self.settings.report_usage,
            "budget": {"maxSteps": limits.max_steps, "timeoutSeconds": limits.timeout_seconds,
                       "readable": limits.readable},
            "receiptsDropped": self._receipts_dropped,
            "issues": list(self.settings.issues),
        }


def _replace(ticket: Ticket, **values: Any) -> Ticket:
    from dataclasses import replace

    return replace(ticket, **values)


def _stderr(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


__all__ = ["Guard", "Ticket", "PendingApproval", "approve", "deny", "INTERRUPT_TYPE", "SETUP_COMMAND"]
