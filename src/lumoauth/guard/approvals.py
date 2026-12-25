"""Where a person approves one call (SPEC §6.4, §11.7).

An approver gets an :class:`ApprovalRequest` that the Guard built from the
tool's name and the arguments of the call. It never gets text that the model
wrote about the call. It returns an :class:`ApprovalAnswer`.

- :class:`TerminalApprover`: a prompt on the controlling terminal of the
  process. For a developer's machine.
- :class:`LumoAuthApprover`: a LumoAuth approval request to the agent's
  owner (the approvals inbox in the portal, the LumoAuth app, Slack, Discord).
- :class:`CallbackApprover`: your own function, for your own interface.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from .backend import ApprovalCreated, Backend, BackendRefused, BackendUnavailable

APPROVED = "approved"
REFUSED = "refused"
EXPIRED = "expired"
#: No person could be asked on this channel.
UNAVAILABLE = "unavailable"

POLL_SECONDS = 2.0


@dataclass(frozen=True)
class ApprovalRequest:
    """One call that waits for a person. Built by the Guard only."""

    #: ``Allow <tool>?``
    title: str
    #: One fact per line: Why, Capability, Risk, then at most five argument lines with secrets hidden.
    description: str
    tool: str
    capability: str
    risk: str
    #: The reason text of the decision.
    why: str
    #: ``low``, ``medium``, ``high`` or ``critical``.
    impact: str
    arg_lines: Tuple[str, ...]
    #: The digest of the exact call. An approval holds for this call only.
    call_sha256: str
    arguments_sha256: str
    server: Optional[str] = None
    session: str = "default"
    call_id: Optional[str] = None
    #: How long the person may answer, in seconds.
    timeout_seconds: int = 120
    #: The description without the argument lines (``approvalDetails: none``).
    description_without_arguments: str = ""
    #: The W3C trace context of the call. The requests to LumoAuth for this call carry it.
    traceparent: Optional[str] = None


@dataclass(frozen=True)
class ApprovalAnswer:
    status: str  # approved / refused / expired / unavailable
    #: Why nobody could be asked, or who answered.
    detail: str = ""
    #: The channel that answered: ``terminal``, ``lumoauth``, ``callback`` or ``interrupt``.
    channel: str = ""
    #: The LumoAuth approval token, when the approval came through LumoAuth.
    token: Optional[str] = None
    #: True when the person chose "allow for this session" (``not_granted`` approvals only).
    remember: bool = False
    #: The id of LumoAuth's record of the approval request, when the approval came through LumoAuth.
    action_id: str = ""
    #: The ``task_id`` of the LumoAuth approval request.
    task_id: str = ""


class Approver:
    """The interface of an approval channel."""

    #: The name that is shown on screen and stored in the receipt.
    channel = "callback"

    def available(self) -> bool:
        """Whether a person can be asked here at all, without asking."""
        return True

    def ask(self, request: ApprovalRequest, *, may_remember: bool = False) -> ApprovalAnswer:
        raise NotImplementedError

    def describe(self) -> str:
        """One line for the screen: where approvals are asked."""
        return self.channel


class CallbackApprover(Approver):
    """Your own function decides. It returns True, False, or an :class:`ApprovalAnswer`."""

    channel = "callback"

    def __init__(self, function: Callable[[ApprovalRequest], Any], name: str = "callback") -> None:
        self._function = function
        self.channel = name

    def ask(self, request: ApprovalRequest, *, may_remember: bool = False) -> ApprovalAnswer:
        try:
            result = self._function(request)
        except Exception as exc:  # the developer's interface failed: nobody was asked
            return ApprovalAnswer(UNAVAILABLE, f"the approval function failed ({exc.__class__.__name__})", self.channel)
        if isinstance(result, ApprovalAnswer):
            return result if result.channel else ApprovalAnswer(result.status, result.detail, self.channel,
                                                                result.token, result.remember and may_remember)
        if result is True:
            return ApprovalAnswer(APPROVED, "", self.channel)
        if result is None:
            return ApprovalAnswer(EXPIRED, "nobody answered", self.channel)
        return ApprovalAnswer(REFUSED, "", self.channel)

    def describe(self) -> str:
        return f"your own approval function ({self.channel})"


# ── Terminal ────────────────────────────────────────────────────────────────

_TERMINAL_LOCK = threading.Lock()

#: What a call that needs approval says on Windows, where the terminal prompt does not work.
WINDOWS_TERMINAL = (
    "the terminal prompt of LumoAuth Guard does not work on Windows; set approvals to lumoauth, "
    "or give the Guard an approver function"
)


def _open_terminal() -> Optional[Tuple[Any, Any]]:
    """The controlling terminal for reading and writing, or None.

    The prompt reads the terminal itself, not standard input: a program that
    feeds the agent through a pipe cannot answer for the person.
    """
    if os.name == "nt":
        # Windows has no /dev/tty, and the prompt needs a read with a time limit. Nobody is asked here.
        return None
    try:
        descriptor = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return None
    reader = os.fdopen(descriptor, "r", encoding="utf-8", errors="replace", closefd=False)
    writer = os.fdopen(os.dup(descriptor), "w", encoding="utf-8", errors="replace")
    return _Tty(descriptor, reader), writer


class _Tty:
    """A terminal reader that can wait for a line with a time limit."""

    def __init__(self, descriptor: int, reader: Any) -> None:
        self.descriptor = descriptor
        self.reader = reader

    def readline(self, timeout: float) -> Optional[str]:
        import select

        ready, _w, _x = select.select([self.descriptor], [], [], max(timeout, 0))
        if not ready:
            return None
        return self.reader.readline()

    def discard_typed_ahead(self) -> None:
        """Drop what was typed before the question was shown."""
        try:
            import termios

            termios.tcflush(self.descriptor, termios.TCIFLUSH)
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.reader.close()
        finally:
            try:
                os.close(self.descriptor)
            except OSError:
                pass


class TerminalApprover(Approver):
    """Ask on the controlling terminal: ``y`` approves, anything else refuses."""

    channel = "terminal"

    def __init__(self, opener: Callable[[], Optional[Tuple[Any, Any]]] = _open_terminal,
                 platform: Optional[str] = None) -> None:
        self._opener = opener
        # On Windows the prompt is not offered: a call that needs it is stopped with a sentence
        # that says so. An opener of your own is used on every platform.
        self._problem = WINDOWS_TERMINAL if opener is _open_terminal and (platform or os.name) == "nt" else ""

    def available(self) -> bool:
        if self._problem:
            return False
        opened = self._opener()
        if opened is None:
            return False
        for stream in opened:
            try:
                stream.close()
            except Exception:
                pass
        return True

    def describe(self) -> str:
        return "a prompt in this terminal"

    def ask(self, request: ApprovalRequest, *, may_remember: bool = False) -> ApprovalAnswer:
        if self._problem:
            return ApprovalAnswer(UNAVAILABLE, self._problem, self.channel)
        with _TERMINAL_LOCK:  # one question on screen at a time
            opened = self._opener()
            if opened is None:
                return ApprovalAnswer(UNAVAILABLE, "this process has no terminal", self.channel)
            reader, writer = opened
            try:
                choices = "[y] yes, once   [s] yes, for this session   [N] no" if may_remember else "[y] yes, once   [N] no"
                lines = ["", "LumoAuth Guard: " + request.title]
                lines.extend("  " + line for line in request.description.split("\n"))
                lines.append(f"  {choices}   (no answer in {request.timeout_seconds} s means no)")
                writer.write("\n".join(lines) + "\n> ")
                writer.flush()
                if hasattr(reader, "discard_typed_ahead"):
                    reader.discard_typed_ahead()
                if hasattr(reader, "readline") and isinstance(reader, _Tty):
                    line = reader.readline(float(request.timeout_seconds))
                else:
                    line = reader.readline()
                if line is None:
                    writer.write("\nNo answer. The call does not run.\n")
                    writer.flush()
                    return ApprovalAnswer(EXPIRED, "nobody answered in the terminal", self.channel)
                answer = line.strip().lower()
                if answer in ("y", "yes"):
                    return ApprovalAnswer(APPROVED, "", self.channel)
                if may_remember and answer in ("s", "session"):
                    return ApprovalAnswer(APPROVED, "", self.channel, remember=True)
                return ApprovalAnswer(REFUSED, "", self.channel)
            finally:
                for stream in (reader, writer):
                    try:
                        stream.close()
                    except Exception:
                        pass


# ── LumoAuth ────────────────────────────────────────────────────────────────

def action_details(capability: str, call_sha256: str) -> Dict[str, Any]:
    """The ``authorization_details`` of a tool call (SPEC §11.7).

    ``type`` is the capability up to its last ``:`` and ``actions`` holds the
    last segment: ``refunds:create`` gives ``refunds`` and ``["create"]``.
    ``call_sha256`` makes the approval usable for this exact call only.
    """
    head, _sep, tail = capability.rpartition(":")
    # Nothing is cut here: the Guard blocks a call whose names do not fit (SPEC §11.3).
    return {"type": head or capability, "actions": [tail] if head else [], "call_sha256": call_sha256}


def _task_id(request: ApprovalRequest) -> str:
    """``sdk-<call id>``; a call id that does not fit gives way to the start of the digest, never to a cut id."""
    if request.call_id and len(request.call_id) <= 124:
        return f"sdk-{request.call_id}"
    return f"sdk-{request.call_sha256[:16]}"


class LumoAuthApprover(Approver):
    """Ask the agent's owner through LumoAuth, and wait for the answer."""

    channel = "lumoauth"

    def __init__(
        self,
        backend: Backend,
        *,
        on_behalf_of: Optional[str] = None,
        approval_details: str = "arguments",
        notify: Optional[Callable[[str], None]] = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._backend = backend
        #: None asks the agent's own owner (every plan). A user id asks that user (needs delegation).
        self._on_behalf_of = on_behalf_of
        self._approval_details = approval_details
        self._notify = notify or _stderr
        self._sleep = sleep
        self._clock = clock

    def describe(self) -> str:
        return "a LumoAuth approval request to the agent's owner"

    def body(self, request: ApprovalRequest) -> Dict[str, Any]:
        """The request body (SPEC §7.5), with ``host`` ``sdk`` and the digest of the call."""
        with_arguments = self._approval_details != "none"
        meta: Dict[str, Any] = {"kind": "tool_call", "host": "sdk", "tool": request.tool}
        if request.server:
            meta["server"] = request.server
        meta.update({
            "capability": request.capability,
            "risk": request.risk,
            "why": request.why[:240],
            "title": request.title[:120],
            "args": list(request.arg_lines) if with_arguments else [],
            "arguments_sha256": request.arguments_sha256,
        })
        body: Dict[str, Any] = {
            "task_id": _task_id(request),
            "reason": (request.description if with_arguments else request.description_without_arguments)[:480],
            "impact": request.impact,
            "expires_in": int(min(max(request.timeout_seconds, 60), 600)),
            "meta": meta,
            "authorization_details": action_details(request.capability, request.call_sha256),
        }
        if self._on_behalf_of:
            body["on_behalf_of"] = self._on_behalf_of
        return body

    def ask(self, request: ApprovalRequest, *, may_remember: bool = False) -> ApprovalAnswer:
        body = self.body(request)
        task_id = str(body.get("task_id") or "")
        try:
            created: ApprovalCreated = self._backend.create_approval(body, traceparent=request.traceparent)
        except (BackendRefused, BackendUnavailable) as exc:
            return ApprovalAnswer(UNAVAILABLE, f"LumoAuth could not take the request ({exc})", self.channel)
        if created.status != "pending" or not created.token:
            return ApprovalAnswer(UNAVAILABLE, created.detail or created.status, self.channel)
        where = ", ".join(created.delivery) if created.delivery else "LumoAuth"
        message = f"LumoAuth Guard: waiting for approval of {request.tool} ({where})."
        if created.approval_url:
            message += f" The owner answers at {created.approval_url}"
        self._notify(message)
        record = {"action_id": created.action_id, "task_id": task_id}
        deadline = self._clock() + request.timeout_seconds
        while True:
            try:
                status = self._backend.approval_status(created.token, traceparent=request.traceparent)
            except BackendRefused as exc:
                return ApprovalAnswer(UNAVAILABLE, f"LumoAuth refused the agent ({exc})", self.channel, created.token, **record)
            except BackendUnavailable:
                status = {}  # not an answer: keep waiting until the time is over
            state = status.get("status") if isinstance(status, Mapping) else None
            if state == "approved":
                return ApprovalAnswer(APPROVED, "", self.channel, created.token, **record)
            if state == "denied":
                return ApprovalAnswer(REFUSED, "", self.channel, created.token, **record)
            if state == "expired":
                return ApprovalAnswer(EXPIRED, "nobody answered in LumoAuth", self.channel, created.token, **record)
            if self._clock() + POLL_SECONDS > deadline:
                return ApprovalAnswer(EXPIRED, "nobody answered in LumoAuth", self.channel, created.token, **record)
            self._sleep(POLL_SECONDS)


def _stderr(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


@dataclass
class Channels:
    """The approvers of one Guard, chosen from the ``approvals`` setting (SPEC §11.7)."""

    setting: str
    host: Optional[Approver]
    lumoauth: Optional[Approver]
    _announced: bool = field(default=False, repr=False)

    def order(self) -> Tuple[Approver, ...]:
        """The approvers to try, in order. An approver that answers ``unavailable`` passes to the next."""
        if self.setting == "off":
            return ()
        if self.setting == "host":
            return (self.host,) if self.host is not None else ()
        if self.setting == "lumoauth":
            return (self.lumoauth,) if self.lumoauth is not None else ()
        # auto: the host's own approval when a person can answer there, else LumoAuth.
        ordered = []
        if self.host is not None and self.host.available():
            ordered.append(self.host)
        if self.lumoauth is not None:
            ordered.append(self.lumoauth)
        return tuple(ordered)

    def describe(self) -> str:
        if self.setting == "off":
            return "approvals are off: a call that needs approval is blocked"
        order = self.order()
        if not order:
            return "no approval channel can reach a person: a call that needs approval is blocked"
        text = order[0].describe()
        if len(order) > 1:
            text += f"; when that is not possible, {order[1].describe()}"
        return text


__all__ = [
    "ApprovalRequest",
    "ApprovalAnswer",
    "Approver",
    "CallbackApprover",
    "TerminalApprover",
    "LumoAuthApprover",
    "Channels",
    "action_details",
    "APPROVED",
    "REFUSED",
    "EXPIRED",
    "UNAVAILABLE",
]
