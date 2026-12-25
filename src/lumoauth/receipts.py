"""Tool-call receipts: tell LumoAuth which tool calls an agent made.

A receipt says which tool was called, how the call was decided and how it
ended. LumoAuth writes one audit entry for each receipt. A receipt never
holds the arguments or the result of a call: it can hold the SHA-256 digest
of the arguments, which :func:`arguments_sha256` computes on this machine.

The SDK sends receipts only when you call
:meth:`lumoauth.LumoAuthAgent.report_tool_calls`. Nothing is reported by
default.
"""

from __future__ import annotations

import datetime
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from lumoauth._canonical import NoJsonForm, canonical_json
from lumoauth.errors import LumoAuthValidationError
from lumoauth.trace import normalize_traceparent

__all__ = ["ToolCallReceipt", "arguments_sha256", "TOOL_CALL_DECISIONS", "TOOL_CALL_OUTCOMES"]

#: How a tool call was decided.
TOOL_CALL_DECISIONS = ("allowed", "approved", "denied", "refused", "expired", "blocked")
#: How a tool call ended.
TOOL_CALL_OUTCOMES = ("succeeded", "failed", "not_run")
#: Decisions after which the call did not run.
_NOT_RUN = ("denied", "refused", "expired", "blocked")
#: Receipts in one request.
MAX_RECEIPTS_PER_REQUEST = 50

_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_DURATION_MS = 86_400_000
_MAX_TOOL_LENGTH = 200
_UNSERIALIZABLE = '"[unserializable]"'
_FIELDS = (
    "tool", "server_id", "decision", "outcome", "duration_ms",
    "arguments_sha256", "audit_id", "occurred_at", "error_code",
    "action_id", "task_id", "traceparent",
)
_AUDIT_ID = re.compile(r"[0-9a-f]{16}")
_ACTION_ID = re.compile(r"act_[0-9a-f]{24}")
_TASK_ID = re.compile(r"[A-Za-z0-9_.:-]{1,100}")
_ERROR_CODE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
#: Member -> (its format, what the error message says). A message never repeats the value.
_FORMATS = {
    "audit_id": (_AUDIT_ID, "must be the audit_id of an Ask answer: 16 lower-case hex characters"),
    "action_id": (_ACTION_ID, "must be the action_id of a LumoAuth decision: act_ and 24 lower-case hex characters"),
    "task_id": (_TASK_ID, "must be 1 to 100 letters, digits, '_', '.', ':' or '-'"),
    "error_code": (
        _ERROR_CODE,
        "must be a short code of 1 to 64 letters, digits, '_', '.', ':' or '-', and never an error message",
    ),
}


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_arguments(arguments: Any) -> str:
    """The canonical JSON text of a tool call's arguments.

    Object keys are sorted, the text has no white space, and strings and
    numbers are written as ECMAScript's ``JSON.stringify`` writes them, so
    every LumoAuth SDK gives the same text. Absent arguments count as ``{}``.
    A value without a JSON form gives the text ``"[unserializable]"``.
    """
    if arguments is None:
        return "{}"
    try:
        # The SDK's one canonical JSON routine: lumoauth.call_digest uses it too.
        return canonical_json(arguments)
    except NoJsonForm:
        return _UNSERIALIZABLE


def arguments_sha256(arguments: Any) -> str:
    """The hex SHA-256 digest of the canonical JSON of a tool call's arguments.

    The arguments stay on this machine. Put the digest in a receipt, so that
    two calls with the same arguments can be matched in the audit log.
    """
    return hashlib.sha256(canonical_arguments(arguments).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ToolCallReceipt:
    """One tool call of an agent. It has no member for arguments or results.

    Args:
        tool: The tool's name, at most 200 characters.
        decision: ``allowed``, ``approved``, ``denied``, ``refused``,
            ``expired`` or ``blocked``.
        server_id: The MCP server or the tool group of the tool.
        outcome: ``succeeded``, ``failed`` or ``not_run``. For a decision
            after which the call did not run, the SDK sends ``not_run``.
        duration_ms: A whole number of milliseconds.
        arguments_sha256: The result of :func:`arguments_sha256`.
        audit_id: The ``audit_id`` of the Ask answer that decided the call.
        occurred_at: RFC 3339 time in UTC. Default: the time at which the
            receipt was created.
        error_code: A short code for a failed call: 1 to 64 letters, digits,
            ``_``, ``.``, ``:`` or ``-``. Never an error message.
        action_id: The ``action_id`` of the LumoAuth decision that the call
            ran under: ``act_`` and 24 lower-case hex characters.
        task_id: The task that the call belongs to.
        traceparent: The W3C ``traceparent`` of this one call, for a report
            that is sent later or in a batch.

    ``audit_id`` is 16 lower-case hex characters, as an Ask answer gives it.
    """

    tool: str
    decision: str
    server_id: Optional[str] = None
    outcome: Optional[str] = None
    duration_ms: Optional[int] = None
    arguments_sha256: Optional[str] = None
    audit_id: Optional[str] = None
    occurred_at: Union[str, datetime.datetime, None] = field(default_factory=_now)
    error_code: Optional[str] = None
    action_id: Optional[str] = None
    task_id: Optional[str] = None
    traceparent: Optional[str] = None

    @classmethod
    def for_call(cls, tool: str, decision: str, *, arguments: Any = None, **fields: Any) -> "ToolCallReceipt":
        """A receipt with the digest of *arguments*. The arguments are not kept."""
        if "arguments_sha256" in fields:
            raise LumoAuthValidationError("pass arguments or arguments_sha256, not both")
        return cls(tool=tool, decision=decision, arguments_sha256=arguments_sha256(arguments), **fields)

    def to_json(self) -> Dict[str, Any]:
        """The receipt as LumoAuth takes it. Raises ``LumoAuthValidationError`` for a bad value."""
        return _receipt_json({name: getattr(self, name) for name in _FIELDS})


def _receipt_json(values: Mapping[str, Any]) -> Dict[str, Any]:
    tool = values.get("tool")
    if not isinstance(tool, str) or not tool.strip():
        raise LumoAuthValidationError("a tool-call receipt needs the name of the tool")
    if len(tool) > _MAX_TOOL_LENGTH:
        raise LumoAuthValidationError(f"the tool name of a receipt has at most {_MAX_TOOL_LENGTH} characters")
    decision = values.get("decision")
    if decision not in TOOL_CALL_DECISIONS:
        raise LumoAuthValidationError(
            f"the decision of a receipt must be one of {', '.join(TOOL_CALL_DECISIONS)}"
        )
    outcome = values.get("outcome")
    if outcome is not None and outcome not in TOOL_CALL_OUTCOMES:
        raise LumoAuthValidationError(f"the outcome of a receipt must be one of {', '.join(TOOL_CALL_OUTCOMES)}")
    if decision in _NOT_RUN:
        if outcome in ("succeeded", "failed"):
            raise LumoAuthValidationError(
                f"a call with the decision {decision!r} did not run: its outcome is 'not_run'"
            )
        outcome = "not_run"
    duration = values.get("duration_ms")
    if duration is not None and (
        isinstance(duration, bool) or not isinstance(duration, int) or not 0 <= duration <= _MAX_DURATION_MS
    ):
        raise LumoAuthValidationError(
            f"duration_ms of a receipt must be a whole number from 0 to {_MAX_DURATION_MS}"
        )
    digest = values.get("arguments_sha256")
    if digest is not None and (not isinstance(digest, str) or _SHA256.fullmatch(digest) is None):
        raise LumoAuthValidationError(
            "arguments_sha256 of a receipt must be 64 lower-case hex characters: use arguments_sha256(arguments)"
        )
    occurred_at = values.get("occurred_at")
    if isinstance(occurred_at, datetime.datetime):
        if occurred_at.tzinfo is None:
            raise LumoAuthValidationError("occurred_at of a receipt needs a time zone")
        occurred_at = occurred_at.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    elif occurred_at is None:
        occurred_at = _now()
    elif not isinstance(occurred_at, str) or not occurred_at:
        raise LumoAuthValidationError("occurred_at of a receipt must be an RFC 3339 time in UTC")
    result: Dict[str, Any] = {"tool": tool}
    for name, value in (
        ("server_id", values.get("server_id")),
        ("decision", decision),
        ("outcome", outcome),
        ("duration_ms", duration),
        ("arguments_sha256", digest),
        ("audit_id", values.get("audit_id")),
        ("occurred_at", occurred_at),
        ("error_code", values.get("error_code")),
        ("action_id", values.get("action_id")),
        ("task_id", values.get("task_id")),
        ("traceparent", values.get("traceparent")),
    ):
        if value is None:
            continue  # no member for an absent value
        if name == "server_id" and (not isinstance(value, str) or not value):
            raise LumoAuthValidationError("server_id of a receipt must be a non-empty string")
        if name in _FORMATS:
            pattern, rule = _FORMATS[name]
            if not isinstance(value, str) or pattern.fullmatch(value) is None:
                raise LumoAuthValidationError(f"{name} of a receipt {rule}")
        if name == "traceparent":
            value = normalize_traceparent(value)
            if value is None:
                raise LumoAuthValidationError("traceparent of a receipt must be a valid W3C traceparent")
        result[name] = value
    return result


def receipt_json(receipt: Union[ToolCallReceipt, Mapping[str, Any]]) -> Dict[str, Any]:
    """One receipt of the request body, from a :class:`ToolCallReceipt` or a mapping.

    A mapping may hold ``arguments`` in place of ``arguments_sha256``: the
    SDK computes the digest and does not send the arguments. Any other member
    that is not a field of a receipt is refused, so that no result or message
    is sent by mistake.
    """
    if isinstance(receipt, ToolCallReceipt):
        return receipt.to_json()
    if not isinstance(receipt, Mapping):
        raise LumoAuthValidationError("a receipt is a ToolCallReceipt or a mapping with its fields")
    values = dict(receipt)
    unknown = sorted(str(name) for name in values if name not in _FIELDS and name != "arguments")
    if unknown:
        raise LumoAuthValidationError(
            f"a receipt has no member {unknown[0]!r}. Its members are: {', '.join(_FIELDS)}"
        )
    if "arguments" in values:
        if values.get("arguments_sha256") is not None:
            raise LumoAuthValidationError("pass arguments or arguments_sha256 in a receipt, not both")
        values["arguments_sha256"] = arguments_sha256(values.pop("arguments"))
    return _receipt_json(values)


def receipt_chunks(calls: Sequence[Union[ToolCallReceipt, Mapping[str, Any]]]) -> List[List[Dict[str, Any]]]:
    """Every receipt checked, in lists of at most 50. Raises before any request."""
    if isinstance(calls, (ToolCallReceipt, Mapping)):
        calls = [calls]
    items = [receipt_json(call) for call in calls]
    return [items[i : i + MAX_RECEIPTS_PER_REQUEST] for i in range(0, len(items), MAX_RECEIPTS_PER_REQUEST)]
