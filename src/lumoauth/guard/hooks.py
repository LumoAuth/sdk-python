"""The two places where the Guard hands a call over to LumoAuth.

1. :func:`redeem_approved_call` runs after a person approved a call through
   LumoAuth and before the tool runs. It uses the approval for the exact
   call, once (``POST /agents/me/approvals/{token}/redeem``).

2. :func:`report_outcome` builds the report of one decided call for LumoAuth's
   signed action record (``POST /agents/me/tool-calls``,
   ``sdk-contract/vectors/tool-call-receipts.json``). The Guard calls it for
   every call that it decided, and only when ``receipts`` is on.

One trace id joins what LumoAuth records for one call: the approval request,
the person's answer, the redemption and the reported outcome. The Guard sends
the ``traceparent`` of the call on each of these requests, and in the report.

The TypeScript Guard has the same two functions in ``guard/hooks.ts``.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from lumoauth.trace import is_valid_traceparent

from ._core.canonical import arguments_sha256
from .backend import Backend, BackendRefused, BackendUnavailable


#: What a refused redemption means, by the code of LumoAuth's answer.
REDEEM_REFUSALS = {
    "grant_used": "this approval was already used for a call",
    "call_mismatch": "the call is not the call that the person approved",
    "not_approved": "the approval is not approved: the person refused it, or nobody answered",
    "grant_not_active": "the approval was not used in time after the person approved it",
    "not_found": "LumoAuth has no such approval for this agent",
    "limit_exceeded": "a limit rule of the organization refuses this use",
    "rate_limited": "LumoAuth received too many requests",
    "temporarily_unavailable": "LumoAuth could not record the use",
    "amount_mismatch": "the amount is not the amount that the person approved",
    "call_required": "LumoAuth needs the digest of the call",
}


def redeem_approved_call(
    backend: Optional[Backend],
    approval_token: str,
    call_sha256: str,
    *,
    traceparent: Optional[str] = None,
    record: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Use a LumoAuth approval for one exact call. Returns None when the call may run.

    Otherwise returns the reason as text, and the call does not run. The text
    names the case and ends with LumoAuth's code, for example
    ``this approval was already used for a call (grant_used)``.

    ``POST /orgs/{org}/api/v1/agents/me/approvals/{approval_token}/redeem``
    with ``{"call_sha256": "<64 hex>"}``. The tool runs ONLY after the answer
    ``200`` with ``"redeemed": true``. Every other answer stops the call: a
    refusal with ``"redeemed": false`` (``call_mismatch``, ``grant_used``,
    ``not_approved``, ``grant_not_active``, ``limit_exceeded``, ...), any
    other status, and every transport failure.

    ``record``, when given, receives ``action_id``: the id of LumoAuth's
    record of the redemption, for the report of the call.
    """
    if backend is None:
        return "LumoAuth is not configured"
    try:
        answer = backend.redeem_approval(approval_token, call_sha256, traceparent=traceparent)
    except BackendRefused as exc:
        return f"LumoAuth refused the agent ({exc})"
    except BackendUnavailable as exc:
        return f"LumoAuth could not record the use of the approval ({exc})"
    if record is not None and isinstance(answer.get("action_id"), str):
        record["action_id"] = answer["action_id"]
    status = answer.get("http_status")
    if status == 200 and answer.get("redeemed") is True:
        return None
    error = answer.get("error")
    if isinstance(error, str) and error:
        return f"{REDEEM_REFUSALS.get(error, 'LumoAuth refused the use of the approval')} ({error})"
    if status == 200:
        return "LumoAuth did not confirm the use of the approval (HTTP 200 without redeemed: true)"
    return f"LumoAuth did not release the approval (HTTP {status})"


_ERROR_CODE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_TASK_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,100}$")
_ACTION_ID = re.compile(r"^act_[0-9a-f]{24}$")


def report_outcome(
    guard: Any,
    classification: Any,
    *,
    decision: str,
    arguments: Any,
    outcome: Optional[str] = None,
    duration_ms: Optional[int] = None,
    error_code: Optional[str] = None,
    traceparent: Optional[str] = None,
    action_id: Optional[str] = None,
    task_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """The report of one decided call, or None when ``receipts`` is off.

    One report holds: the tool's name and its MCP server, the decision
    (``allowed``, ``approved``, ``denied``, ``refused``, ``expired``,
    ``blocked``), the outcome (``succeeded``, ``failed``, ``not_run``), the
    duration, the SHA-256 digest of the arguments, and a short code. For a
    call that did not run the code is the Guard's reason code, such as
    ``not_granted``; for a call that failed it names the kind of error.

    It never holds the arguments or the result: the contract has no member
    for them. ``traceparent`` is the trace of the call. ``action_id`` names
    LumoAuth's own record that the call ran under (the approval), and
    ``task_id`` is the task id of that approval request.
    """
    if not guard.settings.receipts or guard._backend is None:
        return None
    receipt: Dict[str, Any] = {
        "tool": classification.tool or "unknown",
        "decision": decision,
        "occurred_at": _now_utc(),
        "arguments_sha256": arguments_sha256(arguments),
    }
    if classification.server:
        receipt["server_id"] = classification.server
    if outcome:
        receipt["outcome"] = outcome
    if duration_ms is not None:
        receipt["duration_ms"] = min(max(int(duration_ms), 0), 86400000)
    if error_code and _ERROR_CODE.match(error_code):
        receipt["error_code"] = error_code
    if traceparent and is_valid_traceparent(traceparent):
        receipt["traceparent"] = traceparent
    if action_id and _ACTION_ID.match(action_id):
        receipt["action_id"] = action_id
    if task_id and _TASK_ID.match(task_id):
        receipt["task_id"] = task_id
    return receipt


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
