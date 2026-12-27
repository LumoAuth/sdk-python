"""Approval by a person before an agent acts.

The agent calls ``require_approval(...)`` in front of an action that cannot
be undone. LumoAuth sends a prompt to the person's phone with the reason and
the details. The call returns only when the person approved. Every other
outcome raises, so the line after the call runs only after an approval::

    from lumoauth import LumoAuthAgent, require_approval

    agent = LumoAuthAgent()

    arguments = {"vendor": "INV-7741", "amount": "4500.00", "currency": "USD"}
    require_approval(
        agent,
        task_id="wire-2026-05-07-001",
        reason="Wire $4,500 to vendor INV-7741",
        call={"name": "send_wire", "arguments": arguments},
        impact="high",
        on_behalf_of="ada@acme.com",
    )
    send_wire(**arguments)   # runs only after an approval

With ``call``, the approval is valid for that name and those arguments only.
The SDK sends the digest of the call, never the arguments. After the approval
it redeems one use at LumoAuth and returns only then, so a second redemption
of the same approval is refused. Pass ``redeem=False`` to redeem yourself
with ``agent.approvals.redeem()``.

Without ``on_behalf_of``, LumoAuth asks the owner of the agent.

What ``require_approval`` raises:

- :class:`~lumoauth.errors.LumoAuthApiError` with the code ``grant_used``,
  ``call_mismatch``, ``amount_mismatch`` or ``grant_not_active``: the person
  approved, and LumoAuth refused the redemption.
- :class:`~lumoauth.errors.LumoAuthLimitExceededError` and
  :class:`~lumoauth.errors.LumoAuthTooManyPendingApprovalsError`: a limit
  rule refused the request, or too many requests of the agent wait already.
- :class:`~lumoauth.errors.LumoAuthApprovalDeniedError`: the person denied
  the request, or the answer has a status that this SDK version does not know.
- :class:`~lumoauth.errors.LumoAuthApprovalTimeoutError`: the request
  expired, or the wait ended while the request was still pending.
- :class:`~lumoauth.errors.LumoAuthApprovalNotDeliveredError`: no prompt
  reached the person. Its ``reason`` is ``"email_fallback_sent"`` (HTTP 202)
  or ``"no_enrolled_device"`` (HTTP 428).
- The usual error classes for a failed call, such as
  :class:`~lumoauth.errors.LumoAuthPermissionDeniedError` or
  :class:`~lumoauth.errors.LumoAuthNetworkError`.

Use :func:`request_approval_and_wait` when you want the outcome as a value.
It never redeems, so redeem right before the action::

    outcome = request_approval_and_wait(agent, task_id=..., reason=..., call=call)
    if outcome.approved:
        agent.approvals.redeem(outcome.token, call=call)   # raises unless redeemed
        ...
    else:
        log.info("not approved: %s", outcome.status)   # denied, expired or pending
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Literal, Mapping, Optional, Tuple
import time  # noqa: F401  (kept as a module attribute: tests replace time.sleep here)

from lumoauth.errors import (
    LumoAuthApprovalNotDeliveredError,
    LumoAuthConfigError,
)

__all__ = [
    "ApprovalImpact",
    "ApprovalRedemption",
    "ApprovalResult",
    "ApprovalStatus",
    "require_approval",
    "request_approval_and_wait",
]

ApprovalImpact = Literal["low", "medium", "high", "critical"]
ApprovalStatus = Literal["pending", "approved", "denied", "expired"]

#: Status of a 202 answer to the create call: no push prompt was sent.
EMAIL_FALLBACK_SENT = "email_fallback_sent"
#: Error code of a 428 answer: no device, and the email notice failed.
NO_ENROLLED_DEVICE = "no_enrolled_device"


def is_not_delivered(created: Any) -> bool:
    """True when a create response is the 202 ``email_fallback_sent`` answer."""
    return isinstance(created, dict) and created.get("status") == EMAIL_FALLBACK_SENT


def not_delivered_error(
    reason: str, body: Any = None, status_code: Optional[int] = None
) -> LumoAuthApprovalNotDeliveredError:
    """Build the error for a 202 ``email_fallback_sent`` or a 428 answer."""
    body_dict = body if isinstance(body, dict) else {}
    message = body_dict.get("message")
    if not isinstance(message, str) or not message:
        message = (
            "No push prompt was sent: the user has no enrolled device. "
            "LumoAuth emailed them a notice instead."
            if reason == EMAIL_FALLBACK_SENT
            else "No push prompt was sent: the user has no enrolled device."
        )
    task_id = body_dict.get("task_id")
    return LumoAuthApprovalNotDeliveredError(
        message,
        reason=reason,
        task_id=task_id if isinstance(task_id, str) else None,
        status_code=status_code,
        body=body,
    )


@dataclass(frozen=True)
class ApprovalRedemption:
    """One redeemed use of an approval: the answer of ``approvals.redeem``.

    The SDK returns one only after LumoAuth answered ``redeemed: true``.
    ``use`` is the number of this use, ``uses_remaining`` the number left,
    and ``expires_at`` the time until which the approval can be redeemed.
    ``call_sha256``, ``amount`` and ``currency`` are the values that LumoAuth
    compared with the approved facts.
    """

    use: Optional[int] = None
    max_uses: Optional[int] = None
    uses_remaining: Optional[int] = None
    expires_at: Optional[str] = None
    authorization_details: Optional[Dict[str, Any]] = None
    call_sha256: Optional[str] = None
    amount: Optional[str] = None
    currency: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)


@dataclass(frozen=True)
class ApprovalResult:
    """The last status of an approval request.

    ``require`` returns one only for the status ``"approved"``.
    ``request_and_wait`` returns one for ``"approved"``, ``"denied"``,
    ``"expired"`` and ``"pending"`` (the wait ended first): check
    :attr:`approved` before you act.

    ``approved_by`` is ``{"user_id": "<the user's UUID>"}`` when the status
    is ``"approved"`` and ``None`` otherwise. The ID is a string. LumoAuth
    does not return the approver's email.

    ``delivery`` (such as ``("inbox", "push")``), ``approval_url`` (the page
    where the person answers), ``max_uses`` and ``authorization_details`` (the
    facts as LumoAuth stored them) come from the answer that created the
    request. ``uses_remaining`` and ``redeemable_until`` come from the last
    status. Each is empty when LumoAuth did not answer it.

    ``redemption`` is the use that ``require`` redeemed before it returned,
    and ``uses_remaining`` is then the number that is left after it.
    ``redemption`` is ``None`` for ``require(..., redeem=False)`` and for
    ``request_and_wait``, which never redeems.
    """

    status: str
    token: str
    task_id: str
    impact: Optional[str]
    reason: Optional[str]
    responded_at: Optional[str]
    approved_by: Optional[Dict[str, Any]]
    delivery: Tuple[str, ...] = ()
    approval_url: Optional[str] = None
    max_uses: Optional[int] = None
    uses_remaining: Optional[int] = None
    redeemable_until: Optional[str] = None
    authorization_details: Optional[Dict[str, Any]] = None
    redemption: Optional[ApprovalRedemption] = None

    @property
    def approved(self) -> bool:
        """``True`` only for the exact status ``"approved"``."""
        return self.status == "approved"


def _approvals_of(agent: Any) -> Any:
    """The ``approvals`` namespace that sends requests as *agent*."""
    from lumoauth.resources.approvals import ApprovalsResource

    approvals = getattr(agent, "approvals", None)
    if isinstance(approvals, ApprovalsResource):
        return approvals

    # Any object with a base URL, an organization and an access token.
    on_custom_domain = bool(getattr(agent, "custom_domain", None))
    org_id = getattr(agent, "org_id", None)
    if not org_id and not on_custom_domain:
        raise LumoAuthConfigError(
            "The agent has no organization. Pass org_id to the agent, or set LUMOAUTH_ORG_ID."
        )
    from lumoauth._http import HttpClient
    from lumoauth.dpop import signer_for_token

    http = HttpClient(
        getattr(agent, "base_url", ""),
        org_id=org_id or None,
        verify_tls=getattr(agent, "_verify_tls", True),
        custom_domain=getattr(agent, "custom_domain", None),
        traceparent_provider=getattr(agent, "traceparent_provider", None),
    )

    def bearer() -> str:
        ensure = getattr(agent, "ensure_authenticated", None)
        if callable(ensure):
            ensure()
        token = getattr(agent, "access_token", None)
        if not token:
            raise LumoAuthConfigError("The agent has no access token. Sign the agent in first.")
        # A token that is bound to a DPoP key goes out with a proof.
        http.dpop = signer_for_token(agent, token)
        return token

    http.token_provider = bearer
    return ApprovalsResource(http)


def require_approval(
    agent: Any,
    *,
    task_id: str,
    reason: str,
    on_behalf_of: Optional[str] = None,
    impact: ApprovalImpact = "medium",
    meta: Optional[Mapping[str, Any]] = None,
    authorization_details: Optional[Mapping[str, Any]] = None,
    expires_in: Optional[int] = None,
    call: Optional[Dict[str, Any]] = None,
    redeem: bool = True,
    on_created: Optional[Callable[[Dict[str, Any]], None]] = None,
    poll_interval_s: float = 1.5,
    timeout_s: Optional[float] = None,
    sleep: Optional[Callable[[float], None]] = None,
    clock: Optional[Callable[[], float]] = None,
) -> ApprovalResult:
    """Ask a person to approve an action, and return only when they approved.

    ``agent`` is a :class:`~lumoauth.LumoAuthAgent`. The call is the same as
    ``agent.approvals.require(...)``: see
    :meth:`lumoauth.resources.approvals.ApprovalsResource.require` for the
    arguments and for every error. The returned result always has the status
    ``"approved"``. A denial, an expiry, a wait that ended and a failed call
    raise, so the code after this call does not run.

    Without ``on_behalf_of``, LumoAuth asks the owner of the agent.
    ``authorization_details`` states the action as facts, and ``expires_in``
    is the number of seconds that the request stays open. Without
    ``timeout_s``, the wait lasts 5 seconds longer than that.

    ``call`` is the one call that the approval is for, as
    ``{"name": ..., "arguments": {...}}``. The SDK sends its digest, and the
    approval is then redeemable for that call only. After the approval, this
    call redeems one use before it returns, and ``result.redemption`` holds
    the answer. ``redeem=False`` switches the redemption off: call
    ``agent.approvals.redeem(approval.token, ...)`` yourself right before
    each run. ``on_created`` is called once with the answer of the create
    call, which holds ``approval_url``.

    Raises:
        LumoAuthApprovalDeniedError: The person denied, or the status is unknown.
        LumoAuthApprovalTimeoutError: The request expired, or ``timeout_s``
            seconds passed while it was pending.
        LumoAuthApprovalNotDeliveredError: No prompt reached the person.
        LumoAuthApiError, LumoAuthNetworkError: A call failed, or LumoAuth
            refused the redemption.
    """
    return _approvals_of(agent).require(
        task_id=task_id,
        reason=reason,
        on_behalf_of=on_behalf_of,
        impact=impact,
        meta=meta,
        authorization_details=authorization_details,
        expires_in=expires_in,
        call=call,
        redeem=redeem,
        on_created=on_created,
        poll_interval_s=poll_interval_s,
        timeout_s=timeout_s,
        sleep=sleep,
        clock=clock,
    )


def request_approval_and_wait(
    agent: Any,
    *,
    task_id: str,
    reason: str,
    on_behalf_of: Optional[str] = None,
    impact: ApprovalImpact = "medium",
    meta: Optional[Mapping[str, Any]] = None,
    authorization_details: Optional[Mapping[str, Any]] = None,
    expires_in: Optional[int] = None,
    call: Optional[Dict[str, Any]] = None,
    on_created: Optional[Callable[[Dict[str, Any]], None]] = None,
    poll_interval_s: float = 1.5,
    timeout_s: Optional[float] = None,
    sleep: Optional[Callable[[float], None]] = None,
    clock: Optional[Callable[[], float]] = None,
) -> ApprovalResult:
    """Ask a person to approve an action, and return the outcome as a value.

    The same as ``agent.approvals.request_and_wait(...)``. The result has the
    status ``"approved"``, ``"denied"``, ``"expired"`` or ``"pending"`` (the
    wait ended first). Check ``result.approved`` before you act: this call
    does not raise for a denial. It raises for everything that is not one of
    these four outcomes, as :func:`require_approval` does.

    ``call`` binds the approval to one call, as in :func:`require_approval`.
    This call never redeems the approval: call
    ``agent.approvals.redeem(result.token, call=...)`` right before the
    action.
    """
    return _approvals_of(agent).request_and_wait(
        task_id=task_id,
        reason=reason,
        on_behalf_of=on_behalf_of,
        impact=impact,
        meta=meta,
        authorization_details=authorization_details,
        expires_in=expires_in,
        call=call,
        on_created=on_created,
        poll_interval_s=poll_interval_s,
        timeout_s=timeout_s,
        sleep=sleep,
        clock=clock,
    )
