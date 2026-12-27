"""Push approvals — human sign-off for irreversible agent actions."""

from __future__ import annotations

import dataclasses
import logging
import time
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from lumoauth._canonical import digest_of_call
from lumoauth._http import HttpClient
from lumoauth.approval import (
    EMAIL_FALLBACK_SENT,
    NO_ENROLLED_DEVICE,
    ApprovalRedemption,
    ApprovalResult,
    is_not_delivered,
    not_delivered_error,
)
from lumoauth.errors import (
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthValidationError,
)
from lumoauth.trace import trace_scope

logger = logging.getLogger("lumoauth.approvals")

__all__ = ["ApprovalsResource"]

_VALID_IMPACTS = ("low", "medium", "high", "critical")
#: The most characters of the name of a call: LumoAuth's limit for
#: ``authorization_details.type`` and for ``meta.tool``.
MAX_CALL_NAME_LENGTH = 128
_DETAILS_HINT = (
    "authorization_details must be one object, such as "
    '{"type": "refunds", "actions": ["create"], "amount": "50.00", "currency": "USD"}'
)
#: The statuses that ``request_and_wait`` returns as a value.
_KNOWN_STATUSES = ("approved", "denied", "expired", "pending")


#: How long a request without ``expires_in`` stays open, and the shortest life
#: that LumoAuth gives a request (seconds).
_DEFAULT_EXPIRES_IN_S = 120
_MIN_EXPIRES_IN_S = 60
#: The wait outlasts the request by this much, so that an answer in the last
#: second, or the expiry, is still read.
_EXPIRY_MARGIN_S = 5.0


def _default_timeout_s(expires_in: Optional[int]) -> float:
    return max(expires_in or _DEFAULT_EXPIRES_IN_S, _MIN_EXPIRES_IN_S) + _EXPIRY_MARGIN_S


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _whole(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _object(value: Any) -> Optional[Dict[str, Any]]:
    return dict(value) if isinstance(value, dict) else None


def _bound_to_call(
    call: Any, authorization_details: Optional[Mapping[str, Any]]
) -> Tuple[Optional[Mapping[str, Any]], Optional[str]]:
    """The ``authorization_details`` to send for a request with *call*, and the digest of the call.

    The caller's object is never changed: a copy gets the digest.
    """
    if authorization_details is not None and not isinstance(authorization_details, Mapping):
        raise LumoAuthValidationError(_DETAILS_HINT)
    if call is None:
        return authorization_details, None
    name, digest = digest_of_call(call, max_name_length=MAX_CALL_NAME_LENGTH)
    if authorization_details is None:
        return {"type": name, "call_sha256": digest}, digest
    stated = authorization_details.get("call_sha256")
    if stated is not None and stated != digest:
        raise LumoAuthValidationError(
            "authorization_details.call_sha256 is not the digest of call. "
            "Leave call_sha256 out: the SDK computes it from call."
        )
    details = dict(authorization_details)
    details["call_sha256"] = digest
    return details, digest


def _redeem_members(digest: Optional[str], authorization_details: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    """What ``require`` redeems: the bound call, or else the amount of the caller's facts."""
    details = authorization_details if isinstance(authorization_details, Mapping) else {}
    bound = digest or details.get("call_sha256")
    if isinstance(bound, str) and bound:
        return {"call_sha256": bound}
    return {
        name: details[name]
        for name in ("amount", "currency")
        if isinstance(details.get(name), str) and details[name]
    }


def _result(
    last: Mapping[str, Any], status: str, token: str, task_id: str, created: Optional[Mapping[str, Any]] = None
) -> ApprovalResult:
    approved_by = last.get("approved_by")
    created = created if isinstance(created, Mapping) else {}
    delivery = created.get("delivery")
    max_uses = _whole(last.get("max_uses"))
    return ApprovalResult(
        status=status,
        token=_text(last.get("approval_token")) or token,
        task_id=_text(last.get("task_id")) or task_id,
        impact=_text(last.get("impact")),
        reason=_text(last.get("reason")),
        responded_at=_text(last.get("responded_at")),
        approved_by=dict(approved_by) if isinstance(approved_by, dict) else None,
        delivery=tuple(v for v in delivery if isinstance(v, str)) if isinstance(delivery, list) else (),
        approval_url=_text(created.get("approval_url")),
        max_uses=max_uses if max_uses is not None else _whole(created.get("max_uses")),
        uses_remaining=_whole(last.get("uses_remaining")),
        redeemable_until=_text(last.get("redeemable_until")),
        authorization_details=_object(last.get("authorization_details"))
        or _object(created.get("authorization_details")),
    )


class ApprovalsResource:
    """Create, poll, and await push-approval requests."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def create(
        self,
        *,
        task_id: str,
        reason: str,
        on_behalf_of: Optional[str] = None,
        impact: str = "medium",
        meta: Optional[Mapping[str, Any]] = None,
        authorization_details: Optional[Mapping[str, Any]] = None,
        expires_in: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Create an approval request; returns the server dict.

        When a prompt was sent, the dict has ``approval_token`` and
        ``status`` ``"pending"``; poll it with :meth:`get_status` or
        :meth:`wait`. It also has ``delivery`` (how the person was reached),
        ``approval_url`` (the page where the person answers) and
        ``max_uses``, and ``authorization_details`` as LumoAuth stored them.

        Args:
            on_behalf_of: The person who decides (an e-mail address or a user
                ID). Without it, LumoAuth asks the owner of the agent, and
                the SDK sends no ``on_behalf_of`` member.
            authorization_details: One object that states the action as
                facts: ``type``, ``actions``, ``identifier``, ``amount``,
                ``currency``, ``max_uses``, ``call_sha256``. The SDK sends
                it unchanged. Write an amount as a string, such as
                ``"50.00"``.
            expires_in: Whole seconds that the request stays open.

        When the user has no enrolled push device, LumoAuth emails them a
        plain notice (no approval link) and answers 202. The dict then has
        ``status`` ``"email_fallback_sent"`` and ``approval_token`` ``None``.
        Nothing can be polled, and the approval cannot happen in this call.
        LumoAuth gives the same answer when the user does not exist.

        Raises:
            LumoAuthApprovalNotDeliveredError: 428, with ``reason``
                ``"no_enrolled_device"``: no device, and the email failed.
            LumoAuthPermissionDeniedError: 403, for example
                ``test_token_not_accepted`` for a portal test token.
        """
        status_code, created = self._create(
            task_id=task_id,
            reason=reason,
            on_behalf_of=on_behalf_of,
            impact=impact,
            meta=meta,
            authorization_details=authorization_details,
            expires_in=expires_in,
        )
        if status_code == 202 or is_not_delivered(created):
            created = dict(created) if isinstance(created, dict) else {"status": EMAIL_FALLBACK_SENT}
            created["approval_token"] = None
        return created

    def _create(
        self,
        *,
        task_id: str,
        reason: str,
        on_behalf_of: Optional[str],
        impact: str,
        meta: Optional[Mapping[str, Any]],
        authorization_details: Optional[Mapping[str, Any]] = None,
        expires_in: Optional[int] = None,
    ) -> Tuple[int, Any]:
        """Validate, send the create call and return ``(HTTP status, body)``."""
        if not isinstance(task_id, str) or not task_id:
            raise LumoAuthValidationError("task_id is required")
        if not isinstance(reason, str) or not reason:
            raise LumoAuthValidationError("reason is required")
        if impact not in _VALID_IMPACTS:
            raise LumoAuthValidationError(
                f"invalid impact {impact!r}: use one of {', '.join(_VALID_IMPACTS)}"
            )
        body: Dict[str, Any] = {"task_id": task_id, "reason": reason, "impact": impact}
        if on_behalf_of is not None:
            # Not given means: LumoAuth asks the agent's owner. An empty
            # string is a mistake, and it must not turn into that request.
            if not isinstance(on_behalf_of, str) or not on_behalf_of:
                raise LumoAuthValidationError(
                    "on_behalf_of must be an e-mail address or a user ID. "
                    "Leave it out to ask the owner of the agent."
                )
            body["on_behalf_of"] = on_behalf_of
        if meta:
            body["meta"] = dict(meta)
        if expires_in is not None:
            if isinstance(expires_in, bool) or not isinstance(expires_in, int):
                raise LumoAuthValidationError("expires_in must be a whole number of seconds")
            body["expires_in"] = expires_in
        if authorization_details is not None:
            if not isinstance(authorization_details, Mapping):
                raise LumoAuthValidationError(_DETAILS_HINT)
            # Sent as the caller wrote it: an amount stays a string.
            body["authorization_details"] = dict(authorization_details)
        response = self._http.call("approvals.create", json=body, raw=True)
        if response.status_code == 428:
            raise not_delivered_error(NO_ENROLLED_DEVICE, self._http._parse_body(response), 428)
        # Every other error status raises the usual error class here.
        return response.status_code, self._http._handle(response)

    def get_status(self, token: str) -> Dict[str, Any]:
        """Fetch the current status of an approval request by its token.

        ``approved_by`` is ``{"user_id": "<the user's UUID>"}`` once the
        request is approved, and ``None`` before that. The dict also has
        ``max_uses``, ``uses_remaining`` and ``redeemable_until`` when
        LumoAuth answers them.
        """
        if not token:
            raise LumoAuthValidationError(
                "approval token is required (a 202 email_fallback_sent answer has none)"
            )
        return self._http.call("approvals.status", path_params={"token": token})

    def wait(
        self,
        token: str,
        *,
        poll_interval_s: float = 1.5,
        timeout_s: Optional[float] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> Dict[str, Any]:
        """Poll until the approval resolves or *timeout_s* elapses (default: 125 seconds,
        5 more than a request without ``expires_in`` stays open).

        Returns the last status dict (``status`` stays ``"pending"`` on
        timeout). This call returns a value for every status, so check
        ``status == "approved"`` before you act. :meth:`require` does that
        check for you. A failed status call raises.

        ``sleep`` and ``clock`` replace ``time.sleep`` and ``time.monotonic``
        (tests).
        """
        if not token:
            raise LumoAuthValidationError(
                "approval token is required (a 202 email_fallback_sent answer has none)"
            )
        with trace_scope():
            return self._poll(token, poll_interval_s, timeout_s, sleep, clock)

    def _poll(
        self,
        token: str,
        poll_interval_s: float,
        timeout_s: Optional[float],
        sleep: Optional[Callable[[float], None]],
        clock: Optional[Callable[[], float]],
        expires_in: Optional[int] = None,
    ) -> Dict[str, Any]:
        if timeout_s is None:
            timeout_s = _default_timeout_s(expires_in)
        now = clock or time.monotonic
        deadline = now() + timeout_s
        last: Dict[str, Any] = {"status": "pending"}
        while now() < deadline:
            (sleep or time.sleep)(poll_interval_s)
            answer = self.get_status(token)
            if not isinstance(answer, dict):
                raise LumoAuthValidationError("unexpected approval status response: not an object")
            last = answer
            if last.get("status") != "pending":
                break
        return last

    def _request_and_poll(
        self,
        *,
        task_id: str,
        reason: str,
        on_behalf_of: Optional[str],
        impact: str,
        meta: Optional[Mapping[str, Any]],
        authorization_details: Optional[Mapping[str, Any]],
        expires_in: Optional[int],
        poll_interval_s: float,
        timeout_s: Optional[float],
        sleep: Optional[Callable[[float], None]],
        clock: Optional[Callable[[], float]],
        on_created: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
        """Create the request and poll it. Returns ``(last status answer, approval token, create answer)``."""
        if on_created is not None and not callable(on_created):
            raise LumoAuthValidationError("on_created must be a function that takes the answer of the create call")
        status_code, created = self._create(
            task_id=task_id,
            reason=reason,
            on_behalf_of=on_behalf_of,
            impact=impact,
            meta=meta,
            authorization_details=authorization_details,
            expires_in=expires_in,
        )
        if status_code == 202 or is_not_delivered(created):
            raise not_delivered_error(EMAIL_FALLBACK_SENT, created, status_code)
        token = created.get("approval_token") if isinstance(created, dict) else None
        if not isinstance(token, str) or not token:
            # Never poll with an empty token, and never return.
            raise LumoAuthValidationError("unexpected approval response: no approval_token")
        if on_created is not None:
            on_created(dict(created))
        last = self._poll(token, poll_interval_s, timeout_s, sleep, clock, expires_in)
        return last, token, created

    def request_and_wait(
        self,
        *,
        task_id: str,
        reason: str,
        on_behalf_of: Optional[str] = None,
        impact: str = "medium",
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
        """Create an approval request, wait, and return the outcome as a value.

        The result has the status ``"approved"``, ``"denied"``,
        ``"expired"``, or ``"pending"`` when *timeout_s* seconds passed
        first. This call does not raise for a denial: check
        ``result.approved`` before you act. Use :meth:`require` when the next
        line must run only after an approval.

        ``call`` and ``on_created`` work as in :meth:`require`. This call
        never redeems the approval: call :meth:`redeem` right before the
        action.

        Raises:
            LumoAuthApprovalNotDeliveredError: No prompt reached the person
                (202 ``email_fallback_sent`` or 428 ``no_enrolled_device``).
            LumoAuthValidationError: A bad argument, an answer without an
                approval token, or a status that is not one of the four
                above. No value is returned for a status that the caller
                would have to interpret.
            LumoAuthApiError, LumoAuthNetworkError: A call failed.
        """
        details, _ = _bound_to_call(call, authorization_details)
        with trace_scope():
            last, token, created = self._request_and_poll(
                task_id=task_id,
                reason=reason,
                on_behalf_of=on_behalf_of,
                impact=impact,
                meta=meta,
                authorization_details=details,
                expires_in=expires_in,
                poll_interval_s=poll_interval_s,
                timeout_s=timeout_s,
                sleep=sleep,
                clock=clock,
                on_created=on_created,
            )
        status = last.get("status")
        if not isinstance(status, str) or status not in _KNOWN_STATUSES:
            raise LumoAuthValidationError(
                f"unexpected approval status {status!r}: this SDK version knows "
                f"{', '.join(_KNOWN_STATUSES)}"
            )
        return _result(last, status, token, task_id, created)

    def require(
        self,
        *,
        task_id: str,
        reason: str,
        on_behalf_of: Optional[str] = None,
        impact: str = "medium",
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
        """Create an approval request and return only when a person approved.

        Put this call in front of the action, and pass the call that is
        about to run. The returned result always has the status
        ``"approved"``, and one use of the approval is redeemed. Every other
        outcome raises, so the action does not run::

            arguments = {"to": "cfo@example.com", "subject": "Q4"}
            agent.approvals.require(task_id="email-1", reason="Email the summary",
                                    call={"name": "send_email", "arguments": arguments})
            send_email(**arguments)

        With ``call``, the approval is bound to that one call. The SDK
        computes the digest of the name and the arguments
        (:func:`lumoauth.call_digest`) and sends only the digest. LumoAuth
        then redeems the approval for that digest only, and only once.

        After the approval, this call redeems one use (:meth:`redeem`)
        before it returns. ``result.redemption`` holds the answer. A second
        process that holds the same approval token therefore cannot run the
        action again.

        Args:
            task_id: Your identifier of the action. Not empty.
            reason: The text that the person reads. Not empty.
            on_behalf_of: The person who decides (an e-mail address or a user
                ID). Without it, LumoAuth asks the owner of the agent.
            impact: ``"low"``, ``"medium"``, ``"high"`` or ``"critical"``.
            meta: Details that the prompt shows.
            authorization_details: One object that states the action as
                facts (see :meth:`create`). Without ``call``, the redemption
                states the ``amount`` and the ``currency`` of this object.
            expires_in: Whole seconds that the request stays open.
            call: The one call that the approval is for, as
                ``{"name": ..., "arguments": {...}}``. The name has 1 to 128
                characters. The arguments are a dict, and a call without
                arguments leaves them out. Without ``authorization_details``
                the SDK sends ``{"type": <name>, "call_sha256": <digest>}``.
                With it, the SDK sends a copy that holds the digest.
            redeem: ``False`` switches the redemption off. Use it for an
                approval with ``max_uses`` above 1, and for code that runs
                the action in another process. Call :meth:`redeem` yourself
                right before each run.
            on_created: Called once with the answer of the create call,
                before the wait starts. Use it to show ``approval_url``, the
                page where the person answers.
            poll_interval_s: Seconds between two status calls.
            timeout_s: Seconds to wait for the answer. By default the wait
                lasts 5 seconds longer than the request stays open:
                ``expires_in`` (at least 60) and 5 seconds, or 125 seconds
                without ``expires_in``.
            sleep, clock: Replace ``time.sleep`` and ``time.monotonic`` (tests).

        Raises:
            LumoAuthApprovalDeniedError: The person denied the request. Also
                raised for ``"cancelled"``, for a status that this SDK version
                does not know and for a missing status: an unknown status is
                never an approval. ``result`` holds the last answer.
            LumoAuthApprovalTimeoutError: The request expired, or
                *timeout_s* seconds passed while it was pending.
                ``result.status`` tells the two apart.
            LumoAuthApprovalNotDeliveredError: No push prompt was sent, so
                there is nothing to wait for. ``reason`` is
                ``"email_fallback_sent"`` (202) or ``"no_enrolled_device"``
                (428).
            LumoAuthValidationError: A bad argument, or an answer without an
                approval token.
            LumoAuthTooManyPendingApprovalsError: Too many requests of the
                agent already wait for a person.
            LumoAuthLimitExceededError: A limit rule refused the request or
                the redemption.
            LumoAuthApiError, LumoAuthNetworkError: A call failed, or
                LumoAuth refused the redemption (``code`` is then
                ``grant_used``, ``call_mismatch``, ``amount_mismatch``,
                ``grant_not_active`` and so on). The SDK does not turn a
                failed call into a result, and it does not ask for a new
                approval by itself.
        """
        details, digest = _bound_to_call(call, authorization_details)
        with trace_scope():
            last, token, created = self._request_and_poll(
                task_id=task_id,
                reason=reason,
                on_behalf_of=on_behalf_of,
                impact=impact,
                meta=meta,
                authorization_details=details,
                expires_in=expires_in,
                poll_interval_s=poll_interval_s,
                timeout_s=timeout_s,
                sleep=sleep,
                clock=clock,
                on_created=on_created,
            )
            status = last.get("status")
            if status == "approved":
                approved = _result(last, "approved", token, task_id, created)
                if redeem is False:
                    return approved
                # One use is counted before the caller gets the result. A
                # refused or failed redemption raises: the action does not run.
                redemption = self.redeem(approved.token, **_redeem_members(digest, authorization_details))
                return dataclasses.replace(
                    approved,
                    redemption=redemption,
                    max_uses=redemption.max_uses if redemption.max_uses is not None else approved.max_uses,
                    uses_remaining=(
                        redemption.uses_remaining
                        if redemption.uses_remaining is not None
                        else approved.uses_remaining
                    ),
                )
        result = _result(last, status if isinstance(status, str) else "", token, task_id, created)
        if status == "denied":
            raise LumoAuthApprovalDeniedError(
                "The approver denied the request. The action was not approved.", result
            )
        if status == "expired":
            raise LumoAuthApprovalTimeoutError(
                "The approval request expired before a person answered.", result
            )
        if status == "pending":
            raise LumoAuthApprovalTimeoutError(
                f"No person answered within {timeout_s:g} seconds. The request is still pending.",
                result,
            )
        raise LumoAuthApprovalDeniedError(
            f"The approval has the status {status!r}, which is not 'approved'. "
            "The action was not approved.",
            result,
        )

    def redeem(
        self,
        token: str,
        *,
        call: Optional[Dict[str, Any]] = None,
        call_sha256: Optional[str] = None,
        amount: Optional[str] = None,
        currency: Optional[str] = None,
    ) -> ApprovalRedemption:
        """Redeem one use of an approved request, right before the action.

        LumoAuth compares what the agent is about to do with the approved
        facts and counts the use. The call returns only when LumoAuth
        answered that the use was redeemed. Every other answer raises, so
        the action does not run.

        :meth:`require` redeems one use by itself. Call this method when you
        switched that off with ``redeem=False``: for an approval with more
        than one use, or when another process runs the action::

            approval = agent.approvals.require(task_id="refunds-batch-7", reason="Three refunds of 20.00 USD",
                                               authorization_details={"type": "refunds", "actions": ["create"],
                                                                      "amount": "20.00", "currency": "USD",
                                                                      "max_uses": 3},
                                               redeem=False)
            for order in orders:
                agent.approvals.redeem(approval.token, amount="20.00", currency="USD")
                create_refund(order)

        The SDK never repeats this call, because a second call spends a
        second use. Do not repeat it yourself after an error that may have
        reached LumoAuth.

        Args:
            token: The approval token (``approval.token``).
            call: The call that is about to run, as
                ``{"name": ..., "arguments": {...}}``, when the approval is
                bound to a call. The SDK sends its digest.
            call_sha256: The digest of that call, when you computed it
                yourself with :func:`lumoauth.call_digest`.
            amount: The amount of this use as a string, such as ``"20.00"``.
                A number is refused, because a number has more than one
                spelling.
            currency: The currency of the amount.

        Raises:
            LumoAuthValidationError: An empty token or an amount that is not
                a string. No request is sent.
            LumoAuthApprovalDeniedError: LumoAuth answered without
                ``redeemed: true``.
            LumoAuthApiError: An error answer. ``code`` is ``not_approved``,
                ``call_mismatch``, ``amount_mismatch``, ``grant_used``,
                ``grant_not_active``, ``call_required`` or
                ``amount_required``.
            LumoAuthLimitExceededError: A limit rule refused the use
                (``limit_exceeded``). It is a ``LumoAuthRateLimitError``.
            LumoAuthNetworkError: LumoAuth could not be reached.
        """
        if not isinstance(token, str) or not token:
            raise LumoAuthValidationError("approval token is required: pass approval.token")
        if call is not None:
            _, digest = digest_of_call(call)
            if call_sha256 is not None and call_sha256 != digest:
                raise LumoAuthValidationError("call_sha256 is not the digest of call. Pass one of the two.")
            call_sha256 = digest
        body: Dict[str, Any] = {}
        for name, value in (("call_sha256", call_sha256), ("amount", amount), ("currency", currency)):
            if value is None:
                continue
            if not isinstance(value, str) or not value:
                hint = ' Write an amount as a string, such as "20.00".' if name == "amount" else ""
                raise LumoAuthValidationError(f"{name} must be a non-empty string.{hint}")
            body[name] = value
        response = self._http.call("approvals.redeem", path_params={"token": token}, json=body, raw=True)
        if not 200 <= response.status_code < 300:
            self._http._handle(response)  # raises the error class of the answer
        answer = self._http._parse_body(response)
        if response.status_code != 200 or not isinstance(answer, dict) or answer.get("redeemed") is not True:
            raise LumoAuthApprovalDeniedError(
                "LumoAuth did not confirm the redemption. The action must not run."
            )
        return ApprovalRedemption(
            use=_whole(answer.get("use")),
            max_uses=_whole(answer.get("max_uses")),
            uses_remaining=_whole(answer.get("uses_remaining")),
            expires_at=_text(answer.get("expires_at")),
            authorization_details=_object(answer.get("authorization_details")),
            call_sha256=_text(answer.get("call_sha256")),
            amount=_text(answer.get("amount")),
            currency=_text(answer.get("currency")),
            raw=dict(answer),
        )
