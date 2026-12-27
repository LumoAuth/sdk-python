"""JIT permission endpoints — ephemeral tasks and RFC 9396 requests.

The ergonomic context-manager wrapper lives in
:class:`lumoauth.jit.JITContext`; this resource exposes the raw endpoint
operations it delegates to.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

from lumoauth._canonical import digest_of_call, is_call_digest
from lumoauth._http import HttpClient
from lumoauth.errors import LumoAuthApprovalDeniedError, LumoAuthValidationError

logger = logging.getLogger("lumoauth.jit")

__all__ = ["JitRedemption", "JitResource"]

_TOKEN_TEXT = re.compile(r"[\x21-\x7e]+")
_CURRENCY = re.compile(r"[A-Z]{3}")


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _whole(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


@dataclass(frozen=True)
class JitRedemption:
    """One redeemed use of a JIT grant: the answer of ``jit.redeem``.

    The SDK returns one only after LumoAuth answered 200 with
    ``redeemed: true``. ``use`` is the number of this use, counted from 1.
    ``max_uses`` and ``uses_remaining`` are ``None`` for a grant without a
    use count. ``call_sha256``, ``amount`` and ``currency`` say what this
    redemption stands for, and ``expires_at`` is the time at which the grant
    expires.
    """

    grant_id: Optional[str] = None
    agent_id: Optional[str] = None
    task_id: Optional[str] = None
    authorization_details: Optional[Dict[str, Any]] = None
    call_sha256: Optional[str] = None
    amount: Optional[str] = None
    currency: Optional[str] = None
    use: Optional[int] = None
    max_uses: Optional[int] = None
    uses_remaining: Optional[int] = None
    expires_at: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_response(cls, http: HttpClient, response: Any) -> "JitRedemption":
        """The redemption of a 200 answer with ``redeemed: true``. Raises for every other answer."""
        if not 200 <= response.status_code < 300:
            http._handle(response)  # raises the error class of the answer
        answer = http._parse_body(response)
        if response.status_code != 200 or not isinstance(answer, dict) or answer.get("redeemed") is not True:
            raise LumoAuthApprovalDeniedError(
                "LumoAuth did not confirm the redemption. The action must not run."
            )
        details = answer.get("authorization_details")
        return cls(
            grant_id=_text(answer.get("grant_id")),
            agent_id=_text(answer.get("agent_id")),
            task_id=_text(answer.get("task_id")),
            authorization_details=dict(details) if isinstance(details, dict) else None,
            call_sha256=_text(answer.get("call_sha256")),
            amount=_text(answer.get("amount")),
            currency=_text(answer.get("currency")),
            use=_whole(answer.get("use")),
            max_uses=_whole(answer.get("max_uses")),
            uses_remaining=_whole(answer.get("uses_remaining")),
            expires_at=_text(answer.get("expires_at")),
            raw=dict(answer),
        )


class JitResource:
    """Just-in-Time permission operations."""

    # Maximum TTL the server will honour (15 min).
    MAX_TTL: int = 900

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    # ── Task lifecycle ────────────────────────────────────────────────

    def create_task(
        self,
        *,
        name: Optional[str] = None,
        task_type: Optional[str] = None,
        on_behalf_of: Optional[str] = None,
        parent_task_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create an ephemeral task (isolated sub-identity).

        ``parent_task_id`` names the task that this task is a part of, such
        as the task of the agent that handed the work over. LumoAuth then
        records the new task below it, and the answer repeats the value as
        ``parent_task_id``.
        """
        if parent_task_id is not None and (not isinstance(parent_task_id, str) or not parent_task_id.strip()):
            raise LumoAuthValidationError("parent_task_id must be the id of a task")
        if on_behalf_of is not None and (not isinstance(on_behalf_of, str) or not on_behalf_of.strip()):
            raise LumoAuthValidationError("on_behalf_of is empty. Leave it out when the agent acts for itself.")
        body: Dict[str, Any] = {}
        if name:
            body["name"] = name
        if task_type:
            body["type"] = task_type
        if on_behalf_of:
            body["on_behalf_of"] = on_behalf_of
        if parent_task_id:
            body["parent_task_id"] = parent_task_id
        return self._http.call("jit.task.create", json=body)

    def complete_task(self, task_id: str) -> Any:
        """Complete a task and revoke all associated JIT tokens."""
        return self._http.call(
            "jit.task.complete", path_params={"task_id": task_id}
        )

    def evaluate_task(
        self,
        task_id: str,
        *,
        result: str = "completed",
        notes: Optional[str] = None,
        user_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run the risk evaluation of a task now.

        This is a reviewer call: it needs a user access token with the
        ``jit:approve`` scope (*user_token*, or the client's own token).
        LumoAuth suspends the task when a risk rule applies, and answers the
        ``action``: ``continue``, ``suspended`` or ``none``. The call does not
        close the task. LumoAuth does not read *result* and *notes*.
        """
        body: Dict[str, Any] = {"result": result}
        if notes:
            body["notes"] = notes
        return self._http.call(
            "jit.task.evaluate", path_params={"task_id": task_id}, json=body, bearer=user_token
        )

    # ── Permission requests (RFC 9396) ────────────────────────────────

    def request(
        self,
        task_id: str,
        authorization_details: Mapping[str, Any],
        *,
        justification: Optional[str] = None,
        ttl: int = 300,
    ) -> Dict[str, Any]:
        """Request a JIT permission via RFC 9396 ``authorization_details``."""
        body: Dict[str, Any] = {
            "task_id": task_id,
            "authorization_details": dict(authorization_details),
            "requested_ttl": min(ttl, self.MAX_TTL),
        }
        if justification:
            body["justification"] = justification
        return self._http.call("jit.request.create", json=body)

    def get_status(self, request_id: str) -> Dict[str, Any]:
        """Current status of a JIT permission request."""
        return self._http.call(
            "jit.request.status", path_params={"request_id": request_id}
        )

    def get_token(self, request_id: str) -> Dict[str, Any]:
        """Exchange an approved request for a short-lived JIT token response."""
        return self._http.call(
            "jit.request.token", path_params={"request_id": request_id}
        )

    # ── Redemption ────────────────────────────────────────────────────

    def redeem(
        self,
        *,
        token: Optional[str] = None,
        grant_id: Optional[str] = None,
        call: Optional[Dict[str, Any]] = None,
        call_sha256: Optional[str] = None,
        amount: Optional[str] = None,
        currency: Optional[str] = None,
    ) -> JitRedemption:
        """Redeem one use of a JIT grant, right before the action.

        A valid JIT token shows that the action was approved. It does not
        show whether the action was done already. This call asks LumoAuth to
        count one use. It returns only when LumoAuth counted the use, so run
        the action after it returned. Every other answer raises.

        There are two forms. Code that received a JIT token with a call
        sends that token, and needs no credential of its own::

            lumo = LumoAuth(org_id="acme-corp")   # no credential
            lumo.jit.redeem(token=jit_token, call={"name": "create_refund", "arguments": arguments})
            create_refund(**arguments)

        Code that runs beside the agent uses the agent's own credential and
        the ``grant_id`` of the token answer::

            agent.jit.redeem(grant_id=answer["grant_id"], amount="50.00", currency="USD")

        The SDK sends one request and never repeats it, because a second
        request could spend a second use. Do not repeat it yourself after an
        error that may have reached LumoAuth.

        Args:
            token: The JIT token. It is sent as ``Authorization: Bearer`` to
                LumoAuth only, without the credential of this client.
            grant_id: The ``grant_id`` of the token answer. Required without
                ``token``, and not accepted together with it.
            call: The call that is about to run, as
                ``{"name": ..., "arguments": {...}}``. The SDK sends its
                digest (:func:`lumoauth.call_digest`), never the arguments.
            call_sha256: The digest of the call, when you computed it
                yourself: 64 lower-case hexadecimal characters.
            amount: The amount of this call as a string, such as
                ``"50.00"``. A number is refused, because a binary number
                can change the amount.
            currency: The ISO 4217 code of the amount in upper case, such as
                ``"USD"``. Required with ``amount``.

        Raises:
            LumoAuthValidationError: A bad argument. No request is sent.
            LumoAuthApprovalDeniedError: LumoAuth answered without
                ``redeemed: true``.
            LumoAuthLimitExceededError: A limit rule refused the use
                (``limit_exceeded``).
            LumoAuthApiError: Another error answer. ``code`` is
                ``call_required``, ``amount_required``, ``call_mismatch``,
                ``amount_mismatch``, ``grant_used`` or ``grant_not_active``.
            LumoAuthNetworkError: LumoAuth could not be reached.
        """
        if token is not None and grant_id is not None:
            raise LumoAuthValidationError(
                "Pass token or grant_id, not both. A JIT token names its own grant."
            )
        if token is None:
            if not isinstance(grant_id, str) or not grant_id:
                raise LumoAuthValidationError(
                    "jit.redeem() needs token (the JIT token) or grant_id (the grant_id of the token answer)."
                )
        elif not isinstance(token, str) or _TOKEN_TEXT.fullmatch(token) is None:
            # The value becomes a header. The message never shows it.
            raise LumoAuthValidationError("token must be the JIT token: text without white space.")
        body: Dict[str, Any] = {}
        if grant_id is not None:
            body["grant_id"] = grant_id
        digest = call_sha256
        if call is not None:
            _, digest = digest_of_call(call)
            if call_sha256 is not None and call_sha256 != digest:
                raise LumoAuthValidationError("call_sha256 is not the digest of call. Pass one of the two.")
        if digest is not None:
            if not is_call_digest(digest):
                raise LumoAuthValidationError(
                    "call_sha256 must be 64 lower-case hexadecimal characters: the value of lumoauth.call_digest()."
                )
            body["call_sha256"] = digest
        if amount is not None:
            if not isinstance(amount, str) or not amount:
                raise LumoAuthValidationError('amount must be a string, such as "50.00". A number can change the amount.')
            if currency is None:
                raise LumoAuthValidationError('currency is required with amount: an ISO 4217 code such as "USD".')
            body["amount"] = amount
        if currency is not None:
            if not isinstance(currency, str) or _CURRENCY.fullmatch(currency) is None:
                raise LumoAuthValidationError('currency must be an ISO 4217 code in upper case, such as "USD".')
            body["currency"] = currency

        if token is not None:
            # The token is the credential: no credential of this client and
            # no DPoP proof go with it.
            response = self._http.call("jit.redeem", json=body, auth=False, bearer=token, raw=True)
        else:
            response = self._http.call("jit.redeem", json=body, raw=True)
        return JitRedemption.from_response(self._http, response)

    def pending(self, *, user_token: Optional[str] = None) -> List[Dict[str, Any]]:
        """List pending HITL approval requests.

        This is a reviewer call: it needs a user access token with the
        ``jit:approve`` scope (*user_token*, or the client's own token).
        """
        body = self._http.call("jit.pending", bearer=user_token)
        if isinstance(body, dict):
            # Server answers {pending_requests, count, data, pagination};
            # ``data`` is the standard list envelope, ``pending_requests``
            # the older name for the same list.
            for key in ("data", "pending_requests", "requests"):
                items = body.get(key)
                if isinstance(items, list):
                    return items
            return []
        return body if isinstance(body, list) else []
