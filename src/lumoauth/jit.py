"""Just-in-Time (JIT) permissions — ephemeral tasks, RFC 9396 permission requests, and HITL support."""

from __future__ import annotations

import base64
import json
import functools
import logging
import time
from typing import Any, Protocol, runtime_checkable

import requests

from lumoauth._http import HttpClient, refuse_api_key_agent
from lumoauth.dpop import signer_for_token
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthConfigError,
    LumoAuthValidationError,
)
from lumoauth.resources.auth import AuthResource
from lumoauth.trace import TraceScope, trace_scope
from lumoauth.resources.jit import JitResource

logger = logging.getLogger("lumoauth.jit")


def _in_trace(method: Any) -> Any:
    """Run a public method of the context inside the trace of the context."""

    @functools.wraps(method)
    def wrapper(self: "JITContext", *args: Any, **kwargs: Any) -> Any:
        with trace_scope(scope=self._trace):
            return method(self, *args, **kwargs)

    return wrapper

__all__ = ["JITContext"]


# ---------------------------------------------------------------------------
# Minimal protocol so JITContext works with *any* authenticated agent object
# that exposes a bearer token and the usual base_url / org_id pair.
# ---------------------------------------------------------------------------

@runtime_checkable
class _TokenBearer(Protocol):
    base_url: str
    org_id: str

    @property
    def access_token(self) -> str | None: ...


class JITContext:
    """Manage an ephemeral JIT task with scoped permission requests.

    ``JITContext`` wraps a :class:`~lumoauth.LumoAuthAgent` (or any
    object satisfying the token-bearer protocol) and provides helpers for
    the full JIT lifecycle:

    1. **Create a task** — isolated sub-identity (ephemeral persona).
    2. **Request permissions** — RFC 9396 ``authorization_details``, with
       automatic HITL polling when approval is required.
    3. **Exchange for JIT token** — short-lived, narrowly scoped token.
    4. **Complete the task** — revoke all associated tokens.

    Use as a context manager to guarantee cleanup::

        from lumoauth import LumoAuthAgent
        from lumoauth.jit import JITContext

        agent = LumoAuthAgent()
        agent.authenticate()

        with JITContext(agent) as jit:
            jit.create_task(name="Analyse Q4 report")
            result = jit.request_permission({
                "type": "file_access",
                "actions": ["read"],
                "identifier": "report_q4.pdf",
            })
            if result["status"] == "approved":
                token = jit.get_token(result["request_id"])
                resp = jit.call(token, "GET",
                    "https://storage.example.com/report_q4.pdf")

    :meth:`request_permission` returns the outcome as a value, so check
    ``status`` before you ask for a token. :meth:`get_token` raises
    :class:`~lumoauth.LumoAuthApprovalDeniedError` for a request that this
    context saw denied, and LumoAuth issues a token only for an approved
    request.
    """

    # Maximum TTL the server will honour (15 min).
    MAX_TTL: int = JitResource.MAX_TTL

    def __init__(
        self,
        agent: _TokenBearer,
        *,
        delegated_token: str | None = None,
    ) -> None:
        """Initialise from an authenticated agent.

        Args:
            agent: Any object that exposes ``base_url``, ``org_id`` and an
                ``access_token`` property (e.g. :class:`LumoAuthAgent`).
                DPoP-bound tokens of an agent created with ``dpop=`` are
                sent with the DPoP scheme and a proof.
            delegated_token: Optional on-behalf-of token (from
                :meth:`delegate_on_behalf_of`).  When set, JIT requests
                are made with this token instead of the agent's own.
        """
        self._agent = agent
        self._delegated_token = delegated_token
        self.task_id: str | None = None
        #: The parent task that LumoAuth recorded for the current task, or ``None``.
        self.parent_task_id: str | None = None
        self.caep_session_id: str | None = None
        # The last status of each request that ended without an approval.
        self._not_approved: dict[str, str] = {}
        self._verify_tls: bool = getattr(agent, "_verify_tls", True)

        # JIT calls always use the current bearer (delegated wins), which
        # the token provider resolves per request.
        self._http = HttpClient(
            agent.base_url,
            org_id=agent.org_id,
            token_provider=self._bearer,
            verify_tls=self._verify_tls,
            # The agent's custom domain, when it has one: same host, same paths.
            custom_domain=getattr(agent, "custom_domain", None),
            traceparent_provider=getattr(agent, "traceparent_provider", None),
        )
        # One trace for the life of the context: every request of the task
        # carries one trace id, unless the caller or OpenTelemetry names one.
        self._trace = TraceScope()
        self._resource = JitResource(self._http)
        self._auth = AuthResource(self._http)

    # -- context manager ------------------------------------------------------

    def __enter__(self) -> JITContext:
        return self

    def __exit__(self, *exc: object) -> None:
        self.complete_task()

    # -- helpers --------------------------------------------------------------

    def _bearer(self) -> str:
        token = self._delegated_token or self._agent.access_token
        if not token and getattr(self._agent, "authentication", None) == "api_key":
            # An API-key agent has no access token. Its token provider gives
            # the key to this HTTP client, which sends it to LumoAuth's origin
            # only and refuses every other address.
            provider = getattr(self._agent, "_provide_token", None)
            token = provider() if callable(provider) else None
        if not token:
            raise LumoAuthConfigError(
                "No access token available — authenticate first."
            )
        # The HTTP client reads this right after the token: a bound token
        # goes out with the DPoP scheme and a proof.
        self._http.dpop = signer_for_token(self._agent, token)
        return token

    # =========================================================================
    # Delegation (on-behalf-of)
    # =========================================================================

    @_in_trace
    def delegate_on_behalf_of(self, user_token: str) -> bool:
        """Exchange the agent + user tokens for a delegated token (RFC 8693).

        The resulting token represents *"agent acting as user"* and carries
        an ``act`` (actor) claim for full audit.

        Args:
            user_token: The user's access token obtained through OAuth.

        Returns:
            ``True``. A failed exchange never returns: it raises, so that the
            context does not go on with the agent's own token in place of the
            delegated one.

        Raises:
            LumoAuthApiError: LumoAuth refused the exchange.
            LumoAuthNetworkError: LumoAuth could not be reached.
            LumoAuthValidationError: The answer holds no access token.
        """
        refuse_api_key_agent(self._agent, "delegate_on_behalf_of()")
        logger.info("Exchanging tokens for on-behalf-of delegation")

        actor_token = self._agent.access_token or ""
        try:
            body = self._auth.token_exchange(
                user_token,
                actor_token=actor_token,
                # LumoAuth accepts a bound agent token only with a proof, and
                # binds the delegated token to the same key.
                dpop=signer_for_token(self._agent, actor_token),
            )
        except LumoAuthApiError as exc:
            logger.error("Delegation failed: HTTP %s — %s", exc.status_code, exc)
            raise

        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise LumoAuthValidationError("unexpected token exchange response: no access_token")
        self._delegated_token = token
        logger.info("Delegation successful — agent can now act on behalf of user")
        return True

    # =========================================================================
    # Task lifecycle
    # =========================================================================

    @_in_trace
    def create_task(
        self,
        *,
        name: str | None = None,
        task_type: str | None = None,
        on_behalf_of: str | None = None,
        parent_task_id: str | None = None,
    ) -> str:
        """Create an ephemeral task (isolated sub-identity).

        Args:
            name: Human-readable task label.
            task_type: Category (e.g. ``"research"``, ``"analysis"``).
            on_behalf_of: User email when acting on their behalf.
            parent_task_id: The task that this task is a part of, such as
                ``jit.task_id`` of the agent that handed the work over. The
                audit log then shows the two tasks as one chain.

        Returns:
            The ``task_id`` string. :attr:`parent_task_id` holds the parent
            that LumoAuth recorded, or ``None``.
        """
        data = self._resource.create_task(
            name=name, task_type=task_type, on_behalf_of=on_behalf_of, parent_task_id=parent_task_id
        )
        if not isinstance(data, dict) or not isinstance(data.get("task_id"), str) or not data["task_id"]:
            raise LumoAuthValidationError("unexpected answer to the task request: no task_id")
        self.task_id = data["task_id"]
        parent = data.get("parent_task_id")
        self.parent_task_id = parent if isinstance(parent, str) and parent else None
        self.caep_session_id = data.get("caep_session_id")
        logger.info(
            "Task created: task_id=%s caep=%s expires=%s",
            self.task_id,
            self.caep_session_id,
            data.get("expires_at"),
        )
        return self.task_id

    @_in_trace
    def complete_task(self) -> bool:
        """Complete the task and revoke all associated JIT tokens.

        Safe to call multiple times or when no task exists.
        """
        if not self.task_id:
            return True

        logger.info("Completing task %s", self.task_id)
        try:
            self._resource.complete_task(self.task_id)
            logger.info("Task %s completed — all JIT tokens revoked", self.task_id)
            return True
        except LumoAuthApiError as exc:
            logger.warning("Task completion returned HTTP %s", exc.status_code)
            return False
        finally:
            self.task_id = None
            self.caep_session_id = None

    # =========================================================================
    # Permission requests (RFC 9396)
    # =========================================================================

    @_in_trace
    def request_permission(
        self,
        authorization_details: dict[str, Any],
        *,
        justification: str | None = None,
        ttl: int = 300,
        wait_for_approval: bool = True,
        poll_interval: int = 5,
        poll_timeout: int = 300,
    ) -> dict[str, Any]:
        """Request a JIT permission using RFC 9396 authorization details.

        Low-risk requests are auto-approved.  High-risk requests enter
        a human-in-the-loop (HITL) approval flow; when *wait_for_approval*
        is ``True`` this method polls until the request is resolved or
        *poll_timeout* is reached.

        Args:
            authorization_details: RFC 9396 structured object, e.g.
                ``{"type": "file_access", "actions": ["read"],
                "identifier": "report.pdf"}``.
            justification: Human-readable reason for the request.
            ttl: Requested token lifetime in seconds (capped at 900).
            wait_for_approval: Block on HITL approval.
            poll_interval: Seconds between status polls.
            poll_timeout: Maximum seconds to wait for approval.

        Returns:
            Server response dict.  Key fields: ``request_id``,
            ``status`` (``"approved"`` / ``"pending"`` / ``"denied"``),
            ``risk_level``, and ``token_url`` (when approved). The status is
            a value: check that it is ``"approved"`` before you call
            :meth:`get_token`. It stays ``"pending"`` when *poll_timeout*
            seconds passed without an answer.

        Raises:
            LumoAuthApiError, LumoAuthNetworkError: A call failed.
            LumoAuthValidationError: An answer has no ``status``.
        """
        if not self.task_id:
            raise LumoAuthConfigError("No active task — call create_task() first.")

        result = self._resource.request(
            self.task_id,
            authorization_details,
            justification=justification,
            ttl=ttl,
        )

        self._check_answer(result)
        logger.info(
            "JIT request %s — status=%s risk=%s",
            result.get("request_id"),
            result.get("status"),
            result.get("risk_level"),
        )

        if result["status"] == "pending" and wait_for_approval:
            result = self._poll_status(result, poll_interval, poll_timeout)

        self._remember(result)
        return result

    @staticmethod
    def _check_answer(result: Any) -> None:
        if not isinstance(result, dict) or not isinstance(result.get("status"), str):
            raise LumoAuthValidationError("unexpected JIT request response: no status")

    def _remember(self, result: dict[str, Any]) -> None:
        """Keep the status of a request that ended without an approval."""
        request_id = result.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            return
        status = result["status"]
        if status in ("approved", "pending"):
            self._not_approved.pop(request_id, None)
        else:
            self._not_approved[request_id] = status

    def _poll_status(
        self,
        initial: dict[str, Any],
        interval: int,
        timeout: int,
    ) -> dict[str, Any]:
        status_url = initial.get("status_url")
        if not isinstance(status_url, str) or not status_url:
            raise LumoAuthValidationError("unexpected JIT request response: no status_url")
        deadline = time.time() + timeout

        logger.info("Waiting for HITL approval (timeout=%ds)…", timeout)
        while time.time() < deadline:
            time.sleep(interval)
            result = self._http.request("GET", status_url)
            self._check_answer(result)
            if "request_id" not in result and "request_id" in initial:
                result = {**result, "request_id": initial["request_id"]}
            if result["status"] != "pending":
                logger.info("HITL resolved: %s", result["status"])
                return result

        logger.warning("HITL approval timed out after %ds", timeout)
        return initial  # still pending

    @_in_trace
    def get_token(self, request_id: str) -> str:
        """Exchange an approved permission request for a short-lived JIT token.

        Args:
            request_id: The ``request_id`` from :meth:`request_permission`.

        Returns:
            JIT access token string.

        Raises:
            LumoAuthApprovalDeniedError: This context saw the request end
                without an approval (for example ``"denied"``). No token
                request is sent.
            LumoAuthApiError: LumoAuth refused, for example because the
                request is still pending.
            LumoAuthValidationError: The answer holds no access token.
        """
        seen = self._not_approved.get(request_id)
        if seen is not None:
            raise LumoAuthApprovalDeniedError(
                f"The JIT request {request_id} has the status {seen!r}, which is not "
                "'approved'. No token is issued for it."
            )
        data = self._resource.get_token(request_id)
        token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise LumoAuthValidationError("unexpected JIT token response: no access_token")
        logger.info("JIT token issued (expires_in=%s, request=%s)", data.get("expires_in"), request_id)
        return token

    # =========================================================================
    # Convenience: call with automatic JIT escalation
    # =========================================================================

    @_in_trace
    def call(
        self,
        jit_token: str,
        method: str,
        url: str,
        *,
        data: dict[str, Any] | None = None,
        timeout: int = 30,
    ) -> requests.Response:
        """Make an API call using a JIT token.

        Args:
            jit_token: Short-lived access token from :meth:`get_token`.
            method: HTTP verb.
            url: Target URL.
            data: JSON body for POST/PUT.
            timeout: HTTP timeout.
        """
        return self._http.request(
            method,
            url,
            json=data,
            timeout=timeout,
            headers={"Authorization": f"Bearer {jit_token}"},
            raw=True,
        )

    # =========================================================================
    # Admin / oversight helpers
    # =========================================================================

    @_in_trace
    def list_pending_requests(self) -> list[dict[str, Any]]:
        """List all pending HITL approval requests for the current task.

        Returns:
            List of pending request dicts, each with ``request_id``,
            ``status``, ``risk_level``, ``authorization_details``, etc.

        Raises:
            LumoAuthApiError: If the request fails.
        """
        pending = self._resource.pending()
        logger.info("Listed %d pending JIT requests", len(pending))
        return pending

    @_in_trace
    def evaluate_task(
        self,
        task_id: str | None = None,
        *,
        result: str = "completed",
        notes: str | None = None,
    ) -> dict[str, Any]:
        """Evaluate and close a task with an outcome.

        Allows supervisors or orchestrators to mark a task as
        ``"completed"``, ``"failed"``, or ``"cancelled"`` and attach audit
        notes.  Uses the current task if *task_id* is omitted.

        Args:
            task_id: Task to evaluate.  Defaults to ``self.task_id``.
            result: Outcome label — ``"completed"``, ``"failed"``, or
                ``"cancelled"``.
            notes: Human-readable notes attached to the audit record.

        Returns:
            Server response dict.

        Raises:
            LumoAuthConfigError: If no task is active.
            LumoAuthApiError: If the request fails.
        """
        tid = task_id or self.task_id
        if not tid:
            raise LumoAuthConfigError("No active task — call create_task() first.")

        data = self._resource.evaluate_task(tid, result=result, notes=notes)
        logger.info("Task %s evaluated as '%s'", tid, result)
        return data

    @_in_trace
    def call_with_escalation(
        self,
        method: str,
        url: str,
        *,
        justification: str = "Required for user request",
        data: dict[str, Any] | None = None,
        timeout: int = 30,
    ) -> requests.Response:
        """Call an API, automatically requesting JIT permission on 403.

        When the server returns ``403`` with an
        ``Insufficient-Authorization-Details`` header, this method
        automatically requests the missing permission, obtains a JIT
        token, and retries the request once. The retry is sent only when
        the request has the exact status ``"approved"``. In every other case
        the method returns the original ``403`` answer, so check
        ``status_code`` of the result.

        Args:
            method: HTTP verb.
            url: Target URL.
            justification: Passed to :meth:`request_permission`.
            data: JSON body for POST/PUT.
            timeout: HTTP timeout.
        """
        # First attempt with the base token
        token = self._bearer()
        resp = self._http.request(
            method,
            url,
            json=data,
            timeout=timeout,
            bearer=token,
            dpop=signer_for_token(self._agent, token),
            raw=True,
        )

        if resp.status_code != 403:
            return resp

        header = resp.headers.get("Insufficient-Authorization-Details")
        if not header:
            return resp

        # Decode the required authorization_details. A header that cannot be
        # read is no reason to ask for anything: the 403 stands.
        try:
            required_authz = json.loads(base64.b64decode(header))
        except ValueError:
            return resp
        if not isinstance(required_authz, dict):
            return resp
        logger.info("Auto-escalating: requesting JIT for %s", required_authz)

        result = self.request_permission(
            required_authz, justification=justification
        )
        if result.get("status") != "approved":
            logger.warning("JIT escalation not approved: %s", result.get("status"))
            return resp  # return original 403

        jit_token = self.get_token(result["request_id"])
        return self.call(jit_token, method, url, data=data, timeout=timeout)
