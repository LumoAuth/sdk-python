"""Agent identity operations — ask, me, register, attest, capabilities, budget."""

from __future__ import annotations

import datetime
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from lumoauth._decisions import is_allowed_answer
from lumoauth._http import HttpClient
from lumoauth.enrollment import (
    EnrollmentPending,
    EnrollmentResult,
    EnrollmentStart,
    enrollment_jwk,
    key_fingerprint,
    parse_result,
    parse_start_answer,
    start_body,
)
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthPermissionDeniedError,
    LumoAuthValidationError,
)
from lumoauth.resources.mcp import (
    deny_body,
    validate_registered_server_id,
    validate_tool_name,
)

if TYPE_CHECKING:  # pragma: no cover
    from lumoauth.client_assertion import ClientAssertionSigner
    from lumoauth.dpop import DpopProofSigner
    from lumoauth.receipts import ToolCallReceipt

logger = logging.getLogger("lumoauth.agents")

__all__ = [
    "AgentsResource",
    "AgentMcpToolDecision",
    "ConnectionToken",
    "EnrollmentPending",
    "EnrollmentResult",
    "EnrollmentStart",
    "WorkloadAttestation",
]


@dataclass(frozen=True)
class WorkloadAttestation:
    """Answer of :meth:`AgentsResource.attest`: a short-lived token for the agent.

    ``token_type`` is ``"DPoP"`` when the token is bound to the key of the
    ``dpop`` signer, otherwise ``"Bearer"``. ``scope`` is the issued scope
    values separated by one space, or ``None`` when none was issued.
    ``identity`` is the verified workload identity (``provider``,
    ``subject``, ``issuer``, ...). ``raw`` is the whole answer.
    """

    access_token: str = field(repr=False)
    token_type: str
    expires_in: Optional[int]
    scope: Optional[str]
    identity: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def scopes(self) -> List[str]:
        """The issued scope values as a list."""
        return self.scope.split() if self.scope else []


@dataclass(frozen=True)
class ConnectionToken:
    """A third-party access token from the token vault (:meth:`AgentsResource.get_connection_token`).

    ``access_token`` is the provider's token: send it to the provider's API
    and nowhere else. It is left out of the ``repr``, so printing or logging
    the result does not show it. ``expires_at`` is the RFC 3339 time that
    LumoAuth sent (``None`` when the provider token does not expire);
    ``expires_at_datetime`` is the same as a ``datetime``.
    """

    access_token: str = field(repr=False)
    token_type: str = "Bearer"
    expires_at: Optional[str] = None
    scopes: Tuple[str, ...] = ()
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def expires_at_datetime(self) -> Optional[datetime.datetime]:
        """``expires_at`` as an aware ``datetime``, or ``None``."""
        if not self.expires_at:
            return None
        text = self.expires_at[:-1] + "+00:00" if self.expires_at.endswith("Z") else self.expires_at
        try:
            return datetime.datetime.fromisoformat(text)
        except ValueError:
            return None

    @classmethod
    def from_answer(cls, answer: Mapping[str, Any]) -> "ConnectionToken":
        token = answer.get("access_token")
        if not isinstance(token, str) or not token:
            raise LumoAuthValidationError("unexpected token vault response: no access_token")
        scopes = answer.get("scopes")
        expires_at = answer.get("expires_at")
        return cls(
            access_token=token,
            token_type=str(answer.get("token_type") or "Bearer"),
            expires_at=expires_at if isinstance(expires_at, str) and expires_at else None,
            scopes=tuple(x for x in scopes if isinstance(x, str)) if isinstance(scopes, list) else (),
            raw=dict(answer),
        )


@dataclass(frozen=True)
class AgentMcpToolDecision:
    """Answer of :meth:`AgentsResource.authorize_mcp_tool`.

    ``allowed`` is ``False`` for a deny decision. A deny is a normal result,
    not an error. ``resource_id`` has the form ``"<server_id>/<tool>"``.
    """

    allowed: bool
    agent_id: Optional[str]
    resource_type: str
    resource_id: str


class AgentsResource:
    """Identity, capability, and budget operations for the calling agent."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    # ── Ask API (preflight authorization) ─────────────────────────────

    def ask(
        self,
        action: str,
        context: Optional[Mapping[str, Any]] = None,
        *,
        traceparent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ask whether the agent may perform *action* (LLM tool preflight).

        Returns a dict with ``allowed``, ``action``, ``reason``, ``audit_id``
        and the original ``context``. ``ip``, ``userAgent``, ``requestMethod``
        and ``requestPath`` in the context always describe the request that
        LumoAuth received; values you pass under those names are kept under
        ``pep`` (the same rule as ABAC).

        ``traceparent`` (a W3C Trace Context header value) is sent as the
        ``traceparent`` header, so that the audit entries of the decision
        carry the trace ID of your trace.
        """
        body: Dict[str, Any] = {"action": action}
        if context:
            body["context"] = dict(context)
        return self._http.call("agents.ask", json=body, traceparent=traceparent)

    def is_allowed(
        self,
        action: str,
        context: Optional[Mapping[str, Any]] = None,
        *,
        traceparent: Optional[str] = None,
    ) -> bool:
        """Boolean shorthand for :meth:`ask`.

        ``True`` only when the answer's ``allowed`` member is the JSON boolean
        ``true``. A failed call raises; it never returns ``True``.
        """
        return is_allowed_answer(self.ask(action, context, traceparent=traceparent))

    # ── Usage ─────────────────────────────────────────────────────────

    def report_usage(self, tokens: int = 0, cost_usd: float = 0.0) -> Dict[str, Any]:
        """Report the model tokens and cost that the agent used.

        LumoAuth does not see the agent's model calls, so token and cost
        limits count only the usage reported here. Report after each model
        call (or batch a few). Returns ``recorded`` and ``budget`` (the same
        shape as ``budget_policy`` in UserInfo); ``budget["exhausted"]`` means
        that the next Ask, token or JIT request gets 429. Agent credentials
        only.
        """
        if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens < 0:
            raise ValueError("tokens must be a non-negative integer")
        if isinstance(cost_usd, bool) or not isinstance(cost_usd, (int, float)) or cost_usd < 0:
            raise ValueError("cost_usd must be a non-negative number")
        if tokens == 0 and cost_usd == 0:
            raise ValueError("report tokens or cost_usd greater than zero")
        return self._http.call("agents.reportUsage", json={"tokens": tokens, "cost_usd": cost_usd})

    def report_tool_calls(
        self, calls: Sequence[Union["ToolCallReceipt", Mapping[str, Any]]]
    ) -> int:
        """Tell LumoAuth which tool calls the agent made. Returns the number recorded.

        LumoAuth writes one audit entry for each receipt, marked as reported
        by the agent. A receipt holds the tool's name, the decision and the
        outcome, and never the arguments or the result of the call. The SDK
        sends receipts only when you call this method.

        Args:
            calls: :class:`~lumoauth.ToolCallReceipt` objects, or mappings
                with the same members. A mapping may hold ``arguments``: the
                SDK then sends their SHA-256 digest and not the arguments.
                A list of more than 50 is sent in requests of 50, in order.
                An empty list makes no request and returns 0.

        Raises:
            LumoAuthValidationError: A receipt is not valid. Every receipt is
                checked before the first request.
            LumoAuthApiError, LumoAuthNetworkError: A request failed. The
                method does not retry and keeps no queue. A failed report
                never changes the outcome of the tool call that it describes.
        """
        from lumoauth.receipts import receipt_chunks

        recorded = 0
        for chunk in receipt_chunks(calls):
            answer = self._http.call("agents.reportToolCalls", json={"calls": chunk})
            count = answer.get("recorded") if isinstance(answer, dict) else None
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise LumoAuthValidationError("unexpected answer to a tool-call report: no recorded count")
            recorded += count
        return recorded

    # ── Identity ──────────────────────────────────────────────────────

    def me(self) -> Dict[str, Any]:
        """Return the agent's own identity, capabilities, and workspace info.

        For an agent credential, ``capabilities`` are the agent's capability
        roles. A user access token without the ``authz:read`` scope gets an
        empty list.
        """
        return self._http.call("agents.me")

    # Alias used by callers preferring an explicit name.
    get_current = me

    def authorize_mcp_tool(self, server_id: str, tool: str) -> AgentMcpToolDecision:
        """Ask whether the calling agent may run *tool* on an MCP server.

        Call this with the agent's own credential (an agent access token or
        an ``agk_`` key). An MCP server must not call it, because it would
        have to forward the agent's token. A server uses
        :meth:`lumoauth.resources.mcp.McpResource.authorize_tool` instead.

        Args:
            server_id: The registered MCP server id, such as
                ``"mcp_0123456789abcdef01234567"``. It must name an active
                MCP server.
            tool: The tool name, at most 80 bytes in UTF-8, without
                ``/``, ``:``, ``#``, ``*`` and control characters.

        Returns:
            :class:`AgentMcpToolDecision`. A deny returns ``allowed=False``
            and does not raise.

        Raises:
            LumoAuthValidationError: An argument is empty or malformed. No
                request is sent.
            LumoAuthPermissionDeniedError: 403 without a decision, such as
                ``agent_required``.
            LumoAuthNotFoundError: 404 ``unknown_server``.
        """
        validate_registered_server_id(server_id)
        validate_tool_name(tool)
        try:
            body = self._http.call(
                "agents.authorize_mcp_tool",
                json={"server_id": server_id, "tool": tool},
            )
        except LumoAuthPermissionDeniedError as exc:
            body = deny_body(exc)
            if body is None:
                raise

        if not isinstance(body, dict):
            raise LumoAuthValidationError("unexpected MCP authorize response")
        resource = body.get("resource") if isinstance(body.get("resource"), dict) else {}
        agent_id = body.get("agent_id")
        return AgentMcpToolDecision(
            allowed=body.get("allowed") is True,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            resource_type=str(resource.get("type", "mcp_tool")),
            resource_id=str(resource.get("id", f"{server_id}/{tool}")),
        )

    def attest(
        self,
        agent_id: str,
        attestation_token: Union[str, Callable[[], str]],
        *,
        scopes: Optional[Union[str, Sequence[str]]] = None,
        dpop: Optional["DpopProofSigner"] = None,
    ) -> WorkloadAttestation:
        """Exchange a workload's OIDC token for an access token of the agent.

        Workload attestation: the agent's runtime (GitHub Actions, AWS,
        Azure, Google Cloud, Kubernetes, SPIFFE, ...) gives the workload an
        OIDC token, and LumoAuth checks it against the identity registered on
        the agent. No client secret is needed, and the request sends no
        credential of this client: the attestation token is the proof.

        Args:
            agent_id: The agent's ID (``agt_...``).
            attestation_token: The workload's OIDC token (a JWT), or a function
                without arguments that fetches a new one. LumoAuth accepts each
                token once and spends it before it checks the DPoP proof, so
                with ``dpop`` pass a function: a ``use_dpop_nonce`` retry then
                sends a new token (a token given as a string is sent again and
                refused as a replay).
            scopes: Fewer scope values than the agent's capabilities, as a
                list or a space-separated string. Each value must be covered
                by a capability of the agent, or LumoAuth answers 400
                ``invalid_scope``. Without it the token carries every
                capability.
            dpop: A :class:`~lumoauth.dpop.DpopProofSigner`. The request then
                carries a DPoP proof and the token is bound to its key
                (``token_type`` ``"DPoP"``). An agent registered with
                DPoP-bound tokens needs one. A ``use_dpop_nonce`` answer is
                retried once.

        Returns:
            :class:`WorkloadAttestation`.

        Raises:
            LumoAuthValidationError: ``agent_id`` or ``attestation_token`` is
                empty (no request is sent), or the answer has no token.
            LumoAuthAuthenticationError: 401 ``attestation_rejected``. The
                token failed verification, or the agent or organization is
                not active (LumoAuth gives one answer for all of these).
            LumoAuthPermissionDeniedError: 403 ``access_policy_denied``.
            LumoAuthBudgetExceededError: 429 ``budget_exceeded``: the
                agent's budget is used up (a ``LumoAuthRateLimitError``).
            LumoAuthRateLimitError: 429 for too many attestation requests.
            LumoAuthApiError: any other error, such as 400 ``invalid_scope``.
        """
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise LumoAuthValidationError("attest() needs the agent_id")
        fetch_token = attestation_token if callable(attestation_token) else None
        if fetch_token is None and (not isinstance(attestation_token, str) or not attestation_token.strip()):
            raise LumoAuthValidationError("attest() needs the attestation_token")
        base: Dict[str, Any] = {}
        values = scopes.split() if isinstance(scopes, str) else [s for s in (scopes or []) if s]
        if values:
            base["scope"] = " ".join(values)

        def prepare() -> Dict[str, Any]:
            # A new workload token for each attempt when a function gives them.
            token = fetch_token() if fetch_token is not None else attestation_token
            if not isinstance(token, str) or not token.strip():
                raise LumoAuthValidationError("the attestation_token function returned no token")
            return {"json": {"attestation_token": token, **base}}

        answer = self._http.call(
            "agents.attest",
            path_params={"agent_id": agent_id},
            auth=False,
            dpop=dpop,
            prepare=prepare,
        )
        if not isinstance(answer, dict) or not isinstance(answer.get("access_token"), str):
            raise LumoAuthValidationError("unexpected attestation response: no access_token")
        expires_in = answer.get("expires_in")
        scope = answer.get("scope")
        identity = answer.get("identity")
        return WorkloadAttestation(
            access_token=answer["access_token"],
            token_type=str(answer.get("token_type") or "Bearer"),
            expires_in=expires_in if isinstance(expires_in, int) and not isinstance(expires_in, bool) else None,
            scope=scope if isinstance(scope, str) and scope else None,
            identity=identity if isinstance(identity, dict) else {},
            raw=answer,
        )

    # ── Enrollment by code (no credential) ────────────────────────────

    def start_enrollment(
        self,
        capabilities: Sequence[Union[str, Mapping[str, Any]]],
        *,
        key: "ClientAssertionSigner",
        name: Optional[str] = None,
        host: str = "other",
        host_label: Optional[str] = None,
        delegation: bool = False,
    ) -> EnrollmentStart:
        """Start an agent enrollment by code and return the code to show.

        This is the start request alone, for a tool that shows the code in
        its own interface. :meth:`lumoauth.LumoAuthAgent.enroll` runs the
        whole flow and stores the result.

        The request carries no credential, and only the public half of
        ``key``. Show the person :attr:`EnrollmentStart.shown`, then call
        :meth:`poll_enrollment` with ``enrollment_code`` no faster than
        ``interval`` seconds.

        Args:
            capabilities: What the agent asks for. Each entry is a scope such
                as ``"invoices:read"``, or an object with ``scope``, ``risk``,
                ``label`` and ``checked``. For a string the SDK sends the risk
                ``read``, the scope as label and ``checked`` true. LumoAuth
                grades each scope itself, and the approver sees the list.
            key: A new P-256 key for this enrollment:
                ``ClientAssertionSigner.generate("ES256")``. Keep it: the
                enrolled agent signs in with it.
            name: The agent's name, at most 100 characters. Default:
                ``<program name> on <machine name>``.
            host: ``"other"``, or ``"openclaw"`` or ``"hermes"``.
            host_label: Where the agent runs. Default: the machine name.
            delegation: Ask that the agent may act on behalf of the approver.

        Raises:
            LumoAuthValidationError: Before any request for an empty list,
                more than 200 capabilities, a repeated scope or a scope in
                the dot form. After the answer when its key fingerprint is
                not the fingerprint of ``key``: do not poll then.
            LumoAuthApiError: 400 ``invalid_request``, 404 for an unknown
                organization, 429 for too many requests.
        """
        from lumoauth._jose import jwk_thumbprint

        public = getattr(key, "public_jwk", None)
        public = public() if callable(public) else public
        if not isinstance(public, dict):
            raise LumoAuthValidationError(
                'start_enrollment() needs key=ClientAssertionSigner.generate("ES256")'
            )
        thumbprint = jwk_thumbprint(public)
        body = start_body(
            capabilities,
            enrollment_jwk(public, thumbprint),
            name=name,
            host=host,
            host_label=host_label,
            delegation=delegation,
        )
        answer = self._http.call("agents.startEnrollment", json=body, auth=False)
        return parse_start_answer(answer, key_fingerprint(thumbprint))

    def poll_enrollment(self, enrollment_code: str) -> Union[EnrollmentResult, EnrollmentPending]:
        """Ask once whether the person approved the enrollment.

        Returns:
            :class:`EnrollmentResult` after the approval. LumoAuth delivers
            it once, so store it before you do anything else.
            :class:`EnrollmentPending` while the person has not answered:
            poll again after the interval, and add 5 seconds to the interval
            when ``slow_down`` is true.

        Raises:
            LumoAuthApprovalDeniedError: The person refused (``access_denied``).
            LumoAuthApprovalTimeoutError: The code expired (``expired_token``).
            LumoAuthValidationError: The code is empty (no request), or the
                result lacks ``agent_id``, ``issuer`` or ``token_endpoint``.
            LumoAuthApiError: Any other error answer.
            LumoAuthNetworkError: LumoAuth could not be reached. Nothing
                changed on the server: poll again after the interval.
        """
        if not isinstance(enrollment_code, str) or not enrollment_code:
            raise LumoAuthValidationError("poll_enrollment() needs the enrollment_code")
        resp = self._http.call(
            "agents.pollEnrollment", json={"enrollment_code": enrollment_code}, auth=False, raw=True
        )
        if resp.status_code == 400:
            body = self._http._parse_body(resp)
            error = body.get("error") if isinstance(body, dict) else None
            if error == "authorization_pending":
                return EnrollmentPending()
            if error == "slow_down":
                return EnrollmentPending(slow_down=True)
            if error == "access_denied":
                raise LumoAuthApprovalDeniedError("The enrollment was refused on the approval page.")
            if error == "expired_token":
                raise LumoAuthApprovalTimeoutError(
                    "The enrollment code expired before anybody approved it. Start the enrollment again."
                )
        try:
            answer = self._http._handle(resp)
        except LumoAuthApiError as exc:
            # The code is a secret of the flow: it is in no error text.
            if enrollment_code in exc.message:
                exc.message = exc.message.replace(enrollment_code, "[enrollment code]")
                exc.args = (exc.message,)
            raise
        return parse_result(answer)

    # ── Token vault (the agent's own token) ───────────────────────────

    def list_connections(self) -> List[Dict[str, Any]]:
        """The token vault connections that the calling agent may use, with grant status.

        Each item has ``connection_id``, ``name``, ``provider``,
        ``provider_label``, ``grant_mode``, ``scopes``, ``user_delegated``,
        ``machine_grant_status`` and ``linked_users``. No secrets. Call it
        with the agent's own credential.

        Raises:
            LumoAuthPermissionDeniedError: 403 ``agent_token_required`` (the
                caller is not an agent) or ``test_token_not_accepted``.
        """
        answer = self._http.call("agents.listConnections")
        connections = answer.get("connections") if isinstance(answer, dict) else None
        if not isinstance(connections, list):
            raise LumoAuthValidationError("unexpected token vault response: no connections list")
        return [c for c in connections if isinstance(c, dict)]

    def get_connection_token(self, connection_id: str, *, user_id: Optional[str] = None) -> ConnectionToken:
        """A live third-party access token of a token vault connection.

        For a user-delegated connection pass ``user_id`` (the user's ID or
        e-mail address): LumoAuth answers only when that user linked the
        account and allowed this agent on it, and the agent may act on
        behalf of users. For a machine connection leave it out. LumoAuth
        refreshes a token that is about to expire before it answers. Refresh
        tokens never leave LumoAuth. The call needs the agent's full
        credential: a token narrowed with ``scope`` is refused.

        Returns:
            :class:`ConnectionToken` (the token is not in its ``repr``).

        Raises:
            LumoAuthValidationError: An empty connection ID or a ``user_id``
                that is not a string (no request is sent).
            LumoAuthNotFoundError: ``connection_not_found``, or
                ``grant_not_found`` (the user has not linked the account).
            LumoAuthPermissionDeniedError: ``agent_not_allowed``,
                ``delegation_not_permitted``, ``delegation_not_allowed``,
                ``connection_disabled``, ``insufficient_scope``.
            LumoAuthBudgetExceededError: ``budget_exceeded``.
            LumoAuthRateLimitError: ``rate_limited``.
            LumoAuthApiError: 409 ``grant_revoked`` / ``grant_expired`` /
                ``refresh_failed`` (the user must link again), 503
                ``refresh_in_progress`` / ``provider_unavailable``.
        """
        if not isinstance(connection_id, str) or not connection_id.strip():
            raise LumoAuthValidationError("get_connection_token() needs the connection_id")
        if user_id is not None and (not isinstance(user_id, str) or not user_id.strip()):
            raise LumoAuthValidationError("user_id must be the user's ID or e-mail address")
        body: Dict[str, Any] = {"user_id": user_id} if user_id else {}
        answer = self._http.call(
            "agents.getConnectionToken", path_params={"connection_id": connection_id}, json=body
        )
        if not isinstance(answer, Mapping):
            raise LumoAuthValidationError("unexpected token vault response")
        return ConnectionToken.from_answer(answer)

    def register(
        self,
        name: str,
        *,
        client_id: str,
        description: Optional[str] = None,
        capabilities: Optional[List[str]] = None,
        jwks_uri: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create or update the agent record in the organization directory."""
        body: Dict[str, Any] = {"client_id": client_id, "name": name}
        if description:
            body["description"] = description
        if capabilities:
            body["capabilities"] = capabilities
        if jwks_uri:
            body["jwks_uri"] = jwks_uri
        return self._http.call("agents.register", json=body)

    # ── Capabilities & budget (via UserInfo) ──────────────────────────

    def info(self) -> Dict[str, Any]:
        """Agent info from the UserInfo endpoint (capabilities, budget, …)."""
        return self._http.call("oauth.userinfo")

    def capabilities(self) -> List[str]:
        """Capability slugs granted to the agent."""
        return list(self.info().get("capabilities", []))

    def budget(self) -> Dict[str, Any]:
        """The agent's budget policy dict (empty when no policy is set)."""
        return self.info().get("budget_policy", {}) or {}
