"""LumoAuth Python SDK — authenticate apps and AI agents via LumoAuth.

General-purpose client (RBAC / ReBAC / ABAC / agents / JIT / delegation)::

    from lumoauth import LumoAuth

    client = LumoAuth(api_key="lmk_…", org_id="acme-corp")
    if client.permissions.check("document.edit"):
        ...
    allowed = client.zanzibar.is_viewer("document:readme", "user:bob")
    decision = client.abac.check("document", "read", "doc-123")

Agent quick start::

    from lumoauth import LumoAuthAgent

    agent = LumoAuthAgent()   # reads LUMOAUTH_* / AGENT_* env vars
    agent.authenticate()

    if agent.has_capability("documents:read"):
        resp = agent.api_request("GET", f"/orgs/{agent.org_id}/api/v1/documents/123")

Delegation (Chain of Agency — RFC 8693 token exchange)::

    from lumoauth import DelegationChain

AAuth (cryptographic identity + HTTP signing)::

    from lumoauth import AAuthClient

JIT permissions (ephemeral tasks + RFC 9396)::

    from lumoauth import JITContext

    with JITContext(agent) as jit:
        jit.create_task(name="Analyse Q4 report")
        result = jit.request_permission({"type": "file_access", "actions": ["read"],
                                         "identifier": "report_q4.pdf"})
        if result["status"] == "approved":
            token = jit.get_token(result["request_id"])

Requests from personal agents (Personal Agent Protocol)::

    client = LumoAuth(org_id="acme-corp", client_id="…", client_secret="…")
    who = client.poppy.verify_request(method, public_url, headers, required_scope="orders:read")
    if not who.active:
        ...  # answer the personal agent with who.response, unchanged

DPoP-bound tokens (RFC 9449) and verifying tokens in your MCP server::

    from lumoauth import LumoAuthAgent, verify_access_token

    agent = LumoAuthAgent(dpop=True)
    cred = agent.get_mcp_credential("https://mcp.example.com/mcp")
    headers = cred.headers("POST", "https://mcp.example.com/mcp")

    claims = verify_access_token(token, issuer="https://app.lumoauth.dev/orgs/acme/api/v1",
                                 resource="https://mcp.example.com/mcp")
"""

from lumoauth.aauth import AAuthClient
from lumoauth.agent import LumoAuthAgent
from lumoauth.approval import (
    ApprovalRedemption,
    ApprovalResult,
    request_approval_and_wait,
    require_approval,
)
from lumoauth.capabilities import (
    any_capability_covers,
    capability_covers,
    normalize_capability,
)
from lumoauth.client import LumoAuth
from lumoauth.client_assertion import CLIENT_ASSERTION_TYPE, ClientAssertionSigner
from lumoauth.client_attestation import ClientAttestation
from lumoauth.decorators import require_capability
from lumoauth.delegation import DelegationChain
from lumoauth.dpop import DpopKey, DpopProofSigner
from lumoauth.enrollment import (
    EnrollmentCode,
    EnrollmentPending,
    EnrollmentResult,
    EnrollmentStart,
    StoredEnrollment,
)
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalNotDeliveredError,
    LumoAuthApprovalTimeoutError,
    LumoAuthAuthenticationError,
    LumoAuthBudgetExceededError,
    LumoAuthConfigError,
    LumoAuthError,
    LumoAuthLimitExceededError,
    LumoAuthNetworkError,
    LumoAuthNotFoundError,
    LumoAuthPermissionDeniedError,
    LumoAuthRateLimitError,
    LumoAuthTokenError,
    LumoAuthTooManyPendingApprovalsError,
    LumoAuthValidationError,
)
from lumoauth._canonical import call_digest
from lumoauth.id_token import IdTokenClaims, IdTokenVerifier, verify_id_token
from lumoauth.jarm import AuthorizationResponse, AuthorizationResponseVerifier, verify_authorization_response
from lumoauth.jit import JITContext
from lumoauth.resources.jit import JitRedemption
from lumoauth.resources.agents import AgentMcpToolDecision, ConnectionToken, WorkloadAttestation
from lumoauth.resources.auth import (
    BackchannelAuthorization,
    ClientRegistration,
    DeviceAuthorization,
    PushedAuthorizationRequest,
    IDENTITY_ASSERTION_TOKEN_TYPE,
    IDENTITY_ASSERTION_TYP,
    TRANSACTION_TOKEN_TYP,
    TRANSACTION_TOKEN_TYPE,
    IdentityAssertion,
    TokenIntrospection,
    TransactionToken,
    UserAuthorization,
    UserAuthorizationPending,
    UserToken,
    WorkloadGrant,
)
from lumoauth.receipts import ToolCallReceipt, arguments_sha256
from lumoauth.usage import tokens_from_usage
from lumoauth.resources.mcp import McpToken, McpToolDecision
from lumoauth.resources.poppy import (
    POPPY_FORWARDED_HEADERS,
    PoppyAccount,
    PoppyResponse,
    PoppySessionInfo,
    PoppySessionStatus,
    PoppyVerification,
    build_poppy_verify_body,
)
from lumoauth.trace import is_valid_traceparent, new_traceparent, trace_id_of
from lumoauth.verify import (
    AccessTokenClaims,
    AccessTokenVerifier,
    DpopRequest,
    JitTokenClaims,
    JitTokenVerifier,
    SubjectOrigin,
    TransactionTokenClaims,
    TransactionTokenVerifier,
    verify_access_token,
    verify_jit_token,
    verify_transaction_token,
)

__all__ = [
    # Clients
    "LumoAuth",
    "LumoAuthAgent",
    "DelegationChain",
    "JITContext",
    "AAuthClient",
    # Helpers
    "ClientAssertionSigner",
    "CLIENT_ASSERTION_TYPE",
    "ClientAttestation",
    "require_capability",
    "normalize_capability",
    "capability_covers",
    "any_capability_covers",
    "require_approval",
    "request_approval_and_wait",
    # Tool-call receipts and usage tracking
    "ToolCallReceipt",
    "arguments_sha256",
    "tokens_from_usage",
    # Agent CIBA
    "UserAuthorization",
    "UserAuthorizationPending",
    # Users from your identity provider
    "UserToken",
    "SubjectOrigin",
    # Transaction tokens
    "TRANSACTION_TOKEN_TYPE",
    "TRANSACTION_TOKEN_TYP",
    "TransactionToken",
    "TransactionTokenClaims",
    "TransactionTokenVerifier",
    "verify_transaction_token",
    # Identity Assertion Authorization Grant
    "IDENTITY_ASSERTION_TOKEN_TYPE",
    "IDENTITY_ASSERTION_TYP",
    "IdentityAssertion",
    # W3C Trace Context
    "new_traceparent",
    "trace_id_of",
    "is_valid_traceparent",
    # Agent enrollment by code
    "EnrollmentCode",
    "EnrollmentPending",
    "EnrollmentResult",
    "EnrollmentStart",
    "StoredEnrollment",
    "ApprovalRedemption",
    "ApprovalResult",
    "McpToolDecision",
    "McpToken",
    "WorkloadGrant",
    "AgentMcpToolDecision",
    "WorkloadAttestation",
    "ConnectionToken",
    # OAuth results of client.auth
    "TokenIntrospection",
    "DeviceAuthorization",
    "BackchannelAuthorization",
    "ClientRegistration",
    # Signed authorization responses (JARM)
    "AuthorizationResponse",
    "AuthorizationResponseVerifier",
    "verify_authorization_response",
    "IdTokenClaims",
    "IdTokenVerifier",
    "verify_id_token",
    "PushedAuthorizationRequest",
    # Personal Agent Protocol: Session verification
    "PoppyVerification",
    "PoppySessionInfo",
    "PoppyAccount",
    "PoppyResponse",
    "PoppySessionStatus",
    "build_poppy_verify_body",
    "POPPY_FORWARDED_HEADERS",
    # DPoP (RFC 9449)
    "DpopKey",
    "DpopProofSigner",
    # Access token verification (resource servers)
    "verify_access_token",
    "AccessTokenVerifier",
    "AccessTokenClaims",
    "DpopRequest",
    # JIT tokens (the approval of one Just-in-Time request)
    "verify_jit_token",
    "JitTokenVerifier",
    "JitTokenClaims",
    # Errors
    "LumoAuthError",
    "LumoAuthApiError",
    "LumoAuthAuthenticationError",
    "LumoAuthPermissionDeniedError",
    "LumoAuthNotFoundError",
    "LumoAuthRateLimitError",
    "LumoAuthValidationError",
    "LumoAuthTokenError",
    "LumoAuthConfigError",
    "LumoAuthNetworkError",
    "LumoAuthApprovalDeniedError",
    "LumoAuthApprovalTimeoutError",
    "LumoAuthApprovalNotDeliveredError",
    "LumoAuthBudgetExceededError",
    "LumoAuthLimitExceededError",
    "LumoAuthTooManyPendingApprovalsError",
    # The digest of one exact call, and the redemption of a JIT grant
    "call_digest",
    "JitRedemption",
]
