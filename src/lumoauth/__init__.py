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
from lumoauth.approval import ApprovalResult, require_approval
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
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalNotDeliveredError,
    LumoAuthApprovalTimeoutError,
    LumoAuthAuthenticationError,
    LumoAuthBudgetExceededError,
    LumoAuthConfigError,
    LumoAuthError,
    LumoAuthNetworkError,
    LumoAuthNotFoundError,
    LumoAuthPermissionDeniedError,
    LumoAuthRateLimitError,
    LumoAuthTokenError,
    LumoAuthValidationError,
)
from lumoauth.id_token import IdTokenClaims, IdTokenVerifier, verify_id_token
from lumoauth.jarm import AuthorizationResponse, AuthorizationResponseVerifier, verify_authorization_response
from lumoauth.jit import JITContext
from lumoauth.resources.agents import AgentMcpToolDecision, ConnectionToken, WorkloadAttestation
from lumoauth.resources.auth import (
    BackchannelAuthorization,
    ClientRegistration,
    DeviceAuthorization,
    PushedAuthorizationRequest,
    TokenIntrospection,
    WorkloadGrant,
)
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
from lumoauth.verify import (
    AccessTokenClaims,
    AccessTokenVerifier,
    DpopRequest,
    JitTokenClaims,
    JitTokenVerifier,
    verify_access_token,
    verify_jit_token,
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
]
