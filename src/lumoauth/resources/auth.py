"""OAuth 2.1 flows — authorization URL, code exchange, refresh, revoke, userinfo,
introspection, device and CIBA grants, pushed and signed authorization
requests, signed authorization responses and dynamic client registration."""

from __future__ import annotations

import base64
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlencode, urlsplit

from lumoauth._credentials import checked_secret, require_token
from lumoauth._http import HttpClient
from lumoauth._routes import LOOPBACK_HOSTS
from lumoauth.authorization_details import (
    AuthorizationDetails,
    authorization_details_param,
    granted_authorization_details,
)
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthConfigError,
    LumoAuthValidationError,
)

if TYPE_CHECKING:  # pragma: no cover
    import threading

    from lumoauth.id_token import IdTokenClaims
    from lumoauth.jarm import AuthorizationResponse

    from lumoauth.client_assertion import ClientAssertionSigner
    from lumoauth.dpop import DpopProofSigner

logger = logging.getLogger("lumoauth.auth")

__all__ = [
    "AuthResource",
    "BackchannelAuthorization",
    "ClientRegistration",
    "DeviceAuthorization",
    "IdentityAssertion",
    "PushedAuthorizationRequest",
    "TokenIntrospection",
    "TransactionToken",
    "UserAuthorization",
    "UserAuthorizationPending",
    "UserToken",
]

DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
CIBA_GRANT = "urn:openid:params:grant-type:ciba"
#: Seconds between polls when the server names no interval (RFC 8628 §3.5).
DEFAULT_POLL_INTERVAL = 5
#: Seconds added to the interval for each ``slow_down`` answer (RFC 8628 §3.5).
SLOW_DOWN_STEP = 5

#: What ``client_assertion=`` takes: a signed JWT (used once), a
#: :class:`~lumoauth.ClientAssertionSigner` (a new assertion per request, ``aud``
#: = the issuer), or a function without arguments that returns a new one.
ClientAssertion = Union[str, "ClientAssertionSigner", Callable[[], str]]


# ── Typed results ────────────────────────────────────────────────────


def _int_or_none(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _str_or_none(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _form_params(params: Mapping[str, Any]) -> Dict[str, Any]:
    """Authorization parameters as form members: a scope list joined, ``None`` dropped.

    A list value other than ``scope`` (several ``resource`` values) is kept
    as a list, which is sent as repeated members.
    """
    if not isinstance(params, Mapping):
        raise LumoAuthValidationError("the authorization parameters must be a mapping")
    body: Dict[str, Any] = {}
    for key, value in params.items():
        if value is None:
            continue
        if key == "authorization_details":
            body[key] = authorization_details_param(value)  # one JSON value (RFC 9396 §2)
        elif key == "scope" and not isinstance(value, str):
            joined = _scope_value(value)
            if joined:
                body[key] = joined
        elif isinstance(value, (list, tuple)):
            body[str(key)] = [str(v) for v in value]
        elif isinstance(value, bool):
            body[str(key)] = "true" if value else "false"
        else:
            body[str(key)] = str(value)
    return body


def _add_subset(data: Dict[str, Any], value: Any) -> None:
    """A token request's ``authorization_details`` (a subset of the grant; ``[]`` = none)."""
    if value is not None:
        data["authorization_details"] = authorization_details_param(value, allow_empty=True)


def _scope_value(scope: Union[str, Sequence[str], None]) -> Optional[str]:
    """A scope given as a string or a list, as one space-separated value."""
    if scope is None:
        return None
    values = scope.split() if isinstance(scope, str) else [str(s) for s in scope if s]
    return " ".join(values) or None


def _grant_scope(scopes: Union[str, Sequence[str], None]) -> Optional[str]:
    """Scopes of a grant call as one value, in the caller's order."""
    if scopes is None:
        return None
    if isinstance(scopes, str):
        return scopes or None
    return " ".join(str(s) for s in scopes if s) or None


@dataclass(frozen=True)
class DeviceAuthorization:
    """The answer of :meth:`AuthResource.device_authorization` (RFC 8628 §3.2).

    Show ``user_code`` and ``verification_uri`` (or a QR code of
    ``verification_uri_complete``) to the user, then pass this object to
    :meth:`AuthResource.poll_device_token`. ``device_code`` is the polling
    credential: it is left out of the ``repr``.
    """

    device_code: str = field(repr=False)
    user_code: str
    verification_uri: str
    verification_uri_complete: Optional[str]
    expires_in: Optional[int]
    interval: Optional[int]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class BackchannelAuthorization:
    """The answer of :meth:`AuthResource.backchannel_authorize` (CIBA Core §7.3).

    Pass it to :meth:`AuthResource.poll_backchannel_token`. ``auth_req_id``
    is the polling credential: it is left out of the ``repr``.
    """

    auth_req_id: str = field(repr=False)
    expires_in: Optional[int] = None
    interval: Optional[int] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class PushedAuthorizationRequest:
    """The answer of :meth:`AuthResource.push_authorization_request` (RFC 9126 §2.2).

    Pass ``request_uri`` to :meth:`AuthResource.authorization_url`. It works
    once, for ``expires_in`` seconds.
    """

    request_uri: str
    expires_in: Optional[int]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class ClientRegistration:
    """The answer of :meth:`AuthResource.register_client` (RFC 7591 §3.2).

    ``client_secret`` (confidential clients) and ``registration_access_token``
    are shown once: store them in a secret store. Both are left out of the
    ``repr``, so that printing or logging the result shows neither.
    ``metadata`` is the whole answer.
    """

    client_id: str
    client_secret: Optional[str] = field(default=None, repr=False)
    registration_access_token: Optional[str] = field(default=None, repr=False)
    registration_client_uri: Optional[str] = None
    client_secret_expires_at: Optional[int] = None
    client_id_issued_at: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_answer(cls, answer: Mapping[str, Any]) -> "ClientRegistration":
        client_id = answer.get("client_id")
        if not isinstance(client_id, str) or not client_id:
            raise LumoAuthValidationError("unexpected registration response: no client_id")
        return cls(
            client_id=client_id,
            client_secret=_str_or_none(answer.get("client_secret")),
            registration_access_token=_str_or_none(answer.get("registration_access_token")),
            registration_client_uri=_str_or_none(answer.get("registration_client_uri")),
            client_secret_expires_at=_int_or_none(answer.get("client_secret_expires_at")),
            client_id_issued_at=_int_or_none(answer.get("client_id_issued_at")),
            metadata=dict(answer),
        )


@dataclass(frozen=True)
class TokenIntrospection:
    """The RFC 7662 answer of :meth:`AuthResource.introspect`.

    ``active`` is ``False`` for a token that is expired, revoked, unknown or
    not for the client that asks; the other members are then ``None``. Only
    the client that the token was issued to, or a resource named in its
    ``aud``, gets ``active: True``. ``raw`` is the whole answer.
    """

    active: bool
    scope: Optional[str] = None
    client_id: Optional[str] = None
    sub: Optional[str] = None
    username: Optional[str] = None
    token_type: Optional[str] = None
    exp: Optional[int] = None
    iat: Optional[int] = None
    nbf: Optional[int] = None
    iss: Optional[str] = None
    aud: Union[str, List[str], None] = None
    jti: Optional[str] = None
    act: Optional[Dict[str, Any]] = None
    #: RFC 9396 details granted to the token (objects with a ``type``; other members kept).
    authorization_details: Tuple[Dict[str, Any], ...] = ()
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def scopes(self) -> List[str]:
        """The granted scope values as a list."""
        return self.scope.split() if self.scope else []

    @property
    def audiences(self) -> Tuple[str, ...]:
        """``aud`` as a tuple (one value or several)."""
        if isinstance(self.aud, str):
            return (self.aud,)
        if isinstance(self.aud, list):
            return tuple(a for a in self.aud if isinstance(a, str))
        return ()

    @classmethod
    def from_answer(cls, answer: Mapping[str, Any]) -> "TokenIntrospection":
        aud = answer.get("aud")
        act = answer.get("act")
        return cls(
            active=answer.get("active") is True,
            scope=_str_or_none(answer.get("scope")),
            client_id=_str_or_none(answer.get("client_id")),
            sub=_str_or_none(answer.get("sub")),
            username=_str_or_none(answer.get("username")),
            token_type=_str_or_none(answer.get("token_type")),
            exp=_int_or_none(answer.get("exp")),
            iat=_int_or_none(answer.get("iat")),
            nbf=_int_or_none(answer.get("nbf")),
            iss=_str_or_none(answer.get("iss")),
            aud=aud if isinstance(aud, (str, list)) else None,
            jti=_str_or_none(answer.get("jti")),
            act=act if isinstance(act, dict) else None,
            authorization_details=granted_authorization_details(answer.get("authorization_details")),
            raw=dict(answer),
        )

# RFC 8693 constants
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
# RFC 8693 subject_token_type / actor_token_type values (sdk-contract/token-types.json).
# The server checks the token against the declared type and answers a mismatch
# with invalid_grant: ACCESS_TOKEN_TYPE is an opaque or at+jwt access token (the
# default); JWT_TOKEN_TYPE an at+jwt access token or an external workload identity
# token; ID_TOKEN_TYPE an OpenID Connect ID token issued to the exchanging client;
# REFRESH_TOKEN_TYPE a refresh token issued to the exchanging client (refused as
# the subject when an agent acts on a user's behalf, i.e. actor_token is an
# agent access token: 400 invalid_request). JIT
# permission tokens, logout tokens and other special-purpose JWTs are never
# accepted under any type. The subject must still be an active principal: a
# deactivated or blocked user, or a suspended agent, is invalid_grant.
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token"

# Workload Authorization Grant (draft-carleton-workload-authz-grant-02;
# sdk-contract/vectors/workload-grant.json). WORKLOAD_GRANT_TOKEN_TYPE is the
# requested_token_type that asks LumoAuth for a grant, and the
# issued_token_type of the answer; it is never a subject or actor token type.
# JWT_BEARER_GRANT is the grant_type that presents a grant at a token
# endpoint. WORKLOAD_GRANT_ASSERTION_TYPE is the grant's `typ` header, and
# WORKLOAD_GRANT_PROFILE the value that an authorization server lists in
# authorization_grant_profiles_supported when it accepts grants.
JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
WORKLOAD_GRANT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag"
WORKLOAD_GRANT_ASSERTION_TYPE = "oauth-wag+jwt"
WORKLOAD_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:wag"

#: Transaction tokens (draft-ietf-oauth-transaction-tokens): the
#: ``requested_token_type`` of the request, and the ``typ`` header of a token.
TRANSACTION_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:txn_token"
TRANSACTION_TOKEN_TYP = "txn_token+jwt"
#: Identity Assertion Authorization Grant (ID-JAG): the ``requested_token_type``
#: of the request, and the ``typ`` header of an assertion.
IDENTITY_ASSERTION_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag"
IDENTITY_ASSERTION_TYP = "oauth-id-jag+jwt"
IDENTITY_ASSERTION_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag"

_PURPOSE = re.compile(r"[\x21-\x7e]{1,64}")


@dataclass(frozen=True)
class UserAuthorizationPending:
    """The request of an agent still waits for an answer. Poll again after the interval.

    ``slow_down`` is ``True`` when LumoAuth asked for a longer interval: add
    5 seconds. ``description`` is LumoAuth's text, which says whether the
    request waits for the user or for a reviewer.
    """

    slow_down: bool = False
    description: Optional[str] = None


@dataclass(frozen=True)
class UserAuthorization:
    """The token that an agent got after a user approved its request (agent CIBA).

    ``access_token`` is a short-lived JIT token for the approved
    ``authorization_details``. There is no refresh token. The token is not
    part of ``repr``.
    """

    access_token: str = field(repr=False)
    token_type: str = "Bearer"
    expires_in: Optional[int] = None
    authorization_details: Tuple[Dict[str, Any], ...] = ()
    jit_request_id: Optional[str] = None
    task_id: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_answer(cls, answer: Any) -> "UserAuthorization":
        if not isinstance(answer, dict) or not isinstance(answer.get("access_token"), str) or not answer["access_token"]:
            raise LumoAuthValidationError("unexpected answer to the authorization request: no access_token")
        details = answer.get("authorization_details")
        return cls(
            access_token=answer["access_token"],
            token_type=str(answer.get("token_type") or "Bearer"),
            expires_in=_int_or_none(answer.get("expires_in")),
            authorization_details=tuple(d for d in details if isinstance(d, dict)) if isinstance(details, list) else (),
            jit_request_id=_str_or_none(answer.get("jit_request_id")),
            task_id=_str_or_none(answer.get("task_id")),
            raw=dict(answer),
        )


@dataclass(frozen=True)
class TransactionToken:
    """Answer of :meth:`AuthResource.request_transaction_token`.

    ``token`` is a signed JWT with ``typ`` ``txn_token+jwt``. It is not an
    access token: pass it to the services behind the entry service, which
    check it with :func:`lumoauth.verify_transaction_token`. It is not part
    of ``repr``.
    """

    token: str = field(repr=False)
    expires_in: Optional[int] = None
    issued_token_type: str = TRANSACTION_TOKEN_TYPE


@dataclass(frozen=True)
class UserToken:
    """Answer of :meth:`lumoauth.LumoAuthAgent.token_for_user`.

    ``access_token`` is a LumoAuth access token for a user of an outside
    identity provider, with the agent as the actor. It is not part of
    ``repr``. ``token_type`` is ``"Bearer"`` or ``"DPoP"``. For a DPoP-bound
    token ``dpop`` is the signer that holds the key, and :meth:`headers`
    builds the ``Authorization`` and ``DPoP`` headers of each request.
    ``resource`` is the API that the token was asked for, or ``None``.
    """

    access_token: str = field(repr=False)
    token_type: str = "Bearer"
    expires_in: Optional[int] = None
    scope: Optional[str] = None
    issued_token_type: Optional[str] = None
    resource: Optional[str] = None
    dpop: Optional["DpopProofSigner"] = field(default=None, repr=False, compare=False)

    @property
    def scopes(self) -> Tuple[str, ...]:
        """The granted scopes, in the order of the answer."""
        return tuple(self.scope.split()) if self.scope else ()

    @property
    def is_dpop(self) -> bool:
        return self.token_type.lower() == "dpop"

    def headers(self, method: str, url: str) -> Dict[str, str]:
        """Request headers for the API that the token is for.

        A Bearer token gives ``Authorization: Bearer …``. A DPoP token gives
        ``Authorization: DPoP …`` plus a new ``DPoP`` proof for *method* and
        *url*. Call it once per request: a proof is for one request only.
        """
        if self.is_dpop:
            if self.dpop is None:
                raise LumoAuthConfigError("this token is DPoP-bound but no DPoP signer is attached")
            return self.dpop.headers(method, url, self.access_token)
        return {"Authorization": f"Bearer {self.access_token}"}


@dataclass(frozen=True)
class IdentityAssertion:
    """Answer of :meth:`AuthResource.request_identity_assertion`.

    ``assertion`` is a signed JWT with ``typ`` ``oauth-id-jag+jwt``. It is a
    grant and not an access token: present it once, within five minutes, at
    the authorization server that ``audience`` names
    (:meth:`AuthResource.redeem_identity_assertion`). It is not part of
    ``repr``.
    """

    assertion: str = field(repr=False)
    expires_in: Optional[int] = None
    scope: Optional[str] = None
    audience: str = ""


@dataclass(frozen=True)
class WorkloadGrant:
    """Answer of :meth:`AuthResource.request_workload_grant`.

    ``grant`` is the signed statement (a JWT with ``typ`` ``oauth-wag+jwt``)
    that names the agent at one authorization server. It is not an access
    token: present it at that server's token endpoint
    (:meth:`AuthResource.redeem_workload_grant`). It lives minutes and can be
    used once. ``scope`` is what LumoAuth asserted in it, when the
    organization lists scopes for that server; ``audience`` is the
    authorization server it was requested for.
    """

    grant: str = field(repr=False)
    expires_in: Optional[int] = None
    scope: Optional[str] = None
    audience: str = ""


def _external_token_endpoint(url: Any) -> str:
    """Check a token endpoint that the caller names for a grant.

    A grant is a credential, so it goes only to an absolute https URL
    (http for localhost, 127.0.0.1 and [::1]) without a fragment, without
    user information and without white space or control characters.
    """
    refusal = LumoAuthValidationError(
        "token_endpoint must be an absolute https:// URL, written with a lower-case "
        "scheme, without a fragment and without user information "
        "(http:// only for localhost, 127.0.0.1 and [::1])"
    )
    # urlsplit() drops some of these characters by itself, so look first.
    if not isinstance(url, str) or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise refusal
    # The scheme in lower case: the HTTP layer takes any other text for a
    # path of the organization's own host.
    if not url.startswith(("https://", "http://")):
        raise refusal
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        raise refusal from None
    scheme = parts.scheme.lower()
    if (
        not host
        or scheme not in ("https", "http")
        or (scheme == "http" and host not in LOOPBACK_HOSTS)
        or parts.fragment
        or "#" in url
        or "@" in parts.netloc
    ):
        raise refusal
    return url


class AuthResource:
    """OAuth 2.1 endpoints (org-scoped): authorize, token, userinfo, revoke, end session.

    ``client_id`` and ``client_secret`` are the defaults of the calls that
    authenticate an application: introspection, the device and CIBA grants
    and pushed authorization requests. A call that names its own
    ``client_id`` uses only the credentials that it is given.
    """

    def __init__(
        self,
        http: HttpClient,
        *,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
    ) -> None:
        self._http = http
        self._client_id = client_id or None
        self._client_secret = client_secret or None
        # One JARM verifier (and key cache) per client ID.
        self._jarm_verifiers: Dict[str, Any] = {}
        self._id_token_verifiers: Dict[str, Any] = {}

    def __repr__(self) -> str:  # never shows the secret
        return f"AuthResource(client_id={self._client_id!r})"

    # ── Authorization URL ─────────────────────────────────────────────

    def authorization_url(
        self,
        *,
        client_id: Optional[str] = None,
        redirect_uri: Optional[str] = None,
        scope: str = "openid profile email",
        state: Optional[str] = None,
        response_type: str = "code",
        code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
        prompt: Optional[str] = None,
        access_type: Optional[str] = None,
        extra: Optional[Mapping[str, str]] = None,
        request_uri: Optional[str] = None,
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> str:
        """Build the URL to redirect a user to for the authorization-code flow.

        With ``request_uri`` (the answer of :meth:`push_authorization_request`)
        the URL carries only ``client_id`` and ``request_uri`` (RFC 9126 §4):
        every other parameter was pushed, and the other arguments are not
        used. ``client_id`` defaults to the configured client ID.

        ``authorization_details`` (RFC 9396: a list of objects with a
        ``type``, or its JSON text) asks for rich authorization; the SDK
        checks only that shape and sends it as one JSON value.

        This method sends no request.
        """
        _, path = self._http._fill_route("oauth.authorize", None)
        cid = client_id or self._client_id
        if not cid:
            raise LumoAuthConfigError("authorization_url() needs the client_id")
        if request_uri:
            query = urlencode({"client_id": cid, "request_uri": request_uri})
            return f"{self._http.base_url}{path}?{query}"
        if not redirect_uri:
            raise LumoAuthValidationError("authorization_url() needs the redirect_uri (or a request_uri)")
        params: Dict[str, str] = {
            "response_type": response_type,
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "scope": scope,
        }
        if state is not None:
            params["state"] = state
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = code_challenge_method or "S256"
        if prompt:
            params["prompt"] = prompt
        if access_type:
            params["access_type"] = access_type
        if authorization_details is not None:
            params["authorization_details"] = authorization_details_param(authorization_details)
        if extra:
            params.update(extra)
            if "authorization_details" in extra:
                params["authorization_details"] = authorization_details_param(extra["authorization_details"])
        return f"{self._http.base_url}{path}?{urlencode(params)}"

    # ── Pushed authorization requests (RFC 9126) ──────────────────────

    def push_authorization_request(
        self,
        params: Mapping[str, Any],
        *,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
        client_auth_method: str = "client_secret_basic",
        dpop: Optional["DpopProofSigner"] = None,
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> PushedAuthorizationRequest:
        """Send the parameters of an authorization request to LumoAuth first (RFC 9126).

        *params* are the usual authorization parameters (``redirect_uri``,
        ``scope``, ``state``, ``code_challenge``, ``response_mode``,
        ``authorization_details`` as a list, ...), or
        a signed request object as ``request`` (see
        :meth:`create_request_object`). ``response_type`` defaults to
        ``code`` when there is no ``request``; ``scope`` may be a list. The
        application authenticates as at the token endpoint, and its
        ``client_id`` is sent in the body too. ``dpop`` binds the
        authorization code to that key.

        Then redirect the browser to
        ``authorization_url(request_uri=pushed.request_uri)``, which carries
        only ``client_id`` and ``request_uri``. An application with "Require
        PAR" on, and every FAPI 2.0 application, must sign in this way.

        Raises:
            LumoAuthValidationError: *params* name another ``client_id`` or
                carry ``request_uri``.
            LumoAuthAuthenticationError: ``invalid_client``.
            LumoAuthApiError: ``invalid_request``, ``invalid_target``,
                ``invalid_request_object``, ...
        """
        body = _form_params(params)
        if authorization_details is not None:
            if "authorization_details" in body:
                raise LumoAuthValidationError("pass authorization_details in params or as the argument, not both")
            body["authorization_details"] = authorization_details_param(authorization_details)
        if "request_uri" in body:
            raise LumoAuthValidationError("request_uri is not allowed in a pushed authorization request")
        build = self._client_auth(
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=client_auth_method,
        )
        cid = build.client_id  # type: ignore[attr-defined]
        if body.get("client_id") not in (None, cid):
            raise LumoAuthValidationError(
                f"params name client_id {body['client_id']!r}, but the request is made as {cid!r}"
            )
        if "request" not in body:
            body.setdefault("response_type", "code")
        if cid:
            body["client_id"] = cid
        # A new assertion / attestation proof for each attempt (a use_dpop_nonce retry included).
        answer = self._http.call("oauth.par", auth=False, dpop=dpop, prepare=_per_attempt(body, build))
        if not isinstance(answer, dict) or not isinstance(answer.get("request_uri"), str) or not answer["request_uri"]:
            raise LumoAuthValidationError("unexpected pushed authorization response: no request_uri")
        return PushedAuthorizationRequest(
            request_uri=answer["request_uri"],
            expires_in=_int_or_none(answer.get("expires_in")),
            raw=dict(answer),
        )

    def end_session_url(
        self,
        *,
        id_token_hint: Optional[str] = None,
        post_logout_redirect_uri: Optional[str] = None,
        state: Optional[str] = None,
    ) -> str:
        """Build the OpenID Connect end-session URL (RP-initiated logout).

        Send the browser to this URL to end the user's LumoAuth session, after
        you clear your own session. Pass the last ID token that the user got
        as ``id_token_hint`` (an expired one is fine): without it LumoAuth
        asks the user to confirm and ignores ``post_logout_redirect_uri``.
        ``post_logout_redirect_uri`` must be an absolute URL that is
        registered as a post-logout redirect URI of the application.
        LumoAuth adds ``state`` to that URL when it redirects back.

        This method sends no request.
        """
        _, path = self._http._fill_route("oauth.logout", None)
        params: Dict[str, str] = {}
        if id_token_hint:
            params["id_token_hint"] = id_token_hint
        if post_logout_redirect_uri:
            params["post_logout_redirect_uri"] = post_logout_redirect_uri
        if state:
            params["state"] = state
        url = f"{self._http.base_url}{path}"
        return f"{url}?{urlencode(params)}" if params else url

    # ── Token endpoint flows (form-encoded) ───────────────────────────

    def exchange_code(
        self,
        code: str,
        redirect_uri: str,
        *,
        client_id: str,
        client_secret: Optional[str] = None,
        code_verifier: Optional[str] = None,
        dpop: Optional["DpopProofSigner"] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> Dict[str, Any]:
        """Exchange an authorization code for tokens.

        ``dpop`` signs the request with a DPoP proof (RFC 9449), so the
        issued token is bound to that key and ``token_type`` is ``DPoP``.
        ``client_secret`` is sent in the form body. A client that signs in
        without a secret passes ``client_assertion`` (``private_key_jwt``: a
        JWT, a ``ClientAssertionSigner`` or a function) or
        ``client_attestation`` instead; one method only.

        ``authorization_details`` (RFC 9396 §6.2) asks for a subset of the
        granted details: ``[]`` for none; without it the token carries the
        whole grant. The answer's ``authorization_details`` is what was issued.
        """
        data: Dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
        }
        apply = self._key_based_auth(data, client_id, client_secret, client_assertion, client_attestation)
        if code_verifier:
            data["code_verifier"] = code_verifier
        _add_subset(data, authorization_details)
        return self._token_request(data, dpop=dpop, apply=apply)

    def refresh_token(
        self,
        refresh_token: str,
        *,
        client_id: str,
        client_secret: Optional[str] = None,
        scopes: Optional[List[str]] = None,
        dpop: Optional["DpopProofSigner"] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> Dict[str, Any]:
        """Refresh an access token. ``dpop`` binds the new token to that key.

        Client authentication as for :meth:`exchange_code`. A refresh keeps
        the granted ``authorization_details``; ``authorization_details`` asks
        for a subset (``[]`` for none). A wider request is refused by
        LumoAuth with ``invalid_authorization_details``.
        """
        data: Dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        }
        apply = self._key_based_auth(data, client_id, client_secret, client_assertion, client_attestation)
        if scopes:
            data["scope"] = " ".join(scopes)
        _add_subset(data, authorization_details)
        return self._token_request(data, dpop=dpop, apply=apply)

    def client_credentials(
        self,
        client_id: str,
        client_secret: Optional[str] = None,
        scopes: Optional[List[str]] = None,
        dpop: Optional["DpopProofSigner"] = None,
        *,
        client_assertion: Optional[ClientAssertion] = None,
        resource: Optional[str] = None,
        client_attestation: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """OAuth 2.0 client-credentials grant (machine-to-machine).

        Authenticate with exactly one of ``client_secret`` (sent in the form
        body), ``client_assertion`` (``private_key_jwt``, RFC 7523: a JWT from
        :meth:`lumoauth.ClientAssertionSigner.create`, the signer itself, or
        a function) and ``client_attestation`` (a
        :class:`~lumoauth.ClientAttestation`, or the two headers that it
        made): the server accepts one method per request.

        ``resource`` (RFC 8707) is the absolute URL of the API that the token
        is for, such as ``"https://api.example.com"``. It becomes the token's
        ``aud``. When the application lists audience URIs, the address must
        be one of them or start with one (otherwise ``invalid_target``).
        Without it the token's ``aud`` is the client ID. One value: LumoAuth
        keeps only the last of repeated ``resource`` parameters.

        ``dpop`` (a :class:`~lumoauth.dpop.DpopProofSigner`) sends a DPoP
        proof, so the token is sender-constrained and ``token_type`` is
        ``DPoP``. A ``use_dpop_nonce`` answer is retried once.
        """
        if sum(1 for v in (client_secret, client_assertion, client_attestation) if v) != 1:
            raise LumoAuthValidationError(
                "pass exactly one of client_secret, client_assertion and client_attestation to client_credentials()"
            )
        data: Dict[str, str] = {
            "grant_type": "client_credentials",
            "client_id": client_id,
        }
        apply = self._key_based_auth(data, client_id, client_secret, client_assertion, client_attestation)
        if scopes:
            data["scope"] = " ".join(scopes)
        if resource:
            data["resource"] = resource
        return self._token_request(data, dpop=dpop, apply=apply)

    def token_exchange(
        self,
        subject_token: str,
        *,
        actor_token: Optional[str] = None,
        audience: Optional[str] = None,
        scopes: Optional[List[str]] = None,
        subject_token_type: str = ACCESS_TOKEN_TYPE,
        actor_token_type: str = ACCESS_TOKEN_TYPE,
        resource: Optional[str] = None,
        dpop: Optional["DpopProofSigner"] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_auth_method: str = "client_secret_basic",
        client_attestation: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """RFC 8693 token exchange (delegation, MCP audience scoping).

        Client authentication: an agent that sends its own token as
        ``actor_token`` needs none. A confidential application that exchanges
        a token (the application's token exchange) authenticates as at the
        token endpoint: pass ``client_id`` with ``client_secret`` (sent as
        HTTP Basic by default; ``client_auth_method="client_secret_post"``
        sends it in the form body), or with ``client_assertion``
        (``private_key_jwt``, RFC 7523: a JWT from
        :meth:`lumoauth.ClientAssertionSigner.create`, or the signer itself),
        or with ``client_attestation``. Pass one method, never two.

        ``subject_token_type`` / ``actor_token_type`` declare what kind of token
        is being exchanged (``ACCESS_TOKEN_TYPE``, ``JWT_TOKEN_TYPE``,
        ``ID_TOKEN_TYPE`` or ``REFRESH_TOKEN_TYPE``); the server refuses a token
        that does not match its declared type.

        ``resource`` (RFC 8707: the absolute https URL of the API) becomes the
        issued token's ``aud``. Without it an agent on-behalf-of
        token is bound to the acting agent's own id. ``audience`` is sent as the
        RFC 8693 parameter but LumoAuth binds ``aud`` from ``resource`` only.

        ``dpop`` sends a DPoP proof with the exchange, so the issued token is
        bound to that key (needed for MCP servers that require DPoP).
        """
        # An empty actor token must not turn the exchange into one without an actor.
        require_token(subject_token, "subject_token")
        checked_secret(actor_token, "actor_token", LumoAuthValidationError)
        data: Dict[str, str] = {
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "subject_token": subject_token,
            "subject_token_type": subject_token_type,
        }
        if actor_token:
            data["actor_token"] = actor_token
            data["actor_token_type"] = actor_token_type
        if audience:
            data["audience"] = audience
        if resource:
            data["resource"] = resource
        if scopes:
            data["scope"] = " ".join(scopes)
        _check_client_authentication(
            client_id=client_id or getattr(client_attestation, "client_id", None),
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=client_auth_method,
        )
        audience = self._http.issuer if (client_assertion or client_attestation) else None

        def apply(form: Dict[str, str]) -> Optional[Dict[str, str]]:
            return _client_authentication(
                form,
                client_id=client_id,
                client_secret=client_secret,
                client_assertion=client_assertion,
                client_attestation=client_attestation,
                method=client_auth_method,
                audience=audience,
            )

        return self._token_request(data, dpop=dpop, apply=apply)

    def request_workload_grant(
        self,
        subject_token: str,
        audience: str,
        *,
        scopes: Union[str, Sequence[str], None] = None,
        subject_token_type: str = ACCESS_TOKEN_TYPE,
        dpop: Optional["DpopProofSigner"] = None,
    ) -> WorkloadGrant:
        """Ask LumoAuth for a Workload Authorization Grant for an agent.

        The organization is the agent's platform and LumoAuth its Workload
        Identity Provider: the answer is a short-lived signed statement that
        names the agent at one other authorization server. The agent presents
        it there (:meth:`redeem_workload_grant`) and gets an access token
        from that server.

        ``subject_token`` is the agent's own access token: it is the
        credential of this call, so no client authentication is sent.
        ``audience`` is the issuer identifier of the other authorization
        server, exactly as an administrator listed it under Agents › Agent
        platforms (a trailing slash counts). ``scopes`` asks for some of the
        scopes that the organization lists for that server; without it the
        grant carries all of them.

        Pass ``dpop`` when the agent's token is DPoP-bound.
        :meth:`lumoauth.LumoAuthAgent.request_workload_grant` does all of
        this with the agent's own token.

        Raises:
            LumoAuthValidationError: An empty token or audience, or an answer
                that is not a grant.
            LumoAuthApiError: LumoAuth refused: ``invalid_target`` (the
                server is not listed, or the agent is not named for it),
                ``invalid_scope``, ``invalid_grant``, ``budget_exceeded``.
        """
        if not isinstance(subject_token, str) or not subject_token:
            raise LumoAuthValidationError("subject_token is required: the agent's own access token")
        if not isinstance(audience, str) or not audience:
            raise LumoAuthValidationError(
                "audience is required: the issuer identifier of the authorization server"
            )
        data: Dict[str, str] = {
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "requested_token_type": WORKLOAD_GRANT_TOKEN_TYPE,
            "audience": audience,
            "subject_token": subject_token,
            "subject_token_type": subject_token_type,
        }
        scope = _grant_scope(scopes)
        if scope:
            data["scope"] = scope
        answer = self._token_request(data, dpop=dpop)
        grant = answer.get("access_token") if isinstance(answer, dict) else None
        if (
            not isinstance(grant, str)
            or not grant
            or answer.get("issued_token_type") != WORKLOAD_GRANT_TOKEN_TYPE
        ):
            raise LumoAuthValidationError(
                "unexpected answer to a Workload Authorization Grant request: "
                "no grant of type " + WORKLOAD_GRANT_TOKEN_TYPE
            )
        expires_in = answer.get("expires_in")
        return WorkloadGrant(
            grant=grant,
            expires_in=int(expires_in) if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool) else None,
            scope=answer.get("scope") if isinstance(answer.get("scope"), str) else None,
            audience=audience,
        )

    def redeem_workload_grant(
        self,
        assertion: Union[str, WorkloadGrant],
        resource: str,
        *,
        scopes: Union[str, Sequence[str], None] = None,
        dpop: Optional["DpopProofSigner"] = None,
        token_endpoint: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Present a Workload Authorization Grant and get an access token.

        ``assertion`` is the grant (the string, or the
        :class:`WorkloadGrant` from :meth:`request_workload_grant`).
        ``resource`` (RFC 8707) is the one API or MCP server that the token
        is for. ``scopes`` narrows what the authorization server would give.

        Without ``token_endpoint`` the grant goes to the token endpoint of
        the organization this client is configured for: use that when the
        organization registered the agent's platform. With ``token_endpoint``
        it goes to that URL: the token endpoint of the authorization server
        the grant was requested for (absolute ``https``).

        The grant is the only credential of this call. No client
        authentication, API key or bearer token is sent. ``dpop`` binds the
        issued token to the signer's key. A grant can be used once, and the
        answer never holds a refresh token: request a new grant when the
        access token expires.

        Raises:
            LumoAuthValidationError: An empty grant or resource, or a
                ``token_endpoint`` that is not an acceptable URL.
            LumoAuthApiError: The authorization server refused the grant.
        """
        grant = assertion.grant if isinstance(assertion, WorkloadGrant) else assertion
        if not isinstance(grant, str) or not grant:
            raise LumoAuthValidationError("assertion is required: the Workload Authorization Grant")
        if not isinstance(resource, str) or not resource:
            raise LumoAuthValidationError(
                "resource is required: the one API or MCP server the token is for"
            )
        data: Dict[str, str] = {
            "grant_type": JWT_BEARER_GRANT,
            "assertion": grant,
            "resource": resource,
        }
        scope = _grant_scope(scopes)
        if scope:
            data["scope"] = scope
        if token_endpoint is None:
            return self._token_request(data, dpop=dpop)
        # Another authorization server: this URL and no other (a redirect is
        # an error, not a second request with the grant).
        return self._http.request(
            "POST",
            _external_token_endpoint(token_endpoint),
            data=data,
            auth=False,
            dpop=dpop,
            allow_redirects=False,
        )

    # ── Transaction tokens ────────────────────────────────────────────

    def request_transaction_token(
        self,
        subject_token: str,
        *,
        purpose: Optional[str] = None,
        scopes: Union[str, Sequence[str], None] = None,
        subject_token_type: str = ACCESS_TOKEN_TYPE,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_auth_method: str = "client_secret_basic",
        client_attestation: Optional[Any] = None,
        dpop: Optional["DpopProofSigner"] = None,
    ) -> TransactionToken:
        """Exchange the token of an incoming request for a transaction token.

        The entry service of a call chain makes this call. The transaction
        token lasts 300 seconds and carries the user, the scope, the purpose
        and the requesting workload to the services behind it. They check it
        with :func:`lumoauth.verify_transaction_token`.

        Args:
            subject_token: The token of the incoming request.
            purpose: What the transaction is for, such as
                ``"schedule-meeting"``: 1 to 64 printable ASCII characters
                without a space.
            scopes: Fewer scopes than the subject token holds. Without it the
                transaction token carries the scope of the subject token.
            subject_token_type: ``ACCESS_TOKEN_TYPE`` (default),
                ``ID_TOKEN_TYPE`` or ``JWT_TOKEN_TYPE``.
            client_id, client_secret, client_assertion, client_attestation,
            client_auth_method: The application that makes the call, as in
                :meth:`token_exchange`. Default: the client ID and secret of
                the client.

        Raises:
            LumoAuthValidationError: An empty subject token, a refresh token
                as subject, or a malformed purpose (no request is sent). Also
                for an answer that is not a transaction token.
            LumoAuthConfigError: No client ID is configured.
            LumoAuthApiError: ``invalid_request`` (the organization has not
                switched transaction tokens on), ``unauthorized_client``,
                ``invalid_scope``.
        """
        if not isinstance(subject_token, str) or not subject_token:
            raise LumoAuthValidationError("subject_token is required: the token of the incoming request")
        if subject_token_type not in (ACCESS_TOKEN_TYPE, ID_TOKEN_TYPE, JWT_TOKEN_TYPE):
            raise LumoAuthValidationError(
                "subject_token_type must be ACCESS_TOKEN_TYPE, ID_TOKEN_TYPE or JWT_TOKEN_TYPE: "
                "a refresh token cannot become a transaction token"
            )
        if purpose is not None and (not isinstance(purpose, str) or _PURPOSE.fullmatch(purpose) is None):
            raise LumoAuthValidationError(
                "purpose must be 1 to 64 printable ASCII characters without a space"
            )
        data: Dict[str, str] = {
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "subject_token": subject_token,
            "subject_token_type": subject_token_type,
            "requested_token_type": TRANSACTION_TOKEN_TYPE,
        }
        if purpose:
            data["purpose"] = purpose
        scope = _grant_scope(scopes)
        if scope:
            data["azd"] = json.dumps({"scope": scope}, separators=(",", ":"))
        build = self._client_auth(
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=client_auth_method,
        )
        answer = self._token_request(data, dpop=dpop, apply=build)
        token = answer.get("access_token") if isinstance(answer, dict) else None
        if not isinstance(token, str) or not token or answer.get("issued_token_type") != TRANSACTION_TOKEN_TYPE:
            raise LumoAuthValidationError(
                "unexpected answer to a transaction token request: no token of type " + TRANSACTION_TOKEN_TYPE
            )
        return TransactionToken(token=token, expires_in=_int_or_none(answer.get("expires_in")))

    # ── Identity Assertion Authorization Grant (ID-JAG) ───────────────

    def request_identity_assertion(
        self,
        id_token: str,
        audience: str,
        *,
        scopes: Union[str, Sequence[str], None] = None,
        resource: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_auth_method: str = "client_secret_basic",
        client_attestation: Optional[Any] = None,
    ) -> IdentityAssertion:
        """Exchange the user's ID token for an assertion for another application's authorization server.

        This is the call of the requesting application at the identity
        provider (Cross App Access). The answer names the user at one other
        authorization server. The application presents it there
        (:meth:`redeem_identity_assertion`) and gets an access token, with no
        second consent screen.

        Args:
            id_token: The user's ID token from this organization.
            audience: The issuer of the other authorization server, exactly
                as its discovery document publishes it. The SDK sends it
                unchanged: a trailing slash counts.
            scopes: The scopes to ask for at that server.
            resource: The one API or MCP server that the access token is for.
            client_id, client_secret, client_assertion, client_attestation,
            client_auth_method: The application that makes the call. Default:
                the client ID and secret of the client.

        Raises:
            LumoAuthValidationError: An empty ID token or audience (no request
                is sent), or an answer that is not an assertion.
            LumoAuthConfigError: The client has no credential.
            LumoAuthApiError: ``invalid_target`` (no policy for the audience),
                ``invalid_scope``, ``invalid_grant``, ``unauthorized_client``,
                ``access_denied``.
        """
        if not isinstance(id_token, str) or not id_token:
            raise LumoAuthValidationError("id_token is required: the user's ID token")
        if not isinstance(audience, str) or not audience:
            raise LumoAuthValidationError(
                "audience is required: the issuer of the other authorization server"
            )
        if resource is not None and (not isinstance(resource, str) or not resource):
            raise LumoAuthValidationError("resource must be a non-empty string")
        build = self._credentialed_client(
            client_id, client_secret, client_assertion, client_attestation, client_auth_method
        )
        data: Dict[str, str] = {
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "requested_token_type": IDENTITY_ASSERTION_TOKEN_TYPE,
            "subject_token": id_token,
            "subject_token_type": ID_TOKEN_TYPE,
            "audience": audience,
        }
        scope = _grant_scope(scopes)
        if scope:
            data["scope"] = scope
        if resource:
            data["resource"] = resource
        answer = self._token_request(data, apply=build)
        assertion = answer.get("access_token") if isinstance(answer, dict) else None
        if (
            not isinstance(assertion, str)
            or not assertion
            or answer.get("issued_token_type") != IDENTITY_ASSERTION_TOKEN_TYPE
        ):
            raise LumoAuthValidationError(
                "unexpected answer to an identity assertion request: no assertion of type "
                + IDENTITY_ASSERTION_TOKEN_TYPE
            )
        return IdentityAssertion(
            assertion=assertion,
            expires_in=_int_or_none(answer.get("expires_in")),
            scope=_str_or_none(answer.get("scope")),
            audience=audience,
        )

    def redeem_identity_assertion(
        self,
        assertion: Union[str, IdentityAssertion],
        *,
        scopes: Union[str, Sequence[str], None] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_auth_method: str = "client_secret_basic",
        client_attestation: Optional[Any] = None,
        dpop: Optional["DpopProofSigner"] = None,
    ) -> Dict[str, Any]:
        """Present an identity assertion at this organization and get an access token.

        This is the call at the authorization server that the assertion
        names: the organization of this client. The application authenticates
        with its own credentials at this organization. The answer never has a
        refresh token: when the access token expires, request a new assertion
        and redeem it.

        An assertion works once and lasts five minutes. The SDK does not
        cache it, and it does not repeat the call after an error.

        Args:
            assertion: The assertion, or the :class:`IdentityAssertion`.
            scopes: Fewer scopes than the assertion carries.
            dpop: A :class:`~lumoauth.dpop.DpopProofSigner`. The access token
                is then bound to its key.

        Returns:
            The token answer: ``access_token``, ``token_type``,
            ``expires_in`` and ``scope``.

        Raises:
            LumoAuthValidationError: An empty assertion (no request is sent),
                or an answer without an access token.
            LumoAuthConfigError: The client has no credential.
            LumoAuthApiError: ``invalid_grant`` (a replayed or expired
                assertion, an unknown issuer, a user who cannot be matched),
                ``invalid_scope``, ``unauthorized_client``, ``access_denied``.
        """
        value = assertion.assertion if isinstance(assertion, IdentityAssertion) else assertion
        if not isinstance(value, str) or not value:
            raise LumoAuthValidationError("assertion is required: the identity assertion")
        build = self._credentialed_client(
            client_id, client_secret, client_assertion, client_attestation, client_auth_method
        )
        data: Dict[str, str] = {"grant_type": JWT_BEARER_GRANT, "assertion": value}
        scope = _grant_scope(scopes)
        if scope:
            data["scope"] = scope
        answer = self._token_request(data, dpop=dpop, apply=build)
        if not isinstance(answer, dict) or not isinstance(answer.get("access_token"), str) or not answer["access_token"]:
            raise LumoAuthValidationError("unexpected answer to an identity assertion: no access_token")
        result = dict(answer)
        # This grant gives no refresh token: the member is always present and empty.
        result["refresh_token"] = None
        return result

    def _credentialed_client(
        self,
        client_id: Optional[str],
        client_secret: Optional[str],
        client_assertion: Optional[ClientAssertion],
        client_attestation: Optional[Any],
        method: str,
    ) -> Callable[[Dict[str, str]], Optional[Dict[str, str]]]:
        """Client authentication for a call that a public client cannot make."""
        has_own = client_secret or client_assertion is not None or client_attestation is not None
        uses_configured = client_id is None and self._client_secret
        if not has_own and not uses_configured:
            raise LumoAuthConfigError(
                "This call needs a client credential. Create the client with "
                "LumoAuth(client_id=..., client_secret=...) (LUMOAUTH_CLIENT_ID, LUMOAUTH_CLIENT_SECRET), "
                "or pass client_assertion=."
            )
        return self._client_auth(
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=method,
        )

    def revoke(
        self,
        token: str,
        *,
        token_type_hint: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
    ) -> Any:
        """Revoke an access or refresh token.

        ``client_secret`` is sent in the form body. A client without a
        secret passes ``client_assertion`` (``private_key_jwt``) or
        ``client_attestation`` instead, as at the token endpoint.
        """
        data: Dict[str, str] = {"token": token}
        if token_type_hint:
            data["token_type_hint"] = token_type_hint
        if client_assertion is None and client_attestation is None:
            if client_id:
                data["client_id"] = client_id
            if client_secret:
                data["client_secret"] = client_secret
            return self._http.call("oauth.revoke", data=data, auth=False)
        apply = self._key_based_auth(data, client_id or "", client_secret, client_assertion, client_attestation)
        return self._http.call("oauth.revoke", auth=False, prepare=_per_attempt(data, apply))

    # ── Introspection (RFC 7662) ──────────────────────────────────────

    def introspect(
        self,
        token: str,
        *,
        token_type_hint: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
        client_auth_method: str = "client_secret_basic",
    ) -> TokenIntrospection:
        """Ask LumoAuth whether *token* is active, and what it carries.

        The calling application authenticates as at the token endpoint (see
        "Client authentication" in the README): ``client_secret`` (HTTP Basic
        by default, ``client_auth_method="client_secret_post"`` for the form
        body), ``client_assertion`` (``private_key_jwt``) or
        ``client_attestation``. Without arguments the client's configured
        ``client_id`` and ``client_secret`` are used. An agent introspects
        with its own ID and secret the same way.

        ``{"active": false}`` is a normal answer, not an error: the token is
        expired, revoked, unknown, or not for this client. Only the client
        that the token was issued to, or a resource named in its ``aud``, gets
        ``active: True``.

        Raises:
            LumoAuthValidationError: *token* is empty, the arguments combine
                two methods, or the answer has no ``active`` member.
            LumoAuthConfigError: No client ID is given or configured.
            LumoAuthAuthenticationError: ``invalid_client`` (400 or 401).
        """
        if not isinstance(token, str) or not token:
            raise LumoAuthValidationError("introspect() needs the token to look up")
        build = self._client_auth(
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=client_auth_method,
        )
        data: Dict[str, str] = {"token": token}
        if token_type_hint:
            data["token_type_hint"] = token_type_hint
        answer = self._http.call("oauth.introspect", auth=False, prepare=_per_attempt(data, build))
        if not isinstance(answer, dict) or not isinstance(answer.get("active"), bool):
            raise LumoAuthValidationError("unexpected introspection response: no 'active' member")
        return TokenIntrospection.from_answer(answer)

    # ── Device authorization grant (RFC 8628) ─────────────────────────

    def device_authorization(
        self,
        *,
        client_id: Optional[str] = None,
        scope: Union[str, Sequence[str], None] = None,
        resource: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
        client_auth_method: str = "client_secret_basic",
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> DeviceAuthorization:
        """Start a device sign-in (RFC 8628): a CLI, a TV, an agent on a host without a browser.

        A public client sends only ``client_id``; a confidential client
        authenticates as at the token endpoint. ``scope`` is a string or a
        list; without it LumoAuth grants ``openid profile email`` (what the
        client may have of them). ``resource`` (RFC 8707) names the API that
        the token is for.

        Show ``user_code`` and ``verification_uri`` to the user, then call
        :meth:`poll_device_token` with the result.

        Raises:
            LumoAuthAuthenticationError: ``invalid_client``.
            LumoAuthApiError: ``unauthorized_client`` (the client may not use
                the device grant), ``invalid_scope``, ...
        """
        build = self._client_auth(
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=client_auth_method,
        )
        data: Dict[str, str] = {}
        scope_value = _scope_value(scope)
        if scope_value:
            data["scope"] = scope_value
        if resource:
            data["resource"] = resource
        if authorization_details is not None:
            data["authorization_details"] = authorization_details_param(authorization_details)
        answer = self._http.call("oauth.deviceAuthorization", auth=False, prepare=_per_attempt(data, build))
        if not isinstance(answer, dict) or not all(
            isinstance(answer.get(k), str) and answer.get(k) for k in ("device_code", "user_code", "verification_uri")
        ):
            raise LumoAuthValidationError(
                "unexpected device authorization response: no device_code, user_code or verification_uri"
            )
        return DeviceAuthorization(
            device_code=answer["device_code"],
            user_code=answer["user_code"],
            verification_uri=answer["verification_uri"],
            verification_uri_complete=_str_or_none(answer.get("verification_uri_complete")),
            expires_in=_int_or_none(answer.get("expires_in")),
            interval=_int_or_none(answer.get("interval")),
            raw=dict(answer),
        )

    def poll_device_token(
        self,
        device_code: Union[str, DeviceAuthorization],
        *,
        interval: Optional[float] = None,
        expires_in: Optional[float] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
        client_auth_method: str = "client_secret_basic",
        dpop: Optional["DpopProofSigner"] = None,
        cancel: Optional["threading.Event"] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> Dict[str, Any]:
        """Poll the token endpoint until the user approved the device sign-in.

        Pass the :class:`DeviceAuthorization` of :meth:`device_authorization`
        (its ``interval`` and ``expires_in`` are then used), or the device
        code with ``interval`` and ``expires_in``. The SDK waits ``interval``
        seconds (5 when none is known) before each request, adds 5 seconds
        for each ``slow_down`` answer, keeps polling on
        ``authorization_pending``, and makes no request after the deadline.
        Authenticate as for :meth:`device_authorization`; for
        ``private_key_jwt`` pass a ``ClientAssertionSigner`` or a function,
        because each poll needs a new assertion.

        ``cancel`` (a :class:`threading.Event`) stops the wait when it is set.
        ``sleep`` and ``clock`` replace ``time.sleep`` and ``time.monotonic``
        (tests). ``dpop`` binds the issued token to that key.

        Returns:
            The token response (``access_token``, ``token_type``, ...).

        Raises:
            LumoAuthApprovalDeniedError: The user denied (``access_denied``).
            LumoAuthApprovalTimeoutError: ``expired_token``, the deadline
                passed, or ``cancel`` was set.
            LumoAuthApiError: Any other answer, such as ``invalid_grant``.
        """
        code = device_code.device_code if isinstance(device_code, DeviceAuthorization) else device_code
        if not isinstance(code, str) or not code:
            raise LumoAuthValidationError("poll_device_token() needs the device code")
        if isinstance(device_code, DeviceAuthorization):
            interval = device_code.interval if interval is None else interval
            expires_in = device_code.expires_in if expires_in is None else expires_in
        build = self._client_auth(
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=client_auth_method,
            repeated=True,
        )
        grant = {"grant_type": DEVICE_CODE_GRANT, "device_code": code}
        _add_subset(grant, authorization_details)
        return self._poll_token(
            grant,
            build,
            interval=interval,
            expires_in=expires_in,
            dpop=dpop,
            cancel=cancel,
            sleep=sleep,
            clock=clock,
            what="device sign-in",
        )

    # ── CIBA for an application (poll mode) ───────────────────────────

    def backchannel_authorize(
        self,
        *,
        login_hint: Optional[str] = None,
        id_token_hint: Optional[str] = None,
        login_hint_token: Optional[str] = None,
        scope: Union[str, Sequence[str]] = "openid",
        binding_message: Optional[str] = None,
        requested_expiry: Optional[int] = None,
        acr_values: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
        client_auth_method: str = "client_secret_basic",
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> BackchannelAuthorization:
        """Ask a user to approve a sign-in on their own device (OpenID CIBA, poll mode).

        Name the user with exactly one hint: ``login_hint`` (an e-mail
        address or user ID), ``id_token_hint`` or ``login_hint_token``.
        LumoAuth reaches the user by push, or by an e-mail that links to the
        organization's sign-in requests page. ``binding_message`` is shown to
        the user, so that they can match it with your screen.
        ``requested_expiry`` asks for a shorter or longer lifetime in seconds.

        The application must be confidential and have CIBA turned on. It
        authenticates as at the token endpoint. Then call
        :meth:`poll_backchannel_token` with the result. LumoAuth does not say
        whether the hint named a known user: an unknown one gets an answer of
        the same shape, which later expires.

        Raises:
            LumoAuthValidationError: Not exactly one hint, an empty scope or
                a ``requested_expiry`` that is not a positive whole number.
            LumoAuthAuthenticationError: ``invalid_client``.
            LumoAuthApiError: ``unauthorized_client`` (CIBA is off for the
                client or the plan), ``invalid_scope``, ...
        """
        hints = {
            k: v
            for k, v in (("login_hint", login_hint), ("id_token_hint", id_token_hint), ("login_hint_token", login_hint_token))
            if v
        }
        if len(hints) != 1:
            raise LumoAuthValidationError(
                "backchannel_authorize() needs exactly one of login_hint, id_token_hint and login_hint_token"
            )
        scope_value = _scope_value(scope)
        if not scope_value:
            raise LumoAuthValidationError("backchannel_authorize() needs a scope, such as 'openid'")
        if requested_expiry is not None and (
            isinstance(requested_expiry, bool) or not isinstance(requested_expiry, int) or requested_expiry <= 0
        ):
            raise LumoAuthValidationError("requested_expiry must be a positive whole number of seconds")
        build = self._client_auth(
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=client_auth_method,
        )
        data: Dict[str, str] = {"scope": scope_value, **hints}
        if binding_message:
            data["binding_message"] = binding_message
        if requested_expiry is not None:
            data["requested_expiry"] = str(requested_expiry)
        if acr_values:
            data["acr_values"] = acr_values
        if authorization_details is not None:
            data["authorization_details"] = authorization_details_param(authorization_details)
        answer = self._http.call("oauth.backchannelAuthorize", auth=False, prepare=_per_attempt(data, build))
        if not isinstance(answer, dict) or not isinstance(answer.get("auth_req_id"), str) or not answer["auth_req_id"]:
            raise LumoAuthValidationError("unexpected backchannel authentication response: no auth_req_id")
        return BackchannelAuthorization(
            auth_req_id=answer["auth_req_id"],
            expires_in=_int_or_none(answer.get("expires_in")),
            interval=_int_or_none(answer.get("interval")),
            raw=dict(answer),
        )

    def poll_backchannel_token(
        self,
        auth_req_id: Union[str, BackchannelAuthorization],
        *,
        interval: Optional[float] = None,
        expires_in: Optional[float] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_assertion: Optional[ClientAssertion] = None,
        client_attestation: Optional[Any] = None,
        client_auth_method: str = "client_secret_basic",
        dpop: Optional["DpopProofSigner"] = None,
        cancel: Optional["threading.Event"] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> Dict[str, Any]:
        """Poll the token endpoint until the user answered a CIBA request.

        The grant is ``urn:openid:params:grant-type:ciba``, and the rules,
        arguments and errors are those of :meth:`poll_device_token`: wait the
        interval (5 seconds when none is known), +5 seconds for each
        ``slow_down``, ``access_denied`` raises
        :class:`~lumoauth.LumoAuthApprovalDeniedError`, ``expired_token`` or
        the deadline :class:`~lumoauth.LumoAuthApprovalTimeoutError`.
        Authenticate as the client that started the request.
        """
        request_id = auth_req_id.auth_req_id if isinstance(auth_req_id, BackchannelAuthorization) else auth_req_id
        if not isinstance(request_id, str) or not request_id:
            raise LumoAuthValidationError("poll_backchannel_token() needs the auth_req_id")
        if isinstance(auth_req_id, BackchannelAuthorization):
            interval = auth_req_id.interval if interval is None else interval
            expires_in = auth_req_id.expires_in if expires_in is None else expires_in
        build = self._client_auth(
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=client_auth_method,
            repeated=True,
        )
        grant = {"grant_type": CIBA_GRANT, "auth_req_id": request_id}
        _add_subset(grant, authorization_details)
        return self._poll_token(
            grant,
            build,
            interval=interval,
            expires_in=expires_in,
            dpop=dpop,
            cancel=cancel,
            sleep=sleep,
            clock=clock,
            what="sign-in request",
        )

    # ── Client attestation (attest_jwt_client_auth) ───────────────────

    def client_attestation_headers(
        self,
        attestation: str,
        instance_key: Any,
        *,
        alg: Optional[str] = None,
        challenge: Optional[str] = None,
        client_id: Optional[str] = None,
    ) -> Dict[str, str]:
        """The two headers of attestation-based client authentication for one request.

        Returns ``{"OAuth-Client-Attestation": <attestation as given>,
        "OAuth-Client-Attestation-PoP": <a new proof>}``; the proof is signed
        with *instance_key* for this client's issuer, with ``challenge`` when
        given. Each proof works once: for several requests, pass a
        :class:`~lumoauth.ClientAttestation` as ``client_attestation=`` to the
        calls instead, and the SDK signs a new proof for each request. Send
        ``client_id`` in the body too (the calls of this SDK do). Needs
        ``cryptography``.
        """
        from lumoauth.client_attestation import ClientAttestation

        made = ClientAttestation(attestation, instance_key, alg=alg, client_id=client_id)
        return made.headers(self._http.issuer, challenge=challenge)

    # ── Signed request objects (JAR, RFC 9101) ────────────────────────

    def create_request_object(
        self,
        params: Mapping[str, Any],
        *,
        key: Any,
        alg: Optional[str] = None,
        kid: Optional[str] = None,
        client_id: Optional[str] = None,
        lifetime: int = 300,
        authorization_details: Optional[AuthorizationDetails] = None,
    ) -> str:
        """Sign the authorization parameters as a request object (JAR, RFC 9101).

        ``aud`` is this client's issuer identifier, and ``client_id``
        defaults to the configured client. Send the result as ``request`` in
        :meth:`push_authorization_request`. See
        :func:`lumoauth.jar.create_request_object` for the claims, the keys
        and the algorithms. Sends no request. Needs ``cryptography``.
        """
        from lumoauth.jar import create_request_object

        cid = client_id or self._client_id
        if not cid:
            raise LumoAuthConfigError("create_request_object() needs the client_id")
        if authorization_details is not None:
            if "authorization_details" in params:
                raise LumoAuthValidationError("pass authorization_details in params or as the argument, not both")
            params = {**params, "authorization_details": authorization_details}
        return create_request_object(
            params, key=key, client_id=cid, audience=self._http.issuer, alg=alg, kid=kid, lifetime=lifetime
        )

    # ── Signed authorization responses (JARM) ─────────────────────────

    def verify_authorization_response(
        self,
        response: str,
        *,
        client_id: Optional[str] = None,
        expected_state: Optional[str] = None,
        now: Optional[float] = None,
    ) -> "AuthorizationResponse":
        """Verify the ``response`` parameter of a callback (``response_mode=*.jwt``).

        Checks the signature against the organization's keys (read through
        its discovery document and cached per client), ``alg`` (never
        ``none`` or HMAC), ``iss`` = this client's issuer, ``aud`` =
        ``client_id`` (default: the configured client), ``exp`` and, when
        given, ``expected_state``. Returns
        :class:`~lumoauth.jarm.AuthorizationResponse`; an error answer of
        LumoAuth is returned in ``error``, not raised. Needs ``cryptography``.

        Raises:
            LumoAuthTokenError: The response is not acceptable (``RESPONSE_*``
                codes, or ``TOKEN_KEYS_UNAVAILABLE`` when the keys cannot be
                read).
        """
        from lumoauth.jarm import AuthorizationResponseVerifier

        cid = client_id or self._client_id
        if not cid:
            raise LumoAuthConfigError("verify_authorization_response() needs the client_id (the aud)")
        verifiers = self._jarm_verifiers
        verifier = verifiers.get(cid)
        if verifier is None:
            verifier = AuthorizationResponseVerifier(
                self._http.issuer,
                client_id=cid,
                verify_tls=self._http.verify_tls,
                metadata_base=self._http.api_base,
            )
            verifiers[cid] = verifier
        return verifier.verify(response, expected_state=expected_state, now=now)

    def verify_id_token(
        self,
        token: str,
        *,
        client_id: Optional[str] = None,
        nonce: Optional[str] = None,
        now: Optional[float] = None,
    ) -> "IdTokenClaims":
        """Verify the ``id_token`` of a sign-in and return its claims.

        Checks the signature against the organization's keys (read through
        its discovery document and cached per client), ``alg`` (never
        ``none`` or HMAC), ``typ``, ``iss`` = this client's issuer, ``aud`` =
        ``client_id`` (default: the configured client), ``azp``, ``exp``,
        ``iat``, ``sub`` and, when given, ``nonce``: pass the value that you
        sent with the sign-in. Returns
        :class:`~lumoauth.id_token.IdTokenClaims`. Needs ``cryptography``.

        Raises:
            LumoAuthTokenError: The token is not acceptable (``ID_TOKEN_*``
                codes, or ``TOKEN_KEYS_UNAVAILABLE`` when the keys cannot be
                read).
        """
        from lumoauth.id_token import IdTokenVerifier

        cid = client_id or self._client_id
        if not cid:
            raise LumoAuthConfigError("verify_id_token() needs the client_id (the aud)")
        verifier = self._id_token_verifiers.get(cid)
        if verifier is None:
            verifier = IdTokenVerifier(
                self._http.issuer,
                client_id=cid,
                verify_tls=self._http.verify_tls,
                metadata_base=self._http.api_base,
            )
            self._id_token_verifiers[cid] = verifier
        return verifier.verify(token, nonce=nonce, now=now)

    # ── Dynamic client registration (RFC 7591 / 7592) ─────────────────

    def register_client(
        self,
        metadata: Mapping[str, Any],
        *,
        initial_access_token: Optional[str] = None,
    ) -> ClientRegistration:
        """Register an OAuth client from its metadata (RFC 7591).

        *metadata* is the JSON metadata document: ``client_name``,
        ``redirect_uris``, ``grant_types``, ``token_endpoint_auth_method``,
        ``jwks`` / ``jwks_uri``, ``scope``, ... The request authenticates with
        ``initial_access_token`` (sent as a bearer token) when one is given,
        else with the client's API key (it needs the scope
        ``admin:clients:register``), else with nothing: that works only when
        the organization allows open registration. A token of
        ``token_provider`` is never sent here.

        Returns:
            :class:`ClientRegistration`, with ``client_secret`` and
            ``registration_access_token`` (shown once) left out of its repr.

        Raises:
            LumoAuthValidationError: *metadata* is not a mapping, or the
                answer has no ``client_id``.
            LumoAuthAuthenticationError: 401, an initial access token is
                needed or was refused.
            LumoAuthPermissionDeniedError: 403, registration is off for the
                organization, or the API key may not register clients.
            LumoAuthApiError: ``invalid_client_metadata``,
                ``invalid_redirect_uri``, ...
        """
        if not isinstance(metadata, Mapping):
            raise LumoAuthValidationError("register_client() needs the client metadata as a mapping")
        if checked_secret(initial_access_token, "initial_access_token", LumoAuthValidationError):
            headers = {"Authorization": f"Bearer {initial_access_token}"}
        elif self._http.api_key:
            headers = {"X-API-Key": self._http.api_key}
        else:
            headers = {}
        answer = self._http.call("oauth.registerClient", json=dict(metadata), auth=False, headers=headers)
        if not isinstance(answer, Mapping):
            raise LumoAuthValidationError("unexpected registration response")
        return ClientRegistration.from_answer(answer)

    def get_client_configuration(
        self,
        client_id: Union[str, ClientRegistration],
        registration_access_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Read the stored metadata of a registered client (RFC 7592 §2.1).

        Pass the client ID and the ``registration_access_token`` of the
        registration, or the :class:`ClientRegistration` itself. The answer
        never holds the client secret or the token.

        Raises:
            LumoAuthValidationError: The client ID or the token is missing.
            LumoAuthAuthenticationError: 401 ``invalid_token``: the token is
                wrong, for another client, or used at another issuer.
        """
        if isinstance(client_id, ClientRegistration):
            registration_access_token = registration_access_token or client_id.registration_access_token
            client_id = client_id.client_id
        if not isinstance(client_id, str) or not client_id:
            raise LumoAuthValidationError("get_client_configuration() needs the client_id")
        if not registration_access_token:
            raise LumoAuthValidationError("get_client_configuration() needs the registration_access_token")
        answer = self._http.call(
            "oauth.getClientConfiguration",
            path_params={"client_id": client_id},
            auth=False,
            headers={"Authorization": f"Bearer {registration_access_token}"},
        )
        if not isinstance(answer, dict):
            raise LumoAuthValidationError("unexpected client configuration response")
        return answer

    # ── UserInfo ──────────────────────────────────────────────────────

    def userinfo(
        self, access_token: Optional[str] = None, *, dpop: Optional["DpopProofSigner"] = None
    ) -> Dict[str, Any]:
        """Fetch OIDC UserInfo.

        Uses the client's default credentials unless *access_token* is given.
        For a DPoP-bound *access_token* pass its ``dpop`` signer: the request
        then uses the DPoP scheme with a proof (``ath``), and a
        ``use_dpop_nonce`` answer is retried once with a new proof.
        """
        if access_token is not None:
            return self._http.call("oauth.userinfo", bearer=access_token, dpop=dpop)
        return self._http.call("oauth.userinfo")

    # ── Internal ──────────────────────────────────────────────────────

    def _token_request(
        self,
        data: Dict[str, str],
        *,
        dpop: Optional["DpopProofSigner"] = None,
        headers: Optional[Mapping[str, str]] = None,
        apply: Optional[Callable[[Dict[str, str]], Optional[Dict[str, str]]]] = None,
    ) -> Dict[str, Any]:
        # Token endpoints authenticate via the form body or HTTP Basic — never
        # inject the client's default credentials. A DPoP signer adds the
        # proof header (htu = the token endpoint) and the HTTP layer retries
        # once on use_dpop_nonce. ``apply`` adds the client authentication
        # anew for each attempt: LumoAuth spends an assertion's jti (and an
        # attestation proof's) on the first one, also when it then asks for a
        # nonce, so the retry needs a new one.
        if apply is None:
            return self._http.call("oauth.token", data=data, auth=False, dpop=dpop, headers=headers)
        return self._http.call(
            "oauth.token", auth=False, dpop=dpop, headers=headers, prepare=_per_attempt(data, apply)
        )

    def _key_based_auth(
        self,
        data: Dict[str, str],
        client_id: str,
        client_secret: Optional[str],
        client_assertion: Optional[ClientAssertion],
        client_attestation: Optional[Any],
    ) -> Optional[Callable[[Dict[str, str]], Optional[Dict[str, str]]]]:
        """The client authentication of ``exchange_code``, ``refresh_token``, ``client_credentials``.

        A secret goes in the form body at once, as in earlier releases (and
        ``None`` is returned). For an assertion or an attestation the
        combination is checked now, and a function is returned that adds a
        new one to each attempt.
        """
        if client_assertion is None and client_attestation is None:
            if client_secret:
                data["client_secret"] = client_secret
            return None
        _check_client_authentication(
            client_id=client_id or getattr(client_attestation, "client_id", None),
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method="client_secret_post",
        )
        audience = self._http.issuer

        def apply(form: Dict[str, str]) -> Optional[Dict[str, str]]:
            return _client_authentication(
                form,
                client_id=client_id,
                client_secret=client_secret,
                client_assertion=client_assertion,
                client_attestation=client_attestation,
                method="client_secret_post",
                audience=audience,
            )

        return apply

    def _poll_token(
        self,
        grant: Dict[str, str],
        build: Callable[[Dict[str, str]], Optional[Dict[str, str]]],
        *,
        interval: Optional[float],
        expires_in: Optional[float],
        dpop: Optional["DpopProofSigner"],
        cancel: Optional["threading.Event"],
        sleep: Optional[Callable[[float], None]],
        clock: Optional[Callable[[], float]],
        what: str,
    ) -> Dict[str, Any]:
        """The polling rules shared by the device and CIBA grants (RFC 8628 §3.5, CIBA §7.3)."""
        now = clock or time.monotonic
        wait = float(interval) if isinstance(interval, (int, float)) and interval > 0 else float(DEFAULT_POLL_INTERVAL)
        deadline = now() + float(expires_in) if isinstance(expires_in, (int, float)) and expires_in > 0 else None
        while True:
            if deadline is not None and now() + wait > deadline:
                raise LumoAuthApprovalTimeoutError(f"The {what} expired before the user answered.")
            if cancel is not None:
                if cancel.is_set() or cancel.wait(wait):
                    raise LumoAuthApprovalTimeoutError(f"Polling for the {what} was cancelled.")
            else:
                (sleep or time.sleep)(wait)
            try:
                answer = self._token_request(dict(grant), dpop=dpop, apply=build)
            except LumoAuthApiError as exc:
                if exc.code == "authorization_pending":
                    continue
                if exc.code == "slow_down":
                    wait += SLOW_DOWN_STEP
                    continue
                if exc.code == "access_denied":
                    raise LumoAuthApprovalDeniedError(exc.message or f"The user denied the {what}.") from exc
                if exc.code == "expired_token":
                    raise LumoAuthApprovalTimeoutError(exc.message or f"The {what} expired.") from exc
                raise
            # Only an answer with a token is a success: the wait never ends
            # with a value that the caller would have to interpret.
            if not isinstance(answer, dict) or not isinstance(answer.get("access_token"), str) or not answer["access_token"]:
                raise LumoAuthValidationError(f"unexpected answer to the {what}: no access_token")
            return answer

    def _client_auth(
        self,
        *,
        client_id: Optional[str],
        client_secret: Optional[str],
        client_assertion: Optional[ClientAssertion],
        client_attestation: Optional[Any],
        method: str,
        repeated: bool = False,
    ) -> Callable[[Dict[str, str]], Optional[Dict[str, str]]]:
        """Check the client authentication of an application call once.

        Returns a function that adds it to one request (form members, and the
        headers it returns). Call that function per request: an assertion or
        an attestation proof works once, so a signer makes a new one each time.

        A call without ``client_id`` uses the configured client ID, and its
        secret when no other method is given. ``repeated`` (the polls of the
        device and CIBA grants) refuses a single-use value given as it is.
        """
        explicit = client_id is not None
        # An attestation names its client (its sub): that one, not the configured one.
        cid = client_id if explicit else (getattr(client_attestation, "client_id", None) or self._client_id)
        secret = client_secret
        if secret is None and not explicit and client_assertion is None and client_attestation is None:
            secret = self._client_secret
        if repeated and isinstance(client_assertion, str):
            raise LumoAuthValidationError(
                "each poll is a new token request and a client assertion works once: pass a "
                "ClientAssertionSigner or a function that signs a new assertion"
            )
        if repeated and isinstance(client_attestation, Mapping):
            raise LumoAuthValidationError(
                "each poll is a new token request and an attestation proof works once: pass a "
                "ClientAttestation, which signs a new proof for each request"
            )
        # The combination is checked now, before the first request is sent.
        _check_client_authentication(
            client_id=cid or getattr(client_attestation, "client_id", None),
            client_secret=secret,
            client_assertion=client_assertion,
            client_attestation=client_attestation,
            method=method,
        )
        if not (cid or getattr(client_attestation, "client_id", None)):
            raise LumoAuthConfigError(
                "client_id is required: pass client_id=..., or create the client with "
                "LumoAuth(client_id=..., client_secret=...) (LUMOAUTH_CLIENT_ID)"
            )

        def build(data: Dict[str, str]) -> Optional[Dict[str, str]]:
            return _client_authentication(
                data,
                client_id=cid,
                client_secret=secret,
                client_assertion=client_assertion,
                client_attestation=client_attestation,
                method=method,
                audience=self._http.issuer,
            )

        # The client that the requests are made as (some endpoints need it in the body).
        build.client_id = cid or getattr(client_attestation, "client_id", None)  # type: ignore[attr-defined]
        return build


_CLIENT_AUTH_METHODS = ("client_secret_basic", "client_secret_post")


def _check_client_authentication(
    *,
    client_id: Optional[str],
    client_secret: Optional[str],
    client_assertion: Any,
    client_attestation: Any,
    method: str,
) -> None:
    """Refuse a combination of client authentication arguments that cannot work."""
    given = [
        name
        for name, value in (
            ("client_secret", client_secret),
            ("client_assertion", client_assertion),
            ("client_attestation", client_attestation),
        )
        if value is not None and value != ""
    ]
    if len(given) > 1:
        raise LumoAuthValidationError(
            f"pass one of {' and '.join(given)}, not both: the server accepts one method per request"
        )
    if (client_secret or client_assertion) and not client_id:
        raise LumoAuthValidationError("client_id is required with client_secret or client_assertion")
    if client_secret and method not in _CLIENT_AUTH_METHODS:
        raise LumoAuthValidationError(
            f"client_auth_method must be one of {', '.join(_CLIENT_AUTH_METHODS)}"
        )


def _client_authentication(
    data: Dict[str, str],
    *,
    client_id: Optional[str],
    client_secret: Optional[str],
    client_assertion: Optional[ClientAssertion],
    method: str,
    client_attestation: Optional[Any] = None,
    audience: Optional[str] = None,
) -> Optional[Dict[str, str]]:
    """Add client authentication to a token request; return the headers it needs.

    No ``client_id``: nothing is added (the agent case, where the actor token
    authenticates). ``client_id`` alone is sent in the form (a public client).
    ``client_assertion`` and ``client_attestation`` may be signers that make a
    new value for *audience* (the issuer) on every call.
    """
    _check_client_authentication(
        client_id=client_id or getattr(client_attestation, "client_id", None),
        client_secret=client_secret,
        client_assertion=client_assertion,
        client_attestation=client_attestation,
        method=method,
    )
    if client_attestation is not None:
        return _attestation_headers(data, client_attestation, client_id, audience)
    if not client_id:
        return None
    if client_assertion:
        # Lazy import keeps `import lumoauth` free of the cryptography extra.
        from lumoauth.client_assertion import CLIENT_ASSERTION_TYPE

        data["client_id"] = client_id
        data["client_assertion_type"] = CLIENT_ASSERTION_TYPE
        data["client_assertion"] = _assertion_value(client_assertion, client_id, audience)
        return None
    if not client_secret:
        data["client_id"] = client_id
        return None
    if method == "client_secret_post":
        data["client_id"] = client_id
        data["client_secret"] = client_secret
        return None
    # LumoAuth reads the Basic credentials as they are (client IDs and secrets
    # are URL-safe), so they are not form-encoded first.
    pair = f"{client_id}:{client_secret}".encode("utf-8")
    return {"Authorization": "Basic " + base64.b64encode(pair).decode("ascii")}


def _per_attempt(
    base: Mapping[str, Any], apply: Callable[[Dict[str, Any]], Optional[Dict[str, str]]]
) -> Callable[[], Dict[str, Any]]:
    """The ``prepare`` hook of the HTTP layer: a fresh form and its client authentication per attempt."""

    def prepare() -> Dict[str, Any]:
        form = dict(base)
        headers = apply(form)
        return {"data": form, "headers": headers or {}}

    return prepare


def _assertion_value(value: ClientAssertion, client_id: str, audience: Optional[str]) -> str:
    """The assertion to send: as given, from a signer, or from a function."""
    if isinstance(value, str):
        return value
    create = getattr(value, "create", None)
    if callable(create):
        if not audience:
            raise LumoAuthConfigError("the issuer is needed to address a client assertion")
        return str(create(client_id, audience))
    if callable(value):
        signed = value()
        if not isinstance(signed, str) or not signed:
            raise LumoAuthValidationError("the client_assertion function returned no JWT")
        return signed
    raise LumoAuthValidationError(
        "client_assertion must be a JWT, a ClientAssertionSigner or a function that returns a JWT"
    )


def _attestation_headers(
    data: Dict[str, str], value: Any, client_id: Optional[str], audience: Optional[str]
) -> Dict[str, str]:
    """The two attestation headers; ``client_id`` goes in the form as well."""
    from lumoauth.client_attestation import ATTESTATION_HEADER, ATTESTATION_POP_HEADER

    headers_of = getattr(value, "headers", None)
    if callable(headers_of) and not isinstance(value, Mapping):
        if not audience:
            raise LumoAuthConfigError("the issuer is needed to address a client attestation proof")
        attested = getattr(value, "client_id", None)
        if client_id and attested and client_id != attested:
            raise LumoAuthValidationError(
                f"client_id {client_id!r} is not the client of the attestation ({attested!r})"
            )
        headers = dict(headers_of(audience))
        client_id = client_id or attested
    elif isinstance(value, Mapping):
        headers = {str(k): str(v) for k, v in value.items()}
    elif callable(value):
        made = value()
        headers = {str(k): str(v) for k, v in dict(made).items()} if isinstance(made, Mapping) else {}
    else:
        raise LumoAuthValidationError(
            "client_attestation must be a ClientAttestation, the headers it made, or a function"
        )
    if not headers.get(ATTESTATION_HEADER) or not headers.get(ATTESTATION_POP_HEADER):
        raise LumoAuthValidationError(
            f"client_attestation needs both headers, {ATTESTATION_HEADER} and {ATTESTATION_POP_HEADER}"
        )
    if not client_id:
        raise LumoAuthConfigError("client_id is required with client_attestation")
    data["client_id"] = client_id
    return {ATTESTATION_HEADER: headers[ATTESTATION_HEADER], ATTESTATION_POP_HEADER: headers[ATTESTATION_POP_HEADER]}
