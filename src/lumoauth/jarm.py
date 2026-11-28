"""Signed authorization responses (JARM).

With ``response_mode=jwt`` (or ``query.jwt``, ``fragment.jwt``,
``form_post.jwt``) LumoAuth sends the authorization response as one
parameter, ``response``: a JWT signed with the organization's key whose
claims are the response parameters (``code`` and ``state``, or ``error``),
``iss``, ``aud`` = your client ID and a short ``exp``. Verify it before you
use the code::

    from lumoauth import LumoAuth

    client = LumoAuth(org_id="acme-corp", client_id="client_…")
    answer = client.auth.verify_authorization_response(request.query_params["response"],
                                                       expected_state=session["state"])
    if answer.error:
        ...
    tokens = client.auth.exchange_code(answer.code, redirect_uri, client_id="client_…", ...)

:class:`AuthorizationResponseVerifier` checks the signature against the
organization's keys (found through its discovery document), ``alg`` (never
``none`` or HMAC), ``iss``, ``aud``, ``exp`` and, when given, ``state``.
Every refusal raises :class:`~lumoauth.LumoAuthTokenError` with a stable
``code``: ``RESPONSE_MALFORMED``, ``RESPONSE_BAD_ALG``, ``RESPONSE_BAD_SIGNATURE``,
``RESPONSE_WRONG_ISSUER``, ``RESPONSE_WRONG_AUDIENCE``, ``RESPONSE_EXPIRED``,
``RESPONSE_STATE_MISMATCH``, or the key lookup's ``TOKEN_UNKNOWN_KEY`` /
``TOKEN_KEYS_UNAVAILABLE``.

Needs the ``cryptography`` package (``pip install "lumoauth[verify]"``).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional

from lumoauth._jose import public_key_from_jwk, require_cryptography, split_jws, verify as verify_signature
from lumoauth.errors import LumoAuthConfigError, LumoAuthTokenError, LumoAuthValidationError
from lumoauth.verify import Fetch, JwksCache, resolve_issuer

__all__ = [
    "JARM_RESPONSE_MODES",
    "AuthorizationResponse",
    "AuthorizationResponseVerifier",
    "verify_authorization_response",
]

#: The response modes that send a signed authorization response.
JARM_RESPONSE_MODES = ("jwt", "query.jwt", "fragment.jwt", "form_post.jwt")

# The algorithms of the organization's signing keys (no none, no HMAC).
_RESPONSE_ALGS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"})
_KEY_TYPES = {"RS": "RSA", "PS": "RSA", "ES": "EC"}
# Claims of the JWT itself, which are not response parameters.
_JWT_CLAIMS = ("aud", "exp", "iat", "nbf", "jti")


@dataclass(frozen=True)
class AuthorizationResponse:
    """A verified authorization response.

    ``code`` and ``state`` for a successful sign-in; ``error`` (and
    ``error_description``) when LumoAuth answered with an error, such as
    ``access_denied``. ``iss`` is the issuer (RFC 9207). ``params`` holds every
    response parameter, ``claims`` the whole verified payload.
    """

    code: Optional[str] = field(default=None, repr=False)
    state: Optional[str] = None
    iss: Optional[str] = None
    error: Optional[str] = None
    error_description: Optional[str] = None
    params: Dict[str, Any] = field(default_factory=dict, repr=False)
    claims: Dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def ok(self) -> bool:
        """``True`` when the response carries a code and no error."""
        return self.error is None and bool(self.code)


class AuthorizationResponseVerifier:
    """Verifies the signed authorization responses (JARM) of one organization for one client.

    Args:
        issuer: The organization issuer, ``https://app.lumoauth.dev/orgs/{org}/api/v1``.
            Leave it out with ``custom_domain``.
        client_id: Your client ID: the ``aud`` of the response.
        custom_domain: The organization's own domain; the issuer is then the
            bare domain and the keys are read below ``{domain}/api/v1``.
        jwks: A JWKS document to use instead of fetching (tests, pinning).
        fetch: ``fetch(url) -> dict`` for discovery and the JWKS.
        clock_skew: Seconds of leeway on ``exp`` (default 60).
        metadata_base: Where the discovery document is read, when it is not
            the issuer (the SDK passes it).
    """

    def __init__(
        self,
        issuer: Optional[str] = None,
        *,
        client_id: str,
        custom_domain: Optional[str] = None,
        jwks: Optional[Mapping[str, Any]] = None,
        fetch: Optional[Fetch] = None,
        clock_skew: float = 60,
        verify_tls: bool = True,
        metadata_base: Optional[str] = None,
    ) -> None:
        require_cryptography("Signed authorization responses", extra="verify")
        self.issuer, base = resolve_issuer(issuer, custom_domain)
        if not client_id:
            raise LumoAuthConfigError("client_id is required: it is the aud of the authorization response")
        self.client_id = client_id
        self.clock_skew = float(clock_skew)
        self.jwks = JwksCache(
            self.issuer, jwks=jwks, fetch=fetch, verify_tls=verify_tls, metadata_base=metadata_base or base
        )

    def verify(
        self,
        response: str,
        *,
        expected_state: Optional[str] = None,
        now: Optional[float] = None,
    ) -> AuthorizationResponse:
        """Verify the ``response`` parameter; return the response parameters.

        ``expected_state`` is the ``state`` that you sent; the response must
        carry the same value. An error answer of LumoAuth (``error`` in the
        claims) is returned, not raised, once it is verified.

        Raises:
            LumoAuthTokenError: The response is not acceptable; ``code`` says why.
        """

        def refuse(message: str, code: str) -> LumoAuthTokenError:
            return LumoAuthTokenError(message, code, error="invalid_request")

        if not isinstance(response, str) or not response:
            raise refuse("no authorization response", "RESPONSE_MALFORMED")
        try:
            header, payload, signing_input, signature = split_jws(response)
        except LumoAuthValidationError as exc:
            raise refuse(f"the authorization response is not a JWT: {exc.message}", "RESPONSE_MALFORMED") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in _RESPONSE_ALGS:
            raise refuse(f"the authorization response alg {alg!r} is not allowed", "RESPONSE_BAD_ALG")
        key = self.jwks.key_for(header.get("kid") if isinstance(header.get("kid"), str) else None, now=now)
        if key.get("use") not in (None, "sig"):
            raise refuse("the signing key is not a signature key", "RESPONSE_BAD_SIGNATURE")
        if key.get("kty") != _KEY_TYPES[alg[:2]] or key.get("alg") not in (None, alg):
            raise refuse(f"the signing key does not fit alg {alg}", "RESPONSE_BAD_ALG")
        try:
            valid = verify_signature(public_key_from_jwk(key), alg, signing_input, signature)
        except LumoAuthValidationError as exc:
            raise refuse(f"cannot verify the signature: {exc.message}", "RESPONSE_BAD_SIGNATURE") from exc
        if not valid:
            raise refuse("the authorization response signature is invalid", "RESPONSE_BAD_SIGNATURE")

        iss = payload.get("iss")
        if not isinstance(iss, str) or iss.rstrip("/") != self.issuer:
            raise refuse(f"the authorization response issuer {iss!r} is not {self.issuer!r}", "RESPONSE_WRONG_ISSUER")
        aud = payload.get("aud")
        audiences = (aud,) if isinstance(aud, str) else tuple(aud) if isinstance(aud, list) else ()
        if self.client_id not in audiences:
            raise refuse("the authorization response is for another client (aud)", "RESPONSE_WRONG_AUDIENCE")
        current = time.time() if now is None else now
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            raise refuse("the authorization response has no exp", "RESPONSE_MALFORMED")
        if current - self.clock_skew >= exp:
            raise refuse("the authorization response has expired", "RESPONSE_EXPIRED")

        state = payload.get("state")
        if expected_state is not None and state != expected_state:
            raise refuse("the state of the authorization response does not match", "RESPONSE_STATE_MISMATCH")
        error = payload.get("error")
        code = payload.get("code")
        if not (isinstance(error, str) and error) and not (isinstance(code, str) and code):
            raise refuse("the authorization response holds neither a code nor an error", "RESPONSE_MALFORMED")
        description = payload.get("error_description")
        return AuthorizationResponse(
            code=code if isinstance(code, str) and code else None,
            state=state if isinstance(state, str) else None,
            iss=iss,
            error=error if isinstance(error, str) and error else None,
            error_description=description if isinstance(description, str) else None,
            params={k: v for k, v in payload.items() if k not in _JWT_CLAIMS},
            claims=dict(payload),
        )


def verify_authorization_response(
    response: str,
    *,
    client_id: str,
    issuer: Optional[str] = None,
    custom_domain: Optional[str] = None,
    expected_state: Optional[str] = None,
    jwks: Optional[Mapping[str, Any]] = None,
    fetch: Optional[Fetch] = None,
    clock_skew: float = 60,
    now: Optional[float] = None,
) -> AuthorizationResponse:
    """Verify one signed authorization response. A shortcut over
    :class:`AuthorizationResponseVerifier`; hold a verifier (or use
    ``client.auth.verify_authorization_response``) to keep the keys cached.
    """
    verifier = AuthorizationResponseVerifier(
        issuer, client_id=client_id, custom_domain=custom_domain, jwks=jwks, fetch=fetch, clock_skew=clock_skew
    )
    return verifier.verify(response, expected_state=expected_state, now=now)
