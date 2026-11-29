"""Signed request objects (JAR, RFC 9101).

A request object is the authorization request as a JWT signed with the
application's own key. LumoAuth checks it against the public keys that are
registered on the application (``jwks`` or ``jwks_uri``). FAPI 2.0 "Message
Signing" applications must send one, by pushed authorization request::

    from lumoauth import LumoAuth

    client = LumoAuth(org_id="acme-corp", client_id="client_…", client_secret="…")
    request = client.auth.create_request_object(
        {"redirect_uri": "https://app.example.com/callback", "scope": "openid",
         "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
         "response_mode": "query.jwt"},
        key=private_key, kid="app-key-1",
    )
    pushed = client.auth.push_authorization_request({"request": request})

What :func:`create_request_object` produces:

- header ``typ: oauth-authz-req+jwt``, ``alg`` (RS256-RS512, PS256-PS512,
  ES256-ES512: what LumoAuth lists in
  ``request_object_signing_alg_values_supported``) and ``kid`` when given;
- the authorization parameters as claims, plus ``client_id``, ``iss`` = the
  client ID, ``aud`` = the issuer identifier, ``iat`` = ``nbf`` = now, ``exp``
  at most 10 minutes later (5 minutes by default; FAPI 2.0 allows 60), and a
  random ``jti``.

Needs the ``cryptography`` package (``pip install "lumoauth[verify]"``).
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any, Dict, Mapping, Optional

from lumoauth._jose import (
    b64url_encode,
    load_private_key,
    private_key_alg,
    require_cryptography,
    sign,
)
from lumoauth.authorization_details import check_authorization_details
from lumoauth.errors import LumoAuthConfigError, LumoAuthValidationError

__all__ = [
    "MAX_REQUEST_OBJECT_LIFETIME",
    "REQUEST_OBJECT_ALGS",
    "REQUEST_OBJECT_TYP",
    "create_request_object",
]

#: The ``typ`` header of a request object (RFC 9101 §10.8).
REQUEST_OBJECT_TYP = "oauth-authz-req+jwt"

#: The algorithms that LumoAuth accepts on a request object (no HMAC, no ``none``, no EdDSA).
REQUEST_OBJECT_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")

#: The longest lifetime that the SDK signs, in seconds (``exp`` - ``nbf``).
MAX_REQUEST_OBJECT_LIFETIME = 600

# JWT claims that the SDK sets itself, and parameters that are never inside a
# request object (RFC 9101 §4: request and request_uri).
_RESERVED = ("iss", "aud", "exp", "nbf", "iat", "jti", "request", "request_uri")


def _signing_key(key: Any, alg: Optional[str], kid: Optional[str]):
    """``(private key, alg, kid)`` from a key, a PEM text or a ClientAssertionSigner."""
    require_cryptography("Signed request objects", extra="verify")
    from cryptography.hazmat.primitives.asymmetric import rsa

    signer_key = getattr(key, "_private_key", None)
    if signer_key is not None and hasattr(key, "create"):  # a ClientAssertionSigner
        alg = alg or getattr(key, "alg", None)
        kid = kid or getattr(key, "key_id", None)
        key = signer_key
    elif isinstance(key, (str, bytes)):
        key = load_private_key(key)
    natural = private_key_alg(key)
    chosen = alg or natural
    if chosen not in REQUEST_OBJECT_ALGS:
        raise LumoAuthValidationError(
            f"{chosen!r} cannot sign a request object: use one of {', '.join(REQUEST_OBJECT_ALGS)}"
        )
    if isinstance(key, rsa.RSAPrivateKey) and key.key_size < 2048:
        raise LumoAuthValidationError("RSA keys must be at least 2048 bits")
    return key, chosen, kid


def create_request_object(
    params: Mapping[str, Any],
    *,
    key: Any,
    client_id: str,
    audience: str,
    alg: Optional[str] = None,
    kid: Optional[str] = None,
    lifetime: int = 300,
    now: Optional[float] = None,
) -> str:
    """Sign the authorization parameters as a request object (RFC 9101).

    Args:
        params: The authorization parameters. Values keep their JSON type
            (``max_age`` as a number, ``authorization_details`` and
            ``claims`` as JSON); ``scope`` may be a list; ``None`` is left
            out. ``client_id``, when present, must be *client_id*.
        key: The application's private key: a ``cryptography`` key (RSA of at
            least 2048 bits, or EC P-256/P-384/P-521), a PEM text, or a
            :class:`~lumoauth.ClientAssertionSigner` (its ``alg`` and
            ``key_id`` are then the defaults).
        client_id: The application's client ID (``iss`` and ``client_id``).
        audience: The issuer identifier of the organization (``aud``).
        alg: The JWS algorithm; defaults to the key's (RS256 for RSA,
            ES256/ES384/ES512 for EC). PS256 is the FAPI 2.0 choice for RSA.
        kid: The ``kid`` of the registered public key.
        lifetime: Seconds until ``exp``, 1 to 600 (default 300).
        now: Override the clock (tests).

    Raises:
        LumoAuthValidationError: A refused algorithm, key, lifetime or
            parameter (``iss``, ``aud``, ``exp``, ``nbf``, ``iat``, ``jti``,
            ``request``, ``request_uri``, or another ``client_id``).
        LumoAuthConfigError: *client_id* or *audience* is missing.
    """
    if not client_id or not audience:
        raise LumoAuthConfigError("a request object needs the client_id and the audience (the issuer)")
    if isinstance(lifetime, bool) or not isinstance(lifetime, int) or not 1 <= lifetime <= MAX_REQUEST_OBJECT_LIFETIME:
        raise LumoAuthValidationError(f"lifetime must be 1 to {MAX_REQUEST_OBJECT_LIFETIME} seconds")
    if not isinstance(params, Mapping):
        raise LumoAuthValidationError("the authorization parameters must be a mapping")
    claims: Dict[str, Any] = {}
    for name, value in params.items():
        if value is None:
            continue
        if name in _RESERVED:
            raise LumoAuthValidationError(f"{name!r} cannot be a parameter of a request object")
        if name == "scope" and not isinstance(value, str):
            value = " ".join(str(v) for v in value if v)
        elif name == "authorization_details":
            # RFC 9396 §3: a JSON array claim (JSON text is parsed first).
            value = check_authorization_details(value)
        claims[str(name)] = value
    if claims.get("client_id", client_id) != client_id:
        raise LumoAuthValidationError(
            f"params name client_id {claims['client_id']!r}, but the request object is for {client_id!r}"
        )
    private_key, chosen, kid = _signing_key(key, alg, kid)

    issued = int(time.time() if now is None else now)
    claims.update(
        {
            "client_id": client_id,
            "iss": client_id,
            "aud": audience,
            "iat": issued,
            "nbf": issued,
            "exp": issued + lifetime,
            "jti": secrets.token_urlsafe(24),
        }
    )
    header: Dict[str, Any] = {"alg": chosen, "typ": REQUEST_OBJECT_TYP}
    if kid:
        header["kid"] = kid
    signing_input = f"{_b64json(header)}.{_b64json(claims)}"
    signature = sign(private_key, chosen, signing_input.encode("ascii"))
    return f"{signing_input}.{b64url_encode(signature)}"


def _b64json(value: Mapping[str, Any]) -> str:
    return b64url_encode(json.dumps(value, separators=(",", ":")).encode("utf-8"))
