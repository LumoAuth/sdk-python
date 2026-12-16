"""Verify the ID token of a sign-in.

``client.auth.exchange_code()`` returns the ``id_token`` as LumoAuth sent it.
Verify it before you read who signed in from it, and always when the token
came through a browser or another service::

    from lumoauth import LumoAuth

    client = LumoAuth(org_id="acme-corp", client_id="client_…")
    tokens = client.auth.exchange_code(code, redirect_uri, client_id="client_…", ...)
    who = client.auth.verify_id_token(tokens["id_token"], nonce=session["nonce"])
    who.sub, who.claims.get("email")

:class:`IdTokenVerifier` checks the signature against the organization's keys
(found through its discovery document), ``alg`` (RS*, PS* and ES* only; never
``none`` or HMAC), ``typ`` (``JWT`` or absent, so an access token or a logout
token is refused), ``iss``, ``aud`` = your client ID, ``azp``, ``exp``, ``iat``,
``sub`` and, when given, ``nonce`` (OpenID Connect Core 1.0, section 3.1.3.7).
Every refusal raises :class:`~lumoauth.LumoAuthTokenError` with a stable
``code``: ``ID_TOKEN_MALFORMED``, ``ID_TOKEN_WRONG_TYPE``, ``ID_TOKEN_BAD_ALG``,
``ID_TOKEN_BAD_SIGNATURE``, ``ID_TOKEN_WRONG_ISSUER``, ``ID_TOKEN_WRONG_AUDIENCE``,
``ID_TOKEN_WRONG_AZP``, ``ID_TOKEN_MISSING_CLAIM``, ``ID_TOKEN_EXPIRED``,
``ID_TOKEN_NOT_YET_VALID``, ``ID_TOKEN_NONCE_MISMATCH``, or the key lookup's
``TOKEN_UNKNOWN_KEY`` / ``TOKEN_KEYS_UNAVAILABLE``.

An ID token says who signed in to YOUR application. It is not an access
token: an API verifies access tokens with :func:`lumoauth.verify_access_token`.

Needs the ``cryptography`` package (``pip install "lumoauth[verify]"``).
"""

from __future__ import annotations

import hmac
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Tuple

from lumoauth._jose import public_key_from_jwk, require_cryptography, split_jws, verify as verify_signature
from lumoauth.errors import LumoAuthConfigError, LumoAuthTokenError, LumoAuthValidationError
from lumoauth.verify import Fetch, JwksCache, resolve_issuer

__all__ = ["IdTokenClaims", "IdTokenVerifier", "verify_id_token"]

# The algorithms of the organization's signing keys (no none, no HMAC).
_ID_TOKEN_ALGS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"})
_KEY_TYPES = {"RS": "RSA", "PS": "RSA", "ES": "EC"}


@dataclass(frozen=True)
class IdTokenClaims:
    """The claims of a verified ID token. ``claims`` holds the whole payload
    (``email``, ``name``, ``groups``, … as the scopes of the sign-in allow)."""

    #: The person who signed in. Use it as the key of the account, not the e-mail address.
    sub: str
    iss: str
    aud: Tuple[str, ...]
    exp: int
    iat: int
    nonce: Optional[str] = None
    azp: Optional[str] = None
    #: When the person last signed in (Unix time), when LumoAuth says it.
    auth_time: Optional[int] = None
    #: How the person signed in (``acr``) and with which methods (``amr``).
    acr: Optional[str] = None
    amr: Tuple[str, ...] = ()
    #: The LumoAuth session, named again in a back-channel logout token.
    sid: Optional[str] = None
    claims: Dict[str, Any] = field(default_factory=dict, repr=False)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


class IdTokenVerifier:
    """Verifies the ID tokens of one organization for one client.

    Args:
        issuer: The organization issuer, ``https://app.lumoauth.dev/orgs/{org}/api/v1``.
            Leave it out with ``custom_domain``.
        client_id: Your client ID: the ``aud`` of the token.
        custom_domain: The organization's own domain; the issuer is then the
            bare domain and the keys are read below ``{domain}/api/v1``.
        jwks: A JWKS document to use instead of fetching (tests, pinning).
        fetch: ``fetch(url) -> dict`` for discovery and the JWKS.
        clock_skew: Seconds of leeway on ``exp``, ``iat`` and ``nbf`` (default 60).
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
        require_cryptography("Verifying an ID token", extra="verify")
        self.issuer, base = resolve_issuer(issuer, custom_domain)
        if not isinstance(client_id, str) or not client_id:
            raise LumoAuthConfigError("client_id is required: it is the aud of the ID token")
        self.client_id = client_id
        self.clock_skew = float(clock_skew)
        self.jwks = JwksCache(
            self.issuer, jwks=jwks, fetch=fetch, verify_tls=verify_tls, metadata_base=metadata_base or base
        )

    def verify(self, token: str, *, nonce: Optional[str] = None, now: Optional[float] = None) -> IdTokenClaims:
        """Verify *token*; return its claims.

        Pass the ``nonce`` that you sent with the sign-in: the token must
        carry the same value. Without it the nonce is not checked.

        Raises:
            LumoAuthTokenError: The token is not acceptable; ``code`` says why.
        """
        if nonce is not None and (not isinstance(nonce, str) or not nonce):
            # An empty value is a lost session, not "no nonce".
            raise LumoAuthConfigError("nonce must be the value that you sent with the sign-in")
        if not isinstance(token, str) or not token:
            raise LumoAuthTokenError("no ID token", "ID_TOKEN_MALFORMED")
        try:
            header, payload, signing_input, signature = split_jws(token)
        except LumoAuthValidationError as exc:
            raise LumoAuthTokenError(f"malformed ID token: {exc.message}", "ID_TOKEN_MALFORMED") from exc

        current = time.time() if now is None else now
        self._check_signature(header, signing_input, signature, current)
        return self._check_claims(payload, nonce, current)

    # -- steps -------------------------------------------------------------

    def _check_signature(self, header: Dict[str, Any], signing_input: bytes, signature: bytes, now: float) -> None:
        typ = header.get("typ")
        if typ is not None and (not isinstance(typ, str) or typ.lower() != "jwt"):
            # at+jwt is an access token, logout+jwt a logout token. Both can
            # carry this client's ID as their aud.
            raise LumoAuthTokenError(f"this is not an ID token (typ {typ!r})", "ID_TOKEN_WRONG_TYPE")
        if "crit" in header:
            raise LumoAuthTokenError("the ID token uses an extension that is not supported (crit)", "ID_TOKEN_MALFORMED")
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in _ID_TOKEN_ALGS:
            raise LumoAuthTokenError(f"ID token alg {alg!r} is not allowed (RS*/PS*/ES* only)", "ID_TOKEN_BAD_ALG")
        key = self.jwks.key_for(_text(header.get("kid")), now=now)
        if key.get("kty") != _KEY_TYPES[alg[:2]] or key.get("alg") not in (None, alg):
            raise LumoAuthTokenError(f"the signing key does not fit alg {alg}", "ID_TOKEN_BAD_ALG")
        try:
            valid = verify_signature(public_key_from_jwk(key), alg, signing_input, signature)
        except LumoAuthValidationError as exc:
            raise LumoAuthTokenError(f"cannot verify the signature: {exc.message}", "ID_TOKEN_BAD_SIGNATURE") from exc
        if not valid:
            raise LumoAuthTokenError("the ID token signature is invalid", "ID_TOKEN_BAD_SIGNATURE")

    def _check_claims(self, payload: Dict[str, Any], nonce: Optional[str], now: float) -> IdTokenClaims:
        iss = payload.get("iss")
        if not isinstance(iss, str) or iss.rstrip("/") != self.issuer:
            raise LumoAuthTokenError(f"ID token issuer {iss!r} is not {self.issuer!r}", "ID_TOKEN_WRONG_ISSUER")

        aud_raw = payload.get("aud")
        aud: Tuple[str, ...] = ()
        if isinstance(aud_raw, str):
            aud = (aud_raw,)
        elif isinstance(aud_raw, list) and all(isinstance(a, str) for a in aud_raw):
            aud = tuple(aud_raw)
        if self.client_id not in aud:
            raise LumoAuthTokenError("the ID token is for another client (aud)", "ID_TOKEN_WRONG_AUDIENCE")
        azp = payload.get("azp")
        if (azp is not None or len(aud) > 1) and azp != self.client_id:
            raise LumoAuthTokenError("the ID token was issued to another client (azp)", "ID_TOKEN_WRONG_AZP")

        sub = payload.get("sub")
        if not isinstance(sub, str) or not sub:
            raise LumoAuthTokenError("the ID token has no sub claim", "ID_TOKEN_MISSING_CLAIM")
        exp, iat, nbf = payload.get("exp"), payload.get("iat"), payload.get("nbf")
        if not _is_number(exp) or not _is_number(iat):
            raise LumoAuthTokenError("the ID token has no exp or no iat claim", "ID_TOKEN_MISSING_CLAIM")
        if now - self.clock_skew >= exp:
            raise LumoAuthTokenError("the ID token has expired", "ID_TOKEN_EXPIRED")
        if iat > now + self.clock_skew or (nbf is not None and (not _is_number(nbf) or nbf > now + self.clock_skew)):
            raise LumoAuthTokenError("the ID token is not valid yet (iat or nbf)", "ID_TOKEN_NOT_YET_VALID")

        got = payload.get("nonce")
        if nonce is not None and (
            not isinstance(got, str) or not hmac.compare_digest(got.encode("utf-8"), nonce.encode("utf-8"))
        ):
            raise LumoAuthTokenError("the ID token is not for this sign-in (nonce)", "ID_TOKEN_NONCE_MISMATCH")

        auth_time, amr = payload.get("auth_time"), payload.get("amr")
        return IdTokenClaims(
            sub=sub,
            iss=iss,
            aud=aud,
            exp=int(exp),
            iat=int(iat),
            nonce=_text(got),
            azp=_text(azp),
            auth_time=int(auth_time) if _is_number(auth_time) else None,
            acr=_text(payload.get("acr")),
            amr=tuple(a for a in amr if isinstance(a, str)) if isinstance(amr, list) else (),
            sid=_text(payload.get("sid")),
            claims=dict(payload),
        )


def verify_id_token(
    token: str,
    *,
    client_id: str,
    nonce: Optional[str] = None,
    issuer: Optional[str] = None,
    custom_domain: Optional[str] = None,
    jwks: Optional[Mapping[str, Any]] = None,
    fetch: Optional[Fetch] = None,
    clock_skew: float = 60,
    now: Optional[float] = None,
) -> IdTokenClaims:
    """Verify one ID token. A shortcut over :class:`IdTokenVerifier`; hold a
    verifier (or use ``client.auth.verify_id_token``) to keep the keys cached.
    """
    verifier = IdTokenVerifier(
        issuer, client_id=client_id, custom_domain=custom_domain, jwks=jwks, fetch=fetch, clock_skew=clock_skew
    )
    return verifier.verify(token, nonce=nonce, now=now)
