"""Attestation-based client authentication (``attest_jwt_client_auth``).

Every installed copy of an app, or every agent instance, has its own key
pair. Your attester (a device attestation service or your app backend) signs
a Client Attestation JWT for the instance and its public key (``cnf.jwk``).
For each request the instance proves that it holds the key with a fresh
Client Attestation PoP JWT. The two go in two headers, instead of a client
secret::

    from lumoauth import ClientAttestation, LumoAuth

    attestation = ClientAttestation(attestation_jwt, instance_key)   # from your attester
    client = LumoAuth(org_id="acme-corp")
    tokens = client.auth.client_credentials(attestation.client_id, client_attestation=attestation,
                                            scopes=["reports:send"])

What :meth:`ClientAttestation.pop` signs, as LumoAuth checks it:

- header ``typ: oauth-client-attestation-pop+jwt`` and ``alg`` (RS256-RS512,
  PS256-PS512 or ES256-ES512), signed with the instance key;
- ``iss`` = the client ID (the attestation's ``sub``), ``aud`` = the
  organization's issuer identifier as the only value, ``iat``, ``exp`` at
  most 10 minutes later (60 seconds by default), a random ``jti`` (each proof
  works once) and ``challenge`` when the server gave one.

The SDK never signs the attestation itself: that is the attester's job.
Needs the ``cryptography`` package (``pip install "lumoauth[verify]"``).
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any, Callable, Dict, Optional

from lumoauth._jose import (
    b64url_encode,
    jwk_thumbprint,
    load_private_key,
    private_key_alg,
    public_jwk,
    require_cryptography,
    sign,
    split_jws,
)
from lumoauth.errors import LumoAuthValidationError

__all__ = [
    "ATTESTATION_HEADER",
    "ATTESTATION_JWT_TYP",
    "ATTESTATION_POP_HEADER",
    "ATTESTATION_POP_TYP",
    "ClientAttestation",
]

#: The header that carries the Client Attestation JWT, as the attester issued it.
ATTESTATION_HEADER = "OAuth-Client-Attestation"
#: The header that carries the Client Attestation PoP JWT.
ATTESTATION_POP_HEADER = "OAuth-Client-Attestation-PoP"
#: The ``typ`` of the attestation (set by the attester).
ATTESTATION_JWT_TYP = "oauth-client-attestation+jwt"
#: The ``typ`` of the proof of possession.
ATTESTATION_POP_TYP = "oauth-client-attestation-pop+jwt"

#: The algorithms that LumoAuth accepts on the proof.
POP_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")
#: The longest validity of a proof that LumoAuth accepts, in seconds.
MAX_POP_LIFETIME = 600


class ClientAttestation:
    """A client instance's attestation and key; signs a new proof for every request.

    Args:
        attestation: The Client Attestation JWT from your attester. It is
            sent as it is; the SDK reads only its ``sub`` and ``cnf.jwk``.
        instance_key: The instance's private key: a ``cryptography`` key
            (RSA of at least 2048 bits or EC P-256/P-384/P-521), a PEM text,
            or a :class:`~lumoauth.dpop.DpopKey`. Its public key must be the
            attestation's ``cnf.jwk``.
        alg: The JWS algorithm of the proof; defaults to the key's (RS256,
            ES256, ES384, ES512). PS256 to PS512 also fit an RSA key.
        client_id: The client ID; defaults to the attestation's ``sub``.
        lifetime: Seconds until the proof's ``exp``, 1 to 600 (default 60).

    Raises:
        LumoAuthValidationError: The attestation is not a JWT, has no
            ``cnf.jwk`` or names another key or client; the key or the
            algorithm does not fit; the lifetime is out of range.
    """

    def __init__(
        self,
        attestation: str,
        instance_key: Any,
        *,
        alg: Optional[str] = None,
        client_id: Optional[str] = None,
        lifetime: int = 60,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        require_cryptography("Client attestation", extra="verify")
        try:
            header, claims, _, _ = split_jws(attestation)
        except LumoAuthValidationError as exc:
            raise LumoAuthValidationError(f"the client attestation is not a JWT: {exc.message}") from exc
        if header.get("typ") != ATTESTATION_JWT_TYP:
            raise LumoAuthValidationError(
                f"the client attestation's typ must be {ATTESTATION_JWT_TYP}, got {header.get('typ')!r}"
            )
        sub = claims.get("sub")
        if client_id is not None and client_id != sub:
            raise LumoAuthValidationError(f"the attestation is for {sub!r}, not for client_id {client_id!r}")
        if not isinstance(sub, str) or not sub:
            raise LumoAuthValidationError("the client attestation has no sub (the client ID)")

        key = getattr(instance_key, "_private_key", None) or instance_key
        if isinstance(key, (str, bytes)):
            key = load_private_key(key)
        cnf = claims.get("cnf")
        jwk = cnf.get("jwk") if isinstance(cnf, dict) else None
        if not isinstance(jwk, dict):
            raise LumoAuthValidationError("the client attestation has no cnf.jwk (the instance key)")
        try:
            same_key = jwk_thumbprint(jwk) == jwk_thumbprint(public_jwk(key.public_key()))
        except AttributeError as exc:
            raise LumoAuthValidationError("instance_key must be a private key") from exc
        if not same_key:
            raise LumoAuthValidationError("the attestation's cnf.jwk is not the public key of instance_key")

        from cryptography.hazmat.primitives.asymmetric import rsa

        natural = private_key_alg(key)
        chosen = alg or natural
        if chosen not in POP_ALGS:
            raise LumoAuthValidationError(f"{chosen!r} cannot sign the proof: use one of {', '.join(POP_ALGS)}")
        if isinstance(key, rsa.RSAPrivateKey) and key.key_size < 2048:
            raise LumoAuthValidationError("RSA keys must be at least 2048 bits")
        if isinstance(lifetime, bool) or not isinstance(lifetime, int) or not 1 <= lifetime <= MAX_POP_LIFETIME:
            raise LumoAuthValidationError(f"lifetime must be 1 to {MAX_POP_LIFETIME} seconds")

        self.attestation = attestation
        self.client_id: str = sub
        self.alg: str = chosen
        self.lifetime = lifetime
        self._key = key
        self._clock = clock or time.time
        # Checks that the key fits the algorithm now, not at the first request.
        sign(key, chosen, b"check")

    def pop(self, audience: str, *, challenge: Optional[str] = None, now: Optional[float] = None) -> str:
        """Sign a new proof for *audience* (the organization's issuer identifier)."""
        if not audience:
            raise LumoAuthValidationError("the proof needs the audience (the issuer)")
        issued = int(self._clock() if now is None else now)
        claims: Dict[str, Any] = {
            "iss": self.client_id,
            "aud": audience,
            "iat": issued,
            "exp": issued + self.lifetime,
            "jti": secrets.token_urlsafe(24),
        }
        if challenge:
            claims["challenge"] = challenge
        header = {"alg": self.alg, "typ": ATTESTATION_POP_TYP}
        signing_input = f"{_b64json(header)}.{_b64json(claims)}"
        return f"{signing_input}.{b64url_encode(sign(self._key, self.alg, signing_input.encode('ascii')))}"

    def headers(self, audience: str, *, challenge: Optional[str] = None) -> Dict[str, str]:
        """The two headers of one request: the attestation as given, and a new proof."""
        return {
            ATTESTATION_HEADER: self.attestation,
            ATTESTATION_POP_HEADER: self.pop(audience, challenge=challenge),
        }

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"ClientAttestation(client_id={self.client_id!r}, alg={self.alg!r})"


def _b64json(value: Dict[str, Any]) -> str:
    return b64url_encode(json.dumps(value, separators=(",", ":")).encode("utf-8"))
