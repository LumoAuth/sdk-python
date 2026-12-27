"""AAuth (Agent Auth) protocol client — cryptographic identity, HTTP signing, and token flows."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import os
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

import requests

from lumoauth._credentials import checked_secret, require_token
from lumoauth._http import (
    MAX_METADATA_BYTES,
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    OWN_CREDENTIAL,
    _redirect_location,
    _redirect_target,
    read_body,
    same_origin,
)
from lumoauth._routes import format_path
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthConfigError,
    LumoAuthNetworkError,
    LumoAuthValidationError,
)

logger = logging.getLogger("lumoauth.aauth")

__all__ = ["AAuthClient"]


def _b64url(data: bytes) -> str:
    """Base64url-encode *data* without padding (RFC 7515 §2)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _safe_json(resp: requests.Response) -> Any:
    """Best-effort JSON body for error reporting."""
    try:
        return resp.json()
    except Exception:
        return None


class AAuthClient:
    """Client for the AAuth (Agent Auth) protocol.

    AAuth extends OAuth 2.1 with cryptographic agent identity,
    proof-of-possession tokens and HTTP message signing (RFC 9421).

    Example::

        from lumoauth.aauth import AAuthClient

        client = AAuthClient(
            agent_identifier="https://my-agent.example.com",
            private_key_pem=open("agent-key.pem").read(),
            org_id="acme-corp",
        )

        # Direct authorisation (no user interaction)
        tokens = client.request_authorization(
            resource_token=resource_tok,
            scope="read write",
            agent_token=agent_tok,
        )
        resp = client.signed_request("GET", "https://api.example.com/v1/data",
                                     auth_token=tokens["auth_token"])
    """

    def __init__(
        self,
        agent_identifier: str,
        private_key_pem: str,
        *,
        base_url: str | None = None,
        org_id: str | None = None,
        kid: str = "key-1",
        skip_cert_validation: bool = False,
        custom_domain: str | None = None,
        issuer: str | None = None,
        traceparent_provider: Any = None,
    ) -> None:
        """Create an AAuth client.

        Args:
            agent_identifier: HTTPS URL uniquely identifying the agent
                (e.g. ``"https://my-agent.example.com"``).
            private_key_pem: PEM-encoded Ed25519 **private** key.
            base_url: LumoAuth instance URL.
            org_id: Organization ID. Not needed with ``custom_domain``.
            kid: Key ID matching the JWKS entry registered with LumoAuth.
            custom_domain: The organization's own domain, as a host name or
                an ``https://`` origin (``"auth.acme.com"``), or the
                ``LUMOAUTH_CUSTOM_DOMAIN`` environment variable. The token
                endpoint and the issuer metadata are then addressed on that
                domain, without the ``/orgs/{org_id}`` segment, and
                ``base_url`` is not used. The AAuth issuer is NOT the
                domain: see :meth:`get_issuer`.
            issuer: The AAuth issuer, when you want to set it yourself. It
                is the ``iss`` of AAuth tokens and the audience that the
                agent addresses. Without it :meth:`get_issuer` finds it.

            traceparent_provider: A function without arguments that returns
                the W3C ``traceparent`` to send to LumoAuth, or ``None``. It
                is called for each request (see :mod:`lumoauth.trace`).

        Raises:
            LumoAuthConfigError: ``custom_domain`` or ``issuer`` is malformed.
        """
        from lumoauth._env import env
        from lumoauth._routes import normalize_custom_domain

        self.agent_identifier = agent_identifier
        self.kid = kid
        #: Called for each request to LumoAuth; gives the ``traceparent`` to send, or ``None``.
        self.traceparent_provider = traceparent_provider
        #: The custom domain as ``https://<host>[:port]``, or ``None``.
        self.custom_domain: str | None = normalize_custom_domain(
            custom_domain
        ) or normalize_custom_domain(env("LUMOAUTH_CUSTOM_DOMAIN"))
        # A custom domain that is set wins over the base URL.
        self.base_url: str = self.custom_domain or base_url or env("LUMOAUTH_URL") or "https://app.lumoauth.dev"
        self.org_id: str = org_id or env("LUMOAUTH_ORG_ID") or ""
        self._verify_tls: bool = not skip_cert_validation
        if issuer is not None and (
            not isinstance(issuer, str) or not issuer.startswith(("https://", "http://"))
        ):
            raise LumoAuthConfigError("issuer must be the AAuth issuer URL of the organization")
        # The AAuth issuer: configured here, or found by get_issuer().
        self._issuer: str | None = issuer.rstrip("/") if issuer else None

        # Import cryptography lazily so the rest of the SDK works without it.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        key = load_pem_private_key(private_key_pem.encode(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError("AAuth requires an Ed25519 private key.")
        self._private_key: Ed25519PrivateKey = key

    # =========================================================================
    # Key helpers
    # =========================================================================

    @staticmethod
    def generate_keypair() -> tuple[str, dict[str, Any]]:
        """Generate an Ed25519 key pair suitable for AAuth.

        Returns:
            ``(private_key_pem, jwks)`` where *jwks* is a dict ready to
            be published at ``/.well-known/jwks.json``.

        Example::

            private_pem, jwks = AAuthClient.generate_keypair()
            print(json.dumps(jwks, indent=2))
        """
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
        )

        private_key = Ed25519PrivateKey.generate()
        public_bytes = private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        private_pem = private_key.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        ).decode()

        jwks = {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": _b64url(public_bytes),
                    "use": "sig",
                    "kid": "key-1",
                }
            ]
        }
        return private_pem, jwks

    # =========================================================================
    # HTTP Message Signing (RFC 9421)
    # =========================================================================

    # Covered components the AAuth agent token endpoint requires, in order.
    _COVERED = (
        "@method", "@authority", "@path",
        "signature-key", "content-digest", "content-type", "authorization",
    )

    def sign_request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        content_type: str = "application/json",
        agent_token: str | None = None,
        authorization: str = "",
        signature_key: str = "",
    ) -> dict[str, str]:
        """Create RFC 9421 signature headers for the AAuth agent token endpoint.

        Builds the standard ``Signature-Input`` / ``Signature`` headers per the
        AAuth profile the server enforces: the covered components are exactly
        ``@method @authority @path signature-key content-digest content-type
        authorization``, plus ``@query`` after ``@path`` if and only if the
        URL has a query string, with both ``created`` (within ±60 s) and a fresh
        ``nonce`` (≥ 12 bytes of entropy). The Ed25519 signature is base64url
        encoded. The agent's credential travels in ``Agent-Auth`` as
        ``agent_token=<JWT>`` — not inside the signature and not in the body.

        Send the request to exactly the *url* that you sign: ``@query`` is
        the ``?`` and the query string as they are written there.
        ``@authority`` is taken from the URL as written too: the
        server compares it with the lower-cased host, without the port when
        the port is the default of the scheme.

        Args:
            method: HTTP verb.
            url: Full target URI.
            body: Raw request body bytes.
            content_type: Media type of the body.
            agent_token: The ``agent+jwt`` to present in ``Agent-Auth``.
            authorization: Value of a covered ``Authorization`` header, if
                any. The returned headers do not include it: send the same
                value as the ``Authorization`` header yourself.
            signature_key: Value of a covered ``Signature-Key`` header, if
                any. The returned headers do not include it: send the same
                value as the ``Signature-Key`` header yourself. Its label
                must be ``sig1``, the label of ``Signature-Input`` and
                ``Signature``. The agent token endpoint needs no
                ``Signature-Key``.
        """
        checked_secret(agent_token, "agent_token", LumoAuthValidationError)
        parsed = urlsplit(url)
        authority = parsed.netloc
        path = parsed.path or "/"
        query = f"?{parsed.query}" if parsed.query else ""

        body_bytes = body if body is not None else b""
        # Content-Digest uses STANDARD base64 (the server base64-decodes it).
        digest_b64 = base64.b64encode(hashlib.sha256(body_bytes).digest()).decode()
        content_digest = f"sha-256=:{digest_b64}:"

        created = math.floor(time.time())
        nonce = _b64url(os.urandom(16))  # >= 12 bytes of entropy

        values = {
            "@method": method.upper(),
            "@authority": authority,
            "@path": path,
            "@query": query,
            "signature-key": signature_key,
            "content-digest": content_digest,
            "content-type": content_type,
            "authorization": authorization,
        }
        # @query is covered if and only if the target has a query string.
        covered = [c for c in values if c != "@query" or query]
        lines = [f'"{c}": {values[c]}' for c in covered]
        covered_list = " ".join(f'"{c}"' for c in covered)
        # The @signature-params line carries ONLY created + nonce.
        params = f'({covered_list});created={created};nonce="{nonce}"'
        lines.append(f'"@signature-params": {params}')
        sig_base = "\n".join(lines)

        signature = self._private_key.sign(sig_base.encode())
        sig_b64url = _b64url(signature)  # base64url (the server also accepts standard base64)

        headers: dict[str, str] = {
            "Content-Digest": content_digest,
            "Content-Type": content_type,
            "Signature-Input": f"sig1=({covered_list});created={created};nonce=\"{nonce}\"",
            "Signature": f"sig1=:{sig_b64url}:",
        }
        if agent_token:
            headers["Agent-Auth"] = f"agent_token={agent_token}"
        return headers

    # =========================================================================
    # Token flows
    # =========================================================================

    def _token_path(self) -> str:
        # One rule for both hosts: lumoauth._routes drops the organization
        # segment on a custom domain.
        _, path = format_path(
            "aauth.agent.token", custom_domain=self.custom_domain is not None, org_id=self.org_id
        )
        return path

    def _token_url(self) -> str:
        return f"{self.base_url}{self._token_path()}"

    def request_authorization(
        self,
        resource_token: str,
        scope: str,
        *,
        agent_token: str | None = None,
        redirect_uri: str | None = None,
        timeout: int = 30,
    ) -> dict[str, Any]:
        """Request an auth token (AAuth Flow 2 — direct authorisation).

        If the server requires user consent it answers ``200`` with a
        ``request_token`` and an ``authorization_uri`` instead of an
        ``auth_token``.  In that case this method returns the response with
        ``"authorization_required": True`` and ``auth_url`` (the same value
        as ``authorization_uri``) to redirect the user to.

        Args:
            resource_token: Resource token obtained from the target resource.
            scope: Space-separated scopes. Sent in the body, but the server
                ignores it for ``request_type=auth``: the scope of the auth
                token comes from the resource token's ``scope`` claim.
            agent_token: The ``agent+jwt`` presented in ``Agent-Auth``.
                Required: the request must be signed with the key in the
                agent token's ``cnf`` claim.
            redirect_uri: Redirect URI, required when the user has to
                consent. It must be registered for the agent.
            timeout: HTTP timeout.

        Returns:
            Token response dict **or** ``{"authorization_required": True,
            "auth_url": "…", "authorization_uri": "…", "request_token": "…",
            "expires_in": 600, "request_type": "auth"}`` when user consent
            is needed.

        Raises:
            LumoAuthApiError: The server refused the request. A ``401``
                (``authentication_required``) means that the agent token or
                the signature was not accepted.
        """
        if not agent_token:
            raise LumoAuthValidationError(
                "agent_token is required — the /agent/token endpoint authenticates "
                "the agent via the Agent-Auth header, not the request body."
            )

        body_dict: dict[str, Any] = {
            "request_type": "auth",
            "resource_token": resource_token,
            "scope": scope,
        }
        if redirect_uri:
            body_dict["redirect_uri"] = redirect_uri

        url = self._token_url()
        body_bytes = json.dumps(body_dict).encode()
        # agent_token rides in Agent-Auth; sign_request also emits Content-Type.
        headers = self._traced(self.sign_request("POST", url, body=body_bytes, agent_token=agent_token))
        resp = self._post(url, headers, body_bytes, timeout)

        if resp.status_code == 200:
            data = resp.json()
            # Consent needed: the server answers 200 with a request token and
            # the consent page address, and no auth token.
            if isinstance(data, dict) and "auth_token" not in data and (
                data.get("request_token") or data.get("authorization_uri")
            ):
                logger.info("AAuth user consent required")
                return {
                    **data,
                    "authorization_required": True,
                    "auth_url": data.get("authorization_uri", ""),
                }
            logger.info("AAuth authorization granted")
            return data

        if resp.status_code == 401:
            # LumoAuth never asks for consent with a 401 (that status means
            # the agent token or the signature was refused). A 401 that does
            # carry a consent address is still accepted.
            data = _safe_json(resp)
            if isinstance(data, dict) and (data.get("auth_url") or data.get("authorization_uri")):
                consent_url = data.get("authorization_uri") or data.get("auth_url", "")
                logger.info("AAuth user consent required")
                return {
                    "authorization_required": True,
                    "auth_url": consent_url,
                    "request_token": data.get("request_token", ""),
                }

        raise LumoAuthApiError(
            f"AAuth authorization failed: HTTP {resp.status_code} — {resp.text}",
            status_code=resp.status_code,
            body=_safe_json(resp),
        )

    def exchange_code(
        self,
        code: str,
        redirect_uri: str,
        *,
        agent_token: str,
        timeout: int = 30,
    ) -> dict[str, Any]:
        """Exchange an authorisation code for tokens (``request_type=code``).

        The server redeems the code atomically (single use) and rejects it
        if it was presented with a different ``redirect_uri`` than the one
        the code was delivered to.

        .. versionchanged:: 0.2.0
            The second parameter is now ``redirect_uri`` (previously
            ``request_token``, which the server never accepted for
            ``request_type=code``). ``redirect_uri`` must exactly match the
            registered URI the consent redirect delivered the code to.

        Args:
            code: Authorisation code from the consent redirect.
            redirect_uri: The exact redirect URI the code was delivered to
                (must match a URI registered for the agent).
            agent_token: The ``agent+jwt`` presented in ``Agent-Auth``.
        """
        body_dict = {
            "request_type": "code",
            "code": code,
            "redirect_uri": redirect_uri,
        }
        url = self._token_url()
        body_bytes = json.dumps(body_dict).encode()
        headers = self._traced(self.sign_request("POST", url, body=body_bytes, agent_token=agent_token))
        resp = self._post(url, headers, body_bytes, timeout)

        if resp.status_code != 200:
            raise LumoAuthApiError(
                f"AAuth code exchange failed: HTTP {resp.status_code} — {resp.text}",
                status_code=resp.status_code,
                body=_safe_json(resp),
            )
        logger.info("AAuth code exchange successful")
        return resp.json()

    def refresh(
        self,
        refresh_token: str,
        resource_token: str,
        *,
        scope: str | None = None,
        agent_token: str,
        timeout: int = 30,
    ) -> dict[str, Any]:
        """Refresh an auth token (``request_type=refresh``).

        The server requires a **resource token** from the same resource as
        the original grant on every refresh. The scopes of that grant are
        the ceiling: the resource token's ``scope`` claim may narrow them,
        and ``scope`` narrows the result once more. A refresh never widens
        the scope. The refresh token itself is not rotated, and the response
        carries no new one.

        .. versionchanged:: 0.2.0
            ``resource_token`` is now a required second positional parameter
            (the server rejects refresh requests without it), and ``scope``
            became keyword-only.

        Args:
            refresh_token: The refresh token from a prior token response.
            resource_token: A resource token from the resource that the
                refresh token was granted for.
            scope: Optional space-delimited scope. It narrows only: every
                scope must be in the original grant (and in the resource
                token's scope, when it has one). A scope outside the grant
                is refused with 400 ``invalid_scope``.
            agent_token: The ``agent+jwt`` presented in ``Agent-Auth``.
        """
        body_dict: dict[str, Any] = {
            "request_type": "refresh",
            "refresh_token": refresh_token,
            "resource_token": resource_token,
        }
        if scope:
            body_dict["scope"] = scope

        url = self._token_url()
        body_bytes = json.dumps(body_dict).encode()
        headers = self._traced(self.sign_request("POST", url, body=body_bytes, agent_token=agent_token))
        resp = self._post(url, headers, body_bytes, timeout)

        if resp.status_code != 200:
            raise LumoAuthApiError(
                f"AAuth refresh failed: HTTP {resp.status_code} — {resp.text}",
                status_code=resp.status_code,
                body=_safe_json(resp),
            )
        logger.info("AAuth token refreshed")
        return resp.json()

    # =========================================================================
    # Signed requests to protected resources
    # =========================================================================

    def signed_request(
        self,
        method: str,
        url: str,
        *,
        auth_token: str,
        data: dict[str, Any] | None = None,
        timeout: int = 30,
    ) -> requests.Response:
        """Make a signed, authenticated request to a protected resource.

        The request carries the ``Bearer`` access token **and** an RFC 9421
        HTTP Message Signature that provides proof-of-possession of the key
        bound to the token's ``cnf.jwk``. Because the signature covers the
        ``authorization`` component, it is computed over the *actual* Bearer
        header so a resource server can verify it.

        Args:
            method: HTTP verb.
            url: Full target URL.
            auth_token: AAuth access token.
            data: JSON body (for POST/PUT).
            timeout: HTTP timeout.

        A redirect is not followed, because the signature covers ``url``.
        The redirect answer is returned as it is.
        """
        require_token(auth_token, "auth_token")
        body_bytes = json.dumps(data).encode() if data else b""
        authorization = f"Bearer {auth_token}"
        sig_headers = self.sign_request(method, url, body=body_bytes, authorization=authorization)

        headers: dict[str, str] = {"Authorization": authorization, **sig_headers}

        # The signature covers this address: a second request to the address
        # of a redirect would carry a signature that no server accepts.
        started = time.monotonic()
        resp = requests.request(
            method, url, headers=headers, data=body_bytes, timeout=timeout,
            verify=self._verify_tls, allow_redirects=False, auth=OWN_CREDENTIAL, stream=True,
        )
        read_body(resp, MAX_RESPONSE_BYTES, timeout, started)
        return resp

    def _post(self, url: str, headers: dict[str, str], body: bytes, timeout: float) -> requests.Response:
        """Send a signed request to the agent token endpoint."""
        started = time.monotonic()
        # The signature covers this address, so a redirect cannot be followed.
        resp = requests.post(url, headers=headers, data=body, timeout=timeout,
                             verify=self._verify_tls, allow_redirects=False,
                             auth=OWN_CREDENTIAL, stream=True)
        read_body(resp, MAX_RESPONSE_BYTES, timeout, started)
        return resp

    def _get_document(self, url: str, timeout: float, headers: dict[str, str] | None = None) -> Any:
        """Read a public metadata document. The request holds no credential."""
        target, send = url, dict(headers or {})
        for _ in range(MAX_REDIRECTS + 1):
            started = time.monotonic()
            resp = requests.get(target, timeout=timeout, headers=send, verify=self._verify_tls,
                                allow_redirects=False, auth=OWN_CREDENTIAL, stream=True)
            read_body(resp, MAX_METADATA_BYTES, timeout, started)
            location = _redirect_location(resp)
            following = _redirect_target(target, location) if location else None
            if following is None:
                resp.raise_for_status()
                return resp.json()
            if not same_origin(following, target):
                send = {}  # the trace header is for LumoAuth
            target = following
        raise LumoAuthNetworkError(f"The metadata request was redirected more than {MAX_REDIRECTS} times.")

    def _traced(self, headers: dict[str, str]) -> dict[str, str]:
        """Add the W3C ``traceparent`` header to a request to LumoAuth.

        The header is added after the signature was made: an AAuth HTTP
        message signature does not cover it.
        """
        from lumoauth.trace import TRACEPARENT_HEADER, resolve_traceparent

        if not any(name.lower() == TRACEPARENT_HEADER for name in headers):
            headers[TRACEPARENT_HEADER] = resolve_traceparent(None, self.traceparent_provider)
        return headers

    # =========================================================================
    # Discovery
    # =========================================================================

    def discover_issuer(self, *, timeout: int = 10) -> dict[str, Any]:
        """Fetch the organization's AAuth issuer metadata.

        The document is served below the organization's API base:
        ``{base_url}/orgs/{org_id}/api/v1/.well-known/aauth-issuer``, or
        ``{custom_domain}/api/v1/.well-known/aauth-issuer`` on a custom domain.

        On a custom domain the document still names the platform address
        as ``issuer``, and its endpoints and key set are on the platform
        host. That is how AAuth works: see :meth:`get_issuer`.
        """
        # The organization's document (route aauth.issuerMetadata). The server
        # has no /.well-known/aauth-issuer at the host root.
        _, path = format_path(
            "aauth.issuerMetadata", custom_domain=self.custom_domain is not None, org_id=self.org_id
        )
        return self._get_document(f"{self.base_url}{path}", timeout, self._traced({}))

    def get_issuer(self, *, timeout: int = 10) -> str:
        """The AAuth issuer of the organization.

        It is the ``iss`` that an AAuth token names, and the audience that
        the agent addresses, for example in the ``aud`` of its agent token.

        LumoAuth names the AAuth issuer with the platform address on every
        host: ``{base_url}/orgs/{org_id}/api/v1``. That is also true for an
        organization on its own domain, so the AAuth issuer is never the
        custom domain. This differs from OAuth and OpenID Connect, whose
        issuer on a custom domain is the bare domain.

        - An ``issuer`` given to the constructor is returned as it is.
        - Without a custom domain the issuer is built from ``base_url`` and
          ``org_id``.
        - With a custom domain the SDK reads the ``issuer`` member of the
          issuer metadata document (:meth:`discover_issuer`, fetched from
          the custom domain) and keeps it. It never builds the AAuth issuer
          from the domain or from a default base URL.

        Raises:
            LumoAuthConfigError: No custom domain is set and ``org_id`` is
                missing.
            LumoAuthValidationError: The metadata document names no issuer.
        """
        if self._issuer:
            return self._issuer
        if self.custom_domain is None:
            from lumoauth._routes import org_api_base

            return org_api_base(self.base_url, self.org_id)
        document = self.discover_issuer(timeout=timeout)
        issuer = document.get("issuer") if isinstance(document, dict) else None
        if not isinstance(issuer, str) or not issuer.startswith(("https://", "http://")):
            raise LumoAuthValidationError(
                "the AAuth issuer metadata document names no issuer"
            )
        self._issuer = issuer.rstrip("/")
        return self._issuer

    def discover_resource(self, resource_url: str, *, timeout: int = 10) -> dict[str, Any]:
        """Fetch ``/.well-known/aauth-resource`` from a resource server."""
        # Strip trailing slash so we don't double up
        base = resource_url.rstrip("/")
        return self._get_document(f"{base}/.well-known/aauth-resource", timeout)
