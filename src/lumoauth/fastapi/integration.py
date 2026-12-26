"""Implementation of the FastAPI integration. See ``__init__.py`` for usage."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, Mapping, Optional, Tuple
from urllib.parse import urlencode, urlsplit

from lumoauth._credentials import checked_client_secret
from lumoauth._http import HttpClient
from lumoauth._routes import format_path, normalize_custom_domain
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthConfigError,
    LumoAuthError,
    LumoAuthNetworkError,
)
from lumoauth.resources.auth import AuthResource

try:
    from fastapi import APIRouter, Depends, HTTPException, Request, status
    from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "lumoauth.fastapi requires `fastapi` to be installed. "
        "Add `fastapi` to your dependencies (e.g. `pip install fastapi`)."
    ) from exc

try:
    from pydantic import BaseModel, ConfigDict, Field
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "lumoauth.fastapi requires `pydantic` (a FastAPI dependency)."
    ) from exc

logger = logging.getLogger("lumoauth.fastapi")

# Session key under which all LumoAuth state lives. Single nested dict so
# the host app can wipe LumoAuth-only state with `del request.session["__lumoauth"]`
# without touching unrelated keys.
SESSION_KEY = "__lumoauth"

# The access token is refreshed when it expires in less than this many seconds.
REFRESH_LEEWAY_SECONDS = 60
# For this many seconds the answer of a refresh is reused for a request that
# still carries the old refresh token (one sent before the browser got the new
# session cookie). LumoAuth rotates refresh tokens, and presenting a used one
# again revokes every token of the sign-in.
_REFRESH_REUSE_SECONDS = 30
# str.isdigit() also accepts characters such as "²", which int() refuses.
_WHOLE_NUMBER = re.compile(r"[0-9]{1,9}")
# Browsers drop a cookie whose name and value are larger than this.
_COOKIE_LIMIT_BYTES = 4096

# ─── A request to LumoAuth that gave no result ─────────────────────────────
#
# sdk-contract/vectors/upstream-failure.json. The caller of the application
# never gets LumoAuth's status, message or body: an outage or a refused client
# credential at LumoAuth is not the caller's 401. The answers below are fixed
# texts, and the reason goes to the log.

_UNAVAILABLE_BODY = {
    "error": "temporarily_unavailable",
    "error_description": "LumoAuth could not answer. Try again later.",
}
_SERVER_ERROR_BODY = {
    "error": "server_error",
    "error_description": "This application could not complete the request at LumoAuth.",
}
_SIGN_IN_AGAIN_BODY = {
    "error": "invalid_grant",
    "error_description": "The sign-in could not be completed. Start the sign-in again.",
}


def _upstream_failure(exc: BaseException) -> Tuple[int, Dict[str, str], Dict[str, str]]:
    """The status, the body and the headers of the answer for a failed request to LumoAuth.

    503 ``temporarily_unavailable`` when LumoAuth could not answer: no
    connection, a timeout, a status 5xx or 429, or signing keys that cannot be
    read. 502 ``server_error`` in every other case: LumoAuth refused the
    application's own credential or request, or its answer could not be read.
    The answer carries ``Cache-Control: no-store``, and the ``Retry-After`` of
    LumoAuth when that was a whole number of seconds. Nothing else of
    LumoAuth's answer is in it.
    """
    headers = {"Cache-Control": "no-store"}
    status_code = getattr(exc, "status_code", None)
    unavailable = (
        isinstance(exc, LumoAuthNetworkError)
        or (isinstance(exc, LumoAuthApiError) and isinstance(status_code, int)
            and (status_code == 429 or status_code >= 500))
        or getattr(exc, "code", None) == "TOKEN_KEYS_UNAVAILABLE"
    )
    if not unavailable:
        return 502, dict(_SERVER_ERROR_BODY), headers
    retry_after = getattr(exc, "retry_after", None)
    if (
        isinstance(retry_after, (int, float)) and not isinstance(retry_after, bool)
        and retry_after >= 0 and float(retry_after).is_integer()
    ):
        headers["Retry-After"] = str(int(retry_after))
    return 503, dict(_UNAVAILABLE_BODY), headers


def _oauth_error(exc: BaseException) -> Optional[str]:
    """The ``error`` member of LumoAuth's answer, for the log and for ``invalid_grant``."""
    body = getattr(exc, "body", None)
    code = body.get("error") if isinstance(body, dict) else None
    return code if isinstance(code, str) else None


def _log_no_result(what: str, exc: BaseException) -> None:
    """Write the reason of a failed request to LumoAuth to the log, once.

    An SDK error never holds a credential. For any other exception only the
    class is written, with the traceback.
    """
    if isinstance(exc, LumoAuthApiError):
        logger.warning(
            "lumoauth.fastapi: %s failed: LumoAuth answered HTTP %s (%s): %s",
            what, exc.status_code, _oauth_error(exc) or exc.code, exc.message,
        )
    elif isinstance(exc, LumoAuthError):
        logger.warning("lumoauth.fastapi: %s failed: %s: %s", what, type(exc).__name__, exc)
    else:
        logger.warning("lumoauth.fastapi: %s failed: %s", what, type(exc).__name__, exc_info=exc)


class User(BaseModel):
    """The signed-in principal returned by ``/userinfo``."""

    model_config = ConfigDict(extra="allow")

    sub: str
    email: Optional[str] = None
    email_verified: Optional[bool] = None
    name: Optional[str] = None
    given_name: Optional[str] = None
    family_name: Optional[str] = None
    picture: Optional[str] = None


@dataclass
class LumoAuthFastAPI:
    """Configuration of the FastAPI integration.

    :func:`lumo_auth_router` builds one for you. Create it yourself to use the
    same configuration for the router and for the :meth:`access_token`
    dependency::

        lumo = LumoAuthFastAPI(base_url=..., organization=..., client_id=..., client_secret=...)
        app.include_router(lumo.router(), prefix="/auth")

        @app.get("/api/documents")
        def documents(token: str = Depends(lumo.access_token)):
            ...

    Pass ``base_url`` and ``organization``, or ``custom_domain`` for an
    organization on its own domain. With ``custom_domain`` the sign-in,
    token and userinfo addresses are on that domain and have no
    ``/orgs/{organization}`` segment; ``base_url`` is not used and
    ``organization`` is not needed.

    ``end_session_on_logout`` (default ``True``): the logout route also ends
    the user's LumoAuth session. ``False`` signs the user out of this app only.
    The refresh token is revoked with both values.

    The logout route follows the sign-out rule against logout CSRF: a GET
    signs out at once only when ``Sec-Fetch-Site`` is ``same-origin`` or
    ``none``; any other GET gets a confirmation page whose button POSTs to the
    route. A POST signs out only when ``Origin`` is the app's own origin (or,
    without ``Origin`` or with ``Origin: null``, ``Sec-Fetch-Site`` is
    ``same-origin``); anything else is 403. ``logout_allowed_origins`` (default empty) lists other origins
    whose POST is accepted too, such as ``["https://portal.acme.com"]``.

    ``authorization_details`` (RFC 9396, default ``None``): a list of objects
    with a ``type`` that every sign-in asks for, or a function
    ``(request) -> list | None`` that chooses them per sign-in. They are sent
    as a parameter, in the pushed request, or as a claim of the request
    object. A query parameter of the login route never sets them. The
    granted details of the token response stay in the session
    (``tokens["authorization_details"]``).

    ``use_par`` (default ``False``): the login route first sends the
    authorization parameters to LumoAuth's pushed authorization request
    endpoint (RFC 9126), with the client's credentials, and redirects the
    browser with only ``client_id`` and ``request_uri``. Turn it on for an
    application with "Require PAR" or a FAPI 2.0 profile.

    ``response_mode`` (default ``None``): ``"query.jwt"`` or ``"jwt"`` asks
    for a signed authorization response (JARM). The callback then accepts
    only the ``response`` parameter, verifies it (signature, ``iss``,
    ``aud`` = the client ID, ``exp``, ``state``) and uses the code inside it;
    a plain ``code`` is refused. Needs ``cryptography``
    (``pip install "lumoauth[fastapi,verify]"``). The callback route takes GET
    requests only, so ``form_post.jwt`` and ``fragment.jwt`` are refused.

    FAPI 2.0 (all off by default; needs ``cryptography``):

    - ``client_assertion``: a :class:`~lumoauth.ClientAssertionSigner` (or a
      function that returns a new assertion): ``private_key_jwt`` on PAR, the
      code exchange, the refresh and the revocation, a new assertion for each
      request. ``client_attestation``: a :class:`~lumoauth.ClientAttestation`
      instead. Neither goes with ``client_secret``; a single signed assertion
      or a ready header pair is refused (each works once).
    - ``request_object_key``: signs the sign-in parameters as a request object
      (JAR), sent by the pushed request; needs ``use_par=True``.
    - ``dpop``: ``True``, a :class:`~lumoauth.dpop.DpopKey` or a
      :class:`~lumoauth.dpop.DpopProofSigner`. PAR, the code exchange, the
      refresh and userinfo carry DPoP proofs; the tokens are DPoP-bound, and
      :meth:`api_client` signs a proof for each of your API calls. With
      several worker processes, load the same key in each one
      (``DpopKey.from_pem``): a token is bound to one key.
    """

    base_url: Optional[str] = None
    organization: Optional[str] = None
    client_id: str = ""
    client_secret: Optional[str] = field(default=None, repr=False)
    callback_path: str = "/auth/callback"
    scope: str = "openid profile email"
    post_login_redirect: str = "/"
    post_logout_redirect: str = "/"
    request_timeout_seconds: float = 10.0
    custom_domain: Optional[str] = None
    end_session_on_logout: bool = True
    use_par: bool = False
    response_mode: Optional[str] = None
    logout_allowed_origins: Any = ()
    authorization_details: Any = None
    client_assertion: Any = field(default=None, repr=False)
    client_attestation: Any = field(default=None, repr=False)
    request_object_key: Any = field(default=None, repr=False)
    dpop: Any = field(default=None, repr=False)
    _auth: Optional[AuthResource] = field(default=None, repr=False, compare=False)
    _refresh_lock: Any = field(default_factory=threading.Lock, init=False, repr=False, compare=False)
    _refresh_locks: Dict[str, Any] = field(default_factory=dict, init=False, repr=False, compare=False)
    _refreshed: Dict[str, Tuple[float, Dict[str, Any]]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _dpop_signer: Any = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # A malformed custom domain is an error now, not at the first sign-in.
        self.custom_domain = normalize_custom_domain(self.custom_domain)
        if not self.client_id:
            raise LumoAuthConfigError("client_id is required")
        checked_client_secret(self.client_secret)
        if self.response_mode is not None and self.response_mode not in _CALLBACK_RESPONSE_MODES:
            raise LumoAuthConfigError(
                "response_mode must be 'query.jwt' or 'jwt' (a signed response), or 'query': "
                "the callback route takes GET requests only"
            )
        if self.response_mode in _JWT_RESPONSE_MODES:
            from lumoauth._jose import require_cryptography

            require_cryptography("A signed authorization response (response_mode)", extra="verify")
        self._check_key_options()
        self.logout_allowed_origins = _checked_origins(self.logout_allowed_origins)
        if self.authorization_details is not None and not callable(self.authorization_details):
            self.authorization_details = _checked_details(self.authorization_details)
        if self.custom_domain is not None:
            # A custom domain that is set wins over the base URL.
            self.base_url = self.custom_domain
        elif not self.base_url or not self.organization:
            raise LumoAuthConfigError(
                "base_url and organization are required, unless custom_domain is set"
            )

    def _check_key_options(self) -> None:
        """Refuse the FAPI options that cannot work, at setup and not at the first sign-in."""
        if self.client_secret and (self.client_assertion is not None or self.client_attestation is not None):
            raise LumoAuthConfigError(
                "pass client_secret or a key (client_assertion / client_attestation), not both: "
                "an application authenticates with one method"
            )
        if self.client_assertion is not None and self.client_attestation is not None:
            raise LumoAuthConfigError("pass client_assertion or client_attestation, not both")
        if self.client_assertion is not None and (
            isinstance(self.client_assertion, (str, bytes)) or not callable(getattr(self.client_assertion, "create", self.client_assertion))
        ):
            raise LumoAuthConfigError(
                "client_assertion must be a ClientAssertionSigner or a function that signs a new "
                "assertion: the router makes many requests, and each assertion works once"
            )
        if self.client_attestation is not None:
            if isinstance(self.client_attestation, (str, bytes, Mapping)) or not callable(
                getattr(self.client_attestation, "headers", None)
            ):
                raise LumoAuthConfigError(
                    "client_attestation must be a ClientAttestation, which signs a new proof for each "
                    "request: a ready header pair works once"
                )
            if getattr(self.client_attestation, "client_id", self.client_id) != self.client_id:
                raise LumoAuthConfigError("the attestation is for another client than client_id")
        if self.request_object_key is not None:
            if not self.use_par:
                raise LumoAuthConfigError(
                    "request_object_key needs use_par=True: the signed request object is sent by "
                    "the pushed authorization request"
                )
            from lumoauth._jose import require_cryptography

            require_cryptography("A signed request object (request_object_key)", extra="verify")
        self._dpop_signer = _coerce_dpop_signer(self.dpop)

    def _sign_in_details(self, request: Request) -> Optional[str]:
        """The ``authorization_details`` of one sign-in, as JSON text, or ``None``."""
        from lumoauth.authorization_details import authorization_details_param

        value = self.authorization_details
        if callable(value):
            value = value(request)
            if value is None:
                return None
            return authorization_details_param(_checked_details(value))
        return authorization_details_param(value) if value is not None else None

    def _same_origin_post(self, request: Request) -> bool:
        """The sign-out POST rule: ``Origin`` is this app (or an allowed origin);
        without ``Origin``, or with ``Origin: null`` (a page of the app with
        ``Referrer-Policy: no-referrer`` sends it on its own form),
        ``Sec-Fetch-Site`` must be ``same-origin``. The browser sets that
        header; a page cannot."""
        origin = request.headers.get("origin")
        if origin is None or origin.strip().lower() == "null":
            return request.headers.get("sec-fetch-site", "").lower() == "same-origin"
        own = f"{request.url.scheme}://{request.url.netloc}".lower()
        return origin.rstrip("/").lower() in (own, *self.logout_allowed_origins)

    def _client_credentials(self) -> Dict[str, Any]:
        """The client authentication arguments of the router's own token requests."""
        if self.client_assertion is not None:
            return {"client_id": self.client_id, "client_assertion": self.client_assertion}
        if self.client_attestation is not None:
            return {"client_id": self.client_id, "client_attestation": self.client_attestation}
        return {"client_id": self.client_id, "client_secret": self.client_secret}

    # ---- Resource wiring ------------------------------------------------

    def auth_resource(self) -> AuthResource:
        """The OAuth resource all HTTP goes through (lazily constructed)."""
        if self._auth is None:
            self._auth = AuthResource(
                HttpClient(
                    (self.base_url or "").rstrip("/"),
                    org_id=self.organization,
                    timeout=self.request_timeout_seconds,
                    custom_domain=self.custom_domain,
                )
            )
        return self._auth

    # ---- URL helpers ----------------------------------------------------

    def _route_url(self, route: str) -> str:
        # lumoauth._routes holds the rule for both hosts.
        _, path = format_path(
            route, custom_domain=self.custom_domain is not None, org_id=self.organization
        )
        return f"{(self.base_url or '').rstrip('/')}{path}"

    def authorize_url(self) -> str:
        return self._route_url("oauth.authorize")

    def token_url(self) -> str:
        return self._route_url("oauth.token")

    def userinfo_url(self) -> str:
        return self._route_url("oauth.userinfo")

    def end_session_url(
        self,
        *,
        id_token_hint: Optional[str] = None,
        post_logout_redirect_uri: Optional[str] = None,
        state: Optional[str] = None,
    ) -> str:
        """The OpenID Connect end-session URL. See :meth:`AuthResource.end_session_url`."""
        return self.auth_resource().end_session_url(
            id_token_hint=id_token_hint,
            post_logout_redirect_uri=post_logout_redirect_uri,
            state=state,
        )

    # ---- PKCE -----------------------------------------------------------

    @staticmethod
    def _pkce_pair() -> tuple[str, str]:
        verifier = base64.urlsafe_b64encode(os.urandom(48)).rstrip(b"=").decode()
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        return verifier, challenge

    # ---- Token exchange -------------------------------------------------

    def exchange_code(
        self, code: str, code_verifier: str, redirect_uri: str
    ) -> dict[str, Any]:
        """Exchange the code of the callback for tokens.

        A failed request raises ``HTTPException`` with a fixed text, and the
        reason goes to the log. ``invalid_grant`` is 400, because the code
        came from the caller. An outage of LumoAuth is 503
        ``temporarily_unavailable``. Every other failure is 502
        ``server_error``. The answer never holds LumoAuth's status, message
        or body. A ``LumoAuthConfigError`` is raised as it is.
        """
        try:
            return self.auth_resource().exchange_code(
                code,
                redirect_uri,
                code_verifier=code_verifier,
                dpop=self._dpop_signer,
                **self._client_credentials(),
            )
        except LumoAuthConfigError:
            raise
        except LumoAuthError as exc:
            _log_no_result("the token request of the sign-in callback", exc)
            if isinstance(exc, LumoAuthApiError) and _oauth_error(exc) == "invalid_grant":
                raise HTTPException(
                    status_code=400,
                    detail=dict(_SIGN_IN_AGAIN_BODY),
                    headers={"Cache-Control": "no-store"},
                ) from exc
            status_code, body, headers = _upstream_failure(exc)
            raise HTTPException(status_code=status_code, detail=body, headers=headers) from exc

    def fetch_userinfo(self, access_token: str, token_type: Optional[str] = None) -> dict[str, Any]:
        bound = self._dpop_signer is not None and str(token_type or "").lower() == "dpop"
        return self.auth_resource().userinfo(access_token, dpop=self._dpop_signer if bound else None)

    # ---- Session tokens -------------------------------------------------

    def _session_tokens(self, tokens: Dict[str, Any], previous: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """What the session keeps of a token response: only what the routes use.

        The access token (for :meth:`access_token`), its expiry and the
        refresh token (to refresh it and to revoke it at sign-out), the
        granted scopes (for :func:`require_auth`) and the ID token (the hint
        that the end-session endpoint needs). ``token_type`` only for a
        DPoP-bound token (``"DPoP"``); a bearer token needs none. Values that
        the server did not send are left out; on a refresh the previous
        refresh and ID token are kept when no new one comes, so the sign-out
        still has its ``id_token_hint``.
        """
        previous = previous or {}
        kept: Dict[str, Any] = {"access_token": tokens["access_token"]}
        expires_in = tokens.get("expires_in")
        if isinstance(expires_in, (int, float)) or (isinstance(expires_in, str) and _WHOLE_NUMBER.fullmatch(expires_in)):
            kept["expires_at"] = int(time.time()) + int(expires_in)
        refresh_token = tokens.get("refresh_token") or previous.get("refresh_token")
        if refresh_token:
            kept["refresh_token"] = refresh_token
        scope = tokens.get("scope", previous.get("scope", ""))
        kept["scope"] = scope or ""
        id_token = tokens.get("id_token") or previous.get("id_token")
        if id_token and self.end_session_on_logout:
            kept["id_token"] = id_token
        if str(tokens.get("token_type") or "").lower() == "dpop":
            kept["token_type"] = "DPoP"
        # RFC 9396: what was granted; a refresh without the member keeps the grant.
        details = tokens.get("authorization_details", previous.get("authorization_details"))
        if isinstance(details, list) and details:
            kept["authorization_details"] = details
        return kept

    def access_token(self, request: Request) -> str:
        """FastAPI dependency: the signed-in user's access token.

        When the token expires in less than 60 seconds and the session holds
        a refresh token, it is refreshed first and the session is updated.
        Answers 401 when nobody is signed in, and when the token has expired
        and cannot be refreshed; the LumoAuth state of the session is then
        cleared, so the user signs in again. Answers 503
        ``temporarily_unavailable`` when LumoAuth could not answer the
        refresh (no connection, a timeout, a status 5xx or 429), and keeps
        the session. Answers 502 ``server_error`` when LumoAuth refused the
        application's own credential or request, and clears the LumoAuth
        state of the session. The 502 and 503 answers are fixed texts, and
        the reason is in the log.

        Use it as ``token: str = Depends(lumo.access_token)``.
        """
        state = _read_state(request)
        tokens = state.get("tokens") or {}
        token = tokens.get("access_token")
        if not state.get("user") or not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail={"error": "unauthenticated"}
            )
        expires_at = tokens.get("expires_at")
        now = time.time()
        if not isinstance(expires_at, (int, float)) or expires_at - now >= REFRESH_LEEWAY_SECONDS:
            return token
        refresh_token = tokens.get("refresh_token")
        if not refresh_token:
            if expires_at > now:
                return token
            _clear_state(request)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"error": "token_expired", "error_description": "The access token has expired"},
            )
        try:
            fresh = self._refresh(refresh_token)
        except LumoAuthConfigError:
            raise
        except LumoAuthApiError as exc:
            status_code, body, headers = _upstream_failure(exc)
            if status_code == 503:
                # An outage (5xx, 429) says nothing about the sign-in: the session stays.
                _log_no_result("the renewal of the session's tokens", exc)
                raise HTTPException(status_code=503, detail=body, headers=headers) from exc
            if _oauth_error(exc) == "invalid_grant":
                # The sign-in is no longer valid (refresh token expired or revoked).
                logger.info("lumoauth.fastapi: refresh refused (HTTP %s); signing the user out", exc.status_code)
                _clear_state(request)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail={"error": "token_expired", "error_description": "The sign-in has expired"},
                ) from exc
            # LumoAuth refused the application's own credential or request.
            # The caller did nothing wrong and cannot repair it, so this is
            # not the caller's 401. The session ends as it did before.
            _log_no_result("the renewal of the session's tokens", exc)
            _clear_state(request)
            raise HTTPException(status_code=502, detail=body, headers=headers) from exc
        except LumoAuthError as exc:
            # No connection, a timeout (503), or an answer that could not be read (502).
            _log_no_result("the renewal of the session's tokens", exc)
            status_code, body, headers = _upstream_failure(exc)
            raise HTTPException(status_code=status_code, detail=body, headers=headers) from exc
        state["tokens"] = self._session_tokens(fresh, tokens)
        _write_state(request, state)
        return str(fresh["access_token"])

    def api_client(self, request: Request) -> "SessionApiClient":
        """FastAPI dependency: calls your APIs with the signed-in user's token.

        The token comes from :meth:`access_token` (refreshed when it expires
        in less than 60 seconds; the same 401 / 503 answers). A DPoP-bound
        token goes out as ``Authorization: DPoP`` with a new proof for every
        request, and a ``use_dpop_nonce`` answer is retried once with a new
        proof that carries the nonce. A bearer token goes out as ``Bearer``.

        Use it as ``api: SessionApiClient = Depends(lumo.api_client)``, then
        ``api.request("GET", "https://api.example.com/orders",
        allowed_origins=["https://api.example.com"])``. Name the origin of
        your API: the token goes to no other address.
        """
        token = self.access_token(request)
        token_type = (_read_state(request).get("tokens") or {}).get("token_type")
        bound = self._dpop_signer is not None and str(token_type or "").lower() == "dpop"
        return SessionApiClient(
            token,
            dpop=self._dpop_signer if bound else None,
            timeout=self.request_timeout_seconds,
            base_url=self.custom_domain or self.base_url or "",
        )

    def _refresh(self, refresh_token: str) -> Dict[str, Any]:
        """Refresh once per refresh token in this process.

        Requests that run at the same time, or that still carry the old
        refresh token shortly after a refresh, get the same answer, so a
        rotated refresh token is never presented twice from this process.
        """
        key = hashlib.sha256(refresh_token.encode()).hexdigest()
        with self._refresh_lock:
            now = time.monotonic()
            for k in [k for k, (at, _) in self._refreshed.items() if now - at > _REFRESH_REUSE_SECONDS]:
                del self._refreshed[k]
            lock = self._refresh_locks.setdefault(key, threading.Lock())
        # One lock per refresh token: refreshes of other sessions do not wait.
        with lock:
            hit = self._refreshed.get(key)
            if hit is not None:
                return hit[1]
            try:
                fresh = self.auth_resource().refresh_token(
                    refresh_token, dpop=self._dpop_signer, **self._client_credentials()
                )
                if not isinstance(fresh, dict) or not isinstance(fresh.get("access_token"), str):
                    # Only a complete answer is kept for the requests that follow.
                    raise LumoAuthError("the answer of the refresh has no access token")
                self._refreshed[key] = (time.monotonic(), fresh)
                return fresh
            finally:
                with self._refresh_lock:
                    self._refresh_locks.pop(key, None)

    def _verify_signed_response(
        self, response: Optional[str], expected_state: Optional[str]
    ) -> Tuple[Any, Optional[JSONResponse]]:
        """Verify a JARM ``response`` of the callback; return it, or the answer to send."""
        from lumoauth.errors import LumoAuthTokenError

        if not response:
            return None, JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "The sign-in asked for a signed authorization response (response parameter)",
                },
                status_code=400,
            )
        try:
            verified = self.auth_resource().verify_authorization_response(
                response, client_id=self.client_id, expected_state=expected_state
            )
        except LumoAuthTokenError as exc:
            if exc.code == "TOKEN_KEYS_UNAVAILABLE":
                logger.warning("lumoauth.fastapi: cannot read LumoAuth's signing keys: %s", exc.message)
                return None, JSONResponse(
                    {"error": "temporarily_unavailable", "error_description": "LumoAuth could not be reached"},
                    status_code=503,
                )
            logger.warning("lumoauth.fastapi: signed authorization response refused (%s)", exc.code)
            return None, JSONResponse(
                {"error": "invalid_response", "error_description": exc.message}, status_code=400
            )
        return verified, None

    def _revoke(self, tokens: Dict[str, Any]) -> None:
        """Revoke the refresh token (or the access token). Best effort."""
        token = tokens.get("refresh_token") or tokens.get("access_token")
        if not token:
            return
        try:
            self.auth_resource().revoke(
                token,
                token_type_hint="refresh_token" if tokens.get("refresh_token") else "access_token",
                **self._client_credentials(),
            )
        except Exception as exc:  # noqa: BLE001 - a failure must not block sign-out
            logger.info("lumoauth.fastapi: token revocation at sign-out failed: %s", exc)

    # ---- Router ---------------------------------------------------------

    def router(self) -> APIRouter:
        """An APIRouter with ``/login``, ``/callback`` and ``/logout``.

        Include it under a prefix. ``callback_path`` is the absolute path
        that LumoAuth redirects back to: it must match a redirect URI that
        is registered on the application.
        """
        cfg = self
        router = APIRouter()

        @router.get("/login")
        def login(
            request: Request,
            return_to: Optional[str] = None,
            acr_values: Optional[str] = None,
            max_age: Optional[str] = None,
            resource: Optional[str] = None,
            login_hint: Optional[str] = None,
            prompt: Optional[str] = None,
        ):
            # Sign-in parameters for this one sign-in (step-up: acr_values,
            # max_age; an API: resource). Only this allow-list is passed on.
            extra, problem = _sign_in_parameters(
                acr_values=acr_values, max_age=max_age, resource=resource,
                login_hint=login_hint, prompt=prompt,
            )
            if problem is not None:
                return JSONResponse(
                    {"error": "invalid_request", "error_description": problem}, status_code=400
                )
            # SessionMiddleware may not be mounted — fail fast with a clear
            # message rather than a confusing AttributeError downstream.
            try:
                request.session
            except AssertionError as exc:
                raise HTTPException(
                    status_code=500,
                    detail={
                        "error": "session_middleware_missing",
                        "error_description": (
                            "lumoauth.fastapi requires SessionMiddleware to be mounted."
                        ),
                    },
                ) from exc

            verifier, challenge = LumoAuthFastAPI._pkce_pair()
            oauth_state = secrets.token_urlsafe(24)
            redirect_uri = _absolute_url(request, cfg.callback_path)
            safe_return_to = _sanitize_return_to(return_to, cfg.post_login_redirect)

            params = {
                "response_type": "code",
                "client_id": cfg.client_id,
                "redirect_uri": redirect_uri,
                "scope": cfg.scope,
                "state": oauth_state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                **extra,
            }
            if cfg.response_mode:
                params["response_mode"] = cfg.response_mode
            details = cfg._sign_in_details(request)
            if details is not None:
                params["authorization_details"] = details
            if cfg.use_par:
                # RFC 9126: push the parameters first; the browser carries
                # only client_id and request_uri.
                try:
                    pushed_params: Dict[str, Any] = params
                    if cfg.request_object_key is not None:
                        # JAR: only the signed request object is pushed.
                        pushed_params = {
                            "request": cfg.auth_resource().create_request_object(
                                params, key=cfg.request_object_key, client_id=cfg.client_id
                            )
                        }
                    pushed = cfg.auth_resource().push_authorization_request(
                        pushed_params, dpop=cfg._dpop_signer, **cfg._client_credentials()
                    )
                except LumoAuthConfigError:
                    raise
                except LumoAuthError as exc:
                    # 503 for an outage, 502 for a refusal. A fixed text; the reason is in the log.
                    _log_no_result("the pushed authorization request", exc)
                    status_code, body, headers = _upstream_failure(exc)
                    return JSONResponse(body, status_code=status_code, headers=headers)
                location = cfg.auth_resource().authorization_url(
                    client_id=cfg.client_id, request_uri=pushed.request_uri
                )
            else:
                location = f"{cfg.authorize_url()}?{urlencode(params)}"

            # Stash flow state in session.
            state = _read_state(request)
            state["flow"] = {
                "code_verifier": verifier,
                "state": oauth_state,
                "redirect_uri": redirect_uri,
                "return_to": safe_return_to,
            }
            if cfg.response_mode in _JWT_RESPONSE_MODES:
                # The callback must then get a signed response, never a plain code.
                state["flow"]["response_mode"] = cfg.response_mode
            _write_state(request, state)
            return RedirectResponse(location, status_code=302)

        @router.get("/callback")
        def callback(
            request: Request,
            code: Optional[str] = None,
            state: Optional[str] = None,
            error: Optional[str] = None,
            error_description: Optional[str] = None,
            response: Optional[str] = None,
        ):
            pending = _read_state(request).get("flow") or {}
            if pending.get("response_mode") in _JWT_RESPONSE_MODES:
                # JARM: the parameters come from the verified response only.
                verified, refusal = cfg._verify_signed_response(response, pending.get("state"))
                if refusal is not None:
                    return refusal
                code, state, error, error_description = (
                    verified.code, verified.state, verified.error, verified.error_description,
                )
            if error:
                return JSONResponse(
                    {"error": error, "error_description": error_description or ""},
                    status_code=400,
                )
            if not code or not state:
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "Missing code or state"},
                    status_code=400,
                )
            sess_state = _read_state(request)
            flow = sess_state.get("flow")
            if not flow:
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "No login in progress"},
                    status_code=400,
                )
            if state != flow.get("state"):
                return JSONResponse(
                    {"error": "invalid_state", "error_description": "CSRF state mismatch"},
                    status_code=400,
                )

            try:
                tokens = cfg.exchange_code(
                    code=code,
                    code_verifier=flow["code_verifier"],
                    redirect_uri=flow["redirect_uri"],
                )
            except (HTTPException, LumoAuthConfigError):
                raise
            except Exception as exc:  # noqa: BLE001 - the caller never gets the text of an exception
                _log_no_result("the token request of the sign-in callback", exc)
                status_code, body, headers = _upstream_failure(exc)
                return JSONResponse(body, status_code=status_code, headers=headers)

            try:
                if not isinstance(tokens, dict) or not isinstance(tokens.get("access_token"), str):
                    raise LumoAuthError("the token answer has no access token")
                userinfo = cfg.fetch_userinfo(tokens["access_token"], tokens.get("token_type"))
                if not isinstance(userinfo, dict) or not userinfo.get("sub"):
                    raise LumoAuthError("the userinfo answer names no user")
            except LumoAuthConfigError:
                raise
            except LumoAuthError as exc:
                # Nobody is signed in without the user. The token of this
                # request is the application's own, so a refusal is 502.
                _log_no_result("the userinfo request of the sign-in callback", exc)
                status_code, body, headers = _upstream_failure(exc)
                return JSONResponse(body, status_code=status_code, headers=headers)
            sess_state["tokens"] = cfg._session_tokens(tokens)
            sess_state["user"] = userinfo
            sess_state.pop("flow", None)
            _write_state(request, sess_state)
            _warn_if_cookie_too_large(request)

            return RedirectResponse(flow["return_to"], status_code=302)

        @router.get("/logout")
        def logout_get(request: Request) -> Response:
            # Logout CSRF: another site can link to this address. A GET signs
            # out at once only when the browser says that it is not
            # cross-site; otherwise the person confirms on a page.
            if request.headers.get("sec-fetch-site", "").lower() not in ("same-origin", "none"):
                return _sign_out_confirmation(request.url.path)
            return sign_out(request)

        @router.post("/logout")
        def logout_post(request: Request) -> Response:
            if not cfg._same_origin_post(request):
                return JSONResponse(
                    {"error": "forbidden", "error_description": "Sign-out must come from this app"},
                    status_code=403,
                    headers={"Cache-Control": "no-store"},
                )
            return sign_out(request)

        def sign_out(request: Request) -> RedirectResponse:
            tokens = _read_state(request).get("tokens") or {}
            # Wipe LumoAuth state but leave any unrelated session keys alone.
            _clear_state(request)
            if tokens:
                # Revoke the refresh token (this also revokes the access tokens
                # issued with it), also when the LumoAuth session stays: the
                # app has just dropped its only copy.
                cfg._revoke(tokens)
            if not cfg.end_session_on_logout or not tokens:
                return RedirectResponse(cfg.post_logout_redirect, status_code=302)
            # End the LumoAuth session too. Otherwise the next sign-in
            # completes at once, without the sign-in page.
            return RedirectResponse(
                cfg.end_session_url(
                    id_token_hint=tokens.get("id_token"),
                    post_logout_redirect_uri=_absolute_url(request, cfg.post_logout_redirect),
                ),
                status_code=302,
            )

        return router


class SessionApiClient:
    """Calls an API with the signed-in user's access token (from :meth:`LumoAuthFastAPI.api_client`).

    With a DPoP-bound token every request carries ``Authorization: DPoP`` and
    a new DPoP proof (``htm``, ``htu``, ``ath``, the latest nonce of that
    origin); a ``401`` with ``use_dpop_nonce`` is retried once with a new
    proof. The access token is not in the ``repr``.
    """

    def __init__(self, access_token: str, *, dpop: Any = None, timeout: float = 10.0, base_url: str = "") -> None:
        self._token = access_token
        self.dpop = dpop
        self._http = HttpClient(base_url, timeout=timeout)

    @property
    def token_type(self) -> str:
        return "DPoP" if self.dpop is not None else "Bearer"

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        """Send one request (``json``, ``data``, ``params``, ``headers``, ``timeout``); returns the ``requests.Response``.

        ``allowed_origins`` lists the origins of your APIs, such as
        ``["https://api.example.com"]``. The token goes to LumoAuth and to
        these only; another address raises :class:`~lumoauth.LumoAuthConfigError`.
        A redirect answer of your API is returned and not followed.
        """
        names = ("json", "data", "params", "headers", "timeout", "allowed_origins")
        allowed = {k: kwargs[k] for k in names if k in kwargs}
        return self._http.request(method, url, bearer=self._token, dpop=self.dpop, raw=True, **allowed)

    def headers(self, method: str, url: str) -> Dict[str, str]:
        """The headers for one request of your own HTTP client (a new proof; no retry)."""
        if self.dpop is None:
            return {"Authorization": f"Bearer {self._token}"}
        return self.dpop.headers(method, url, self._token)

    def __repr__(self) -> str:  # never shows the token
        return f"SessionApiClient(token_type={self.token_type!r})"


def _coerce_dpop_signer(value: Any) -> Any:
    """``dpop=`` of the router: True, a DpopKey or a DpopProofSigner (or nothing)."""
    if value is None or value is False:
        return None
    from lumoauth.dpop import DpopKey, DpopProofSigner

    if isinstance(value, DpopProofSigner):
        return value
    if isinstance(value, DpopKey):
        return DpopProofSigner(value)
    if value is True:
        return DpopProofSigner()
    raise LumoAuthConfigError("dpop must be True, a DpopKey or a DpopProofSigner")


# ─── Dependencies ──────────────────────────────────────────────────────────


def get_current_user(request: Request) -> Optional[User]:
    """FastAPI dependency. Returns the signed-in :class:`User` or ``None``.

    Use ``user: Optional[User] = Depends(get_current_user)`` for routes
    that want optional auth, or :func:`require_auth` for routes that must
    have an authenticated principal.
    """
    state = _read_state(request)
    raw = state.get("user")
    if not raw:
        return None
    return User(**raw)


def require_auth(scopes: Optional[list[str]] = None) -> Callable[..., Awaitable[User]]:
    """Dependency factory for routes that require auth.

    Raises 401 when there's no signed-in user, 403 when the granted scopes
    are missing one of ``scopes``::

        @app.get("/api/admin")
        def admin(user: User = Depends(require_auth(scopes=["admin:read"]))):
            ...
    """

    async def _dep(request: Request) -> User:
        user = get_current_user(request)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"error": "unauthenticated"},
            )
        if scopes:
            granted = (_read_state(request).get("tokens", {}).get("scope") or "").split()
            missing = [s for s in scopes if s not in granted]
            if missing:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error": "insufficient_scope",
                        "error_description": f"Missing: {', '.join(missing)}",
                    },
                )
        return user

    return _dep


# ─── Router ────────────────────────────────────────────────────────────────


def lumo_auth_router(
    *,
    base_url: Optional[str] = None,
    organization: Optional[str] = None,
    client_id: str,
    client_secret: Optional[str] = None,
    callback_path: str = "/auth/callback",
    scope: str = "openid profile email",
    post_login_redirect: str = "/",
    post_logout_redirect: str = "/",
    custom_domain: Optional[str] = None,
    end_session_on_logout: bool = True,
    use_par: bool = False,
    response_mode: Optional[str] = None,
    client_assertion: Any = None,
    client_attestation: Any = None,
    request_object_key: Any = None,
    dpop: Any = None,
    logout_allowed_origins: Any = (),
    authorization_details: Any = None,
) -> APIRouter:
    """Build an APIRouter with /login, /callback, /logout mounted.

    The router is meant to be ``include_router``-ed under a prefix; the
    ``callback_path`` should be the absolute path that LumoAuth will
    redirect back to (it MUST match the OAuth client's registered
    redirect URIs).

    Pass ``base_url`` and ``organization``, or ``custom_domain`` for an
    organization on its own domain (``"auth.acme.com"``). A malformed
    ``custom_domain``, or neither form, raises
    :class:`~lumoauth.LumoAuthConfigError` here.

    ``/logout`` clears the local session, revokes the refresh token and
    sends the browser to LumoAuth's end-session endpoint, which ends the
    LumoAuth session and redirects to ``post_logout_redirect``. A relative
    ``post_logout_redirect`` is made absolute with the address of the
    request; register the result as a post-logout redirect URI of the
    application. ``end_session_on_logout=False`` keeps the LumoAuth session;
    the refresh token is still revoked.

    ``use_par=True`` sends the authorization parameters by a pushed
    authorization request first (RFC 9126); the browser then carries only
    ``client_id`` and ``request_uri``. ``response_mode="query.jwt"`` asks for a
    signed authorization response (JARM), which the callback verifies.
    ``client_assertion`` / ``client_attestation``, ``request_object_key`` and
    ``dpop`` run a FAPI 2.0 sign-in (see :class:`LumoAuthFastAPI`).

    To use the :meth:`LumoAuthFastAPI.access_token` dependency, create a
    :class:`LumoAuthFastAPI` and call its :meth:`~LumoAuthFastAPI.router`.
    """
    return LumoAuthFastAPI(
        base_url=base_url,
        organization=organization,
        client_id=client_id,
        client_secret=client_secret,
        callback_path=callback_path,
        scope=scope,
        post_login_redirect=post_login_redirect,
        post_logout_redirect=post_logout_redirect,
        custom_domain=custom_domain,
        end_session_on_logout=end_session_on_logout,
        use_par=use_par,
        response_mode=response_mode,
        client_assertion=client_assertion,
        client_attestation=client_attestation,
        request_object_key=request_object_key,
        dpop=dpop,
        logout_allowed_origins=logout_allowed_origins,
        authorization_details=authorization_details,
    ).router()


# ─── Internal helpers ──────────────────────────────────────────────────────


def _read_state(request: Request) -> dict[str, Any]:
    raw = request.session.get(SESSION_KEY)
    return raw if isinstance(raw, dict) else {}


def _write_state(request: Request, state: dict[str, Any]) -> None:
    request.session[SESSION_KEY] = state


def _clear_state(request: Request) -> None:
    if SESSION_KEY in request.session:
        del request.session[SESSION_KEY]


def _absolute_url(request: Request, path: str) -> str:
    """Build an absolute URL on the request's origin (an absolute URL stays as it is)."""
    if path.startswith(("http://", "https://")):
        return path
    if not path.startswith("/"):
        path = "/" + path
    scheme = request.url.scheme
    host = request.url.netloc
    return f"{scheme}://{host}{path}"


_ORIGIN = re.compile(r"^https?://[^/?#\s]+$")


def _checked_details(value: Any) -> Any:
    """``authorization_details`` of the router, checked (a configuration error otherwise)."""
    from lumoauth.authorization_details import check_authorization_details
    from lumoauth.errors import LumoAuthValidationError

    try:
        return check_authorization_details(value)
    except LumoAuthValidationError as exc:
        raise LumoAuthConfigError(f"authorization_details: {exc.message}") from exc


def _checked_origins(value: Any) -> Tuple[str, ...]:
    """``logout_allowed_origins`` as lower-case origins without a trailing slash."""
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise LumoAuthConfigError("logout_allowed_origins must be a list of origins, such as ['https://portal.acme.com']")
    origins = []
    for item in value:
        text = str(item).strip().rstrip("/").lower()
        if not _ORIGIN.match(text):
            raise LumoAuthConfigError(f"{item!r} is not an origin (scheme://host[:port], no path)")
        origins.append(text)
    return tuple(origins)


def _sign_out_confirmation(action: str) -> HTMLResponse:
    """The page for a sign-out GET that may come from another site: no state change.

    Its policy has no ``form-action``: Chromium checks that directive on every
    redirect after the form's POST, so it would block the redirect to
    LumoAuth's end-session endpoint (the app session would end, the LumoAuth
    session would not).
    """
    from html import escape

    page = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>Sign out</title></head><body><main>"
        "<p>Do you want to sign out?</p>"
        f"<form method=\"post\" action=\"{escape(action, quote=True)}\">"
        "<button type=\"submit\">Sign out</button></form>"
        "</main></body></html>"
    )
    return HTMLResponse(
        page,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            # Not no-referrer: with it the browser sends "Origin: null" on
            # the form's POST, and the POST rule could not see this origin.
            "Referrer-Policy": "same-origin",
        },
    )


# Response modes that the GET callback route can read.
_JWT_RESPONSE_MODES = ("query.jwt", "jwt")
_CALLBACK_RESPONSE_MODES = ("query", *_JWT_RESPONSE_MODES)

_PROMPT_VALUES = frozenset({"none", "login", "consent", "select_account"})
# One acr value: printable ASCII without spaces (RFC 6749 scope-token rules).
_ACR_VALUE = re.compile(r"^[\x21\x23-\x5b\x5d-\x7e]+$")
_MAX_PARAMETER_LENGTH = 1024


def _sign_in_parameters(
    *,
    acr_values: Optional[str],
    max_age: Optional[str],
    resource: Optional[str],
    login_hint: Optional[str],
    prompt: Optional[str],
) -> Tuple[Dict[str, str], Optional[str]]:
    """The allow-listed authorization parameters of one sign-in, checked.

    Returns ``(parameters, None)``, or ``({}, reason)`` for a value that is
    refused. Each of them asks for a stricter sign-in (``acr_values``,
    ``max_age``, ``prompt``), gives a hint (``login_hint``) or names the API
    of the access token (``resource``, which LumoAuth checks against the
    application); none of them can widen what the application may get.
    """
    extra: Dict[str, str] = {}
    for name, value in (("acr_values", acr_values), ("max_age", max_age), ("resource", resource),
                        ("login_hint", login_hint), ("prompt", prompt)):
        if value is None or value == "":
            continue
        if len(value) > _MAX_PARAMETER_LENGTH or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
            return {}, f"{name} is too long or holds a control character"
        extra[name] = value
    if "acr_values" in extra:
        values = extra["acr_values"].split(" ")
        if any(not _ACR_VALUE.match(v) for v in values):
            return {}, "acr_values must be values separated by one space"
    if "max_age" in extra:
        if not _WHOLE_NUMBER.fullmatch(extra["max_age"]):
            return {}, "max_age must be a whole number of seconds"
        extra["max_age"] = str(int(extra["max_age"]))
    if "resource" in extra:
        parts = urlsplit(extra["resource"])
        local = parts.hostname in ("localhost", "127.0.0.1", "::1")
        if parts.scheme not in ("https", "http") or (parts.scheme == "http" and not local) \
                or not parts.netloc or parts.fragment or "#" in extra["resource"]:
            return {}, "resource must be an absolute https URL without a fragment"
    if "prompt" in extra:
        values = extra["prompt"].split(" ")
        if any(v not in _PROMPT_VALUES for v in values) or ("none" in values and len(values) > 1):
            return {}, "prompt must be none, login, consent or select_account"
    return extra, None


def _sanitize_return_to(value: Optional[str], fallback: str) -> str:
    """Open-redirect defence — only allow same-origin paths."""
    if not value or not isinstance(value, str):
        return fallback
    if not value.startswith("/") or value.startswith("//"):
        return fallback
    # Browsers read a backslash as a slash and drop tabs and line breaks, so
    # "/\\evil.com" and "/<tab>/evil.com" both lead to evil.com.
    if any(ch == "\\" or ch < " " or ch == "\x7f" for ch in value):
        return fallback
    return value


def _warn_if_cookie_too_large(request: Request) -> None:
    """Log a warning when Starlette's cookie session will be too large to keep.

    A browser drops a cookie larger than 4096 bytes without an error, so the
    sign-in would not stick. Only Starlette's ``SessionMiddleware`` keeps the
    session in the cookie; a server-side session store has no such limit.
    """
    try:
        from starlette.middleware.sessions import SessionMiddleware
    except ImportError:  # pragma: no cover - starlette comes with fastapi
        return
    middleware = getattr(request.app, "user_middleware", None) or []
    found = next((m for m in middleware if getattr(m, "cls", None) is SessionMiddleware), None)
    if found is None:
        return
    options = getattr(found, "kwargs", None) or {}
    name = options.get("session_cookie", "session")
    try:
        encoded = base64.b64encode(json.dumps(dict(request.session)).encode("utf-8"))
    except (TypeError, ValueError):
        return
    # name=value, plus the timestamp and the signature that Starlette adds.
    size = len(name) + 1 + len(encoded) + 35
    if size > _COOKIE_LIMIT_BYTES:
        logger.warning(
            "lumoauth.fastapi: the session cookie is %d bytes, more than the %d bytes that "
            "browsers keep, so this sign-in will not stick. Request fewer scopes, or use a "
            "session store that keeps the data on the server.",
            size,
            _COOKIE_LIMIT_BYTES,
        )
