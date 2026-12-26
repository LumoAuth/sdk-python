"""Internal HTTP client — auth injection, JSON handling, typed error mapping."""

from __future__ import annotations

import base64
import datetime
import email.utils
import logging
import math
import time
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterator, Mapping, Optional, Sequence

from urllib.parse import urljoin, urlsplit

import requests
import urllib3

from lumoauth._credentials import checked_secret, require_token
from lumoauth._routes import (
    LOOPBACK_HOSTS,
    ROUTES,
    format_path,
    issuer_url,
    normalize_custom_domain,
    org_api_base,
    path_segment,
    strip_org_segment,
)
from lumoauth.trace import TRACEPARENT_HEADER, resolve_traceparent
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthAuthenticationError,
    LumoAuthBudgetExceededError,
    LumoAuthConfigError,
    LumoAuthLimitExceededError,
    LumoAuthNetworkError,
    LumoAuthNotFoundError,
    LumoAuthPermissionDeniedError,
    LumoAuthRateLimitError,
    LumoAuthTooManyPendingApprovalsError,
    LumoAuthValidationError,
)

if TYPE_CHECKING:  # pragma: no cover
    from lumoauth.dpop import DpopProofSigner

logger = logging.getLogger("lumoauth.http")

__all__ = ["HttpClient"]

_STATUS_ERRORS = {
    401: LumoAuthAuthenticationError,
    403: LumoAuthPermissionDeniedError,
    404: LumoAuthNotFoundError,
    429: LumoAuthRateLimitError,
}

# A body code that names the class whatever the status is
# (sdk-contract/errors.json, body_code_map). OAuth endpoints answer
# invalid_client with 401, and unauthorized_client and access_denied with
# 400 (RFC 6749 §5.2); the class must not change with the status, and
# status_code still tells the answers apart.
_BODY_CODE_ERRORS = {
    "budget_exceeded": LumoAuthBudgetExceededError,
    "invalid_client": LumoAuthAuthenticationError,
    "unauthorized_client": LumoAuthPermissionDeniedError,
    "access_denied": LumoAuthPermissionDeniedError,
    "limit_exceeded": LumoAuthLimitExceededError,
    "too_many_pending_approvals": LumoAuthTooManyPendingApprovalsError,
}


class HttpClient:
    """Thin wrapper around :class:`requests.Session` used by every resource.

    - Injects credentials on each request: a ``token_provider`` callable
      yields a bearer token (``Authorization: Bearer …``); an ``api_key``
      is sent as ``X-API-Key``.  Explicit ``Authorization`` / ``X-API-Key``
      headers passed per-request always win.
    - Maps error statuses to the typed errors in :mod:`lumoauth.errors`,
      parsing ``error`` / ``code`` / ``error_description`` / ``message``
      from JSON bodies when present. Some body codes name the class
      whatever the status is: ``budget_exceeded`` raises
      ``LumoAuthBudgetExceededError`` (a ``LumoAuthRateLimitError``),
      ``invalid_client`` raises ``LumoAuthAuthenticationError``, and
      ``unauthorized_client`` and ``access_denied`` raise
      ``LumoAuthPermissionDeniedError``.
    - Wraps ``requests`` transport exceptions in ``LumoAuthNetworkError``.
    - Returns parsed JSON (or ``None`` for 204 / empty bodies).
    - DPoP (RFC 9449): when ``dpop`` holds a
      :class:`~lumoauth.dpop.DpopProofSigner`, bearer tokens go out as
      ``Authorization: DPoP …`` with a ``DPoP`` proof; a per-request
      ``dpop=`` signer adds a proof to an unauthenticated call (the token
      endpoint). A ``use_dpop_nonce`` answer is retried once with the
      nonce the server sent.
    - Custom domain: with ``custom_domain`` the domain is the base URL, no
      path carries the ``/orgs/{org_id}`` segment, and ``org_id`` is not
      needed. ``base_url`` is then not used for any request. The rule
      itself is in :mod:`lumoauth._routes`.
    - Only the credential of the client is sent: an entry of ``~/.netrc``
      and the ``auth`` of a given session never replace it. Proxies and the
      CA bundle of the environment are used as ``requests`` uses them.
    - An answer has at most :data:`MAX_RESPONSE_BYTES` bytes after
      decompression, and its body must arrive within the timeout.
    """

    def __init__(
        self,
        base_url: str,
        *,
        org_id: Optional[str] = None,
        api_key: Optional[str] = None,
        token_provider: Optional[Callable[[], Optional[str]]] = None,
        timeout: float = 30,
        verify_tls: bool = True,
        session: Optional[requests.Session] = None,
        custom_domain: Optional[str] = None,
        traceparent_provider: Optional[Callable[[], Optional[str]]] = None,
    ) -> None:
        # Raises LumoAuthConfigError for a malformed value, when the client
        # is created. A custom domain that is set wins over the base URL.
        self.custom_domain: Optional[str] = normalize_custom_domain(custom_domain)
        self.base_url = self.custom_domain or (base_url or "").rstrip("/")
        self.org_id = org_id
        self.api_key = checked_secret(api_key, "api_key")
        self.token_provider = token_provider
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.session = session if session is not None else requests.Session()
        # Set when the bearer token from ``token_provider`` is DPoP-bound.
        self.dpop: Optional["DpopProofSigner"] = None
        #: Called for each request; gives the W3C ``traceparent`` to send, or ``None``.
        self.traceparent_provider = traceparent_provider

    # ── URL helpers ───────────────────────────────────────────────────

    def org_path(self, path: str) -> str:
        """Prefix *path* with the org-scoped API base.

        ``/orgs/{org}/api/v1`` on the platform host, ``/api/v1`` on a
        custom domain.
        """
        if self.custom_domain is not None:
            return f"/api/v1{path}"
        if not self.org_id:
            raise LumoAuthConfigError(
                "org_id is required for this call — pass org_id to the client "
                "constructor or set LUMOAUTH_ORG_ID."
            )
        path_segment("org_id", self.org_id)  # refuses a dot segment
        return f"/orgs/{self.org_id}/api/v1{path}"

    def _fill_route(self, route: str, path_params: Optional[Mapping[str, Any]]):
        params = dict(path_params or {})
        if self.custom_domain is not None:
            # No path carries the organization on a custom domain, so the
            # organization ID is not needed.
            return format_path(route, custom_domain=True, **params)
        _, template = ROUTES[route]
        if "{org_id}" in template and "org_id" not in params:
            if not self.org_id:
                raise LumoAuthConfigError(
                    f"org_id is required for '{route}' — pass org_id to the "
                    "client constructor or set LUMOAUTH_ORG_ID."
                )
            params["org_id"] = self.org_id
        return format_path(route, **params)

    def route_url(self, route: str, path_params: Optional[Mapping[str, Any]] = None) -> str:
        """The full URL of a registered route for this client."""
        _, path = self._fill_route(route, path_params)
        return f"{self.base_url}{path}"

    @property
    def issuer(self) -> str:
        """The organization's issuer: the ``iss`` of its tokens.

        ``{base_url}/orgs/{org_id}/api/v1`` on the platform host, and the
        bare domain on a custom domain.
        """
        return issuer_url(self.base_url, self.org_id, self.custom_domain)

    @property
    def api_base(self) -> str:
        """The address below which the organization's API routes are served."""
        return org_api_base(self.base_url, self.org_id, self.custom_domain)

    def _own_path(self, path: str) -> str:
        """A path that the caller wrote, in the form that this client's host serves.

        On a custom domain the ``/orgs/{org}`` segment of the client's own
        organization is dropped, so that a path written for the platform
        host keeps working. It is dropped only when the organization ID is
        known. Any other path is sent as it stands.
        """
        if self.custom_domain is not None and self.org_id:
            return strip_org_segment(path, self.org_id)
        return path

    # ── Request entry points ──────────────────────────────────────────

    def call(
        self,
        route: str,
        *,
        path_params: Optional[Mapping[str, Any]] = None,
        json: Optional[Any] = None,
        data: Optional[Any] = None,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        auth: bool = True,
        raw: bool = False,
        dpop: Optional["DpopProofSigner"] = None,
        allow_redirects: Optional[bool] = None,
        prepare: Optional[Callable[[], Mapping[str, Any]]] = None,
        bearer: Optional[str] = None,
        traceparent: Optional[str] = None,
    ) -> Any:
        """Invoke a route from the :mod:`lumoauth._routes` registry."""
        method, path = self._fill_route(route, path_params)
        return self.request(
            method,
            path,
            json=json,
            data=data,
            params=params,
            headers=headers,
            timeout=timeout,
            auth=auth,
            raw=raw,
            dpop=dpop,
            allow_redirects=allow_redirects,
            prepare=prepare,
            bearer=bearer,
            traceparent=traceparent,
        )

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        json: Optional[Any] = None,
        data: Optional[Any] = None,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        auth: bool = True,
        raw: bool = False,
        dpop: Optional["DpopProofSigner"] = None,
        allow_redirects: Optional[bool] = None,
        prepare: Optional[Callable[[], Mapping[str, Any]]] = None,
        bearer: Optional[str] = None,
        traceparent: Optional[str] = None,
        max_bytes: Optional[int] = None,
        allowed_origins: Optional[Sequence[str]] = None,
    ) -> Any:
        """Send a request to a path (joined to ``base_url``) or a full URL.

        With ``raw=True`` the :class:`requests.Response` is returned without
        status mapping (transport errors are still wrapped). ``dpop`` adds a
        DPoP proof without a token (token endpoint); bearer tokens are
        DPoP-bound when :attr:`dpop` is set on the client.
        A redirect is followed only while its ``Location`` has the origin
        (scheme, host and port) of the request, and at most
        :data:`MAX_REDIRECTS` times. A redirect to another origin raises
        :class:`LumoAuthNetworkError` before a second request: the headers
        and the body of a request can hold a credential.
        ``allow_redirects=False`` makes every redirect answer an error
        instead of a second request.

        ``prepare`` is called before every attempt and returns the ``data``,
        ``json`` and extra ``headers`` of that attempt. A body that holds a
        single-use value (a client assertion, an attestation proof, a
        workload token) must be made again for the ``use_dpop_nonce`` retry:
        LumoAuth spends it on the first attempt.

        ``bearer`` is an access token to send with this request instead of
        the client's credentials. With ``dpop`` it goes out as
        ``Authorization: DPoP …`` with a proof that carries its ``ath`` (a new
        proof per attempt); without, as ``Bearer``.

        Every request carries a W3C ``traceparent`` header
        (:mod:`lumoauth.trace`). ``traceparent`` is the caller's value for
        this one call; an invalid value is not sent. A ``traceparent`` in
        ``headers`` is kept as it is.

        A credential of the SDK (``bearer``, or that of the client) goes to
        the origin of ``base_url`` and to ``allowed_origins`` only, see
        :func:`check_destination`. A request to one of the latter follows no
        redirect, and it never carries the API key.

        ``max_bytes`` is the limit of the answer in place of
        :data:`MAX_RESPONSE_BYTES`.
        """
        if path_or_url.startswith(("http://", "https://")):
            url = path_or_url
        elif path_or_url.startswith("/"):
            url = f"{self.base_url}{self._own_path(path_or_url)}"
        else:
            # Text such as "@other.example/x" after the base URL would name
            # another host, and the credential would go there.
            raise LumoAuthValidationError(
                "The address of a request is a full http(s) URL or a path that starts with '/'."
            )

        own = auth and (self.token_provider is not None or bool(self.api_key))
        away = False
        if bearer is not None or own:
            away = check_destination(url, self.base_url, allowed_origins)
            if away and allowed_origins is not ANY_ORIGIN:
                allow_redirects = False

        hdrs: Dict[str, str] = dict(headers or {})
        if not any(name.lower() == TRACEPARENT_HEADER for name in hdrs):
            # The header is not part of a DPoP proof, and both attempts of a
            # use_dpop_nonce retry carry the same value.
            hdrs[TRACEPARENT_HEADER] = resolve_traceparent(traceparent, self.traceparent_provider)
        signer = dpop
        proof_token: Optional[str] = None
        if bearer is not None:
            # An empty token is an error: the request must not go out with
            # the credential of the client in its place.
            require_token(bearer, "The access token")
            if dpop is not None:
                hdrs["Authorization"] = f"DPoP {bearer}"
                proof_token = bearer
            else:
                hdrs["Authorization"] = f"Bearer {bearer}"
        elif auth and "Authorization" not in hdrs and "X-API-Key" not in hdrs:
            token = checked_secret(
                self.token_provider() if self.token_provider else None, "The token of token_provider"
            )
            if token:
                if self.dpop is not None:
                    signer, proof_token = self.dpop, token
                    hdrs["Authorization"] = f"DPoP {token}"
                else:
                    hdrs["Authorization"] = f"Bearer {token}"
            elif self.api_key and away:
                raise LumoAuthConfigError(_OTHER_ORIGIN_KEY)
            elif self.api_key:
                # The server accepts API keys via X-API-Key (leaving the
                # Authorization header free for bearer tokens).
                hdrs["X-API-Key"] = self.api_key
        add_proof = signer is not None and "DPoP" not in hdrs
        send_method = method.upper()
        send_params = dict(params) if params else None
        redirects = 0
        seconds = timeout if timeout is not None else self.timeout

        while True:
            for attempt in (0, 1):
                send_headers = dict(hdrs)
                send_json, send_data = json, data
                if prepare is not None:
                    parts = prepare()
                    send_json = parts.get("json", json)
                    send_data = parts.get("data", data)
                    send_headers.update(parts.get("headers") or {})
                if add_proof:
                    send_headers["DPoP"] = signer.create_proof(send_method, url, access_token=proof_token)
                _refuse_misplaced_agent_key(url, self.base_url, send_headers, send_data)
                _check_headers(send_headers)
                started = time.monotonic()
                try:
                    # The HTTP library never follows a redirect by itself: it
                    # removes only ``Authorization`` on the way to another
                    # host, and keeps every other header and, on 307 and 308,
                    # the body.
                    resp = self.session.request(
                        send_method,
                        url,
                        json=send_json,
                        data=send_data,
                        params=send_params,
                        headers=send_headers,
                        timeout=seconds,
                        verify=self.verify_tls,
                        allow_redirects=False,
                        auth=OWN_CREDENTIAL,
                        stream=True,
                    )
                except (requests.exceptions.InvalidHeader, UnicodeError):
                    # The text of this exception holds the value of the header.
                    raise LumoAuthValidationError(
                        "A header of the request has a value that cannot be sent."
                    ) from None
                except requests.RequestException as exc:
                    raise LumoAuthNetworkError(
                        f"Request to {url} failed: {exc}", cause=exc
                    ) from exc
                read_body(resp, max_bytes or MAX_RESPONSE_BYTES, seconds, started)
                if not add_proof:
                    break
                signer.observe_response(url, resp.headers)
                if attempt == 1 or not _wants_new_nonce(resp):
                    break
                logger.debug("Server asked for a DPoP nonce; retrying %s %s once", send_method, url)

            location = _redirect_location(resp)
            if location is None or allow_redirects is False:
                break
            target = _redirect_target(url, location)
            if target is None or not same_origin(target, url):
                raise LumoAuthNetworkError(
                    f"The request to {_origin_text(url)} was redirected to "
                    f"{_origin_text(target)}. A redirect to another origin is not followed, "
                    "because the request can hold a credential. Check the base URL of the client."
                )
            if redirects >= MAX_REDIRECTS:
                raise LumoAuthNetworkError(
                    f"The request to {_origin_text(url)} was redirected more than "
                    f"{MAX_REDIRECTS} times."
                )
            redirects += 1
            close = getattr(resp, "close", None)
            if callable(close):
                close()
            if _becomes_get(resp.status_code, send_method):
                # 301, 302 and 303: the next request is a GET without a body.
                send_method = "GET"
                json = data = prepare = None
                hdrs = {
                    name: value for name, value in hdrs.items()
                    if name.lower() not in ("content-type", "content-length", "transfer-encoding")
                }
            # The address of the redirect holds its own query.
            url, send_params = target, None

        if raw:
            return resp
        return self._handle(resp)

    # ── Response handling ─────────────────────────────────────────────

    def _handle(self, resp: requests.Response) -> Any:
        if resp.status_code == 204:
            return None

        body = self._parse_body(resp)

        if 200 <= resp.status_code < 300:
            return body

        message, code = self._extract_error(resp, body)
        err_cls = _BODY_CODE_ERRORS.get(code or "") or _STATUS_ERRORS.get(resp.status_code)
        if err_cls is not None and issubclass(err_cls, LumoAuthRateLimitError):
            # LumoAuthBudgetExceededError is a LumoAuthRateLimitError too.
            retry_after = _parse_retry_after(resp.headers.get("Retry-After"))
            details = body if isinstance(body, dict) else {}
            if err_cls in (LumoAuthLimitExceededError, LumoAuthTooManyPendingApprovalsError):
                # The body's retry_after first, then the header. A limit per
                # task has neither, and the value stays None.
                stated = _seconds(details.get("retry_after"))
                retry_after = stated if stated is not None else retry_after
            if err_cls is LumoAuthLimitExceededError:
                raise err_cls(
                    message, code=code or err_cls().code, status_code=resp.status_code,
                    body=body, retry_after=retry_after, limit=details.get("limit"),
                )
            if err_cls is LumoAuthTooManyPendingApprovalsError:
                scope = details.get("scope")
                raise err_cls(
                    message, code=code or err_cls().code, status_code=resp.status_code,
                    body=body, retry_after=retry_after,
                    scope=scope if isinstance(scope, str) else None,
                    max_pending=_count(details.get("max_pending")),
                    pending=_count(details.get("pending")),
                )
            raise err_cls(
                message, code=code or err_cls().code,
                status_code=resp.status_code, body=body, retry_after=retry_after,
            )
        if err_cls is not None:
            raise err_cls(
                message,
                code=code or err_cls().code,
                status_code=resp.status_code,
                body=body,
            )
        error = LumoAuthApiError(
            message, code=code or "API_ERROR", status_code=resp.status_code, body=body
        )
        if resp.status_code >= 500:
            error.retry_after = _parse_retry_after(resp.headers.get("Retry-After"))
        raise error

    @staticmethod
    def _parse_body(resp: requests.Response) -> Any:
        content_type = resp.headers.get("content-type", "")
        text = resp.text
        if not text:
            return None
        if "json" in content_type:
            try:
                return resp.json()
            except ValueError:
                return text
        # Some endpoints omit the content type — try JSON anyway.
        try:
            return resp.json()
        except ValueError:
            return text

    @staticmethod
    def _extract_error(resp: requests.Response, body: Any):
        message = f"HTTP {resp.status_code}"
        code = None
        if isinstance(body, dict):
            message = (
                body.get("error_description")
                or body.get("message")
                or body.get("detail")
                or body.get("error")
                or message
            )
            code = body.get("code") or body.get("error")
            if not isinstance(code, str):
                code = None
            if not isinstance(message, str):
                message = f"HTTP {resp.status_code}"
        elif isinstance(body, str) and body.strip():
            message = f"HTTP {resp.status_code} — {body.strip()[:500]}"
        return message, code


def _wants_new_nonce(resp: requests.Response) -> bool:
    from lumoauth.dpop import wants_new_nonce

    if resp.status_code not in (400, 401):
        return False
    return wants_new_nonce(resp.status_code, resp.headers, HttpClient._parse_body(resp))


# ── The agent API key goes to LumoAuth only ─────────────────────────

AGENT_KEY_PREFIX = "agk_"
#: Form members that hold a token to exchange. An API key is never one.
_TOKEN_MEMBERS = ("subject_token", "actor_token", "assertion")
_DEFAULT_PORTS = {"http": 80, "https": 443}


#: The most bytes of an answer, after decompression.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
#: The same for a discovery document, a key set and other metadata.
MAX_METADATA_BYTES = 1024 * 1024


class _OwnCredential(requests.auth.AuthBase):
    """Keeps the headers of the SDK.

    Without an ``auth`` value ``requests`` looks for the host in ``~/.netrc``
    and writes that entry over the ``Authorization`` header. The user
    information of a URL is used as before, but only when the request has no
    ``Authorization`` header of its own.
    """

    def __call__(self, request: Any) -> Any:
        user, password = requests.utils.get_auth_from_url(request.url)
        if (user or password) and "Authorization" not in request.headers:
            return requests.auth.HTTPBasicAuth(user, password)(request)
        return request


#: The ``auth`` argument of every request of the SDK.
OWN_CREDENTIAL = _OwnCredential()


def read_body(resp: Any, limit: int, timeout: Any, started: float) -> None:
    """Read the body of a streamed answer into *resp*, within a size and a time.

    ``resp.content``, ``resp.text`` and ``resp.json()`` then work as for an
    answer that was not streamed. *started* is the ``time.monotonic()`` of
    the start of the request.

    Raises:
        LumoAuthNetworkError: The body is larger than *limit* bytes after
            decompression, it did not arrive in time, or it cannot be read.
    """
    if not isinstance(resp, requests.Response):
        return  # a stand-in that holds its body already
    deadline = started + timeout if isinstance(timeout, (int, float)) else None
    origin = _origin_text(resp.url)
    try:
        chunks, size = [], 0
        for chunk in _body_parts(resp):
            size += len(chunk)
            if size > limit:
                raise LumoAuthNetworkError(f"The answer of {origin} is larger than {limit} bytes.")
            if deadline is not None and time.monotonic() > deadline:
                raise LumoAuthNetworkError(f"The answer of {origin} did not arrive within {timeout} seconds.")
            chunks.append(chunk)
    except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as exc:
        resp.close()
        raise LumoAuthNetworkError(f"The answer of {origin} could not be read: {exc}", cause=exc) from exc
    except LumoAuthNetworkError:
        resp.close()
        raise
    resp._content = b"".join(chunks)
    resp._content_consumed = True  # type: ignore[attr-defined]


def _body_parts(resp: requests.Response) -> Iterator[bytes]:
    if getattr(resp, "_content", False) is not False:
        yield resp.content  # an adapter that read the body itself
        return
    read1 = getattr(resp.raw, "read1", None)
    if read1 is None:
        # urllib3 before 2.x: small parts, so that the time is checked often.
        yield from resp.iter_content(1024)
        return
    while True:
        # Returns what has arrived. A read of a fixed size waits for all of
        # it, and a server that sends one byte at a time could hold it.
        part = read1(65536, decode_content=True)
        if not part:
            return
        yield part


def _check_headers(headers: Mapping[str, Any]) -> None:
    """Refuse a header value that cannot be sent. The message never holds the value."""
    for name, value in headers.items():
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        if isinstance(value, str) and (
            any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
            or value[:1].isspace()
            or (name.lower() in ("authorization", "x-api-key") and not value.isascii())
        ):
            raise LumoAuthValidationError(
                f"The {name} header has a line break, another control character, white space at the "
                "start or a character that is not allowed."
            )


def is_https_or_loopback(url: str) -> bool:
    """``True`` for an ``https`` address, and for ``http`` on this machine."""
    if not isinstance(url, str) or "\\" in url or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in url):
        return False
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if not host or parts.username is not None:
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and host in LOOPBACK_HOSTS)


#: The number of redirects on one origin that a request follows.
MAX_REDIRECTS = 5

_REDIRECT_STATUSES = (301, 302, 303, 307, 308)


def _redirect_location(resp: Any) -> Optional[str]:
    """The ``Location`` of a redirect answer, or ``None`` for every other answer."""
    if getattr(resp, "status_code", None) not in _REDIRECT_STATUSES:
        return None
    headers = getattr(resp, "headers", None)
    location = headers.get("Location") or headers.get("location") if headers else None
    return location if isinstance(location, str) and location.strip() else None


def _redirect_target(url: str, location: str) -> Optional[str]:
    """The absolute http(s) address that *location* names, or ``None``."""
    location = location.strip()
    if "\\" in location or any(ord(char) < 0x21 or ord(char) == 0x7F for char in location):
        return None
    try:
        target = urljoin(url, location)
        parts = urlsplit(target)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return None
        parts.port  # an invalid port raises ValueError
    except ValueError:
        return None
    # A fragment is never sent.
    return target.split("#", 1)[0]


def _becomes_get(status: int, method: str) -> bool:
    """The method rules of a followed redirect, as browsers and ``requests`` apply them."""
    if method == "HEAD":
        return False
    if status == 303:
        return method != "GET"
    if status == 302:
        return method != "GET"
    return status == 301 and method == "POST"


def _origin_text(url: Optional[str]) -> str:
    """Scheme, host and port of *url* and nothing else: no user, path or query."""
    try:
        parts = urlsplit(url or "")
        scheme, host = parts.scheme.lower(), parts.hostname
        if scheme not in ("http", "https") or not host:
            return "an address that is not an http(s) URL"
        if ":" in host:
            host = f"[{host}]"
        port = parts.port
        if port is None or port == _DEFAULT_PORTS.get(scheme):
            return f"{scheme}://{host}"
        return f"{scheme}://{host}:{port}"
    except ValueError:
        return "an address that is not an http(s) URL"


def same_origin(url: str, base_url: str) -> bool:
    """``True`` when *url* has the scheme, host and port of *base_url* and names no user."""
    try:
        target, own = urlsplit(url), urlsplit(base_url)
        if target.username is not None or not target.hostname:
            return False
        return (
            target.scheme.lower(),
            target.hostname.lower(),
            target.port or _DEFAULT_PORTS.get(target.scheme.lower()),
        ) == (own.scheme.lower(), (own.hostname or "").lower(), own.port or _DEFAULT_PORTS.get(own.scheme.lower()))
    except ValueError:
        return False


#: ``allowed_origins`` of a call whose caller passed both the token and the address.
ANY_ORIGIN: Sequence[str] = ("*",)
_OTHER_ORIGIN_KEY = "An API key goes to LumoAuth only. This request has another address, so it was not sent."


def check_destination(path_or_url: Any, base_url: str, allowed_origins: Optional[Sequence[str]]) -> bool:
    """Refuse an address that must not get a credential of the SDK.

    ``False`` for LumoAuth itself, and ``True`` for one of *allowed_origins*.
    The address often comes from a model or from the result of a tool, so
    another origin is refused before anything is sent.

    Raises:
        LumoAuthConfigError: The address has another origin.
        LumoAuthValidationError: *allowed_origins* is not a list of origins.
    """
    origins: Sequence[str] = ()
    if allowed_origins is not None and allowed_origins is not ANY_ORIGIN:
        if not isinstance(allowed_origins, (list, tuple, set, frozenset)) or not all(map(_is_origin, allowed_origins)):
            raise LumoAuthValidationError(
                "allowed_origins must be a list of origins such as https://api.example.com, without a path "
                "(http only for localhost, 127.0.0.1 and [::1])."
            )
        origins = tuple(allowed_origins)
    if not isinstance(path_or_url, str) or not path_or_url.startswith(("http://", "https://")):
        return False  # a path: request() appends it to the base URL, or refuses it
    if same_origin(path_or_url, base_url):
        return False
    if allowed_origins is ANY_ORIGIN:
        return True
    if is_https_or_loopback(path_or_url) and any(same_origin(path_or_url, origin) for origin in origins):
        return True
    raise LumoAuthConfigError(
        "This request has an address outside LumoAuth, so it was not sent: it would carry an access token. "
        "List the origin in allowed_origins when this API may get the token, or get a token for the API: "
        "require_user_authorization(), a JIT token or get_connection_token()."
    )


def _is_origin(value: Any) -> bool:
    if not is_https_or_loopback(value) or "*" in value:
        return False
    parts = urlsplit(value)
    return value.lower() == f"{parts.scheme}://{parts.netloc}".lower()


def _is_agent_key(value: Any) -> bool:
    return isinstance(value, str) and value.strip().startswith(AGENT_KEY_PREFIX)


def _header_holds_agent_key(name: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if name.lower() == "x-api-key":
        return _is_agent_key(value)
    if name.lower() != "authorization":
        return False
    scheme, _, credential = value.strip().partition(" ")
    if scheme.lower() == "basic":
        try:
            credential = base64.b64decode(credential.strip(), validate=False).decode("utf-8", "replace")
        except ValueError:
            return False
    return _is_agent_key(credential)


def _refuse_misplaced_agent_key(url: str, base_url: str, headers: Mapping[str, Any], data: Any) -> None:
    """The last check before a request leaves: an agent API key (``agk_``) is in no wrong place.

    The key is a credential that does not expire. It goes to LumoAuth as
    ``Authorization: Bearer`` and as ``client_id`` of a token request, and
    nowhere else. The error text never holds the key.
    """
    form = data if isinstance(data, Mapping) else {}
    for member in _TOKEN_MEMBERS:
        if _is_agent_key(form.get(member)):
            raise LumoAuthConfigError(
                f"An agent API key cannot be the {member} of a token request. This call needs an agent "
                "that signs in with a client secret, a private key or an enrollment."
            )
    if same_origin(url, base_url):
        return
    in_header = any(_header_holds_agent_key(name, value) for name, value in headers.items())
    if in_header or any(_is_agent_key(value) for value in form.values()):
        raise LumoAuthConfigError(
            "An agent API key goes to LumoAuth only. This request has another address, so it was not sent."
        )


def refuse_api_key_agent(agent: Any, call: str) -> None:
    """Raise for a call that exchanges the agent's access token: an API-key agent has none."""
    if getattr(agent, "authentication", None) == "api_key":
        raise LumoAuthConfigError(
            f"{call} needs an agent that signs in with a client secret, a private key or an enrollment. "
            "An agent with an API key has no access token to exchange."
        )


def _seconds(value: Any) -> Optional[float]:
    """A ``retry_after`` member of an error body: a finite number that is not negative."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) and value >= 0 else None


def _count(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _parse_retry_after(value: Optional[str], now: Optional[float] = None) -> Optional[float]:
    """Seconds from a ``Retry-After`` header (RFC 9110 section 10.2.3).

    The value is a number of seconds (``"120"``) or an HTTP date
    (``"Fri, 27 Nov 2026 18:00:00 GMT"``). A date gives the seconds from now
    until that date, and 0 for a date in the past. Anything else gives None.
    """
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    try:
        seconds = float(text)
    except ValueError:
        seconds = None
    if seconds is not None:
        return seconds if math.isfinite(seconds) and seconds >= 0 else None
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        # The asctime form has no zone; HTTP dates are always in UTC.
        when = when.replace(tzinfo=datetime.timezone.utc)
    current = time.time() if now is None else now
    return max(0.0, when.timestamp() - current)
