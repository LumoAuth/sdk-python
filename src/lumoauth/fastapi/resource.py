"""Resource-server side of the FastAPI integration: verify incoming LumoAuth tokens.

An API or an MCP server built with FastAPI protects a route with
:func:`require_access_token`. The dependency reads the ``Authorization``
header and verifies the token locally with :mod:`lumoauth.verify`: the
signature against the organization's key set, ``typ``, ``iss``, ``aud`` (the
audience of this API), ``exp`` and ``nbf``, and no test tokens. For a
DPoP-bound token it also checks the ``DPoP`` proof of the request. It never
asks UserInfo whether a token is valid.

The audience is required. Set it to the Resource URI of this API, by the
option or by ``LUMOAUTH_AUDIENCE``. A token for another audience is refused,
also when LumoAuth signed it::

    from fastapi import Depends, FastAPI
    from lumoauth.fastapi import require_access_token, AccessTokenClaims

    app = FastAPI()
    auth = require_access_token(audience="https://api.acme.com")   # reads LUMOAUTH_URL and LUMOAUTH_ORG_ID

    @app.get("/orders")
    def orders(caller: AccessTokenClaims = Depends(auth)):
        return {"sub": caller.sub, "scopes": caller.scopes}

Answers:

- ``401`` with a ``WWW-Authenticate`` challenge for a missing or refused token.
  The body and the header carry the error code only. The reason is in the
  ``lumoauth.fastapi`` log at level ``INFO``.
- ``403`` ``insufficient_scope`` for a token without a required scope.
- ``503`` ``temporarily_unavailable`` while LumoAuth's signing keys cannot be
  read. No token is accepted meanwhile.
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from lumoauth._env import env
from lumoauth._routes import issuer_url, normalize_custom_domain
from lumoauth.errors import LumoAuthConfigError, LumoAuthTokenError
from lumoauth.verify import (
    AccessTokenClaims,
    AccessTokenVerifier,
    DpopRequest,
    ReplayCache,
)

try:
    from fastapi import HTTPException, Request, status
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "lumoauth.fastapi requires `fastapi` to be installed. "
        "Add `fastapi` to your dependencies (e.g. `pip install fastapi`)."
    ) from exc

logger = logging.getLogger("lumoauth.fastapi")

__all__ = ["require_access_token", "parse_authorization", "AccessTokenClaims"]

_SCHEMES = ("bearer", "dpop")
_DEFAULT_BASE_URL = "https://app.lumoauth.dev"
#: Seconds of leeway that the middleware allows at most.
MAX_CLOCK_SKEW = 60
#: Seconds that a DPoP proof may be old.
PROOF_MAX_AGE = 60


def parse_authorization(value: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """Split an ``Authorization`` header into ``(scheme, token)``.

    The scheme is returned as ``"Bearer"`` or ``"DPoP"``; anything else
    gives ``(None, None)``.
    """
    if not value or not isinstance(value, str):
        return None, None
    parts = value.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() not in _SCHEMES:
        return None, None
    scheme = "DPoP" if parts[0].lower() == "dpop" else "Bearer"
    return scheme, parts[1].strip()


def _audience(audience: Optional[str], resource: Optional[str]) -> str:
    for value in (audience, resource):
        if value is not None and not isinstance(value, str):
            raise LumoAuthConfigError("audience must be a string: the Resource URI of this API")
    if audience and resource and audience != resource:
        raise LumoAuthConfigError(
            "audience and resource name different values. Pass audience alone: "
            "resource is its earlier name."
        )
    value = audience or resource or env("LUMOAUTH_AUDIENCE")
    if not value:
        raise LumoAuthConfigError(
            "require_access_token() needs an audience. Set audience= to the Resource URI of "
            "this API (the value that its tokens carry in `aud`), or set LUMOAUTH_AUDIENCE. "
            "There is no default audience, and the audience check cannot be switched off."
        )
    return value


def _public_origin(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    parts = urlsplit(value.strip()) if isinstance(value, str) else None
    if (
        parts is None
        or parts.scheme not in ("https", "http")
        or not parts.netloc
        or "@" in parts.netloc
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise LumoAuthConfigError(
            "public_origin must be the origin under which clients reach this API, "
            "such as 'https://api.acme.com', without a path"
        )
    return f"{parts.scheme}://{parts.netloc}"


def _challenge(scheme: str, error: Optional[str], resource_metadata: Optional[str], scope: Optional[str] = None) -> str:
    """A ``WWW-Authenticate`` value that names the error code and nothing more."""
    parts = []
    if error:
        parts.append(f'error="{error}"')
    if scope:
        parts.append(f'scope="{scope}"')
    if resource_metadata:
        parts.append(f'resource_metadata="{resource_metadata}"')
    return f"{scheme} {', '.join(parts)}" if parts else scheme


def require_access_token(
    *,
    audience: Optional[str] = None,
    scopes: Optional[Sequence[str]] = None,
    require_dpop: bool = False,
    base_url: Optional[str] = None,
    org_id: Optional[str] = None,
    custom_domain: Optional[str] = None,
    issuer: Optional[str] = None,
    public_origin: Optional[str] = None,
    resource_metadata: Optional[str] = None,
    verifier: Optional[AccessTokenVerifier] = None,
    jwks: Optional[Mapping[str, Any]] = None,
    fetch: Optional[Callable[[str], Any]] = None,
    clock_skew: float = MAX_CLOCK_SKEW,
    replay_cache: Optional[ReplayCache] = None,
    request_url: Optional[Callable[[Request], str]] = None,
    resource: Optional[str] = None,
    proof_max_age: float = PROOF_MAX_AGE,
) -> Callable[..., Awaitable[AccessTokenClaims]]:
    """Dependency factory that verifies the request's LumoAuth access token.

    Call it once when the application starts. A missing audience, or a
    missing organization, raises :class:`~lumoauth.LumoAuthConfigError` at
    that moment, before the first request.

    Args:
        audience: The Resource URI of this API: the value that a client
            sends as ``resource`` when it asks for a token, and that the
            token carries in ``aud``. For a registered MCP server it is the
            server's Resource URI. Required: pass it, or set
            ``LUMOAUTH_AUDIENCE``. The option wins over the environment.
        scopes: Scopes that every request must carry, compared exactly. A
            token that lacks one gets 403.
        require_dpop: Refuse every token that is not DPoP-bound.
        base_url: The LumoAuth deployment (``LUMOAUTH_URL``, then
            ``https://app.lumoauth.dev``).
        org_id: The organization (``LUMOAUTH_ORG_ID``). The issuer that a
            token must name is derived from the base URL and the
            organization.
        custom_domain: The organization's own domain
            (``LUMOAUTH_CUSTOM_DOMAIN``). The issuer is then the bare domain,
            and a token that names the platform issuer is refused.
        issuer: The issuer itself, in place of ``base_url`` and ``org_id``.
        public_origin: The origin under which clients reach this API, such
            as ``"https://api.acme.com"``. Set it when the application sits
            behind a proxy that changes the host or the scheme: the DPoP
            ``htu`` check then uses this origin with the request's path.
        resource_metadata: The URL of this API's protected resource metadata
            (RFC 9728), when you serve one. It is added to the challenge.
        verifier: A pre-built :class:`AccessTokenVerifier` to share between
            routes. Its ``resource`` is the audience. When given,
            ``jwks``/``fetch``/``clock_skew``/``replay_cache`` are ignored.
        jwks, fetch, replay_cache: Passed to :class:`AccessTokenVerifier`.
            ``replay_cache`` holds the ``jti`` of DPoP proofs: the default is
            a bounded cache in this process, so several workers need a shared
            one.
        clock_skew: Seconds of leeway on ``exp`` and ``nbf``, at most 60.
        proof_max_age: Seconds that a DPoP proof may be old. The default is
            60 and the highest value is 300. The replay cache keeps each
            proof for this time plus the leeway.
        request_url: Builds the public URL of the request for the DPoP
            ``htu`` check, when ``public_origin`` is not enough.
        resource: The earlier name of ``audience``.

    Returns:
        An async dependency that returns :class:`AccessTokenClaims`: the
        principal, built from the verified claims only (``sub``, ``scopes``,
        ``client_id``, ``is_agent``, ``agent_id``, ``act_chain``, ``roles``,
        ``capabilities``, ``authorization_details``). ``token`` is the raw
        token, for a call that the API makes as the caller.

    Raises:
        LumoAuthConfigError: No audience, no organization, a ``clock_skew``
            above 60, or a malformed option.
    """
    if verifier is not None:
        configured = audience or resource
        if configured and configured != verifier.resource:
            raise LumoAuthConfigError(
                "audience differs from the resource of the verifier. Pass one of the two."
            )
        token_verifier = verifier
        if require_dpop:
            token_verifier.require_dpop = True
    else:
        expected = _audience(audience, resource)
        if isinstance(clock_skew, bool) or not isinstance(clock_skew, (int, float)) or not 0 <= clock_skew <= MAX_CLOCK_SKEW:
            raise LumoAuthConfigError(f"clock_skew must be 0 to {MAX_CLOCK_SKEW} seconds")
        domain = custom_domain
        if issuer is None:
            # The environment names the deployment only when no option does.
            domain = normalize_custom_domain(custom_domain) or normalize_custom_domain(
                env("LUMOAUTH_CUSTOM_DOMAIN")
            )
            if domain is None:
                organization = org_id or env("LUMOAUTH_ORG_ID")
                if not organization:
                    raise LumoAuthConfigError(
                        "require_access_token() needs the organization whose tokens this API "
                        "accepts. Pass org_id= or set LUMOAUTH_ORG_ID. For an organization on "
                        "its own domain, pass custom_domain= or set LUMOAUTH_CUSTOM_DOMAIN."
                    )
                issuer = issuer_url(base_url or env("LUMOAUTH_URL") or _DEFAULT_BASE_URL, organization)
        token_verifier = AccessTokenVerifier(
            issuer,
            expected,
            jwks=jwks,
            fetch=fetch,
            clock_skew=clock_skew,
            require_dpop=require_dpop,
            replay_cache=replay_cache,
            proof_max_age=proof_max_age,
            custom_domain=domain,
            exact_typ=True,
        )

    origin = _public_origin(public_origin)
    if resource_metadata is not None and (
        not isinstance(resource_metadata, str) or '"' in resource_metadata or not resource_metadata.startswith("https://")
    ):
        raise LumoAuthConfigError("resource_metadata must be an https:// URL")
    required = [s for s in (scopes or []) if s]
    default_scheme = "DPoP" if token_verifier.require_dpop else "Bearer"

    def unauthorized(scheme: str) -> HTTPException:
        # One error code for every refused token and proof (RFC 6750 section
        # 3.1, RFC 9449 section 7.1): the answer does not say which check failed.
        return HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "invalid_token"},
            headers={
                "WWW-Authenticate": _challenge(scheme, "invalid_token", resource_metadata),
                "Cache-Control": "no-store",
            },
        )

    async def _dep(request: Request) -> AccessTokenClaims:
        scheme, token = parse_authorization(request.headers.get("authorization"))
        if not token:
            # No credential: a challenge without an error code (RFC 6750 section 3.1).
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"error": "invalid_token"},
                headers={"WWW-Authenticate": _challenge(default_scheme, None, resource_metadata)},
            )
        if request_url is not None:
            url = request_url(request)
        elif origin is not None:
            url = origin + request.url.path
        else:
            url = str(request.url)
        dpop = DpopRequest(
            method=request.method,
            url=url,
            proof=request.headers.get("dpop"),
            scheme=scheme or "Bearer",
        )
        try:
            claims = token_verifier.verify(token, dpop=dpop)
        except LumoAuthTokenError as exc:
            if exc.code == "TOKEN_KEYS_UNAVAILABLE":
                logger.warning("An access token could not be checked: %s", exc.message)
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={
                        "error": "temporarily_unavailable",
                        "error_description": "The access token cannot be checked right now.",
                    },
                    headers={"Cache-Control": "no-store"},
                ) from exc
            # The reason goes to the log. The answer names the error code only,
            # and it never repeats the token.
            logger.info("An access token was refused: %s (%s)", exc.code, exc.message)
            raise unauthorized(exc.scheme) from exc
        if required:
            missing = claims.missing_scopes(required)
            if missing:
                logger.info("An access token lacks a required scope: %s", ", ".join(missing))
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"error": "insufficient_scope", "scope": " ".join(required)},
                    headers={
                        "WWW-Authenticate": _challenge(
                            scheme or "Bearer", "insufficient_scope", resource_metadata, " ".join(required)
                        )
                    },
                )
        request.state.lumoauth_claims = claims
        return claims

    return _dep
