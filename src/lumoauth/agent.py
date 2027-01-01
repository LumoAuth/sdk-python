"""LumoAuth Agent client — OAuth 2.0 authentication, capability checks, and token exchange."""

from __future__ import annotations

import contextvars
import logging
import os
import re
import time
import warnings
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

import requests

from lumoauth import enrollment as _enrollment
from lumoauth._credentials import checked_client_secret, require_token
from lumoauth._decisions import is_allowed_answer
from lumoauth._env import env, env_flag
from lumoauth._http import refuse_api_key_agent, check_destination, same_origin
from lumoauth.capabilities import any_capability_covers
from lumoauth.client import LumoAuth
from lumoauth.enrollment import EnrollmentCode, EnrollmentPending, StoredEnrollment
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthConfigError,
    LumoAuthNetworkError,
    LumoAuthValidationError,
)
from lumoauth.resources.agents import AgentMcpToolDecision, ConnectionToken
from lumoauth.resources.approvals import ApprovalsResource
from lumoauth.resources.auth import (
    ACCESS_TOKEN_TYPE,
    CIBA_GRANT,
    JWT_TOKEN_TYPE,
    SLOW_DOWN_STEP,
    BackchannelAuthorization,
    TransactionToken,
    UserAuthorization,
    UserAuthorizationPending,
    UserToken,
    WorkloadGrant,
)
from lumoauth.resources.delegation import DelegationResource
from lumoauth.resources.jit import JitResource
from lumoauth.resources.mcp import McpResource, McpToken, validate_mcp_server_id
from lumoauth.usage import UsageTracker, usage_amounts

if TYPE_CHECKING:  # pragma: no cover
    from lumoauth.client_assertion import ClientAssertionSigner
    from lumoauth.dpop import DpopKey, DpopProofSigner

logger = logging.getLogger("lumoauth")

__all__ = ["LumoAuthAgent"]

_DEFAULT_BASE_URL = "https://app.lumoauth.dev"
# Set while LumoAuthAgent.enroll() builds its agent.
_ENROLLED_ONLY: "contextvars.ContextVar[bool]" = contextvars.ContextVar("lumoauth_enrolled_only", default=False)

_API_KEY = re.compile(r"agk_[\x21-\x7e]+")
_NO_TOKEN_FOR_API_KEY = (
    "An agent with an API key has no access token, and no call returns the key. "
    "These calls send the key to LumoAuth for you: ask(), is_allowed(), approvals, jit, "
    "report_tool_calls(), report_usage() and api_request() with a path. "
    "To call another API, get a token for it: require_user_authorization(), a JIT token or get_connection_token()."
)


def _checked_api_key(value: Any) -> str:
    """An agent API key, or an empty string for ``None``. The error text never holds the value."""
    if value is None:
        return ""
    # sdk-contract/vectors/agent-api-key.json: ^agk_[\x21-\x7e]+$
    if not isinstance(value, str) or _API_KEY.fullmatch(value) is None:
        raise LumoAuthConfigError(
            "api_key (LUMOAUTH_AGENT_API_KEY) must be an agent API key, which starts with agk_. "
            "An organization API key (lmk_) belongs in LumoAuth(api_key=...)."
        )
    return value


def _to_lumoauth(endpoint: Any, base_url: str) -> bool:
    """``True`` for a path, and for a full URL on the origin of *base_url*."""
    if not isinstance(endpoint, str):
        return False
    if not endpoint.startswith(("http://", "https://")):
        return True  # a path: the HTTP layer appends it to the base URL, or refuses it
    return same_origin(endpoint, base_url)


def _positive(value: Any, default: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return default
    return int(value)


def _user_authorization_form(
    authorization_details: Any,
    login_hint: Any,
    id_token_hint: Any,
    binding_message: Any,
    requested_expiry: Any,
    requested_ttl: Any,
) -> Dict[str, str]:
    """The form of an agent's CIBA request. Raises before any request."""
    import json

    hints = {name: value for name, value in (("login_hint", login_hint), ("id_token_hint", id_token_hint)) if value}
    if len(hints) != 1 or not isinstance(next(iter(hints.values())), str):
        raise LumoAuthValidationError("pass exactly one of login_hint and id_token_hint")
    details = authorization_details
    if isinstance(details, (list, tuple)):
        if len(details) != 1:
            raise LumoAuthValidationError("authorization_details must be exactly one object")
        details = details[0]
    if not isinstance(details, Mapping) or not isinstance(details.get("type"), str) or not details["type"]:
        raise LumoAuthValidationError(
            "authorization_details must be one object with a type, such as {'type': 'email_access'}"
        )
    form: Dict[str, str] = dict(hints)
    try:
        form["authorization_details"] = json.dumps(dict(details), separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise LumoAuthValidationError("authorization_details must hold JSON values only") from exc
    if binding_message is not None:
        if not isinstance(binding_message, str) or not binding_message or len(binding_message) > 255:
            raise LumoAuthValidationError("binding_message must be 1 to 255 characters")
        form["binding_message"] = binding_message
    for name, value in (("requested_expiry", requested_expiry), ("requested_ttl", requested_ttl)):
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise LumoAuthValidationError(f"{name} must be a positive whole number of seconds")
        form[name] = str(value)
    return form


def _exists(path: str) -> bool:
    return os.path.lexists(path)


#: A compact JWT: three parts of base64url characters, joined by two dots.
_COMPACT_JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def _scope_list(scope: Any) -> Optional[List[str]]:
    """The scopes of one token request. A string names its space-separated parts."""
    if scope is None:
        return None
    if isinstance(scope, str):
        return [value for value in scope.split(" ") if value] or None
    if isinstance(scope, (list, tuple)) and all(isinstance(value, str) for value in scope):
        return [value for value in scope if value] or None
    raise LumoAuthValidationError("scope must be one space-separated string, or a list of strings")


def _one_resource(resource: Any) -> Optional[str]:
    """The one resource of a token request (RFC 8707), or ``None``."""
    if resource is None:
        return None
    if isinstance(resource, (list, tuple)):
        if len(resource) != 1:
            raise LumoAuthValidationError("resource is one value: a token for a user is for one API")
        resource = resource[0]
    if not isinstance(resource, str) or not resource.strip():
        raise LumoAuthValidationError("resource is empty or not a string. Leave it out when there is none.")
    return resource


class LumoAuthAgent:
    """LumoAuth Agent client with OAuth 2.0 authentication and capability management.

    A thin, ergonomic layer over :class:`lumoauth.LumoAuth` that owns a
    client-credentials token manager.  Handles the full agent lifecycle:

    - Client-credentials authentication
    - Automatic token refresh (with configurable safety buffer)
    - Capability and budget introspection via the UserInfo endpoint
    - Authenticated API requests
    - RFC 8693 token exchange for secured MCP servers
    - Optional DPoP (RFC 9449): with ``dpop=`` every token the agent obtains
      is bound to its key, and each request carries a proof

    Example::

        from lumoauth import LumoAuthAgent

        agent = LumoAuthAgent()          # reads the LUMOAUTH_* environment values
        info = agent.get_agent_info()
        print(info["capabilities"])

    An agent without a secret enrolls once with :meth:`enroll`. A person
    approves a code on the portal page, and the key stays on this machine.
    ``LumoAuthAgent()`` then loads the stored enrollment::

        agent = LumoAuthAgent.enroll(["invoices:read"])   # the first run shows a link and a code
    """

    # Default safety margin (seconds) subtracted from ``expires_in`` so we
    # refresh *before* the token actually expires.
    _TOKEN_REFRESH_BUFFER: int = 60

    def __init__(
        self,
        base_url: str | None = None,
        org_id: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        skip_cert_validation: bool = False,
        dpop: Union["DpopProofSigner", "DpopKey", bool, None] = None,
        private_key: Union["ClientAssertionSigner", str, bytes, None] = None,
        key_id: str | None = None,
        issuer: str | None = None,
        custom_domain: str | None = None,
        profile: str | None = None,
        home: str | None = None,
        traceparent_provider: Optional[Callable[[], Optional[str]]] = None,
        report_usage_automatically: bool | None = None,
        api_key: str | None = None,
    ) -> None:
        """Initialise the agent client.

        All parameters fall back to environment variables when not provided:

        =================  ================================
        Parameter          Environment variable
        =================  ================================
        ``base_url``       ``LUMOAUTH_URL``
        ``org_id``         ``LUMOAUTH_ORG_ID``
        ``custom_domain``  ``LUMOAUTH_CUSTOM_DOMAIN``
        ``client_id``      ``LUMOAUTH_AGENT_CLIENT_ID``
        ``client_secret``  ``LUMOAUTH_AGENT_CLIENT_SECRET``
        ``private_key``    ``LUMOAUTH_AGENT_PRIVATE_KEY`` (PEM)
        ``key_id``         ``LUMOAUTH_AGENT_KEY_ID``
        ``profile``        ``LUMOAUTH_AGENT_PROFILE``
        ``home``           ``LUMOAUTH_HOME``
        ``report_usage_automatically``  ``LUMOAUTH_REPORT_USAGE``
        ``api_key``        ``LUMOAUTH_AGENT_API_KEY``
        =================  ================================

        With no client secret and no private key, the agent loads the
        enrollment that :meth:`enroll` stored for this deployment,
        organization and profile. It makes no request for that. It then signs
        in with the stored key and sends a DPoP proof with every request.

        Args:
            dpop: Turn on DPoP (RFC 9449). ``True`` generates an ephemeral
                ES256 key; a :class:`~lumoauth.dpop.DpopKey` (for example
                one loaded from PEM) or a ready
                :class:`~lumoauth.dpop.DpopProofSigner` uses that key. The
                client-credentials token, MCP token exchanges and every
                API request then carry a DPoP proof. Needs the
                ``cryptography`` package (``pip install "lumoauth[dpop]"``).
            private_key: For an agent registered with the **Private key JWT**
                identity type: its PEM private key, or a ready
                :class:`~lumoauth.ClientAssertionSigner`. The agent then
                authenticates with a signed client assertion (RFC 7523)
                instead of a secret, so ``client_secret`` is not needed.
                Needs the ``cryptography`` package.
            key_id: The ``kid`` of the registered public key, used with a PEM
                ``private_key``. Required when the agent has several keys.
            api_key: For an agent of the API key identity type: its key
                (``agk_…``). The key is the credential of every request to
                LumoAuth, so the agent makes no token request and uses no
                DPoP. An agent authenticates with one method: a secret, a
                private key or an API key.
            issuer: The organization's issuer identifier, the assertion's
                ``aud``. Defaults to ``{base_url}/orgs/{org_id}/api/v1``,
                or to the bare domain with ``custom_domain``.
            custom_domain: The organization's own domain, as a host name or
                an ``https://`` origin (``"auth.acme.com"``). Every request
                then goes to that domain, with paths that have no
                ``/orgs/{org_id}`` segment. ``base_url`` is not used, and
                ``org_id`` is not needed.
            profile: The name of the stored enrollment to load. Default:
                ``LUMOAUTH_AGENT_PROFILE``, else ``default``.
            home: The directory of LumoAuth's files on this machine. Default:
                ``LUMOAUTH_HOME``, else ``.lumoauth`` in the home directory.
            traceparent_provider: A function without arguments that returns
                the W3C ``traceparent`` to send, or ``None``. It is called
                for each request. Without it the SDK continues the current
                OpenTelemetry span, or starts a trace
                (see :mod:`lumoauth.trace`).
            report_usage_automatically: Switch usage tracking on:
                :meth:`track_usage` then adds up the token counts and reports
                them to LumoAuth with later calls. Off by default. Without
                the option, ``LUMOAUTH_REPORT_USAGE=1`` (or ``true``)
                switches it on.

        Raises:
            LumoAuthConfigError: A credential is set without a client ID, or
                ``client_secret`` and ``private_key`` are both set. Also for a
                malformed ``custom_domain``, and for a stored enrollment that
                cannot be used: its file cannot be read, its key file is open
                to other users, or it belongs to another client ID. The class
                also subclasses ``ValueError``. With no credential and no
                stored enrollment the constructor does not raise: the first
                call that needs a token does.
        """
        from lumoauth._routes import normalize_custom_domain

        #: The custom domain as ``https://<host>[:port]``, or ``None``.
        self.custom_domain: str | None = normalize_custom_domain(
            custom_domain
        ) or normalize_custom_domain(env("LUMOAUTH_CUSTOM_DOMAIN"))
        configured_url = base_url or env("LUMOAUTH_URL")
        # A custom domain that is set wins over the base URL.
        self.base_url: str = self.custom_domain or (configured_url or _DEFAULT_BASE_URL)
        self.org_id: str = org_id or env("LUMOAUTH_ORG_ID") or ""
        # LumoAuthAgent.enroll() builds the agent of the stored enrollment:
        # the credential names of the environment are then not read.
        own = (lambda name: None) if _ENROLLED_ONLY.get() else env
        self.client_id: str = client_id or own("LUMOAUTH_AGENT_CLIENT_ID") or ""
        self.client_secret: str = (
            checked_client_secret(client_secret or own("LUMOAUTH_AGENT_CLIENT_SECRET")) or ""
        )
        self.client_assertion_signer: "ClientAssertionSigner | None" = _coerce_assertion_signer(
            private_key if private_key is not None else own("LUMOAUTH_AGENT_PRIVATE_KEY"),
            key_id or own("LUMOAUTH_AGENT_KEY_ID"),
        )
        self.issuer: str | None = issuer
        if (self.client_assertion_signer is not None or api_key) and client_secret is None:
            # A private_key_jwt agent or an API-key agent has no secret; a
            # client secret that was left in the environment must not turn
            # into a second method.
            self.client_secret = ""

        if self.client_secret and self.client_assertion_signer is not None and not api_key:
            raise LumoAuthConfigError(
                "Pass client_secret or private_key, not both: an agent authenticates with one method."
            )
        # The key of an API-key agent (agk_...), or an empty string. The
        # environment is read only when the agent has no other credential.
        has_other = bool(self.client_secret) or self.client_assertion_signer is not None
        self._api_key: str = _checked_api_key(
            api_key if api_key is not None else (None if has_other else own("LUMOAUTH_AGENT_API_KEY"))
        )
        if self._api_key and has_other:
            raise LumoAuthConfigError(
                "Pass one of client_secret, private_key and api_key: an agent authenticates with one method."
            )
        if self._api_key and dpop:
            raise LumoAuthConfigError(
                "An API-key agent cannot use DPoP: the key is the credential of every request. "
                "Remove dpop, or use a private key or an enrollment."
            )

        #: The stored enrollment that this agent loaded, or ``None``.
        self.enrollment: StoredEnrollment | None = None
        # Why the agent cannot sign in, when it has no credential.
        self._no_credential: str | None = None
        if self._api_key:
            pass  # the key names the agent: no client ID is needed
        elif not self.client_secret and self.client_assertion_signer is None:
            # No credential by argument or from the environment: the agent
            # is an enrolled one. This reads two files and makes no request.
            dpop = self._load_enrollment(profile, home, configured_url, dpop)
        elif not self.client_id:
            raise LumoAuthConfigError(
                "The agent has a credential and no client ID. Set LUMOAUTH_AGENT_CLIENT_ID, "
                "or pass client_id to the constructor."
            )

        # TLS verification (set to False only for local / dev environments)
        self._verify_tls: bool = not skip_cert_validation
        #: Called for each request; gives the W3C ``traceparent`` to send, or ``None``.
        self.traceparent_provider = traceparent_provider

        # Token state
        self._access_token: str | None = None
        self._token_type: str = "Bearer"
        self._token_expires_at: float = 0.0
        self._token_scopes: list[str] = []
        # An API-key agent has no access token: the key is the credential of
        # every request to LumoAuth, and it is never stored as a token.

        # DPoP signer (None when the agent uses plain bearer tokens)
        self.dpop: "DpopProofSigner | None" = _coerce_dpop(dpop)

        # Cached agent info (populated by :meth:`get_agent_info`)
        self._agent_info: dict[str, Any] | None = None

        # Usage tracking: off unless the option or the environment says so.
        self._usage = UsageTracker(
            self._report_tracked_usage,
            enabled=(
                env_flag("LUMOAUTH_REPORT_USAGE")
                if report_usage_automatically is None
                else report_usage_automatically is True
            ),
        )

        # Internal general-purpose client; every request pulls a fresh
        # bearer token through the auto-refreshing token provider.
        self._client = LumoAuth(
            base_url=self.base_url,
            org_id=self.org_id or None,
            token_provider=self._provide_token,
            skip_cert_validation=skip_cert_validation,
            custom_domain=self.custom_domain,
            traceparent_provider=traceparent_provider,
        )

    # -- enrollment by code ---------------------------------------------------

    def _load_enrollment(
        self,
        profile: str | None,
        home: str | None,
        configured_url: str | None,
        dpop: Union["DpopProofSigner", "DpopKey", bool, None],
    ) -> Union["DpopProofSigner", "DpopKey", bool, None]:
        """Load the stored enrollment, or note why the agent has no credential."""
        name = _enrollment.check_profile(profile)
        if self.custom_domain or self.org_id:
            json_path, _key_path = _enrollment.store_paths(
                base_url=self.base_url,
                org_id=self.org_id or None,
                custom_domain=self.custom_domain,
                profile=name,
                home=home,
            )
            found = [json_path] if _exists(json_path) else []
            looked_at = json_path
        else:
            # No organization: one stored enrollment of this profile names it.
            found = _enrollment.find_profiles(name, home=home, base_url=configured_url)
            looked_at = f"{_enrollment.home_directory(home)}/agents/*/*/{name}.json"
            if len(found) > 1:
                raise LumoAuthConfigError(
                    f"More than one stored enrollment has the profile {name!r}: "
                    + ", ".join(found)
                    + ". Set LUMOAUTH_ORG_ID (and LUMOAUTH_URL) to choose one."
                )
        if not found:
            self._no_credential = (
                "This agent has no credential. Looked for: a client secret (client_secret, "
                "LUMOAUTH_AGENT_CLIENT_SECRET), a private key (private_key, LUMOAUTH_AGENT_PRIVATE_KEY), "
                "an agent API key (api_key, LUMOAUTH_AGENT_API_KEY) "
                f"and a stored enrollment at {looked_at}. Enroll the agent once with "
                'LumoAuthAgent.enroll(["<resource>:<action>"]) in a terminal, or set one of the credentials.'
            )
            return dpop

        stored = _enrollment.read_enrollment(found[0])
        if self.custom_domain or self.org_id:
            _enrollment.check_matches(
                stored, base_url=self.base_url, org_id=self.org_id or None, custom_domain=self.custom_domain
            )
        else:
            from lumoauth._routes import normalize_custom_domain

            _enrollment.check_matches(
                stored, base_url=stored.base_url, org_id=stored.org_id, custom_domain=stored.custom_domain
            )
            self.custom_domain = normalize_custom_domain(stored.custom_domain)
            self.base_url = self.custom_domain or stored.base_url
            self.org_id = stored.org_id or ""
        if self.client_id and self.client_id != stored.agent_id:
            raise LumoAuthConfigError(
                f"The configured client ID is not the agent of the stored enrollment {stored.path} "
                f"({stored.agent_id}). Remove LUMOAUTH_AGENT_CLIENT_ID, or set the credential of that client."
            )
        self.client_assertion_signer = _enrollment.load_signer(stored)
        self.client_id = stored.agent_id
        self.issuer = stored.issuer
        self.enrollment = stored
        # LumoAuth issues only DPoP-bound tokens to an enrolled agent. The
        # DPoP key is made in memory for this process, unless the caller gave one.
        return dpop if dpop not in (None, False) else True

    @classmethod
    def enroll(
        cls,
        capabilities: Optional[Sequence[Union[str, Mapping[str, Any]]]] = None,
        *,
        name: str | None = None,
        host_label: str | None = None,
        host: str = "other",
        delegation: bool = False,
        profile: str | None = None,
        on_code: Optional[Callable[[EnrollmentCode], None]] = None,
        replace: bool = False,
        base_url: str | None = None,
        org_id: str | None = None,
        custom_domain: str | None = None,
        home: str | None = None,
        skip_cert_validation: bool = False,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> "LumoAuthAgent":
        """Return a ready agent that needs no secret in an environment file.

        When an enrollment is stored for the deployment, the organization and
        the profile, this call loads it and makes no request. Otherwise it
        runs the enrollment once:

        1. It creates a P-256 key pair on this machine.
        2. It sends the public key and the list of capabilities to LumoAuth.
        3. It shows a link, a code and the key fingerprint (``on_code``, or
           three lines on standard error).
        4. A signed-in person opens the link, compares the fingerprint and
           approves.
        5. It stores the key and the agent's public values below
           ``LUMOAUTH_HOME``, with access for this user only.

        The private key never leaves the machine. Run the first call in a
        terminal: it waits for a person.

        Example::

            agent = LumoAuthAgent.enroll(["invoices:read", "invoices:send"])
            if agent.is_allowed("invoices:read"):
                ...

        Args:
            capabilities: What the agent asks for, such as
                ``["invoices:read"]``. An entry may also be an object with
                ``scope``, ``risk``, ``label`` and ``checked``. Needed only
                when no enrollment is stored.
            name: The agent's name. Default: ``<program name> on <machine name>``.
            host_label: Where the agent runs. Default: the machine name.
            host: ``"other"``, or ``"openclaw"`` or ``"hermes"``.
            delegation: Ask that the agent may act on behalf of the approver.
            profile: The name of the stored enrollment. Default:
                ``LUMOAUTH_AGENT_PROFILE``, else ``default``.
            on_code: Called once with :class:`~lumoauth.EnrollmentCode`
                (``user_code``, ``verification_uri``,
                ``verification_uri_complete``, ``key_fingerprint``,
                ``expires_in``). Show these values to the person.
            replace: Enroll again and replace the stored enrollment.
            base_url, org_id, custom_domain: The deployment and the
                organization. Default: ``LUMOAUTH_URL``, ``LUMOAUTH_ORG_ID``
                and ``LUMOAUTH_CUSTOM_DOMAIN``.
            home: The directory of LumoAuth's files. Default:
                ``LUMOAUTH_HOME``, else ``.lumoauth`` in the home directory.
            sleep, clock: Replace ``time.sleep`` and ``time.monotonic`` in tests.

        Raises:
            LumoAuthValidationError: The capability list is empty or
                malformed (no request is sent), or LumoAuth's answer does not
                name the key of this machine.
            LumoAuthApprovalDeniedError: The person refused.
            LumoAuthApprovalTimeoutError: Nobody approved before the code expired.
            LumoAuthConfigError: No organization is configured, the profile
                name is not valid, the directory cannot be written, or the
                ``cryptography`` package is missing
                (``pip install "lumoauth[dpop]"``).
            LumoAuthApiError: LumoAuth refused the request.
        """
        from lumoauth._jose import jwk_thumbprint, require_cryptography
        from lumoauth._routes import normalize_custom_domain
        from lumoauth.client_assertion import ClientAssertionSigner
        from lumoauth.trace import trace_scope

        require_cryptography("Agent enrollment")
        profile_name = _enrollment.check_profile(profile)
        domain = normalize_custom_domain(custom_domain) or normalize_custom_domain(env("LUMOAUTH_CUSTOM_DOMAIN"))
        url = domain or (base_url or env("LUMOAUTH_URL") or _DEFAULT_BASE_URL).rstrip("/")
        organization = org_id or env("LUMOAUTH_ORG_ID") or None
        options: Dict[str, Any] = dict(
            base_url=None if domain else url,
            org_id=organization,
            custom_domain=domain,
            profile=profile_name,
            home=home,
            skip_cert_validation=skip_cert_validation,
        )

        def enrolled_agent() -> "LumoAuthAgent":
            # The agent of the stored enrollment. A client ID, a secret or a
            # private key in the environment is for another agent client and
            # is not read here.
            marker = _ENROLLED_ONLY.set(True)
            try:
                return cls(**options)
            finally:
                _ENROLLED_ONLY.reset(marker)

        if not replace:
            existing = enrolled_agent()
            if existing.enrollment is not None:
                return existing
        if not domain and not organization:
            raise LumoAuthConfigError(
                "An enrollment needs the organization. Set LUMOAUTH_ORG_ID or pass org_id. "
                "For an organization on its own domain, set LUMOAUTH_CUSTOM_DOMAIN."
            )

        # Everything that can fail without LumoAuth fails before the request.
        _enrollment.normalize_capabilities(capabilities if capabilities is not None else [])
        _enrollment.prepare_store(
            base_url=url, org_id=organization, custom_domain=domain, profile=profile_name, home=home, replace=replace
        )
        signer = ClientAssertionSigner.generate("ES256")
        thumbprint = jwk_thumbprint(signer.public_jwk())
        signer.key_id = thumbprint

        client = LumoAuth(
            base_url=url, org_id=organization, custom_domain=domain, skip_cert_validation=skip_cert_validation
        )
        wait = sleep or time.sleep
        now = clock or time.monotonic
        with trace_scope():
            start = client.agents.start_enrollment(
                capabilities or [], key=signer, name=name, host=host, host_label=host_label, delegation=delegation
            )
            (on_code or _enrollment.print_code)(start.shown)

            interval = float(max(start.interval, 1))
            deadline = now() + start.expires_in
            while True:
                if now() + interval > deadline:
                    raise LumoAuthApprovalTimeoutError(
                        "Nobody approved the enrollment before its code expired. Start the enrollment again."
                    )
                wait(interval)
                try:
                    answer = client.agents.poll_enrollment(start.enrollment_code)
                except LumoAuthNetworkError:
                    # Not an answer: nothing changed on the server.
                    continue
                if isinstance(answer, EnrollmentPending):
                    if answer.slow_down:
                        interval += 5
                    continue
                break

        if answer.key_id and answer.key_id != thumbprint:
            raise LumoAuthValidationError(
                "The enrollment result names another key than the key of this machine. Nothing was stored."
            )
        _enrollment.save_enrollment(
            answer,
            signer.to_pem(),
            key_id=thumbprint,
            base_url=url,
            org_id=organization,
            custom_domain=domain,
            profile=profile_name,
            home=home,
            replace=replace,
        )
        return enrolled_agent()

    # -- helpers exposed as read-only properties ------------------------------

    @property
    def access_token(self) -> str | None:
        """The current access token, or *None* if not yet authenticated.

        An API-key agent has no access token, so this is always *None* for
        it: the key does not expire, and no call of the SDK returns it. Use
        the calls of the agent, such as :meth:`ask`, ``approvals`` and
        :meth:`api_request` with a path, which send the key to LumoAuth. To
        call another API, get a token for it:
        :meth:`require_user_authorization`, a JIT token or
        :meth:`get_connection_token`.
        """
        return None if self._api_key else self._access_token

    @property
    def authentication(self) -> str:
        """How the agent authenticates: ``api_key``, ``enrollment``, ``private_key_jwt``, ``client_secret`` or ``none``."""
        if self._api_key:
            return "api_key"
        if self.enrollment is not None:
            return "enrollment"
        if self.client_assertion_signer is not None:
            return "private_key_jwt"
        return "client_secret" if self.client_secret else "none"

    def __repr__(self) -> str:
        # Where the agent signs in and how. Never a secret, a key or a token.
        return (
            f"LumoAuthAgent(base_url={self.base_url!r}, org_id={self.org_id!r}, "
            f"client_id={self.client_id!r}, authentication={self.authentication!r})"
        )

    @property
    def token_type(self) -> str:
        """``"Bearer"``, or ``"DPoP"`` when the current token is DPoP-bound."""
        return self._token_type

    @property
    def token_scopes(self) -> list[str]:
        """Scopes granted by the last successful authentication."""
        return list(self._token_scopes)

    @property
    def agent_info(self) -> dict[str, Any] | None:
        """Cached agent info dict, or *None* if :meth:`get_agent_info` hasn't been called."""
        return self._agent_info

    # -- resource namespaces --------------------------------------------------

    @property
    def jit(self) -> JitResource:
        """Raw JIT endpoint operations (see also :class:`lumoauth.JITContext`)."""
        return self._client.jit

    @property
    def delegation(self) -> DelegationResource:
        """Raw delegation operations (see also :class:`lumoauth.DelegationChain`)."""
        return self._client.delegation

    @property
    def mcp(self) -> McpResource:
        """MCP token exchange operations."""
        return self._client.mcp

    @property
    def approvals(self) -> ApprovalsResource:
        """Push-approval operations."""
        return self._client.approvals

    # =========================================================================
    # Authentication — OAuth 2.0 Client Credentials
    # =========================================================================

    def authenticate(self, scopes: list[str] | None = None) -> bool:
        """Authenticate using the OAuth 2.0 client-credentials flow.

        Args:
            scopes: Optional scopes to request.  When *None* the server returns
                the agent's default registered capabilities.

        Returns:
            ``True``. The value is kept so that ``if agent.authenticate():``
            keeps working; a failure never returns.

        Raises:
            LumoAuthAuthenticationError: LumoAuth refused the credentials
                (``invalid_client``).
            LumoAuthApiError: Any other error answer of the token endpoint,
                such as ``LumoAuthBudgetExceededError``.
            LumoAuthNetworkError: LumoAuth could not be reached.
            LumoAuthValidationError: The answer holds no access token.
        """
        if self._no_credential is not None:
            raise LumoAuthConfigError(self._no_credential)
        if self._api_key:
            # An API key is the credential of every request: there is no
            # token request, the agent is ready, and it holds no token.
            return True
        logger.info(
            "Authenticating agent (base_url=%s, org_id=%s, client_id=%s…)",
            self.base_url,
            self.org_id,
            self.client_id[:12],
        )

        try:
            if self.client_assertion_signer is not None:
                # The method itself, not one assertion: a use_dpop_nonce retry
                # needs a new one (LumoAuth spends the jti on the first attempt).
                body = self._client.auth.client_credentials(
                    self.client_id,
                    scopes=scopes,
                    dpop=self.dpop,
                    client_assertion=self.client_assertion,
                )
            else:
                body = self._client.auth.client_credentials(
                    self.client_id, self.client_secret, scopes=scopes, dpop=self.dpop
                )
        except LumoAuthApiError as exc:
            # A failed sign-in raises. A caller that forgets to check a
            # False return would go on without a token.
            logger.error("Authentication failed: HTTP %s — %s", exc.status_code, exc)
            raise

        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise LumoAuthValidationError("unexpected token response: no access_token")
        self._access_token = token
        self._token_type = str(body.get("token_type") or "Bearer")
        scope = body.get("scope")
        self._token_scopes = scope.split() if isinstance(scope, str) else []
        expires_in = body.get("expires_in")
        if isinstance(expires_in, bool) or not isinstance(expires_in, (int, float)) or expires_in <= 0:
            expires_in = 3600
        self._token_expires_at = time.time() + expires_in - self._TOKEN_REFRESH_BUFFER
        # A DPoP-bound token must travel as `Authorization: DPoP` with a
        # proof on every request; a Bearer answer (server without DPoP)
        # keeps the plain bearer scheme.
        self._client._http.dpop = (
            self.dpop if self.dpop is not None and self._token_type.lower() == "dpop" else None
        )
        logger.info(
            "Authentication successful (expires_in=%ds, scopes=%s, token_type=%s)",
            expires_in,
            self._token_scopes or "default",
            self._token_type,
        )
        return True

    def ensure_authenticated(self) -> bool:
        """Ensure a valid access token exists, refreshing transparently if needed.

        Returns:
            ``True`` when a valid token is available. It never returns
            ``False``: when the agent cannot sign in, the error of
            :meth:`authenticate` is raised. An API-key agent is always
            ready, and this call makes no request for it.
        """
        if self._api_key:
            return True
        if self._access_token and time.time() < self._token_expires_at:
            return True
        logger.debug("Token expired or missing — re-authenticating")
        return self.authenticate(self._token_scopes or None)

    # =========================================================================
    # Agent info & capabilities
    # =========================================================================

    def get_agent_info(self) -> dict[str, Any]:
        """Fetch agent identity and capabilities from the UserInfo endpoint.

        The response includes ``sub``, ``name``, ``agent_id``,
        ``capabilities``, ``budget_policy``, and more.

        Returns:
            Agent info dictionary.

        Raises:
            LumoAuthApiError: If the request fails (subclasses ``RuntimeError``).
        """
        self.ensure_authenticated()

        try:
            info = self._client.agents.info()
        except LumoAuthApiError as exc:
            _reraise_with_prefix(exc, "Failed to get agent info")
        if not isinstance(info, dict):
            raise LumoAuthValidationError("unexpected agent info response: not an object")
        self._agent_info = info

        logger.info(
            "Agent info: name=%s, capabilities=%s",
            self._agent_info.get("name"),
            self._agent_info.get("capabilities"),
        )
        return self._agent_info

    def has_capability(self, capability: str) -> bool:
        """Check whether the agent has a specific capability.

        Lazily fetches agent info on the first call. Names match as on the
        server: ``"Web.Search"`` matches the held ``web:search``,
        and a held ``web:*`` covers ``web:search``
        (see :func:`lumoauth.capability_covers`).

        This checks only the agent's registered capabilities. The Ask API
        (:meth:`ask`) also applies your policies and the token's scope.

        Args:
            capability: Capability string (e.g. ``"documents:read"``).
        """
        if self._agent_info is None:
            self.get_agent_info()
        held = (self._agent_info or {}).get("capabilities") or []
        return isinstance(held, list) and any_capability_covers(held, capability)

    def get_budget_status(self) -> dict[str, Any]:
        """Return the agent's current budget status.

        Lazily fetches agent info on the first call.

        Returns:
            Budget policy dict (may be empty if no policy is set).
        """
        if self._agent_info is None:
            self.get_agent_info()
        return (self._agent_info or {}).get("budget_policy") or {}

    def report_usage(self, tokens: int = 0, cost_usd: float = 0.0) -> dict[str, Any]:
        """Report the model tokens and cost that the agent just used.

        LumoAuth does not see your model calls, so token and cost limits
        (``max_tokens_per_day``, ``max_cost_per_month_usd``, …) count only
        what you report. Call this after each model call, for example with
        the ``usage`` that the model provider returned. The returned
        ``budget`` also refreshes the cached budget, so
        :meth:`is_budget_exhausted` reflects the report at once.

        Example::

            resp = llm.chat(...)
            agent.report_usage(tokens=resp.usage.total_tokens, cost_usd=0.0042)
            if agent.is_budget_exhausted():
                raise RuntimeError("budget spent")

        Raises:
            ValueError: for a negative or empty report.
            LumoAuthApiError: if the request fails (subclasses ``RuntimeError``).
        """
        self.ensure_authenticated()
        try:
            result = self._client.agents.report_usage(tokens=tokens, cost_usd=cost_usd)
        except LumoAuthApiError as exc:
            _reraise_with_prefix(exc, "Usage report failed")
        budget = result.get("budget")
        if isinstance(budget, dict) and self._agent_info is not None:
            self._agent_info["budget_policy"] = budget
        return result

    def is_budget_exhausted(self) -> bool:
        """Return ``True`` if the agent's budget is spent.

        The server reports ``exhausted`` in ``budget_policy``: true when any
        limit (calls, tokens or cost, per hour, day or month) is reached, so
        the next metered call would get ``429``. Without that field (older
        servers), the daily token cap is compared with today's usage.
        Uses the cached agent info; call :meth:`get_agent_info` for a live
        reading.

        ``False`` means one of two things: the agent has no budget policy, or
        LumoAuth said that the budget is not spent. A failed call raises, and
        so does a budget that the SDK cannot read: neither is read as "not
        spent".

        Raises:
            LumoAuthApiError, LumoAuthNetworkError: The agent info could not
                be read.
            LumoAuthValidationError: ``budget_policy`` has an unexpected shape.
        """
        budget = self.get_budget_status()
        if not budget:
            return False
        if not isinstance(budget, dict):
            raise LumoAuthValidationError("unexpected budget_policy: not an object")
        if "exhausted" in budget:
            reported = budget["exhausted"]
            if isinstance(reported, bool):
                return reported
            raise LumoAuthValidationError("unexpected budget_policy: exhausted is not a boolean")
        used = budget.get("tokens_used_today", 0)
        limit = budget.get("max_tokens_per_day")
        if limit is None:
            return False
        for value in (used, limit):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise LumoAuthValidationError("unexpected budget_policy: a token count is not a number")
        return used >= limit

    # =========================================================================
    # Usage tracking (opt-in) and tool-call receipts
    # =========================================================================

    @property
    def reports_usage_automatically(self) -> bool:
        """``True`` when usage tracking is switched on for this agent."""
        return self._usage.enabled

    def track_usage(self, usage: Any, cost_usd: float = 0.0) -> None:
        """Add the usage of one model call to the total that the agent reports.

        Pass a token count, or the answer of a model call: the SDK reads the
        total token count from its ``usage`` (see
        :func:`lumoauth.tokens_from_usage`) and keeps no reference to the
        answer. Only whole numbers of tokens and the cost are reported,
        never the text of a prompt or of an answer.

        With usage tracking switched off (the default), this method does
        nothing: it keeps no total and makes no request. Switch it on with
        ``LumoAuthAgent(report_usage_automatically=True)`` or
        ``LUMOAUTH_REPORT_USAGE=1``. The SDK then reports the total when 60
        seconds have passed since the first usage that is still pending, when
        the pending tokens reach 100000, and when you call
        :meth:`flush_usage`. A failed report never raises here: the total is
        kept and sent with the next report.

        Example::

            answer = llm.chat(messages)
            agent.track_usage(answer, cost_usd=0.0042)

        Raises:
            LumoAuthValidationError: A negative count or cost, also with
                tracking switched off.
        """
        tokens, cost = usage_amounts(usage, cost_usd)
        self._usage.track(tokens, cost)

    def flush_usage(self) -> dict[str, Any] | None:
        """Report the pending usage now. Call it before the process ends.

        Returns:
            LumoAuth's answer (``recorded`` and ``budget``), or ``None`` when
            nothing is pending or usage tracking is switched off.

        Raises:
            LumoAuthApiError, LumoAuthNetworkError: The report failed. The
                total is kept for the next report, except after a 400 answer.
        """
        return self._usage.flush()

    def _report_tracked_usage(self, tokens: int, cost_usd: float) -> dict[str, Any]:
        self.ensure_authenticated()
        result = self._client.agents.report_usage(tokens=tokens, cost_usd=cost_usd)
        budget = result.get("budget") if isinstance(result, dict) else None
        if isinstance(budget, dict) and self._agent_info is not None:
            self._agent_info["budget_policy"] = budget
        return result

    def report_tool_calls(self, calls: Sequence[Any]) -> int:
        """Tell LumoAuth which tool calls the agent made. Returns the number recorded.

        Each receipt is a :class:`~lumoauth.ToolCallReceipt`, or a mapping
        with its members. LumoAuth writes one audit entry for each. A receipt
        never holds the arguments or the result of a call, only a digest of
        the arguments (:func:`lumoauth.arguments_sha256`). The SDK sends
        receipts only when you call this method.

        Example::

            from lumoauth import ToolCallReceipt

            agent.report_tool_calls([
                ToolCallReceipt.for_call("send_invoice", "allowed", arguments=args,
                                         outcome="succeeded", duration_ms=840),
            ])

        See :meth:`lumoauth.resources.agents.AgentsResource.report_tool_calls`
        for the rules and the errors.
        """
        from lumoauth.receipts import receipt_chunks

        if not receipt_chunks(calls):
            return 0  # nothing to send: no sign-in either
        self.ensure_authenticated()
        return self._client.agents.report_tool_calls(calls)

    # =========================================================================
    # Ask a user for authorization (agent-initiated CIBA)
    # =========================================================================

    def start_user_authorization(
        self,
        authorization_details: Any,
        *,
        login_hint: str | None = None,
        id_token_hint: str | None = None,
        binding_message: str | None = None,
        requested_expiry: int | None = None,
        requested_ttl: int | None = None,
    ) -> BackchannelAuthorization:
        """Ask a named user for authorization while the user is somewhere else.

        The agent starts the request with its own token. The user, and for
        some requests a reviewer, approves on another device. Then
        :meth:`poll_user_authorization` returns a short-lived JIT token.
        :meth:`require_user_authorization` makes both steps.

        Args:
            authorization_details: What the agent asks for: one RFC 9396
                object with a ``type``, such as
                ``{"type": "email_access", "actions": ["send"]}``.
            login_hint: The user's e-mail address or user ID.
            id_token_hint: An ID token of the user. Pass exactly one of the
                two hints.
            binding_message: A short text that the user sees with the
                request, at most 255 characters.
            requested_expiry: Seconds that the request stays open.
            requested_ttl: Seconds that the token lasts.

        Returns:
            :class:`~lumoauth.BackchannelAuthorization` with ``auth_req_id``,
            ``expires_in`` and ``interval``.

        Raises:
            LumoAuthValidationError: No hint or two hints, no single
                ``authorization_details`` object with a ``type``, or a
                binding message that is too long. No request is sent.
            LumoAuthApiError: LumoAuth refused the request.
        """
        form = _user_authorization_form(
            authorization_details, login_hint, id_token_hint, binding_message, requested_expiry, requested_ttl
        )
        self.ensure_authenticated()
        answer = self._client._http.call("oauth.backchannelAuthorize", data=form)
        if not isinstance(answer, dict) or not isinstance(answer.get("auth_req_id"), str) or not answer["auth_req_id"]:
            raise LumoAuthValidationError("unexpected answer to the authorization request: no auth_req_id")
        return BackchannelAuthorization(
            auth_req_id=answer["auth_req_id"],
            expires_in=_positive(answer.get("expires_in"), 300),
            interval=_positive(answer.get("interval"), 5),
            raw=dict(answer),
        )

    def poll_user_authorization(
        self, auth_req_id: Union[str, BackchannelAuthorization]
    ) -> Union[UserAuthorization, UserAuthorizationPending]:
        """Ask the token endpoint once whether the request was approved.

        Returns:
            :class:`~lumoauth.UserAuthorization` with the JIT token after
            the approval. :class:`~lumoauth.UserAuthorizationPending` while
            the request waits: poll again after the interval, and add 5
            seconds when ``slow_down`` is true. Do not poll again after a
            token answer: the request ID works once.

        Raises:
            LumoAuthApprovalDeniedError: The request was denied.
            LumoAuthApprovalTimeoutError: The request expired.
            LumoAuthValidationError: The answer has no access token.
            LumoAuthApiError: Any other error answer.
        """
        request_id = auth_req_id.auth_req_id if isinstance(auth_req_id, BackchannelAuthorization) else auth_req_id
        if not isinstance(request_id, str) or not request_id:
            raise LumoAuthValidationError("poll_user_authorization() needs the auth_req_id")
        if self._no_credential is not None:
            raise LumoAuthConfigError(self._no_credential)
        # The agent authenticates as for its own token requests.
        # An API-key agent sends its key as the client_id, and nothing else.
        client_id = self._api_key or self.client_id
        data: Dict[str, str] = {"grant_type": CIBA_GRANT, "auth_req_id": request_id, "client_id": client_id}
        apply = self._client.auth._key_based_auth(
            data,
            client_id,
            self.client_secret or None,
            self.client_assertion if self.client_assertion_signer is not None else None,
            None,
        )
        try:
            answer = self._client.auth._token_request(data, dpop=self.dpop, apply=apply)
        except LumoAuthApiError as exc:
            description = exc.body.get("error_description") if isinstance(exc.body, dict) else None
            description = description if isinstance(description, str) and description else None
            if exc.code == "authorization_pending":
                return UserAuthorizationPending(description=description)
            if exc.code == "slow_down":
                return UserAuthorizationPending(slow_down=True, description=description)
            if exc.code == "access_denied":
                raise LumoAuthApprovalDeniedError(description or "The authorization request was denied.") from exc
            if exc.code == "expired_token":
                raise LumoAuthApprovalTimeoutError(
                    description or "The authorization request expired before it was approved."
                ) from exc
            raise
        return UserAuthorization.from_answer(answer)

    def require_user_authorization(
        self,
        authorization_details: Any,
        *,
        login_hint: str | None = None,
        id_token_hint: str | None = None,
        binding_message: str | None = None,
        requested_expiry: int | None = None,
        requested_ttl: int | None = None,
        on_pending: Optional[Callable[[Optional[str]], None]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> UserAuthorization:
        """Ask a user for authorization and wait for the token.

        It returns only when the request was approved and a token was
        issued. Every other outcome raises, so the line after the call runs
        only after an approval.

        Example::

            grant = agent.require_user_authorization(
                {"type": "email_access", "actions": ["send"], "identifier": "board@acme.com"},
                login_hint="ada@acme.com",
                binding_message="Send Q3 report to board list",
            )
            send_report(token=grant.access_token)

        Args:
            on_pending: Called after each pending answer with LumoAuth's
                text, which says whether the request waits for the user or
                for a reviewer. The text may be ``None``.
            sleep, clock: Replace ``time.sleep`` and ``time.monotonic`` in tests.

        The other arguments are those of :meth:`start_user_authorization`.

        Raises:
            LumoAuthApprovalDeniedError: The request was denied.
            LumoAuthApprovalTimeoutError: The request expired, or its time
                passed while it was pending.
            LumoAuthValidationError, LumoAuthApiError, LumoAuthNetworkError:
                As for the two steps. A failed call is never read as an approval.
        """
        from lumoauth.trace import trace_scope

        wait = sleep or time.sleep
        now = clock or time.monotonic
        with trace_scope():
            started = self.start_user_authorization(
                authorization_details,
                login_hint=login_hint,
                id_token_hint=id_token_hint,
                binding_message=binding_message,
                requested_expiry=requested_expiry,
                requested_ttl=requested_ttl,
            )
            interval = float(started.interval or 5)
            deadline = now() + float(started.expires_in or 300)
            while True:
                if now() + interval > deadline:
                    raise LumoAuthApprovalTimeoutError(
                        "The authorization request expired before it was approved."
                    )
                wait(interval)
                answer = self.poll_user_authorization(started.auth_req_id)
                if isinstance(answer, UserAuthorizationPending):
                    if answer.slow_down:
                        interval += SLOW_DOWN_STEP
                    if on_pending is not None:
                        on_pending(answer.description)
                    continue
                return answer

    # =========================================================================
    # Transaction tokens
    # =========================================================================

    def request_transaction_token(
        self,
        subject_token: str,
        *,
        purpose: str | None = None,
        scopes: Union[str, Sequence[str], None] = None,
        subject_token_type: str = ACCESS_TOKEN_TYPE,
    ) -> TransactionToken:
        """Exchange the token of an incoming request for a transaction token.

        The agent authenticates as itself. See
        :meth:`lumoauth.resources.auth.AuthResource.request_transaction_token`
        for the arguments and the errors.
        """
        refuse_api_key_agent(self, "request_transaction_token()")
        if self._no_credential is not None:
            raise LumoAuthConfigError(self._no_credential)
        signed = self.client_assertion_signer is not None
        return self._client.auth.request_transaction_token(
            subject_token,
            purpose=purpose,
            scopes=scopes,
            subject_token_type=subject_token_type,
            client_id=self.client_id,
            client_secret=None if signed else self.client_secret,
            client_assertion=self.client_assertion if signed else None,
            client_auth_method="client_secret_post",
            dpop=self.dpop,
        )

    # =========================================================================
    # Users from your identity provider
    # =========================================================================

    def token_for_user(
        self,
        subject_token: str,
        *,
        scope: Union[str, Sequence[str], None] = None,
        resource: str | None = None,
    ) -> UserToken:
        """Get a LumoAuth token to act for a user of an outside identity provider.

        Your users sign in at the identity provider that you already have.
        An administrator registers that issuer for the organization (the
        feature "Users from your identity provider") and names the agents
        that may use it. The agent then exchanges the user's token of that
        issuer for a LumoAuth access token (RFC 8693)::

            token = agent.token_for_user(
                outside_jwt,                         # the user's token of your identity provider
                scope=["invoices:read"],
                resource="https://api.example.com",
            )
            requests.get(url, headers=token.headers("GET", url))

        The agent signs in first when it holds no token. It authenticates
        the exchange with its own access token, as
        :meth:`lumoauth.DelegationChain.exchange` does. When that token is
        bound to a DPoP key, the request carries a proof and the new token
        is bound to the same key.

        The new token names the LumoAuth account of the external user as
        ``sub`` and this agent as ``act``. Its claim ``subject_origin`` holds
        the issuer and the subject of the outside token (see
        :attr:`lumoauth.AccessTokenClaims.subject_origin`). LumoAuth matches
        an external user by issuer and subject only, never by email address.

        The SDK keeps neither token. Each call is one exchange.

        Args:
            subject_token: The user's token of the outside identity provider,
                a JWT. It is sent unchanged.
            scope: The scopes that the new token should carry, as a list or
                as one string with spaces. Without it LumoAuth chooses from
                what the issuer's registration allows.
            resource: The one API that the token is for, as an absolute URI
                (RFC 8707).

        Returns:
            :class:`lumoauth.UserToken` with ``access_token``,
            ``token_type``, ``expires_in``, ``scope`` and
            ``issued_token_type``.

        Raises:
            LumoAuthValidationError: A *subject_token* that is empty or not a
                JWT (three parts, joined by dots), a *scope* that is not
                text, or more than one *resource*. No request is sent. Also
                for an answer without an access token.
            LumoAuthConfigError: The agent has an API key. Such an agent has
                no access token to exchange, and the key is never sent in
                its place.
            LumoAuthApiError: LumoAuth refused the exchange, or the agent
                could not sign in. ``code`` is the OAuth error, the message
                is its ``error_description``, and ``body["error_uri"]`` is
                the address of the page that explains it.
        """
        refuse_api_key_agent(self, "token_for_user()")
        outside_token = require_token(subject_token, "subject_token")
        if not _COMPACT_JWT.match(outside_token):
            # The form only. LumoAuth decodes the token and checks its signature.
            raise LumoAuthValidationError(
                "subject_token is not a JWT: the token that your identity provider issued for the user "
                "has three parts, joined by dots."
            )
        scopes = _scope_list(scope)
        target = _one_resource(resource)
        self.ensure_authenticated()
        actor_token = self._access_token
        if not actor_token:
            raise LumoAuthConfigError("The agent holds no access token after the sign-in.")
        # A DPoP-bound agent token is accepted only with a proof of its key.
        bound = self.dpop if self._token_type.lower() == "dpop" else None
        logger.info("Exchanging the token of an outside identity provider (resource=%s)", target or "none")
        answer = self._client.delegation.exchange(
            outside_token,
            actor_token,
            scopes=scopes,
            resource=target,
            dpop=bound,
            subject_token_type=JWT_TOKEN_TYPE,
        )
        access_token = answer.get("access_token") if isinstance(answer, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise LumoAuthValidationError("unexpected answer to the token exchange: no access_token")
        token_type = str(answer.get("token_type") or ("DPoP" if bound else "Bearer"))
        expires_in = answer.get("expires_in")
        granted = answer.get("scope")
        issued = answer.get("issued_token_type")
        logger.info("The exchange for a user succeeded (token_type=%s, expires_in=%s)", token_type, expires_in)
        return UserToken(
            access_token=access_token,
            token_type=token_type,
            expires_in=(
                int(expires_in)
                if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool)
                else None
            ),
            scope=granted if isinstance(granted, str) else None,
            issued_token_type=issued if isinstance(issued, str) else None,
            resource=target,
            dpop=bound if token_type.lower() == "dpop" else None,
        )

    # =========================================================================
    # Ask API — preflight capability checks & self-inspection
    # =========================================================================

    def ask(
        self,
        action: str,
        context: dict[str, Any] | None = None,
        *,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """Check whether the agent is authorised to perform *action*.

        This calls the ``/agents/ask`` endpoint which is optimised for
        LLM tool-calling patterns — use it as a preflight check before
        executing a tool.

        Args:
            action: The action, written ``<resource>:<action>`` (e.g. ``"document:read"``).
            context: Optional context dict (e.g. ``{"id": "doc_99"}``).
            traceparent: Optional W3C ``traceparent`` header value. The audit
                entries of the decision then carry its trace ID, so that the
                decision appears in your distributed trace.

        Returns:
            Dict with ``allowed`` (bool), ``action``, ``reason``,
            ``audit_id`` and the original ``context``.

        Raises:
            LumoAuthApiError: If the request fails (subclasses ``RuntimeError``).
        """
        self.ensure_authenticated()

        try:
            result = self._client.agents.ask(action, context, traceparent=traceparent)
        except LumoAuthApiError as exc:
            _reraise_with_prefix(exc, "Ask API failed")

        if isinstance(result, dict):
            logger.info(
                "ask(%s) → allowed=%s reason=%s",
                action,
                result.get("allowed"),
                result.get("reason"),
            )
        return result

    def is_allowed(
        self,
        action: str,
        context: dict[str, Any] | None = None,
        *,
        traceparent: str | None = None,
    ) -> bool:
        """Return ``True`` when LumoAuth allows *action*, else ``False``.

        The answer is ``True`` only when the ``allowed`` member of the Ask
        answer is the JSON boolean ``true``. A missing member, or a value of
        another type such as ``"true"`` or ``1``, gives ``False``.

        Raises:
            LumoAuthApiError, LumoAuthNetworkError: The call failed. A failed
                call never returns ``True``, and it does not return ``False``
                either: your code sees the error.
        """
        return is_allowed_answer(self.ask(action, context, traceparent=traceparent))

    def get_identity(self) -> dict[str, Any]:
        """Return the agent's own identity, capabilities and workspace info.

        Calls ``GET /agents/me``.

        Returns:
            Dict with ``identity``, ``capabilities``, and ``workspace`` keys.

        Raises:
            LumoAuthApiError: If the request fails (subclasses ``RuntimeError``).
        """
        self.ensure_authenticated()

        try:
            data = self._client.agents.me()
        except LumoAuthApiError as exc:
            _reraise_with_prefix(exc, "Identity request failed")

        logger.info(
            "Agent identity: id=%s capabilities=%s",
            data.get("identity", {}).get("id"),
            data.get("capabilities"),
        )
        return data

    def authorize_mcp_tool(self, server_id: str, tool: str) -> AgentMcpToolDecision:
        """Ask whether this agent may run *tool* on a registered MCP server.

        Calls ``POST /agents/me/mcp/authorize`` with the agent's own token.

        Args:
            server_id: The registered MCP server id (``mcp_…``), not its URL.
            tool: The tool name, at most 80 bytes in UTF-8, without
                ``/``, ``:``, ``#``, ``*`` and control characters.

        Returns:
            :class:`lumoauth.AgentMcpToolDecision`. A deny returns
            ``allowed=False`` and does not raise.

        Raises:
            LumoAuthValidationError: An argument is empty or malformed.
            LumoAuthApiError: Any other error, for example
                ``LumoAuthNotFoundError`` for an unknown server.
        """
        self.ensure_authenticated()

        try:
            decision = self._client.agents.authorize_mcp_tool(server_id, tool)
        except LumoAuthApiError as exc:
            _reraise_with_prefix(exc, "MCP tool authorization failed")

        logger.info(
            "authorize_mcp_tool(%s, %s) → allowed=%s",
            server_id,
            tool,
            decision.allowed,
        )
        return decision

    # =========================================================================
    # Token vault: tokens for outside APIs
    # =========================================================================

    def list_connections(self) -> list[dict[str, Any]]:
        """The token vault connections that this agent may use (no secrets).

        Calls ``GET /agents/me/connections`` with the agent's own token.

        Raises:
            LumoAuthApiError: If the request fails (subclasses ``RuntimeError``).
        """
        self.ensure_authenticated()
        try:
            connections = self._client.agents.list_connections()
        except LumoAuthApiError as exc:
            _reraise_with_prefix(exc, "Listing connections failed")
        logger.info("list_connections() → %d connection(s)", len(connections))
        return connections

    def get_connection_token(self, connection_id: str, *, user_id: str | None = None) -> ConnectionToken:
        """A live third-party access token from the token vault.

        Pass ``user_id`` (ID or e-mail address) for a user-delegated
        connection; leave it out for a machine connection. The token is
        never logged. See
        :meth:`lumoauth.resources.agents.AgentsResource.get_connection_token`
        for the errors; ``code`` keeps LumoAuth's code, such as
        ``grant_not_found`` or ``agent_not_allowed``.
        """
        self.ensure_authenticated()
        try:
            token = self._client.agents.get_connection_token(connection_id, user_id=user_id)
        except LumoAuthApiError as exc:
            _reraise_with_prefix(exc, "Token vault request failed")
        logger.info("get_connection_token(%s) → scopes=%s", connection_id, list(token.scopes))
        return token

    # =========================================================================
    # Generic API requests
    # =========================================================================

    def api_request(
        self,
        method: str,
        endpoint: str,
        *,
        data: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        timeout: int = 30,
        allowed_origins: Sequence[str] | None = None,
    ) -> requests.Response:
        """Make an authenticated API request.

        Automatically ensures a valid token before sending. The token goes to
        LumoAuth only, unless you list another origin in ``allowed_origins``.

        Args:
            method: HTTP verb (``GET``, ``POST``, ``PUT``, ``DELETE``, …).
            endpoint: A path (which is appended to ``base_url``) **or** a full URL.
                On a custom domain give the path without the
                ``/orgs/{org_id}`` segment. A path that carries the segment
                of the agent's own organization still works when ``org_id``
                is set: the segment is dropped.
            data: JSON request body.
            json: Alias for ``data`` (kept for keyword compatibility).
            params: Query-string parameters.
            timeout: Request timeout in seconds.
            allowed_origins: Other origins that may get the agent's token,
                such as ``["https://api.acme.com"]``: exact, with ``https``,
                or ``http`` on this machine. A redirect of such an API is
                not followed: the redirect answer is returned.
                Never build this list from the URL of the call. An agent
                with an API key sends the key to LumoAuth only, whatever
                the list holds.

        Returns:
            The :class:`requests.Response` object.

        Raises:
            LumoAuthConfigError: The URL has another origin. Nothing is sent.
            LumoAuthValidationError: ``allowed_origins`` holds a value that
                is not an origin.
        """
        if self._api_key and not _to_lumoauth(endpoint, self.base_url):
            # An access token expires within the hour. An API key does not,
            # so it never goes to a host that is not LumoAuth.
            raise LumoAuthConfigError(
                "An API-key agent sends its key only to LumoAuth. To call another API, get a token for it: "
                "require_user_authorization(), a JIT token or get_connection_token()."
            )
        check_destination(endpoint, self.base_url, allowed_origins)
        self.ensure_authenticated()

        body = json if json is not None else data
        return self._client._http.request(
            method,
            endpoint,
            json=body,
            params=params,
            timeout=timeout,
            allowed_origins=allowed_origins,
            raw=True,
        )

    # =========================================================================
    # Agent registration
    # =========================================================================

    def register(
        self,
        name: str,
        description: str | None = None,
        capabilities: list[str] | None = None,
        jwks_uri: str | None = None,
    ) -> dict[str, Any]:
        """Register this agent with LumoAuth.

        Creates or updates the agent record in the organization directory.
        The ``client_id`` / ``client_secret`` on this instance are used
        for identification.

        Args:
            name: Human-readable agent name (e.g. ``"Document Analyser"``).
            description: Optional description of the agent's purpose.
            capabilities: List of capability slugs the agent declares
                (e.g. ``["documents:read", "web:search"]``).
            jwks_uri: Optional HTTPS URL to the agent's public JWKS
                (required for AAuth / proof-of-possession flows).

        Returns:
            Registration response dict (includes ``agent_id``).

        Raises:
            LumoAuthApiError: If registration fails (subclasses ``RuntimeError``).
        """
        self.ensure_authenticated()

        try:
            data = self._client.agents.register(
                name,
                client_id=self.client_id,
                description=description,
                capabilities=capabilities,
                jwks_uri=jwks_uri,
            )
        except LumoAuthApiError as exc:
            _reraise_with_prefix(exc, "Agent registration failed")

        logger.info(
            "Agent registered: name=%s agent_id=%s",
            name,
            data.get("agent_id"),
        )
        return data

    # =========================================================================
    # MCP token exchange (RFC 8693)
    # =========================================================================

    def get_mcp_token(self, mcp_server_id: str) -> str | None:
        """Exchange the agent's token for one scoped to a secured MCP server.

        Uses the RFC 8693 Token Exchange grant type.

        The new token names exactly one MCP server. The server id is sent
        as the RFC 8707 ``resource`` parameter, so the token's ``aud`` is
        that MCP server. Pass the server's registered Resource URI. The
        token works only at that MCP server, and LumoAuth's own API rejects
        it. When the agent was created with ``dpop=``, the exchange carries
        a DPoP proof and the token is DPoP-bound: send it as
        ``Authorization: DPoP`` with a proof (see :meth:`dpop_headers`), or
        use :meth:`get_mcp_credential`, whose result builds those headers.

        Args:
            mcp_server_id: The MCP server's https URL, its RFC 8707 resource
                identifier (e.g. ``"https://mcp.example.com/mcp"``).

        Returns:
            An access token string, or *None* when the exchange fails.
            Returning *None* is deprecated: the failure is logged and a
            ``FutureWarning`` with the reason is issued, and a later major
            release will raise instead. Use :meth:`get_mcp_credential`
            (``.access_token``), which raises the typed error now.

        Raises:
            LumoAuthValidationError: *mcp_server_id* is not an absolute
                http(s) URL (a programming error, so it is not swallowed).
        """
        refuse_api_key_agent(self, "get_mcp_token()")
        validate_mcp_server_id(mcp_server_id)
        try:
            return self.get_mcp_credential(mcp_server_id).access_token
        except (LumoAuthApiError, LumoAuthConfigError) as exc:
            status = getattr(exc, "status_code", None)
            logger.error("Token exchange failed: HTTP %s — %s", status, exc)
            reason = f"HTTP {status} {exc.code}: {exc.message}" if status else f"{exc.code}: {exc.message}"
            warnings.warn(
                f"get_mcp_token() returned None because the token exchange failed ({reason}). "
                "Returning None is deprecated and a later major release will raise. "
                "Use get_mcp_credential(), which raises the error.",
                FutureWarning,
                stacklevel=2,
            )
            return None

    def get_mcp_credential(self, mcp_server_id: str) -> McpToken:
        """Like :meth:`get_mcp_token`, but returns an :class:`McpToken` and raises.

        The result carries ``token_type`` (``"Bearer"`` or ``"DPoP"``) and
        ``headers(method, url)``, which builds the ``Authorization`` header
        and, for a DPoP-bound token, a fresh ``DPoP`` proof with ``ath``::

            cred = agent.get_mcp_credential("https://mcp.example.com/mcp")
            requests.post(url, headers=cred.headers("POST", url), json=body)

        Raises:
            LumoAuthValidationError: *mcp_server_id* is not an absolute
                http(s) URL.
            LumoAuthApiError: LumoAuth refused the exchange, or the agent
                could not sign in.
        """
        refuse_api_key_agent(self, "get_mcp_credential()")
        validate_mcp_server_id(mcp_server_id)
        self.ensure_authenticated()

        logger.info("Exchanging token for MCP server %s", mcp_server_id)
        credential = self._client.mcp.exchange(
            mcp_server_id, subject_token=self._access_token, dpop=self.dpop
        )
        logger.info(
            "Token exchange successful for MCP server %s (token_type=%s)",
            mcp_server_id,
            credential.token_type,
        )
        return credential

    # =========================================================================
    # Workload Authorization Grant
    # =========================================================================

    def request_workload_grant(
        self,
        audience: str,
        *,
        scopes: list[str] | str | None = None,
    ) -> WorkloadGrant:
        """Ask LumoAuth for a grant that names this agent at another authorization server.

        The organization lists that server under Agents › Agent platforms
        and names the agents that get a grant for it. Present the grant at
        the server's token endpoint to get an access token there::

            grant = agent.request_workload_grant("https://auth.tickets.example")
            token = agent.redeem_workload_grant(
                grant,
                "https://tickets.example/mcp",
                token_endpoint="https://auth.tickets.example/oauth/token",
            )

        The agent signs in first when it holds no token. Use the token that
        :meth:`authenticate` gets without ``scopes``: LumoAuth refuses a
        scope-narrowed agent token here. A grant lives minutes and is used
        once, so request one each time a token is needed.

        Args:
            audience: The issuer identifier of the other authorization
                server, exactly as it is listed (a trailing slash counts).
            scopes: Some of the scopes listed for that server. Without it
                the grant carries all of them.

        Raises:
            LumoAuthValidationError: An empty *audience*.
            LumoAuthApiError: LumoAuth refused (``invalid_target``,
                ``invalid_scope``, ``invalid_grant``, ``budget_exceeded``), or
                the agent could not sign in.
        """
        refuse_api_key_agent(self, "request_workload_grant()")
        if not isinstance(audience, str) or not audience:
            raise LumoAuthValidationError(
                "audience is required: the issuer identifier of the authorization server"
            )
        self.ensure_authenticated()
        logger.info("Requesting a Workload Authorization Grant for %s", audience)
        return self._client.auth.request_workload_grant(
            self._access_token,
            audience,
            scopes=scopes,
            # A DPoP-bound agent token is accepted only with a proof of its key.
            dpop=self.dpop if self._token_type.lower() == "dpop" else None,
        )

    def redeem_workload_grant(
        self,
        assertion: WorkloadGrant | str,
        resource: str,
        *,
        scopes: list[str] | str | None = None,
        token_endpoint: str | None = None,
    ) -> dict[str, Any]:
        """Present a grant at a token endpoint and get an access token for *resource*.

        The same call as :meth:`lumoauth.resources.auth.AuthResource.redeem_workload_grant`.
        When the agent was created with ``dpop=``, the request carries a
        DPoP proof and the issued token is bound to the agent's key (check
        ``token_type`` in the answer, and send the token with
        :meth:`dpop_headers` when it is ``"DPoP"``).

        Args:
            assertion: The grant from :meth:`request_workload_grant`.
            resource: The one API or MCP server the token is for (RFC 8707).
            scopes: Narrows what the authorization server would give.
            token_endpoint: The token endpoint of the authorization server
                the grant is for. Without it, the token endpoint of this
                agent's own organization.

        Returns:
            The token response (``access_token``, ``token_type``,
            ``expires_in``, ``scope``). Never a refresh token.
        """
        return self._client.auth.redeem_workload_grant(
            assertion,
            resource,
            scopes=scopes,
            dpop=self.dpop,
            token_endpoint=token_endpoint,
        )

    # =========================================================================
    # DPoP helpers (RFC 9449)
    # =========================================================================

    def client_assertion(self) -> str:
        """A new ``private_key_jwt`` client assertion for this agent (single-use).

        Its ``aud`` is :attr:`issuer`, or ``{base_url}/orgs/{org_id}/api/v1``,
        or the bare domain on a custom domain.

        Raises:
            LumoAuthConfigError: The agent was created without ``private_key``.
        """
        if self.client_assertion_signer is None:
            raise LumoAuthConfigError(
                "This agent signs no client assertions: create it with private_key=..."
            )
        from lumoauth.client_assertion import issuer_for

        if not self.issuer and not self.org_id and not self.custom_domain:
            raise LumoAuthConfigError(
                "org_id (LUMOAUTH_ORG_ID) or issuer is needed to address a client assertion"
            )
        audience = self.issuer or issuer_for(self.base_url, self.org_id, self.custom_domain)
        return self.client_assertion_signer.create(self.client_id, audience)

    def dpop_proof(self, method: str, url: str, *, access_token: str | None = None) -> str:
        """A DPoP proof JWT for one request (``htm``/``htu``, plus ``ath`` with a token).

        Use it for endpoints the SDK does not wrap: pass the full request
        URL. The remembered ``DPoP-Nonce`` of that origin is included. For
        workload attestation, pass ``agent.dpop`` to
        :meth:`lumoauth.resources.agents.AgentsResource.attest` instead.

        Raises:
            LumoAuthConfigError: The agent was created without ``dpop=``.
        """
        return self._require_dpop().create_proof(method, url, access_token=access_token)

    def dpop_headers(
        self, method: str, url: str, *, access_token: str | None = None
    ) -> dict[str, str]:
        """``Authorization: DPoP <token>`` plus a ``DPoP`` proof for one request.

        Without ``access_token`` the agent's own token is used (after
        :meth:`ensure_authenticated`). Each call makes a new proof; call it
        once per request.

        Raises:
            LumoAuthConfigError: The agent was created without ``dpop=``.
        """
        if self._api_key:
            # The header would hold the key, which goes to LumoAuth only.
            raise LumoAuthConfigError(_NO_TOKEN_FOR_API_KEY)
        signer = self._require_dpop()
        token = access_token
        if token is None:
            self.ensure_authenticated()
            token = self._access_token
        return signer.headers(method, url, token)

    def _require_dpop(self) -> "DpopProofSigner":
        if self.dpop is None:
            raise LumoAuthConfigError(
                "DPoP is not enabled on this agent: create it with "
                "LumoAuthAgent(dpop=True) or dpop=DpopKey.from_pem(...)."
            )
        return self.dpop

    # -- private helpers ------------------------------------------------------

    def _provide_token(self) -> str | None:
        """Token provider for the internal client — refreshes transparently.

        It raises when the agent cannot sign in, so that no request of the
        agent goes out without a token.

        For an API-key agent the value is the key. Only the HTTP layer of
        the SDK calls this: it sends the key to LumoAuth's origin and refuses
        every other address.
        """
        if self._api_key:
            return self._api_key
        self.ensure_authenticated()
        if not self._access_token:
            raise LumoAuthConfigError("The agent holds no access token after the sign-in.")
        return self._access_token

    def _auth_headers(self) -> dict[str, str]:
        if self._api_key:
            raise LumoAuthConfigError(_NO_TOKEN_FOR_API_KEY)
        return {"Authorization": f"{self._token_type} {self._access_token}"}

    def __getstate__(self) -> Any:
        # A copy on disk or in a queue would hold the credential of the agent.
        raise TypeError("A LumoAuthAgent cannot be serialized: it holds the credential of the agent.")

    def __copy__(self) -> "LumoAuthAgent":
        # A shallow copy in this process, as before: it shares the session.
        clone = object.__new__(type(self))
        clone.__dict__.update(self.__dict__)
        return clone


def _coerce_assertion_signer(
    private_key: Union["ClientAssertionSigner", str, bytes, None], key_id: Optional[str]
) -> "ClientAssertionSigner | None":
    if private_key is None or private_key == "":
        return None
    from lumoauth.client_assertion import ClientAssertionSigner

    if isinstance(private_key, ClientAssertionSigner):
        return private_key
    if isinstance(private_key, (str, bytes)):
        return ClientAssertionSigner.from_pem(private_key, key_id=key_id)
    raise LumoAuthConfigError(
        "private_key must be a PEM string or a ClientAssertionSigner, "
        f"not {type(private_key).__name__}"
    )


def _coerce_dpop(
    value: Union["DpopProofSigner", "DpopKey", bool, None]
) -> "DpopProofSigner | None":
    if value is None or value is False:
        return None
    from lumoauth.dpop import DpopKey, DpopProofSigner

    if isinstance(value, DpopProofSigner):
        return value
    if isinstance(value, DpopKey):
        return DpopProofSigner(value)
    if value is True:
        return DpopProofSigner()
    raise LumoAuthConfigError(
        "dpop must be True, a DpopKey or a DpopProofSigner, "
        f"not {type(value).__name__}"
    )


def _reraise_with_prefix(exc: LumoAuthApiError, prefix: str) -> None:
    """Re-raise a typed API error with a human-readable prefix, in place."""
    exc.message = f"{prefix}: HTTP {exc.status_code} — {exc.message}"
    exc.args = (exc.message,)
    raise exc
