# LumoAuth Python SDK v1.8.0 (`py-v1.8.0`)

**Release Date:** November 28, 2026  
**Tag:** `py-v1.8.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `lumoauth` | `1.8.0` |

The new OAuth, CIBA, dynamic registration, workload attestation and token vault calls need a LumoAuth server that serves these endpoints:

- `POST /orgs/{orgId}/api/v1/oauth/par`
- `POST /orgs/{orgId}/api/v1/oauth/device_authorization`
- `POST /orgs/{orgId}/api/v1/oauth/bc-authorize`
- `POST /orgs/{orgId}/api/v1/oauth/introspect`
- `POST /orgs/{orgId}/api/v1/connect/register` and `GET /orgs/{orgId}/api/v1/connect/register/{clientId}`
- `POST /orgs/{orgId}/api/v1/agents/{agentId}/attest`
- `GET /orgs/{orgId}/api/v1/agents/me/connections` and `POST /orgs/{orgId}/api/v1/agents/me/connections/{connectionId}/token`

---

## Highlights & New Features

### 1. Rich Authorization Requests (`authorization_details`, RFC 9396) (`lumoauth`, `lumoauth.fastapi`)

A scope names a broad kind of access. Authorization details describe one exact action, such as paying one order. The SDK now accepts `authorization_details` across the OAuth flows and the FastAPI router.

- **Where you pass it:** `authorization_url()`, `push_authorization_request()`, `device_authorization()`, `backchannel_authorize()`, `create_request_object()`, and `lumo_auth_router()` / `LumoAuthFastAPI` (`authorization_details=` as a list or a callable per sign-in).
- **Shape validation:** `lumoauth.authorization_details.check_authorization_details()` checks that the value is a non-empty list of objects, each with a non-empty `type`. In a JAR request object, the list is written as a JSON array claim; elsewhere it is sent as a JSON string.
- **Granted details:** `TokenIntrospection.authorization_details` and `AccessTokenClaims.authorization_details` expose what LumoAuth granted. Token responses keep `authorization_details`, and the FastAPI router keeps it in the session.
- **Narrowing on redemption or refresh:** `exchange_code()`, `refresh_token()`, `poll_device_token()` and `poll_backchannel_token()` accept `authorization_details` to ask for a subset of the grant (`[]` asks for none).

```python
url = client.auth.authorization_url(
    redirect_uri="https://app.example.com/callback",
    authorization_details=[
        {"type": "payment_initiation", "actions": ["initiate"], "identifier": "order-4711"},
    ],
)
```

### 2. Confidential OAuth 2.0 Flows, PAR, JAR, JARM and Client Attestation (`client.auth`, `lumoauth.jar`, `lumoauth.jarm`, `lumoauth.client_attestation`)

`client.auth` now covers the full set of LumoAuth application OAuth 2.0 and FAPI 2.0 flows. The `client_id` and `client_secret` on `LumoAuth` (or `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET`) serve as defaults for these application calls.

- **Token introspection (RFC 7662):** `client.auth.introspect()` returns `TokenIntrospection` (`active`, `scope`, `scopes`, `client_id`, `sub`, `username`, `token_type`, `exp`, `iat`, `nbf`, `iss`, `aud`, `audiences`, `jti`, `act`, `authorization_details`, `raw`). An inactive token is a result (`active=False`), not an error.
- **Client credentials and application token exchange:** `client.auth.client_credentials()` accepts `resource` (RFC 8707) to set the token's `aud`, plus `client_assertion` (a JWT, `ClientAssertionSigner`, or callable) and `client_attestation`. `client.auth.token_exchange()` now authenticates confidential applications via `client_id` + `client_secret` (HTTP Basic or `client_auth_method="client_secret_post"`), `client_assertion`, or `client_attestation`.
- **Pushed authorization requests (RFC 9126):** `client.auth.push_authorization_request()` returns `PushedAuthorizationRequest(request_uri, expires_in, raw)`. `authorization_url(request_uri=...)` builds the redirect URL with only `client_id` and `request_uri`, and now defaults `client_id` to the configured client ID.
- **Signed requests and responses (JAR, RFC 9101 and JARM):**
  - `client.auth.create_request_object()` (and `lumoauth.jar.create_request_object()`) signs authorization parameters into a JWT (`typ: oauth-authz-req+jwt`) with RS256–RS512, PS256–PS512 or ES256–ES512.
  - `client.auth.verify_authorization_response()` (also `verify_authorization_response()` and `AuthorizationResponseVerifier`, exported from `lumoauth`) verifies JARM responses against the organization's cached JWKS and returns `AuthorizationResponse(code, state, iss, error, error_description, params, claims, ok)`. Rejected responses raise `LumoAuthTokenError` with `RESPONSE_*` codes.
- **Client attestation (`attest_jwt_client_auth`):** `ClientAttestation(attestation, instance_key)` signs a new proof of possession (`typ: oauth-client-attestation-pop+jwt`) per request. Every authenticating call on `client.auth` accepts `client_attestation=`. `client.auth.client_attestation_headers()` builds the header pair for custom requests.
- **Device sign-in (RFC 8628) and OpenID CIBA (poll mode):**
  - `client.auth.device_authorization()` returns `DeviceAuthorization`, and `poll_device_token()` polls until tokens arrive.
  - `client.auth.backchannel_authorize()` returns `BackchannelAuthorization`, and `poll_backchannel_token()` polls with the CIBA grant.
  - Both polling helpers wait `interval` seconds, add 5 seconds on `slow_down`, respect `cancel`, and raise `LumoAuthApprovalDeniedError` on `access_denied` or `LumoAuthApprovalTimeoutError` on `expired_token` or timeout.
- **Dynamic client registration (RFC 7591 / 7592):** `client.auth.register_client()` returns `ClientRegistration` (with `client_secret` and `registration_access_token` omitted from `repr`), and `get_client_configuration()` reads back the stored metadata.
- **Fresh assertions on `use_dpop_nonce` retries:** every call that retries a `use_dpop_nonce` challenge now signs a new client assertion or attestation proof, so the spent `jti` is never reused. This covers `LumoAuthAgent.authenticate()`, `client_credentials()`, `token_exchange()`, `exchange_code()`, `refresh_token()`, `push_authorization_request()` and the polling calls. `client.auth.userinfo()` also accepts `dpop=`, and `revoke()` accepts `client_assertion` and `client_attestation`.

```python
from lumoauth import ClientAssertionSigner, DpopProofSigner, LumoAuth

key = ClientAssertionSigner.from_pem(open("app-key.pem").read(), key_id="app-key-1", alg="PS256")
client = LumoAuth(org_id="acme-corp", client_id="client_…")
dpop = DpopProofSigner()

req = client.auth.create_request_object(
    {
        "redirect_uri": "https://app.example.com/callback",
        "scope": "openid profile",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "response_mode": "query.jwt",
    },
    key=key,
)
pushed = client.auth.push_authorization_request({"request": req}, client_assertion=key, dpop=dpop)
```

### 3. FastAPI Sign-Out, Token Refresh, Step-Up and FAPI 2.0 (`lumoauth.fastapi`)

- **RP-initiated sign-out and logout CSRF protection:** `/auth/logout` now revokes the refresh token and redirects through LumoAuth's end-session endpoint with `id_token_hint` (pass `end_session_on_logout=False` to clear only the local session). Relative `post_logout_redirect` values are resolved against the request origin. To block cross-site sign-out:
  - `GET` signs out at once only with `Sec-Fetch-Site: same-origin` or `none`; any other `GET` renders an uncached, unframeable confirmation page with a **Sign out** button that posts to the route.
  - `POST` requires `Origin` matching the app's origin (or `Sec-Fetch-Site: same-origin` when `Origin` is absent or `null`), or an origin listed in `logout_allowed_origins`. Other `POST` requests receive `403`.
  - New `client.auth.end_session_url()` and `LumoAuthFastAPI.end_session_url()` build the end-session URL for custom routes.
- **Session refresh and API client dependencies:** `LumoAuthFastAPI.router()` builds the router from a shared config object. `Depends(lumo.access_token)` returns the user's access token and refreshes it automatically when less than 60 seconds remain (deduplicated per refresh token in-process). `Depends(lumo.api_client)` returns a `SessionApiClient` that calls your APIs with the user's token, signing a new DPoP proof per request and retrying `use_dpop_nonce` once.
- **Step-up and targeted sign-in parameters:** `/auth/login` now forwards a validated allow-list of query parameters (`acr_values`, `max_age`, `resource`, `login_hint`, `prompt`) to LumoAuth, answering `400 invalid_request` for malformed values.
- **PAR, JARM and FAPI 2.0 in the router:** `lumo_auth_router()` and `LumoAuthFastAPI` now accept `use_par`, `response_mode` (`"query.jwt"` or `"jwt"`), `client_assertion`, `client_attestation`, `request_object_key`, `dpop`, `logout_allowed_origins` and `authorization_details`. Unsafe combinations (such as `client_secret` next to a key, single-use assertions, or `request_object_key` without `use_par`) are rejected at setup time.
- **Session cookie hygiene:** the session drops `token_type`, keeps `expires_at`, keeps `id_token` across refreshes when needed for sign-out, and logs a warning on `lumoauth.fastapi` if Starlette's session cookie exceeds 4096 bytes.

### 4. Token Vault, Workload Attestation, JIT Verification and Agent Updates (`lumoauth.agent`, `lumoauth.verify`, `client.agents`)

- **Token vault (`ConnectionToken`):** `LumoAuthAgent.list_connections()` and `get_connection_token(connection_id, *, user_id=None)` (also on `client.agents`) fetch live third-party tokens (Google, GitHub, Slack, and others) for machine connections or user-delegated grants. `ConnectionToken` omits `access_token` from `repr`, and refresh tokens never leave LumoAuth.
- **Workload attestation (`WorkloadAttestation`):** `client.agents.attest(agent_id, attestation_token, *, scopes=None, dpop=None)` exchanges a platform OIDC token (GitHub Actions, AWS, Azure, Google Cloud, Kubernetes, SPIFFE) for a short-lived agent access token without client credentials. Pass `attestation_token` as a callable when using `dpop` so that a `use_dpop_nonce` retry fetches a fresh OIDC token.
- **Local JIT token verification (`verify_jit_token()`, `JitTokenVerifier`, `JitTokenClaims`):** verifies JIT tokens locally against the organization's cached JWKS (`typ: JWT`, `alg`, `iss`, `aud` equal to the organization slug, `jit: true`, timestamps, and `permissions.authorization_details`). With `caller`, it also confirms that the approval belongs to the same subject and agent. `JitTokenClaims.covers()` evaluates RFC 9396 matching (`type`, `actions`, `locations`, `identifier`, including `*`). Failures raise `LumoAuthTokenError` with `JIT_TOKEN_INVALID` or `JIT_TOKEN_NOT_FOR_CALLER`.
- **Distributed tracing on Ask calls:** `LumoAuthAgent.ask()`, `is_allowed()` and `client.agents.ask()` accept `traceparent=` and forward the W3C header so that audit entries record your trace ID.
- **`agent.get_mcp_token()` deprecation warning:** when an MCP token exchange fails, `get_mcp_token()` still returns `None` for backwards compatibility, but now logs the error and emits a `FutureWarning`. Prefer `get_mcp_credential()`, which raises typed errors.

```python
from lumoauth import LumoAuthAgent, verify_jit_token

agent = LumoAuthAgent()
token = agent.get_connection_token("conn_1f3a9c2b7d8e4a5f6b0c1d2e", user_id="ada@acme.com")

# On a resource server:
approval = verify_jit_token(jit_token, issuer="https://app.lumoauth.dev/orgs/acme-corp/api/v1", caller=claims)
allowed = approval.covers("file_access", actions=["read"], identifier="report_2024.pdf")
```

### 5. Delegation Consent Redesign and Depth Limit (`DelegationChain`, `client.delegation`)

A person consents to an **application** of the organization, never to the agent itself.

- **Application credentials on `DelegationChain`:** `DelegationChain(agent, *, redirect_uri=None, app_client_id=None, app_client_secret=None)` now takes the application's credentials for consent, code redemption and user-token refresh. Calling consent without `app_client_id` falls back to the old path with a `FutureWarning`.
- **PKCE and state verification:** `get_consent_url(session_id, scopes=None, state=None, *, offline_access=False)` sends PKCE S256, a random `state` and `openid` (plus `offline_access` when requested). `handle_consent_callback(session_id, authorization_code, *, state=None)` checks `state` and redeems the code as the application. `client.delegation.consent_url()` now accepts `code_challenge`, and `exchange_code()` accepts `code_verifier`.
- **Server-side revocation:** `chain.revoke(session_id)` revokes the user's refresh token as the application and returns `True`. Without `app_client_id` or a refresh token, it clears only local state, logs a warning and returns `False`.
- **Delegation depth moves to 5:** `MAX_DELEGATION_DEPTH` increases from `3` to `5`. A deeper exchange raises `LumoAuthApiError` (400 `invalid_request`).

### 6. Error Taxonomy, Poppy `503` Relay and PyPI Trusted Publishing (`lumoauth.errors`, `lumoauth.fastapi`)

- **Body-code error mapping:** four response body codes now determine the exception class regardless of HTTP status, keeping the real `status_code`:
  - `invalid_client` → `LumoAuthAuthenticationError`
  - `unauthorized_client`, `access_denied` → `LumoAuthPermissionDeniedError` (device and CIBA polls still raise `LumoAuthApprovalDeniedError` on `access_denied`)
  - `budget_exceeded` → `LumoAuthBudgetExceededError`
- **`LumoAuthBudgetExceededError` extends `LumoAuthRateLimitError`:** a `429` with `budget_exceeded` now raises `LumoAuthBudgetExceededError` with `status_code=429` and `retry_after`, while `except LumoAuthRateLimitError` still catches it.
- **HTTP-date `Retry-After` parsing:** `retry_after` on `429` errors now parses both numeric seconds and RFC 9110 HTTP dates.
- **FastAPI `LumoAuthPoppy` returns `503` on verification failures:** `poppy.session()` now raises `PoppyUnavailable` (a subclass of `PoppyRefusal`) when LumoAuth is unreachable, the Personal Agent Protocol is off (`404`), or the app's credentials are rejected. The route answers `503` `temporarily_unavailable` with `Cache-Control: no-store` instead of `500`, and logs a warning on `lumoauth.fastapi`. Exported `PoppyUnavailable` and `poppy_unavailable_response()` from `lumoauth.fastapi`.
- **PyPI Trusted Publishing:** added `.github/workflows/release.yml`, `.github/release/check_dist.py` and hash-pinned build requirements for releasing from GitHub Actions with PEP 740 provenance attestations, and updated `Repository` in `pyproject.toml` to `https://github.com/LumoAuth/sdk-python`.

---

## Upgrade Notes

- **Update FastAPI `/auth/logout` callers and tests for logout CSRF protection.** Same-origin browser links and forms keep working. A `GET` without `Sec-Fetch-Site: same-origin` or `none` now receives a confirmation page instead of signing out immediately, and a `POST` without a matching `Origin` or `Sec-Fetch-Site: same-origin` returns `403`. Add other trusted origins via `logout_allowed_origins=`, and run uvicorn with `--proxy-headers` behind a TLS-terminating proxy.
- **Register the absolute `post_logout_redirect` URL for FastAPI.** `/auth/logout` now ends the LumoAuth session by default and resolves relative paths such as `"/"` against the request origin. Register that absolute URL under **Logout** on the OAuth client, or pass `end_session_on_logout=False` to keep the 1.7.0 behavior. Custom logout routes reading `session["__lumoauth"]["tokens"]["id_token"]` continue to work unless `end_session_on_logout=False`.
- **Pass `app_client_id` (and `app_client_secret` for confidential apps) to `DelegationChain`.** Omitting `app_client_id` now emits a `FutureWarning` and sends the agent's client ID, which LumoAuth rejects. Note that `chain.revoke()` now returns `False` when no server-side revocation could run (earlier releases always returned `True`).
- **Update FastAPI Poppy error expectations.** `poppy.session()` now answers `503` `temporarily_unavailable` when LumoAuth cannot verify a request, rather than `500`. Make sure `poppy.install(app)` is called so both `PoppyRefusal` and `PoppyUnavailable` are handled.
- **Check `LumoAuthBudgetExceededError` before `LumoAuthRateLimitError`.** Because `LumoAuthBudgetExceededError` now subclasses `LumoAuthRateLimitError`, put the budget handler first when handling them differently.
- **Review `except LumoAuthApiError` blocks around OAuth calls.** `400` responses with `unauthorized_client` or `access_denied` now raise `LumoAuthPermissionDeniedError`, and `invalid_client` raises `LumoAuthAuthenticationError` on any status.
- **Prefer `agent.get_mcp_credential()` over `agent.get_mcp_token()`.** `get_mcp_token()` now emits a `FutureWarning` when returning `None` on failure.
- **Check `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET`.** `client.auth` application methods (`introspect`, `push_authorization_request`, device and CIBA flows) now default to these values when no `client_id` is passed.
- **Install the `verify` extra for JAR, JARM, client attestation and JIT verification:** `pip install "lumoauth[verify]"` (or `pip install "lumoauth[fastapi,verify]"` when using `response_mode="query.jwt"` or FAPI 2.0 in FastAPI).
- No runtime dependency changes in `pyproject.toml`.

---

## Documentation & Tests

- Updated `README.md`:
  - New guides for OAuth client authentication, introspection, device sign-in, PAR, `authorization_details`, CIBA, dynamic registration, JAR, JARM and client attestation.
  - New agent guides for the token vault, workload attestation and verifying JIT tokens.
  - Updated the FastAPI section with RP-initiated sign-out, logout CSRF protection, `LumoAuthFastAPI.access_token`, `SessionApiClient`, step-up parameters, PAR, JARM, FAPI 2.0, session cookie limits and Poppy `503` handling.
  - Updated the configuration, API reference, error hierarchy and troubleshooting tables.
- Added 17 new test files: `test_attest.py`, `test_authorization_details.py`, `test_ciba.py`, `test_client_attestation.py`, `test_client_registration.py`, `test_device_flow.py`, `test_fastapi_fapi.py`, `test_fastapi_signin.py`, `test_fastapi_signout.py`, `test_introspection.py`, `test_jar.py`, `test_jarm.py`, `test_nonce_retry_resigns.py`, `test_par.py`, `test_token_exchange_auth.py`, `test_token_vault.py`, and `test_verify_jit.py`.
- Expanded `test_agent_compat.py`, `test_contract.py`, `test_custom_domain.py`, `test_dpop.py`, `test_errors.py`, and `test_fastapi_poppy.py`.
- The suite runs 977 tests with the `aauth`, `fastapi` and `dev` extras and `httpx`. All of them pass, and none is skipped.
- Added the release notes for 1.7.0 to the repository (`release-notes/py-v1.7.0.md`).

---

## Commit Log (`py-v1.7.0..py-v1.8.0`)

- `7ba02a7` — `release: lumoauth@1.8.0`
- `e72efec` — `Implement RFC 9396 authorization details support`
- `77e35c8` — `Add comprehensive tests for LumoAuth features including JARM, PAR, and nonce handling`
- `053187b` — `Add comprehensive tests for error handling, token exchange, and JIT verification`
- `0633df7` — `Merge branch 'main' of github-lumo:LumoAuth/sdk-python`
- `f863494` — `feat: add release notes for LumoAuth Python SDK v1.7.0 with new features and updates`
- `2f28539` — `Merge pull request #7 from LumoAuth/release/python-1.7.0`
