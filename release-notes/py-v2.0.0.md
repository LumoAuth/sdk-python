# LumoAuth Python SDK v2.0.0 (`py-v2.0.0`)

**Release Date:** December 16, 2026  
**Tag:** `py-v2.0.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `lumoauth` | `2.0.0` |

These notes cover every change since `py-v1.8.0`.

This is a major version because some existing calls now behave differently, and callers can see the difference:

- FastAPI sign-out with `end_session_on_logout=False` now revokes the refresh token.
- `require_access_token()` answers `503` instead of `401` when LumoAuth's signing keys cannot be read.
- `JITContext` and `DelegationChain` send DPoP-bound tokens with the DPoP scheme.
- The FastAPI login route refuses more `return_to` values.

No public name was removed or renamed. The version also matches the 2.0.0 releases of the other LumoAuth SDKs. Read [Upgrade Notes](#upgrade-notes) before you upgrade.

The Workload Authorization Grant calls need a LumoAuth server that issues these grants at `POST /orgs/{orgId}/api/v1/oauth/token`, as a token exchange with `requested_token_type=urn:ietf:params:oauth:token-type:wag`.

---

## Highlights & Fixes

### 1. Workload Authorization Grant (`LumoAuthAgent`, `client.auth`)

An agent can now get an access token from another authorization server, such as the one in front of a partner's API or MCP server. The agent needs no client registration and no secret there. LumoAuth signs a short-lived grant that names the agent. The other authorization server trusts your organization and exchanges the grant for an access token.

- **On the agent:**
  - `agent.request_workload_grant(audience, *, scopes=None)` asks LumoAuth for a grant for the authorization server `audience`. The agent signs in first when it holds no token.
  - `agent.redeem_workload_grant(grant, resource, *, scopes=None, token_endpoint=None)` presents the grant at that server and returns its token response.
- **On `client.auth` (`AuthResource`):**
  - `request_workload_grant(subject_token, audience, *, scopes=None, subject_token_type=ACCESS_TOKEN_TYPE, dpop=None)` takes the agent's access token as the credential of the call.
  - `redeem_workload_grant(assertion, resource, *, scopes=None, dpop=None, token_endpoint=None)` sends the grant to the organization's own token endpoint, or to `token_endpoint`.
  - Neither call sends client authentication, an API key or a bearer token.
- **New type `WorkloadGrant`** (`grant`, `expires_in`, `scope`, `audience`), exported from `lumoauth`. `grant` is left out of `repr`.
- **New constants in `lumoauth.resources.auth`:** `WORKLOAD_GRANT_TOKEN_TYPE`, `WORKLOAD_GRANT_ASSERTION_TYPE` (`oauth-wag+jwt`), `WORKLOAD_GRANT_PROFILE` and `JWT_BEARER_GRANT`.
- **DPoP:** an agent created with `dpop=` sends a DPoP proof with both calls. The issued token is bound to the agent's key when the other server supports DPoP. Check `token["token_type"]`, and send the token with `agent.dpop_headers()` when it is `"DPoP"`.
- **Checks before any request:**
  - `token_endpoint` must be an absolute `https://` URL with a lower-case scheme, without a fragment, user information, white space or control characters. `http://` is allowed only for `localhost`, `127.0.0.1` and `[::1]`.
  - A redirect from that endpoint is an error. The SDK never sends the grant a second time.
  - An answer without a grant of type `WORKLOAD_GRANT_TOKEN_TYPE` raises `LumoAuthValidationError`.
- **Refusals:** LumoAuth answers `invalid_target` when the authorization server is not listed or the agent is not named for it. It answers `invalid_scope` for a scope that is not listed. Both raise `LumoAuthApiError` with that `code`.

```python
from lumoauth import LumoAuthAgent

agent = LumoAuthAgent()

grant = agent.request_workload_grant("https://auth.tickets.example")
token = agent.redeem_workload_grant(
    grant,
    "https://tickets.example/mcp",
    token_endpoint="https://auth.tickets.example/oauth/token",
)
access_token = token["access_token"]
```

Before the first grant, an administrator of the organization does two things in the portal under **AI Agents → Agents → Agent platforms**:

- List the authorization server, with the agents that get a grant for it.
- Switch **Issue grants for your own agents** on.

A grant is valid for a few minutes and works once. The answer never holds a refresh token, so request a new grant when the access token expires. Use the agent's normal token: LumoAuth refuses a grant request that comes with a scope-narrowed agent token (`authenticate(scopes=[...])`).

When your organization accepts the agents of another platform, those agents redeem their grants at your token endpoint. With this SDK, that is `client.auth.redeem_workload_grant(grant, resource)` without `token_endpoint`.

See [Workload Authorization Grant](../README.md#workload-authorization-grant-tokens-at-another-authorization-server) in the README.

### 2. Verify an ID Token (`lumoauth.id_token`, `client.auth`)

`client.auth.exchange_code()` returns the `id_token` as LumoAuth sent it. You can now verify it before you read who signed in from it.

- **`client.auth.verify_id_token(token, *, client_id=None, nonce=None)`** verifies the token and returns `IdTokenClaims`. `client_id` defaults to the configured client. The SDK keeps one verifier, and its key cache, per client ID.
- **`IdTokenVerifier(issuer=None, *, client_id, custom_domain=None, jwks=None, fetch=None, clock_skew=60, verify_tls=True)`** and **`verify_id_token(token, *, client_id, nonce=None, ...)`** do the same without a client. `IdTokenClaims`, `IdTokenVerifier` and `verify_id_token` are exported from `lumoauth`.
- **What it checks:**
  - The signature, against the organization's keys, which it finds through the discovery document.
  - `alg`: RS256–RS512, PS256–PS512 or ES256–ES512 only. It refuses `none` and HMAC.
  - `typ`: `JWT` or absent. It refuses an access token (`at+jwt`) and a logout token (`logout+jwt`).
  - `iss`, `aud` (your client ID), `azp`, `exp`, `iat`, `nbf` and `sub`, with 60 seconds of clock leeway.
  - `nonce`, when you pass the value that you sent with the sign-in. An empty `nonce` raises `LumoAuthConfigError`, because it usually means a lost session.
- **`IdTokenClaims`:** `sub`, `iss`, `aud`, `exp`, `iat`, `nonce`, `azp`, `auth_time`, `acr`, `amr`, `sid`, and `claims` with the whole payload.
- **Error codes:** every refusal raises `LumoAuthTokenError` with a stable `code`:
  - `ID_TOKEN_MALFORMED`, `ID_TOKEN_WRONG_TYPE`, `ID_TOKEN_BAD_ALG`, `ID_TOKEN_BAD_SIGNATURE`
  - `ID_TOKEN_WRONG_ISSUER`, `ID_TOKEN_WRONG_AUDIENCE`, `ID_TOKEN_WRONG_AZP`, `ID_TOKEN_MISSING_CLAIM`
  - `ID_TOKEN_EXPIRED`, `ID_TOKEN_NOT_YET_VALID`, `ID_TOKEN_NONCE_MISMATCH`
  - `TOKEN_UNKNOWN_KEY` or `TOKEN_KEYS_UNAVAILABLE` from the key lookup

  The JavaScript SDK uses the same codes.

```python
tokens = client.auth.exchange_code(code, redirect_uri, client_id="client_…", code_verifier=verifier)
who = client.auth.verify_id_token(tokens["id_token"], nonce=session["nonce"])
who.sub, who.claims.get("email")
```

An ID token says who signed in to your application. It is not an access token: an API verifies access tokens with `verify_access_token()`. Verification needs the `verify` extra (`pip install "lumoauth[verify]"`).

### 3. DPoP-Bound Agents in JIT and Delegation (`JITContext`, `DelegationChain`, `client.delegation`)

`JITContext` and `DelegationChain` now work with an agent whose tokens are DPoP-bound (`LumoAuthAgent(dpop=...)`). Before, they sent these tokens as bearer tokens without a proof, so LumoAuth refused each call.

- **JIT requests:** `JITContext` sends a bound agent token or a bound delegated token with the `DPoP` scheme and a new proof for each request. This includes the first try of `call_with_escalation()`. A JIT token itself is still sent as a bearer token.
- **Token exchange:** `JITContext.delegate_on_behalf_of()` and `DelegationChain` send a proof of the agent's key with a bound actor token. LumoAuth binds the delegated token to the same key, and the requests made with it carry a proof too.
- **Sub-agents:** `DelegationChain.delegate_to_sub_agent()` sends no proof of this agent's key, because it would bind the sub-agent's token to that key.
- **`client.delegation.exchange()`** accepts `dpop=`, the signer of a DPoP-bound `actor_token`.
- The SDK picks the scheme from the agent's `token_type`, or from the `cnf.jkt` claim of the token. An agent without a `dpop` signer, and an opaque token, keep the bearer scheme.

### 4. Resource Servers Answer `503` While Keys Are Unreadable (`lumoauth.fastapi`, `LumoAuthTokenError`)

- **`require_access_token()`** now answers `503` `temporarily_unavailable` with `Cache-Control: no-store` when LumoAuth's signing keys cannot be read (`TOKEN_KEYS_UNAVAILABLE`). It accepts no token while that lasts, and logs the cause as a warning on `lumoauth.fastapi`. Before, it answered `401` with LumoAuth's address and the network error in the body.
- **`LumoAuthTokenError.www_authenticate`** no longer holds that cause either. For `TOKEN_KEYS_UNAVAILABLE` it says only that the access token cannot be checked right now. `exc.message` keeps the full cause for your log.

### 5. Security Fixes (`lumoauth.fastapi`)

- **Sign-out revokes the tokens:** FastAPI sign-out with `end_session_on_logout=False` now revokes the refresh token, and with it the access tokens of the sign-in. Before, it only cleared the local session, and the tokens stayed valid until they expired. The LumoAuth session in the browser still stays, so the next sign-in needs no password.
- **`return_to` as the browser reads it:** the login route refuses a `return_to` that contains a backslash, a tab, a line break or another control character, and uses the default page instead. Browsers read `/\evil.com` and `/<tab>/evil.com` as `//evil.com`, so a link to your login route could send the person to another site after the sign-in.

---

## Upgrade Notes

- **Expect tokens to stop working after a FastAPI sign-out with `end_session_on_logout=False`.** The route now revokes the refresh token and every access token of the sign-in. If you copied one of these tokens to another service, that copy stops working too. Tests that expect no revocation request on logout need updating.
- **Handle `503` from `require_access_token()`.** While LumoAuth's signing keys cannot be read, protected routes answer `503` `temporarily_unavailable` instead of `401`. A client that signs the user in again on every `401` should retry later on `503`. Monitoring that counts `401` answers will see `503` answers for this case.
- **Do not parse `www_authenticate` for the key-fetch cause.** For `TOKEN_KEYS_UNAVAILABLE`, read `exc.message` instead.
- **Check `JITContext` and `DelegationChain` calls with a DPoP agent.** These calls used to fail, and now go out with the `DPoP` scheme. A delegated token from such an agent is DPoP-bound: when you send it yourself, send a proof with it (`agent.dpop_headers()`).
- **Check redirect paths with a backslash or a control character.** The FastAPI login route now refuses them in `return_to` and uses the default page.
- **Verify ID tokens that came through a browser or another service.** `exchange_code()` still returns the `id_token` unverified. Call `client.auth.verify_id_token()` before you trust its claims.
- **Install the `verify` extra for ID token verification:** `pip install "lumoauth[verify]"`.
- No dependency changes in `pyproject.toml`. Only `version` changed.

---

## Documentation & Tests

- Updated `README.md`:
  - New guides: [Verify an ID token](../README.md#verify-an-id-token) and [Workload Authorization Grant](../README.md#workload-authorization-grant-tokens-at-another-authorization-server).
  - Updated the FastAPI sign-out text for refresh-token revocation, and the resource-server text and API table for the `503` answer.
  - Added the changes of this release under **Unreleased** in the changelog.
- Added 3 new test files: `test_id_token.py`, `test_jit_dpop.py` and `test_workload_grant.py`.
- Expanded `test_fastapi_resource.py` (the `503` answer without details) and `test_fastapi_signin.py` (revocation with `end_session_on_logout=False`, unsafe `return_to` values).
- The suite runs 1062 tests at `py-v2.0.0` with `cryptography`, `fastapi`, `itsdangerous` and `httpx` installed. All of them pass, and none is skipped. The route-drift tests need `server/openapi.json` (or `LUMO_OPENAPI_PATH`).
- Added the release notes for 1.8.0 to the repository (`release-notes/py-v1.8.0.md`).

---

## Commit Log (`py-v1.8.0..py-v2.0.0`)

- `27a892f` — `release: lumoauth@2.0.0`
- `3a7001a` — `feat: Implement ID token verification and enhance DPoP support`
- `9f80cae` — `feat: implement Workload Authorization Grant support with request and redeem methods`
- `28b9c45` — `feat: add release notes for LumoAuth Python SDK v1.8.0 with new features and updates`
