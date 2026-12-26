# LumoAuth Python SDK v3.0.0 (`py-v3.0.0`)

**Release Date:** December 25, 2026  
**Tag:** `py-v3.0.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `lumoauth` | `3.0.0` |

These notes cover every change since `py-v2.0.0`.

This is a major version. Several calls that returned a value for a failure now raise, and the SDK refuses some input that it accepted before. No public name was removed or renamed. The [Breaking Changes](#breaking-changes) section has the old and the new behavior of each call.

We recommend this version for every application, because it also contains [security fixes](#security-fixes).

---

## Before You Upgrade

Most applications need to look at these points only:

| If your code uses | Do this |
| :--- | :--- |
| `require_approval()` or `approvals.require()` | Catch `LumoAuthApprovalDeniedError` and `LumoAuthApprovalTimeoutError`. Pass `redeem=False` when `max_uses` is above 1 or another process runs the action. |
| `agent.authenticate()` or `jit.delegate_on_behalf_of()` | Catch the error where you handled `False`. |
| `agent.api_request()`, `DelegationChain.request()` or `SessionApiClient.request()` with a URL outside LumoAuth | List the origin in `allowed_origins`. |
| `JITContext.call_with_escalation()` | Pass `allowed_details` or `allow_details`, and `allowed_origins` for an API outside LumoAuth. |
| `require_access_token()` | Pass `audience`, or set `LUMOAUTH_AUDIENCE`. Read the reason of a 401 in the log, not in the answer. |
| The error code `token_refresh_failed` | Compare with `temporarily_unavailable`. |
| A base URL with `http://` that redirects to `https://` | Set the `https://` address. |
| Secrets that are read from a file | Remove the line break at the end. |

---

## Breaking Changes

### 1. Approvals return only after a person approved

`require_approval()` and `approvals.require()` returned an `ApprovalResult` for every outcome, so code that did not check `result.status` continued after a denial. Both calls now return only for an approval.

- A denial, or a status that the SDK does not know, raises `LumoAuthApprovalDeniedError`.
- An expired request, or a wait that ended first, raises `LumoAuthApprovalTimeoutError`.
- Both errors carry the last answer as `err.result`.
- `require_approval()` raises `LumoAuthApiError` or `LumoAuthNetworkError` for a failed call. It raised `requests.HTTPError` before.

```python
# Before
result = require_approval(agent, task_id="t-1", reason="Send the invoice", on_behalf_of="ada@acme.com")
if result.status != "approved":
    return
send_invoice()

# Now
try:
    require_approval(agent, task_id="t-1", reason="Send the invoice", on_behalf_of="ada@acme.com")
except (LumoAuthApprovalDeniedError, LumoAuthApprovalTimeoutError):
    return
send_invoice()
```

To get the outcome as a value, call `request_approval_and_wait(agent, ...)` and check `outcome.approved`.

### 2. An approval is redeemed before the call returns

After an approval, both calls make one more request, in which LumoAuth counts one use of the approval. They return only after LumoAuth counted it, and `result.redemption` holds the answer. The same approval therefore cannot run the action a second time.

When LumoAuth refuses the redemption, the call raises. `err.code` is then `grant_used`, `call_mismatch`, `amount_mismatch` or `grant_not_active`.

Pass `redeem=False` when an approval has `max_uses` above 1, or when another process runs the action. Then call `agent.approvals.redeem(approval.token, ...)` right before each run.

### 3. Failed sign-ins and exchanges raise

| Call | Before | Now |
| :--- | :--- | :--- |
| `agent.authenticate()`, `agent.ensure_authenticated()` | Returned `False` | Return `True`, or raise `LumoAuthAuthenticationError` or another `LumoAuthApiError` |
| `agent.get_mcp_credential()`, `agent.request_workload_grant()` | Raised `LumoAuthConfigError` after a failed sign-in | Raise the error of the sign-in, with `status_code` and `code` |
| `JITContext.delegate_on_behalf_of()` | Returned `False` | Returns `True`, or raises `LumoAuthApiError` |
| `agent.is_budget_exhausted()` | Ignored a malformed `exhausted` value | Raises `LumoAuthValidationError` for a budget that it cannot read |
| `LumoAuthAgent()` without a credential | Raised in the constructor | Raises `LumoAuthConfigError` at the first call that needs a token |

The constructor now loads a stored enrollment, which is why its error comes later. Call `agent.authenticate()` right after the constructor to get the error at start-up.

### 4. Permission helpers accept only the JSON value `true`

These helpers now return `True` only for `{"allowed": true}`. A string such as `"true"`, a number or a missing member gives `False`. A failed call still raises.

- `LumoAuthAgent.is_allowed()` and `client.agents.is_allowed()`
- `client.permissions.check()`, `check_any()` and `check_all()`
- `client.zanzibar.check()` and `client.abac.is_allowed()`

### 5. A token goes to another origin only when you list it

`agent.api_request()` now sends the agent's token to LumoAuth only. Any other origin raises `LumoAuthConfigError` before a request is sent, unless you list it.

```python
# Before
agent.api_request("GET", "https://api.acme.com/documents/1")

# Now
agent.api_request("GET", "https://api.acme.com/documents/1", allowed_origins=["https://api.acme.com"])
```

The same argument exists on `DelegationChain.request()`, `JITContext.call_with_escalation()` and `SessionApiClient.request()`.

- An entry is an exact origin with `https`. `http` works for `localhost`, `127.0.0.1` and `[::1]` only.
- The SDK does not follow a redirect of a listed origin. It returns the redirect answer.
- An API key goes to LumoAuth only, whatever the list holds.

### 6. `JITContext.call_with_escalation()` needs the permissions that you allow

The method requested every permission that a 403 answer named. It now requests only the permissions that you allow for this API.

```python
response = jit.call_with_escalation(
    "DELETE",
    "https://api.acme.com/invoices/42",
    allowed_details=[{"type": "invoices", "actions": ["delete"], "identifier": "42"}],
    allowed_origins=["https://api.acme.com"],
)
```

- You can pass a function `(details, origin) -> bool` as `allow_details` instead.
- Without either argument, a 403 answer that names a permission raises `LumoAuthConfigError`.
- When the API asks for more than you allow, the method returns the original 403 answer.
- The URL must use `https`, except on `localhost`, `127.0.0.1` and `[::1]`. The method follows no redirect.

### 7. `require_access_token()` needs an audience (`lumoauth.fastapi`)

The dependency takes `audience`, or reads `LUMOAUTH_AUDIENCE`. Without one, the application stops at start-up with `LumoAuthConfigError`. The earlier argument `resource=` still works.

```python
# Before
require_access_token(issuer="https://app.lumoauth.dev/orgs/acme/api/v1", resource="https://api.acme.com")

# Now, with LUMOAUTH_URL and LUMOAUTH_ORG_ID set
require_access_token(audience="https://api.acme.com")
```

- **401 answers:** the body is `{"detail": {"error": "invalid_token"}}`, also for a refused DPoP proof. The reason and its stable code are in the `lumoauth.fastapi` log at level `INFO`.
- **No token in the request:** the challenge is `WWW-Authenticate: Bearer`, or `DPoP` with `require_dpop=True`. It no longer names the resource.
- **Token type:** only the header `typ` value `at+jwt` is accepted, which is the value that LumoAuth issues.
- **Clock:** a `clock_skew` above 60 seconds raises `LumoAuthConfigError`.

### 8. FastAPI routes answer 502 or 503 with a fixed text

The sign-in routes and `Depends(lumo.access_token)` no longer pass LumoAuth's error text to the browser. The reason is in the `lumoauth.fastapi` log at level `WARNING`, and each of these answers carries `Cache-Control: no-store`.

| Case | Answer |
| :--- | :--- |
| LumoAuth could not answer (no connection, a timeout, a status 5xx or 429) | 503 `temporarily_unavailable` |
| LumoAuth refused the application's request or client credential | 502 `server_error` |
| `/callback` with a refused code | 400 `invalid_grant` |
| `Depends(lumo.access_token)` with a refused refresh token | 401 `token_expired` |

A session now stays when LumoAuth is only temporarily unavailable. The 503 answer of the refresh repeats LumoAuth's `Retry-After` value when it is a whole number of seconds. The code `token_refresh_failed` is replaced by `temporarily_unavailable`.

### 9. Stricter verification of tokens and proofs (`lumoauth.verify`)

- **Age of a DPoP proof:** at most 60 seconds, instead of 300. `proof_max_age=` allows up to 300, and a higher value raises `LumoAuthConfigError`.
- **`jti` of a DPoP proof:** 16 to 512 characters.
- **Replay cache:** only an answer of exactly `False` from `check_and_add()` accepts a proof. When your cache raises an error, the proof is refused with `DPOP_INVALID`.
- **Bound tokens:** a token with a binding that the SDK cannot check, such as a client certificate, raises `TOKEN_UNSUPPORTED_BINDING`.
- **Signing keys:** `JwksCache` reads the keys again after at most 600 seconds, instead of one hour. When that fails, the old keys stay usable until one hour after the last successful read. After that, the code is `TOKEN_KEYS_UNAVAILABLE`, and `require_access_token()` answers 503.
- **RSA keys:** the size must be 2048 to 8192 bits.

Clients that use this SDK's DPoP signers need no change.

### 10. Invalid input raises before a request is sent

- **Empty credential or subject:** an empty or blank value raises `LumoAuthConfigError` or `LumoAuthValidationError`. Leave the argument out, or pass `None`, when there is no value. This applies to `api_key`, access tokens, the answer of `token_provider`, `actor_token`, `initial_access_token`, `user_id`, `agent_id` and `on_behalf_of`.
- **Credential that cannot be sent:** a line break or another control character raises `LumoAuthConfigError`, and so does a key or token with a character outside ASCII. The message never contains the value.
- **Path parameters:** an empty value, `.` and `..` raise `LumoAuthValidationError`, and the message names the parameter.
- **Request addresses:** a value that is neither a full URL nor a path with a leading `/` raises `LumoAuthValidationError`.
- **MCP tool names and server IDs:** a control character raises `LumoAuthValidationError`. The limit of 80 now counts bytes of UTF-8 and applies to the server ID too.

### 11. Limits for redirects, sizes and time

- **Redirects:** a redirect to another origin raises `LumoAuthNetworkError`. A change from `http` to `https` is another origin. The SDK follows at most five redirects on the same origin.
- **Size:** an answer over 32 MiB raises `LumoAuthNetworkError`. The limit is 1 MiB for discovery documents, key sets and AAuth metadata.
- **Time:** the timeout now covers the body of the answer. Set a higher `timeout` for a large download.

---

## New Features

### 1. LumoAuth Guard: a check for every tool call (`lumoauth.guard`)

The Guard checks each tool call of your agent before the tool runs. It allows the call, asks a person, or blocks the call. The check uses the tool's name, description, label and arguments, together with the capabilities that LumoAuth grants the agent.

```bash
pip install "lumoauth[guard]"
python -m lumoauth.guard setup --url https://app.lumoauth.dev/orgs/acme/portal
```

```python
from lumoauth.guard import guard_tools

tools = guard_tools([get_weather, send_email, delete_customer])
```

`guard_tools()` takes plain functions and the tools of seven frameworks. Each framework has its own extra:

| Framework | Extra |
| :--- | :--- |
| LangGraph and LangChain | `langgraph` |
| OpenAI Agents SDK | `openai-agents` |
| Pydantic AI | `pydantic-ai` |
| CrewAI | `crewai` |
| Claude Agent SDK | `claude-agent-sdk` |
| Google ADK | `google-adk` |
| LlamaIndex | `llamaindex` |

- **Default preset:** tools that read are allowed, tools that write need approval, and destructive tools are blocked.
- **Exact approvals:** an approval is valid for one call with its arguments. Changed arguments are refused.
- **Suspension:** after you suspend the agent in LumoAuth, its next tool call is blocked within 60 seconds by default. Without an answer from LumoAuth, every call is blocked after 360 seconds by default.
- **Budgets:** `max_steps` and `timeout_seconds` of the agent's budget apply to each run.
- **Records:** set-up turns on a record of each tool call and says what it sends. A record has a digest of the arguments and never their values. Use `--no-receipts` to turn it off.
- **Errors:** a stopped call raises a subclass of `GuardError`, such as `ToolBlocked`, `ApprovalDenied` or `BudgetExceeded`.
- **Commands:** `setup`, `status`, `selftest`, `lock` and `unlock`.

The Guard is not a sandbox, and it does not detect injected text. It does not check a tool that you did not wrap. On Windows, it has no prompt in the terminal, so approve through LumoAuth or pass your own approver function.

See [LumoAuth Guard](../README.md#lumoauth-guard-check-every-tool-call-of-your-agent) in the README.

### 2. Enroll an agent by code, without a secret

```python
agent = LumoAuthAgent.enroll(["invoices:read"])
```

The first run creates a key pair on the machine and shows a link, a code and the fingerprint of the key. It then waits until a signed-in person approves in the portal. Later runs load the stored enrollment, and `LumoAuthAgent()` loads it too.

- The enrollment is stored below `LUMOAUTH_HOME` (default `~/.lumoauth`), with access for the current user only.
- The new constructor options `profile` and `home`, and the names `LUMOAUTH_AGENT_PROFILE` and `LUMOAUTH_HOME`, select the enrollment.
- `client.agents.start_enrollment()` and `poll_enrollment()` are for tools that show the code in their own interface.
- Enrollment needs `cryptography`: `pip install "lumoauth[dpop]"`.

### 3. Approvals and JIT grants for one exact call

```python
arguments = {"vendor": "INV-7741", "amount": "4500.00", "currency": "USD"}
require_approval(
    agent,
    task_id="wire-001",
    reason="Wire $4,500 to vendor INV-7741",
    call={"name": "send_wire", "arguments": arguments},
    on_behalf_of="ada@acme.com",
)
send_wire(**arguments)
```

- **`call=`** binds the approval to the name and the arguments. The SDK sends only their digest. `call_digest(name, arguments)` returns the same digest.
- **`approvals.redeem(token, ...)`** counts one use right before the action and returns an `ApprovalRedemption`.
- **`client.jit.redeem(token=..., call={...})`** does the same for the grant of a JIT token and returns a `JitRedemption`. Code beside the agent calls `agent.jit.redeem(grant_id=..., call={...})`.
- **`on_behalf_of`** is now optional. Without it, LumoAuth asks the owner of the agent.
- **`authorization_details=`** states the action as facts, and **`expires_in=`** sets the seconds that the request stays open.
- **`on_created=`** is called once before the wait starts, for example to show `approval_url`.
- **`ApprovalResult`** has the new members `approved`, `delivery`, `approval_url`, `max_uses`, `uses_remaining`, `redeemable_until`, `authorization_details` and `redemption`.
- **`sleep=`** and **`clock=`** replace the timers in tests.

The SDK never repeats a redemption by itself.

### 4. More ways to authorize an agent

- **API key:** `LumoAuthAgent(api_key="agk_…")`, or `LUMOAUTH_AGENT_API_KEY`, is for an agent with the API key identity type. It has no access token, so calls that exchange one raise `LumoAuthConfigError`.
- **Authorization by a user:** `agent.require_user_authorization({...}, login_hint="ada@acme.com")` asks a named user on another device. It returns a short-lived JIT token only after the approval. `start_user_authorization()` and `poll_user_authorization()` are the separate steps.
- **Parent task:** `jit.create_task(..., parent_task_id=...)` records a task below the task of the agent that handed the work over.

### 5. Transaction tokens and identity assertions

- **Transaction tokens:** `client.auth.request_transaction_token(subject_token, purpose=...)` exchanges the token of an incoming request. `verify_transaction_token(token, issuer=...)` checks the result in an internal service. Agents have `agent.request_transaction_token()`.
- **Identity assertions (ID-JAG):** `client.auth.request_identity_assertion(id_token, audience)` exchanges a user's ID token for an assertion for another application's authorization server. `client.auth.redeem_identity_assertion(assertion)` returns an access token for an assertion.

### 6. Records, usage and traces

- **Tool-call receipts:** `agent.report_tool_calls([...])` writes one audit entry for each tool call. A `ToolCallReceipt` has the tool's name, the decision and the outcome. It holds a digest of the arguments, never the arguments or the result.
- **Usage tracking:** `agent.track_usage(answer)` adds the token count of a model answer to a total that the SDK reports with later calls. It is off by default. Turn it on with `report_usage_automatically=True` or `LUMOAUTH_REPORT_USAGE=1`. The SDK never sends the text of a prompt or an answer.
- **Trace context:** every request to LumoAuth carries a W3C `traceparent` header. The value comes from the call, from `traceparent_provider=`, or from the current OpenTelemetry span. Otherwise the SDK starts a trace. An invalid `traceparent` argument is no longer sent.

### 7. More options for `require_access_token()`

- `base_url`, `org_id` and `custom_domain` give the issuer. They default to `LUMOAUTH_URL`, `LUMOAUTH_ORG_ID` and `LUMOAUTH_CUSTOM_DOMAIN`.
- `public_origin` is for the DPoP check behind a proxy.
- `resource_metadata` adds the address of your protected resource metadata to the challenge.
- `AccessTokenClaims` has the new members `roles` and `token`. The token is not part of `repr`.

### 8. Typed errors for limits

Both errors are subclasses of `LumoAuthRateLimitError`, so your existing `except` clauses still catch them.

- `LumoAuthLimitExceededError`: the request would pass a limit that the organization set. It has `limit` and `retry_after`.
- `LumoAuthTooManyPendingApprovalsError`: too many requests of the agent are pending. It has `scope`, `max_pending`, `pending` and `retry_after`.

---

## Security Fixes

- `DelegationChain` removes the delegated token of a session when the session gets another user.
- Credentials are no longer sent to another origin after a redirect. This protection includes `client.api` with an older release of `lumoauth-api-client`.
- Entries in `~/.netrc` and the `auth` of a `requests` session no longer replace the SDK's credential. Proxies from the environment still work.
- `McpToken`, `WorkloadAttestation` and `LumoAuthFastAPI` no longer show secrets in their `repr`.
- `@require_capability` runs the method only after `has_capability()` returned the boolean `True`.
- `JitTokenClaims.covers()` returns `False` for an empty `identifier` and for malformed values.
- `AAuthClient.signed_request()` and the AAuth token calls follow no redirect.
- The verifier refuses numbers that are not finite in every claim. It also compares the key of a DPoP proof with the token before it checks the signature.

## Other Fixes

- `DelegationChain` replaces an expired delegated token. The new token has the scopes and the `resource` of the earlier `exchange()`.
- `require_access_token()` answers 401 for a malformed token, and the login route answers 400 for an invalid `max_age`. Both answered 500 before.
- `JITContext.call()` and the retry of `call_with_escalation()` send a DPoP proof when the JIT token is bound to the agent's key.
- `JITContext.get_token()` raises `LumoAuthApprovalDeniedError`, without a request, for a JIT request that ended without an approval in this context.
- `JITContext.call_with_escalation()` returns the original 403 answer when it cannot read the `Insufficient-Authorization-Details` header. It raised `ValueError` before.
- `JITContext.get_token()`, `client.auth.poll_device_token()` and `poll_backchannel_token()` raise `LumoAuthValidationError` for a successful answer without an access token.
- The FastAPI refresh no longer reuses an answer that it could not read.

---

## Changed Environment Names

Every environment name now starts with `LUMOAUTH_`. The earlier names still work when the new name is unset or empty.

| New name | Earlier name |
| :--- | :--- |
| `LUMOAUTH_ORG_ID` | `LUMO_ORG_ID` |
| `LUMOAUTH_CLIENT_ID` | `LUMO_CLIENT_ID` |
| `LUMOAUTH_CLIENT_SECRET` | `LUMO_CLIENT_SECRET` |
| `LUMOAUTH_AGENT_CLIENT_ID` | `AGENT_CLIENT_ID` |
| `LUMOAUTH_AGENT_CLIENT_SECRET` | `AGENT_CLIENT_SECRET` |
| `LUMOAUTH_AGENT_PRIVATE_KEY` | `AGENT_PRIVATE_KEY` |
| `LUMOAUTH_AGENT_KEY_ID` | `AGENT_KEY_ID` |

When both names have different values, the SDK uses the new name and logs one warning on `lumoauth.env`. The warning never contains a value.

## Dependencies

The only required dependency is still `requests>=2.25.0`. The new extras are `guard`, `langgraph`, `openai-agents`, `pydantic-ai`, `crewai`, `claude-agent-sdk`, `google-adk` and `llamaindex`.

---

## Documentation & Tests

- Updated `README.md` with guides for the Guard, enrollment by code, transaction tokens and identity assertions, and with the standard environment names.
- Updated `examples/langgraph-approval`. It reads the approver from the first argument or from `APPROVER_EMAIL`, and it handles the errors that `require_approval()` raises.
- The main suite runs 2960 tests at `py-v3.0.0`. Another 527 tests run the Guard with the seven frameworks. All of them pass, and none is skipped.

---

## Commit Log (`py-v2.0.0..py-v3.0.0`)

- `e554746` — `release: lumoauth@3.0.0`
- `17afbd6` — `refactor: Simplify tool names test by using load_vector for JSON data`
- `919f4c4` — `Enhance API request handling and validation in tests`
- `ad014a1` — `Add comprehensive tests for tool names, trace context, transaction tokens, and usage tracking`
- `0ee9b95` — `feat: Add release notes for LumoAuth Python SDK v2.0.0 with major updates and changes`
