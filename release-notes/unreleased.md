# LumoAuth Python SDK: unreleased changes

These changes are in the repository and not yet in a published version. They move
into the notes of the next release.

## Changes since version 3.0.0

The sections after this one are part of version 3.0.0.

- **`LumoAuthAgent.token_for_user()`: an agent acts for a user of your identity provider.** The
  call exchanges the user's token of an outside issuer, which the organization registered, for a
  LumoAuth access token (RFC 8693). The agent authenticates with its own access token, as in the
  on-behalf-of exchange. The result is a `UserToken` with `access_token`, `token_type`,
  `expires_in`, `scope`, `issued_token_type` and `headers(method, url)`. See "Act for a user of
  your identity provider" in the README.
- **`AccessTokenClaims.subject_origin`.** A verified token for such a user has the claim
  `subject_origin` as a `SubjectOrigin` with `iss` and `sub`: the issuer and the subject at your
  identity provider. `is_external_user` is `True` for it. Every other token has `None`.
- **`client.delegation.exchange()` takes `subject_token_type`.** The default is the type of a
  LumoAuth access token, as before.
- **Guard adapters have two support levels.** The adapter for LangChain and LangGraph is the
  supported one: its tests run in CI before every release, and the reference application
  `examples/starters/langgraph-agent` uses it. The adapters for the Claude Agent SDK, CrewAI,
  Google ADK, LlamaIndex, the OpenAI Agents SDK and Pydantic AI are experimental. Their code did
  not change.
- **Approvals: the default wait lasts longer than the request stays open.** This holds for `approvals.require()`, `request_and_wait()`, `require_approval()` and
  `request_approval_and_wait()`. The wait is
  now the `expires_in` of the request plus 5 seconds, and 125 seconds without one. It was 90
  seconds, so an approval in the last 30 seconds of a default request was never read. A time
  that you set yourself does not change.
- **`AAuthClient.sign_request()` covers the query string.** The signature of a request whose URL has a
  query left out `@query`, and a server that follows the AAuth profile refused it. The signature
  of a URL without a query is the same as before.
- **`JITContext.list_pending_requests()` and `evaluate_task()` take `user_token`**, the access token of a
  reviewer with `jit:approve`. Without it they raise `LumoAuthConfigError` and send nothing: they sent
  the credential of the agent, and LumoAuth always answered `401`. `jit.pending()` and
  `jit.evaluate_task()` of the client take `user_token` too.
- **A `LICENSE` file.** The repository and the source distribution now hold the text of the Apache
  License 2.0, the license that `pyproject.toml` and the README name. The license did not change.
- **The tests run on every push.** The workflow `.github/workflows/test.yml` runs the suite for every
  push and every pull request, on Python 3.9, 3.10, 3.11, 3.12 and 3.13. On Python 3.9 it installs
  no `langgraph` extra, because LangChain 1 and LangGraph 1 need Python 3.10.

## Breaking changes

The next release is a major version. Each change below has one migration line.

### `require_approval()` and `approvals.require()` return only an approval

Both calls returned an `ApprovalResult` for every outcome, and after a timeout the
status was `pending`. Code that did not check `result.status` went on after a
denial. They now return only when a person approved, and they raise in every
other case. A denial and a status that the SDK does not know raise
`LumoAuthApprovalDeniedError`. An expiry and a wait that ended raise
`LumoAuthApprovalTimeoutError`. Both errors carry the last answer as `err.result`.

- Before: `result = require_approval(agent, ...)`, then `if result.status != "approved": ...`.
- Now: `approval = require_approval(agent, ...)` returns only after an approval. Catch
  `LumoAuthApprovalDeniedError` and `LumoAuthApprovalTimeoutError`, or call
  `request_approval_and_wait(agent, ...)` and check `outcome.approved`.

`require_approval()` now raises the SDK's error classes for a failed call, as
`approvals.require()` does.

- Before: an error answer raised `requests.HTTPError`.
- Now: it raises `LumoAuthApiError` or one of its subclasses, and
  `LumoAuthNetworkError` when LumoAuth cannot be reached.

### `require_approval()` and `approvals.require()` redeem one use before they return

The status `approved` keeps its value, so a second process with the same
approval token could run the action again. After an approval, both calls now
ask LumoAuth to count one use (`approvals.redeem()`), and they return only
after LumoAuth counted it. `result.redemption` holds the answer. A refused or
failed redemption raises, and the action does not run.

- Before: `approval = require_approval(agent, ...)` returned right after the
  approval, with two requests to LumoAuth or more.
- Now: the call makes one more request, the redemption, and it raises when
  LumoAuth refuses it (`err.code` is `grant_used`, `call_mismatch`,
  `amount_mismatch` or `grant_not_active`). For an approval with `max_uses`
  above 1, and for an action that another process runs, pass `redeem=False`
  and call `agent.approvals.redeem(approval.token, ...)` right before each run.

### A DPoP proof may be 60 seconds old, and its `jti` has 16 to 512 characters

`verify_access_token()` and `AccessTokenVerifier` now apply the proof rules
that every LumoAuth SDK applies.

- Before: a proof could be 300 seconds old, `proof_max_age` had no upper
  limit, and every `jti` that was not empty was accepted.
- Now: a proof is accepted when its `iat` is at most 60 seconds behind your
  clock and at most 60 seconds ahead of it. `proof_max_age=` allows up to 300
  seconds, and a higher value raises `LumoAuthConfigError`. A `jti` of fewer
  than 16 or more than 512 characters is refused. The SDK's DPoP signers
  write a `jti` of 32 characters and make a new proof for each request, so a
  LumoAuth client needs no change.
- Before: an error of your own replay cache was raised to your code as it was.
- Now: the proof is refused with `LumoAuthTokenError` (`DPOP_INVALID`), and
  only an answer of exactly `False` from `check_and_add()` accepts a proof.

### `LumoAuthAgent.authenticate()` raises when the sign-in fails

`authenticate()` and `ensure_authenticated()` returned `False` when LumoAuth
refused the credentials. A later call then went out without a token. They now
return `True` or raise, and no request of the agent is sent without a token.

- Before: `if not agent.authenticate(): ...`.
- Now: `agent.authenticate()` raises `LumoAuthAuthenticationError` (or another
  `LumoAuthApiError`). Catch the error where you handled `False`.

`get_mcp_credential()` and `request_workload_grant()` raise that error too.

- Before: they raised `LumoAuthConfigError("Agent authentication failed; see the log")`.
- Now: they raise the error of the sign-in itself, with `status_code` and `code`.

### `JITContext.delegate_on_behalf_of()` raises when the exchange fails

It returned `False`, and the context then went on with the agent's own token.

- Before: `if not jit.delegate_on_behalf_of(user_token): ...`.
- Now: it returns `True` or raises `LumoAuthApiError`.

### Boolean helpers are true only for the JSON boolean `true`

`LumoAuthAgent.is_allowed()`, `client.agents.is_allowed()`,
`client.permissions.check()`, `check_any()`, `check_all()`,
`client.zanzibar.check()` and `client.abac.is_allowed()` returned a true value
for an answer such as `{"allowed": "true"}` or `{"allowed": 1}`.
`LumoAuthAgent.is_allowed()` returned that value unchanged.

- Before: any true value of `allowed` read as yes.
- Now: these helpers return `True` only for `{"allowed": true}`, and `False` for a
  missing member, another type or a body that is not an object. A failed call
  raises, as before.

### `LumoAuthAgent.is_budget_exhausted()` raises for a budget that it cannot read

- Before: an `exhausted` member that was not a boolean was ignored, and a token
  count that was not a number raised `TypeError` or read as "not spent".
- Now: both raise `LumoAuthValidationError`. `False` still means that the agent
  has no budget policy or that the budget is not spent.

### `require_access_token()` needs an audience, and its answers carry the error code only

The FastAPI dependency took the audience as `resource`. It now takes
`audience`, or reads `LUMOAUTH_AUDIENCE`, and it raises `LumoAuthConfigError`
when the application starts without one. `resource=` still works.

- Before: `require_access_token(issuer="https://app.lumoauth.dev/orgs/acme/api/v1", resource="https://api.acme.com")`.
- Now: `require_access_token(audience="https://api.acme.com")`, with `LUMOAUTH_URL`
  and `LUMOAUTH_ORG_ID` set, or with `org_id=` or `issuer=`.

A 401 answer said which check failed: the body had `code` (such as
`TOKEN_WRONG_AUDIENCE`) and `error_description`, and the `WWW-Authenticate`
header had the description too. Both now carry `error="invalid_token"` only.

- Before: `response.json()["detail"]["code"]` and `["error_description"]` named the reason.
- Now: the body is `{"detail": {"error": "invalid_token"}}`. Read the reason in the
  `lumoauth.fastapi` log (level `INFO`), which has the same stable codes.

A refused DPoP proof answered `error="invalid_dpop_proof"`.

- Before: `WWW-Authenticate: DPoP error="invalid_dpop_proof", error_description="…"`.
- Now: `WWW-Authenticate: DPoP error="invalid_token"`.

A request without a token answered `Bearer resource="…"`.

- Before: `WWW-Authenticate: Bearer resource="https://api.acme.com"`.
- Now: `WWW-Authenticate: Bearer`, or `DPoP` with `require_dpop=True`.

The dependency accepts only the header `typ` value `at+jwt`, a DPoP proof of at
most 60 seconds, and a `clock_skew` of at most 60 seconds.

- Before: `typ: application/at+jwt` was accepted, a proof could be 300 seconds
  old, and `clock_skew` had no upper limit.
- Now: the three values are fixed as above. LumoAuth issues `typ: at+jwt`, and the
  SDK's DPoP signers make a new proof for each request, so a LumoAuth client
  needs no change. `clock_skew` above 60 raises `LumoAuthConfigError`.
  `proof_max_age=` allows a proof of up to 300 seconds.

### The FastAPI routes answer 502 or 503 with a fixed text when LumoAuth gave no result

The sign-in routes and `Depends(lumo.access_token)` ask LumoAuth at request
time. A failure there is not the fault of the person in the browser, so the
answer no longer holds LumoAuth's status, error code or message. The reason
is in the `lumoauth.fastapi` log at level `WARNING`. Each of these answers
carries `Cache-Control: no-store`.

- Before: a failed token request in `/callback` answered 502 with LumoAuth's
  `error` and `error_description`, or with the text of the exception.
- Now: it answers 502 `server_error`, or 503 `temporarily_unavailable` when
  LumoAuth could not answer (no connection, a timeout, a status 5xx or 429).
  A refused code (`invalid_grant`) answers 400 `invalid_grant` with a fixed
  text. A failed userinfo request in `/callback` answers 502 or 503 too; it
  was an unhandled error before.
- Before: a refused pushed authorization request in `/login` answered 502
  with LumoAuth's `error` and `error_description`.
- Now: it answers 502 `server_error`, and 503 `temporarily_unavailable` for a
  status 5xx or 429.
- Before: `Depends(lumo.access_token)` answered 401 and ended the session for
  every error answer of the refresh, also for a status 5xx or 429. With no
  connection it answered 503 with the code `token_refresh_failed`.
- Now: only a refused refresh token (`invalid_grant`) answers 401
  `token_expired`. A status 5xx or 429 and a lost connection answer 503
  `temporarily_unavailable`, with LumoAuth's `Retry-After` when it is a whole
  number of seconds, and the session stays. A refused client credential or
  request answers 502 `server_error`; the session ends, as it did before.
  Code that compares the error code with `token_refresh_failed` must compare
  it with `temporarily_unavailable`.

### `LumoAuthAgent()` without a credential raises at the first token, not in the constructor

The constructor raised `LumoAuthConfigError` when it found no client ID or no
credential. The constructor now loads a stored enrollment. When there is none,
the first call that needs a token raises that error.

- Before: `LumoAuthAgent()` raised when the client ID or the client secret was missing.
- Now: catch `LumoAuthConfigError` around the first call, or call `agent.authenticate()`
  right after the constructor to get the error at start-up.

### A token goes to another origin only when you list it

`agent.api_request()` sent the agent's access token to any URL that it got. That
URL often comes from a model or from the result of a tool. The token now goes to
LumoAuth only, and another origin raises `LumoAuthConfigError` before anything is sent.

- Before: `agent.api_request("GET", "https://api.acme.com/documents/1")`
- Now: `agent.api_request("GET", "https://api.acme.com/documents/1", allowed_origins=["https://api.acme.com"])`

The same rule and the same argument apply to `DelegationChain.request()`,
`JITContext.call_with_escalation()` and `SessionApiClient.request()`. An entry is
an exact origin with `https`, or with `http` on `localhost`, `127.0.0.1` and
`[::1]`. A redirect answer of a listed origin is returned and not followed. An API
key goes to LumoAuth only, whatever the list holds.

### `JITContext.call_with_escalation()` needs the permissions that you allow

The API that is called names the missing permission, and it receives the JIT
token. The new argument `allowed_details` lists the permissions that this API may
ask for. You can pass a function `(details, origin) -> bool` as `allow_details` instead.

- Before: the method requested every permission that a 403 answer named.
- Now: pass `allowed_details=[{"type": ..., "actions": [...], "identifier": ...}]`.
  Without one of the two, such a 403 answer raises `LumoAuthConfigError`. For a
  permission that is broader than every entry, the method returns the original 403 answer. Calls that need no
  permission work as before.

The URL must now use `https`, except on `localhost`, `127.0.0.1` and `[::1]`. The
method follows no redirect. The default justification names the origin of the API.

### An empty credential or subject raises

An empty value was used as "not given". The call then ran with another
credential, or for the caller itself.

- Before: `LumoAuth(api_key="")` read `LUMOAUTH_API_KEY`, and `client.auth.userinfo("")`
  sent the API key.
- Now: an empty or blank value raises `LumoAuthConfigError` or
  `LumoAuthValidationError` before any request. Leave the argument out, or pass
  `None`, when there is no value.

This applies to `api_key`, to the answer of `token_provider` and to every access
token that you pass to a call. It also applies to `actor_token` and
`initial_access_token`, to `user_id` and `agent_id` of the permission checks, and
to `on_behalf_of` of `client.jit.create_task()`.

### A credential that cannot be sent raises

This applies to a line break or another control character, and to a key or a
token with a character outside ASCII. A client secret can hold such characters.

- Before: such a value failed at the first request, and the error text could contain it.
- Now: the constructor raises `LumoAuthConfigError`, or the first call that uses
  the value raises. The message never contains the value. Remove the line break at the end
  of a secret that you read from a file.

### A path parameter that is empty, `.` or `..` raises

- Before: `client.jit.get_status("..")` sent a request to another route.
- Now: it raises `LumoAuthValidationError`, and the message names the parameter.
  `client.api` refuses `.` and `..` too.

### Access tokens with a binding that the SDK cannot check are refused

- Before: a token with a `cnf` claim and no `jkt`, for example a token that is
  bound to a client certificate, was accepted as a plain bearer token.
- Now: the verifier raises `LumoAuthTokenError` with the code
  `TOKEN_UNSUPPORTED_BINDING`. DPoP-bound tokens work as before.

### Signing keys are read again after 10 minutes

- Before: `JwksCache` kept the keys for one hour, or for the `ttl` that you set.
- Now: `ttl` is at most 600 seconds. When the keys cannot be read, the old keys
  stay usable until one hour after the last read that worked. After that the
  verifier raises the code `TOKEN_KEYS_UNAVAILABLE`, and `require_access_token()`
  answers 503.

An RSA key with fewer than 2048 or more than 8192 bits is refused.

### An answer has a size limit, and the timeout covers its body

- Before: an answer could have any size, and a slow body could take longer than
  the timeout.
- Now: an answer over 32 MiB raises `LumoAuthNetworkError`. The limit is 1 MiB for
  discovery documents, key sets and AAuth metadata. Set a higher `timeout` for a
  large download with `agent.api_request()` or `jit.call()`.

## Added

### Enroll an agent by code, with no secret in an environment file

`LumoAuthAgent.enroll(["invoices:read"])` returns a ready agent. On the first
run it creates a key pair on the machine, shows a link, a code and the key
fingerprint, and waits until a signed-in person approves in the portal. It
stores the key and the agent's public values below `LUMOAUTH_HOME` (default
`~/.lumoauth`), with access for the current user only. Later runs load the
stored enrollment and make no request for it. `LumoAuthAgent()` without a
credential loads it too.

- New: `LumoAuthAgent.enroll()`, the constructor options `profile` and `home`,
  and the attribute `agent.enrollment`.
- New: `client.agents.start_enrollment()` and `client.agents.poll_enrollment()`
  for a tool that shows the code in its own interface.
- New types: `EnrollmentCode`, `EnrollmentStart`, `EnrollmentPending`,
  `EnrollmentResult` and `StoredEnrollment`.
- New environment names: `LUMOAUTH_HOME` and `LUMOAUTH_AGENT_PROFILE`.
- Enrollment needs the `cryptography` package: `pip install "lumoauth[dpop]"`.

### Approval by the agent's owner, facts, and `approvals.redeem()`

`on_behalf_of` is optional in `require_approval()`,
`request_approval_and_wait()` and the `approvals` calls. Without it, LumoAuth
asks the owner of the agent. `authorization_details=` states the action as
facts and `expires_in=` sets the seconds that the request stays open.
`ApprovalResult` has the new members `delivery`, `approval_url`, `max_uses`,
`uses_remaining`, `redeemable_until` and `authorization_details`.

`approvals.redeem(token, call=..., call_sha256=..., amount=..., currency=...)`
redeems one use of an approval right before the action. It returns an
`ApprovalRedemption` only after LumoAuth answered 200 with `redeemed: true`,
and it raises in every other case. The SDK never repeats this call.
`require_approval()` makes this call by itself, and `ApprovalResult` has the
new member `redemption`.

An empty string as `on_behalf_of` raises `LumoAuthValidationError`. Leave the
argument out to ask the owner.

`on_created=` is a function that `require_approval()` and
`request_approval_and_wait()` call once with the answer of the create call,
before the wait starts. Use it to show `approval_url`, the page where the
person answers.

### An approval for one exact call

`require_approval(agent, ..., call={"name": "send_email", "arguments": {...}})`
binds the approval to that call. The SDK calculates the digest of the name and
the arguments on your machine and sends only the digest, as
`authorization_details.call_sha256`. After the approval it redeems one use
for that digest. LumoAuth refuses a redemption for another name or other
arguments with `call_mismatch`, and a second redemption with `grant_used`.
`request_approval_and_wait()` and `approvals.redeem()` take `call=` too.

- New: `call_digest(name, arguments=None)` gives the digest. It is the
  lower-case hex SHA-256 of the RFC 8785 text of
  `{"arguments": …, "name": …}`, as LumoAuth calculates it.
- A name of more than 128 characters, arguments that are not a dict, and a
  value without a JSON form raise `LumoAuthValidationError` before any
  request. The SDK never cuts a name.
- `authorization_details` with a `call_sha256` that is not the digest of
  `call` raises `LumoAuthValidationError`. The SDK does not change your
  object: it sends a copy that holds the digest.

### `jit.redeem()`: count one use of a JIT grant before the action

`client.jit.redeem(token=jit_token, call={...})` asks LumoAuth to count one
use of the grant of a JIT token. Call it in the code that runs the action,
right before the action. The JIT token is the credential: the SDK sends no
credential of the client and no DPoP proof with it. Code that runs beside the
agent calls `agent.jit.redeem(grant_id=..., call={...})` with the agent's own
credential. The call returns a `JitRedemption` only after LumoAuth answered
200 with `redeemed: true`. It raises in every other case, and the SDK never
repeats it.

### Typed errors for a limit and for too many pending requests

- `LumoAuthLimitExceededError` (429, body code `limit_exceeded`): a request
  for an approval or a redemption would pass a limit that the organization set.
  `err.limit` is the limit object of the answer, and `err.retry_after` is the
  number of seconds until the window starts again, or `None`.
- `LumoAuthTooManyPendingApprovalsError` (429, body code
  `too_many_pending_approvals`): too many requests of the agent are pending
  already. It has `scope`, `max_pending`, `pending` and `retry_after`.

Both are a `LumoAuthRateLimitError`, so an `except LumoAuthRateLimitError`
clause still catches them. The message is the server's description. The SDK
repeats neither request.

### An agent with an API key

`LumoAuthAgent(api_key="agk_…")`, or `LUMOAUTH_AGENT_API_KEY`, is the client of
an agent of the API key identity type. The key is the credential of every
request to LumoAuth: the agent makes no token request and uses no DPoP.
`authenticate()` returns `True` without a request. Such an agent has no
access token: `agent.access_token` is `None`, and no call of the SDK returns
the key. `agent.jit.redeem(grant_id=...)` works with the key.
`api_request()` of such an agent raises for a URL outside LumoAuth. The calls
that exchange the agent's access token (`get_mcp_credential()`,
`request_workload_grant()`, `request_transaction_token()`,
`delegate_on_behalf_of()` and `DelegationChain.exchange()`) raise
`LumoAuthConfigError` for such an agent, and no request ever carries the key
as a token to exchange or to another address. New:
the option `api_key`, the property `agent.authentication`, and a `repr()` of
the agent that shows no secret.

### Usage tracking with one call per model answer, off by default

`agent.track_usage(answer)` adds the token count of a model answer to a
pending total, and the SDK reports the total to LumoAuth with later calls.
Token and cost budgets then count your model usage without a `report_usage()`
call after each answer. Usage tracking is off by default. Switch it on with
`LumoAuthAgent(report_usage_automatically=True)` or `LUMOAUTH_REPORT_USAGE=1`.
The SDK reports only token counts and the cost, never the text of a prompt or
of an answer. New: `track_usage()`, `flush_usage()`,
`reports_usage_automatically` and `tokens_from_usage()`.

### Tool-call receipts

`agent.report_tool_calls([...])` tells LumoAuth which tool calls the agent
made, and LumoAuth writes one audit entry for each. A receipt holds the tool's
name, the decision and the outcome, and it can name the LumoAuth decision
(`action_id`), the task (`task_id`) and the trace (`traceparent`) of the call.
It never holds the arguments or the result of a call, only a SHA-256 digest of
the arguments. The SDK sends receipts only
when you call the method. New: `ToolCallReceipt`, `arguments_sha256()`,
`agent.report_tool_calls()` and `client.agents.report_tool_calls()`.

### An agent asks a user for authorization

`agent.require_user_authorization({...}, login_hint="ada@acme.com")` asks a
named user for authorization on another device and waits. It returns a
short-lived JIT token only after the approval, and it raises for a denial, an
expired request and a failed call. New: `start_user_authorization()`,
`poll_user_authorization()`, `require_user_authorization()`, and the types
`UserAuthorization` and `UserAuthorizationPending`.

### Transaction tokens

`client.auth.request_transaction_token(subject_token, purpose=...)` exchanges
the token of an incoming request for a transaction token, and
`verify_transaction_token(token, issuer=...)` checks one in an internal
service. New: `agent.request_transaction_token()`, `TransactionToken`,
`TransactionTokenClaims`, `TransactionTokenVerifier`, `TRANSACTION_TOKEN_TYPE`
and `TRANSACTION_TOKEN_TYP`.

### Identity assertions (ID-JAG)

`client.auth.request_identity_assertion(id_token, audience)` exchanges a
user's ID token for an assertion for another application's authorization
server. `client.auth.redeem_identity_assertion(assertion)` presents an
assertion and returns an access token. New: `IdentityAssertion`,
`IDENTITY_ASSERTION_TOKEN_TYPE` and `IDENTITY_ASSERTION_TYP`.

### A JIT task can name its parent task

`jit.create_task(..., parent_task_id=...)` and
`client.jit.create_task(parent_task_id=...)` record a task below the task of
the agent that handed the work over. `jit.parent_task_id` holds the parent
that LumoAuth recorded.

### Trace context on every request

Every request to LumoAuth carries a W3C `traceparent` header, so the audit
entries of a request carry the trace ID of your work. The SDK takes the value
from the `traceparent` argument of a call, from `traceparent_provider=` of the
client, from the current OpenTelemetry span, or it starts a trace. All requests
of one `require_approval()`, one `enroll()` and one `JITContext` carry one
trace ID. New: `new_traceparent()`, `trace_id_of()`, `is_valid_traceparent()`
and the option `traceparent_provider` of `LumoAuth`, `LumoAuthAgent` and
`AAuthClient`. The SDK has no new dependency: it reads the OpenTelemetry API
only when your application has it installed.

`ask()`, `is_allowed()` and `mcp.authorize_tool()` no longer send an invalid
`traceparent` argument. They send the value of the next source.

### Accept LumoAuth access tokens in a FastAPI application

`require_access_token(audience="https://api.acme.com")` is the whole set-up for
an API that accepts LumoAuth access tokens. The new options:

- `audience`, with the environment name `LUMOAUTH_AUDIENCE`.
- `base_url`, `org_id` and `custom_domain`, from which the issuer is derived.
  They default to `LUMOAUTH_URL`, `LUMOAUTH_ORG_ID` and `LUMOAUTH_CUSTOM_DOMAIN`.
- `public_origin`, for the DPoP `htu` check behind a proxy.
- `resource_metadata`, which adds the address of your protected resource
  metadata to the challenge.

`AccessTokenClaims` has the new property `roles` and the new field `token`, the
verified token itself. The token is not part of `repr`. `AccessTokenVerifier`
takes `exact_typ=True`.

### The outcome of an approval as a value

`approvals.request_and_wait(...)` and `request_approval_and_wait(agent, ...)` make
the same two calls as `require` and return the outcome: `approved`, `denied`,
`expired`, or `pending` when the wait ended first. `ApprovalResult` has the new
property `approved`, which is `True` only for the status `approved`.

`approvals.require()`, `request_and_wait()` and `wait()` take `sleep=` and
`clock=`, which replace `time.sleep` and `time.monotonic` in tests.

### LumoAuth Guard: one check for every tool call of a framework agent

`lumoauth.guard` puts a check in front of every tool call that goes through
your wrapped tools. Each call is allowed, waits for a person, or is blocked.
The check reads the tool's name, its description, your label and the
arguments, and the capabilities that LumoAuth grants the agent. It is not a
sandbox, and it does not detect injected text.

- `python -m lumoauth.guard setup` enrolls the agent by code, asks for a
  preset (default: reads allowed, writes ask, destructive calls blocked) and
  ends with three results: a read that ran, a write that waits for a person,
  and a destructive call that was blocked. `status`, `selftest`, `lock` and
  `unlock` are the other commands.
- `guard_tools([...])` wraps plain functions and the tools of LangGraph and
  LangChain, the OpenAI Agents SDK, Pydantic AI, CrewAI, the Claude Agent
  SDK, Google ADK and LlamaIndex. New extras: `guard` (set-up and plain
  functions), `langgraph`, `openai-agents`, `pydantic-ai`, `crewai`,
  `claude-agent-sdk`, `google-adk` and `llamaindex`. Each framework is
  imported only when you use it.
- A tool whose name LumoAuth cannot authorize is blocked: a name of more than
  80 bytes of UTF-8, with `/`, `:`, `#` or `*`, or with a control character.
  The Guard never shortens a name.
- A LumoAuth approval releases a call only after LumoAuth answers 200 with
  `redeemed: true`. For every other answer the tool does not run, and the
  message names the case, for example "this approval was already used for a
  call (grant_used)".
- An answer from your own approval UI (`approve(interrupt_value)`) works
  once. With a stored enrollment the Guard marks each used answer in the
  folder `<profile>.guard.seals`, so a stored answer does not work again
  after a restart.
- "Allow for this session" holds for one capability in one session, in
  memory, for at most 8 hours. An approval through LumoAuth is never
  remembered.
- On Windows the terminal prompt is not offered. A call that needs it is
  stopped, and the message says to set `approvals` to `lumoauth` or to give
  the Guard an approver function.
- An approval is for one exact call. The Guard writes the approval text from
  the tool name and the arguments, binds the approval to the SHA-256 digest of
  the call (`call_sha256()`), and runs only that call. With a LumoAuth
  approval it redeems the approval for that digest before the tool runs.
  Changed arguments at resume are refused. A refusal stays a refusal, also
  when the agent gets the capability while the run waits. After an approval
  the Guard decides the call again: a suspended agent, a protected path or
  the budget still stops it.
- The approval text shows at most five lines about the arguments. When a call
  has more, the last line says how many are not shown. A value that a shell
  would run is always shown.
- The Guard reads the paths in the arguments and in commands in every form in
  which a program can open them: links, `file:` addresses, `~name`, wildcards
  and Windows paths. A call with more arguments than the Guard can read needs
  a person.
- An agent that a guarded tool runs shares the session of the outer run. After
  the inner agent reads untrusted content, the outer agent needs approval to
  send data out.
- With Google ADK, the Guard also checks the streaming tools of a live run.
- The Guard applies `max_steps` and `timeout_seconds` of the agent's budget to
  one run.
- A suspended agent has its next tool call blocked at most `refresh_seconds`
  later (60 by default). Without an answer from LumoAuth for 360 seconds,
  every call is blocked.
- Set-up turns on the record of tool calls after it says in one sentence
  what is sent: the tool's name, the decision, the outcome, the duration and
  a digest of the arguments, never their values. `--no-receipts` and the
  answer "n" turn it off. A Guard without a settings file sends none. Token
  counts stay off unless you turn them on.
- Each record carries the decision, the outcome (`succeeded`, `failed`,
  `not_run`), the reason code of a stopped call, and the `traceparent` of the
  call. The approval request, the status requests and the redemption carry
  the same `traceparent`, so one trace ID joins the approval, its use and the
  reported outcome in the agent's action records. The calls of one
  `guard.run()` share a trace, and a `traceparent_provider` of the agent or
  an active OpenTelemetry span is continued.
- A `GuardError` can be copied and pickled.
- A stopped call raises a `GuardError` subclass: `ToolBlocked`,
  `SnapshotUnavailable`, `ApprovalDenied`, `ApprovalTimeout`,
  `ApprovalUnavailable`, `ApprovedCallChanged` or `BudgetExceeded`.

## Changed

### One set of environment names

Every environment name that the SDK reads starts with `LUMOAUTH_`. The agent's
names are now `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`,
`LUMOAUTH_AGENT_PRIVATE_KEY` and `LUMOAUTH_AGENT_KEY_ID`. The earlier names
still work: the SDK reads `AGENT_CLIENT_ID`, `AGENT_CLIENT_SECRET`,
`AGENT_PRIVATE_KEY`, `AGENT_KEY_ID`, `LUMO_ORG_ID`, `LUMO_CLIENT_ID` and
`LUMO_CLIENT_SECRET` when the standard name is unset or empty. When both names are set, the standard name is used. When
their values differ, the logger `lumoauth.env` writes one warning with the two
names and never a value. The README, the examples and the error messages show the standard names only.

### The LangGraph approval example

`examples/langgraph-approval` reads the approver from the first argument or
from `APPROVER_EMAIL`, and it has no default address. It uses the standard
environment names and handles the errors that `require_approval()` raises.

## Fixed

### Security

- `DelegationChain.set_user_token()` and `handle_consent_callback()` remove the
  delegated token of the session. Before, a session ID that got another person
  kept the token of the first person, and the next `request()` used it.
- `DelegationChain` replaces a delegated token that has expired. The new token has the
  scopes and the `resource` of the earlier `exchange()`.
- An entry of `~/.netrc` and the `auth` of a given `requests` session no longer
  replace the credential of the SDK. Proxies from the environment still work.
- `client.api` sends its requests only to the origin of the base URL. A redirect to
  another origin raises `LumoAuthNetworkError`. This also protects a program that
  has an older release of `lumoauth-api-client`.
- `McpToken`, `WorkloadAttestation` and `LumoAuthFastAPI` no longer show the access
  token, the client secret or the client's keys in their `repr`.
- A token whose header or JSON is malformed raises `LumoAuthTokenError`, so
  `require_access_token()` answers 401. It answered 500 before. A number that is
  not finite is refused in every claim.
- The verifier compares the key of a DPoP proof with the token before it checks
  the signature of the proof.
- The FastAPI login route answers 400 for a `max_age` with other digits than 0 to 9.
  It answered 500 before.
- `JITContext.call()` and the retry of `call_with_escalation()` send a DPoP proof
  when the JIT token is bound to the agent's key.
- `JitTokenClaims.covers()` returns `False` for an empty `identifier` and for a
  malformed value, such as a string in place of the list of actions.
- The AAuth metadata calls follow at most five redirects.
- `JITContext.get_token()` raises `LumoAuthApprovalDeniedError`, without a
  request, for a JIT request that ended without an approval in this context. It
  raises `LumoAuthValidationError` for an answer without an access token.
- `JITContext.call_with_escalation()` returns the original 403 answer when it
  cannot read the `Insufficient-Authorization-Details` header. It raised
  `ValueError` before.
- `@require_capability` runs the method only after `has_capability()` returned
  the boolean `True`.
- A request address that is neither a full URL nor a path with a leading `/`
  raises `LumoAuthValidationError`. Before, text such as `@other.example/x`
  was appended to the base URL, and the request with the agent's token went
  to the other host.
- A redirect to another origin (scheme, host or port) raises
  `LumoAuthNetworkError`, and no second request is sent. Before, the second
  host received the `X-API-Key` and `DPoP` headers, the headers that you set
  on the call, and after a 307 or 308 answer the request body. The SDK still
  follows a redirect on the origin of the request, at most five times. A base
  URL with `http://` that is redirected to `https://` now raises: set the
  `https://` address as the base URL.
- `AAuthClient.signed_request()` and the AAuth token calls follow no redirect.
  The signature covers the address of the request, so the redirect answer is
  returned or raised as it is.
- `client.auth.poll_device_token()` and `poll_backchannel_token()` raise
  `LumoAuthValidationError` for a 2xx answer without an access token. They
  returned that answer before.
- A tool name or a server id with a control character, such as a line feed
  or a tab, raises `LumoAuthValidationError` before any request in
  `mcp.authorize_tool()` and `agent.authorize_mcp_tool()`. The limit of 80 is
  counted in bytes of the UTF-8 text, as LumoAuth counts it, and it now
  applies to the server id too. Before, the SDK sent such a name, and it
  counted characters.
- The FastAPI refresh keeps no answer that it could not read. Before, a 2xx
  answer without an access token was reused for 30 seconds for the same
  refresh token.
